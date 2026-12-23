//! An admin starts a conversation's group over when no device is left in it
//! that could let the others back in (decision 0027).

mod support;

use std::path::Path;

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session;
use thrum_core::protocol::EPOCHS_PER_RESTART;

const PASSWORD: &str = "correct horse battery";

async fn device(client: &Client, dir: &Path, username: &str, name: &str) -> Chat {
    let session = client.login(username, PASSWORD, name).await.expect("login");
    let path = dir.join(format!("{username}-{name}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session, &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    chat
}

async fn user(client: &Client, dir: &Path, username: &str) -> Chat {
    client.register(username, PASSWORD).await.expect("register");
    device(client, dir, username, "laptop").await
}

/// Make every group of the server's conversations miss a commit, as if one
/// had been taken that no device got.
async fn lose_a_commit(server: &Server) {
    sqlx::query("UPDATE conversations SET commit_epoch = commit_epoch + 1")
        .execute(&server.state.db)
        .await
        .expect("advance");
}

fn identity(chat: &Chat) -> String {
    format!("{}#{}", chat.session.username, chat.session.device_id)
}

#[tokio::test]
async fn a_group_every_device_has_dropped_starts_over() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let alice = user(&client, dir.path(), "alice").await;
    let bob = user(&client, dir.path(), "bob").await;
    let carol = user(&client, dir.path(), "carol").await;
    let dave = user(&client, dir.path(), "dave").await;
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into(), "carol".into(), "dave".into()], "")
        .await
        .expect("create");
    for chat in [&bob, &carol, &dave] {
        chat.catch_up().await.expect("join");
    }
    let last_words = alice.send_text(&conv, "last words").await.expect("send");

    // Alice and Bob find their groups behind, drop them, and ask. Neither
    // can answer the other. Carol has not looked yet.
    lose_a_commit(&server).await;
    for chat in [&alice, &bob] {
        chat.send_text(&conv, "hello?").await.expect_err("behind");
        assert!(chat.group_members(&conv).is_err(), "dropped");
    }
    for chat in [&alice, &bob, &alice] {
        chat.sync().await.expect("sync");
    }
    assert!(alice.group_members(&conv).is_err(), "nobody answers");

    let refused = bob.restart(&conv).await.expect_err("not the admin");
    assert!(refused.contains("alice"), "{refused}");
    // Dave has to go first. That works without a group.
    alice.remove_member(&conv, "dave").await.expect("remove");
    let phone = device(&client, dir.path(), "carol", "phone").await;
    let report = alice.restart(&conv).await.expect("restart");
    assert_eq!(report.added.len(), 2, "{report:?}");
    assert!(report.pending[0].contains(&identity(&phone)), "{report:?}");
    let mut members = alice.group_members(&conv).expect("group");
    members.sort();
    assert_eq!(
        members,
        [identity(&alice), identity(&bob), identity(&carol)]
    );

    // Carol reads what the old group left her, and then the new one.
    let hello = alice.send_text(&conv, "hello again").await.expect("send");
    for chat in [&bob, &carol] {
        chat.catch_up().await.expect("catch up");
        assert!(chat.find_message(&hello).is_some());
        assert_eq!(chat.group_members(&conv).expect("group").len(), 3);
    }
    assert!(carol.find_message(&last_words).is_some());
    let reply = carol.send_text(&conv, "all here").await.expect("send");
    for chat in [&alice, &bob] {
        let report = chat.sync().await.expect("sync");
        assert!(report.added.is_empty() && report.removed.is_empty());
        assert!(chat.find_message(&reply).is_some());
    }
    assert!(dave.sync().await.is_ok());
    assert!(dave.find_message(&hello).is_none());
    let state = client.group_state(&alice.session.token, &conv).await;
    let state = state.expect("state").expect("listed");
    assert_eq!(state.epoch, Some(EPOCHS_PER_RESTART + 2));
    assert_eq!(state.last_commit_by.as_deref(), Some("alice"));
}

/// Two devices of the admin restart at once. One wins, and the other ends up
/// in its group.
#[tokio::test]
async fn two_restarts_at_once_leave_one_group() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let laptop = user(&client, dir.path(), "alice").await;
    let phone = device(&client, dir.path(), "alice", "phone").await;
    let bob = user(&client, dir.path(), "bob").await;
    server.introduce().await;
    let conv = laptop
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    phone.catch_up().await.expect("join");
    bob.catch_up().await.expect("join");
    assert_eq!(bob.group_members(&conv).expect("group").len(), 3);
    lose_a_commit(&server).await;

    let (one, other) = tokio::join!(laptop.restart(&conv), phone.restart(&conv));
    assert!(one.is_ok() || other.is_ok(), "{one:?} {other:?}");
    for chat in [&laptop, &phone, &bob, &laptop, &phone, &bob] {
        chat.sync().await.expect("sync");
    }
    for sender in [&laptop, &phone, &bob] {
        let sent = sender.send_text(&conv, "one group").await.expect("send");
        for reader in [&laptop, &phone, &bob] {
            reader.catch_up().await.expect("catch up");
            assert!(reader.find_message(&sent).is_some());
            assert_eq!(reader.group_members(&conv).expect("group").len(), 3);
        }
    }
}
