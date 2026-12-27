//! An admin hands a conversation to another member (decision 0030), who can
//! then do all that an admin can, also to the encrypted group.

mod support;

use std::path::{Path, PathBuf};

use support::{Server, expect_ok, run_cli};
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session;

const PASSWORD: &str = "correct horse battery";

fn state(dir: &Path, username: &str) -> PathBuf {
    dir.join(format!("{username}.json"))
}

async fn user(client: &Client, dir: &Path, username: &str) -> Chat {
    client.register(username, PASSWORD).await.expect("register");
    let session = client.login(username, PASSWORD, "laptop").await;
    let session = session.expect("login");
    let path = state(dir, username);
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session, &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    chat
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_admin_removes_the_former_one_and_restarts_the_group() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let alice = user(&client, dir.path(), "alice").await;
    let bob = user(&client, dir.path(), "bob").await;
    let carol = user(&client, dir.path(), "carol").await;
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into(), "carol".into()], "")
        .await
        .expect("create");
    for chat in [&bob, &carol] {
        chat.catch_up().await.expect("join");
    }

    // Through the command itself; Bob cannot take the role.
    let make_admin = |who: &str, member: &str| {
        let path = state(dir.path(), who);
        run_cli(&[
            "--server",
            &server.base,
            "--state-file",
            path.to_str().unwrap(),
            "make-admin",
            "--conversation",
            &conv,
            "--member",
            member,
        ])
    };
    let refused = make_admin("bob", "bob");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not_admin"));
    let said = expect_ok(&make_admin("alice", "bob"), "make-admin");
    assert!(said.contains("bob is now the admin"), "{said}");

    // Every device loses the group, as if a change had been missed. Alice
    // can no longer start it over; Bob can.
    sqlx::query("UPDATE conversations SET commit_epoch = commit_epoch + 1")
        .execute(&server.state.db)
        .await
        .expect("advance");
    for chat in [&alice, &bob, &carol] {
        chat.send_text(&conv, "hello?").await.expect_err("behind");
    }
    let refused = alice.restart(&conv).await.expect_err("not the admin");
    assert!(refused.contains("bob"), "{refused}");
    let report = bob.restart(&conv).await.expect("restart");
    assert_eq!(report.added.len(), 2, "{report:?}");
    let hello = bob.send_text(&conv, "hello again").await.expect("send");
    for chat in [&alice, &carol] {
        chat.catch_up().await.expect("catch up");
        assert!(chat.find_message(&hello).is_some());
    }

    // Alice is a member like any other, and Bob removes her.
    alice
        .remove_member(&conv, "carol")
        .await
        .expect_err("not the admin");
    bob.remove_member(&conv, "alice").await.expect("remove");
    let without = bob.send_text(&conv, "without alice").await.expect("send");
    for chat in [&alice, &carol] {
        chat.catch_up().await.expect("catch up");
    }
    assert!(alice.find_message(&without).is_none());
    assert!(carol.find_message(&without).is_some());
    assert_eq!(carol.group_members(&conv).expect("group").len(), 2);
}
