//! A message is sent only in the group's current epoch (decision 0024): a
//! device that is behind catches up and encrypts again, and one that can
//! never catch up says so instead of reporting a message nobody can read.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session;
use tokio::sync::Notify;

const PASSWORD: &str = "correct horse battery";

async fn user(client: &Client, dir: &Path, username: &str) -> Chat {
    client.register(username, PASSWORD).await.expect("register");
    let session = client
        .login(username, PASSWORD, "laptop")
        .await
        .expect("login");
    let path = dir.join(format!("{username}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session, &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    chat
}

/// Carol is removed and added back, and sends before the welcome that would
/// bring her into the current group. The group she still holds is one the
/// others removed her from, so nobody could read the message. The send
/// fails, and she asks to be welcomed again.
#[tokio::test]
async fn a_member_added_back_does_not_send_into_the_group_it_was_removed_from() {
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
    bob.catch_up().await.expect("catch up");
    carol.catch_up().await.expect("catch up");

    alice.remove_member(&conv, "carol").await.expect("remove");
    bob.catch_up().await.expect("catch up");
    // The server half of adding her back; the commit and welcome that bring
    // her device into the group are still to come.
    client
        .add_members(&alice.session.token, &conv, &["carol".into()])
        .await
        .expect("server add");
    assert!(carol.group_members(&conv).is_ok(), "she has her old group");

    let error = carol
        .send_text(&conv, "can anyone read this?")
        .await
        .expect_err("nobody could read it");
    assert!(error.contains("it was not sent"), "{error}");
    assert!(
        carol.group_members(&conv).is_err(),
        "the old group is of no use any more"
    );
    assert_eq!(
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list"),
        vec![carol.session.device_id.clone()],
        "she asked to be welcomed again"
    );

    // Alice's device brings her in, which answers the request.
    alice
        .add_members(&conv, &["carol".into()])
        .await
        .expect("add");
    assert!(
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list")
            .is_empty(),
        "the welcome answered the request"
    );
    carol.catch_up().await.expect("catch up");
    let sent = carol.send_text(&conv, "now you can").await.expect("send");
    for reader in [&alice, &bob] {
        reader.catch_up().await.expect("catch up");
        assert!(reader.find_message(&sent).is_some(), "they read carol");
    }
}

/// Bob's message is on its way when alice's removal of carol takes the
/// epoch it was encrypted in. The server refuses it, so carol's old keys
/// open nothing sent after her removal, and bob's device encrypts it again
/// for the group without her.
#[tokio::test]
async fn a_message_overtaken_by_a_commit_is_encrypted_again() {
    let held = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let first = Arc::new(AtomicBool::new(true));
    let gate = {
        let (held, release) = (held.clone(), release.clone());
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let (held, release, first) = (held.clone(), release.clone(), first.clone());
            async move {
                let message = request
                    .uri()
                    .query()
                    .is_some_and(|query| query.starts_with("epoch="));
                if message && first.swap(false, Ordering::SeqCst) {
                    held.notify_one();
                    release.notified().await;
                }
                next.run(request).await
            }
        }
    };
    let server = Server::spawn_layered(thrum_server::config::Config::default(), |router| {
        router.layer(axum::middleware::from_fn(gate))
    })
    .await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let alice = user(&client, dir.path(), "alice").await;
    let bob = user(&client, dir.path(), "bob").await;
    let _carol = user(&client, dir.path(), "carol").await;
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into(), "carol".into()], "")
        .await
        .expect("create");
    bob.catch_up().await.expect("catch up");

    let (sent, ()) = tokio::join!(bob.send_text(&conv, "just us?"), async {
        held.notified().await;
        alice.remove_member(&conv, "carol").await.expect("remove");
        release.notify_one();
    });
    let sent = sent.expect("sent in the new epoch");
    assert_eq!(bob.group_members(&conv).expect("group").len(), 2);
    alice.catch_up().await.expect("catch up");
    assert!(alice.find_message(&sent).is_some(), "alice reads bob");
}

/// Bob's request reaches the server twice, and he gets the answer to the
/// second copy. In between, alice's change to the group takes the epoch he
/// encrypted in. The server knows the message by its bytes, so bob does not
/// encrypt it again, and alice reads it once (decision 0029).
#[tokio::test]
async fn a_message_whose_request_is_repeated_after_a_commit_shows_once() {
    let taken = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let first = Arc::new(AtomicBool::new(true));
    let repeat = {
        let (taken, release) = (taken.clone(), release.clone());
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let (taken, release, first) = (taken.clone(), release.clone(), first.clone());
            async move {
                let message = request
                    .uri()
                    .query()
                    .is_some_and(|query| query.starts_with("epoch="));
                if !message || !first.swap(false, Ordering::SeqCst) {
                    return next.run(request).await;
                }
                let (parts, body) = request.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.expect("body");
                let copy =
                    || axum::extract::Request::from_parts(parts.clone(), body.clone().into());
                assert_eq!(next.clone().run(copy()).await.status(), 201);
                taken.notify_one();
                release.notified().await;
                next.run(copy()).await
            }
        }
    };
    let server = Server::spawn_layered(thrum_server::config::Config::default(), |router| {
        router.layer(axum::middleware::from_fn(repeat))
    })
    .await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let alice = user(&client, dir.path(), "alice").await;
    let bob = user(&client, dir.path(), "bob").await;
    let _carol = user(&client, dir.path(), "carol").await;
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into(), "carol".into()], "")
        .await
        .expect("create");
    bob.catch_up().await.expect("catch up");

    let mut shown = Vec::new();
    let (sent, ()) = tokio::join!(bob.send_text(&conv, "only once"), async {
        taken.notified().await;
        // Alice reads the first copy, and then changes the group.
        thrum_cli::ws::drain(
            &alice.session,
            async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
                alice
                    .interpret(conversation, message_id, sender, payload)
                    .await
            },
            |line| shown.push(line),
        )
        .await
        .expect("drain");
        alice.remove_member(&conv, "carol").await.expect("remove");
        release.notify_one();
    });
    let sent = sent.expect("sent");
    thrum_cli::ws::drain(
        &alice.session,
        async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
            alice
                .interpret(conversation, message_id, sender, payload)
                .await
        },
        |line| shown.push(line),
    )
    .await
    .expect("drain");
    let copies = shown.iter().filter(|line| line.contains("only once"));
    assert_eq!(copies.count(), 1, "{shown:?}");
    assert!(alice.find_message(&sent).is_some(), "bob knows its id");
}
