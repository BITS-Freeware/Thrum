//! Rejoin, end to end (decision 0020): a device that refuses a membership
//! change it saw late drops its copy of the group and asks to be welcomed
//! again, and the next member to sync replaces its leaf with a fresh one.

mod support;

use std::path::Path;

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session::{self, Session};
use thrum_cli::ws::{RecvOptions, recv};

const PASSWORD: &str = "correct horse battery";

async fn user(client: &Client, dir: &Path, username: &str) -> (Chat, Session) {
    client.register(username, PASSWORD).await.expect("register");
    let session = client
        .login(username, PASSWORD, "laptop")
        .await
        .expect("login");
    let path = dir.join(format!("{username}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session.clone(), &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    (chat, session)
}

async fn drain(chat: &Chat) {
    let session = chat.session.clone();
    recv(
        &session,
        &RecvOptions {
            once: false,
            timeout_secs: 1,
        },
        async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
            chat.interpret(conversation, message_id, sender, payload)
                .await
        },
        |_| {},
    )
    .await
    .expect("recv");
}

/// Carol is added while bob is still a member, and bob is removed before
/// carol reads her welcome. The welcome lists bob, whom the server no
/// longer lists, so carol refuses it and asks to be welcomed again. Alice's
/// next sync replaces carol's leaf, and carol joins the current group.
#[tokio::test]
async fn a_device_that_refuses_a_late_welcome_is_welcomed_again() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice, _) = user(&client, dir.path(), "alice").await;
    let (bob, _) = user(&client, dir.path(), "bob").await;
    let (carol, carol_session) = user(&client, dir.path(), "carol").await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    drain(&bob).await;

    alice
        .add_members(&conv, &["carol".into()])
        .await
        .expect("add carol");
    alice.remove_member(&conv, "bob").await.expect("remove bob");
    drain(&carol).await;
    assert!(
        carol.group_members(&conv).is_err(),
        "carol refused the welcome and holds no group"
    );
    let carol_device = carol_session.device_id.clone();
    assert_eq!(
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list"),
        vec![carol_device.clone()],
        "carol asked to be welcomed again"
    );

    let report = alice.sync().await.expect("sync");
    assert!(
        report
            .added
            .iter()
            .any(|line| line.starts_with("rejoined carol#")),
        "{report:?}"
    );
    assert!(
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list")
            .is_empty(),
        "the commit that welcomed carol cleared her request"
    );
    drain(&carol).await;
    assert_eq!(carol.group_members(&conv).expect("joined").len(), 2);
    let hello = alice
        .send_text(&conv, "welcome, carol")
        .await
        .expect("send");
    drain(&carol).await;
    assert!(carol.find_message(&hello).is_some(), "carol reads alice");
}

/// Bob is offline while alice adds dave and then removes him. Bob applies
/// the add late; the server no longer lists dave, so bob refuses it, drops
/// his copy of the group and asks to be welcomed again. Alice's next sync
/// replaces bob's leaf, and bob reads the group again.
#[tokio::test]
async fn a_device_that_refuses_a_late_commit_is_welcomed_again() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice, _) = user(&client, dir.path(), "alice").await;
    let (bob, _) = user(&client, dir.path(), "bob").await;
    let (_dave, _) = user(&client, dir.path(), "dave").await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    drain(&bob).await;

    alice
        .add_members(&conv, &["dave".into()])
        .await
        .expect("add dave");
    alice
        .remove_member(&conv, "dave")
        .await
        .expect("remove dave");
    drain(&bob).await;
    assert!(
        bob.group_members(&conv).is_err(),
        "bob refused the add and dropped his copy"
    );

    alice.sync().await.expect("sync");
    drain(&bob).await;
    assert_eq!(bob.group_members(&conv).expect("rejoined").len(), 2);
    let hello = alice.send_text(&conv, "back again").await.expect("send");
    drain(&bob).await;
    assert!(bob.find_message(&hello).is_some(), "bob reads alice");
    let reply = bob.send_text(&conv, "hi").await.expect("send");
    drain(&alice).await;
    assert!(alice.find_message(&reply).is_some(), "alice reads bob");
}
