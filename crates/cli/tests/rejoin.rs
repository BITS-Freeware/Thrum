//! Rejoin, end to end (decision 0020): a device that refuses a membership
//! change it saw late drops its copy of the group and asks to be welcomed
//! again, and the next member to sync replaces its leaf with a fresh one.
//! A device that finds its group behind the server's epoch does the same
//! (decision 0021).

mod support;

use std::path::{Path, PathBuf};

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session::{self, Session};
use thrum_cli::ws::{RecvOptions, recv};
use thrum_core::envelope::{Envelope, encode_envelope};
use thrum_core::mls::DeviceCrypto;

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

/// Another device of an account that already exists.
async fn device(client: &Client, dir: &Path, username: &str, name: &str) -> (Chat, PathBuf) {
    let session = client.login(username, PASSWORD, name).await.expect("login");
    let path = dir.join(format!("{username}-{name}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session, &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    (chat, path)
}

fn mls_dir(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(".mls");
    PathBuf::from(name)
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
    server.introduce().await;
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
    server.introduce().await;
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

/// Alice removes bob, who has two devices. The server removal comes first,
/// and of the two removal commits only the phone's reaches the server, so
/// neither of bob's devices gets it. Bob is added again before anyone
/// removes the laptop's leaf, so the laptop keeps its leaf but has missed
/// a commit, and every later one is too early for it. Its next sync finds
/// its group behind the server's epoch and asks to be welcomed again.
#[tokio::test]
async fn a_device_left_behind_by_a_missed_commit_is_welcomed_again() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice, alice_session) = user(&client, dir.path(), "alice").await;
    let alice_path = dir.path().join("alice.json");
    let (laptop, laptop_session) = user(&client, dir.path(), "bob").await;
    let (phone, _) = device(&client, dir.path(), "bob", "phone").await;
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    drain(&laptop).await;
    drain(&phone).await;
    assert_eq!(alice.group_members(&conv).expect("group").len(), 3);

    // The server half of the removal, then one of its two commits.
    client
        .remove_member(&alice_session.token, &conv, "bob")
        .await
        .expect("server removal");
    drop(alice);
    let offline = DeviceCrypto::load(&mls_dir(&alice_path)).expect("alice keys");
    let pending = offline
        .stage_remove_member(&conv, phone.identity())
        .expect("stage");
    let taken = client
        .send_commit(
            &alice_session.token,
            &conv,
            &encode_envelope(&Envelope::mls(&pending.commit)),
            None,
            pending.epoch,
            &[],
        )
        .await
        .expect("send");
    assert!(taken.is_some(), "the server took the phone's removal");
    offline.confirm_commit(&conv).expect("confirm");
    offline.save(&mls_dir(&alice_path)).expect("save");
    drop(offline);

    let alice = Chat::open(client.clone(), alice_session.clone(), &alice_path).expect("reopen");
    alice
        .add_members(&conv, &["bob".into()])
        .await
        .expect("add bob again");
    drain(&phone).await;
    assert_eq!(phone.group_members(&conv).expect("phone joined").len(), 3);
    drain(&laptop).await;
    assert!(
        laptop.group_members(&conv).is_ok(),
        "the laptop still holds its old group"
    );

    laptop.sync().await.expect("sync");
    assert!(
        laptop.group_members(&conv).is_err(),
        "the laptop dropped its group, which was behind"
    );
    assert_eq!(
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list"),
        vec![laptop_session.device_id.clone()],
        "the laptop asked to be welcomed again"
    );

    alice.sync().await.expect("sync");
    drain(&laptop).await;
    drain(&phone).await;
    assert_eq!(laptop.group_members(&conv).expect("rejoined").len(), 3);
    let hello = alice.send_text(&conv, "back again").await.expect("send");
    drain(&laptop).await;
    drain(&phone).await;
    assert!(
        laptop.find_message(&hello).is_some(),
        "the laptop reads alice"
    );
    assert!(
        phone.find_message(&hello).is_some(),
        "the phone reads alice"
    );
    let reply = laptop.send_text(&conv, "hi").await.expect("send");
    drain(&alice).await;
    assert!(
        alice.find_message(&reply).is_some(),
        "alice reads the laptop"
    );
}

/// More devices ask to be welcomed again than one commit may answer. A sync
/// answers as many as fit instead of failing on all of them, and the next
/// one answers the rest.
#[tokio::test]
async fn more_requests_than_one_commit_may_answer_take_two_syncs() {
    let count = thrum_core::roster::MAX_REJOINED + 1;
    let server = Server::spawn_with(thrum_server::config::Config {
        max_devices_per_account: 0,
        login_per_minute: 10_000,
        login_per_account_per_minute: 10_000,
        messages_per_device_per_minute: 10_000,
        key_package_fetch_per_caller_per_minute: 10_000,
        ..Default::default()
    })
    .await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice, _) = user(&client, dir.path(), "alice").await;
    client.register("bob", PASSWORD).await.expect("register");
    let mut bobs = Vec::new();
    for number in 0..count {
        bobs.push(
            device(&client, dir.path(), "bob", &format!("d{number}"))
                .await
                .0,
        );
    }
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    for bob in &bobs {
        client
            .request_rejoin(&bob.session.token, &conv)
            .await
            .expect("ask");
    }
    let open = async || {
        client
            .conversation_rejoins(&alice.session.token, &conv)
            .await
            .expect("list")
            .len()
    };
    assert_eq!(open().await, count);
    alice
        .sync()
        .await
        .expect("the first sync answers what fits");
    assert_eq!(open().await, 1);
    alice.sync().await.expect("the second answers the rest");
    assert_eq!(open().await, 0);
}
