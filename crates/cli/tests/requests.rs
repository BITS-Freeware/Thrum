//! Someone new to a user asks before they share a conversation (decision
//! 0026), from the command line.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use support::{Server, expect_ok, recv_until, run_cli};
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session::{self, Session};
use thrum_cli::ws::{Received, RecvOptions, recv};

const PASSWORD: &str = "correct horse battery";

/// Register and log in one user; the session lands in `dir`.
async fn user(server: &Server, dir: &Path, username: &str) -> (Session, PathBuf) {
    let client = Client::new(server.base.clone());
    client.register(username, PASSWORD).await.expect("register");
    let session = client
        .login(username, PASSWORD, "laptop")
        .await
        .expect("login");
    let path = dir.join(format!("{username}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client, session.clone(), &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    (session, path)
}

fn thrum(base: &str, state: &Path, args: &[&str]) -> std::process::Output {
    let mut all = vec!["--server", base, "--state-file", state.to_str().unwrap()];
    all.extend(args);
    run_cli(&all)
}

/// Alice's running `recv` lets Bob in as soon as he accepts. He reads what
/// she sends from then on, and nothing from before.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_client_lets_in_whoever_accepts() {
    let server = Server::spawn().await;
    let base = server.base.clone();
    let dir = tempfile::tempdir().expect("dir");
    let (_, alice) = user(&server, dir.path(), "alice").await;
    let (_, bob) = user(&server, dir.path(), "bob").await;

    let created = thrum(&base, &alice, &["create", "--members", "bob"]);
    let note = String::from_utf8_lossy(&created.stderr).into_owned();
    assert!(note.contains("asked bob to join"), "{note}");
    let out = expect_ok(&created, "create");
    let conversation = out.trim().strip_prefix("conversation ").unwrap();
    let send = |state: &Path, text: &str| {
        let args = ["send", "--conversation", conversation, "--text", text];
        expect_ok(&thrum(&base, state, &args), "send");
    };
    let args = ["send", "--conversation", conversation, "--text"];
    let early = thrum(&base, &alice, &[&args[..], &["are you there?"]].concat());
    expect_ok(&early, "send");
    let note = String::from_utf8_lossy(&early.stderr).into_owned();
    assert!(note.contains("nobody else has joined"), "{note}");

    // Bob's client says who asks, and that is all it has.
    let looked = thrum(&base, &bob, &["recv", "--timeout", "1"]);
    let note = String::from_utf8_lossy(&looked.stderr).into_owned();
    assert!(note.contains("alice asks you to join"), "{note}");
    assert!(note.contains("(1 member)"), "{note}");
    assert_eq!(expect_ok(&looked, "recv"), "");
    let listed = expect_ok(&thrum(&base, &bob, &["requests"]), "requests");
    assert!(
        listed.contains(&format!("thrum accept --conversation {conversation}")),
        "{listed}"
    );

    let running = Command::new(env!("CARGO_BIN_EXE_thrum"))
        .args(["--server", &base, "--state-file", alice.to_str().unwrap()])
        .args(["recv", "--timeout", "4"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("recv");
    let device: String = sqlx::query_scalar(
        "SELECT d.id FROM devices d JOIN users u ON u.id = d.user_id WHERE u.username = 'alice'",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    // Connected twice before it settles: to drain the queue, and to sync.
    for _ in 0..200 {
        if server.state.hub.is_connected(&device) {
            break;
        }
        support::pause(10).await;
    }
    support::pause(1000).await;
    let accept = ["accept", "--conversation", conversation];
    expect_ok(&thrum(&base, &bob, &accept), "accept");
    recv_until(&base, bob.to_str().unwrap(), "joined", 2);
    let finished = running.wait_with_output().expect("recv ends");
    assert!(finished.status.success());

    send(&alice, "welcome");
    let got = recv_until(&base, bob.to_str().unwrap(), "alice: welcome", 3);
    assert!(!got.contains("are you there?"), "{got}");
    send(&bob, "thanks");
    recv_until(&base, alice.to_str().unwrap(), "bob: thanks", 3);
    let listed = expect_ok(&thrum(&base, &bob, &["requests"]), "requests");
    assert_eq!(listed, "no requests\n");
}

/// Nobody was connected when Bob accepted: the next member to sync lets
/// him in. A request turned down goes, and leads to nothing.
#[tokio::test]
async fn an_answer_nobody_heard_counts_at_the_next_sync() {
    let server = Server::spawn().await;
    let dir = tempfile::tempdir().expect("dir");
    let (alice, alice_path) = user(&server, dir.path(), "alice").await;
    let (bob, bob_path) = user(&server, dir.path(), "bob").await;
    let client = Client::new(server.base.clone());
    let alice = Chat::open(client.clone(), alice, &alice_path).expect("alice");
    let bob = Chat::open(client, bob, &bob_path).expect("bob");
    let wanted = alice
        .create_conversation(&["bob".into()], "wanted")
        .await
        .expect("create");
    let unwanted = alice
        .create_conversation(&["bob".into()], "unwanted")
        .await
        .expect("create");
    assert_eq!(bob.requests().await.expect("requests").len(), 2);
    bob.accept_request(&wanted).await.expect("accept");
    bob.decline_request(&unwanted).await.expect("decline");
    assert!(bob.requests().await.expect("requests").is_empty());
    let late = bob.accept_request(&unwanted).await;
    assert!(late.unwrap_err().contains("404"));

    assert_eq!(alice.group_members(&wanted).expect("group").len(), 1);
    let report = alice.sync().await.expect("sync");
    assert_eq!(report.added.len(), 1, "{:?}", report.added);
    assert_eq!(alice.group_members(&wanted).expect("group").len(), 2);
    assert_eq!(alice.group_members(&unwanted).expect("group").len(), 1);
    bob.catch_up().await.expect("catch up");
    let sent = bob.send_text(&wanted, "hello").await.expect("send");
    alice.catch_up().await.expect("catch up");
    assert!(alice.find_message(&sent).is_some());
}

/// Alice shares a conversation with Bob that Carol runs, so her client knows
/// his account and she still has to ask. Naming him approves the device he
/// had then. One he adds before he accepts waits for her.
#[tokio::test]
async fn asking_approves_the_devices_there_are_and_no_later_one() {
    let server = Server::spawn().await;
    let dir = tempfile::tempdir().expect("dir");
    let (alice, alice_path) = user(&server, dir.path(), "alice").await;
    let (bob, bob_path) = user(&server, dir.path(), "bob").await;
    let (carol, carol_path) = user(&server, dir.path(), "carol").await;
    let client = Client::new(server.base.clone());
    let alice = Chat::open(client.clone(), alice, &alice_path).expect("alice");
    let bob = Chat::open(client.clone(), bob, &bob_path).expect("bob");
    let carol = Chat::open(client.clone(), carol, &carol_path).expect("carol");
    let shared = carol
        .create_conversation(&["alice".into(), "bob".into()], "")
        .await
        .expect("create");
    alice.accept_request(&shared).await.expect("accept");
    bob.accept_request(&shared).await.expect("accept");
    carol.sync().await.expect("sync");
    alice.sync().await.expect("sync");
    assert_eq!(alice.group_members(&shared).expect("group").len(), 3);

    let asked = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    assert_eq!(bob.requests().await.expect("requests").len(), 1);
    let phone = client.login("bob", PASSWORD, "phone").await.expect("login");
    let phone_path = dir.path().join("bob-phone.json");
    session::save(&phone_path, &phone).expect("save session");
    let phone = Chat::open(client, phone, &phone_path).expect("phone");
    phone.top_up_key_packages().await.expect("key packages");
    bob.accept_request(&asked).await.expect("accept");
    let report = alice.sync().await.expect("sync");
    let laptop = format!("bob#{}", bob.session.device_id);
    let phone = format!("bob#{}", phone.session.device_id);
    let members = alice.group_members(&asked).expect("group");
    assert!(members.contains(&laptop), "{members:?}");
    assert!(!members.contains(&phone), "{members:?}");
    assert!(
        report.pending.iter().any(|line| line.contains(&phone)),
        "{:?}",
        report.pending
    );
}

/// A client that is receiving hears of a request without being told twice,
/// and of a message that came first.
#[tokio::test]
async fn receiving_stops_for_a_change_once_the_messages_are_handled() {
    let server = Server::spawn().await;
    let dir = tempfile::tempdir().expect("dir");
    let (alice, alice_path) = user(&server, dir.path(), "alice").await;
    let (bob, bob_path) = user(&server, dir.path(), "bob").await;
    let client = Client::new(server.base.clone());
    let alice = Chat::open(client.clone(), alice, &alice_path).expect("alice");
    let bob = Chat::open(client, bob, &bob_path).expect("bob");
    let device = bob.session.device_id.clone();
    let mut shown = Vec::new();
    let options = RecvOptions {
        once: false,
        timeout_secs: 20,
    };
    let receive = recv(
        &bob.session,
        &options,
        async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
            bob.interpret(conversation, message_id, sender, payload)
                .await
        },
        |line| shown.push(line),
    );
    let ask = async {
        while !server.state.hub.is_connected(&device) {
            support::pause(10).await;
        }
        alice.create_conversation(&["bob".into()], "").await
    };
    let (received, asked) = tokio::join!(receive, ask);
    asked.expect("create");
    assert_eq!(received, Ok(Received::Changed));
    assert!(shown.is_empty());
}
