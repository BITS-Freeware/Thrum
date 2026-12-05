//! MLS payloads larger than the relay's message limit travel as blobs
//! (decision 0023). With the hybrid ciphersuite a Welcome for a group at
//! the default caps is megabytes; here the server's limit is set low, so
//! every commit and Welcome of a small group takes the same path.

mod support;

use std::path::{Path, PathBuf};

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session::{self, Session};

const PASSWORD: &str = "correct horse battery";

/// Small enough that a hybrid commit or Welcome (about 5 KB) is over it,
/// large enough for a short text message.
const SMALL_LIMIT: usize = 2048;

async fn user(client: &Client, dir: &Path, username: &str) -> (Session, PathBuf) {
    client.register(username, PASSWORD).await.expect("register");
    let session = client
        .login(username, PASSWORD, "laptop")
        .await
        .expect("login");
    let path = dir.join(format!("{username}.json"));
    session::save(&path, &session).expect("save session");
    let chat = Chat::open(client.clone(), session.clone(), &path).expect("open");
    chat.top_up_key_packages().await.expect("key packages");
    (session, path)
}

async fn drain(chat: &Chat) -> Result<String, String> {
    let session = chat.session.clone();
    let mut lines = Vec::new();
    thrum_cli::ws::drain(
        &session,
        async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
            chat.interpret(conversation, message_id, sender, payload)
                .await
        },
        |line| lines.push(line),
    )
    .await?;
    Ok(lines.join("\n"))
}

fn small_limit_server() -> thrum_server::config::Config {
    thrum_server::config::Config {
        message_max_bytes: SMALL_LIMIT,
        ..thrum_server::config::Config::default()
    }
}

fn blob_files(server: &Server) -> Vec<PathBuf> {
    std::fs::read_dir(&server.blob_dir)
        .map(|entries| {
            entries
                .map(|entry| entry.expect("entry").path())
                .filter(|path| !path.file_name().unwrap().to_string_lossy().starts_with('.'))
                .collect()
        })
        .unwrap_or_default()
}

/// Creating a group, adding a member to it and talking in it all work
/// when no commit or Welcome fits in a message.
#[tokio::test]
async fn commits_and_welcomes_past_the_message_limit_go_as_blobs() {
    let server = Server::spawn_with(small_limit_server()).await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice_session, alice_path) = user(&client, dir.path(), "alice").await;
    let (bob_session, bob_path) = user(&client, dir.path(), "bob").await;
    let (carol_session, carol_path) = user(&client, dir.path(), "carol").await;
    let alice = Chat::open(client.clone(), alice_session, &alice_path).expect("alice");
    let bob = Chat::open(client.clone(), bob_session, &bob_path).expect("bob");
    let carol = Chat::open(client.clone(), carol_session, &carol_path).expect("carol");

    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    assert!(
        !blob_files(&server).is_empty(),
        "the Welcome went to the blob store"
    );
    let lines = drain(&bob).await.expect("bob drains");
    assert!(
        lines.contains(&format!("joined {conv}")),
        "bob saw: {lines}"
    );

    alice.send_text(&conv, "hello bob").await.expect("send");
    let lines = drain(&bob).await.expect("bob drains");
    assert!(lines.contains("alice: hello bob"), "bob saw: {lines}");

    // A second change: a commit every member applies from a blob, and a
    // Welcome for the newcomer.
    let before = blob_files(&server).len();
    alice
        .add_members(&conv, &["carol".into()])
        .await
        .expect("add carol");
    assert!(blob_files(&server).len() > before);
    let lines = drain(&carol).await.expect("carol drains");
    assert!(
        lines.contains(&format!("joined {conv}")),
        "carol saw: {lines}"
    );
    drain(&bob).await.expect("bob drains");
    bob.send_text(&conv, "hi both").await.expect("send");
    for (who, chat) in [("alice", &alice), ("carol", &carol)] {
        let lines = drain(chat).await.expect("drain");
        assert!(lines.contains("bob: hi both"), "{who} saw: {lines}");
    }
    let mut members = alice.group_members(&conv).unwrap();
    members.sort();
    for chat in [&bob, &carol] {
        let mut theirs = chat.group_members(&conv).unwrap();
        theirs.sort();
        assert_eq!(theirs, members);
    }
    assert_eq!(members.len(), 3);
}

/// A blob whose bytes do not match the digest in the envelope (damaged in
/// storage, or a sender who named the wrong digest) is not handed to MLS,
/// and it does not hold up the messages queued behind it.
#[tokio::test]
async fn a_blob_that_does_not_match_its_digest_is_dropped_without_blocking() {
    let server = Server::spawn_with(small_limit_server()).await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice_session, alice_path) = user(&client, dir.path(), "alice").await;
    let (bob_session, bob_path) = user(&client, dir.path(), "bob").await;
    let alice = Chat::open(client.clone(), alice_session, &alice_path).expect("alice");
    let bob = Chat::open(client.clone(), bob_session, &bob_path).expect("bob");

    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    for path in blob_files(&server) {
        let mut bytes = std::fs::read(&path).expect("read blob");
        bytes[0] ^= 0x01;
        std::fs::write(&path, bytes).expect("damage blob");
    }
    let lines = drain(&bob)
        .await
        .expect("a bad blob does not stop the queue");
    assert!(!lines.contains("joined"), "bob saw: {lines}");
    assert!(bob.group_members(&conv).is_err(), "bob has no group");
}
