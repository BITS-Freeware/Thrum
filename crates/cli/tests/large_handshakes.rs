//! MLS payloads larger than the relay's message limit travel as blobs
//! (decision 0023). With the hybrid ciphersuite a Welcome for a group at
//! the default caps is megabytes; here the server's limit is set low, so
//! every commit and Welcome of a small group takes the same path.

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::response::IntoResponse as _;
use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session::{self, Session};
use thrum_core::envelope::{BlobRef, Body, Envelope, encode_envelope};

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

    server.introduce().await;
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

    server.introduce().await;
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

/// Counts the blob requests of one method, and answers the first of them
/// itself when `first` is given.
fn blob_requests(
    method: axum::http::Method,
    first: Option<(u16, &'static str)>,
) -> (Arc<AtomicUsize>, impl FnOnce(axum::Router) -> axum::Router) {
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    let layer = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let ours = *request.method() == method && request.uri().path().starts_with("/v1/blobs");
        let before = if ours {
            counted.fetch_add(1, Ordering::SeqCst)
        } else {
            1
        };
        async move {
            match first {
                Some((status, code)) if before == 0 => (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    axum::Json(serde_json::json!({ "error": code })),
                )
                    .into_response(),
                _ => next.run(request).await,
            }
        }
    };
    (count, |router: axum::Router| {
        router.layer(axum::middleware::from_fn(layer))
    })
}

/// A member names one blob in many messages. The others download it once,
/// whether or not its bytes are what the messages say.
#[tokio::test]
async fn a_blob_named_by_many_messages_is_downloaded_once() {
    let (downloads, layer) = blob_requests(axum::http::Method::GET, None);
    let server = Server::spawn_layered(Default::default(), layer).await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice_session, alice_path) = user(&client, dir.path(), "alice").await;
    let (bob_session, bob_path) = user(&client, dir.path(), "bob").await;
    let alice = Chat::open(client.clone(), alice_session.clone(), &alice_path).expect("alice");
    let bob = Chat::open(client.clone(), bob_session, &bob_path).expect("bob");
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    drain(&bob).await.expect("bob joins");

    let mut named = Vec::new();
    for bytes in [b"not MLS".to_vec(), b"other bytes".to_vec()] {
        let blob = BlobRef::for_bytes(&bytes);
        client
            .upload_blob(&alice_session.token, &blob.id, &bytes)
            .await
            .expect("upload");
        named.push(blob);
    }
    named[1].sha256 = "0".repeat(64);
    for _ in 0..5 {
        for blob in &named {
            let payload = encode_envelope(&Envelope::Mls(Body::Blob { blob: blob.clone() }));
            client
                .send_message(&alice_session.token, &conv, &payload)
                .await
                .expect("send");
        }
    }
    let sent = alice.send_text(&conv, "still here").await.expect("send");
    drain(&bob).await.expect("bob drains");
    assert!(bob.find_message(&sent).is_some());
    // The one that does not match is tried three times, once.
    assert_eq!(downloads.load(Ordering::SeqCst), 1 + 3);
}

/// An upload whose answer was lost may still be going on when the client
/// tries again and hears that the id is taken. The commit is not sent
/// before the bytes are there, or the others would find nothing and drop it.
#[tokio::test]
async fn a_blob_still_being_stored_is_waited_for() {
    let (uploads, layer) = blob_requests(axum::http::Method::POST, Some((409, "blob_exists")));
    let server = Server::spawn_layered(small_limit_server(), layer).await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let (alice_session, alice_path) = user(&client, dir.path(), "alice").await;
    let (bob_session, bob_path) = user(&client, dir.path(), "bob").await;
    let alice = Chat::open(client.clone(), alice_session, &alice_path).expect("alice");
    let bob = Chat::open(client.clone(), bob_session, &bob_path).expect("bob");
    server.introduce().await;
    let conv = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    assert!(uploads.load(Ordering::SeqCst) > 2, "tried again");
    let lines = drain(&bob).await.expect("bob drains");
    assert!(
        lines.contains(&format!("joined {conv}")),
        "bob saw: {lines}"
    );
}
