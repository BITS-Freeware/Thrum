//! The network can take a connection away at any frame: it cuts it, or it
//! goes silent and the frames after that are lost. Whatever was lost, each
//! message reaches the device, and it is shown once.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use futures_util::{SinkExt, StreamExt};
use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session;
use tokio::net::TcpListener;

const PASSWORD: &str = "correct horse battery";

/// Which way a frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    ToDevice,
    ToServer,
}

/// What becomes of the first connection: `frames` frames going `way` get
/// through. After that the connection is closed, or stays open and nothing
/// more gets through that way.
#[derive(Debug, Clone, Copy)]
struct Fault {
    way: Way,
    frames: usize,
    closes: bool,
}

/// A WebSocket proxy to `server` with `fault` on its first connection and
/// none on later ones.
struct Proxy {
    base: String,
    connections: Arc<AtomicUsize>,
    /// Whether the fault lost a frame.
    lost: Arc<AtomicBool>,
    /// Whether a device was told that everything queued had been sent.
    caught_up: Arc<AtomicBool>,
}

async fn proxy(server: &str, fault: Fault) -> Proxy {
    let upstream = format!("{}/v1/ws", server.replacen("http", "ws", 1));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("address"));
    let connections = Arc::new(AtomicUsize::new(0));
    let lost = Arc::new(AtomicBool::new(false));
    let caught_up = Arc::new(AtomicBool::new(false));
    let (count, losing, telling) = (connections.clone(), lost.clone(), caught_up.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
            let (upstream, losing, telling) = (upstream.clone(), losing.clone(), telling.clone());
            tokio::spawn(async move {
                let device = tokio_tungstenite::accept_async(stream)
                    .await
                    .expect("handshake with the device");
                let (server, _) = tokio_tungstenite::connect_async(upstream)
                    .await
                    .expect("connect to the server");
                let (mut to_device, mut from_device) = device.split();
                let (mut to_server, mut from_server) = server.split();
                let mut left = fault.frames;
                // Whether the next frame going `way` is lost.
                let mut loses = |way: Way| {
                    if !first || way != fault.way {
                        return false;
                    }
                    if left > 0 {
                        left -= 1;
                        return false;
                    }
                    losing.store(true, Ordering::SeqCst);
                    true
                };
                loop {
                    let (way, frame) = tokio::select! {
                        frame = from_server.next() => (Way::ToDevice, frame),
                        frame = from_device.next() => (Way::ToServer, frame),
                    };
                    let Some(Ok(frame)) = frame else { return };
                    if loses(way) {
                        if fault.closes {
                            return; // both sockets close without a goodbye
                        }
                        continue;
                    }
                    if frame
                        .to_text()
                        .is_ok_and(|text| text.contains("\"caught_up\""))
                    {
                        telling.store(true, Ordering::SeqCst);
                    }
                    let sent = match way {
                        Way::ToDevice => to_device.send(frame).await,
                        Way::ToServer => to_server.send(frame).await,
                    };
                    if sent.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Proxy {
        base,
        connections,
        lost,
        caught_up,
    }
}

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

/// Everything queued for `chat`, through the server at `base`. The lines
/// shown so far come back with an error too.
async fn drain(chat: &Chat, base: &str) -> (Vec<String>, Result<(), String>) {
    let mut session = chat.session.clone();
    session.server = base.to_string();
    let mut lines = Vec::new();
    let result = thrum_cli::ws::drain(
        &session,
        async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
            chat.interpret(conversation, message_id, sender, payload)
                .await
        },
        |line| lines.push(line),
    )
    .await;
    (lines, result)
}

const TEXTS: [&str; 3] = ["the first one", "the second one", "the third one"];

/// Frames to the device: `auth_ok`, a welcome, three messages, `caught_up`,
/// and four `ack_ok`, which can come before the later messages.
const TO_DEVICE: usize = 10;
/// Frames to the server: `auth` and four `ack`.
const TO_SERVER: usize = 5;

/// One device for each frame that can be the first one lost, both ways,
/// with the connection closed there or gone silent. Each has a welcome and
/// three messages queued.
#[tokio::test]
async fn whichever_frame_a_connection_is_lost_at_each_message_is_shown_once() {
    let server = Server::spawn_with(thrum_server::config::Config {
        register_per_minute: 1000,
        login_per_minute: 1000,
        messages_per_device_per_minute: 1000,
        ..Default::default()
    })
    .await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let mut faults = Vec::new();
    for (way, count) in [(Way::ToDevice, TO_DEVICE), (Way::ToServer, TO_SERVER)] {
        for frames in 0..count {
            for closes in [true, false] {
                faults.push(Fault {
                    way,
                    frames,
                    closes,
                });
            }
        }
    }
    let alice = user(&client, dir.path(), "alice").await;
    let mut bobs = Vec::new();
    for (index, fault) in faults.into_iter().enumerate() {
        bobs.push((
            user(&client, dir.path(), &format!("bob{index}")).await,
            fault,
        ));
    }
    server.introduce().await;
    for (bob, _) in &bobs {
        let conversation = alice
            .create_conversation(std::slice::from_ref(&bob.session.username), "")
            .await
            .expect("create");
        for text in TEXTS {
            alice.send_text(&conversation, text).await.expect("send");
        }
    }

    let runs = bobs.iter().map(|(bob, fault)| {
        let server = &server.base;
        async move {
            let proxy = proxy(server, *fault).await;
            let (mut lines, first) = drain(bob, &proxy.base).await;
            assert!(proxy.lost.load(Ordering::SeqCst), "{fault:?} lost nothing");
            // The device never takes itself for up to date when it is not:
            // only the server's marker says so. A connection that closes
            // after it may still fail, while an acknowledgement is sent.
            let all_here = proxy.caught_up.load(Ordering::SeqCst);
            if !all_here || !fault.closes {
                assert_eq!(first.is_ok(), all_here, "{fault:?}: {first:?}");
            }
            // A second connection brings what the first did not.
            let (more, second) = drain(bob, &proxy.base).await;
            second.unwrap_or_else(|error| panic!("{fault:?}: {error}"));
            lines.extend(more);
            assert_eq!(proxy.connections.load(Ordering::SeqCst), 2);
            for text in TEXTS {
                let shown = lines.iter().filter(|line| line.contains(text)).count();
                assert_eq!(shown, 1, "{fault:?}: {text:?} in {lines:?}");
            }
            // And nothing is left for a third.
            let (left, third) = drain(bob, &proxy.base).await;
            third.expect("nothing queued");
            assert_eq!(left, Vec::<String>::new(), "{fault:?}");
        }
    });
    futures_util::future::join_all(runs).await;
}

/// Catching up before a send or a change to the group does not take a cut
/// connection for an empty queue: it connects again.
#[tokio::test]
async fn catching_up_goes_on_after_a_cut() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    let alice = user(&client, dir.path(), "alice").await;
    let mut bob = user(&client, dir.path(), "bob").await;
    server.introduce().await;
    let conversation = alice
        .create_conversation(&["bob".into()], "")
        .await
        .expect("create");
    alice
        .send_text(&conversation, TEXTS[0])
        .await
        .expect("send");

    let proxy = proxy(
        &server.base,
        Fault {
            way: Way::ToDevice,
            frames: 1,
            closes: true,
        },
    )
    .await;
    bob.session.server = proxy.base.clone();
    bob.catch_up().await.expect("catch up");
    assert_eq!(proxy.connections.load(Ordering::SeqCst), 2);
    let (left, result) = drain(&bob, &server.base).await;
    result.expect("drain");
    assert_eq!(left, Vec::<String>::new(), "everything was applied");
}
