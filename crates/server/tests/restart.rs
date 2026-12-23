//! The server dies between two steps and comes back on the same files. What
//! it had taken is still there, and what a device had acknowledged is gone.

#![cfg(unix)]

mod common;

use common::{http_client, start_binary, stop_binary, test_database};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use thrum_core::protocol::{ClientFrame, ServerFrame, encode_payload};
use tokio_tungstenite::tungstenite::Message as WsMessage;

const PW: &str = "long enough password";

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn post(base: &str, path: &str, token: Option<&str>, body: Value) -> Value {
    let mut request = http_client().post(format!("{base}{path}")).json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("request");
    assert!(
        response.status().is_success(),
        "{path}: {}",
        response.status()
    );
    response.json().await.expect("body")
}

/// Register and log in; returns the session token.
async fn user(base: &str, name: &str) -> String {
    let account = json!({ "username": name, "password": PW, "device_label": "laptop" });
    post(base, "/v1/accounts", None, account.clone()).await;
    post(base, "/v1/sessions", None, account).await["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn send(ws: &mut Ws, frame: &ClientFrame) {
    let text = serde_json::to_string(frame).unwrap();
    ws.send(WsMessage::text(text)).await.expect("send frame");
}

/// Connect and read the whole queue: the payloads with their message ids.
async fn queue(base: &str, token: &str) -> (Ws, Vec<(String, String)>) {
    let url = format!("{}/v1/ws", base.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("connect");
    let token = token.to_string();
    send(&mut ws, &ClientFrame::Auth { token }).await;
    let mut messages = Vec::new();
    loop {
        let message = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("a frame in time")
            .expect("open")
            .expect("frame");
        let WsMessage::Text(text) = message else {
            continue;
        };
        match serde_json::from_str(&text).expect("server frame") {
            ServerFrame::Message {
                message_id,
                payload_base64,
                ..
            } => messages.push((message_id, payload_base64)),
            ServerFrame::CaughtUp => return (ws, messages),
            _ => {}
        }
    }
}

/// Acknowledge messages and wait until the server has handled it. There is
/// no answer to an acknowledgement, and one still unread when the device
/// connects again is lost, so this looks at the queue and sends it again.
async fn acknowledge(base: &str, token: &str, messages: &[(String, String)]) {
    for _ in 0..50 {
        let (mut ws, queued) = queue(base, token).await;
        if !queued.iter().any(|message| messages.contains(message)) {
            return;
        }
        for (message_id, _) in messages {
            let message_id = message_id.clone();
            send(&mut ws, &ClientFrame::Ack { message_id }).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the acknowledged messages are still queued");
}

#[tokio::test]
async fn a_crash_loses_no_message_and_repeats_only_what_was_not_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let database = test_database(dir.path()).await;
    let env = [("THRUM_DB", database.url.as_str())];
    let (child, base) = start_binary(dir.path(), &env).await;
    let alice = user(&base, "alice").await;
    let bob = user(&base, "bob").await;
    let members = json!({ "members": ["bob"] });
    let conversation = post(&base, "/v1/conversations", Some(&alice), members).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let accept = format!("/v1/requests/{conversation}/accept");
    post(&base, &accept, Some(&bob), json!({})).await;
    let send_text = async |base: &str, text: &str| {
        let response = http_client()
            .post(format!("{base}/v1/conversations/{conversation}/messages"))
            .bearer_auth(&alice)
            .body(text.to_string())
            .send()
            .await
            .expect("request");
        assert_eq!(response.status(), 201);
    };
    send_text(&base, "one").await;
    send_text(&base, "two").await;
    let payloads = |messages: &[(String, String)]| -> Vec<String> {
        messages
            .iter()
            .map(|(_, payload)| payload.clone())
            .collect()
    };
    let expect = |texts: &[&str]| -> Vec<String> {
        texts
            .iter()
            .map(|text| encode_payload(text.as_bytes()))
            .collect()
    };

    // Bob reads both and acknowledges one. The server dies, with the other
    // sent and not acknowledged.
    let (ws, first) = queue(&base, &bob).await;
    assert_eq!(payloads(&first), expect(&["one", "two"]));
    drop(ws);
    acknowledge(&base, &bob, &first[..1]).await;
    stop_binary(child);

    // It comes back: sessions still work, the second message is offered
    // again under the same id, and the first is not.
    let (child, base) = start_binary(dir.path(), &env).await;
    let (_ws, again) = queue(&base, &bob).await;
    assert_eq!(again, first[1..]);
    // One taken right before a crash is there after it.
    send_text(&base, "three").await;
    stop_binary(child);
    let (child, base) = start_binary(dir.path(), &env).await;
    let (ws, last) = queue(&base, &bob).await;
    assert_eq!(payloads(&last), expect(&["two", "three"]));
    drop(ws);
    acknowledge(&base, &bob, &last).await;
    stop_binary(child);
    let (child, base) = start_binary(dir.path(), &env).await;
    assert!(queue(&base, &bob).await.1.is_empty());
    stop_binary(child);
}
