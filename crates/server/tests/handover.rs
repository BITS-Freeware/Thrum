//! An admin hands a conversation to another member (decision 0030).

mod common;

use std::time::Duration;

use common::{TestApp, accept_requests, login, register};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use thrum_core::protocol::{ClientFrame, EPOCHS_PER_RESTART, ServerFrame};
use tokio_tungstenite::tungstenite::Message as WsMessage;

const PW: &str = "long enough password";

/// Register and log in; returns the session token.
async fn user(app: &TestApp, name: &str) -> String {
    register(app, name, PW).await;
    device(app, name, "laptop").await
}

async fn device(app: &TestApp, name: &str, label: &str) -> String {
    login(app, name, PW, label).await["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn request(
    app: &TestApp,
    method: &str,
    path: &str,
    token: &str,
    body: Value,
) -> reqwest::RequestBuilder {
    app.client
        .request(method.parse().unwrap(), app.url(path))
        .bearer_auth(token)
        .json(&body)
}

/// The status, and the body or its error code.
async fn call(app: &TestApp, method: &str, path: &str, token: &str, body: Value) -> (u16, Value) {
    let response = request(app, method, path, token, body)
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    match body.get("error") {
        Some(code) => (status, code.clone()),
        None => (status, body),
    }
}

async fn hand_over(app: &TestApp, token: &str, conv: &str, to: &str) -> (u16, Value) {
    let path = format!("/v1/conversations/{conv}/admin");
    call(app, "PUT", &path, token, json!({ "username": to })).await
}

async fn add(app: &TestApp, token: &str, conv: &str, member: &str) -> (u16, Value) {
    let path = format!("/v1/conversations/{conv}/members");
    call(app, "POST", &path, token, json!({ "members": [member] })).await
}

async fn invite(app: &TestApp, token: &str, conv: &str) -> (u16, Value) {
    let path = format!("/v1/conversations/{conv}/invites");
    call(app, "POST", &path, token, json!({})).await
}

async fn redeem(app: &TestApp, token: &str, invite: &Value) -> u16 {
    let body = json!({ "token": invite["token"] });
    call(app, "POST", "/v1/invites/redeem", token, body).await.0
}

/// One conversation as the holder of `token` sees it.
async fn seen(app: &TestApp, token: &str, conv: &str) -> Value {
    let (_, list) = call(app, "GET", "/v1/conversations", token, json!({})).await;
    let mut entries = list.as_array().unwrap().iter();
    entries
        .find(|entry| entry["id"] == conv)
        .cloned()
        .unwrap_or(Value::Null)
}

async fn requests(app: &TestApp, token: &str) -> Value {
    call(app, "GET", "/v1/requests", token, json!({})).await.1
}

/// A conversation that Alice runs, with these members.
async fn conversation(app: &TestApp, alice: &str, members: &[&str]) -> String {
    let body = json!({ "members": members, "name": "crew" });
    let (status, made) = call(app, "POST", "/v1/conversations", alice, body).await;
    assert_eq!(status, 201);
    accept_requests(app).await;
    made["id"].as_str().unwrap().to_string()
}

/// What only the admin may do, as requests that would succeed for one who
/// runs `conv` with Carol in it and holds `invite`. The hand-over is last,
/// since it ends the rest.
fn admin_only(conv: &str, invite: &Value) -> Vec<(&'static str, String, Value)> {
    let conv = format!("/v1/conversations/{conv}");
    vec![
        ("PATCH", format!("{conv}/name"), json!({ "name": "mine" })),
        (
            "POST",
            format!("{conv}/members"),
            json!({ "members": ["dave"] }),
        ),
        ("DELETE", format!("{conv}/members/carol"), json!({})),
        ("POST", format!("{conv}/invites"), json!({})),
        (
            "POST",
            format!("{conv}/invites/revoke"),
            json!({ "token": invite["token"] }),
        ),
        (
            "POST",
            format!("{conv}/messages?commit_epoch={EPOCHS_PER_RESTART}"),
            json!("a restart"),
        ),
        (
            "PUT",
            format!("{conv}/admin"),
            json!({ "username": "alice" }),
        ),
    ]
}

#[tokio::test]
async fn the_new_admin_runs_the_conversation_and_the_former_one_is_a_member() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    user(&app, "dave").await;
    let conv = conversation(&app, &alice, &["bob", "carol"]).await;
    let (_, link) = invite(&app, &alice, &conv).await;

    let (status, info) = hand_over(&app, &alice, &conv, "Bob").await;
    assert_eq!(status, 200, "{info}");
    assert_eq!(info["admin"], "bob");
    assert_eq!(info["members"], json!(["alice", "bob", "carol"]));
    for token in [&alice, &bob, &carol] {
        assert_eq!(seen(&app, token, &conv).await["admin"], "bob");
    }

    for (method, path, body) in admin_only(&conv, &link) {
        let answer = call(&app, method, &path, &alice, body).await;
        assert_eq!(answer, (403, json!("not_admin")), "{method} {path}");
    }
    let before = seen(&app, &bob, &conv).await;
    assert_eq!(before["name"], "crew");
    assert_eq!(before["members"], json!(["alice", "bob", "carol"]));
    for (method, path, body) in admin_only(&conv, &link) {
        let (status, answer) = call(&app, method, &path, &bob, body).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path}: {status} {answer}"
        );
    }

    // Alice has it back. She hands it over again, and Bob removes her.
    assert_eq!(seen(&app, &bob, &conv).await["admin"], "alice");
    assert_eq!(hand_over(&app, &alice, &conv, "bob").await.0, 200);
    let path = format!("/v1/conversations/{conv}/members/alice");
    assert_eq!(call(&app, "DELETE", &path, &bob, json!({})).await.0, 204);
    assert_eq!(seen(&app, &alice, &conv).await, Value::Null);
    assert_eq!(hand_over(&app, &alice, &conv, "bob").await.0, 404);
}

/// What the former admin left open would let them go on deciding who comes
/// in, or bring in someone who agreed to a conversation that they run.
#[tokio::test]
async fn invites_and_unanswered_requests_end_with_the_role() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let dave = user(&app, "dave").await;
    let erin = user(&app, "erin").await;
    let conv = conversation(&app, &alice, &["bob"]).await;
    let (_, link) = invite(&app, &alice, &conv).await;
    assert_eq!(add(&app, &alice, &conv, "dave").await.0, 200);
    assert_eq!(requests(&app, &dave).await.as_array().unwrap().len(), 1);

    assert_eq!(hand_over(&app, &alice, &conv, "bob").await.0, 200);
    assert_eq!(redeem(&app, &erin, &link).await, 404);
    assert_eq!(requests(&app, &dave).await, json!([]));
    let accept = format!("/v1/requests/{conv}/accept");
    assert_eq!(
        call(&app, "POST", &accept, &dave, json!({})).await.0,
        404,
        "the request is withdrawn"
    );
    assert_eq!(seen(&app, &bob, &conv).await["pending"], json!([]));

    // Neither is held against them: Bob can ask Dave and invite Erin.
    assert_eq!(add(&app, &bob, &conv, "dave").await.0, 200);
    let asked = requests(&app, &dave).await;
    assert_eq!(asked[0]["from"], "bob", "{asked}");
    assert_eq!(call(&app, "POST", &accept, &dave, json!({})).await.0, 200);
    let (_, link) = invite(&app, &bob, &conv).await;
    assert_eq!(redeem(&app, &erin, &link).await, 200);
}

#[tokio::test]
async fn only_the_admin_hands_over_and_only_to_a_member() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let dave = user(&app, "dave").await;
    let erin = user(&app, "erin").await;
    let conv = conversation(&app, &alice, &["bob"]).await;
    let (_, link) = invite(&app, &alice, &conv).await;
    assert_eq!(add(&app, &alice, &conv, "dave").await.0, 200);

    // Someone asked, someone else with an account, and nobody at all.
    for name in ["dave", "erin", "nobody"] {
        let answer = hand_over(&app, &alice, &conv, name).await;
        assert_eq!(answer, (400, json!("not_a_member")), "{name}");
    }
    let answer = hand_over(&app, &alice, &conv, "no such name").await;
    assert_eq!(answer, (400, json!("invalid_username")));
    let answer = hand_over(&app, &bob, &conv, "bob").await;
    assert_eq!(answer, (403, json!("not_admin")));
    // Whoever is not in it learns neither that it exists nor who runs it.
    for name in ["alice", "erin"] {
        for conv in [conv.as_str(), "no-such-conversation"] {
            let answer = hand_over(&app, &erin, conv, name).await;
            assert_eq!(answer, (404, json!("not_found")), "{name} {conv}");
        }
    }

    // Keeping it changes nothing.
    assert_eq!(hand_over(&app, &alice, &conv, "alice").await.0, 200);
    let view = seen(&app, &alice, &conv).await;
    assert_eq!(view["admin"], "alice");
    assert_eq!(view["pending"], json!(["dave"]));
    assert_eq!(requests(&app, &dave).await.as_array().unwrap().len(), 1);
    assert_eq!(redeem(&app, &erin, &link).await, 200);
}

/// An admin whose answer was lost asks again, alone or many times at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeat_succeeds_and_changes_nothing_more() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, &alice, &["bob"]).await;
    let path = format!("/v1/conversations/{conv}/admin");
    let mut copies = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let copy = request(&app, "PUT", &path, &alice, json!({ "username": "bob" }));
        copies.spawn(async move { copy.send().await.expect("request").status().as_u16() });
    }
    assert_eq!(copies.join_all().await, [200; 8]);

    let (_, link) = invite(&app, &bob, &conv).await;
    let (status, info) = hand_over(&app, &alice, &conv, "bob").await;
    assert_eq!((status, &info["admin"]), (200, &json!("bob")));
    let carol = user(&app, "carol").await;
    assert_eq!(
        redeem(&app, &carol, &link).await,
        200,
        "Bob's invite stands"
    );
}

/// The former admin's requests that were already past the first check when
/// the role moved change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_of_the_former_admin_that_is_under_way_is_refused() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    user(&app, "carol").await;
    user(&app, "dave").await;
    let conv = conversation(&app, &alice, &["bob", "carol"]).await;
    let (_, link) = invite(&app, &alice, &conv).await;
    let before = seen(&app, &bob, &conv).await;

    for (method, path, body) in admin_only(&conv, &link) {
        // Alice is the admin when the request comes in. It then waits for
        // the conversation, which this holds while it hands it to Bob.
        let mut handover = app.state.db.begin().await.unwrap();
        sqlx::query(
            "UPDATE conversations
             SET owner_user_id = (SELECT id FROM users WHERE username = 'bob') WHERE id = $1",
        )
        .bind(&conv)
        .execute(&mut *handover)
        .await
        .unwrap();
        // Alice would hand it to Carol here, not keep it.
        let body = if method == "PUT" {
            json!({ "username": "carol" })
        } else {
            body
        };
        let late = request(&app, method, &path, &alice, body);
        let late = tokio::spawn(async move { late.send().await.expect("request") });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!late.is_finished(), "{method} {path} did not wait");
        handover.commit().await.unwrap();
        let answer = late.await.unwrap();
        assert_eq!(answer.status(), 403, "{method} {path}");
        let mut after = seen(&app, &bob, &conv).await;
        assert_eq!(after["admin"], "bob", "{method} {path}");
        after["admin"] = json!("alice");
        assert_eq!(after, before, "{method} {path}");
        assert_eq!(hand_over(&app, &bob, &conv, "alice").await.0, 200);
    }
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect, and read until the server has sent the queue.
async fn connect(app: &TestApp, token: &str) -> Ws {
    let url = format!("{}/v1/ws", app.base.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let token = token.to_string();
    let auth = serde_json::to_string(&ClientFrame::Auth { token }).unwrap();
    ws.send(WsMessage::text(auth)).await.unwrap();
    while next(&mut ws).await.expect("the queue ends") != ServerFrame::CaughtUp {}
    ws
}

/// The next frame, or `None` when nothing comes for a while.
async fn next(ws: &mut Ws) -> Option<ServerFrame> {
    let wait = Duration::from_millis(500);
    while let Ok(Some(Ok(message))) = tokio::time::timeout(wait, ws.next()).await {
        if let WsMessage::Text(text) = message {
            return Some(serde_json::from_str(&text).expect("frame"));
        }
    }
    None
}

#[tokio::test]
async fn everyone_it_concerns_hears_of_it() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let phone = device(&app, "alice", "phone").await;
    let bob = user(&app, "bob").await;
    let dave = user(&app, "dave").await;
    let conv = conversation(&app, &alice, &["bob"]).await;
    assert_eq!(add(&app, &alice, &conv, "dave").await.0, 200);

    let mut devices = Vec::new();
    for token in [&phone, &bob, &dave] {
        devices.push(connect(&app, token).await);
    }
    assert_eq!(hand_over(&app, &alice, &conv, "bob").await.0, 200);
    for ws in &mut devices {
        assert_eq!(next(ws).await, Some(ServerFrame::Changed));
    }
    assert_eq!(hand_over(&app, &alice, &conv, "bob").await.0, 200);
    for ws in &mut devices {
        assert_eq!(next(ws).await, None, "a repeat is no news");
    }
}
