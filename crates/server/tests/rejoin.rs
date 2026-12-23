//! Rejoin requests (decision 0020): a member's device asks to be welcomed
//! again, members see the request, and the commit that welcomes it back
//! clears it.

mod common;

use common::{TestApp, accept_requests, login, register};
use serde_json::{Value, json};

const PW: &str = "long enough password";

async fn user(app: &TestApp, username: &str) -> Value {
    register(app, username, PW).await;
    login(app, username, PW, "laptop").await
}

fn token(session: &Value) -> &str {
    session["token"].as_str().unwrap()
}

fn device(session: &Value) -> String {
    session["device_id"].as_str().unwrap().to_string()
}

async fn conversation(app: &TestApp, owner: &Value, members: &[&str]) -> String {
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(token(owner))
        .json(&json!({ "members": members }))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), 201);
    accept_requests(app).await;
    response.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn ask(app: &TestApp, session: &Value, conversation: &str) -> u16 {
    app.post_bytes(
        &format!("/v1/conversations/{conversation}/rejoin"),
        Some(token(session)),
        b"",
    )
    .await
    .status()
    .as_u16()
}

/// The rejoin list members see for a conversation.
async fn rejoins(app: &TestApp, session: &Value, conversation: &str) -> Vec<String> {
    let list: Value = app
        .get("/v1/conversations", Some(token(session)))
        .await
        .json()
        .await
        .unwrap();
    list.as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == conversation)
        .map(|entry| {
            entry["rejoin"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn a_member_device_asks_and_the_commit_that_welcomes_it_clears_the_request() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, &alice, &["bob"]).await;

    assert_eq!(ask(&app, &bob, &conv).await, 204);
    assert_eq!(ask(&app, &bob, &conv).await, 204, "asking twice is fine");
    assert_eq!(rejoins(&app, &alice, &conv).await, vec![device(&bob)]);

    // A plain message, or a commit that does not name bob, leaves it open.
    let path = format!("/v1/conversations/{conv}/messages");
    let response = app.post_bytes(&path, Some(token(&alice)), b"hello").await;
    assert_eq!(response.status(), 201);
    let response = app
        .post_bytes(
            &format!("{path}?commit_epoch=0"),
            Some(token(&alice)),
            b"one",
        )
        .await;
    assert_eq!(response.status(), 201);
    assert_eq!(rejoins(&app, &alice, &conv).await, vec![device(&bob)]);

    // A commit that a later one beat clears nothing.
    let stale = format!("{path}?commit_epoch=0&rejoined={}", device(&bob));
    let response = app.post_bytes(&stale, Some(token(&alice)), b"late").await;
    assert_eq!(response.status(), 409);
    assert_eq!(rejoins(&app, &alice, &conv).await, vec![device(&bob)]);

    let taken = format!("{path}?commit_epoch=1&rejoined={}", device(&bob));
    let response = app.post_bytes(&taken, Some(token(&alice)), b"two").await;
    assert_eq!(response.status(), 201);
    assert!(rejoins(&app, &alice, &conv).await.is_empty());
}

#[tokio::test]
async fn only_members_ask_and_a_removed_member_request_goes() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let mallory = user(&app, "mallory").await;
    let conv = conversation(&app, &alice, &["bob"]).await;

    assert_eq!(ask(&app, &mallory, &conv).await, 404);
    assert_eq!(ask(&app, &bob, &conv).await, 204);
    let export: Value = app
        .get("/v1/account/export", Some(token(&bob)))
        .await
        .json()
        .await
        .unwrap();
    let requests = &export["conversations"][0]["rejoin_requests"];
    assert_eq!(requests[0]["device_id"], device(&bob), "{export}");

    let response = app
        .delete(
            &format!("/v1/conversations/{conv}/members/bob"),
            Some(token(&alice)),
        )
        .await;
    assert_eq!(response.status(), 204);
    assert!(rejoins(&app, &alice, &conv).await.is_empty());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rejoin_requests")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "the removal took the request with it");
}
