//! The server keeps a message only while some device still needs it (P27).

mod common;

use common::{TestApp, accept_requests, login, register};
use serde_json::{Value, json};
use thrum_server::messages::{cleanup_expired, forget_sends, mark_delivered, undelivered_page};

const PW: &str = "a long enough password";

async fn user(app: &TestApp, name: &str) -> Value {
    register(app, name, PW).await;
    login(app, name, PW, "laptop").await
}

fn tok(session: &Value) -> &str {
    session["token"].as_str().expect("token")
}

fn device(session: &Value) -> &str {
    session["device_id"].as_str().expect("device id")
}

async fn conversation(app: &TestApp, session: &Value, members: &[&str]) -> String {
    let created: Value = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(tok(session))
        .json(&json!({ "members": members }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    accept_requests(app).await;
    created["id"].as_str().expect("conversation id").to_string()
}

async fn send(app: &TestApp, session: &Value, conversation: &str) -> String {
    let sent = app
        .post_bytes(
            &format!("/v1/conversations/{conversation}/messages"),
            Some(tok(session)),
            b"ciphertext",
        )
        .await;
    assert_eq!(sent.status(), 201);
    let body: Value = sent.json().await.unwrap();
    body["id"].as_str().unwrap().to_string()
}

async fn stored(app: &TestApp) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT COUNT(*) FROM messages), (SELECT COUNT(*) FROM deliveries)")
        .fetch_one(&app.state.db)
        .await
        .unwrap()
}

/// The last acknowledgement deletes the message; no sweep has to run.
#[tokio::test]
async fn a_message_goes_when_its_last_recipient_has_it() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let conv = conversation(&app, &alice, &["bob", "carol"]).await;
    let id = send(&app, &alice, &conv).await;
    assert_eq!(stored(&app).await, (1, 2));
    assert!(
        mark_delivered(&app.state.db, &id, device(&bob))
            .await
            .unwrap()
    );
    assert_eq!(stored(&app).await, (1, 2), "carol still needs it");
    assert!(
        mark_delivered(&app.state.db, &id, device(&carol))
            .await
            .unwrap()
    );
    assert_eq!(stored(&app).await, (0, 0));
    // A repeated acknowledgement changes nothing.
    assert!(
        !mark_delivered(&app.state.db, &id, device(&carol))
            .await
            .unwrap()
    );
}

/// Devices that acknowledge at the same moment do not both leave the
/// message for the other to delete.
#[tokio::test]
async fn acknowledgements_at_once_leave_no_message() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let conv = conversation(&app, &alice, &["bob", "carol"]).await;
    for _ in 0..20 {
        let id = send(&app, &alice, &conv).await;
        let (one, two) = tokio::join!(
            mark_delivered(&app.state.db, &id, device(&bob)),
            mark_delivered(&app.state.db, &id, device(&carol)),
        );
        assert!(one.unwrap() && two.unwrap());
        assert_eq!(stored(&app).await, (0, 0));
    }
}

/// With nobody else in the conversation there is nobody to keep it for.
#[tokio::test]
async fn a_message_to_nobody_is_not_stored() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, &alice, &[]).await;
    send(&app, &alice, &conv).await;
    assert_eq!(stored(&app).await, (0, 0));
}

/// What expired is not handed out even before a sweep, and the sweep
/// deletes it, along with a message whose only recipient is gone.
#[tokio::test]
async fn expired_and_orphaned_messages_are_swept() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, &alice, &["bob"]).await;
    let old = send(&app, &alice, &conv).await;
    let fresh = send(&app, &alice, &conv).await;
    let orphan = send(&app, &alice, &conv).await;
    sqlx::query("UPDATE deliveries SET queued_at = 10 WHERE message_id = $1")
        .bind(&old)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM deliveries WHERE message_id = $1")
        .bind(&orphan)
        .execute(&app.state.db)
        .await
        .unwrap();

    let page = |keep| undelivered_page(&app.state.db, app.state.backend, device(&bob), keep, None);
    assert_eq!(page(10).await.unwrap().0.len(), 2, "exactly at the limit");
    assert_eq!(page(11).await.unwrap().0.len(), 1);

    cleanup_expired(&app.state.db, 10).await.unwrap();
    assert_eq!(stored(&app).await, (2, 2), "only the orphan goes");
    cleanup_expired(&app.state.db, 11).await.unwrap();
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM messages")
        .fetch_all(&app.state.db)
        .await
        .unwrap();
    assert_eq!(left, [fresh]);
}

/// That a message was sent is remembered for a while after the message is
/// gone, so that a repeated request is recognized (decision 0029), and then
/// forgotten.
#[tokio::test]
async fn what_was_sent_is_forgotten_after_a_while() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, &alice, &[]).await;
    let path = format!("/v1/conversations/{conv}/messages?epoch=0");
    for payload in [b"old".as_slice(), b"new"] {
        let sent = app.post_bytes(&path, Some(tok(&alice)), payload).await;
        assert_eq!(sent.status(), 201);
        // Whatever was sent before this one becomes old.
        if payload == b"old" {
            sqlx::query("UPDATE recent_sends SET sent_at = 10")
                .execute(&app.state.db)
                .await
                .unwrap();
        }
    }
    let left = async || -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM recent_sends")
            .fetch_one(&app.state.db)
            .await
            .unwrap()
    };
    forget_sends(&app.state.db, 10).await.unwrap();
    assert_eq!(left().await, 2, "exactly at the limit");
    forget_sends(&app.state.db, 11).await.unwrap();
    assert_eq!(left().await, 1);
}
