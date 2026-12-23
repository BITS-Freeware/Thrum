//! Databases that earlier releases left, opened by this one. The dumps in
//! `fixtures/` were made by those releases' own server and CLI, through the
//! steps in `fixtures/make-old-database.sh`; which one a test loads follows
//! the backend it runs on.

mod common;

use common::{TestApp, key_package, login, register};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use thrum_core::protocol::{ClientFrame, ServerFrame, encode_payload};
use thrum_server::config::Config;
use tokio_tungstenite::tungstenite::Message as WsMessage;

/// The word after `-- {what} ` in a dump's first lines.
fn note<'a>(sql: &'a str, what: &str) -> &'a str {
    let start = format!("-- {what} ");
    sql.lines()
        .find_map(|line| line.strip_prefix(&start))
        .expect("note in the dump")
}

/// The names of the user's conversations, sorted.
async fn conversations(app: &TestApp, token: &str) -> Vec<String> {
    let response = app.get("/v1/conversations", Some(token)).await;
    assert_eq!(response.status(), 200);
    let list: Value = response.json().await.unwrap();
    let mut names: Vec<String> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|conversation| conversation["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

async fn post(app: &TestApp, token: &str, path: &str, body: Value) -> reqwest::Response {
    app.client
        .post(app.url(path))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("request")
}

/// The payloads queued for the session's device, in the order it gets them.
async fn queue(app: &TestApp, token: &str) -> Vec<String> {
    let url = format!("{}/v1/ws", app.base.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("connect");
    let token = token.to_string();
    let auth = serde_json::to_string(&ClientFrame::Auth { token }).unwrap();
    ws.send(WsMessage::text(auth)).await.expect("authenticate");
    let mut payloads = Vec::new();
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
            ServerFrame::Message { payload_base64, .. } => payloads.push(payload_base64),
            ServerFrame::CaughtUp => return payloads,
            _ => {}
        }
    }
}

/// The payloads the dump holds for carol, who never connected: every
/// message of the one conversation she is in, except those her own device
/// sent, oldest first.
async fn queued_in_the_dump(app: &TestApp) -> Vec<String> {
    use sqlx::Row as _;
    let order = match app.db_path.to_string_lossy().contains("://") {
        true => "messages.seq",
        false => "messages.rowid",
    };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT messages.payload FROM messages \
         JOIN deliveries ON deliveries.message_id = messages.id \
         JOIN devices ON devices.id = deliveries.device_id \
         JOIN users ON users.id = devices.user_id \
         WHERE users.username = 'carol' ORDER BY {order}"
    )))
    .fetch_all(&app.state.db)
    .await
    .expect("queued messages")
    .iter()
    .map(|row| encode_payload(&row.get::<Vec<u8>, _>(0)))
    .collect()
}

/// Open the dump with this version and use everything that is in it.
async fn upgrade(sqlite: &str, postgres: &str, retired_names: bool) {
    let sql = match std::env::var("THRUM_TEST_DB_URL") {
        Ok(_) => postgres,
        Err(_) => sqlite,
    };
    let cfg = Config {
        // The dumps only get older.
        queue_ttl_seconds: i64::from(u32::MAX),
        ..Config::default()
    };
    let app = TestApp::spawn_on(cfg, Some(sql)).await;

    // Sessions from before still work, and see what their users were in.
    let alice = note(sql, "session alice");
    let bob = note(sql, "session bob");
    let carol = note(sql, "session carol");
    assert_eq!(conversations(&app, alice).await, ["old friends"]);
    assert_eq!(
        conversations(&app, bob).await,
        ["bobs group", "old friends"]
    );
    assert_eq!(conversations(&app, carol).await, ["old friends"]);

    // What was queued is delivered, in order.
    let expected = queued_in_the_dump(&app).await;
    assert!(expected.len() >= 3, "a welcome, a text, and an attachment");
    assert_eq!(queue(&app, carol).await, expected);

    // Passwords from before still work, for a new device, which can be
    // reached: no package of the classical suite is left to hand out.
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM key_packages")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let laptop = login(&app, "alice", "old password of alice", "laptop").await;
    let response = app
        .post_bytes(
            "/v1/key-packages",
            laptop["token"].as_str(),
            &key_package(&laptop),
        )
        .await;
    assert_eq!(response.status(), 201);

    // The block holds.
    let body = json!({ "members": ["carol"] });
    let response = post(&app, bob, "/v1/conversations", body).await;
    assert_eq!(response.status(), 403);

    // A deleted account stays deleted, and its name stays taken since the
    // releases that kept a record of it.
    let body = json!({ "username": "dave", "password": "old password of dave" });
    let response = app.post_json("/v1/sessions", &body).await;
    assert_eq!(response.status(), 401);
    if retired_names {
        let response = app.post_json("/v1/accounts", &body).await;
        assert_eq!(response.status(), 409);
    }

    // An invite from before brings a new account in, which gets an id no
    // account had.
    sqlx::query("UPDATE invites SET expires_at = NULL")
        .execute(&app.state.db)
        .await
        .unwrap();
    register(&app, "erin", "long enough password").await;
    let erin = login(&app, "erin", "long enough password", "phone").await;
    let erin = erin["token"].as_str().unwrap();
    let body = json!({ "token": note(sql, "invite") });
    let response = post(&app, erin, "/v1/invites/redeem", body).await;
    assert_eq!(response.status(), 200);
    assert_eq!(conversations(&app, erin).await, ["bobs group"]);

    // And the old conversation takes messages.
    let list: Value = app
        .get("/v1/conversations", Some(alice))
        .await
        .json()
        .await
        .unwrap();
    let path = format!(
        "/v1/conversations/{}/messages",
        list[0]["id"].as_str().unwrap()
    );
    let response = app.post_bytes(&path, Some(alice), b"after").await;
    assert_eq!(response.status(), 201);
    let mut expected = expected;
    expected.push(encode_payload(b"after"));
    assert_eq!(queue(&app, carol).await, expected);
}

#[tokio::test]
async fn a_database_of_0_1_0_works_after_the_upgrade() {
    upgrade(
        include_str!("fixtures/0.1.0.sqlite.sql"),
        include_str!("fixtures/0.1.0.pg.sql"),
        false,
    )
    .await;
}

#[tokio::test]
async fn a_database_of_0_2_2_works_after_the_upgrade() {
    upgrade(
        include_str!("fixtures/0.2.2.sqlite.sql"),
        include_str!("fixtures/0.2.2.pg.sql"),
        true,
    )
    .await;
}
