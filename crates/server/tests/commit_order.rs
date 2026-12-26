//! One commit per epoch: a commit sent with `?commit_epoch=N` is taken only
//! if no other commit took epoch N first, a retry of the last commit taken
//! gets its id again, and a commit goes back to its sender too. A message
//! sent with `?epoch=N` is taken only while no commit took epoch N.

mod common;

use common::{TestApp, accept_requests, login, register};
use serde_json::{Value, json};

const PW: &str = "long enough password";

async fn user(app: &TestApp, username: &str) -> Value {
    register(app, username, PW).await;
    login(app, username, PW, "laptop").await
}

async fn conversation(app: &TestApp, token: &str, members: &[&str]) -> String {
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(token)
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

/// Send a payload, as a commit for `epoch` when one is given. Returns the
/// status and the message id when there is one.
async fn send(
    app: &TestApp,
    session: &Value,
    conversation: &str,
    payload: &[u8],
    epoch: Option<u64>,
) -> (u16, Option<String>) {
    let query = epoch.map_or(String::new(), |epoch| format!("?commit_epoch={epoch}"));
    send_with(app, session, conversation, payload, &query).await
}

/// Send a payload with a query string of the caller's.
async fn send_with(
    app: &TestApp,
    session: &Value,
    conversation: &str,
    payload: &[u8],
    query: &str,
) -> (u16, Option<String>) {
    let path = format!("/v1/conversations/{conversation}/messages{query}");
    let response = app
        .post_bytes(&path, session["token"].as_str(), payload)
        .await;
    let status = response.status().as_u16();
    let id = response
        .json::<Value>()
        .await
        .ok()
        .and_then(|body| body["id"].as_str().map(str::to_string));
    (status, id)
}

/// The devices a message is queued for.
async fn queued_for(app: &TestApp, message_id: &str) -> Vec<String> {
    let mut devices: Vec<String> =
        sqlx::query_scalar("SELECT device_id FROM deliveries WHERE message_id = $1")
            .bind(message_id)
            .fetch_all(&app.state.db)
            .await
            .unwrap();
    devices.sort();
    devices
}

fn device(session: &Value) -> String {
    session["device_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_second_commit_for_the_same_epoch_is_refused() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;

    let (status, first) = send(&app, &alice, &conv, b"alice's commit", Some(3)).await;
    assert_eq!(status, 201);
    let (status, _) = send(&app, &bob, &conv, b"bob's commit", Some(3)).await;
    assert_eq!(status, 409, "epoch 3 is taken");
    let (status, _) = send(&app, &bob, &conv, b"bob's older commit", Some(2)).await;
    assert_eq!(status, 409, "epoch 2 is behind");
    let (status, next) = send(&app, &bob, &conv, b"bob's next commit", Some(4)).await;
    assert_eq!(status, 201, "epoch 4 follows");
    assert_ne!(first, next);
}

#[tokio::test]
async fn a_retried_commit_gets_its_id_again_and_is_queued_once() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;

    let (_, first) = send(&app, &alice, &conv, b"commit", Some(0)).await;
    let (status, again) = send(&app, &alice, &conv, b"commit", Some(0)).await;
    assert_eq!(status, 201);
    assert_eq!(first, again, "a retry is the same message");
    let messages: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE conversation_id = $1")
            .bind(&conv)
            .fetch_one(&app.state.db)
            .await
            .unwrap();
    assert_eq!(messages, 1);
    let _ = bob;
}

#[tokio::test]
async fn a_commit_goes_back_to_its_sender_and_a_message_does_not() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;

    let (_, commit) = send(&app, &alice, &conv, b"commit", Some(0)).await;
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(queued_for(&app, &commit.unwrap()).await, both);
    let (_, message) = send(&app, &alice, &conv, b"hello", None).await;
    assert_eq!(
        queued_for(&app, &message.unwrap()).await,
        vec![device(&bob)]
    );
}

#[tokio::test]
async fn a_commit_without_an_epoch_does_not_hold_back_later_ones() {
    // Older clients send commits as plain messages; the server cannot see
    // those, so a commit for a later epoch than it expects is taken.
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &[]).await;
    assert_eq!(send(&app, &alice, &conv, b"one", Some(0)).await.0, 201);
    assert_eq!(send(&app, &alice, &conv, b"unmarked", None).await.0, 201);
    assert_eq!(send(&app, &alice, &conv, b"three", Some(2)).await.0, 201);
}

#[tokio::test]
async fn only_members_send_commits() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let mallory = user(&app, "mallory").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &[]).await;
    assert_eq!(send(&app, &mallory, &conv, b"commit", Some(0)).await.0, 404);
    assert_eq!(send(&app, &alice, &conv, b"commit", Some(0)).await.0, 201);
}

#[tokio::test]
async fn the_conversation_list_shows_the_epoch_the_server_knows() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &[]).await;
    let epoch = async || {
        let list: Value = app
            .get("/v1/conversations", alice["token"].as_str())
            .await
            .json()
            .await
            .unwrap();
        list[0]["epoch"].clone()
    };
    assert_eq!(epoch().await, Value::Null, "no commit taken yet");
    assert_eq!(send(&app, &alice, &conv, b"commit", Some(4)).await.0, 201);
    assert_eq!(epoch().await, json!(5));
}

#[tokio::test]
async fn a_message_from_an_epoch_a_commit_took_is_refused() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;

    let (status, _) = send_with(&app, &bob, &conv, b"before any commit", "?epoch=0").await;
    assert_eq!(status, 201, "no commit took an epoch yet");
    assert_eq!(send(&app, &alice, &conv, b"commit", Some(0)).await.0, 201);
    let (status, _) = send_with(&app, &bob, &conv, b"too late", "?epoch=0").await;
    assert_eq!(status, 409, "the commit took epoch 0");
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages WHERE payload = $1")
        .bind(b"too late".as_slice())
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(stored, 0, "a refused message is not stored");

    // A message does not end its epoch, and is not sent back to its sender.
    for text in [b"one".as_slice(), b"two"] {
        let (status, id) = send_with(&app, &bob, &conv, text, "?epoch=1").await;
        assert_eq!(status, 201);
        assert_eq!(queued_for(&app, &id.unwrap()).await, vec![device(&alice)]);
    }
    assert_eq!(send(&app, &alice, &conv, b"next", Some(1)).await.0, 201);
}

#[tokio::test]
async fn a_payload_is_a_commit_or_a_message_not_both() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &[]).await;
    for query in [
        "?epoch=0&commit_epoch=0",
        "?epoch=18446744073709551615",
        "?commit_epoch=18446744073709551615",
        "?epoch=-1",
    ] {
        let (status, _) = send_with(&app, &alice, &conv, b"x", query).await;
        assert_eq!(status, 400, "{query}");
    }
}

/// A commit's welcome is stored with it, right after it, and for the others
/// only; a repeated commit stores neither again, and a refused one neither.
#[tokio::test]
async fn a_welcome_is_stored_with_its_commit_or_not_at_all() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;
    let stored = async || -> Vec<(Vec<u8>, i64)> {
        let order = match app.state.backend {
            thrum_server::db::Backend::Sqlite => "rowid",
            thrum_server::db::Backend::Postgres => "seq",
        };
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT payload, (SELECT COUNT(*) FROM deliveries WHERE message_id = messages.id)
             FROM messages ORDER BY {order}"
        )))
        .fetch_all(&app.state.db)
        .await
        .unwrap()
    };

    let both = b"commitwelcome";
    let (status, id) = send_with(&app, &alice, &conv, both, "?commit_epoch=0&welcome=7").await;
    assert_eq!(status, 201);
    let expected = vec![(b"commit".to_vec(), 2), (b"welcome".to_vec(), 1)];
    assert_eq!(stored().await, expected);
    assert_eq!(queued_for(&app, &id.clone().unwrap()).await.len(), 2);

    // The same again, as after a lost reply.
    let again = send_with(&app, &alice, &conv, both, "?commit_epoch=0&welcome=7").await;
    assert_eq!(again, (201, id));
    // Another commit for the epoch, with a welcome of its own.
    let (status, _) = send_with(
        &app,
        &bob,
        &conv,
        b"losershere",
        "?commit_epoch=0&welcome=4",
    )
    .await;
    assert_eq!(status, 409);
    // A length that leaves no commit or no welcome, or comes without one.
    for query in [
        "?commit_epoch=1&welcome=0",
        "?commit_epoch=1&welcome=13",
        "?commit_epoch=1&welcome=14",
        "?epoch=1&welcome=7",
        "?welcome=7",
    ] {
        let (status, _) = send_with(&app, &alice, &conv, both, query).await;
        assert_eq!(status, 400, "{query}");
    }
    assert_eq!(stored().await, expected);
}

/// The message limit holds for the commit and the welcome each, so both at
/// the limit are taken together.
#[tokio::test]
async fn a_commit_and_its_welcome_may_each_be_as_large_as_a_message() {
    let limit = 2 * 1024 * 1024;
    let app = TestApp::spawn_with(thrum_server::config::Config {
        message_max_bytes: limit,
        ..Default::default()
    })
    .await;
    let alice = user(&app, "alice").await;
    let _bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;
    for (commit, welcome, status) in [
        (limit + 1, limit, 413),
        (limit, limit + 1, 413),
        (limit, limit, 201),
    ] {
        let query = format!("?commit_epoch=0&welcome={welcome}");
        let body = vec![7u8; commit + welcome];
        assert_eq!(
            send_with(&app, &alice, &conv, &body, &query).await.0,
            status
        );
    }
}

/// The admin can start the group over: the first commit after the restart is
/// theirs to send, and everything from before it is behind.
#[tokio::test]
async fn only_the_admin_restarts_a_group_and_what_came_before_is_stale() {
    const RESTART: u64 = thrum_core::protocol::EPOCHS_PER_RESTART;
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let token = alice["token"].as_str().unwrap();
    let conv = conversation(&app, token, &["bob"]).await;
    let seen = async || -> Value {
        let list = app.get("/v1/conversations", Some(token)).await;
        list.json::<Value>().await.unwrap()[0].clone()
    };
    assert_eq!(seen().await["last_commit_by"], Value::Null);
    assert_eq!(send(&app, &bob, &conv, b"zero", Some(0)).await.0, 201);
    assert_eq!(seen().await["last_commit_by"], "bob");
    for session in [&alice, &bob] {
        let path = format!("/v1/conversations/{conv}/rejoin");
        let asked = app.post_bytes(&path, session["token"].as_str(), b"").await;
        assert_eq!(asked.status(), 204);
    }

    // Nobody can move the epoch out of the others' reach.
    for (session, epoch, status) in [
        (&bob, RESTART, 403),
        (&bob, RESTART + 1, 400),
        (&alice, RESTART + 1, 400),
        (&alice, 2 * RESTART, 400),
        (&alice, RESTART - 1, 400),
        (&bob, u64::MAX, 400),
    ] {
        let sent = send(&app, session, &conv, b"far", Some(epoch)).await;
        assert_eq!(sent.0, status, "{epoch}");
    }
    let early = format!("?epoch={RESTART}");
    assert_eq!(send_with(&app, &alice, &conv, b"x", &early).await.0, 400);
    assert_eq!(seen().await["epoch"], 1);
    assert_eq!(seen().await["rejoin"].as_array().unwrap().len(), 2);

    let (status, id) = send(&app, &alice, &conv, b"restart", Some(RESTART)).await;
    assert_eq!(status, 201);
    assert_eq!(seen().await["epoch"], RESTART + 1);
    assert_eq!(seen().await["last_commit_by"], "alice");
    assert_eq!(seen().await["rejoin"], json!([]), "answered all at once");
    // A retry gets the same answer, and a second restart by another device
    // that did not know of this one is behind.
    let again = send(&app, &alice, &conv, b"restart", Some(RESTART)).await;
    assert_eq!(again, (201, id));
    assert_eq!(
        send(&app, &alice, &conv, b"mine", Some(RESTART)).await.0,
        409
    );
    assert_eq!(send(&app, &bob, &conv, b"old", Some(1)).await.0, 409);
    assert_eq!(
        send_with(&app, &bob, &conv, b"old", "?epoch=1").await.0,
        409
    );
    let query = format!("?epoch={}", RESTART + 1);
    assert_eq!(send_with(&app, &bob, &conv, b"new", &query).await.0, 201);
    let next = send(&app, &alice, &conv, b"again", Some(2 * RESTART)).await;
    assert_eq!(next.0, 201);
}

/// A request can reach the server twice, with a commit or the delivery of
/// the message in between. The second copy gets the id of the first and
/// changes nothing, so its sender does not send the message again (decision
/// 0029).
#[tokio::test]
async fn a_repeated_send_gets_its_id_again_after_a_commit() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let token = alice["token"].as_str().unwrap();
    let conv = conversation(&app, token, &["bob"]).await;
    let other = conversation(&app, token, &["bob"]).await;

    let (status, first) = send_with(&app, &bob, &conv, b"hello", "?epoch=0").await;
    assert_eq!(status, 201);
    let first = first.unwrap();
    let (_, commit) = send(&app, &alice, &conv, b"commit", Some(0)).await;
    let (_, next) = send(&app, &bob, &conv, b"next commit", Some(1)).await;
    assert!(next.is_some());
    // Alice has it, so the server deletes it, but not that it was sent.
    thrum_server::messages::mark_delivered(&app.state.db, &first, &device(&alice))
        .await
        .unwrap();

    let messages = async || -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM messages")
            .fetch_one(&app.state.db)
            .await
            .unwrap()
    };
    let before = messages().await;
    let again = send_with(&app, &bob, &conv, b"hello", "?epoch=0").await;
    assert_eq!(again, (201, Some(first.clone())));
    assert_eq!(queued_for(&app, &first).await, Vec::<String>::new());
    // The same goes for a commit that is not the last one any more.
    let again = send(&app, &alice, &conv, b"commit", Some(0)).await;
    assert_eq!(again, (201, commit));
    assert_eq!(messages().await, before, "nothing more is stored");

    // Only the same bytes from the same device in the same conversation are
    // a repeat.
    assert_eq!(
        send_with(&app, &bob, &conv, b"hello!", "?epoch=0").await.0,
        409
    );
    assert_eq!(
        send_with(&app, &alice, &conv, b"hello", "?epoch=0").await.0,
        409
    );
    let (status, elsewhere) = send_with(&app, &bob, &other, b"hello", "?epoch=0").await;
    assert_eq!(status, 201);
    assert_ne!(elsewhere, Some(first));
}

/// Copies that arrive together are one message too.
#[tokio::test]
async fn copies_of_a_send_at_once_are_stored_once() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let _bob = user(&app, "bob").await;
    let conv = conversation(&app, alice["token"].as_str().unwrap(), &["bob"]).await;
    for round in 0..10 {
        let payload = format!("message {round}");
        let send = || send_with(&app, &alice, &conv, payload.as_bytes(), "?epoch=0");
        let (one, two, three) = tokio::join!(send(), send(), send());
        assert_eq!(one.0, 201);
        assert_eq!(one, two);
        assert_eq!(one, three);
    }
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(stored, 10);
}
