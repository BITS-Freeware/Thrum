//! What the server gives away: nothing sent to it appears in its log, and a
//! failed login does not say, by its answer or by its time, whether the
//! account exists.

mod common;

use std::time::{Duration, Instant};

use common::{TestApp, register};
use serde_json::{Value, json};

const PW: &str = "long enough password";

/// Everything a run of the server prints, on both streams.
#[cfg(unix)]
#[tokio::test]
async fn the_log_holds_nothing_clients_sent() {
    if std::env::var("THRUM_TEST_DB_URL").is_ok() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let port = common::free_port();
    let log = dir.path().join("log");
    let file = std::fs::File::create(&log).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_thrum-server"))
        .env("THRUM_DB", dir.path().join("thrum.sqlite"))
        .env("THRUM_BLOB_DIR", dir.path().join("blobs"))
        .env("THRUM_PORT", port.to_string())
        .env("THRUM_S3_SECRET_ACCESS_KEY", "needle-s3-secret")
        .env_remove("THRUM_WEB_DIR")
        .env_remove("THRUM_BIND")
        .stdout(file.try_clone().unwrap())
        .stderr(file)
        .spawn()
        .expect("start server");
    let base = format!("http://127.0.0.1:{port}");
    let client = common::http_client();
    for _ in 0..100 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let post = async |path: &str, token: &str, body: Value| -> (u16, Value) {
        let response = client
            .post(format!("{base}{path}"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("request");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    };

    let account = json!({
        "username": "needle_user", "password": "needle-password", "device_label": "needle-label",
    });
    assert_eq!(post("/v1/accounts", "", account.clone()).await.0, 201);
    let (_, session) = post("/v1/sessions", "", account).await;
    let token = session["token"].as_str().unwrap();
    let wrong = json!({ "username": "needle_user", "password": "needle-wrong-password", "device_label": "" });
    assert_eq!(post("/v1/sessions", "", wrong).await.0, 401);
    let group = json!({ "members": [], "name": "needle-group" });
    let (_, conversation) = post("/v1/conversations", token, group).await;
    let id = conversation["id"].as_str().unwrap();
    let (_, invite) = post(&format!("/v1/conversations/{id}/invites"), token, json!({})).await;
    let (status, _) = post(
        &format!("/v1/conversations/{id}/messages"),
        token,
        json!("needle-payload"),
    )
    .await;
    assert_eq!(status, 201);
    // Bodies that do not parse, on a route that wants JSON.
    let bad = client
        .post(format!("{base}/v1/sessions"))
        .header("content-type", "application/json")
        .body("{\"username\": \"needle-malformed")
        .send()
        .await
        .unwrap();
    assert!(bad.status().is_client_error());
    // A blob whose object went missing: the server logs that.
    let blob = "ab".repeat(16);
    let response = client
        .post(format!("{base}/v1/blobs"))
        .bearer_auth(token)
        .header("x-thrum-blob-id", &blob)
        .body("needle-ciphertext")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    std::fs::remove_file(dir.path().join("blobs").join(&blob)).unwrap();
    let response = client
        .get(format!("{base}/v1/blobs/{blob}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);

    let _ = child.kill();
    let _ = child.wait();
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("has no stored object"), "it does log: {log}");
    for secret in [
        "needle",
        token,
        invite["token"].as_str().unwrap(),
        &blob,
        id,
        session["device_id"].as_str().unwrap(),
    ] {
        assert!(!log.contains(secret), "the log holds {secret}: {log}");
    }
}

async fn attempt(app: &TestApp, username: &str) -> (u16, String, Duration) {
    let body = json!({
        "username": username, "password": "not the password", "device_label": "x",
    });
    let started = Instant::now();
    let response = app.post_json("/v1/sessions", &body).await;
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (status, text, started.elapsed())
}

#[tokio::test]
async fn a_failed_login_does_not_tell_whether_the_account_exists() {
    let app = TestApp::spawn().await;
    register(&app, "alice", PW).await;
    // The same answers in the same order, through the backoff and past it.
    for number in 0..8 {
        let real = attempt(&app, "alice").await;
        let unknown = attempt(&app, "nobody").await;
        assert_eq!(
            (real.0, &real.1),
            (unknown.0, &unknown.1),
            "attempt {number}"
        );
    }
    // A name no account can have is answered the same way too.
    let first = attempt(&app, "somebody").await;
    let impossible = attempt(&app, "not a name!").await;
    assert_eq!((first.0, &first.1), (impossible.0, &impossible.1));
}

/// The password check dominates a login's time, so a name that skipped it
/// would answer many times faster. This compares the fastest of several
/// tries, which is steady on a busy machine, and allows a factor of two.
#[tokio::test]
async fn an_unknown_name_takes_as_long_as_a_wrong_password() {
    let app = TestApp::spawn_with(thrum_server::config::Config {
        login_per_account_per_minute: 1000,
        login_failures_before_backoff: 1000,
        login_per_minute: 1000,
        ..Default::default()
    })
    .await;
    register(&app, "alice", PW).await;
    attempt(&app, "warmup").await;
    let mut fastest = [Duration::MAX; 2];
    for _ in 0..8 {
        for (slot, name) in ["alice", "nobody"].into_iter().enumerate() {
            let (status, _, took) = attempt(&app, name).await;
            assert_eq!(status, 401);
            fastest[slot] = fastest[slot].min(took);
        }
    }
    let [real, unknown] = fastest;
    assert!(
        unknown * 2 > real && real * 2 > unknown,
        "wrong password {real:?}, unknown name {unknown:?}"
    );
}
