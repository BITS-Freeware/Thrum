//! The exact edges of the limits: the last byte that fits, the first that
//! does not, and the moment a day's quota starts over.

mod common;

use common::{TestApp, login, register};
use serde_json::Value;
use thrum_server::accounts::now;
use thrum_server::blobs::{BlobError, BlobStore, DiskStore};
use thrum_server::routes::keypackages::MAX_KEY_PACKAGE_BYTES;

const PW: &str = "long enough password";

async fn upload(app: &TestApp, token: &str, seed: u8, len: usize) -> u16 {
    app.client
        .post(app.url("/v1/blobs"))
        .bearer_auth(token)
        .header("x-thrum-blob-id", format!("{seed:02x}").repeat(16))
        .body(vec![seed; len])
        .send()
        .await
        .expect("request")
        .status()
        .as_u16()
}

#[tokio::test]
async fn the_daily_quota_can_be_filled_exactly_and_starts_over_at_midnight_utc() {
    let app = TestApp::spawn_with(thrum_server::config::Config {
        daily_upload_bytes: 100,
        ..Default::default()
    })
    .await;
    register(&app, "alice", PW).await;
    let session = login(&app, "alice", PW, "laptop").await;
    let token = session["token"].as_str().unwrap();
    assert_eq!(upload(&app, token, 1, 60).await, 201);
    assert_eq!(upload(&app, token, 2, 41).await, 429, "one byte over");
    assert_eq!(upload(&app, token, 3, 40).await, 201, "exactly full");
    assert_eq!(upload(&app, token, 4, 1).await, 429);

    let midnight = now() - now() % 86_400;
    let move_to = async |created_at: i64| {
        sqlx::query("UPDATE blobs SET created_at = $1")
            .bind(created_at)
            .execute(&app.state.db)
            .await
            .unwrap();
    };
    move_to(midnight).await;
    assert_eq!(upload(&app, token, 5, 1).await, 429, "midnight is today");
    move_to(midnight - 1).await;
    assert_eq!(upload(&app, token, 6, 100).await, 201, "yesterday is over");
    assert_eq!(upload(&app, token, 7, 1).await, 429);
}

#[tokio::test]
async fn a_key_package_may_be_as_large_as_the_limit_and_no_larger() {
    assert_eq!(MAX_KEY_PACKAGE_BYTES, 65_536);
    let app = TestApp::spawn().await;
    register(&app, "alice", PW).await;
    let session = login(&app, "alice", PW, "laptop").await;
    for (len, status, error) in [
        // Within the limit it is read, and then refused for what it is.
        (MAX_KEY_PACKAGE_BYTES, 400, "invalid_key_package"),
        (MAX_KEY_PACKAGE_BYTES + 1, 413, "key_package_too_large"),
    ] {
        let response = app
            .post_bytes(
                "/v1/key-packages",
                session["token"].as_str(),
                &vec![0u8; len],
            )
            .await;
        assert_eq!(response.status(), status, "{len}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], error, "{len}");
    }
}

#[tokio::test]
async fn a_missing_blob_is_not_an_error_to_read_and_is_one_to_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = DiskStore::new(&dir.path().join("blobs").to_string_lossy()).unwrap();
    let id = "ab".repeat(16);
    assert!(store.get(&id).await.unwrap().is_none());
    assert!(matches!(store.delete(&id).await, Err(BlobError::NotFound)));
    store.put(&id, b"bytes").await.unwrap();
    assert_eq!(store.get(&id).await.unwrap().unwrap(), b"bytes");
    store.delete(&id).await.unwrap();
    assert!(store.get(&id).await.unwrap().is_none());

    // Anything else that goes wrong is reported, not taken for "no blob".
    std::fs::create_dir(dir.path().join("blobs").join(&id)).unwrap();
    assert!(matches!(store.get(&id).await, Err(BlobError::Io(_))));
    assert!(matches!(store.delete(&id).await, Err(BlobError::Io(_))));
}
