//! The S3 blob store against an S3-compatible endpoint in this process, so
//! that every method talks HTTP as it would to a real one.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use common::{TestApp, login, register};
use thrum_server::blobs::{BlobError, BlobStore, S3Store};
use thrum_server::config::Config;

const PW: &str = "long enough password";

/// The objects of one bucket, by path, and whether requests are refused.
#[derive(Clone, Default)]
struct Bucket {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    denied: Arc<std::sync::atomic::AtomicBool>,
}

impl Bucket {
    fn deny(&self, deny: bool) {
        self.denied.store(deny, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self, headers: &HeaderMap) -> Result<(), Box<Response>> {
        let signed = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value.starts_with("AWS4-HMAC-SHA256 Credential=the-access-key/")
                    && value.contains("/test-region/s3/aws4_request")
            });
        if signed && !self.denied.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        Err(Box::new(error(StatusCode::FORBIDDEN, "AccessDenied")))
    }
}

fn error(status: StatusCode, code: &str) -> Response {
    let body = format!("<Error><Code>{code}</Code><Message>no</Message></Error>");
    (status, [("content-type", "application/xml")], body).into_response()
}

async fn put(
    State(bucket): State<Bucket>,
    Path(path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(refused) = bucket.check(&headers) {
        return *refused;
    }
    bucket.objects.lock().unwrap().insert(path, body.to_vec());
    (StatusCode::OK, [("etag", "\"1\"")]).into_response()
}

async fn get(
    State(bucket): State<Bucket>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(refused) = bucket.check(&headers) {
        return *refused;
    }
    match bucket.objects.lock().unwrap().get(&path) {
        Some(bytes) => (
            StatusCode::OK,
            [
                ("etag", "\"1\""),
                ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
            bytes.clone(),
        )
            .into_response(),
        None => error(StatusCode::NOT_FOUND, "NoSuchKey"),
    }
}

/// `POST /bucket?delete`, S3's bulk delete, which the client uses even for
/// one object. It answers 200 and says in the body how each key went.
async fn delete(
    State(bucket): State<Bucket>,
    Path(path): Path<String>,
    uri: axum::http::Uri,
    body: String,
) -> Response {
    assert_eq!(uri.query(), Some("delete"));
    let denied = bucket.denied.load(std::sync::atomic::Ordering::SeqCst);
    let mut results = String::new();
    for part in body.split("<Key>").skip(1) {
        let key = part.split("</Key>").next().unwrap();
        if denied {
            results += &format!(
                "<Error><Key>{key}</Key><Code>AccessDenied</Code><Message>no</Message></Error>"
            );
        } else {
            bucket
                .objects
                .lock()
                .unwrap()
                .remove(&format!("{path}/{key}"));
            results += &format!("<Deleted><Key>{key}</Key></Deleted>");
        }
    }
    let body = format!("<DeleteResult>{results}</DeleteResult>");
    ([("content-type", "application/xml")], body).into_response()
}

/// Start the endpoint; returns the bucket and a configuration that uses it.
async fn endpoint() -> (Bucket, Config) {
    let bucket = Bucket::default();
    let router = axum::Router::new()
        .route("/{*path}", axum::routing::put(put).get(get).post(delete))
        .with_state(bucket.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let cfg = Config {
        blob_backend: "s3".into(),
        s3_endpoint: endpoint,
        s3_bucket: "the-bucket".into(),
        s3_region: "test-region".into(),
        s3_access_key: "the-access-key".into(),
        s3_secret_key: "the-secret-key".into(),
        ..Config::default()
    };
    (bucket, cfg)
}

#[tokio::test]
async fn objects_are_stored_read_and_deleted() {
    let (bucket, cfg) = endpoint().await;
    let store = S3Store::new(&cfg).unwrap();
    let id = "ab".repeat(16);
    assert!(store.get(&id).await.unwrap().is_none(), "nothing yet");
    store.put(&id, b"ciphertext").await.unwrap();
    assert_eq!(
        bucket
            .objects
            .lock()
            .unwrap()
            .get(&format!("the-bucket/{id}"))
            .map(Vec::as_slice),
        Some(b"ciphertext".as_slice())
    );
    assert_eq!(store.get(&id).await.unwrap().unwrap(), b"ciphertext");
    store.delete(&id).await.unwrap();
    assert!(bucket.objects.lock().unwrap().is_empty());
    assert!(store.get(&id).await.unwrap().is_none());
    store.delete(&id).await.expect("deleting twice is fine");
}

#[tokio::test]
async fn a_refusal_is_an_error_and_not_a_missing_object() {
    let (bucket, cfg) = endpoint().await;
    let store = S3Store::new(&cfg).unwrap();
    let id = "ab".repeat(16);
    store.put(&id, b"ciphertext").await.unwrap();
    bucket.deny(true);
    assert!(matches!(store.get(&id).await, Err(BlobError::S3(_))));
    assert!(matches!(store.put(&id, b"x").await, Err(BlobError::S3(_))));
    assert!(matches!(store.delete(&id).await, Err(BlobError::S3(_))));
    assert_eq!(bucket.objects.lock().unwrap().len(), 1);
}

#[test]
fn missing_settings_are_named() {
    for cfg in [
        Config::default(),
        Config {
            s3_endpoint: "http://127.0.0.1:9".into(),
            s3_bucket: "b".into(),
            ..Config::default()
        },
    ] {
        let error = S3Store::new(&cfg).err().expect("incomplete").to_string();
        assert!(error.contains("THRUM_S3_REGION"), "{error}");
    }
}

/// The server on this store: an upload is served back, a failed one leaves
/// no trace, and the sweeper removes the object and then the row.
#[tokio::test]
async fn the_server_keeps_its_blobs_there() {
    let (bucket, cfg) = endpoint().await;
    let app = TestApp::spawn_with(cfg).await;
    register(&app, "alice", PW).await;
    let session = login(&app, "alice", PW, "laptop").await;
    let token = session["token"].as_str().unwrap();
    let upload = async |id: &str| {
        app.client
            .post(app.url("/v1/blobs"))
            .bearer_auth(token)
            .header("x-thrum-blob-id", id)
            .body("ciphertext")
            .send()
            .await
            .unwrap()
            .status()
    };
    let id = "ab".repeat(16);
    assert_eq!(upload(&id).await, 201);
    let response = app.get(&format!("/v1/blobs/{id}"), Some(token)).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), b"ciphertext");
    assert!(!app.blob_dir.exists(), "nothing goes to the disk");

    let rows = async || -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM blobs")
            .fetch_one(&app.state.db)
            .await
            .unwrap()
    };
    sqlx::query("UPDATE blobs SET expires_at = 1")
        .execute(&app.state.db)
        .await
        .unwrap();
    let sweep =
        async || thrum_server::blobs::sweep_expired(&app.state.db, app.state.blob_store.as_ref());
    bucket.deny(true);
    assert_eq!(sweep().await.await, 0);
    assert_eq!(rows().await, 1, "the row stays until the object is gone");
    bucket.deny(false);
    assert_eq!(sweep().await.await, 1);
    assert_eq!(rows().await, 0);
    assert!(bucket.objects.lock().unwrap().is_empty());
}
