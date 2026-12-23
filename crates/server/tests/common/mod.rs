#![allow(dead_code)] // shared helpers; each test binary uses a subset

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use serde_json::Value;
use thrum_core::mls::DeviceCrypto;

mod database;
pub use database::{TestDatabase, test_database};

/// An HTTP client for the tests. The tests speak plain HTTP to loopback,
/// but reqwest builds its TLS settings anyway, and the workspace gives it
/// no crypto provider of its own (the CLI passes one, decision 0023), so
/// the tests pass one too.
pub fn http_client() -> reqwest::Client {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .build()
        .expect("HTTP client")
}

/// MLS keys per device id, so that every package a test uploads for one
/// device carries the same signature key, as a real client's do.
static DEVICE_KEYS: LazyLock<Mutex<HashMap<String, Arc<DeviceCrypto>>>> =
    LazyLock::new(Default::default);

/// The MLS keys of the device a login session belongs to.
pub fn device_keys(session: &Value) -> Arc<DeviceCrypto> {
    let username = session["username"].as_str().expect("session username");
    let device_id = session["device_id"].as_str().expect("session device id");
    DEVICE_KEYS
        .lock()
        .unwrap()
        .entry(device_id.to_string())
        .or_insert_with(|| Arc::new(DeviceCrypto::generate(format!("{username}#{device_id}"))))
        .clone()
}

/// A valid one-time key package for the session's device.
pub fn key_package(session: &Value) -> Vec<u8> {
    device_keys(session).new_key_package().expect("key package")
}

/// A valid last-resort key package for the session's device.
pub fn last_resort_package(session: &Value) -> Vec<u8> {
    device_keys(session)
        .new_last_resort_key_package()
        .expect("last-resort key package")
}

/// A running server on a random loopback port with its own database.
pub struct TestApp {
    pub base: String,
    pub client: reqwest::Client,
    /// The SQLite file, or the PostgreSQL URL when the tests run on that.
    pub db_path: std::path::PathBuf,
    /// Directory holding the server's blob store (disk backend).
    pub blob_dir: std::path::PathBuf,
    pub state: thrum_server::state::AppState,
    _database: TestDatabase,
    _dir: tempfile::TempDir,
}

impl TestApp {
    /// Spawn a server with default configuration.
    pub async fn spawn() -> Self {
        Self::spawn_with(thrum_server::config::Config::default()).await
    }

    /// Spawn a server with custom configuration. The blob directory is
    /// always redirected inside the test's temp directory so tests never
    /// write into the source tree.
    pub async fn spawn_with(cfg: thrum_server::config::Config) -> Self {
        Self::spawn_on(cfg, None).await
    }

    /// Spawn a server on a database that `sql`, a dump, fills first.
    pub async fn spawn_on(mut cfg: thrum_server::config::Config, sql: Option<&str>) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        cfg.blob_dir = dir.path().join("blobs").to_string_lossy().into_owned();
        let database = test_database(dir.path()).await;
        let db_url = database.url.clone();
        if let Some(sql) = sql {
            sqlx::any::install_default_drivers();
            let url = match db_url.contains("://") {
                true => db_url.clone(),
                false => format!("sqlite://{db_url}?mode=rwc"),
            };
            let pool = sqlx::any::AnyPoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await
                .expect("database to fill");
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
                .execute(&pool)
                .await
                .expect("dump");
            pool.close().await;
        }
        let state = thrum_server::state::AppState::connect_database(&db_url, cfg)
            .await
            .expect("test database");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn({
            let state = state.clone();
            async move {
                thrum_server::serve(state, listener)
                    .await
                    .expect("server stopped unexpectedly");
            }
        });
        Self {
            base: format!("http://{addr}"),
            client: http_client(),
            blob_dir: dir.path().join("blobs"),
            db_path: std::path::PathBuf::from(db_url),
            state,
            _database: database,
            _dir: dir,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> reqwest::Response {
        self.client
            .post(self.url(path))
            .json(body)
            .send()
            .await
            .expect("request")
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> reqwest::Response {
        let mut request = self.client.get(self.url(path));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("request")
    }

    pub async fn delete(&self, path: &str, token: Option<&str>) -> reqwest::Response {
        let mut request = self.client.delete(self.url(path));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("request")
    }

    pub async fn patch(&self, path: &str, token: Option<&str>, body: &Value) -> reqwest::Response {
        let mut request = self.client.patch(self.url(path));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.json(body).send().await.expect("request")
    }

    pub async fn post_bytes(
        &self,
        path: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> reqwest::Response {
        let mut request = self.client.post(self.url(path)).body(body.to_vec());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("request")
    }
}

/// Register a user; the test fails if the server does not answer 201.
pub async fn register(app: &TestApp, username: &str, password: &str) -> Value {
    let response = app
        .post_json(
            "/v1/accounts",
            &serde_json::json!({ "username": username, "password": password }),
        )
        .await;
    assert_eq!(response.status(), 201, "register {username}");
    response.json().await.expect("register body")
}

/// Accept every request to join a conversation that waits for an answer, as
/// the people asked would (decision 0026). Tests about something else call
/// it after they create or add.
pub async fn accept_requests(app: &TestApp) {
    let waiting: Vec<(String, i64)> =
        sqlx::query_as("SELECT conversation_id, user_id FROM conversation_requests")
            .fetch_all(&app.state.db)
            .await
            .expect("requests");
    for (conversation_id, user_id) in waiting {
        thrum_server::routes::requests::accept_for(&app.state, &conversation_id, user_id)
            .await
            .expect("accept");
    }
}

/// Log in; the test fails if the server does not answer 200.
pub async fn login(app: &TestApp, username: &str, password: &str, label: &str) -> Value {
    let response = app
        .post_json(
            "/v1/sessions",
            &serde_json::json!({
                "username": username,
                "password": password,
                "device_label": label,
            }),
        )
        .await;
    assert_eq!(response.status(), 200, "login {username}");
    response.json().await.expect("session body")
}

/// A loopback port nothing listens on.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Start the real server binary with `env` and wait for it. Its SQLite
/// database and blobs live in `dir`, so starting again on the same directory
/// is a restart.
pub async fn start_binary(
    dir: &std::path::Path,
    env: &[(&str, &str)],
) -> (std::process::Child, String) {
    let port = free_port();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_thrum-server"));
    command
        .env("THRUM_DB", dir.join("thrum.sqlite"))
        .env("THRUM_BLOB_DIR", dir.join("blobs"))
        .env("THRUM_PORT", port.to_string())
        .env_remove("THRUM_WEB_DIR")
        .env_remove("THRUM_BIND")
        .env_remove("THRUM_IMAGE_BIND")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("start server");
    let base = format!("http://127.0.0.1:{port}");
    let client = http_client();
    for _ in 0..100 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            return (child, base);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("server did not come up");
}

/// Kill the server, as a crash would, and return what it wrote to stderr.
pub fn stop_binary(mut child: std::process::Child) -> String {
    let _ = child.kill();
    let _ = child.wait();
    use std::io::Read as _;
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    stderr
}
