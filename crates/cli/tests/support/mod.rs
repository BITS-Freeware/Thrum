#![allow(dead_code)] // shared helpers; each test binary uses a subset

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;

use thrum_core::envelope::decode_envelope;
use thrum_server::db::{Backend, backend_of};

mod introduce;
use introduce::introduce;
#[path = "../../../server/tests/common/database.rs"]
mod database;
use database::{TestDatabase, test_database};

type Requests = Arc<Mutex<Vec<Vec<u8>>>>;

/// A running Thrum server on a random loopback port.
pub struct Server {
    pub base: String,
    /// The server's state, for its database.
    pub state: thrum_server::state::AppState,
    /// The SQLite file, or the PostgreSQL URL when the tests run on that.
    database: TestDatabase,
    /// The address and body of every request the server has had.
    requests: Requests,
    /// Directory holding the server's blob store (disk backend).
    pub blob_dir: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    pub async fn spawn() -> Self {
        Self::spawn_with(thrum_server::config::Config::default()).await
    }

    /// A server with `cfg`, its database and blobs in a temp dir.
    pub async fn spawn_with(cfg: thrum_server::config::Config) -> Self {
        Self::spawn_layered(cfg, |router| router).await
    }

    /// A server whose router goes through `wrap` first, so a test can hold
    /// or watch requests on their way in.
    pub async fn spawn_layered(
        cfg: thrum_server::config::Config,
        wrap: impl FnOnce(axum::Router) -> axum::Router,
    ) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let database = test_database(dir.path()).await;
        // Keep blobs inside the temp dir so tests never write into the
        // source tree.
        let cfg = thrum_server::config::Config {
            blob_dir: dir.path().join("blobs").to_string_lossy().into_owned(),
            ..cfg
        };
        let state = thrum_server::state::AppState::connect_database(&database.url, cfg)
            .await
            .expect("test database");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let requests = Requests::default();
        let app = wrap(thrum_server::build_router(state.clone()))
            .layer(from_fn_with_state(requests.clone(), record));
        let router = thrum_server::with_security_headers(app);
        tokio::spawn(async move {
            axum::serve(
                axum::serve::ListenerExt::tap_io(listener, thrum_server::no_delay),
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .expect("server stopped unexpectedly");
        });
        Self {
            base: format!("http://{addr}"),
            state,
            database,
            requests,
            blob_dir: dir.path().join("blobs"),
            _dir: dir,
        }
    }
}

impl Server {
    /// [`introduce`] the accounts registered so far.
    pub async fn introduce(&self) {
        introduce(&self.state.db).await;
    }

    /// Fail if the server was ever sent any of `secrets`, or holds one. It
    /// looks at every request, because the server deletes a message once
    /// every device has it, and then at every value of every table. Within
    /// each envelope it looks at the MLS bytes too, which are base64 there,
    /// so text that a client failed to encrypt would not show in the
    /// envelope itself.
    ///
    /// `known` is a value the test knows the server stored (a username,
    /// say). The scan fails if it is missing, so it can never pass by
    /// looking in the wrong place.
    pub async fn assert_never_had(&self, known: &str, secrets: &[&[u8]]) {
        assert_eq!(
            self.had(known).await,
            (true, true),
            "the scan did not find {known:?}, so it cannot see what is there"
        );
        for secret in secrets {
            let (sent, stored) = self.had(secret).await;
            let text = String::from_utf8_lossy(secret);
            assert!(!sent, "the server was sent {text:?}");
            assert!(!stored, "the server holds {text:?}");
        }
    }

    /// Whether the server was ever sent `value`, and whether it holds it.
    pub async fn had(&self, value: impl AsRef<[u8]>) -> (bool, bool) {
        let value = value.as_ref();
        let holds = |values: Vec<Vec<u8>>| {
            with_envelopes_opened(values)
                .iter()
                .any(|one| one.windows(value.len()).any(|window| window == value))
        };
        let sent = self.requests.lock().unwrap().clone();
        (holds(sent), holds(self.stored_values().await))
    }

    async fn stored_values(&self) -> Vec<Vec<u8>> {
        let db = &self.state.db;
        let backend = backend_of(&self.database.url);
        let columns: Vec<(String, String, String)> = sqlx::query_as(match backend {
            Backend::Sqlite => {
                "SELECT tables.name, columns.name, lower(columns.type) \
                 FROM sqlite_master AS tables, pragma_table_info(tables.name) AS columns \
                 WHERE tables.type = 'table'"
            }
            Backend::Postgres => {
                "SELECT CAST(table_name AS TEXT), CAST(column_name AS TEXT), \
                 CAST(data_type AS TEXT) \
                 FROM information_schema.columns WHERE table_schema = 'public'"
            }
        })
        .fetch_all(db)
        .await
        .expect("columns");
        let mut values: Vec<Vec<u8>> = Vec::new();
        for (table, column, kind) in columns {
            if ["blob", "bytea"].contains(&kind.as_str()) {
                let query = format!("SELECT {column} FROM {table} WHERE {column} IS NOT NULL");
                let rows: Vec<Vec<u8>> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_all(db)
                    .await
                    .expect("bytes");
                values.extend(rows);
            } else {
                let query = format!(
                    "SELECT CAST({column} AS TEXT) FROM {table} WHERE {column} IS NOT NULL"
                );
                let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_all(db)
                    .await
                    .expect("text");
                values.extend(rows.into_iter().map(String::into_bytes));
            }
        }
        if backend == Backend::Sqlite {
            // The server runs SQLite in WAL mode, so most rows live only in
            // the `-wal` file while it runs. The log may be absent after a
            // checkpoint; any other read error must fail the test.
            values.push(std::fs::read(&self.database.url).expect("read database"));
            let wal = format!("{}-wal", self.database.url);
            match std::fs::read(&wal) {
                Ok(log) => values.push(log),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("read {wal}: {error}"),
            }
        }
        values
    }
}

/// Keep the address and body of each request before the server has it.
async fn record(State(requests): State<Requests>, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX)
        .await
        .expect("request body");
    let address = parts.uri.to_string().into_bytes();
    requests.lock().unwrap().extend([address, body.to_vec()]);
    next.run(Request::from_parts(parts, body.into())).await
}

/// `values`, and the MLS bytes inside those that are envelopes.
fn with_envelopes_opened(mut values: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let inside: Vec<Vec<u8>> = values
        .iter()
        .filter_map(|value| decode_envelope(value)?.data())
        .collect();
    values.extend(inside);
    values
}

/// Run the thrum binary.
pub fn run_cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_thrum"))
        .args(args)
        .output()
        .expect("run thrum")
}

/// Run the thrum binary and fail the test on a non-zero exit.
pub fn expect_ok(output: &std::process::Output, what: &str) -> String {
    assert!(
        output.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// One `recv --once` run; returns everything it printed. An empty result
/// means nothing was delivered (or only silent control messages).
pub fn recv_once(base: &str, state_file: &str) -> String {
    let output = run_cli(&[
        "--server",
        base,
        "--state-file",
        state_file,
        "recv",
        "--once",
        "--timeout",
        "8",
    ]);
    expect_ok(&output, "recv")
}

/// Run `recv --once` repeatedly until the output contains `needle` or the
/// tries run out. MLS handshake messages produce no output, so one exchange
/// often takes a couple of rounds.
pub fn recv_until(base: &str, state_file: &str, needle: &str, tries: usize) -> String {
    let mut collected = String::new();
    for _ in 0..tries {
        let round = recv_once(base, state_file);
        if round.contains(needle) {
            return collected + &round;
        }
        collected.push_str(&round);
    }
    panic!("did not receive {needle:?} in {tries} recv rounds; got: {collected:?}");
}

/// Sleep that also yields the runtime.
pub async fn pause(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

/// Run the thrum binary and fail the test on a zero exit; returns stderr.
pub fn expect_fail(args: &[&str], what: &str) -> String {
    let output = run_cli(args);
    assert!(
        !output.status.success(),
        "{what} unexpectedly succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}
