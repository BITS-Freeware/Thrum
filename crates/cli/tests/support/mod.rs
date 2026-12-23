#![allow(dead_code)] // shared helpers; each test binary uses a subset

use std::time::Duration;

/// A running Thrum server on a random loopback port.
pub struct Server {
    pub base: String,
    pub db_path: std::path::PathBuf,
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
        let db_path = dir.path().join("e2e.sqlite");
        // Keep blobs inside the temp dir so tests never write into the
        // source tree.
        let cfg = thrum_server::config::Config {
            blob_dir: dir.path().join("blobs").to_string_lossy().into_owned(),
            ..cfg
        };
        let state =
            thrum_server::state::AppState::connect_database(&db_path.to_string_lossy(), cfg)
                .await
                .expect("test database");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let router = thrum_server::with_security_headers(wrap(thrum_server::build_router(state)));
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
            db_path,
            blob_dir: dir.path().join("blobs"),
            _dir: dir,
        }
    }
}

impl Server {
    /// Everything the server's SQLite database holds right now: the main
    /// file plus its write-ahead log. The server runs SQLite in WAL mode, so
    /// while it is running most rows live only in the `-wal` file, and
    /// reading the main file alone finds nothing. `known` is a value the
    /// test knows the server stored (a username, say); the scan fails if it
    /// is missing, so a plaintext search can never pass by reading the
    /// wrong file.
    pub fn stored_bytes(&self, known: &str) -> Vec<u8> {
        let mut bytes = std::fs::read(&self.db_path).expect("read db");
        let mut wal = self.db_path.clone().into_os_string();
        wal.push("-wal");
        // The log may be absent after a checkpoint; any other read error
        // must fail the test rather than skip the rows that live there.
        match std::fs::read(&wal) {
            Ok(log) => bytes.extend_from_slice(&log),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("read {}: {error}", wal.to_string_lossy()),
        }
        assert!(
            bytes.windows(known.len()).any(|w| w == known.as_bytes()),
            "the database scan did not find {known:?}, so it cannot see stored rows"
        );
        bytes
    }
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
