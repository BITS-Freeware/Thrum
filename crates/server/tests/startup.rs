//! Starting the real binary: API paths stay JSON when the web client is
//! served beside them, and the image's own bind address gets a short note
//! rather than the full warning.

#![cfg(unix)]

mod common;

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Start the server with `env` on a fresh SQLite database and wait for it.
async fn start(dir: &std::path::Path, env: &[(&str, &str)]) -> (Child, String) {
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_thrum-server"));
    command
        .env("THRUM_DB", dir.join("thrum.sqlite"))
        .env("THRUM_BLOB_DIR", dir.join("blobs"))
        .env("THRUM_PORT", port.to_string())
        .env_remove("THRUM_WEB_DIR")
        .env_remove("THRUM_BIND")
        .env_remove("THRUM_IMAGE_BIND")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("start server");
    let base = format!("http://127.0.0.1:{port}");
    let client = common::http_client();
    for _ in 0..100 {
        if client.get(format!("{base}/healthz")).send().await.is_ok() {
            return (child, base);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("server did not come up");
}

/// Stop the server and return what it wrote to stderr.
fn stop(mut child: Child) -> String {
    let _ = child.kill();
    let _ = child.wait();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    stderr
}

#[tokio::test]
async fn api_paths_are_json_beside_the_web_client() {
    if std::env::var("THRUM_TEST_DB_URL").is_ok() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let web = dir.path().join("web");
    std::fs::create_dir(&web).unwrap();
    std::fs::write(web.join("index.html"), "<!doctype html><title>web</title>").unwrap();
    let (child, base) = start(dir.path(), &[("THRUM_WEB_DIR", web.to_str().unwrap())]).await;

    let response = common::http_client()
        .get(format!("{base}/v1/nope"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["error"], "not_found");

    // Client-side routes still get the web client.
    let response = common::http_client()
        .get(format!("{base}/conversations/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("<title>web</title>")
    );
    stop(child);
}

#[tokio::test]
async fn the_image_default_bind_gets_a_note_and_a_chosen_one_a_warning() {
    if std::env::var("THRUM_TEST_DB_URL").is_ok() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (child, _) = start(
        dir.path(),
        &[("THRUM_BIND", "0.0.0.0"), ("THRUM_IMAGE_BIND", "0.0.0.0")],
    )
    .await;
    let stderr = stop(child);
    assert!(stderr.contains("note: listening on 0.0.0.0"), "{stderr}");
    assert!(!stderr.contains("warning:"), "{stderr}");

    let dir = tempfile::tempdir().unwrap();
    let (child, _) = start(dir.path(), &[("THRUM_BIND", "0.0.0.0")]).await;
    let stderr = stop(child);
    assert!(
        stderr.contains("warning: thrum-server is bound to 0.0.0.0"),
        "{stderr}"
    );
}

#[test]
fn a_database_that_never_answers_ends_startup_without_its_password() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let started = std::time::Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_thrum-server"))
        .env(
            "THRUM_DB",
            format!("postgres://thrum:hunter2-secret@127.0.0.1:{port}/thrum"),
        )
        .env("THRUM_DB_CONNECT_WAIT_SECONDS", "1")
        .env("THRUM_BLOB_DIR", dir.path().join("blobs"))
        .env("THRUM_PORT", free_port().to_string())
        .env_remove("THRUM_WEB_DIR")
        .output()
        .expect("run server");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "{all}");
    assert!(!all.contains("hunter2-secret"), "{all}");
    assert!(all.contains("thrum:***@127.0.0.1"), "{all}");
    assert!(all.contains("waiting for the database"), "{all}");
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// The container health check dials the address the server binds, so a
/// server bound to one specific address is still reported healthy.
#[tokio::test]
async fn the_health_check_dials_the_bound_address() {
    if std::env::var("THRUM_TEST_DB_URL").is_ok() {
        return; // about the binary, not the database
    }
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_thrum-server"))
        .env("THRUM_DB", dir.path().join("thrum.sqlite"))
        .env("THRUM_BLOB_DIR", dir.path().join("blobs"))
        .env("THRUM_PORT", port.to_string())
        .env("THRUM_BIND", "127.0.0.2")
        .env_remove("THRUM_WEB_DIR")
        .env_remove("THRUM_IMAGE_BIND")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start server");
    let health = |bind: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_thrum-server"));
        command
            .arg("healthcheck")
            .env("THRUM_PORT", port.to_string())
            .env_remove("THRUM_BIND")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(bind) = bind {
            command.env("THRUM_BIND", bind);
        }
        command.status().unwrap().success()
    };
    let mut healthy = false;
    for _ in 0..100 {
        if health(Some("127.0.0.2")) {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let loopback = health(None);
    let _ = child.kill();
    let _ = child.wait();
    assert!(healthy, "the check never reached the bound address");
    assert!(!loopback, "nothing listens on 127.0.0.1 here");
}

/// A mistyped port or bind address stops the server and the health check
/// with a configuration error naming the variable, instead of falling back
/// to port 8080 or panicking.
#[test]
fn a_bad_port_or_bind_address_is_a_configuration_error() {
    let dir = tempfile::tempdir().unwrap();
    for (name, value) in [
        ("THRUM_PORT", "not-a-port"),
        ("THRUM_PORT", "8080x"),
        ("THRUM_BIND", "nope"),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_thrum-server"));
        command
            .env("THRUM_DB", dir.path().join("thrum.sqlite"))
            .env("THRUM_BLOB_DIR", dir.path().join("blobs"))
            .env("THRUM_PORT", free_port().to_string())
            .env_remove("THRUM_BIND")
            .env_remove("THRUM_WEB_DIR")
            .env(name, value);
        let output = command.output().expect("run server");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{name}={value}: {stderr}");
        assert!(stderr.contains(name), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");

        let output = command.arg("healthcheck").output().expect("run check");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{name}={value}: {stderr}");
        assert!(stderr.contains(name), "{stderr}");
    }
}
