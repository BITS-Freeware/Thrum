//! A passphrase encrypts everything a device saves (decision 0031).

mod support;

use std::path::{Path, PathBuf};
use std::process::Output;

use support::{Server, expect_ok, run_cli};

const PASSWORD: &str = "correct horse battery";

struct Device<'a> {
    base: &'a str,
    dir: PathBuf,
}

impl<'a> Device<'a> {
    fn new(base: &'a str, dir: &Path, name: &str) -> Self {
        let dir = dir.join(name);
        std::fs::create_dir(&dir).unwrap();
        Self { base, dir }
    }

    /// Run a command, with `passphrase` in a file if there is one.
    fn run(&self, passphrase: Option<&str>, args: &[&str]) -> Output {
        let state = self.dir.join("state.json");
        let mut all = vec!["--server", self.base, "--state-file"];
        all.push(state.to_str().unwrap());
        let file = passphrase.map(|passphrase| self.secret("current", passphrase));
        if let Some(file) = &file {
            all.extend(["--passphrase-file", file]);
        }
        all.extend_from_slice(args);
        run_cli(&all)
    }

    fn ok(&self, passphrase: Option<&str>, args: &[&str]) -> String {
        expect_ok(&self.run(passphrase, args), args[0])
    }

    fn refused(&self, passphrase: Option<&str>, args: &[&str]) -> String {
        let output = self.run(passphrase, args);
        assert!(!output.status.success(), "{args:?} went through");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    /// A file with a passphrase, kept away from what the device saves.
    fn secret(&self, name: &str, passphrase: &str) -> String {
        let path = self.dir.with_extension(name);
        std::fs::write(&path, format!("{passphrase}\n")).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn login(&self, username: &str, more: &[&str]) -> Output {
        let mut args = vec!["login", "--username", username, "--password", PASSWORD];
        args.extend_from_slice(more);
        self.run(None, &args)
    }

    /// Everything the device has saved: each file's path and bytes.
    fn saved(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, found: &mut Vec<(PathBuf, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    found.push((path.clone(), std::fs::read(&path).unwrap()));
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.dir, &mut found);
        found.sort();
        found
    }

    fn holds(&self, text: &str) -> bool {
        self.saved().iter().any(|(_, bytes)| {
            bytes
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        })
    }
}

fn register(base: &str, username: &str) {
    let args = ["register", "--username", username, "--password", PASSWORD];
    let mut all = vec!["--server", base];
    all.extend(args);
    expect_ok(&run_cli(&all), "register");
}

async fn devices_made(server: &Server) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passphrase_covers_everything_the_device_saves() {
    let server = Server::spawn().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = Device::new(&server.base, dir.path(), "alice");
    let bob = Device::new(&server.base, dir.path(), "bob");
    for (device, name) in [(&alice, "alice"), (&bob, "bob")] {
        register(&server.base, name);
        expect_ok(&device.login(name, &[]), "login");
    }
    server.introduce().await;
    let made = alice.ok(None, &["create", "--members", "bob"]);
    let conv = made.trim().strip_prefix("conversation ").unwrap();
    let send = |text| ["send", "--conversation", conv, "--text", text];
    alice.ok(None, &send("before the passphrase"));
    let secrets = [
        "before the passphrase",
        "\"token\"",
        "\"signer\"",
        "trusted_devices",
        conv,
    ];
    for secret in secrets {
        assert!(alice.holds(secret), "{secret}");
    }

    let new = alice.secret("new", "a first passphrase");
    let set = ["passphrase", "set", "--new-passphrase-file", &new];
    assert!(alice.ok(None, &set).contains("passphrase set"));
    for secret in secrets {
        assert!(!alice.holds(secret), "{secret}");
    }

    // Without the passphrase nothing works and nothing changes.
    let saved = alice.saved();
    let remove = ["passphrase", "remove"];
    let hello = send("hello");
    for args in [&["whoami"][..], &["sync"], &hello, &set, &remove] {
        let said = alice.refused(None, args);
        assert!(said.contains("--passphrase-file"), "{args:?}: {said}");
        let said = alice.refused(Some("a wrong passphrase"), args);
        assert!(said.contains("wrong passphrase"), "{args:?}: {said}");
    }
    assert_eq!(alice.saved(), saved);

    // With it, everything does, and what it saves stays encrypted.
    let first = Some("a first passphrase");
    assert!(alice.ok(first, &["whoami"]).contains("alice"));
    alice.ok(first, &send("after the passphrase"));
    let read = bob.ok(None, &["recv", "--timeout", "2"]);
    assert!(read.contains("after the passphrase"), "{read}");
    bob.ok(None, &send("an answer"));
    let read = alice.ok(first, &["recv", "--timeout", "2"]);
    assert!(read.contains("an answer"), "{read}");
    for secret in ["after the passphrase", "an answer"] {
        assert!(!alice.holds(secret), "{secret}");
    }

    // Changing it makes the first one useless, and removing it goes back.
    let new = alice.secret("new", "a second passphrase");
    let change = ["passphrase", "set", "--new-passphrase-file", &new];
    assert!(alice.ok(first, &change).contains("changed"));
    alice.refused(first, &["whoami"]);
    let second = Some("a second passphrase");
    assert!(alice.ok(second, &remove).contains("removed"));
    for secret in secrets.iter().chain(&["an answer"]) {
        assert!(alice.holds(secret), "{secret}");
    }
    alice.ok(None, &send("in the clear again"));
    assert!(alice.refused(None, &remove).contains("no passphrase"));

    // Deleting the account leaves nothing behind.
    alice.ok(None, &change);
    let gone = ["delete-account", "--password", PASSWORD, "--yes"];
    alice.ok(second, &gone);
    let left: Vec<_> = alice.saved().into_iter().map(|(path, _)| path).collect();
    assert_eq!(left, [alice.dir.join("state.json.lock")]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_can_start_with_a_passphrase() {
    let server = Server::spawn().await;
    let dir = tempfile::tempdir().unwrap();
    let alice = Device::new(&server.base, dir.path(), "alice");
    register(&server.base, "alice");
    let before = devices_made(&server).await;
    let short = alice.secret("new", "short");
    let protect = ["--protect", "--new-passphrase-file", &short];
    let refused = alice.login("alice", &protect);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(said.contains("at least 8 characters"), "{said}");
    assert_eq!(devices_made(&server).await, before);

    alice.secret("new", "a first passphrase");
    expect_ok(&alice.login("alice", &protect), "login");
    assert!(!alice.holds("\"token\"") && !alice.holds("\"signer\""));
    let first = Some("a first passphrase");
    alice.ok(first, &["sync"]);
    alice.ok(first, &["create", "--members", "alice"]);

    // Logging in over it would lose the device, so that is refused before
    // the server makes another.
    let saved = alice.saved();
    let devices = devices_made(&server).await;
    for more in [&protect[..], &[]] {
        let refused = alice.login("alice", more);
        assert!(!refused.status.success());
        let said = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(said.contains("a device is saved here already"), "{said}");
    }
    assert_eq!(devices_made(&server).await, devices);
    assert_eq!(alice.saved(), saved);
}
