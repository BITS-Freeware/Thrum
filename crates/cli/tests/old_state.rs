//! A CLI state directory from before the hybrid ciphersuite is refused
//! with an error that says what to remove (decision 0023), rather than
//! failing later in a less clear way or being silently replaced.

mod support;

use support::Server;
use thrum_cli::api::Client;
use thrum_cli::chat::Chat;
use thrum_cli::session;

const PASSWORD: &str = "correct horse battery";

#[tokio::test]
async fn old_state_gives_the_documented_error() {
    let server = Server::spawn().await;
    let client = Client::new(server.base.clone());
    let dir = tempfile::tempdir().expect("dir");
    client.register("alice", PASSWORD).await.expect("register");
    let session = client
        .login("alice", PASSWORD, "laptop")
        .await
        .expect("login");
    let path = dir.path().join("alice.json");
    session::save(&path, &session).expect("save session");
    drop(Chat::open(client.clone(), session.clone(), &path).expect("first open"));
    let mls_dir = dir.path().join("alice.json.mls");
    let state = mls_dir.join("state.json");

    // State written before the switch carries no ciphersuite.
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state).expect("read state")).expect("json");
    value.as_object_mut().expect("object").remove("ciphersuite");
    std::fs::write(&state, value.to_string()).expect("write old state");
    let error = Chat::open(client.clone(), session.clone(), &path)
        .err()
        .expect("old state is refused");
    assert!(
        error.contains("before post-quantum key agreement"),
        "{error}"
    );
    assert!(
        error.contains(&format!("Remove {}", path.display())),
        "{error}"
    );
    assert!(error.contains(&mls_dir.display().to_string()), "{error}");
    assert!(state.exists(), "nothing is deleted for the user");

    // The two-file layout of the first versions is refused the same way,
    // not replaced by new keys.
    std::fs::remove_file(&state).expect("remove state");
    std::fs::write(mls_dir.join("identity.json"), "{}").expect("identity");
    std::fs::write(mls_dir.join("storage.json"), "{}").expect("storage");
    let error = Chat::open(client.clone(), session.clone(), &path)
        .err()
        .expect("old layout is refused");
    assert!(
        error.contains("before post-quantum key agreement"),
        "{error}"
    );
    assert!(!state.exists());
}
