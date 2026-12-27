//! Requests that run while an account they touch is being deleted. Each of
//! them has a proper answer: the caller is signed out, or what it named is
//! not there. None is a server error, and the deletion always goes through.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TestApp, accept_requests, key_package, last_resort_package, login, register};
use serde_json::{Value, json};
use thrum_server::config::Config;
use thrum_server::db::Backend;

const PW: &str = "long enough password";

fn relaxed() -> Config {
    Config {
        register_per_minute: 1_000_000,
        login_per_minute: 1_000_000,
        login_per_account_per_minute: 1_000_000,
        messages_per_device_per_minute: 1_000_000,
        max_waiting_requests_per_account: 0,
        max_devices_per_account: 0,
        key_package_max_per_device: 0,
        ..Config::default()
    }
}

type Wrong = Arc<Mutex<Vec<String>>>;

/// A signed-in device that sends requests and checks the answers.
#[derive(Clone)]
struct Caller {
    client: reqwest::Client,
    base: String,
    session: Value,
    /// Requests that got an answer they never should.
    wrong: Wrong,
}

impl Caller {
    async fn login(app: &TestApp, name: &str, label: &str, wrong: &Wrong) -> Self {
        Self {
            client: app.client.clone(),
            base: app.base.clone(),
            session: login(app, name, PW, label).await,
            wrong: wrong.clone(),
        }
    }

    fn report(&self, wrong: String) {
        self.wrong.lock().unwrap().push(wrong);
    }

    fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method.parse().unwrap(), format!("{}{path}", self.base))
            .bearer_auth(self.session["token"].as_str().unwrap())
    }

    /// The answer's status and body. A server error is reported.
    async fn answer(&self, request: reqwest::RequestBuilder) -> (u16, Value) {
        let (client, request) = request.build_split();
        let request = request.unwrap();
        let what = format!("{} {}", request.method(), request.url());
        let response = client.execute(request).await.unwrap();
        let status = response.status().as_u16();
        if status >= 500 {
            self.report(format!("{what} got {status}"));
        }
        (status, response.json().await.unwrap_or_default())
    }

    async fn json(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.answer(self.request(method, path).json(&body)).await
    }

    async fn bytes(&self, path: &str, body: Vec<u8>) -> u16 {
        self.answer(self.request("POST", path).body(body)).await.0
    }

    async fn delete_account(&self) -> u16 {
        self.json("DELETE", "/v1/account", json!({ "password": PW }))
            .await
            .0
    }

    async fn conversation(&self, members: &[&str]) -> Option<String> {
        let body = json!({ "members": members, "name": "c" });
        let (_, made) = self.json("POST", "/v1/conversations", body).await;
        made["id"].as_str().map(str::to_string)
    }

    async fn commit(&self, conv: &str) {
        let path = format!("/v1/conversations/{conv}");
        let (_, info) = self.json("GET", "/v1/conversations", json!({})).await;
        let epoch = info
            .as_array()
            .and_then(|list| list.iter().find(|c| c["id"] == conv))
            .map_or(0, |c| c["epoch"].as_i64().unwrap_or(0));
        let body = uuid_bytes();
        self.bytes(
            &format!("{path}/messages?commit_epoch={epoch}&welcome=4"),
            body,
        )
        .await;
        self.bytes(&format!("{path}/messages?epoch={}", epoch + 1), vec![7; 64])
            .await;
        self.bytes(&format!("{path}/messages"), vec![7; 64]).await;
    }
}

fn uuid_bytes() -> Vec<u8> {
    uuid::Uuid::new_v4().to_string().into_bytes()
}

/// Everything `caller` can do to `shared`, a conversation it is in, and to
/// the account `other`, over and over until `stop`.
async fn keep_busy(caller: Caller, shared: String, other: String, stop: Arc<AtomicBool>) {
    let conv = format!("/v1/conversations/{shared}");
    while !stop.load(Ordering::SeqCst) {
        caller.commit(&shared).await;
        caller
            .bytes("/v1/key-packages", key_package(&caller.session))
            .await;
        let resort = caller
            .request("POST", "/v1/key-packages")
            .header("x-thrum-key-package-role", "last-resort")
            .body(last_resort_package(&caller.session));
        caller.answer(resort).await;
        let blob = caller
            .request("POST", "/v1/blobs")
            .header("x-thrum-blob-id", uuid::Uuid::new_v4().simple().to_string())
            .body(vec![1; 64]);
        let (status, body) = caller.answer(blob).await;
        if ![201, 401].contains(&status) {
            caller.report(format!("an upload with a new id got {status} {body}"));
        }
        caller.bytes(&format!("{conv}/rejoin"), vec![]).await;
        caller
            .json("DELETE", &format!("{conv}/members/{other}"), json!({}))
            .await;
        let back = json!({ "members": [other] });
        caller.json("POST", &format!("{conv}/members"), back).await;
        let next = json!({ "username": other });
        caller.json("PUT", &format!("{conv}/admin"), next).await;
        // A conversation of the caller's own, with the other in it.
        if let Some(own) = caller.conversation(&[&other]).await {
            caller.commit(&own).await;
            let own = format!("/v1/conversations/{own}");
            caller
                .json("POST", &format!("{own}/invites"), json!({}))
                .await;
            caller
                .json("DELETE", &format!("{own}/members/{other}"), json!({}))
                .await;
        }
        let (_, asked) = caller.json("GET", "/v1/requests", json!({})).await;
        for request in asked.as_array().into_iter().flatten() {
            let id = request["conversation_id"].as_str().unwrap();
            caller
                .bytes(&format!("/v1/requests/{id}/accept"), vec![])
                .await;
        }
        caller
            .json("POST", "/v1/blocks", json!({ "username": other }))
            .await;
        caller
            .json("DELETE", &format!("/v1/blocks/{other}"), json!({}))
            .await;
        caller.json("GET", "/v1/account/export", json!({})).await;
        caller
            .json("GET", &format!("/v1/users/{other}/devices"), json!({}))
            .await;
    }
}

/// Sign in to `name` until the account is gone.
async fn keep_signing_in(caller: Caller, name: String, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        let body = json!({ "username": name, "password": PW, "device_label": "again" });
        let (status, _) = caller.json("POST", "/v1/sessions", body).await;
        match status {
            200 => {}
            // Gone. More tries would only run into the login lockout.
            401 => return,
            _ => caller.report(format!("signing in got {status}")),
        }
    }
}

/// Every kind of write, by the account being deleted and by the people it
/// shares conversations with, while it is deleted. In every other round two
/// people who share conversations delete their accounts at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_request_fails_while_an_account_is_deleted() {
    let app = TestApp::spawn_with(relaxed()).await;
    let wrong = Wrong::default();
    for round in 0..10 {
        let names = [
            format!("alice{round}"),
            format!("bob{round}"),
            format!("carol{round}"),
        ];
        for name in &names {
            register(&app, name, PW).await;
        }
        let [alice, bob, carol] = &names;
        let mut devices = Vec::new();
        for name in &names {
            for label in ["laptop", "phone"] {
                devices.push(Caller::login(&app, name, label, &wrong).await);
            }
        }
        let shared = devices[0].conversation(&[bob, carol]).await.unwrap();
        let others = devices[2].conversation(&[alice, carol]).await.unwrap();
        accept_requests(&app).await;

        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        for (index, conv, other) in [
            (1, &shared, bob),
            (2, &shared, alice),
            (3, &others, alice),
            (4, &shared, alice),
            (5, &others, bob),
        ] {
            tasks.push(tokio::spawn(keep_busy(
                devices[index].clone(),
                conv.clone(),
                other.clone(),
                stop.clone(),
            )));
        }
        tasks.push(tokio::spawn(keep_signing_in(
            devices[5].clone(),
            alice.clone(),
            stop.clone(),
        )));
        tokio::time::sleep(Duration::from_millis(100 + 23 * round)).await;
        if round % 2 == 0 {
            let deleted = devices[0].delete_account().await;
            if deleted != 204 {
                devices[0].report(format!("the deletion got {deleted}"));
            }
        } else {
            let (one, two) = tokio::join!(devices[0].delete_account(), devices[2].delete_account());
            if (one, two) != (204, 204) {
                devices[0].report(format!("the deletions got {one} and {two}"));
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.store(true, Ordering::SeqCst);
        for task in tasks {
            task.await.unwrap();
        }
        assert!(
            wrong.lock().unwrap().is_empty(),
            "round {round}: {:#?}",
            wrong.lock().unwrap()
        );
        for (table, column) in [
            ("users", "username"),
            ("devices", "(SELECT username FROM users WHERE id = user_id)"),
        ] {
            let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table} WHERE {column} = $1"
            )))
            .bind(alice)
            .fetch_one(&app.state.db)
            .await
            .unwrap();
            assert_eq!(left, 0, "round {round}: {table}");
        }
    }
}

/// A message for an epoch waits for a commit that is taking that epoch, and
/// is then refused (decision 0024). Were it stored beside the commit, it
/// would reach people after a removal it does not know of.
#[tokio::test]
async fn a_message_waits_for_a_commit_that_is_being_taken() {
    let app = TestApp::spawn_with(relaxed()).await;
    if app.state.backend == Backend::Sqlite {
        // One writer at a time, so the message waits for the commit anyway.
        return;
    }
    for name in ["alice", "bob"] {
        register(&app, name, PW).await;
    }
    let alice = Caller::login(&app, "alice", "laptop", &Wrong::default()).await;
    let _bob = Caller::login(&app, "bob", "laptop", &Wrong::default()).await;
    let conv = alice.conversation(&["bob"]).await.unwrap();
    accept_requests(&app).await;

    let mut commit = app.state.db.begin().await.unwrap();
    sqlx::query("UPDATE conversations SET commit_epoch = 1 WHERE id = $1")
        .bind(&conv)
        .execute(&mut *commit)
        .await
        .unwrap();
    let path = format!("/v1/conversations/{conv}/messages?epoch=0");
    let message = tokio::spawn(async move { alice.bytes(&path, vec![7; 64]).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!message.is_finished(), "the message did not wait");
    commit.commit().await.unwrap();
    assert_eq!(message.await.unwrap(), 409);
}

/// A device that is being deleted when a message is queued is waited for and
/// left out, and everyone else gets the message.
#[tokio::test]
async fn a_send_leaves_out_a_device_that_is_being_deleted() {
    let app = TestApp::spawn_with(relaxed()).await;
    if app.state.backend == Backend::Sqlite {
        // One writer at a time: the device is there or it is not.
        return;
    }
    for name in ["alice", "bob", "carol"] {
        register(&app, name, PW).await;
    }
    let alice = Caller::login(&app, "alice", "laptop", &Wrong::default()).await;
    let bob = Caller::login(&app, "bob", "laptop", &Wrong::default()).await;
    let carol = Caller::login(&app, "carol", "laptop", &Wrong::default()).await;
    let conv = alice.conversation(&["bob", "carol"]).await.unwrap();
    accept_requests(&app).await;

    let mut deletion = app.state.db.begin().await.unwrap();
    sqlx::query("DELETE FROM devices WHERE id = $1")
        .bind(bob.session["device_id"].as_str().unwrap())
        .execute(&mut *deletion)
        .await
        .unwrap();
    let path = format!("/v1/conversations/{conv}/messages");
    let message = tokio::spawn(async move { alice.bytes(&path, vec![7; 64]).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!message.is_finished(), "the send did not wait");
    deletion.commit().await.unwrap();
    assert_eq!(message.await.unwrap(), 201);
    let queued: Vec<String> = sqlx::query_scalar("SELECT device_id FROM deliveries")
        .fetch_all(&app.state.db)
        .await
        .unwrap();
    assert_eq!(queued, [carol.session["device_id"].as_str().unwrap()]);
}

/// A request that refers to a conversation and then to an account, as making
/// an invite does, does not deadlock with the deletion of that account, which
/// removes the conversation when nobody is left in it.
#[tokio::test]
async fn a_deletion_locks_conversations_before_the_account() {
    let app = TestApp::spawn_with(relaxed()).await;
    if app.state.backend == Backend::Sqlite {
        // One writer at a time, so there are no row locks.
        return;
    }
    register(&app, "alice", PW).await;
    let alice = Caller::login(&app, "alice", "laptop", &Wrong::default()).await;
    let conv = alice.conversation(&[]).await.unwrap();

    let mut request = app.state.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM conversations WHERE id = $1 FOR KEY SHARE")
        .bind(&conv)
        .execute(&mut *request)
        .await
        .unwrap();
    let deletion = tokio::spawn(async move { alice.delete_account().await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!deletion.is_finished(), "the deletion did not wait");
    sqlx::query("SELECT id FROM users WHERE username = 'alice' FOR KEY SHARE")
        .execute(&mut *request)
        .await
        .expect("the deletion holds the account and waits for the conversation");
    request.commit().await.unwrap();
    assert_eq!(deletion.await.unwrap(), 204);
}
