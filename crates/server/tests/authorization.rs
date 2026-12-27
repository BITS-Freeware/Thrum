//! Every route, walked by someone it does not belong to: without a session,
//! and as a signed-in account that is in none of the conversations. A route
//! added without an entry here fails the test, so its check is a decision.

mod common;

use common::{TestApp, accept_requests, key_package, login, register};
use serde_json::{Value, json};

const PW: &str = "long enough password";

/// What a signed-in outsider gets from a route.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outsider {
    /// Refused as if the thing did not exist, and nothing changes.
    NotFound,
    /// Works on the caller's own account only: the answer holds nothing of
    /// Alice's.
    OwnOnly,
    /// Open to anyone signed in, for the reason given.
    AnyAccount(&'static str),
    /// Needs no session at all, for the reason given.
    Public(&'static str),
}
use Outsider::{AnyAccount, NotFound, OwnOnly, Public};

/// Every route: method, path with Alice's ids filled in for the `{names}`,
/// body, and what an outsider gets.
fn routes() -> Vec<(&'static str, &'static str, Value, Outsider)> {
    let none = Value::Null;
    vec![
        (
            "GET",
            "/healthz",
            none.clone(),
            Public("tells a proxy it is up"),
        ),
        (
            "GET",
            "/v1/meta",
            none.clone(),
            Public("the AGPL source link"),
        ),
        (
            "POST",
            "/v1/accounts",
            json!({ "username": "walker", "password": PW }),
            Public("registration"),
        ),
        (
            "POST",
            "/v1/sessions",
            json!({ "username": "mallory", "password": PW, "device_label": "x" }),
            Public("login"),
        ),
        ("GET", "/v1/account/export", none.clone(), OwnOnly),
        ("GET", "/v1/devices", none.clone(), OwnOnly),
        ("DELETE", "/v1/devices/{device_id}", none.clone(), NotFound),
        (
            "GET",
            "/v1/users/{username}/devices",
            none.clone(),
            AnyAccount("starting a conversation needs them (limitation L9)"),
        ),
        (
            "GET",
            "/v1/devices/{device_id}/key-package",
            none.clone(),
            AnyAccount("starting a conversation needs one (P15)"),
        ),
        ("GET", "/v1/key-packages", none.clone(), OwnOnly),
        ("POST", "/v1/key-packages", none.clone(), OwnOnly),
        ("DELETE", "/v1/key-packages/{id}", none.clone(), NotFound),
        ("GET", "/v1/key-packages/count", none.clone(), OwnOnly),
        (
            "GET",
            "/v1/users/{username}/key-package-devices",
            none.clone(),
            AnyAccount("starting a conversation needs them (limitation L9)"),
        ),
        (
            "POST",
            "/v1/conversations/{conversation_id}/members",
            json!({ "members": ["mallory"] }),
            NotFound,
        ),
        (
            "DELETE",
            "/v1/conversations/{conversation_id}/members/{username}",
            none.clone(),
            NotFound,
        ),
        (
            "PUT",
            "/v1/conversations/{conversation_id}/admin",
            json!({ "username": "alice" }),
            NotFound,
        ),
        ("GET", "/v1/conversations", none.clone(), OwnOnly),
        (
            "POST",
            "/v1/conversations",
            json!({ "members": [] }),
            OwnOnly,
        ),
        (
            "POST",
            "/v1/conversations/{conversation_id}/messages",
            json!("payload"),
            NotFound,
        ),
        (
            "PATCH",
            "/v1/conversations/{conversation_id}/name",
            json!({ "name": "taken over" }),
            NotFound,
        ),
        (
            "POST",
            "/v1/conversations/{conversation_id}/rejoin",
            none.clone(),
            NotFound,
        ),
        (
            "POST",
            "/v1/conversations/{conversation_id}/invites",
            json!({}),
            NotFound,
        ),
        (
            "POST",
            "/v1/conversations/{conversation_id}/invites/revoke",
            json!({ "token": "{invite}" }),
            NotFound,
        ),
        (
            "POST",
            "/v1/invites/redeem",
            json!({ "token": "not a token" }),
            NotFound,
        ),
        ("GET", "/v1/requests", none.clone(), OwnOnly),
        (
            "POST",
            "/v1/requests/{conversation_id}/accept",
            none.clone(),
            NotFound,
        ),
        // Turning down what was never asked says nothing about the id.
        (
            "POST",
            "/v1/requests/{conversation_id}/decline",
            none.clone(),
            OwnOnly,
        ),
        ("GET", "/v1/blocks", none.clone(), OwnOnly),
        ("POST", "/v1/blocks", json!({ "username": "bob" }), OwnOnly),
        ("DELETE", "/v1/blocks/{username}", none.clone(), OwnOnly),
        ("POST", "/v1/blobs", json!("ciphertext"), OwnOnly),
        (
            "GET",
            "/v1/blobs/{blob_id}",
            none.clone(),
            AnyAccount("the id is the capability (P25)"),
        ),
        (
            "GET",
            "/v1/ws",
            none.clone(),
            Public("the first frame authenticates (`ws` tests)"),
        ),
        (
            "GET",
            "/v1/{*rest}",
            none.clone(),
            Public("unknown paths are a 404"),
        ),
        // Last: these end Mallory's own session and account.
        ("DELETE", "/v1/sessions/current", none.clone(), OwnOnly),
        ("DELETE", "/v1/account", json!({ "password": PW }), OwnOnly),
    ]
}

/// The routes in the router's source, as (method, path).
fn declared() -> Vec<(String, String)> {
    let source = include_str!("../src/routes/mod.rs");
    let mut found = Vec::new();
    for part in source.split(".route(").skip(1) {
        let path = part.split('"').nth(1).expect("a path").to_string();
        let handlers = part.split(".route(").next().unwrap();
        let handlers = handlers
            .split(".with_state(")
            .next()
            .unwrap()
            .replace(char::is_whitespace, "");
        let mut methods: Vec<&str> = ["get", "post", "patch", "put", "delete"]
            .into_iter()
            .filter(|method| {
                handlers.contains(&format!(",{method}("))
                    || handlers.contains(&format!(").{method}("))
            })
            .collect();
        if handlers.contains("any(") {
            methods.push("get");
        }
        assert!(!methods.is_empty(), "no method found for {path}");
        for method in methods {
            found.push((method.to_uppercase(), path.clone()));
        }
    }
    found.sort();
    found
}

#[test]
fn every_route_is_in_the_walk() {
    let mut walked: Vec<(String, String)> = routes()
        .into_iter()
        .map(|(method, path, _, _)| (method.to_string(), path.to_string()))
        .collect();
    walked.sort();
    assert_eq!(walked, declared());
}

struct Alice {
    session: Value,
    conversation: String,
    invite: String,
    key_package: String,
    blob: String,
}

impl Alice {
    async fn set_up(app: &TestApp) -> Self {
        for name in ["alice", "bob", "mallory", "carol", "dave"] {
            register(app, name, PW).await;
        }
        let session = login(app, "alice", PW, "alices laptop").await;
        let token = session["token"].as_str().unwrap();
        login(app, "bob", PW, "bobs laptop").await;
        let post = async |path: &str, body: Value| -> Value {
            let response = app
                .client
                .post(app.url(path))
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 201, "{path}");
            response.json().await.unwrap()
        };
        let conversation = post(
            "/v1/conversations",
            json!({ "members": ["bob"], "name": "alices secret group" }),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_string();
        accept_requests(app).await;
        // Carol has not answered yet, and Dave waits for an answer of hers.
        let members = format!("/v1/conversations/{conversation}/members");
        let asked = app
            .client
            .post(app.url(&members))
            .bearer_auth(token)
            .json(&json!({ "members": ["carol"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(asked.status(), 200);
        let dave = login(app, "dave", PW, "daves laptop").await;
        let asks = app
            .client
            .post(app.url("/v1/conversations"))
            .bearer_auth(dave["token"].as_str().unwrap())
            .json(&json!({ "members": ["alice"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(asks.status(), 201);
        let invite = post(
            &format!("/v1/conversations/{conversation}/invites"),
            json!({}),
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let mut package = String::new();
        for _ in 0..2 {
            let response = app
                .post_bytes("/v1/key-packages", Some(token), &key_package(&session))
                .await;
            assert_eq!(response.status(), 201);
            package = response.json::<Value>().await.unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string();
        }
        let blob = "ab".repeat(16);
        let response = app
            .client
            .post(app.url("/v1/blobs"))
            .bearer_auth(token)
            .header("x-thrum-blob-id", &blob)
            .body("alices ciphertext")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        Self {
            session,
            conversation,
            invite,
            key_package: package,
            blob,
        }
    }

    fn device(&self) -> &str {
        self.session["device_id"].as_str().unwrap()
    }

    fn fill(&self, text: &str) -> String {
        text.replace("{conversation_id}", &self.conversation)
            .replace("{device_id}", self.device())
            .replace("{username}", "alice")
            .replace("{id}", &self.key_package)
            .replace("{blob_id}", &self.blob)
            .replace("{invite}", &self.invite)
            .replace("{*rest}", "no/such/path")
    }

    /// Strings that only Alice and Bob may see.
    fn private(&self) -> Vec<&str> {
        vec![
            &self.conversation,
            &self.invite,
            &self.key_package,
            &self.blob,
            self.device(),
            "alices secret group",
            "alices laptop",
        ]
    }

    /// Everything the server tells Alice about her account.
    async fn view(&self, app: &TestApp) -> Value {
        let token = self.session["token"].as_str();
        let mut view = json!({});
        for path in [
            "/v1/account/export",
            "/v1/conversations",
            "/v1/devices",
            "/v1/key-packages",
            "/v1/requests",
        ] {
            let response = app.get(path, token).await;
            assert_eq!(response.status(), 200, "{path}");
            view[path] = response.json().await.unwrap();
        }
        // The export says when it was made.
        if let Some(export) = view["/v1/account/export"].as_object_mut() {
            export.remove("exported_at");
        }
        view
    }
}

async fn call(
    app: &TestApp,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: &Value,
) -> reqwest::Response {
    let mut request = app
        .client
        .request(method.parse().unwrap(), app.url(path))
        .header("x-thrum-blob-id", "cd".repeat(16));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request = match body {
        Value::Null => request,
        Value::String(bytes) => request.body(bytes.clone()),
        body => request.json(body),
    };
    request.send().await.expect("request")
}

#[tokio::test]
async fn nothing_answers_without_a_session_but_what_must() {
    let app = TestApp::spawn().await;
    let alice = Alice::set_up(&app).await;
    let before = alice.view(&app).await;
    for (method, path, body, outsider) in routes() {
        if matches!(outsider, Public(_)) {
            continue;
        }
        for token in [None, Some("not a session token")] {
            let path = alice.fill(path);
            let response = call(&app, token, method, &path, &body).await;
            assert_eq!(response.status(), 401, "{method} {path} with {token:?}");
        }
    }
    assert_eq!(alice.view(&app).await, before);
}

#[tokio::test]
async fn an_outsider_cannot_read_or_change_what_is_not_theirs() {
    let app = TestApp::spawn().await;
    let alice = Alice::set_up(&app).await;
    let mut mallory = login(&app, "mallory", PW, "x").await;
    let before = alice.view(&app).await;
    for (method, template, body, outsider) in routes() {
        let path = alice.fill(template);
        let body: Value = serde_json::from_str(&alice.fill(&body.to_string())).unwrap();
        if template == "/v1/ws" {
            continue;
        }
        let response = call(&app, mallory["token"].as_str(), method, &path, &body).await;
        if template == "/v1/sessions/current" {
            mallory = login(&app, "mallory", PW, "x").await;
        }
        let status = response.status();
        let text = String::from_utf8_lossy(&response.bytes().await.unwrap()).into_owned();
        match outsider {
            NotFound => assert_eq!(status, 404, "{method} {path}: {text}"),
            // A key package with no body is refused; the rest succeed.
            OwnOnly if template == "/v1/key-packages" && method == "POST" => {
                assert_eq!(status, 400, "{method} {path}: {text}");
            }
            OwnOnly => assert!(status.is_success(), "{method} {path}: {status} {text}"),
            AnyAccount(why) => {
                assert_eq!(status, 200, "{method} {path} ({why}): {text}");
                continue;
            }
            Public(_) => {}
        }
        // An id the caller sent may come back; nothing else of Alice's may.
        for secret in alice.private() {
            assert!(
                path.contains(secret) || !text.contains(secret),
                "{method} {path} told an outsider {secret}: {text}"
            );
        }
    }
    let mut after = alice.view(&app).await;
    // Mallory fetched one of Alice's key packages, which is what they are
    // for (P15); nothing else of hers is different.
    let mut before = before;
    for view in [&mut before, &mut after] {
        view["/v1/key-packages"].take();
        if let Some(export) = view["/v1/account/export"].as_object_mut() {
            export.remove("key_packages");
        }
    }
    assert_eq!(after, before);
}

/// A member who is not the admin is refused what only the admin may do, and
/// someone removed is an outsider again.
#[tokio::test]
async fn a_removed_member_is_an_outsider() {
    let app = TestApp::spawn().await;
    let alice = Alice::set_up(&app).await;
    let bob = login(&app, "bob", PW, "phone").await;
    let token = bob["token"].as_str();
    let listed = async || -> String {
        app.get("/v1/conversations", token)
            .await
            .text()
            .await
            .unwrap()
    };
    assert!(listed().await.contains(&alice.conversation));
    let path = alice.fill("/v1/conversations/{conversation_id}/members/bob");
    let response = app.delete(&path, alice.session["token"].as_str()).await;
    assert_eq!(response.status(), 204);
    assert!(!listed().await.contains(&alice.conversation));
    for (method, template, body, outsider) in routes() {
        if outsider == NotFound && template.contains("{conversation_id}") {
            let body: Value = serde_json::from_str(&alice.fill(&body.to_string())).unwrap();
            let response = call(&app, token, method, &alice.fill(template), &body).await;
            assert_eq!(response.status(), 404, "{method} {template}");
        }
    }
}
