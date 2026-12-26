//! The account export holds everything the server knows about the caller
//! (P31, decision 0010).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{TestApp, accept_requests, key_package, last_resort_package, login, register};
use serde_json::{Value, json};
use thrum_server::db::Backend;

const PW: &str = "a long enough password";

async fn user(app: &TestApp, name: &str) -> Value {
    register(app, name, PW).await;
    login(app, name, PW, "laptop").await
}

fn tok(session: &Value) -> &str {
    session["token"].as_str().expect("token")
}

async fn post(app: &TestApp, token: &str, path: &str, body: Value) -> Value {
    let response = app
        .client
        .post(app.url(path))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "{path}: {status} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

/// Create a conversation, which the people asked accept.
async fn converse(app: &TestApp, token: &str, body: Value) -> String {
    let created = post(app, token, "/v1/conversations", body).await;
    accept_requests(app).await;
    created["id"].as_str().unwrap().to_string()
}

async fn export(app: &TestApp, token: &str) -> Value {
    let response = app.get("/v1/account/export", Some(token)).await;
    assert_eq!(response.status(), 200);
    response.json().await.expect("export is one JSON document")
}

/// What the export does with one column.
enum Column {
    /// In the export, at this path of keys (arrays are searched).
    At(&'static str),
    /// Not in the export, for this reason.
    Omitted(&'static str),
}
use Column::{At, Omitted};

const LINK: &str = "links rows the export already shows together";
const OTHERS: &str = "about other people, or nobody";
const SECRET: &str = "a secret, or the hash of one";
const PLUMBING: &str = "bookkeeping that says nothing about the account";

/// Every column of every table, and where the export shows it. A migration
/// that adds one fails `every_column_is_exported_or_has_a_reason` until it
/// is listed here, and then `an_export_holds_everything_the_server_stores`
/// until the export shows it.
fn columns() -> BTreeMap<&'static str, Vec<(&'static str, Column)>> {
    BTreeMap::from([
        (
            "users",
            vec![
                ("id", At("account.id")),
                ("username", At("account.username")),
                ("password_hash", Omitted(SECRET)),
                ("created_at", At("account.created_at")),
            ],
        ),
        (
            "devices",
            vec![
                ("id", At("devices.id")),
                ("user_id", Omitted(LINK)),
                ("label", At("devices.label")),
                ("token_hash", Omitted(SECRET)),
                ("created_at", At("devices.created_at")),
                ("revoked_at", At("devices.revoked_at")),
                ("signature_key", At("devices.signature_key")),
            ],
        ),
        (
            "key_packages",
            vec![
                ("id", At("key_packages.id")),
                ("device_id", At("key_packages.device_id")),
                (
                    "content",
                    Omitted("public keys the device made; listed by id and upload hash"),
                ),
                ("created_at", At("key_packages.created_at")),
                ("last_resort", At("key_packages.last_resort")),
                ("seq", Omitted(PLUMBING)),
            ],
        ),
        (
            "key_package_uploads",
            vec![
                ("device_id", At("key_package_uploads.device_id")),
                ("content_hash", At("key_package_uploads.sha256")),
                ("uploaded_at", At("key_package_uploads.uploaded_at")),
            ],
        ),
        (
            "recent_sends",
            vec![
                ("device_id", At("recent_sends.device_id")),
                ("content_hash", At("recent_sends.sha256")),
                ("message_id", At("recent_sends.message_id")),
                ("sent_at", At("recent_sends.sent_at")),
            ],
        ),
        (
            "conversations",
            vec![
                ("id", At("conversations.id")),
                ("created_at", At("conversations.created_at")),
                ("name", At("conversations.name")),
                ("owner_user_id", At("conversations.owner")),
                ("commit_epoch", Omitted(PLUMBING)),
                ("last_commit_hash", Omitted(PLUMBING)),
                ("last_commit_id", Omitted(PLUMBING)),
                ("last_commit_user_id", Omitted(PLUMBING)),
            ],
        ),
        (
            "conversation_members",
            vec![
                ("conversation_id", Omitted(LINK)),
                ("user_id", At("conversations.members")),
                ("joined_at", At("conversations.joined_at")),
                ("join_seq", Omitted("the order of the exported member list")),
            ],
        ),
        (
            "conversation_removals",
            vec![
                ("conversation_id", At("removals.conversation_id")),
                ("user_id", Omitted(LINK)),
                ("removed_at", At("removals.removed_at")),
            ],
        ),
        (
            "conversation_requests",
            vec![
                ("conversation_id", At("requests.conversation_id")),
                ("user_id", At("requests.to")),
                ("requested_by", At("requests.from")),
                ("requested_at", At("requests.requested_at")),
            ],
        ),
        (
            "rejoin_requests",
            vec![
                ("conversation_id", Omitted(LINK)),
                ("device_id", At("conversations.rejoin_requests.device_id")),
                (
                    "requested_at",
                    At("conversations.rejoin_requests.requested_at"),
                ),
            ],
        ),
        (
            "invites",
            vec![
                ("id", At("invites.id")),
                ("conversation_id", At("invites.conversation_id")),
                ("token_hash", Omitted(SECRET)),
                ("created_by", Omitted(LINK)),
                ("created_at", At("invites.created_at")),
                ("revoked_at", At("invites.revoked_at")),
                ("expires_at", At("invites.expires_at")),
                ("max_uses", At("invites.max_uses")),
                ("use_count", At("invites.use_count")),
            ],
        ),
        (
            "blocks",
            vec![
                (
                    "user_id",
                    Omitted("the caller; blocks others made are theirs to export"),
                ),
                ("blocked_user_id", At("blocks.username")),
                ("created_at", At("blocks.created_at")),
            ],
        ),
        (
            "messages",
            vec![
                ("id", At("messages.id")),
                ("conversation_id", At("messages.conversation_id")),
                ("sender_device", At("messages.sender")),
                ("payload", At("messages.payload")),
                ("created_at", At("messages.created_at")),
                ("sender_name", At("messages.sender")),
                ("seq", Omitted(PLUMBING)),
            ],
        ),
        (
            "deliveries",
            vec![
                ("message_id", Omitted(LINK)),
                ("device_id", At("messages.deliveries.device_id")),
                ("queued_at", At("messages.deliveries.queued_at")),
                ("delivered_at", At("messages.deliveries.delivered_at")),
            ],
        ),
        (
            "blobs",
            vec![
                ("id", At("blobs.id")),
                ("uploader_id", Omitted(LINK)),
                ("size", At("blobs.size")),
                ("expires_at", At("blobs.expires_at")),
                ("created_at", At("blobs.created_at")),
            ],
        ),
        (
            "blob_tombstones",
            vec![("id", Omitted(OTHERS)), ("created_at", Omitted(OTHERS))],
        ),
        (
            "retired_usernames",
            vec![
                ("username", Omitted(OTHERS)),
                ("retired_at", Omitted(OTHERS)),
            ],
        ),
    ])
}

/// Every table and column the server's database really has.
async fn schema(app: &TestApp) -> BTreeMap<String, BTreeSet<String>> {
    let sql = match app.state.backend {
        Backend::Sqlite => {
            "SELECT m.name, c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' AND m.name <> '_sqlx_migrations'"
        }
        Backend::Postgres => {
            "SELECT CAST(table_name AS TEXT), CAST(column_name AS TEXT) FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name <> '_sqlx_migrations'"
        }
    };
    let rows: Vec<(String, String)> = sqlx::query_as(sql).fetch_all(&app.state.db).await.unwrap();
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (table, column) in rows {
        out.entry(table).or_default().insert(column);
    }
    out
}

/// A table or column added later must be exported, or say why not.
#[tokio::test]
async fn every_column_is_exported_or_has_a_reason() {
    let app = TestApp::spawn().await;
    let listed = columns();
    for (table, stored) in schema(&app).await {
        let known = listed
            .get(table.as_str())
            .unwrap_or_else(|| panic!("the export does not say what it does with table {table}"));
        for column in stored {
            let how = known.iter().find(|(name, _)| *name == column);
            match how {
                Some((_, Omitted(reason))) => assert!(!reason.is_empty()),
                Some((_, At(_))) => {}
                None => panic!("the export does not say what it does with {table}.{column}"),
            }
        }
    }
}

/// Every value at `path`, looking inside arrays.
fn values<'a>(doc: &'a Value, path: &str) -> Vec<&'a Value> {
    let mut found = vec![doc];
    for key in path.split('.') {
        found = found
            .into_iter()
            .flat_map(|value| match value {
                Value::Array(items) => items.iter().collect(),
                other => vec![other],
            })
            .filter_map(|value| value.get(key))
            .collect();
    }
    found
        .into_iter()
        .flat_map(|value| match value {
            Value::Array(items) => items.iter().collect(),
            other => vec![other],
        })
        .collect()
}

/// An account that has done everything the server records sees all of it.
#[tokio::test]
async fn an_export_holds_everything_the_server_stores() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let old = login(&app, "alice", PW, "old phone").await;
    let bob = user(&app, "bob").await;
    user(&app, "mallory").await;

    for package in [key_package(&alice), key_package(&alice)] {
        let stored = app
            .post_bytes("/v1/key-packages", Some(tok(&alice)), &package)
            .await;
        assert_eq!(stored.status(), 201);
    }
    let stored = app
        .client
        .post(app.url("/v1/key-packages"))
        .bearer_auth(tok(&alice))
        .header("x-thrum-key-package-role", "last-resort")
        .body(last_resort_package(&alice))
        .send()
        .await
        .unwrap();
    assert_eq!(stored.status(), 201);

    // Her own group, with an invite she revoked and one still open.
    let own = converse(
        &app,
        tok(&alice),
        json!({ "members": ["bob"], "name": "book club" }),
    )
    .await;
    let invites = format!("/v1/conversations/{own}/invites");
    post(
        &app,
        tok(&alice),
        &invites,
        json!({ "ttl_seconds": 600, "max_uses": 3 }),
    )
    .await;
    let revoked = post(&app, tok(&alice), &invites, json!({})).await;
    post(
        &app,
        tok(&alice),
        &format!("{invites}/revoke"),
        json!({ "token": revoked["token"] }),
    )
    .await;

    // Bob's groups: one she is in and asked to rejoin, one she was removed
    // from.
    let shared = converse(&app, tok(&bob), json!({ "members": ["alice"] })).await;
    let rejoin = app
        .post_bytes(
            &format!("/v1/conversations/{shared}/rejoin"),
            Some(tok(&alice)),
            b"",
        )
        .await;
    assert_eq!(rejoin.status(), 204);
    let left = converse(&app, tok(&bob), json!({ "members": ["alice"] })).await;
    let removed = app
        .delete(
            &format!("/v1/conversations/{left}/members/alice"),
            Some(tok(&bob)),
        )
        .await;
    assert_eq!(removed.status(), 204);

    // Someone new asks her to join, and she asks someone new.
    let carol = user(&app, "carol").await;
    user(&app, "dave").await;
    for (asker, asked) in [(&carol, "alice"), (&alice, "dave")] {
        let body = json!({ "members": [asked] });
        post(&app, tok(asker), "/v1/conversations", body).await;
    }

    let sent = app
        .post_bytes(
            &format!("/v1/conversations/{own}/messages?epoch=0"),
            Some(tok(&alice)),
            b"from alice",
        )
        .await;
    assert_eq!(sent.status(), 201);
    // Read on one of her devices and still queued for the other.
    let received = app
        .post_bytes(
            &format!("/v1/conversations/{shared}/messages"),
            Some(tok(&bob)),
            b"to alice",
        )
        .await;
    let received: Value = received.json().await.unwrap();
    let received = received["id"].as_str().unwrap().to_string();
    assert!(
        thrum_server::messages::mark_delivered(
            &app.state.db,
            &received,
            alice["device_id"].as_str().unwrap(),
        )
        .await
        .unwrap()
    );

    post(
        &app,
        tok(&alice),
        "/v1/blocks",
        json!({ "username": "mallory" }),
    )
    .await;
    let uploaded = app
        .client
        .post(app.url("/v1/blobs"))
        .bearer_auth(tok(&alice))
        .header("x-thrum-blob-id", "a".repeat(32))
        .body(vec![7u8; 11])
        .send()
        .await
        .unwrap();
    assert_eq!(uploaded.status(), 201);
    let ended = app
        .delete(
            &format!("/v1/devices/{}", old["device_id"].as_str().unwrap()),
            Some(tok(&alice)),
        )
        .await;
    assert_eq!(ended.status(), 204);

    let doc = export(&app, tok(&alice)).await;
    assert_eq!(doc["format"], "thrum-export");
    for (table, columns) in columns() {
        for (column, how) in columns {
            if let At(path) = how {
                let shown = values(&doc, path);
                assert!(
                    shown.iter().any(|value| !value.is_null()),
                    "{table}.{column} should be at {path}: {doc:#}"
                );
            }
        }
    }

    // The values are the right ones, and only hers.
    assert_eq!(doc["devices"].as_array().unwrap().len(), 2);
    assert_eq!(doc["key_packages"].as_array().unwrap().len(), 3);
    assert_eq!(doc["key_package_uploads"].as_array().unwrap().len(), 2);
    assert_eq!(doc["removals"][0]["conversation_id"], left.as_str());
    assert_eq!(doc["blocks"][0]["username"], "mallory");
    let invites = doc["invites"].as_array().unwrap();
    assert_eq!(invites.len(), 2);
    assert_eq!(
        invites
            .iter()
            .filter(|invite| invite["revoked_at"].is_null())
            .map(|invite| (&invite["max_uses"], &invite["conversation_id"]))
            .collect::<Vec<_>>(),
        [(&json!(3), &json!(own))]
    );
    let to_her = doc["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|message| message["id"] == received.as_str())
        .expect("the message sent to her");
    assert_eq!(to_her["sender"], "bob");
    let deliveries = to_her["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 2);
    assert_eq!(
        deliveries
            .iter()
            .filter(|delivery| !delivery["delivered_at"].is_null())
            .count(),
        1
    );

    // Bob does not learn that anyone blocked anyone, or see her devices.
    let bobs = export(&app, tok(&bob)).await;
    assert!(bobs["blocks"].as_array().unwrap().is_empty());
    assert!(
        !bobs
            .to_string()
            .contains(alice["device_id"].as_str().unwrap())
    );

    // No secret, and no hash of one.
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT password_hash FROM users UNION ALL SELECT token_hash FROM devices
         UNION ALL SELECT token_hash FROM invites",
    )
    .fetch_all(&app.state.db)
    .await
    .unwrap();
    for hash in hashes.iter().filter(|hash| hash.len() > 8) {
        assert!(!doc.to_string().contains(hash.as_str()));
    }
}
