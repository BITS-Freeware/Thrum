//! Membership changes that overlap or fail part way: a removal is one
//! step, and block checks see the members that the change is counted
//! against.

mod common;

use common::{TestApp, login, register};
use serde_json::{Value, json};
use thrum_server::db::Backend;

const PW: &str = "long enough password";

async fn user(app: &TestApp, name: &str) -> String {
    register(app, name, PW).await;
    login(app, name, PW, "laptop").await["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn conversation(app: &TestApp, token: &str, members: &[&str]) -> String {
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(token)
        .json(&json!({ "members": members, "name": "crew" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    response.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn invite(app: &TestApp, token: &str, conv: &str) -> String {
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{conv}/invites")))
        .bearer_auth(token)
        .json(&json!({ "max_uses": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn redeem(app: &TestApp, token: &str, invite: &str) -> u16 {
    app.client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(token)
        .json(&json!({ "token": invite }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn remove(app: &TestApp, token: &str, conv: &str, who: &str) -> u16 {
    app.delete(
        &format!("/v1/conversations/{conv}/members/{who}"),
        Some(token),
    )
    .await
    .status()
    .as_u16()
}

async fn block(app: &TestApp, token: &str, who: &str) {
    let response = app
        .client
        .post(app.url("/v1/blocks"))
        .bearer_auth(token)
        .json(&json!({ "username": who }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
}

async fn members(app: &TestApp, conv: &str) -> Vec<String> {
    let mut names: Vec<String> = sqlx::query_scalar(
        "SELECT u.username FROM conversation_members m JOIN users u ON u.id = m.user_id
         WHERE m.conversation_id = $1",
    )
    .bind(conv)
    .fetch_all(&app.state.db)
    .await
    .unwrap();
    names.sort();
    names
}

/// A removal that fails after the member row is gone leaves the member in
/// place, so the removed user cannot use an invite in between, and a retry
/// of the removal completes it.
#[tokio::test]
async fn a_removal_that_fails_part_way_changes_nothing() {
    let app = TestApp::spawn().await;
    let admin = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let conv = conversation(&app, &admin, &["bob"]).await;
    let link = invite(&app, &admin, &conv).await;

    // Make the last step of the removal fail.
    match app.state.backend {
        Backend::Sqlite => {
            sqlx::query(
                "CREATE TRIGGER fail_removal BEFORE INSERT ON conversation_removals
                 BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
            )
            .execute(&app.state.db)
            .await
            .unwrap();
        }
        Backend::Postgres => {
            sqlx::query(
                "CREATE FUNCTION fail_removal() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$",
            )
            .execute(&app.state.db)
            .await
            .unwrap();
            sqlx::query(
                "CREATE TRIGGER fail_removal BEFORE INSERT ON conversation_removals
                 FOR EACH ROW EXECUTE FUNCTION fail_removal()",
            )
            .execute(&app.state.db)
            .await
            .unwrap();
        }
    }
    assert_eq!(remove(&app, &admin, &conv, "bob").await, 500);
    assert_eq!(members(&app, &conv).await, ["alice", "bob"]);

    match app.state.backend {
        Backend::Sqlite => sqlx::query("DROP TRIGGER fail_removal"),
        Backend::Postgres => sqlx::query("DROP TRIGGER fail_removal ON conversation_removals"),
    }
    .execute(&app.state.db)
    .await
    .unwrap();
    assert_eq!(remove(&app, &admin, &conv, "bob").await, 204);
    assert_eq!(redeem(&app, &bob, &link).await, 403);
    assert_eq!(members(&app, &conv).await, ["alice"]);
    // A retry whose first answer was lost succeeds again.
    assert_eq!(remove(&app, &admin, &conv, "bob").await, 204);
    // Someone who was never a member is still unknown.
    user(&app, "carol").await;
    assert_eq!(remove(&app, &admin, &conv, "carol").await, 404);
}

/// A removed user redeeming an invite while the admin removes them never
/// ends up a member.
#[tokio::test]
async fn an_invite_redeemed_during_a_removal_does_not_undo_it() {
    let app = TestApp::spawn().await;
    let admin = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    for _ in 0..40 {
        let conv = conversation(&app, &admin, &["bob"]).await;
        let link = invite(&app, &admin, &conv).await;
        let (removed, _) = tokio::join!(remove(&app, &admin, &conv, "bob"), async {
            // Keep trying while the removal runs.
            for _ in 0..5 {
                redeem(&app, &bob, &link).await;
            }
        },);
        assert_eq!(removed, 204);
        assert_eq!(members(&app, &conv).await, ["alice"], "{conv}");
    }
}

/// Two people who block each other redeeming the same invite at once: at
/// most one of them gets in.
#[tokio::test]
async fn overlapping_redemptions_respect_blocks() {
    let app = TestApp::spawn().await;
    let admin = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    block(&app, &bob, "carol").await;
    for _ in 0..20 {
        let conv = conversation(&app, &admin, &[]).await;
        let link = invite(&app, &admin, &conv).await;
        let (b, c) = tokio::join!(redeem(&app, &bob, &link), redeem(&app, &carol, &link));
        let joined = members(&app, &conv).await;
        assert!(
            !(joined.contains(&"bob".to_string()) && joined.contains(&"carol".to_string())),
            "both joined: {b} {c}"
        );
        assert!([b, c].contains(&200) && [b, c].contains(&403), "{b} {c}");
    }
}

/// The same for an admin's add racing an invite.
#[tokio::test]
async fn an_add_and_a_redemption_at_once_respect_blocks() {
    let app = TestApp::spawn().await;
    let admin = user(&app, "alice").await;
    user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    block(&app, &carol, "bob").await;
    for _ in 0..20 {
        let conv = conversation(&app, &admin, &[]).await;
        let link = invite(&app, &admin, &conv).await;
        let add = async {
            app.client
                .post(app.url(&format!("/v1/conversations/{conv}/members")))
                .bearer_auth(&admin)
                .json(&json!({ "members": ["bob"] }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        };
        let (a, c) = tokio::join!(add, redeem(&app, &carol, &link));
        let joined = members(&app, &conv).await;
        assert!(
            !(joined.contains(&"bob".to_string()) && joined.contains(&"carol".to_string())),
            "both joined: {a} {c}"
        );
    }
}
