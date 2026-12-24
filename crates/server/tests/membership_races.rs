//! Membership changes that overlap or fail part way: a removal is one
//! step, and block checks see the members that the change is counted
//! against.

mod common;

use common::{TestApp, accept_requests, login, register};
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
    accept_requests(app).await;
    response.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn invite(app: &TestApp, token: &str, conv: &str) -> String {
    invite_for(app, token, conv, 10).await
}

async fn invite_for(app: &TestApp, token: &str, conv: &str, uses: u32) -> String {
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{conv}/invites")))
        .bearer_auth(token)
        .json(&json!({ "max_uses": uses }))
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
                // Still a member, or removed.
                let answer = redeem(&app, &bob, &link).await;
                assert!([200, 403].contains(&answer), "{answer}");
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
    // Bob knows the admin, so an add makes him a member at once.
    conversation(&app, &admin, &["bob"]).await;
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
        assert!([a, c].contains(&200) && [a, c].contains(&403), "{a} {c}");
    }
}

/// The same for someone new accepting a request.
#[tokio::test]
async fn an_acceptance_and_a_redemption_at_once_respect_blocks() {
    let app = TestApp::spawn().await;
    let admin = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    block(&app, &carol, "bob").await;
    for _ in 0..20 {
        let created = app
            .client
            .post(app.url("/v1/conversations"))
            .bearer_auth(&admin)
            .json(&json!({ "members": ["bob"] }))
            .send()
            .await
            .unwrap();
        let created: Value = created.json().await.unwrap();
        let conv = created["id"].as_str().unwrap().to_string();
        let link = invite(&app, &admin, &conv).await;
        let path = format!("/v1/requests/{conv}/accept");
        let accept = async {
            let answer = app.post_bytes(&path, Some(&bob), b"").await;
            answer.status().as_u16()
        };
        let (b, c) = tokio::join!(accept, redeem(&app, &carol, &link));
        let mut answers = [b, c];
        answers.sort();
        assert_eq!(answers, [200, 403]);
        assert_eq!(members(&app, &conv).await.len(), 2);
        // Bob no longer knows the admin, so the next round asks again.
        assert!([204, 404].contains(&remove(&app, &admin, &conv, "bob").await));
    }
}

/// Ten people redeem a one-use invite at the same moment. One gets in, and
/// the others are told what they would be for a spent invite.
#[tokio::test]
async fn a_one_use_invite_admits_one_of_many_at_once() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let conv = conversation(&app, &alice, &[]).await;
    let mut guests = Vec::new();
    for number in 0..10 {
        guests.push(user(&app, &format!("guest{number}")).await);
    }
    for round in 1..=3 {
        let invite = invite_for(&app, &alice, &conv, 1).await;
        let answers =
            futures_util::future::join_all(guests.iter().map(|guest| redeem(&app, guest, &invite)))
                .await;
        // From the second round on, earlier winners redeem again: they are
        // members already, which spends no use and answers 200.
        let joined = members(&app, &conv).await.len() - 1;
        assert_eq!(joined, round, "one more member per invite: {answers:?}");
        let refused = answers.iter().filter(|status| **status == 404).count();
        let let_in = answers.iter().filter(|status| **status == 200).count();
        assert_eq!(refused + let_in, 10, "{answers:?}");
        assert!((1..=round).contains(&let_in), "{answers:?}");
    }
}
