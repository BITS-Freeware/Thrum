//! Tests for M4 conversation features: group names, the admin role, invite
//! links and blocking.

mod common;

use common::{TestApp, accept_requests, login, register};
use serde_json::{Value, json};

const PW: &str = "long enough password";

/// Register a user with one device and return the session object.
async fn user(app: &TestApp, name: &str) -> Value {
    register(app, name, PW).await;
    login(app, name, PW, "laptop").await
}

/// `alice` creates a named conversation with the listed members; she is its
/// admin. Returns the conversation id.
async fn conversation(app: &TestApp, alice: &Value, members: &[&str]) -> String {
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(alice["token"].as_str().unwrap())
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

#[tokio::test]
async fn create_records_name_and_admin() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let _bob = user(&app, "bob").await;

    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "members": ["bob"], "name": "  crew  " }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["name"], "crew", "the name is trimmed");
    assert_eq!(body["admin"], "alice");
}

#[tokio::test]
async fn rename_is_admin_only() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let id = conversation(&app, &alice, &["bob"]).await;

    // A member who is not the admin cannot rename.
    let response = app
        .patch(
            &format!("/v1/conversations/{id}/name"),
            Some(bob["token"].as_str().unwrap()),
            &json!({ "name": "bob's crew" }),
        )
        .await;
    assert_eq!(response.status(), 403);

    // The admin can rename; the list then reflects name and admin.
    let response = app
        .patch(
            &format!("/v1/conversations/{id}/name"),
            Some(alice["token"].as_str().unwrap()),
            &json!({ "name": "new crew" }),
        )
        .await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["name"], "new crew");
    assert_eq!(body["admin"], "alice");

    let response = app
        .get("/v1/conversations", Some(alice["token"].as_str().unwrap()))
        .await;
    let list: Vec<Value> = response
        .json::<Value>()
        .await
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    let found = list
        .iter()
        .find(|c| c["id"].as_str() == Some(id.as_str()))
        .unwrap();
    assert_eq!(found["name"], "new crew");
}

#[tokio::test]
async fn rename_rejects_bad_names() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let id = conversation(&app, &alice, &[]).await;

    let long = "x".repeat(300);
    let response = app
        .patch(
            &format!("/v1/conversations/{id}/name"),
            Some(alice["token"].as_str().unwrap()),
            &json!({ "name": long }),
        )
        .await;
    assert_eq!(response.status(), 400);

    let response = app
        .patch(
            &format!("/v1/conversations/{id}/name"),
            Some(alice["token"].as_str().unwrap()),
            &json!({ "name": "bad\u{7}name" }),
        )
        .await;
    assert_eq!(response.status(), 400);

    let response = app
        .patch(
            "/v1/conversations/no-such-conversation/name",
            Some(alice["token"].as_str().unwrap()),
            &json!({ "name": "crew" }),
        )
        .await;
    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn invite_roundtrip() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let dave = user(&app, "dave").await;
    let id = conversation(&app, &alice, &["bob"]).await;

    // A member who is not the admin cannot mint an invite.
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(bob["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    // The admin mints one; carol redeems it and becomes a member.
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let token: String = response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!token.is_empty());

    let response = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(carol["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["id"], id.as_str());
    let members: Vec<String> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap().to_string())
        .collect();
    assert!(members.contains(&"carol".to_string()));

    // A revoked token is dead: redeeming it answers 404.
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let token: String = response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites/revoke")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let response = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(dave["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    let _ = bob;
}

#[tokio::test]
async fn invites_expire_and_honor_a_use_limit() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let dave = user(&app, "dave").await;
    let id = conversation(&app, &alice, &[]).await;

    // The use limit is checked on an invite that cannot expire during the
    // test. Expiry is stored in whole seconds, so a one-second invite can
    // lapse within milliseconds of being made, before both redemptions land.
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "ttl_seconds": 3600, "max_uses": 2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let body: Value = response.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    assert_eq!(body["max_uses"], json!(2));
    assert!(body["expires_at"].as_i64().unwrap() > 0);

    for member in [&bob, &carol] {
        let response = app
            .client
            .post(app.url("/v1/invites/redeem"))
            .bearer_auth(member["token"].as_str().unwrap())
            .json(&json!({ "token": token }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    let response = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(dave["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);

    // Expiry: a one-second invite is gone two seconds later, however the
    // second boundaries fall.
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "ttl_seconds": 1, "max_uses": 5 }))
        .send()
        .await
        .unwrap();
    let token = response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let response = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(dave["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn group_member_cap_is_enforced() {
    let app = TestApp::spawn_with(thrum_server::config::Config {
        max_group_members: 2,
        ..thrum_server::config::Config::default()
    })
    .await;
    let alice = user(&app, "alice").await;
    let _bob = user(&app, "bob").await;
    let _carol = user(&app, "carol").await;
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "members": ["bob", "carol"], "name": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let id = conversation(&app, &alice, &["bob"]).await;
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/members")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "members": ["carol"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
}

#[tokio::test]
async fn blocks_prevent_new_shared_conversations() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let _carol = user(&app, "carol").await;

    let response = app
        .client
        .post(app.url("/v1/blocks"))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "username": "bob" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);

    // Neither side can create a conversation containing both.
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "members": ["bob"], "name": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(bob["token"].as_str().unwrap())
        .json(&json!({ "members": ["alice"], "name": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    // A blocked user cannot redeem the blocker's invites either.
    let id = conversation(&app, &alice, &[]).await;
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let token: String = response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let response = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(bob["token"].as_str().unwrap())
        .json(&json!({ "token": token }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    // Lifting the block restores both paths.
    let response = app
        .delete("/v1/blocks/bob", Some(alice["token"].as_str().unwrap()))
        .await;
    assert_eq!(response.status(), 204);
    let response = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({ "members": ["bob"], "name": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
}

/// Removing a member and revoking an invite are the admin's: another member
/// gets 403, and someone outside the conversation gets the same 404 as for
/// a conversation that does not exist.
#[tokio::test]
async fn only_the_admin_can_remove_members_and_revoke_invites() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let _carol = user(&app, "carol").await;
    let eve = user(&app, "eve").await;
    let id = conversation(&app, &alice, &["bob", "carol"]).await;
    let response = app
        .client
        .post(app.url(&format!("/v1/conversations/{id}/invites")))
        .bearer_auth(alice["token"].as_str().unwrap())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let invite: String = response.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    for (caller, expected) in [(&bob, 403), (&eve, 404)] {
        let token = caller["token"].as_str().unwrap();
        let removed = app
            .delete(
                &format!("/v1/conversations/{id}/members/carol"),
                Some(token),
            )
            .await;
        assert_eq!(removed.status(), expected, "remove");
        let revoked = app
            .client
            .post(app.url(&format!("/v1/conversations/{id}/invites/revoke")))
            .bearer_auth(token)
            .json(&json!({ "token": invite }))
            .send()
            .await
            .unwrap();
        assert_eq!(revoked.status(), expected, "revoke");
    }

    // The invite still works, and carol is still a member.
    let joined = app
        .client
        .post(app.url("/v1/invites/redeem"))
        .bearer_auth(eve["token"].as_str().unwrap())
        .json(&json!({ "token": invite }))
        .send()
        .await
        .unwrap();
    assert_eq!(joined.status(), 200);
    let members = joined.json::<Value>().await.unwrap()["members"].clone();
    assert!(members.as_array().unwrap().iter().any(|m| m == "carol"));
}

/// Two ways left to bring a blocked pair together: the blocker redeeming an
/// invite of the person they blocked, and the admin adding either of them
/// to a conversation the other is in already.
#[tokio::test]
async fn a_block_holds_in_both_directions_for_invites_and_adds() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let token = |session: &Value| session["token"].as_str().unwrap().to_string();
    let post = async |session: &Value, path: &str, body: Value| {
        app.client
            .post(app.url(path))
            .bearer_auth(token(session))
            .json(&body)
            .send()
            .await
            .unwrap()
    };
    let blocked = post(&alice, "/v1/blocks", json!({ "username": "bob" })).await;
    assert_eq!(blocked.status(), 204);

    let of_bob = conversation(&app, &bob, &[]).await;
    let path = format!("/v1/conversations/{of_bob}/invites");
    let invite: Value = post(&bob, &path, json!({})).await.json().await.unwrap();
    let redeem = async || {
        let body = json!({ "token": invite["token"] });
        post(&alice, "/v1/invites/redeem", body).await.status()
    };
    assert_eq!(redeem().await, 403, "the blocker redeems a blocked invite");

    // Carol, whom nobody blocked, brings them together or tries to.
    let with_alice = conversation(&app, &carol, &["alice"]).await;
    let with_bob = conversation(&app, &carol, &["bob"]).await;
    for (conversation, newcomer) in [(&with_alice, "bob"), (&with_bob, "alice")] {
        let path = format!("/v1/conversations/{conversation}/members");
        let response = post(&carol, &path, json!({ "members": [newcomer] })).await;
        assert_eq!(response.status(), 403, "adding {newcomer}");
    }
    let empty = conversation(&app, &carol, &[]).await;
    let path = format!("/v1/conversations/{empty}/members");
    let response = post(&carol, &path, json!({ "members": ["alice", "bob"] })).await;
    assert_eq!(response.status(), 403, "adding both at once");

    // Lifting it opens every way again.
    let response = app.delete("/v1/blocks/bob", Some(&token(&alice))).await;
    assert_eq!(response.status(), 204);
    assert_eq!(redeem().await, 200, "the invite was not spent meanwhile");
    let response = post(&carol, &path, json!({ "members": ["alice", "bob"] })).await;
    assert!(response.status().is_success());
}
