//! Someone new to a user asks before they share a conversation (decision
//! 0026).

mod common;

use std::time::Duration;

use common::{TestApp, login, register};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use thrum_core::protocol::{ClientFrame, ServerFrame};
use thrum_server::config::Config;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const PW: &str = "long enough password";

/// Register and log in; returns the session token.
async fn user(app: &TestApp, name: &str) -> String {
    register(app, name, PW).await;
    login(app, name, PW, "laptop").await["token"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn call(app: &TestApp, method: &str, path: &str, token: &str, body: Value) -> (u16, Value) {
    let response = app
        .client
        .request(method.parse().unwrap(), app.url(path))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn create(app: &TestApp, token: &str, members: &[&str]) -> (u16, Value) {
    let body = json!({ "members": members, "name": "buy my pills" });
    call(app, "POST", "/v1/conversations", token, body).await
}

/// Create a conversation and return its id.
async fn created(app: &TestApp, token: &str, members: &[&str]) -> String {
    let (status, body) = create(app, token, members).await;
    assert_eq!(status, 201, "{body}");
    body["id"].as_str().unwrap().to_string()
}

async fn add(app: &TestApp, token: &str, conversation: &str, member: &str) -> (u16, Value) {
    let path = format!("/v1/conversations/{conversation}/members");
    call(app, "POST", &path, token, json!({ "members": [member] })).await
}

async fn answer(app: &TestApp, token: &str, conversation: &str, how: &str) -> (u16, Value) {
    let path = format!("/v1/requests/{conversation}/{how}");
    call(app, "POST", &path, token, json!({})).await
}

async fn withdraw(app: &TestApp, token: &str, conversation: &str, member: &str) -> u16 {
    let path = format!("/v1/conversations/{conversation}/members/{member}");
    call(app, "DELETE", &path, token, json!({})).await.0
}

async fn block(app: &TestApp, token: &str, who: &str) {
    let body = json!({ "username": who });
    assert_eq!(call(app, "POST", "/v1/blocks", token, body).await.0, 204);
}

async fn get(app: &TestApp, token: &str, path: &str) -> Value {
    let (status, body) = call(app, "GET", path, token, json!({})).await;
    assert_eq!(status, 200, "{path}");
    body
}

async fn requests(app: &TestApp, token: &str) -> Vec<Value> {
    get(app, token, "/v1/requests")
        .await
        .as_array()
        .unwrap()
        .clone()
}

/// One conversation as the holder of `token` sees it.
async fn seen(app: &TestApp, token: &str, conversation: &str) -> Value {
    let list = get(app, token, "/v1/conversations").await;
    let found = list.as_array().unwrap().iter();
    let mut found = found.filter(|entry| entry["id"] == conversation);
    found.next().cloned().unwrap_or(Value::Null)
}

async fn send(app: &TestApp, token: &str, conversation: &str, payload: &[u8]) -> u16 {
    let path = format!("/v1/conversations/{conversation}/messages");
    app.post_bytes(&path, Some(token), payload)
        .await
        .status()
        .as_u16()
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect, and read until the server has sent the queue.
async fn connect(app: &TestApp, token: &str) -> (Ws, Vec<ServerFrame>) {
    let url = format!("{}/v1/ws", app.base.replacen("http://", "ws://", 1));
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let token = token.to_string();
    let auth = serde_json::to_string(&ClientFrame::Auth { token }).unwrap();
    ws.send(WsMessage::text(auth)).await.unwrap();
    let mut queue = Vec::new();
    loop {
        match next(&mut ws).await.expect("the queue ends") {
            ServerFrame::CaughtUp => return (ws, queue),
            ServerFrame::AuthOk { .. } => {}
            frame => queue.push(frame),
        }
    }
}

/// The next frame, or `None` when nothing comes for a while.
async fn next(ws: &mut Ws) -> Option<ServerFrame> {
    let wait = Duration::from_millis(500);
    while let Ok(Some(Ok(message))) = tokio::time::timeout(wait, ws.next()).await {
        if let WsMessage::Text(text) = message {
            return Some(serde_json::from_str(&text).expect("frame"));
        }
    }
    None
}

#[tokio::test]
async fn nothing_reaches_someone_new_before_they_accept() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let (mut alices, _) = connect(&app, &alice).await;
    let (mut bobs, _) = connect(&app, &bob).await;

    let (status, conversation) = create(&app, &alice, &["bob"]).await;
    assert_eq!(status, 201);
    assert_eq!(conversation["members"], json!(["alice"]));
    assert_eq!(conversation["pending"], json!(["bob"]));
    let id = conversation["id"].as_str().unwrap();

    // Bob's device hears that something changed, and finds out who asks. The
    // name of the conversation, which the asker chose, is not in it.
    assert_eq!(next(&mut bobs).await, Some(ServerFrame::Changed));
    let waiting = requests(&app, &bob).await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["conversation_id"], id);
    assert_eq!(waiting[0]["from"], "alice");
    assert_eq!(waiting[0]["members"], 1);
    assert_eq!(waiting[0].as_object().unwrap().len(), 4, "{waiting:?}");
    assert_eq!(get(&app, &bob, "/v1/conversations").await, json!([]));

    // Messages go past him, and he can send none.
    assert_eq!(send(&app, &alice, id, b"before").await, 201);
    assert_eq!(next(&mut bobs).await, None);
    assert_eq!(send(&app, &bob, id, b"hello?").await, 404);
    let rejoin = format!("/v1/conversations/{id}/rejoin");
    assert_eq!(call(&app, "POST", &rejoin, &bob, json!({})).await.0, 404);

    // Once he accepts he is a member, and Alice's device hears of it, so it
    // can let his devices into the group.
    let (status, accepted) = answer(&app, &bob, id, "accept").await;
    assert_eq!(status, 200);
    assert_eq!(accepted["members"], json!(["alice", "bob"]));
    assert_eq!(accepted["name"], "buy my pills");
    assert_eq!(next(&mut alices).await, Some(ServerFrame::Changed));
    // His own devices hear it too, so none goes on showing the request.
    assert_eq!(next(&mut bobs).await, Some(ServerFrame::Changed));
    assert_eq!(seen(&app, &alice, id).await["pending"], json!([]));
    assert!(requests(&app, &bob).await.is_empty());
    assert_eq!(send(&app, &alice, id, b"after").await, 201);
    match next(&mut bobs).await {
        Some(ServerFrame::Message { payload_base64, .. }) => {
            assert_eq!(
                payload_base64,
                thrum_core::protocol::encode_payload(b"after")
            );
        }
        other => panic!("{other:?}"),
    }
    drop(bobs);
    let (_, queue) = connect(&app, &bob).await;
    assert_eq!(queue.len(), 1, "what was sent before is not his: {queue:?}");
    // A retry after a lost answer.
    assert_eq!(answer(&app, &bob, id, "accept").await.0, 200);
}

#[tokio::test]
async fn a_declined_request_leaves_nothing_behind() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let id = created(&app, &alice, &["bob"]).await;
    let (mut alices, _) = connect(&app, &alice).await;

    assert_eq!(answer(&app, &bob, &id, "decline").await.0, 204);
    assert_eq!(answer(&app, &bob, &id, "decline").await.0, 204, "a retry");
    assert_eq!(answer(&app, &bob, &id, "accept").await.0, 404);
    assert!(requests(&app, &bob).await.is_empty());
    assert_eq!(seen(&app, &alice, &id).await["pending"], json!([]));
    assert_eq!(next(&mut alices).await, None, "nobody tells alice");
    let kept: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM conversation_requests)
              + (SELECT COUNT(*) FROM conversation_removals)
              + (SELECT COUNT(*) FROM blocks)",
    )
    .fetch_one(&app.state.db)
    .await
    .unwrap();
    assert_eq!(kept, 0);

    // She can ask again. Blocking her ends that, and drops what waits.
    let (status, again) = add(&app, &alice, &id, "bob").await;
    assert_eq!((status, &again["pending"]), (200, &json!(["bob"])));
    block(&app, &bob, "alice").await;
    assert!(requests(&app, &bob).await.is_empty());
    assert_eq!(add(&app, &alice, &id, "bob").await.0, 403);
}

#[tokio::test]
async fn only_someone_you_share_your_own_or_their_conversation_with_is_not_new() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let dave = user(&app, "dave").await;
    let id = created(&app, &alice, &["bob", "carol"]).await;
    for token in [&bob, &carol] {
        assert_eq!(answer(&app, token, &id, "accept").await.0, 200);
    }

    // Bob accepted Alice, so she can add him, and he her.
    let (_, second) = create(&app, &alice, &["bob"]).await;
    assert_eq!(second["members"], json!(["alice", "bob"]));
    let (_, his) = create(&app, &bob, &["alice"]).await;
    assert_eq!(his["members"], json!(["alice", "bob"]));

    // Carol is in Alice's conversation with him. He never let her in.
    let (_, hers) = create(&app, &carol, &["bob"]).await;
    assert_eq!(hers["members"], json!(["carol"]));
    assert_eq!(hers["pending"], json!(["bob"]));

    // Dave uses an invite of Alice's, which is his own doing.
    let path = format!("/v1/conversations/{id}/invites");
    let (_, invite) = call(&app, "POST", &path, &alice, json!({})).await;
    let body = json!({ "token": invite["token"] });
    let (status, _) = call(&app, "POST", "/v1/invites/redeem", &dave, body).await;
    assert_eq!(status, 200);
    let (_, with_dave) = create(&app, &alice, &["dave"]).await;
    assert_eq!(with_dave["members"], json!(["alice", "dave"]));

    // Only the admin sees who has not answered.
    user(&app, "erin").await;
    assert_eq!(add(&app, &alice, &id, "erin").await.0, 200);
    assert_eq!(seen(&app, &alice, &id).await["pending"], json!(["erin"]));
    assert_eq!(seen(&app, &bob, &id).await["pending"], json!([]));
}

#[tokio::test]
async fn an_admin_can_withdraw_a_request_and_must_ask_again_after_a_removal() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let id = created(&app, &alice, &["bob"]).await;
    let path = format!("/v1/conversations/{id}/invites");
    let (_, invite) = call(&app, "POST", &path, &alice, json!({})).await;

    assert_eq!(withdraw(&app, &alice, &id, "bob").await, 204);
    assert_eq!(withdraw(&app, &alice, &id, "bob").await, 204, "a retry");
    assert!(requests(&app, &bob).await.is_empty());
    assert_eq!(answer(&app, &bob, &id, "accept").await.0, 404);
    // As after a removal, an invite does not undo it.
    let body = json!({ "token": invite["token"] });
    let (status, _) = call(&app, "POST", "/v1/invites/redeem", &bob, body.clone()).await;
    assert_eq!(status, 403);

    // Asked again, he may answer with the invite. The request goes with it.
    assert_eq!(add(&app, &alice, &id, "bob").await.0, 200);
    let (status, _) = call(&app, "POST", "/v1/invites/redeem", &bob, body).await;
    assert_eq!(status, 200);
    assert!(requests(&app, &bob).await.is_empty());

    // Removed from the only conversation they shared, he is asked again.
    assert_eq!(withdraw(&app, &alice, &id, "bob").await, 204);
    let (_, again) = add(&app, &alice, &id, "bob").await;
    assert_eq!(again["members"], json!(["alice"]));
    assert_eq!(again["pending"], json!(["bob"]));

    // Her account goes, and her request with it.
    let body = json!({ "password": PW });
    assert_eq!(
        call(&app, "DELETE", "/v1/account", &alice, body).await.0,
        204
    );
    assert!(requests(&app, &bob).await.is_empty());
}

/// Every device of the user learns that a request is gone, however it went.
#[tokio::test]
async fn all_devices_hear_that_a_request_is_gone() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let id = created(&app, &alice, &[]).await;
    let path = format!("/v1/conversations/{id}/invites");
    let (_, invite) = call(&app, "POST", &path, &alice, json!({})).await;
    let (mut bobs, _) = connect(&app, &bob).await;
    for way in ["withdraw", "decline", "block", "invite"] {
        assert_eq!(add(&app, &alice, &id, "bob").await.0, 200, "{way}");
        assert_eq!(next(&mut bobs).await, Some(ServerFrame::Changed), "{way}");
        match way {
            "withdraw" => assert_eq!(withdraw(&app, &alice, &id, "bob").await, 204),
            "decline" => assert_eq!(answer(&app, &bob, &id, "decline").await.0, 204),
            "block" => {
                block(&app, &bob, "alice").await;
                let blocks = get(&app, &bob, "/v1/blocks").await;
                assert_eq!(blocks[0]["username"], "alice");
                assert_eq!(get(&app, &alice, "/v1/blocks").await, json!([]));
                call(&app, "DELETE", "/v1/blocks/alice", &bob, json!({})).await;
            }
            _ => {
                let body = json!({ "token": invite["token"] });
                let redeemed = call(&app, "POST", "/v1/invites/redeem", &bob, body).await;
                assert_eq!(redeemed.0, 200);
            }
        }
        assert_eq!(next(&mut bobs).await, Some(ServerFrame::Changed), "{way}");
        assert!(requests(&app, &bob).await.is_empty(), "{way}");
    }
}

/// The block between the two is checked again when the answer comes, and so
/// is one between the newcomer and anyone else in the conversation.
#[tokio::test]
async fn a_block_made_since_the_request_refuses_the_answer() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let id = created(&app, &alice, &["bob", "carol"]).await;
    assert_eq!(answer(&app, &carol, &id, "accept").await.0, 200);
    block(&app, &bob, "carol").await;
    let (status, body) = answer(&app, &bob, &id, "accept").await;
    assert_eq!((status, &body["error"]), (403, &json!("blocked")));
    assert_eq!(seen(&app, &alice, &id).await["pending"], json!(["bob"]));
    let lifted = call(&app, "DELETE", "/v1/blocks/carol", &bob, json!({})).await;
    assert_eq!(lifted.0, 204);
    assert_eq!(answer(&app, &bob, &id, "accept").await.0, 200);
}

#[tokio::test]
async fn waiting_requests_are_capped_and_hold_their_place() {
    let app = TestApp::spawn_with(Config {
        max_waiting_requests_per_account: 3,
        max_group_members: 3,
        ..Config::default()
    })
    .await;
    let alice = user(&app, "alice").await;
    let mut others = Vec::new();
    for name in ["bob", "carol", "dave", "erin", "frank"] {
        others.push(user(&app, name).await);
    }

    // Two asked and one member fill a conversation of three.
    let full = created(&app, &alice, &["bob", "carol"]).await;
    let (status, body) = add(&app, &alice, &full, "dave").await;
    assert_eq!((status, &body["error"]), (400, &json!("group_too_large")));
    // Asking someone again takes no second place.
    assert_eq!(add(&app, &alice, &full, "bob").await.0, 200);
    for token in &others[..2] {
        assert_eq!(answer(&app, token, &full, "accept").await.0, 200);
    }

    // Overlapping requests cannot pass the cap together, and one that would
    // pass it leaves nothing behind.
    let many = ["dave", "erin", "frank", "dave", "erin", "frank"];
    let members: Vec<[&str; 1]> = many.iter().map(|name| [*name]).collect();
    let answers =
        futures_util::future::join_all(members.iter().map(|asked| create(&app, &alice, asked)))
            .await;
    let (made, refused): (Vec<_>, Vec<_>) =
        answers.into_iter().partition(|(status, _)| *status == 201);
    assert_eq!((made.len(), refused.len()), (3, 3));
    for (status, body) in refused {
        assert_eq!(status, 400);
        assert_eq!(body["error"], "too_many_requests_waiting");
    }
    let list = get(&app, &alice, "/v1/conversations").await;
    assert_eq!(list.as_array().unwrap().len(), 1 + 3);

    // An answer makes room, and people she knows are not counted.
    let id = made[0].1["id"].as_str().unwrap();
    let asked = made[0].1["pending"][0].as_str().unwrap();
    let index = many.iter().position(|name| *name == asked).unwrap();
    assert_eq!(answer(&app, &others[2 + index], id, "decline").await.0, 204);
    assert_eq!(create(&app, &alice, &["bob", "carol"]).await.0, 201);
    assert_eq!(create(&app, &alice, &[asked]).await.0, 201);
}

/// The admin takes the request back while it is being accepted. Whichever
/// comes first, the person is not a member afterwards.
#[tokio::test]
async fn an_acceptance_does_not_survive_a_withdrawal() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    for _ in 0..30 {
        let id = created(&app, &alice, &["bob"]).await;
        let (removed, (accepted, _)) = tokio::join!(
            withdraw(&app, &alice, &id, "bob"),
            answer(&app, &bob, &id, "accept")
        );
        assert_eq!(removed, 204);
        assert!([200, 404].contains(&accepted), "{accepted}");
        assert_eq!(seen(&app, &alice, &id).await["members"], json!(["alice"]));
        assert_eq!(answer(&app, &bob, &id, "accept").await.0, 404);
    }
}

/// A device that is signed out, and the devices of a deleted account, stay
/// in the encrypted group until a member takes them out. One member who is
/// connected is told at once, the admin first.
#[tokio::test]
async fn a_member_who_is_connected_hears_that_a_device_or_an_account_is_gone() {
    let app = TestApp::spawn().await;
    let alice = user(&app, "alice").await;
    let bob = user(&app, "bob").await;
    let carol = user(&app, "carol").await;
    let id = created(&app, &alice, &["bob", "carol"]).await;
    for token in [&bob, &carol] {
        assert_eq!(answer(&app, token, &id, "accept").await.0, 200);
    }
    let (mut alices, _) = connect(&app, &alice).await;
    let (mut carols, _) = connect(&app, &carol).await;

    // Bob signs out on one device, and revokes another. Revoking it again
    // changes nothing.
    let phone = login(&app, "bob", PW, "phone").await;
    let tablet = login(&app, "bob", PW, "tablet").await;
    let phone = phone["token"].as_str().unwrap();
    assert_eq!(
        call(&app, "DELETE", "/v1/sessions/current", phone, json!({}))
            .await
            .0,
        204
    );
    assert_eq!(next(&mut alices).await, Some(ServerFrame::Changed));
    let path = format!("/v1/devices/{}", tablet["device_id"].as_str().unwrap());
    assert_eq!(call(&app, "DELETE", &path, &bob, json!({})).await.0, 204);
    assert_eq!(next(&mut alices).await, Some(ServerFrame::Changed));
    assert_eq!(call(&app, "DELETE", &path, &bob, json!({})).await.0, 204);
    assert_eq!(next(&mut alices).await, None);

    // He deletes his account.
    let password = json!({ "password": PW });
    let gone = call(&app, "DELETE", "/v1/account", &bob, password.clone()).await;
    assert_eq!(gone.0, 204);
    assert_eq!(next(&mut alices).await, Some(ServerFrame::Changed));
    assert_eq!(
        seen(&app, &alice, &id).await["members"],
        json!(["alice", "carol"])
    );
    assert_eq!(next(&mut carols).await, None, "one member is enough");

    // With the admin gone, it is carol's turn.
    let gone = call(&app, "DELETE", "/v1/account", &alice, password).await;
    assert_eq!(gone.0, 204);
    assert_eq!(next(&mut carols).await, Some(ServerFrame::Changed));
    assert_eq!(seen(&app, &carol, &id).await["members"], json!(["carol"]));
}
