//! Requests to join a conversation: someone new to a user asks first.
//!
//! The admin of a conversation adds people by name. Someone who already
//! shares a conversation that one of the two runs joins at once; anyone else
//! gets a request and becomes a member only by accepting it (decision
//! 0026). Until then the server delivers nothing to them, and tells them
//! only who asks and how many people are in the conversation.

use std::collections::{BTreeSet, HashSet};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use thrum_core::protocol::ServerFrame;

use crate::auth;
use crate::error::ApiError;
use crate::messages::INSERT_MEMBER;
use crate::routes::conversations::{
    blocked_among, conversation_info, group_too_large, lock_conversation,
};
use crate::state::AppState;

/// A request as the person asked sees it. The conversation's name is left
/// out: whoever asks chose it, and it would reach them unasked.
#[derive(Debug, Serialize)]
pub struct RequestInfo {
    pub conversation_id: String,
    /// Username of the person who asks.
    pub from: String,
    /// How many members the conversation has now.
    pub members: i64,
    pub requested_at: i64,
}

/// `GET /v1/requests`: the requests waiting for the caller, oldest first.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<RequestInfo>>, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let rows = sqlx::query_as::<_, (String, String, i64, i64)>(
        "SELECT r.conversation_id, u.username, r.requested_at,
                (SELECT COUNT(*) FROM conversation_members m
                 WHERE m.conversation_id = r.conversation_id)
         FROM conversation_requests r JOIN users u ON u.id = r.requested_by
         WHERE r.user_id = $1 ORDER BY r.requested_at, r.conversation_id",
    )
    .bind(authed.user_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(conversation_id, from, requested_at, members)| RequestInfo {
                    conversation_id,
                    from,
                    members,
                    requested_at,
                },
            )
            .collect(),
    ))
}

/// `POST /v1/requests/{conversation_id}/accept`: become a member. A block
/// made since the request, or a full conversation, refuses it. Accepting
/// again as a member answers the same, so a client can retry.
pub async fn accept(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    accept_for(&state, &conversation_id, authed.user_id).await?;
    Ok(Json(
        conversation_info(&state, &conversation_id, authed.user_id).await?,
    ))
}

/// Accept the request of `user_id` for a conversation.
pub async fn accept_for(
    state: &AppState,
    conversation_id: &str,
    user_id: i64,
) -> Result<(), ApiError> {
    let mut tx = state.db.begin().await?;
    if !lock_conversation(&mut tx, conversation_id).await? {
        return Err(ApiError::not_found());
    }
    let current = members_of(&mut tx, conversation_id).await?;
    if current.contains(&user_id) {
        return Ok(());
    }
    if !forget(&mut tx, conversation_id, user_id).await? {
        return Err(ApiError::not_found());
    }
    blocked_among(&mut tx, &[user_id], &current).await?;
    // The request held a place, but the operator may have lowered the cap.
    if group_too_large(state.cfg.max_group_members, current.len() + 1) {
        return Err(ApiError::bad_request("group_too_large"));
    }
    sqlx::query(INSERT_MEMBER)
        .bind(conversation_id)
        .bind(user_id)
        .bind(crate::accounts::now())
        .execute(&mut *tx)
        .await
        .map_err(|error| ApiError::if_gone(error, ApiError::signed_out()))?;
    tx.commit().await?;
    announce_requests(state, &[user_id]).await;
    announce_newcomer(state, conversation_id, user_id).await;
    Ok(())
}

/// `POST /v1/requests/{conversation_id}/decline`: turn a request down. The
/// server forgets it and tells nobody else; the admin no longer sees it
/// waiting the next time they look.
/// Declining what is not there answers the same, so a client can retry.
pub async fn decline(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let mut conn = state.db.acquire().await?;
    let declined = forget(&mut conn, &conversation_id, authed.user_id).await?;
    drop(conn);
    if declined {
        announce_requests(&state, &[authed.user_id]).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Bring `newcomers` into a conversation for its admin: those who know the
/// admin become members, and the others get a request. Returns the user ids
/// of the ones asked now. Runs in the transaction that holds the
/// conversation's lock (or creates it), after the block check.
pub(crate) async fn add_or_ask(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    state: &AppState,
    conversation_id: &str,
    admin_id: i64,
    newcomers: &[i64],
) -> Result<Vec<i64>, ApiError> {
    // A newcomer whose account is deleted meanwhile is unknown.
    let gone = |error| ApiError::if_gone(error, ApiError::bad_request("unknown_member"));
    let known = who_know(tx, admin_id, newcomers).await?;
    let now = crate::accounts::now();
    let mut asked = Vec::new();
    for user_id in newcomers {
        if known.contains(user_id) {
            forget(tx, conversation_id, *user_id).await?;
            sqlx::query(INSERT_MEMBER)
                .bind(conversation_id)
                .bind(user_id)
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(gone)?;
            continue;
        }
        let new = sqlx::query(
            "INSERT INTO conversation_requests
                (conversation_id, user_id, requested_by, requested_at)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(conversation_id)
        .bind(user_id)
        .bind(admin_id)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(gone)?
        .rows_affected();
        if new > 0 {
            asked.push(*user_id);
        }
    }
    let cap = i64::from(state.cfg.max_waiting_requests_per_account);
    if cap > 0 && !asked.is_empty() {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversation_requests WHERE requested_by = $1",
        )
        .bind(admin_id)
        .fetch_one(&mut **tx)
        .await?;
        if waiting > cap {
            return Err(ApiError::bad_request("too_many_requests_waiting"));
        }
    }
    Ok(asked)
}

/// Those of `candidates` who know `admin_id`: they share a conversation that
/// one of the two runs. Being in somebody else's conversation together is
/// not enough, or joining one large group would let a stranger add everyone
/// in it.
async fn who_know(
    conn: &mut sqlx::AnyConnection,
    admin_id: i64,
    candidates: &[i64],
) -> Result<HashSet<i64>, sqlx::Error> {
    let shared: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT other.user_id FROM conversation_members own
         JOIN conversation_members other ON other.conversation_id = own.conversation_id
         JOIN conversations c ON c.id = own.conversation_id
         WHERE own.user_id = $1 AND other.user_id <> $1
           AND (c.owner_user_id = $1 OR c.owner_user_id = other.user_id)",
    )
    .bind(admin_id)
    .fetch_all(&mut *conn)
    .await?;
    Ok(shared
        .into_iter()
        .filter(|id| candidates.contains(id))
        .collect())
}

/// Delete a request; true when there was one.
pub(crate) async fn forget(
    conn: &mut sqlx::AnyConnection,
    conversation_id: &str,
    user_id: i64,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query(
            "DELETE FROM conversation_requests WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(conversation_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected()
            > 0,
    )
}

/// The user ids in a conversation.
pub(crate) async fn members_of(
    conn: &mut sqlx::AnyConnection,
    conversation_id: &str,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT user_id FROM conversation_members WHERE conversation_id = $1")
        .bind(conversation_id)
        .fetch_all(&mut *conn)
        .await
}

/// The user ids a conversation waits for.
pub(crate) async fn waiting_for(
    conn: &mut sqlx::AnyConnection,
    conversation_id: &str,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT user_id FROM conversation_requests WHERE conversation_id = $1")
        .bind(conversation_id)
        .fetch_all(&mut *conn)
        .await
}

/// Tell the connected devices of these users that the requests waiting for
/// them changed (one came, was withdrawn, or was answered on another device),
/// or that they became or stopped being an admin.
/// The others see it the next time they look.
pub(crate) async fn announce_requests(state: &AppState, users: &[i64]) {
    for user_id in users {
        if let Ok(devices) = devices_of(state, *user_id).await {
            state.hub.broadcast(&devices, &ServerFrame::Changed);
        }
    }
}

/// Tell one member that is connected to sync, so that the newcomer's
/// devices are let into the group now and not whenever someone next looks.
pub(crate) async fn announce_newcomer(state: &AppState, conversation_id: &str, newcomer: i64) {
    if let Some(device) = member_online(state, conversation_id, Some(newcomer)).await {
        state.hub.broadcast(&[device], &ServerFrame::Changed);
    }
}

/// Tell one connected member of each of these conversations to sync, so that
/// a device that was signed out, or the devices of a deleted account, leave
/// the groups now and not whenever someone next looks.
pub(crate) async fn announce_departure(state: &AppState, conversations: &[String]) {
    let mut devices = BTreeSet::new();
    for conversation_id in conversations {
        devices.extend(member_online(state, conversation_id, None).await);
    }
    let devices: Vec<String> = devices.into_iter().collect();
    state.hub.broadcast(&devices, &ServerFrame::Changed);
}

/// A connected device that can change the group of a conversation: the
/// admin's if possible, and otherwise that of whoever joined first. One is
/// enough, and more would only race each other for the epoch. If nobody is
/// connected, the next member to sync does what there is to do.
async fn member_online(
    state: &AppState,
    conversation_id: &str,
    except: Option<i64>,
) -> Option<String> {
    let devices: Vec<(i64, String)> = sqlx::query_as(
        "SELECT m.user_id, d.id FROM conversation_members m
         JOIN conversations c ON c.id = m.conversation_id
         JOIN devices d ON d.user_id = m.user_id AND d.revoked_at IS NULL
         WHERE m.conversation_id = $1
         ORDER BY CASE WHEN m.user_id = c.owner_user_id THEN 0 ELSE 1 END, m.join_seq,
                  d.created_at, d.id",
    )
    .bind(conversation_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    devices
        .into_iter()
        .find(|(user, device)| Some(*user) != except && state.hub.is_connected(device))
        .map(|(_, device)| device)
}

/// The conversations this user is in.
pub(crate) async fn conversations_of<'a>(
    db: impl sqlx::Executor<'a, Database = sqlx::Any>,
    user_id: i64,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT conversation_id FROM conversation_members WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(db)
        .await
}

async fn devices_of(state: &AppState, user_id: i64) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM devices WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
}
