//! Conversation membership changes on the server side.
//!
//! The MLS layer lives entirely in clients; the server only tracks which
//! users are in a conversation so it can fan payloads out to their devices.
//! The conversation's admin (its creator) decides membership.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Deserialize;
use thrum_core::UserName;

use crate::accounts::lock_account;
use crate::auth;
use crate::error::ApiError;
use crate::routes::conversations::{
    blocked_among, conversation_info, group_too_large, lock_conversation, require_admin,
};
use crate::routes::requests;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AddMembersBody {
    /// Usernames to add to the conversation.
    pub members: Vec<String>,
}

/// `POST /v1/conversations/{conversation_id}/members`: add users to the
/// conversation. Admin only; a block between a newcomer and anyone in the
/// group refuses the add. Someone the admin is new to is asked first (see
/// [`requests`]). Adding someone the admin removed earlier lifts that
/// removal.
pub async fn add_members(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    axum::Json(body): axum::Json<AddMembersBody>,
) -> Result<axum::response::Response, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    require_admin(&state, &conversation_id, authed.user_id).await?;

    let mut added = Vec::new();
    for raw in &body.members {
        let name = UserName::new(raw).map_err(|_| ApiError::bad_request("invalid_username"))?;
        let id =
            sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE lower(username) = lower($1)")
                .bind(name.as_str())
                .fetch_optional(&state.db)
                .await?
                .map(|(id,)| id)
                .ok_or_else(|| ApiError::bad_request("unknown_member"))?;
        if !added.contains(&id) {
            added.push(id);
        }
    }
    // Check blocks, count and insert under the conversation's lock, so
    // overlapping adds and redemptions cannot pass the cap together or
    // bring in two people who block each other.
    // People asked before hold their place, so accepting does not fail.
    let mut tx = state.db.begin().await?;
    if !lock_conversation(&mut tx, &conversation_id).await? {
        return Err(ApiError::not_found());
    }
    if !lock_account(&mut tx, authed.user_id).await? {
        return Err(ApiError::signed_out());
    }
    let current = requests::members_of(&mut tx, &conversation_id).await?;
    let waiting = requests::waiting_for(&mut tx, &conversation_id).await?;
    let newcomers: Vec<i64> = added
        .iter()
        .copied()
        .filter(|id| !current.contains(id))
        .collect();
    blocked_among(&mut tx, &newcomers, &current).await?;
    let places = newcomers.iter().filter(|id| !waiting.contains(id)).count();
    if group_too_large(
        state.cfg.max_group_members,
        current.len() + waiting.len() + places,
    ) {
        return Err(ApiError::bad_request("group_too_large"));
    }
    for user_id in &newcomers {
        sqlx::query(
            "DELETE FROM conversation_removals WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(&conversation_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    let asked = requests::add_or_ask(
        &mut tx,
        &state,
        &conversation_id,
        authed.user_id,
        &newcomers,
    )
    .await?;
    tx.commit().await?;
    requests::announce_requests(&state, &asked).await;

    let info = conversation_info(&state, &conversation_id, authed.user_id).await?;
    Ok((StatusCode::OK, Json(info)).into_response())
}

/// `DELETE /v1/conversations/{conversation_id}/members/{username}`: remove a
/// member. Admin only; the admin cannot remove themselves, so a group never
/// loses its admin through its own commands. For someone who has not answered
/// a request yet, this withdraws it. Removing someone the admin
/// already removed answers `204` again.
pub async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((conversation_id, username)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    require_admin(&state, &conversation_id, authed.user_id).await?;

    let name = UserName::new(&username).map_err(|_| ApiError::bad_request("invalid_username"))?;
    let user_id =
        sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE lower(username) = lower($1)")
            .bind(name.as_str())
            .fetch_optional(&state.db)
            .await?
            .map(|(id,)| id)
            .ok_or_else(ApiError::not_found)?;
    if user_id == authed.user_id {
        return Err(ApiError::bad_request("admin_cannot_leave"));
    }

    // One transaction under the conversation's lock: the member row, their
    // rejoin requests and the removal record change together, so a crash
    // cannot leave the member gone without the record, and an invite
    // redeemed at the same time is checked either before the removal or
    // against its record.
    let mut tx = state.db.begin().await?;
    if !lock_conversation(&mut tx, &conversation_id).await? {
        return Err(ApiError::not_found());
    }
    let removed =
        sqlx::query("DELETE FROM conversation_members WHERE conversation_id = $1 AND user_id = $2")
            .bind(&conversation_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let withdrawn = requests::forget(&mut tx, &conversation_id, user_id).await?;
    if removed == 0 && !withdrawn {
        // Removing someone already removed succeeds again, so a client can
        // retry a removal whose answer it never saw.
        let recorded = sqlx::query_as::<_, (i64,)>(
            "SELECT 1 FROM conversation_removals WHERE conversation_id = $1 AND user_id = $2",
        )
        .bind(&conversation_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        return if recorded.is_some() {
            Ok(StatusCode::NO_CONTENT)
        } else {
            Err(ApiError::not_found())
        };
    }
    sqlx::query(
        "DELETE FROM rejoin_requests WHERE conversation_id = $1
         AND device_id IN (SELECT id FROM devices WHERE user_id = $2)",
    )
    .bind(&conversation_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    // Remember the removal, so an invite cannot undo it; only the admin
    // adding them again does.
    sqlx::query(
        "INSERT INTO conversation_removals (conversation_id, user_id, removed_at)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(&conversation_id)
    .bind(user_id)
    .bind(crate::accounts::now())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    if withdrawn {
        requests::announce_requests(&state, &[user_id]).await;
    }
    Ok(StatusCode::NO_CONTENT)
}
