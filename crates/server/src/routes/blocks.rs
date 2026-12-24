//! Blocking: one user refusing new shared contexts with another.
//!
//! A block prevents creating conversations that would include both users,
//! adding them together, and redeeming each other's invites, and drops the
//! requests the two had waiting for each other. Existing
//! conversations keep working: leaving them would need group-wide MLS
//! changes and MLS already lets the blocked party read only what the group
//! sends.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use thrum_core::UserName;

use crate::auth;
use crate::error::ApiError;
use crate::routes::requests;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct BlockBody {
    pub username: String,
}

/// `POST /v1/blocks`: block a user. Blocking yourself is meaningless.
pub async fn block(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BlockBody>,
) -> Result<StatusCode, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let name =
        UserName::new(&body.username).map_err(|_| ApiError::bad_request("invalid_username"))?;
    let target =
        sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE lower(username) = lower($1)")
            .bind(name.as_str())
            .fetch_optional(&state.db)
            .await?
            .map(|(id,)| id)
            .ok_or_else(ApiError::not_found)?;
    if target == authed.user_id {
        return Err(ApiError::bad_request("cannot_block_self"));
    }
    let mut tx = state.db.begin().await?;
    if !crate::accounts::lock_account(&mut tx, authed.user_id).await? {
        return Err(ApiError::signed_out());
    }
    sqlx::query(
        "INSERT INTO blocks (user_id, blocked_user_id, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(authed.user_id)
    .bind(target)
    .bind(crate::accounts::now())
    .execute(&mut *tx)
    .await
    .map_err(|error| ApiError::if_gone(error, ApiError::not_found()))?;
    let dropped = sqlx::query(
        "DELETE FROM conversation_requests
         WHERE (user_id = $1 AND requested_by = $2) OR (user_id = $2 AND requested_by = $1)",
    )
    .bind(authed.user_id)
    .bind(target)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    if dropped > 0 {
        // Only the caller's devices: the other side is not told of a block.
        requests::announce_requests(&state, &[authed.user_id]).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// A block as the one who made it sees it.
#[derive(Debug, Serialize)]
pub struct BlockInfo {
    pub username: String,
    pub created_at: i64,
}

/// `GET /v1/blocks`: the users the caller blocks, by name. Nobody can ask
/// who blocks them.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<BlockInfo>>, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT u.username, b.created_at FROM blocks b JOIN users u ON u.id = b.blocked_user_id
         WHERE b.user_id = $1 ORDER BY u.username",
    )
    .bind(authed.user_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|(username, created_at)| BlockInfo {
                username,
                created_at,
            })
            .collect(),
    ))
}

/// `DELETE /v1/blocks/{username}`: lift a block.
pub async fn unblock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let name = UserName::new(&username).map_err(|_| ApiError::bad_request("invalid_username"))?;
    let target =
        sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE lower(username) = lower($1)")
            .bind(name.as_str())
            .fetch_optional(&state.db)
            .await?
            .map(|(id,)| id)
            .ok_or_else(ApiError::not_found)?;
    sqlx::query("DELETE FROM blocks WHERE user_id = $1 AND blocked_user_id = $2")
        .bind(authed.user_id)
        .bind(target)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
