//! Conversation endpoints: create, list, rename, send.

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thrum_core::UserName;
use thrum_core::protocol::ServerFrame;
use thrum_core::roster::MAX_REJOINED;

use crate::auth;
use crate::error::ApiError;
use crate::frames::encode_payload;
use crate::messages::{self, CommitExtras, MlsEpoch};
use crate::routes::requests;
use crate::state::AppState;

/// Longest group name a server accepts.
pub const MAX_NAME_BYTES: usize = 256;

#[derive(Debug, Deserialize)]
pub struct CreateConversationBody {
    /// Usernames to include besides the caller.
    pub members: Vec<String>,
    /// Optional group name, visible to the server as routing metadata.
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct ConversationInfo {
    pub id: String,
    pub name: String,
    /// Username of the conversation admin (the creator).
    pub admin: String,
    pub members: Vec<String>,
    /// People asked to join who have not answered (decision 0026). Only the
    /// admin sees them.
    pub pending: Vec<String>,
    /// The group's epoch as far as the server knows it: the one after the
    /// last commit it took with `commit_epoch` (decision 0018), or `None`
    /// before the first. A device whose group is behind it has missed
    /// commits, for example because it was removed and added again.
    pub epoch: Option<i64>,
    /// Username of whoever sent that commit, or `None` when it is not known
    /// or their account is gone.
    pub last_commit_by: Option<String>,
    /// Active devices of members that asked to be welcomed again, oldest
    /// request first (decision 0020).
    pub rejoin: Vec<String>,
}

/// `POST /v1/conversations`: create a conversation with the caller as its
/// admin and the listed members. Those the caller is new to are asked
/// first (see [`requests`]). A block between any two of them refuses the
/// creation.
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateConversationBody>,
) -> Result<impl IntoResponse, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let name = validate_name(&body.name)?;
    let mut member_ids = Vec::new();
    for raw in &body.members {
        let name_part =
            UserName::new(raw).map_err(|_| ApiError::bad_request("invalid_username"))?;
        let id =
            sqlx::query_as::<_, (i64,)>("SELECT id FROM users WHERE lower(username) = lower($1)")
                .bind(name_part.as_str())
                .fetch_optional(&state.db)
                .await?
                .map(|(id,)| id)
                .ok_or_else(|| ApiError::bad_request("unknown_member"))?;
        if id != authed.user_id {
            member_ids.push(id);
        }
    }
    member_ids.sort_unstable();
    member_ids.dedup();
    let mut everyone = member_ids.clone();
    everyone.push(authed.user_id);
    // The conversation does not exist until this request creates it, so no
    // other membership change can overlap this check.
    let mut conn = state.db.acquire().await?;
    blocked_among(&mut conn, &everyone, &[]).await?;
    drop(conn);
    if group_too_large(state.cfg.max_group_members, member_ids.len() + 1) {
        return Err(ApiError::bad_request("group_too_large"));
    }
    let mut tx = state.db.begin().await?;
    if !crate::accounts::lock_account(&mut tx, authed.user_id).await? {
        return Err(ApiError::signed_out());
    }
    let conversation_id = messages::create_conversation(&mut tx, authed.user_id, &name).await?;
    let asked = requests::add_or_ask(
        &mut tx,
        &state,
        &conversation_id,
        authed.user_id,
        &member_ids,
    )
    .await?;
    tx.commit().await?;
    requests::announce_requests(&state, &asked).await;
    Ok((
        StatusCode::CREATED,
        Json(conversation_info(&state, &conversation_id, authed.user_id).await?),
    ))
}

/// `PATCH /v1/conversations/{conversation_id}/name`: rename the group.
/// Admin only.
pub async fn rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    Json(body): Json<RenameBody>,
) -> Result<impl IntoResponse, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let name = validate_name(&body.name)?;
    require_admin(&state, &conversation_id, authed.user_id).await?;
    let mut tx = state.db.begin().await?;
    lock_as_admin(&mut tx, &conversation_id, authed.user_id).await?;
    sqlx::query("UPDATE conversations SET name = $1 WHERE id = $2")
        .bind(&name)
        .bind(&conversation_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(
        conversation_info(&state, &conversation_id, authed.user_id).await?,
    ))
}

#[derive(Debug, Deserialize)]
pub struct RenameBody {
    pub name: String,
}

/// `GET /v1/conversations`: the caller's conversations with their members.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ConversationInfo>>, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let ids = sqlx::query_as::<_, (String,)>(
        "SELECT conversation_id FROM conversation_members WHERE user_id = $1 ORDER BY conversation_id",
    )
    .bind(authed.user_id)
    .fetch_all(&state.db)
    .await?;
    let mut out = Vec::with_capacity(ids.len());
    for (conversation_id,) in ids {
        out.push(conversation_info(&state, &conversation_id, authed.user_id).await?);
    }
    Ok(Json(out))
}

/// Query parameters of a send.
#[derive(Debug, Default, Deserialize)]
pub struct SendQuery {
    /// Set when the payload is an MLS commit: the epoch it was built in.
    pub commit_epoch: Option<u64>,
    /// Set when the payload is an application message: the epoch it was
    /// encrypted in.
    pub epoch: Option<u64>,
    /// With `commit_epoch`: comma-separated device ids this commit welcomes
    /// back after they asked to rejoin.
    pub rejoined: Option<String>,
    /// With `commit_epoch`: how many bytes at the end of the body are the
    /// welcome for the devices the commit adds.
    pub welcome: Option<usize>,
}

/// `POST /v1/conversations/{conversation_id}/messages`: store an opaque
/// payload and deliver it to the other member devices. With
/// `?commit_epoch=N` the payload is a commit for epoch N, taken only if no
/// other commit took that epoch first; the welcome that belongs to it
/// follows it in the body, its length in `welcome`. With `?epoch=N` it is a message
/// encrypted in epoch N, taken only while no commit has taken that epoch
/// (see [`messages::store_message`] and [`messages::MlsEpoch`]).
pub async fn send_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    Query(query): Query<SendQuery>,
    body: Result<Bytes, BytesRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    let body = body.map_err(|error| ApiError::unread_body(error, "message_too_large"))?;
    state.limiter.check_keyed(
        crate::ratelimit::Limit::Send,
        &authed.device_id,
        state.cfg.messages_per_device_per_minute,
    )?;
    if body.is_empty() {
        return Err(ApiError::bad_request("empty_message"));
    }
    // A welcome is stored with the commit it belongs to or not at all.
    let (payload, welcome) = match query.welcome {
        None => (&body[..], None),
        Some(length) => {
            let split = body.len().checked_sub(length).filter(|start| *start > 0);
            let (Some(start), Some(_), true) = (split, query.commit_epoch, length > 0) else {
                return Err(ApiError::bad_request("bad_welcome"));
            };
            (&body[..start], Some(&body[start..]))
        }
    };
    for part in [Some(payload), welcome].into_iter().flatten() {
        if part.len() > state.cfg.message_max_bytes {
            return Err(ApiError::payload_too_large("message_too_large"));
        }
    }
    let member = sqlx::query_as::<_, (i64,)>(
        "SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2",
    )
    .bind(&conversation_id)
    .bind(authed.user_id)
    .fetch_optional(&state.db)
    .await?;
    if member.is_none() {
        return Err(ApiError::not_found());
    }
    let epoch = match (query.commit_epoch, query.epoch) {
        (Some(_), Some(_)) => return Err(ApiError::bad_request("two_epochs")),
        (Some(epoch), None) => Some(MlsEpoch::Commit(epoch)),
        (None, Some(epoch)) => Some(MlsEpoch::Message(epoch)),
        (None, None) => None,
    };
    let rejoined: Vec<String> = query
        .rejoined
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .filter(|device_id| !device_id.is_empty())
        .map(str::to_string)
        .collect();
    if rejoined.len() > MAX_REJOINED {
        return Err(ApiError::bad_request("too_many_rejoined"));
    }
    let stored = messages::store_message(
        &state.db,
        &conversation_id,
        (authed.user_id, &authed.device_id),
        payload,
        state.cfg.queued_bytes_per_account,
        epoch,
        CommitExtras {
            welcome,
            rejoined: &rejoined,
        },
    )
    .await?;
    // Push to live connections right after the messages are stored, with no
    // wait in between, so live frames go out in the order the messages were
    // stored. A wait here would let a later message, even one sent by a
    // device that already saw this one through catch-up, be pushed first.
    for (message, payload) in stored
        .iter()
        .zip([Some(payload), welcome].into_iter().flatten())
    {
        state.hub.broadcast(
            &message.recipients,
            &ServerFrame::Message {
                conversation_id: conversation_id.clone(),
                message_id: message.id.clone(),
                sender_username: authed.username.clone(),
                payload_base64: encode_payload(payload),
                created_at: crate::accounts::now(),
            },
        );
    }
    Ok((StatusCode::CREATED, Json(json!({ "id": stored[0].id }))))
}

/// True when `size` is over the operator's member cap. A cap of zero means
/// there is no limit.
pub(crate) fn group_too_large(max_members: u32, size: usize) -> bool {
    max_members > 0 && size > max_members as usize
}

/// Validate a group name: bounded length, no control characters and no
/// characters that change text direction, so a name cannot reorder itself
/// or the text around it where clients show it.
fn validate_name(raw: &str) -> Result<String, ApiError> {
    if raw.len() > MAX_NAME_BYTES {
        return Err(ApiError::bad_request("name_too_long"));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || thrum_core::text::is_direction_control(c))
    {
        return Err(ApiError::bad_request("invalid_name"));
    }
    Ok(raw.trim().to_string())
}

/// Fail with 403 when any newcomer and any other person in the resulting
/// group block each other, either way, or two newcomers do (decision 0007).
///
/// Adds and redemptions call it on their transaction after
/// [`lock_conversation`], with the members read under that lock, so two
/// people who block each other cannot join one group through overlapping
/// requests.
pub(crate) async fn blocked_among(
    conn: &mut sqlx::AnyConnection,
    newcomers: &[i64],
    others: &[i64],
) -> Result<(), ApiError> {
    if newcomers.is_empty() {
        return Ok(());
    }
    let placeholders = (1..=newcomers.len())
        .map(|n| format!("${n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT user_id, blocked_user_id FROM blocks
         WHERE user_id IN ({placeholders}) OR blocked_user_id IN ({placeholders})"
    );
    let mut query = sqlx::query_as::<_, (i64, i64)>(sqlx::AssertSqlSafe(sql));
    for id in newcomers {
        query = query.bind(id);
    }
    let pairs = query.fetch_all(&mut *conn).await?;
    let in_group = |id: i64| newcomers.contains(&id) || others.contains(&id);
    let joins_newcomer = |a: i64, b: i64| {
        (newcomers.contains(&a) && in_group(b)) || (newcomers.contains(&b) && in_group(a))
    };
    if pairs.iter().any(|&(a, b)| a != b && joins_newcomer(a, b)) {
        return Err(ApiError::forbidden("blocked"));
    }
    Ok(())
}

/// Hold the conversation's row for the rest of `tx`, so membership
/// changes that overlap are counted one after another. PostgreSQL locks the
/// row; SQLite takes its write lock at this first write. False when there
/// is no such conversation.
pub(crate) async fn lock_conversation(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    conversation_id: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE conversations SET name = name WHERE id = $1")
            .bind(conversation_id)
            .execute(&mut **tx)
            .await?
            .rows_affected()
            > 0,
    )
}

/// [`lock_conversation`] for a change only the admin may make, with the
/// answers of [`require_admin`]. The admin can change until the lock is held
/// (decision 0030), so whatever makes such a change asks here.
pub(crate) async fn lock_as_admin(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    conversation_id: &str,
    user_id: i64,
) -> Result<(), ApiError> {
    if !lock_conversation(tx, conversation_id).await? {
        return Err(ApiError::not_found());
    }
    check_admin(tx, conversation_id, user_id).await
}

/// Fail unless `user_id` is the conversation's admin: 403 for a member who
/// is not the admin, and 404 for anyone else, as for a conversation that
/// does not exist, so a non-member cannot confirm that an id is real.
///
/// This turns others away before any lock is taken. It holds nothing: the
/// change itself starts with [`lock_as_admin`].
pub(crate) async fn require_admin(
    state: &AppState,
    conversation_id: &str,
    user_id: i64,
) -> Result<(), ApiError> {
    let mut conn = state.db.acquire().await?;
    check_admin(&mut conn, conversation_id, user_id).await
}

async fn check_admin(
    conn: &mut sqlx::AnyConnection,
    conversation_id: &str,
    user_id: i64,
) -> Result<(), ApiError> {
    let owner =
        sqlx::query_as::<_, (i64,)>("SELECT owner_user_id FROM conversations WHERE id = $1")
            .bind(conversation_id)
            .fetch_optional(&mut *conn)
            .await?
            .map(|(owner,)| owner);
    match owner {
        Some(owner) if owner == user_id => Ok(()),
        Some(_) => {
            let member = sqlx::query_as::<_, (i64,)>(
                "SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2",
            )
            .bind(conversation_id)
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await?;
            if member.is_some() {
                Err(ApiError::forbidden("not_admin"))
            } else {
                Err(ApiError::not_found())
            }
        }
        None => Err(ApiError::not_found()),
    }
}

/// One conversation's full info as `viewer_id` sees it: name, admin, sorted
/// member usernames.
pub(crate) async fn conversation_info(
    state: &AppState,
    conversation_id: &str,
    viewer_id: i64,
) -> Result<ConversationInfo, ApiError> {
    let (name, owner_id, epoch, last_commit_by) =
        sqlx::query_as::<_, (String, Option<i64>, Option<i64>, Option<String>)>(
            "SELECT c.name, c.owner_user_id, c.commit_epoch, u.username
             FROM conversations c LEFT JOIN users u ON u.id = c.last_commit_user_id
             WHERE c.id = $1",
        )
        .bind(conversation_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let admin = match owner_id {
        Some(owner_id) => {
            sqlx::query_as::<_, (String,)>("SELECT username FROM users WHERE id = $1")
                .bind(owner_id)
                .fetch_optional(&state.db)
                .await?
                .map(|(username,)| username)
                .unwrap_or_default()
        }
        None => String::new(),
    };
    let members = conversation_members(&state.db, conversation_id).await?;
    let pending = if owner_id == Some(viewer_id) {
        sqlx::query_scalar(
            "SELECT u.username FROM conversation_requests r JOIN users u ON u.id = r.user_id
             WHERE r.conversation_id = $1 ORDER BY u.username",
        )
        .bind(conversation_id)
        .fetch_all(&state.db)
        .await?
    } else {
        Vec::new()
    };
    let rejoin = sqlx::query_as::<_, (String,)>(
        "SELECT r.device_id FROM rejoin_requests r
         JOIN devices d ON d.id = r.device_id
         JOIN conversation_members m
           ON m.conversation_id = r.conversation_id AND m.user_id = d.user_id
         WHERE r.conversation_id = $1 AND d.revoked_at IS NULL
         ORDER BY r.requested_at, r.device_id",
    )
    .bind(conversation_id)
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|(device_id,)| device_id)
    .collect();
    Ok(ConversationInfo {
        id: conversation_id.to_string(),
        name,
        admin,
        members,
        pending,
        epoch,
        last_commit_by,
        rejoin,
    })
}

/// `POST /v1/conversations/{conversation_id}/rejoin`: the calling device
/// refused a membership change it saw late and dropped its copy of the
/// group; it asks the other members to welcome it again (decision 0020).
/// Members only; asking again while a request is open keeps the first.
pub async fn request_rejoin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let authed = auth::authenticate(&state, &headers).await?;
    state.limiter.check_keyed(
        crate::ratelimit::Limit::Send,
        &authed.device_id,
        state.cfg.messages_per_device_per_minute,
    )?;
    let member = sqlx::query_as::<_, (i64,)>(
        "SELECT 1 FROM conversation_members WHERE conversation_id = $1 AND user_id = $2",
    )
    .bind(&conversation_id)
    .bind(authed.user_id)
    .fetch_optional(&state.db)
    .await?;
    if member.is_none() {
        return Err(ApiError::not_found());
    }
    let asked = sqlx::query(
        "INSERT INTO rejoin_requests (conversation_id, device_id, requested_at)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(&conversation_id)
    .bind(&authed.device_id)
    .bind(crate::accounts::now())
    .execute(&state.db)
    .await;
    if let Err(error) = asked {
        let error = ApiError::if_gone(error, ApiError::not_found());
        if error.status == StatusCode::NOT_FOUND {
            // The conversation is gone, unless it is this device that is.
            auth::authenticate(&state, &headers).await?;
        }
        return Err(error);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Canonical member usernames of one conversation, sorted.
pub(crate) async fn conversation_members(
    db: &sqlx::AnyPool,
    conversation_id: &str,
) -> Result<Vec<String>, ApiError> {
    let rows = sqlx::query_as::<_, (String,)>(
        "SELECT u.username FROM conversation_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.conversation_id = $1 ORDER BY u.username",
    )
    .bind(conversation_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(username,)| username).collect())
}
