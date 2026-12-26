//! Data export and account deletion.

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt;
use serde_json::json;
use sqlx::Row;

use crate::accounts;
use crate::auth;
use crate::error::ApiError;
use crate::routes::requests;
use crate::state::AppState;

/// `GET /v1/account/export`: everything the server knows about the caller
/// as a single JSON document. Message payloads are ciphertext.
///
/// Everything but the messages is read in one transaction that sees one
/// state of the database, so the parts agree with each other. The messages
/// can be many, so they are streamed a page at a time after it: those that
/// were stored when the export began, less any that are delivered or expire
/// while it downloads.
pub async fn export(
    state: AppState,
    authed: auth::AuthedDevice,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = authed.user_id;
    let (document, until) = export_records(&state, user_id).await?;
    // The messages go last, one page at a time, so a long history is never
    // held in memory at once.
    let mut head = serde_json::to_string(&document).map_err(|_| ApiError::internal())?;
    head.pop(); // the closing brace
    head.push_str(",\"messages\":[");
    let pages = futures_util::stream::unfold(
        Some(ExportCursor {
            state,
            user_id,
            after: None,
            until,
            first: true,
        }),
        |cursor| async move {
            let mut cursor = cursor?;
            match export_page(&cursor).await {
                Err(error) => {
                    eprintln!("export page failed: {error}");
                    Some((Err(std::io::Error::other("export failed")), None))
                }
                Ok((page, next)) => {
                    let last = (page.len() as i64) < EXPORT_PAGE;
                    let mut chunk = String::new();
                    for message in page {
                        if !cursor.first {
                            chunk.push(',');
                        }
                        cursor.first = false;
                        chunk.push_str(&message.to_string());
                    }
                    if last {
                        chunk.push_str("]}");
                        Some((Ok(Bytes::from(chunk)), None))
                    } else {
                        cursor.after = next;
                        Some((Ok(Bytes::from(chunk)), Some(cursor)))
                    }
                }
            }
        },
    );
    let body = futures_util::stream::once(async move { Ok(Bytes::from(head)) }).chain(pages);

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/json"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"thrum-export.json\"",
            ),
        ],
        Body::from_stream(body),
    ))
}

/// Every part of the export but the messages, and the insertion order of
/// the newest message stored at that moment.
async fn export_records(
    state: &AppState,
    user_id: i64,
) -> Result<(serde_json::Value, i64), ApiError> {
    let mut tx = state.db.begin().await?;
    // SQLite reads one snapshot for a whole transaction; PostgreSQL does
    // when asked.
    if state.backend == crate::db::Backend::Postgres {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
    }

    let user_row = sqlx::query("SELECT id, username, created_at FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::signed_out)?;
    let account = json!({
        "id": user_row.get::<i64, _>("id"),
        "username": user_row.get::<String, _>("username"),
        "created_at": user_row.get::<i64, _>("created_at"),
    });

    let devices: Vec<serde_json::Value> = sqlx::query(
        "SELECT id, label, created_at, revoked_at, signature_key FROM devices
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "label": r.get::<String, _>("label"),
            "created_at": r.get::<i64, _>("created_at"),
            "revoked_at": r.get::<Option<i64>, _>("revoked_at"),
            "signature_key": r
                .get::<Option<Vec<u8>>, _>("signature_key")
                .map(|key| STANDARD.encode(key)),
        })
    })
    .collect();

    let key_packages: Vec<serde_json::Value> = sqlx::query(
        "SELECT kp.id, kp.device_id, kp.created_at, kp.last_resort FROM key_packages kp
         JOIN devices d ON d.id = kp.device_id
         WHERE d.user_id = $1 ORDER BY kp.created_at, kp.id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "device_id": r.get::<String, _>("device_id"),
            "created_at": r.get::<i64, _>("created_at"),
            "last_resort": r.get::<i64, _>("last_resort") != 0,
        })
    })
    .collect();

    let key_package_uploads: Vec<serde_json::Value> = sqlx::query(
        "SELECT k.device_id, k.content_hash, k.uploaded_at FROM key_package_uploads k
         JOIN devices d ON d.id = k.device_id
         WHERE d.user_id = $1 ORDER BY k.uploaded_at, k.content_hash",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "device_id": r.get::<String, _>("device_id"),
            "sha256": r.get::<String, _>("content_hash"),
            "uploaded_at": r.get::<i64, _>("uploaded_at"),
        })
    })
    .collect();

    let recent_sends: Vec<serde_json::Value> = sqlx::query(
        "SELECT s.device_id, s.content_hash, s.message_id, s.sent_at FROM recent_sends s
         JOIN devices d ON d.id = s.device_id
         WHERE d.user_id = $1 ORDER BY s.sent_at, s.content_hash",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "device_id": r.get::<String, _>("device_id"),
            "sha256": r.get::<String, _>("content_hash"),
            "message_id": r.get::<String, _>("message_id"),
            "sent_at": r.get::<i64, _>("sent_at"),
        })
    })
    .collect();

    let conv_rows = sqlx::query(
        "SELECT c.id, c.name, c.created_at, cm.joined_at, u.username AS owner
         FROM conversations c
         JOIN conversation_members cm ON cm.conversation_id = c.id
         LEFT JOIN users u ON u.id = c.owner_user_id
         WHERE cm.user_id = $1
         ORDER BY c.created_at, c.id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    let mut conversations = Vec::new();
    for conv in &conv_rows {
        let conv_id: String = conv.get("id");
        let members: Vec<String> = sqlx::query_scalar(
            "SELECT u.username FROM conversation_members cm
             JOIN users u ON u.id = cm.user_id
             WHERE cm.conversation_id = $1 ORDER BY cm.join_seq, cm.user_id",
        )
        .bind(&conv_id)
        .fetch_all(&mut *tx)
        .await?;
        // Requests by this account's devices to be welcomed again.
        let rejoin_requests: Vec<serde_json::Value> = sqlx::query(
            "SELECT r.device_id, r.requested_at FROM rejoin_requests r
             JOIN devices d ON d.id = r.device_id
             WHERE r.conversation_id = $1 AND d.user_id = $2 ORDER BY r.requested_at",
        )
        .bind(&conv_id)
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| {
            json!({
                "device_id": r.get::<String, _>("device_id"),
                "requested_at": r.get::<i64, _>("requested_at"),
            })
        })
        .collect();
        conversations.push(json!({
            "id": conv_id,
            "name": conv.get::<String, _>("name"),
            "created_at": conv.get::<i64, _>("created_at"),
            "joined_at": conv.get::<i64, _>("joined_at"),
            "members": members,
            "owner": conv.get::<Option<String>, _>("owner"),
            "rejoin_requests": rejoin_requests,
        }));
    }

    let removals: Vec<serde_json::Value> = sqlx::query(
        "SELECT conversation_id, removed_at FROM conversation_removals
         WHERE user_id = $1 ORDER BY removed_at, conversation_id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "conversation_id": r.get::<String, _>("conversation_id"),
            "removed_at": r.get::<i64, _>("removed_at"),
        })
    })
    .collect();

    // Requests to join a conversation, waiting for this account or made by
    // it (decision 0026).
    let requests: Vec<serde_json::Value> = sqlx::query(
        "SELECT r.conversation_id, r.requested_at, asked.username AS asked, asker.username AS asker
         FROM conversation_requests r
         JOIN users asked ON asked.id = r.user_id
         JOIN users asker ON asker.id = r.requested_by
         WHERE r.user_id = $1 OR r.requested_by = $1
         ORDER BY r.requested_at, r.conversation_id, asked.username",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "conversation_id": r.get::<String, _>("conversation_id"),
            "from": r.get::<String, _>("asker"),
            "to": r.get::<String, _>("asked"),
            "requested_at": r.get::<i64, _>("requested_at"),
        })
    })
    .collect();

    let invites: Vec<serde_json::Value> = sqlx::query(
        "SELECT id, conversation_id, created_at, expires_at, revoked_at, max_uses, use_count
         FROM invites WHERE created_by = $1 ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "conversation_id": r.get::<String, _>("conversation_id"),
            "created_at": r.get::<i64, _>("created_at"),
            "expires_at": r.get::<Option<i64>, _>("expires_at"),
            "revoked_at": r.get::<Option<i64>, _>("revoked_at"),
            "max_uses": r.get::<Option<i64>, _>("max_uses"),
            "use_count": r.get::<i64, _>("use_count"),
        })
    })
    .collect();

    let blocks: Vec<serde_json::Value> = sqlx::query(
        "SELECT u.username, b.created_at FROM blocks b
         JOIN users u ON u.id = b.blocked_user_id
         WHERE b.user_id = $1 ORDER BY b.created_at, u.username",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "username": r.get::<String, _>("username"),
            "created_at": r.get::<i64, _>("created_at"),
        })
    })
    .collect();

    let blobs: Vec<serde_json::Value> = sqlx::query(
        "SELECT id, size, created_at, expires_at FROM blobs
         WHERE uploader_id = $1 ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "size": r.get::<i64, _>("size"),
            "created_at": r.get::<i64, _>("created_at"),
            "expires_at": r.get::<i64, _>("expires_at"),
        })
    })
    .collect();

    let order = message_order(state.backend);
    let until: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT CAST(COALESCE(MAX({order}), 0) AS BIGINT) FROM messages m"
    )))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok((
        json!({
            "format": "thrum-export",
            "version": 2,
            "exported_at": accounts::now(),
            "account": account,
            "devices": devices,
            "key_packages": key_packages,
            "key_package_uploads": key_package_uploads,
            "recent_sends": recent_sends,
            "conversations": conversations,
            "removals": removals,
            "requests": requests,
            "invites": invites,
            "blocks": blocks,
            "blobs": blobs,
        }),
        until,
    ))
}

/// The column that holds a message's insertion order.
fn message_order(backend: crate::db::Backend) -> &'static str {
    match backend {
        crate::db::Backend::Sqlite => "m.rowid",
        crate::db::Backend::Postgres => "m.seq",
    }
}

/// Messages an export loads at once.
const EXPORT_PAGE: i64 = 100;

/// Where the export of one caller's messages has got to.
struct ExportCursor {
    state: AppState,
    user_id: i64,
    after: Option<(i64, i64)>,
    /// Insertion order of the newest message when the export began. SQLite
    /// gives a deleted newest message's place to the next one stored, so a
    /// message sent during the download can still appear; it is the
    /// caller's own traffic either way.
    until: i64,
    first: bool,
}

/// One page of the messages the caller sent or was sent (not what others
/// were sent before the caller joined), oldest first, after the cursor.
/// What the caller sent counts even in a conversation they have since left:
/// the server keeps it until the others have it (decision 0016). Each comes
/// with its deliveries to the caller's own devices.
async fn export_page(
    cursor: &ExportCursor,
) -> Result<(Vec<serde_json::Value>, Option<(i64, i64)>), sqlx::Error> {
    let order = message_order(cursor.state.backend);
    let (after_time, after_order) = cursor.after.unwrap_or((i64::MIN, i64::MIN));
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"
        SELECT m.id, m.conversation_id, m.created_at, m.payload,
               COALESCE(m.sender_name, u.username) AS sender_name,
               CAST({order} AS BIGINT) AS ord
        FROM messages m
        JOIN devices d ON d.id = m.sender_device
        JOIN users u ON u.id = d.user_id
        WHERE (
              d.user_id = $1
              OR EXISTS (
                  SELECT 1 FROM deliveries dl
                  JOIN devices mine ON mine.id = dl.device_id
                  WHERE dl.message_id = m.id AND mine.user_id = $1
              )
          )
          AND (m.created_at > $2 OR (m.created_at = $2 AND {order} > $3))
          AND {order} <= $5
        ORDER BY m.created_at, {order}
        LIMIT $4
        "#
    )))
    .bind(cursor.user_id)
    .bind(after_time)
    .bind(after_order)
    .bind(EXPORT_PAGE)
    .bind(cursor.until)
    .fetch_all(&cursor.state.db)
    .await?;
    let next = rows
        .last()
        .map(|row| (row.get::<i64, _>("created_at"), row.get::<i64, _>("ord")));
    let mut page = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.get("id");
        let deliveries: Vec<serde_json::Value> = sqlx::query(
            "SELECT dl.device_id, dl.queued_at, dl.delivered_at FROM deliveries dl
             JOIN devices d ON d.id = dl.device_id
             WHERE dl.message_id = $1 AND d.user_id = $2 ORDER BY dl.device_id",
        )
        .bind(&id)
        .bind(cursor.user_id)
        .fetch_all(&cursor.state.db)
        .await?
        .iter()
        .map(|r| {
            json!({
                "device_id": r.get::<String, _>("device_id"),
                "queued_at": r.get::<i64, _>("queued_at"),
                "delivered_at": r.get::<Option<i64>, _>("delivered_at"),
            })
        })
        .collect();
        page.push(json!({
            "id": id,
            "conversation_id": row.get::<String, _>("conversation_id"),
            "sender": row.get::<String, _>("sender_name"),
            "created_at": row.get::<i64, _>("created_at"),
            "payload": STANDARD.encode(row.get::<Vec<u8>, _>("payload")),
            "deliveries": deliveries,
        }));
    }
    Ok((page, next))
}

/// Every conversation a deletion of the account `$1` changes, or holds rows
/// of that others change under the conversation's lock.
const CONVERSATIONS_OF_ACCOUNT: &str = "
    SELECT id FROM conversations WHERE owner_user_id = $1 OR last_commit_user_id = $1
    UNION SELECT conversation_id FROM conversation_members WHERE user_id = $1
    UNION SELECT conversation_id FROM conversation_requests
          WHERE user_id = $1 OR requested_by = $1
    UNION SELECT conversation_id FROM conversation_removals WHERE user_id = $1
    UNION SELECT conversation_id FROM invites WHERE created_by = $1
    UNION SELECT m.conversation_id FROM messages m
          JOIN devices d ON d.id = m.sender_device WHERE d.user_id = $1
    ORDER BY 1";

/// Start the transaction that deletes an account, holding every row that a
/// request running at the same time could change or refer to.
///
/// SQLite has one writer, so the first write is enough. PostgreSQL locks
/// rows, in the order every other transaction does ([`accounts::lock_account`]):
/// the conversations the account is part of, its own row, its devices.
async fn lock_everything_of(
    state: &AppState,
    user_id: i64,
) -> Result<sqlx::Transaction<'static, sqlx::Any>, sqlx::Error> {
    loop {
        let mut tx = state.db.begin().await?;
        if state.backend == crate::db::Backend::Sqlite {
            accounts::lock_account(&mut tx, user_id).await?;
            return Ok(tx);
        }
        let locked: Vec<String> = sqlx::query_scalar(CONVERSATIONS_OF_ACCOUNT)
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        for conversation_id in &locked {
            // The deletion may remove the conversation, so nothing may refer
            // to it from here on either.
            sqlx::query("SELECT id FROM conversations WHERE id = $1 FOR UPDATE")
                .bind(conversation_id)
                .fetch_optional(&mut *tx)
                .await?;
        }
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        sqlx::query("SELECT id FROM devices WHERE user_id = $1 ORDER BY id FOR UPDATE")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        // Nothing can refer to the account any more, but someone may have
        // brought it into another conversation before that. Start over then,
        // so that this one is locked in its turn too.
        let now: Vec<String> = sqlx::query_scalar(CONVERSATIONS_OF_ACCOUNT)
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await?;
        if now.iter().all(|id| locked.contains(id)) {
            return Ok(tx);
        }
        tx.rollback().await?;
    }
}

/// `DELETE /v1/account`: password-confirmed account deletion.
///
/// Signs the account's devices out, then deletes in one transaction, in
/// foreign-key-safe order: blobs, invites, messages, devices, ownership
/// transfer, user row, memberless conversations. Blob objects go after
/// the commit (decision 0010).
pub async fn delete_account(
    State(state): State<AppState>,
    authed: auth::AuthedDevice,
    Json(body): Json<DeleteAccountBody>,
) -> Result<StatusCode, ApiError> {
    let user_id = authed.user_id;

    // Verify password — a live token alone is not enough.
    let user_row = sqlx::query("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::signed_out)?;
    let stored: String = user_row.get("password_hash");
    accounts::check_password(&body.password, &stored).await?;

    // Sign every device out first, so no new request of this account
    // starts while the deletion runs, and close their sockets.
    let device_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM devices WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(&state.db)
        .await?;
    // Only revoked_at changes here: the rows are deleted below, and changing
    // the unique token_hash would make PostgreSQL lock the rows against the
    // foreign-key checks of sends in flight, which can deadlock with them.
    sqlx::query("UPDATE devices SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL")
        .bind(accounts::now())
        .bind(user_id)
        .execute(&state.db)
        .await?;
    state.hub.disconnect(&device_ids);

    // Every database step runs in one transaction, so a failure leaves the
    // account as it was. Requests that touch the account and were already
    // running finish before it starts or find the account gone.
    let mut tx = lock_everything_of(&state, user_id).await?;
    let db = &mut *tx;

    // Who is left in these has to take the account's devices out of the group.
    let conversations = requests::conversations_of(&mut *db, user_id).await?;

    // 1. Blob rows. Their objects are deleted after the commit; until the
    //    store confirms each one, a tombstone keeps its id from being
    //    claimed again and lets the sweeper retry.
    let blob_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM blobs WHERE uploader_id = $1")
        .bind(user_id)
        .fetch_all(&mut *db)
        .await?;
    sqlx::query(
        "INSERT INTO blob_tombstones (id, created_at)
         SELECT id, $2 FROM blobs WHERE uploader_id = $1
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(user_id)
    .bind(accounts::now())
    .execute(&mut *db)
    .await?;
    sqlx::query("DELETE FROM blobs WHERE uploader_id = $1")
        .bind(user_id)
        .execute(&mut *db)
        .await?;
    // 2. Invites the user minted.
    sqlx::query("DELETE FROM invites WHERE created_by = $1")
        .bind(user_id)
        .execute(&mut *db)
        .await?;

    // 3. Messages sent by the user's devices. Those some member has not
    //    received yet may be commits that member needs, so they stay until
    //    delivered or expired, moved to the placeholder sender with the
    //    user's name kept for the frame. The rest go (cascades deliveries).
    sqlx::query(
        "UPDATE messages
         SET sender_device = 'departed',
             sender_name = (SELECT username FROM users WHERE id = $1)
         WHERE sender_device IN (SELECT id FROM devices WHERE user_id = $1)
           AND EXISTS (
               SELECT 1 FROM deliveries d
               JOIN devices r ON r.id = d.device_id
               WHERE d.message_id = messages.id
                 AND d.delivered_at IS NULL
                 AND r.user_id <> $1
           )",
    )
    .bind(user_id)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "DELETE FROM messages WHERE sender_device IN (SELECT id FROM devices WHERE user_id = $1)",
    )
    .bind(user_id)
    .execute(&mut *db)
    .await?;

    // 4. Devices (cascade key packages, deliveries).
    sqlx::query("DELETE FROM devices WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *db)
        .await?;

    // 5. Transfer ownership of conversations the user owned.
    //    The first remaining member to join takes it (join order, not join
    //    time, which ties within a second); NULL when no member remains.
    sqlx::query(
        r#"
        UPDATE conversations
        SET owner_user_id = (
            SELECT cm.user_id
            FROM conversation_members cm
            WHERE cm.conversation_id = conversations.id
              AND cm.user_id <> $1
            ORDER BY cm.join_seq, cm.user_id
            LIMIT 1
        )
        WHERE owner_user_id = $1
        "#,
    )
    .bind(user_id)
    .execute(&mut *db)
    .await?;

    // 6. Retire the name, so nobody can register it and inherit the trust
    //    others placed in it, then delete the user row (cascade
    //    memberships, blocks).
    sqlx::query(
        "INSERT INTO retired_usernames (username, retired_at) \
         SELECT username, $2 FROM users WHERE id = $1 \
         ON CONFLICT (username) DO NOTHING",
    )
    .bind(user_id)
    .bind(accounts::now())
    .execute(&mut *db)
    .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&mut *db)
        .await?;

    // 7. Delete memberless conversations (cascade messages, invites).
    sqlx::query(
        r#"DELETE FROM conversations WHERE NOT EXISTS (
            SELECT 1 FROM conversation_members cm
            WHERE cm.conversation_id = conversations.id
        )"#,
    )
    .execute(&mut *db)
    .await?;

    tx.commit().await?;
    // A device that connected between the sign-out and the commit.
    state.hub.disconnect(&device_ids);
    requests::announce_departure(&state, &conversations).await;

    for blob_id in &blob_ids {
        if crate::blobs::delete_object(state.blob_store.as_ref(), blob_id)
            .await
            .is_ok()
        {
            let _ = sqlx::query("DELETE FROM blob_tombstones WHERE id = $1")
                .bind(blob_id)
                .execute(&state.db)
                .await;
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

use axum::Json;
use axum::extract::State;

#[derive(Debug, serde::Deserialize)]
pub struct DeleteAccountBody {
    pub password: String,
}
