//! Conversation and message storage: fan-out, catch-up, expiry.

use sqlx::AnyPool;
use thrum_core::protocol::{EPOCHS_PER_RESTART, ServerFrame, restart_epoch};
use uuid::Uuid;

use crate::accounts::now;
use crate::error::ApiError;
use crate::frames::encode_payload;

/// Add a member (`$1` conversation, `$2` user, `$3` join time) at the end
/// of the conversation's join order. Join times are whole seconds, so the
/// order, not the time, decides who joined first (ownership passes to the
/// first remaining joiner when the owner's account is deleted). Run it under
/// the conversation's lock, or in the transaction that creates it.
pub(crate) const INSERT_MEMBER: &str = "INSERT INTO conversation_members \
     (conversation_id, user_id, joined_at, join_seq) \
     VALUES ($1, $2, $3, (SELECT COALESCE(MAX(join_seq), 0) + 1 \
     FROM conversation_members WHERE conversation_id = $1)) \
     ON CONFLICT DO NOTHING";

/// Store a new conversation with `creator_id` as its admin and only member.
/// Returns the conversation id.
pub(crate) async fn create_conversation(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    creator_id: i64,
    name: &str,
) -> Result<String, sqlx::Error> {
    let conversation_id = Uuid::new_v4().to_string();
    let started_at = now();
    sqlx::query(
        "INSERT INTO conversations (id, created_at, name, owner_user_id) VALUES ($1, $2, $3, $4)",
    )
    .bind(&conversation_id)
    .bind(started_at)
    .bind(name)
    .bind(creator_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(INSERT_MEMBER)
        .bind(&conversation_id)
        .bind(creator_id)
        .bind(started_at)
        .execute(&mut **tx)
        .await?;
    Ok(conversation_id)
}

/// What the sender says an MLS payload is, with the epoch its group was in
/// when it built it. A payload sent without one (a welcome) is not ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsEpoch {
    /// A commit, which ends its epoch.
    Commit(u64),
    /// An application message, which belongs to its epoch.
    Message(u64),
}

/// What a client sends along with a commit.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommitExtras<'a> {
    /// The welcome for the devices the commit adds.
    pub welcome: Option<&'a [u8]>,
    /// The devices it welcomes back after they asked to rejoin.
    pub rejoined: &'a [String],
}

/// A message as stored, for the push to live connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: String,
    /// The devices it was queued for.
    pub recipients: Vec<String>,
}

/// Refuse `epoch` when a commit already took it: `expected` is the epoch
/// after the last commit the server took, or `None` before the first. An
/// epoch after a restart the server knows nothing of, or one with no room
/// for another before the next restart, is refused too: taken, it would
/// leave every group of the conversation behind.
fn check_epoch(epoch: u64, expected: Option<i64>) -> Result<(), ApiError> {
    let expected = known_epoch(expected);
    if epoch < expected {
        return Err(ApiError::conflict("stale_epoch"));
    }
    if epoch / EPOCHS_PER_RESTART > expected / EPOCHS_PER_RESTART
        || epoch % EPOCHS_PER_RESTART == EPOCHS_PER_RESTART - 1
    {
        return Err(ApiError::bad_request("bad_epoch"));
    }
    Ok(())
}

/// The epoch in a conversation's row, as the clients count it.
fn known_epoch(stored: Option<i64>) -> u64 {
    stored.map_or(0, |epoch| u64::try_from(epoch).unwrap_or_default())
}

/// How long the server remembers what a device sent, in seconds: longer
/// than anything on the way repeats a request whose sender still waits for
/// the answer.
pub const RECENT_SENDS_SECONDS: i64 = 60 * 60;

/// What [`store_message`] lists a send under. The conversation is only in
/// the hash, so the list does not say who sent where.
fn send_hash(conversation_id: &str, payload: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::new()
        .chain_update(conversation_id)
        .chain_update(payload)
        .finalize();
    crate::auth::hex_encode(&digest)
}

/// Store an opaque message and fan delivery rows out to every live device
/// of every member except the sending device (a commit goes to the
/// sending device as well).
///
/// `queue_cap` bounds the bytes of the sending account's messages that
/// some device has not received yet, this one included; zero means no cap.
/// The check runs under a lock on the sender's account row, so parallel
/// sends cannot pass it together.
///
/// `epoch` is set when the payload is MLS bytes the server orders: a commit
/// or an application message, with the epoch the sender's group was in when
/// it built them. The server takes one
/// commit per epoch: a commit for an epoch some earlier commit already
/// advanced past is refused with `409 stale_epoch`, so two devices that
/// commit at once cannot both be relayed and split the group. A commit for
/// a later epoch than the server expects is taken, because commits sent
/// without an epoch (older clients) advance the group unseen.
///
/// A commit or an application message that this device already sent, byte for
/// byte, gets its id again and is not queued twice, whatever epoch the group
/// is in by now (decision 0029). MLS never makes the same bytes twice, so it
/// is the same request, repeated. The server remembers them for
/// [`RECENT_SENDS_SECONDS`], and the last commit it took for as long as it is
/// the last, so a sender whose reply was lost can still learn it went through.
///
/// An application message for an epoch a commit already took is refused the
/// same way (decision 0024): its sender has not applied that commit, so it
/// may be encrypting to a device the commit removed, or in a group nobody
/// else is in any more. The sender catches up and encrypts it again.
///
/// A commit for the first epoch after a restart starts the group over
/// (decision 0027). Only the conversation's admin may send one, and it
/// answers every request to rejoin the group before it.
///
/// `commit` holds what comes with a commit: the welcome for the devices it
/// adds, stored right after it, so nothing sent in the new epoch can come
/// between them (decision 0025), and the devices it welcomes back after they
/// asked to rejoin (decision 0020). Taking the commit clears their requests,
/// so the next member to sync does not replace them again.
///
/// Returns the messages stored, in order, each with the devices it was
/// queued for. The first is `payload`; a repeated one is given alone and
/// queued for nobody.
pub async fn store_message(
    db: &AnyPool,
    conversation_id: &str,
    sender: (i64, &str),
    payload: &[u8],
    queue_cap: u64,
    epoch: Option<MlsEpoch>,
    commit: CommitExtras<'_>,
) -> Result<Vec<Stored>, ApiError> {
    let (sender_user, sender_device) = sender;
    let message_id = Uuid::new_v4().to_string();
    let internal = || ApiError::internal();
    let mut tx = db.begin().await.map_err(|_| internal())?;
    let postgres = tx.backend_name() == "PostgreSQL";
    // Conversation, account, devices: the order every transaction locks in
    // (see `accounts::lock_account`).
    let found = match epoch {
        Some(MlsEpoch::Commit(_)) => {
            crate::routes::conversations::lock_conversation(&mut tx, conversation_id).await?
        }
        // Wait for a commit that is taking an epoch and for a deletion that
        // may remove the conversation, but not for other messages. SQLite has one writer, and the account's lock below
        // makes this transaction it.
        _ if postgres => sqlx::query("SELECT id FROM conversations WHERE id = $1 FOR SHARE")
            .bind(conversation_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some(),
        _ => true,
    };
    if !found {
        return Err(ApiError::not_found());
    }
    if !crate::accounts::lock_account(&mut tx, sender_user).await? {
        return Err(ApiError::signed_out());
    }
    // Before anything that could refuse it: its first copy was taken. The
    // account's lock above makes two copies at once wait for each other.
    let hash = epoch.map(|_| send_hash(conversation_id, payload));
    if let Some(hash) = &hash {
        let sent: Option<String> = sqlx::query_scalar(
            "SELECT message_id FROM recent_sends WHERE device_id = $1 AND content_hash = $2",
        )
        .bind(sender_device)
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(id) = sent {
            return Ok(vec![Stored {
                id,
                recipients: Vec::new(),
            }]);
        }
    }
    if queue_cap > 0 {
        let queued: i64 = sqlx::query_scalar(
            "SELECT CAST(COALESCE(SUM(LENGTH(m.payload)), 0) AS BIGINT)
             FROM messages m JOIN devices d ON d.id = m.sender_device
             WHERE d.user_id = $1
               AND EXISTS (
                   SELECT 1 FROM deliveries dl
                   WHERE dl.message_id = m.id AND dl.delivered_at IS NULL
               )",
        )
        .bind(sender_user)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| internal())?;
        let sent = payload.len() + commit.welcome.map_or(0, <[u8]>::len);
        if (queued.max(0) as u64).saturating_add(sent as u64) > queue_cap {
            return Err(ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "queue_full",
            ));
        }
    }
    if let Some(MlsEpoch::Message(epoch)) = epoch {
        let expected: Option<i64> =
            sqlx::query_scalar("SELECT commit_epoch FROM conversations WHERE id = $1")
                .bind(conversation_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| internal())?
                .ok_or_else(ApiError::not_found)?;
        check_epoch(epoch, expected)?;
    }
    if let Some(MlsEpoch::Commit(epoch)) = epoch {
        use sha2::Digest as _;
        let hash = crate::auth::hex_encode(&sha2::Sha256::digest(payload));
        let (expected, last_hash, last_id, admin) =
            sqlx::query_as::<_, (Option<i64>, Option<String>, Option<String>, Option<i64>)>(
                "SELECT commit_epoch, last_commit_hash, last_commit_id, owner_user_id
                 FROM conversations WHERE id = $1",
            )
            .bind(conversation_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| internal())?;
        if last_hash.as_deref() == Some(hash.as_str())
            && let Some(last_id) = last_id
        {
            return Ok(vec![Stored {
                id: last_id,
                recipients: Vec::new(),
            }]);
        }
        if epoch == restart_epoch(Some(known_epoch(expected))) {
            if admin != Some(sender_user) {
                return Err(ApiError::forbidden("not_admin"));
            }
            sqlx::query("DELETE FROM rejoin_requests WHERE conversation_id = $1")
                .bind(conversation_id)
                .execute(&mut *tx)
                .await
                .map_err(|_| internal())?;
        } else {
            check_epoch(epoch, expected)?;
        }
        let next = i64::try_from(epoch + 1).map_err(|_| ApiError::bad_request("bad_epoch"))?;
        sqlx::query(
            "UPDATE conversations SET commit_epoch = $1, last_commit_hash = $2,
                 last_commit_id = $3, last_commit_user_id = $4
             WHERE id = $5",
        )
        .bind(next)
        .bind(&hash)
        .bind(&message_id)
        .bind(sender_user)
        .bind(conversation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| internal())?;
        for device_id in commit.rejoined {
            sqlx::query(
                "DELETE FROM rejoin_requests WHERE conversation_id = $1 AND device_id = $2",
            )
            .bind(conversation_id)
            .bind(device_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| internal())?;
        }
    }
    // Hold the devices, so that none is deleted before the message is queued
    // for it. PostgreSQL locks the rows, always in the same order; one that
    // was being deleted is left out once that is done.
    let hold = if postgres { "FOR KEY SHARE OF d" } else { "" };
    let mut others: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT d.id FROM conversation_members m
         JOIN devices d ON d.user_id = m.user_id
         WHERE m.conversation_id = $1 AND d.revoked_at IS NULL
         ORDER BY d.id {hold}"
    )))
    .bind(conversation_id)
    .fetch_all(&mut *tx)
    .await?;
    let Some(own) = others.iter().position(|id| id == sender_device) else {
        // Signed out or removed since the request came in.
        let live = sqlx::query("SELECT id FROM devices WHERE id = $1 AND revoked_at IS NULL")
            .bind(sender_device)
            .fetch_optional(&mut *tx)
            .await?;
        return Err(match live {
            Some(_) => ApiError::not_found(),
            None => ApiError::signed_out(),
        });
    };
    others.remove(own);
    let mut recipients = others.clone();
    // A commit goes back to its sender too, in order with everything else,
    // so a sender whose reply was lost still learns its commit was taken
    // before any commit built on top of it.
    if matches!(epoch, Some(MlsEpoch::Commit(_))) {
        recipients.push(sender_device.to_string());
    }
    let mut stored = vec![Stored {
        id: message_id,
        recipients,
    }];
    let mut payloads = vec![payload];
    if let Some(welcome) = commit.welcome {
        stored.push(Stored {
            id: Uuid::new_v4().to_string(),
            recipients: others,
        });
        payloads.push(welcome);
    }
    for (message, payload) in stored.iter().zip(payloads) {
        // PostgreSQL holds all it refers to, so only on SQLite can something
        // be gone, and then it is the conversation.
        queue_message(&mut tx, conversation_id, sender_device, message, payload)
            .await
            .map_err(|error| ApiError::if_gone(error, ApiError::not_found()))?;
    }
    if let Some(hash) = &hash {
        sqlx::query(
            "INSERT INTO recent_sends (device_id, content_hash, message_id, sent_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(sender_device)
        .bind(hash)
        .bind(&stored[0].id)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await.map_err(|_| internal())?;
    Ok(stored)
}

/// Store a message and queue it for its recipients. One for nobody is not
/// stored: the sender's is the only device there.
async fn queue_message(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    conversation_id: &str,
    sender_device: &str,
    message: &Stored,
    payload: &[u8],
) -> Result<(), sqlx::Error> {
    if message.recipients.is_empty() {
        return Ok(());
    }
    let created_at = now();
    sqlx::query("INSERT INTO messages (id, conversation_id, sender_device, payload, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(&message.id)
        .bind(conversation_id)
        .bind(sender_device)
        .bind(payload)
        .bind(created_at)
        .execute(&mut **tx)
        .await?;
    for device_id in &message.recipients {
        sqlx::query(
            "INSERT INTO deliveries (message_id, device_id, queued_at) VALUES ($1, $2, $3)",
        )
        .bind(&message.id)
        .bind(device_id)
        .bind(created_at)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// Delete undelivered deliveries past their keep-time, then message rows
/// that no longer have any undelivered delivery. The server keeps no
/// delivered history: clients store what they need.
///
/// The sweeper runs this once a minute. A message normally goes when its
/// last recipient acknowledges it ([`mark_delivered`]); this covers what
/// expired, and what was left when a recipient's device was deleted. The
/// messages to delete are found before anything is written, so SQLite's
/// write lock is not held while the table is read.
pub async fn cleanup_expired(db: &AnyPool, keep_older_than: i64) -> Result<(), sqlx::Error> {
    let expired: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM deliveries WHERE delivered_at IS NULL AND queued_at < $1",
    )
    .bind(keep_older_than)
    .fetch_one(db)
    .await?;
    if expired > 0 {
        sqlx::query("DELETE FROM deliveries WHERE delivered_at IS NULL AND queued_at < $1")
            .bind(keep_older_than)
            .execute(db)
            .await?;
    }
    let done: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM messages WHERE NOT EXISTS (
             SELECT 1 FROM deliveries d
             WHERE d.message_id = messages.id AND d.delivered_at IS NULL
         )",
    )
    .fetch_all(db)
    .await?;
    for message_id in done {
        delete_if_delivered(db, &message_id).await?;
    }
    Ok(())
}

/// Forget what was sent before `sent_before` (see [`store_message`]). The
/// sweeper runs this once a minute, and looks before it writes, as
/// [`cleanup_expired`] does.
pub async fn forget_sends(db: &AnyPool, sent_before: i64) -> Result<(), sqlx::Error> {
    let old: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recent_sends WHERE sent_at < $1")
        .bind(sent_before)
        .fetch_one(db)
        .await?;
    if old > 0 {
        sqlx::query("DELETE FROM recent_sends WHERE sent_at < $1")
            .bind(sent_before)
            .execute(db)
            .await?;
    }
    Ok(())
}

/// Delete a message no device is still waiting for.
async fn delete_if_delivered(db: &AnyPool, message_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM messages WHERE id = $1 AND NOT EXISTS (
             SELECT 1 FROM deliveries d
             WHERE d.message_id = messages.id AND d.delivered_at IS NULL
         )",
    )
    .bind(message_id)
    .execute(db)
    .await?;
    Ok(())
}

/// How many queued messages catch-up loads at once.
pub const CATCH_UP_PAGE: i64 = 100;

/// Where a catch-up page ended: the last message's creation time and
/// insertion order. The next page starts after it.
pub type QueueCursor = (i64, i64);

/// One page of a device's undelivered messages, oldest first, after
/// `after`, as frames, with the cursor of the page's last message. What was
/// queued before `keep_older_than` has expired and is left out, whether or
/// not the sweeper has deleted it yet.
pub async fn undelivered_page(
    db: &AnyPool,
    backend: crate::db::Backend,
    device_id: &str,
    keep_older_than: i64,
    after: Option<QueueCursor>,
) -> Result<(Vec<ServerFrame>, Option<QueueCursor>), sqlx::Error> {
    // Stable catch-up order: creation time, then insertion order. SQLite
    // exposes insertion order as rowid; PostgreSQL uses the messages.seq
    // identity column from its migration set.
    let tiebreak = match backend {
        crate::db::Backend::Sqlite => "m.rowid",
        crate::db::Backend::Postgres => "m.seq",
    };
    let (after_time, after_order) = after.unwrap_or((i64::MIN, i64::MIN));
    let rows = sqlx::query_as::<_, (String, String, Vec<u8>, i64, String, i64)>(
        sqlx::AssertSqlSafe(format!(
            "SELECT m.id, m.conversation_id, m.payload, m.created_at,
                COALESCE(m.sender_name, u.username), CAST({tiebreak} AS BIGINT)
         FROM deliveries d
         JOIN messages m ON m.id = d.message_id
         JOIN devices sd ON sd.id = m.sender_device
         JOIN users u ON u.id = sd.user_id
         WHERE d.device_id = $1 AND d.delivered_at IS NULL
           AND (m.created_at > $2 OR (m.created_at = $2 AND {tiebreak} > $3))
           AND d.queued_at >= $5
         ORDER BY m.created_at, {tiebreak}
         LIMIT $4"
        )),
    )
    .bind(device_id)
    .bind(after_time)
    .bind(after_order)
    .bind(CATCH_UP_PAGE)
    .bind(keep_older_than)
    .fetch_all(db)
    .await?;
    let cursor = rows.last().map(|row| (row.3, row.5));
    let frames = rows
        .into_iter()
        .map(
            |(message_id, conversation_id, payload, created_at, sender_username, _)| {
                ServerFrame::Message {
                    conversation_id,
                    message_id,
                    sender_username,
                    payload_base64: encode_payload(&payload),
                    created_at,
                }
            },
        )
        .collect();
    Ok((frames, cursor))
}

/// Mark one delivery delivered, and delete the message once no device is
/// waiting for it; true when a pending row was updated.
///
/// The two statements commit one after the other on purpose. Of two devices
/// that acknowledge at once, the later delete then sees both deliveries
/// done, and a delete takes its locks in the order account deletion does
/// (message, then deliveries). A crash in between leaves the message to the
/// sweeper.
pub async fn mark_delivered(
    db: &AnyPool,
    message_id: &str,
    device_id: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE deliveries SET delivered_at = $1
         WHERE message_id = $2 AND device_id = $3 AND delivered_at IS NULL",
    )
    .bind(now())
    .bind(message_id)
    .bind(device_id)
    .execute(db)
    .await?;
    let updated = result.rows_affected() > 0;
    if updated {
        // The acknowledgement stands even if this fails; the sweeper is next.
        let _ = delete_if_delivered(db, message_id).await;
    }
    Ok(updated)
}
