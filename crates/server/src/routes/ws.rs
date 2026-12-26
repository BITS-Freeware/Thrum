//! WebSocket delivery: authenticate, catch up, then stream both ways.

use std::time::Duration;

use std::net::SocketAddr;

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use thrum_core::protocol::{ClientFrame, ServerFrame};
use tokio::sync::mpsc;

use crate::accounts::now;
use crate::auth::{self, AuthedDevice};
use crate::blobs;
use crate::error::ApiError;
use crate::frames::{parse_client_frame, render_server_frame};
use crate::hub::{OUTBOUND_FRAMES, PendingAuth};
use crate::messages;
use crate::state::AppState;

/// How often the server pings an open connection.
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// How long the server waits for the auth frame after connecting.
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest message, and frame, a client may send. Clients send only auth
/// and ack frames, which are well under a kilobyte; the library's own
/// default would read 64 MiB before the server sees who is asking.
pub const MAX_CLIENT_MESSAGE_BYTES: usize = 16 * 1024;

/// How long one frame may take to reach a client before the server gives
/// up on the connection. A client that stops reading is closed rather
/// than holding its frames in memory; it catches up when it reconnects.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// `GET /v1/ws`: upgrade to a delivery WebSocket. Sockets waiting to
/// authenticate are limited per client address and in all; past either
/// limit the upgrade is refused with `503`.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let client = super::accounts::client_addr(&state, addr.ip(), &headers);
    let Some(place) = state.hub.try_pending_auth(client) else {
        return ApiError::service_unavailable("too_many_connections").into_response();
    };
    ws.max_message_size(MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(MAX_CLIENT_MESSAGE_BYTES)
        .read_buffer_size(MAX_CLIENT_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, place))
}

async fn handle_socket(mut socket: WebSocket, state: AppState, place: PendingAuth) {
    let authed = match authenticate_socket(&mut socket, &state).await {
        Some(authed) => authed,
        None => return, // socket dropped or auth failed; connection closes
    };
    drop(place);

    // Register before catch-up so nothing is missed in between. A message
    // delivered live right in this window can also come from the queue, so
    // clients deduplicate by message id. The hub holds the only sender into
    // this connection's channel: when a newer connection of the device
    // replaces it, or the device is ended, the channel closes and so does
    // this socket.
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<ServerFrame>(OUTBOUND_FRAMES);
    let connection_id = state.hub.register(&authed.device_id, outbound_tx);

    let auth_ok = ServerFrame::AuthOk {
        device_id: authed.device_id.clone(),
    };
    if !send(&mut socket, WsMessage::text(render_server_frame(&auth_ok))).await {
        state.hub.remove(&authed.device_id, connection_id);
        return;
    }
    // Send what has not expired one page at a time, so a long backlog is
    // never held in memory at once.
    let keep_older_than = now() - state.cfg.queue_ttl_seconds;
    let mut cursor = None;
    let mut complete = false;
    loop {
        let Ok((page, next)) = messages::undelivered_page(
            &state.db,
            state.backend,
            &authed.device_id,
            keep_older_than,
            cursor,
        )
        .await
        else {
            break;
        };
        for frame in &page {
            if !send(&mut socket, WsMessage::text(render_server_frame(frame))).await {
                state.hub.remove(&authed.device_id, connection_id);
                return;
            }
        }
        if (page.len() as i64) < messages::CATCH_UP_PAGE {
            complete = true;
            break;
        }
        cursor = next;
    }
    // Only a complete catch-up is announced; after a database error the
    // client keeps waiting and gives up on its own.
    if complete
        && !send(
            &mut socket,
            WsMessage::text(render_server_frame(&ServerFrame::CaughtUp)),
        )
        .await
    {
        state.hub.remove(&authed.device_id, connection_id);
        return;
    }

    let (mut sink, mut stream) = socket.split();
    // Keep idle connections alive through proxies that drop quiet sockets
    // (nginx's default read timeout is 60 seconds).
    let mut ping =
        tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
    loop {
        tokio::select! {
            _ = ping.tick() => {
                if !send(&mut sink, WsMessage::Ping(Vec::new().into())).await {
                    break;
                }
            }
            outbound = outbound_rx.recv() => match outbound {
                Some(frame) => {
                    if !send(&mut sink, WsMessage::text(render_server_frame(&frame))).await {
                        break;
                    }
                }
                None => break,
            },
            inbound = stream.next() => match inbound {
                Some(Ok(WsMessage::Text(text))) => {
                    match handle_client_frame(&state, &authed, text.as_str()).await {
                        ClientAction::Hangup => break,
                        ClientAction::Continue { reply } => {
                            if let Some(frame) = reply {
                                let text = render_server_frame(&frame);
                                if !send(&mut sink, WsMessage::text(text)).await {
                                    break;
                                }
                            }
                        }
                    }
                }
                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {} // pings/pongs and binary frames are ignored
            },
        }
    }
    state.hub.remove(&authed.device_id, connection_id);
}

/// Send one message, giving up after [`SEND_TIMEOUT`]. False when the
/// connection should close.
async fn send<S>(sink: &mut S, message: WsMessage) -> bool
where
    S: futures_util::Sink<WsMessage> + Unpin,
{
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, sink.send(message)).await,
        Ok(Ok(()))
    )
}

/// Expect the first frame to be a valid auth frame. Any other behavior
/// (wrong token, wrong frame, timeout, disconnect) closes the connection.
async fn authenticate_socket(socket: &mut WebSocket, state: &AppState) -> Option<AuthedDevice> {
    let first = tokio::time::timeout(AUTH_TIMEOUT, socket.recv())
        .await
        .ok()??;
    let WsMessage::Text(text) = first.ok()? else {
        return None;
    };
    let ClientFrame::Auth { token } = parse_client_frame(text.as_str())? else {
        return None;
    };
    auth::authenticate_token(state, &token).await.ok()
}

/// What to do after one client frame.
enum ClientAction {
    /// Close the connection.
    Hangup,
    /// Keep going, optionally replying with one frame.
    Continue { reply: Option<ServerFrame> },
}

/// Handle one client frame.
async fn handle_client_frame(state: &AppState, authed: &AuthedDevice, text: &str) -> ClientAction {
    let Some(frame) = parse_client_frame(text) else {
        return ClientAction::Hangup;
    };
    match frame {
        ClientFrame::Auth { .. } => ClientAction::Hangup, // already authenticated
        ClientFrame::Ack { message_id } => {
            // Database trouble is rare; the client will reconnect and resend.
            let reply = if messages::mark_delivered(&state.db, &message_id, &authed.device_id)
                .await
                .is_ok()
            {
                Some(ServerFrame::AckOk { message_id })
            } else {
                None
            };
            ClientAction::Continue { reply }
        }
    }
}

/// Sweep away expired undelivered messages and expired blobs once a minute.
pub fn spawn_sweeper(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            // Clean up expired undelivered messages; one failed pass is not
            // fatal.
            let keep_older_than = now() - state.cfg.queue_ttl_seconds;
            let _ = messages::cleanup_expired(&state.db, keep_older_than).await;
            let sent_before = now() - messages::RECENT_SENDS_SECONDS;
            let _ = messages::forget_sends(&state.db, sent_before).await;
            // Clean up expired blobs: rows and stored objects.
            blobs::sweep_expired(&state.db, state.blob_store.as_ref()).await;
        }
    });
}
