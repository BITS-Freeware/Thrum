//! Receiving messages over the server's WebSocket.
//!
//! This module only transports relay frames; interpreting the opaque
//! payloads (MLS processing) is the caller's job via the `interpret`
//! callback. A message is acknowledged, so the server stops queueing it,
//! only once `interpret` returns `Ok`. An `Err` means the message could not
//! be handled yet (the network failed, say): it stays unacknowledged, and
//! the connection stops there so later messages are not applied out of
//! order. The server offers it again on the next connection.

use std::collections::HashSet;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use thrum_core::protocol::{ClientFrame, ServerFrame, decode_payload};
use tokio_tungstenite::tungstenite::Message;

use crate::session::Session;

tokio::task_local! {
    /// Set around each call to `interpret`: whether the frame came after
    /// the server's `caught_up` marker, as a live push. Catch-up frames come
    /// in the order the server stored them; live frames can overtake each
    /// other.
    static LIVE: bool;
}

/// Whether the frame being interpreted came live, after catch-up. Outside
/// a connection (a caller that interprets a payload itself) it is true.
pub fn frame_is_live() -> bool {
    LIVE.try_with(|live| *live).unwrap_or(true)
}

/// Why `recv` returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// The time is up, the first message came with `once`, or the server
    /// closed the connection.
    Done,
    /// Something changed on the server that no message says (decision
    /// 0026): the caller looks at the requests and syncs, and may then
    /// receive again.
    Changed,
}

/// How `recv` behaves.
#[derive(Debug, Clone, Copy)]
pub struct RecvOptions {
    /// Stop after the first delivered message.
    pub once: bool,
    /// Give up after this many seconds without traffic.
    pub timeout_secs: u64,
}

/// Connect to the server, authenticate, interpret one payload at a time,
/// print what the interpreter returns, and acknowledge each message it
/// handled. Returns the interpreter's error, with the message left
/// queued, when it could not handle one. It also returns when the server
/// says something else changed, once every acknowledgement is confirmed.
///
/// With `once`, the call returns after the server confirms the first
/// acknowledgement, which makes scripts and tests deterministic.
pub async fn recv(
    session: &Session,
    options: &RecvOptions,
    interpret: impl AsyncFnMut(&str, &str, &str, &[u8]) -> Result<Option<String>, String>,
    emit: impl FnMut(String),
) -> Result<Received, String> {
    run(session, options, false, interpret, emit).await
}

/// How long [`drain`] waits for the server's next frame.
const DRAIN_TIMEOUT_SECS: u64 = 10;

/// The start of the error [`drain`] returns when the connection ended before
/// the server had sent the whole queue.
const CUT: &str = "the connection ended before everything queued was here";

/// Whether an error from [`drain`] means that the connection was cut. What
/// was applied is acknowledged; connecting again gets the rest.
pub fn is_cut(error: &str) -> bool {
    error.starts_with(CUT)
}

/// Apply everything queued for this device, then return: once the server
/// says the queue is sent and has confirmed every acknowledgement. Use this
/// before anything that needs a current group state. Fails when the
/// connection ends, or the server goes quiet, before the queue is sent.
pub async fn drain(
    session: &Session,
    interpret: impl AsyncFnMut(&str, &str, &str, &[u8]) -> Result<Option<String>, String>,
    emit: impl FnMut(String),
) -> Result<(), String> {
    let options = RecvOptions {
        once: false,
        timeout_secs: DRAIN_TIMEOUT_SECS,
    };
    // The caller looks at the server's state next anyway.
    run(session, &options, true, interpret, emit)
        .await
        .map(|_| ())
}

async fn run(
    session: &Session,
    options: &RecvOptions,
    until_caught_up: bool,
    mut interpret: impl AsyncFnMut(&str, &str, &str, &[u8]) -> Result<Option<String>, String>,
    mut emit: impl FnMut(String),
) -> Result<Received, String> {
    let url = ws_url(&session.server)?;
    let stream = tokio_tungstenite::connect_async_tls_with_config(
        url,
        None,
        false,
        Some(tokio_tungstenite::Connector::Rustls(crate::tls::config())),
    )
    .await
    .map_err(|error| format!("websocket connect failed: {error}"))?
    .0;
    let (mut sink, mut source) = stream.split();

    let auth = ClientFrame::Auth {
        token: session.token.clone(),
    };
    // While draining, a connection that takes no more frames is a cut one.
    let not_sent = |error: String| {
        if until_caught_up {
            format!("{CUT}: {error}")
        } else {
            error
        }
    };
    send_frame(&mut sink, &auth).await.map_err(not_sent)?;

    let timeout = Duration::from_secs(options.timeout_secs);
    let mut deadline = tokio::time::Instant::now() + timeout;
    let mut seen = HashSet::new();
    let mut awaiting_ack: Option<String> = None;
    let mut unconfirmed = HashSet::new();
    let mut caught_up = false;
    let mut changed = false;
    loop {
        if caught_up && unconfirmed.is_empty() {
            if until_caught_up {
                return Ok(Received::Done);
            }
            if changed {
                return Ok(Received::Changed);
            }
        }
        let incoming = tokio::time::timeout_at(deadline, source.next()).await;
        if until_caught_up {
            // A long queue may take a while. Only silence ends the wait.
            deadline = tokio::time::Instant::now() + timeout;
        }
        match incoming {
            // The queue is not here in full, so the caller's groups may be
            // behind. Once it is, only a confirmation is missing, and the
            // server offers that message again.
            Err(_elapsed) if until_caught_up && !caught_up => {
                return Err("the server stopped sending before everything queued was here".into());
            }
            Ok(None) if until_caught_up && !caught_up => return Err(CUT.into()),
            Ok(Some(Err(error))) if until_caught_up && !caught_up => {
                return Err(format!("{CUT}: {error}"));
            }
            Ok(Some(Err(_))) if until_caught_up => return Ok(Received::Done),
            Err(_elapsed) => return Ok(Received::Done), // quiet for the whole timeout
            Ok(None) => return Ok(Received::Done),      // server closed the connection
            Ok(Some(Err(error))) => return Err(format!("websocket error: {error}")),
            Ok(Some(Ok(Message::Text(text)))) => {
                let Ok(frame) = serde_json::from_str::<ServerFrame>(text.as_str()) else {
                    continue; // ignore frames we do not understand
                };
                match frame {
                    ServerFrame::AuthOk { .. } => {}
                    ServerFrame::Message {
                        conversation_id,
                        message_id,
                        sender_username,
                        payload_base64,
                        ..
                    } => {
                        if !seen.insert(message_id.clone()) {
                            continue; // live and queued copies can overlap
                        }
                        let line = LIVE
                            .scope(
                                caught_up,
                                interpret_payload(
                                    &mut interpret,
                                    &conversation_id,
                                    &message_id,
                                    &sender_username,
                                    &payload_base64,
                                ),
                            )
                            .await
                            .map_err(|error| format!("{error}; the message stays queued"))?;
                        if let Some(line) = line {
                            emit(line);
                        }
                        send_frame(
                            &mut sink,
                            &ClientFrame::Ack {
                                message_id: message_id.clone(),
                            },
                        )
                        .await
                        .map_err(not_sent)?;
                        unconfirmed.insert(message_id.clone());
                        if options.once {
                            awaiting_ack = Some(message_id);
                        }
                    }
                    ServerFrame::AckOk { message_id } => {
                        unconfirmed.remove(&message_id);
                        if options.once && awaiting_ack.as_deref() == Some(message_id.as_str()) {
                            return Ok(Received::Done);
                        }
                    }
                    ServerFrame::CaughtUp => caught_up = true,
                    ServerFrame::Changed => changed = true,
                }
            }
            Ok(Some(Ok(_))) => {} // binary, ping and pong frames
        }
    }
}

/// Decode and interpret one base64 payload. A payload that is not valid
/// base64 can never be handled, so it counts as handled with nothing to show.
async fn interpret_payload(
    interpret: &mut impl AsyncFnMut(&str, &str, &str, &[u8]) -> Result<Option<String>, String>,
    conversation_id: &str,
    message_id: &str,
    sender_username: &str,
    payload_base64: &str,
) -> Result<Option<String>, String> {
    let Some(payload) = decode_payload(payload_base64) else {
        return Ok(None);
    };
    interpret(conversation_id, message_id, sender_username, &payload).await
}

async fn send_frame(
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    frame: &ClientFrame,
) -> Result<(), String> {
    let text = serde_json::to_string(frame).expect("client frames serialize");
    sink.send(Message::text(text))
        .await
        .map_err(|error| format!("websocket send failed: {error}"))
}

/// Turn the server base URL into its WebSocket URL.
fn ws_url(base: &str) -> Result<String, String> {
    let mut url = url::Url::parse(base).map_err(|error| format!("bad server url: {error}"))?;
    let ws_scheme = match url.scheme() {
        "http" => "ws",
        "https" => "wss",
        other => return Err(format!("unsupported scheme {other}")),
    };
    url.set_scheme(ws_scheme)
        .map_err(|_| "cannot switch scheme".to_string())?;
    url.set_path("/v1/ws");
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_url_matches_http_scheme() {
        assert_eq!(
            ws_url("http://127.0.0.1:8080").expect("valid"),
            "ws://127.0.0.1:8080/v1/ws"
        );
        assert_eq!(
            ws_url("https://example.com").expect("valid"),
            "wss://example.com/v1/ws"
        );
        assert!(ws_url("ftp://example.com").is_err());
    }

    #[tokio::test]
    async fn interpret_payload_decodes_base64() {
        let encoded = thrum_core::protocol::encode_payload(b"plain");
        let line = interpret_payload(
            &mut async |_conversation: &str, _message_id: &str, _sender: &str, payload: &[u8]| {
                Ok(Some(String::from_utf8_lossy(payload).into_owned()))
            },
            "conv",
            "m1",
            "alice",
            &encoded,
        )
        .await;
        assert_eq!(line, Ok(Some("plain".to_string())));
    }
}
