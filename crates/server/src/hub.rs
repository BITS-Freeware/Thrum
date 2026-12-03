//! Live delivery hub: which devices are connected right now.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thrum_core::protocol::ServerFrame;
use tokio::sync::mpsc;

/// Frames waiting for one connection's socket. A client that stops reading
/// fills this and is disconnected; what it missed stays in the delivery
/// queue for its next connection.
pub const OUTBOUND_FRAMES: usize = 256;

/// Sockets that have connected but not yet authenticated, from one client
/// address (an IPv6 address counts by its /64) and in all.
pub const PENDING_AUTH_PER_ADDRESS: u32 = 32;
pub const PENDING_AUTH_TOTAL: u32 = 1024;

/// One registered connection: its id and the only sender to its socket.
#[derive(Debug)]
struct Connection {
    id: u64,
    sender: mpsc::Sender<ServerFrame>,
}

/// Tracks the WebSocket connection of every authenticated device.
///
/// A device has at most one live connection. The hub holds the only sender
/// into each connection's outbound channel, so dropping an entry closes
/// that socket once its buffered frames are written: a reconnect replaces,
/// and closes, the older connection, and ending a device closes its socket.
/// A connection that ends only removes its own entry, never a newer one.
#[derive(Debug, Default, Clone)]
pub struct WsHub {
    inner: Arc<Mutex<HashMap<String, Connection>>>,
    next_id: Arc<AtomicU64>,
    pending: Arc<Mutex<Pending>>,
}

/// Counts of sockets waiting to authenticate.
#[derive(Debug, Default)]
struct Pending {
    total: u32,
    by_address: HashMap<String, u32>,
}

/// A socket's place among those waiting to authenticate; dropping it
/// gives the place back.
#[derive(Debug)]
pub struct PendingAuth {
    pending: Arc<Mutex<Pending>>,
    key: String,
}

impl Drop for PendingAuth {
    fn drop(&mut self) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending.total = pending.total.saturating_sub(1);
        if let Some(count) = pending.by_address.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                pending.by_address.remove(&self.key);
            }
        }
    }
}

impl WsHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Connection>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Register a connected device, replacing (and so closing) any previous
    /// connection. Returns the connection id to pass to [`WsHub::remove`].
    /// The caller must not keep a clone of `sender`.
    pub fn register(&self, device_id: &str, sender: mpsc::Sender<ServerFrame>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.map()
            .insert(device_id.to_string(), Connection { id, sender });
        id
    }

    /// Forget a connection that ended, if it is still the registered one.
    pub fn remove(&self, device_id: &str, connection_id: u64) {
        let mut map = self.map();
        if map
            .get(device_id)
            .is_some_and(|connection| connection.id == connection_id)
        {
            map.remove(device_id);
        }
    }

    /// Close the devices' live connections, if any: they were revoked,
    /// logged out or deleted.
    pub fn disconnect(&self, device_ids: &[String]) {
        let mut map = self.map();
        for device_id in device_ids {
            map.remove(device_id);
        }
    }

    /// Push a frame to every listed device that is currently connected.
    /// Devices that are offline simply miss it; the delivery queue covers
    /// them when they reconnect. A connection whose outbound frames are
    /// full is not reading: it is dropped, which closes its socket, and the
    /// device gets the frame from the queue when it reconnects.
    pub fn broadcast(&self, device_ids: &[String], frame: &ServerFrame) {
        let mut map = self.map();
        for device_id in device_ids {
            let full = match map.get(device_id) {
                Some(connection) => matches!(
                    connection.sender.try_send(frame.clone()),
                    Err(mpsc::error::TrySendError::Full(_))
                ),
                None => false,
            };
            if full {
                map.remove(device_id);
            }
        }
    }

    /// True when the device has a registered live connection.
    pub fn is_connected(&self, device_id: &str) -> bool {
        self.map().contains_key(device_id)
    }

    /// Take a place for a socket that has not authenticated yet, or `None`
    /// when its address or the server already has too many waiting.
    pub fn try_pending_auth(&self, client: IpAddr) -> Option<PendingAuth> {
        let key = crate::ratelimit::address_key(client);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let from_address = pending.by_address.get(&key).copied().unwrap_or(0);
        if pending.total >= PENDING_AUTH_TOTAL || from_address >= PENDING_AUTH_PER_ADDRESS {
            return None;
        }
        pending.total += 1;
        *pending.by_address.entry(key.clone()).or_insert(0) += 1;
        Some(PendingAuth {
            pending: self.pending.clone(),
            key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_that_does_not_drain_is_dropped_when_full() {
        let hub = WsHub::new();
        let (sender, receiver) = mpsc::channel(OUTBOUND_FRAMES);
        hub.register("d1", sender);
        let frame = ServerFrame::CaughtUp;
        for _ in 0..OUTBOUND_FRAMES {
            hub.broadcast(&["d1".to_string()], &frame);
        }
        assert!(hub.is_connected("d1"));
        hub.broadcast(&["d1".to_string()], &frame);
        assert!(!hub.is_connected("d1"));
        drop(receiver);
    }

    #[test]
    fn waiting_sockets_are_counted_per_address_and_given_back() {
        let hub = WsHub::new();
        let one: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "2001:db8::1".parse().unwrap();
        let same_prefix: IpAddr = "2001:db8::2".parse().unwrap();
        let places: Vec<_> = (0..PENDING_AUTH_PER_ADDRESS)
            .map(|_| hub.try_pending_auth(one).unwrap())
            .collect();
        assert!(hub.try_pending_auth(one).is_none());
        let v6: Vec<_> = (0..PENDING_AUTH_PER_ADDRESS)
            .map(|_| hub.try_pending_auth(other).unwrap())
            .collect();
        assert!(hub.try_pending_auth(same_prefix).is_none());
        drop(places);
        assert!(hub.try_pending_auth(one).is_some());
        drop(v6);
    }
}
