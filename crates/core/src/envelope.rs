//! The client-side envelope around MLS material sent through the relay.
//!
//! The server stores and forwards payloads as opaque bytes. Every payload a
//! client sends is a small JSON envelope: a MLS message (commit or
//! application message) or a Welcome that lets a new device join a group.
//! Everything inside is MLS ciphertext except the envelope kind.
//!
//! MLS bytes travel inside the envelope unless the envelope would pass the
//! relay's message limit. Then they go to the blob store, as they are
//! (already MLS ciphertext), and the envelope names the blob instead
//! (decision 0023): with the hybrid ciphersuite a Welcome for a group at
//! the default caps is several megabytes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The relay's default limit on one message payload, in bytes
/// (`THRUM_MESSAGE_MAX_BYTES`). Clients carry MLS bytes in the envelope only
/// when the whole envelope fits; a server configured lower answers `413`,
/// and the client sends the same bytes as a blob instead.
pub const MESSAGE_MAX_BYTES: usize = 256 * 1024;

/// A payload as it travels through the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Envelope {
    /// A TLS-serialized MLS `Welcome`; lets one device join a group.
    Welcome(Body),
    /// A TLS-serialized MLS message: commit or application message.
    Mls(Body),
}

/// Where an envelope's MLS bytes are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Body {
    /// In the envelope, as standard base64.
    Inline { data: String },
    /// In the blob store.
    Blob { blob: BlobRef },
}

/// MLS bytes kept in the blob store. The id is a fetch capability like an
/// attachment's; the size and digest let the receiver tell a damaged or
/// swapped download from the bytes the sender stored, and fetch again
/// rather than hand MLS a corrupt message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    /// The blob id: the first 32 hex digits of `sha256`, so a retried
    /// upload of the same bytes names the same blob.
    pub id: String,
    /// Length of the bytes.
    pub size: u64,
    /// SHA-256 of the bytes, lowercase hex.
    pub sha256: String,
}

impl BlobRef {
    /// The reference for `bytes`.
    pub fn for_bytes(bytes: &[u8]) -> Self {
        let sha256 = hex(&Sha256::digest(bytes));
        Self {
            id: sha256[..32].to_string(),
            size: bytes.len() as u64,
            sha256,
        }
    }

    /// Whether the id is one a client may put in a request path: 32 hex
    /// digits. A reference with any other id is malformed.
    pub fn has_valid_id(&self) -> bool {
        crate::attachment::is_blob_id(&self.id)
    }

    /// Whether `bytes` are the bytes this reference names.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && hex(&Sha256::digest(bytes)) == self.sha256
    }
}

/// The two kinds of envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Welcome,
    Mls,
}

impl Kind {
    fn wrap(self, body: Body) -> Envelope {
        match self {
            Kind::Welcome => Envelope::Welcome(body),
            Kind::Mls => Envelope::Mls(body),
        }
    }
}

/// A payload ready to send: the relay payload bytes and, when the MLS
/// bytes go to the blob store, the blob to upload first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub payload: Vec<u8>,
    pub blob: Option<(BlobRef, Vec<u8>)>,
}

impl Outgoing {
    /// Carry `bytes` in the envelope when the envelope fits in
    /// `max_message_bytes`, and as a blob otherwise.
    pub fn new(kind: Kind, bytes: &[u8], max_message_bytes: usize) -> Self {
        let inline = encode_envelope(&kind.wrap(Body::Inline {
            data: STANDARD.encode(bytes),
        }));
        if inline.len() <= max_message_bytes {
            Self {
                payload: inline,
                blob: None,
            }
        } else {
            Self::as_blob(kind, bytes)
        }
    }

    /// Carry `bytes` as a blob whatever their size: for a server whose
    /// message limit is lower than [`MESSAGE_MAX_BYTES`].
    pub fn as_blob(kind: Kind, bytes: &[u8]) -> Self {
        let blob = BlobRef::for_bytes(bytes);
        Self {
            payload: encode_envelope(&kind.wrap(Body::Blob { blob: blob.clone() })),
            blob: Some((blob, bytes.to_vec())),
        }
    }
}

impl Envelope {
    /// Wrap serialized MLS bytes as an `mls` envelope, inline.
    pub fn mls(bytes: &[u8]) -> Self {
        Envelope::Mls(Body::Inline {
            data: STANDARD.encode(bytes),
        })
    }

    /// Wrap a serialized `Welcome`, inline.
    pub fn welcome(bytes: &[u8]) -> Self {
        Envelope::Welcome(Body::Inline {
            data: STANDARD.encode(bytes),
        })
    }

    /// Which kind of envelope this is.
    pub fn kind(&self) -> Kind {
        match self {
            Envelope::Welcome(_) => Kind::Welcome,
            Envelope::Mls(_) => Kind::Mls,
        }
    }

    fn body(&self) -> &Body {
        match self {
            Envelope::Welcome(body) | Envelope::Mls(body) => body,
        }
    }

    /// The inline bytes, or `None` when they are in a blob or the
    /// envelope is malformed.
    pub fn data(&self) -> Option<Vec<u8>> {
        match self.body() {
            Body::Inline { data } => STANDARD.decode(data).ok(),
            Body::Blob { .. } => None,
        }
    }

    /// The blob that holds the bytes, if they are not inline.
    pub fn blob(&self) -> Option<&BlobRef> {
        match self.body() {
            Body::Blob { blob } => Some(blob),
            Body::Inline { .. } => None,
        }
    }
}

/// Serialize an envelope to the bytes that travel through the relay.
pub fn encode_envelope(envelope: &Envelope) -> Vec<u8> {
    serde_json::to_vec(envelope).expect("envelope serializes")
}

/// Parse relay payload bytes into an envelope; `None` when malformed.
pub fn decode_envelope(payload: &[u8]) -> Option<Envelope> {
    serde_json::from_slice(payload).ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What clients exchange inside MLS application messages. Everything here is
/// encrypted like an ordinary message; the server only ever sees ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMessage {
    /// A plain chat text.
    Text { text: String },
    /// A chat text that quotes an earlier message by its relay id.
    Reply { reply_to: String, text: String },
    /// Replace the text of an earlier message the sender wrote.
    Edit { message_id: String, text: String },
    /// Retract an earlier message the sender wrote.
    Delete { message_id: String },
    /// Tell the group these messages have been read (by their relay ids).
    Read { message_ids: Vec<String> },
    /// An attachment: the blob holds the encrypted file, the key and nonce
    /// here let group members decrypt it. Nothing here is plaintext to the
    /// server; the whole envelope rides inside MLS.
    Attachment {
        blob_id: String,
        key_b64: String,
        nonce_b64: String,
        name: String,
        mime: String,
        size: u64,
        /// SHA-256 of the plaintext, hex encoded.
        sha256: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let envelope = Envelope::mls(b"ciphertext bytes");
        let bytes = encode_envelope(&envelope);
        let decoded = decode_envelope(&bytes).expect("parses");
        assert_eq!(decoded, envelope);
        assert_eq!(decoded.data().expect("data"), b"ciphertext bytes");
    }

    #[test]
    fn envelope_kinds_are_distinct_and_opaque() {
        let welcome = encode_envelope(&Envelope::welcome(b"w"));
        let mls = encode_envelope(&Envelope::mls(b"m"));
        let welcome = String::from_utf8(welcome).expect("utf8");
        assert!(welcome.contains(r#""kind":"welcome""#));
        let mls = String::from_utf8(mls).expect("utf8");
        assert!(mls.contains(r#""kind":"mls""#));
        assert!(decode_envelope(b"not json").is_none());
    }

    #[test]
    fn small_bytes_ride_in_the_envelope() {
        let outgoing = Outgoing::new(Kind::Mls, b"commit", MESSAGE_MAX_BYTES);
        assert!(outgoing.blob.is_none());
        let envelope = decode_envelope(&outgoing.payload).expect("parses");
        assert_eq!(envelope, Envelope::mls(b"commit"));
        assert_eq!(envelope.data().expect("inline"), b"commit");
        assert!(envelope.blob().is_none());
    }

    #[test]
    fn bytes_past_the_message_limit_go_to_a_blob() {
        let welcome = vec![7u8; MESSAGE_MAX_BYTES];
        let outgoing = Outgoing::new(Kind::Welcome, &welcome, MESSAGE_MAX_BYTES);
        assert!(
            outgoing.payload.len() < 256,
            "the envelope only names the blob"
        );
        let (blob, bytes) = outgoing.blob.clone().expect("a blob");
        assert_eq!(bytes, welcome);
        assert!(blob.has_valid_id());
        assert!(blob.matches(&welcome));
        let envelope = decode_envelope(&outgoing.payload).expect("parses");
        assert_eq!(envelope.kind(), Kind::Welcome);
        assert_eq!(envelope.blob(), Some(&blob));
        assert!(envelope.data().is_none());
        // A retry names the same blob, so the upload is idempotent.
        assert_eq!(
            Outgoing::new(Kind::Welcome, &welcome, MESSAGE_MAX_BYTES),
            outgoing
        );
    }

    #[test]
    fn the_limit_is_measured_on_the_whole_envelope() {
        // Base64 grows the bytes by a third, so bytes well under the limit
        // can still make an envelope over it.
        let bytes = vec![1u8; MESSAGE_MAX_BYTES * 3 / 4];
        assert!(
            Outgoing::new(Kind::Mls, &bytes, MESSAGE_MAX_BYTES)
                .blob
                .is_some()
        );
        assert!(
            Outgoing::new(Kind::Mls, &bytes, MESSAGE_MAX_BYTES * 2)
                .blob
                .is_none()
        );
    }

    #[test]
    fn a_damaged_or_swapped_blob_does_not_match() {
        let blob = BlobRef::for_bytes(b"the welcome");
        assert!(!blob.matches(b"the welcomf"));
        assert!(!blob.matches(b"the welcome!"));
        assert!(!blob.matches(b""));
        let forged = BlobRef {
            id: "../../etc/passwd".into(),
            ..blob
        };
        assert!(!forged.has_valid_id());
    }

    #[test]
    fn app_message_roundtrip() {
        let message = AppMessage::Text {
            text: "hello".to_string(),
        };
        let bytes = serde_json::to_vec(&message).expect("serializes");
        assert_eq!(
            serde_json::from_slice::<AppMessage>(&bytes).expect("parses"),
            message
        );
        let bytes = String::from_utf8(bytes).expect("utf8");
        assert!(bytes.contains(r#""type":"text""#));
    }

    #[test]
    fn attachment_message_roundtrip() {
        let message = AppMessage::Attachment {
            blob_id: "b1".to_string(),
            key_b64: "a2V5".to_string(),
            nonce_b64: "bm9uY2U=".to_string(),
            name: "photo.jpg".to_string(),
            mime: "image/jpeg".to_string(),
            size: 1024,
            sha256: "ab".repeat(32),
        };
        let bytes = serde_json::to_vec(&message).expect("serializes");
        assert_eq!(
            serde_json::from_slice::<AppMessage>(&bytes).expect("parses"),
            message
        );
        let bytes = String::from_utf8(bytes).expect("utf8");
        assert!(bytes.contains(r#""type":"attachment""#));
    }
}
