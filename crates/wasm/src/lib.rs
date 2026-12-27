//! WebAssembly bindings for the Thrum core.
//!
//! The web client gets exactly the same cryptographic operations as the CLI:
//! MLS group handling through [`DeviceCrypto`], the per-file attachment
//! crypto, and the application-message codec. Key material never leaves the
//! page; the caller stores [`DeviceState`] JSON in IndexedDB.

use js_sys::Uint8Array;
use serde::Serialize;
use serde_wasm_bindgen::to_value;
use thrum_core as core;
use thrum_core::attachment::{FileKey, encrypt_file, open_file};
use thrum_core::envelope::AppMessage;
use thrum_core::membership::ServerRoster;
use thrum_core::mls::{DeviceCrypto, Incoming};
use thrum_core::protocol::{decode_payload, encode_payload};
use thrum_core::vault::{self, VaultError};
use wasm_bindgen::prelude::*;

/// Turn a JS byte array into a plain `Vec<u8>`.
fn bytes(value: Uint8Array) -> Vec<u8> {
    value.to_vec()
}

/// Turn bytes into a fresh JS byte array.
fn array(bytes: &[u8]) -> Uint8Array {
    let array = Uint8Array::new_with_length(bytes.len() as u32);
    array.copy_from(bytes);
    array
}

/// Build a JS object `{ [key]: value, ... }` from string pairs.
fn object(entries: &[(&str, JsValue)]) -> Result<JsValue, JsValue> {
    let object = js_sys::Object::new();
    for (key, value) in entries {
        js_sys::Reflect::set(&object, &(*key).into(), value)?;
    }
    Ok(object.into())
}

/// Parse the server's view of a conversation from JSON:
/// `{ "<username>": { "<device id>": "<base64 signature key>" | null } }`,
/// one entry per member account with its active devices.
fn roster(json: &str) -> Result<ServerRoster, JsValue> {
    use base64::Engine as _;
    use std::collections::BTreeMap;
    let accounts: BTreeMap<String, BTreeMap<String, Option<String>>> =
        serde_json::from_str(json).map_err(|error| JsValue::from_str(&error.to_string()))?;
    let mut roster = ServerRoster::new();
    for (username, devices) in accounts {
        let mut keys = Vec::new();
        for (device_id, key) in devices {
            let key = key
                .map(|key| base64::engine::general_purpose::STANDARD.decode(key))
                .transpose()
                .map_err(|error| JsValue::from_str(&error.to_string()))?;
            keys.push((device_id, key));
        }
        roster.add_account(&username, keys);
    }
    Ok(roster)
}

/// A device's MLS state. Create with [`new_device`] or
/// [`DeviceState::from_json`]; persist with [`DeviceState::to_json`].
#[wasm_bindgen]
pub struct DeviceState {
    inner: DeviceCrypto,
}

#[wasm_bindgen]
impl DeviceState {
    /// Serialize the device's private key material to JSON for IndexedDB.
    #[wasm_bindgen(js_name = toJSON)]
    pub fn to_json(&self) -> Result<String, JsValue> {
        self.inner.to_json().map_err(js_error)
    }

    /// The device identity (`username#device-id`).
    #[wasm_bindgen(getter, js_name = identity)]
    pub fn identity(&self) -> String {
        self.inner.identity().to_string()
    }

    /// The username part of the device identity.
    #[wasm_bindgen(getter, js_name = username)]
    pub fn username(&self) -> String {
        self.inner.username().to_string()
    }

    /// A fresh serialized one-time key package for this device.
    pub fn new_key_package(&self) -> Result<Uint8Array, JsValue> {
        self.inner
            .new_key_package()
            .map(|bytes| array(&bytes))
            .map_err(js_error)
    }

    /// A last-resort key package. The server keeps it and serves it again
    /// after the one-time stock is empty.
    pub fn new_last_resort_key_package(&self) -> Result<Uint8Array, JsValue> {
        self.inner
            .new_last_resort_key_package()
            .map(|bytes| array(&bytes))
            .map_err(js_error)
    }

    /// Whether this device holds the private keys for one of its own key
    /// packages. A device restored from older state does not hold those of
    /// packages it uploaded later.
    pub fn holds_key_package(&self, package: Uint8Array) -> Result<bool, JsValue> {
        self.inner
            .holds_key_package(&bytes(package))
            .map_err(js_error)
    }

    /// Validate a fetched key package and return the identity it claims.
    pub fn key_package_identity(&self, package: Uint8Array) -> Result<String, JsValue> {
        self.inner
            .key_package_identity(&bytes(package))
            .map_err(js_error)
    }

    /// Check a key package fetched for `identity` before adding it: it must
    /// claim that identity and carry the signature key the server bound to
    /// the device. `roster` is the JSON described at [`roster`]. Throws with
    /// the reason when the package must not be added.
    pub fn check_key_package(
        &self,
        package: Uint8Array,
        identity: &str,
        roster_json: &str,
    ) -> Result<(), JsValue> {
        self.inner
            .check_key_package(&bytes(package), identity, &roster(roster_json)?)
            .map_err(|reason| JsValue::from_str(&reason))
    }

    /// This device's public signature key, as the server binds it.
    pub fn signature_key(&self) -> Uint8Array {
        array(&self.inner.signature_key())
    }

    /// True when this device has joined the conversation's MLS group.
    pub fn has_group(&self, conversation_id: &str) -> Result<bool, JsValue> {
        self.inner.has_group(conversation_id).map_err(js_error)
    }

    /// Create the MLS group for a conversation. Idempotent.
    pub fn create_group(&self, conversation_id: &str) -> Result<(), JsValue> {
        self.inner.create_group(conversation_id).map_err(js_error)
    }

    /// Stage an add commit from serialized key packages; the group stays in
    /// its epoch until [`DeviceState::confirm_commit`] once the server took
    /// the commit (decision 0018). Returns a pending commit, as
    /// [`DeviceState::pending_commit`] does. `rejoins` are the device ids
    /// with an open request to be welcomed again (decision 0020).
    pub fn stage_add_members(
        &self,
        conversation_id: &str,
        key_packages: Vec<Uint8Array>,
        rejoins: Vec<String>,
    ) -> Result<JsValue, JsValue> {
        let packages: Vec<Vec<u8>> = key_packages.iter().map(|p| bytes(p.clone())).collect();
        let pending = self
            .inner
            .stage_add_members(conversation_id, &packages, &rejoins)
            .map_err(js_error)?;
        pending_object(&pending)
    }

    /// Stage a commit that removes the leaf with `identity`.
    pub fn stage_remove_member(
        &self,
        conversation_id: &str,
        identity: &str,
    ) -> Result<JsValue, JsValue> {
        let pending = self
            .inner
            .stage_remove_member(conversation_id, identity)
            .map_err(js_error)?;
        pending_object(&pending)
    }

    /// Stage one commit that replaces the leaves of devices that asked to
    /// be welcomed again with fresh ones (decision 0020). `identities` and
    /// `key_packages` pair up in order.
    pub fn stage_replace_members(
        &self,
        conversation_id: &str,
        identities: Vec<String>,
        key_packages: Vec<Uint8Array>,
    ) -> Result<JsValue, JsValue> {
        let packages: Vec<Vec<u8>> = key_packages.iter().map(|p| bytes(p.clone())).collect();
        let pending = self
            .inner
            .stage_replace_members(conversation_id, &identities, &packages)
            .map_err(js_error)?;
        pending_object(&pending)
    }

    /// The commit this device staged and has neither confirmed nor
    /// discarded: `{ epoch, commit, welcome, rejoined, restart }`, or `null`.
    pub fn pending_commit(&self, conversation_id: &str) -> Result<JsValue, JsValue> {
        match self
            .inner
            .pending_commit(conversation_id)
            .map_err(js_error)?
        {
            Some(pending) => pending_object(&pending),
            None => Ok(JsValue::NULL),
        }
    }

    /// The server took the pending commit, and its welcome with it: merge
    /// it.
    pub fn confirm_commit(&self, conversation_id: &str) -> Result<(), JsValue> {
        self.inner.confirm_commit(conversation_id).map_err(js_error)
    }

    /// Another commit took the epoch: drop the pending commit.
    pub fn discard_commit(&self, conversation_id: &str) -> Result<(), JsValue> {
        self.inner.discard_commit(conversation_id).map_err(js_error)
    }

    /// Drop this device's copy of the group, after asking to be welcomed
    /// again (decisions 0020 and 0021).
    pub fn forget_group(&self, conversation_id: &str) -> Result<(), JsValue> {
        self.inner.forget_group(conversation_id).map_err(js_error)
    }

    /// Drop this device's copy of the group and stage the commit that starts
    /// it over with this device alone in it (decision 0027), given the epoch
    /// the server knows. Returns `{ pending, former }`: the pending commit,
    /// and the identities that were in the group before.
    pub fn stage_restart(
        &self,
        conversation_id: &str,
        server_epoch: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        let (pending, former) = self
            .inner
            .stage_restart(conversation_id, server_epoch.map(|epoch| epoch as u64))
            .map_err(js_error)?;
        let identities = js_sys::Array::new();
        for identity in former {
            identities.push(&identity.into());
        }
        object(&[
            ("pending", pending_object(&pending)?),
            ("former", identities.into()),
        ])
    }

    /// The group's current epoch, counted on across restarts.
    pub fn group_epoch(&self, conversation_id: &str) -> Result<f64, JsValue> {
        self.inner
            .group_epoch(conversation_id)
            .map(|epoch| epoch as f64)
            .map_err(js_error)
    }

    /// Encrypt an application payload for the conversation's group.
    pub fn encrypt(
        &self,
        conversation_id: &str,
        payload: Uint8Array,
    ) -> Result<Uint8Array, JsValue> {
        self.inner
            .encrypt(conversation_id, &bytes(payload))
            .map(|bytes| array(&bytes))
            .map_err(js_error)
    }

    /// Process one serialized MLS message, checking commits against the
    /// server's current roster (JSON as for [`roster`]). Returns
    /// `{ kind: "application", sender, payload }`, `{ kind: "commit" }`,
    /// `{ kind: "ignored" }`, `{ kind: "early" }` or
    /// `{ kind: "rejected", reason }`. A rejected commit leaves the device
    /// unchanged; retry with a fresher roster. An early message is from a
    /// later epoch than the group: leave it queued until the commits
    /// before it are applied.
    pub fn process_incoming(
        &self,
        conversation_id: &str,
        message: Uint8Array,
        roster_json: &str,
    ) -> Result<JsValue, JsValue> {
        let incoming = self
            .inner
            .process_incoming(conversation_id, &bytes(message), &roster(roster_json)?)
            .map_err(js_error)?;
        match incoming {
            Incoming::Application { sender, payload } => object(&[
                ("kind", "application".into()),
                ("sender", sender.into()),
                ("payload", array(&payload).into()),
            ]),
            Incoming::Commit => object(&[("kind", "commit".into())]),
            Incoming::Ignored => object(&[("kind", "ignored".into())]),
            Incoming::Early => object(&[("kind", "early".into())]),
            Incoming::Rejected(reason) => {
                object(&[("kind", "rejected".into()), ("reason", reason.into())])
            }
        }
    }

    /// Process a serialized welcome that arrived in `conversation_id`: join
    /// the group if the welcome is for that conversation and every other
    /// member is on the server's roster with its bound key. `server_epoch`
    /// is the epoch the server knows for the conversation: a welcome to a
    /// group that is not the current one is refused, and a group this device
    /// holds that is behind it is dropped for the welcome (decisions 0018 and
    /// 0027). Returns `{ kind: "joined" }`, or
    /// `{ kind: "refused", reason }` when the welcome brings a device the
    /// server no longer lists, so the caller asks to be welcomed again
    /// (decision 0020). Throws otherwise. Anything but a join leaves the
    /// device unchanged.
    pub fn process_welcome(
        &self,
        conversation_id: &str,
        welcome: Uint8Array,
        roster_json: &str,
        server_epoch: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        match self.inner.process_welcome_at(
            conversation_id,
            &bytes(welcome),
            &roster(roster_json)?,
            server_epoch.map(|epoch| epoch as u64),
        ) {
            Ok(_) => object(&[("kind", "joined".into())]),
            Err(core::mls::MlsError::Refused(reason)) => {
                object(&[("kind", "refused".into()), ("reason", reason.into())])
            }
            Err(error) => Err(js_error(error)),
        }
    }

    /// The current group leaves as `[{ identity, signatureKey }]`, the key
    /// base64 encoded, for pinning. Leaves whose identity is not
    /// `username#device-id` are left out.
    pub fn group_leaves(&self, conversation_id: &str) -> Result<js_sys::Array, JsValue> {
        use base64::Engine as _;
        let leaves = self.inner.group_leaves(conversation_id).map_err(js_error)?;
        let array = js_sys::Array::new();
        for leaf in leaves.into_iter().filter(|leaf| leaf.well_formed()) {
            let key = base64::engine::general_purpose::STANDARD.encode(&leaf.signature_key);
            array.push(&object(&[
                ("identity", leaf.identity.into()),
                ("signatureKey", key.into()),
            ])?);
        }
        Ok(array)
    }

    /// The credential identities of all current group members.
    pub fn group_members(&self, conversation_id: &str) -> Result<js_sys::Array, JsValue> {
        let members = self
            .inner
            .group_members(conversation_id)
            .map_err(js_error)?;
        let array = js_sys::Array::new();
        for member in members {
            array.push(&member.into());
        }
        Ok(array)
    }
}

/// A pending commit as `{ epoch, commit, welcome, rejoined }`, where
/// `welcome` is `null` when it adds nobody.
fn pending_object(pending: &core::mls::PendingCommit) -> Result<JsValue, JsValue> {
    let rejoined = js_sys::Array::new();
    for device_id in &pending.rejoined {
        rejoined.push(&device_id.into());
    }
    object(&[
        ("epoch", (pending.epoch as f64).into()),
        ("commit", array(&pending.commit).into()),
        (
            "welcome",
            match &pending.welcome {
                Some(welcome) => array(welcome).into(),
                None => JsValue::NULL,
            },
        ),
        ("rejoined", rejoined.into()),
        ("restart", pending.is_restart().into()),
    ])
}

/// Identities in the group whose account is no longer a server member.
/// Returns a JS array of identity strings. The caller's own identity is omitted.
#[wasm_bindgen]
pub fn departed_members(
    self_identity: &str,
    group_members: Vec<String>,
    server_members: Vec<String>,
) -> js_sys::Array {
    let array = js_sys::Array::new();
    for identity in core::roster::departed_members(self_identity, &group_members, &server_members) {
        array.push(&identity.into());
    }
    array
}

/// The most devices one commit may say it welcomes back.
#[wasm_bindgen]
pub fn max_rejoined() -> usize {
    core::roster::MAX_REJOINED
}

/// Identities of devices of `username` that asked to be welcomed again and
/// whose leaf is in the group: the leaves to replace (decision 0020).
#[wasm_bindgen]
pub fn plan_rejoins(
    self_identity: &str,
    group_members: Vec<String>,
    username: &str,
    active_device_ids: Vec<String>,
    rejoin_device_ids: Vec<String>,
) -> js_sys::Array {
    let array = js_sys::Array::new();
    for identity in core::roster::plan_rejoins(
        self_identity,
        &group_members,
        username,
        &active_device_ids,
        &rejoin_device_ids,
    ) {
        array.push(&identity.into());
    }
    array
}

/// Plan adds, pending approvals, and removals for one account.
///
/// Returns an array of `{ kind: "add" | "pending" | "remove", identity }`.
#[wasm_bindgen]
pub fn plan_roster(
    self_identity: &str,
    group_members: Vec<String>,
    username: &str,
    active_device_ids: Vec<String>,
    trusted: Vec<String>,
    admit_untrusted: bool,
    known_account: bool,
) -> js_sys::Array {
    let trusted: std::collections::BTreeSet<String> = trusted.into_iter().collect();
    let array = js_sys::Array::new();
    for action in core::roster::plan_roster(
        self_identity,
        &group_members,
        username,
        &active_device_ids,
        &trusted,
        admit_untrusted,
        known_account,
    ) {
        let (kind, identity) = match action {
            core::roster::RosterAction::Add(identity) => ("add", identity),
            core::roster::RosterAction::Pending(identity) => ("pending", identity),
            core::roster::RosterAction::Remove(identity) => ("remove", identity),
        };
        let entry = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&entry, &"kind".into(), &kind.into());
        let _ = js_sys::Reflect::set(&entry, &"identity".into(), &identity.into());
        array.push(&entry);
    }
    array
}

/// Generate fresh key material for a new device identity
/// (`username#device-id`).
#[wasm_bindgen]
pub fn new_device(identity: String) -> DeviceState {
    DeviceState {
        inner: DeviceCrypto::generate(identity),
    }
}

/// Reconstruct a device from [`DeviceState::toJSON`] output.
#[wasm_bindgen(js_name = deviceFromJson)]
///
/// State saved before the hybrid ciphersuite throws an `Error` named
/// `OldStateError`: nothing converts it (decision 0023), and the page has
/// to start over with fresh browser storage.
pub fn device_from_json(json: &str) -> Result<DeviceState, JsValue> {
    DeviceCrypto::from_json(json)
        .map(|inner| DeviceState { inner })
        .map_err(|error| match error {
            core::mls::MlsError::OldState => {
                let js = js_sys::Error::new(&error.to_string());
                js.set_name("OldStateError");
                js.into()
            }
            error => js_error(error),
        })
}

/// Generate a fresh per-file key and nonce as
/// `{ key_base64, nonce_base64 }`, ready to travel inside an
/// `AppMessage::Attachment`.
#[wasm_bindgen(js_name = newFileKey)]
pub fn new_file_key() -> Result<JsValue, JsValue> {
    use base64::Engine as _;
    let key = FileKey::generate();
    let engine = base64::engine::general_purpose::STANDARD;
    #[derive(Serialize)]
    struct KeyJs {
        key_base64: String,
        nonce_base64: String,
    }
    to_value(&KeyJs {
        key_base64: engine.encode(key.key),
        nonce_base64: engine.encode(key.nonce),
    })
    .map_err(js_error)
}

/// Encrypt a file for upload; returns the ciphertext with the GCM tag.
#[wasm_bindgen(js_name = encryptFile)]
pub fn encrypt_file_js(
    key_base64: &str,
    nonce_base64: &str,
    blob_id: &str,
    plaintext: Uint8Array,
) -> Result<Uint8Array, JsValue> {
    let key = parse_file_key(key_base64, nonce_base64)?;
    Ok(array(&encrypt_file(&key, blob_id, &bytes(plaintext))))
}

/// Decrypt a fetched blob; throws when the key, id or bytes do not match,
/// or the file is not `size` bytes with the SHA-256 its sender declared.
#[wasm_bindgen(js_name = openFile)]
pub fn open_file_js(
    key_base64: &str,
    nonce_base64: &str,
    blob_id: &str,
    ciphertext: Uint8Array,
    size: f64,
    sha256: &str,
) -> Result<Uint8Array, JsValue> {
    let key = parse_file_key(key_base64, nonce_base64)?;
    // A size that is not a whole number in range matches no file.
    let size = if size.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&size) {
        size as u64
    } else {
        u64::MAX
    };
    open_file(&key, blob_id, &bytes(ciphertext), size, sha256)
        .map(|plaintext| array(&plaintext))
        .map_err(|error| js_sys::Error::new(&error.to_string()).into())
}

/// Parse base64 key and nonce strings into a [`FileKey`].
fn parse_file_key(key_base64: &str, nonce_base64: &str) -> Result<FileKey, JsValue> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    let decode = |text: &str, expected: usize| -> Result<Vec<u8>, JsValue> {
        let decoded = engine
            .decode(text)
            .map_err(|_| JsValue::from_str("bad attachment key encoding"))?;
        if decoded.len() != expected {
            return Err(JsValue::from_str("bad attachment key length"));
        }
        Ok(decoded)
    };
    let key_bytes = decode(key_base64, core::attachment::KEY_LEN)?;
    let nonce_bytes = decode(nonce_base64, core::attachment::NONCE_LEN)?;
    let mut key = FileKey {
        key: [0u8; core::attachment::KEY_LEN],
        nonce: [0u8; core::attachment::NONCE_LEN],
    };
    key.key.copy_from_slice(&key_bytes);
    key.nonce.copy_from_slice(&nonce_bytes);
    Ok(key)
}

/// Encode an application message object (same JSON shape as the Rust enum)
/// into the payload bytes that travel inside an MLS message.
#[wasm_bindgen(js_name = encodeAppMessage)]
pub fn encode_app_message(message: JsValue) -> Result<Uint8Array, JsValue> {
    let message: AppMessage = serde_wasm_bindgen::from_value(message).map_err(js_error)?;
    Ok(array(&serde_json::to_vec(&message).map_err(js_error)?))
}

/// Decode payload bytes into an application message object.
#[wasm_bindgen(js_name = decodeAppMessage)]
pub fn decode_app_message(payload: Uint8Array) -> Result<JsValue, JsValue> {
    let message: AppMessage = serde_json::from_slice(&bytes(payload)).map_err(js_error)?;
    to_value(&message).map_err(js_error)
}

/// Encode a client frame object into the JSON string sent over WebSocket.
#[wasm_bindgen(js_name = encodeClientFrame)]
pub fn encode_client_frame(frame: JsValue) -> Result<String, JsValue> {
    let frame: core::protocol::ClientFrame =
        serde_wasm_bindgen::from_value(frame).map_err(js_error)?;
    serde_json::to_string(&frame).map_err(js_error)
}

/// Parse a WebSocket text frame into a server frame object.
#[wasm_bindgen(js_name = decodeServerFrame)]
pub fn decode_server_frame(text: &str) -> Result<JsValue, JsValue> {
    let frame: core::protocol::ServerFrame = serde_json::from_str(text).map_err(js_error)?;
    to_value(&frame).map_err(js_error)
}

fn envelope_kind(kind: &str) -> Result<core::envelope::Kind, JsValue> {
    match kind {
        "mls" => Ok(core::envelope::Kind::Mls),
        "welcome" => Ok(core::envelope::Kind::Welcome),
        other => Err(JsValue::from_str(&format!(
            "unknown envelope kind {other:?}"
        ))),
    }
}

fn outgoing_object(outgoing: core::envelope::Outgoing) -> Result<JsValue, JsValue> {
    let blob = match outgoing.blob {
        Some((blob, bytes)) => object(&[("id", blob.id.into()), ("bytes", array(&bytes).into())])?,
        None => JsValue::NULL,
    };
    object(&[("payload", array(&outgoing.payload).into()), ("blob", blob)])
}

/// Wrap serialized MLS bytes for the relay, as the CLI does:
/// `{ payload: Uint8Array, blob: { id, bytes: Uint8Array } | null }`.
/// The bytes ride in the envelope when it fits in the relay's default
/// message limit; otherwise `blob` holds them, to upload under `id` before
/// sending `payload` (decision 0023).
#[wasm_bindgen(js_name = prepareEnvelope)]
pub fn prepare_envelope(kind: &str, data: Uint8Array) -> Result<JsValue, JsValue> {
    let outgoing = core::envelope::Outgoing::new(
        envelope_kind(kind)?,
        &bytes(data),
        core::envelope::MESSAGE_MAX_BYTES,
    );
    outgoing_object(outgoing)
}

/// [`prepare_envelope`], with the bytes always in a blob: for a server
/// that answered `413 message_too_large` to the inline envelope.
#[wasm_bindgen(js_name = prepareEnvelopeAsBlob)]
pub fn prepare_envelope_as_blob(kind: &str, data: Uint8Array) -> Result<JsValue, JsValue> {
    outgoing_object(core::envelope::Outgoing::as_blob(
        envelope_kind(kind)?,
        &bytes(data),
    ))
}

/// Parse a relay payload into `{ kind, data: Uint8Array }` when the MLS
/// bytes are inline, `{ kind, blob: { id, size, sha256 } }` when they are
/// in the blob store, or null when it is malformed.
#[wasm_bindgen(js_name = decodeEnvelope)]
pub fn decode_envelope(payload: Uint8Array) -> Result<JsValue, JsValue> {
    use core::envelope::{Kind, decode_envelope as decode};
    let Some(decoded) = decode(&bytes(payload)) else {
        return Ok(JsValue::NULL);
    };
    let kind = match decoded.kind() {
        Kind::Mls => "mls",
        Kind::Welcome => "welcome",
    };
    if let Some(blob) = decoded.blob() {
        // An id a server could not have issued never goes into a request.
        if !blob.has_valid_id() {
            return Ok(JsValue::NULL);
        }
        // Nor is there a blob of a size that JavaScript cannot count to; an
        // error here would keep the message queued for good.
        if blob.size > js_sys::Number::MAX_SAFE_INTEGER as u64 {
            return Ok(JsValue::NULL);
        }
        return object(&[
            ("kind", kind.into()),
            ("blob", to_value(blob).map_err(js_error)?),
        ]);
    }
    // Bad base64 inside a valid envelope is as undecodable as a bad
    // envelope, not an empty message.
    let Some(data) = decoded.data() else {
        return Ok(JsValue::NULL);
    };
    object(&[("kind", kind.into()), ("data", array(&data).into())])
}

/// Whether downloaded `data` are the bytes the `blob` from
/// [`decode_envelope`] names (its size and SHA-256).
#[wasm_bindgen(js_name = blobMatches)]
pub fn blob_matches(blob: JsValue, data: Uint8Array) -> Result<bool, JsValue> {
    let blob: core::envelope::BlobRef = serde_wasm_bindgen::from_value(blob).map_err(js_error)?;
    Ok(blob.matches(&bytes(data)))
}

/// Encode bytes as the base64 the relay protocol expects.
#[wasm_bindgen(js_name = encodePayload)]
pub fn encode_payload_js(data: Uint8Array) -> String {
    encode_payload(&bytes(data))
}

/// Decode relay base64; throws on malformed input.
#[wasm_bindgen(js_name = decodePayload)]
pub fn decode_payload_js(encoded: &str) -> Result<Uint8Array, JsValue> {
    decode_payload(encoded)
        .map(|bytes| array(&bytes))
        .ok_or_else(|| JsValue::from_str("bad base64 payload"))
}

/// Validate and canonicalize an account name; returns the lowercase form.
#[wasm_bindgen(js_name = validateUserName)]
pub fn validate_user_name(raw: &str) -> Result<String, JsValue> {
    core::UserName::new(raw)
        .map(|name| name.as_str().to_string())
        .map_err(|_| JsValue::from_str("invalid user name"))
}

fn js_error<E: std::fmt::Display>(error: E) -> JsValue {
    JsValue::from_str(&error.to_string())
}

/// The shortest passphrase [`Vault::create`] takes, in characters.
#[wasm_bindgen(js_name = minPassphraseChars)]
pub fn min_passphrase_chars() -> usize {
    vault::MIN_PASSPHRASE_CHARS
}

/// The keys of a passphrase that encrypts what this browser saves (decision
/// 0031).
#[wasm_bindgen]
pub struct Vault {
    inner: vault::Vault,
}

#[wasm_bindgen]
impl Vault {
    /// Fresh keys for a new passphrase.
    pub fn create(passphrase: &str) -> Result<Vault, JsValue> {
        let inner = vault::Vault::create(passphrase).map_err(vault_error)?;
        Ok(Self { inner })
    }

    /// The keys that `header` was saved for. Fails with a
    /// `WrongPassphraseError` when the passphrase is another.
    pub fn unlock(header: &str, passphrase: &str) -> Result<Vault, JsValue> {
        let inner = vault::Vault::unlock(header, passphrase).map_err(vault_error)?;
        Ok(Self { inner })
    }

    /// What to save, in the clear, to unlock this vault again.
    #[wasm_bindgen(getter)]
    pub fn header(&self) -> String {
        self.inner.header().to_string()
    }

    /// Encrypt a text as the record `name`.
    pub fn seal(&self, name: &str, text: &str) -> Uint8Array {
        array(&self.inner.seal(name, text.as_bytes()))
    }

    /// Decrypt what `seal` made for the record `name`.
    pub fn open(&self, name: &str, sealed: Uint8Array) -> Result<String, JsValue> {
        let text = self.inner.open(name, &bytes(sealed)).map_err(vault_error)?;
        String::from_utf8(text).map_err(|_| vault_error(VaultError::Damaged))
    }

    /// A stand-in for `name` that says nothing about it, to find a record by.
    pub fn tag(&self, name: &str) -> String {
        self.inner.tag(name)
    }
}

fn vault_error(error: VaultError) -> JsValue {
    let js = js_sys::Error::new(&error.to_string());
    if matches!(error, VaultError::WrongPassphrase) {
        js.set_name("WrongPassphraseError");
    }
    js.into()
}
