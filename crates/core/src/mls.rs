//! MLS layer for Thrum clients.
//!
//! Every device is an MLS member with a `BasicCredential` whose identity is
//! `username#device-id`. Groups are keyed by the relay conversation id (with a
//! number after it once the conversation was restarted, decision 0027), and
//! all messages travel as MLS ciphertext (pure-ciphertext wire format).
//!
//! The device's key material lives in an OpenMLS `MemoryStorage` that this
//! module serializes to and from a client-side state directory.

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use crate::membership::{CommitChanges, Leaf, ServerRoster, check_commit, check_welcome};
use crate::protocol::{EPOCHS_PER_RESTART, restart_epoch};
#[cfg(not(target_arch = "wasm32"))]
use crate::vault::{Vault, VaultError};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use tls_codec::{DeserializeBytes as TlsDeserializeBytes, Serialize as TlsSerialize};

/// The one ciphersuite every Thrum client speaks (decision 0023): X-Wing
/// key agreement, which combines ML-KEM-768 with X25519, so recorded
/// traffic stays secret unless both are broken. AES-128-GCM, SHA-256 and
/// Ed25519 signatures as before. Clients create, join and accept nothing
/// else, and the server stores no key package of another suite.
///
/// The code point, `0x0010`, is the one draft 08 of the IETF's
/// `draft-ietf-mls-pq-ciphersuites` asks IANA for. It is final once IANA has
/// assigned it (issue #63).
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

/// The leaf capabilities of every key package and group this device makes:
/// only [`CIPHERSUITE`], so no leaf claims to speak a suite Thrum refuses.
/// `extensions` lists the non-default extensions the leaf supports.
fn capabilities(extensions: Option<&[ExtensionType]>) -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        extensions,
        None,
        Some(&[CredentialType::Basic]),
    )
}

/// What a client writes into its saved state so a later version can tell
/// which ciphersuite the state was made for. State without it, or with
/// another value, predates the hybrid suite and is refused.
const STATE_CIPHERSUITE: u16 = CIPHERSUITE as u16;

/// Errors from the MLS layer.
#[derive(Debug)]
pub enum MlsError {
    /// Any OpenMLS or codec failure, with its display text.
    Other(String),
    /// The device has no MLS group for this conversation (yet).
    NoGroup,
    /// The identity is not a member of the group.
    UnknownMember,
    /// The device identity is not `username#device-id`.
    BadIdentity,
    /// The state directory could not be read or written.
    Io(std::io::Error),
    /// A welcome brings a leaf the server's roster does not list now. The
    /// change may simply have been overtaken by a later one; the device can
    /// ask to be welcomed again (decision 0020).
    Refused(String),
    /// A key package or welcome of a ciphersuite other than [`CIPHERSUITE`]
    /// (its code point).
    WrongCiphersuite(u16),
    /// The saved state is encrypted and could not be opened (decision 0031).
    Vault(crate::vault::VaultError),
    /// Saved device state from a Thrum version before the hybrid suite.
    /// Nothing converts it (decision 0023): the device has to start over
    /// with fresh state.
    OldState,
}

impl std::fmt::Display for MlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MlsError::Other(message) => write!(f, "MLS error: {message}"),
            MlsError::NoGroup => write!(f, "no MLS group for this conversation"),
            MlsError::UnknownMember => write!(f, "member not found in the group"),
            MlsError::BadIdentity => write!(f, "identity is not username#device-id"),
            MlsError::Io(error) => write!(f, "MLS state I/O: {error}"),
            MlsError::Vault(error) => write!(f, "cannot read the MLS state: {error}"),
            MlsError::Refused(message) => write!(f, "MLS error: {message}"),
            MlsError::WrongCiphersuite(code) => write!(
                f,
                "MLS ciphersuite 0x{code:04X} is not Thrum's (0x{:04X})",
                STATE_CIPHERSUITE
            ),
            MlsError::OldState => write!(
                f,
                "this device's saved MLS state is from a Thrum version before \
                 post-quantum key agreement and cannot be used; start over with \
                 fresh device state"
            ),
        }
    }
}

impl std::error::Error for MlsError {}

impl From<std::io::Error> for MlsError {
    fn from(error: std::io::Error) -> Self {
        MlsError::Io(error)
    }
}

/// Wrap any `Display` error as [`MlsError::Other`].
fn other<E: std::fmt::Display>(error: E) -> MlsError {
    MlsError::Other(error.to_string())
}

/// Run an OpenMLS parse over attacker-controllable bytes behind a panic
/// guard.
///
/// The TLS-codec layer under OpenMLS asserts on some malformed length
/// prefixes instead of returning an error (for example a vector length
/// larger than the remaining input). Every byte sequence handed to
/// [`key_package_identity`](DeviceCrypto::key_package_identity),
/// [`add_members`](DeviceCrypto::add_members),
/// [`process_incoming`](DeviceCrypto::process_incoming) and
/// [`process_welcome`](DeviceCrypto::process_welcome) can come from
/// another user or from the server, so such an assert would be a remote
/// crash. A caught panic surfaces as a typed error. Most guards wrap only
/// parsing and validation, before any group state is touched; the welcome
/// guard also covers the join itself, which is safe because
/// [`process_welcome`](DeviceCrypto::process_welcome) restores the
/// device's storage from a snapshot on any error. Panics from other,
/// already-validated steps stay loud, as they would be genuine bugs.
fn guard_panics<T>(work: impl FnOnce() -> Result<T, MlsError>) -> Result<T, MlsError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|panic| {
        let detail = panic
            .downcast_ref::<&'static str>()
            .map(|text| (*text).to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unparseable MLS input".to_string());
        Err(MlsError::Other(format!("malformed MLS input: {detail}")))
    })
}

/// Parse and validate a serialized key package of [`CIPHERSUITE`]. Every
/// key package Thrum reads, from the server or from a peer, goes through
/// here, so one of another suite never reaches a group or the server's
/// store.
fn validate_key_package(
    crypto: &impl openmls::prelude::OpenMlsCrypto,
    package: &[u8],
) -> Result<KeyPackage, MlsError> {
    let key_package = guard_panics(|| {
        KeyPackageIn::tls_deserialize_exact_bytes(package)
            .map_err(other)?
            .validate(crypto, ProtocolVersion::Mls10)
            .map_err(other)
    })?;
    if key_package.ciphersuite() != CIPHERSUITE {
        return Err(MlsError::WrongCiphersuite(key_package.ciphersuite() as u16));
    }
    Ok(key_package)
}

/// Whether `storage` holds the bundle (private keys included) of the key
/// package `hash_ref` names. The bound brings the storage methods into
/// scope without a direct dependency on `openmls_traits`.
fn stored_key_package<S: openmls::storage::StorageProvider>(
    storage: &S,
    hash_ref: &KeyPackageRef,
) -> Result<bool, MlsError> {
    let bundle: Option<KeyPackageBundle> = storage
        .key_package(hash_ref)
        .map_err(|error| MlsError::Other(format!("{error:?}")))?;
    Ok(bundle.is_some())
}

/// A MLS group member as Thrum sees it: the credential identity string.
pub fn member_identity(credential: &Credential) -> Result<String, MlsError> {
    if credential.credential_type() != CredentialType::Basic {
        return Err(MlsError::BadIdentity);
    }
    String::from_utf8(credential.serialized_content().to_vec()).map_err(|_| MlsError::BadIdentity)
}

/// A leaf as the membership checks see it. Never fails: an identity that is
/// not a UTF-8 basic credential is kept, replaced lossily, and marked.
fn leaf_of(credential: &Credential, signature_key: &[u8]) -> Leaf {
    let valid = credential.credential_type() == CredentialType::Basic
        && std::str::from_utf8(credential.serialized_content()).is_ok();
    Leaf {
        identity: String::from_utf8_lossy(credential.serialized_content()).into_owned(),
        valid_utf8: valid,
        signature_key: signature_key.to_vec(),
    }
}

/// Validate a serialized key package without any device state and return
/// the identity it claims and its signature key. The server uses this to
/// bind each device to one signature key.
///
/// A package of any ciphersuite but [`CIPHERSUITE`] is refused with
/// [`MlsError::WrongCiphersuite`], so the server never hands one out.
pub fn key_package_binding(package: &[u8]) -> Result<(String, Vec<u8>), MlsError> {
    let provider = OpenMlsRustCrypto::default();
    let key_package = validate_key_package(provider.crypto(), package)?;
    let leaf = key_package.leaf_node();
    let identity = member_identity(leaf.credential())?;
    Ok((identity, leaf.signature_key().as_slice().to_vec()))
}

/// Split `username#device-id`.
pub fn split_identity(identity: &str) -> Option<(&str, &str)> {
    let (username, device_id) = identity.split_once('#')?;
    if username.is_empty() || device_id.is_empty() {
        return None;
    }
    Some((username, device_id))
}

/// What a received MLS message turns out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A decrypted application message from a group member.
    Application { sender: String, payload: Vec<u8> },
    /// A commit that advanced the group state (adds, removals, updates).
    Commit,
    /// Nothing actionable (an old epoch, not for this device, duplicate).
    Ignored,
    /// A message from a later epoch than this device's group is in, or for
    /// a group it is not in yet: a commit or the welcome before it has not
    /// been applied yet. Nothing changed. What it needs may still be on its
    /// way (frames can arrive out of order), so the caller should leave the
    /// message queued and take it again after that, rather than drop it for
    /// good.
    Early,
    /// A commit that the server's roster does not allow. Nothing was
    /// merged and the device state is as it was before the call, so the
    /// caller may refresh the roster and try the same message again.
    Rejected(String),
}

/// A commit this device built and the server has not taken yet: the epoch
/// it was built in, the serialized commit, and the welcome to send with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommit {
    pub epoch: u64,
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    /// Device ids this commit welcomes back after they asked to rejoin; the
    /// server clears their requests when it takes the commit.
    #[serde(default)]
    pub rejoined: Vec<String>,
}

impl PendingCommit {
    /// Whether this is the commit that starts a conversation's group over.
    pub fn is_restart(&self) -> bool {
        self.epoch > 0 && self.epoch.is_multiple_of(EPOCHS_PER_RESTART)
    }
}

/// Where a conversation's pending commit bytes live in the key store, next
/// to OpenMLS's own values, so they are saved and restored with them.
fn pending_key(conversation_id: &str) -> Vec<u8> {
    format!("thrum/pending-commit/{conversation_id}").into_bytes()
}

/// Where the number of times a conversation was restarted lives (decision
/// 0027), as this device last joined it.
fn restarts_key(conversation_id: &str) -> Vec<u8> {
    format!("thrum/restarts/{conversation_id}").into_bytes()
}

/// Where the leaves of a group this device dropped live, until the
/// conversation is restarted.
fn former_key(conversation_id: &str) -> Vec<u8> {
    format!("thrum/former-members/{conversation_id}").into_bytes()
}

/// The MLS group id of a conversation that was restarted `restarts` times.
/// The first group has the conversation's own id.
fn group_id_of(conversation_id: &str, restarts: u64) -> GroupId {
    let id = match restarts {
        0 => conversation_id.to_string(),
        _ => format!("{conversation_id}#{restarts}"),
    };
    GroupId::from_slice(id.as_bytes())
}

/// How often `conversation_id` was restarted before the group with this id
/// was made; `None` for a group of another conversation.
fn restarts_of(conversation_id: &str, group_id: &GroupId) -> Option<u64> {
    let id = std::str::from_utf8(group_id.as_slice()).ok()?;
    let restarts = match id.strip_prefix(conversation_id)? {
        "" => 0,
        suffix => suffix.strip_prefix('#')?.parse().ok()?,
    };
    (group_id_of(conversation_id, restarts) == *group_id).then_some(restarts)
}

/// A device's MLS state: key store, signer and credential.
pub struct DeviceCrypto {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    identity: String,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    identity: String,
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredStorage {
    values: BTreeMap<String, String>,
}

/// What [`DeviceCrypto::to_json`] writes and [`DeviceCrypto::from_json`] reads.
#[derive(Serialize, Deserialize)]
struct Stored {
    /// The ciphersuite the state was made for ([`STATE_CIPHERSUITE`]).
    /// State written before the hybrid suite has none.
    #[serde(default)]
    ciphersuite: Option<u16>,
    identity: StoredIdentity,
    storage: StoredStorage,
}

impl DeviceCrypto {
    /// Generate fresh key material for a new device identity
    /// (`username#device-id`).
    pub fn generate(identity: String) -> Self {
        let signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("key generation");
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(identity.clone().into_bytes()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider: OpenMlsRustCrypto::default(),
            signer,
            credential_with_key,
            identity,
        }
    }

    /// The device identity (`username#device-id`).
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// This device's signature public key.
    pub fn signature_key(&self) -> Vec<u8> {
        self.credential_with_key.signature_key.as_slice().to_vec()
    }

    /// A copy of every stored value, to restore if an operation on
    /// untrusted input has to be undone.
    fn snapshot(&self) -> std::collections::HashMap<Vec<u8>, Vec<u8>> {
        self.provider.storage().values.read().unwrap().clone()
    }

    fn restore(&self, snapshot: std::collections::HashMap<Vec<u8>, Vec<u8>>) {
        *self.provider.storage().values.write().unwrap() = snapshot;
    }

    /// The username part of the device identity.
    pub fn username(&self) -> &str {
        self.identity
            .split_once('#')
            .map_or(self.identity.as_str(), |(u, _)| u)
    }

    /// Serialize the key store and identity to a JSON string. This is what a
    /// client stores privately (a file on disk for the CLI, IndexedDB for the
    /// web client); it contains every private key of the device.
    pub fn to_json(&self) -> Result<String, MlsError> {
        let mut storage = StoredStorage::default();
        for (key, value) in self.provider.storage().values.read().unwrap().iter() {
            storage
                .values
                .insert(base64_encode(key), base64_encode(value));
        }
        serde_json::to_string(&Stored {
            ciphersuite: Some(STATE_CIPHERSUITE),
            identity: StoredIdentity {
                identity: self.identity.clone(),
                signer: self.signer.clone(),
                credential_with_key: self.credential_with_key.clone(),
            },
            storage,
        })
        .map_err(MlsError::from)
    }

    /// Reconstruct a device from [`DeviceCrypto::to_json`] output.
    ///
    /// State saved by a Thrum version before the hybrid suite fails with
    /// [`MlsError::OldState`]: its key packages and groups are classical,
    /// and nothing converts them (decision 0023).
    pub fn from_json(json: &str) -> Result<Self, MlsError> {
        let stored: Stored = serde_json::from_str(json).map_err(other)?;
        if stored.ciphersuite != Some(STATE_CIPHERSUITE) {
            return Err(MlsError::OldState);
        }
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().unwrap();
            for (key, value) in stored.storage.values {
                let key = base64_decode(&key).map_err(other)?;
                let value = base64_decode(&value).map_err(other)?;
                values.insert(key, value);
            }
        }
        Ok(Self {
            provider,
            signer: stored.identity.signer,
            credential_with_key: stored.identity.credential_with_key,
            identity: stored.identity.identity,
        })
    }

    /// Save the key store and identity to a directory (0700/0600 on unix).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save(&self, dir: &Path) -> Result<(), MlsError> {
        self.save_with(dir, None)
    }

    /// [`DeviceCrypto::save`], encrypted if there is a vault.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_with(&self, dir: &Path, vault: Option<&Vault>) -> Result<(), MlsError> {
        std::fs::create_dir_all(dir).map_err(MlsError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let json = zeroize::Zeroizing::new(self.to_json()?);
        crate::vault::write_file(&dir.join(STATE_FILE), STATE_NAME, json.as_bytes(), vault)
            .map_err(MlsError::Io)
    }

    /// Load the key store and identity from a directory's `state.json`.
    /// A directory in the older two-file layout (`identity.json` and
    /// `storage.json`) is from before the hybrid suite and fails with
    /// [`MlsError::OldState`], as does an old `state.json`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load(dir: &Path) -> Result<Self, MlsError> {
        Self::load_with(dir, None)
    }

    /// [`DeviceCrypto::load`] of a state saved with the same vault, or with
    /// none.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_with(dir: &Path, vault: Option<&Vault>) -> Result<Self, MlsError> {
        let state_path = dir.join(STATE_FILE);
        if !state_path.exists() && dir.join("identity.json").exists() {
            return Err(MlsError::OldState);
        }
        let json =
            crate::vault::read_file(&state_path, STATE_NAME, vault).map_err(
                |error| match error {
                    VaultError::Io(error) => MlsError::Io(error),
                    error => MlsError::Vault(error),
                },
            )?;
        let json = zeroize::Zeroizing::new(json);
        let text =
            std::str::from_utf8(&json).map_err(|_| MlsError::Other("bad state json".into()))?;
        Self::from_json(text)
    }

    /// Validate a fetched key package and return the credential identity it
    /// claims (`username#device-id`). Callers compare this against the device
    /// they meant to add before using the package, so a malicious server
    /// cannot steer a commit toward a device it controls.
    pub fn key_package_identity(&self, package: &[u8]) -> Result<String, MlsError> {
        let key_package = validate_key_package(self.provider.crypto(), package)?;
        let credential = key_package.leaf_node().credential();
        member_identity(credential)
    }

    /// Validate a fetched key package and return the identity it claims and
    /// its signature key, so the caller can compare both with the server's
    /// roster before adding it.
    pub fn key_package_leaf(&self, package: &[u8]) -> Result<Leaf, MlsError> {
        let key_package = validate_key_package(self.provider.crypto(), package)?;
        let leaf = key_package.leaf_node();
        Ok(leaf_of(leaf.credential(), leaf.signature_key().as_slice()))
    }

    /// Check a key package the server returned for `identity` before this
    /// device adds it: the package must be valid, claim exactly that
    /// identity, and carry the signature key the server bound to it. The server
    /// picks which bytes to hand out, so this keeps a malicious server from
    /// steering a commit toward a device it controls.
    pub fn check_key_package(
        &self,
        package: &[u8],
        identity: &str,
        server: &ServerRoster,
    ) -> Result<(), String> {
        let leaf = self
            .key_package_leaf(package)
            .map_err(|error| error.to_string())?;
        if leaf.identity != identity {
            return Err(format!(
                "server returned a key package for {} instead of {identity}",
                leaf.identity
            ));
        }
        let changes = CommitChanges {
            sender: Some(Leaf::new(self.identity(), self.signature_key())),
            added: vec![leaf.clone()],
            members_after: vec![leaf],
            ..Default::default()
        };
        let mut with_self = server.clone();
        with_self.add_device(self.identity(), None);
        check_commit(&with_self, &changes)
    }

    /// Whether this device holds the private keys for `package`, one of its
    /// own key packages, so a Welcome built on it could be opened. A device
    /// restored from an older copy of its state does not hold the keys of
    /// packages it uploaded after that copy was taken. Bytes that are not a
    /// valid key package are not held. Only a failure to read the key store
    /// is an error, so a caller never withdraws a package it might hold.
    pub fn holds_key_package(&self, package: &[u8]) -> Result<bool, MlsError> {
        let hash_ref = validate_key_package(self.provider.crypto(), package)
            .and_then(|key_package| key_package.hash_ref(self.provider.crypto()).map_err(other));
        match hash_ref {
            Ok(hash_ref) => stored_key_package(self.provider.storage(), &hash_ref),
            Err(_) => Ok(false),
        }
    }

    /// A fresh one-time key package for this device.
    pub fn new_key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.build_key_package(false)
    }

    /// A last-resort key package. OpenMLS keeps its init key after a join,
    /// so the server can hand the same package out again once the one-time
    /// stock is gone.
    pub fn new_last_resort_key_package(&self) -> Result<Vec<u8>, MlsError> {
        self.build_key_package(true)
    }

    fn build_key_package(&self, last_resort: bool) -> Result<Vec<u8>, MlsError> {
        let mut builder = KeyPackage::builder();
        if last_resort {
            // The leaf has to advertise the extension or the commit that adds
            // this package is rejected.
            builder = builder
                .mark_as_last_resort()
                .leaf_node_capabilities(capabilities(Some(&[ExtensionType::LastResort])));
        } else {
            builder = builder.leaf_node_capabilities(capabilities(None));
        }
        let bundle = builder
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(other)?;
        bundle.key_package().tls_serialize_detached().map_err(other)
    }

    fn group(&self, conversation_id: &str) -> Result<Option<MlsGroup>, MlsError> {
        let group_id = group_id_of(conversation_id, self.restarts(conversation_id)?);
        MlsGroup::load(self.provider.storage(), &group_id).map_err(other)
    }

    /// How often the conversation had been restarted when the group this
    /// device holds was made.
    fn restarts(&self, conversation_id: &str) -> Result<u64, MlsError> {
        Ok(self
            .stored(&restarts_key(conversation_id))?
            .unwrap_or_default())
    }

    /// The epoch of a conversation's group, counted on across restarts
    /// (see [`EPOCHS_PER_RESTART`]).
    fn epoch_of(&self, conversation_id: &str, group: &MlsGroup) -> Result<u64, MlsError> {
        Ok(self.restarts(conversation_id)? * EPOCHS_PER_RESTART + group.epoch().as_u64())
    }

    /// Read a value of Thrum's own from the key store.
    fn stored<T: serde::de::DeserializeOwned>(&self, key: &[u8]) -> Result<Option<T>, MlsError> {
        let stored = self
            .provider
            .storage()
            .values
            .read()
            .unwrap()
            .get(key)
            .cloned();
        stored
            .map(|bytes| serde_json::from_slice(&bytes).map_err(other))
            .transpose()
    }

    /// Write a value of Thrum's own to the key store; `None` removes it.
    fn store<T: Serialize>(&self, key: Vec<u8>, value: Option<&T>) -> Result<(), MlsError> {
        let mut values = self.provider.storage().values.write().unwrap();
        match value {
            Some(value) => values.insert(key, serde_json::to_vec(value).map_err(other)?),
            None => values.remove(&key),
        };
        Ok(())
    }

    fn group_mut(&self, conversation_id: &str) -> Result<MlsGroup, MlsError> {
        self.group(conversation_id)?.ok_or(MlsError::NoGroup)
    }

    /// True when this device has joined the conversation's MLS group.
    pub fn has_group(&self, conversation_id: &str) -> Result<bool, MlsError> {
        Ok(self.group(conversation_id)?.is_some())
    }

    /// Create the MLS group for a conversation. Idempotent.
    pub fn create_group(&self, conversation_id: &str) -> Result<(), MlsError> {
        if self.has_group(conversation_id)? {
            return Ok(());
        }
        let restarts = self.restarts(conversation_id)?;
        let config = create_config();
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            group_id_of(conversation_id, restarts),
            self.credential_with_key.clone(),
        )
        .map_err(other)?;
        Ok(())
    }

    /// Add members from serialized key packages. Returns the serialized
    /// commit and, when someone was actually added, the serialized welcome.
    /// The group state is merged before returning.
    pub fn add_members(
        &self,
        conversation_id: &str,
        key_packages: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), MlsError> {
        let packages = self.validated_packages(key_packages)?;
        let mut group = self.group_mut(conversation_id)?;
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &packages)
            .map_err(other)?;
        group.merge_pending_commit(&self.provider).map_err(other)?;
        let welcome = match welcome.body() {
            MlsMessageBodyOut::Welcome(w) => Some(w.tls_serialize_detached().map_err(other)?),
            _ => {
                return Err(MlsError::Other(
                    "add_members did not return a welcome".into(),
                ));
            }
        };
        Ok((commit.tls_serialize_detached().map_err(other)?, welcome))
    }

    /// Remove a member by identity. Returns the serialized commit; the group
    /// state is merged before returning.
    pub fn remove_member(
        &self,
        conversation_id: &str,
        identity: &str,
    ) -> Result<Vec<u8>, MlsError> {
        let mut group = self.group_mut(conversation_id)?;
        let index = group
            .members()
            .find_map(|member| {
                let leaf = leaf_of(&member.credential, &member.signature_key);
                (leaf.identity == identity).then_some(member.index)
            })
            .ok_or(MlsError::UnknownMember)?;
        let (commit, _, _) = group
            .remove_members(&self.provider, &self.signer, &[index])
            .map_err(other)?;
        group.merge_pending_commit(&self.provider).map_err(other)?;
        commit.tls_serialize_detached().map_err(other)
    }

    /// Build an add commit like [`DeviceCrypto::add_members`], but leave it
    /// pending: the group stays in its epoch until
    /// [`DeviceCrypto::confirm_commit`] once the server took the commit, or
    /// [`DeviceCrypto::discard_commit`] once it refused it. Send the welcome
    /// only after the confirmation, so that nobody joins a group state the
    /// server did not take. A pending commit from an earlier attempt is
    /// dropped first.
    ///
    /// `rejoins` are the device ids with an open request to be welcomed
    /// again. An added device may be one of them: it dropped a group the
    /// others had already removed it from. The commit answers its request,
    /// so the next member to sync does not replace the leaf it just got.
    pub fn stage_add_members(
        &self,
        conversation_id: &str,
        key_packages: &[Vec<u8>],
        rejoins: &[String],
    ) -> Result<PendingCommit, MlsError> {
        let packages = self.validated_packages(key_packages)?;
        let rejoined = packages
            .iter()
            .filter_map(|package| {
                let leaf = package.leaf_node();
                let identity = leaf_of(leaf.credential(), leaf.signature_key().as_slice()).identity;
                split_identity(&identity).map(|(_, device_id)| device_id.to_string())
            })
            .filter(|device_id| rejoins.contains(device_id))
            .take(crate::roster::MAX_REJOINED)
            .collect();
        let mut group = self.group_mut(conversation_id)?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(other)?;
        let epoch = self.epoch_of(conversation_id, &group)?;
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &packages)
            .map_err(other)?;
        let welcome = match welcome.body() {
            MlsMessageBodyOut::Welcome(w) => Some(w.tls_serialize_detached().map_err(other)?),
            _ => {
                return Err(MlsError::Other(
                    "add_members did not return a welcome".into(),
                ));
            }
        };
        let pending = PendingCommit {
            epoch,
            commit: commit.tls_serialize_detached().map_err(other)?,
            welcome,
            rejoined,
        };
        self.store_pending(conversation_id, Some(&pending))?;
        Ok(pending)
    }

    /// Build a removal commit like [`DeviceCrypto::remove_member`], but
    /// leave it pending (see [`DeviceCrypto::stage_add_members`]).
    pub fn stage_remove_member(
        &self,
        conversation_id: &str,
        identity: &str,
    ) -> Result<PendingCommit, MlsError> {
        let mut group = self.group_mut(conversation_id)?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(other)?;
        let index = group
            .members()
            .find_map(|member| {
                let leaf = leaf_of(&member.credential, &member.signature_key);
                (leaf.identity == identity).then_some(member.index)
            })
            .ok_or(MlsError::UnknownMember)?;
        let epoch = self.epoch_of(conversation_id, &group)?;
        let (commit, _, _) = group
            .remove_members(&self.provider, &self.signer, &[index])
            .map_err(other)?;
        let pending = PendingCommit {
            epoch,
            commit: commit.tls_serialize_detached().map_err(other)?,
            welcome: None,
            rejoined: Vec::new(),
        };
        self.store_pending(conversation_id, Some(&pending))?;
        Ok(pending)
    }

    /// Stage one commit that replaces each listed member's leaf with a
    /// fresh one from its key package, for devices that asked to be
    /// welcomed again (decision 0020). `identities` and `key_packages` pair
    /// up in order; the caller checks each package belongs to its identity.
    /// The commit waits, as [`DeviceCrypto::stage_add_members`] does, and
    /// its welcome goes out once the server took it.
    pub fn stage_replace_members(
        &self,
        conversation_id: &str,
        identities: &[String],
        key_packages: &[Vec<u8>],
    ) -> Result<PendingCommit, MlsError> {
        if identities.is_empty() || identities.len() != key_packages.len() {
            return Err(MlsError::Other(
                "a replacement needs one key package per member".into(),
            ));
        }
        let packages = self.validated_packages(key_packages)?;
        let mut group = self.group_mut(conversation_id)?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(other)?;
        let indexes = identities
            .iter()
            .map(|identity| {
                group
                    .members()
                    .find_map(|member| {
                        let leaf = leaf_of(&member.credential, &member.signature_key);
                        (&leaf.identity == identity).then_some(member.index)
                    })
                    .ok_or(MlsError::UnknownMember)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let epoch = self.epoch_of(conversation_id, &group)?;
        let messages = group
            .swap_members(&self.provider, &self.signer, &indexes, &packages)
            .map_err(other)?;
        let welcome = match messages.welcome.body() {
            MlsMessageBodyOut::Welcome(w) => Some(w.tls_serialize_detached().map_err(other)?),
            _ => {
                return Err(MlsError::Other(
                    "swap_members did not return a welcome".into(),
                ));
            }
        };
        let pending = PendingCommit {
            epoch,
            commit: messages.commit.tls_serialize_detached().map_err(other)?,
            welcome,
            rejoined: identities
                .iter()
                .filter_map(|identity| split_identity(identity))
                .map(|(_, device_id)| device_id.to_string())
                .collect(),
        };
        self.store_pending(conversation_id, Some(&pending))?;
        Ok(pending)
    }

    /// Drop this device's copy of a conversation's group, with any commit
    /// or welcome of its own still waiting. Used when the device refused a
    /// change and asked to be welcomed again: its copy can no longer follow
    /// the others, and a welcome brings it back.
    pub fn forget_group(&self, conversation_id: &str) -> Result<(), MlsError> {
        if let Some(mut group) = self.group(conversation_id)? {
            // For a restart: whom the group had let in.
            let former = self.group_members(conversation_id)?;
            self.store(former_key(conversation_id), Some(&former))?;
            group.delete(self.provider.storage()).map_err(other)?;
        }
        self.store_pending(conversation_id, None)
    }

    /// Start a conversation's group over (decision 0027), for when no
    /// device is left in it that could let the others back in. This device
    /// drops what it had and makes a new group with only itself in it.
    /// `server_epoch` is the epoch the server knows.
    ///
    /// The commit returned is pending, like that of
    /// [`DeviceCrypto::stage_add_members`]. It changes nobody else; taking it
    /// is how the server learns of the restart. Everyone else is added
    /// afterwards, in the usual way. Also returns the identities that were
    /// in the group before, which had all been let in once.
    pub fn stage_restart(
        &self,
        conversation_id: &str,
        server_epoch: Option<u64>,
    ) -> Result<(PendingCommit, Vec<String>), MlsError> {
        self.forget_group(conversation_id)?;
        let former: Vec<String> = self
            .stored(&former_key(conversation_id))?
            .unwrap_or_default();
        self.store::<()>(former_key(conversation_id), None)?;
        let epoch = restart_epoch(server_epoch);
        self.store(
            restarts_key(conversation_id),
            Some(&(epoch / EPOCHS_PER_RESTART)),
        )?;
        self.create_group(conversation_id)?;
        let mut group = self.group_mut(conversation_id)?;
        let commit = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(other)?
            .into_commit();
        let pending = PendingCommit {
            epoch,
            commit: commit.tls_serialize_detached().map_err(other)?,
            welcome: None,
            rejoined: Vec::new(),
        };
        self.store_pending(conversation_id, Some(&pending))?;
        Ok((pending, former))
    }

    fn validated_packages(&self, key_packages: &[Vec<u8>]) -> Result<Vec<KeyPackage>, MlsError> {
        key_packages
            .iter()
            .map(|bytes| validate_key_package(self.provider.crypto(), bytes))
            .collect()
    }

    /// The commit this device staged for a conversation and has neither
    /// confirmed nor discarded, if the group still holds it.
    pub fn pending_commit(&self, conversation_id: &str) -> Result<Option<PendingCommit>, MlsError> {
        let Some(group) = self.group(conversation_id)? else {
            return Ok(None);
        };
        if group.pending_commit().is_none() {
            self.store_pending(conversation_id, None)?;
            return Ok(None);
        }
        self.stored_pending(conversation_id)
    }

    /// The server took this device's pending commit, and with it the
    /// welcome (decision 0025): merge it.
    pub fn confirm_commit(&self, conversation_id: &str) -> Result<(), MlsError> {
        let mut group = self.group_mut(conversation_id)?;
        group.merge_pending_commit(&self.provider).map_err(other)?;
        self.store_pending(conversation_id, None)?;
        Ok(())
    }

    fn stored_pending(&self, conversation_id: &str) -> Result<Option<PendingCommit>, MlsError> {
        self.stored(&pending_key(conversation_id))
    }

    /// The server refused this device's pending commit (another commit
    /// took the epoch first): drop it, and stay in the epoch.
    pub fn discard_commit(&self, conversation_id: &str) -> Result<(), MlsError> {
        let mut group = self.group_mut(conversation_id)?;
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(other)?;
        self.store_pending(conversation_id, None)
    }

    fn store_pending(
        &self,
        conversation_id: &str,
        pending: Option<&PendingCommit>,
    ) -> Result<(), MlsError> {
        self.store(pending_key(conversation_id), pending)
    }

    /// Encrypt an application payload for the conversation's group.
    pub fn encrypt(&self, conversation_id: &str, payload: &[u8]) -> Result<Vec<u8>, MlsError> {
        let mut group = self.group_mut(conversation_id)?;
        let message = group
            .create_message(&self.provider, &self.signer, payload)
            .map_err(other)?;
        message.tls_serialize_detached().map_err(other)
    }

    /// Process one serialized MLS message (commit or application) received
    /// for a conversation. Never fails on messages this device cannot or
    /// should not process: those come back as [`Incoming::Ignored`].
    ///
    /// A commit is merged only when [`check_commit`] accepts it against
    /// `roster`, the server's current view of the conversation. Otherwise
    /// the device state is rolled back and [`Incoming::Rejected`] says why.
    /// A commit that removes this device deletes the local group, so that a
    /// later welcome can bring the device back.
    ///
    /// The sender of an application message is the credential of the leaf
    /// that sent it in the epoch it was sent. A message from a leaf that is
    /// no longer in the group, or whose slot another device now holds, is
    /// ignored: removal ends a device's ability to speak as well as read.
    pub fn process_incoming(
        &self,
        conversation_id: &str,
        message: &[u8],
        roster: &ServerRoster,
    ) -> Result<Incoming, MlsError> {
        let snapshot = self.snapshot();
        let result = self.process_incoming_inner(conversation_id, message, roster);
        if matches!(result, Ok(Incoming::Rejected(_)) | Err(_)) {
            self.restore(snapshot);
        }
        result
    }

    fn process_incoming_inner(
        &self,
        conversation_id: &str,
        message: &[u8],
        roster: &ServerRoster,
    ) -> Result<Incoming, MlsError> {
        let Some(mut group) = self.group(conversation_id)? else {
            // A message may have overtaken the welcome that lets this
            // device in. A commit that did is part of the welcome.
            let message = guard_panics(|| {
                MlsMessageIn::tls_deserialize_exact_bytes(message)
                    .map_err(other)?
                    .try_into_protocol_message()
                    .map_err(other)
            });
            return Ok(match message {
                Ok(message) if message.content_type() == ContentType::Application => {
                    Incoming::Early
                }
                _ => Incoming::Ignored,
            });
        };
        // The server hands a commit back to its sender too. This device
        // cannot decrypt its own message, so it knows its pending commit by
        // its bytes: the server took it, so merge it.
        if group.pending_commit().is_some()
            && let Some(pending) = self.stored_pending(conversation_id)?
            && pending.commit == message
        {
            group.merge_pending_commit(&self.provider).map_err(other)?;
            self.store_pending(conversation_id, None)?;
            return Ok(Incoming::Commit);
        }
        let message = guard_panics(|| {
            MlsMessageIn::tls_deserialize_exact_bytes(message)
                .map_err(other)?
                .try_into_protocol_message()
                .map_err(other)
        })?;
        if message.group_id() == group.group_id() {
            if message.epoch() > group.epoch() {
                return Ok(Incoming::Early);
            }
        } else if restarts_of(conversation_id, message.group_id())
            .is_some_and(|restarts| restarts > self.restarts(conversation_id).unwrap_or_default())
            && message.content_type() == ContentType::Application
        {
            // The conversation was restarted, and the welcome that lets this
            // device into the new group is still to come.
            return Ok(Incoming::Early);
        }
        let processed = match group.process_message(&self.provider, message) {
            Ok(processed) => processed,
            Err(_) => return Ok(Incoming::Ignored),
        };
        let Sender::Member(sender_index) = *processed.sender() else {
            return Ok(Incoming::Ignored);
        };
        let credential = processed.credential().clone();
        let Some(current) = group.member_at(sender_index) else {
            return Ok(Incoming::Ignored);
        };
        let sender_leaf = leaf_of(&current.credential, &current.signature_key);
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(application) => {
                if current.credential != credential || !sender_leaf.valid_utf8 {
                    return Ok(Incoming::Ignored);
                }
                Ok(Incoming::Application {
                    sender: sender_leaf.identity,
                    payload: application.into_bytes(),
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                let changes = commit_changes(&group, sender_index, &staged_commit);
                if let Err(reason) = check_commit(roster, &changes) {
                    return Ok(Incoming::Rejected(reason));
                }
                let removes_self = staged_commit.self_removed();
                group
                    .merge_staged_commit(&self.provider, *staged_commit)
                    .map_err(other)?;
                // Another commit took the epoch, and merging it dropped
                // any commit of this device's that was still pending.
                self.store_pending(conversation_id, None)?;
                if removes_self || !group.is_active() {
                    group.delete(self.provider.storage()).map_err(other)?;
                }
                Ok(Incoming::Commit)
            }
            _ => Ok(Incoming::Ignored),
        }
    }

    /// Process a serialized welcome that arrived in `conversation_id`: join
    /// the group. Returns the group's conversation id.
    ///
    /// The welcome is refused unless its group is this conversation's and
    /// [`check_welcome`] accepts it: each of its leaves must be an active
    /// device of a member with its registered key. A device that already holds an
    /// active group for the conversation refuses it too. On any refusal or
    /// error the device state is rolled back, so the one-time key package
    /// the welcome was meant for stays usable.
    pub fn process_welcome(
        &self,
        conversation_id: &str,
        welcome_bytes: &[u8],
        roster: &ServerRoster,
    ) -> Result<String, MlsError> {
        self.process_welcome_at(conversation_id, welcome_bytes, roster, None)
    }

    /// [`DeviceCrypto::process_welcome`], told the group epoch the server
    /// knows (decision 0018). A device whose own group is behind that epoch
    /// has missed commits: it was removed (the server removal comes first,
    /// so the removed device never gets the commit that removes it) and is
    /// now being added again. Its old group is dropped and the welcome
    /// joins the current one. The same happens after a restart (decision
    /// 0027), which raises the epoch above that of every earlier group. A
    /// device that is up to date still refuses a welcome for a group it is in.
    /// Without `server_epoch` the conversation counts as never restarted.
    pub fn process_welcome_at(
        &self,
        conversation_id: &str,
        welcome_bytes: &[u8],
        roster: &ServerRoster,
        server_epoch: Option<u64>,
    ) -> Result<String, MlsError> {
        let snapshot = self.snapshot();
        let result = guard_panics(|| {
            self.process_welcome_inner(conversation_id, welcome_bytes, roster, server_epoch)
        });
        if result.is_err() {
            self.restore(snapshot);
        }
        result
    }

    fn process_welcome_inner(
        &self,
        conversation_id: &str,
        welcome_bytes: &[u8],
        roster: &ServerRoster,
        server_epoch: Option<u64>,
    ) -> Result<String, MlsError> {
        let welcome = Welcome::tls_deserialize_exact_bytes(welcome_bytes).map_err(other)?;
        if welcome.ciphersuite() != CIPHERSUITE {
            return Err(MlsError::WrongCiphersuite(welcome.ciphersuite() as u16));
        }
        let processed = ProcessedWelcome::new_from_welcome(&self.provider, &join_config(), welcome)
            .map_err(other)?;
        let group_id = processed.unverified_group_info().group_id().clone();
        let Some(restarts) = restarts_of(conversation_id, &group_id) else {
            return Err(MlsError::Other(format!(
                "welcome names group {:?} but arrived in conversation {conversation_id:?}",
                String::from_utf8_lossy(group_id.as_slice())
            )));
        };
        // The server took the commit this welcome came with, so its group
        // cannot be ahead of the epoch the server knows, and one made before
        // a restart leads nowhere.
        let epoch = restarts * EPOCHS_PER_RESTART
            + processed
                .unverified_group_info()
                .group_context()
                .epoch()
                .as_u64();
        let known = server_epoch.unwrap_or_default();
        if restarts != known / EPOCHS_PER_RESTART || server_epoch.is_some() && epoch > known {
            return Err(MlsError::Other(format!(
                "welcome to a group in epoch {epoch}, but the server knows epoch {known}"
            )));
        }
        if let Some(mut existing) = self.group(conversation_id)? {
            let own_epoch = self.epoch_of(conversation_id, &existing)?;
            let behind = server_epoch.is_some_and(|epoch| own_epoch < epoch);
            if existing.is_active() && !behind {
                return Err(MlsError::Other(
                    "this device is already in the conversation's group".into(),
                ));
            }
            // This device was removed earlier, or is behind the server's
            // epoch; drop the dead group so the new welcome can bring it
            // back.
            existing.delete(self.provider.storage()).map_err(other)?;
        }
        let staged = processed
            .into_staged_welcome(&self.provider, None)
            .map_err(other)?;
        let members: Vec<Leaf> = staged
            .members()
            .map(|member| leaf_of(&member.credential, &member.signature_key))
            .collect();
        check_welcome(roster, &self.identity, &members).map_err(|reason| {
            if reason.starts_with("welcome refused:") {
                MlsError::Refused(reason)
            } else {
                MlsError::Other(reason)
            }
        })?;
        staged.into_group(&self.provider).map_err(other)?;
        self.store(restarts_key(conversation_id), Some(&restarts))?;
        self.store_pending(conversation_id, None)?;
        Ok(conversation_id.to_string())
    }

    /// The credential identities of all current group members. A leaf
    /// whose identity is not UTF-8 is listed with replacement characters
    /// rather than failing the whole call, so that it can still be removed.
    pub fn group_members(&self, conversation_id: &str) -> Result<Vec<String>, MlsError> {
        let group = self.group_mut(conversation_id)?;
        Ok(group
            .members()
            .map(|member| leaf_of(&member.credential, &member.signature_key).identity)
            .collect())
    }

    /// The code point of the group's ciphersuite. Every group a Thrum
    /// client creates or joins is of [`CIPHERSUITE`]; this lets tests and
    /// checkers see that.
    pub fn group_ciphersuite(&self, conversation_id: &str) -> Result<u16, MlsError> {
        Ok(self.group_mut(conversation_id)?.ciphersuite() as u16)
    }

    /// The group's current epoch, which goes on counting when the
    /// conversation is restarted (see [`EPOCHS_PER_RESTART`]). Members that
    /// have applied the same commits agree on it.
    pub fn group_epoch(&self, conversation_id: &str) -> Result<u64, MlsError> {
        self.epoch_of(conversation_id, &self.group_mut(conversation_id)?)
    }

    /// Every current leaf with its signature key.
    pub fn group_leaves(&self, conversation_id: &str) -> Result<Vec<Leaf>, MlsError> {
        let group = self.group_mut(conversation_id)?;
        Ok(group
            .members()
            .map(|member| leaf_of(&member.credential, &member.signature_key))
            .collect())
    }
}

/// Read what a staged commit would change, before merging it.
fn commit_changes(
    group: &MlsGroup,
    sender_index: LeafNodeIndex,
    staged: &StagedCommit,
) -> CommitChanges {
    let leaf_at = |index: LeafNodeIndex| {
        group
            .member_at(index)
            .map(|member| leaf_of(&member.credential, &member.signature_key))
    };
    let sender = leaf_at(sender_index);
    let added: Vec<Leaf> = staged
        .add_proposals()
        .map(|queued| {
            let leaf = queued.add_proposal().key_package().leaf_node();
            leaf_of(leaf.credential(), leaf.signature_key().as_slice())
        })
        .collect();
    let removed_indexes: Vec<LeafNodeIndex> = staged
        .remove_proposals()
        .map(|queued| queued.remove_proposal().removed())
        .collect();
    let removed: Vec<Leaf> = removed_indexes
        .iter()
        .filter_map(|index| leaf_at(*index))
        .collect();
    let mut replaced: Vec<(LeafNodeIndex, Leaf)> = Vec::new();
    let mut updated = Vec::new();
    for queued in staged.update_proposals() {
        if let Sender::Member(index) = queued.sender() {
            let leaf = queued.update_proposal().leaf_node();
            let after = leaf_of(leaf.credential(), leaf.signature_key().as_slice());
            if let Some(before) = leaf_at(*index) {
                updated.push((before, after.clone()));
            }
            replaced.push((*index, after));
        }
    }
    if let Some(path_leaf) = staged.update_path_leaf_node() {
        let after = leaf_of(path_leaf.credential(), path_leaf.signature_key().as_slice());
        if let Some(before) = sender.clone() {
            updated.push((before, after.clone()));
        }
        replaced.push((sender_index, after));
    }
    let mut members_after: Vec<Leaf> = group
        .members()
        .filter(|member| !removed_indexes.contains(&member.index))
        .map(|member| {
            replaced
                .iter()
                .rev()
                .find(|(index, _)| *index == member.index)
                .map(|(_, leaf)| leaf.clone())
                .unwrap_or_else(|| leaf_of(&member.credential, &member.signature_key))
        })
        .collect();
    members_after.extend(added.iter().cloned());
    CommitChanges {
        sender,
        added,
        removed,
        updated,
        members_after,
    }
}

/// Wire-format policy for created groups.
fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities(None))
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .build()
}

/// Join configuration matching [`create_config`].
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .build()
}

/// Keep key material for this many past epochs so that a sender who has not
/// yet processed the latest commit still reaches every member.
const MAX_PAST_EPOCHS: usize = 10;

/// The file in a device's state directory that holds all of it.
#[cfg(not(target_arch = "wasm32"))]
pub const STATE_FILE: &str = "state.json";
/// The name the state is sealed as when it is encrypted (decision 0031).
#[cfg(not(target_arch = "wasm32"))]
pub const STATE_NAME: &str = "mls";

/// Replace `path` with `bytes` so that a crash, power loss or full disk
/// leaves either the old file or the new one, never a truncated mix. The
/// file is readable by its owner only (mode 0600 on Unix) from the moment
/// it exists.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?
        .to_os_string();
    name.push(format!(".tmp-{}", std::process::id()));
    let temp = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        if let Some(parent) = path.parent() {
            sync_dir(parent);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Put the names in a directory on disk, where the system can do that.
#[cfg(not(target_arch = "wasm32"))]
pub fn sync_dir(dir: &Path) {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
}

/// Standard base64 without padding tricks; just the standard engine.
fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn base64_decode(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(text)
}

impl From<serde_json::Error> for MlsError {
    fn from(error: serde_json::Error) -> Self {
        MlsError::Other(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(user: &str, n: u8) -> DeviceCrypto {
        DeviceCrypto::generate(format!("{user}#device-{n}"))
    }

    #[test]
    fn a_restored_device_knows_which_of_its_key_packages_it_can_open() {
        let bob = device("bob", 1);
        let early = bob.new_key_package().unwrap();
        let backup = bob.to_json().unwrap();
        let late = bob.new_key_package().unwrap();
        let last_resort = bob.new_last_resort_key_package().unwrap();
        assert!(bob.holds_key_package(&early).unwrap());
        assert!(bob.holds_key_package(&late).unwrap());
        assert!(bob.holds_key_package(&last_resort).unwrap());

        let restored = DeviceCrypto::from_json(&backup).unwrap();
        assert!(restored.holds_key_package(&early).unwrap());
        assert!(!restored.holds_key_package(&late).unwrap());
        assert!(!restored.holds_key_package(&last_resort).unwrap());

        let carol = device("carol", 1);
        assert!(
            !restored
                .holds_key_package(&carol.new_key_package().unwrap())
                .unwrap()
        );
        assert!(!restored.holds_key_package(b"not a key package").unwrap());
    }

    /// A server roster listing these devices with their keys bound.
    fn roster_of(devices: &[&DeviceCrypto]) -> ServerRoster {
        let mut roster = ServerRoster::new();
        for device in devices {
            roster.add_device(device.identity(), Some(device.signature_key()));
        }
        roster
    }

    /// alice creates the group and adds bob's device.
    fn setup_two(alice: &DeviceCrypto, bob: &DeviceCrypto) -> (Vec<u8>, Vec<u8>) {
        let conversation = "conv-1";
        alice.create_group(conversation).expect("create");
        let (commit, welcome) = alice
            .add_members(conversation, &[bob.new_key_package().expect("kp")])
            .expect("add");
        let joined = bob
            .process_welcome(
                conversation,
                &welcome.expect("welcome"),
                &roster_of(&[alice, bob]),
            )
            .expect("join");
        assert_eq!(joined, conversation);
        let _ = commit;
        (
            b"earlier message".to_vec(),
            conversation.as_bytes().to_vec(),
        )
    }

    #[test]
    fn roundtrip_between_two_members() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let (earlier, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob]);

        let wire = alice.encrypt(&conversation, &earlier).expect("encrypt");
        match bob
            .process_incoming(&conversation, &wire, &roster)
            .expect("process")
        {
            Incoming::Application { sender, payload } => {
                assert_eq!(sender, "alice#device-1");
                assert_eq!(payload, earlier);
            }
            other => panic!("expected an application message, got {other:?}"),
        }
    }

    #[test]
    fn added_member_cannot_read_earlier_messages() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let (earlier, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob, &carol]);
        let earlier = alice.encrypt(&conversation, &earlier).expect("encrypt");

        // Carol joins after the earlier message was encrypted.
        let before = alice.group_epoch(&conversation).expect("epoch");
        assert_eq!(bob.group_epoch(&conversation).expect("epoch"), before);
        let (commit, welcome) = alice
            .add_members(&conversation, &[carol.new_key_package().expect("kp")])
            .expect("add carol");
        assert_eq!(alice.group_epoch(&conversation).expect("epoch"), before + 1);
        // Bob applies the commit so the group stays in sync.
        assert!(matches!(
            bob.process_incoming(&conversation, &commit, &roster)
                .expect("process"),
            Incoming::Commit
        ));
        let joined = carol
            .process_welcome(&conversation, &welcome.expect("welcome"), &roster)
            .expect("join");
        assert_eq!(joined, conversation);
        for member in [&alice, &bob, &carol] {
            assert_eq!(
                member.group_epoch(&conversation).expect("epoch"),
                before + 1
            );
        }
        assert!(matches!(
            alice.group_epoch("no such conversation"),
            Err(MlsError::NoGroup)
        ));

        // Even with the earlier ciphertext in hand, carol cannot read it.
        // Bob, who was there, can.
        assert!(matches!(
            carol.process_incoming(&conversation, &earlier, &roster),
            Ok(Incoming::Ignored)
        ));
        assert!(matches!(
            bob.process_incoming(&conversation, &earlier, &roster),
            Ok(Incoming::Application { payload, .. }) if payload == b"earlier message"
        ));
    }

    #[test]
    fn a_device_and_a_group_give_the_names_they_were_made_with() {
        let alice = device("alice", 1);
        let bob = device("bob", 2);
        assert_eq!(alice.identity(), "alice#device-1");
        assert_eq!(alice.username(), "alice");
        assert_eq!(bob.identity(), "bob#device-2");
        assert_eq!(bob.username(), "bob");
        setup_two(&alice, &bob);
        for member in [&alice, &bob] {
            assert_eq!(
                member.group_members("conv-1").unwrap(),
                ["alice#device-1", "bob#device-2"]
            );
        }
    }

    /// The relay may deliver a message twice. The second copy is dropped,
    /// and the group reads on.
    #[test]
    fn a_duplicate_is_ignored_and_the_next_message_reads() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        setup_two(&alice, &bob);
        let roster = roster_of(&[&alice, &bob]);
        for text in ["one", "two"] {
            let wire = alice.encrypt("conv-1", text.as_bytes()).unwrap();
            assert!(matches!(
                bob.process_incoming("conv-1", &wire, &roster),
                Ok(Incoming::Application { payload, .. }) if payload == text.as_bytes()
            ));
            assert_eq!(
                bob.process_incoming("conv-1", &wire, &roster).unwrap(),
                Incoming::Ignored
            );
        }
    }

    /// A message from the last ten epochs still reads and an older one is
    /// dropped, for the member who made the group and for one who joined.
    #[test]
    fn a_message_reads_for_ten_epochs_after_its_own() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        setup_two(&alice, &bob);
        let extra: Vec<DeviceCrypto> = (2..=12).map(|n| device("alice", n)).collect();
        let mut listed = vec![&alice, &bob];
        listed.extend(&extra);
        let roster = roster_of(&listed);

        // Two messages each way in the first epoch, then eleven commits. One
        // of the two is read after ten and the other after all of them.
        let from_alice = ["late", "too late"].map(|t| alice.encrypt("conv-1", t.as_bytes()));
        let from_bob = ["late", "too late"].map(|t| bob.encrypt("conv-1", t.as_bytes()));
        for (count, joining) in extra.iter().enumerate() {
            if count == MAX_PAST_EPOCHS {
                for (reader, wire) in [(&bob, &from_alice[0]), (&alice, &from_bob[0])] {
                    let wire = wire.as_ref().unwrap();
                    assert!(matches!(
                        reader.process_incoming("conv-1", wire, &roster),
                        Ok(Incoming::Application { payload, .. }) if payload == b"late"
                    ));
                }
            }
            let (commit, _) = alice
                .add_members("conv-1", &[joining.new_key_package().unwrap()])
                .unwrap();
            assert_eq!(
                bob.process_incoming("conv-1", &commit, &roster).unwrap(),
                Incoming::Commit
            );
        }
        for (reader, wire) in [(&bob, &from_alice[1]), (&alice, &from_bob[1])] {
            let wire = wire.as_ref().unwrap();
            assert_eq!(
                reader.process_incoming("conv-1", wire, &roster).unwrap(),
                Incoming::Ignored
            );
        }
    }

    /// Make a device's group take `leaf` for its own, in the group's record
    /// and in the tree its message keys come from.
    fn speak_from(device: &DeviceCrypto, conversation_id: &str, leaf: LeafNodeIndex) {
        fn in_storage<S: openmls::storage::StorageProvider>(
            storage: &S,
            group: &GroupId,
            leaf: LeafNodeIndex,
        ) {
            storage.write_own_leaf_index(group, &leaf).unwrap();
        }
        fn in_keys(value: &mut serde_json::Value, leaf: LeafNodeIndex) {
            match value {
                serde_json::Value::Object(fields) => {
                    for (name, field) in fields {
                        if name == "own_index" {
                            *field = serde_json::to_value(leaf).unwrap();
                        } else {
                            in_keys(field, leaf);
                        }
                    }
                }
                serde_json::Value::Array(items) => {
                    items.iter_mut().for_each(|item| in_keys(item, leaf));
                }
                _ => {}
            }
        }
        let group = GroupId::from_slice(conversation_id.as_bytes());
        in_storage(device.provider.storage(), &group, leaf);
        for stored in device
            .provider
            .storage()
            .values
            .write()
            .unwrap()
            .values_mut()
        {
            if let Ok(mut value) = serde_json::from_slice(stored) {
                in_keys(&mut value, leaf);
                *stored = serde_json::to_vec(&value).unwrap();
            }
        }
    }

    /// Any member holds the keys to encrypt as any other member's leaf, so
    /// only the signature inside says who wrote a message. Bob writes from
    /// alice's leaf, and carol does not take it.
    #[test]
    fn a_message_written_from_another_members_leaf_is_ignored() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        setup_two(&alice, &bob);
        let roster = roster_of(&[&alice, &bob, &carol]);
        let (commit, welcome) = alice
            .add_members("conv-1", &[carol.new_key_package().unwrap()])
            .unwrap();
        bob.process_incoming("conv-1", &commit, &roster).unwrap();
        carol
            .process_welcome("conv-1", &welcome.unwrap(), &roster)
            .unwrap();

        let snapshot = bob.snapshot();
        let group = bob.group_mut("conv-1").unwrap();
        let alices_leaf = group
            .members()
            .find(|member| member_identity(&member.credential).unwrap() == alice.identity())
            .unwrap()
            .index;
        assert_ne!(alices_leaf, group.own_leaf_index());
        speak_from(&bob, "conv-1", alices_leaf);
        let write = |signer: &SignatureKeyPair| {
            let mut group = bob.group_mut("conv-1").unwrap();
            group
                .create_message(&bob.provider, signer, b"signed, alice")
                .unwrap()
                .tls_serialize_detached()
                .unwrap()
        };
        assert_eq!(
            carol
                .process_incoming("conv-1", &write(&bob.signer), &roster)
                .unwrap(),
            Incoming::Ignored
        );
        // The forgery lacked nothing else: with alice's key it is taken.
        assert_eq!(
            carol
                .process_incoming("conv-1", &write(&alice.signer), &roster)
                .unwrap(),
            Incoming::Application {
                sender: "alice#device-1".into(),
                payload: b"signed, alice".to_vec()
            }
        );

        // What bob writes from his own leaf arrives as his.
        bob.restore(snapshot);
        let honest = bob.encrypt("conv-1", b"signed, bob").unwrap();
        assert_eq!(
            carol.process_incoming("conv-1", &honest, &roster).unwrap(),
            Incoming::Application {
                sender: "bob#device-1".into(),
                payload: b"signed, bob".to_vec()
            }
        );
    }

    /// Commits travel encrypted, and one that does not is ignored: both the
    /// creator's configuration and a joiner's say so.
    #[test]
    fn a_commit_that_is_not_encrypted_is_ignored() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        setup_two(&alice, &bob);
        let roster = roster_of(&[&alice, &bob]);
        for (sender, reader) in [(&alice, &bob), (&bob, &alice)] {
            let before = reader.group_epoch("conv-1").unwrap();
            let snapshot = sender.snapshot();
            let mut group = sender.group_mut("conv-1").unwrap();
            let in_the_clear = MlsGroupJoinConfig::builder()
                .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .build();
            group
                .set_configuration(sender.provider.storage(), &in_the_clear)
                .unwrap();
            let (commit, _, _) = group
                .self_update(
                    &sender.provider,
                    &sender.signer,
                    LeafNodeParameters::default(),
                )
                .unwrap()
                .into_contents();
            assert!(matches!(commit.body(), MlsMessageBodyOut::PublicMessage(_)));
            let commit = commit.tls_serialize_detached().unwrap();
            assert_eq!(
                reader.process_incoming("conv-1", &commit, &roster).unwrap(),
                Incoming::Ignored
            );
            assert_eq!(reader.group_epoch("conv-1").unwrap(), before);
            sender.restore(snapshot);

            // The same commit made the usual way is taken.
            let mut group = sender.group_mut("conv-1").unwrap();
            let (commit, _, _) = group
                .self_update(
                    &sender.provider,
                    &sender.signer,
                    LeafNodeParameters::default(),
                )
                .unwrap()
                .into_contents();
            assert!(matches!(
                commit.body(),
                MlsMessageBodyOut::PrivateMessage(_)
            ));
            let commit = commit.tls_serialize_detached().unwrap();
            assert_eq!(
                reader.process_incoming("conv-1", &commit, &roster).unwrap(),
                Incoming::Commit
            );
            group.merge_pending_commit(&sender.provider).unwrap();
        }
    }

    #[test]
    fn a_staged_commit_waits_until_the_server_hands_it_back() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob, &carol]);
        let before = alice.group_epoch(&conversation).unwrap();

        let pending = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .expect("stage");
        assert_eq!(pending.epoch, before);
        assert_eq!(
            alice.group_epoch(&conversation).unwrap(),
            before,
            "not merged yet"
        );
        assert_eq!(
            alice.pending_commit(&conversation).unwrap(),
            Some(pending.clone())
        );

        // The server relays the commit to bob, and back to alice.
        assert!(matches!(
            bob.process_incoming(&conversation, &pending.commit, &roster),
            Ok(Incoming::Commit)
        ));
        assert!(matches!(
            alice.process_incoming(&conversation, &pending.commit, &roster),
            Ok(Incoming::Commit)
        ));
        assert_eq!(alice.group_epoch(&conversation).unwrap(), before + 1);
        assert_eq!(alice.pending_commit(&conversation).unwrap(), None);
        let welcome = pending.welcome.expect("a welcome for carol");
        carol
            .process_welcome(&conversation, &welcome, &roster)
            .expect("carol joins the group alice and bob are in");
        let hello = alice.encrypt(&conversation, b"hello").unwrap();
        for reader in [&bob, &carol] {
            assert!(matches!(
                reader.process_incoming(&conversation, &hello, &roster),
                Ok(Incoming::Application { .. })
            ));
        }
    }

    #[test]
    fn a_device_that_dropped_its_group_is_welcomed_back_with_a_fresh_leaf() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob]);

        bob.forget_group(&conversation).expect("forget");
        assert!(!bob.has_group(&conversation).unwrap());
        let pending = alice
            .stage_replace_members(
                &conversation,
                &[bob.identity().to_string()],
                &[bob.new_key_package().unwrap()],
            )
            .expect("stage");
        assert_eq!(pending.rejoined, vec!["device-1".to_string()]);
        assert!(matches!(
            alice.process_incoming(&conversation, &pending.commit, &roster),
            Ok(Incoming::Commit)
        ));
        let welcome = pending.welcome.expect("a welcome for bob");
        bob.process_welcome(&conversation, &welcome, &roster)
            .expect("bob joins again");
        assert_eq!(alice.group_members(&conversation).unwrap().len(), 2);
        let hello = alice.encrypt(&conversation, b"hello again").unwrap();
        assert!(matches!(
            bob.process_incoming(&conversation, &hello, &roster),
            Ok(Incoming::Application { payload, .. }) if payload == b"hello again"
        ));
    }

    #[test]
    fn a_welcome_that_lists_an_unlisted_device_is_refused_as_overtaken() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let pending = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .expect("stage");
        let welcome = pending.welcome.expect("welcome");
        // bob left the server's roster before carol read her welcome.
        let roster = roster_of(&[&alice, &carol]);
        assert!(matches!(
            carol.process_welcome(&conversation, &welcome, &roster),
            Err(MlsError::Refused(_))
        ));
    }

    #[test]
    fn a_message_from_a_later_epoch_waits_for_the_commit_before_it() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob, &carol]);
        let before = bob.group_epoch(&conversation).unwrap();

        // alice adds carol and then speaks in the new epoch.
        let pending = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .expect("stage");
        alice
            .process_incoming(&conversation, &pending.commit, &roster)
            .expect("alice's own commit comes back");
        let hello = alice.encrypt(&conversation, b"hello").unwrap();

        // bob gets them the wrong way round. The message is early, and
        // nothing about bob's group changes.
        assert!(matches!(
            bob.process_incoming(&conversation, &hello, &roster),
            Ok(Incoming::Early)
        ));
        assert_eq!(bob.group_epoch(&conversation).unwrap(), before);
        // Once the commit is in, the same message reads.
        assert!(matches!(
            bob.process_incoming(&conversation, &pending.commit, &roster),
            Ok(Incoming::Commit)
        ));
        assert!(matches!(
            bob.process_incoming(&conversation, &hello, &roster),
            Ok(Incoming::Application { payload, .. }) if payload == b"hello"
        ));
    }

    #[test]
    fn a_staged_commit_that_loses_its_epoch_is_dropped() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let dee = device("dee", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob, &carol, &dee]);
        let before = alice.group_epoch(&conversation).unwrap();

        // Both commit in the same epoch; the server takes bob's.
        let mine = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .unwrap();
        let theirs = bob
            .stage_add_members(&conversation, &[dee.new_key_package().unwrap()], &[])
            .unwrap();
        assert_eq!(mine.epoch, theirs.epoch);
        bob.confirm_commit(&conversation).unwrap();
        assert!(matches!(
            alice.process_incoming(&conversation, &theirs.commit, &roster),
            Ok(Incoming::Commit)
        ));
        assert_eq!(alice.group_epoch(&conversation).unwrap(), before + 1);
        assert_eq!(
            alice.pending_commit(&conversation).unwrap(),
            None,
            "mine is gone"
        );
        // Alice's own commit, relayed late, changes nothing.
        assert!(matches!(
            alice.process_incoming(&conversation, &mine.commit, &roster),
            Ok(Incoming::Ignored)
        ));
        assert_eq!(alice.group_epoch(&conversation).unwrap(), before + 1);

        // Discarding works too, and leaves the epoch alone.
        let again = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .unwrap();
        assert_eq!(again.epoch, before + 1);
        alice.discard_commit(&conversation).unwrap();
        assert_eq!(alice.pending_commit(&conversation).unwrap(), None);
        assert_eq!(alice.group_epoch(&conversation).unwrap(), before + 1);
    }

    #[test]
    fn removed_member_cannot_read_later_messages() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let (earlier, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let mut roster = roster_of(&[&alice, &bob]);
        let earlier_wire = alice.encrypt(&conversation, &earlier).expect("encrypt");
        assert!(matches!(
            bob.process_incoming(&conversation, &earlier_wire, &roster)
                .expect("process"),
            Incoming::Application { .. }
        ));

        // The server removes bob, then alice removes his leaf; bob
        // processes the removal commit.
        roster = roster_of(&[&alice]);
        let commit = alice
            .remove_member(&conversation, "bob#device-1")
            .expect("remove");
        assert!(matches!(
            bob.process_incoming(&conversation, &commit, &roster)
                .expect("process"),
            Incoming::Commit
        ));

        // A later message cannot be decrypted by bob, even with the bytes:
        // he has no group to read it in.
        let later = alice
            .encrypt(&conversation, b"after removal")
            .expect("encrypt");
        assert!(matches!(
            bob.process_incoming(&conversation, &later, &roster),
            Ok(Incoming::Early)
        ));
    }

    /// Alice and Bob both dropped the group, so neither can let the other
    /// back in. Alice starts it over, and everything from before is behind.
    #[test]
    fn a_restart_brings_back_a_group_nobody_is_in() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let carol = device("carol", 1);
        let (_, conversation) = setup_two(&alice, &bob);
        let conversation = String::from_utf8(conversation).unwrap();
        let roster = roster_of(&[&alice, &bob, &carol]);
        let before = alice.encrypt(&conversation, b"before").unwrap();
        let old = alice
            .stage_add_members(&conversation, &[carol.new_key_package().unwrap()], &[])
            .unwrap();
        alice.forget_group(&conversation).unwrap();

        let (restart, former) = alice.stage_restart(&conversation, Some(7)).unwrap();
        assert_eq!(former, vec!["alice#device-1", "bob#device-1"]);
        assert_eq!(restart.epoch, EPOCHS_PER_RESTART);
        // What it left pending survives a restart of the client.
        let alice = DeviceCrypto::from_json(&alice.to_json().unwrap()).unwrap();
        assert_eq!(
            alice.pending_commit(&conversation).unwrap(),
            Some(restart.clone())
        );
        alice.confirm_commit(&conversation).unwrap();
        assert_eq!(
            alice.group_epoch(&conversation).unwrap(),
            EPOCHS_PER_RESTART + 1
        );
        let add = alice
            .stage_add_members(
                &conversation,
                &[
                    bob.new_key_package().unwrap(),
                    carol.new_key_package().unwrap(),
                ],
                &[],
            )
            .unwrap();
        assert_eq!(add.epoch, EPOCHS_PER_RESTART + 1);
        alice.confirm_commit(&conversation).unwrap();
        let after = alice.encrypt(&conversation, b"after").unwrap();
        let known = Some(alice.group_epoch(&conversation).unwrap());

        // Bob still holds the old group: it reads what was sent in it, the
        // new group's commits pass it by, and its messages wait.
        let read = |device: &DeviceCrypto, message: &[u8]| {
            device.process_incoming(&conversation, message, &roster)
        };
        assert!(matches!(
            read(&bob, &before),
            Ok(Incoming::Application { .. })
        ));
        for commit in [&restart.commit, &add.commit] {
            assert_eq!(read(&bob, commit).unwrap(), Incoming::Ignored);
        }
        assert_eq!(read(&bob, &after).unwrap(), Incoming::Early);
        let welcome = add.welcome.unwrap();
        for device in [&bob, &carol] {
            // The welcome of the old group no longer leads anywhere.
            assert!(
                device
                    .process_welcome_at(
                        &conversation,
                        old.welcome.as_ref().unwrap(),
                        &roster,
                        known
                    )
                    .is_err()
            );
            device
                .process_welcome_at(&conversation, &welcome, &roster, known)
                .expect("into the new group");
            assert_eq!(Some(device.group_epoch(&conversation).unwrap()), known);
            assert!(matches!(
                read(device, &after),
                Ok(Incoming::Application { .. })
            ));
            assert_eq!(read(device, &before).unwrap(), Incoming::Ignored);
        }
        let again = alice.stage_restart(&conversation, known).unwrap();
        assert_eq!(again.0.epoch, 2 * EPOCHS_PER_RESTART);
        assert_eq!(again.1.len(), 3);
    }

    /// A member could make a group of its own for the conversation. A device
    /// joins only one the server can have taken the commit of.
    #[test]
    fn a_welcome_the_server_cannot_know_is_refused() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let roster = roster_of(&[&alice, &bob]);
        let package = || vec![bob.new_key_package().unwrap()];
        alice.stage_restart("conversation", Some(3)).unwrap();
        alice.confirm_commit("conversation").unwrap();
        let restarted = alice
            .stage_add_members("conversation", &package(), &[])
            .unwrap()
            .welcome
            .unwrap();
        let known = EPOCHS_PER_RESTART + 2;
        for epoch in [
            None,
            Some(3),
            Some(known - 1),
            Some(known + EPOCHS_PER_RESTART),
        ] {
            let joined = bob.process_welcome_at("conversation", &restarted, &roster, epoch);
            assert!(joined.is_err(), "{epoch:?}");
        }
        assert!(
            bob.process_welcome_at("conversatio", &restarted, &roster, Some(known))
                .is_err()
        );
        bob.process_welcome_at("conversation", &restarted, &roster, Some(known))
            .expect("the epoch the server knows");
    }

    #[test]
    fn storage_persists_across_reload() {
        let dir = tempfile::tempdir().expect("temp dir");
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let conversation = "conv-1";
        alice.create_group(conversation).expect("create");
        alice.save(dir.path()).expect("save");

        let reloaded = DeviceCrypto::load(dir.path()).expect("load");
        assert_eq!(reloaded.identity(), alice.identity());
        assert!(reloaded.has_group(conversation).expect("has group"));
        let _ = bob;
    }

    /// The key store must survive a save/reload: private key-package keys
    /// generated before the save are what lets the reloaded device unwrap a
    /// Welcome that was built from one of its uploaded packages. This used to
    /// fail when the CLI persisted before topping up its key stock.
    #[test]
    fn reloaded_device_unwraps_a_welcome_from_an_uploaded_package() {
        let dir = tempfile::tempdir().expect("temp dir");
        let alice = device("alice", 1);
        let bob = device("bob", 1);

        // First process: bob generates the package that goes to the server,
        // then the CLI saves state (as `login` does after topping up).
        let package = bob.new_key_package().expect("kp");
        bob.save(dir.path()).expect("save");

        // Second process: the state is loaded fresh from disk.
        let bob2 = DeviceCrypto::load(dir.path()).expect("load");
        let roster = roster_of(&[&alice, &bob2]);
        assert_eq!(bob2.identity(), bob.identity());

        alice.create_group("conv-1").expect("create");
        let (_commit, welcome) = alice.add_members("conv-1", &[package]).expect("add");
        let joined = bob2
            .process_welcome("conv-1", &welcome.expect("welcome"), &roster)
            .expect("reloaded device must unwrap the welcome");
        assert_eq!(joined, "conv-1");
    }

    #[test]
    fn key_package_identity_is_verifiable() {
        let alice = device("alice", 1);
        let package = alice.new_key_package().expect("kp");
        assert_eq!(
            alice
                .key_package_identity(&package)
                .expect("identity of a valid package"),
            "alice#device-1"
        );
        // Tampered or foreign bytes fail validation rather than yielding an
        // identity.
        let mut tampered = package.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(alice.key_package_identity(&tampered).is_err());
        assert!(alice.key_package_identity(b"not a key package").is_err());
    }

    #[test]
    fn identity_split() {
        assert_eq!(
            split_identity("alice#device-1"),
            Some(("alice", "device-1"))
        );
        assert_eq!(split_identity("nodigit"), None);
        assert_eq!(split_identity("#device-1"), None);
    }

    /// A last-resort package can join more than one group. That is what
    /// lets a device be added after its one-time packages are gone.
    #[test]
    fn last_resort_key_package_joins_a_second_group() {
        let alice = device("alice", 1);
        let bob = device("bob", 1);
        let package = bob.new_last_resort_key_package().expect("last resort");

        alice.create_group("conv-1").expect("create");
        let (_commit, welcome) = alice
            .add_members("conv-1", std::slice::from_ref(&package))
            .expect("first add");
        assert_eq!(
            bob.process_welcome(
                "conv-1",
                &welcome.expect("welcome"),
                &roster_of(&[&alice, &bob])
            )
            .expect("join"),
            "conv-1"
        );

        alice.create_group("conv-2").expect("create");
        let (_commit, welcome) = alice.add_members("conv-2", &[package]).expect("second add");
        assert_eq!(
            bob.process_welcome(
                "conv-2",
                &welcome.expect("welcome"),
                &roster_of(&[&alice, &bob])
            )
            .expect("rejoin"),
            "conv-2"
        );
    }
}
