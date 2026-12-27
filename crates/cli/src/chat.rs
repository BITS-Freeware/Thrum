//! Chat orchestration: ties the HTTP API, the WebSocket relay and the MLS
//! layer together for the CLI commands.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::Rng;
use thrum_core::attachment::{FileKey, KEY_LEN, NONCE_LEN, sha256_hex};
use thrum_core::envelope::{
    AppMessage, Envelope, Kind, MESSAGE_MAX_BYTES, Outgoing, decode_envelope,
};
use thrum_core::membership::ServerRoster;
use thrum_core::mls::{DeviceCrypto, Incoming, STATE_FILE, split_identity};
use thrum_core::roster::{MAX_REJOINED, RosterAction, departed_members, plan_rejoins, plan_roster};

use crate::api::{Client, JoinRequest};
use crate::lock::DeviceLock;
use crate::saved::Protection;
use crate::session::Session;
use crate::store::{AttachmentMeta, Store};

/// Keep at least this many key packages on the server.
const KEY_PACKAGE_MIN: i64 = 4;
/// Keep at most this many key packages on the server.
const KEY_PACKAGE_STOCK: i64 = 8;

/// What a sync changed in one or more conversations.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub pending: Vec<String>,
}

impl SyncReport {
    fn push(&mut self, conversation_id: &str, kind: &str, identity: &str) {
        let line = format!("{kind} {identity} in {conversation_id}");
        match kind {
            "added" | "rejoined" => self.added.push(line),
            "removed" => self.removed.push(line),
            _ => self.pending.push(line),
        }
    }

    fn log(&self) {
        for line in self.removed.iter().chain(&self.added).chain(&self.pending) {
            crate::errln!("{line}");
        }
    }
}

/// Everything one logged-in device needs to chat.
pub struct Chat {
    client: Client,
    pub session: Session,
    crypto: DeviceCrypto,
    mls_dir: PathBuf,
    /// Where received attachments are saved by default.
    attachments_dir: PathBuf,
    /// The device's view of what has been said; survives restarts.
    store: Mutex<Store>,
    /// The server's view of each conversation, used to check welcomes and
    /// commits; refreshed when a check fails.
    rosters: Mutex<HashMap<String, ServerRoster>>,
    /// How many times each message from a later epoch than its group was
    /// left queued in this process (see [`EARLY`]).
    early: Mutex<HashMap<String, u32>>,
    /// The blobs of payloads this process is done with (see
    /// [`Chat::envelope_bytes`]).
    spent_blobs: Mutex<HashSet<String>>,
    /// Held while this process uses the device, so no other one does.
    protection: Protection,
    _lock: DeviceLock,
}

/// What to do when nobody answers a request to be welcomed again.
const RESTART_HINT: &str = " (if nobody can, the admin can run `thrum restart`)";

/// How many times one process leaves a live message from a later epoch
/// queued before it gives up on it. Live frames can overtake each other,
/// but catch-up comes in the order the server stored the messages, so a
/// message that is still early there needs a commit that is never coming
/// (one this device refused, or one sent while it was removed) and is
/// dropped at once. The bound keeps a server that keeps reordering from
/// stopping every connection at the same place.
pub const EARLY_TRIES: u32 = 3;

/// How many times one application message is encrypted before the send
/// fails, when each time a commit took the group's epoch first.
const SEND_TRIES: u32 = 5;

/// How many times a blob that holds MLS bytes is downloaded before a copy
/// that does not match its digest counts as never sent.
const BLOB_TRIES: u32 = 3;

/// How many blobs a process remembers being done with, so that the memory
/// stays small however long it runs.
const SPENT_BLOBS: usize = 1024;

/// The start of the error `interpret` returns for a message from a later
/// epoch than its group, which is left queued for the next connection.
pub const EARLY: &str = "message not applied yet: it is from a later epoch";

/// Whether an error from receiving is a message left queued because a
/// commit before it has not arrived yet; receiving again picks it up.
pub fn is_early(error: &str) -> bool {
    error.starts_with(EARLY)
}

impl Chat {
    /// Open the MLS state for this session, creating fresh key material the
    /// first time. The state lives next to the session state file.
    ///
    /// Waits for any other process that has the same device open, so one
    /// device never runs twice at once.
    pub fn open(client: Client, session: Session, state_file: &Path) -> Result<Self, String> {
        Self::open_with(client, session, state_file, None)
    }

    /// [`Chat::open`] for a device whose passphrase may have been unlocked
    /// (see [`crate::saved`]).
    pub fn open_with(
        client: Client,
        session: Session,
        state_file: &Path,
        protection: Protection,
    ) -> Result<Self, String> {
        let lock = DeviceLock::acquire(state_file, crate::lock::WAIT)?;
        crate::saved::settle(state_file)?;
        let vault = protection.as_deref();
        let mls_dir = state_file_mls_dir(state_file);
        // The two-file layout of early versions counts as saved state too,
        // so it is refused rather than silently replaced by new keys.
        let saved = mls_dir.join(STATE_FILE).exists() || mls_dir.join("identity.json").exists();
        let crypto = if saved {
            let crypto = DeviceCrypto::load_with(&mls_dir, vault).map_err(|error| match error {
                // Decision 0023: state from before the hybrid suite is not
                // converted. Say exactly what to remove.
                thrum_core::mls::MlsError::OldState => format!(
                    "{error}. Remove {} and {}, then log in again",
                    state_file.display(),
                    mls_dir.display()
                ),
                error => error.to_string(),
            })?;
            let expected = format!("{}#{}", session.username, session.device_id);
            if crypto.identity() != expected {
                // Keys that do not belong to this session's device would
                // otherwise be uploaded under it, and other members would
                // reject the mismatched identity. Failing loudly beats
                // silently corrupt state.
                return Err(format!(
                    "state file holds keys for {} but this session is {}; \
                     remove {} to provision the device anew",
                    crypto.identity(),
                    expected,
                    mls_dir.display()
                ));
            }
            crypto
        } else {
            let crypto =
                DeviceCrypto::generate(format!("{}#{}", session.username, session.device_id));
            crypto
                .save_with(&mls_dir, vault)
                .map_err(|error| error.to_string())?;
            crypto
        };
        Ok(Self {
            client,
            session,
            crypto,
            mls_dir,
            attachments_dir: state_file_attachments_dir(state_file),
            store: Mutex::new(Store::load_with(state_file, &protection)?),
            rosters: Mutex::new(HashMap::new()),
            early: Mutex::new(HashMap::new()),
            spent_blobs: Mutex::new(HashSet::new()),
            protection,
            _lock: lock,
        })
    }

    /// The device's MLS identity (`username#device-id`).
    pub fn identity(&self) -> &str {
        self.crypto.identity()
    }

    /// The server's view of a conversation: its members, their active
    /// devices, and each device's registered signature key. Cached; pass
    /// `refresh` to fetch it again.
    async fn server_roster(
        &self,
        conversation_id: &str,
        refresh: bool,
    ) -> Result<ServerRoster, String> {
        if !refresh
            && let Some(roster) = self
                .rosters
                .lock()
                .expect("roster lock")
                .get(conversation_id)
        {
            return Ok(roster.clone());
        }
        let conversations = self.client.list_conversations(&self.session.token).await?;
        let mut roster = ServerRoster::new();
        if let Some((_, members)) = conversations.iter().find(|(id, _)| id == conversation_id) {
            for member in members {
                let devices = self
                    .client
                    .active_devices_with_keys(&self.session.token, member)
                    .await?;
                roster.add_account(member, devices);
            }
        }
        self.apply_pins(&mut roster);
        self.rosters
            .lock()
            .expect("roster lock")
            .insert(conversation_id.to_string(), roster.clone());
        Ok(roster)
    }

    /// Hold every listed device to the key this client pinned for it.
    /// Returns the identities whose key the server now reports differently.
    fn apply_pins(&self, roster: &mut ServerRoster) -> Vec<String> {
        let pins = self.store.lock().expect("store lock").pinned_keys();
        let mut changed = Vec::new();
        for (identity, key) in pins {
            if roster.pin(&identity, &key) {
                crate::errln!(
                    "warning: the server reports a new signature key for {identity}; \
                     it is not accepted until you run `thrum trust --device {identity}`"
                );
                changed.push(identity);
            }
        }
        changed
    }

    /// Pin the keys of the conversation's current leaves that have none
    /// yet. Called after this device accepted the group's state.
    fn pin_group_keys(&self, conversation_id: &str) {
        let Ok(leaves) = self.crypto.group_leaves(conversation_id) else {
            return;
        };
        let leaves: Vec<(String, Vec<u8>)> = leaves
            .into_iter()
            .filter(|leaf| leaf.well_formed())
            .map(|leaf| (leaf.identity, leaf.signature_key))
            .collect();
        self.store.lock().expect("store lock").pin_keys(&leaves);
    }

    /// Persist the MLS state after any group operation.
    fn persist(&self) -> Result<(), String> {
        self.crypto
            .save_with(&self.mls_dir, self.protection.as_deref())
            .map_err(|error| error.to_string())
    }

    /// Upload key packages until the server holds a healthy stock, including
    /// one last-resort package that survives a drain.
    ///
    /// Packages the server holds that this device cannot open are withdrawn
    /// first. That happens after the state file is restored from a copy
    /// taken before the last top-up: a Welcome built on such a package
    /// could never be read, so the device would miss the conversation.
    pub async fn top_up_key_packages(&self) -> Result<(), String> {
        let mut withdrawn = 0usize;
        for (id, content) in self.client.own_key_packages(&self.session.token).await? {
            let held = self
                .crypto
                .holds_key_package(&content)
                .map_err(|error| error.to_string())?;
            if !held {
                self.client
                    .delete_key_package(&self.session.token, &id)
                    .await?;
                withdrawn += 1;
            }
        }
        if withdrawn > 0 {
            crate::errln!(
                "note: withdrew {withdrawn} key package(s) this device can no longer open \
                 (its state was restored from an older copy)"
            );
        }
        let stock = self.client.key_package_stock(&self.session.token).await?;
        if !stock.last_resort {
            let package = self
                .crypto
                .new_last_resort_key_package()
                .map_err(|error| error.to_string())?;
            self.client
                .upload_last_resort_key_package(&self.session.token, &package)
                .await?;
        }
        if stock.count < KEY_PACKAGE_MIN {
            for _ in stock.count..KEY_PACKAGE_STOCK {
                let package = self
                    .crypto
                    .new_key_package()
                    .map_err(|error| error.to_string())?;
                self.client
                    .upload_key_package(&self.session.token, &package)
                    .await?;
            }
        }
        // Each generated package carries the private keys that will later
        // unwrap a Welcome; they must reach disk before the process ends.
        self.persist()
    }

    /// Create a conversation on the server and its MLS group, inviting every
    /// current device of every member. The caller becomes its admin. People
    /// the caller is new to are asked first (decision 0026) and join when a
    /// member syncs after they accept.
    pub async fn create_conversation(
        &self,
        members: &[String],
        name: &str,
    ) -> Result<String, String> {
        let created = self
            .client
            .create_conversation_with_members(&self.session.token, members, name)
            .await?;
        let conversation_id = created.id;
        self.crypto
            .create_group(&conversation_id)
            .map_err(|error| error.to_string())?;
        self.persist()?;
        let admit: HashSet<String> = created.members.iter().cloned().collect();
        let report = self
            .sync_group(&conversation_id, &created.members, &admit)
            .await?;
        report.log();
        self.asked(&created.pending).await?;
        Ok(conversation_id)
    }

    /// Add members to a conversation: server membership first, then MLS adds
    /// with commits and welcomes. Admin only, enforced by the server. People
    /// the caller is new to are asked first, as in
    /// [`Chat::create_conversation`].
    pub async fn add_members(
        &self,
        conversation_id: &str,
        members: &[String],
    ) -> Result<(), String> {
        let changed = self
            .client
            .add_members(&self.session.token, conversation_id, members)
            .await?;
        let admit: HashSet<String> = members.iter().cloned().collect();
        self.catch_up().await?;
        let report = self
            .sync_group(conversation_id, &changed.members, &admit)
            .await?;
        report.log();
        let asked: Vec<String> = changed
            .pending
            .into_iter()
            .filter(|name| members.iter().any(|named| named.eq_ignore_ascii_case(name)))
            .collect();
        self.asked(&asked).await
    }

    /// After asking people to join: approve the devices they have now, as
    /// naming someone who joins at once does, and say what happens next. A
    /// device they add before they accept waits for approval if this client
    /// already knew them.
    async fn asked(&self, names: &[String]) -> Result<(), String> {
        for name in names {
            let devices = self
                .client
                .active_devices(&self.session.token, name)
                .await?;
            let mut store = self.store.lock().expect("store lock");
            for device_id in devices {
                store.trust(&format!("{name}#{device_id}"));
            }
        }
        if !names.is_empty() {
            crate::errln!(
                "note: asked {} to join; they can read only what is sent after they accept",
                names.join(", ")
            );
        }
        Ok(())
    }

    /// Whether this device's group for the conversation holds no device of
    /// anyone else, so that nobody else could read a message sent now.
    pub fn is_alone(&self, conversation_id: &str) -> bool {
        self.group_members(conversation_id).is_ok_and(|leaves| {
            leaves.iter().all(|identity| {
                thrum_core::mls::split_identity(identity)
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case(&self.session.username))
            })
        })
    }

    /// Remove a member: the server removal first, then the MLS removal
    /// commit. Other devices accept a removal only once the server no longer
    /// lists the device, so a commit sent before the server agreed would be
    /// refused everywhere and leave this device alone in a newer epoch. If
    /// the commit is lost, the next `sync` by any member removes the leaves
    /// the server no longer lists. Admin only, enforced by the server.
    pub async fn remove_member(&self, conversation_id: &str, username: &str) -> Result<(), String> {
        self.client
            .remove_member(&self.session.token, conversation_id, username)
            .await?;
        self.remove_member_mls(conversation_id, username).await
    }

    /// Rename a conversation; admin only.
    pub async fn rename(&self, conversation_id: &str, name: &str) -> Result<(), String> {
        self.client
            .rename_conversation(&self.session.token, conversation_id, name)
            .await
    }

    /// Mint an invite token for a conversation; admin only.
    pub async fn create_invite(&self, conversation_id: &str) -> Result<String, String> {
        self.client
            .create_invite(&self.session.token, conversation_id)
            .await
    }

    /// Revoke an invite token; admin only.
    pub async fn revoke_invite(
        &self,
        conversation_id: &str,
        invite_token: &str,
    ) -> Result<(), String> {
        self.client
            .revoke_invite(&self.session.token, conversation_id, invite_token)
            .await
    }

    /// Redeem an invite token: join on the server. The MLS group follows
    /// when a member's device runs `sync` and sends this device a welcome.
    pub async fn join(&self, invite_token: &str) -> Result<String, String> {
        let (conversation_id, _members) = self
            .client
            .redeem_invite(&self.session.token, invite_token)
            .await?;
        Ok(conversation_id)
    }

    /// The requests to join a conversation that wait for this account.
    pub async fn requests(&self) -> Result<Vec<JoinRequest>, String> {
        self.client.requests(&self.session.token).await
    }

    /// Accept a request to join a conversation. As with an invite, the MLS
    /// group follows when a member's device syncs, which the server asks a
    /// connected one to do at once.
    pub async fn accept_request(&self, conversation_id: &str) -> Result<(), String> {
        self.client
            .accept_request(&self.session.token, conversation_id)
            .await
    }

    /// Turn down a request to join a conversation. Nobody is told.
    pub async fn decline_request(&self, conversation_id: &str) -> Result<(), String> {
        self.client
            .decline_request(&self.session.token, conversation_id)
            .await
    }

    /// Block a user.
    pub async fn block(&self, username: &str) -> Result<(), String> {
        self.client.block(&self.session.token, username).await
    }

    /// Lift a block.
    pub async fn unblock(&self, username: &str) -> Result<(), String> {
        self.client.unblock(&self.session.token, username).await
    }

    /// The MLS half of a removal: build the commit, send it, merge locally.
    async fn remove_member_mls(&self, conversation_id: &str, username: &str) -> Result<(), String> {
        self.catch_up().await?;
        if !self
            .crypto
            .has_group(conversation_id)
            .map_err(|error| error.to_string())?
        {
            // This device has no group to remove them from. A member that
            // has one does it at its next sync.
            return Ok(());
        }
        let roster = self
            .crypto
            .group_members(conversation_id)
            .map_err(|error| error.to_string())?;
        let targets: Vec<String> = roster
            .iter()
            .filter(|identity| {
                thrum_core::mls::split_identity(identity)
                    .is_some_and(|(member, _)| member == username)
            })
            .cloned()
            .collect();
        self.settle_pending(conversation_id).await?;
        for target in targets {
            self.remove_identity(conversation_id, &target).await?;
        }
        Ok(())
    }

    /// Credential identities currently in a conversation's MLS group.
    pub fn group_members(&self, conversation_id: &str) -> Result<Vec<String>, String> {
        self.crypto
            .group_members(conversation_id)
            .map_err(|error| error.to_string())
    }

    /// Devices waiting for this user to approve them.
    pub fn pending_devices(&self) -> Vec<(String, String)> {
        self.store.lock().expect("store lock").pending()
    }

    /// Trust a device identity (`username#device-id`) so the next sync may
    /// add it, with whatever signature key it presents then. Does not add
    /// it by itself.
    pub fn trust_device(&self, identity: &str) -> Result<(), String> {
        if thrum_core::mls::split_identity(identity).is_none() {
            return Err(format!(
                "{identity} is not a device identity (expected username#device-id)"
            ));
        }
        self.store
            .lock()
            .expect("store lock")
            .trust_new_key(identity);
        Ok(())
    }

    /// Bring one conversation's MLS group in line with the server.
    ///
    /// Accounts in `admit` have their current devices added without a prior
    /// trust decision: the user just named them. Every other new device is
    /// recorded as pending. Devices the server no longer lists, and devices
    /// of accounts that left, are removed.
    async fn sync_group(
        &self,
        conversation_id: &str,
        members: &[String],
        admit: &HashSet<String>,
    ) -> Result<SyncReport, String> {
        self.settle_pending(conversation_id).await?;
        let roster = self.group_members(conversation_id)?;
        let trusted = self.store.lock().expect("store lock").trusted();
        let mut report = SyncReport::default();
        let mut to_remove = departed_members(self.identity(), &roster, members);
        let mut to_add: Vec<(String, String)> = Vec::new();
        let mut pending = Vec::new();
        let mut newly_trusted = Vec::new();
        let mut newly_known = Vec::new();
        let mut to_replace: Vec<(String, String)> = Vec::new();
        let rejoins = self
            .client
            .conversation_rejoins(&self.session.token, conversation_id)
            .await?;
        let mut server = ServerRoster::new();
        for member in members {
            let devices = self
                .client
                .active_devices_with_keys(&self.session.token, member)
                .await?;
            let active: Vec<String> = devices.iter().map(|(id, _)| id.clone()).collect();
            server.add_account(member, devices);
            let admit_member = admit.iter().any(|name| name.eq_ignore_ascii_case(member));
            let known = self
                .store
                .lock()
                .expect("store lock")
                .knows_account_anywhere(member);
            for action in plan_roster(
                self.identity(),
                &roster,
                member,
                &active,
                &trusted,
                admit_member,
                known,
            ) {
                match action {
                    RosterAction::Remove(identity) => to_remove.push(identity),
                    RosterAction::Pending(identity) => pending.push(identity),
                    RosterAction::Add(identity) => {
                        let device_id = identity
                            .split_once('#')
                            .map(|(_, device_id)| device_id.to_string())
                            .unwrap_or_default();
                        newly_trusted.push(identity.clone());
                        to_add.push((identity, device_id));
                    }
                }
            }
            for identity in plan_rejoins(self.identity(), &roster, member, &active, &rejoins) {
                let device_id = identity
                    .split_once('#')
                    .map(|(_, device_id)| device_id.to_string())
                    .unwrap_or_default();
                to_replace.push((identity, device_id));
            }
            let in_group = roster.iter().any(|identity| {
                thrum_core::mls::split_identity(identity)
                    .is_some_and(|(account, _)| account.eq_ignore_ascii_case(member))
            });
            if !active.is_empty() || in_group {
                newly_known.push(member.clone());
            }
        }
        {
            let mut store = self.store.lock().expect("store lock");
            for identity in &newly_trusted {
                store.trust(identity);
            }
            for member in &newly_known {
                store.mark_known(conversation_id, member);
            }
        }
        let changed_keys = self.apply_pins(&mut server);
        self.rosters
            .lock()
            .expect("roster lock")
            .insert(conversation_id.to_string(), server.clone());
        for identity in to_remove {
            // A device that left the server's list is no longer trusted: if
            // it is ever listed again, it waits for the user.
            self.store.lock().expect("store lock").untrust(&identity);
            match self.remove_identity(conversation_id, &identity).await {
                Ok(()) => report.push(conversation_id, "removed", &identity),
                Err(error) => {
                    // Another member may have removed it in the same moment.
                    crate::errln!("note: could not remove {identity}: {error}");
                }
            }
        }
        self.replace_rejoining(
            conversation_id,
            to_replace,
            &changed_keys,
            &server,
            &mut report,
        )
        .await?;
        let mut packages = Vec::new();
        let mut added = Vec::new();
        for (identity, device_id) in to_add {
            // A device whose key changed since this client pinned it waits
            // for the user, like a new device.
            if changed_keys.contains(&identity) {
                pending.push(identity);
                continue;
            }
            let Some(package) = self
                .client
                .fetch_key_package(&self.session.token, &device_id)
                .await?
            else {
                continue;
            };
            match self.crypto.check_key_package(&package, &identity, &server) {
                Ok(()) => {
                    packages.push(package);
                    added.push(identity);
                }
                // One bad package must not stop the rest of the sync, which
                // may hold removals and other conversations.
                Err(error) => {
                    crate::errln!("warning: not adding {identity}: {error}");
                    let pinned = self
                        .store
                        .lock()
                        .expect("store lock")
                        .pinned_key(&identity)
                        .is_some();
                    if pinned {
                        pending.push(identity);
                    }
                }
            }
        }
        self.store
            .lock()
            .expect("store lock")
            .set_pending(conversation_id, &pending);
        for identity in &pending {
            report.push(conversation_id, "pending", identity);
        }
        if !packages.is_empty() {
            // The server stores the welcome with the commit or not at all,
            // so nobody joins a group state that lost to another commit. If
            // it lost, the next sync adds these devices again.
            let pending = self
                .crypto
                .stage_add_members(conversation_id, &packages, &rejoins)
                .map_err(|error| error.to_string())?;
            if self.send_staged(conversation_id, &pending).await? {
                for identity in added {
                    report.push(conversation_id, "added", &identity);
                }
            } else {
                crate::errln!(
                    "note: another change to the group came first; run sync again to add the new devices"
                );
            }
        }
        Ok(report)
    }

    /// Remove one device identity: stage the commit and send it. If another
    /// device's commit took the epoch first, catch up and try once more
    /// (the leaf may be gone by then); after that the next `sync` does it.
    async fn remove_identity(&self, conversation_id: &str, identity: &str) -> Result<(), String> {
        for attempt in 0..2 {
            if attempt > 0 {
                self.catch_up().await?;
                let still_there = self
                    .group_members(conversation_id)?
                    .iter()
                    .any(|leaf| leaf == identity);
                if !still_there {
                    return Ok(());
                }
            }
            let pending = self
                .crypto
                .stage_remove_member(conversation_id, identity)
                .map_err(|error| error.to_string())?;
            if self.send_staged(conversation_id, &pending).await? {
                return Ok(());
            }
        }
        Err(format!(
            "another change to the group came first; run sync to remove {identity}"
        ))
    }

    /// Replace the leaves of devices that asked to be welcomed again with
    /// fresh ones, in one commit (decision 0020). A device whose key
    /// changed since it was pinned, or whose package does not check out,
    /// is left for the next sync. When another commit takes the epoch
    /// first, the request is still open and the next sync tries again.
    async fn replace_rejoining(
        &self,
        conversation_id: &str,
        to_replace: Vec<(String, String)>,
        changed_keys: &[String],
        server: &ServerRoster,
        report: &mut SyncReport,
    ) -> Result<(), String> {
        let mut identities = Vec::new();
        let mut packages = Vec::new();
        for (identity, device_id) in to_replace {
            // One commit answers a limited number; the next sync does the
            // rest.
            if identities.len() == MAX_REJOINED {
                break;
            }
            if changed_keys.contains(&identity) {
                continue;
            }
            let Some(package) = self
                .client
                .fetch_key_package(&self.session.token, &device_id)
                .await?
            else {
                continue;
            };
            match self.crypto.check_key_package(&package, &identity, server) {
                Ok(()) => {
                    identities.push(identity);
                    packages.push(package);
                }
                Err(error) => crate::errln!("warning: not welcoming {identity} again: {error}"),
            }
        }
        if identities.is_empty() {
            return Ok(());
        }
        let pending = self
            .crypto
            .stage_replace_members(conversation_id, &identities, &packages)
            .map_err(|error| error.to_string())?;
        if self.send_staged(conversation_id, &pending).await? {
            for identity in &identities {
                report.push(conversation_id, "rejoined", identity);
            }
        }
        Ok(())
    }

    /// The line shown when this device asked to be welcomed again.
    fn rejoin_note(conversation_id: &str) -> String {
        format!(
            "left {conversation_id} after refusing a change; asked to be welcomed again\
             {RESTART_HINT}"
        )
    }

    /// The line shown when this device found its group behind and asked
    /// to be welcomed again.
    fn behind_note(conversation_id: &str) -> String {
        format!(
            "left {conversation_id} after missing a change; asked to be welcomed again\
             {RESTART_HINT}"
        )
    }

    /// Whether this device's group for a conversation is behind `known`,
    /// the epoch the server knew before the last catch-up (decision 0021).
    /// Every commit that took an epoch below it was queued before that
    /// catch-up for each device of the members of the time, so a group
    /// still behind missed one: its account was out of the conversation
    /// then, or the commit was dropped. Nothing will bring it forward.
    fn left_behind(&self, conversation_id: &str, known: Option<u64>) -> Result<bool, String> {
        let Some(known) = known else {
            return Ok(false);
        };
        let epoch = self
            .crypto
            .group_epoch(conversation_id)
            .map_err(|error| error.to_string())?;
        Ok(epoch < known)
    }

    /// Ask to be welcomed into a conversation again after refusing a change
    /// to it, and drop this device's copy of the group, which can no longer
    /// follow the others (decision 0020). An `Err` leaves the refused
    /// payload queued, so it is tried, and the request made, again.
    async fn ask_to_rejoin(&self, conversation_id: &str) -> Result<(), String> {
        match self
            .client
            .request_rejoin(&self.session.token, conversation_id)
            .await
        {
            Ok(()) => {}
            // No longer a member: nobody will welcome it, and the group is
            // of no use either.
            Err(error) if error.contains("404") => {}
            Err(error) => return Err(format!("message not applied yet: {error}")),
        }
        self.crypto
            .forget_group(conversation_id)
            .map_err(|error| error.to_string())?;
        self.persist()
            .map_err(|error| format!("could not save MLS state: {error}"))
    }

    /// Send a staged commit and settle it: merged when the server takes it
    /// (or took it before, for a retry), dropped when another commit took
    /// its epoch first. True when taken. A request that keeps failing
    /// leaves it pending: the server hands a commit it took back to this
    /// device, which then merges it, and the next change resends it.
    async fn send_staged(
        &self,
        conversation_id: &str,
        pending: &thrum_core::mls::PendingCommit,
    ) -> Result<bool, String> {
        self.persist()?;
        let mut last_error = String::new();
        for _ in 0..3 {
            match self.send_commit(conversation_id, pending).await {
                Ok(Some(_)) => {
                    self.crypto
                        .confirm_commit(conversation_id)
                        .map_err(|error| error.to_string())?;
                    self.persist()?;
                    self.pin_group_keys(conversation_id);
                    return Ok(true);
                }
                Ok(None) => {
                    self.drop_staged(conversation_id, pending).await?;
                    return Ok(false);
                }
                Err(error) if error.starts_with("request failed") => last_error = error,
                Err(error) => {
                    // The server answered and refused it for good (not a
                    // member any more, rate limit, ...): nobody else has it.
                    self.drop_staged(conversation_id, pending).await?;
                    return Err(error);
                }
            }
        }
        Err(last_error)
    }

    /// Drop a staged commit the server refused. The group stays in its
    /// epoch, unless the commit was a restart: then only this device is in
    /// that group, so it goes too, and the device asks the others.
    async fn drop_staged(
        &self,
        conversation_id: &str,
        pending: &thrum_core::mls::PendingCommit,
    ) -> Result<(), String> {
        self.crypto
            .discard_commit(conversation_id)
            .map_err(|error| error.to_string())?;
        if pending.is_restart() {
            return self.ask_to_rejoin(conversation_id).await;
        }
        self.persist()
    }

    /// Start a conversation's encryption group over (decision 0027), for
    /// when every device has dropped it and nobody is left to welcome the
    /// others back. Admin only, enforced by the server. This device makes a
    /// new group and adds the current members' devices to it. Those that were
    /// in the group before need no new approval.
    pub async fn restart(&self, conversation_id: &str) -> Result<SyncReport, String> {
        // What is still queued can only be read in the group there was.
        self.catch_up().await?;
        let state = self
            .client
            .group_state(&self.session.token, conversation_id)
            .await?
            .ok_or("you are not in this conversation")?;
        if !state.admin.eq_ignore_ascii_case(&self.session.username) {
            return Err(format!("only the admin, {}, can restart it", state.admin));
        }
        if let Some(name) = &state.last_commit_by
            && !name.eq_ignore_ascii_case(&self.session.username)
        {
            crate::errln!("note: the last change to the group came from {name}");
        }
        let (pending, former) = self
            .crypto
            .stage_restart(conversation_id, state.epoch)
            .map_err(|error| error.to_string())?;
        {
            let mut store = self.store.lock().expect("store lock");
            for identity in &former {
                store.trust(identity);
            }
        }
        if !self.send_staged(conversation_id, &pending).await? {
            return Err(
                "another of your devices restarted it first; this one asked to be let in"
                    .to_string(),
            );
        }
        self.sync_group(conversation_id, &state.members, &HashSet::new())
            .await
    }

    /// Send a staged commit together with its welcome. The bytes of each
    /// ride in its envelope when that fits in the relay's message limit, and
    /// go to the blob store first otherwise (decision 0023). A server whose
    /// limit is lower than the default answers `413`, and the same bytes go
    /// as blobs. `Ok(None)` when another commit took the epoch.
    async fn send_commit(
        &self,
        conversation_id: &str,
        pending: &thrum_core::mls::PendingCommit,
    ) -> Result<Option<String>, String> {
        let send = async |wrap: fn(Kind, &[u8]) -> Outgoing| {
            let commit = wrap(Kind::Mls, &pending.commit);
            let welcome = pending
                .welcome
                .as_ref()
                .map(|welcome| wrap(Kind::Welcome, welcome));
            for outgoing in [Some(&commit), welcome.as_ref()].into_iter().flatten() {
                self.store_blob(outgoing).await?;
            }
            self.client
                .send_commit(
                    &self.session.token,
                    conversation_id,
                    &commit.payload,
                    welcome.as_ref().map(|welcome| &welcome.payload[..]),
                    pending.epoch,
                    &pending.rejoined,
                )
                .await
        };
        match send(|kind, bytes| Outgoing::new(kind, bytes, MESSAGE_MAX_BYTES)).await {
            Err(error) if too_large(&error) => send(Outgoing::as_blob).await,
            result => result,
        }
    }

    /// Send an encrypted message, in the same two ways as
    /// [`Chat::send_commit`]. `Ok(None)` when a commit took its epoch.
    async fn send_message(
        &self,
        conversation_id: &str,
        wire: &[u8],
        epoch: u64,
    ) -> Result<Option<String>, String> {
        let send = async |outgoing: Outgoing| {
            self.store_blob(&outgoing).await?;
            self.client
                .send_in_epoch(
                    &self.session.token,
                    conversation_id,
                    &outgoing.payload,
                    epoch,
                )
                .await
        };
        match send(Outgoing::new(Kind::Mls, wire, MESSAGE_MAX_BYTES)).await {
            Err(error) if too_large(&error) => send(Outgoing::as_blob(Kind::Mls, wire)).await,
            result => result,
        }
    }

    /// Upload the blob of a payload that has one. Its id is the digest of
    /// its bytes, so an id that is taken was taken by an earlier try whose
    /// answer was lost. That try may still be storing the bytes, and a
    /// payload sent before they are there would be dropped by whoever reads
    /// it first, so the blob counts as sent only once it can be fetched.
    async fn store_blob(&self, outgoing: &Outgoing) -> Result<(), String> {
        let Some((blob, bytes)) = &outgoing.blob else {
            return Ok(());
        };
        let token = &self.session.token;
        match self.client.upload_blob(token, &blob.id, bytes).await {
            Err(error) if error.ends_with(" 409: blob_exists") => {}
            result => return result,
        }
        match self.client.fetch_blob(token, &blob.id).await? {
            Some(stored) if blob.matches(&stored) => Ok(()),
            _ => Err("request failed: the server is still storing the upload".to_string()),
        }
    }

    /// The MLS bytes an envelope carries, fetched from the blob store when
    /// they are not inline. `Ok(None)` when there are none to process: the
    /// envelope is malformed, its blob is gone, or every download differs
    /// from the digest the sender put in the envelope. A download is tried
    /// a few times, since one can be damaged on the way, but not forever:
    /// a sender could name a digest that no blob matches. `Err` when the
    /// blob store cannot be reached, so the payload stays queued.
    ///
    /// MLS never sends the same bytes twice, so a blob whose payload has
    /// been dealt with is not downloaded for another one. Otherwise a few
    /// bytes from a member could make every other device download as much as
    /// a blob holds, each time.
    async fn envelope_bytes(&self, envelope: &Envelope) -> Result<Option<Vec<u8>>, String> {
        let Some(blob) = envelope.blob() else {
            return Ok(envelope.data());
        };
        if !blob.has_valid_id()
            || self
                .spent_blobs
                .lock()
                .expect("blobs lock")
                .contains(&blob.id)
        {
            return Ok(None);
        }
        for _ in 0..BLOB_TRIES {
            match self.client.fetch_blob(&self.session.token, &blob.id).await {
                Ok(Some(bytes)) if blob.matches(&bytes) => return Ok(Some(bytes)),
                Ok(Some(_)) => {}
                Ok(None) => {
                    crate::errln!("message not applied: the blob that held it is gone");
                    return Ok(None);
                }
                Err(error) => return Err(format!("message not applied yet: {error}")),
            }
        }
        crate::errln!("message not applied: its blob does not match the digest it was sent with");
        Ok(None)
    }

    /// Settle what an earlier change left behind: resend a commit still
    /// pending.
    async fn settle_pending(&self, conversation_id: &str) -> Result<(), String> {
        if let Some(pending) = self
            .crypto
            .pending_commit(conversation_id)
            .map_err(|error| error.to_string())?
        {
            self.send_staged(conversation_id, &pending).await?;
        }
        Ok(())
    }

    /// Bring every conversation in line with the server and top up this
    /// device's key package stock. New device identities are not added
    /// unless this user has trusted them (or just added that account).
    ///
    /// Everything queued for this device is processed first: planning
    /// against a roster that misses a commit already waiting would commit
    /// a second change in an old epoch and split the group.
    ///
    /// A group still behind the epoch the server knew before that catch-up
    /// has missed a commit that will never come, so the device asks to be
    /// welcomed again (decision 0021).
    pub async fn sync(&self) -> Result<SyncReport, String> {
        let epochs = self.client.conversation_epochs(&self.session.token).await?;
        self.catch_up().await?;
        self.top_up_key_packages().await?;
        let mut report = SyncReport::default();
        let empty = HashSet::new();
        for (conversation_id, members) in
            self.client.list_conversations(&self.session.token).await?
        {
            if self
                .crypto
                .has_group(&conversation_id)
                .map_err(|error| error.to_string())?
            {
                if self.left_behind(&conversation_id, epochs.get(&conversation_id).copied())? {
                    self.ask_to_rejoin(&conversation_id).await?;
                    crate::errln!("{}", Self::behind_note(&conversation_id));
                    continue;
                }
                let part = self.sync_group(&conversation_id, &members, &empty).await?;
                report.added.extend(part.added);
                report.removed.extend(part.removed);
                report.pending.extend(part.pending);
            }
        }
        Ok(report)
    }

    /// Process everything queued for this device before doing something
    /// that needs a current group state (sending, removing). Returns once
    /// the server has sent the whole queue and every frame is applied.
    ///
    /// A message that arrives before a commit it needs stops the connection
    /// with the message left queued (see [`EARLY`]); catching up connects
    /// again, and the server sends the queue in its own order. A connection
    /// that was cut before the queue was here is made again too.
    pub async fn catch_up(&self) -> Result<(), String> {
        let mut tries = 0;
        loop {
            let result = crate::ws::drain(
                &self.session,
                async |conversation: &str, message_id: &str, sender: &str, payload: &[u8]| {
                    self.interpret(conversation, message_id, sender, payload)
                        .await
                },
                |_| {},
            )
            .await;
            match result {
                Err(error)
                    if (is_early(&error) || crate::ws::is_cut(&error)) && tries < EARLY_TRIES =>
                {
                    tries += 1;
                }
                result => return result,
            }
        }
    }

    /// Encrypt an application payload in the group's current epoch and send
    /// it. The server refuses one whose epoch a commit already took
    /// (decision 0024); this device then applies the commit and encrypts
    /// again.
    async fn encrypt_and_send(
        &self,
        conversation_id: &str,
        app_bytes: &[u8],
    ) -> Result<String, String> {
        for _ in 0..SEND_TRIES {
            let epoch = self
                .crypto
                .group_epoch(conversation_id)
                .map_err(|error| error.to_string())?;
            let wire = self
                .crypto
                .encrypt(conversation_id, app_bytes)
                .map_err(|error| error.to_string())?;
            self.persist()?;
            if let Some(id) = self.send_message(conversation_id, &wire, epoch).await? {
                return Ok(id);
            }
            self.catch_up_after_refusal(conversation_id, epoch).await?;
        }
        Err("the group kept changing while sending; it was not sent, try again".to_string())
    }

    /// After the server refused a message because a commit already took
    /// `refused`, the epoch it was encrypted in, apply that commit. It was
    /// queued for this device before the refusal if it was ever going to
    /// be, so a group still in that epoch after a catch-up missed it: the
    /// account was out of the conversation then. The device asks to be
    /// welcomed again (decision 0021), and nothing is sent.
    async fn catch_up_after_refusal(
        &self,
        conversation_id: &str,
        refused: u64,
    ) -> Result<(), String> {
        self.catch_up().await?;
        if !self
            .crypto
            .has_group(conversation_id)
            .map_err(|error| error.to_string())?
        {
            return Err("this device has left this conversation's group; it was not sent".into());
        }
        if self.left_behind(conversation_id, Some(refused.saturating_add(1)))? {
            self.ask_to_rejoin(conversation_id).await?;
            return Err(
                "this device missed a change to the group and asked to be welcomed again; \
                 it was not sent"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Encrypt and send any application message; returns the relay message id.
    async fn send_app(&self, conversation_id: &str, app: &AppMessage) -> Result<String, String> {
        if !self
            .crypto
            .has_group(conversation_id)
            .map_err(|error| error.to_string())?
        {
            return Err("this device has not joined this conversation's group yet; \
                 run `thrum recv` once to catch up"
                .to_string());
        }
        self.catch_up().await?;
        let app_bytes = serde_json::to_vec(app).expect("app message serializes");
        let id = self.encrypt_and_send(conversation_id, &app_bytes).await?;
        // Remember what this device said, so `edit` and `delete` work at
        // once and read receipts skip own messages.
        let mut store = self.store.lock().expect("store lock");
        if store.entry(conversation_id, &id).is_none() {
            match app {
                AppMessage::Text { text } | AppMessage::Reply { text, .. } => {
                    store.record(conversation_id, &id, &self.session.username, text);
                }
                AppMessage::Attachment {
                    blob_id,
                    key_b64,
                    nonce_b64,
                    name,
                    mime,
                    size,
                    sha256,
                } => {
                    store.record_attachment(
                        conversation_id,
                        &id,
                        &self.session.username,
                        AttachmentMeta {
                            blob_id: blob_id.clone(),
                            key_b64: key_b64.clone(),
                            nonce_b64: nonce_b64.clone(),
                            name: name.clone(),
                            mime: mime.clone(),
                            size: *size,
                            sha256: sha256.clone(),
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(id)
    }

    /// Encrypt and send a file as an attachment. Images are resized and
    /// recompressed first; the file is then encrypted with a fresh per-file
    /// key, the ciphertext is uploaded under a fresh id, and the key and id
    /// travel to the group inside the MLS message.
    pub async fn send_attachment(
        &self,
        conversation_id: &str,
        path: &Path,
    ) -> Result<String, String> {
        let prepared = crate::files::prepare_upload(path)?;
        let key = FileKey::generate();
        let blob_id = new_blob_id();
        let ciphertext = thrum_core::attachment::encrypt_file(&key, &blob_id, &prepared.bytes);
        self.client
            .upload_blob(&self.session.token, &blob_id, &ciphertext)
            .await?;
        let app = AppMessage::Attachment {
            blob_id,
            key_b64: encode_b64(&key.key),
            nonce_b64: encode_b64(&key.nonce),
            name: prepared.name,
            mime: prepared.mime,
            size: prepared.bytes.len() as u64,
            sha256: sha256_hex(&prepared.bytes),
        };
        self.send_app(conversation_id, &app).await
    }

    /// Fetch, decrypt, checksum-verify and save the attachment of a stored
    /// message; returns the path written. Without `out`, it lands in this
    /// device's attachments directory under a collision-free name.
    pub async fn fetch_attachment(
        &self,
        message_id: &str,
        out: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let (conversation, entry) = self
            .find_message(message_id)
            .ok_or_else(|| format!("message {message_id} is not in this device's store"))?;
        let _ = conversation;
        let meta = entry
            .attachment
            .ok_or_else(|| format!("message {message_id} carries no attachment"))?;
        if !thrum_core::attachment::is_blob_id(&meta.blob_id) {
            return Err("the attachment has an invalid id; not fetching".to_string());
        }
        let key = FileKey {
            key: decode_b64(&meta.key_b64)
                .ok()
                .and_then(|bytes| <[u8; KEY_LEN]>::try_from(bytes).ok())
                .ok_or_else(|| "stored attachment key is corrupt".to_string())?,
            nonce: decode_b64(&meta.nonce_b64)
                .ok()
                .and_then(|bytes| <[u8; NONCE_LEN]>::try_from(bytes).ok())
                .ok_or_else(|| "stored attachment nonce is corrupt".to_string())?,
        };
        let ciphertext = self
            .client
            .fetch_blob(&self.session.token, &meta.blob_id)
            .await?
            .ok_or_else(|| "the attachment has expired on the server".to_string())?;
        let plaintext = thrum_core::attachment::open_file(
            &key,
            &meta.blob_id,
            &ciphertext,
            meta.size,
            &meta.sha256,
        )
        .map_err(|error| error.to_string())?;
        match out {
            Some(out) => {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {parent:?}: {error}"))?;
                }
                thrum_core::mls::write_private_file(out, &plaintext)
                    .map_err(|error| format!("cannot write {}: {error}", out.display()))?;
                Ok(out.to_path_buf())
            }
            None => crate::files::save_attachment(&self.attachments_dir, &meta.name, &plaintext),
        }
    }

    /// Send a chat text.
    pub async fn send_text(&self, conversation_id: &str, text: &str) -> Result<String, String> {
        self.send_app(
            conversation_id,
            &AppMessage::Text {
                text: text.to_string(),
            },
        )
        .await
    }

    /// Send a reply quoting an earlier message.
    pub async fn send_reply(
        &self,
        conversation_id: &str,
        reply_to: &str,
        text: &str,
    ) -> Result<String, String> {
        self.send_app(
            conversation_id,
            &AppMessage::Reply {
                reply_to: reply_to.to_string(),
                text: text.to_string(),
            },
        )
        .await
    }

    /// Edit a message this device sent.
    pub async fn send_edit(
        &self,
        conversation_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<String, String> {
        if !self.is_own_message(conversation_id, message_id) {
            return Err(format!("message {message_id} is not yours to edit"));
        }
        self.send_app(
            conversation_id,
            &AppMessage::Edit {
                message_id: message_id.to_string(),
                text: text.to_string(),
            },
        )
        .await
    }

    /// Delete a message this device sent.
    pub async fn send_delete(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<String, String> {
        if !self.is_own_message(conversation_id, message_id) {
            return Err(format!("message {message_id} is not yours to delete"));
        }
        self.send_app(
            conversation_id,
            &AppMessage::Delete {
                message_id: message_id.to_string(),
            },
        )
        .await
    }

    /// Send read receipts for everything this device has not marked read.
    pub async fn send_read(&self, conversation_id: &str) -> Result<usize, String> {
        let unread = self
            .store
            .lock()
            .expect("store lock")
            .unread_for(conversation_id, &self.session.username);
        if unread.is_empty() {
            return Ok(0);
        }
        let count = unread.len();
        self.send_app(
            conversation_id,
            &AppMessage::Read {
                message_ids: unread,
            },
        )
        .await?;
        Ok(count)
    }

    /// Whether the local store knows this message as one this user sent.
    fn is_own_message(&self, conversation_id: &str, message_id: &str) -> bool {
        self.store
            .lock()
            .expect("store lock")
            .entry(conversation_id, message_id)
            .is_some_and(|entry| entry.sender == self.session.username)
    }

    /// Find a message anywhere in the local store: its conversation id and a
    /// snapshot of its entry.
    pub fn find_message(&self, message_id: &str) -> Option<(String, crate::store::Entry)> {
        self.store
            .lock()
            .expect("store lock")
            .find(message_id)
            .map(|(conversation, entry)| (conversation, entry.clone()))
    }

    /// Turn one relay payload into a display line, applying the MLS state
    /// changes it carries. `Ok(None)` means nothing to show.
    ///
    /// `Err` means the payload could not be handled yet and must stay
    /// queued: the server's roster could not be fetched, or the new state
    /// could not be saved, or the message is from a later epoch than the
    /// device's group and the commit before it has not arrived yet (see
    /// [`EARLY`]). Only `Ok` is a verdict on the payload, so only `Ok` may
    /// be acknowledged.
    ///
    /// Welcomes and commits are checked against the server's roster of the
    /// conversation; a refused one is tried once more with a fresh roster,
    /// because the server changes membership just before the MLS commit
    /// that follows it. Application messages are attributed to their MLS
    /// sender; a relay label that names someone else is treated as
    /// tampering and the message is dropped.
    ///
    /// The line is safe to print: peer-chosen text in it has its control
    /// characters escaped (see [`crate::display::clean`]).
    pub async fn interpret(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender_username: &str,
        payload: &[u8],
    ) -> Result<Option<String>, String> {
        let line = self
            .interpret_raw(conversation_id, message_id, sender_username, payload)
            .await?;
        if let Some(blob) = decode_envelope(payload).as_ref().and_then(Envelope::blob) {
            let mut spent = self.spent_blobs.lock().expect("blobs lock");
            if spent.len() == SPENT_BLOBS {
                spent.clear();
            }
            spent.insert(blob.id.clone());
        }
        Ok(line.map(|line| crate::display::clean(&line)))
    }

    async fn interpret_raw(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender_username: &str,
        payload: &[u8],
    ) -> Result<Option<String>, String> {
        let Some(envelope) = decode_envelope(payload) else {
            return Ok(None);
        };
        let Some(data) = self.envelope_bytes(&envelope).await? else {
            return Ok(None);
        };
        match envelope {
            Envelope::Welcome { .. } => {
                // The epoch the server knows says whether this welcome leads
                // to the conversation's group as it is now, and whether a
                // group this device holds is behind it: then it was removed
                // and is being added again (decision 0018), or the
                // conversation was restarted (decision 0027).
                let server_epoch = self
                    .client
                    .conversation_epoch(&self.session.token, conversation_id)
                    .await
                    .map_err(|error| format!("welcome not applied yet: {error}"))?;
                let mut outcome = Err(thrum_core::mls::MlsError::NoGroup);
                for refresh in [false, true] {
                    let roster = self
                        .server_roster(conversation_id, refresh)
                        .await
                        .map_err(|error| format!("welcome not applied yet: {error}"))?;
                    outcome = self.crypto.process_welcome_at(
                        conversation_id,
                        &data,
                        &roster,
                        server_epoch,
                    );
                    if outcome.is_ok() {
                        break;
                    }
                }
                match outcome {
                    Ok(group_conversation) => {
                        // The new group state must reach disk before the
                        // welcome is acknowledged, or the next run knows
                        // nothing about the join.
                        self.persist()
                            .map_err(|error| format!("could not save MLS state: {error}"))?;
                        self.pin_group_keys(&group_conversation);
                        Ok(Some(format!("joined {group_conversation}")))
                    }
                    // The welcome brings a device the server no longer lists:
                    // a later change overtook it. Ask to be welcomed again.
                    Err(thrum_core::mls::MlsError::Refused(reason)) => {
                        crate::errln!("welcome not applied: {reason}");
                        self.ask_to_rejoin(conversation_id).await?;
                        Ok(Some(Self::rejoin_note(conversation_id)))
                    }
                    Err(error) => {
                        crate::errln!("welcome not applied: {error}"); // stale, foreign or forged
                        Ok(None)
                    }
                }
            }
            Envelope::Mls { .. } => {
                let before = self
                    .crypto
                    .group_members(conversation_id)
                    .unwrap_or_default();
                let mut incoming = Ok(Incoming::Ignored);
                for refresh in [false, true] {
                    let roster = self
                        .server_roster(conversation_id, refresh)
                        .await
                        .map_err(|error| format!("message not applied yet: {error}"))?;
                    incoming = self
                        .crypto
                        .process_incoming(conversation_id, &data, &roster);
                    if !matches!(incoming, Ok(Incoming::Rejected(_))) {
                        break;
                    }
                }
                match incoming {
                    Ok(Incoming::Application { sender, payload }) => {
                        // Decrypting moved the group's key schedule on;
                        // save it before the message is acknowledged.
                        self.persist()
                            .map_err(|error| format!("could not save MLS state: {error}"))?;
                        let Some((username, _)) = split_identity(&sender) else {
                            return Ok(None);
                        };
                        if !username.eq_ignore_ascii_case(sender_username) {
                            crate::errln!(
                                "warning: dropped a message labeled {sender_username} \
                                 that {sender} sent"
                            );
                            return Ok(None);
                        }
                        Ok(self.apply_app_message(conversation_id, message_id, username, &payload))
                    }
                    Ok(Incoming::Commit) => {
                        let after = self
                            .crypto
                            .group_members(conversation_id)
                            .unwrap_or_default();
                        self.persist()
                            .map_err(|error| format!("could not save MLS state: {error}"))?;
                        self.pin_group_keys(conversation_id);
                        let note = roster_note(&before, &after);
                        Ok(if note.is_empty() { None } else { Some(note) })
                    }
                    // Refused against the server's roster even when fresh: the
                    // change was overtaken by a later one, or is not allowed.
                    // This device cannot follow the group past it; it asks
                    // to be welcomed again (decision 0020).
                    Ok(Incoming::Rejected(reason)) => {
                        crate::errln!("commit refused: {reason}");
                        self.ask_to_rejoin(conversation_id).await?;
                        Ok(Some(Self::rejoin_note(conversation_id)))
                    }
                    Ok(Incoming::Ignored) => Ok(None),
                    Ok(Incoming::Early) => {
                        let tries = if crate::ws::frame_is_live() {
                            let mut early = self.early.lock().expect("early lock");
                            let tries = early.entry(message_id.to_string()).or_insert(0);
                            *tries += 1;
                            *tries
                        } else {
                            EARLY_TRIES + 1
                        };
                        if tries <= EARLY_TRIES {
                            Err(format!(
                                "{EARLY} than this device's group, so the commit or welcome \
                                 before it has not arrived yet"
                            ))
                        } else {
                            crate::errln!(
                                "message not applied: it is from a later epoch than this \
                                 device's group, or a group it is not in, and what came \
                                 before it is not coming"
                            );
                            Ok(None)
                        }
                    }
                    Err(error) => {
                        crate::errln!("message not applied: {error}"); // not for this device
                        Ok(None)
                    }
                }
            }
        }
    }

    /// Apply a decrypted application message to the store and produce the
    /// line to display.
    fn apply_app_message(
        &self,
        conversation_id: &str,
        message_id: &str,
        sender: &str,
        payload: &[u8],
    ) -> Option<String> {
        let message: AppMessage = match serde_json::from_slice(payload) {
            Ok(message) => message,
            Err(_) => return None,
        };
        let mut store = self.store.lock().expect("store lock");
        match message {
            AppMessage::Text { text } => {
                if store.entry(conversation_id, message_id).is_none() {
                    store.record(conversation_id, message_id, sender, &text);
                }
                Some(format!("{sender}: {text}"))
            }
            AppMessage::Reply { reply_to, text } => {
                if store.entry(conversation_id, message_id).is_none() {
                    store.record(conversation_id, message_id, sender, &text);
                }
                let short: String = reply_to.chars().take(8).collect();
                Some(format!("{sender}: [re:{short}] {text}"))
            }
            AppMessage::Edit {
                message_id: target,
                text,
            } => {
                if store.edit(conversation_id, &target, sender, &text) {
                    Some(format!("{sender} edited {target}"))
                } else {
                    None
                }
            }
            AppMessage::Delete { message_id: target } => {
                if store.delete(conversation_id, &target, sender) {
                    Some(format!("{sender} deleted {target}"))
                } else {
                    None
                }
            }
            AppMessage::Read { message_ids } => {
                let count = message_ids.len();
                store.mark_read(conversation_id, sender, &message_ids);
                Some(format!("{sender} read {count} message(s)"))
            }
            AppMessage::Attachment {
                blob_id,
                key_b64,
                nonce_b64,
                name,
                mime,
                size,
                sha256,
            } => {
                if !thrum_core::attachment::is_blob_id(&blob_id) {
                    return Some(format!(
                        "{sender} sent an attachment with an invalid id; ignored"
                    ));
                }
                if store.entry(conversation_id, message_id).is_none() {
                    let meta = AttachmentMeta {
                        blob_id,
                        key_b64,
                        nonce_b64,
                        mime,
                        size,
                        sha256,
                        name: name.clone(),
                    };
                    store.record_attachment(conversation_id, message_id, sender, meta);
                    Some(format!(
                        "{sender} sent {name} ({size} bytes); \
                         run `thrum fetch --message {message_id}` to save it"
                    ))
                } else {
                    // This device's own echo; it already has the metadata.
                    None
                }
            }
        }
    }
}

/// A one-line description of who joined or left in a commit.
fn roster_note(before: &[String], after: &[String]) -> String {
    let mut parts = Vec::new();
    for identity in after {
        if !before.iter().any(|member| member == identity) {
            parts.push(format!("{identity} joined"));
        }
    }
    for identity in before {
        if !after.iter().any(|member| member == identity) {
            parts.push(format!("{identity} left"));
        }
    }
    parts.join(", ")
}

/// Remove everything this device keeps next to `state_file`: the session
/// (its token), the MLS keys, the message store with its history and trust
/// decisions, and saved attachments. Returns what was removed; a path that
/// was not there is skipped.
pub fn forget_device(state_file: &Path) -> Result<Vec<PathBuf>, String> {
    let mut removed = Vec::new();
    let mut paths = vec![
        state_file.to_path_buf(),
        crate::store::store_path(state_file),
        state_file_mls_dir(state_file),
        state_file_attachments_dir(state_file),
    ];
    paths.extend(crate::saved::leftovers(state_file));
    for path in paths {
        let result = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match result {
            Ok(()) => removed.push(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot remove {}: {error}", path.display())),
        }
    }
    Ok(removed)
}

/// The MLS state directory for a state file: `<state-file>.mls/`.
pub(crate) fn state_file_mls_dir(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(".mls");
    PathBuf::from(name)
}

/// The attachments directory for a state file: `<state-file>.attachments/`.
fn state_file_attachments_dir(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(".attachments");
    PathBuf::from(name)
}

fn encode_b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

/// Whether the server refused a payload for its size.
fn too_large(error: &str) -> bool {
    error.ends_with(" 413: message_too_large")
}

fn decode_b64(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    BASE64.decode(text)
}

/// A fresh 128-bit blob id, hex encoded. Chosen before encryption because
/// the per-file key is bound to it as AES-GCM associated data.
fn new_blob_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Encode payload bytes for tests and debugging.
pub fn payload_to_base64(bytes: &[u8]) -> String {
    thrum_core::protocol::encode_payload(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrum_core::mls::DeviceCrypto;

    #[test]
    fn a_mismatched_key_package_is_rejected() {
        let alice = DeviceCrypto::generate("alice#device-1".to_string());
        let bob = DeviceCrypto::generate("bob#device-1".to_string());
        let mut server = ServerRoster::new();
        server.add_device("bob#device-1", Some(bob.signature_key()));
        server.add_device("carol#device-1", None);
        // The right pairing passes through unchanged.
        let package = bob.new_key_package().expect("key package");
        alice
            .check_key_package(&package, "bob#device-1", &server)
            .expect("matching identity");
        // The same bytes offered for a different device are refused.
        let error = alice
            .check_key_package(&package, "carol#device-1", &server)
            .expect_err("swapped identity must fail");
        assert!(
            error.contains("bob#device-1") && error.contains("carol#device-1"),
            "error names both identities: {error}"
        );
    }

    #[test]
    fn a_key_package_with_another_key_than_the_registered_one_is_rejected() {
        let alice = DeviceCrypto::generate("alice#device-1".to_string());
        let bob = DeviceCrypto::generate("bob#device-1".to_string());
        let impostor = DeviceCrypto::generate("bob#device-1".to_string());
        let mut server = ServerRoster::new();
        server.add_device("bob#device-1", Some(bob.signature_key()));
        let package = impostor.new_key_package().expect("key package");
        assert!(
            alice
                .check_key_package(&package, "bob#device-1", &server)
                .is_err()
        );
    }
}
