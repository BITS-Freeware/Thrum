//! The session file: where the CLI keeps its login between commands.

use serde::{Deserialize, Serialize};
use std::path::Path;
use thrum_core::vault::{read_file, write_file};

use crate::saved::{Protection, SESSION, cannot};

/// One logged-in device on one server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    pub username: String,
    pub token: String,
    pub device_id: String,
}

/// Load the session from `path`.
pub fn load(path: &Path) -> Result<Session, String> {
    load_with(path, &None)
}

/// [`load`] for a device whose passphrase may have been unlocked.
pub fn load_with(path: &Path, protection: &Protection) -> Result<Session, String> {
    let bytes = read_file(path, SESSION, protection.as_deref())
        .map_err(|error| cannot("read", path, error))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("corrupt state file: {error}"))
}

/// Save the session to `path`, readable by the owner only: it holds the
/// device's bearer token.
pub fn save(path: &Path, session: &Session) -> Result<(), String> {
    save_with(path, session, &None)
}

/// [`save`], encrypted if the device has a passphrase.
pub fn save_with(path: &Path, session: &Session, protection: &Protection) -> Result<(), String> {
    let text = serde_json::to_string_pretty(session).expect("session serializes");
    write_file(path, SESSION, text.as_bytes(), protection.as_deref())
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Load the session and require it to belong to `server`.
pub fn load_for_server(
    path: &Path,
    server: &str,
    protection: &Protection,
) -> Result<Session, String> {
    let session = load_with(path, protection)?;
    if session.server != server {
        return Err(format!(
            "state file belongs to {}, not {server}; log in again",
            session.server
        ));
    }
    Ok(session)
}
