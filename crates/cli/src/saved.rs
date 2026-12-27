//! What a device keeps on disk, and the passphrase that encrypts it
//! (decision 0031).
//!
//! A device's session, message store, and MLS state are three files. With a
//! passphrase each of them is sealed under the same [`Vault`]. Setting,
//! changing, or removing the passphrase writes all three again, and a crash
//! at any point leaves all of them as they were or all of them changed: the
//! new files are written beside the old ones first, a marker says that they
//! are complete, and then each takes its place. Whoever opens the device
//! next finishes or drops what a crash left.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use thrum_core::vault::{Vault, VaultError, file_header, read_file, write_file};

use crate::lock::DeviceLock;

/// The vault of a device that has a passphrase, unlocked.
pub type Protection = Option<Arc<Vault>>;

pub(crate) const SESSION: &str = "session";
pub(crate) const MESSAGES: &str = "messages";
/// The MLS state is sealed by the core, under its own name for it.
const MLS: &str = thrum_core::mls::STATE_NAME;

/// The files a passphrase covers, with the name each is sealed as.
fn files(state_file: &Path) -> [(PathBuf, &'static str); 3] {
    [
        (state_file.to_path_buf(), SESSION),
        (crate::store::store_path(state_file), MESSAGES),
        (
            crate::chat::state_file_mls_dir(state_file).join(thrum_core::mls::STATE_FILE),
            MLS,
        ),
    ]
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(ending);
    PathBuf::from(name)
}

/// The next version of a file, while the passphrase changes.
fn next(path: &Path) -> PathBuf {
    beside(path, ".next")
}

/// Says that every next version is complete.
fn marker(state_file: &Path) -> PathBuf {
    beside(state_file, ".switch")
}

/// Whether this device is locked with a passphrase, from its session file.
pub fn is_locked(state_file: &Path) -> Result<bool, String> {
    Ok(header(state_file)?.is_some())
}

fn header(state_file: &Path) -> Result<Option<String>, String> {
    if marker(state_file).exists() {
        let _lock = DeviceLock::acquire(state_file, crate::lock::WAIT)?;
        settle(state_file)?;
    }
    let fail = |error: VaultError| cannot("read", state_file, error);
    match std::fs::read(state_file) {
        Ok(file) => Ok(file_header(&file).map_err(fail)?.map(str::to_string)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(fail(VaultError::Io(error))),
    }
}

/// Unlock the device at `state_file`, asking `passphrase` for its passphrase
/// only if it has one.
pub fn unlock(
    state_file: &Path,
    passphrase: impl FnOnce() -> Result<String, String>,
) -> Result<Protection, String> {
    let Some(header) = header(state_file)? else {
        return Ok(None);
    };
    match Vault::unlock(&header, &passphrase()?) {
        Ok(vault) => Ok(Some(Arc::new(vault))),
        Err(VaultError::WrongPassphrase) => Err("wrong passphrase".to_string()),
        Err(error) => Err(cannot("read", state_file, error)),
    }
}

/// Fail if a new login cannot use `state_file`: a locked device is never
/// overwritten, and one that starts with a passphrase needs a place where
/// nothing is saved in the clear.
pub fn check_free(state_file: &Path, protection: &Protection) -> Result<(), String> {
    let there: Vec<String> = files(state_file)
        .iter()
        .filter(|(path, _)| path.exists())
        .map(|(path, _)| path.display().to_string())
        .collect();
    if there.is_empty() || (protection.is_none() && !is_locked(state_file)?) {
        return Ok(());
    }
    Err(format!(
        "a device is saved here already; use another --state-file, or remove {} to start over",
        there.join(" and ")
    ))
}

/// Encrypt everything the device has saved with `new`, or save it in the
/// clear if there is none, in place of `current`.
pub fn change(state_file: &Path, current: &Protection, new: &Protection) -> Result<(), String> {
    let _lock = DeviceLock::acquire(state_file, crate::lock::WAIT)?;
    settle(state_file)?;
    prepare(state_file, current, new)?;
    settle(state_file)?;
    // A write that a crash cut short long ago may have left a copy.
    for path in strays(state_file) {
        std::fs::remove_file(&path)
            .map_err(|error| format!("cannot remove {}: {error}", path.display()))?;
    }
    Ok(())
}

/// Write the next version of every file, and then the marker.
fn prepare(state_file: &Path, current: &Protection, new: &Protection) -> Result<(), String> {
    for (path, name) in files(state_file) {
        let bytes = match read_file(&path, name, current.as_deref()) {
            Ok(bytes) => zeroize::Zeroizing::new(bytes),
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(cannot("read", &path, error)),
        };
        let next = next(&path);
        write_file(&next, name, &bytes, new.as_deref())
            .map_err(|error| cannot("write", &next, VaultError::Io(error)))?;
    }
    let marker = marker(state_file);
    thrum_core::mls::write_private_file(&marker, b"")
        .map_err(|error| cannot("write", &marker, VaultError::Io(error)))
}

/// Finish a change of passphrase whose next versions are all there, or drop
/// those of one that did not get so far. Whoever calls this holds the
/// device's lock.
pub(crate) fn settle(state_file: &Path) -> Result<(), String> {
    let marker = marker(state_file);
    let complete = marker.exists();
    for (path, _) in files(state_file) {
        let next = next(&path);
        let result = if complete {
            std::fs::rename(&next, &path)
        } else {
            std::fs::remove_file(&next)
        };
        match result {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(cannot("replace", &path, VaultError::Io(error)));
            }
            _ => {}
        }
    }
    if complete {
        // The names have to be on disk before the marker goes.
        for (path, _) in files(state_file) {
            if let Some(dir) = path.parent() {
                thrum_core::mls::sync_dir(dir);
            }
        }
        std::fs::remove_file(&marker)
            .map_err(|error| cannot("remove", &marker, VaultError::Io(error)))?;
    }
    Ok(())
}

/// Everything beside the files that a crash can have left: next versions, the
/// marker, and writes that were cut short.
pub(crate) fn leftovers(state_file: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = files(state_file)
        .iter()
        .map(|(path, _)| next(path))
        .chain([marker(state_file)])
        .filter(|path| path.exists())
        .collect();
    found.extend(strays(state_file));
    found
}

/// The temporary files of writes that were cut short.
fn strays(state_file: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for (path, _) in files(state_file) {
        for path in [next(&path), path] {
            let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            let start = format!("{}.tmp-", name.to_string_lossy());
            let dir = if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            };
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let name = entry.file_name();
                let rest = name.to_string_lossy();
                let Some(pid) = rest.strip_prefix(&start) else {
                    continue;
                };
                if !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()) {
                    found.push(entry.path());
                }
            }
        }
    }
    found
}

pub(crate) fn cannot(what: &str, path: &Path, error: VaultError) -> String {
    format!("cannot {what} {}: {error}", path.display())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTENT: [&[u8]; 3] = [b"the token", b"the history", b"the keys"];

    fn vault(passphrase: &str) -> Protection {
        Some(Arc::new(Vault::create(passphrase).unwrap()))
    }

    fn device(dir: &Path) -> PathBuf {
        let state_file = dir.join("alice.json");
        std::fs::create_dir(crate::chat::state_file_mls_dir(&state_file)).unwrap();
        for ((path, name), content) in files(&state_file).iter().zip(CONTENT) {
            write_file(path, name, content, None).unwrap();
        }
        state_file
    }

    fn readable(state_file: &Path, protection: &Protection) -> bool {
        let read: Vec<bool> = files(state_file)
            .iter()
            .zip(CONTENT)
            .map(|((path, name), content)| {
                read_file(path, name, protection.as_deref()).is_ok_and(|bytes| bytes == content)
            })
            .collect();
        assert!(
            read.iter().all(|one| *one == read[0]),
            "all or none: {read:?}"
        );
        read[0]
    }

    fn in_the_clear(dir: &Path) -> bool {
        let mut found = false;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found |= in_the_clear(&path);
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            for content in CONTENT {
                found |= bytes.windows(content.len()).any(|window| window == content);
            }
        }
        found
    }

    #[test]
    fn a_passphrase_is_set_changed_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = device(dir.path());
        // What writes left that a crash cut short, and somebody else's file.
        let stray = dir.path().join("alice.json.messages.json.tmp-123");
        let other = dir.path().join("alice.json.tmp-notes");
        std::fs::write(&stray, CONTENT[1]).unwrap();
        std::fs::write(&other, "not ours").unwrap();

        let asked = || panic!("there is no passphrase yet");
        assert!(unlock(&state_file, asked).unwrap().is_none());
        let first = vault("the first passphrase");
        change(&state_file, &None, &first).unwrap();
        assert!(!in_the_clear(dir.path()));
        assert!(!stray.exists() && other.exists());
        assert!(is_locked(&state_file).unwrap());
        let wrong = unlock(&state_file, || Ok("the wrong passphrase".into()));
        assert_eq!(wrong.unwrap_err(), "wrong passphrase");
        let current = unlock(&state_file, || Ok("the first passphrase".into())).unwrap();
        assert!(readable(&state_file, &current));

        // The wrong vault changes nothing.
        let second = vault("the second passphrase");
        for wrong in [&None, &second] {
            change(&state_file, wrong, &None).unwrap_err();
            assert!(readable(&state_file, &current));
        }
        change(&state_file, &current, &second).unwrap();
        assert!(!readable(&state_file, &current));
        assert!(readable(&state_file, &second));
        change(&state_file, &second, &None).unwrap();
        assert!(readable(&state_file, &None));
        assert!(leftovers(&state_file).is_empty());
    }

    /// A crash before the marker changes nothing, and one after it is
    /// finished by whoever comes next, wherever it stopped.
    #[test]
    fn a_crash_leaves_every_file_old_or_every_file_new() {
        for renamed in 0..=4 {
            let dir = tempfile::tempdir().unwrap();
            let state_file = device(dir.path());
            let new = vault("a passphrase");
            prepare(&state_file, &None, &new).unwrap();
            let complete = renamed > 0;
            if !complete {
                std::fs::remove_file(marker(&state_file)).unwrap();
            }
            for (path, _) in files(&state_file).iter().take(renamed.max(1) - 1) {
                std::fs::rename(next(path), path).unwrap();
            }

            // Looking at the session, which takes no lock, is enough.
            assert_eq!(is_locked(&state_file).unwrap(), complete, "{renamed}");
            settle(&state_file).unwrap();
            assert!(leftovers(&state_file).is_empty());
            assert_eq!(readable(&state_file, &new), complete);
            assert_eq!(readable(&state_file, &None), !complete);
            assert_eq!(in_the_clear(dir.path()), !complete);
        }
    }

    #[test]
    fn a_device_without_messages_can_have_a_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = device(dir.path());
        std::fs::remove_file(crate::store::store_path(&state_file)).unwrap();
        change(&state_file, &None, &vault("a passphrase")).unwrap();
        assert!(!crate::store::store_path(&state_file).exists());
        assert!(!in_the_clear(dir.path()));
    }
}
