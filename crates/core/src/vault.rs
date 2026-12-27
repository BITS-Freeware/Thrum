//! Encryption of what a client saves, under a passphrase (decision 0031).
//!
//! A [`Vault`] holds the keys derived from the passphrase. Everything it
//! seals is bound to a name, so that one sealed record cannot stand in for
//! another. Its header is not secret: a client saves it, and needs it
//! together with the passphrase to derive the same keys again.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::attachment::{NONCE_LEN, TAG_LEN};

/// The shortest passphrase a client takes, in characters.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// Argon2id with the memory and passes that RFC 9106 recommends where memory
/// is limited. One lane: a browser has one thread to give.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

/// The most a saved header may ask for, so that a damaged one cannot take
/// all the memory there is.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_PASSES: u32 = 64;

/// The first key of a header, with which every sealed file starts.
const MARK: &str = "{\"thrum_sealed\":";
const FORMAT: u32 = 1;

/// Associated data of everything sealed: this, and then the name.
const CONTEXT: &str = "thrum vault 1/";
/// The name of the empty record that tells a wrong passphrase from a damaged
/// record.
const CHECK: &str = "check";

/// Why something saved could not be read or written.
#[derive(Debug)]
pub enum VaultError {
    /// The passphrase is shorter than [`MIN_PASSPHRASE_CHARS`].
    TooShort,
    /// The passphrase is not the one the header was made with.
    WrongPassphrase,
    /// It is sealed, and no passphrase was given.
    Locked,
    /// It is not sealed, and should be.
    NotSealed,
    /// It is sealed under another passphrase, or an earlier one.
    OtherPassphrase,
    /// The header or the record is damaged, or belongs under another name.
    Damaged,
    /// The file could not be read or written.
    Io(std::io::Error),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::TooShort => write!(
                f,
                "a passphrase needs at least {MIN_PASSPHRASE_CHARS} characters"
            ),
            VaultError::WrongPassphrase => f.write_str("wrong passphrase"),
            VaultError::Locked => f.write_str("it is locked with a passphrase"),
            VaultError::NotSealed => {
                f.write_str("it is not encrypted, although this device has a passphrase")
            }
            VaultError::OtherPassphrase => f.write_str("it is locked with another passphrase"),
            VaultError::Damaged => f.write_str("it is damaged"),
            VaultError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for VaultError {}

#[derive(Serialize, Deserialize)]
struct Header {
    // First, so that it makes [`MARK`].
    thrum_sealed: u32,
    memory_kib: u32,
    passes: u32,
    salt: String,
    check: String,
}

/// The keys derived from a passphrase, wiped from memory when dropped.
pub struct Vault {
    seal_key: Zeroizing<[u8; 32]>,
    tag_key: Zeroizing<[u8; 32]>,
    header: String,
}

/// Prints no key material, so a key cannot end up in a log.
impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").finish_non_exhaustive()
    }
}

impl Vault {
    /// A vault with fresh keys for a new passphrase. The salt is random, so
    /// the same passphrase gives other keys the next time.
    pub fn create(passphrase: &str) -> Result<Self, VaultError> {
        Self::create_with(passphrase, MEMORY_KIB, PASSES)
    }

    fn create_with(passphrase: &str, memory_kib: u32, passes: u32) -> Result<Self, VaultError> {
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(VaultError::TooShort);
        }
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let mut vault = Self::derive(passphrase, &salt, memory_kib, passes)?;
        vault.header = serde_json::to_string(&Header {
            thrum_sealed: FORMAT,
            memory_kib,
            passes,
            salt: hex(&salt),
            check: hex(&vault.seal(CHECK, &[])),
        })
        .expect("a header serializes");
        Ok(vault)
    }

    /// The vault that `header` was saved for, from its passphrase.
    pub fn unlock(header: &str, passphrase: &str) -> Result<Self, VaultError> {
        let fields: Header = serde_json::from_str(header).map_err(|_| VaultError::Damaged)?;
        let salt = unhex(&fields.salt).ok_or(VaultError::Damaged)?;
        let check = unhex(&fields.check).ok_or(VaultError::Damaged)?;
        if fields.thrum_sealed != FORMAT
            || fields.memory_kib > MAX_MEMORY_KIB
            || fields.passes > MAX_PASSES
        {
            return Err(VaultError::Damaged);
        }
        let mut vault = Self::derive(passphrase, &salt, fields.memory_kib, fields.passes)?;
        vault
            .open(CHECK, &check)
            .map_err(|_| VaultError::WrongPassphrase)?;
        vault.header = header.to_string();
        Ok(vault)
    }

    fn derive(
        passphrase: &str,
        salt: &[u8],
        memory_kib: u32,
        passes: u32,
    ) -> Result<Self, VaultError> {
        let params =
            Params::new(memory_kib, passes, 1, Some(64)).map_err(|_| VaultError::Damaged)?;
        let mut keys = Zeroizing::new([0u8; 64]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, keys.as_mut())
            .map_err(|_| VaultError::Damaged)?;
        let mut vault = Self {
            seal_key: Zeroizing::new([0; 32]),
            tag_key: Zeroizing::new([0; 32]),
            header: String::new(),
        };
        vault.seal_key.copy_from_slice(&keys[..32]);
        vault.tag_key.copy_from_slice(&keys[32..]);
        Ok(vault)
    }

    /// What to save, in the clear, to unlock this vault again.
    pub fn header(&self) -> &str {
        &self.header
    }

    /// Encrypt `bytes` as the record `name`: a random nonce, and then the
    /// ciphertext with its tag.
    pub fn seal(&self, name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let sealed = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: bytes,
                    aad: format!("{CONTEXT}{name}").as_bytes(),
                },
            )
            .expect("AES-GCM encryption cannot fail with valid key and nonce");
        [&nonce[..], &sealed].concat()
    }

    /// Decrypt what [`Vault::seal`] made for the record `name`.
    pub fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, VaultError> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(VaultError::Damaged);
        }
        let (nonce, sealed) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at its length");
        self.cipher()
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: format!("{CONTEXT}{name}").as_bytes(),
                },
            )
            .map_err(|_| VaultError::Damaged)
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(&Key::<Aes256Gcm>::from(*self.seal_key))
    }

    /// A stand-in for `name` that says nothing about it, always the same for
    /// this vault, to find a record by.
    pub fn tag(&self, name: &str) -> String {
        let mut mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&*self.tag_key)
            .expect("any key length works");
        mac.update(name.as_bytes());
        hex(&mac.finalize().into_bytes())
    }

    /// Encrypt a whole file as `name`: the header, a line end, and the
    /// sealed bytes.
    pub fn seal_file(&self, name: &str, bytes: &[u8]) -> Vec<u8> {
        [self.header.as_bytes(), b"\n", &self.seal(name, bytes)].concat()
    }

    /// Decrypt what [`Vault::seal_file`] made for `name`.
    pub fn open_file(&self, name: &str, file: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (header, sealed) = split_file(file)?.ok_or(VaultError::NotSealed)?;
        if header != self.header {
            return Err(VaultError::OtherPassphrase);
        }
        self.open(name, sealed)
    }
}

/// The header of a sealed file, to unlock its vault with; `None` for a file
/// that is not sealed.
pub fn file_header(file: &[u8]) -> Result<Option<&str>, VaultError> {
    Ok(split_file(file)?.map(|(header, _)| header))
}

fn split_file(file: &[u8]) -> Result<Option<(&str, &[u8])>, VaultError> {
    if !file.starts_with(MARK.as_bytes()) {
        return Ok(None);
    }
    let end = file
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(VaultError::Damaged)?;
    let header = std::str::from_utf8(&file[..end]).map_err(|_| VaultError::Damaged)?;
    Ok(Some((header, &file[end + 1..])))
}

/// Read a saved file: decrypted with the vault if there is one, and refused
/// if it is sealed and there is none. A file that is not sealed is refused
/// when there is a vault, so nobody can put one in place of a sealed one.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_file(
    path: &std::path::Path,
    name: &str,
    vault: Option<&Vault>,
) -> Result<Vec<u8>, VaultError> {
    let file = std::fs::read(path).map_err(VaultError::Io)?;
    match vault {
        Some(vault) => vault.open_file(name, &file),
        None if file_header(&file)?.is_some() => Err(VaultError::Locked),
        None => Ok(file),
    }
}

/// Write a file for [`read_file`] the way [`crate::mls::write_private_file`]
/// does, encrypted if there is a vault.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_file(
    path: &std::path::Path,
    name: &str,
    bytes: &[u8],
    vault: Option<&Vault>,
) -> std::io::Result<()> {
    match vault {
        Some(vault) => crate::mls::write_private_file(path, &vault.seal_file(name, bytes)),
        None => crate::mls::write_private_file(path, bytes),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "correct horse battery";

    /// Cheap to derive, for the tests that make many.
    fn quick(passphrase: &str) -> Vault {
        Vault::create_with(passphrase, 64, 1).unwrap()
    }

    #[test]
    fn only_the_passphrase_unlocks_what_was_sealed() {
        let vault = Vault::create(PASSPHRASE).unwrap();
        let sealed = vault.seal("messages", b"hello");
        assert!(!sealed.windows(5).any(|window| window == b"hello"));
        let again = Vault::unlock(vault.header(), PASSPHRASE).unwrap();
        assert_eq!(again.open("messages", &sealed).unwrap(), b"hello");
        assert_eq!(again.header(), vault.header());
        assert_eq!(again.tag("alice"), vault.tag("alice"));
        for wrong in ["", "correct horse", "Correct horse battery"] {
            assert!(matches!(
                Vault::unlock(vault.header(), wrong),
                Err(VaultError::WrongPassphrase)
            ));
        }
        assert!(vault.header().contains("\"memory_kib\":65536"));
    }

    #[test]
    fn a_passphrase_has_a_least_length_in_characters() {
        assert!(matches!(quick_error("seven77"), VaultError::TooShort));
        assert!(matches!(quick_error("ünïcödé"), VaultError::TooShort));
        quick("ünïcödé!");
    }

    fn quick_error(passphrase: &str) -> VaultError {
        Vault::create_with(passphrase, 64, 1).unwrap_err()
    }

    #[test]
    fn a_record_is_bound_to_its_name_and_its_bytes() {
        let vault = quick(PASSPHRASE);
        let sealed = vault.seal("session", b"token");
        assert_ne!(sealed, vault.seal("session", b"token"), "a fresh nonce");
        assert!(vault.open("messages", &sealed).is_err());
        for at in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[at] ^= 1;
            assert!(vault.open("session", &damaged).is_err(), "byte {at}");
            assert!(vault.open("session", &sealed[..at]).is_err(), "cut at {at}");
        }
    }

    #[test]
    fn two_vaults_share_nothing_even_with_one_passphrase() {
        let (one, other) = (quick(PASSPHRASE), quick(PASSPHRASE));
        assert_ne!(one.header(), other.header());
        assert_ne!(one.tag("alice"), other.tag("alice"));
        assert_ne!(one.tag("alice"), one.tag("bob"));
        let sealed = one.seal("session", b"token");
        assert!(other.open("session", &sealed).is_err());
        assert!(matches!(
            other.open_file("session", &one.seal_file("session", b"token")),
            Err(VaultError::OtherPassphrase)
        ));
    }

    #[test]
    fn a_sealed_file_brings_its_header() {
        let vault = quick(PASSPHRASE);
        for content in [&b""[..], b"{}", b"two\nlines\n"] {
            let file = vault.seal_file("messages", content);
            let header = file_header(&file).unwrap().expect("sealed");
            let again = Vault::unlock(header, PASSPHRASE).unwrap();
            assert_eq!(again.open_file("messages", &file).unwrap(), content);
            assert!(again.open_file("session", &file).is_err());
        }
        for plain in [&b""[..], b"{}", b"{\"server\":\"x\"}"] {
            assert_eq!(file_header(plain).unwrap(), None);
            assert!(matches!(
                vault.open_file("messages", plain),
                Err(VaultError::NotSealed)
            ));
        }
    }

    #[test]
    fn a_damaged_header_is_refused_without_much_work() {
        let header = quick(PASSPHRASE).header().to_string();
        let huge = header.replace("\"memory_kib\":64", "\"memory_kib\":4294967295");
        let long = header.replace("\"passes\":1", "\"passes\":4294967295");
        let none = header.replace("\"memory_kib\":64", "\"memory_kib\":0");
        let later = header.replace("\"thrum_sealed\":1", "\"thrum_sealed\":2");
        for bad in [&huge, &long, &none, &later, "", "{}", &header[..40]] {
            assert_ne!(bad, header);
            assert!(
                matches!(Vault::unlock(bad, PASSPHRASE), Err(VaultError::Damaged)),
                "{bad}"
            );
        }
        // A cut file without its line end.
        assert!(file_header(header.as_bytes()).is_err());
    }

    #[test]
    fn files_are_read_the_way_they_were_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let vault = quick(PASSPHRASE);
        write_file(&path, "session", b"token", None).unwrap();
        assert_eq!(read_file(&path, "session", None).unwrap(), b"token");
        assert!(matches!(
            read_file(&path, "session", Some(&vault)),
            Err(VaultError::NotSealed)
        ));
        write_file(&path, "session", b"token", Some(&vault)).unwrap();
        assert_eq!(read_file(&path, "session", Some(&vault)).unwrap(), b"token");
        assert!(matches!(
            read_file(&path, "session", None),
            Err(VaultError::Locked)
        ));
    }
}
