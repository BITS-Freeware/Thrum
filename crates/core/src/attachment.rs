//! Client-side encryption of attachment files.
//!
//! Every file is encrypted with a fresh AES-256-GCM key before it is
//! uploaded; the key and nonce travel to the recipients inside the encrypted
//! MLS message, never through the server. The blob id is bound as
//! associated data so ciphertext cannot be re-registered under another id.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use rand::RngCore;
use sha2::Digest as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of a per-file key: 32 bytes (AES-256).
pub const KEY_LEN: usize = 32;
/// Length of a per-file nonce: 12 bytes (GCM standard).
pub const NONCE_LEN: usize = 12;

/// Length of the GCM tag at the end of a ciphertext.
pub const TAG_LEN: usize = 16;

/// A per-file key and nonce, wiped from memory when dropped. The copies a
/// client saves with the message it belongs to are not covered.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FileKey {
    pub key: [u8; KEY_LEN],
    pub nonce: [u8; NONCE_LEN],
}

/// Prints no key material, so a key cannot end up in a log.
impl std::fmt::Debug for FileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKey").finish_non_exhaustive()
    }
}

/// Why a fetched attachment was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// The blob is not as long as the size the sender declared.
    Size,
    /// The key, nonce, blob id or bytes do not match.
    Decrypt,
    /// The file is not the one the sender declared the SHA-256 of.
    Checksum,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            OpenError::Size => "the attachment is not the size its sender declared; not saving",
            OpenError::Decrypt => "the attachment did not decrypt; key and blob do not match",
            OpenError::Checksum => "the attachment failed its checksum; not saving",
        })
    }
}

impl std::error::Error for OpenError {}

impl FileKey {
    /// Generate a new random key and nonce.
    pub fn generate() -> Self {
        let mut key = [0u8; KEY_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut key);
        rand::rng().fill_bytes(&mut nonce);
        Self { key, nonce }
    }
}

/// Whether `id` is a well-formed blob id: 32 hex characters. A received
/// attachment with any other id is not one a server could have issued, and
/// clients must not put it into a request.
pub fn is_blob_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Encrypt `plaintext` for the blob with id `blob_id`.
///
/// Returns the ciphertext with the 16-byte GCM tag appended.
pub fn encrypt_file(key: &FileKey, blob_id: &str, plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key.key));
    let nonce = Nonce::from_slice(&key.nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: blob_id.as_bytes(),
            },
        )
        .expect("AES-GCM encryption cannot fail with valid key and nonce")
}

/// Decrypt a blob; `None` when the key, nonce, blob id or bytes do not
/// match (wrong key, tampering, or ciphertext from another blob).
pub fn decrypt_file(key: &FileKey, blob_id: &str, ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.len() < TAG_LEN {
        return None;
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key.key));
    let nonce = Nonce::from_slice(&key.nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: blob_id.as_bytes(),
            },
        )
        .ok()
}

/// Decrypt a fetched blob and check it against what the message that
/// carried its key says about the file: `size` bytes with the lowercase hex
/// digest `sha256`. Both clients open every attachment through here.
pub fn open_file(
    key: &FileKey,
    blob_id: &str,
    ciphertext: &[u8],
    size: u64,
    sha256: &str,
) -> Result<Vec<u8>, OpenError> {
    if (ciphertext.len() as u64).checked_sub(TAG_LEN as u64) != Some(size) {
        return Err(OpenError::Size);
    }
    let plaintext = decrypt_file(key, blob_id, ciphertext).ok_or(OpenError::Decrypt)?;
    if sha256_hex(&plaintext) != sha256 {
        return Err(OpenError::Checksum);
    }
    Ok(plaintext)
}

/// SHA-256 of `bytes` as lowercase hex, as a message declares it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = FileKey::generate();
        let plaintext = b"file contents \xf0\x9f\x91\xbb with bytes";
        let ciphertext = encrypt_file(&key, "blob-1", plaintext);
        assert_ne!(ciphertext, plaintext);
        assert_eq!(ciphertext.len(), plaintext.len() + 16);
        assert_eq!(
            decrypt_file(&key, "blob-1", &ciphertext).as_deref(),
            Some(&plaintext[..])
        );
    }

    #[test]
    fn wrong_key_fails() {
        let key = FileKey::generate();
        let other = FileKey::generate();
        let ciphertext = encrypt_file(&key, "blob-1", b"secret");
        assert!(decrypt_file(&other, "blob-1", &ciphertext).is_none());
    }

    #[test]
    fn wrong_blob_id_fails() {
        let key = FileKey::generate();
        let ciphertext = encrypt_file(&key, "blob-1", b"secret");
        assert!(decrypt_file(&key, "blob-2", &ciphertext).is_none());
    }

    #[test]
    fn tampered_bytes_fail() {
        let key = FileKey::generate();
        let mut ciphertext = encrypt_file(&key, "blob-1", b"secret");
        ciphertext[0] ^= 1;
        assert!(decrypt_file(&key, "blob-1", &ciphertext).is_none());
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let key = FileKey::generate();
        let ciphertext = encrypt_file(&key, "blob-1", b"secret");
        for len in 0..ciphertext.len() {
            assert!(decrypt_file(&key, "blob-1", &ciphertext[..len]).is_none());
        }
    }

    #[test]
    fn an_empty_file_is_a_tag_alone() {
        let key = FileKey::generate();
        let ciphertext = encrypt_file(&key, "blob-1", b"");
        assert_eq!(ciphertext.len(), TAG_LEN);
        assert_eq!(decrypt_file(&key, "blob-1", &ciphertext), Some(Vec::new()));
        let digest = sha256_hex(b"");
        assert_eq!(
            open_file(&key, "blob-1", &ciphertext, 0, &digest),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_file_opens_only_as_its_sender_declared_it() {
        let key = FileKey::generate();
        let ciphertext = encrypt_file(&key, "blob-1", b"secret");
        let digest = sha256_hex(b"secret");
        let open = |ciphertext: &[u8], size, digest: &str| {
            open_file(&key, "blob-1", ciphertext, size, digest)
        };
        assert_eq!(open(&ciphertext, 6, &digest), Ok(b"secret".to_vec()));
        for size in [0, 5, 7, 22, u64::MAX] {
            assert_eq!(open(&ciphertext, size, &digest), Err(OpenError::Size));
        }
        assert_eq!(
            open(&ciphertext, 6, &sha256_hex(b"other!")),
            Err(OpenError::Checksum)
        );
        assert_eq!(open(&ciphertext, 6, ""), Err(OpenError::Checksum));
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        assert_eq!(open(&tampered, 6, &digest), Err(OpenError::Decrypt));
        assert_eq!(open(&ciphertext[..15], 6, &digest), Err(OpenError::Size));
    }

    #[test]
    fn a_key_is_not_printed_and_is_wiped() {
        let mut key = FileKey {
            key: [0xAB; KEY_LEN],
            nonce: [0xCD; NONCE_LEN],
        };
        assert_eq!(format!("{key:?}"), "FileKey { .. }");
        fn wiped_when_dropped<T: ZeroizeOnDrop>(_: &T) {}
        wiped_when_dropped(&key);
        key.zeroize();
        assert_eq!((key.key, key.nonce), ([0; KEY_LEN], [0; NONCE_LEN]));
    }

    #[test]
    fn keys_are_fresh() {
        let a = FileKey::generate();
        let b = FileKey::generate();
        assert_ne!(a.key, b.key);
        assert_ne!(a.nonce, b.nonce);
    }
}
