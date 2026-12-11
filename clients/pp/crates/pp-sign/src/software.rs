// SPDX-License-Identifier: BUSL-1.1
//! The software device key (plan Q18, §13.2): a P-256 key stored as base64 PKCS#8 DER in
//! `<config dir>/device-key.p256`, created with `O_EXCL` and mode 0600.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{Assurance, DeviceKey, KeyError, Rng, device_id};

/// The largest key file read. A P-256 PKCS#8 document is 138 bytes, 184 in base64.
const MAX_KEY_FILE: u64 = 1024;
/// 1024 base64 characters decode to at most 768 bytes.
const MAX_DER: usize = 768;
/// How many 32-byte draws to try before giving up on a scalar in `1..n` (each fails with probability ~2^-32).
const SCALAR_DRAWS: usize = 4;

/// A P-256 device key held in this process. The private scalar lives only in p256's `SigningKey`, which
/// zeroizes it on drop; every intermediate buffer (random bytes, PKCS#8 DER, base64 text) is `Zeroizing`.
/// `Debug` prints the device id and `<redacted>`.
pub struct SoftwareKey {
    signing: SigningKey,
    public: [u8; 65],
    device_id: String,
}

// SigningKey zeroizes its scalar on drop; the other fields are public.
impl ZeroizeOnDrop for SoftwareKey {}

impl fmt::Debug for SoftwareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKey")
            .field("device_id", &self.device_id)
            .field("key", &format_args!("<redacted>"))
            .finish()
    }
}

impl SoftwareKey {
    /// A new key from `rng`, in memory only.
    pub fn generate(rng: &dyn Rng) -> Result<Self, KeyError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..SCALAR_DRAWS {
            rng.fill(&mut bytes[..])?;
            if let Ok(signing) = SigningKey::from_slice(&bytes[..]) {
                return Self::from_signing_key(signing);
            }
        }
        Err(KeyError::Rng)
    }

    /// A key from PKCS#8 DER (used by `load`, and by tests and fakes with the vector keys).
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, KeyError> {
        let signing = SigningKey::from_pkcs8_der(der).map_err(|_| KeyError::MalformedKeyFile)?;
        Self::from_signing_key(signing)
    }

    fn from_signing_key(signing: SigningKey) -> Result<Self, KeyError> {
        let point = signing.verifying_key().to_sec1_point(false);
        let public: [u8; 65] = point
            .as_bytes()
            .try_into()
            .map_err(|_| KeyError::InvalidPublicKey)?;
        let device_id = device_id(&public)?;
        Ok(SoftwareKey {
            signing,
            public,
            device_id,
        })
    }

    /// Generates a key with `rng` and writes it to `path`, created with `O_CREAT | O_EXCL` and mode 0600.
    /// Anything already at `path` (a file, a directory, a symlink, even a dangling one) is
    /// [`KeyError::KeyFileExists`] and is left untouched. The key is generated before the file is created,
    /// so an RNG failure leaves no file.
    pub fn create(path: &Path, rng: &dyn Rng) -> Result<Self, KeyError> {
        let key = Self::generate(rng)?;
        let text = key.pkcs8_base64_line()?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => KeyError::KeyFileExists,
                kind => KeyError::Io(kind),
            })?;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        if let Err(e) = written {
            drop(file);
            // We created this file (O_EXCL) and it holds at most a partial key: remove it.
            let _ = fs::remove_file(path);
            return Err(KeyError::Io(e.kind()));
        }
        Ok(key)
    }

    /// Loads the key at `path`. Refuses a symlink or non-regular file, a file not owned by `expected_uid`
    /// (pp-cli passes `geteuid()`), a mode with any group or other bit, a file over 1 KiB, and anything but
    /// one canonical base64 PKCS#8 P-256 key optionally followed by one `\n`. Ownership and mode are read
    /// from the opened file (`fstat`), which must be the same inode the path named (`lstat`).
    pub fn load(path: &Path, expected_uid: u32) -> Result<Self, KeyError> {
        let io = |e: std::io::Error| KeyError::Io(e.kind());
        let link_meta = fs::symlink_metadata(path).map_err(io)?;
        if !link_meta.file_type().is_file() {
            return Err(KeyError::NotARegularFile);
        }
        // A FIFO or device never reaches open(), so open cannot block on one placed at the path. A swap
        // between lstat and open is caught by the dev/inode comparison on the opened file.
        let mut file = File::open(path).map_err(io)?;
        let meta = file.metadata().map_err(io)?;
        check_opened(&link_meta, &meta, expected_uid)?;
        // Capacity above the read cap, so the buffer never reallocates (and never leaves a copy behind).
        let mut buf = Zeroizing::new(Vec::with_capacity(2 * MAX_KEY_FILE as usize));
        (&mut file)
            .take(MAX_KEY_FILE + 1)
            .read_to_end(&mut buf)
            .map_err(io)?;
        if buf.len() as u64 > MAX_KEY_FILE {
            return Err(KeyError::MalformedKeyFile);
        }
        let text: &[u8] = buf.strip_suffix(b"\n").unwrap_or(&buf);
        if text.is_empty() {
            return Err(KeyError::MalformedKeyFile);
        }
        // Decode into our own zeroizing buffer: no library-owned Vec ever holds key bytes, not even on a
        // decode error.
        let mut der = Zeroizing::new([0u8; MAX_DER]);
        let n = STANDARD
            .decode_slice(text, &mut der[..])
            .map_err(|_| KeyError::MalformedKeyFile)?;
        Self::from_pkcs8_der(der.get(..n).ok_or(KeyError::MalformedKeyFile)?)
    }

    /// The file content: base64 (RFC 4648 §4, padded) of the PKCS#8 DER, then `\n`.
    fn pkcs8_base64_line(&self) -> Result<Zeroizing<String>, KeyError> {
        let doc = self
            .signing
            .to_pkcs8_der()
            .map_err(|_| KeyError::MalformedKeyFile)?;
        let der = doc.as_bytes();
        // Sized up front so that neither the encoding nor the newline reallocates.
        let mut text = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4 + 1));
        STANDARD.encode_string(der, &mut text);
        text.push('\n');
        Ok(text)
    }
}

/// The checks on the opened key file (`fstat`), against what `lstat` saw at the path: same dev and inode,
/// a regular file, owned by `expected_uid`, no group or other bit, at most [`MAX_KEY_FILE`] bytes.
fn check_opened(
    link_meta: &fs::Metadata,
    meta: &fs::Metadata,
    expected_uid: u32,
) -> Result<(), KeyError> {
    if !link_meta.file_type().is_file()
        || !meta.file_type().is_file()
        || meta.dev() != link_meta.dev()
        || meta.ino() != link_meta.ino()
    {
        return Err(KeyError::NotARegularFile);
    }
    if meta.uid() != expected_uid {
        return Err(KeyError::WrongOwner);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(KeyError::InsecurePermissions);
    }
    if meta.len() > MAX_KEY_FILE {
        return Err(KeyError::MalformedKeyFile);
    }
    Ok(())
}

impl DeviceKey for SoftwareKey {
    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn device_id(&self) -> String {
        self.device_id.clone()
    }

    fn assurance(&self) -> Assurance {
        Assurance::Software
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError> {
        // RFC 6979 deterministic nonce, SHA-256 of `message`, then low-S (PROTOCOL.md §9.1).
        let sig: Signature = self.signing.try_sign(message).map_err(|_| KeyError::Sign)?;
        let bytes = sig.normalize_s().to_bytes();
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn file(dir: &Path, name: &str) -> fs::Metadata {
        let p = dir.join(name);
        fs::write(&p, b"x").expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::symlink_metadata(&p).expect("lstat")
    }

    #[test]
    fn a_file_swapped_between_lstat_and_open_is_refused() {
        let dir = std::env::temp_dir().join(format!("pp-sign-swap-{}", std::process::id()));
        let _ = fs::create_dir(&dir);
        let a = file(&dir, "a");
        let b = file(&dir, "b");
        let uid = a.uid();
        assert_eq!(check_opened(&a, &a, uid), Ok(()));
        assert_eq!(check_opened(&a, &b, uid), Err(KeyError::NotARegularFile));
        let d = fs::symlink_metadata(&dir).expect("dir");
        assert_eq!(check_opened(&d, &d, uid), Err(KeyError::NotARegularFile));
        let _ = fs::remove_dir_all(&dir);
    }
}
