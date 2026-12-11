// SPDX-License-Identifier: BUSL-1.1
//! [`RecipientKey`]: the per-run HPKE key pair and the single-shot open (PROTOCOL.md §11).

use std::fmt;

use hpke::aead::{AeadTag, AesGcm128};
use hpke::inout::InOutBuf;
use hpke::kdf::HkdfSha256;
use hpke::kem::DhP256HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use zeroize::Zeroizing;

use crate::release::{ReleaseError, check_plaintext};
use crate::secret::SecretValue;

pub(crate) type Kem = DhP256HkdfSha256;
pub(crate) type Kdf = HkdfSha256;
pub(crate) type Aead = AesGcm128;

/// `enc` is exactly this many bytes: an uncompressed P-256 point (PROTOCOL.md §3).
pub const ENC_LEN: usize = 65;
/// The smallest accepted `ct`: an 8-byte value plus the 16-byte tag.
pub const CT_MIN: usize = 24;
/// The largest accepted `ct`: a 32 768-byte value plus the 16-byte tag.
pub const CT_MAX: usize = 32_784;

const TAG_LEN: usize = 16;
/// `Nsk` of P-256: the IKM is as long as a private key (RFC 9180 §7.1.3).
const IKM_LEN: usize = 32;

/// The OS random number generator failed; no key was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyGenError;

impl fmt::Display for KeyGenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system random number generator failed")
    }
}

impl std::error::Error for KeyGenError {}

/// A value did not open: wrong size, invalid `enc`, or the AEAD refused it. Deliberately
/// opaque, so it is not an oracle and never carries any input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenError;

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a released value did not open")
    }
}

impl std::error::Error for OpenError {}

/// This run's HPKE recipient key pair. In memory only; the private key is zeroized on drop
/// (the `p256` secret key inside wipes itself). No `Clone`; `Debug` is redacted.
pub struct RecipientKey {
    sk: <Kem as hpke::Kem>::PrivateKey,
    pk: [u8; ENC_LEN],
}

impl RecipientKey {
    /// A fresh key pair: 32 bytes from the OS RNG (`getrandom::fill`) run through
    /// `DeriveKeyPair` (RFC 9180 §7.1.3). An RNG failure is an error, never a panic (plan §13.2).
    pub fn generate() -> Result<Self, KeyGenError> {
        Self::generate_with(getrandom::fill)
    }

    /// [`RecipientKey::generate`] with the RNG injected, so the error arm is testable.
    pub(crate) fn generate_with<E>(
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, KeyGenError> {
        let mut ikm = Zeroizing::new([0u8; IKM_LEN]);
        fill(ikm.as_mut_slice()).map_err(|_| KeyGenError)?;
        Ok(Self::from_ikm(ikm.as_slice()))
    }

    fn from_ikm(ikm: &[u8]) -> Self {
        let (sk, pk) = Kem::derive_keypair(ikm);
        let mut point = [0u8; ENC_LEN];
        point.copy_from_slice(&pk.to_bytes());
        Self { sk, pk: point }
    }

    /// The vectors' `DeriveKeyPair(ikmR)`. Test builds only.
    #[cfg(test)]
    pub(crate) fn from_ikm_for_tests(ikm: &[u8]) -> Self {
        Self::from_ikm(ikm)
    }

    /// Imports a vector's `skR`. Test builds only.
    #[cfg(test)]
    pub(crate) fn from_secret_for_tests(sk: &[u8; 32]) -> Self {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(sk).expect("a valid test key");
        let mut point = [0u8; ENC_LEN];
        point.copy_from_slice(&Kem::sk_to_pk(&sk).to_bytes());
        Self { sk, pk: point }
    }

    /// The public key, a 65-byte uncompressed SEC1 point.
    pub fn public_key(&self) -> [u8; ENC_LEN] {
        self.pk
    }

    /// The public key as `recipientKey` carries it: base64url without padding.
    pub fn public_key_base64url(&self) -> String {
        pp_core::wire::encode_b64url(&self.pk)
    }

    /// Single-shot base-mode open of one value (sequence 0 of its own context).
    ///
    /// `enc` must be exactly [`ENC_LEN`] bytes and `ct` [`CT_MIN`]..=[`CT_MAX`] bytes; both are
    /// checked before any cryptographic work. The plaintext is decrypted into a zeroizing
    /// buffer, so a failed open leaves nothing behind, and it must pass the plaintext checks
    /// of PROTOCOL.md §11.4 (8 to 32 768 bytes, no NUL) like every `SecretValue`.
    ///
    /// Production code opens a whole response with [`RecipientKey::open_release`], which also
    /// checks the name set.
    pub fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ct: &[u8],
    ) -> Result<SecretValue, OpenError> {
        self.open_checked(info, aad, enc, ct).map_err(|_| OpenError)
    }

    /// The open plus checks 5 to 8, keeping the release code. The only path to a `SecretValue`.
    pub(crate) fn open_checked(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ct: &[u8],
    ) -> Result<SecretValue, ReleaseError> {
        let value = self
            .decrypt(info, aad, enc, ct)
            .map_err(|_| ReleaseError::OpenFailed)?;
        check_plaintext(&value)?;
        Ok(value)
    }

    fn decrypt(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ct: &[u8],
    ) -> Result<SecretValue, OpenError> {
        if enc.len() != ENC_LEN || !(CT_MIN..=CT_MAX).contains(&ct.len()) {
            return Err(OpenError);
        }
        #[cfg(test)]
        crate::test_hooks::open_attempted();

        let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| OpenError)?;
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let tag = AeadTag::<Aead>::from_bytes(tag).map_err(|_| OpenError)?;
        let mut buf = Zeroizing::new(body.to_vec());
        hpke::single_shot_open_inout_detached::<Aead, Kdf, Kem>(
            &OpModeR::Base,
            &self.sk,
            &encapped,
            info,
            InOutBuf::from(buf.as_mut_slice()),
            aad,
            &tag,
        )
        .map_err(|_| OpenError)?;
        Ok(SecretValue::from_plaintext(buf))
    }
}

impl fmt::Debug for RecipientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecipientKey(<redacted>)")
    }
}
