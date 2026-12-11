// SPDX-License-Identifier: BUSL-1.1
//! Sealing, for the fakes (`pp-api/fake`) and tests only (feature `seal`). pp itself never seals.

use std::convert::Infallible;
use std::fmt;

use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::recipient::{Aead, ENC_LEN, Kdf, Kem};

/// Sealing failed: an invalid recipient key, or the OS RNG failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealError;

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a value could not be sealed")
    }
}

impl std::error::Error for SealError {}

/// One sealed value: `enc` (the sender's ephemeral public key) and `ct` (ciphertext ‖ tag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedValue {
    pub enc: [u8; ENC_LEN],
    pub ct: Vec<u8>,
}

/// Single-shot base-mode seal of `plaintext` to `recipient_pk` (65-byte point), with a fresh
/// ephemeral key from the OS RNG.
pub fn seal_value(
    recipient_pk: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedValue, SealError> {
    let mut ikm_e = Zeroizing::new([0u8; 32]);
    getrandom::fill(ikm_e.as_mut_slice()).map_err(|_| SealError)?;
    seal_value_with_ikm(recipient_pk, info, aad, plaintext, &ikm_e)
}

/// As [`seal_value`] with the ephemeral key `DeriveKeyPair(ikm_e)`, as the vectors do.
pub(crate) fn seal_value_with_ikm(
    recipient_pk: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ikm_e: &[u8; 32],
) -> Result<SealedValue, SealError> {
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient_pk).map_err(|_| SealError)?;
    // hpke makes the ephemeral key as DeriveKeyPair(32 bytes from the RNG); this RNG hands it
    // exactly `ikm_e`, and the seal is refused if anything asks for more.
    let mut rng = OneShotIkm {
        ikm: ikm_e,
        used: 0,
        overdrawn: false,
    };
    let (enc, ct) = hpke::single_shot_seal_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        aad,
        &mut rng,
    )
    .map_err(|_| SealError)?;
    if rng.overdrawn || rng.used != ikm_e.len() {
        return Err(SealError);
    }
    let mut point = [0u8; ENC_LEN];
    point.copy_from_slice(&enc.to_bytes());
    Ok(SealedValue { enc: point, ct })
}

/// Yields the given 32 bytes once; anything beyond is zeros and marks the seal as failed.
struct OneShotIkm<'a> {
    ikm: &'a [u8; 32],
    used: usize,
    overdrawn: bool,
}

impl TryRng for OneShotIkm<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let rest = &self.ikm[self.used..];
        if dst.len() > rest.len() {
            self.overdrawn = true;
            dst.fill(0);
        } else {
            dst.copy_from_slice(&rest[..dst.len()]);
            self.used += dst.len();
        }
        Ok(())
    }
}

impl TryCryptoRng for OneShotIkm<'_> {}
