// SPDX-License-Identifier: BUSL-1.1
//! [`SecretValue`], the only type that holds a released value (plan §6, H1).

use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A released value in plaintext. Zeroized on drop.
///
/// It has no `Clone`, `Display`, `PartialEq`, `Serialize` or `as_str`, and its `Debug` prints
/// `SecretValue(<redacted>)`. [`SecretValue::expose`] has exactly two intended callers: the
/// masker constructor and the spawn function.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// Wraps a plaintext produced by an open. Crate-private: only an open makes a value.
    pub(crate) fn from_plaintext(bytes: Zeroizing<Vec<u8>>) -> Self {
        #[cfg(test)]
        crate::test_hooks::value_created();
        Self(bytes)
    }

    /// The plaintext bytes. Callers: the masker constructor and the spawn function only.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

impl SecretValue {
    /// Zeroes every byte in place (length kept). `Drop` calls it; `Zeroizing` then also wipes
    /// the whole allocation, spare capacity included, when the field drops.
    pub(crate) fn wipe(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.wipe();
        // The hook inspects the bytes, so a regression that stops wiping turns the tests red.
        #[cfg(test)]
        crate::test_hooks::value_dropped(self.0.iter().all(|b| *b == 0));
    }
}
