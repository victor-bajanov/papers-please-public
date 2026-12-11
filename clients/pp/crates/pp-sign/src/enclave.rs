// SPDX-License-Identifier: BUSL-1.1
//! The Secure Enclave key, held by pp-agent and reached through an [`AgentTransport`] (plan 2026-11-27
//! §2.8, D8, D35). Nothing the agent returns is trusted: the point is validated once and cached, and every
//! signature must be 64 bytes, a valid `r ‖ s`, low-S, and verify under the cached key, else
//! [`KeyError::AgentBadReply`].

use std::fmt;

use p256::ecdsa::VerifyingKey;
use p256::ecdsa::signature::Verifier as _;

use crate::request::low_s_signature;
use crate::{Assurance, DeviceKey, KeyError, device_id, validate_public_key};

/// The way to pp-agent. Implementations return only fixed [`KeyError`] variants.
pub trait AgentTransport: Send + Sync {
    /// The agent's 65-byte point, or `AgentNoKey`.
    fn public_key(&self) -> Result<Vec<u8>, KeyError>;
    /// Creates the key; `AgentKeyExists` if one is present.
    fn create_key(&self) -> Result<Vec<u8>, KeyError>;
    /// Signs `base` (the signature base); 64 bytes expected.
    fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError>;
}

/// The transport of a build without pp-agent: every call is [`KeyError::AgentUnsupported`].
#[derive(Debug, Clone, Copy, Default)]
pub struct UnsupportedAgent;

impl AgentTransport for UnsupportedAgent {
    fn public_key(&self) -> Result<Vec<u8>, KeyError> {
        Err(KeyError::AgentUnsupported)
    }
    fn create_key(&self) -> Result<Vec<u8>, KeyError> {
        Err(KeyError::AgentUnsupported)
    }
    fn sign(&self, _base: &[u8]) -> Result<Vec<u8>, KeyError> {
        Err(KeyError::AgentUnsupported)
    }
}

/// A Secure Enclave key held by pp-agent. `Debug` prints the device id only.
pub struct EnclaveKey {
    transport: Box<dyn AgentTransport>,
    public: [u8; 65],
    device_id: String,
    verifying: VerifyingKey,
}

impl fmt::Debug for EnclaveKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnclaveKey")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl EnclaveKey {
    /// Opens the agent's existing key (one `public_key` call).
    pub fn open(transport: Box<dyn AgentTransport>) -> Result<EnclaveKey, KeyError> {
        let point = transport.public_key()?;
        Self::with_point(transport, &point)
    }

    /// Creates the agent's key (one `create_key` call); `AgentKeyExists` if it already holds one.
    pub fn create(transport: Box<dyn AgentTransport>) -> Result<EnclaveKey, KeyError> {
        let point = transport.create_key()?;
        Self::with_point(transport, &point)
    }

    /// Opens the agent's key, creating it on `AgentNoKey`. If the create meets `AgentKeyExists` (a
    /// race), reads the point once more. Any other error passes through (D35).
    pub fn open_or_create(transport: Box<dyn AgentTransport>) -> Result<EnclaveKey, KeyError> {
        let point = match transport.public_key() {
            Err(KeyError::AgentNoKey) => match transport.create_key() {
                Err(KeyError::AgentKeyExists) => transport.public_key()?,
                other => other?,
            },
            other => other?,
        };
        Self::with_point(transport, &point)
    }

    fn with_point(
        transport: Box<dyn AgentTransport>,
        point: &[u8],
    ) -> Result<EnclaveKey, KeyError> {
        let public = validate_public_key(point).map_err(|_| KeyError::AgentBadReply)?;
        let device_id = device_id(&public).map_err(|_| KeyError::AgentBadReply)?;
        let verifying =
            VerifyingKey::from_sec1_bytes(&public).map_err(|_| KeyError::AgentBadReply)?;
        Ok(EnclaveKey {
            transport,
            public,
            device_id,
            verifying,
        })
    }
}

impl DeviceKey for EnclaveKey {
    fn public_key(&self) -> [u8; 65] {
        self.public
    }

    fn device_id(&self) -> String {
        self.device_id.clone()
    }

    fn assurance(&self) -> Assurance {
        Assurance::EnclaveAppBound
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError> {
        let reply = self.transport.sign(message)?;
        let bytes: [u8; 64] = reply
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::AgentBadReply)?;
        let sig = low_s_signature(&bytes).ok_or(KeyError::AgentBadReply)?;
        self.verifying
            .verify(message, &sig)
            .map_err(|_| KeyError::AgentBadReply)?;
        Ok(bytes)
    }
}
