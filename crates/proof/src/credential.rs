use anchor_codec::decode;
use anchor_commitment::{LedgerHasher, credential_signing_state_key, credential_status_key};
use anchor_identity::{CredentialHash, IdentityId, IdentityState};
use jmt::{KeyHash, RootHash, proof::SparseMerkleProof};

use crate::ProofError;

/// The issuer and hash addressed by a credential proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CredentialStatusQuery {
    issuer: IdentityId,
    credential: CredentialHash,
}

impl CredentialStatusQuery {
    pub const PATH: &str = "/credential/status";
    pub const PROOF_OP: &str = "id.feron.anchor.credential-status-proof.v0";

    pub const fn new(issuer: IdentityId, credential: CredentialHash) -> Self {
        Self { issuer, credential }
    }

    /// Decodes a 32-byte issuer ID followed by a 32-byte credential hash.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let (issuer, credential) = bytes.split_at_checked(32)?;
        Some(Self::new(
            IdentityId::from_slice(issuer)?,
            CredentialHash::from_slice(credential)?,
        ))
    }

    pub fn to_bytes(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(self.issuer.as_bytes());
        bytes[32..].copy_from_slice(self.credential.as_bytes());
        bytes
    }

    pub fn key(self) -> KeyHash {
        credential_status_key(&self.to_bytes())
    }

    pub fn signing_state_key(self) -> KeyHash {
        credential_signing_state_key(&self.to_bytes())
    }
}

/// Credential status at the queried height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialStatus {
    Active,
    Revoked,
    Unknown,
}

impl CredentialStatus {
    /// Encodes status. An empty value represents absence.
    pub const fn value(self) -> &'static [u8] {
        match self {
            Self::Active => &[1],
            Self::Revoked => &[2],
            Self::Unknown => &[],
        }
    }
}

/// A proof of credential status or absence.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialStatusProof {
    proof: SparseMerkleProof<LedgerHasher>,
}

impl CredentialStatusProof {
    pub fn new(proof: SparseMerkleProof<LedgerHasher>) -> Self {
        Self { proof }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        Ok(Self::new(borsh::from_slice(bytes)?))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ProofError> {
        Ok(borsh::to_vec(&self.proof)?)
    }

    /// Verifies the status for the requested issuer and hash.
    pub fn verify(
        &self,
        root: RootHash,
        query: CredentialStatusQuery,
        value: &[u8],
    ) -> Result<CredentialStatus, ProofError> {
        if value.is_empty() {
            self.proof.verify_nonexistence(root, query.key())?;
            return Ok(CredentialStatus::Unknown);
        }

        let status = match value {
            bytes if bytes == CredentialStatus::Active.value() => CredentialStatus::Active,
            bytes if bytes == CredentialStatus::Revoked.value() => CredentialStatus::Revoked,
            _ => return Err(ProofError::InvalidCredentialStatus),
        };
        self.proof.verify_existence(root, query.key(), value)?;
        Ok(status)
    }
}

/// Proves the issuer state immediately before the first commitment.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialSigningStateProof {
    proof: SparseMerkleProof<LedgerHasher>,
}

impl CredentialSigningStateProof {
    pub const PATH: &str = "/credential/signing-state";
    pub const PROOF_OP: &str = "id.feron.anchor.credential-signing-state-proof.v0";

    pub fn new(proof: SparseMerkleProof<LedgerHasher>) -> Self {
        Self { proof }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProofError> {
        Ok(Self::new(borsh::from_slice(bytes)?))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ProofError> {
        Ok(borsh::to_vec(&self.proof)?)
    }

    /// Verifies signing state or its absence.
    pub fn verify(
        &self,
        root: RootHash,
        query: CredentialStatusQuery,
        value: &[u8],
    ) -> Result<Option<IdentityState>, ProofError> {
        let key = query.signing_state_key();
        if value.is_empty() {
            self.proof.verify_nonexistence(root, key)?;
            return Ok(None);
        }

        self.proof.verify_existence(root, key, value)?;
        let state = decode::<IdentityState>(value)?;
        if state.id() != &query.issuer {
            return Err(ProofError::CredentialIssuerMismatch);
        }
        Ok(Some(state))
    }
}
