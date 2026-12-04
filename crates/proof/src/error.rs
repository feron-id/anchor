use anchor_codec::EncodeError;
use anchor_identity::DecodeIdentityError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("invalid credential status value")]
    InvalidCredentialStatus,
    #[error("credential signing state belongs to a different issuer")]
    CredentialIssuerMismatch,
    #[error("invalid credential signing state: {0}")]
    CredentialSigningState(#[from] DecodeIdentityError),
    #[error("proof verification failed: {0}")]
    Verification(#[from] anyhow::Error),
    #[error("failed to decode proof: {0}")]
    Decode(#[from] std::io::Error),
    #[error(transparent)]
    Encode(#[from] EncodeError),
}
