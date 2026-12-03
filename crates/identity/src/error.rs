use anchor_codec::{DecodeError, EncodeError};
use thiserror::Error;

use crate::DeviceId;

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum DecodeIdentityError {
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    KeySet(#[from] KeySetError),
    #[error(transparent)]
    PublicKey(#[from] PublicKeyError),
    #[error(transparent)]
    SignedInception(#[from] SignedInceptionError),
    #[error(transparent)]
    KeySignatureList(#[from] KeySignatureListError),
    #[error(transparent)]
    IdentityState(#[from] IdentityStateError),
    #[error("unsupported protocol version {actual}")]
    UnsupportedVersion { actual: u16 },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum PublicKeyError {
    #[error("key was {actual} bytes, expected {expected}")]
    UnexpectedByteLength { expected: usize, actual: usize },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum KeySetError {
    #[error("key set must contain at least one key")]
    Empty,
    #[error("key count {actual} exceeds maximum {maximum}")]
    TooManyKeys { actual: usize, maximum: usize },
    #[error("key set contains a duplicate public key")]
    DuplicateKey,
    #[error("key threshold must be greater than zero")]
    ZeroThreshold,
    #[error("key threshold {threshold} exceeds key count {key_count}")]
    ThresholdExceedsKeyCount { threshold: u16, key_count: usize },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SignedInceptionError {
    #[error(transparent)]
    KeySignatureList(#[from] KeySignatureListError),
    #[error("signature count {actual} does not meet threshold {threshold}")]
    InsufficientSignatures { threshold: u16, actual: usize },
    #[error("signature key index {index} is out of range for {key_count} keys")]
    KeyIndexOutOfRange { index: u16, key_count: usize },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum KeySignatureListError {
    #[error("signature count {actual} exceeds maximum {maximum}")]
    TooManySignatures { maximum: usize, actual: usize },
    #[error("duplicate signature key index {index}")]
    DuplicateKeyIndex { index: u16 },
    #[error("signature key index {actual} follows {previous}")]
    UnorderedKeyIndex { previous: u16, actual: u16 },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum InceptionVerificationError {
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error("signature key index {index} is out of range for {key_count} keys")]
    KeyIndexOutOfRange { index: u16, key_count: usize },
    #[error("control key at index {key_index} is not a valid public key")]
    InvalidPublicKey { key_index: u16 },
    #[error("invalid signature for control key index {key_index}")]
    InvalidSignature { key_index: u16 },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum EventVerificationError {
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error("identity is deactivated")]
    Deactivated,
    #[error("event identity does not match current state")]
    IdentityMismatch,
    #[error("identity sequence is exhausted")]
    SequenceExhausted,
    #[error("event sequence does not immediately follow current state")]
    UnexpectedSequence,
    #[error("event previous ID does not match current state")]
    PreviousMismatch,
    #[error("assertion authorization is only allowed for credential commitments and revocations")]
    AssertionAuthorizationNotAllowed,
    #[error("assertion key is not authorized in the current state")]
    AssertionKeyNotAuthorized,
    #[error("invalid assertion signature")]
    InvalidAssertionSignature,
    #[error("signature count {actual} does not meet threshold {threshold}")]
    InsufficientSignatures { threshold: u16, actual: usize },
    #[error("signature key index {index} is out of range for {key_count} keys")]
    KeyIndexOutOfRange { index: u16, key_count: usize },
    #[error("control key at index {key_index} is not a valid public key")]
    InvalidPublicKey { key_index: u16 },
    #[error("invalid signature for control key index {key_index}")]
    InvalidSignature { key_index: u16 },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum IdentityStateError {
    #[error("control key at index {index} is not a valid public key")]
    InvalidControlPublicKey { index: usize },
    #[error("device {id:?} does not contain a valid public key")]
    InvalidDevicePublicKey { id: DeviceId },
    #[error("could not derive device ID: {0}")]
    DeviceId(#[source] EncodeError),
    #[error("stored device ID does not match its public key")]
    DeviceIdMismatch,
    #[error("duplicate device ID")]
    DuplicateDeviceId,
    #[error("too many devices: maximum is {maximum}")]
    TooManyDevices { maximum: usize },
    #[error("invalid assertion public key")]
    InvalidAssertionPublicKey,
    #[error("could not derive assertion key ID: {0}")]
    AssertionKeyId(#[source] EncodeError),
    #[error("assertion key is already authorized")]
    AssertionKeyAlreadyAuthorized,
    #[error("too many assertion keys: maximum is {maximum}")]
    TooManyAssertionKeys { maximum: usize },
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ApplyError {
    #[error(transparent)]
    EventId(#[from] EncodeError),
    #[error("could not derive device ID: {0}")]
    DeviceId(EncodeError),
    #[error(transparent)]
    State(#[from] IdentityStateError),
    #[error(transparent)]
    InceptionVerification(#[from] InceptionVerificationError),
    #[error(transparent)]
    EventVerification(#[from] EventVerificationError),
    #[error("expected an inception event")]
    ExpectedInception,
    #[error("expected an ordinary event")]
    ExpectedOrdinary,
    #[error("could not verify control-key commitment: {0}")]
    Commitment(EncodeError),
    #[error("revealed control keys do not match the current commitment")]
    CommitmentMismatch,
    #[error("device is already authorized")]
    DeviceAlreadyAuthorized,
    #[error("device is not authorized")]
    DeviceNotAuthorized,
    #[error("assertion key is not authorized")]
    AssertionKeyNotAuthorized,
}
