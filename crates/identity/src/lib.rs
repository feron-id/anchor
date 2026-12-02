mod derive;
mod digest;
mod error;
mod event;
mod inception;
mod signing;
mod state;
mod verify;

#[cfg(test)]
mod testing;

pub use derive::{
    derive_assertion_key_id, derive_device_id, derive_event_signature_target, derive_identity_id,
    derive_inception_signature_target, derive_next_key_commitment, derive_signed_event_id,
};
pub use digest::{
    AssertionKeyId, CredentialHash, DeviceId, EventId, EventSignatureTarget, IdentityId,
    InceptionSignatureTarget, NextKeyCommitment,
};

pub use error::{
    ApplyError, DecodeIdentityError, EventVerificationError, IdentityStateError,
    InceptionVerificationError, KeySetError, KeySignatureListError, PublicKeyError,
    SignedInceptionError,
};
pub use event::{
    AuthorizeAssertionKey, AuthorizeDevice, CommitCredential, EVENT_VERSION, EventAuthorization,
    IdentityAction, IdentityEvent, RevokeAssertionKey, RevokeCredential, RevokeDevice,
    RotateControl, Sequence, SignedIdentityEvent, SignedOrdinaryEvent,
};
pub use inception::{Inception, SignedInception};
pub use signing::{KeySet, KeySignature, PublicKey, Signature};
pub use state::{DeviceState, IdentityState, apply_inception, apply_ordinary_event};
pub use verify::{verify_signed_inception, verify_signed_ordinary_event};
