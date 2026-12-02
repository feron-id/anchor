use anchor_codec::{EncodeError, encode};
use blake3::derive_key;

use crate::{
    AssertionKeyId, DeviceId, EventId, EventSignatureTarget, IdentityEvent, IdentityId, Inception,
    InceptionSignatureTarget, KeySet, NextKeyCommitment, PublicKey, SignedIdentityEvent,
};

pub const IDENTITY_ID_DOMAIN: &str = "id.feron.anchor.commitment.identity-id.v0";
const ASSERTION_KEY_ID_DOMAIN: &str = "id.feron.anchor.commitment.assertion-key-id.v0";
pub const DEVICE_ID_DOMAIN: &str = "id.feron.anchor.commitment.device-id.v0";
pub const NEXT_KEY_COMMITMENT_DOMAIN: &str = "id.feron.anchor.commitment.next-key-commitment.v0";
pub const INCEPTION_SIGNATURE_DOMAIN: &str = "id.feron.anchor.commitment.inception-signature.v0";
pub const EVENT_SIGNATURE_DOMAIN: &str = "id.feron.anchor.commitment.event-signature.v0";
pub const SIGNED_EVENT_ID_DOMAIN: &str = "id.feron.anchor.commitment.signed-event-id.v0";

/// Derives an identity's ID from its inception configuration.
pub fn derive_identity_id(inception: &Inception) -> Result<IdentityId, EncodeError> {
    let bytes = encode(inception)?;
    let hash = derive_key(IDENTITY_ID_DOMAIN, &bytes);

    Ok(IdentityId::from_bytes(hash))
}

/// Derives a device's ID from its public key.
pub fn derive_device_id(key: &PublicKey) -> Result<DeviceId, EncodeError> {
    let bytes = encode(key)?;
    let hash = derive_key(DEVICE_ID_DOMAIN, &bytes);

    Ok(DeviceId::from_bytes(hash))
}

/// Derives an assertion key's stable ID from its public key.
pub fn derive_assertion_key_id(key: &PublicKey) -> Result<AssertionKeyId, EncodeError> {
    let bytes = encode(key)?;
    let hash = derive_key(ASSERTION_KEY_ID_DOMAIN, &bytes);

    Ok(AssertionKeyId::from_bytes(hash))
}

/// Derives the commitment an inception or rotation binds to its next control set.
pub fn derive_next_key_commitment(next_control: &KeySet) -> Result<NextKeyCommitment, EncodeError> {
    let bytes = encode(next_control)?;
    let hash = derive_key(NEXT_KEY_COMMITMENT_DOMAIN, &bytes);

    Ok(NextKeyCommitment::from_bytes(hash))
}

/// Derives the target bytes an inception's control keys must sign.
pub fn derive_inception_signature_target(
    inception: &Inception,
) -> Result<InceptionSignatureTarget, EncodeError> {
    let bytes = encode(inception)?;
    let hash = derive_key(INCEPTION_SIGNATURE_DOMAIN, &bytes);

    Ok(InceptionSignatureTarget::from_bytes(hash))
}

/// Derives the target bytes an ordinary event's authorizing keys must sign.
pub fn derive_event_signature_target(
    event: &IdentityEvent,
) -> Result<EventSignatureTarget, EncodeError> {
    let bytes = encode(event)?;
    let hash = derive_key(EVENT_SIGNATURE_DOMAIN, &bytes);

    Ok(EventSignatureTarget::from_bytes(hash))
}

/// Derives a signed event's ID, used to reference it from later events and query responses.
pub fn derive_signed_event_id(event: &SignedIdentityEvent) -> Result<EventId, EncodeError> {
    let bytes = encode(event)?;
    let hash = derive_key(SIGNED_EVENT_ID_DOMAIN, &bytes);

    Ok(EventId::from_bytes(hash))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use crate::testing::dummy_keyset;

    use super::*;

    #[test]
    fn next_key_commitment_binds_key_bytes() -> Result<()> {
        let first = derive_next_key_commitment(&dummy_keyset(1, &[0x11])?)?;
        let second = derive_next_key_commitment(&dummy_keyset(1, &[0x12])?)?;

        assert_ne!(first, second);

        Ok(())
    }

    #[test]
    fn next_key_commitment_binds_threshold() -> Result<()> {
        let one_of_two = derive_next_key_commitment(&dummy_keyset(1, &[0x11, 0x22])?)?;
        let two_of_two = derive_next_key_commitment(&dummy_keyset(2, &[0x11, 0x22])?)?;

        assert_ne!(one_of_two, two_of_two);

        Ok(())
    }

    #[test]
    fn next_key_commitment_binds_key_order() -> Result<()> {
        let first = derive_next_key_commitment(&dummy_keyset(1, &[0x11, 0x22])?)?;
        let reordered = derive_next_key_commitment(&dummy_keyset(1, &[0x22, 0x11])?)?;

        assert_ne!(first, reordered);

        Ok(())
    }

    #[test]
    fn identity_id_binds_next_key_commitment() -> Result<()> {
        let control = dummy_keyset(1, &[0x11])?;
        let first_commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x22])?)?;
        let second_commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x23])?)?;
        let first = Inception::new(control.clone(), first_commitment);
        let second = Inception::new(control, second_commitment);

        assert_ne!(derive_identity_id(&first)?, derive_identity_id(&second)?);

        Ok(())
    }

    #[test]
    fn identity_id_binds_initial_control() -> Result<()> {
        let commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x22])?)?;
        let first = Inception::new(dummy_keyset(1, &[0x11])?, commitment);
        let second = Inception::new(dummy_keyset(1, &[0x12])?, commitment);

        assert_ne!(derive_identity_id(&first)?, derive_identity_id(&second)?);

        Ok(())
    }

    #[test]
    fn hash_domains_separate_identical_material() {
        let material = b"same bytes";

        let hashes = [
            derive_key(IDENTITY_ID_DOMAIN, material),
            derive_key(NEXT_KEY_COMMITMENT_DOMAIN, material),
            derive_key(INCEPTION_SIGNATURE_DOMAIN, material),
            derive_key(EVENT_SIGNATURE_DOMAIN, material),
            derive_key(SIGNED_EVENT_ID_DOMAIN, material),
            derive_key(DEVICE_ID_DOMAIN, material),
            derive_key(ASSERTION_KEY_ID_DOMAIN, material),
        ];

        for (index, hash) in hashes.iter().enumerate() {
            assert!(!hashes[..index].contains(hash));
        }
    }
}
