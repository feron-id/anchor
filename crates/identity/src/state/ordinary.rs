use crate::{
    ApplyError, DeviceState, IdentityAction, IdentityState, SignedIdentityEvent, derive_device_id,
    derive_next_key_commitment, derive_signed_event_id, verify_signed_ordinary_event,
};

/// Verifies a signed ordinary event against an identity's current state and returns
/// the resulting state.
pub fn apply_ordinary_event(
    state: &IdentityState,
    event: &SignedIdentityEvent,
) -> Result<IdentityState, ApplyError> {
    let signed = event.as_ordinary().ok_or(ApplyError::ExpectedOrdinary)?;

    verify_signed_ordinary_event(state, signed)?;

    let id = *state.id();
    let sequence = signed.event().sequence();
    let latest_event = derive_signed_event_id(event)?;

    let action = signed.event().action();
    let mut next = match action {
        IdentityAction::RotateControl(rotation) => {
            let revealed =
                derive_next_key_commitment(rotation.control()).map_err(ApplyError::Commitment)?;

            if &revealed != state.commitment() {
                return Err(ApplyError::CommitmentMismatch);
            }

            return Ok(IdentityState::from_parts(
                id,
                sequence,
                latest_event,
                rotation.control().clone(),
                *rotation.commitment(),
                Vec::new(),
                state.is_deactivated(),
            )?);
        }
        IdentityAction::AuthorizeDevice(authorization) => {
            let key = *authorization.key();
            let device_id = derive_device_id(&key).map_err(ApplyError::DeviceId)?;

            if state.devices().contains_key(&device_id) {
                return Err(ApplyError::DeviceAlreadyAuthorized);
            }

            let mut devices = state.devices().clone();
            devices.insert(device_id, DeviceState::new(key));

            IdentityState::from_parts(
                id,
                sequence,
                latest_event,
                state.control().clone(),
                *state.commitment(),
                devices.into_iter().collect(),
                state.is_deactivated(),
            )
        }
        IdentityAction::RevokeDevice(revocation) => {
            let mut devices = state.devices().clone();

            if devices.remove(revocation.device()).is_none() {
                return Err(ApplyError::DeviceNotAuthorized);
            }

            IdentityState::from_parts(
                id,
                sequence,
                latest_event,
                state.control().clone(),
                *state.commitment(),
                devices.into_iter().collect(),
                state.is_deactivated(),
            )
        }
        IdentityAction::Deactivate => IdentityState::from_parts(
            id,
            sequence,
            latest_event,
            state.control().clone(),
            *state.commitment(),
            state.devices().clone().into_iter().collect(),
            true,
        ),
        IdentityAction::CommitCredential(_)
        | IdentityAction::RevokeCredential(_)
        | IdentityAction::AuthorizeAssertionKey(_)
        | IdentityAction::RevokeAssertionKey(_) => IdentityState::from_parts(
            id,
            sequence,
            latest_event,
            state.control().clone(),
            *state.commitment(),
            state.devices().clone().into_iter().collect(),
            state.is_deactivated(),
        ),
    }?
    .with_existing_assertion_keys(state);

    match action {
        IdentityAction::AuthorizeAssertionKey(authorization) => {
            next.authorize_assertion_key(*authorization.key())?;
        }
        IdentityAction::RevokeAssertionKey(revocation) => {
            next.remove_assertion_key(revocation.key_id())
                .ok_or(ApplyError::AssertionKeyNotAuthorized)?;
        }
        _ => {}
    }

    Ok(next)
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use crate::{
        AuthorizeDevice, EventVerificationError, Inception, KeySet, RevokeDevice, RotateControl,
        Sequence, SignedInception, apply_inception, derive_device_id,
        derive_inception_signature_target,
        testing::{control_key, dummy_keyset, genesis_state, ordinary_event, sign, signing_key},
    };

    use super::*;

    fn assertion_event(
        state: &IdentityState,
        action: IdentityAction,
        signer: &ed25519_dalek::SigningKey,
    ) -> Result<SignedIdentityEvent> {
        let event = crate::IdentityEvent::new(
            *state.id(),
            state.sequence().checked_next().unwrap(),
            *state.latest_event(),
            action,
        );
        let target = crate::derive_event_signature_target(&event)?;
        let signature = *sign(0, signer, target.as_bytes()).signature();
        let key_id = crate::derive_assertion_key_id(&control_key(signer))?;
        let signed = crate::SignedOrdinaryEvent::new(
            event,
            crate::EventAuthorization::Assertion { key_id, signature },
        )?;
        Ok(SignedIdentityEvent::ordinary(signed))
    }

    fn credential_commitment() -> IdentityAction {
        IdentityAction::commit_credential(crate::CommitCredential::new(
            crate::CredentialHash::from_bytes([0x42; 32]),
        ))
    }

    #[test]
    fn assertion_commitment_requires_a_key_active_at_its_position() -> Result<()> {
        let (control, genesis) = genesis_state(0x11)?;
        let signer = signing_key(0x22);
        let key = control_key(&signer);
        let key_id = crate::derive_assertion_key_id(&key)?;

        let unknown = assertion_event(&genesis, credential_commitment(), &signer)?;
        assert!(matches!(
            apply_ordinary_event(&genesis, &unknown),
            Err(ApplyError::EventVerification(
                EventVerificationError::AssertionKeyNotAuthorized
            ))
        ));

        let authorize = ordinary_event(
            &genesis,
            IdentityAction::authorize_assertion_key(crate::AuthorizeAssertionKey::new(key)),
            &control,
        )?;
        let active = apply_ordinary_event(&genesis, &authorize)?;
        let wrong_signer = signing_key(0x33);
        let wrong = assertion_event(&active, credential_commitment(), &wrong_signer)?;
        let wrong = wrong.as_ordinary().unwrap();
        let crate::EventAuthorization::Assertion { signature, .. } = wrong.authorization() else {
            unreachable!("test helper creates assertion authorization");
        };
        let forged = SignedIdentityEvent::ordinary(crate::SignedOrdinaryEvent::new(
            wrong.event().clone(),
            crate::EventAuthorization::Assertion {
                key_id,
                signature: *signature,
            },
        )?);
        assert!(matches!(
            apply_ordinary_event(&active, &forged),
            Err(ApplyError::EventVerification(
                EventVerificationError::InvalidAssertionSignature
            ))
        ));

        let commit = assertion_event(&active, credential_commitment(), &signer)?;
        let commit = anchor_codec::decode(&anchor_codec::encode(&commit)?)?;
        let committed = apply_ordinary_event(&active, &commit)?;
        assert_eq!(committed.sequence(), Sequence::from_u64(2));
        assert_eq!(committed.latest_event(), &derive_signed_event_id(&commit)?);

        let revoke = ordinary_event(
            &committed,
            IdentityAction::revoke_assertion_key(crate::RevokeAssertionKey::new(key_id)),
            &control,
        )?;
        let revoked = apply_ordinary_event(&committed, &revoke)?;
        let after_revocation = assertion_event(&revoked, credential_commitment(), &signer)?;
        assert!(matches!(
            apply_ordinary_event(&revoked, &after_revocation),
            Err(ApplyError::EventVerification(
                EventVerificationError::AssertionKeyNotAuthorized
            ))
        ));
        Ok(())
    }

    #[test]
    fn assertion_signatures_cannot_authorize_other_actions() -> Result<()> {
        let (control, genesis) = genesis_state(0x11)?;
        let signer = signing_key(0x22);
        let key = control_key(&signer);
        let key_id = crate::derive_assertion_key_id(&key)?;
        let authorize = ordinary_event(
            &genesis,
            IdentityAction::authorize_assertion_key(crate::AuthorizeAssertionKey::new(key)),
            &control,
        )?;
        let active = apply_ordinary_event(&genesis, &authorize)?;
        let actions = [
            IdentityAction::rotate_control(RotateControl::new(
                active.control().clone(),
                *active.commitment(),
            )),
            IdentityAction::authorize_device(AuthorizeDevice::new(key)),
            IdentityAction::revoke_device(RevokeDevice::new(derive_device_id(&key)?)),
            IdentityAction::authorize_assertion_key(crate::AuthorizeAssertionKey::new(key)),
            IdentityAction::revoke_assertion_key(crate::RevokeAssertionKey::new(key_id)),
            IdentityAction::deactivate(),
        ];
        for action in actions {
            let event = assertion_event(&active, action, &signer)?;
            assert!(matches!(
                apply_ordinary_event(&active, &event),
                Err(ApplyError::EventVerification(
                    EventVerificationError::AssertionAuthorizationNotAllowed
                ))
            ));
        }
        Ok(())
    }

    #[test]
    fn apply_ordinary_event_rejects_inception_event() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let control = KeySet::new(1, vec![control_key(&signer)])?;
        let commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x22])?)?;
        let inception = Inception::new(control, commitment);
        let target = derive_inception_signature_target(&inception)?;
        let signed = SignedInception::new(inception, vec![sign(0, &signer, target.as_bytes())])?;
        let event = SignedIdentityEvent::inception(signed);

        let result = apply_ordinary_event(&state, &event);

        assert!(matches!(result, Err(ApplyError::ExpectedOrdinary)));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_authorize_device_adds_device() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let device_key = control_key(&signing_key(0x22));
        let event = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &signer,
        )?;

        let next = apply_ordinary_event(&state, &event)?;
        let device_id = derive_device_id(&device_key)?;

        assert!(next.devices().contains_key(&device_id));
        assert_eq!(next.sequence(), Sequence::from_u64(1));
        assert_eq!(next.control(), state.control());
        assert_eq!(next.commitment(), state.commitment());
        assert!(!next.is_deactivated());

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_authorize_device_rejects_duplicate() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let device_key = control_key(&signing_key(0x22));
        let event = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &signer,
        )?;
        let state = apply_ordinary_event(&state, &event)?;
        let event = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &signer,
        )?;

        let result = apply_ordinary_event(&state, &event);

        assert!(matches!(result, Err(ApplyError::DeviceAlreadyAuthorized)));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_revoke_device_removes_device() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let device_key = control_key(&signing_key(0x22));
        let device_id = derive_device_id(&device_key)?;
        let authorize = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &signer,
        )?;
        let state = apply_ordinary_event(&state, &authorize)?;
        let revoke = ordinary_event(
            &state,
            IdentityAction::revoke_device(RevokeDevice::new(device_id)),
            &signer,
        )?;

        let next = apply_ordinary_event(&state, &revoke)?;

        assert!(!next.devices().contains_key(&device_id));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_revoke_device_rejects_unauthorized() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let device_id = derive_device_id(&control_key(&signing_key(0x22)))?;
        let event = ordinary_event(
            &state,
            IdentityAction::revoke_device(RevokeDevice::new(device_id)),
            &signer,
        )?;

        let result = apply_ordinary_event(&state, &event);

        assert!(matches!(result, Err(ApplyError::DeviceNotAuthorized)));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_deactivate_sets_flag_and_preserves_devices() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let device_key = control_key(&signing_key(0x22));
        let device_id = derive_device_id(&device_key)?;
        let authorize = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &signer,
        )?;
        let state = apply_ordinary_event(&state, &authorize)?;
        let deactivate = ordinary_event(&state, IdentityAction::deactivate(), &signer)?;

        let next = apply_ordinary_event(&state, &deactivate)?;

        assert!(next.is_deactivated());
        assert!(next.devices().contains_key(&device_id));

        Ok(())
    }

    #[test]
    fn control_rotation_clears_devices_and_assertion_keys() -> Result<()> {
        let current_signer = signing_key(0x11);
        let next_signer = signing_key(0x55);
        let control = KeySet::new(1, vec![control_key(&current_signer)])?;
        let next_control = KeySet::new(1, vec![control_key(&next_signer)])?;
        let commitment = derive_next_key_commitment(&next_control)?;
        let inception = Inception::new(control, commitment);
        let target = derive_inception_signature_target(&inception)?;
        let signed =
            SignedInception::new(inception, vec![sign(0, &current_signer, target.as_bytes())])?;
        let state = apply_inception(&SignedIdentityEvent::inception(signed))?;

        let device_key = control_key(&signing_key(0x66));
        let authorize = ordinary_event(
            &state,
            IdentityAction::authorize_device(AuthorizeDevice::new(device_key)),
            &current_signer,
        )?;
        let state = apply_ordinary_event(&state, &authorize)?;
        assert!(!state.devices().is_empty());

        let assertion_signer = signing_key(0x88);
        let assertion_key = control_key(&assertion_signer);
        let action = IdentityAction::authorize_assertion_key(crate::AuthorizeAssertionKey::new(
            assertion_key,
        ));
        let authorize = ordinary_event(&state, action.clone(), &current_signer)?;
        let encoded = anchor_codec::encode(&authorize)?;
        let authorize = anchor_codec::decode::<SignedIdentityEvent>(&encoded)?;
        let state = apply_ordinary_event(&state, &authorize)?;
        let key_id = crate::derive_assertion_key_id(&assertion_key)?;
        assert_eq!(state.assertion_keys().get(&key_id), Some(&assertion_key));

        let duplicate = ordinary_event(&state, action, &current_signer)?;
        assert!(matches!(
            apply_ordinary_event(&state, &duplicate),
            Err(ApplyError::State(
                crate::IdentityStateError::AssertionKeyAlreadyAuthorized
            ))
        ));

        let new_commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x77])?)?;
        let rotation = RotateControl::new(next_control.clone(), new_commitment);
        let event = ordinary_event(
            &state,
            IdentityAction::rotate_control(rotation),
            &next_signer,
        )?;

        let next = apply_ordinary_event(&state, &event)?;

        assert_eq!(next.control(), &next_control);
        assert_eq!(*next.commitment(), new_commitment);
        assert!(next.devices().is_empty());
        assert_eq!(next.sequence(), Sequence::from_u64(3));
        assert!(next.assertion_keys().is_empty());
        let bytes = anchor_codec::encode(&next)?;
        assert_eq!(anchor_codec::decode::<IdentityState>(&bytes)?, next);

        let credential_revocation = IdentityAction::revoke_credential(
            crate::RevokeCredential::new(crate::CredentialHash::from_bytes([0x42; 32])),
        );
        for action in [credential_commitment(), credential_revocation.clone()] {
            let event = assertion_event(&next, action, &assertion_signer)?;
            assert!(matches!(
                apply_ordinary_event(&next, &event),
                Err(ApplyError::EventVerification(
                    EventVerificationError::AssertionKeyNotAuthorized
                ))
            ));
        }
        let cleanup = ordinary_event(&next, credential_revocation.clone(), &next_signer)?;
        apply_ordinary_event(&next, &cleanup)?;

        let authorize = ordinary_event(
            &next,
            IdentityAction::authorize_assertion_key(crate::AuthorizeAssertionKey::new(
                assertion_key,
            )),
            &next_signer,
        )?;
        let next = apply_ordinary_event(&next, &authorize)?;
        let revocation = assertion_event(&next, credential_revocation, &assertion_signer)?;
        let next = apply_ordinary_event(&next, &revocation)?;

        let action = IdentityAction::revoke_assertion_key(crate::RevokeAssertionKey::new(key_id));
        let unauthorized = ordinary_event(&next, action.clone(), &assertion_signer)?;
        assert!(matches!(
            apply_ordinary_event(&next, &unauthorized),
            Err(ApplyError::EventVerification(_))
        ));

        let revoke = ordinary_event(&next, action.clone(), &next_signer)?;
        let encoded = anchor_codec::encode(&revoke)?;
        let revoke = anchor_codec::decode::<SignedIdentityEvent>(&encoded)?;
        let revoked = apply_ordinary_event(&next, &revoke)?;
        assert!(revoked.assertion_keys().is_empty());

        let repeated = ordinary_event(&revoked, action, &next_signer)?;
        assert!(matches!(
            apply_ordinary_event(&revoked, &repeated),
            Err(ApplyError::AssertionKeyNotAuthorized)
        ));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_rotate_control_rejects_commitment_mismatch() -> Result<()> {
        let (_signer, state) = genesis_state(0x11)?;
        let unrelated_signer = signing_key(0x77);
        let unrelated_control = KeySet::new(1, vec![control_key(&unrelated_signer)])?;
        let new_commitment = derive_next_key_commitment(&dummy_keyset(1, &[0x88])?)?;
        let rotation = RotateControl::new(unrelated_control, new_commitment);
        let event = ordinary_event(
            &state,
            IdentityAction::rotate_control(rotation),
            &unrelated_signer,
        )?;

        let result = apply_ordinary_event(&state, &event);

        assert!(matches!(result, Err(ApplyError::CommitmentMismatch)));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_propagates_verification_failures() -> Result<()> {
        let (_signer, state) = genesis_state(0x11)?;
        let wrong_signer = signing_key(0x99);
        let event = ordinary_event(&state, IdentityAction::deactivate(), &wrong_signer)?;

        let result = apply_ordinary_event(&state, &event);

        assert!(matches!(
            result,
            Err(ApplyError::EventVerification(
                EventVerificationError::InvalidSignature { key_index: 0 }
            ))
        ));

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_commit_credential_advances_sequence_only() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let credential = crate::CredentialHash::from_bytes([0xbb; 32]);
        let event = ordinary_event(
            &state,
            IdentityAction::commit_credential(crate::CommitCredential::new(credential)),
            &signer,
        )?;

        let next = apply_ordinary_event(&state, &event)?;

        assert_eq!(next.sequence(), Sequence::from_u64(1));
        assert_eq!(next.control(), state.control());
        assert_eq!(next.commitment(), state.commitment());
        assert_eq!(next.devices(), state.devices());
        assert!(!next.is_deactivated());

        Ok(())
    }

    #[test]
    fn apply_ordinary_event_revoke_credential_advances_sequence_only() -> Result<()> {
        let (signer, state) = genesis_state(0x11)?;
        let credential = crate::CredentialHash::from_bytes([0xaa; 32]);
        let event = ordinary_event(
            &state,
            IdentityAction::revoke_credential(crate::RevokeCredential::new(credential)),
            &signer,
        )?;

        let next = apply_ordinary_event(&state, &event)?;

        assert_eq!(next.sequence(), Sequence::from_u64(1));
        assert_eq!(next.control(), state.control());
        assert_eq!(next.commitment(), state.commitment());
        assert_eq!(next.devices(), state.devices());
        assert!(!next.is_deactivated());

        Ok(())
    }
}
