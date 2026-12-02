use anchor_codec::decode_list;
use anchor_identity::{
    IdentityId, IdentityState, Sequence, SignedIdentityEvent, apply_inception, apply_ordinary_event,
};

use crate::{ClientError, RpcClient, TrustedChain, VerificationPolicy, query};

const HISTORY_PAGE_SIZE: u32 = 64;

pub struct HistoryResult {
    pub height: u64,
    pub state: IdentityState,
    pub events: Vec<SignedIdentityEvent>,
}

/// Fetches and replays an identity's complete signed event history, verifying it matches the
/// proven current state. Individual events aren't Merkle-proven on their own; trust comes from
/// the replay landing exactly on the state `query` already verified.
pub async fn history(
    client: &RpcClient,
    trusted: &TrustedChain,
    policy: &VerificationPolicy,
    id: IdentityId,
) -> Result<HistoryResult, ClientError> {
    let current = query(client, trusted, policy, id).await?;
    let expected = current.state.ok_or(ClientError::UnknownIdentity(id))?;
    let event_count = expected
        .sequence()
        .as_u64()
        .checked_add(1)
        .ok_or(ClientError::SequenceExhausted)?;
    let mut events = Vec::new();

    while (events.len() as u64) < event_count {
        let from = events.len() as u64;
        let remaining = event_count - from;
        let limit = remaining.min(u64::from(HISTORY_PAGE_SIZE)) as u32;
        let response = client.abci_history(id.to_bytes(), from, limit).await?;

        if response.code != 0 {
            return Err(ClientError::QueryFailed(response.log));
        }

        let page = decode_list::<SignedIdentityEvent>(&response.value, HISTORY_PAGE_SIZE as usize)?;

        if page.is_empty() {
            return Err(ClientError::IncompleteHistory {
                expected: event_count,
                actual: events.len() as u64,
            });
        }

        events.extend(page);
    }

    if events.len() as u64 != event_count {
        return Err(ClientError::IncompleteHistory {
            expected: event_count,
            actual: events.len() as u64,
        });
    }

    verify_complete_history(id, &expected, &events)?;

    Ok(HistoryResult {
        height: current.height,
        state: expected,
        events,
    })
}

fn verify_complete_history(
    id: IdentityId,
    expected: &IdentityState,
    events: &[SignedIdentityEvent],
) -> Result<(), ClientError> {
    let Some(inception) = events.first() else {
        return Err(ClientError::IncompleteHistory {
            expected: expected.sequence().as_u64().saturating_add(1),
            actual: 0,
        });
    };

    let mut replayed =
        apply_inception(inception).map_err(|source| ClientError::InvalidHistory {
            sequence: Sequence::ZERO,
            source,
        })?;

    if replayed.id() != &id {
        return Err(ClientError::HistoryIdentityMismatch);
    }

    for event in &events[1..] {
        let sequence = event
            .as_ordinary()
            .map(|signed| signed.event().sequence())
            .unwrap_or(Sequence::ZERO);

        replayed = apply_ordinary_event(&replayed, event)
            .map_err(|source| ClientError::InvalidHistory { sequence, source })?;
    }

    if replayed != *expected {
        return Err(ClientError::HistoryStateMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use anchor_codec::{decode, encode};
    use anchor_identity::{
        ApplyError, AuthorizeAssertionKey, CommitCredential, CredentialHash, EventAuthorization,
        EventVerificationError, IdentityAction, IdentityEvent, RevokeAssertionKey,
        SignedOrdinaryEvent, derive_assertion_key_id, derive_event_signature_target,
    };
    use anchor_testing::{control_key, inception_event, sign, signing_key};
    use anyhow::{Context, Result};

    use super::*;

    #[test]
    fn replay_checks_assertion_authorization_at_each_event() -> Result<()> {
        let control = signing_key(0x11);
        let assertion = signing_key(0x33);
        let public_key = control_key(&assertion);
        let key_id = derive_assertion_key_id(&public_key)?;
        let (inception, id) = inception_event(&control, 0x22)?;
        let genesis = apply_inception(&inception)?;

        let next_event = |state: &IdentityState, action| -> Result<_> {
            let sequence = state
                .sequence()
                .checked_next()
                .context("sequence exhausted")?;
            Ok(IdentityEvent::new(
                id,
                sequence,
                *state.latest_event(),
                action,
            ))
        };
        let control_event = |state, action| -> Result<_> {
            let event = next_event(state, action)?;
            let target = derive_event_signature_target(&event)?;
            let signed = SignedOrdinaryEvent::new_control(
                event,
                vec![sign(0, &control, target.as_bytes())],
            )?;
            Ok(SignedIdentityEvent::ordinary(signed))
        };
        let assertion_commitment = |state| -> Result<_> {
            let action = IdentityAction::commit_credential(CommitCredential::new(
                CredentialHash::from_bytes([0x44; 32]),
            ));
            let event = next_event(state, action)?;
            let target = derive_event_signature_target(&event)?;
            let signature = *sign(0, &assertion, target.as_bytes()).signature();
            let signed = SignedOrdinaryEvent::new(
                event,
                EventAuthorization::Assertion { key_id, signature },
            )?;
            let bytes = encode(&SignedIdentityEvent::ordinary(signed))?;
            Ok(decode::<SignedIdentityEvent>(&bytes)?)
        };

        let authorize = control_event(
            &genesis,
            IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(public_key)),
        )?;
        let active = apply_ordinary_event(&genesis, &authorize)?;
        let commit = assertion_commitment(&active)?;
        let committed = apply_ordinary_event(&active, &commit)?;
        let revoke = control_event(
            &committed,
            IdentityAction::revoke_assertion_key(RevokeAssertionKey::new(key_id)),
        )?;
        let revoked = apply_ordinary_event(&committed, &revoke)?;
        let mut events = vec![inception, authorize, commit, revoke];
        verify_complete_history(id, &revoked, &events)?;

        events.push(assertion_commitment(&revoked)?);
        assert!(matches!(
            verify_complete_history(id, &revoked, &events),
            Err(ClientError::InvalidHistory {
                sequence,
                source: ApplyError::EventVerification(EventVerificationError::AssertionKeyNotAuthorized),
            }) if sequence == Sequence::from_u64(4)
        ));
        Ok(())
    }
}
