use anchor_codec::decode;
use anchor_identity::{CredentialHash, IdentityId, IdentityState};
use anchor_proof::{
    CredentialSigningStateProof, CredentialStatus, CredentialStatusProof, CredentialStatusQuery,
    IdentityStateProof,
};
use jmt::RootHash;
use tendermint::block::signed_header::SignedHeader;

use crate::{
    ClientError, RpcClient, TrustedChain, VerificationPolicy,
    rpc::{AbciQueryResponse, CredentialVerificationResponses},
    verification::verify_signed_header,
};

pub struct QueryResult {
    pub height: u64,
    pub state: Option<IdentityState>,
}

/// Credential status at a verified height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialStatusResult {
    pub height: u64,
    pub status: CredentialStatus,
}

/// Signing evidence for a credential and issuer active at the verified height.
#[derive(Debug)]
pub struct CredentialVerificationResult {
    pub height: u64,
    /// Issuer state immediately before the first commitment.
    pub signing_state: IdentityState,
}

/// Queries an identity's state at the latest verifiable height, verifying the signed header and
/// Merkle proof. The queried height trails the signed header by one block, since a header's
/// app_hash commits to the state after the *previous* block.
pub async fn query(
    client: &RpcClient,
    trusted: &TrustedChain,
    policy: &VerificationPolicy,
    id: IdentityId,
) -> Result<QueryResult, ClientError> {
    let (signed_header, response) = client
        .identity_state_at_latest_verifiable_height(id.to_bytes())
        .await?;

    let root = verified_root(trusted, policy, &signed_header)?;

    Ok(QueryResult {
        height: response.height,
        state: verify_identity_response(root, id, &response)?,
    })
}

/// Verifies credential status at the height committed by the endpoint's signed header.
pub async fn query_credential_status(
    client: &RpcClient,
    trusted: &TrustedChain,
    policy: &VerificationPolicy,
    issuer: IdentityId,
    credential: CredentialHash,
) -> Result<CredentialStatusResult, ClientError> {
    let query = CredentialStatusQuery::new(issuer, credential);
    let (signed_header, response) = client
        .credential_status_at_latest_verifiable_height(query)
        .await?;
    let root = verified_root(trusted, policy, &signed_header)?;

    Ok(CredentialStatusResult {
        height: response.height,
        status: verify_credential_status_response(root, query, &response)?,
    })
}

/// Verifies credential status, issuer activity, and signing state against one signed header.
/// Activity applies at the returned height, subject to the header freshness policy.
pub async fn query_credential_verification(
    client: &RpcClient,
    trusted: &TrustedChain,
    policy: &VerificationPolicy,
    issuer: IdentityId,
    credential: CredentialHash,
) -> Result<CredentialVerificationResult, ClientError> {
    let query = CredentialStatusQuery::new(issuer, credential);
    let responses = client
        .credential_verification_at_latest_verifiable_height(issuer.to_bytes(), query)
        .await?;
    let root = verified_root(trusted, policy, &responses.header)?;

    verify_credential_responses(root, issuer, query, &responses)
}

fn verify_credential_responses(
    root: RootHash,
    issuer: IdentityId,
    query: CredentialStatusQuery,
    responses: &CredentialVerificationResponses,
) -> Result<CredentialVerificationResult, ClientError> {
    match verify_credential_status_response(root, query, &responses.status)? {
        CredentialStatus::Active => {}
        CredentialStatus::Revoked => return Err(ClientError::RevokedCredential),
        CredentialStatus::Unknown => return Err(ClientError::UncommittedCredential),
    }

    let issuer_state = verify_identity_response(root, issuer, &responses.issuer_state)?
        .ok_or(ClientError::UnknownIdentity(issuer))?;
    if issuer_state.is_deactivated() {
        return Err(ClientError::DeactivatedCredentialIssuer);
    }

    let response = &responses.signing_state;
    let signing_state = CredentialSigningStateProof::from_bytes(response_proof(response)?)?
        .verify(root, query, &response.value)?
        .ok_or(ClientError::MissingCredentialSigningState)?;

    Ok(CredentialVerificationResult {
        height: response.height,
        signing_state,
    })
}

fn verify_identity_response(
    root: RootHash,
    id: IdentityId,
    response: &AbciQueryResponse,
) -> Result<Option<IdentityState>, ClientError> {
    let proof = IdentityStateProof::from_bytes(response_proof(response)?)?;
    if response.value.is_empty() {
        proof.verify_nonexistence(root, id)?;
        return Ok(None);
    }

    let state = decode::<IdentityState>(&response.value)?;
    proof.verify_existence(root, id, &state)?;

    Ok(Some(state))
}

fn verify_credential_status_response(
    root: RootHash,
    query: CredentialStatusQuery,
    response: &AbciQueryResponse,
) -> Result<CredentialStatus, ClientError> {
    let proof = CredentialStatusProof::from_bytes(response_proof(response)?)?;

    Ok(proof.verify(root, query, &response.value)?)
}

fn response_proof(response: &AbciQueryResponse) -> Result<&[u8], ClientError> {
    if response.code != 0 {
        return Err(ClientError::QueryFailed(response.log.clone()));
    }

    response.proof.as_deref().ok_or(ClientError::MissingProof)
}

fn verified_root(
    trusted: &TrustedChain,
    policy: &VerificationPolicy,
    signed_header: &SignedHeader,
) -> Result<RootHash, ClientError> {
    let app_hash = verify_signed_header(trusted, policy, signed_header, tendermint::Time::now())?;
    let bytes = app_hash.as_bytes();
    let root: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClientError::InvalidAppHashLength {
            actual: bytes.len(),
        })?;
    Ok(RootHash::from(root))
}

pub(crate) async fn fetch_state_unverified(
    client: &RpcClient,
    id: IdentityId,
) -> Result<Option<IdentityState>, ClientError> {
    let response = client.abci_query(id.to_bytes(), 0, false).await?;

    if response.code != 0 {
        return Err(ClientError::QueryFailed(response.log));
    }

    if response.value.is_empty() {
        return Ok(None);
    }

    Ok(Some(decode::<IdentityState>(&response.value)?))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anchor_codec::encode;
    use anchor_codec::hex;
    use anchor_commitment::Jmt;
    use anchor_identity::apply_ordinary_event;
    use anchor_testing::{deactivate_event, genesis_state, signing_key};
    use anyhow::Result;
    use jmt::{KeyHash, mock::MockTreeStore};
    use mockito::{Matcher, Server};
    use serde_json::json;

    use super::*;

    #[test]
    fn credential_verification_requires_an_issuer_active_under_the_same_root() -> Result<()> {
        let signer = signing_key(0x11);
        let state = genesis_state(&signer, 0x22)?;
        let deactivated = apply_ordinary_event(&state, &deactivate_event(&state, &signer)?)?;
        let issuer = *state.id();
        let issuer_key = KeyHash(issuer.to_bytes());
        let query = CredentialStatusQuery::new(issuer, CredentialHash::from_bytes([0x42; 32]));
        let store = MockTreeStore::new(true);
        let tree = Jmt::new(&store);
        let (active_root, batch) = tree.put_value_set(
            [
                (issuer_key, Some(encode(&state)?)),
                (query.signing_state_key(), Some(encode(&state)?)),
                (query.key(), Some(CredentialStatus::Active.value().to_vec())),
            ],
            0,
        )?;
        store.write_tree_update_batch(batch)?;
        let (deactivated_root, batch) =
            tree.put_value_set([(issuer_key, Some(encode(&deactivated)?))], 1)?;
        store.write_tree_update_batch(batch)?;

        let response = |key, version| -> Result<AbciQueryResponse> {
            let (value, proof) = tree.get_with_proof(key, version)?;
            Ok(AbciQueryResponse {
                code: 0,
                log: String::new(),
                value: value.expect("test leaf"),
                proof: Some(CredentialSigningStateProof::new(proof).to_bytes()?),
                height: version,
            })
        };
        let responses = |height| -> Result<CredentialVerificationResponses> {
            Ok(CredentialVerificationResponses {
                header: serde_json::from_str(include_str!("../../../vectors/signed-header.json"))?,
                status: response(query.key(), height)?,
                signing_state: response(query.signing_state_key(), height)?,
                issuer_state: response(issuer_key, height)?,
            })
        };

        let active = responses(0)?;
        let verified = verify_credential_responses(active_root, issuer, query, &active)?;
        assert_eq!(verified.signing_state, state);
        let mut deactivated = responses(1)?;
        assert!(matches!(
            verify_credential_responses(deactivated_root, issuer, query, &deactivated),
            Err(ClientError::DeactivatedCredentialIssuer)
        ));
        deactivated.issuer_state = active.issuer_state;
        assert!(matches!(
            verify_credential_responses(deactivated_root, issuer, query, &deactivated),
            Err(ClientError::Proof(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn credential_status_requires_a_proof_at_the_signed_state_height() -> Result<()> {
        let mut server = Server::new_async().await;
        let header_json: serde_json::Value =
            serde_json::from_str(include_str!("../../../vectors/signed-header.json"))?;
        let header: SignedHeader = serde_json::from_value(header_json.clone())?;
        let height = header.header.height.value() - 1;
        let issuer = IdentityId::from_bytes([0x11; 32]);
        let credential = CredentialHash::from_bytes([0x22; 32]);
        let data = [issuer.as_bytes().as_slice(), credential.as_bytes()].concat();
        let trusted =
            TrustedChain::from_genesis_json(include_str!("../../../vectors/devnet-genesis.json"))?;
        let policy = VerificationPolicy {
            max_header_age: Duration::from_secs(100 * 365 * 24 * 60 * 60),
            max_clock_drift: Duration::from_secs(5),
        };
        let commit = server
            .mock("GET", "/commit")
            .with_body(json!({ "result": { "signed_header": header_json } }).to_string())
            .create_async()
            .await;
        let query = server
            .mock("GET", "/abci_query")
            .match_query(Matcher::AllOf(vec![
                Matcher::UrlEncoded("path".into(), "\"/credential/status\"".into()),
                Matcher::UrlEncoded("data".into(), format!("0x{}", hex::encode(&data))),
                Matcher::UrlEncoded("height".into(), height.to_string()),
                Matcher::UrlEncoded("prove".into(), "true".into()),
            ]))
            .with_body(
                json!({ "result": { "response": { "code": 0, "height": height.to_string() } } })
                    .to_string(),
            )
            .create_async()
            .await;

        let client = RpcClient::new(server.url());
        let result = query_credential_status(&client, &trusted, &policy, issuer, credential).await;
        assert!(matches!(result, Err(ClientError::MissingProof)));
        commit.assert_async().await;
        query.assert_async().await;
        Ok(())
    }
}
