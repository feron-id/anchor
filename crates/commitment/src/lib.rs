mod hasher;
mod height;

pub use hasher::LedgerHasher;
pub use height::Height;

pub type Jmt<'a, R> = jmt::JellyfishMerkleTree<'a, R, LedgerHasher>;

/// Derives the domain-separated credential status key.
pub fn credential_status_key(issuer_and_credential: &[u8; 64]) -> jmt::KeyHash {
    jmt::KeyHash(blake3::derive_key(
        "id.feron.anchor.commitment.credential-status.v0",
        issuer_and_credential,
    ))
}

/// Derives the credential signing-state key.
pub fn credential_signing_state_key(issuer_and_credential: &[u8; 64]) -> jmt::KeyHash {
    jmt::KeyHash(blake3::derive_key(
        "id.feron.anchor.commitment.credential-signing-state.v0",
        issuer_and_credential,
    ))
}
