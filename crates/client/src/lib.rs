mod error;
mod event;
mod history;
mod query;
mod rpc;
mod trusted;
mod verification;

pub use anchor_proof::CredentialStatus;
pub use error::{ClientError, RpcError, TrustedError, VerificationError};
pub use event::{
    EventRequest, InceptionRequest, authorize_assertion_key, authorize_device, commit_credential,
    commit_credential_with_assertion, deactivate, finish_event, finish_inception, inception,
    prepare_authorize_assertion_key, prepare_authorize_device, prepare_commit_credential,
    prepare_deactivate, prepare_inception, prepare_revoke_assertion_key, prepare_revoke_credential,
    prepare_revoke_device, prepare_rotate_control, revoke_assertion_key, revoke_credential,
    revoke_credential_with_assertion, revoke_device, rotate_control,
};
pub use history::{HistoryResult, history};
pub use query::{
    CredentialStatusResult, CredentialVerificationResult, QueryResult, query,
    query_credential_status, query_credential_verification,
};
pub use rpc::RpcClient;
pub use trusted::TrustedChain;
pub use verification::VerificationPolicy;
