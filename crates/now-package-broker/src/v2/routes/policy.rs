//! The endpoints that read, check and replace the policy file ([§management], [§validation], [§replacement]).
//!
//! [§management]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#management
//! [§validation]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#validation
//! [§replacement]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#replacement

use axum::http::StatusCode;
use axum::response::Response;
use now_policy_api::v2;
use tracing::error;

use super::{Connection, error_body, error_response, internal_error, internal_error_response, json};
use crate::policy_store::DocumentReplacement;
use crate::v2::wire;

impl Connection {
    /// Reports the policy management state of the broker ([§management]).
    ///
    /// [§management]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#management
    pub(super) fn management(&self) -> Response {
        match self.state.policy_store.policy_management() {
            Ok(management) => json(StatusCode::OK, &v2::ManagementResponse { management }),
            Err(error) => internal_error(&error),
        }
    }

    /// Replaces the policy file with the document of `request`, when nothing refuses it ([§replacement]).
    ///
    /// [§replacement]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#replacement
    ///
    /// The attempt is recorded once the store can decide the request, and the store records its result.
    pub(super) async fn replace(&self, request: &v2::ReplacementRequest) -> Response {
        let replacement = self
            .state
            .policy_store
            .replace_document(&request.expected_store_token, &request.document, || {
                self.begin_replacement_audit()
            })
            .await;

        match replacement {
            Ok(DocumentReplacement::StaleStoreToken(management)) => policy_state_error(
                v2::ErrorCode::StaleStoreToken,
                management,
                "the expected store token is not the current store token",
            ),
            Ok(DocumentReplacement::PolicyNotWritable(management)) => policy_state_error(
                v2::ErrorCode::PolicyNotWritable,
                management,
                "the broker cannot write the policy file",
            ),
            Ok(DocumentReplacement::InvalidPolicy(errors)) => {
                error_body(&wire::invalid_policy(errors, "the document is not a valid policy"))
            }
            Ok(DocumentReplacement::RevisionNotHigher(management)) => policy_state_error(
                v2::ErrorCode::RevisionNotHigher,
                management,
                "the revision of the document is not higher than that of the accepted policy with the same id",
            ),
            Ok(DocumentReplacement::PersistenceFailed) => error_response(
                v2::ErrorCode::PersistenceFailed,
                "the broker failed to write the policy file",
            ),
            Ok(DocumentReplacement::ActivationFailed(management)) => policy_state_error(
                v2::ErrorCode::ActivationFailed,
                management,
                "the broker wrote the policy file and does not hold the document as its accepted policy",
            ),
            Ok(DocumentReplacement::Replaced(management)) => {
                json(StatusCode::OK, &v2::ReplacementResponse { management })
            }
            Err(error) => {
                // UNTESTED: A replacement the policy store fails to decide names its client and the failure in the log.
                // The store fails before the attempt is recorded, so this line is the only trace of who asked, and
                // nothing else logs the error.
                // When this changes, check that every failure of `replace_document` still comes before its attempt is
                // recorded, and that the line keeps the SID and the executable of the client and the error of the
                // store.
                error!(
                    user_sid = %self.client.user_sid(),
                    executable = %self.client.executable_path().display(),
                    error = format!("{error:#}"),
                    "Failed to decide a policy replacement"
                );
                internal_error_response()
            }
        }
    }
}

/// Reports the policy errors of a document, and reads and changes nothing the broker stores ([§validation]).
///
/// [§validation]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#validation
pub(super) fn validate(request: &v2::ValidationRequest) -> Response {
    let errors = crate::v2::policy::validate(request.document.as_bytes());

    json(StatusCode::OK, &v2::ValidationResponse { errors })
}

fn policy_state_error(code: v2::ErrorCode, management: v2::PolicyManagement, text: &str) -> Response {
    error_body(&wire::policy_state_error(code, management, text))
}
