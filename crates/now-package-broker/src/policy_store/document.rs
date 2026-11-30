//! What the policy file holds for the 2.0 endpoints.
//!
//! The storage observes the file once for both request encodings.
//! [`DocumentObservation`] is the part of that observation the 2.0 endpoints read, and [`DocumentView`] is what the
//! store publishes from it.

use std::sync::Arc;

use now_policy::PolicyDocument;
use now_policy_api::PolicyReadOnlyReason;
use now_policy_api::v2::{
    InvalidReason, PolicyError, PolicyErrorCode, PolicyManagement, PolicyPath, PolicyState, ReadOnlyReason, StoreToken,
};

use super::format_1::{Conversion, Converter};
use super::validation::DiskFailureReason;
use crate::v2::policy::AcceptedPolicy;

/// The part of a storage observation the 2.0 endpoints read.
pub(super) struct DocumentObservation {
    pub content: FileContent,
    /// Why a replacement cannot write the file, as far as the storage decides it.
    pub read_only_reason: Option<ReadOnlyReason>,
}

/// What the storage found at the policy path.
#[derive(Clone)]
pub(super) enum FileContent {
    /// No file exists.
    Missing,
    /// The storage could not read the file or does not rely on it.
    Unusable(InvalidReason),
    /// A valid 2.x document.
    Accepted(Arc<AcceptedPolicy>),
    /// A policy the 1.x reader accepted, with the text of the file.
    Format1(String),
    /// Neither, with the errors of the file read as a 2.x document.
    Invalid(Vec<PolicyError>),
}

impl DocumentObservation {
    /// The observation of a file the storage failed on for `reason`, before it read any content.
    pub(super) fn of_storage_failure(
        reason: DiskFailureReason,
        read_only_reason: Option<PolicyReadOnlyReason>,
    ) -> Self {
        let content = match reason {
            DiskFailureReason::Unreadable => FileContent::Unusable(InvalidReason::ReadFailed),
            DiskFailureReason::InsecureStorage => FileContent::Unusable(InvalidReason::InsecureStorage),
            DiskFailureReason::UnsupportedFormat => FileContent::Unusable(InvalidReason::UnsupportedPath),
            DiskFailureReason::WatcherUnavailable => FileContent::Unusable(InvalidReason::MonitoringUnavailable),
            // The 1.x reader gives these reasons for content it read, and content is classified where it is read.
            // A storage failure that carries one anyway has no content to report errors for.
            //
            // UNTESTED: the storage never fails with these reasons before it read the content, so no test decides what
            // this arm reports, and the wire contract has no `InvalidReason` for it.
            // A state from this arm would tell a client the file is an invalid document without having read it.
            // When the storage starts failing with one of these reasons, give it its own arm and a contract value.
            DiskFailureReason::MalformedContent | DiskFailureReason::FailedSemanticValidation => {
                FileContent::Invalid(vec![PolicyError {
                    code: PolicyErrorCode::MalformedDocument,
                    pointer: String::new(),
                }])
            }
        };

        Self {
            content,
            read_only_reason: self::read_only_reason(read_only_reason),
        }
    }
}

/// Returns the reason a replacement cannot write the file for the reason the storage gives the 1.x endpoints.
pub(super) fn read_only_reason(reason: Option<PolicyReadOnlyReason>) -> Option<ReadOnlyReason> {
    Some(match reason? {
        // UNTESTED: only the store gives `ManagementDisabled`, once it stopped watching the file, and the state of an
        // unwatched file already gets `MonitoringUnavailable` from `DocumentView::management`, whatever this arm
        // returns.
        // The one test of this arm uses a storage that gives the reason for a watched file, which no storage does, so
        // no test decides what a client reads through this arm in a flow the broker has.
        // When a storage starts giving this reason for a watched file, check its contract value before relying on
        // this arm.
        PolicyReadOnlyReason::ManagementDisabled => ReadOnlyReason::MonitoringUnavailable,
        PolicyReadOnlyReason::UnsupportedFormat => ReadOnlyReason::UnsupportedPath,
        // UNTESTED: the storage never gives `PathNotConfigured`, because the broker always reads a path, so no test
        // decides what this arm reports, and the wire contract has no `ReadOnlyReason` for a broker without a path.
        // A state from this arm would name a reason that is not why the file cannot be written.
        // When the storage starts giving this reason, decide its contract value before relying on this arm.
        PolicyReadOnlyReason::PathNotConfigured => ReadOnlyReason::UnsupportedPath,
        PolicyReadOnlyReason::UnsafePath => ReadOnlyReason::UnsafePath,
        PolicyReadOnlyReason::InsufficientPermissions => ReadOnlyReason::InsufficientPermissions,
        PolicyReadOnlyReason::UnsupportedFileSystem => ReadOnlyReason::UnsupportedFileSystem,
    })
}

/// The state of the policy file as the 2.0 endpoints report it, with the accepted policy when there is one.
pub(super) struct DocumentView {
    pub state: DocumentState,
    /// Why a replacement cannot write the file, as far as the storage decides it.
    pub read_only_reason: Option<ReadOnlyReason>,
}

pub(super) enum DocumentState {
    Active {
        policy: Arc<AcceptedPolicy>,
        /// The text of the policy file, which is not the text of `policy` when the policy was converted.
        document: String,
    },
    Missing,
    /// The file is not a valid policy document, for these errors, of which there is at least one.
    InvalidDocument(Vec<PolicyError>),
    /// The file is invalid for a reason other than `InvalidDocument`.
    Unusable(InvalidReason),
}

impl DocumentView {
    /// Builds the view of an observation.
    ///
    /// `format_1` is the policy the 1.x reader accepted from the same file, which `convert` turns into the accepted
    /// policy or refuses.
    pub(super) fn from_observation(
        observation: DocumentObservation,
        format_1: Option<&PolicyDocument>,
        convert: Converter,
    ) -> Self {
        let state = match observation.content {
            FileContent::Missing => DocumentState::Missing,
            FileContent::Unusable(reason) => DocumentState::Unusable(reason),
            FileContent::Accepted(policy) => DocumentState::Active {
                document: policy.document().to_owned(),
                policy,
            },
            FileContent::Invalid(errors) => DocumentState::InvalidDocument(errors),
            FileContent::Format1(text) => match format_1.and_then(|policy| converted(policy, convert)) {
                Some(policy) => DocumentState::Active {
                    policy: Arc::new(policy),
                    document: text,
                },
                None => DocumentState::Unusable(InvalidReason::Unconvertible),
            },
        };

        Self {
            state,
            read_only_reason: observation.read_only_reason,
        }
    }

    /// Returns the accepted policy, which the broker holds exactly when the state is `Active`.
    pub(super) fn accepted(&self) -> Option<&Arc<AcceptedPolicy>> {
        match &self.state {
            DocumentState::Active { policy, .. } => Some(policy),
            DocumentState::Missing | DocumentState::InvalidDocument(_) | DocumentState::Unusable(_) => None,
        }
    }

    /// Returns the policy management state of this view.
    ///
    /// `watched` is whether the broker watches the file for changes, without which no replacement writes it.
    pub(super) fn management(&self, path: PolicyPath, store_token: StoreToken, watched: bool) -> PolicyManagement {
        let mut management = PolicyManagement {
            state: PolicyState::Missing,
            path,
            store_token,
            read_only_reason: if watched {
                self.read_only_reason
            } else {
                Some(ReadOnlyReason::MonitoringUnavailable)
            },
            document: None,
            invalid_reason: None,
            errors: None,
        };

        match &self.state {
            DocumentState::Active { document, .. } => {
                management.state = PolicyState::Active;
                management.document = Some(document.clone());
            }
            DocumentState::Missing => {}
            DocumentState::InvalidDocument(errors) => {
                management.state = PolicyState::Invalid;
                management.invalid_reason = Some(InvalidReason::InvalidDocument);
                management.errors = Some(errors.clone());
            }
            DocumentState::Unusable(reason) => {
                management.state = PolicyState::Invalid;
                management.invalid_reason = Some(*reason);
            }
        }

        management
    }
}

/// Converts a 1.x policy and reads the result as the text of a 2.x policy file.
///
/// A conversion whose document is not valid is no exact conversion, so it is refused like any other.
/// A refusal is logged here, where the store builds a view: when it loads the file, and each time what it observes of
/// the file differs from what it last published, in content, identity, security, or whether the file can be written.
/// A change of security or of write capability therefore logs the refusal of unchanged bytes again.
/// Reading the state builds no view, so it logs nothing.
fn converted(policy: &PolicyDocument, convert: Converter) -> Option<AcceptedPolicy> {
    let Ok(Conversion { document, differences }) = convert(policy) else {
        tracing::warn!(
            policy_id = %policy.metadata.id.0,
            revision = policy.metadata.revision,
            "Refused the 1.x policy file for the 2.0 endpoints, because it has no exact conversion"
        );
        return None;
    };

    let accepted = match AcceptedPolicy::from_bytes(document.as_bytes()) {
        Ok(accepted) => accepted,
        Err(errors) => {
            tracing::warn!(?errors, "Converted 1.x policy is not a valid policy document");
            return None;
        }
    };

    for difference in differences {
        tracing::warn!(%difference, "Converted policy differs from the 1.x policy file");
    }

    Some(accepted)
}
