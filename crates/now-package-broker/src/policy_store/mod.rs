//! Serialized policy management, validation, persistence, and reload.
//! Store tokens serialize API writers and reloads.
//! Retained handles and conditional handle-relative publication preserve privileged out-of-band writes.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::Context as _;
use chrono::Utc;
use now_policy::PolicyDocument;
use now_policy_api::{
    API_VERSION_STR, ErrorCode, ErrorResponse, ErrorResponseKind, InvalidPolicyDiagnostics, PolicyConfigurationSource,
    PolicyConflictHandling, PolicyManagementSnapshot, PolicyManagementState, PolicyReadOnlyReason,
    PolicyReplacementOperation, PolicyReplacementRequest, PolicyStoreToken, PolicyValidationResult,
    PolicyWriteCapability, ServerContext, Transport, v2,
};

use self::document::{DocumentObservation, DocumentState, DocumentView, FileContent};
use crate::v2::policy::AcceptedPolicy;

mod document;
#[cfg(test)]
mod document_tests;
mod format_1;
mod receipt;
mod validation;
mod windows;

#[derive(Clone, Copy, Debug)]
pub enum ReloadCause {
    ExternalChange,
}

type DiskFingerprint = windows::DiskFingerprint;
type Observation = windows::DiskObservation;
type PersistedPolicy = windows::PersistedPolicy;
type WriteFailure = windows::WriteFailure;

trait PolicyStorage: Send + Sync {
    fn observe(&self, source: PolicyConfigurationSource, path: &Path) -> Observation;
    fn observe_for_write(&self, source: PolicyConfigurationSource, path: &Path) -> Observation {
        self.observe(source, path)
    }
    fn create(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure>;
    fn replace(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure>;
    /// Writes `bytes`, the text of a 2.x policy document, as the whole policy file, only while the file is as
    /// `observation` saw it, and returns the observation of what the file then holds.
    fn write_document(
        &self,
        source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<Observation, WriteFailure>;
}

struct FilePolicyStorage {
    probe_cache: windows::AtomicityProbeCache,
}

impl FilePolicyStorage {
    fn new() -> Self {
        Self {
            probe_cache: windows::AtomicityProbeCache::new(),
        }
    }
}

impl PolicyStorage for FilePolicyStorage {
    fn observe(&self, source: PolicyConfigurationSource, path: &Path) -> Observation {
        windows::observe(source, path, &self.probe_cache)
    }

    fn observe_for_write(&self, source: PolicyConfigurationSource, path: &Path) -> Observation {
        windows::observe_for_write(source, path, &self.probe_cache)
    }

    fn create(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        let hosting_dir = observation
            .hosting_dir
            .as_ref()
            .expect("writable observations retain the verified hosting directory");
        windows::atomic_create(
            hosting_dir,
            &observation.fingerprint,
            &observation.canonical_path,
            bytes,
        )?;
        self.authoritative_reobserve(configured_path, bytes)
    }

    fn replace(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        let hosting_dir = observation
            .hosting_dir
            .as_ref()
            .expect("writable observations retain the verified hosting directory");
        windows::atomic_replace(
            hosting_dir,
            observation.retained_target.take(),
            &observation.fingerprint,
            &observation.canonical_path,
            bytes,
        )?;
        self.authoritative_reobserve(configured_path, bytes)
    }

    // UNTESTED: a missing file is created without ever replacing one that appeared since, any other file is replaced
    // through the handle its observation retained, and the returned observation is read after the write, with the
    // configuration source of the store, which decides how the directory of the file is verified.
    // No test runs it, because writing needs a directory secured for the broker, and the storage doubles ignore the
    // source.
    // When changing it, check the first three against how `create` and `replace` write a 1.x policy, and that the
    // source reaches `windows::observe` unchanged.
    fn write_document(
        &self,
        source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<Observation, WriteFailure> {
        let hosting_dir = observation
            .hosting_dir
            .as_ref()
            .context("observation retained no hosting directory")
            .map_err(WriteFailure::PrePublication)?;
        if matches!(observation.document.content, FileContent::Missing) {
            windows::atomic_create_document(
                hosting_dir,
                &observation.fingerprint,
                &observation.canonical_path,
                bytes,
            )?;
        } else {
            windows::atomic_replace_document(
                hosting_dir,
                observation.retained_target.take(),
                &observation.fingerprint,
                &observation.canonical_path,
                bytes,
            )?;
        }
        Ok(windows::observe(source, configured_path, &self.probe_cache))
    }
}

impl FilePolicyStorage {
    fn authoritative_reobserve(
        &self,
        configured_path: &Path,
        expected_bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        let observation = windows::observe(
            PolicyConfigurationSource::ConfiguredPath,
            configured_path,
            &self.probe_cache,
        );
        let policy = observation
            .policy
            .ok_or_else(|| WriteFailure::PostPublication(anyhow::anyhow!("published policy failed re-observation")))?;
        let expected: serde_json::Value =
            serde_json::from_slice(expected_bytes).map_err(|error| WriteFailure::PostPublication(error.into()))?;
        if serde_json::to_value(&policy).map_err(|error| WriteFailure::PostPublication(error.into()))? != expected {
            return Err(WriteFailure::PostPublication(anyhow::anyhow!(
                "re-observed policy does not match the committed document"
            )));
        }
        Ok(PersistedPolicy {
            policy,
            fingerprint: observation.fingerprint,
            write_capability: observation.write_capability,
            read_only_reason: observation.read_only_reason,
            canonical_path: observation.canonical_path,
        })
    }
}

struct Snapshot {
    state: PolicyManagementState,
    policy: Option<Arc<PolicyDocument>>,
    invalid_diagnostics: Option<InvalidPolicyDiagnostics>,
    write_capability: PolicyWriteCapability,
    read_only_reason: Option<PolicyReadOnlyReason>,
    configured_path: PathBuf,
    /// INVARIANT: A hyphenated UUID: 36 ASCII hexadecimal digits and hyphens, the first of them a hexadecimal digit.
    store_token: PolicyStoreToken,
    fingerprint: DiskFingerprint,
    /// What the same observation holds for the 2.0 endpoints.
    document: DocumentView,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Monitoring {
    Initializing,
    Available,
    Unavailable,
}

#[derive(Debug)]
pub struct ReplaceSuccess {
    pub policy: PolicyDocument,
    pub validation: PolicyValidationResult,
    pub management: PolicyManagementSnapshot,
}

/// The outcome of a policy replacement of the 2.0 encoding, in the order the wire contract decides them.
///
/// An outcome carries the policy management state after the request when its response does.
#[derive(Debug)]
pub enum DocumentReplacement {
    StaleStoreToken(v2::PolicyManagement),
    PolicyNotWritable(v2::PolicyManagement),
    /// The document is not valid, for these errors, of which there is at least one.
    InvalidPolicy(Vec<v2::PolicyError>),
    RevisionNotHigher(v2::PolicyManagement),
    PersistenceFailed,
    ActivationFailed(v2::PolicyManagement),
    Replaced(v2::PolicyManagement),
}

pub struct PolicyStore {
    configured_path: PathBuf,
    source: PolicyConfigurationSource,
    snapshot: RwLock<Arc<Snapshot>>,
    writer: tokio::sync::Mutex<Monitoring>,
    /// Whether the store watches the policy file for changes, which is when `writer` holds [`Monitoring::Available`].
    ///
    /// Written only while `writer` is locked, and kept apart from it so reading the management state never waits for
    /// a write.
    watched: std::sync::atomic::AtomicBool,
    storage: Arc<dyn PolicyStorage>,
    receipt_key: receipt::ReceiptKey,
    /// The path of the policy file as a policy management state carries it, or why no state can carry it.
    document_path: Result<v2::PolicyPath, v2::ValueError>,
    /// Converts the policy of a 1.x policy file for the 2.0 endpoints.
    converter: format_1::Converter,
}

impl PolicyStore {
    pub fn load(configured_path: Option<PathBuf>) -> Arc<Self> {
        Self::load_with_storage(
            configured_path,
            Arc::new(FilePolicyStorage::new()),
            Monitoring::Initializing,
        )
    }

    fn load_with_storage(
        configured_path: Option<PathBuf>,
        storage: Arc<dyn PolicyStorage>,
        monitoring: Monitoring,
    ) -> Arc<Self> {
        Self::load_with_converter(configured_path, storage, monitoring, format_1::convert)
    }

    fn load_with_converter(
        configured_path: Option<PathBuf>,
        storage: Arc<dyn PolicyStorage>,
        monitoring: Monitoring,
        converter: format_1::Converter,
    ) -> Arc<Self> {
        let (configured_path, source) = match configured_path {
            Some(path) => (path, PolicyConfigurationSource::ConfiguredPath),
            None => (
                crate::policy_loader::default_policy_path(),
                PolicyConfigurationSource::DefaultPath,
            ),
        };
        let observation = storage.observe(source, &configured_path);
        let snapshot = Arc::new(snapshot_from_observation(observation, random_store_token(), converter));
        Arc::new(Self {
            document_path: v2::PolicyPath::parse(&configured_path.display().to_string()),
            configured_path,
            source,
            snapshot: RwLock::new(snapshot),
            writer: tokio::sync::Mutex::new(monitoring),
            watched: std::sync::atomic::AtomicBool::new(monitoring == Monitoring::Available),
            storage,
            receipt_key: receipt::ReceiptKey::generate(),
            converter,
        })
    }

    fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.snapshot.read().expect("policy store snapshot lock poisoned"))
    }

    pub fn active_policy(&self) -> Option<Arc<PolicyDocument>> {
        self.snapshot().policy.clone()
    }

    pub fn management_snapshot(&self) -> PolicyManagementSnapshot {
        let snapshot = self.snapshot();
        management_from_snapshot(&snapshot, self.source)
    }

    /// Returns the accepted policy the 2.0 endpoints evaluate requests against, which the store holds exactly when
    /// the state of [`Self::policy_management`] is `Active`.
    pub fn accepted_policy(&self) -> Option<Arc<AcceptedPolicy>> {
        self.snapshot().document.accepted().cloned()
    }

    /// Returns the policy management state the 2.0 endpoints report.
    ///
    /// Fails when the path of the policy file is empty or longer than the wire contract lets a path be, because no
    /// policy management state can carry it.
    pub fn policy_management(&self) -> Result<v2::PolicyManagement, v2::ValueError> {
        Ok(self.management_of(&self.snapshot(), self.document_path.clone()?))
    }

    fn management_of(&self, snapshot: &Snapshot, path: v2::PolicyPath) -> v2::PolicyManagement {
        // The store token of a snapshot is a hyphenated UUID, which has the length and the characters of a store token.
        let store_token =
            v2::StoreToken::parse(snapshot.store_token.as_ref()).expect("a hyphenated UUID is a store token");
        snapshot.document.management(
            path,
            store_token,
            self.watched.load(std::sync::atomic::Ordering::Acquire),
        )
    }

    fn observe_storage(&self, retain_for_write: bool) -> (PathBuf, Observation) {
        let path = self.configured_path.clone();
        let observation = if retain_for_write {
            self.storage.observe_for_write(self.source, &path)
        } else {
            self.storage.observe(self.source, &path)
        };
        (path, observation)
    }

    pub(crate) fn watched_path(&self) -> PathBuf {
        self.snapshot().configured_path.clone()
    }

    pub fn validate_draft(&self, raw: &serde_json::Value) -> PolicyValidationResult {
        let mut result = validation::validate_draft(raw);
        if let Some(draft) = &result.canonical_draft {
            result.validation_receipt = Some(self.receipt_key.issue(
                &result.validator_version,
                draft,
                &result.findings,
            ));
        }
        result
    }

    pub async fn reload_from_disk(&self, cause: ReloadCause) -> PolicyManagementSnapshot {
        let monitoring = self.writer.lock().await;
        if *monitoring != Monitoring::Available {
            return self.management_snapshot();
        }
        let (_, observation) = self.observe_storage(false);
        let management = self.publish_external_observation(observation);
        tracing::info!(?cause, state = ?management.state, "Reloaded package broker policy");
        management
    }

    pub(crate) async fn mark_monitoring_ready(&self) -> PolicyManagementSnapshot {
        let mut monitoring = self.writer.lock().await;
        if *monitoring != Monitoring::Initializing {
            return self.management_snapshot();
        }
        // The watcher reports ready after the provisional load, so a policy that changed in between
        // is an external change and must be audited as one.
        let (_, observation) = self.observe_storage(false);
        let management = self.publish_external_observation(observation);
        *monitoring = Monitoring::Available;
        self.watched.store(true, std::sync::atomic::Ordering::Release);
        management
    }

    pub(crate) async fn mark_watcher_unavailable(&self) {
        let mut monitoring = self.writer.lock().await;
        *monitoring = Monitoring::Unavailable;
        self.watched.store(false, std::sync::atomic::Ordering::Release);
        let previous = self.snapshot();
        let observation = Observation {
            state: PolicyManagementState::Invalid,
            policy: None,
            invalid_diagnostics: Some(InvalidPolicyDiagnostics {
                diagnostics_version: API_VERSION_STR.into(),
                findings: vec![validation::disk_failure_finding(
                    validation::DiskFailureReason::WatcherUnavailable,
                )],
            }),
            write_capability: PolicyWriteCapability::ReadOnly,
            read_only_reason: Some(PolicyReadOnlyReason::ManagementDisabled),
            canonical_path: previous.configured_path.clone(),
            fingerprint: windows::unavailable_fingerprint(previous.configured_path.clone()),
            hosting_dir: None,
            retained_target: None,
            document: DocumentObservation::of_storage_failure(
                validation::DiskFailureReason::WatcherUnavailable,
                Some(PolicyReadOnlyReason::ManagementDisabled),
            ),
        };
        self.publish_observation(observation);
    }

    pub(crate) async fn replace(
        &self,
        request: PolicyReplacementRequest,
        audit: crate::audit::WriteAudit,
    ) -> Result<ReplaceSuccess, Box<ErrorResponse>> {
        let operation = request.operation;
        let monitoring = self.writer.lock().await;
        if *monitoring != Monitoring::Available {
            audit.failed(operation, crate::audit::FailureReason::MonitoringUnavailable);
            return Err(Box::new(error_with_management(
                ErrorCode::BrokerPaused,
                "policy change monitoring is unavailable",
                self.management_snapshot(),
            )));
        }
        let previous = self.snapshot();
        let (write_configured_path, mut observation) = self.observe_storage(true);
        let fresh_token = token_for(&previous, &observation.fingerprint);

        // Both conflict modes require this exact token.
        // ConfirmOverwrite records retry intent without retaining token history.
        if fresh_token != request.expected_store_token {
            let audit_path = observation.canonical_path.clone();
            let management = self.publish_external_observation(observation);
            audit.failed_at(operation, &audit_path, crate::audit::FailureReason::StaleStoreToken);
            return Err(Box::new(error_with_management(
                ErrorCode::StalePolicyStoreToken,
                "the configured policy changed after the supplied store token was observed",
                management,
            )));
        }

        if observation.write_capability != PolicyWriteCapability::Writable {
            audit.failed_at(
                operation,
                &observation.canonical_path,
                crate::audit::FailureReason::PathNotWritable,
            );
            let code = match observation.read_only_reason {
                Some(PolicyReadOnlyReason::UnsupportedFileSystem) => ErrorCode::UnsupportedPolicyFilesystem,
                Some(PolicyReadOnlyReason::UnsupportedFormat) => ErrorCode::UnsupportedPolicyFormat,
                _ => ErrorCode::UnsafePolicyPath,
            };
            return Err(Box::new(error_response(
                code,
                "the configured policy path is not writable",
            )));
        }

        let validation = self.validate_draft(&request.draft);
        if !validation.is_valid {
            audit.failed_at(
                operation,
                &observation.canonical_path,
                crate::audit::FailureReason::InvalidPolicy,
            );
            return Err(Box::new(error_with_validation(
                ErrorCode::InvalidPolicy,
                "the submitted draft failed authoritative validation",
                validation,
            )));
        }
        let draft = validation
            .canonical_draft
            .clone()
            .expect("valid validation carries a canonical draft");
        if !self.receipt_key.verify(
            &validation.validator_version,
            &draft,
            &validation.findings,
            &request.validation_receipt,
        ) {
            audit.failed_at(
                operation,
                &observation.canonical_path,
                crate::audit::FailureReason::InvalidReceipt,
            );
            return Err(Box::new(error_with_validation(
                ErrorCode::ValidationFailed,
                "the validation receipt does not match this draft",
                validation,
            )));
        }
        let revision = match plan_revision(
            request.operation,
            observation.state,
            observation.policy.as_ref(),
            &draft.metadata.id.0,
        ) {
            Ok(revision) => revision,
            Err(message) => {
                audit.failed_at(
                    operation,
                    &observation.canonical_path,
                    crate::audit::FailureReason::RevisionConflict,
                );
                return Err(Box::new(error_response(ErrorCode::Conflict, message)));
            }
        };
        let policy = match draft.into_policy_document(revision, Utc::now()) {
            Ok(policy) => policy,
            Err(_) => {
                audit.failed_at(
                    operation,
                    &observation.canonical_path,
                    crate::audit::FailureReason::DraftCommitFailed,
                );
                return Err(Box::new(error_response(
                    ErrorCode::ValidationFailed,
                    "failed to commit the validated policy draft",
                )));
            }
        };
        let bytes = match serde_json::to_vec_pretty(&policy) {
            Ok(bytes) => bytes,
            Err(_) => {
                audit.failed_at(
                    operation,
                    &observation.canonical_path,
                    crate::audit::FailureReason::SerializationFailed,
                );
                return Err(Box::new(error_response(
                    ErrorCode::InternalError,
                    "failed to serialize the committed policy",
                )));
            }
        };

        let persisted = if request.operation == PolicyReplacementOperation::Create {
            self.storage
                .create(self.source, &write_configured_path, &observation, &bytes)
        } else {
            self.storage
                .replace(self.source, &write_configured_path, &mut observation, &bytes)
        };
        let persisted = match persisted {
            Ok(persisted) => persisted,
            Err(WriteFailure::PrePublication(error)) => {
                tracing::warn!(error = format!("{error:#}"), "Policy persistence failed");
                let (_, current) = self.observe_storage(false);
                if current.fingerprint != observation.fingerprint {
                    let audit_path = current.canonical_path.clone();
                    let management = self.publish_external_observation(current);
                    audit.failed_at(operation, &audit_path, crate::audit::FailureReason::StaleStoreToken);
                    return Err(Box::new(error_with_management(
                        ErrorCode::StalePolicyStoreToken,
                        "the policy storage changed before publication; retry with the current store token",
                        management,
                    )));
                }
                audit.failed_at(
                    operation,
                    &observation.canonical_path,
                    crate::audit::FailureReason::PersistenceFailed,
                );
                return Err(Box::new(error_response(
                    ErrorCode::PolicyPersistenceFailed,
                    "failed to persist the policy",
                )));
            }
            Err(WriteFailure::ConcurrentChange(error)) => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "Conditional policy publication observed a concurrent storage change"
                );
                let (_, current) = self.observe_storage(false);
                if current.fingerprint == observation.fingerprint {
                    audit.failed_at(
                        operation,
                        &observation.canonical_path,
                        crate::audit::FailureReason::ConditionalPublicationFailed,
                    );
                    return Err(Box::new(error_response(
                        ErrorCode::PolicyPersistenceFailed,
                        "failed to conditionally persist the policy",
                    )));
                }
                let audit_path = current.canonical_path.clone();
                let management = self.publish_external_observation(current);
                audit.failed_at(operation, &audit_path, crate::audit::FailureReason::StaleStoreToken);
                return Err(Box::new(error_with_management(
                    ErrorCode::StalePolicyStoreToken,
                    "the policy storage changed during publication; retry with the current store token",
                    management,
                )));
            }
            Err(WriteFailure::PostPublication(error)) => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "Published policy failed authoritative reload"
                );
                let (_, current) = self.observe_storage(false);
                let audit_path = current.canonical_path.clone();
                // The publication is this request's own content, so a difference the reload reports
                // afterwards is this write rather than an external change -- but only while the
                // storage still holds the document this request committed. An administrator may
                // replace the policy between publication and this re-observation, and that
                // replacement must be audited as an external change instead of being absorbed.
                let management = if holds_published_document(&current, &policy) {
                    self.publish_observation(current)
                } else {
                    self.publish_external_observation(current)
                };
                audit.failed_at(operation, &audit_path, crate::audit::FailureReason::ActivationFailed);
                return Err(Box::new(error_with_management(
                    ErrorCode::PolicyActivationFailed,
                    "the policy was published but failed authoritative reload",
                    management,
                )));
            }
        };

        let old_id = observation.policy.as_ref().map(|policy| policy.metadata.id.0.clone());
        let old_revision = observation.policy.as_ref().map(|policy| policy.metadata.revision);
        let canonical_path = observation.canonical_path.clone();
        let token = token_for(&previous, &persisted.fingerprint);
        let snapshot = Arc::new(Snapshot {
            state: PolicyManagementState::Active,
            policy: Some(Arc::new(persisted.policy.clone())),
            invalid_diagnostics: None,
            write_capability: persisted.write_capability,
            read_only_reason: persisted.read_only_reason,
            configured_path: persisted.canonical_path,
            store_token: token,
            fingerprint: persisted.fingerprint,
            document: self.format_1_view(&persisted.policy, &bytes, persisted.read_only_reason),
        });
        *self.snapshot.write().expect("policy store snapshot lock poisoned") = snapshot;

        audit.succeeded_at(
            &canonical_path,
            old_id.as_deref(),
            old_revision,
            &persisted.policy.metadata.id.0,
            persisted.policy.metadata.revision,
            operation,
            request.conflict_handling == PolicyConflictHandling::ConfirmOverwrite,
        );

        Ok(ReplaceSuccess {
            policy: persisted.policy,
            validation,
            management: self.management_snapshot(),
        })
    }

    /// Replaces the policy file with `document`, the text of a 2.x policy document, when `expected_store_token` is the
    /// current store token.
    ///
    /// `begin_audit` records the attempt and returns the audit that the outcome is recorded in.
    ///
    /// Fails when [`Self::policy_management`] does, before it calls `begin_audit` and before it reads or writes the
    /// policy file, because most outcomes carry a policy management state.
    pub(crate) async fn replace_document(
        &self,
        expected_store_token: &v2::StoreToken,
        document: &str,
        begin_audit: impl FnOnce() -> crate::audit::WriteAudit,
    ) -> Result<DocumentReplacement, v2::ValueError> {
        use crate::audit::{DocumentWrite, FailureReason};

        let document_path = self.document_path.clone()?;
        let management_of = |snapshot: &Snapshot| self.management_of(snapshot, document_path.clone());
        let audit = begin_audit();

        let monitoring = self.writer.lock().await;
        let previous = self.snapshot();

        if *monitoring != Monitoring::Available {
            // The store does not rely on a file it does not watch, so the published state is the current one.
            let management = management_of(&previous);
            let write = if matches!(previous.document.state, DocumentState::Missing) {
                DocumentWrite::Create
            } else {
                DocumentWrite::Change
            };
            if management.store_token != *expected_store_token {
                audit.document_failed_at(&previous.configured_path, write, FailureReason::StaleStoreToken);
                return Ok(DocumentReplacement::StaleStoreToken(management));
            }
            audit.document_failed_at(&previous.configured_path, write, FailureReason::MonitoringUnavailable);
            return Ok(DocumentReplacement::PolicyNotWritable(management));
        }

        let (write_configured_path, mut observation) = self.observe_storage(true);
        let write = if matches!(observation.document.content, FileContent::Missing) {
            DocumentWrite::Create
        } else {
            DocumentWrite::Change
        };
        let path = observation.canonical_path.clone();

        if token_for(&previous, &observation.fingerprint).as_ref() != expected_store_token.as_str() {
            self.publish_external_observation(observation);
            audit.document_failed_at(&path, write, FailureReason::StaleStoreToken);
            return Ok(DocumentReplacement::StaleStoreToken(management_of(&self.snapshot())));
        }

        if observation.document.read_only_reason.is_some() {
            self.publish_observation(observation);
            audit.document_failed_at(&path, write, FailureReason::PathNotWritable);
            return Ok(DocumentReplacement::PolicyNotWritable(management_of(&self.snapshot())));
        }

        let candidate = match AcceptedPolicy::from_bytes(document.as_bytes()) {
            Ok(candidate) => candidate,
            Err(errors) => {
                // Whether the file can be written is no part of its fingerprint, so the published state may still give
                // a reason the storage no longer has, although the store token matched.
                // Publishing the observation makes the state read after this request the one it was decided on.
                self.publish_observation(observation);
                audit.document_failed_at(&path, write, FailureReason::InvalidPolicy);
                return Ok(DocumentReplacement::InvalidPolicy(errors));
            }
        };

        // The observation has the fingerprint of the published state, so the policy that state holds is the one the
        // file holds now.
        let held = previous.document.accepted();
        if held.is_some_and(|held| held.refuses_revision_of(&candidate)) {
            // The answer carries the state after the request, which is that of the observation, as for an invalid
            // document.
            self.publish_observation(observation);
            audit.document_failed_at(&path, write, FailureReason::RevisionConflict);
            return Ok(DocumentReplacement::RevisionNotHigher(management_of(&self.snapshot())));
        }

        let written = self.storage.write_document(
            self.source,
            &write_configured_path,
            &mut observation,
            document.as_bytes(),
        );
        let reobserved = match written {
            Ok(reobserved) => reobserved,
            Err(failure @ (WriteFailure::PrePublication(_) | WriteFailure::ConcurrentChange(_))) => {
                let (error, unchanged_reason) = match failure {
                    WriteFailure::ConcurrentChange(error) => (error, FailureReason::ConditionalPublicationFailed),
                    WriteFailure::PrePublication(error) | WriteFailure::PostPublication(error) => {
                        (error, FailureReason::PersistenceFailed)
                    }
                };
                tracing::warn!(error = format!("{error:#}"), "Policy document persistence failed");
                // Nothing was written, so a file that differs from the observation was changed by someone else,
                // and the store token the request expected is no longer the current one.
                let (_, current) = self.observe_storage(false);
                if current.fingerprint != observation.fingerprint {
                    let path = current.canonical_path.clone();
                    self.publish_external_observation(current);
                    audit.document_failed_at(&path, write, FailureReason::StaleStoreToken);
                    return Ok(DocumentReplacement::StaleStoreToken(management_of(&self.snapshot())));
                }
                // The file is the one the request was decided on, and whether it can be written is no part of its
                // fingerprint, so the published state may still give a reason the storage no longer has.
                self.publish_observation(current);
                audit.document_failed_at(&path, write, unchanged_reason);
                return Ok(DocumentReplacement::PersistenceFailed);
            }
            Err(WriteFailure::PostPublication(error)) => {
                tracing::warn!(
                    error = format!("{error:#}"),
                    "Published policy document failed verification"
                );
                // What the file holds now decides the outcome, whatever failed after the publication.
                self.observe_storage(false).1
            }
        };

        let path = reobserved.canonical_path.clone();
        let holds_document = matches!(
            &reobserved.document.content,
            FileContent::Accepted(accepted) if accepted.document() == document
        );
        if !holds_document {
            // The file no longer holds the document this request published, or the store cannot rely on it, so what it
            // holds instead is published as any other change of the file.
            self.publish_external_observation(reobserved);
            audit.document_failed_at(&path, write, FailureReason::ActivationFailed);
            return Ok(DocumentReplacement::ActivationFailed(management_of(&self.snapshot())));
        }

        // The file changed, so its store token does, even when a storage gives the new file the fingerprint of the old.
        let snapshot = Arc::new(snapshot_from_observation(
            reobserved,
            random_store_token(),
            self.converter,
        ));
        *self.snapshot.write().expect("policy store snapshot lock poisoned") = snapshot;

        // A file the 1.x reader accepted held a policy the 1.x endpoints enforced, even when the 2.0 endpoints held
        // none.
        let replaced = held.map(|held| (held.id(), held.revision().get())).or_else(|| {
            previous
                .policy
                .as_deref()
                .map(|policy| (policy.metadata.id.0.as_str(), policy.metadata.revision))
        });
        audit.document_succeeded_at(&path, replaced, candidate.id(), candidate.revision().get(), write);

        Ok(DocumentReplacement::Replaced(management_of(&self.snapshot())))
    }

    /// Builds the 2.0 view of a 1.x policy the store holds, from the bytes of its file.
    fn format_1_view(
        &self,
        policy: &PolicyDocument,
        bytes: &[u8],
        read_only_reason: Option<PolicyReadOnlyReason>,
    ) -> DocumentView {
        DocumentView::from_observation(
            DocumentObservation {
                content: FileContent::Format1(String::from_utf8_lossy(bytes).into_owned()),
                read_only_reason: document::read_only_reason(read_only_reason),
            },
            Some(policy),
            self.converter,
        )
    }

    fn publish_observation(&self, observation: Observation) -> PolicyManagementSnapshot {
        let previous = self.snapshot();
        if previous.fingerprint == observation.fingerprint
            && previous.write_capability == observation.write_capability
            && previous.read_only_reason == observation.read_only_reason
            && previous.document.read_only_reason == observation.document.read_only_reason
        {
            return management_from_snapshot(&previous, self.source);
        }
        let token = token_for(&previous, &observation.fingerprint);
        let snapshot = Arc::new(snapshot_from_observation(observation, token, self.converter));
        let management = management_from_snapshot(&snapshot, self.source);
        *self.snapshot.write().expect("policy store snapshot lock poisoned") = snapshot;
        management
    }

    fn publish_external_observation(&self, observation: Observation) -> PolicyManagementSnapshot {
        let policy_changed = self.snapshot().fingerprint != observation.fingerprint;
        let management = self.publish_observation(observation);
        if policy_changed {
            let path = Path::new(&management.configured_path);
            match (management.state, management.policy.as_ref()) {
                (PolicyManagementState::Active, Some(policy)) => {
                    crate::audit::external_change_applied(path, &policy.metadata.id.0, policy.metadata.revision);
                }
                (PolicyManagementState::Missing | PolicyManagementState::Invalid, _) => {
                    // A file the 1.x reader refuses is still an applied change when it holds the accepted policy of
                    // the 2.0 endpoints.
                    match self.accepted_policy() {
                        Some(accepted) => {
                            crate::audit::external_change_applied(path, accepted.id(), accepted.revision().get());
                        }
                        None => crate::audit::external_change_rejected(path, management.state),
                    }
                }
                (PolicyManagementState::Active, None) => {
                    crate::audit::external_change_rejected(path, PolicyManagementState::Invalid);
                }
            }
        }
        management
    }

    #[cfg(test)]
    pub(crate) async fn replace_for_tests(
        &self,
        request: PolicyReplacementRequest,
    ) -> Result<ReplaceSuccess, Box<ErrorResponse>> {
        self.replace(request, crate::audit::tests::noop()).await
    }

    #[cfg(test)]
    pub(crate) fn for_tests(policy: Option<PolicyDocument>) -> Arc<Self> {
        let storage = Arc::new(TestStorage::new(policy));
        Self::load_with_storage(Some(PathBuf::from(r"C:\policy.json")), storage, Monitoring::Available)
    }

    #[cfg(test)]
    pub(crate) fn test_set_active(&self, policy: Arc<PolicyDocument>) {
        let previous = self.snapshot();
        let bytes = serde_json::to_vec(policy.as_ref()).expect("test policy serializes");
        let fingerprint = DiskFingerprint::test_active(&bytes, 1, 1, 1, 1);
        let snapshot = Arc::new(Snapshot {
            state: PolicyManagementState::Active,
            invalid_diagnostics: None,
            write_capability: PolicyWriteCapability::Writable,
            read_only_reason: None,
            configured_path: previous.configured_path.clone(),
            store_token: token_for(&previous, &fingerprint),
            fingerprint,
            document: self.format_1_view(&policy, &bytes, None),
            policy: Some(policy),
        });
        *self.snapshot.write().expect("policy store snapshot lock poisoned") = snapshot;
    }
}

fn plan_revision(
    operation: PolicyReplacementOperation,
    state: PolicyManagementState,
    current_policy: Option<&PolicyDocument>,
    new_id: &str,
) -> Result<u32, String> {
    match operation {
        PolicyReplacementOperation::Update => {
            let current = current_policy.ok_or_else(|| "Update requires an Active policy".to_owned())?;
            if current.metadata.id.0 != new_id {
                return Err("Update must preserve the active policy identity".to_owned());
            }
            current
                .metadata
                .revision
                .checked_add(1)
                .filter(|revision| i32::try_from(*revision).is_ok())
                .ok_or_else(|| "the policy revision reached its maximum value".to_owned())
        }
        PolicyReplacementOperation::ReplaceIdentity => {
            let current = current_policy.ok_or_else(|| "ReplaceIdentity requires an Active policy".to_owned())?;
            if current.metadata.id.0 == new_id {
                return Err("ReplaceIdentity requires a different policy identity".to_owned());
            }
            Ok(1)
        }
        PolicyReplacementOperation::Create if state == PolicyManagementState::Missing => Ok(1),
        PolicyReplacementOperation::Repair if state == PolicyManagementState::Invalid => Ok(1),
        PolicyReplacementOperation::Create => Err("Create requires a Missing policy".to_owned()),
        PolicyReplacementOperation::Repair => Err("Repair requires an Invalid policy".to_owned()),
    }
}

fn snapshot_from_observation(
    observation: Observation,
    store_token: PolicyStoreToken,
    converter: format_1::Converter,
) -> Snapshot {
    Snapshot {
        document: DocumentView::from_observation(observation.document, observation.policy.as_ref(), converter),
        state: observation.state,
        policy: observation.policy.map(Arc::new),
        invalid_diagnostics: observation.invalid_diagnostics,
        write_capability: observation.write_capability,
        read_only_reason: observation.read_only_reason,
        configured_path: observation.canonical_path,
        store_token,
        fingerprint: observation.fingerprint,
    }
}

fn management_from_snapshot(snapshot: &Snapshot, source: PolicyConfigurationSource) -> PolicyManagementSnapshot {
    PolicyManagementSnapshot {
        state: snapshot.state,
        configured_path: snapshot.configured_path.display().to_string(),
        store_token: snapshot.store_token.clone(),
        source,
        write_capability: snapshot.write_capability,
        read_only_reason: snapshot.read_only_reason,
        elevation_required: true,
        policy: snapshot.policy.as_deref().cloned(),
        invalid_diagnostics: snapshot.invalid_diagnostics.clone(),
    }
}

fn token_for(previous: &Snapshot, fingerprint: &DiskFingerprint) -> PolicyStoreToken {
    if previous.fingerprint == *fingerprint {
        previous.store_token.clone()
    } else {
        random_store_token()
    }
}

fn random_store_token() -> PolicyStoreToken {
    windows::random_store_token()
}

fn error_response(code: ErrorCode, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        response_kind: ErrorResponseKind,
        response_version: API_VERSION_STR.into(),
        server: ServerContext {
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            transport: Transport::HttpNamedPipe,
        },
        code,
        message: message.into(),
        details: Vec::new(),
        validation: None,
        management: None,
    }
}

fn error_with_validation(
    code: ErrorCode,
    message: impl Into<String>,
    validation: PolicyValidationResult,
) -> ErrorResponse {
    let mut response = error_response(code, message);
    response.validation = Some(validation);
    response
}

fn error_with_management(
    code: ErrorCode,
    message: impl Into<String>,
    management: PolicyManagementSnapshot,
) -> ErrorResponse {
    let mut response = error_response(code, message);
    response.management = Some(management);
    response
}

/// Whether a re-observed storage state still holds the document a request just published.
///
/// Documents never compare equal by identity alone: an administrator can write a modified document
/// that keeps the publication's id and revision, so both sides are compared as serialized values,
/// exactly as the authoritative reload the storage performs after its own write.
fn holds_published_document(observation: &Observation, published: &PolicyDocument) -> bool {
    let Some(current) = observation.policy.as_ref() else {
        return false;
    };
    match (serde_json::to_value(current), serde_json::to_value(published)) {
        (Ok(current), Ok(published)) => current == published,
        _ => false,
    }
}

#[cfg(test)]
fn observe_file(source: PolicyConfigurationSource, path: &Path) -> Observation {
    windows::observe(source, path, &windows::AtomicityProbeCache::new())
}

#[cfg(test)]
struct TestStorage {
    observation: parking_lot::Mutex<Observation>,
    fail_persist: std::sync::atomic::AtomicBool,
    fail_concurrent_check: std::sync::atomic::AtomicBool,
    fail_target_retention: std::sync::atomic::AtomicBool,
    race_before_persist: parking_lot::Mutex<Option<PolicyDocument>>,
    race_after_persist: parking_lot::Mutex<Option<Observation>>,
    post_persist_capability: parking_lot::Mutex<Option<(PolicyWriteCapability, Option<PolicyReadOnlyReason>)>>,
    fail_after_publication: std::sync::atomic::AtomicBool,
    persisted_configured_paths: parking_lot::Mutex<Vec<PathBuf>>,
}

#[cfg(test)]
impl TestStorage {
    fn new(policy: Option<PolicyDocument>) -> Self {
        Self {
            observation: parking_lot::Mutex::new(test_observation(policy, false, 0)),
            fail_persist: std::sync::atomic::AtomicBool::new(false),
            fail_concurrent_check: std::sync::atomic::AtomicBool::new(false),
            fail_target_retention: std::sync::atomic::AtomicBool::new(false),
            race_before_persist: parking_lot::Mutex::new(None),
            race_after_persist: parking_lot::Mutex::new(None),
            post_persist_capability: parking_lot::Mutex::new(None),
            fail_after_publication: std::sync::atomic::AtomicBool::new(false),
            persisted_configured_paths: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn invalid() -> Self {
        Self {
            observation: parking_lot::Mutex::new(test_observation(None, true, 1)),
            fail_persist: std::sync::atomic::AtomicBool::new(false),
            fail_concurrent_check: std::sync::atomic::AtomicBool::new(false),
            fail_target_retention: std::sync::atomic::AtomicBool::new(false),
            race_before_persist: parking_lot::Mutex::new(None),
            race_after_persist: parking_lot::Mutex::new(None),
            post_persist_capability: parking_lot::Mutex::new(None),
            fail_after_publication: std::sync::atomic::AtomicBool::new(false),
            persisted_configured_paths: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn set_disk_state(&self, policy: Option<PolicyDocument>, invalid: bool, marker: u8) {
        *self.observation.lock() = test_observation(policy, invalid, marker);
    }

    fn race_before_next_persist(&self, policy: PolicyDocument) {
        *self.race_before_persist.lock() = Some(policy);
    }

    /// Makes the next `persist` publish the request's content, then replace it on disk with
    /// `replacement` and report activation failure -- an administrator writing the file in the
    /// window between publication and the authoritative reload.
    fn race_after_next_publication(&self, replacement: Observation) {
        *self.race_after_persist.lock() = Some(replacement);
    }

    /// Makes the next `persist` report activation failure after the content was published.
    fn fail_after_next_publication(&self) {
        self.fail_after_publication
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
impl PolicyStorage for TestStorage {
    fn observe(&self, _source: PolicyConfigurationSource, _path: &Path) -> Observation {
        clone_observation(&self.observation.lock())
    }

    fn observe_for_write(&self, source: PolicyConfigurationSource, path: &Path) -> Observation {
        let mut observation = self.observe(source, path);
        if observation.state != PolicyManagementState::Missing
            && !self
                .fail_target_retention
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            observation.retained_target = Some(windows::RetainedPolicyFile::for_fake(observation.fingerprint.clone()));
        }
        observation
    }

    fn create(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        self.persisted_configured_paths.lock().push(configured_path.to_owned());
        self.persist(observation, bytes)
    }

    fn replace(
        &self,
        _source: PolicyConfigurationSource,
        configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        self.persisted_configured_paths.lock().push(configured_path.to_owned());
        let retained = observation
            .retained_target
            .take()
            .ok_or_else(|| WriteFailure::ConcurrentChange(anyhow::anyhow!("missing retained test target")))?;
        retained
            .verify_matches(&observation.fingerprint)
            .map_err(WriteFailure::ConcurrentChange)?;
        self.persist(observation, bytes)
    }

    fn write_document(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        _observation: &mut Observation,
        _bytes: &[u8],
    ) -> Result<Observation, WriteFailure> {
        Err(WriteFailure::PrePublication(anyhow::anyhow!(
            "this storage double only holds 1.x policies"
        )))
    }
}

#[cfg(test)]
impl TestStorage {
    fn persist(&self, observation: &Observation, bytes: &[u8]) -> Result<PersistedPolicy, WriteFailure> {
        if self.fail_persist.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(WriteFailure::PrePublication(anyhow::anyhow!(
                "injected persistence failure"
            )));
        }
        if self
            .fail_concurrent_check
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(WriteFailure::ConcurrentChange(anyhow::anyhow!(
                "injected identity query failure"
            )));
        }
        if let Some(external) = self.race_before_persist.lock().take() {
            *self.observation.lock() = test_observation(Some(external), false, 9);
            return Err(WriteFailure::ConcurrentChange(anyhow::anyhow!(
                "injected external policy replacement"
            )));
        }
        let policy: PolicyDocument =
            serde_json::from_slice(bytes).map_err(|error| WriteFailure::PrePublication(error.into()))?;
        let mut next = clone_observation(observation);
        next.state = PolicyManagementState::Active;
        next.policy = Some(policy.clone());
        next.invalid_diagnostics = None;
        next.fingerprint = DiskFingerprint::test_active(bytes, 2, 1, 1, 1);
        if let Some((capability, reason)) = self.post_persist_capability.lock().take() {
            next.write_capability = capability;
            next.read_only_reason = reason;
            next.fingerprint = DiskFingerprint::test_active(bytes, 2, 1, 1, 2);
        }
        *self.observation.lock() = clone_observation(&next);
        if let Some(replacement) = self.race_after_persist.lock().take() {
            *self.observation.lock() = replacement;
            return Err(WriteFailure::PostPublication(anyhow::anyhow!(
                "injected external policy replacement after publication"
            )));
        }
        if self
            .fail_after_publication
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(WriteFailure::PostPublication(anyhow::anyhow!(
                "injected post-publication activation failure"
            )));
        }
        Ok(PersistedPolicy {
            policy,
            fingerprint: next.fingerprint,
            write_capability: next.write_capability,
            read_only_reason: next.read_only_reason,
            canonical_path: next.canonical_path,
        })
    }
}

#[cfg(test)]
fn test_observation(policy: Option<PolicyDocument>, invalid: bool, marker: u8) -> Observation {
    let state = if invalid {
        PolicyManagementState::Invalid
    } else if policy.is_some() {
        PolicyManagementState::Active
    } else {
        PolicyManagementState::Missing
    };
    let bytes = policy
        .as_ref()
        .map(|policy| serde_json::to_vec(policy).expect("test policy serializes"))
        .unwrap_or_default();
    let document = match state {
        PolicyManagementState::Active => DocumentObservation {
            content: FileContent::Format1(String::from_utf8_lossy(&bytes).into_owned()),
            read_only_reason: None,
        },
        PolicyManagementState::Missing => DocumentObservation {
            content: FileContent::Missing,
            read_only_reason: None,
        },
        PolicyManagementState::Invalid => {
            DocumentObservation::of_storage_failure(validation::DiskFailureReason::MalformedContent, None)
        }
    };
    let fingerprint = match state {
        PolicyManagementState::Active => DiskFingerprint::test_active(&bytes, marker.into(), 1, 1, 1),
        PolicyManagementState::Missing => DiskFingerprint::test_missing(marker.into(), 1),
        PolicyManagementState::Invalid => DiskFingerprint::test_invalid(&bytes, marker.into(), 1, 1, 1),
    };
    Observation {
        state,
        policy,
        invalid_diagnostics: invalid.then(|| InvalidPolicyDiagnostics {
            diagnostics_version: API_VERSION_STR.into(),
            findings: vec![validation::disk_failure_finding(
                validation::DiskFailureReason::MalformedContent,
            )],
        }),
        fingerprint,
        write_capability: PolicyWriteCapability::Writable,
        read_only_reason: None,
        canonical_path: PathBuf::from(r"C:\policy.json"),
        hosting_dir: Some(windows::VerifiedHostingDirectory::for_fake_storage(
            PathBuf::from(r"C:\"),
            windows::test_identity(1),
            windows::test_security_digest(1),
        )),
        retained_target: None,
        document,
    }
}

#[cfg(test)]
fn clone_observation(observation: &Observation) -> Observation {
    Observation {
        state: observation.state,
        policy: observation.policy.clone(),
        invalid_diagnostics: observation.invalid_diagnostics.clone(),
        write_capability: observation.write_capability,
        read_only_reason: observation.read_only_reason,
        canonical_path: observation.canonical_path.clone(),
        fingerprint: observation.fingerprint.clone(),
        hosting_dir: Some(windows::VerifiedHostingDirectory::for_fake_storage(
            PathBuf::from(r"C:\"),
            windows::test_identity(1),
            windows::test_security_digest(1),
        )),
        retained_target: None,
        document: DocumentObservation {
            content: observation.document.content.clone(),
            read_only_reason: observation.document.read_only_reason,
        },
    }
}

/// A policy file for the tests of the 2.0 endpoints, whose bytes a store reads as it reads those of a real file.
#[cfg(test)]
pub(crate) struct TestPolicyFile {
    content: parking_lot::Mutex<Option<Vec<u8>>>,
    /// Stands in for the identity of the file, which every write changes.
    generation: std::sync::atomic::AtomicU32,
    read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>,
    next_write: parking_lot::Mutex<Option<TestWriteFault>>,
}

/// What goes wrong with a write to a [`TestPolicyFile`].
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum TestWriteFault {
    /// The write fails and leaves the file as it was.
    Refused,
    /// The write leaves the file with other bytes than the ones to write.
    Garbled,
}

#[cfg(test)]
impl TestPolicyFile {
    /// A file with `content` that the store may replace, or no file where the store may create one.
    pub(crate) fn holding(content: Option<&str>) -> Arc<Self> {
        Self::new(content, None)
    }

    /// A file with `content` at a path the store does not write to.
    pub(crate) fn read_only(content: &str) -> Arc<Self> {
        Self::new(
            Some(content),
            Some((PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath)),
        )
    }

    /// The bytes the file holds, when it exists.
    pub(crate) fn content(&self) -> Option<Vec<u8>> {
        self.content.lock().clone()
    }

    /// Makes the next write to the file go wrong as `fault` says.
    pub(crate) fn fail_next_write(&self, fault: TestWriteFault) {
        *self.next_write.lock() = Some(fault);
    }

    fn new(content: Option<&str>, read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>) -> Arc<Self> {
        Arc::new(Self {
            content: parking_lot::Mutex::new(content.map(|content| content.as_bytes().to_vec())),
            generation: std::sync::atomic::AtomicU32::new(1),
            read_only,
            next_write: parking_lot::Mutex::new(None),
        })
    }

    /// Returns a store that watches this file.
    pub(crate) fn store(self: &Arc<Self>) -> Arc<PolicyStore> {
        PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(self) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        )
    }

    fn observation(&self) -> Observation {
        let generation = self.generation.load(std::sync::atomic::Ordering::SeqCst);
        match self.content.lock().as_deref() {
            Some(content) => windows::test_file_observation(content, generation, self.read_only),
            None => windows::test_missing_file_observation(self.read_only),
        }
    }
}

#[cfg(test)]
impl PolicyStorage for TestPolicyFile {
    fn observe(&self, _source: PolicyConfigurationSource, _path: &Path) -> Observation {
        self.observation()
    }

    fn observe_for_write(&self, source: PolicyConfigurationSource, path: &Path) -> Observation {
        let mut observation = self.observe(source, path);
        if observation.state != PolicyManagementState::Missing {
            observation.retained_target = Some(windows::RetainedPolicyFile::for_fake(observation.fingerprint.clone()));
        }
        observation
    }

    fn create(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        _observation: &Observation,
        _bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        Err(WriteFailure::PrePublication(anyhow::anyhow!(
            "this storage double takes no 1.x policy"
        )))
    }

    fn replace(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        _observation: &mut Observation,
        _bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        Err(WriteFailure::PrePublication(anyhow::anyhow!(
            "this storage double takes no 1.x policy"
        )))
    }

    fn write_document(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<Observation, WriteFailure> {
        if self.observation().fingerprint != observation.fingerprint {
            return Err(WriteFailure::ConcurrentChange(anyhow::anyhow!(
                "the file is not the one the observation saw"
            )));
        }
        let written = match self.next_write.lock().take() {
            Some(TestWriteFault::Refused) => {
                return Err(WriteFailure::PrePublication(anyhow::anyhow!(
                    "the file cannot be written"
                )));
            }
            Some(TestWriteFault::Garbled) => b"{".to_vec(),
            None => bytes.to_vec(),
        };
        *self.content.lock() = Some(written);
        self.generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.observation())
    }
}

#[cfg(test)]
mod storage_tests {
    use now_policy::PolicyDraftDocument;
    use now_policy_api::{PolicyConflictHandling, PolicyReplacementRequestKind};
    use win_api_wrappers::identity::sid::Sid;

    use super::*;

    fn draft(id: &str) -> PolicyDraftDocument {
        serde_json::from_value(serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": id, "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": "Deny" },
            "Rules": []
        }))
        .expect("valid draft")
    }

    fn policy(id: &str, revision: u32) -> PolicyDocument {
        draft(id)
            .into_policy_document(revision, Utc::now())
            .expect("valid committed policy")
    }

    #[test]
    fn default_store_uses_only_the_canonical_policy_path() {
        let storage = Arc::new(TestStorage::new(None));
        storage.observation.lock().canonical_path = crate::policy_loader::default_policy_path();
        let store = PolicyStore::load_with_storage(None, storage as Arc<dyn PolicyStorage>, Monitoring::Available);

        assert_eq!(store.configured_path, crate::policy_loader::default_policy_path());
        assert_eq!(store.watched_path(), crate::policy_loader::default_policy_path());
    }

    fn update_request(store: &PolicyStore) -> PolicyReplacementRequest {
        let raw = serde_json::to_value(draft("current")).expect("serialize draft");
        let validation = store.validate_draft(&raw);
        PolicyReplacementRequest {
            request_kind: PolicyReplacementRequestKind,
            request_version: API_VERSION_STR.into(),
            expected_store_token: store.management_snapshot().store_token,
            operation: PolicyReplacementOperation::Update,
            conflict_handling: PolicyConflictHandling::Reject,
            draft: raw,
            validation_receipt: validation.validation_receipt.expect("valid receipt"),
        }
    }

    fn recording_audit() -> (crate::audit::WriteAudit, Arc<crate::audit::tests::Recorder>) {
        let sid =
            Sid::from_well_known(::windows::Win32::Security::WinLocalSystemSid, None).expect("resolve SYSTEM SID");
        crate::audit::tests::begin(&sid, Path::new(r"C:\client.exe"), Path::new(r"C:\policy.json"))
    }

    #[tokio::test]
    async fn audited_old_validator_receipt_fails_once_without_publication() {
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::new(TestStorage::new(Some(policy("current", 1)))),
            Monitoring::Available,
        );
        let mut request = update_request(&store);
        let validation = store.validate_draft(&request.draft);
        let canonical = validation.canonical_draft.as_ref().expect("canonical draft");
        request.validation_receipt =
            store
                .receipt_key
                .issue("now-package-broker-policy-validator/8", canonical, &validation.findings);
        let (audit, recorder) = recording_audit();

        let error = store
            .replace(request, audit)
            .await
            .expect_err("old validator receipt is rejected");

        assert_eq!(error.code, ErrorCode::ValidationFailed);
        assert_eq!(store.active_policy().expect("unchanged policy").metadata.revision, 1);
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
            ]
        );
        assert!(
            recorder.events()[1]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "invalid_receipt")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn canonical_external_observations_are_audited_once_per_change() {
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        crate::audit::tests::take_events();

        store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert!(
            crate::audit::tests::take_events().is_empty(),
            "unchanged policy is not an event"
        );

        storage.set_disk_state(None, true, 2);
        let rejected = store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert_eq!(rejected.state, PolicyManagementState::Invalid);
        assert!(
            store.active_policy().is_none(),
            "invalid external policy is not published"
        );
        let events = crate::audit::tests::take_events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].event_code,
            Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_REJECTED)
        );
        assert!(
            events[0]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "invalid")
        );

        store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert!(
            crate::audit::tests::take_events().is_empty(),
            "unchanged invalid policy is not an event"
        );

        storage.set_disk_state(Some(policy("external", 7)), false, 3);
        let applied = store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert_eq!(applied.state, PolicyManagementState::Active);
        assert_eq!(
            store
                .active_policy()
                .expect("external policy is active")
                .metadata
                .revision,
            7
        );
        let events = crate::audit::tests::take_events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].event_code,
            Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_APPLIED)
        );

        store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert!(
            crate::audit::tests::take_events().is_empty(),
            "unchanged external policy is not an event"
        );
    }

    #[tokio::test]
    async fn compatible_format_version_is_bound_to_receipts_and_persisted_tokens() {
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let mut request = update_request(&store);
        request.draft["PolicyFormatVersion"] = serde_json::json!("1.7.3");
        let error = store
            .replace_for_tests(request.clone())
            .await
            .expect_err("format version is receipt-bound");
        assert_eq!(error.code, ErrorCode::ValidationFailed);

        let validation = store.validate_draft(&request.draft);
        let canonical = validation.canonical_draft.as_ref().expect("compatible draft");
        // oracle: mutant Reusing the previous validator version accepts stale validation receipts.
        let old_receipt = store.receipt_key.issue(
            "now-package-broker-policy-validator/11",
            canonical,
            &validation.findings,
        );
        request.validation_receipt = old_receipt;
        let error = store
            .replace_for_tests(request.clone())
            .await
            .expect_err("old validator receipt is rejected");
        assert_eq!(error.code, ErrorCode::ValidationFailed);

        request.validation_receipt = validation.validation_receipt.expect("current receipt");
        let before = store.management_snapshot().store_token;
        let result = store
            .replace_for_tests(request)
            .await
            .expect("compatible format is writable");
        assert_eq!(
            serde_json::to_value(&result.policy).expect("serialize committed policy")["PolicyFormatVersion"],
            "1.7.3"
        );
        assert_ne!(before, result.management.store_token);
        let reloaded = store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert_eq!(reloaded.store_token, result.management.store_token);
        assert_eq!(
            serde_json::to_value(store.active_policy().expect("active policy").as_ref())
                .expect("serialize reloaded policy"),
            serde_json::to_value(result.policy).expect("serialize committed policy")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_external_replacement_is_preserved_and_published() {
        crate::audit::tests::take_events();
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let (audit, recorder) = recording_audit();
        storage.race_before_next_persist(policy("external", 7));

        let error = store
            .replace(request, audit)
            .await
            .expect_err("external replacement wins");

        assert_eq!(error.code, ErrorCode::StalePolicyStoreToken);
        assert_eq!(
            store.active_policy().expect("external policy is active").metadata.id.0,
            "external"
        );
        assert_eq!(
            store
                .active_policy()
                .expect("external policy is active")
                .metadata
                .revision,
            7
        );
        assert_eq!(
            crate::audit::tests::take_events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_APPLIED)]
        );
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
            ]
        );
        assert!(
            recorder.events()[1]
                .fields
                .iter()
                .any(|(name, value)| name == "outcome" && value == "stale_conflict")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_publication_failure_is_not_audited_as_an_external_change() {
        crate::audit::tests::take_events();
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let (audit, recorder) = recording_audit();
        storage.fail_after_next_publication();

        let error = store
            .replace(request, audit)
            .await
            .expect_err("authoritative reload fails");

        assert_eq!(error.code, ErrorCode::PolicyActivationFailed);
        // This request published its own content, so the reobserved difference is not an external change.
        assert!(crate::audit::tests::take_events().is_empty());
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
            ]
        );
        assert!(
            recorder.events()[1]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "activation_failed")
        );
        assert_eq!(
            store
                .active_policy()
                .expect("published policy is active")
                .metadata
                .revision,
            2
        );
        assert_eq!(
            error.management.expect("management snapshot").state,
            PolicyManagementState::Active
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_publication_external_replacement_is_audited() {
        crate::audit::tests::take_events();
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let (audit, recorder) = recording_audit();
        storage.race_after_next_publication(test_observation(Some(policy("external", 7)), false, 9));

        let error = store
            .replace(request, audit)
            .await
            .expect_err("the reload observed a replacement");

        assert_eq!(error.code, ErrorCode::PolicyActivationFailed);
        // The storage no longer holds the committed document, so the replacement is an external
        // change: it must be audited and served, not absorbed into this request.
        let active = store.active_policy().expect("external policy is active");
        assert_eq!(active.metadata.id.0, "external");
        assert_eq!(active.metadata.revision, 7);
        assert_eq!(
            crate::audit::tests::take_events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_APPLIED)]
        );
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
            ]
        );
        assert!(
            recorder.events()[1]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "activation_failed")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn post_publication_external_removal_is_audited() {
        crate::audit::tests::take_events();
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let (audit, recorder) = recording_audit();
        storage.race_after_next_publication(test_observation(None, false, 9));

        let error = store
            .replace(request, audit)
            .await
            .expect_err("the reload observed a removal");

        assert_eq!(error.code, ErrorCode::PolicyActivationFailed);
        assert!(
            store.active_policy().is_none(),
            "a removed external policy is not published"
        );
        let events = crate::audit::tests::take_events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].event_code,
            Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_REJECTED)
        );
        assert!(
            events[0]
                .fields
                .iter()
                .any(|(name, value)| name == "reason" && value == "missing")
        );
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
            ]
        );
    }

    #[tokio::test]
    async fn audited_replacement_records_one_success_after_activation() {
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::new(TestStorage::new(Some(policy("current", 1)))),
            Monitoring::Available,
        );
        let (audit, recorder) = recording_audit();

        let success = store
            .replace(update_request(&store), audit)
            .await
            .expect("replacement succeeds");

        assert_eq!(success.policy.metadata.revision, 2);
        assert_eq!(
            recorder
                .events()
                .iter()
                .map(|entry| entry.event_code)
                .collect::<Vec<_>>(),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CHANGE_SUCCEEDED)
            ]
        );
    }

    #[tokio::test]
    async fn failed_identity_check_without_change_is_a_persistence_failure() {
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let previous_token = store.management_snapshot().store_token;
        storage
            .fail_concurrent_check
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = store
            .replace_for_tests(request)
            .await
            .expect_err("identity check fails");

        assert_eq!(error.code, ErrorCode::PolicyPersistenceFailed);
        assert_eq!(store.management_snapshot().store_token, previous_token);
        assert_eq!(
            store
                .active_policy()
                .expect("previous policy remains active")
                .metadata
                .revision,
            1
        );
    }

    #[tokio::test]
    async fn failed_target_retention_preserves_the_active_snapshot() {
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        let previous_token = store.management_snapshot().store_token;
        storage
            .fail_target_retention
            .store(true, std::sync::atomic::Ordering::SeqCst);

        let error = store
            .replace_for_tests(request)
            .await
            .expect_err("target retention fails");

        assert_eq!(error.code, ErrorCode::PolicyPersistenceFailed);
        assert_eq!(store.management_snapshot().store_token, previous_token);
        assert_eq!(
            store
                .active_policy()
                .expect("previous policy remains active")
                .metadata
                .revision,
            1
        );
    }

    #[tokio::test]
    async fn replacement_returns_authoritative_post_write_capability() {
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        let store = PolicyStore::load_with_storage(
            Some(PathBuf::from(r"C:\policy.json")),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );
        let request = update_request(&store);
        *storage.post_persist_capability.lock() =
            Some((PolicyWriteCapability::ReadOnly, Some(PolicyReadOnlyReason::UnsafePath)));

        let success = store
            .replace_for_tests(request)
            .await
            .expect("policy replacement succeeds");

        assert_eq!(success.management.write_capability, PolicyWriteCapability::ReadOnly);
        assert_eq!(
            success.management.read_only_reason,
            Some(PolicyReadOnlyReason::UnsafePath)
        );
        assert_eq!(
            store.management_snapshot().write_capability,
            PolicyWriteCapability::ReadOnly
        );
    }

    #[tokio::test]
    async fn custom_watcher_uses_canonical_path_but_writes_reobserve_configured_path() {
        let configured = PathBuf::from(r"C:\RUNNER~1\AppData\Local\Temp\policy.json");
        let canonical = PathBuf::from(r"C:\actions\runneradmin\AppData\Local\Temp\policy.json");
        let storage = Arc::new(TestStorage::new(Some(policy("current", 1))));
        storage.observation.lock().canonical_path = canonical.clone();
        let store = PolicyStore::load_with_storage(
            Some(configured.clone()),
            Arc::clone(&storage) as Arc<dyn PolicyStorage>,
            Monitoring::Available,
        );

        assert_eq!(store.watched_path(), canonical);
        let success = store
            .replace_for_tests(update_request(&store))
            .await
            .expect("replace policy");
        assert_eq!(&*storage.persisted_configured_paths.lock(), &[configured]);
        assert_eq!(store.watched_path(), canonical);

        let post_write_token = success.management.store_token;
        let reloaded = store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert_eq!(reloaded.store_token, post_write_token);

        let replacement_canonical = PathBuf::from(r"C:\actions\runneradmin\AppData\Local\Temp\replacement\policy.json");
        storage.set_disk_state(Some(policy("current", 2)), false, 9);
        storage.observation.lock().canonical_path = replacement_canonical.clone();
        let replaced = store.reload_from_disk(ReloadCause::ExternalChange).await;
        assert_ne!(replaced.store_token, post_write_token);
        assert_eq!(store.watched_path(), replacement_canonical);
    }
}
