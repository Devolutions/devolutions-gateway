//! The policy store as the 2.0 endpoints use it, over a storage double that holds the bytes of one policy file.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use now_policy::PolicyDraftDocument;
use now_policy_api::v2::{InvalidReason, PolicyError, PolicyErrorCode, PolicyManagement, PolicyState, ReadOnlyReason};
use now_policy_api::{PolicyConflictHandling, PolicyReplacementRequestKind};
use win_api_wrappers::identity::sid::Sid;

use super::validation::DiskFailureReason;
use super::*;
use crate::v2::policy::tests::document;

const POLICY_PATH: &str = r"C:\policy.json";

/// What a document write into the storage double does besides, or instead of, publishing the document.
enum Fault {
    /// The write fails before anything is published.
    WriteFails,
    /// The write fails before anything is published, and the storage refuses writes from then on for this reason.
    WriteFailsAndWritesAreRefused(PolicyWriteCapability, PolicyReadOnlyReason),
    /// Someone else writes this content first, which the conditional publication does not write over.
    ChangedBeforeWrite(Vec<u8>),
    /// Someone else writes this content first, and the write then fails without telling that the file changed.
    ChangedBeforeFailedWrite(Vec<u8>),
    /// The document is published, and someone else writes this content before the file is read again.
    ChangedAfterWrite(Vec<u8>),
    /// The document is published, and what the storage does after the publication fails.
    FailsAfterWrite,
}

struct FakeFile {
    content: Option<Vec<u8>>,
    /// Stands in for the identity of the file, which every write changes.
    generation: u32,
}

/// Holds a document write between its entry into the storage and anything it does there.
struct WriteGate {
    /// Tells the test that the write entered the storage.
    entered: tokio::sync::oneshot::Sender<()>,
    /// Ends the wait when the test sends on it or drops its sender.
    release: std::sync::mpsc::Receiver<()>,
}

/// A storage that holds the bytes of one policy file and reads them exactly as the content of a real file is read.
struct FileDouble {
    file: parking_lot::Mutex<FakeFile>,
    read_only: parking_lot::Mutex<Option<(PolicyWriteCapability, PolicyReadOnlyReason)>>,
    /// Why the storage fails on the file before it reads any content, when it does.
    failure: Option<DiskFailureReason>,
    fault: parking_lot::Mutex<Option<Fault>>,
    gate: parking_lot::Mutex<Option<WriteGate>>,
    writes: AtomicUsize,
}

impl FileDouble {
    fn holding(content: Option<&str>) -> Arc<Self> {
        Self::new(content, None, None)
    }

    fn read_only(content: &str, capability: PolicyWriteCapability, reason: PolicyReadOnlyReason) -> Arc<Self> {
        Self::new(Some(content), Some((capability, reason)), None)
    }

    /// A storage that fails on its file for `failure` and gives `reason` for not writing it.
    fn failing(
        failure: DiskFailureReason,
        capability: PolicyWriteCapability,
        reason: PolicyReadOnlyReason,
    ) -> Arc<Self> {
        Self::new(None, Some((capability, reason)), Some(failure))
    }

    fn new(
        content: Option<&str>,
        read_only: Option<(PolicyWriteCapability, PolicyReadOnlyReason)>,
        failure: Option<DiskFailureReason>,
    ) -> Arc<Self> {
        Arc::new(Self {
            file: parking_lot::Mutex::new(FakeFile {
                content: content.map(|content| content.as_bytes().to_vec()),
                generation: 1,
            }),
            read_only: parking_lot::Mutex::new(read_only),
            failure,
            fault: parking_lot::Mutex::new(None),
            gate: parking_lot::Mutex::new(None),
            writes: AtomicUsize::new(0),
        })
    }

    fn content(&self) -> Option<Vec<u8>> {
        self.file.lock().content.clone()
    }

    /// Writes the file as someone other than the store does.
    fn set_content(&self, content: &[u8]) {
        let mut file = self.file.lock();
        file.content = Some(content.to_vec());
        file.generation += 1;
    }

    /// Makes the storage refuse writes from now on, without changing the file.
    fn refuse_writes(&self, capability: PolicyWriteCapability, reason: PolicyReadOnlyReason) {
        *self.read_only.lock() = Some((capability, reason));
    }

    /// Makes the storage accept writes from now on, without changing the file.
    fn allow_writes(&self) {
        *self.read_only.lock() = None;
    }

    fn fail_next_write(&self, fault: Fault) {
        *self.fault.lock() = Some(fault);
    }

    /// Makes the next document write wait once it entered the storage, until the returned sender sends or drops.
    ///
    /// The returned receiver resolves when that write entered the storage.
    fn hold_next_write(&self) -> (tokio::sync::oneshot::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered, entry) = tokio::sync::oneshot::channel();
        let (opener, release) = std::sync::mpsc::channel();
        *self.gate.lock() = Some(WriteGate { entered, release });
        (entry, opener)
    }

    /// How many times the store wrote the file.
    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn publish(&self, bytes: &[u8]) {
        self.set_content(bytes);
        self.writes.fetch_add(1, Ordering::SeqCst);
    }

    fn observation(&self) -> Observation {
        let read_only = *self.read_only.lock();
        if let Some(failure) = self.failure {
            return windows::test_failed_observation(failure, read_only);
        }
        let file = self.file.lock();
        match &file.content {
            Some(content) => windows::test_file_observation(content, file.generation, read_only),
            None => windows::test_missing_file_observation(read_only),
        }
    }

    fn write_format_1(&self, bytes: &[u8]) -> Result<PersistedPolicy, WriteFailure> {
        self.publish(bytes);
        let observation = self.observation();
        let policy = observation
            .policy
            .ok_or_else(|| WriteFailure::PostPublication(anyhow::anyhow!("published bytes are no 1.x policy")))?;
        Ok(PersistedPolicy {
            policy,
            fingerprint: observation.fingerprint,
            write_capability: observation.write_capability,
            read_only_reason: observation.read_only_reason,
            canonical_path: observation.canonical_path,
        })
    }
}

impl PolicyStorage for FileDouble {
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
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        self.write_format_1(bytes)
    }

    fn replace(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        _observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<PersistedPolicy, WriteFailure> {
        self.write_format_1(bytes)
    }

    fn write_document(
        &self,
        _source: PolicyConfigurationSource,
        _configured_path: &Path,
        observation: &mut Observation,
        bytes: &[u8],
    ) -> Result<Observation, WriteFailure> {
        let gate = self.gate.lock().take();
        if let Some(gate) = gate {
            // The write is synchronous, so it waits on a channel of the standard library, which parks the thread that
            // runs it and no other.
            // A dropped sender ends the wait too, so a test that fails before it releases the write still ends.
            let _ = gate.entered.send(());
            let _ = gate.release.recv();
        }
        let fault = self.fault.lock().take();
        match &fault {
            Some(Fault::WriteFails) => {
                return Err(WriteFailure::PrePublication(anyhow::anyhow!(
                    "injected failure before publication"
                )));
            }
            Some(Fault::WriteFailsAndWritesAreRefused(capability, reason)) => {
                self.refuse_writes(*capability, *reason);
                return Err(WriteFailure::PrePublication(anyhow::anyhow!(
                    "injected failure before publication"
                )));
            }
            Some(Fault::ChangedBeforeWrite(content)) => self.set_content(content),
            Some(Fault::ChangedBeforeFailedWrite(content)) => {
                self.set_content(content);
                return Err(WriteFailure::PrePublication(anyhow::anyhow!(
                    "injected failure before publication"
                )));
            }
            Some(Fault::ChangedAfterWrite(_) | Fault::FailsAfterWrite) | None => {}
        }
        if self.observation().fingerprint != observation.fingerprint {
            return Err(WriteFailure::ConcurrentChange(anyhow::anyhow!(
                "the file is not the one the observation saw"
            )));
        }
        self.publish(bytes);
        match &fault {
            Some(Fault::ChangedAfterWrite(content)) => self.set_content(content),
            Some(Fault::FailsAfterWrite) => {
                return Err(WriteFailure::PostPublication(anyhow::anyhow!(
                    "injected failure after publication"
                )));
            }
            Some(
                Fault::WriteFails
                | Fault::WriteFailsAndWritesAreRefused(..)
                | Fault::ChangedBeforeWrite(_)
                | Fault::ChangedBeforeFailedWrite(_),
            )
            | None => {}
        }
        Ok(self.observation())
    }
}

fn store(storage: &Arc<FileDouble>) -> Arc<PolicyStore> {
    PolicyStore::load_with_storage(
        Some(PathBuf::from(POLICY_PATH)),
        Arc::clone(storage) as Arc<dyn PolicyStorage>,
        Monitoring::Available,
    )
}

fn store_converting(storage: &Arc<FileDouble>, converter: format_1::Converter) -> Arc<PolicyStore> {
    PolicyStore::load_with_converter(
        Some(PathBuf::from(POLICY_PATH)),
        Arc::clone(storage) as Arc<dyn PolicyStorage>,
        Monitoring::Available,
        converter,
    )
}

fn management(store: &PolicyStore) -> PolicyManagement {
    store
        .policy_management()
        .expect("the policy path is one a state carries")
}

async fn replace(store: &PolicyStore, expected: &v2::StoreToken, document: &str) -> DocumentReplacement {
    store
        .replace_document(expected, document, crate::audit::tests::noop)
        .await
        .expect("the policy path is one a state carries")
}

/// The error code a replacement outcome is answered with, or `Replaced`.
fn code(outcome: &DocumentReplacement) -> &'static str {
    match outcome {
        DocumentReplacement::StaleStoreToken(_) => "StaleStoreToken",
        DocumentReplacement::PolicyNotWritable(_) => "PolicyNotWritable",
        DocumentReplacement::InvalidPolicy(_) => "InvalidPolicy",
        DocumentReplacement::RevisionNotHigher(_) => "RevisionNotHigher",
        DocumentReplacement::PersistenceFailed => "PersistenceFailed",
        DocumentReplacement::ActivationFailed(_) => "ActivationFailed",
        DocumentReplacement::Replaced(_) => "Replaced",
    }
}

/// The policy management state a replacement outcome carries.
fn state_after(outcome: DocumentReplacement) -> Option<PolicyManagement> {
    match outcome {
        DocumentReplacement::StaleStoreToken(management)
        | DocumentReplacement::PolicyNotWritable(management)
        | DocumentReplacement::RevisionNotHigher(management)
        | DocumentReplacement::ActivationFailed(management)
        | DocumentReplacement::Replaced(management) => Some(management),
        DocumentReplacement::InvalidPolicy(_) | DocumentReplacement::PersistenceFailed => None,
    }
}

/// The identity of the accepted policy the store holds.
fn held(store: &PolicyStore) -> Option<(String, u32)> {
    store
        .accepted_policy()
        .map(|policy| (policy.id().to_owned(), policy.revision().get()))
}

/// A 2.x document whose only defect is the unknown top-level key `Extra`.
fn document_with_unknown_key(id: &str, revision: u32) -> String {
    replacing(&document(id, revision), r#""Rules""#, "\"Extra\": 1,\n  \"Rules\"")
}

/// The error a reader reports for [`document_with_unknown_key`].
fn unknown_key_error() -> PolicyError {
    PolicyError {
        code: PolicyErrorCode::UnknownKey,
        pointer: "/Extra".to_owned(),
    }
}

fn format_1_draft(id: &str) -> serde_json::Value {
    serde_json::json!({
        "PolicyFormatVersion": "1.0.0",
        "Metadata": { "Id": id, "Publisher": "Test" },
        "Enforcement": { "DefaultDecision": "Deny" },
        "Rules": []
    })
}

/// The text of a policy file the 1.x reader accepts.
fn format_1_text(id: &str, revision: u32) -> String {
    let draft: PolicyDraftDocument = serde_json::from_value(format_1_draft(id)).expect("valid draft");
    let policy = draft
        .into_policy_document(revision, Utc::now())
        .expect("valid committed policy");
    serde_json::to_string_pretty(&policy).expect("policy serializes")
}

fn format_1_request(store: &PolicyStore, operation: PolicyReplacementOperation) -> PolicyReplacementRequest {
    let raw = format_1_draft("legacy");
    let validation = store.validate_draft(&raw);
    PolicyReplacementRequest {
        request_kind: PolicyReplacementRequestKind,
        request_version: API_VERSION_STR.into(),
        expected_store_token: store.management_snapshot().store_token,
        operation,
        conflict_handling: PolicyConflictHandling::Reject,
        draft: raw,
        validation_receipt: validation.validation_receipt.expect("valid receipt"),
    }
}

/// `text` with its one occurrence of `pattern` replaced by `replacement`.
///
/// Panics when `text` does not hold `pattern` exactly once, so a fixture never returns its input unchanged.
fn replacing(text: &str, pattern: &str, replacement: &str) -> String {
    assert_eq!(
        text.matches(pattern).count(),
        1,
        "the text holds `{pattern}` once: {text}"
    );
    text.replacen(pattern, replacement, 1)
}

/// The JSON escape that spells `character`, a character of the Basic Multilingual Plane, by its code unit.
fn json_escape(character: char) -> String {
    format!(r"\u{:04x}", u32::from(character))
}

/// The text of a document in format 2.x whose `Revision` is a number larger than any a JSON library need represent.
fn document_with_huge_revision() -> String {
    replacing(
        &document("corp-baseline", 3),
        r#""Revision": 3"#,
        r#""Revision": 1e999"#,
    )
}

/// The text of a file that gives `first` and then `second` as its `PolicyFormatVersion`.
fn document_with_format_versions(first: &str, second: &str) -> String {
    replacing(
        &document("corp-baseline", 3),
        r#""PolicyFormatVersion": "2.0.0""#,
        &format!(r#""PolicyFormatVersion": "{first}", "PolicyFormatVersion": "{second}""#),
    )
}

/// `text` with the `Publisher` of its `Metadata` written twice, so an object other than the document repeats a key.
fn repeating_its_publisher(text: &str) -> String {
    replacing(
        text,
        r#""Publisher": "Test""#,
        r#""Publisher": "Test", "Publisher": "Test""#,
    )
}

/// `text` with one more member of the document, whose value nests arrays down to `level`.
///
/// The document is level 1, so the value is `level - 1` arrays, each inside the one before.
fn with_value_nested_to_level(text: &str, level: usize) -> String {
    let arrays = level - 1;
    let value = format!("{}{}", "[".repeat(arrays), "]".repeat(arrays));
    replacing(text, r#""Metadata""#, &format!(r#""Nested": {value}, "Metadata""#))
}

/// `text` with one more `PolicyFormatVersion`, of value `version`, as the last member of the document.
fn ending_with_format_version(text: &str, version: &str) -> String {
    let end = text.rfind('}').expect("text of an object");
    format!(r#"{}, "PolicyFormatVersion": "{version}" }}"#, text[..end].trim_end())
}

/// Converts a 1.x policy to a 2.x document that keeps its identity, and reports one difference.
fn convert_keeping_identity(policy: &PolicyDocument) -> Result<format_1::Conversion, format_1::Refused> {
    Ok(format_1::Conversion {
        document: document(&policy.metadata.id.0, policy.metadata.revision),
        differences: vec!["rule priorities are not kept".to_owned()],
    })
}

/// Converts every 1.x policy to text that is not a policy document.
fn convert_to_invalid_document(_policy: &PolicyDocument) -> Result<format_1::Conversion, format_1::Refused> {
    Ok(format_1::Conversion {
        document: "{".to_owned(),
        differences: Vec::new(),
    })
}

/// Counts the warnings logged by one module of the policy store.
struct ModuleWarnings {
    /// The end of the target of the module, which starts with the name of the crate.
    module: &'static str,
    count: Arc<AtomicUsize>,
}

impl tracing::Subscriber for ModuleWarnings {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let metadata = event.metadata();
        if *metadata.level() == tracing::Level::WARN && metadata.target().ends_with(self.module) {
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Counts, until the returned guard drops, the warnings the current thread logs while it builds the 2.0 view.
fn count_view_warnings() -> (Arc<AtomicUsize>, impl Sized) {
    count_warnings_of("policy_store::document")
}

/// Counts, until the returned guard drops, the warnings the current thread logs while it observes the policy file.
fn count_observation_warnings() -> (Arc<AtomicUsize>, impl Sized) {
    count_warnings_of("policy_store::windows")
}

/// Counts, until the returned guard drops, the warnings the current thread logs from the module whose target ends with
/// `module`.
///
/// While the process has a single subscriber, `tracing` asks only the thread that first reaches a log statement
/// whether its subscriber listens to it, and keeps the answer for every thread.
/// Tests on other threads reach the same statements without a subscriber, so the guard holds a second one: with more
/// than one, `tracing` asks each of them.
fn count_warnings_of(module: &'static str) -> (Arc<AtomicUsize>, impl Sized) {
    let warnings = Arc::new(AtomicUsize::new(0));
    let counting = tracing::subscriber::set_default(ModuleWarnings {
        module,
        count: Arc::clone(&warnings),
    });
    let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    (warnings, (counting, second))
}

fn recording_audit() -> (crate::audit::WriteAudit, Arc<crate::audit::tests::Recorder>) {
    let sid = Sid::from_well_known(::windows::Win32::Security::WinLocalSystemSid, None).expect("resolve SYSTEM SID");
    crate::audit::tests::begin(&sid, Path::new(r"C:\client.exe"), Path::new(POLICY_PATH))
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn valid_document_file_is_active_with_its_text() {
    let text = document("corp-baseline", 3);
    let store = store(&FileDouble::holding(Some(&text)));

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Active);
    assert_eq!(management.path.as_str(), POLICY_PATH);
    assert_eq!(management.document.as_deref(), Some(text.as_str()));
    assert_eq!(management.invalid_reason, None);
    assert_eq!(management.errors, None);
    assert_eq!(management.read_only_reason, None);
    assert_eq!(held(&store), Some(("corp-baseline".to_owned(), 3)));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn invalid_document_file_is_invalid_with_its_errors() {
    let store = store(&FileDouble::holding(Some(&document_with_unknown_key(
        "corp-baseline",
        3,
    ))));

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Invalid);
    assert_eq!(management.invalid_reason, Some(InvalidReason::InvalidDocument));
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §errors
    assert_eq!(management.errors, Some(vec![unknown_key_error()]));
    assert_eq!(management.document, None);
    assert_eq!(held(&store), None);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn format_1_file_is_unconvertible_while_the_earlier_endpoints_still_read_it() {
    let store = store(&FileDouble::holding(Some(&format_1_text("legacy", 2))));

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Invalid);
    assert_eq!(management.invalid_reason, Some(InvalidReason::Unconvertible));
    assert_eq!(management.errors, None);
    assert_eq!(management.document, None);
    assert_eq!(held(&store), None);
    // oracle: intent Devolutions/now-libraries@77307f5106d9:policies/INTENT.legacy.md §wire-1
    assert_eq!(store.management_snapshot().state, PolicyManagementState::Active);
    assert_eq!(
        store
            .active_policy()
            .map(|policy| (policy.metadata.id.0.clone(), policy.metadata.revision)),
        Some(("legacy".to_owned(), 2))
    );
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn missing_file_is_missing() {
    let store = store(&FileDouble::holding(None));

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Missing);
    assert_eq!(management.document, None);
    assert_eq!(management.invalid_reason, None);
    assert_eq!(management.errors, None);
    assert_eq!(held(&store), None);
}

#[tokio::test]
async fn refused_format_1_policy_is_reported_when_the_file_is_read_and_when_it_changes() {
    let (warnings, _counting) = count_view_warnings();
    let storage = FileDouble::holding(Some(&format_1_text("legacy", 2)));

    let store = store(&storage);
    // oracle: intent Devolutions/now-libraries@77307f5106d9:policies/INTENT.legacy.md §format-1
    assert_eq!(warnings.load(Ordering::SeqCst), 1);

    management(&store);
    store.accepted_policy();
    store.reload_from_disk(ReloadCause::ExternalChange).await;
    // oracle: mutant the refusal is reported again each time the state is read or the unchanged file is observed
    assert_eq!(warnings.load(Ordering::SeqCst), 1);

    storage.set_content(format_1_text("legacy", 3).as_bytes());
    store.reload_from_disk(ReloadCause::ExternalChange).await;
    // oracle: intent Devolutions/now-libraries@77307f5106d9:policies/INTENT.legacy.md §format-1
    assert_eq!(warnings.load(Ordering::SeqCst), 2);
}

// oracle: mutant a valid 2.x policy file logs a failure of the 1.x reader, or a file that reader refuses logs none
#[test]
fn failure_of_the_1x_reader_is_logged_only_for_a_file_that_is_no_valid_document() {
    let cases = [
        ("valid 2.x document", document("corp-baseline", 3), 0),
        (
            "2.x document that is not valid",
            document_with_unknown_key("corp-baseline", 3),
            1,
        ),
        ("file that is not JSON", "{".to_owned(), 1),
        (
            "1.x file with an empty publisher",
            replacing(
                &format_1_text("legacy", 2),
                r#""Publisher": "Test""#,
                r#""Publisher": """#,
            ),
            1,
        ),
    ];
    let (warnings, _counting) = count_observation_warnings();

    for (name, text, expected) in cases {
        let before = warnings.load(Ordering::SeqCst);

        store(&FileDouble::holding(Some(&text)));

        assert_eq!(warnings.load(Ordering::SeqCst) - before, expected, "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn file_the_storage_fails_on_is_invalid_for_the_reason_of_the_failure() {
    let cases = [
        (
            "file that cannot be opened or read",
            DiskFailureReason::Unreadable,
            (PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath),
            InvalidReason::ReadFailed,
        ),
        (
            "location that fails the storage security checks",
            DiskFailureReason::InsecureStorage,
            (PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath),
            InvalidReason::InsecureStorage,
        ),
        (
            "path with an extension the broker does not read",
            DiskFailureReason::UnsupportedFormat,
            (
                PolicyWriteCapability::Unsupported,
                PolicyReadOnlyReason::UnsupportedFormat,
            ),
            InvalidReason::UnsupportedPath,
        ),
    ];

    for (name, failure, (capability, read_only_reason), expected) in cases {
        let store = store(&FileDouble::failing(failure, capability, read_only_reason));

        let management = management(&store);

        assert_eq!(management.state, PolicyState::Invalid, "{name}");
        assert_eq!(management.invalid_reason, Some(expected), "{name}");
        assert_eq!(management.errors, None, "{name}");
        assert_eq!(management.document, None, "{name}");
        assert_eq!(held(&store), None, "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn file_the_storage_does_not_write_is_read_only_for_the_reason_of_the_storage() {
    let cases = [
        (
            "path with an extension the broker does not write",
            (
                PolicyWriteCapability::Unsupported,
                PolicyReadOnlyReason::UnsupportedFormat,
            ),
            ReadOnlyReason::UnsupportedPath,
        ),
        (
            "location that fails the storage security checks",
            (PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath),
            ReadOnlyReason::UnsafePath,
        ),
        (
            "directory the broker lacks the permissions to write",
            (
                PolicyWriteCapability::ReadOnly,
                PolicyReadOnlyReason::InsufficientPermissions,
            ),
            ReadOnlyReason::InsufficientPermissions,
        ),
        (
            "file system that cannot replace a file atomically",
            (
                PolicyWriteCapability::Unsupported,
                PolicyReadOnlyReason::UnsupportedFileSystem,
            ),
            ReadOnlyReason::UnsupportedFileSystem,
        ),
    ];

    for (name, (capability, read_only_reason), expected) in cases {
        let text = document("corp-baseline", 3);
        let store = store(&FileDouble::read_only(&text, capability, read_only_reason));

        let management = management(&store);

        assert_eq!(management.read_only_reason, Some(expected), "{name}");
        assert_eq!(management.state, PolicyState::Active, "{name}");
    }
}

// oracle: mutant a storage that stopped managing the file gives the 2.0 endpoints no reason, or another one
#[test]
fn file_the_storage_stopped_managing_is_read_only_as_unwatched() {
    let store = store(&FileDouble::read_only(
        &document("corp-baseline", 3),
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::ManagementDisabled,
    ));

    assert_eq!(
        management(&store).read_only_reason,
        Some(ReadOnlyReason::MonitoringUnavailable)
    );
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn converted_format_1_policy_is_active_with_the_text_of_its_file() {
    let text = format_1_text("legacy", 2);
    let store = store_converting(&FileDouble::holding(Some(&text)), convert_keeping_identity);

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Active);
    assert_eq!(management.document.as_deref(), Some(text.as_str()));
    assert_eq!(management.invalid_reason, None);
    assert_eq!(held(&store), Some(("legacy".to_owned(), 2)));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[test]
fn conversion_that_is_no_valid_document_is_unconvertible() {
    let store = store_converting(
        &FileDouble::holding(Some(&format_1_text("legacy", 2))),
        convert_to_invalid_document,
    );

    let management = management(&store);

    assert_eq!(management.state, PolicyState::Invalid);
    assert_eq!(management.invalid_reason, Some(InvalidReason::Unconvertible));
    assert_eq!(management.document, None);
    assert_eq!(held(&store), None);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn file_that_cannot_be_watched_is_invalid_and_read_only() {
    let store = store(&FileDouble::holding(Some(&document("corp-baseline", 3))));

    store.mark_watcher_unavailable().await;
    let management = management(&store);

    assert_eq!(management.state, PolicyState::Invalid);
    assert_eq!(management.invalid_reason, Some(InvalidReason::MonitoringUnavailable));
    assert_eq!(management.read_only_reason, Some(ReadOnlyReason::MonitoringUnavailable));
    assert_eq!(management.document, None);
    assert_eq!(held(&store), None);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn file_is_read_only_as_unwatched_until_the_broker_watches_it() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = PolicyStore::load_with_storage(
        Some(PathBuf::from(POLICY_PATH)),
        Arc::clone(&storage) as Arc<dyn PolicyStorage>,
        Monitoring::Initializing,
    );

    let before = management(&store);
    store.mark_monitoring_ready().await;
    let after = management(&store);

    assert_eq!(before.read_only_reason, Some(ReadOnlyReason::MonitoringUnavailable));
    assert_eq!(after.read_only_reason, None);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn file_changed_by_someone_else_is_the_accepted_policy_after_a_reload() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let before = management(&store);
    let changed = document("corp-baseline", 4);

    storage.set_content(changed.as_bytes());
    store.reload_from_disk(ReloadCause::ExternalChange).await;
    let after = management(&store);

    assert_eq!(after.state, PolicyState::Active);
    assert_eq!(after.document.as_deref(), Some(changed.as_str()));
    assert_ne!(after.store_token, before.store_token);
    assert_eq!(held(&store), Some(("corp-baseline".to_owned(), 4)));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn replacement_with_another_store_token_is_stale() {
    let text = document("corp-baseline", 3);
    let storage = FileDouble::holding(Some(&text));
    let store = store(&storage);
    let expected = v2::StoreToken::parse("not-the-current-token").expect("valid store token");

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "StaleStoreToken");
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
    assert_eq!(state_after(outcome), Some(management(&store)));
    assert_eq!(management(&store).document.as_deref(), Some(text.as_str()));
    assert_eq!(storage.content(), Some(text.into_bytes()));
    assert_eq!(storage.writes(), 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn replacement_after_the_file_changed_is_stale_and_reports_the_changed_file() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;
    let changed = document("corp-baseline", 4);

    storage.set_content(changed.as_bytes());
    let outcome = replace(&store, &expected, &document("corp-baseline", 5)).await;

    assert_eq!(code(&outcome), "StaleStoreToken");
    let after = state_after(outcome).expect("a stale replacement carries the state after the request");
    assert_eq!(after.document.as_deref(), Some(changed.as_str()));
    assert_ne!(after.store_token, expected);
    assert_eq!(storage.content(), Some(changed.into_bytes()));
    assert_eq!(storage.writes(), 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn stale_store_token_is_decided_before_writability() {
    let storage = FileDouble::read_only(
        &document("corp-baseline", 3),
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::UnsafePath,
    );
    let store = store(&storage);
    let expected = v2::StoreToken::parse("not-the-current-token").expect("valid store token");

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "StaleStoreToken");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn stale_store_token_is_decided_before_an_unwatched_file_is_refused() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    store.mark_watcher_unavailable().await;
    let expected = v2::StoreToken::parse("not-the-current-token").expect("valid store token");

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "StaleStoreToken");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn policy_that_became_read_only_after_its_state_was_read_is_not_writable() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;

    storage.refuse_writes(
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::InsufficientPermissions,
    );
    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PolicyNotWritable");
    let after = state_after(outcome).expect("an unwritable replacement carries the state after the request");
    assert_eq!(after.read_only_reason, Some(ReadOnlyReason::InsufficientPermissions));
    assert_eq!(storage.writes(), 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn read_only_policy_is_not_writable_whatever_the_document() {
    let text = document("corp-baseline", 3);
    let storage = FileDouble::read_only(&text, PolicyWriteCapability::ReadOnly, PolicyReadOnlyReason::UnsafePath);
    let store = store(&storage);
    let expected = management(&store).store_token;

    let outcome = replace(&store, &expected, &document_with_unknown_key("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PolicyNotWritable");
    let after = state_after(outcome).expect("an unwritable replacement carries the state after the request");
    assert_eq!(after.read_only_reason, Some(ReadOnlyReason::UnsafePath));
    assert_eq!(after.document.as_deref(), Some(text.as_str()));
    assert_eq!(storage.writes(), 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn policy_that_cannot_be_watched_is_not_writable() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    store.mark_watcher_unavailable().await;
    let expected = management(&store).store_token;

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PolicyNotWritable");
    let after = state_after(outcome).expect("an unwritable replacement carries the state after the request");
    assert_eq!(after.read_only_reason, Some(ReadOnlyReason::MonitoringUnavailable));
    assert_eq!(storage.writes(), 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn invalid_document_is_refused_with_its_errors_before_its_revision_is_compared() {
    let text = document("corp-baseline", 3);
    let storage = FileDouble::holding(Some(&text));
    let store = store(&storage);
    let expected = management(&store).store_token;

    let outcome = replace(&store, &expected, &document_with_unknown_key("corp-baseline", 2)).await;

    assert!(
        matches!(&outcome, DocumentReplacement::InvalidPolicy(errors) if *errors == [unknown_key_error()]),
        "{outcome:?}"
    );
    assert_eq!(storage.content(), Some(text.into_bytes()));
    assert_eq!(held(&store), Some(("corp-baseline".to_owned(), 3)));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn revision_that_is_not_higher_for_the_same_id_is_refused_before_writing() {
    for (name, revision) in [("equal revision", 3), ("lower revision", 2)] {
        let text = document("corp-baseline", 3);
        let storage = FileDouble::holding(Some(&text));
        let store = store(&storage);
        let expected = management(&store).store_token;
        storage.fail_next_write(Fault::WriteFails);

        let outcome = replace(&store, &expected, &document("corp-baseline", revision)).await;

        assert_eq!(code(&outcome), "RevisionNotHigher", "{name}");
        let after = state_after(outcome).expect("a refused revision carries the state after the request");
        assert_eq!(after.document.as_deref(), Some(text.as_str()), "{name}");
        assert_eq!(storage.content(), Some(text.into_bytes()), "{name}");
        assert_eq!(storage.writes(), 0, "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn refused_revision_is_answered_with_the_state_after_the_request() {
    let storage = FileDouble::read_only(
        &document("corp-baseline", 3),
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::InsufficientPermissions,
    );
    let store = store(&storage);
    let before = management(&store);

    storage.allow_writes();
    let outcome = replace(&store, &before.store_token, &document("corp-baseline", 3)).await;

    assert_eq!(code(&outcome), "RevisionNotHigher");
    let after = state_after(outcome).expect("a refused revision carries the state after the request");
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §replacement
    assert_eq!(after.read_only_reason, None);
    assert_eq!(after, management(&store));
    // oracle: mutant a refused replacement gives the unchanged file another store token
    assert_eq!(after.store_token, before.store_token);
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn state_read_after_an_invalid_document_is_the_one_the_request_was_decided_on() {
    let storage = FileDouble::read_only(
        &document("corp-baseline", 3),
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::InsufficientPermissions,
    );
    let store = store(&storage);
    let expected = management(&store).store_token;

    storage.allow_writes();
    let outcome = replace(&store, &expected, &document_with_unknown_key("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "InvalidPolicy");
    let after = management(&store);
    assert_eq!(after.read_only_reason, None);
    // oracle: mutant a refused replacement gives the unchanged file another store token
    assert_eq!(after.store_token, expected);
}

// A request is `PersistenceFailed` only when it is not `PolicyNotWritable`, which it is "when the current state has a
// `ReadOnlyReason`".
// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn state_read_after_a_failed_write_has_no_reason_the_storage_no_longer_gives() {
    let storage = FileDouble::read_only(
        &document("corp-baseline", 3),
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::InsufficientPermissions,
    );
    let store = store(&storage);
    let expected = management(&store).store_token;

    storage.allow_writes();
    storage.fail_next_write(Fault::WriteFails);
    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PersistenceFailed");
    let after = management(&store);
    assert_eq!(after.read_only_reason, None);
    // oracle: mutant a failed write gives the unchanged file another store token
    assert_eq!(after.store_token, expected);
}

// The state has a `ReadOnlyReason` "when a replacement cannot write the policy".
// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn state_read_after_a_failed_write_has_the_reason_the_storage_gives_since_the_write() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;
    storage.fail_next_write(Fault::WriteFailsAndWritesAreRefused(
        PolicyWriteCapability::ReadOnly,
        PolicyReadOnlyReason::InsufficientPermissions,
    ));

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PersistenceFailed");
    assert_eq!(
        management(&store).read_only_reason,
        Some(ReadOnlyReason::InsufficientPermissions)
    );
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn accepted_replacement_holds_the_document_exactly_as_sent() {
    let cases = [
        (
            "same id and a higher revision",
            Some(document("corp-baseline", 3)),
            document("corp-baseline", 4),
            ("corp-baseline", 4),
        ),
        (
            "another id and a lower revision",
            Some(document("corp-baseline", 3)),
            document("other", 1),
            ("other", 1),
        ),
        ("no file", None, document("corp-baseline", 1), ("corp-baseline", 1)),
        (
            "invalid file with a higher revision",
            Some(document_with_unknown_key("corp-baseline", 9)),
            document("corp-baseline", 1),
            ("corp-baseline", 1),
        ),
        (
            "file in an earlier format",
            Some(format_1_text("corp-baseline", 9)),
            document("corp-baseline", 1),
            ("corp-baseline", 1),
        ),
        (
            "document with a byte order mark",
            Some(document("corp-baseline", 3)),
            format!("\u{FEFF}{}", document("corp-baseline", 4)),
            ("corp-baseline", 4),
        ),
    ];

    for (name, file, sent, (id, revision)) in cases {
        let storage = FileDouble::holding(file.as_deref());
        let store = store(&storage);
        let expected = management(&store).store_token;

        let outcome = replace(&store, &expected, &sent).await;

        assert_eq!(code(&outcome), "Replaced", "{name}");
        let after = state_after(outcome).expect("a replacement response carries the state");
        assert_eq!(after.state, PolicyState::Active, "{name}");
        assert_eq!(after.document.as_deref(), Some(sent.as_str()), "{name}");
        assert_ne!(after.store_token, expected, "{name}");
        assert_eq!(management(&store), after, "{name}");
        assert_eq!(held(&store), Some((id.to_owned(), revision)), "{name}");
        assert_eq!(storage.content(), Some(sent.into_bytes()), "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn write_that_fails_leaves_the_policy_as_it_was() {
    let text = document("corp-baseline", 3);
    let storage = FileDouble::holding(Some(&text));
    let store = store(&storage);
    let expected = management(&store).store_token;
    storage.fail_next_write(Fault::WriteFails);

    let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

    assert_eq!(code(&outcome), "PersistenceFailed");
    assert_eq!(storage.content(), Some(text.into_bytes()));
    assert_eq!(held(&store), Some(("corp-baseline".to_owned(), 3)));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn file_that_changes_before_the_write_is_never_written_over() {
    let cases = [
        (
            "write that the change makes fail",
            Fault::ChangedBeforeWrite as fn(Vec<u8>) -> Fault,
        ),
        (
            "write that fails without telling that the file changed",
            Fault::ChangedBeforeFailedWrite,
        ),
    ];

    for (name, fault) in cases {
        let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
        let store = store(&storage);
        let expected = management(&store).store_token;
        let changed = document("corp-baseline", 7);
        storage.fail_next_write(fault(changed.clone().into_bytes()));

        let outcome = replace(&store, &expected, &document("corp-baseline", 4)).await;

        assert_eq!(code(&outcome), "StaleStoreToken", "{name}");
        let after = state_after(outcome).expect("a stale replacement carries the state after the request");
        assert_eq!(after.document.as_deref(), Some(changed.as_str()), "{name}");
        assert_eq!(storage.content(), Some(changed.into_bytes()), "{name}");
        assert_eq!(storage.writes(), 0, "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn written_document_the_broker_does_not_hold_is_an_activation_failure() {
    let cases = [
        (
            "file that then holds no document",
            "{".to_owned(),
            PolicyState::Invalid,
            None,
        ),
        (
            "file that then holds another valid document",
            document("corp-baseline", 9),
            PolicyState::Active,
            Some(("corp-baseline".to_owned(), 9)),
        ),
    ];

    for (name, changed, state, policy) in cases {
        let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
        let store = store(&storage);
        let expected = management(&store).store_token;
        let sent = document("corp-baseline", 4);
        storage.fail_next_write(Fault::ChangedAfterWrite(changed.into_bytes()));

        let outcome = replace(&store, &expected, &sent).await;

        assert_eq!(code(&outcome), "ActivationFailed", "{name}");
        let after = state_after(outcome).expect("an activation failure carries the state after the request");
        assert_eq!(after.state, state, "{name}");
        assert_eq!(after, management(&store), "{name}");
        assert_eq!(held(&store), policy, "{name}");
        assert_eq!(storage.writes(), 1, "{name}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn written_document_the_broker_holds_is_replaced_whatever_failed_after_the_write() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;
    let sent = document("corp-baseline", 4);
    storage.fail_next_write(Fault::FailsAfterWrite);

    let outcome = replace(&store, &expected, &sent).await;

    assert_eq!(code(&outcome), "Replaced");
    assert_eq!(management(&store).document.as_deref(), Some(sent.as_str()));
    assert_eq!(held(&store), Some(("corp-baseline".to_owned(), 4)));
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §replacement
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_one_of_two_replacements_with_the_same_store_token_succeeds() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;
    let (entered, release) = storage.hold_next_write();

    // The first replacement runs on a worker thread, which its write parks while the test body goes on here.
    let mut first = tokio::spawn({
        let store = Arc::clone(&store);
        let expected = expected.clone();
        async move { replace(&store, &expected, &document("corp-baseline", 4)).await }
    });
    tokio::select! {
        entered = entered => entered.expect("the storage keeps the gate until a write enters it"),
        outcome = &mut first => panic!("the first replacement ended before it wrote: {outcome:?}"),
    }

    // The second replacement arrives while the first is writing, and gets no further than the first lets it.
    let sent_second = document("corp-baseline", 5);
    let mut second = std::pin::pin!(replace(&store, &expected, &sent_second));
    let arrived = std::future::poll_fn(|context| Poll::Ready(second.as_mut().poll(context))).await;
    // oracle: mutant the store lets a second replacement observe the storage while the first one is writing
    assert!(
        arrived.is_pending(),
        "the second replacement ended while the first was writing: {arrived:?}"
    );
    assert_eq!(storage.writes(), 0);

    release.send(()).expect("the first replacement waits in its write");
    let first_outcome = first.await.expect("the first replacement ends without a panic");
    let second_outcome = second.await;

    assert_eq!(code(&first_outcome), "Replaced");
    assert_eq!(code(&second_outcome), "StaleStoreToken");
    assert_eq!(storage.writes(), 1);
}

// oracle: mutant the earlier endpoints may write a file in format 2.x, or lose a file whose format cannot be told
#[test]
fn earlier_endpoints_write_no_file_the_reader_tells_is_in_format_2() {
    let unwritable = (
        PolicyWriteCapability::Unsupported,
        Some(PolicyReadOnlyReason::UnsupportedFormat),
    );
    let writable = (PolicyWriteCapability::Writable, None);
    let with_escaped_key = replacing(
        &document("corp-baseline", 3),
        r#""PolicyFormatVersion""#,
        &format!(r#""PolicyFormat{}ersion""#, json_escape('V')),
    );
    let with_escaped_version = replacing(
        &document("corp-baseline", 3),
        r#""2.0.0""#,
        &format!(r#""2.0.{}""#, json_escape('0')),
    );
    let cases = [
        ("valid document", document("corp-baseline", 3), unwritable),
        (
            "valid document after a byte order mark",
            format!("\u{FEFF}{}", document("corp-baseline", 3)),
            unwritable,
        ),
        (
            "document with an unknown key",
            document_with_unknown_key("corp-baseline", 3),
            unwritable,
        ),
        (
            "document without a required key that is not the format version",
            replacing(&document("corp-baseline", 3), r#""Publisher": "Test", "#, ""),
            unwritable,
        ),
        (
            "document with a number of any magnitude",
            document_with_huge_revision(),
            unwritable,
        ),
        (
            "document that repeats a key of another object",
            repeating_its_publisher(&document("corp-baseline", 3)),
            unwritable,
        ),
        (
            "document that repeats a key of another object, after a byte order mark",
            format!("\u{FEFF}{}", repeating_its_publisher(&document("corp-baseline", 3))),
            unwritable,
        ),
        (
            "document that repeats a key of another object and holds a number of any magnitude",
            repeating_its_publisher(&document_with_huge_revision()),
            unwritable,
        ),
        (
            "1.x file that repeats a key of another object",
            repeating_its_publisher(&format_1_text("legacy", 2)),
            writable,
        ),
        (
            "file that repeats a key of another object, with a format version that is no string",
            repeating_its_publisher(&replacing(&document("corp-baseline", 3), r#""2.0.0""#, "2")),
            writable,
        ),
        (
            "file that repeats a key of another object, without a format version",
            r#"{ "Metadata": { "Publisher": "Test", "Publisher": "Test" } }"#.to_owned(),
            writable,
        ),
        (
            "file that repeats a key of another object, then gives an earlier format version",
            ending_with_format_version(&repeating_its_publisher(&document("corp-baseline", 3)), "1.0.0"),
            writable,
        ),
        (
            "file that gives an earlier format version, then repeats a key of another object",
            ending_with_format_version(&repeating_its_publisher(&format_1_text("legacy", 2)), "2.0.0"),
            writable,
        ),
        (
            "file that gives format version 1.0.0 and then 2.0.0",
            document_with_format_versions("1.0.0", "2.0.0"),
            writable,
        ),
        (
            "file that gives format version 2.0.0 and then 1.0.0",
            document_with_format_versions("2.0.0", "1.0.0"),
            writable,
        ),
        (
            "document that gives format version 2.0.0 twice",
            document_with_format_versions("2.0.0", "2.0.0"),
            unwritable,
        ),
        (
            "document that repeats a key of another object, then gives format version 2.0.0 again",
            ending_with_format_version(&repeating_its_publisher(&document("corp-baseline", 3)), "2.0.0"),
            unwritable,
        ),
        // Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §json:
        // "Keys match only with their exact characters, after JSON escapes are decoded."
        // The reader reads the key as `PolicyFormatVersion` and accepts the document.
        (
            "document that spells its format version key with an escape",
            with_escaped_key.clone(),
            unwritable,
        ),
        // The reader reports the repeated key alone, and the member decides, read with its escape decoded.
        (
            "document that spells its format version key with an escape and repeats a key of another object",
            repeating_its_publisher(&with_escaped_key),
            unwritable,
        ),
        // Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §json:
        // "A policy document is one JSON value as RFC 8259 defines it", where an escape spells the character it names.
        // The reader reads the value as `2.0.0` and accepts the document.
        (
            "document that spells its format version with an escape",
            with_escaped_version.clone(),
            unwritable,
        ),
        // The reader reports the repeated key alone, and the member decides, read with its escape decoded.
        (
            "document that spells its format version with an escape and repeats a key of another object",
            repeating_its_publisher(&with_escaped_version),
            unwritable,
        ),
        // Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §json:
        // a document is malformed when it "nests arrays and objects more than 64 levels
        // deep, counting the top-level object as level 1".
        // The reader reads a value nested to level 64 and reports the key of that value as unknown.
        (
            "document with a value nested to level 64",
            with_value_nested_to_level(&document("corp-baseline", 3), 64),
            unwritable,
        ),
        // The reader reports the repeated key alone, and the member decides, the nested value skipped.
        (
            "document with a value nested to level 64 that repeats a key of another object",
            repeating_its_publisher(&with_value_nested_to_level(&document("corp-baseline", 3), 64)),
            unwritable,
        ),
        // The reader reports a value nested to level 65 as a malformed document, repeated key or not, so nothing
        // tells the format of the file.
        (
            "file with a value nested to level 65 that repeats a key of another object",
            repeating_its_publisher(&with_value_nested_to_level(&document("corp-baseline", 3), 65)),
            writable,
        ),
        (
            "file with another format version",
            replacing(&document("corp-baseline", 3), "2.0.0", "1.0.0"),
            writable,
        ),
        (
            "file with a format version that is no string",
            replacing(&document("corp-baseline", 3), r#""2.0.0""#, "2"),
            writable,
        ),
        (
            "file without a format version",
            r#"{ "Metadata": {} }"#.to_owned(),
            writable,
        ),
        ("file that is not JSON", "{".to_owned(), writable),
        ("file that is no object", r#"["2.0.0"]"#.to_owned(), writable),
    ];

    for (name, text, expected) in cases {
        let store = store(&FileDouble::holding(Some(&text)));

        let management = store.management_snapshot();

        assert_eq!(
            (management.write_capability, management.read_only_reason),
            expected,
            "{name}"
        );
    }
}

// oracle: mutant a 1.x management write replaces a policy file in format 2.x
#[tokio::test]
async fn format_1_write_never_replaces_a_format_2_file() {
    let files = [
        ("valid document", document("corp-baseline", 3)),
        ("invalid document", document_with_unknown_key("corp-baseline", 3)),
        ("document with a number of any magnitude", document_with_huge_revision()),
        (
            "document that repeats a key of another object",
            repeating_its_publisher(&document("corp-baseline", 3)),
        ),
        (
            "document that gives format version 2.0.0 twice",
            document_with_format_versions("2.0.0", "2.0.0"),
        ),
    ];
    let operations = [
        PolicyReplacementOperation::Repair,
        PolicyReplacementOperation::Create,
        PolicyReplacementOperation::Update,
        PolicyReplacementOperation::ReplaceIdentity,
    ];

    for (name, text) in files {
        for operation in operations {
            let storage = FileDouble::holding(Some(&text));
            let store = store(&storage);

            let result = store.replace_for_tests(format_1_request(&store, operation)).await;

            assert!(result.is_err(), "{name}, {operation:?}");
            assert_eq!(
                storage.content(),
                Some(text.clone().into_bytes()),
                "{name}, {operation:?}"
            );
        }
    }
}

// oracle: mutant a replacement of the 2.0 encoding leaves no terminal event, or one of another kind
#[tokio::test]
async fn replacement_outcome_is_audited_once() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    let expected = management(&store).store_token;

    let (refused_audit, refused) = recording_audit();
    store
        .replace_document(&expected, &document("corp-baseline", 3), || refused_audit)
        .await
        .expect("the policy path is one a state carries");
    let (accepted_audit, accepted) = recording_audit();
    store
        .replace_document(&expected, &document("corp-baseline", 4), || accepted_audit)
        .await
        .expect("the policy path is one a state carries");

    let codes = |recorder: &crate::audit::tests::Recorder| {
        recorder
            .events()
            .iter()
            .map(|entry| entry.event_code)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        codes(&refused),
        [
            Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
            Some(agent_sysevent_codes::POLICY_CHANGE_FAILED)
        ]
    );
    assert_eq!(
        codes(&accepted),
        [
            Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
            Some(agent_sysevent_codes::POLICY_CHANGE_SUCCEEDED)
        ]
    );
}

#[tokio::test]
async fn replacement_for_a_path_no_state_carries_fails_before_it_is_audited() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = PolicyStore::load_with_storage(
        Some(PathBuf::new()),
        Arc::clone(&storage) as Arc<dyn PolicyStorage>,
        Monitoring::Available,
    );
    let expected = v2::StoreToken::parse("any-token").expect("valid store token");
    let audited = std::cell::Cell::new(false);

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
    assert!(store.policy_management().is_err());

    let outcome = store
        .replace_document(&expected, &document("corp-baseline", 4), || {
            audited.set(true);
            crate::audit::tests::noop()
        })
        .await;

    // oracle: mutant a replacement no response can report the outcome of is audited as attempted, or writes the file
    assert!(outcome.is_err());
    assert!(!audited.get());
    assert_eq!(storage.writes(), 0);
}

// oracle: mutant a replacement of a policy the earlier endpoints enforce records no replaced policy
#[tokio::test]
async fn replacement_of_a_format_1_policy_is_audited_with_the_identity_it_replaced() {
    let storage = FileDouble::holding(Some(&format_1_text("legacy", 2)));
    let store = store(&storage);
    let expected = management(&store).store_token;

    let (audit, recorder) = recording_audit();
    let outcome = store
        .replace_document(&expected, &document("corp-baseline", 1), || audit)
        .await
        .expect("the policy path is one a state carries");

    assert_eq!(code(&outcome), "Replaced");
    let events = recorder.events();
    let field = |name: &str| {
        events[1]
            .fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(field("old_id"), Some("legacy"));
    assert_eq!(field("old_revision"), Some("2"));
    assert_eq!(field("new_id"), Some("corp-baseline"));
    assert_eq!(field("new_revision"), Some("1"));
}

// oracle: mutant a 2.x policy an administrator wrote and the broker accepted is audited as a rejected change
#[tokio::test(flavor = "current_thread")]
async fn accepted_document_written_by_someone_else_is_audited_as_applied() {
    let storage = FileDouble::holding(Some(&document("corp-baseline", 3)));
    let store = store(&storage);
    crate::audit::tests::take_events();

    storage.set_content(document("corp-baseline", 4).as_bytes());
    store.reload_from_disk(ReloadCause::ExternalChange).await;

    let codes = crate::audit::tests::take_events()
        .iter()
        .map(|entry| entry.event_code)
        .collect::<Vec<_>>();
    assert_eq!(codes, [Some(agent_sysevent_codes::POLICY_EXTERNAL_CHANGE_APPLIED)]);
}
