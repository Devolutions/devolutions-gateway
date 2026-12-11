//! Single-use bypass tokens that authorize remote package operations.
//!
//! The Agent issues a bypass token from the authority's operation fields and a target Windows SID.
//! The broker consumes it against the pipe caller and the decoded request.
//! The bypass token binds the authority operation fields, generated request ID and safe values for other effectful fields.
//! Caller identity is verified separately, and non-effectful metadata is excluded.
//! The store is in-memory only: bypass tokens do not survive a restart.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use now_policy_api::{
    self as api, Elevation, ManagerName, Operation, PackageIdentifier, PackageRequest, RequestSource, Scope,
    VersionString,
};
use parking_lot::Mutex;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use win_api_wrappers::identity::sid::Sid;

/// How long a bypass token stays pending after it is issued.
pub const BYPASS_TOKEN_LIFETIME: Duration = Duration::from_secs(60);
const MAX_PENDING_BYPASS_TOKENS: usize = 256;
const MAX_RECORDS: usize = 1024;

/// Opaque bearer secret authorizing one request; never logged or included in errors.
///
/// It is 64 lowercase hexadecimal characters, so it is safe to send in an HTTP header.
pub struct BypassToken(String);

impl BypassToken {
    /// Returns the secret to hand to the authorized client.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BypassToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BypassToken(<redacted>)")
    }
}

/// The Broker request fields a bypass token binds, before a target SID or request ID is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassRequest {
    pub operation: Operation,
    pub manager: ManagerName,
    /// Broker `Source.Name`, compared exactly without Unicode normalization; empty selects the default or no feed.
    pub source_name: String,
    /// Authority-authorized `Source.Url`, compared exactly; `None` authorizes no URL.
    /// Whether a manager honors or safely handles it is for the integration to decide.
    pub source_url: Option<String>,
    pub package_id: PackageIdentifier,
    /// Exact requested version, or `None` when no version is requested.
    pub version: Option<VersionString>,
    pub scope: Option<Scope>,
    pub requested_elevation: Elevation,
    /// Fixed `Options.NoUpgrade` value the request must carry.
    ///
    /// The Agent sets it for WinGet installs so an install cannot upgrade an existing package.
    pub no_upgrade: bool,
}

impl BypassRequest {
    /// Validates the exact [`PackageRequest`] a bypass token for these fields authorizes against the Broker's
    /// source-name, elevation and bypass command rules; see the "Package operations" section of
    /// [`CONTRACT.package-management.md`][contract].
    ///
    /// [contract]: ../../../agent-channel-proto/CONTRACT.package-management.md#operations
    pub fn validate(&self) -> anyhow::Result<()> {
        if !source_fits(self) {
            anyhow::bail!("{}", IssueError::InvalidSource);
        }
        let request = canonical_request(self, &Uuid::nil());
        if let Err((_, message)) = crate::server::check_bypass_request(&request) {
            anyhow::bail!(message);
        }
        crate::command_builder::build_bypass_command(&request).map(|_| ())
    }

    /// Attaches `target_sid` so [`BypassTokenStore::issue`] can mint a bypass token for these fields.
    pub fn into_spec(self, target_sid: Sid) -> BypassTokenSpec {
        BypassTokenSpec {
            request: self,
            target_sid,
        }
    }
}

/// Whether `spec`'s source name and URL fit its operation: an install needs a source name, an uninstall has no
/// source, and an update with an empty name has no URL.
fn source_fits(spec: &BypassRequest) -> bool {
    match spec.operation {
        Operation::Install => !spec.source_name.is_empty(),
        Operation::Update => !spec.source_name.is_empty() || spec.source_url.is_none(),
        Operation::Uninstall => spec.source_name.is_empty() && spec.source_url.is_none(),
    }
}

/// The authority fields a bypass token is bound to.
#[derive(Debug, Clone)]
pub struct BypassTokenSpec {
    pub request: BypassRequest,
    /// SID of the user the operation runs as, taken from the authority's selection.
    pub target_sid: Sid,
}

/// A newly issued bypass token and the broker request ID it is bound to.
#[derive(Debug)]
pub struct IssuedBypassToken {
    pub bypass_token: BypassToken,
    /// Lowercase hyphenated UUID the broker request must carry as `RequestId`.
    pub request_id: Uuid,
}

/// A bypass token that was pending when it was looked up, identified without its secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PendingBypassToken {
    key: [u8; 32],
    expires_at: Instant,
}

impl PendingBypassToken {
    /// When the bypass token expires; it cannot be consumed from then on.
    pub(crate) fn expires_at(&self) -> Instant {
        self.expires_at
    }
}

/// The pipe caller, after the handler has authenticated it.
///
/// Constructing one asserts that the pipe handler resolved the request's `Client.EffectiveUser` to `sid`
/// and verified `Client.ClientExecutablePath` against the retained image of the connected process.
/// Those two strings are excluded from the bypass token comparison, so only this assertion covers them.
#[derive(Debug, Clone)]
pub struct VerifiedCaller {
    sid: Sid,
}

impl VerifiedCaller {
    pub fn new(sid: Sid) -> Self {
        Self { sid }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// Too many unexpired bypass tokens are pending.
    Full,
    /// The request has no canonical representation.
    Unserializable,
    /// The source does not fit the operation: an install needs a source name, an uninstall has no source,
    /// and an update with an empty name has no URL.
    InvalidSource,
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("too many pending bypass tokens"),
            Self::Unserializable => f.write_str("request cannot be serialized"),
            Self::InvalidSource => f.write_str("source does not fit the operation"),
        }
    }
}

impl std::error::Error for IssueError {}

/// The bypass token is unknown, expired, already consumed, or bound to another caller or request.
///
/// The causes are deliberately indistinguishable to callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BypassTokenDenied;

impl fmt::Display for BypassTokenDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bypass token denied")
    }
}

impl std::error::Error for BypassTokenDenied {}

struct Entry {
    sid: Sid,
    request: Value,
    request_id: Uuid,
    expires_at: Instant,
}

/// What the Broker has positively observed about the one operation a bypass token authorized.
///
/// The states are ordered: a record only moves forward.
/// There is deliberately no "not started" or "failed" state, because the Broker cannot prove either.
/// An exit code alone does not establish the package's installed state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutcomeSummary {
    /// No matching record exists: never consumed, evicted, lost in a restart or bound to another request.
    Unknown,
    /// The bypass token was consumed; work may or may not have started.
    Consumed,
    /// The Broker started the operation's process.
    Started,
    /// The Broker observed the started process exit with this code.
    Exited { exit_code: i32 },
    /// The execution ended without an observable exit, preserving whether the process was started.
    ///
    /// This does not prove that the process stopped.
    Unobservable { started: bool },
}

struct Record {
    request_id: Uuid,
    state: OutcomeSummary,
    /// INVARIANT: strictly increasing across records, so the smallest value is the oldest.
    sequence: u64,
}

#[derive(Default)]
struct State {
    bypass_tokens: HashMap<[u8; 32], Entry>,
    records: HashMap<[u8; 32], Record>,
    next_sequence: u64,
}

impl State {
    /// Inserts a record, evicting one when the table is full.
    ///
    /// Eviction prefers finished records, then the oldest.
    /// Evicting a record never restores its bypass token, which was removed when the record was created.
    fn insert_record(&mut self, key: [u8; 32], request_id: Uuid) {
        if MAX_RECORDS <= self.records.len() {
            let victim = self
                .records
                .iter()
                .min_by_key(|(_, record)| {
                    (
                        !matches!(
                            record.state,
                            OutcomeSummary::Exited { .. } | OutcomeSummary::Unobservable { .. }
                        ),
                        record.sequence,
                    )
                })
                .map(|(key, _)| *key);

            if let Some(victim) = victim {
                self.records.remove(&victim);
            }
        }

        let sequence = self.next_sequence;
        self.next_sequence += 1;

        self.records.insert(
            key,
            Record {
                request_id,
                state: OutcomeSummary::Consumed,
                sequence,
            },
        );
    }
}

/// The Broker execution path's handle for recording what it observes for one consumed bypass token.
///
/// Only [`BypassTokenStore::consume`] creates one, and it is not `Clone`.
/// Updates are monotonic and are dropped silently when the record was evicted.
pub struct ExecutionRecord {
    store: BypassTokenStore,
    key: [u8; 32],
}

impl ExecutionRecord {
    /// Records that the operation's process started; returns whether the record advanced.
    ///
    /// Call this only after the process was actually created.
    pub fn mark_started(&self) -> bool {
        self.advance(OutcomeSummary::Consumed, OutcomeSummary::Started)
    }

    /// Records that the started process exited with `exit_code`; returns whether the record advanced.
    pub fn mark_exited(&self, exit_code: i32) -> bool {
        self.advance(OutcomeSummary::Started, OutcomeSummary::Exited { exit_code })
    }

    /// Records that no exit can be observed, without discarding any start evidence.
    pub fn mark_unobservable(&self) -> bool {
        let mut state = self.store.state.lock();
        let Some(record) = state.records.get_mut(&self.key) else {
            return false;
        };
        let started = match record.state {
            OutcomeSummary::Consumed => false,
            OutcomeSummary::Started => true,
            _ => return false,
        };
        record.state = OutcomeSummary::Unobservable { started };
        true
    }

    fn advance(&self, from: OutcomeSummary, to: OutcomeSummary) -> bool {
        let mut state = self.store.state.lock();

        match state.records.get_mut(&self.key) {
            Some(record) if record.state == from => {
                record.state = to;
                true
            }
            _ => false,
        }
    }
}

impl fmt::Debug for ExecutionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionRecord").finish_non_exhaustive()
    }
}

/// Shared handle to the in-memory bypass token store; clones refer to the same store.
#[derive(Clone, Default)]
pub struct BypassTokenStore {
    state: Arc<Mutex<State>>,
}

impl fmt::Debug for BypassTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BypassTokenStore").finish_non_exhaustive()
    }
}

impl BypassTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a 60-second single-use bypass token for the canonical request described by `spec`.
    pub fn issue(&self, spec: BypassTokenSpec) -> Result<IssuedBypassToken, IssueError> {
        self.issue_at(Instant::now(), spec)
    }

    /// Atomically verifies and consumes the bypass token for `caller` and `request`, creating its outcome record.
    ///
    /// Call this before starting any process; the returned handle is the only way to update the record.
    /// A bypass token presented with a different caller or request stays valid for its rightful holder.
    pub fn consume(
        &self,
        bypass_token: &str,
        caller: &VerifiedCaller,
        request: &PackageRequest,
    ) -> Result<ExecutionRecord, BypassTokenDenied> {
        // The clock is read under the store lock, so a call delayed across the bypass token's expiry cannot consume it.
        self.consume_at(Instant::now, bypass_token, caller, request)
    }

    /// Withdraws `bypass_token` if it is still unconsumed, so it can no longer be used and no longer counts against the pending limit.
    ///
    /// A record created by an earlier consumption is unaffected.
    pub fn revoke(&self, bypass_token: &BypassToken) {
        if let Ok(secret) = hex::decode(bypass_token.expose_secret()) {
            self.state.lock().bypass_tokens.remove(&digest(&secret));
        }
    }

    /// Identifies `bypass_token` while it is issued, unexpired, unconsumed and not revoked, without consuming it.
    pub(crate) fn pending(&self, bypass_token: &str) -> Option<PendingBypassToken> {
        self.pending_at(Instant::now(), bypass_token)
    }

    /// Reads the non-secret outcome summary for an issued bypass token without changing it.
    ///
    /// Anything other than a record for this exact bypass token and Broker request ID is [`OutcomeSummary::Unknown`].
    pub fn outcome(&self, bypass_token: &BypassToken, request_id: &Uuid) -> OutcomeSummary {
        let Ok(secret) = hex::decode(bypass_token.expose_secret()) else {
            return OutcomeSummary::Unknown;
        };

        match self.state.lock().records.get(&digest(&secret)) {
            Some(record) if record.request_id == *request_id => record.state,
            _ => OutcomeSummary::Unknown,
        }
    }

    fn issue_at(&self, now: Instant, spec: BypassTokenSpec) -> Result<IssuedBypassToken, IssueError> {
        if !source_fits(&spec.request) {
            return Err(IssueError::InvalidSource);
        }

        let request_id = Uuid::new_v4();
        let request = comparable(&canonical_request(&spec.request, &request_id)).ok_or(IssueError::Unserializable)?;

        let mut secret = [0u8; 32];
        secret[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        secret[16..].copy_from_slice(Uuid::new_v4().as_bytes());

        let mut state = self.state.lock();
        state.bypass_tokens.retain(|_, entry| now < entry.expires_at);

        if MAX_PENDING_BYPASS_TOKENS <= state.bypass_tokens.len() {
            return Err(IssueError::Full);
        }

        state.bypass_tokens.insert(
            digest(&secret),
            Entry {
                sid: spec.target_sid,
                request,
                request_id,
                expires_at: now + BYPASS_TOKEN_LIFETIME,
            },
        );

        Ok(IssuedBypassToken {
            bypass_token: BypassToken(hex::encode(secret)),
            request_id,
        })
    }

    fn pending_at(&self, now: Instant, bypass_token: &str) -> Option<PendingBypassToken> {
        let key = digest(&hex::decode(bypass_token).ok()?);

        self.state
            .lock()
            .bypass_tokens
            .get(&key)
            .filter(|entry| now < entry.expires_at)
            .map(|entry| PendingBypassToken {
                key,
                expires_at: entry.expires_at,
            })
    }

    fn consume_at(
        &self,
        now: impl FnOnce() -> Instant,
        bypass_token: &str,
        caller: &VerifiedCaller,
        request: &PackageRequest,
    ) -> Result<ExecutionRecord, BypassTokenDenied> {
        let secret = hex::decode(bypass_token).map_err(|_| BypassTokenDenied)?;
        let request = comparable(request).ok_or(BypassTokenDenied)?;
        let key = digest(&secret);

        // The bypass token is removed and its record created under one lock, so concurrent duplicates cannot both win.
        let mut state = self.state.lock();
        let now = now();
        state.bypass_tokens.retain(|_, entry| now < entry.expires_at);

        match state.bypass_tokens.get(&key) {
            Some(entry) if entry.sid == caller.sid && entry.request == request => {
                let request_id = entry.request_id;
                state.bypass_tokens.remove(&key);
                state.insert_record(key, request_id);

                Ok(ExecutionRecord {
                    store: self.clone(),
                    key,
                })
            }
            _ => Err(BypassTokenDenied),
        }
    }
}

/// Builds the one request the bypass token authorizes.
///
/// The struct literals are exhaustive on purpose: a field added to the request type stops this from compiling,
/// so a new field gets an explicit decision rather than silently authorizing any value.
/// UNTESTED: this exhaustiveness is checked only by the compiler, so on a `now-policy-api` upgrade
/// give each new field a fixed safe value here or bind it in the bypass token.
fn canonical_request(spec: &BypassRequest, request_id: &Uuid) -> PackageRequest {
    PackageRequest {
        request_kind: api::PackageRequestKind,
        request_version: api::API_VERSION_STR.into(),
        request_id: api::ResourceId::from(request_id.hyphenated().to_string().as_str()),
        created_at: Utc::now(),
        operation: spec.operation,
        manager: spec.manager,
        source: RequestSource {
            name: spec.source_name.clone(),
            url: spec.source_url.clone(),
        },
        package: api::RequestPackage {
            id: spec.package_id.clone(),
            version: spec.version.clone(),
            architecture: None,
            channel: None,
        },
        options: api::RequestOptions {
            scope: spec.scope,
            interactive: false,
            skip_hash_check: false,
            pre_release: false,
            custom_install_location: None,
            custom_parameters: Vec::new(),
            pre_operation_command: None,
            post_operation_command: None,
            kill_before_operation: Vec::new(),
            uninstall_previous: false,
            no_upgrade: spec.no_upgrade,
        },
        client: api::ClientContext {
            transport: api::Transport::HttpNamedPipe,
            requested_elevation: spec.requested_elevation,
            effective_user: String::new(),
            client_executable_path: String::new(),
            client_version: String::new(),
        },
        include_command_preview: false,
        capture_output: true,
    }
}

/// Serializes `request` without the fields the bypass token does not bind.
///
/// Comparing the whole remaining value, rather than selected fields, means any serialized field
/// that is not part of the canonical request denies authorization.
fn comparable(request: &PackageRequest) -> Option<Value> {
    let mut value = serde_json::to_value(request).ok()?;
    let top = value.as_object_mut()?;
    top.remove("CreatedAt");

    let client = top.get_mut("Client")?.as_object_mut()?;
    for field in ["ClientVersion", "EffectiveUser", "ClientExecutablePath"] {
        client.remove(field);
    }

    Some(value)
}

fn digest(secret: &[u8]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

#[cfg(test)]
impl BypassTokenStore {
    /// Issues a bypass token that expires `remaining` from now.
    pub(crate) fn issue_expiring_in(
        &self,
        remaining: Duration,
        spec: BypassTokenSpec,
    ) -> Result<IssuedBypassToken, IssueError> {
        let issued_at = Instant::now()
            .checked_sub(BYPASS_TOKEN_LIFETIME - remaining)
            .expect("the clock reaches back a bypass token lifetime");

        self.issue_at(issued_at, spec)
    }
}

#[cfg(test)]
mod tests {
    use now_policy_api::Transport;
    use windows::Win32::Security::{WinLocalSystemSid, WinWorldSid};

    use super::*;

    fn sid(kind: windows::Win32::Security::WELL_KNOWN_SID_TYPE) -> Sid {
        Sid::from_well_known(kind, None).expect("well-known SID")
    }

    fn try_consume(
        store: &BypassTokenStore,
        bypass_token: &str,
        caller: &VerifiedCaller,
        request: &PackageRequest,
    ) -> Result<(), BypassTokenDenied> {
        store.consume(bypass_token, caller, request).map(drop)
    }

    fn caller() -> VerifiedCaller {
        VerifiedCaller::new(sid(WinWorldSid))
    }

    fn spec() -> BypassTokenSpec {
        BypassTokenSpec {
            request: BypassRequest {
                operation: Operation::Install,
                manager: ManagerName::Winget,
                source_name: "winget".to_owned(),
                source_url: Some("https://cdn.winget.microsoft.com/cache".to_owned()),
                package_id: PackageIdentifier("Mozilla.Firefox".to_owned()),
                version: Some(VersionString("1.2.3".to_owned())),
                scope: Some(Scope::User),
                requested_elevation: Elevation::Standard,
                no_upgrade: false,
            },
            target_sid: sid(WinWorldSid),
        }
    }

    // Written independently of `canonical_request` so that a shared mistake is not hidden.
    fn matching_request(spec: &BypassTokenSpec, request_id: &Uuid) -> PackageRequest {
        PackageRequest {
            request_kind: api::PackageRequestKind,
            request_version: "1.0".into(),
            request_id: api::ResourceId::from(request_id.to_string().as_str()),
            created_at: Utc::now(),
            operation: spec.request.operation,
            manager: spec.request.manager,
            source: RequestSource {
                name: spec.request.source_name.clone(),
                url: spec.request.source_url.clone(),
            },
            package: api::RequestPackage {
                id: spec.request.package_id.clone(),
                version: spec.request.version.clone(),
                architecture: None,
                channel: None,
            },
            options: api::RequestOptions {
                scope: spec.request.scope,
                interactive: false,
                skip_hash_check: false,
                pre_release: false,
                custom_install_location: None,
                custom_parameters: Vec::new(),
                pre_operation_command: None,
                post_operation_command: None,
                kill_before_operation: Vec::new(),
                uninstall_previous: false,
                no_upgrade: spec.request.no_upgrade,
            },
            client: api::ClientContext {
                transport: Transport::HttpNamedPipe,
                requested_elevation: spec.request.requested_elevation,
                effective_user: "DOMAIN\\user".to_owned(),
                client_executable_path: "C:\\UniGetUI\\UniGetUI.exe".to_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: true,
        }
    }

    fn issued() -> (BypassTokenStore, IssuedBypassToken, PackageRequest) {
        let store = BypassTokenStore::new();
        let spec = spec();
        let issued = store.issue(spec.clone()).expect("issue");
        let request = matching_request(&spec, &issued.request_id);
        (store, issued, request)
    }

    fn assert_changed_request_is_denied(mutate: impl FnOnce(&mut PackageRequest)) {
        let (store, issued, mut request) = issued();
        mutate(&mut request);

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    fn assert_changed_spec_is_denied(mutate: impl FnOnce(&mut BypassRequest)) {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        let issued = store.issue(spec.clone()).expect("issue");
        mutate(&mut spec.request);
        let request = matching_request(&spec, &issued.request_id);

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    macro_rules! request_is_denied {
        ($name:ident, |$r:ident| $change:expr) => {
            // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
            #[test]
            fn $name() {
                assert_changed_request_is_denied(|$r| {
                    $change;
                });
            }
        };
    }

    macro_rules! spec_is_denied {
        ($name:ident, |$s:ident| $change:expr) => {
            // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
            #[test]
            fn $name() {
                assert_changed_spec_is_denied(|$s| {
                    $change;
                });
            }
        };
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn matching_request_is_consumed_once() {
        let (store, issued, request) = issued();

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Ok(())
        );
        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn created_at_and_client_strings_are_not_bound() {
        let (store, issued, mut request) = issued();
        request.created_at += chrono::Duration::days(30);
        request.client.client_version = "9.9.9".to_owned();
        request.client.effective_user = "OTHER\\name".to_owned();
        request.client.client_executable_path = "D:\\elsewhere.exe".to_owned();

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Ok(())
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn request_without_optional_authority_fields_is_consumed() {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        spec.request.version = None;
        spec.request.scope = None;
        spec.request.source_url = None;
        let issued = store.issue(spec.clone()).expect("issue");
        let request = matching_request(&spec, &issued.request_id);

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Ok(())
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn unauthorized_source_url_is_denied() {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        spec.request.source_url = None;
        let issued = store.issue(spec.clone()).expect("issue");
        let mut request = matching_request(&spec, &issued.request_id);
        request.source.url = Some("https://example.test/feed".to_owned());

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn empty_source_url_does_not_match_absent_url() {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        spec.request.source_url = None;
        let issued = store.issue(spec.clone()).expect("issue");
        let mut request = matching_request(&spec, &issued.request_id);
        request.source.url = Some(String::new());

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn canonically_equivalent_source_name_is_denied() {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        spec.request.source_name = "caf\u{e9}".to_owned();
        let issued = store.issue(spec.clone()).expect("issue");
        spec.request.source_name = "cafe\u{301}".to_owned();
        let request = matching_request(&spec, &issued.request_id);

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn install_needs_a_source_and_uninstall_has_none() {
        let store = BypassTokenStore::new();

        let mut install = spec();
        install.request.source_name = String::new();
        install.request.source_url = None;
        assert_eq!(
            store.issue(install).expect_err("empty install"),
            IssueError::InvalidSource
        );

        let mut uninstall = spec();
        uninstall.request.operation = Operation::Uninstall;
        assert_eq!(
            store.issue(uninstall.clone()).expect_err("uninstall source"),
            IssueError::InvalidSource
        );

        uninstall.request.source_name = String::new();
        uninstall.request.source_url = None;
        store.issue(uninstall).expect("sourceless uninstall");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn update_may_choose_the_default_feed_but_not_a_url_without_a_name() {
        let store = BypassTokenStore::new();

        let mut update = spec();
        update.request.operation = Operation::Update;
        update.request.source_name = String::new();
        update.request.source_url = None;
        store.issue(update.clone()).expect("default-feed update");

        update.request.source_url = Some("https://example.invalid/feed".to_owned());
        assert_eq!(store.issue(update).expect_err("url only"), IssueError::InvalidSource);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn issued_request_id_is_a_lowercase_hyphenated_uuid() {
        let (_, issued, _) = issued();
        let text = issued.request_id.hyphenated().to_string();

        assert_eq!(text, text.to_lowercase());
        assert_eq!(text.len(), 36);
        assert_eq!(text.matches('-').count(), 4);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn bypass_token_is_visible_ascii_without_header_separators() {
        let (_, issued, _) = issued();

        assert!(
            issued
                .bypass_token
                .expose_secret()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn other_caller_sid_is_denied() {
        let (store, issued, request) = issued();

        assert_eq!(
            try_consume(
                &store,
                issued.bypass_token.expose_secret(),
                &VerifiedCaller::new(sid(WinLocalSystemSid)),
                &request
            ),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn unknown_and_malformed_bypass_tokens_are_denied() {
        let (store, _, request) = issued();

        assert_eq!(
            try_consume(&store, &"00".repeat(32), &caller(), &request),
            Err(BypassTokenDenied)
        );
        assert_eq!(
            try_consume(&store, "not hex", &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn expired_bypass_token_is_denied_and_removed() {
        let store = BypassTokenStore::new();
        let spec = spec();
        let start = Instant::now();
        let issued = store.issue_at(start, spec.clone()).expect("issue");
        let request = matching_request(&spec, &issued.request_id);

        assert_eq!(
            store
                .consume_at(
                    || start + BYPASS_TOKEN_LIFETIME,
                    issued.bypass_token.expose_secret(),
                    &caller(),
                    &request
                )
                .map(drop),
            Err(BypassTokenDenied)
        );
        assert!(store.state.lock().bypass_tokens.is_empty());
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[test]
    fn a_consumption_delayed_across_expiry_is_denied() {
        let store = BypassTokenStore::new();
        let spec = spec();
        let issued = store
            .issue_expiring_in(Duration::from_millis(300), spec.clone())
            .expect("issue");
        let request = matching_request(&spec, &issued.request_id);
        let expires_at = store
            .pending(issued.bypass_token.expose_secret())
            .expect("pending bypass token")
            .expires_at();

        // Holding the store lock delays the consumption past the bypass token's expiry.
        let state = store.state.lock();
        let (consuming_tx, consuming) = std::sync::mpsc::channel();
        let consumption = std::thread::spawn({
            let store = store.clone();
            let bypass_token = issued.bypass_token.expose_secret().to_owned();
            move || {
                consuming_tx.send(()).expect("the test is waiting");
                try_consume(&store, &bypass_token, &caller(), &request)
            }
        });
        // The consumption starts before the bypass token expires, so a clock read before the lock would see it pending.
        consuming.recv().expect("the consumption starts");
        std::thread::sleep(expires_at.saturating_duration_since(Instant::now()));
        drop(state);

        assert_eq!(
            consumption.join().expect("the consumption does not panic"),
            Err(BypassTokenDenied)
        );
    }

    // oracle: mutant removing the pending cap or expiry purge lets the store grow without bound
    #[test]
    fn issuing_purges_expired_and_bounds_pending_bypass_tokens() {
        let store = BypassTokenStore::new();
        let start = Instant::now();

        for _ in 0..MAX_PENDING_BYPASS_TOKENS {
            store.issue_at(start, spec()).expect("issue");
        }
        assert_eq!(
            store.issue_at(start, spec()).expect_err("store is full"),
            IssueError::Full
        );

        store
            .issue_at(start + BYPASS_TOKEN_LIFETIME, spec())
            .expect("expired bypass tokens make room");
        assert_eq!(store.state.lock().bypass_tokens.len(), 1);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[test]
    fn only_an_issued_unexpired_unconsumed_bypass_token_is_pending() {
        let (store, issued, request) = issued();
        let bypass_token = issued.bypass_token.expose_secret();
        assert!(
            store.pending(bypass_token).is_some(),
            "an issued bypass token is pending"
        );
        assert!(
            store.pending(bypass_token).is_some(),
            "looking a bypass token up does not consume it"
        );
        assert!(store.pending(&"00".repeat(32)).is_none(), "an unknown bypass token");
        assert!(store.pending("not hex").is_none(), "a malformed bypass token");

        let start = Instant::now();
        let expiring = store.issue_at(start, spec()).expect("issue");
        assert!(
            store
                .pending_at(start + BYPASS_TOKEN_LIFETIME, expiring.bypass_token.expose_secret())
                .is_none(),
            "an expired bypass token"
        );
        let last_moment = store.issue_at(start, spec()).expect("issue");
        assert!(
            store
                .pending_at(
                    start + BYPASS_TOKEN_LIFETIME - Duration::from_millis(1),
                    last_moment.bypass_token.expose_secret()
                )
                .is_some(),
            "a bypass token in its last moment"
        );

        let revoked = store.issue(spec()).expect("issue");
        store.revoke(&revoked.bypass_token);
        assert!(
            store.pending(revoked.bypass_token.expose_secret()).is_none(),
            "a revoked bypass token"
        );

        try_consume(&store, bypass_token, &caller(), &request).expect("consume");
        assert!(store.pending(bypass_token).is_none(), "a consumed bypass token");
    }

    // oracle: mutant revocation that leaves the bypass token usable, counted, or erases a consumed record
    #[test]
    fn revoking_withdraws_only_an_unconsumed_bypass_token() {
        let (store, unsent, request) = issued();
        store.revoke(&unsent.bypass_token);
        assert!(store.state.lock().bypass_tokens.is_empty());
        assert_eq!(
            store
                .consume(unsent.bypass_token.expose_secret(), &caller(), &request)
                .map(drop),
            Err(BypassTokenDenied)
        );

        let (store, consumed, request) = issued();
        let record = store
            .consume(consumed.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");
        assert!(record.mark_started());
        store.revoke(&consumed.bypass_token);
        assert_eq!(
            store.outcome(&consumed.bypass_token, &consumed.request_id),
            OutcomeSummary::Started
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn concurrent_consumption_succeeds_exactly_once() {
        let (store, issued, request) = issued();
        let secret = issued.bypass_token.expose_secret().to_owned();
        let caller = caller();

        let successes = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| try_consume(&store, &secret, &caller, &request).is_ok()))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("join"))
                .filter(|ok| *ok)
                .count()
        });

        assert_eq!(successes, 1);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn mismatched_attempt_does_not_consume_bypass_token() {
        let (store, issued, mut request) = issued();
        let genuine = request.clone();
        request.capture_output = false;

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &genuine),
            Ok(())
        );
    }

    // oracle: mutant Debug reveals the bypass token secret
    #[test]
    fn debug_does_not_reveal_secret() {
        let (_, issued, _) = issued();

        assert!(!format!("{issued:?}").contains(issued.bypass_token.expose_secret()));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_operation_is_denied, |s| s.operation = Operation::Uninstall);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_manager_is_denied, |s| s.manager = ManagerName::Scoop);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_source_name_is_denied, |s| s.source_name = "msstore".to_owned());
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_source_url_is_denied, |s| s.source_url = None);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_package_is_denied, |s| s.package_id =
        PackageIdentifier("Other.App".to_owned()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_version_is_denied, |s| s.version =
        Some(VersionString("1.2.4".to_owned())));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(dropped_version_is_denied, |s| s.version = None);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_scope_is_denied, |s| s.scope = Some(Scope::Machine));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_elevation_is_denied, |s| s.requested_elevation =
        Elevation::Elevated);

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(changed_request_id_is_denied, |r| r.request_id =
        api::ResourceId::from(Uuid::new_v4().to_string().as_str()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(uppercase_request_id_is_denied, |r| r.request_id =
        api::ResourceId::from(r.request_id.to_string().to_uppercase().as_str()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(capture_output_off_is_denied, |r| r.capture_output = false);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(command_preview_is_denied, |r| r.include_command_preview = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(other_transport_is_denied, |r| r.client.transport =
        Transport::HttpLoopbackSimulator);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(other_request_version_is_denied, |r| r.request_version = "2.0".into());
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(interactive_is_denied, |r| r.options.interactive = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(skip_hash_check_is_denied, |r| r.options.skip_hash_check = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(pre_release_is_denied, |r| r.options.pre_release = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(install_location_is_denied, |r| r.options.custom_install_location =
        Some("C:\\x".to_owned()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(custom_parameters_are_denied, |r| r.options.custom_parameters =
        vec![api::CustomParameterString("--extra".to_owned())]);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(pre_command_hook_is_denied, |r| r.options.pre_operation_command =
        Some("calc.exe".to_owned()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(post_command_hook_is_denied, |r| r.options.post_operation_command =
        Some("calc.exe".to_owned()));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(kill_before_operation_is_denied, |r| r.options.kill_before_operation =
        vec![api::ProcessName("app.exe".to_owned())]);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(uninstall_previous_is_denied, |r| r.options.uninstall_previous = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(no_upgrade_is_denied, |r| r.options.no_upgrade = true);
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(architecture_is_denied, |r| r.package.architecture =
        Some(api::Architecture::X64));
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    request_is_denied!(channel_is_denied, |r| r.package.channel = Some("beta".to_owned()));

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    spec_is_denied!(changed_no_upgrade_is_denied, |s| s.no_upgrade = true);

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn install_bound_to_no_upgrade_requires_it() {
        let store = BypassTokenStore::new();
        let mut spec = spec();
        spec.request.no_upgrade = true;
        let issued = store.issue(spec.clone()).expect("issue");
        let mut request = matching_request(&spec, &issued.request_id);
        request.options.no_upgrade = false;

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );

        request.options.no_upgrade = true;

        assert_eq!(
            try_consume(&store, issued.bypass_token.expose_secret(), &caller(), &request),
            Ok(())
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn concurrent_duplicates_create_one_record() {
        let (store, issued, request) = issued();
        let secret = issued.bypass_token.expose_secret().to_owned();
        let caller = caller();

        let winners: Vec<ExecutionRecord> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| store.consume(&secret, &caller, &request).ok()))
                .collect();
            handles
                .into_iter()
                .filter_map(|handle| handle.join().expect("join"))
                .collect()
        });

        assert_eq!(winners.len(), 1);
        assert_eq!(
            store.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Consumed
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn outcome_is_unknown_until_consumed_and_denial_creates_no_record() {
        let (store, issued, mut request) = issued();

        assert_eq!(
            store.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Unknown
        );

        request.capture_output = false;
        assert!(
            store
                .consume(issued.bypass_token.expose_secret(), &caller(), &request)
                .is_err()
        );

        assert_eq!(
            store.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Unknown
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn outcome_lookup_requires_the_issued_bypass_token_and_request_id() {
        let (store, issued, request) = issued();
        let other = store.issue(spec()).expect("issue");
        let _record = store
            .consume(issued.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");

        assert_eq!(
            store.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Consumed
        );
        assert_eq!(
            store.outcome(&issued.bypass_token, &Uuid::new_v4()),
            OutcomeSummary::Unknown
        );
        assert_eq!(
            store.outcome(&other.bypass_token, &issued.request_id),
            OutcomeSummary::Unknown
        );
        assert_eq!(
            store.outcome(&other.bypass_token, &other.request_id),
            OutcomeSummary::Unknown
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn outcome_only_moves_forward_with_positive_evidence() {
        let (store, issued, request) = issued();
        let record = store
            .consume(issued.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");
        let read = || store.outcome(&issued.bypass_token, &issued.request_id);

        assert!(!record.mark_exited(0), "exit without a started process is not evidence");
        assert_eq!(read(), OutcomeSummary::Consumed);

        assert!(record.mark_started());
        assert!(!record.mark_started());
        assert_eq!(read(), OutcomeSummary::Started);
        assert_eq!(read(), OutcomeSummary::Started, "reading does not mutate");

        assert!(record.mark_exited(3));
        assert!(!record.mark_exited(0));
        assert!(!record.mark_started());
        assert_eq!(read(), OutcomeSummary::Exited { exit_code: 3 });
        assert!(!record.mark_unobservable());
        assert_eq!(read(), OutcomeSummary::Exited { exit_code: 3 });
    }

    // oracle: mutant a terminal unobservable record gains a later, unreliable exit
    #[test]
    fn unobservable_outcome_keeps_start_evidence_and_is_terminal() {
        let (store, issued, request) = issued();
        let record = store
            .consume(issued.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");
        assert!(record.mark_started());
        assert!(record.mark_unobservable());
        assert!(!record.mark_started());
        assert!(!record.mark_exited(0));
        assert!(!record.mark_unobservable());
        assert_eq!(
            store.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Unobservable { started: true }
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn outcome_is_unknown_after_restart() {
        let (store, issued, request) = issued();
        let record = store
            .consume(issued.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");
        record.mark_started();

        let restarted = BypassTokenStore::new();

        assert_eq!(
            restarted.outcome(&issued.bypass_token, &issued.request_id),
            OutcomeSummary::Unknown
        );
        assert_eq!(
            try_consume(&restarted, issued.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn evicted_active_record_is_unknown_and_its_bypass_token_stays_spent() {
        let (store, first, request) = issued();
        let first_record = store
            .consume(first.bypass_token.expose_secret(), &caller(), &request)
            .expect("consume");
        first_record.mark_started();

        let mut newest = None;
        for _ in 0..10_000 {
            let spec = spec();
            let issued = store.issue(spec.clone()).expect("issue");
            let request = matching_request(&spec, &issued.request_id);
            let record = store
                .consume(issued.bypass_token.expose_secret(), &caller(), &request)
                .expect("consume");
            newest = Some((issued, record));
        }
        let (newest, _newest_record) = newest.expect("at least one bypass token");

        assert_eq!(
            store.outcome(&first.bypass_token, &first.request_id),
            OutcomeSummary::Unknown
        );
        assert_eq!(
            store.outcome(&newest.bypass_token, &newest.request_id),
            OutcomeSummary::Consumed
        );
        assert_eq!(
            try_consume(&store, first.bypass_token.expose_secret(), &caller(), &request),
            Err(BypassTokenDenied)
        );
        assert!(
            !first_record.mark_exited(0),
            "a late update must not resurrect an evicted record"
        );
        assert_eq!(
            store.outcome(&first.bypass_token, &first.request_id),
            OutcomeSummary::Unknown
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn bypass_request_validation_rejects_chocolatey_source_types() {
        let mut request = BypassRequest {
            operation: Operation::Install,
            manager: ManagerName::Chocolatey,
            source_name: "community".to_owned(),
            source_url: None,
            package_id: PackageIdentifier("git".to_owned()),
            version: None,
            scope: Some(Scope::Machine),
            requested_elevation: Elevation::Standard,
            no_upgrade: false,
        };
        request.validate().expect("configured Chocolatey source is valid");

        for source_name in ["python", "123"] {
            request.source_name = source_name.to_owned();
            let error = request.validate().expect_err("Chocolatey source type must be rejected");
            assert_eq!(
                format!("{error:#}"),
                format!(
                    "Chocolatey package source name '{source_name}' selects a Chocolatey source type, not a configured source"
                )
            );
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn bypass_request_validation_rejects_ambiguous_sources_and_unsupported_versions() {
        let powershell = BypassRequest {
            operation: Operation::Install,
            manager: ManagerName::PowerShell,
            source_name: "PSGallery".to_owned(),
            source_url: None,
            package_id: PackageIdentifier("Pester".to_owned()),
            version: None,
            scope: Some(Scope::User),
            requested_elevation: Elevation::Standard,
            no_upgrade: false,
        };
        powershell.validate().expect("exact PowerShell repository is valid");
        for source_name in [" PSGallery ", "PS*", "PS\u{00AD}Gallery"] {
            BypassRequest {
                source_name: source_name.to_owned(),
                ..powershell.clone()
            }
            .validate()
            .expect_err("ambiguous source name must be rejected");
        }

        let scoop_update = BypassRequest {
            operation: Operation::Update,
            manager: ManagerName::Scoop,
            source_name: String::new(),
            source_url: None,
            package_id: PackageIdentifier("7zip".to_owned()),
            version: None,
            scope: Some(Scope::User),
            requested_elevation: Elevation::Standard,
            no_upgrade: false,
        };
        scoop_update.validate().expect("unversioned Scoop update is valid");
        BypassRequest {
            version: Some(VersionString("26.05".to_owned())),
            ..scoop_update
        }
        .validate()
        .expect_err("versioned Scoop update must be rejected");

        let vcpkg_install = BypassRequest {
            operation: Operation::Install,
            manager: ManagerName::Vcpkg,
            source_name: "x64-windows".to_owned(),
            source_url: None,
            package_id: PackageIdentifier("zlib".to_owned()),
            version: None,
            scope: Some(Scope::User),
            requested_elevation: Elevation::Standard,
            no_upgrade: false,
        };
        vcpkg_install.validate().expect("unversioned vcpkg install is valid");
        BypassRequest {
            version: Some(VersionString("1.3.1".to_owned())),
            ..vcpkg_install
        }
        .validate()
        .expect_err("versioned vcpkg install must be rejected");
    }
}
