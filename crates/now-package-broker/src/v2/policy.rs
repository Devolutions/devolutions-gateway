//! Accepted 2.x policies and their evaluation.

use core::fmt;

use chrono::{DateTime, Utc};
use now_policy_api::v2::{PolicyError, PolicyErrorCode, PolicyIdentity, Revision, Timestamp};
use now_policy_eval::{Decision, Elevation, Outcome, Policy, Request};

/// The UTF-8 byte order mark, one of which a reader ignores at the start of a document.
const BYTE_ORDER_MARK: char = '\u{FEFF}';

/// The `PolicyFormatVersion` of a document in format 2.x.
const FORMAT_2_VERSION: &str = "2.0.0";

/// A valid 2.x policy document, as the broker holds it once it accepted it.
///
/// The policy keeps the text it was read from, so the broker can evaluate requests against the document and report its identity without reading it again.
#[derive(Debug, Clone)]
pub struct AcceptedPolicy {
    document: String,
    policy: Policy,
    id: String,
    revision: Revision,
}

impl AcceptedPolicy {
    /// Reads a policy document from its bytes, which are those of a policy file or the UTF-8 encoding of a submitted document.
    ///
    /// The errors are those the policy contract has a reader report for the document, and there is at least one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Vec<PolicyError>> {
        let policy = now_policy_eval::parse_policy(bytes)
            .map_err(|errors| errors.into_iter().map(policy_error).collect::<Vec<_>>())?;

        // A valid document is UTF-8 and carries its identity, so neither step fails after the reader accepted the bytes.
        // Reporting the whole document as malformed keeps an unexpected disagreement between the two readers from
        // being held as an accepted policy without an identity.
        let unreadable = || {
            vec![PolicyError {
                code: PolicyErrorCode::MalformedDocument,
                pointer: String::new(),
            }]
        };
        let document = core::str::from_utf8(bytes).map_err(|_| unreadable())?;
        let (id, revision) = read_identity(document).ok_or_else(unreadable)?;

        Ok(Self {
            document: document.to_owned(),
            policy,
            id,
            revision,
        })
    }

    /// Returns the text the policy was read from, with a leading byte order mark as a leading U+FEFF.
    pub fn document(&self) -> &str {
        &self.document
    }

    /// Returns the policy's `Metadata.Id`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the policy's `Metadata.Revision`.
    pub fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the identity a response names the deciding policy by.
    pub fn identity(&self) -> PolicyIdentity {
        PolicyIdentity {
            id: self.id.clone(),
            revision: self.revision,
        }
    }

    /// Evaluates `request` against this policy at the evaluation time `time`.
    pub fn evaluate(&self, request: &Request, time: DateTime<Utc>) -> Result<Decision, EvaluationError> {
        // The evaluator reads its evaluation time from text only, so the instant goes through the timestamp the broker
        // writes in its responses, which keeps every nanosecond.
        let time = Timestamp::from_datetime(time)
            .ok()
            .and_then(|timestamp| timestamp.as_str().parse::<now_policy_eval::Timestamp>().ok())
            .ok_or(EvaluationError::TimeOutOfRange)?;

        now_policy_eval::evaluate(&self.policy, request, time).map_err(|_| EvaluationError::BadRequest)
    }

    /// Returns whether replacing this policy with `candidate` is `RevisionNotHigher`.
    ///
    /// A document with another `Id` may have any `Revision`.
    pub fn refuses_revision_of(&self, candidate: &AcceptedPolicy) -> bool {
        self.id == candidate.id && candidate.revision <= self.revision
    }
}

/// Why a request got no decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvaluationError {
    /// The request is not well-formed.
    BadRequest,
    /// The evaluation time is not an instant a timestamp of the policy contract can express.
    TimeOutOfRange,
}

impl fmt::Display for EvaluationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest => f.write_str("request is not well-formed"),
            Self::TimeOutOfRange => f.write_str("evaluation time is outside the years 0001 to 9999"),
        }
    }
}

impl core::error::Error for EvaluationError {}

/// Returns the policy errors of a document, given as its bytes, which are none exactly when the document is valid.
pub fn validate(bytes: &[u8]) -> Vec<PolicyError> {
    match AcceptedPolicy::from_bytes(bytes) {
        Ok(_) => Vec::new(),
        Err(errors) => errors,
    }
}

/// Returns whether `bytes` hold a document in format 2.x, valid or not.
///
/// A document is in format 2.x when its `PolicyFormatVersion` is `"2.0.0"`, so bytes that are not a JSON object with
/// that member are not, whatever else they hold.
pub fn is_format_2(bytes: &[u8]) -> bool {
    let json = bytes
        .strip_prefix(BYTE_ORDER_MARK.encode_utf8(&mut [0; 4]).as_bytes())
        .unwrap_or(bytes);

    serde_json::from_slice::<serde_json::Value>(json)
        .ok()
        .and_then(|value| Some(value.get("PolicyFormatVersion")?.as_str()? == FORMAT_2_VERSION))
        .unwrap_or(false)
}

/// Returns whether the broker refuses to run `request` although `decision`, its decision, allows it.
///
/// The broker never runs a `Pre` or `Post` command with administrator rights.
/// A decision that audit mode turned into `Allow` is refused like any other, and a denied request is not, because it is
/// answered with its denial.
pub fn is_not_runnable(request: &Request, decision: &Decision) -> bool {
    decision.outcome == Outcome::Allow
        && request.opt_ins.pre_post_commands.is_some()
        && request.elevation == Elevation::Elevated
}

fn policy_error(error: now_policy_eval::ValidationError) -> PolicyError {
    use now_policy_eval::ErrorCode;

    let code = match error.code {
        ErrorCode::DocumentTooLarge => PolicyErrorCode::DocumentTooLarge,
        ErrorCode::MalformedDocument => PolicyErrorCode::MalformedDocument,
        ErrorCode::DuplicateKey => PolicyErrorCode::DuplicateKey,
        ErrorCode::UnsupportedFormatVersion => PolicyErrorCode::UnsupportedFormatVersion,
        ErrorCode::MissingKey => PolicyErrorCode::MissingKey,
        ErrorCode::UnknownKey => PolicyErrorCode::UnknownKey,
        ErrorCode::ConflictingKeys => PolicyErrorCode::ConflictingKeys,
        ErrorCode::WrongType => PolicyErrorCode::WrongType,
        ErrorCode::InvalidValue => PolicyErrorCode::InvalidValue,
        ErrorCode::DuplicateRuleId => PolicyErrorCode::DuplicateRuleId,
    };

    PolicyError {
        code,
        pointer: error.pointer,
    }
}

/// Reads `Metadata.Id` and `Metadata.Revision` from the text of a valid document.
fn read_identity(document: &str) -> Option<(String, Revision)> {
    let json = document.strip_prefix(BYTE_ORDER_MARK).unwrap_or(document);
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let metadata = value.get("Metadata")?;
    let id = metadata.get("Id")?.as_str()?.to_owned();
    let revision = u32::try_from(metadata.get("Revision")?.as_u64()?).ok()?;

    Some((id, Revision::new(revision).ok()?))
}

#[cfg(test)]
pub(crate) mod tests {
    use chrono::TimeZone as _;
    use now_policy_eval::{Check, Manager, Operation, OptIns, Package, PrePostCommands, Source};

    use super::*;

    /// A valid policy document that allows nothing.
    pub(crate) fn document(id: &str, revision: u32) -> String {
        document_with(id, revision, "[]", "")
    }

    /// A valid policy document with `rules` as its `Rules` and `enforcement` as extra top-level members.
    fn document_with(id: &str, revision: u32, rules: &str, enforcement: &str) -> String {
        format!(
            r#"{{
  "PolicyFormatVersion": "2.0.0",
  "Metadata": {{ "Id": "{id}", "Publisher": "Test", "Revision": {revision}, "PublishedAt": "2026-01-01T00:00:00Z" }},
  {enforcement}
  "TrustedSources": [{{ "Manager": "Winget", "AnySource": true }}],
  "Rules": {rules}
}}"#
        )
    }

    const ALLOW_PRE_POST_COMMANDS: &str =
        r#"[{ "Id": "allow-commands", "Decision": "Allow", "Select": {}, "Grants": { "PrePostCommands": {} } }]"#;

    const AUDIT_MODE: &str = r#""Enforcement": { "AuditMode": true },"#;

    fn accepted(document: &str) -> AcceptedPolicy {
        AcceptedPolicy::from_bytes(document.as_bytes()).expect("document is valid")
    }

    fn request(elevation: Elevation, pre_post_commands: bool) -> Request {
        Request {
            operation: Operation::Install,
            manager: Manager::Winget,
            source: Source {
                name: "winget".to_owned(),
            },
            package: Package {
                id: "Git.Git".to_owned(),
                // An install through WinGet without a concrete version is denied whatever the policy says.
                version: Some("2.45.1".to_owned()),
                architecture: None,
            },
            scope: None,
            elevation,
            opt_ins: OptIns {
                pre_post_commands: pre_post_commands.then(|| PrePostCommands {
                    pre: Some("echo before".to_owned()),
                    post: None,
                }),
                ..OptIns::default()
            },
        }
    }

    fn evaluation_time() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).single().expect("valid time")
    }

    fn error(code: PolicyErrorCode, pointer: &str) -> PolicyError {
        PolicyError {
            code,
            pointer: pointer.to_owned(),
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §policy-identity
    #[test]
    fn accepted_policy_keeps_its_text_and_identity() {
        let text = document("corp-baseline", 7);

        let policy = accepted(&text);

        assert_eq!(policy.document(), text);
        assert_eq!(policy.id(), "corp-baseline");
        assert_eq!(policy.revision().get(), 7);
        assert_eq!(policy.identity().id, "corp-baseline");
        assert_eq!(policy.identity().revision.get(), 7);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
    #[test]
    fn leading_byte_order_mark_stays_in_the_document_text() {
        let text = format!("\u{FEFF}{}", document("corp-baseline", 2));

        let policy = accepted(&text);

        assert!(policy.document().starts_with('\u{FEFF}'));
        assert_eq!(policy.document(), text);
        assert_eq!(policy.id(), "corp-baseline");
        assert_eq!(policy.revision().get(), 2);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §format-version
    #[test]
    fn document_is_in_format_2_exactly_when_its_format_version_says_so() {
        let cases = [
            ("valid document", document("corp-baseline", 1), true),
            (
                "document with a defect elsewhere",
                document_with("corp-baseline", 1, "[]", r#""Extra": 1,"#),
                true,
            ),
            (
                "document after a byte order mark",
                format!("\u{FEFF}{}", document("corp-baseline", 1)),
                true,
            ),
            (
                "earlier format version",
                document("corp-baseline", 1).replace("2.0.0", "1.0.0"),
                false,
            ),
            (
                "format version that is not a string",
                document("corp-baseline", 1).replace(r#""2.0.0""#, "2"),
                false,
            ),
            (
                "no format version",
                r#"{ "Metadata": { "Id": "corp-baseline" } }"#.to_owned(),
                false,
            ),
            ("not JSON", "{".to_owned(), false),
        ];

        for (name, text, expected) in cases {
            assert_eq!(is_format_2(text.as_bytes()), expected, "{name}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §validation
    #[test]
    fn valid_document_has_no_errors() {
        assert_eq!(validate(document("corp-baseline", 1).as_bytes()), []);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §errors
    #[test]
    fn document_with_one_defect_reports_that_error() {
        let cases = [
            ("not JSON", b"{".to_vec(), error(PolicyErrorCode::MalformedDocument, "")),
            ("not UTF-8", vec![0xFF], error(PolicyErrorCode::MalformedDocument, "")),
            (
                "earlier format version",
                document("corp-baseline", 1).replace("2.0.0", "1.0.0").into_bytes(),
                error(PolicyErrorCode::UnsupportedFormatVersion, "/PolicyFormatVersion"),
            ),
            (
                "revision zero",
                document("corp-baseline", 0).into_bytes(),
                error(PolicyErrorCode::InvalidValue, "/Metadata/Revision"),
            ),
            (
                "unknown top-level key",
                document_with("corp-baseline", 1, "[]", r#""Extra": 1,"#).into_bytes(),
                error(PolicyErrorCode::UnknownKey, "/Extra"),
            ),
        ];

        for (name, bytes, expected) in cases {
            assert_eq!(validate(&bytes), std::slice::from_ref(&expected), "{name}");
            assert_eq!(
                AcceptedPolicy::from_bytes(&bytes).expect_err(name),
                [expected],
                "{name}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §decision
    #[test]
    fn evaluation_decides_against_the_document() {
        let policy = accepted(&document_with("corp-baseline", 1, ALLOW_PRE_POST_COMMANDS, ""));

        let allowed = policy
            .evaluate(&request(Elevation::NonElevated, true), evaluation_time())
            .expect("well-formed request");
        let denied = accepted(&document("corp-baseline", 1))
            .evaluate(&request(Elevation::NonElevated, false), evaluation_time())
            .expect("well-formed request");

        assert_eq!(allowed.outcome, Outcome::Allow);
        assert_eq!(allowed.check, Check::AllowRules);
        assert_eq!(denied.outcome, Outcome::Deny);
        assert!(!denied.audited);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §validity-window
    #[test]
    fn evaluation_uses_the_given_time() {
        let text = document_with("corp-baseline", 1, ALLOW_PRE_POST_COMMANDS, "").replace(
            r#""PublishedAt": "2026-01-01T00:00:00Z""#,
            r#""PublishedAt": "2026-01-01T00:00:00Z", "ValidUntil": "2026-06-01T12:00:00.5Z""#,
        );
        let policy = accepted(&text);
        let request = request(Elevation::NonElevated, false);
        let last_instant = evaluation_time() + chrono::Duration::milliseconds(500);

        let in_force = policy.evaluate(&request, last_instant).expect("well-formed request");
        let expired = policy
            .evaluate(&request, last_instant + chrono::Duration::nanoseconds(1))
            .expect("well-formed request");

        assert_eq!(in_force.outcome, Outcome::Allow);
        assert_eq!(expired.outcome, Outcome::Deny);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §package-request
    #[test]
    fn request_that_is_not_well_formed_gets_no_decision() {
        let mut request = request(Elevation::NonElevated, false);
        request.package.id = String::new();

        let result = accepted(&document("corp-baseline", 1)).evaluate(&request, evaluation_time());

        assert_eq!(result, Err(EvaluationError::BadRequest));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §timestamps
    #[test]
    fn evaluation_time_after_year_9999_gets_no_decision() {
        let time = Utc.with_ymd_and_hms(10000, 1, 1, 0, 0, 0).single().expect("valid time");

        let result = accepted(&document("corp-baseline", 1)).evaluate(&request(Elevation::NonElevated, false), time);

        assert_eq!(result, Err(EvaluationError::TimeOutOfRange));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn allowed_elevated_request_with_commands_is_not_runnable() {
        let policy = accepted(&document_with("corp-baseline", 1, ALLOW_PRE_POST_COMMANDS, ""));
        let request = request(Elevation::Elevated, true);

        let decision = policy
            .evaluate(&request, evaluation_time())
            .expect("well-formed request");

        assert_eq!(decision.outcome, Outcome::Allow, "the policy grants the opt-in");
        assert!(!decision.audited);
        assert!(is_not_runnable(&request, &decision));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn request_allowed_by_audit_mode_is_not_runnable_either() {
        let policy = accepted(&document_with("corp-baseline", 1, "[]", AUDIT_MODE));
        let request = request(Elevation::Elevated, true);

        let decision = policy
            .evaluate(&request, evaluation_time())
            .expect("well-formed request");

        assert_eq!(
            decision.outcome,
            Outcome::Allow,
            "audit mode lets the denied request run"
        );
        assert!(decision.audited);
        assert!(is_not_runnable(&request, &decision));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §evaluate
    #[test]
    fn denied_request_is_not_reported_as_not_runnable() {
        let policy = accepted(&document("corp-baseline", 1));
        let request = request(Elevation::Elevated, true);

        let decision = policy
            .evaluate(&request, evaluation_time())
            .expect("well-formed request");

        assert_eq!(decision.outcome, Outcome::Deny, "no rule allows the request");
        assert!(!is_not_runnable(&request, &decision));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn allowed_request_without_both_conditions_is_runnable() {
        let policy = accepted(&document_with("corp-baseline", 1, ALLOW_PRE_POST_COMMANDS, ""));

        for (elevation, pre_post_commands) in [
            (Elevation::NonElevated, true),
            (Elevation::Elevated, false),
            (Elevation::NonElevated, false),
        ] {
            let request = request(elevation, pre_post_commands);
            let decision = policy
                .evaluate(&request, evaluation_time())
                .expect("well-formed request");

            assert_eq!(decision.outcome, Outcome::Allow, "{elevation:?} {pre_post_commands}");
            assert!(
                !is_not_runnable(&request, &decision),
                "{elevation:?} {pre_post_commands}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
    #[test]
    fn revision_is_refused_only_for_the_same_id_and_no_higher_revision() {
        let held = accepted(&document("corp-baseline", 5));

        let cases = [
            ("same id, lower revision", "corp-baseline", 4, true),
            ("same id, equal revision", "corp-baseline", 5, true),
            ("same id, higher revision", "corp-baseline", 6, false),
            ("other id, lower revision", "other", 1, false),
            ("other id, equal revision", "other", 5, false),
            ("other id, higher revision", "other", 9, false),
        ];

        for (name, id, revision, refused) in cases {
            let candidate = accepted(&document(id, revision));

            assert_eq!(held.refuses_revision_of(&candidate), refused, "{name}");
        }
    }
}
