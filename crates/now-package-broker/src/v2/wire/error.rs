//! Building error responses ([§errors]).
//!
//! A response built here is always one the contract allows.
//! A member is written only with a code whose row has it, and a response whose code needs a member it was not given
//! becomes `InternalError`, which may replace every code that has such a member.
//!
//! [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors

use now_policy_api::v2;

/// The most bytes a `Message` has.
const MESSAGE_MAX_LEN: usize = 2048;

/// Returns the error response for a code whose response has no member besides `Code` and `Message`.
pub fn error_response(code: v2::ErrorCode, text: &str) -> v2::ErrorResponse {
    build(code, text, None, None, None)
}

/// Returns the `NotRunnable` response for a request that `decision` allows ([§not-runnable]).
///
/// [§not-runnable]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#not-runnable
pub fn not_runnable(decision: v2::Decision, text: &str) -> v2::ErrorResponse {
    build(v2::ErrorCode::NotRunnable, text, Some(decision), None, None)
}

/// Returns the error response for a code whose response carries the policy management state after the request.
pub fn policy_state_error(code: v2::ErrorCode, management: v2::PolicyManagement, text: &str) -> v2::ErrorResponse {
    build(code, text, None, Some(management), None)
}

/// Returns the `InvalidPolicy` response for a document with these validation errors.
pub fn invalid_policy(errors: Vec<v2::PolicyError>, text: &str) -> v2::ErrorResponse {
    build(v2::ErrorCode::InvalidPolicy, text, None, None, Some(errors))
}

/// Returns the longest start of `text` that a `Message` holds.
pub fn message(text: &str) -> v2::Message {
    let mut len = text.len().min(MESSAGE_MAX_LEN);

    while !text.is_char_boundary(len) {
        len -= 1;
    }

    // INVARIANT: `len` is at most `MESSAGE_MAX_LEN`, the only limit of a message, and a character boundary of `text`.
    v2::Message::parse(&text[..len]).expect("text of at most 2048 bytes is a message")
}

/// The member that the response of a code has besides `Code` and `Message`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Member {
    None,
    Decision,
    Management,
    Errors,
}

fn member_of(code: v2::ErrorCode) -> Member {
    use v2::ErrorCode as Code;

    match code {
        Code::NotRunnable => Member::Decision,
        Code::StaleStoreToken | Code::PolicyNotWritable | Code::RevisionNotHigher | Code::ActivationFailed => {
            Member::Management
        }
        Code::InvalidPolicy => Member::Errors,
        Code::BrokerBusy
        | Code::UnknownEndpoint
        | Code::UnsupportedMediaType
        | Code::Unauthenticated
        | Code::AdministratorRequired
        | Code::RequestTooLarge
        | Code::BadRequest
        | Code::PolicyUnavailable
        | Code::RequestIdConflict
        | Code::BypassTokenRejected
        | Code::ProtectedPackage
        | Code::BypassRequestUnreadable
        | Code::OperationNotFound
        | Code::PersistenceFailed
        | Code::InternalError => Member::None,
    }
}

fn build(
    code: v2::ErrorCode,
    text: &str,
    decision: Option<v2::Decision>,
    management: Option<v2::PolicyManagement>,
    errors: Option<Vec<v2::PolicyError>>,
) -> v2::ErrorResponse {
    let member = member_of(code);

    // A not-runnable request was allowed, and an invalid document has an error.
    let decision = decision.filter(|decision| member == Member::Decision && decision.outcome == v2::Outcome::Allow);
    let management = management.filter(|_| member == Member::Management);
    let errors = errors.filter(|errors| member == Member::Errors && !errors.is_empty());

    let has_its_member = match member {
        Member::None => true,
        Member::Decision => decision.is_some(),
        Member::Management => management.is_some(),
        Member::Errors => errors.is_some(),
    };

    if has_its_member {
        v2::ErrorResponse {
            code,
            message: message(text),
            decision,
            management,
            errors,
        }
    } else {
        v2::ErrorResponse {
            code: v2::ErrorCode::InternalError,
            message: message(text),
            decision: None,
            management: None,
            errors: None,
        }
    }
}
#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const NONE: &[&str] = &[];

    /// The table of error codes of "Errors": each code and its HTTP status.
    const CODES: [(&str, u16); 21] = [
        ("BrokerBusy", 503),
        ("UnknownEndpoint", 404),
        ("UnsupportedMediaType", 415),
        ("Unauthenticated", 401),
        ("AdministratorRequired", 403),
        ("RequestTooLarge", 413),
        ("BadRequest", 400),
        ("PolicyUnavailable", 503),
        ("RequestIdConflict", 409),
        ("NotRunnable", 422),
        ("BypassTokenRejected", 403),
        ("ProtectedPackage", 422),
        ("BypassRequestUnreadable", 422),
        ("OperationNotFound", 404),
        ("StaleStoreToken", 409),
        ("PolicyNotWritable", 409),
        ("InvalidPolicy", 422),
        ("RevisionNotHigher", 409),
        ("PersistenceFailed", 500),
        ("ActivationFailed", 500),
        ("InternalError", 500),
    ];

    /// The codes whose response has `Management`.
    const MANAGEMENT_CODES: [&str; 4] = [
        "StaleStoreToken",
        "PolicyNotWritable",
        "RevisionNotHigher",
        "ActivationFailed",
    ];

    /// The codes whose response has a member besides `Code` and `Message`.
    const CODES_WITH_A_MEMBER: [&str; 6] = [
        "NotRunnable",
        "StaleStoreToken",
        "PolicyNotWritable",
        "InvalidPolicy",
        "RevisionNotHigher",
        "ActivationFailed",
    ];

    fn code(name: &str) -> v2::ErrorCode {
        serde_json::from_value(json!(name)).expect("error code")
    }

    fn written(response: v2::ErrorResponse) -> Value {
        serde_json::to_value(response).expect("error response")
    }

    fn decision(outcome: &str) -> Value {
        json!({
            "Outcome": outcome,
            "Check": if outcome == "Allow" { "AllowRules" } else { "DefaultDeny" },
            "Rules": [],
            "OptIns": [],
            "Audited": false,
        })
    }

    fn management() -> Value {
        json!({
            "State": "Missing",
            "Path": "C:\\ProgramData\\Devolutions\\Agent\\policy.json",
            "StoreToken": "token-1",
        })
    }

    fn policy_errors() -> Value {
        json!([{ "Code": "MissingKey", "Pointer": "/Rules" }])
    }

    fn read<T: serde::de::DeserializeOwned>(value: Value) -> T {
        serde_json::from_value(value).expect("a member of an error response")
    }

    fn internal_error() -> Value {
        json!({ "Code": "InternalError", "Message": "text" })
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn every_code_has_the_http_status_of_the_table() {
        let statuses: Vec<(&str, u16)> = CODES
            .iter()
            .map(|(name, _)| (*name, code(name).http_status()))
            .collect();

        assert_eq!(statuses, CODES);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn response_of_a_code_without_other_members_has_code_and_message() {
        let wrong: Vec<&str> = CODES
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !CODES_WITH_A_MEMBER.contains(name))
            .filter(|name| written(error_response(code(name), "text")) != json!({ "Code": name, "Message": "text" }))
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn not_runnable_response_carries_the_decision() {
        assert_eq!(
            written(not_runnable(read(decision("Allow")), "text")),
            json!({ "Code": "NotRunnable", "Message": "text", "Decision": decision("Allow") })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn response_of_a_code_with_management_carries_it() {
        let wrong: Vec<&str> = MANAGEMENT_CODES
            .into_iter()
            .filter(|name| {
                written(policy_state_error(code(name), read(management()), "text"))
                    != json!({ "Code": name, "Message": "text", "Management": management() })
            })
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn invalid_policy_response_carries_the_errors() {
        assert_eq!(
            written(invalid_policy(read(policy_errors()), "text")),
            json!({ "Code": "InvalidPolicy", "Message": "text", "Errors": policy_errors() })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn management_is_left_out_of_a_response_whose_code_has_none() {
        let wrong: Vec<&str> = CODES
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !CODES_WITH_A_MEMBER.contains(name))
            .filter(|name| {
                written(policy_state_error(code(name), read(management()), "text"))
                    != json!({ "Code": name, "Message": "text" })
            })
            .collect();

        assert_eq!(wrong, NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn response_without_the_member_of_its_code_is_internal_error() {
        let wrong: Vec<&str> = CODES_WITH_A_MEMBER
            .into_iter()
            .filter(|name| written(error_response(code(name), "text")) != internal_error())
            .collect();

        assert_eq!(wrong, NONE);
        assert_eq!(
            written(policy_state_error(code("NotRunnable"), read(management()), "text")),
            internal_error()
        );
        assert_eq!(
            written(policy_state_error(code("InvalidPolicy"), read(management()), "text")),
            internal_error()
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §not-runnable
    #[test]
    fn not_runnable_response_with_a_denying_decision_is_internal_error() {
        assert_eq!(written(not_runnable(read(decision("Deny")), "text")), internal_error());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn invalid_policy_response_without_an_error_is_internal_error() {
        assert_eq!(written(invalid_policy(Vec::new(), "text")), internal_error());
    }

    /// Texts around the limit of a message, each with a name.
    fn texts() -> Vec<(&'static str, String)> {
        vec![
            ("empty", String::new()),
            ("short", "operation not found".to_owned()),
            ("2048 bytes", "m".repeat(2048)),
            ("2049 bytes", "m".repeat(2049)),
            ("far over the limit", "m".repeat(100_000)),
            ("2048 bytes in 1024 characters", "é".repeat(1024)),
            ("2050 bytes in 1025 characters", "é".repeat(1025)),
            ("limit inside a character of 2 bytes", format!("m{}", "é".repeat(1024))),
            ("limit inside a character of 3 bytes", format!("m{}", "€".repeat(683))),
            (
                "limit inside a character of 4 bytes",
                format!("mmm{}", "😀".repeat(512)),
            ),
        ]
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §errors
    #[test]
    fn message_has_at_most_2048_bytes() {
        let too_long: Vec<&str> = texts()
            .iter()
            .filter(|(_, text)| {
                let response = written(error_response(code("InternalError"), text));
                !response["Message"]
                    .as_str()
                    .is_some_and(|message| message.len() <= 2048)
            })
            .map(|(name, _)| *name)
            .collect();

        assert_eq!(too_long, NONE);
    }

    // oracle: mutant a message cut shorter than the limit requires, or not a start of its text
    #[test]
    fn message_is_the_longest_start_of_its_text_within_the_limit() {
        let expected = [
            String::new(),
            "operation not found".to_owned(),
            "m".repeat(2048),
            "m".repeat(2048),
            "m".repeat(2048),
            "é".repeat(1024),
            "é".repeat(1024),
            format!("m{}", "é".repeat(1023)),
            format!("m{}", "€".repeat(682)),
            format!("mmm{}", "😀".repeat(511)),
        ];

        let messages: Vec<String> = texts()
            .iter()
            .map(|(_, text)| message(text).as_str().to_owned())
            .collect();

        assert_eq!(messages, expected);
    }
}
