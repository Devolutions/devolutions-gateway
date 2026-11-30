//! What the store does only because policies in format 1.x and their endpoints exist.
//!
//! The store reads a converted document exactly as it reads the text of a 2.x policy file, so a conversion only has to
//! produce that text.

use std::fmt;

use now_policy::PolicyDocument;
use now_policy_api::v2::{PolicyError, PolicyErrorCode};
use serde::Deserializer as _;
use serde::de::{IgnoredAny, MapAccess, Visitor};

/// A 2.x document that gives every request the outcome the 1.x policy it was converted from gives it.
pub(super) struct Conversion {
    /// The text of the 2.x document.
    pub document: String,
    /// What the conversion reports about how the document differs from the 1.x policy without changing an outcome.
    pub differences: Vec<String>,
}

/// The refusal of a 1.x policy that has no exact 2.x equivalent.
pub(super) struct Refused;

/// Converts a 1.x policy to a 2.x document, or refuses it.
pub(super) type Converter = fn(&PolicyDocument) -> Result<Conversion, Refused>;

/// Converts a 1.x policy to a 2.x document.
///
/// No conversion is defined, so every 1.x policy is refused.
pub(super) fn convert(_policy: &PolicyDocument) -> Result<Conversion, Refused> {
    Err(Refused)
}

/// The JSON Pointer of the `PolicyFormatVersion` member of a document.
const FORMAT_VERSION_POINTER: &str = "/PolicyFormatVersion";

/// Returns whether the policy file holding `content` is in format 2.x, valid or not, given the `errors` the 2.x reader
/// reports for it.
///
/// The 1.x management endpoints never write such a file: their reader reports it as invalid, and repairing it would
/// overwrite a policy that belongs to the 2.0 endpoints.
///
/// A file is in format 2.x when its `PolicyFormatVersion` is `"2.0.0"`, which the reader's errors tell in every case but
/// one:
///
/// - No error, or only errors the reader reports once it read that format version: the file is in format 2.x.
/// - `UnsupportedFormatVersion`, or `MissingKey` for the format version: it is not.
/// - `DuplicateKey` for the format version: it is not, whatever the values, so a file that gives its format version
///   twice stays repairable.
/// - `DuplicateKey` for another key: the reader stops there without reading the format version, so the top-level
///   `PolicyFormatVersion` members decide.
///   The file is in format 2.x when there is at least one and each of them is the string `"2.0.0"`.
///   A 1.x file that repeats a key therefore stays repairable.
/// - `MalformedDocument` or `DocumentTooLarge`: it is not, because nothing reads a format version from such a file.
///   A 2.x file damaged that way stays writable for the 1.x endpoints.
pub(super) fn is_format_2(content: &[u8], errors: &[PolicyError]) -> bool {
    let mut repeats_another_key = false;

    for error in errors {
        match error.code {
            PolicyErrorCode::DocumentTooLarge
            | PolicyErrorCode::MalformedDocument
            | PolicyErrorCode::UnsupportedFormatVersion => return false,
            PolicyErrorCode::MissingKey | PolicyErrorCode::DuplicateKey if error.pointer == FORMAT_VERSION_POINTER => {
                return false;
            }
            PolicyErrorCode::DuplicateKey => repeats_another_key = true,
            PolicyErrorCode::MissingKey
            | PolicyErrorCode::UnknownKey
            | PolicyErrorCode::ConflictingKeys
            | PolicyErrorCode::WrongType
            | PolicyErrorCode::InvalidValue
            | PolicyErrorCode::DuplicateRuleId => {}
        }
    }

    !repeats_another_key || every_format_version_is_2(content)
}

/// Returns whether the document in `content` has `PolicyFormatVersion` members and each of them is the string
/// `"2.0.0"`.
///
/// Every other value is skipped without being interpreted, so a number of any magnitude does not fail the read.
/// Content that cannot be read as a JSON object has no such member.
/// What follows the object is not read, because the reader reports a repeated key only for a well-formed document.
fn every_format_version_is_2(content: &[u8]) -> bool {
    // The reader ignores one leading byte order mark, so a document that has one can repeat a key.
    let json = content.strip_prefix("\u{FEFF}".as_bytes()).unwrap_or(content);

    serde_json::Deserializer::from_slice(json)
        .deserialize_map(FormatVersions)
        .unwrap_or(false)
}

/// Reads the `PolicyFormatVersion` members of a JSON object, repeated or not.
struct FormatVersions;

impl<'de> Visitor<'de> for FormatVersions {
    /// Whether the object has such members and each of them is the string `"2.0.0"`.
    type Value = bool;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut every_version_is_2 = None;

        while let Some(key) = map.next_key::<String>()? {
            if key == "PolicyFormatVersion" {
                let is_2 = map.next_value::<serde_json::Value>()? == "2.0.0";
                every_version_is_2 = Some(every_version_is_2.unwrap_or(true) && is_2);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }

        Ok(every_version_is_2 == Some(true))
    }
}
