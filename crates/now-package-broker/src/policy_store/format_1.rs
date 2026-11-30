//! What the store does only because policies in format 1.x and their endpoints exist.
//!
//! The store reads a converted document exactly as it reads the text of a 2.x policy file, so a conversion only has to
//! produce that text.

use now_policy::PolicyDocument;
use now_policy_api::v2::{PolicyError, PolicyErrorCode};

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

/// Returns whether a policy file is in format 2.x, valid or not, from the errors the 2.x reader reports for it.
///
/// The 1.x management endpoints never write such a file: their reader reports it as invalid, and repairing it would
/// overwrite a policy that belongs to the 2.0 endpoints.
///
/// A file is in format 2.x when its `PolicyFormatVersion` is `"2.0.0"`.
/// The reader reports nothing else when the document is too large, is malformed, repeats a key, or has no or another
/// format version, so a file with none of these errors has that format version.
/// A file with one of them stays writable for the 1.x endpoints, because the reader does not tell its format.
pub(super) fn is_format_2(errors: &[PolicyError]) -> bool {
    !errors.iter().any(|error| match error.code {
        PolicyErrorCode::DocumentTooLarge
        | PolicyErrorCode::MalformedDocument
        | PolicyErrorCode::DuplicateKey
        | PolicyErrorCode::UnsupportedFormatVersion => true,
        PolicyErrorCode::MissingKey => error.pointer == "/PolicyFormatVersion",
        PolicyErrorCode::UnknownKey
        | PolicyErrorCode::ConflictingKeys
        | PolicyErrorCode::WrongType
        | PolicyErrorCode::InvalidValue
        | PolicyErrorCode::DuplicateRuleId => false,
    })
}
