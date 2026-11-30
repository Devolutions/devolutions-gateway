//! Where a policy in format 1.x becomes a 2.x document.
//!
//! The store reads a converted document exactly as it reads the text of a 2.x policy file, so a conversion only has to
//! produce that text.

use now_policy::PolicyDocument;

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
