//! Who an operation belongs to.

use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

use win_api_wrappers::identity::sid::Sid;

/// The owner of an operation ([§def-owner]): the user and the executable of the caller that started it.
///
/// Two owners are equal when their SIDs are equal and their paths are equal ignoring case.
///
/// [§def-owner]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#def-owner
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    user_sid: Sid,
    /// The code points of the executable path, each replaced by its uppercase mapping.
    folded_path: Box<[u32]>,
}

impl Owner {
    /// Returns the owner made of the user `user_sid` and the executable at `executable_path`.
    pub fn new(user_sid: &Sid, executable_path: &Path) -> Self {
        Self {
            user_sid: user_sid.clone(),
            folded_path: fold(executable_path),
        }
    }

    /// The SID of the user.
    pub fn user_sid(&self) -> &Sid {
        &self.user_sid
    }
}

/// Returns the code points of `path` after the replacement that makes equal paths compare equal ignoring case
/// ([§text-comparison]).
///
/// A path is a sequence of 16-bit units that need not be valid UTF-16; an unpaired surrogate stands for itself.
///
/// [§text-comparison]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#text-comparison
fn fold(path: &Path) -> Box<[u32]> {
    char::decode_utf16(path.as_os_str().encode_wide())
        .map(|unit| match unit {
            Ok(character) => u32::from(simple_uppercase(character)),
            Err(unpaired) => u32::from(unpaired.unpaired_surrogate()),
        })
        .collect()
}

/// Returns the simple uppercase mapping of `character`, or `character` when it has none.
///
/// UNTESTED: The result is the simple uppercase mapping of `UnicodeData.txt` of Unicode 16.0.0 for every code point.
/// The standard library gives the full mapping of the Unicode version of the toolchain, and no simple mapping.
/// A full mapping of one character is the simple one, so this differs from the contract for a code point whose full
/// mapping is several characters while `UnicodeData.txt` gives it a simple one, such as U+1F80, which stays itself
/// here instead of becoming U+1F88, and for a code point whose mapping changed between the two Unicode versions.
/// Two callers whose paths differ only by such a code point are then two owners where the contract has one, or one
/// owner where it has two, and an owner is what decides who sees, replays and cancels an operation.
/// The policy evaluator has the pinned table but does not export it; use its comparison once it does.
fn simple_uppercase(character: char) -> char {
    let mut mapping = character.to_uppercase();
    match (mapping.next(), mapping.next()) {
        (Some(upper), None) => upper,
        _ => character,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use windows::Win32::Security::{WinLocalSystemSid, WinWorldSid};

    use super::*;

    pub(in crate::v2::execution) fn system_sid() -> Sid {
        Sid::from_well_known(WinLocalSystemSid, None).expect("local system SID")
    }

    pub(in crate::v2::execution) fn everyone_sid() -> Sid {
        Sid::from_well_known(WinWorldSid, None).expect("world SID")
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §def-owner
    #[test]
    fn owners_with_one_sid_and_paths_differing_only_in_case_are_the_same() {
        // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §text-comparison
        // `UnicodeData.txt` gives U+0061..U+007A the uppercase mappings U+0041..U+005A, and U+00E9 the mapping U+00C9.
        for (left, right) in [
            (r"C:\Program Files\Tool\tool.exe", r"c:\PROGRAM FILES\tool\Tool.EXE"),
            (r"C:\Outils\café.exe", r"C:\Outils\CAFÉ.exe"),
        ] {
            assert_eq!(
                Owner::new(&system_sid(), Path::new(left)),
                Owner::new(&system_sid(), Path::new(right)),
                "{left} and {right}"
            );
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §def-owner
    #[test]
    fn owners_with_different_sids_are_different() {
        let path = Path::new(r"C:\Program Files\Tool\tool.exe");

        assert_ne!(Owner::new(&system_sid(), path), Owner::new(&everyone_sid(), path));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §text-comparison
    #[test]
    fn owners_whose_paths_differ_beyond_simple_uppercase_mappings_are_different() {
        // U+00DF has no simple uppercase mapping in `UnicodeData.txt`, and no other normalization applies.
        // The paths of the second row have as many code points as each other, and U+006F and U+0069 have the
        // mappings U+004F and U+0049.
        for (left, right) in [
            (r"C:\Tool\tool.exe", r"C:\Tool\other.exe"),
            (r"C:\Tool\tool.exe", r"C:\Tool\toil.exe"),
            (r"C:\Tool\straße.exe", r"C:\Tool\STRASSE.exe"),
            ("C:\\Tool\\caf\u{e9}.exe", "C:\\Tool\\cafe\u{301}.exe"),
        ] {
            assert_ne!(
                Owner::new(&system_sid(), Path::new(left)),
                Owner::new(&system_sid(), Path::new(right)),
                "{left} and {right}"
            );
        }
    }
}
