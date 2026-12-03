//! Who an operation belongs to.

use std::hash::{Hash, Hasher};
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

use win_api_wrappers::identity::sid::Sid;

/// The owner of an operation ([§def-owner]): the user and the executable of the caller that started it.
///
/// Two owners are equal when their SIDs are equal and their paths are equal ignoring case ([§text-comparison]).
///
/// [§def-owner]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#def-owner
/// [§text-comparison]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#text-comparison
#[derive(Debug, Clone)]
pub struct Owner {
    user_sid: Sid,
    /// The code points of the executable path.
    ///
    /// A path is a sequence of 16-bit units that need not be valid UTF-16; an unpaired surrogate stands for itself.
    path: Box<[u32]>,
}

impl Owner {
    /// Returns the owner made of the user `user_sid` and the executable at `executable_path`.
    pub fn new(user_sid: &Sid, executable_path: &Path) -> Self {
        let path = char::decode_utf16(executable_path.as_os_str().encode_wide())
            .map(|unit| match unit {
                Ok(character) => u32::from(character),
                Err(unpaired) => u32::from(unpaired.unpaired_surrogate()),
            })
            .collect();

        Self {
            user_sid: user_sid.clone(),
            path,
        }
    }

    /// The SID of the user.
    pub fn user_sid(&self) -> &Sid {
        &self.user_sid
    }
}

impl PartialEq for Owner {
    fn eq(&self, other: &Self) -> bool {
        // The comparison of two characters is the policy evaluator's, which has the uppercase mappings the contract
        // names: the broker has no table of its own, and the mappings of the toolchain are those of another Unicode
        // version.
        // It replaces each code point on its own, so comparing two paths one code point at a time gives what
        // comparing them whole does.
        self.user_sid == other.user_sid
            && self.path.len() == other.path.len()
            && self.path.iter().zip(&other.path).all(|(&left, &right)| {
                match (char::from_u32(left), char::from_u32(right)) {
                    (Some(left), Some(right)) => {
                        now_policy_eval::eq_ignore_case(left.encode_utf8(&mut [0; 4]), right.encode_utf8(&mut [0; 4]))
                    }
                    // An unpaired surrogate is no character: it has no mapping, and is equal to itself only.
                    _ => left == right,
                }
            })
    }
}

impl Eq for Owner {}

impl Hash for Owner {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Equal owners must hash alike, so the hash covers only what the comparison keeps whatever the case of a
        // path: the SID and the number of code points.
        // The evaluator exports its comparison and not its mappings, and no mapping made here would agree with it:
        // it takes some characters outside ASCII to ASCII letters, as U+0131 to `I` and U+017F to `S`.
        // The paths of one user that have one length therefore share a hash, which costs little among the few
        // operations that the broker holds for a user.
        self.user_sid.hash(state);
        self.path.len().hash(state);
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

    fn hash_of(owner: &Owner) -> u64 {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};

        let mut hasher = DefaultHasher::new();
        owner.hash(&mut hasher);
        hasher.finish()
    }

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §def-owner
    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §text-comparison
    #[test]
    fn owners_whose_paths_are_equal_by_the_simple_uppercase_mappings_of_unicode_16_are_the_same_and_hash_alike() {
        for (name, left, right) in [
            // oracle: reference `UnicodeData.txt` of Unicode 16.0.0, the line of 1F80, whose simple uppercase field is 1F88
            ("U+1F80 and U+1F88", "C:\\Tool\\\u{1f80}.exe", "C:\\Tool\\\u{1f88}.exe"),
            // oracle: reference `UnicodeData.txt` of Unicode 16.0.0, the line of 0131, whose simple uppercase field is 0049
            ("U+0131 and U+0049", "C:\\Tool\\\u{131}.exe", "C:\\Tool\\I.exe"),
            // A character outside the Basic Multilingual Plane, which a path holds as two 16-bit units.
            // oracle: reference `UnicodeData.txt` of Unicode 16.0.0, the line of 10428, whose simple uppercase field is 10400
            (
                "U+10428 and U+10400",
                "C:\\Tool\\\u{10428}.exe",
                "C:\\Tool\\\u{10400}.exe",
            ),
        ] {
            let left = Owner::new(&system_sid(), Path::new(left));
            let right = Owner::new(&system_sid(), Path::new(right));

            assert_eq!(left, right, "{name}");
            // oracle: reference Rust standard library, the trait `Hash`: "k1 == k2 -> hash(k1) == hash(k2)"
            assert_eq!(hash_of(&left), hash_of(&right), "{name}");
        }
    }

    // oracle: mutant comparing an unpaired surrogate of a path as equal to another code point
    #[test]
    fn an_unpaired_surrogate_of_a_path_is_equal_to_itself_only() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt as _;

        let owner = |unit: u16| {
            let path: Vec<u16> = r"C:\Tool\"
                .encode_utf16()
                .chain([unit])
                .chain(".exe".encode_utf16())
                .collect();
            Owner::new(&system_sid(), Path::new(&OsString::from_wide(&path)))
        };

        assert_eq!(owner(0xD800), owner(0xD800));
        // Another unpaired surrogate, and the character that a lossy conversion puts in the place of each.
        for other in [0xD801, 0xDC00, 0xFFFD] {
            assert_ne!(owner(0xD800), owner(other), "{other:#06X}");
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
