//! Reading request bodies ([§json]).
//!
//! [§json]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#json

use core::fmt;

use now_policy_api::v2;
use serde::de::DeserializeOwned;

/// The request has a malformed body, or a request object the contract does not allow ([§errors]).
///
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadRequest;

impl fmt::Display for BadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("request body is malformed or is not a request the endpoint allows")
    }
}

impl core::error::Error for BadRequest {}

/// Reads the body of an evaluation request ([§evaluate]).
///
/// [§evaluate]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#evaluate
pub fn read_evaluation_request(body: &[u8]) -> Result<v2::EvaluationRequest, BadRequest> {
    read(body)
}

/// Reads the body of an execution request ([§execute]).
///
/// [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
pub fn read_execution_request(body: &[u8]) -> Result<v2::ExecutionRequest, BadRequest> {
    read(body)
}

/// Reads the body of a bypass request ([§bypass]).
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
pub fn read_bypass_request(body: &[u8]) -> Result<v2::BypassRequest, BadRequest> {
    read(body)
}

/// Reads the body of a policy validation request ([§validation]).
///
/// [§validation]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#validation
pub fn read_validation_request(body: &[u8]) -> Result<v2::ValidationRequest, BadRequest> {
    read(body)
}

/// Reads the body of a policy replacement request ([§replacement]).
///
/// [§replacement]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#replacement
pub fn read_replacement_request(body: &[u8]) -> Result<v2::ReplacementRequest, BadRequest> {
    read(body)
}

fn read<T: DeserializeOwned>(body: &[u8]) -> Result<T, BadRequest> {
    serde_json::from_slice(body).map_err(|_| BadRequest)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const NONE: &[&str] = &[];

    /// The manager identifiers of the policy contract's "Managers".
    const MANAGERS: [&str; 17] = [
        "Winget",
        "PowerShell",
        "PowerShell7",
        "Apt",
        "Bun",
        "Cargo",
        "Chocolatey",
        "Dnf",
        "Dotnet",
        "Flatpak",
        "Homebrew",
        "Npm",
        "Pacman",
        "Pip",
        "Scoop",
        "Snap",
        "Vcpkg",
    ];

    /// The opt-ins whose value is `{}`.
    const FLAG_OPT_INS: [&str; 4] = ["Interactive", "SkipHashCheck", "UninstallPrevious", "NoUpgrade"];

    /// Values that are no string, each with a name.
    fn non_strings() -> Vec<(&'static str, Value)> {
        vec![
            ("null", json!(null)),
            ("a number", json!(1)),
            ("a boolean", json!(true)),
            ("a list", json!(["x"])),
            ("an object", json!({})),
        ]
    }

    /// Values that are no object, each with a name.
    fn non_objects() -> Vec<(&'static str, Value)> {
        vec![
            ("null", json!(null)),
            ("a number", json!(1)),
            ("a boolean", json!(true)),
            ("a string", json!("x")),
            ("a list", json!([])),
        ]
    }

    /// Request bodies that each differ from one base by the change their name tells.
    struct Cases {
        base: Value,
        cases: Vec<(String, Value)>,
    }

    impl Cases {
        fn new(base: Value) -> Self {
            Self {
                base,
                cases: Vec::new(),
            }
        }

        /// Adds the base with the member at `pointer` set to `value`.
        fn set(self, name: &str, pointer: &str, value: Value) -> Self {
            self.set_all(name, &[(pointer, value)])
        }

        /// Adds the base with each member of `changes` set.
        fn set_all(mut self, name: &str, changes: &[(&str, Value)]) -> Self {
            let mut body = self.base.clone();
            for (pointer, value) in changes {
                *slot(&mut body, pointer) = value.clone();
            }
            self.cases.push((name.to_owned(), body));
            self
        }

        /// Adds the base without the member at `pointer`.
        fn unset(mut self, name: &str, pointer: &str) -> Self {
            self.cases.push((name.to_owned(), without(&self.base, pointer)));
            self
        }

        /// Returns the names of the cases whose body `holds` is false for.
        fn failing(&self, holds: impl Fn(&[u8]) -> bool) -> Vec<&str> {
            self.cases
                .iter()
                .filter(|(_, body)| !holds(body.to_string().as_bytes()))
                .map(|(name, _)| name.as_str())
                .collect()
        }
    }

    /// Returns the value at `pointer`, creating the objects on the way.
    fn slot<'a>(body: &'a mut Value, pointer: &str) -> &'a mut Value {
        pointer.split('/').skip(1).fold(body, |value, key| {
            value
                .as_object_mut()
                .expect("an object on the way")
                .entry(key)
                .or_insert_with(|| json!({}))
        })
    }

    fn with(base: &Value, pointer: &str, value: Value) -> Value {
        let mut body = base.clone();
        *slot(&mut body, pointer) = value;
        body
    }

    fn without(base: &Value, pointer: &str) -> Value {
        let (parent, key) = pointer.rsplit_once('/').expect("a pointer to a member");
        let mut body = base.clone();
        slot(&mut body, parent)
            .as_object_mut()
            .expect("an object holding the member")
            .remove(key)
            .expect("the member to remove");
        body
    }

    fn bytes(body: &Value) -> Vec<u8> {
        body.to_string().into_bytes()
    }

    /// Returns the names of the bodies `holds` is false for.
    fn failing_bodies<'a>(bodies: &'a [(&'a str, Vec<u8>)], holds: impl Fn(&[u8]) -> bool) -> Vec<&'a str> {
        bodies
            .iter()
            .filter(|(_, body)| !holds(body))
            .map(|(name, _)| *name)
            .collect()
    }

    fn package_request() -> Value {
        json!({
            "Operation": "Install",
            "Manager": "Winget",
            "Source": { "Name": "winget" },
            "Package": { "Id": "Git.Git" },
            "Elevation": "NonElevated",
        })
    }

    fn execution_request() -> Value {
        with(&package_request(), "/RequestId", json!("request-1"))
    }

    /// A value of each opt-in key, taken from the table of "Opt-ins".
    fn opt_ins() -> Value {
        json!({
            "Interactive": {},
            "SkipHashCheck": {},
            "CustomInstallLocation": { "Path": "D:\\Tools\\Git" },
            "CustomParameters": { "Values": ["--params", "/NoShellIntegration"] },
            "InstallerArguments": { "Arguments": "/VERYSILENT", "Mode": "Append" },
            "PrePostCommands": { "Pre": "echo before", "Post": "echo after" },
            "KillBeforeOperation": { "Processes": ["git.exe", "bash.exe"] },
            "UninstallPrevious": {},
            "NoUpgrade": {},
        })
    }

    fn evaluation_is_ok(body: &[u8]) -> bool {
        read_evaluation_request(body).is_ok()
    }

    fn evaluation_is_bad(body: &[u8]) -> bool {
        read_evaluation_request(body) == Err(BadRequest)
    }

    fn execution_is_ok(body: &[u8]) -> bool {
        read_execution_request(body).is_ok()
    }

    fn execution_is_bad(body: &[u8]) -> bool {
        read_execution_request(body) == Err(BadRequest)
    }

    fn bypass_is_ok(body: &[u8]) -> bool {
        read_bypass_request(body).is_ok()
    }

    fn bypass_is_bad(body: &[u8]) -> bool {
        read_bypass_request(body) == Err(BadRequest)
    }

    fn validation_is_ok(body: &[u8]) -> bool {
        read_validation_request(body).is_ok()
    }

    fn validation_is_bad(body: &[u8]) -> bool {
        read_validation_request(body) == Err(BadRequest)
    }

    fn replacement_is_ok(body: &[u8]) -> bool {
        read_replacement_request(body).is_ok()
    }

    fn replacement_is_bad(body: &[u8]) -> bool {
        read_replacement_request(body) == Err(BadRequest)
    }

    /// Changes that keep a package request, an execution request and a bypass request with `Source` well-formed.
    fn accepted_in_every_package_request(mut cases: Cases) -> Cases {
        for manager in MANAGERS {
            cases = cases.set(&format!("manager {manager}"), "/Manager", json!(manager));
        }

        cases
            .set("operation Update", "/Operation", json!("Update"))
            .set("scope User", "/Scope", json!("User"))
            .set_all(
                "scope Machine, elevated",
                &[("/Scope", json!("Machine")), ("/Elevation", json!("Elevated"))],
            )
            .set("no scope, elevated", "/Elevation", json!("Elevated"))
            .set("source name of 1 byte", "/Source/Name", json!("w"))
            .set("source name of 128 bytes", "/Source/Name", json!("s".repeat(128)))
            .set(
                "source name of 128 bytes in 64 characters",
                "/Source/Name",
                json!("é".repeat(64)),
            )
            .set("package id of 1 character", "/Package/Id", json!("g"))
            .set("package id of 256 characters", "/Package/Id", json!("g".repeat(256)))
            .set(
                "package id with every allowed character",
                "/Package/Id",
                json!("Az09._+@/:[],#$%{}-"),
            )
            .set("package id starting with a hyphen", "/Package/Id", json!("-g"))
            .set("version of 1 byte", "/Package/Version", json!("2"))
            .set("version of 128 bytes", "/Package/Version", json!("2".repeat(128)))
            .set(
                "version of 128 bytes in 64 characters",
                "/Package/Version",
                json!("é".repeat(64)),
            )
            .set("empty OptIns", "/OptIns", json!({}))
            .set("NoUpgrade", "/OptIns/NoUpgrade", json!({}))
    }

    /// Changes that keep a package request and an execution request well-formed, and that a bypass request does not
    /// allow.
    fn accepted_in_a_full_package_request(mut cases: Cases) -> Cases {
        for architecture in ["X86", "X64", "Arm64", "Neutral"] {
            cases = cases.set(
                &format!("architecture {architecture}"),
                "/Package/Architecture",
                json!(architecture),
            );
        }

        for opt_in in FLAG_OPT_INS {
            cases = cases.set(&format!("opt-in {opt_in}"), &format!("/OptIns/{opt_in}"), json!({}));
        }

        cases
            .set("operation Uninstall", "/Operation", json!("Uninstall"))
            .set(
                "install location of 1 byte",
                "/OptIns/CustomInstallLocation/Path",
                json!("C"),
            )
            .set(
                "install location of 2048 bytes",
                "/OptIns/CustomInstallLocation/Path",
                json!("C".repeat(2048)),
            )
            .set("1 custom parameter", "/OptIns/CustomParameters/Values", json!(["-q"]))
            .set(
                "64 custom parameters",
                "/OptIns/CustomParameters/Values",
                json!(vec!["-q"; 64]),
            )
            .set(
                "custom parameter of 512 bytes",
                "/OptIns/CustomParameters/Values",
                json!(["q".repeat(512)]),
            )
            .set(
                "installer arguments appended",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S", "Mode": "Append" }),
            )
            .set(
                "installer arguments replacing",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S", "Mode": "Replace" }),
            )
            .set(
                "installer arguments of 2048 bytes",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "S".repeat(2048), "Mode": "Append" }),
            )
            .set("Pre alone", "/OptIns/PrePostCommands", json!({ "Pre": "echo" }))
            .set("Post alone", "/OptIns/PrePostCommands", json!({ "Post": "echo" }))
            .set(
                "Pre and Post",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "echo", "Post": "echo" }),
            )
            .set(
                "commands of 2048 bytes",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "e".repeat(2048), "Post": "e".repeat(2048) }),
            )
            .set(
                "1 process",
                "/OptIns/KillBeforeOperation/Processes",
                json!(["notepad.exe"]),
            )
            .set(
                "64 processes",
                "/OptIns/KillBeforeOperation/Processes",
                json!(vec!["notepad.exe"; 64]),
            )
            .set(
                "image name of 128 bytes",
                "/OptIns/KillBeforeOperation/Processes",
                json!(["n".repeat(128)]),
            )
            .set_all(
                "every opt-in through a manager the broker builds no command for",
                &[("/Manager", json!("Apt")), ("/OptIns", opt_ins())],
            )
    }

    /// Changes that make a package request, an execution request and a bypass request with `Source` `BadRequest`.
    fn rejected_in_every_package_request(mut cases: Cases) -> Cases {
        for member in [
            "/Operation",
            "/Manager",
            "/Source/Name",
            "/Package/Id",
            "/Package/Version",
            "/Scope",
            "/Elevation",
        ] {
            for (kind, value) in non_strings() {
                cases = cases.set(&format!("{member} is {kind}"), member, value);
            }
        }

        for member in ["/Source", "/Package", "/OptIns"] {
            for (kind, value) in non_objects() {
                cases = cases.set(&format!("{member} is {kind}"), member, value);
            }
        }

        for character in [
            ' ', '*', '?', '\\', '"', '\'', '!', '(', ')', '&', '=', '~', ';', '<', '>', '|', '^', '`', 'é', '\n', '\0',
        ] {
            cases = cases.set(
                &format!("package id with {character:?}"),
                "/Package/Id",
                json!(format!("Git{character}Git")),
            );
        }

        for (member, values) in [
            ("/Operation", ["install", "INSTALL", "Remove", ""]),
            ("/Manager", ["winget", "WinGet", "Brew", ""]),
            ("/Scope", ["user", "MACHINE", "System", ""]),
            ("/Elevation", ["elevated", "nonElevated", "Admin", ""]),
        ] {
            for value in values {
                cases = cases.set(&format!("{member} is {value:?}"), member, json!(value));
            }
        }

        cases
            .unset("Operation is absent", "/Operation")
            .unset("Manager is absent", "/Manager")
            .unset("Package is absent", "/Package")
            .unset("Elevation is absent", "/Elevation")
            .unset("Source.Name is absent", "/Source/Name")
            .unset("Package.Id is absent", "/Package/Id")
            .set("Source is the list of its members", "/Source", json!(["winget"]))
            .set("Package is the list of its members", "/Package", json!(["Git.Git"]))
            .set("OptIns is the list of its members", "/OptIns", json!([{}]))
            .set("NoUpgrade is a list", "/OptIns/NoUpgrade", json!([]))
            .set("unknown member", "/Extra", json!("x"))
            .set("member spelled in lower case", "/scope", json!("User"))
            .set("unknown member of Source", "/Source/Url", json!("https://example.test"))
            .set("unknown member of Package", "/Package/Channel", json!("beta"))
            .set("unknown opt-in", "/OptIns/Unknown", json!({}))
            .set("opt-in spelled in lower case", "/OptIns/noUpgrade", json!({}))
            .set("empty source name", "/Source/Name", json!(""))
            .set("source name of 129 bytes", "/Source/Name", json!("s".repeat(129)))
            .set(
                "source name of 130 bytes in 65 characters",
                "/Source/Name",
                json!("é".repeat(65)),
            )
            .set("empty package id", "/Package/Id", json!(""))
            .set("package id of 257 characters", "/Package/Id", json!("g".repeat(257)))
            .set("empty version", "/Package/Version", json!(""))
            .set("version of 129 bytes", "/Package/Version", json!("2".repeat(129)))
            .set(
                "version of 130 bytes in 65 characters",
                "/Package/Version",
                json!("é".repeat(65)),
            )
            .set("scope Machine, non-elevated", "/Scope", json!("Machine"))
            // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §package-request
            .set_all(
                "scope User, elevated",
                &[("/Scope", json!("User")), ("/Elevation", json!("Elevated"))],
            )
            .set("NoUpgrade with a member", "/OptIns/NoUpgrade", json!({ "Extra": {} }))
    }

    /// Changes that make a package request and an execution request `BadRequest`.
    fn rejected_in_a_full_package_request(mut cases: Cases) -> Cases {
        for (kind, value) in non_strings() {
            for member in [
                "/Package/Architecture",
                "/OptIns/CustomInstallLocation/Path",
                "/OptIns/InstallerArguments/Arguments",
                "/OptIns/InstallerArguments/Mode",
                "/OptIns/PrePostCommands/Pre",
                "/OptIns/PrePostCommands/Post",
            ] {
                let base_opt_ins = [("/OptIns", opt_ins()), (member, value.clone())];
                cases = cases.set_all(&format!("{member} is {kind}"), &base_opt_ins);
            }

            cases = cases
                .set(
                    &format!("a custom parameter is {kind}"),
                    "/OptIns/CustomParameters/Values",
                    json!([value]),
                )
                .set(
                    &format!("an image name is {kind}"),
                    "/OptIns/KillBeforeOperation/Processes",
                    json!([value]),
                );
        }

        for (kind, value) in non_objects() {
            for opt_in in [
                "Interactive",
                "SkipHashCheck",
                "CustomInstallLocation",
                "CustomParameters",
                "InstallerArguments",
                "PrePostCommands",
                "KillBeforeOperation",
                "UninstallPrevious",
                "NoUpgrade",
            ] {
                cases = cases.set(
                    &format!("{opt_in} is {kind}"),
                    &format!("/OptIns/{opt_in}"),
                    value.clone(),
                );
            }
        }

        for opt_in in FLAG_OPT_INS {
            cases = cases.set(
                &format!("{opt_in} with a member"),
                &format!("/OptIns/{opt_in}"),
                json!({ "Extra": {} }),
            );
        }

        for (name, list) in [
            ("is a string", json!("x")),
            ("is an object", json!({})),
            ("is null", json!(null)),
            ("is empty", json!([])),
            ("has an empty string", json!([""])),
            ("has 65 entries", json!(vec!["x"; 65])),
        ] {
            cases = cases
                .set(
                    &format!("CustomParameters.Values {name}"),
                    "/OptIns/CustomParameters/Values",
                    list.clone(),
                )
                .set(
                    &format!("KillBeforeOperation.Processes {name}"),
                    "/OptIns/KillBeforeOperation/Processes",
                    list,
                );
        }

        for architecture in ["x64", "ARM64", "Arm", ""] {
            cases = cases.set(
                &format!("architecture {architecture:?}"),
                "/Package/Architecture",
                json!(architecture),
            );
        }

        cases
            .unset("Source is absent", "/Source")
            .set(
                "CustomInstallLocation is the list of its members",
                "/OptIns/CustomInstallLocation",
                json!(["C:\\Apps"]),
            )
            .set(
                "CustomParameters is the list of its members",
                "/OptIns/CustomParameters",
                json!([["-q"]]),
            )
            .set(
                "InstallerArguments is the list of its members",
                "/OptIns/InstallerArguments",
                json!(["/S", "Append"]),
            )
            .set(
                "PrePostCommands is the list of its members",
                "/OptIns/PrePostCommands",
                json!(["echo", "echo"]),
            )
            .set(
                "KillBeforeOperation is the list of its members",
                "/OptIns/KillBeforeOperation",
                json!([["notepad.exe"]]),
            )
            .set(
                "CustomInstallLocation without Path",
                "/OptIns/CustomInstallLocation",
                json!({}),
            )
            .set(
                "empty install location",
                "/OptIns/CustomInstallLocation/Path",
                json!(""),
            )
            .set(
                "install location of 2049 bytes",
                "/OptIns/CustomInstallLocation/Path",
                json!("C".repeat(2049)),
            )
            .set(
                "unknown member of CustomInstallLocation",
                "/OptIns/CustomInstallLocation",
                json!({ "Path": "C:\\Apps", "Create": true }),
            )
            .set("CustomParameters without Values", "/OptIns/CustomParameters", json!({}))
            .set(
                "custom parameter of 513 bytes",
                "/OptIns/CustomParameters/Values",
                json!(["q".repeat(513)]),
            )
            .set(
                "unknown member of CustomParameters",
                "/OptIns/CustomParameters",
                json!({ "Values": ["-q"], "Separator": " " }),
            )
            .set(
                "InstallerArguments without members",
                "/OptIns/InstallerArguments",
                json!({}),
            )
            .set(
                "InstallerArguments without Mode",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S" }),
            )
            .set(
                "InstallerArguments without Arguments",
                "/OptIns/InstallerArguments",
                json!({ "Mode": "Append" }),
            )
            .set(
                "empty installer arguments",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "", "Mode": "Append" }),
            )
            .set(
                "installer arguments of 2049 bytes",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "S".repeat(2049), "Mode": "Append" }),
            )
            .set(
                "installer arguments mode in lower case",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S", "Mode": "append" }),
            )
            .set(
                "installer arguments mode outside its set",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S", "Mode": "Override" }),
            )
            .set(
                "unknown member of InstallerArguments",
                "/OptIns/InstallerArguments",
                json!({ "Arguments": "/S", "Mode": "Append", "Quiet": true }),
            )
            .set(
                "PrePostCommands with neither command",
                "/OptIns/PrePostCommands",
                json!({}),
            )
            .set(
                "empty Pre",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "", "Post": "echo" }),
            )
            .set(
                "empty Post",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "echo", "Post": "" }),
            )
            .set(
                "Pre of 2049 bytes",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "e".repeat(2049) }),
            )
            .set(
                "Post of 2049 bytes",
                "/OptIns/PrePostCommands",
                json!({ "Post": "e".repeat(2049) }),
            )
            .set(
                "unknown member of PrePostCommands",
                "/OptIns/PrePostCommands",
                json!({ "Pre": "echo", "Shell": "cmd" }),
            )
            .set(
                "KillBeforeOperation without Processes",
                "/OptIns/KillBeforeOperation",
                json!({}),
            )
            .set(
                "image name of 129 bytes",
                "/OptIns/KillBeforeOperation/Processes",
                json!(["n".repeat(129)]),
            )
            .set(
                "image name with an asterisk",
                "/OptIns/KillBeforeOperation/Processes",
                json!(["note*.exe"]),
            )
            .set(
                "image name with a question mark",
                "/OptIns/KillBeforeOperation/Processes",
                json!(["notepa?.exe"]),
            )
            .set(
                "unknown member of KillBeforeOperation",
                "/OptIns/KillBeforeOperation",
                json!({ "Processes": ["notepad.exe"], "Force": true }),
            )
    }

    /// Changes of `RequestId` that keep an execution request and a bypass request well-formed.
    fn accepted_request_ids(cases: Cases) -> Cases {
        cases
            .set("request id of 1 letter", "/RequestId", json!("a"))
            .set("request id of 1 digit", "/RequestId", json!("0"))
            .set("request id of 128 characters", "/RequestId", json!("r".repeat(128)))
            .set(
                "request id with every allowed character",
                "/RequestId",
                json!("Az09._:-"),
            )
    }

    /// Changes of `RequestId` that make an execution request and a bypass request `BadRequest`.
    fn rejected_request_ids(mut cases: Cases) -> Cases {
        for (kind, value) in non_strings() {
            cases = cases.set(&format!("request id is {kind}"), "/RequestId", value);
        }

        for request_id in [
            "", "-a", ".a", "_a", ":a", "a b", "a/b", "a~b", "a+b", "a%20b", "é", "a\n",
        ] {
            cases = cases.set(&format!("request id {request_id:?}"), "/RequestId", json!(request_id));
        }

        cases.unset("request id is absent", "/RequestId").set(
            "request id of 129 characters",
            "/RequestId",
            json!("r".repeat(129)),
        )
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §validation
    #[test]
    fn well_formed_body_is_read() {
        assert_eq!(
            read_validation_request(br#"{"Document":"text"}"#),
            Ok(v2::ValidationRequest {
                document: "text".to_owned()
            })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §json
    #[test]
    fn malformed_body_is_bad_request() {
        let utf16: Vec<u8> = r#"{"Document":"text"}"#.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let bodies: Vec<(&str, Vec<u8>)> = vec![
            ("empty", b"".to_vec()),
            ("whitespace only", b" \n".to_vec()),
            ("truncated", br#"{"Document":"text""#.to_vec()),
            ("trailing comma", br#"{"Document":"text",}"#.to_vec()),
            ("line comment", b"{// note\n\"Document\":\"text\"}".to_vec()),
            ("block comment", br#"{/* note */"Document":"text"}"#.to_vec()),
            ("single quotes", br#"{'Document':'text'}"#.to_vec()),
            ("unquoted key", br#"{Document:"text"}"#.to_vec()),
            ("second value", br#"{"Document":"text"}{"Document":"text"}"#.to_vec()),
            ("text after the value", br#"{"Document":"text"}x"#.to_vec()),
            ("form feed as whitespace", b"\x0c{\"Document\":\"text\"}".to_vec()),
            ("control character in a string", b"{\"Document\":\"te\nxt\"}".to_vec()),
            ("escape RFC 8259 does not define", br#"{"Document":"\x41"}"#.to_vec()),
            ("top-level list", br#"["text"]"#.to_vec()),
            ("top-level string", br#""text""#.to_vec()),
            ("top-level number", b"1".to_vec()),
            ("top-level boolean", b"true".to_vec()),
            ("top-level null", b"null".to_vec()),
            ("byte that is not UTF-8", b"{\"Document\":\"\xff\"}".to_vec()),
            ("truncated UTF-8 sequence", b"{\"Document\":\"\xc3\"}".to_vec()),
            (
                "surrogate encoded in UTF-8",
                b"{\"Document\":\"\xed\xa0\x80\"}".to_vec(),
            ),
            ("UTF-16", utf16),
            ("unpaired leading surrogate", br#"{"Document":"\ud800"}"#.to_vec()),
            ("unpaired trailing surrogate", br#"{"Document":"\udc00"}"#.to_vec()),
            (
                "leading surrogate before a character",
                br#"{"Document":"\ud800x"}"#.to_vec(),
            ),
            (
                "surrogates in reverse order",
                br#"{"Document":"\udc00\ud800"}"#.to_vec(),
            ),
            (
                "unpaired surrogate in a key",
                br#"{"Document":"text","\ud800":"x"}"#.to_vec(),
            ),
        ];

        assert_eq!(failing_bodies(&bodies, validation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    #[test]
    fn body_with_byte_order_mark_is_bad_request() {
        assert_eq!(
            read_validation_request(b"\xEF\xBB\xBF{\"Document\":\"text\"}"),
            Err(BadRequest)
        );
    }

    // A body is JSON as RFC 8259 defines it, which gives each escape its character.
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §validation
    // oracle: spec RFC 8259 §7
    #[test]
    fn escapes_of_a_string_are_decoded() {
        assert_eq!(
            read_validation_request(br#"{"Document":"\ud83d\ude00\u0041\n\"\\\/"}"#),
            Ok(v2::ValidationRequest {
                document: "\u{1F600}A\n\"\\/".to_owned()
            })
        );
    }

    // The keys of a request are read as the keys of a policy document are.
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §json
    #[test]
    fn key_is_matched_after_its_escapes_are_decoded() {
        assert_eq!(
            read_validation_request(br#"{"\u0044ocument":"text"}"#),
            Ok(v2::ValidationRequest {
                document: "text".to_owned()
            })
        );
    }

    // A key with other characters is a member the table does not list, and leaves the required member absent.
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §json
    #[test]
    fn key_with_other_characters_is_bad_request() {
        let bodies: Vec<(&str, Vec<u8>)> = vec![
            ("lower case", br#"{"document":"text"}"#.to_vec()),
            ("upper case", br#"{"DOCUMENT":"text"}"#.to_vec()),
            ("trailing space", br#"{"Document ":"text"}"#.to_vec()),
            ("leading space", br#"{" Document":"text"}"#.to_vec()),
        ];

        assert_eq!(failing_bodies(&bodies, validation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    #[test]
    fn repeated_key_is_bad_request() {
        const BODY: &str = r#"{"Operation":"Install","Manager":"Winget","Source":{"Name":"winget"},"Package":{"Id":"Git.Git"},"Elevation":"NonElevated","Scope":"User","OptIns":{"Interactive":{},"CustomInstallLocation":{"Path":"C:\\Apps"}}}"#;
        let repeated = |member: &str, twice: &str| {
            assert!(BODY.contains(member), "{member} is in the body");
            BODY.replacen(member, twice, 1).into_bytes()
        };
        let bodies: Vec<(&str, Vec<u8>)> = vec![
            (
                "required member",
                repeated(
                    r#""Operation":"Install""#,
                    r#""Operation":"Install","Operation":"Install""#,
                ),
            ),
            (
                "required member with another value",
                repeated(
                    r#""Operation":"Install""#,
                    r#""Operation":"Install","Operation":"Update""#,
                ),
            ),
            (
                "key spelled with an escape",
                repeated(
                    r#""Operation":"Install""#,
                    r#""Operation":"Install","\u004fperation":"Install""#,
                ),
            ),
            (
                "optional member",
                repeated(r#""Scope":"User""#, r#""Scope":"User","Scope":"User""#),
            ),
            (
                "member of Source",
                repeated(r#""Name":"winget""#, r#""Name":"winget","Name":"winget""#),
            ),
            (
                "member of Package",
                repeated(r#""Id":"Git.Git""#, r#""Id":"Git.Git","Id":"Git.Git""#),
            ),
            (
                "member of Package spelled with an escape",
                repeated(r#""Id":"Git.Git""#, r#""Id":"Git.Git","\u0049d":"Git.Git""#),
            ),
            (
                "opt-in",
                repeated(r#""Interactive":{}"#, r#""Interactive":{},"Interactive":{}"#),
            ),
            (
                "member of an opt-in",
                repeated(r#""Path":"C:\\Apps""#, r#""Path":"C:\\Apps","Path":"C:\\Apps""#),
            ),
        ];

        assert!(evaluation_is_ok(BODY.as_bytes()));
        assert_eq!(failing_bodies(&bodies, evaluation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    #[test]
    fn repeated_key_is_bad_request_in_every_request() {
        const EXECUTION: &str = r#"{"RequestId":"request-1","Operation":"Install","Manager":"Winget","Source":{"Name":"winget"},"Package":{"Id":"Git.Git"},"Elevation":"NonElevated","OptIns":{"NoUpgrade":{}}}"#;
        const VALIDATION: &str = r#"{"Document":"{}"}"#;
        const REPLACEMENT: &str = r#"{"ExpectedStoreToken":"token-1","Document":"{}"}"#;
        let request_id_twice = EXECUTION.replacen(
            r#""RequestId":"request-1""#,
            r#""RequestId":"request-1","RequestId":"request-1""#,
            1,
        );
        let no_upgrade_twice = EXECUTION.replacen(r#""NoUpgrade":{}"#, r#""NoUpgrade":{},"NoUpgrade":{}"#, 1);
        let document_twice = VALIDATION.replacen(r#""Document":"{}""#, r#""Document":"{}","Document":"{}""#, 1);
        let store_token_twice = REPLACEMENT.replacen(
            r#""ExpectedStoreToken":"token-1""#,
            r#""ExpectedStoreToken":"token-1","ExpectedStoreToken":"token-1""#,
            1,
        );

        assert!(execution_is_ok(EXECUTION.as_bytes()));
        assert!(bypass_is_ok(EXECUTION.as_bytes()));
        assert!(validation_is_ok(VALIDATION.as_bytes()));
        assert!(replacement_is_ok(REPLACEMENT.as_bytes()));
        assert_ne!(request_id_twice, EXECUTION);
        assert_ne!(no_upgrade_twice, EXECUTION);
        assert_ne!(document_twice, VALIDATION);
        assert_ne!(store_token_twice, REPLACEMENT);

        assert!(execution_is_bad(request_id_twice.as_bytes()));
        assert!(execution_is_bad(no_upgrade_twice.as_bytes()));
        assert!(bypass_is_bad(request_id_twice.as_bytes()));
        assert!(bypass_is_bad(no_upgrade_twice.as_bytes()));
        assert!(validation_is_bad(document_twice.as_bytes()));
        assert!(replacement_is_bad(store_token_twice.as_bytes()));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §json
    #[test]
    fn key_order_and_whitespace_carry_no_meaning() {
        let spaced = b" \t\r\n{ \"Elevation\" : \"Elevated\" ,\r\n\t\"Package\" : { \"Version\" : \"2.45.1\" , \"Id\" : \"Git.Git\" } ,\n \"Source\" : { \"Name\" : \"winget\" } , \"Manager\" : \"Winget\" , \"Operation\" : \"Install\" } \n";
        let compact = br#"{"Operation":"Install","Manager":"Winget","Source":{"Name":"winget"},"Package":{"Id":"Git.Git","Version":"2.45.1"},"Elevation":"Elevated"}"#;

        let spaced = read_evaluation_request(spaced).expect("body with other key order and whitespace");

        assert_eq!(Ok(spaced), read_evaluation_request(compact));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn every_member_of_a_package_request_is_read() {
        let request = read_evaluation_request(&bytes(&full_package_request_body())).expect("package request");

        assert_eq!(request, full_package_request());
    }

    /// A body with every member of a package request.
    fn full_package_request_body() -> Value {
        json!({
            "Operation": "Update",
            "Manager": "Chocolatey",
            "Source": { "Name": "community" },
            "Package": { "Id": "git.install", "Version": "2.45.1", "Architecture": "X64" },
            "Scope": "Machine",
            "Elevation": "Elevated",
            "OptIns": opt_ins(),
        })
    }

    /// The package request whose members are those of `full_package_request_body`.
    fn full_package_request() -> v2::PackageRequest {
        v2::PackageRequest {
            operation: v2::Operation::Update,
            manager: v2::Manager::Chocolatey,
            source: v2::Source {
                name: v2::SourceName::parse("community").expect("source name"),
            },
            package: v2::Package {
                id: v2::PackageId::parse("git.install").expect("package id"),
                version: Some(v2::PackageVersion::parse("2.45.1").expect("version")),
                architecture: Some(v2::Architecture::X64),
            },
            scope: Some(v2::Scope::Machine),
            elevation: v2::Elevation::Elevated,
            opt_ins: Some(v2::OptIns {
                interactive: Some(v2::Empty {}),
                skip_hash_check: Some(v2::Empty {}),
                custom_install_location: Some(v2::CustomInstallLocation {
                    path: v2::InstallPath::parse("D:\\Tools\\Git").expect("path"),
                }),
                custom_parameters: Some(v2::CustomParameters {
                    values: vec![
                        v2::CustomParameter::parse("--params").expect("custom parameter"),
                        v2::CustomParameter::parse("/NoShellIntegration").expect("custom parameter"),
                    ],
                }),
                installer_arguments: Some(v2::InstallerArguments {
                    arguments: v2::InstallerArgumentsText::parse("/VERYSILENT").expect("arguments"),
                    mode: v2::InstallerArgumentsMode::Append,
                }),
                pre_post_commands: Some(v2::PrePostCommands {
                    pre: Some(v2::CommandText::parse("echo before").expect("command")),
                    post: Some(v2::CommandText::parse("echo after").expect("command")),
                }),
                kill_before_operation: Some(v2::KillBeforeOperation {
                    processes: vec![
                        v2::ImageName::parse("git.exe").expect("image name"),
                        v2::ImageName::parse("bash.exe").expect("image name"),
                    ],
                }),
                uninstall_previous: Some(v2::Empty {}),
                no_upgrade: Some(v2::Empty {}),
            }),
        }
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    #[test]
    fn package_request_without_optional_members_is_read() {
        let request = read_evaluation_request(&bytes(&package_request())).expect("package request");

        assert_eq!(
            request,
            v2::PackageRequest {
                operation: v2::Operation::Install,
                manager: v2::Manager::Winget,
                source: v2::Source {
                    name: v2::SourceName::parse("winget").expect("source name"),
                },
                package: v2::Package {
                    id: v2::PackageId::parse("Git.Git").expect("package id"),
                    version: None,
                    architecture: None,
                },
                scope: None,
                elevation: v2::Elevation::NonElevated,
                opt_ins: None,
            }
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §request-properties
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.policy.md §managers
    #[test]
    fn evaluation_request_within_its_tables_is_read() {
        let cases = Cases::new(package_request());
        let cases = accepted_in_a_full_package_request(accepted_in_every_package_request(cases));

        assert_eq!(cases.failing(evaluation_is_ok), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §package-request
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §opt-ins
    #[test]
    fn evaluation_request_outside_its_tables_is_bad_request() {
        let cases = Cases::new(package_request());
        let cases = rejected_in_a_full_package_request(rejected_in_every_package_request(cases));

        assert!(evaluation_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(evaluation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    #[test]
    fn closed_set_value_written_as_an_object_is_bad_request() {
        let cases = Cases::new(with(&package_request(), "/OptIns", opt_ins()))
            .set("Operation", "/Operation", json!({ "Install": null }))
            .set("Manager", "/Manager", json!({ "Winget": null }))
            .set("Scope", "/Scope", json!({ "User": null }))
            .set("Elevation", "/Elevation", json!({ "NonElevated": null }))
            .set("Package.Architecture", "/Package/Architecture", json!({ "X64": null }))
            .set(
                "InstallerArguments.Mode",
                "/OptIns/InstallerArguments/Mode",
                json!({ "Append": null }),
            );

        assert!(evaluation_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(evaluation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §evaluate
    #[test]
    fn evaluation_request_with_request_id_is_bad_request() {
        assert_eq!(read_evaluation_request(&bytes(&execution_request())), Err(BadRequest));
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    #[test]
    fn execution_request_is_a_package_request_with_a_request_id() {
        let body = with(&full_package_request_body(), "/RequestId", json!("request-1"));

        let request = read_execution_request(&bytes(&body)).expect("execution request");

        assert_eq!(request.request_id.as_str(), "request-1");
        assert_eq!(request.package_request(), full_package_request());
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    #[test]
    fn execution_request_within_its_tables_is_read() {
        let cases = Cases::new(execution_request());
        let cases = accepted_in_a_full_package_request(accepted_in_every_package_request(cases));
        let cases = accepted_request_ids(cases);

        assert_eq!(cases.failing(execution_is_ok), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §execute
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §values
    #[test]
    fn execution_request_outside_its_tables_is_bad_request() {
        let cases = Cases::new(execution_request());
        let cases = rejected_in_a_full_package_request(rejected_in_every_package_request(cases));
        let cases = rejected_request_ids(cases);

        assert!(execution_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(execution_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §bypass
    #[test]
    fn every_member_of_a_bypass_request_is_read() {
        let body = json!({
            "RequestId": "request-1",
            "Operation": "Update",
            "Manager": "Chocolatey",
            "Source": { "Name": "community" },
            "Package": { "Id": "git.install", "Version": "2.45.1" },
            "Scope": "Machine",
            "Elevation": "Elevated",
            "OptIns": { "NoUpgrade": {} },
        });

        let request = read_bypass_request(&bytes(&body)).expect("bypass request");

        assert_eq!(
            request,
            v2::BypassRequest {
                request_id: v2::Identifier::parse("request-1").expect("identifier"),
                operation: v2::Operation::Update,
                manager: v2::Manager::Chocolatey,
                source: Some(v2::Source {
                    name: v2::SourceName::parse("community").expect("source name"),
                }),
                package: v2::BypassPackage {
                    id: v2::PackageId::parse("git.install").expect("package id"),
                    version: Some(v2::PackageVersion::parse("2.45.1").expect("version")),
                },
                scope: Some(v2::Scope::Machine),
                elevation: v2::Elevation::Elevated,
                opt_ins: Some(v2::BypassOptIns {
                    no_upgrade: Some(v2::Empty {}),
                }),
            }
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §bypass
    #[test]
    fn bypass_request_within_its_tables_is_read() {
        let cases = Cases::new(execution_request());
        let cases = accepted_request_ids(accepted_in_every_package_request(cases));
        let without_source = Cases::new(without(&execution_request(), "/Source"))
            .set("install without Source", "/Operation", json!("Install"))
            .set("update without Source", "/Operation", json!("Update"))
            .set("uninstall without Source", "/Operation", json!("Uninstall"));

        assert_eq!(cases.failing(bypass_is_ok), NONE);
        assert_eq!(without_source.failing(bypass_is_ok), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §bypass
    #[test]
    fn bypass_request_outside_its_tables_is_bad_request() {
        let mut cases = rejected_request_ids(rejected_in_every_package_request(Cases::new(execution_request())));

        let other_opt_ins = opt_ins();
        for (opt_in, value) in other_opt_ins.as_object().expect("opt-ins") {
            if opt_in != "NoUpgrade" {
                cases = cases.set(&format!("opt-in {opt_in}"), &format!("/OptIns/{opt_in}"), value.clone());
            }
        }

        for architecture in ["X86", "X64", "Arm64", "Neutral"] {
            cases = cases.set(
                &format!("architecture {architecture}"),
                "/Package/Architecture",
                json!(architecture),
            );
        }

        let cases = cases
            .set("uninstall with Source", "/Operation", json!("Uninstall"))
            .set("Source without Name", "/Source", json!({}));

        assert!(bypass_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(bypass_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §validation
    #[test]
    fn validation_request_within_its_table_is_read() {
        let cases = Cases::new(json!({ "Document": "{}" }))
            .set("empty document", "/Document", json!(""))
            .set("document that is no JSON", "/Document", json!("not a policy"))
            .set("document starting with U+FEFF", "/Document", json!("\u{FEFF}{}"));

        assert_eq!(cases.failing(validation_is_ok), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §validation
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §json
    #[test]
    fn validation_request_outside_its_table_is_bad_request() {
        let mut cases = Cases::new(json!({ "Document": "{}" }));
        for (kind, value) in non_strings() {
            cases = cases.set(&format!("Document is {kind}"), "/Document", value);
        }
        let cases = cases.unset("Document is absent", "/Document").set(
            "unknown member",
            "/ExpectedStoreToken",
            json!("token-1"),
        );

        assert!(validation_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(validation_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §replacement
    #[test]
    fn every_member_of_a_replacement_request_is_read() {
        assert_eq!(
            read_replacement_request(br#"{"ExpectedStoreToken":"token-1","Document":"{}"}"#),
            Ok(v2::ReplacementRequest {
                expected_store_token: v2::StoreToken::parse("token-1").expect("store token"),
                document: "{}".to_owned(),
            })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §replacement
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §management-state
    #[test]
    fn replacement_request_within_its_table_is_read() {
        let cases = Cases::new(json!({ "ExpectedStoreToken": "token-1", "Document": "{}" }))
            .set("store token of 1 letter", "/ExpectedStoreToken", json!("a"))
            .set("store token of 1 digit", "/ExpectedStoreToken", json!("0"))
            .set(
                "store token of 512 characters",
                "/ExpectedStoreToken",
                json!("t".repeat(512)),
            )
            .set(
                "store token with every allowed character",
                "/ExpectedStoreToken",
                json!("Az09._~:-"),
            )
            .set("empty document", "/Document", json!(""));

        assert_eq!(cases.failing(replacement_is_ok), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §replacement
    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §management-state
    #[test]
    fn replacement_request_outside_its_table_is_bad_request() {
        let mut cases = Cases::new(json!({ "ExpectedStoreToken": "token-1", "Document": "{}" }));
        for (kind, value) in non_strings() {
            cases = cases
                .set(&format!("Document is {kind}"), "/Document", value.clone())
                .set(&format!("store token is {kind}"), "/ExpectedStoreToken", value);
        }
        for token in ["", "~a", "-a", ".a", "_a", ":a", "a b", "a/b", "a+b", "a=", "é"] {
            cases = cases.set(&format!("store token {token:?}"), "/ExpectedStoreToken", json!(token));
        }
        let cases = cases
            .unset("Document is absent", "/Document")
            .unset("store token is absent", "/ExpectedStoreToken")
            .set(
                "store token of 513 characters",
                "/ExpectedStoreToken",
                json!("t".repeat(513)),
            )
            .set("unknown member", "/Force", json!(true));

        assert!(replacement_is_ok(&bytes(&cases.base)));
        assert_eq!(cases.failing(replacement_is_bad), NONE);
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §equal-requests
    #[test]
    fn package_requests_with_equal_members_are_equal() {
        let request = with(&package_request(), "/OptIns", opt_ins());
        let reordered = br#"{"OptIns":{"NoUpgrade":{},"UninstallPrevious":{},"KillBeforeOperation":{"Processes":["git.exe","bash.exe"]},"PrePostCommands":{"Post":"echo after","Pre":"echo before"},"InstallerArguments":{"Mode":"Append","Arguments":"/VERYSILENT"},"CustomParameters":{"Values":["--params","/NoShellIntegration"]},"CustomInstallLocation":{"Path":"D:\\Tools\\Git"},"SkipHashCheck":{},"Interactive":{}},"Elevation":"NonElevated","Package":{"Id":"Git.Git"},"Source":{"Name":"\u0077inget"},"Manager":"Winget","Operation":"Install"}"#;

        let request = read_evaluation_request(&bytes(&request)).expect("package request");

        assert_eq!(Ok(&request), read_evaluation_request(reordered).as_ref());
        assert_eq!(
            Ok(request),
            read_execution_request(&bytes(&with(
                &with(&package_request(), "/OptIns", opt_ins()),
                "/RequestId",
                json!("request-2")
            )))
            .map(|request| request.package_request())
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §equal-requests
    #[test]
    fn package_requests_with_other_members_are_not_equal() {
        let base = with(
            &with(
                &package_request(),
                "/OptIns/CustomParameters/Values",
                json!(["-a", "-b"]),
            ),
            "/Package/Version",
            json!("1.0"),
        );
        let cases = Cases::new(base)
            .set(
                "list in another order",
                "/OptIns/CustomParameters/Values",
                json!(["-b", "-a"]),
            )
            .set(
                "list with a repeated entry",
                "/OptIns/CustomParameters/Values",
                json!(["-a", "-b", "-b"]),
            )
            .set("string in another case", "/Source/Name", json!("Winget"))
            .set(
                "string in another normalization form",
                "/Package/Version",
                json!("1.0\u{0301}"),
            )
            .set("another value of a closed set", "/Elevation", json!("Elevated"))
            .set("member added", "/Scope", json!("User"))
            .unset("member removed", "/Package/Version")
            .set("opt-in added", "/OptIns/NoUpgrade", json!({}))
            .unset("opt-in removed", "/OptIns/CustomParameters");
        let base = read_evaluation_request(&bytes(&cases.base)).expect("package request");

        assert_eq!(
            cases.failing(|body| read_evaluation_request(body).is_ok_and(|request| request != base)),
            NONE
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §equal-requests
    #[test]
    fn package_request_with_empty_opt_ins_is_not_equal_to_one_without_opt_ins() {
        let without_opt_ins = read_evaluation_request(&bytes(&package_request())).expect("package request");
        let with_empty_opt_ins =
            read_evaluation_request(&bytes(&with(&package_request(), "/OptIns", json!({})))).expect("package request");

        assert_ne!(without_opt_ins, with_empty_opt_ins);
    }
}
