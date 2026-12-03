use std::fs::OpenOptions;
use std::io::Write as _;
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::IntoRawHandle as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail, ensure};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::windows::named_pipe::NamedPipeClient;
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::process::Process;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_WRITE_DATA, SECURITY_IDENTIFICATION};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

const FULL_POLICY: &str = include_str!("../../now-package-broker/src/assets/samples/corporate-allowlist.policy.json");
const MANAGED_POLICY_RELATIVE_PATH: &str = r"Devolutions\PackageBroker\package-broker-policy.json";
#[cfg(test)]
const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

struct AgentHarness {
    child: tokio::process::Child,
    data_dir: tempfile::TempDir,
    pipe_name: String,
    policy_path: PathBuf,
    program_data: Option<PathBuf>,
}

impl AgentHarness {
    async fn start(agent_path: &Path, policy: Option<&Value>) -> anyhow::Result<Self> {
        let data_dir = create_data_dir()?;
        let pipe_name = format!(
            r"\\.\pipe\Devolutions.Now.PackageBroker.tests.{}.{}",
            std::process::id(),
            fastrand::u64(..)
        );
        let policy_path = data_dir.path().join("policy.json");

        if let Some(policy) = policy {
            std::fs::write(&policy_path, serde_json::to_vec_pretty(policy)?).context("write policy")?;
            secure_policy_path(&policy_path, false)?;
        }

        Self::start_with_path(agent_path, data_dir, pipe_name, policy_path).await
    }

    async fn start_unelevated(agent_path: &Path) -> anyhow::Result<Self> {
        let data_dir = tempfile::tempdir().context("create unelevated Agent data directory")?;
        let pipe_name = unique_pipe_name();
        let policy_path = data_dir.path().join("policy.json");
        Self::start_with_options(agent_path, data_dir, pipe_name, policy_path, false).await
    }

    async fn start_managed_default(agent_path: &Path) -> anyhow::Result<Self> {
        let data_dir = create_data_dir()?;
        let pipe_name = unique_pipe_name();
        let policy_path = data_dir.path().join(MANAGED_POLICY_RELATIVE_PATH);
        Self::start_with_options(agent_path, data_dir, pipe_name, policy_path, true).await
    }

    async fn start_with_path(
        agent_path: &Path,
        data_dir: tempfile::TempDir,
        pipe_name: String,
        policy_path: PathBuf,
    ) -> anyhow::Result<Self> {
        Self::start_with_options(agent_path, data_dir, pipe_name, policy_path, false).await
    }

    async fn start_with_options(
        agent_path: &Path,
        data_dir: tempfile::TempDir,
        pipe_name: String,
        policy_path: PathBuf,
        use_managed_default: bool,
    ) -> anyhow::Result<Self> {
        let policy_path_config = (!use_managed_default).then_some(&policy_path);
        let config = json!({
            "LogFile": data_dir.path().join("agent-e2e"),
            "PackageBroker": {
                "Enabled": true,
                "PipeName": pipe_name,
                "PolicyPath": policy_path_config,
            },
            "__debug__": {
                "skip_broker_signature_validation": true,
            },
        });
        std::fs::write(data_dir.path().join("agent.json"), serde_json::to_vec_pretty(&config)?)
            .context("write Agent configuration")?;

        let program_data = use_managed_default.then(|| data_dir.path().to_owned());
        let child = Self::spawn(agent_path, data_dir.path(), program_data.as_deref())?;

        let mut harness = Self {
            child,
            data_dir,
            pipe_name,
            policy_path,
            program_data,
        };
        harness.wait_until_ready().await?;

        Ok(harness)
    }

    fn spawn(agent_path: &Path, data_dir: &Path, program_data: Option<&Path>) -> anyhow::Result<tokio::process::Child> {
        let mut command = tokio::process::Command::new(agent_path);
        command
            .env("DAGENT_CONFIG_PATH", data_dir)
            .arg("run")
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(program_data) = program_data {
            command.env("ProgramData", program_data);
        }
        command.spawn().context("start Devolutions Agent")
    }

    async fn wait_until_ready(&mut self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);

        loop {
            if let Some(status) = self.child.try_wait().context("query Agent status")? {
                bail!("agent exited before package broker startup with {status}");
            }

            match request(&self.pipe_name, "GET", "/v1/health").await {
                Ok(response) if response.status == 200 => return Ok(()),
                Ok(_) | Err(_) if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(50)).await,
                Ok(response) => bail!("agent package broker returned HTTP {}", response.status),
                Err(error) => return Err(error).context("agent package broker did not become ready"),
            }
        }
    }

    async fn restart(&mut self, agent_path: &Path) -> anyhow::Result<()> {
        self.stop().await?;
        self.start_again(agent_path).await
    }

    async fn stop(&mut self) -> anyhow::Result<()> {
        self.child.start_kill().context("stop Devolutions Agent")?;
        self.child.wait().await.context("wait for Devolutions Agent to stop")?;
        Ok(())
    }

    async fn start_again(&mut self, agent_path: &Path) -> anyhow::Result<()> {
        self.child = Self::spawn(agent_path, self.data_dir.path(), self.program_data.as_deref())?;
        self.wait_until_ready().await
    }

    fn logs(&self) -> anyhow::Result<String> {
        let mut logs = String::new();
        for entry in std::fs::read_dir(self.data_dir.path()).context("read Agent log directory")? {
            let entry = entry.context("read Agent log entry")?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("agent-e2e") {
                logs.push_str(&std::fs::read_to_string(entry.path()).context("read Agent log")?);
            }
        }
        Ok(logs)
    }
}

impl Drop for AgentHarness {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(&self) -> anyhow::Result<Value> {
        serde_json::from_slice(&self.body).context("response body is not valid JSON")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    StandardServer,
    StandardClient,
    Elevated,
    CaptureServer,
    CaptureClient,
}

impl Mode {
    fn parse(value: &str) -> anyhow::Result<Self> {
        match value {
            "standard-server" => Ok(Self::StandardServer),
            "standard-client" => Ok(Self::StandardClient),
            "elevated" => Ok(Self::Elevated),
            "capture-server" => Ok(Self::CaptureServer),
            "capture-client" => Ok(Self::CaptureClient),
            _ => bail!(
                "unknown mode '{value}'; expected 'standard-server', 'standard-client', 'elevated', \
                 'capture-server', or 'capture-client'"
            ),
        }
    }
}

pub(crate) async fn run() -> anyhow::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let agent_path = args
        .next()
        .map(PathBuf::from)
        .context("usage: agent-policy-tester <path-to-devolutions-agent> <mode> [mode arguments]")?;
    let mode = args
        .next()
        .and_then(|value| value.into_string().ok())
        .context("test mode is required")
        .and_then(|value| Mode::parse(&value))?;
    match mode {
        Mode::StandardServer => {
            verify_local_system()?;
            ensure_agent_path(&agent_path)?;
            let ready_path = next_path(&mut args, "ready path")?;
            let stop_path = next_path(&mut args, "stop path")?;
            let nonce = next_string(&mut args, "coordination nonce")?;
            ensure!(args.next().is_none(), "unexpected standard-server arguments");
            standard_user_server(&agent_path, &ready_path, &stop_path, &nonce).await?;
        }
        Mode::StandardClient => {
            let expected_sid = next_string(&mut args, "expected client SID")?;
            let client = verify_standard_user(&expected_sid)?;
            let ready_path = next_path(&mut args, "ready path")?;
            let nonce = next_string(&mut args, "coordination nonce")?;
            ensure!(args.next().is_none(), "unexpected standard-client arguments");
            standard_user_management(&ready_path, &nonce, &client).await?;
        }
        Mode::Elevated => {
            verify_local_system()?;
            ensure_agent_path(&agent_path)?;
            ensure!(args.next().is_none(), "unexpected elevated arguments");
            unavailable_policy_and_method_restrictions(&agent_path).await?;
            complete_snapshots_across_reload(&agent_path).await?;
            redirected_policy_paths_fail_closed(&agent_path).await?;
            management_write_tokens_survive_watcher_reload(&agent_path).await?;
            managed_policy_lifecycle(&agent_path).await?;
            interrupted_malformed_repair(&agent_path).await?;
        }
        Mode::CaptureServer => {
            verify_local_system()?;
            ensure_agent_path(&agent_path)?;
            let ready_path = next_path(&mut args, "ready path")?;
            let stop_path = next_path(&mut args, "stop path")?;
            let nonce = next_string(&mut args, "coordination nonce")?;
            ensure!(args.next().is_none(), "unexpected capture-server arguments");
            capture_server(&agent_path, &ready_path, &stop_path, &nonce).await?;
        }
        Mode::CaptureClient => {
            let ready_path = next_path(&mut args, "ready path")?;
            let nonce = next_string(&mut args, "coordination nonce")?;
            ensure!(args.next().is_none(), "unexpected capture-client arguments");
            capture_client(&ready_path, &nonce).await?;
        }
    }

    Ok(())
}

fn ensure_agent_path(agent_path: &Path) -> anyhow::Result<()> {
    ensure!(
        agent_path.is_file(),
        "agent executable does not exist: {}",
        agent_path.display()
    );
    Ok(())
}

struct ProcessIdentity {
    pid: u32,
    sid: Sid,
}

fn current_process_identity() -> anyhow::Result<(ProcessIdentity, bool, bool)> {
    let token = Process::current_process()
        .token(TOKEN_QUERY | TOKEN_DUPLICATE)
        .context("open tester process token")?;
    let administrators =
        Sid::from_well_known(WinBuiltinAdministratorsSid, None).context("construct Administrators SID")?;
    let is_administrator = token
        .is_member(&administrators)
        .context("query tester Administrators membership")?;
    let identity = ProcessIdentity {
        pid: std::process::id(),
        sid: token.sid_and_attributes().context("query tester user SID")?.sid,
    };
    Ok((
        identity,
        is_administrator,
        token.is_elevated().context("query tester token elevation")?,
    ))
}

fn verify_standard_user(expected_sid: &str) -> anyhow::Result<ProcessIdentity> {
    let (identity, is_administrator, _) = current_process_identity()?;
    validate_standard_user_token(
        &identity.sid.to_string(),
        expected_sid,
        is_administrator,
        current_integrity_level()?,
    )?;
    Ok(identity)
}

fn validate_standard_user_token(
    actual_sid: &str,
    expected_sid: &str,
    is_administrator: bool,
    integrity_level: u32,
) -> anyhow::Result<()> {
    ensure!(actual_sid == expected_sid, "standard-client account SID mismatch");
    ensure!(
        !is_administrator,
        "standard-client mode requires disabled Administrators membership"
    );
    ensure!(
        integrity_level == SECURITY_MANDATORY_MEDIUM_RID,
        "standard-client mode requires Medium integrity, got RID {integrity_level:#x}"
    );
    Ok(())
}

fn current_integrity_level() -> anyhow::Result<u32> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` has no preconditions and returns a process pseudo-handle.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: The process pseudo-handle is valid and `token` is a writable output parameter.
    unsafe {
        OpenProcessToken(process, TOKEN_QUERY, &mut token).context("open current process integrity token")?;
    }
    let result = integrity_level(token);
    // SAFETY: `OpenProcessToken` returned this owned token handle.
    unsafe {
        CloseHandle(token).context("close current process integrity token")?;
    }
    result
}

fn integrity_level(token: HANDLE) -> anyhow::Result<u32> {
    let mut length = 0;
    // SAFETY: A null output buffer with length zero is the documented size query.
    let _ = unsafe { GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut length) };
    ensure!(
        usize::try_from(length)? >= size_of::<TOKEN_MANDATORY_LABEL>(),
        "TokenIntegrityLevel returned an undersized buffer"
    );

    let word_count = usize::try_from(length)?.div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; word_count];
    // SAFETY: The aligned buffer is writable for `length` bytes and the token handle is valid.
    unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr().cast()),
            length,
            &mut length,
        )
        .context("query token integrity level")?;
    }
    // SAFETY: A successful TokenIntegrityLevel query initialized a TOKEN_MANDATORY_LABEL.
    let label = unsafe { &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    // SAFETY: The returned token label contains a valid SID.
    let sub_authority_count_ptr = unsafe { GetSidSubAuthorityCount(label.Label.Sid) };
    // SAFETY: `GetSidSubAuthorityCount` returns a pointer into the valid label SID.
    let sub_authority_count = unsafe { *sub_authority_count_ptr };
    ensure!(sub_authority_count > 0, "integrity SID has no sub-authority");
    // SAFETY: The index is within the validated SID sub-authority count.
    let rid_ptr = unsafe { GetSidSubAuthority(label.Label.Sid, u32::from(sub_authority_count - 1)) };
    // SAFETY: `GetSidSubAuthority` returns a pointer into the valid label SID.
    let rid = unsafe { *rid_ptr };
    Ok(rid)
}

fn verify_local_system() -> anyhow::Result<ProcessIdentity> {
    let (identity, is_administrator, is_elevated) = current_process_identity()?;
    let system = Sid::from_well_known(WinLocalSystemSid, None).context("construct LocalSystem SID")?;
    ensure!(identity.sid == system, "this mode requires the LocalSystem account");
    ensure!(is_administrator && is_elevated, "LocalSystem token is not elevated");
    Ok(identity)
}

fn process_sid(pid: u32) -> anyhow::Result<Sid> {
    Process::get_by_pid(pid, PROCESS_QUERY_LIMITED_INFORMATION)
        .with_context(|| format!("open process {pid}"))?
        .token(TOKEN_QUERY)
        .with_context(|| format!("open process {pid} token"))?
        .sid_and_attributes()
        .with_context(|| format!("query process {pid} SID"))
        .map(|identity| identity.sid)
}

fn next_path(args: &mut impl Iterator<Item = std::ffi::OsString>, name: &str) -> anyhow::Result<PathBuf> {
    args.next()
        .map(PathBuf::from)
        .with_context(|| format!("missing {name}"))
}

fn next_string(args: &mut impl Iterator<Item = std::ffi::OsString>, name: &str) -> anyhow::Result<String> {
    args.next()
        .and_then(|value| value.into_string().ok())
        .with_context(|| format!("missing or non-Unicode {name}"))
}

fn unique_pipe_name() -> String {
    format!(
        r"\\.\pipe\Devolutions.Now.PackageBroker.tests.{}.{}",
        std::process::id(),
        fastrand::u64(..)
    )
}

async fn request(pipe_name: &str, method: &str, path: &str) -> anyhow::Result<HttpResponse> {
    request_with_body(pipe_name, method, path, None, &[]).await
}

/// Open the broker pipe with the access the broker grants to clients.
///
/// `GENERIC_WRITE` must not be requested because it includes `FILE_CREATE_PIPE_INSTANCE`,
/// which the broker does not grant to non-administrators.
fn open_broker_pipe(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ.0 | FILE_WRITE_DATA.0)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(pipe_name)?;

    // SAFETY: The handle is a freshly opened overlapped named pipe client handle whose ownership
    // is transferred to the returned client.
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

async fn request_with_body(
    pipe_name: &str,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> anyhow::Result<HttpResponse> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut pipe = loop {
        match open_broker_pipe(pipe_name) {
            Ok(pipe) => break pipe,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error).with_context(|| format!("open named pipe {pipe_name}")),
        }
    };

    let content_type = content_type.map_or_else(String::new, |value| format!("Content-Type: {value}\r\n"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         {content_type}Content-Length: {}\r\n\r\n",
        body.len()
    );
    pipe.write_all(request.as_bytes()).await.context("write HTTP request")?;
    pipe.write_all(body).await.context("write HTTP request body")?;
    pipe.flush().await.context("flush HTTP request")?;

    let mut raw_response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), pipe.read_to_end(&mut raw_response))
        .await
        .context("timed out reading HTTP response")?
        .context("read HTTP response")?;

    parse_response(raw_response)
}

fn parse_response(raw_response: Vec<u8>) -> anyhow::Result<HttpResponse> {
    let header_end = raw_response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("HTTP response has no header terminator")?;
    let headers = std::str::from_utf8(&raw_response[..header_end]).context("HTTP response headers are not UTF-8")?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .context("HTTP response has no status")?
        .parse()
        .context("HTTP response status is invalid")?;

    Ok(HttpResponse {
        status,
        body: raw_response[header_end + 4..].to_vec(),
    })
}

fn full_policy() -> Value {
    serde_json::from_str(FULL_POLICY).expect("sample policy is valid JSON")
}

fn empty_policy() -> Value {
    let mut policy = full_policy();
    policy["Metadata"]["Id"] = json!("tests.empty-policy");
    policy["Metadata"]["Revision"] = json!(1);
    policy["Rules"] = json!([]);
    policy
}

fn policy_draft(id: &str, publisher: &str) -> Value {
    json!({
        "PolicyFormatVersion": "1.0.0",
        "Metadata": { "Id": id, "Publisher": publisher },
        "Enforcement": { "DefaultDecision": "Deny" },
        "Rules": [
            {
                "Id": "allow.exact",
                "Priority": 100,
                "Decision": "Allow",
                "Match": {
                    "Operations": ["Install"],
                    "Managers": ["Winget"],
                    "SourceNames": ["winget"],
                    "PackageIdentifiers": { "Exact": ["Microsoft.PowerToys"] },
                    "Version": { "Exact": ["0.86.0"] },
                    "ExecutionElevation": ["Elevated"],
                    "Interactive": true,
                    "SkipHashCheck": false
                },
                "Constraints": {
                    "AllowInteractive": true,
                    "AllowSkipHashCheck": false
                }
            },
            {
                "Id": "allow.pattern",
                "Priority": 101,
                "Decision": "Allow",
                "Match": {
                    "Managers": ["Winget"],
                    "SourceNames": ["winget"],
                    "PackageIdentifiers": { "Patterns": ["Contoso.*"] },
                    "Version": {
                        "Range": {
                            "MinVersion": "1.0.0",
                            "MaxVersion": "2.0.0",
                            "IncludePrerelease": false
                        }
                    },
                    "ExecutionElevation": ["Standard"],
                    "HasCustomParameters": false
                },
                "Constraints": {
                    "AllowCustomParameters": false
                }
            }
        ]
    })
}

fn create_data_dir() -> anyhow::Result<tempfile::TempDir> {
    let program_data = std::env::var_os("ProgramData").context("ProgramData is not defined")?;
    let data_dir = tempfile::Builder::new()
        .prefix("dgw-agent-policy-")
        .tempdir_in(program_data)
        .context("create Agent data directory")?;
    secure_policy_path(data_dir.path(), true)?;
    Ok(data_dir)
}

fn secure_policy_path(path: &Path, directory: bool) -> anyhow::Result<()> {
    let owner_status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/setowner", "*S-1-5-18"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("set policy owner")?;
    ensure!(
        owner_status.success(),
        "setting the policy path owner to LocalSystem failed; run the tester as LocalSystem"
    );

    let system_grant = if directory {
        "*S-1-5-18:(OI)(CI)(F)"
    } else {
        "*S-1-5-18:(F)"
    };
    let administrators_grant = if directory {
        "*S-1-5-32-544:(OI)(CI)(F)"
    } else {
        "*S-1-5-32-544:(F)"
    };
    let dacl_status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", system_grant, administrators_grant])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("set policy DACL")?;
    ensure!(
        dacl_status.success(),
        "failed to set a system-and-administrators-only policy path DACL"
    );

    Ok(())
}

fn grant_users_full_control(path: &Path) -> anyhow::Result<()> {
    let status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/grant:r", "*S-1-5-32-545:(OI)(CI)(F)"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("grant Users control of test directory")?;
    ensure!(status.success(), "failed to make test directory user-controlled");
    Ok(())
}

fn create_junction(link: &Path, target: &Path) -> anyhow::Result<()> {
    let status = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("create test junction")?;
    ensure!(status.success(), "failed to create test junction");
    Ok(())
}

async fn assert_redirected_policy_rejected(
    agent_path: &Path,
    data_dir: tempfile::TempDir,
    policy_path: PathBuf,
) -> anyhow::Result<()> {
    let pipe_name = format!(
        r"\\.\pipe\Devolutions.Now.PackageBroker.tests.{}.{}",
        std::process::id(),
        fastrand::u64(..)
    );
    let agent = AgentHarness::start_with_path(agent_path, data_dir, pipe_name, policy_path).await?;
    let management = request(&agent.pipe_name, "GET", "/v1/policy/management")
        .await?
        .json()?;
    ensure!(management["Management"]["State"] == "Invalid");
    ensure!(management["Management"]["WriteCapability"] == "ReadOnly");
    ensure!(management["Management"]["ReadOnlyReason"] == "UnsafePath");
    ensure!(request(&agent.pipe_name, "GET", "/v1/policy").await?.status == 404);

    let replacement = json!({
        "RequestKind": "PolicyReplacementRequest",
        "RequestVersion": "1.0",
        "ExpectedStoreToken": management["Management"]["StoreToken"],
        "Operation": "Repair",
        "ConflictHandling": "Reject",
        "Draft": full_policy(),
        "ValidationReceipt": "invalid"
    });
    let response = request_with_body(
        &agent.pipe_name,
        "PUT",
        "/v1/policy",
        Some("application/json"),
        &serde_json::to_vec(&replacement)?,
    )
    .await?;
    ensure!(response.json()?["Code"] == "UnsafePolicyPath");
    Ok(())
}

async fn redirected_policy_paths_fail_closed(agent_path: &Path) -> anyhow::Result<()> {
    let data_dir = create_data_dir()?;
    let final_dir = data_dir.path().join("trusted-final");
    let unsafe_dir = data_dir.path().join("unsafe-hop");
    std::fs::create_dir(&final_dir)?;
    std::fs::create_dir(&unsafe_dir)?;
    grant_users_full_control(&unsafe_dir)?;
    let policy = final_dir.join("policy.json");
    std::fs::write(&policy, serde_json::to_vec_pretty(&empty_policy())?)?;
    secure_policy_path(&policy, false)?;
    create_junction(&unsafe_dir.join("hop"), &final_dir)?;
    let outer = data_dir.path().join("PolicyLink");
    create_junction(&outer, &unsafe_dir)?;
    let redirected = outer.join("hop").join("policy.json");
    assert_redirected_policy_rejected(agent_path, data_dir, redirected).await?;

    let data_dir = create_data_dir()?;
    let unsafe_dir = data_dir.path().join("unsafe-hop");
    std::fs::create_dir(&unsafe_dir)?;
    grant_users_full_control(&unsafe_dir)?;
    let target = unsafe_dir.join("policy.json");
    std::fs::write(&target, serde_json::to_vec_pretty(&empty_policy())?)?;
    secure_policy_path(&target, false)?;
    let redirected = data_dir.path().join("policy.json");
    std::os::windows::fs::symlink_file(&target, &redirected).context("create test policy symlink")?;
    assert_redirected_policy_rejected(agent_path, data_dir, redirected).await
}

async fn policy_management(agent: &AgentHarness) -> anyhow::Result<Value> {
    policy_management_by_pipe(&agent.pipe_name).await
}

async fn policy_management_by_pipe(pipe_name: &str) -> anyhow::Result<Value> {
    let response = request(pipe_name, "GET", "/v1/policy/management").await?;
    ensure!(
        response.status == 200,
        "GET /v1/policy/management returned HTTP {}",
        response.status
    );
    Ok(response.json()?["Management"].clone())
}

async fn validate_policy_by_pipe(pipe_name: &str, draft: &Value) -> anyhow::Result<Value> {
    let validation_request = json!({
        "RequestKind": "PolicyValidationRequest",
        "RequestVersion": "1.0",
        "Draft": draft
    });
    let validation_response = request_with_body(
        pipe_name,
        "POST",
        "/v1/policy/validate",
        Some("application/json"),
        &serde_json::to_vec(&validation_request)?,
    )
    .await?;
    ensure!(
        validation_response.status == 200,
        "POST /v1/policy/validate returned HTTP {}",
        validation_response.status
    );
    let validation = validation_response.json()?["Validation"].clone();
    ensure!(validation["IsValid"] == true, "policy validation failed");
    ensure!(
        validation["CanonicalDraft"]["PolicyFormatVersion"] == draft["PolicyFormatVersion"],
        "canonical draft changed the format version"
    );
    Ok(validation)
}

async fn send_replacement(pipe_name: &str, replacement: &Value) -> anyhow::Result<HttpResponse> {
    request_with_body(
        pipe_name,
        "PUT",
        "/v1/policy",
        Some("application/json"),
        &serde_json::to_vec(replacement)?,
    )
    .await
}

async fn replace_policy_response(
    agent: &AgentHarness,
    operation: &str,
    conflict_handling: &str,
    expected_store_token: Value,
    draft: Value,
) -> anyhow::Result<HttpResponse> {
    replace_policy_response_by_pipe(
        &agent.pipe_name,
        operation,
        conflict_handling,
        expected_store_token,
        draft,
    )
    .await
}

async fn replace_policy_response_by_pipe(
    pipe_name: &str,
    operation: &str,
    conflict_handling: &str,
    expected_store_token: Value,
    draft: Value,
) -> anyhow::Result<HttpResponse> {
    let validation = validate_policy_by_pipe(pipe_name, &draft).await?;
    let replacement_request = json!({
        "RequestKind": "PolicyReplacementRequest",
        "RequestVersion": "1.0",
        "ExpectedStoreToken": expected_store_token,
        "Operation": operation,
        "ConflictHandling": conflict_handling,
        "Draft": validation["CanonicalDraft"],
        "ValidationReceipt": validation["ValidationReceipt"]
    });
    send_replacement(pipe_name, &replacement_request).await
}

async fn replace_policy(
    agent: &AgentHarness,
    operation: &str,
    expected_store_token: Value,
    draft: Value,
) -> anyhow::Result<Value> {
    let response = replace_policy_response(agent, operation, "Reject", expected_store_token, draft).await?;
    ensure!(response.status == 200, "{operation} returned HTTP {}", response.status);
    response.json()
}

async fn management_write_tokens_survive_watcher_reload(agent_path: &Path) -> anyhow::Result<()> {
    for verbatim in [false, true] {
        let data_dir = create_data_dir()?;
        let policy_path = data_dir.path().join("policy.json");
        let policy_path = if verbatim {
            PathBuf::from(format!(r"\\?\{}", policy_path.display()))
        } else {
            policy_path
        };
        let pipe_name = format!(
            r"\\.\pipe\Devolutions.Now.PackageBroker.tests.{}.{}",
            std::process::id(),
            fastrand::u64(..)
        );
        let agent = AgentHarness::start_with_path(agent_path, data_dir, pipe_name, policy_path).await?;
        let initial = policy_management(&agent).await?;
        ensure!(initial["State"] == "Missing");
        ensure!(initial["WriteCapability"] == "Writable");

        let created = replace_policy(
            &agent,
            "Create",
            initial["StoreToken"].clone(),
            policy_draft("tests.managed-write", "Test"),
        )
        .await?;
        ensure!(created["Policy"]["Metadata"]["Revision"] == 1);
        let created_token = created["Management"]["StoreToken"].clone();
        tokio::time::sleep(Duration::from_secs(2)).await;
        ensure!(
            policy_management(&agent).await?["StoreToken"] == created_token,
            "watcher reload rotated the Create token (verbatim={verbatim})"
        );

        let updated = replace_policy(
            &agent,
            "Update",
            created_token,
            policy_draft("tests.managed-write", "Updated Test"),
        )
        .await?;
        ensure!(updated["Policy"]["Metadata"]["Revision"] == 2);
        let updated_token = updated["Management"]["StoreToken"].clone();
        tokio::time::sleep(Duration::from_secs(2)).await;
        ensure!(
            policy_management(&agent).await?["StoreToken"] == updated_token,
            "watcher reload rotated the Update token (verbatim={verbatim})"
        );
    }
    Ok(())
}

async fn standard_user_server(
    agent_path: &Path,
    ready_path: &Path,
    stop_path: &Path,
    nonce: &str,
) -> anyhow::Result<()> {
    ensure!(!ready_path.exists(), "standard-user readiness path already exists");
    ensure!(!stop_path.exists(), "standard-user stop path already exists");

    let mut agent = AgentHarness::start_unelevated(agent_path).await?;
    let server = verify_local_system()?;
    let agent_pid = agent.child.id().context("Agent process has no PID")?;
    let child_sid = process_sid(agent_pid)?;
    ensure!(
        child_sid == server.sid,
        "Agent and test server must both run as LocalSystem"
    );

    let readiness = serde_json::to_vec(&json!({
        "Nonce": nonce,
        "PipeName": agent.pipe_name,
        "ServerPid": server.pid,
        "ServerSid": server.sid.to_string(),
        "AgentPid": agent_pid,
        "AgentSid": child_sid.to_string(),
    }))?;
    publish_readiness(ready_path, &readiness)?;

    let deadline = Instant::now() + Duration::from_secs(90);
    while !stop_path.exists() {
        if let Some(status) = agent.child.try_wait().context("query Agent status")? {
            bail!("Agent exited during standard-user test with {status}");
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for standard-user client completion"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let result = wait_for_log(&agent, "Policy management write denied").await;
    agent.stop().await?;
    result
}

/// Publish the readiness file atomically so a reader never observes a partial document.
fn publish_readiness(ready_path: &Path, readiness: &[u8]) -> anyhow::Result<()> {
    let ready_temp_path = ready_path.with_extension("tmp");
    let mut ready_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&ready_temp_path)
        .context("create readiness temporary file")?;
    ready_file
        .write_all(readiness)
        .context("write readiness temporary file")?;
    ready_file.sync_all().context("flush readiness temporary file")?;
    drop(ready_file);
    std::fs::rename(&ready_temp_path, ready_path).context("publish readiness file")
}

/// Package id of a module that is not installed, so the probe operation fails without changing the machine.
const CAPTURE_MODULE_ID: &str = "Devolutions.CaptureProbe.NotInstalled";
const CAPTURE_TIME_BOUND: Duration = Duration::from_secs(60);
const EVENT_FRAME_KIND_HELLO: u16 = 0x0000;
const EVENT_FRAME_KIND_FINISH: u16 = 0x0002;
const EVENT_FRAME_KIND_STDOUT: u16 = 0x0003;
const EVENT_FRAME_KIND_STDERR: u16 = 0x0004;
const EVENT_FRAME_MAX_BODY_BYTES: usize = 65536;

/// A policy whose only `Allow` rule matches the capture probe operation and nothing else.
///
/// The rule has no `Scopes` because a PowerShell uninstall has no scope to match.
fn capture_policy() -> Value {
    let mut policy = empty_policy();
    policy["Metadata"]["Id"] = json!("tests.capture-probe");
    policy["Rules"] = json!([{
        "Id": "allow.capture-probe",
        "Enabled": true,
        "Priority": 100,
        "Decision": "Allow",
        "Match": {
            "Operations": ["Uninstall"],
            "Managers": ["PowerShell"],
            "PackageIdentifiers": { "Exact": [CAPTURE_MODULE_ID] },
            "SourceNames": ["PSGallery"]
        },
        "Constraints": {
            "AllowInteractive": false,
            "AllowSkipHashCheck": false,
            "AllowPreRelease": false,
            "AllowCustomParameters": false,
            "AllowPrePostCommands": false,
            "AllowKillBeforeOperation": false
        }
    }]);
    policy
}

async fn capture_server(agent_path: &Path, ready_path: &Path, stop_path: &Path, nonce: &str) -> anyhow::Result<()> {
    ensure!(!ready_path.exists(), "capture readiness path already exists");
    ensure!(!stop_path.exists(), "capture stop path already exists");

    let mut agent = AgentHarness::start(agent_path, Some(&capture_policy())).await?;
    let agent_pid = agent.child.id().context("Agent process has no PID")?;
    let agent_user = process_sid(agent_pid)?;

    let readiness = serde_json::to_vec(&json!({
        "Nonce": nonce,
        "PipeName": agent.pipe_name,
        "AgentPid": agent_pid,
        "AgentSid": agent_user.to_string(),
    }))?;
    publish_readiness(ready_path, &readiness)?;

    let deadline = Instant::now() + Duration::from_secs(120);
    let result = loop {
        if stop_path.exists() {
            break Ok(());
        }
        match agent.child.try_wait() {
            Ok(Some(status)) => break Err(anyhow::anyhow!("agent exited during the capture test with {status}")),
            Ok(None) => {}
            Err(error) => break Err(error).context("query Agent status"),
        }
        if Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        } else {
            break Err(anyhow::anyhow!("timed out waiting for capture client completion"));
        }
    };

    // The Agent log explains a spawn failure that the client can only see as a status message.
    if let Ok(logs) = agent.logs() {
        let total = logs.lines().count();
        let skipped = total.saturating_sub(200);
        report(&format!("Agent log (last {} of {total} lines):", total - skipped));
        for line in logs.lines().skip(skipped) {
            report(line);
        }
    }
    // An Agent that already exited cannot be killed, and that must not hide the primary error.
    let stopped = agent.stop().await;
    result.and(stopped)
}

/// Print one diagnostic line; the CI step shows the tester output as its record of the run.
#[expect(
    clippy::print_stdout,
    reason = "the capture modes report their evidence on standard output"
)]
fn report(line: &str) {
    println!("{line}");
}

struct EventFrame {
    kind: u16,
    body: Vec<u8>,
}

impl EventFrame {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn describe(&self) -> String {
        match self.kind {
            EVENT_FRAME_KIND_STDOUT | EVENT_FRAME_KIND_STDERR => {
                format!("kind {:#06x}, {} bytes: {:?}", self.kind, self.body.len(), self.text())
            }
            _ => format!("kind {:#06x}, {} bytes", self.kind, self.body.len()),
        }
    }
}

/// Open the per-operation event pipe, which grants the client read access only.
fn open_event_pipe(pipe_name: &str) -> std::io::Result<NamedPipeClient> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(format!(r"\\.\pipe\{pipe_name}"))?;

    // SAFETY: The handle is a freshly opened overlapped named pipe client handle whose ownership is transferred to the returned client.
    unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
}

/// Read frames (`u32` LE body size, `u16` LE kind, body) until `Finish`.
async fn read_event_frames(pipe: &mut NamedPipeClient, frames: &mut Vec<EventFrame>) -> anyhow::Result<()> {
    loop {
        let mut header = [0u8; 4 /* frame_size */ + 2 /* frame_kind */];
        pipe.read_exact(&mut header)
            .await
            .context("event channel ended before a Finish frame")?;
        let size = usize::try_from(u32::from_le_bytes([header[0], header[1], header[2], header[3]]))?;
        let kind = u16::from_le_bytes([header[4], header[5]]);
        ensure!(
            size <= EVENT_FRAME_MAX_BODY_BYTES,
            "event frame body of {size} bytes is too large"
        );
        let mut body = vec![0u8; size];
        pipe.read_exact(&mut body).await.context("read event frame body")?;
        frames.push(EventFrame { kind, body });
        if kind == EVENT_FRAME_KIND_FINISH {
            return Ok(());
        }
    }
}

async fn capture_client(ready_path: &Path, nonce: &str) -> anyhow::Result<()> {
    let readiness: Value = serde_json::from_slice(&std::fs::read(ready_path).context("read capture readiness file")?)
        .context("parse capture readiness file")?;
    ensure!(readiness["Nonce"] == nonce, "capture readiness nonce mismatch");
    let pipe_name = readiness["PipeName"]
        .as_str()
        .context("readiness file has no pipe name")?;

    let (identity, _, _) = current_process_identity()?;
    let account = identity
        .sid
        .lookup_account(None)
        .context("resolve the client account name")?;
    let client = json!({
        "Transport": "HttpNamedPipe",
        "RequestedElevation": "Standard",
        "EffectiveUser": format!(
            "{}\\{}",
            account.domain_name.to_string_lossy(),
            account.name.to_string_lossy()
        ),
        "ClientExecutablePath": std::env::current_exe().context("query client executable")?,
        "ClientVersion": "1.0.0",
    });
    let execute = json!({
        "RequestKind": "PackageRequest",
        "RequestVersion": "1.0",
        "RequestId": format!("capture-{nonce}"),
        "CreatedAt": "2026-01-01T00:00:00Z",
        "Operation": "Uninstall",
        "Manager": "PowerShell",
        "Source": { "Name": "PSGallery" },
        "Package": { "Id": CAPTURE_MODULE_ID },
        "Options": {
            "Scope": "User",
            "Interactive": false,
            "SkipHashCheck": false,
            "PreRelease": false
        },
        "Client": client,
        "CaptureOutput": true
    });

    let mut frames = Vec::new();
    let result = run_capture_operation(pipe_name, &execute, &client, &mut frames).await;
    report(&format!("Received {} event frames:", frames.len()));
    for frame in &frames {
        report(&format!("  {}", frame.describe()));
    }
    result
}

async fn run_capture_operation(
    pipe_name: &str,
    execute: &Value,
    client: &Value,
    frames: &mut Vec<EventFrame>,
) -> anyhow::Result<()> {
    let response = request_with_body(
        pipe_name,
        "POST",
        "/v1/package-operations/execute",
        Some("application/json"),
        &serde_json::to_vec(execute)?,
    )
    .await?;
    report(&format!(
        "Execute returned HTTP {}: {}",
        response.status,
        String::from_utf8_lossy(&response.body)
    ));
    ensure!(response.status == 200, "execute was not accepted");
    let response = response.json()?;
    let operation_id = response["Operation"]["OperationId"]
        .as_str()
        .context("execute response has no operation id")?;
    let event_path = response["Operation"]["EventChannel"]["Path"]
        .as_str()
        .context("execute response has no event channel")?;

    let mut pipe = open_event_pipe(event_path).context("open the event channel")?;
    let finished = match tokio::time::timeout(CAPTURE_TIME_BOUND, read_event_frames(&mut pipe, frames)).await {
        Ok(result) => result,
        Err(_) => Err(anyhow::anyhow!("timed out waiting for the Finish frame")),
    };

    // The channel's own failure explains a missing Hello or output better than the checks below.
    finished?;
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    ensure!(
        frames.first().is_some_and(|frame| frame.kind == EVENT_FRAME_KIND_HELLO),
        "the first event frame is not Hello"
    );
    // PowerShell wraps error records at the console width, which can split the module id across lines.
    let output: String = frames
        .iter()
        .filter(|frame| matches!(frame.kind, EVENT_FRAME_KIND_STDOUT | EVENT_FRAME_KIND_STDERR))
        .map(EventFrame::text)
        .collect::<String>()
        .replace(['\r', '\n'], "");
    // oracle: reference Windows PowerShell 5.1 Get-InstalledModule not-found error, which names the module
    ensure!(
        output.contains(CAPTURE_MODULE_ID),
        "no captured output mentions the module id; the child did not run or its output was not captured"
    );

    let status_request = json!({
        "RequestKind": "StatusRequest",
        "RequestVersion": "1.0",
        "OperationId": operation_id,
        "Client": client,
    });
    let status = request_with_body(
        pipe_name,
        "POST",
        "/v1/package-operations/get-status",
        Some("application/json"),
        &serde_json::to_vec(&status_request)?,
    )
    .await?;
    report(&format!(
        "Status returned HTTP {}: {}",
        status.status,
        String::from_utf8_lossy(&status.body)
    ));
    ensure!(status.status == 200, "status query failed");
    // The probe's command fails because the module is not installed, so a process exit code that is not 0 shows the child ran and removed nothing.
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    ensure!(
        status.json()?["ExitCode"].as_i64().is_some_and(|code| code != 0),
        "the operation reports no nonzero process exit code, so the child did not run or failed to fail"
    );
    Ok(())
}

async fn standard_user_management(ready_path: &Path, nonce: &str, client: &ProcessIdentity) -> anyhow::Result<()> {
    let readiness: Value =
        serde_json::from_slice(&std::fs::read(ready_path).context("read standard-user readiness file")?)
            .context("parse standard-user readiness file")?;
    ensure!(readiness["Nonce"] == nonce, "standard-user readiness nonce mismatch");
    let pipe_name = readiness["PipeName"]
        .as_str()
        .context("readiness file has no pipe name")?;
    let server_pid = readiness["ServerPid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .context("readiness file has no valid server PID")?;
    let agent_pid = readiness["AgentPid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .context("readiness file has no valid Agent PID")?;
    let system = Sid::from_well_known(WinLocalSystemSid, None)
        .context("construct LocalSystem SID")?
        .to_string();
    ensure!(
        readiness["ServerSid"] == system && readiness["AgentSid"] == system,
        "test server and Agent identities were not recorded as LocalSystem"
    );
    ensure!(
        client.pid != server_pid && client.pid != agent_pid && server_pid != agent_pid,
        "standard-user client, test server, and Agent must be distinct processes"
    );
    ensure!(
        client.sid.to_string() != system,
        "standard-user client unexpectedly uses the server identity"
    );

    let management = policy_management_by_pipe(pipe_name).await?;
    ensure!(management["State"] == "Missing", "expected a missing policy");
    let missing_policy = request(pipe_name, "GET", "/v1/policy").await?;
    ensure!(
        missing_policy.status == 404
            && missing_policy.json()?["Code"] == "NotFound"
            && missing_policy.json()?["Message"] == "active policy is unavailable",
        "standard-user missing policy read did not return the canonical not-found response"
    );

    let valid_draft = policy_draft("tests.standard-user", "Test");
    let validation = validate_policy_by_pipe(pipe_name, &valid_draft).await?;
    ensure!(
        validation["CanonicalDraft"].is_object() && validation["ValidationReceipt"].is_string(),
        "valid draft did not produce a canonical draft and receipt"
    );

    strict_contract_validation(pipe_name).await?;

    for operation in ["Create", "Update", "Repair", "ReplaceIdentity"] {
        let denied = replace_policy_response_by_pipe(
            pipe_name,
            operation,
            "Reject",
            management["StoreToken"].clone(),
            valid_draft.clone(),
        )
        .await?;
        ensure!(
            denied.status == 403 && denied.json()?["Code"] == "AdministratorRequired",
            "standard-user {operation} did not require an administrator"
        );
    }
    ensure!(
        policy_management_by_pipe(pipe_name).await?["StoreToken"] == management["StoreToken"],
        "denied writes changed the store token"
    );
    Ok(())
}

async fn strict_contract_validation(pipe_name: &str) -> anyhow::Result<()> {
    for version in ["1.0.0", "1.7.3"] {
        let mut draft = policy_draft("tests.contract", "Contract");
        draft["PolicyFormatVersion"] = json!(version);
        let validation = validate_policy_by_pipe(pipe_name, &draft).await?;
        let canonical = &validation["CanonicalDraft"];
        ensure!(
            canonical["Rules"][0]["Match"]["Managers"] == json!(["Winget"])
                && canonical["Rules"][0]["Match"]["SourceNames"] == json!(["winget"])
                && canonical["Rules"][0]["Match"]["PackageIdentifiers"]["Exact"] == json!(["Microsoft.PowerToys"])
                && canonical["Rules"][0]["Match"]["Version"]["Exact"] == json!(["0.86.0"])
                && canonical["Rules"][0]["Match"]["ExecutionElevation"] == json!(["Elevated"])
                && canonical["Rules"][1]["Match"]["PackageIdentifiers"]["Patterns"] == json!(["Contoso.*"])
                && canonical["Rules"][1]["Match"]["Version"]["Range"]["MinVersion"] == "1.0.0"
                && canonical["Rules"][1]["Match"]["ExecutionElevation"] == json!(["Standard"]),
            "canonical draft did not preserve final rule shapes"
        );
        ensure!(
            canonical["Rules"][0]["Match"].get("PreRelease").is_none()
                && canonical["Rules"][1]["Match"].get("Interactive").is_none(),
            "canonical draft did not omit absent optional characteristics"
        );
    }
    for (value, expected_path) in [("2.0.0", "/PolicyFormatVersion"), ("broken", "/PolicyFormatVersion")] {
        let mut draft = policy_draft("tests.contract", "Contract");
        draft["PolicyFormatVersion"] = json!(value);
        assert_invalid_draft(pipe_name, draft, expected_path).await?;
    }
    let mut invalid_interval = policy_draft("tests.contract", "Contract");
    invalid_interval["Metadata"]["ValidFrom"] = json!("2026-01-01T00:00:00Z");
    invalid_interval["Metadata"]["ValidUntil"] = json!("2026-01-01T00:00:00Z");
    assert_invalid_draft(pipe_name, invalid_interval, "/Metadata/ValidUntil").await?;

    let mut duplicate_rule = policy_draft("tests.contract", "Contract");
    duplicate_rule["Rules"][1]["Id"] = duplicate_rule["Rules"][0]["Id"].clone();
    assert_invalid_draft(pipe_name, duplicate_rule, "/Rules/1/Id").await?;
    Ok(())
}

async fn assert_invalid_draft(pipe_name: &str, draft: Value, expected_path: &str) -> anyhow::Result<()> {
    let invalid_request = json!({
        "RequestKind": "PolicyValidationRequest",
        "RequestVersion": "1.0",
        "Draft": draft
    });
    let invalid_response = request_with_body(
        pipe_name,
        "POST",
        "/v1/policy/validate",
        Some("application/json"),
        &serde_json::to_vec(&invalid_request)?,
    )
    .await?;
    ensure!(
        invalid_response.status == 200,
        "invalid draft validation returned HTTP {}",
        invalid_response.status
    );
    let invalid_validation = invalid_response.json()?["Validation"].clone();
    ensure!(invalid_validation["IsValid"] == false, "invalid draft was accepted");
    ensure!(
        invalid_validation.get("CanonicalDraft").is_none() && invalid_validation.get("ValidationReceipt").is_none(),
        "invalid draft returned a canonical draft or receipt"
    );
    ensure!(
        invalid_validation["Findings"]
            .as_array()
            .is_some_and(|findings| findings
                .iter()
                .any(|finding| finding["Severity"] == "Error" && finding["Path"] == expected_path)),
        "invalid draft did not report {expected_path}: {invalid_validation}"
    );
    Ok(())
}

async fn managed_policy_lifecycle(agent_path: &Path) -> anyhow::Result<()> {
    let mut agent = AgentHarness::start_managed_default(agent_path).await?;
    strict_contract_validation(&agent.pipe_name).await?;
    let initial = policy_management(&agent).await?;
    ensure!(
        initial["State"] == "Missing",
        "managed policy was not initially missing"
    );
    ensure!(
        initial["Source"] == "DefaultPath" && initial["WriteCapability"] == "Writable",
        "isolated managed default path was not writable"
    );

    let created = replace_policy(
        &agent,
        "Create",
        initial["StoreToken"].clone(),
        policy_draft("tests.managed-lifecycle", "Create"),
    )
    .await?;
    ensure!(
        created["Policy"]["Metadata"]["Revision"] == 1,
        "Create did not assign revision 1"
    );
    wait_for_log(&agent, "Policy creation succeeded").await?;

    let updated = replace_policy(
        &agent,
        "Update",
        created["Management"]["StoreToken"].clone(),
        policy_draft("tests.managed-lifecycle", "Update"),
    )
    .await?;
    ensure!(
        updated["Policy"]["Metadata"]["Revision"] == 2,
        "Update did not increment the revision"
    );

    let secret = "malformed-policy-secret-marker";
    std::fs::write(&agent.policy_path, format!(r#"{{"unterminated":"{secret}"#))
        .context("write malformed external policy")?;
    let invalid = wait_for_management(&agent, |management| management["State"] == "Invalid").await?;
    let diagnostics = &invalid["InvalidDiagnostics"];
    ensure!(
        diagnostics["Findings"]
            .as_array()
            .is_some_and(|findings| !findings.is_empty()),
        "invalid policy did not produce diagnostics"
    );
    ensure!(
        !diagnostics.to_string().contains(secret),
        "invalid policy diagnostics exposed file contents"
    );
    wait_for_log(&agent, "External policy change rejected").await?;

    let repaired = replace_policy(
        &agent,
        "Repair",
        invalid["StoreToken"].clone(),
        policy_draft("tests.managed-repaired", "Repair"),
    )
    .await?;
    ensure!(
        repaired["Policy"]["Metadata"]["Revision"] == 1,
        "Repair did not assign revision 1"
    );

    let stale_token = repaired["Management"]["StoreToken"].clone();
    let mut external = empty_policy();
    external["Metadata"]["Id"] = json!("tests.managed-external");
    std::fs::write(&agent.policy_path, serde_json::to_vec_pretty(&external)?).context("write valid external policy")?;
    wait_for_management(&agent, |management| {
        management["Policy"]["Metadata"]["Id"] == "tests.managed-external"
    })
    .await?;
    wait_for_log(&agent, "External policy change applied").await?;

    let stale = replace_policy_response(
        &agent,
        "Update",
        "Reject",
        stale_token.clone(),
        policy_draft("tests.managed-external", "Stale"),
    )
    .await?;
    ensure!(stale.status == 409, "stale Update returned HTTP {}", stale.status);
    let stale = stale.json()?;
    ensure!(
        stale["Code"] == "StalePolicyStoreToken"
            && stale["Management"]["Policy"]["Metadata"]["Id"] == "tests.managed-external",
        "stale Update did not return the current policy snapshot"
    );
    wait_for_log(&agent, "stale_conflict").await?;

    let stale_confirm = replace_policy_response(
        &agent,
        "Update",
        "ConfirmOverwrite",
        stale_token,
        policy_draft("tests.managed-external", "Stale confirmed overwrite"),
    )
    .await?;
    ensure!(
        stale_confirm.status == 409 && stale_confirm.json()?["Code"] == "StalePolicyStoreToken",
        "stale ConfirmOverwrite did not return a store token conflict"
    );

    let current_token = stale["Management"]["StoreToken"].clone();
    let confirmed = replace_policy_response(
        &agent,
        "Update",
        "ConfirmOverwrite",
        current_token.clone(),
        policy_draft("tests.managed-external", "Confirmed overwrite"),
    )
    .await?;
    ensure!(
        confirmed.status == 200,
        "exact ConfirmOverwrite returned HTTP {}",
        confirmed.status
    );
    let confirmed = confirmed.json()?;
    ensure!(
        confirmed["Policy"]["Metadata"]["Revision"] == 2,
        "confirmed Update did not increment the external policy revision"
    );
    wait_for_log(&agent, "confirmed_overwrite").await?;

    let reused = replace_policy_response(
        &agent,
        "Update",
        "ConfirmOverwrite",
        current_token,
        policy_draft("tests.managed-external", "Reused token"),
    )
    .await?;
    ensure!(
        reused.status == 409 && reused.json()?["Code"] == "StalePolicyStoreToken",
        "reused ConfirmOverwrite token did not conflict"
    );

    let confirmed = warnings_identity_and_receipts(&mut agent, agent_path, &confirmed).await?;
    agent.restart(agent_path).await?;
    let restarted = request(&agent.pipe_name, "GET", "/v1/policy").await?;
    ensure!(
        restarted.status == 200,
        "policy read after restart returned HTTP {}",
        restarted.status
    );
    ensure!(
        restarted.json()?["Policy"] == confirmed["Policy"],
        "restart changed the active managed policy"
    );
    Ok(())
}

async fn warnings_identity_and_receipts(
    agent: &mut AgentHarness,
    agent_path: &Path,
    current: &Value,
) -> anyhow::Result<Value> {
    let mut draft = policy_draft("tests.replaced-identity", "Canonical contract");
    draft["PolicyFormatVersion"] = json!("1.7.3");
    draft["Enforcement"]["AuditMode"] = json!(true);
    let validation = validate_policy_by_pipe(&agent.pipe_name, &draft).await?;
    ensure!(
        validation["Findings"].as_array().is_some_and(|findings| findings
            .iter()
            .any(|finding| finding["Code"] == "AuditModeEnabled" && finding["Severity"] == "Warning")),
        "audit-mode draft did not produce its warning"
    );
    let mut replacement = json!({
        "RequestKind": "PolicyReplacementRequest",
        "RequestVersion": "1.0",
        "ExpectedStoreToken": current["Management"]["StoreToken"],
        "Operation": "ReplaceIdentity",
        "ConflictHandling": "Reject",
        "Draft": validation["CanonicalDraft"],
        "ValidationReceipt": validation["ValidationReceipt"]
    });
    replacement["Draft"]["Metadata"]["Publisher"] = json!("Tampered after validation");
    let tampered = send_replacement(&agent.pipe_name, &replacement).await?;
    ensure!(
        tampered.status == 422 && tampered.json()?["Code"] == "ValidationFailed",
        "receipt authorized a different draft"
    );
    replacement["Draft"] = validation["CanonicalDraft"].clone();
    agent.restart(agent_path).await?;
    let restarted = policy_management(agent).await?;
    replacement["ExpectedStoreToken"] = restarted["StoreToken"].clone();
    let expired = send_replacement(&agent.pipe_name, &replacement).await?;
    ensure!(
        expired.status == 422 && expired.json()?["Code"] == "ValidationFailed",
        "pre-restart receipt remained valid in a new validator instance"
    );
    ensure!(
        restarted["Policy"] == current["Policy"]
            && policy_management(agent).await?["StoreToken"] == restarted["StoreToken"],
        "rejected requests changed the policy or exact store token"
    );
    let replaced = replace_policy(agent, "ReplaceIdentity", restarted["StoreToken"].clone(), draft).await?;
    ensure!(
        replaced["Policy"]["Metadata"]["Id"] == "tests.replaced-identity"
            && replaced["Policy"]["Metadata"]["Revision"] == 1
            && replaced["Policy"]["PolicyFormatVersion"] == "1.7.3",
        "advisory findings did not permit the canonical identity replacement"
    );
    wait_for_log(agent, "Policy change succeeded").await?;
    wait_for_log(agent, "replace_identity").await?;
    wait_for_log(agent, "invalid_receipt").await?;
    Ok(replaced)
}

async fn interrupted_malformed_repair(agent_path: &Path) -> anyhow::Result<()> {
    let original = b"malformed-policy-secret-marker";
    for marker_staging in [false, true] {
        let data_dir = create_data_dir()?;
        let policy_path = data_dir.path().join("policy.json");
        std::fs::write(&policy_path, original)?;
        secure_policy_path(&policy_path, false)?;
        let prefix = ".policy.json.txn-11111111-2222-4333-8444-555555555555";
        let new_path = data_dir.path().join(format!("{prefix}.new"));
        std::fs::write(&new_path, b"partial replacement")?;
        secure_policy_path(&new_path, false)?;
        let marker_path = data_dir.path().join(format!("{prefix}.marker.prepare"));
        if marker_staging {
            std::fs::write(&marker_path, br#"{"Version":"#)?;
            secure_policy_path(&marker_path, false)?;
        }
        let mut agent = AgentHarness::start_with_path(agent_path, data_dir, unique_pipe_name(), policy_path).await?;
        let invalid = policy_management(&agent).await?;
        ensure!(
            invalid["State"] == "Invalid" && invalid["WriteCapability"] == "Writable",
            "interrupted Repair did not retain a repairable invalid original: {invalid}"
        );
        ensure!(
            std::fs::read(&agent.policy_path)? == original && !new_path.exists() && !marker_path.exists(),
            "recovery changed the original or retained prepublication remnants"
        );
        ensure!(
            request(&agent.pipe_name, "GET", "/v1/policy").await?.status == 404,
            "malformed policy became active"
        );
        let repaired = replace_policy(
            &agent,
            "Repair",
            invalid["StoreToken"].clone(),
            policy_draft("tests.interrupted-repair", "Recovered"),
        )
        .await?;
        agent.restart(agent_path).await?;
        ensure!(
            policy_management(&agent).await?["Policy"] == repaired["Policy"],
            "repaired policy did not survive restart"
        );
        agent.stop().await?;
    }
    Ok(())
}

async fn wait_for_management(agent: &AgentHarness, predicate: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let management = policy_management(agent).await?;
        if predicate(&management) {
            return Ok(management);
        }
        ensure!(Instant::now() < deadline, "timed out waiting for policy state");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_log(agent: &AgentHarness, expected: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if agent.logs()?.contains(expected) {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "Agent log did not contain '{expected}'");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn unavailable_policy_and_method_restrictions(agent_path: &Path) -> anyhow::Result<()> {
    let agent = AgentHarness::start(agent_path, None).await?;

    for path in ["/v1/health", "/v1/capabilities"] {
        let response = request(&agent.pipe_name, "GET", path).await?;
        ensure!(response.status == 200, "{path} returned HTTP {}", response.status);
    }

    let response = request(&agent.pipe_name, "GET", "/v1/policy").await?;
    ensure!(
        response.status == 404,
        "unavailable policy returned HTTP {}",
        response.status
    );
    let error = response.json()?;
    ensure!(error["Code"] == "NotFound", "unexpected unavailable-policy error code");
    ensure!(
        error["Message"] == "active policy is unavailable",
        "unexpected unavailable-policy error message"
    );
    ensure!(
        error["Details"].is_null(),
        "unavailable-policy error details are not null"
    );
    ensure!(
        error.get("Policy").is_none(),
        "unavailable-policy response exposed a policy"
    );

    for method in ["POST", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"] {
        let response = request(&agent.pipe_name, method, "/v1/policy").await?;
        ensure!(
            response.status == 405,
            "{method} /v1/policy returned HTTP {}",
            response.status
        );
    }

    let management = request(&agent.pipe_name, "GET", "/v1/policy/management").await?;
    ensure!(
        management.status == 200,
        "GET /v1/policy/management returned HTTP {}",
        management.status
    );
    ensure!(management.json()?["Management"]["State"] == "Missing");

    for (method, path) in [("POST", "/v1/policy/validate"), ("PUT", "/v1/policy")] {
        let response = request(&agent.pipe_name, method, path).await?;
        ensure!(
            response.status == 415,
            "{method} {path} returned HTTP {}",
            response.status
        );
        ensure!(response.json()?["Code"] == "UnsupportedMediaType");

        let response = request_with_body(&agent.pipe_name, method, path, Some("application/json"), b"{}").await?;
        ensure!(
            response.status == 400,
            "malformed {method} {path} returned HTTP {}",
            response.status
        );
        ensure!(response.json()?["Code"] == "MalformedDraft");
    }

    for (method, path) in [("POST", "/v1/policy/management"), ("GET", "/v1/policy/validate")] {
        let response = request(&agent.pipe_name, method, path).await?;
        ensure!(
            response.status == 405,
            "{method} {path} returned HTTP {}",
            response.status
        );
    }

    let response = request(&agent.pipe_name, "GET", "/v1/not-a-route").await?;
    ensure!(
        response.status == 404,
        "unknown route returned HTTP {}",
        response.status
    );

    Ok(())
}

async fn complete_snapshots_across_reload(agent_path: &Path) -> anyhow::Result<()> {
    let empty = empty_policy();
    let agent = AgentHarness::start(agent_path, Some(&empty)).await?;
    let initial_token = policy_management(&agent).await?["StoreToken"].clone();

    let initial = request(&agent.pipe_name, "GET", "/v1/policy").await?;
    ensure!(initial.status == 200, "active policy returned HTTP {}", initial.status);
    let initial = initial.json()?;
    ensure!(
        initial["ResponseKind"] == "PolicyResponse",
        "unexpected policy response kind"
    );
    ensure!(
        initial["ResponseVersion"] == "1.0",
        "unexpected policy response version"
    );
    ensure!(
        initial["Server"]["Transport"] == "HttpNamedPipe",
        "unexpected policy response transport"
    );
    ensure!(
        initial["Policy"] == empty,
        "initial policy response does not match the empty policy"
    );

    let head = request(&agent.pipe_name, "HEAD", "/v1/policy").await?;
    ensure!(head.status == 200, "HEAD /v1/policy returned HTTP {}", head.status);
    ensure!(head.body.is_empty(), "HEAD /v1/policy returned a body");

    let full = full_policy();
    let replacement_path = agent.policy_path.clone();
    let replacement = serde_json::to_vec_pretty(&full)?;
    let replace = tokio::task::spawn_blocking(move || {
        std::thread::sleep(Duration::from_millis(25));
        std::fs::write(replacement_path, replacement)
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = request(&agent.pipe_name, "GET", "/v1/policy").await?;
        ensure!(
            response.status == 200,
            "policy reload returned HTTP {}",
            response.status
        );
        let response = response.json()?;
        let policy = &response["Policy"];
        ensure!(
            policy == &empty || policy == &full,
            "response contained a partial policy snapshot"
        );
        if policy == &full {
            break;
        }

        ensure!(Instant::now() < deadline, "agent did not reload the policy");
        tokio::task::yield_now().await;
    }
    ensure!(
        policy_management(&agent).await?["StoreToken"] != initial_token,
        "external policy replacement did not rotate the store token"
    );

    replace
        .await
        .context("join policy replacement task")?
        .context("replace policy")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_fixtures_use_the_current_contract() {
        for policy in [full_policy(), empty_policy(), policy_draft("tests.contract", "Test")] {
            assert_eq!(policy["PolicyFormatVersion"], "1.0.0");
        }
    }

    #[test]
    fn standard_user_token_rejects_wrong_identity_and_administrators() {
        for (actual_sid, administrator, integrity) in [
            ("S-1-5-21-1-2-3-1002", false, SECURITY_MANDATORY_MEDIUM_RID),
            ("S-1-5-21-1-2-3-1001", true, SECURITY_MANDATORY_MEDIUM_RID),
            ("S-1-5-21-1-2-3-1001", false, 0x3000),
        ] {
            assert!(validate_standard_user_token(actual_sid, "S-1-5-21-1-2-3-1001", administrator, integrity).is_err());
        }
    }

    #[test]
    fn standard_user_token_requires_medium_integrity() {
        validate_standard_user_token(
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001",
            false,
            SECURITY_MANDATORY_MEDIUM_RID,
        )
        .expect("matching standard-user SID at Medium integrity is valid");

        let error = validate_standard_user_token(
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001",
            false,
            SECURITY_MANDATORY_LOW_RID,
        )
        .expect_err("Low integrity must not satisfy the standard-user scenario");
        assert!(error.to_string().contains("requires Medium integrity"));
    }
}
