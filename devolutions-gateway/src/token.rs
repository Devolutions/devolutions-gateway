use core::fmt;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use devolutions_gateway_task::{ShutdownSignal, Task};
use nonempty::NonEmpty;
use parking_lot::Mutex;
use picky::jose::jws::RawJws;
use picky::key::{PrivateKey, PublicKey};
use smol_str::SmolStr;
use thiserror::Error;
use uuid::Uuid;

use crate::recording::ActiveRecordings;
use crate::session::DisconnectedInfo;
use crate::target_addr::TargetAddr;
use crate::tls::thumbprint::Sha256Thumbprint;

pub const MAX_SUBKEY_TOKEN_VALIDITY_DURATION_SECS: i64 = 60 * 60 * 2; // 2 hours

const LEEWAY_SECS: u16 = 60 * 5; // 5 minutes
const RDP_MAX_REUSE_INTERVAL_SECS: i64 = 10; // 10 seconds
const BRIDGE_TOKEN_MAX_TOKEN_VALIDITY_DURATION_SECS: i64 = 60 * 60 * 12; // 12 hours
const CREDENTIAL_INJECTION_DEFAULT_DST_PORT: u16 = 3389;

/// This is the maximum number of reconnections allowed during the reconnection window. If the
/// reconnection window (e.g.: 30 seconds) is over while the connection is still alive, the counter
/// is reset, and it’s possible to reconnect up to N times again. This prevents brute force attacks
/// in the situation where the token is stolen, although that is tricky to exploit in the first place.
const MAX_RECONNECTIONS_DURING_RECONNECTION_WINDOW: u32 = 10;

pub type TokenCache = Mutex<HashMap<Uuid, TokenSource>>;
pub type CurrentJrl = Mutex<JrlTokenClaims>;

pub fn new_token_cache() -> TokenCache {
    Mutex::new(HashMap::new())
}

// ----- token types -----

#[derive(Clone, Copy, Debug, Deserialize)]
pub enum ContentType {
    Association,
    Scope,
    Bridge,
    Jmux,
    Jrec,
    Kdc,
    Jrl,
    WebApp,
    NetScan,
    Enrollment,
    Task,
}

impl FromStr for ContentType {
    type Err = BadContentType;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ASSOCIATION" => Ok(ContentType::Association),
            "SCOPE" => Ok(ContentType::Scope),
            "BRIDGE" => Ok(ContentType::Bridge),
            "JMUX" => Ok(ContentType::Jmux),
            "JREC" => Ok(ContentType::Jrec),
            "KDC" => Ok(ContentType::Kdc),
            "JRL" => Ok(ContentType::Jrl),
            "WEBAPP" => Ok(ContentType::WebApp),
            "NETSCAN" => Ok(ContentType::NetScan),
            "ENROLLMENT" => Ok(ContentType::Enrollment),
            "TASK" => Ok(ContentType::Task),
            unexpected => Err(BadContentType {
                value: SmolStr::new(unexpected),
            }),
        }
    }
}

impl fmt::Display for ContentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContentType::Association => write!(f, "ASSOCIATION"),
            ContentType::Scope => write!(f, "SCOPE"),
            ContentType::Bridge => write!(f, "BRIDGE"),
            ContentType::Jmux => write!(f, "JMUX"),
            ContentType::Jrec => write!(f, "JREC"),
            ContentType::Kdc => write!(f, "KDC"),
            ContentType::Jrl => write!(f, "JRL"),
            ContentType::WebApp => write!(f, "WEBAPP"),
            ContentType::NetScan => write!(f, "NETSCAN"),
            ContentType::Enrollment => write!(f, "ENROLLMENT"),
            ContentType::Task => write!(f, "TASK"),
        }
    }
}

#[derive(Debug)]
pub struct BadContentType {
    pub value: SmolStr,
}

impl fmt::Display for BadContentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unexpected content type: {}", self.value)
    }
}

impl std::error::Error for BadContentType {}

// ----- generic struct -----

#[derive(Deserialize, Clone)]
#[serde(tag = "type")]
#[serde(rename_all = "kebab-case")]
pub enum AccessTokenClaims {
    Association(AssociationTokenClaims),
    Scope(ScopeTokenClaims),
    Bridge(BridgeTokenClaims),
    Jmux(JmuxTokenClaims),
    Jrec(JrecTokenClaims),
    Kdc(KdcTokenClaims),
    Jrl(JrlTokenClaims),
    WebApp(WebAppTokenClaims),
    NetScan(NetScanClaims),
    Enrollment(EnrollmentTokenClaims),
    Task(TaskTokenClaims),
}

impl AccessTokenClaims {
    fn contains_secret(&self) -> bool {
        match self {
            AccessTokenClaims::Association(_) => false,
            AccessTokenClaims::Scope(_) => false,
            AccessTokenClaims::Bridge(_) => false,
            AccessTokenClaims::Jmux(_) => false,
            AccessTokenClaims::Jrec(_) => false,
            AccessTokenClaims::Kdc(_) => false,
            AccessTokenClaims::Jrl(_) => false,
            AccessTokenClaims::WebApp(_) => false,
            AccessTokenClaims::NetScan(_) => false,
            AccessTokenClaims::Enrollment(_) => false,
            AccessTokenClaims::Task(_) => false,
        }
    }
}

// ----- Application protocols -----

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum ApplicationProtocol {
    Known(Protocol),
    Unknown(SmolStr),
}

impl ApplicationProtocol {
    pub fn unknown() -> Self {
        Self::Unknown(SmolStr::new_inline("unknown"))
    }

    pub fn known_default_port(&self) -> Option<u16> {
        match self {
            Self::Known(known) => known.known_default_port(),
            Self::Unknown(_) => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            ApplicationProtocol::Known(known) => known.as_str(),
            ApplicationProtocol::Unknown(unknown) => unknown.as_str(),
        }
    }
}

impl Default for ApplicationProtocol {
    fn default() -> Self {
        Self::unknown()
    }
}

impl fmt::Display for ApplicationProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplicationProtocol::Known(protocol) => write!(f, "{protocol:?}"),
            ApplicationProtocol::Unknown(protocol) => write!(f, "{protocol}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    /// Wayk Remote Desktop Protocol
    Wayk,
    /// Remote Desktop Protocol
    Rdp,
    /// Apple Remote Desktop
    Ard,
    /// Virtual Network Computing
    Vnc,
    /// Secure Shell
    Ssh,
    /// PowerShell over SSH transport
    SshPwsh,
    /// SSH File Transfer Protocol
    Sftp,
    /// Secure Copy Protocol
    Scp,
    /// Telnet
    Telnet,
    /// PowerShell over WinRM via HTTP transport
    WinrmHttpPwsh,
    /// PowerShell over WinRM via HTTPS transport
    WinrmHttpsPwsh,
    /// Hypertext Transfer Protocol
    Http,
    /// Hypertext Transfer Protocol Secure
    Https,
    /// LDAP Protocol
    Ldap,
    /// Secure LDAP Protocol
    Ldaps,
    /// Devolutions Gateway Tunnel (generic JMUX tunnel)
    Tunnel,
}

impl Protocol {
    pub fn known_default_port(self) -> Option<u16> {
        match self {
            Self::Wayk => Some(12876),
            Self::Rdp => Some(3389),
            Self::Ard => Some(5900),
            Self::Vnc => Some(5900),
            Self::Ssh => Some(22),
            Self::SshPwsh => Some(22),
            Self::Sftp => Some(22),
            Self::Scp => Some(22),
            Self::Telnet => Some(23),
            Self::WinrmHttpPwsh => Some(5985),
            Self::WinrmHttpsPwsh => Some(5986),
            Self::Http => Some(80),
            Self::Https => Some(443),
            Self::Ldap => Some(389),
            Self::Ldaps => Some(636),
            Self::Tunnel => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Protocol::Wayk => "wayk",
            Protocol::Rdp => "rdp",
            Protocol::Ard => "ard",
            Protocol::Vnc => "vnc",
            Protocol::Ssh => "ssh",
            Protocol::SshPwsh => "ssh-pwsh",
            Protocol::Sftp => "sftp",
            Protocol::Scp => "scp",
            Protocol::Telnet => "telnet",
            Protocol::WinrmHttpPwsh => "winrm-http-pwsh",
            Protocol::WinrmHttpsPwsh => "winrm-https-pwsh",
            Protocol::Http => "http",
            Protocol::Https => "https",
            Protocol::Ldap => "ldap",
            Protocol::Ldaps => "ldaps",
            Protocol::Tunnel => "tunnel",
        }
    }
}

// ----- recording file types ----- //

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RecordingFileType {
    /// WebM/VP8 video file
    WebM,
    /// Terminal Playback
    TRP,
    /// asciinema cast for terminal playback
    Asciicast,
    /// Session Recording Log NDJSON stream
    #[serde(rename = "slog")]
    SessionRecordingLog,
}

impl RecordingFileType {
    pub const WEBM_CONTENT_TYPE: &'static str = "video/webm";
    pub const TRP_CONTENT_TYPE: &'static str = "application/octet-stream";
    pub const ASCIICAST_CONTENT_TYPE: &'static str = "application/x-asciicast";
    pub const SLOG_CONTENT_TYPE: &'static str = "application/x-ndjson";

    pub const fn format_name(self) -> &'static str {
        match self {
            RecordingFileType::WebM => "WebM",
            RecordingFileType::TRP => "TRP",
            RecordingFileType::Asciicast => "asciicast",
            RecordingFileType::SessionRecordingLog => "slog",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            RecordingFileType::WebM => "webm",
            RecordingFileType::TRP => "trp",
            RecordingFileType::Asciicast => "cast",
            RecordingFileType::SessionRecordingLog => "slog",
        }
    }

    pub fn from_extension(extension: &str) -> Option<Self> {
        match extension {
            "webm" => Some(RecordingFileType::WebM),
            "trp" => Some(RecordingFileType::TRP),
            "cast" => Some(RecordingFileType::Asciicast),
            "slog" => Some(RecordingFileType::SessionRecordingLog),
            _ => None,
        }
    }

    pub const fn content_type(self) -> &'static str {
        match self {
            RecordingFileType::WebM => Self::WEBM_CONTENT_TYPE,
            RecordingFileType::TRP => Self::TRP_CONTENT_TYPE,
            RecordingFileType::Asciicast => Self::ASCIICAST_CONTENT_TYPE,
            RecordingFileType::SessionRecordingLog => Self::SLOG_CONTENT_TYPE,
        }
    }
}

impl fmt::Display for RecordingFileType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.format_name())
    }
}

// ----- recording operations ----- //

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RecordingOperation {
    Push,
    Pull,
}

impl RecordingOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordingOperation::Push => "push",
            RecordingOperation::Pull => "pull",
        }
    }
}

// ----- recording policy ----- //

#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RecordingPolicy {
    /// No policy specified, recording is optional
    #[default]
    None,
    /// An external application (e.g.: RDM) must push the recording stream via a separate websocket connection
    Stream,
    /// Session must be recorded directly at Devolutions Gateway level
    Proxy,
}

// ----- association claims ----- //

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ConnectionMode {
    /// Connection should be processed following the rendez-vous protocol
    Rdv,

    /// Connection should be forwarded to a given destination host
    Fwd {
        /// Forward targets. Should be tried in order.
        targets: NonEmpty<TargetAddr>,
    },
}

/// Maximum duration in minutes for a session (aka time to live)
#[derive(Default, Debug, Clone, Copy)]
pub enum SessionTtl {
    #[default]
    Unlimited,
    Limited {
        minutes: NonZeroU64,
    },
}

impl From<u64> for SessionTtl {
    fn from(minutes: u64) -> Self {
        if let Some(minutes) = NonZeroU64::new(minutes) {
            Self::Limited { minutes }
        } else {
            Self::Unlimited
        }
    }
}

/// Maximum duration in seconds since last disconnection during which a token for session reconnection
#[derive(Default, Debug, Clone, Copy)]
pub enum ReconnectionPolicy {
    #[default]
    Disallowed,
    Allowed {
        window_in_seconds: NonZeroU32,
    },
}

impl From<u32> for ReconnectionPolicy {
    fn from(seconds: u32) -> Self {
        if let Some(seconds) = NonZeroU32::new(seconds) {
            Self::Allowed {
                window_in_seconds: seconds,
            }
        } else {
            Self::Disallowed
        }
    }
}

#[derive(Clone)]
pub struct AssociationTokenClaims {
    /// Association ID (= Session ID)
    pub jet_aid: Uuid,

    /// Application protocol
    pub jet_ap: ApplicationProtocol,

    /// Connection Mode
    pub jet_cm: ConnectionMode,

    /// Recording Policy
    pub jet_rec: RecordingPolicy,

    /// Filtering Policy
    pub jet_flt: bool,

    /// Max session duration
    pub jet_ttl: SessionTtl,

    /// Window during which a token can be reused since last disconnection
    ///
    /// Once this window is over, the token is removed from the cache and can’t be reused anymore.
    pub jet_reuse: ReconnectionPolicy,

    /// JWT expiration time claim
    ///
    /// We need this to build our token invalidation cache.
    /// This doesn't need to be explicitly written in the structure to be checked by the JwtValidator.
    pub exp: i64,

    /// Unique ID for this token
    pub jti: Uuid,

    /// Optional SHA-256 thumbprint of target server certificate (for anchored TLS validation)
    pub cert_thumb256: Option<Sha256Thumbprint>,

    /// Optional agent ID for routing connections through an enrolled agent tunnel.
    ///
    /// When set alongside `ConnectionMode::Fwd`, the Gateway will proxy the connection
    /// through the specified agent instead of connecting directly to the target.
    pub jet_agent_id: Option<Uuid>,
}

// ----- scope claims ----- //

#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AccessScope {
    #[serde(rename = "*")]
    Wildcard,
    #[serde(rename = "gateway.sessions.read")]
    SessionsRead,
    #[serde(rename = "gateway.session.terminate")]
    SessionTerminate,
    #[serde(rename = "gateway.associations.read")]
    AssociationsRead,
    #[serde(rename = "gateway.diagnostics.read")]
    DiagnosticsRead,
    #[serde(rename = "gateway.jrl.read")]
    JrlRead,
    #[serde(rename = "gateway.config.write")]
    ConfigWrite,
    #[serde(rename = "gateway.heartbeat.read")]
    HeartbeatRead,
    #[serde(rename = "gateway.recording.delete")]
    RecordingDelete,
    #[serde(rename = "gateway.recordings.read")]
    RecordingsRead,
    #[serde(rename = "gateway.update")]
    Update,
    #[serde(rename = "gateway.update.read")]
    UpdateRead,
    #[serde(rename = "gateway.preflight")]
    Preflight,
    #[serde(rename = "gateway.traffic.claim")]
    TrafficClaim,
    #[serde(rename = "gateway.traffic.ack")]
    TrafficAck,
    #[serde(rename = "gateway.net.monitor.config")]
    NetMonitorConfig,
    #[serde(rename = "gateway.net.monitor.drain")]
    NetMonitorDrain,
    #[serde(rename = "gateway.agent.delete")]
    AgentDelete,
    #[serde(rename = "gateway.agent.read")]
    AgentRead,
    #[serde(rename = "gateway.tasks.read")]
    TasksRead,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScopeTokenClaims {
    pub scope: AccessScope,

    /// JWT expiration time claim.
    pub exp: i64,

    /// JWT "JWT ID" claim, the unique ID for this token
    pub jti: Uuid,
}

// ----- enrollment claims ----- //

/// Claims carried by an agent-tunnel enrollment JWT.
///
/// The agent reads `jet_gw_url` and `jet_agent_name` locally, then sends
/// the JWT as the Bearer token to `/jet/tunnel/enroll`, where the Gateway
/// verifies the signature, content type, expiry, and agent name against
/// the configured provisioner key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentTokenClaims {
    /// JWT expiration time claim.
    pub exp: i64,

    /// JWT "JWT ID" claim, the unique ID for this token.
    pub jti: Uuid,

    /// Gateway URL the agent should connect to for enrollment.
    pub jet_gw_url: String,

    /// Agent friendly name.
    pub jet_agent_name: String,
}

// ----- task claims ----- //

/// HTTP header carrying the secret of a task, such as the API key of an `ai-log` task.
///
/// The secret never goes into the TASK token, which is signed but not encrypted.
/// The token binds the secret instead, with its [`SecretSha256`].
pub const TASK_SECRET_HEADER: &str = "X-Devolutions-Task-Secret";

/// Background task that the provisioner asks Gateway to run: its kind, and the payload of that kind.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", content = "payload", deny_unknown_fields)]
pub enum TaskSpec {
    /// Describe what the user did in one session and store the result as a new log of that session.
    #[serde(rename = "ai-log")]
    AiLog(AiLogPayload),
}

impl TaskSpec {
    /// Kind of the task, as named in the token.
    pub fn kind(&self) -> &'static str {
        match self {
            TaskSpec::AiLog(_) => "ai-log",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiLogPayload {
    /// Session to describe.
    pub session_id: Uuid,
    pub provider: AiProvider,
    /// Model identifier, passed to the provider as is.
    pub model: String,
    /// Overrides the provider default; required for `openai-compatible`.
    #[serde(default)]
    pub base_url: Option<url::Url>,
    /// Upper bound of tokens in each AI answer.
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
    /// Digest of the API key, which is sent in the [`TASK_SECRET_HEADER`] header.
    pub secret_sha256: SecretSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiProvider {
    #[serde(rename = "openai")]
    OpenAi,
    #[serde(rename = "anthropic")]
    Anthropic,
    #[serde(rename = "mistral")]
    Mistral,
    #[serde(rename = "gemini")]
    Gemini,
    #[serde(rename = "openai-compatible")]
    OpenAiCompatible,
}

/// SHA-256 digest of a task secret, written as 64 hex characters in the token.
///
/// It lets the token pick the one secret that a task accepts without carrying the secret.
/// It only protects high-entropy secrets such as API keys: the token is not encrypted,
/// so the digest of a guessable secret can be brute-forced.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretSha256([u8; 32]);

impl SecretSha256 {
    /// Returns `true` when `secret` is the secret that this digest was computed from.
    pub fn matches(&self, secret: &[u8]) -> bool {
        use sha2::Digest as _;

        sha2::Sha256::digest(secret).as_slice() == self.0
    }
}

impl fmt::Debug for SecretSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretSha256({})", hex::encode(self.0))
    }
}

impl<'de> serde::Deserialize<'de> for SecretSha256 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        let mut digest = [0; 32];
        hex::decode_to_slice(&value, &mut digest)
            .map_err(|_| serde::de::Error::custom("expected a SHA-256 digest as 64 hex characters"))?;
        Ok(Self(digest))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaskTokenClaims {
    pub jet_task: TaskSpec,

    /// JWT expiration time claim.
    pub exp: i64,

    /// JWT "JWT ID" claim, the unique ID for this token.
    pub jti: Uuid,
}

// ----- bridge claims ----- //

#[derive(Clone)]
pub struct BridgeTokenClaims {
    /// Remote server address we are allowed to connect to
    pub target_host: TargetAddr,

    /// Association ID (= Session ID)
    pub jet_aid: Uuid,

    /// Application protocol
    pub jet_ap: ApplicationProtocol,

    /// Recording Policy
    pub jet_rec: RecordingPolicy,

    /// Max duration
    pub jet_ttl: SessionTtl,

    /// JWT "Not Before" claim
    nbf: i64,

    /// JWT "Expiration Time" claim
    exp: i64,
}

// ----- jmux claims ----- //

#[derive(Clone)]
pub struct JmuxTokenClaims {
    /// Association ID (= Session ID)
    pub jet_aid: Uuid,

    /// Authorized hosts
    pub hosts: NonEmpty<TargetAddr>,

    /// Application Protocol (mostly used to find a known default port)
    pub jet_ap: ApplicationProtocol,

    /// Recording Policy
    pub jet_rec: RecordingPolicy,

    /// Max duration
    pub jet_ttl: SessionTtl,

    /// JWT expiration time claim.
    pub exp: i64,

    /// JWT "JWT ID" claim, the unique ID for this token
    pub jti: Uuid,

    /// Optional agent ID for routing connections through an enrolled agent tunnel.
    ///
    /// When set, the Gateway proxies every stream of this session through the specified agent
    /// and fails the stream instead of connecting directly to the target.
    pub jet_agent_id: Option<Uuid>,
}

// ----- jrec claims ----- //

fn jrec_default_reuse() -> ReconnectionPolicy {
    ReconnectionPolicy::Allowed {
        window_in_seconds: NonZeroU32::new(10).expect("hardcoded value"),
    }
}

#[derive(Deserialize, Clone)]
pub struct JrecTokenClaims {
    /// Association ID (= Session ID)
    pub jet_aid: Uuid,

    /// Recording operation
    pub jet_rop: RecordingOperation,

    /// Window during which a token can be reused since last disconnection
    ///
    /// Once this window is over, the token is removed from the cache and can’t be reused anymore.
    #[serde(default = "jrec_default_reuse")]
    pub jet_reuse: ReconnectionPolicy,

    /// JWT expiration time claim.
    ///
    /// We need this to build our token invalidation cache.
    /// This doesn't need to be explicitly written in the structure to be checked by the JwtValidator.
    exp: i64,

    /// JWT "JWT ID" claim, the unique ID for this token
    jti: Uuid,
}

// ----- KDC claims ----- //

#[derive(Clone)]
pub struct KdcTokenClaims {
    /// Where the KDC traffic for this session is routed.
    pub destination: KdcDestination,

    /// JWT "JWT ID" claim, the unique ID for this token.
    ///
    /// Used as the agent-tunnel session ID when the HTTP `/jet/KdcProxy` endpoint forwards
    /// through an agent — it has no parent association token to inherit `jet_aid` from, so the
    /// KDC token's own `jti` provides a persistent log-correlation identifier instead.
    pub jti: Uuid,
}

/// Destination for a KDC session token.
///
/// Either a real upstream KDC (the typical case, with `krb_realm` + `krb_kdc` on the wire) or
/// a credential-injection placeholder pointing at the JTI of the access token whose credentials
/// must be used to forge Kerberos tickets locally (the `jet_cred_id` claim on the wire).
#[derive(Clone)]
pub enum KdcDestination {
    /// Forward to an upstream KDC.
    Real {
        /// Kerberos realm.
        ///
        /// E.g.: `ad.it-help.ninja`
        /// Should be lowercased (actual validation is case-insensitive though).
        krb_realm: SmolStr,

        /// Kerberos KDC address.
        ///
        /// E.g.: `tcp://IT-HELP-DC.ad.it-help.ninja:88`
        /// Default scheme is `tcp`.
        /// Default port is `88`.
        krb_kdc: TargetAddr,
    },
    /// Serve the request locally using credentials injected at session establishment.
    ///
    /// `jti` is the JTI of the access token that provisioned the credentials to use.
    Inject { jti: Uuid },
}

// ----- jrl claims ----- //

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JrlTokenClaims {
    /// JWT "JWT ID" claim, the unique ID for this token
    pub jti: Uuid,

    /// JWT "Issued At" claim.
    ///
    /// Revocation list is saved only for the more recent token.
    pub iat: i64,

    /// The JWT revocation list as a claim-values map
    pub jrl: HashMap<String, Vec<serde_json::Value>>,
}

impl Default for JrlTokenClaims {
    fn default() -> Self {
        Self {
            jti: Uuid::nil(),
            iat: 0,
            jrl: HashMap::default(),
        }
    }
}

// ----- subkey ----- //

#[derive(Debug, Clone)]
pub struct Subkey {
    pub data: PublicKey,
    pub kid: String,
}

/// Cryptographic key algorithm family
///
/// Taken from [RFC7518 #6](https://tools.ietf.org/html/rfc7518#section-6.1)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyType {
    /// DER-encoded Subject Public Key Info structure
    #[serde(rename = "SPKI")]
    Spki,
    /// Elliptic Curve
    #[serde(rename = "EC")]
    Ec,
    /// Elliptic Curve
    #[serde(rename = "RSA")]
    Rsa,
}

// ----- web app claims ----- //

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAppTokenClaims {
    /// JWT "JWT ID" claim, the unique ID for this token
    pub jti: Uuid,

    /// JWT "Issued At" claim.
    pub iat: i64,

    /// JWT "Not Before" claim.
    pub nbf: i64,

    /// JWT "Expiration Time" claim.
    pub exp: i64,

    /// JWT "Subject" claim.
    ///
    /// Identifies the principal that is the subject of the JWT.
    /// This is the username used to obtain this web application token.
    pub sub: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetScanClaims {
    /// JWT "JWT ID" claim, the unique ID for this token
    pub jti: Uuid,

    /// JWT "Issued At" claim.
    pub iat: i64,

    /// JWT "Not Before" claim.
    pub nbf: i64,

    /// JWT "Expiration Time" claim.
    pub exp: i64,

    // Gateway ID
    pub jet_gw_id: Option<Uuid>,
}

// ----- cache clean up ----- //

pub struct CleanupTask {
    pub token_cache: Arc<TokenCache>,
}

#[async_trait]
impl Task for CleanupTask {
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "token cleanup";

    async fn run(self, shutdown_signal: ShutdownSignal) -> Self::Output {
        cleanup_task(self.token_cache, shutdown_signal).await;
        Ok(())
    }
}

#[instrument(skip_all)]
async fn cleanup_task(token_cache: Arc<TokenCache>, mut shutdown_signal: ShutdownSignal) {
    use tokio::time::{Duration, sleep};

    const TASK_INTERVAL: Duration = Duration::from_secs(60 * 30); // 30 minutes

    debug!("Task started");

    loop {
        tokio::select! {
            _ = sleep(TASK_INTERVAL) => {}
            _ = shutdown_signal.wait() => {
                break;
            }
        }

        let clean_threshold = time::OffsetDateTime::now_utc().unix_timestamp() - i64::from(LEEWAY_SECS);

        token_cache
            .lock()
            .retain(|_, src| clean_threshold < src.expiration_timestamp);
    }

    debug!("Task terminated");
}

// ----- validation ----- //

#[derive(Debug, Clone)]
pub struct TokenSource {
    ip: IpAddr,
    expiration_timestamp: i64,
    last_use_timestamp: i64,
}

fn is_encrypted(token: &str) -> bool {
    let num_dots = token.chars().fold(0, |acc, c| if c == '.' { acc + 1 } else { acc });
    num_dots == 4
}

#[derive(Error, Debug)]
pub enum TokenError {
    #[error("delegation key is missing")]
    MissingDelegationKey,
    #[error("invalid JWE token")]
    Jwe {
        #[from]
        source: picky::jose::jwe::JweError,
    },
    #[error("invalid JWE token payload")]
    JwePayload { source: std::str::Utf8Error },
    #[error("invalid JWS token")]
    Jws {
        #[from]
        source: picky::jose::jws::JwsError,
    },
    #[error("failed to verify token signature using {key}")]
    SignatureVerification {
        source: picky::jose::jws::JwsError,
        key: &'static str,
    },
    #[error("key ID (kid) {provided_kid} in token is referring to an unknown subkey")]
    UnknownSubkey { provided_kid: String },
    #[error("invalid content type for token")]
    BadContentType {
        #[from]
        source: BadContentType,
    },
    #[error("invalid JWT")]
    Jwt {
        #[from]
        source: picky::jose::jwt::JwtError,
    },
    #[error("subkey can't be used to sign a {content_type:?} token")]
    ContentTypeNotAllowedForSubkey { content_type: ContentType },
    #[error("claim `{name}` is malformed")]
    MalformedClaim { name: &'static str, source: anyhow::Error },
    #[error("gateway ID scope mismatch")]
    GatewayIdScopeMismatch,
    #[error("a revoked value is contained")]
    Revoked,
    #[error("invalid claims for {content_type:?} token")]
    InvalidClaimScheme {
        content_type: ContentType,
        source: serde_json::Error,
    },
    #[error("payload contains secrets that were not encrypted inside a JWE token")]
    PlaintextSecrets,
    #[error("previously used token unexpectedly reused ({reason})")]
    UnexpectedReplay { reason: &'static str },
    #[error("JSON Revocation List")]
    OldJrl,
    #[error("lifetime defined by `nbf` and `exp` claims is too long for subkey-signed token")]
    SubkeySignedAndTooLongLifetime,
    #[error("lifetime defined by `nbf` and `exp` claims is too long")]
    TooLongLifetime,
}

#[derive(typed_builder::TypedBuilder)]
pub struct TokenValidator<'a> {
    source_ip: IpAddr,
    provisioner_key: &'a PublicKey,
    token_cache: &'a TokenCache,
    revocation_list: &'a CurrentJrl,
    active_recordings: &'a ActiveRecordings,
    delegation_key: Option<&'a PrivateKey>,
    subkey: Option<&'a Subkey>,
    gw_id: Option<Uuid>,
    disconnected_info: Option<DisconnectedInfo>,
}

impl TokenValidator<'_> {
    pub fn validate(&self, token: &str) -> Result<AccessTokenClaims, TokenError> {
        validate_token_impl(
            token,
            self.source_ip,
            self.provisioner_key,
            self.token_cache,
            self.revocation_list,
            self.active_recordings,
            self.delegation_key,
            self.subkey,
            self.gw_id,
            self.disconnected_info,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_token_impl(
    token: &str,
    source_ip: IpAddr,
    provisioner_key: &PublicKey,
    token_cache: &TokenCache,
    revocation_list: &CurrentJrl,
    active_recordings: &ActiveRecordings,
    delegation_key: Option<&PrivateKey>,
    subkey: Option<&Subkey>,
    gw_id: Option<Uuid>,
    disconnected_info: Option<DisconnectedInfo>,
) -> Result<AccessTokenClaims, TokenError> {
    use std::collections::hash_map::Entry;

    use picky::jose::jwe::Jwe;
    use picky::jose::jwt::{JwtDate, JwtSig, JwtValidator};
    use serde_json::Value;

    // === Decoding JWT === //

    let is_encrypted = is_encrypted(token);

    let jwe_token; // pre-declaration for extended lifetime

    let signed_jwt = if is_encrypted {
        let encrypted_jwt = token;
        let delegation_key = delegation_key.ok_or(TokenError::MissingDelegationKey)?;
        jwe_token = Jwe::decode(encrypted_jwt, delegation_key)?;
        std::str::from_utf8(&jwe_token.payload).map_err(|source| TokenError::JwePayload { source })?
    } else {
        token
    };

    let (jwt, using_subkey): (JwtSig, bool) = {
        let raw_jws = RawJws::decode(signed_jwt)?;

        match (&raw_jws.header.kid, subkey) {
            // Standard verification using master provisioner key
            (None, _) => (
                raw_jws.verify(provisioner_key).map(JwtSig::from).map_err(|source| {
                    TokenError::SignatureVerification {
                        source,
                        key: "main provisioner key",
                    }
                })?,
                false,
            ),

            // Validate token signature using the subkey
            (
                Some(provided_kid),
                Some(Subkey {
                    data: subkey,
                    kid: expected_kid,
                }),
            ) if provided_kid.eq(expected_kid) => (
                raw_jws
                    .verify(subkey)
                    .map(JwtSig::from)
                    .map_err(|source| TokenError::SignatureVerification {
                        source,
                        key: "sub provisioner key",
                    })?,
                true,
            ),

            // Subkey is missing or kid does not match
            (Some(provided_kid), maybe_subkey) => {
                debug!(kid = %provided_kid, subkey = ?maybe_subkey, "bad subkey usage detected");
                return Err(TokenError::UnknownSubkey {
                    provided_kid: provided_kid.to_owned(),
                });
            }
        }
    };

    // === Extracting content type and validating JWT claims === //

    let timestamp_now = time::OffsetDateTime::now_utc().unix_timestamp();
    let now = JwtDate::new_with_leeway(timestamp_now, LEEWAY_SECS);
    let strict_validator = JwtValidator::strict(now);

    let (claims, content_type) = if let Some(content_type) = jwt.header.cty.as_deref() {
        let content_type = content_type
            .parse::<ContentType>()
            .map_err(|source| TokenError::BadContentType { source })?;

        let claims = match content_type {
            ContentType::Association
            | ContentType::Scope
            | ContentType::Bridge
            | ContentType::Jmux
            | ContentType::Jrec
            | ContentType::Kdc
            | ContentType::WebApp
            | ContentType::NetScan
            | ContentType::Enrollment
            | ContentType::Task => jwt.validate::<Value>(&strict_validator)?.state.claims,
            ContentType::Jrl => {
                // NOTE: JRL tokens are not expected to expire.
                // However, `iat` (Issued At) claim is required, and only more recent tokens will
                // be accepted when updating the revocation list.
                let lenient_validator = strict_validator.not_before_check_optional().expiration_check_optional();
                jwt.validate::<Value>(&lenient_validator)?.state.claims
            }
        };

        (claims, content_type)
    } else {
        let mut claims = jwt.validate::<Value>(&strict_validator)?.state.claims;

        let content_type = if let Some(Value::String(content_type)) = claims.get_mut("type") {
            content_type.make_ascii_uppercase();
            content_type.parse::<ContentType>()?
        } else {
            ContentType::Association
        };

        (claims, content_type)
    };

    // === Check for scopes === //

    if using_subkey {
        match content_type {
            ContentType::Association | ContentType::Jmux | ContentType::Kdc => {}
            _ => return Err(TokenError::ContentTypeNotAllowedForSubkey { content_type }),
        }

        // Subkeys can only be used to sign short-lived token
        if claims
            .get("nbf")
            .and_then(Value::as_i64)
            .zip(claims.get("exp").and_then(Value::as_i64))
            .into_iter()
            .any(|(nbf, exp)| exp - nbf > MAX_SUBKEY_TOKEN_VALIDITY_DURATION_SECS)
        {
            return Err(TokenError::SubkeySignedAndTooLongLifetime);
        }
    }

    if let Some(Value::String(expected_id)) = claims.get("jet_gw_id") {
        let expected_id = Uuid::parse_str(expected_id).map_err(|source| TokenError::MalformedClaim {
            name: "jet_gw_id",
            source: anyhow::Error::from(source),
        })?;

        match gw_id {
            // Gateway ID is required and must be equal to the scope
            Some(this_gw_id) if expected_id == this_gw_id => {}

            // Gateway ID scope rule is not respected
            Some(_) => return Err(TokenError::GatewayIdScopeMismatch),
            None => {
                warn!(
                    "This token is restricted to a specific gateway, but no ID has been assigned. This may become a hard error in the future."
                )
            }
        }
    }

    // === Check for revoked values in JWT Revocation List === //

    for (key, revoked_values) in &revocation_list.lock().jrl {
        if let Some(value) = claims.get(key)
            && revoked_values.contains(value)
        {
            return Err(TokenError::Revoked);
        }
    }

    // === Convert json value into an instance of the correct claims type === //

    let claims = match content_type {
        ContentType::Association => serde_json::from_value(claims).map(AccessTokenClaims::Association),
        ContentType::Scope => serde_json::from_value(claims).map(AccessTokenClaims::Scope),
        ContentType::Bridge => serde_json::from_value(claims).map(AccessTokenClaims::Bridge),
        ContentType::Jmux => serde_json::from_value(claims).map(AccessTokenClaims::Jmux),
        ContentType::Jrec => serde_json::from_value(claims).map(AccessTokenClaims::Jrec),
        ContentType::Kdc => serde_json::from_value(claims).map(AccessTokenClaims::Kdc),
        ContentType::Jrl => serde_json::from_value(claims).map(AccessTokenClaims::Jrl),
        ContentType::WebApp => serde_json::from_value(claims).map(AccessTokenClaims::WebApp),
        ContentType::NetScan => serde_json::from_value(claims).map(AccessTokenClaims::NetScan),
        ContentType::Enrollment => serde_json::from_value(claims).map(AccessTokenClaims::Enrollment),
        ContentType::Task => serde_json::from_value(claims).map(AccessTokenClaims::Task),
    }
    .map_err(|source| TokenError::InvalidClaimScheme { content_type, source })?;

    // === Applying additional validations as appropriate === //

    if claims.contains_secret() && !is_encrypted {
        return Err(TokenError::PlaintextSecrets);
    }

    match claims {
        // Mitigate replay attacks by rejecting token reuse from a different
        // source address IP (RDP requires multiple connections, so we can't
        // just always reject everything)
        AccessTokenClaims::Association(AssociationTokenClaims {
            jti: id,
            exp,
            ref jet_ap,
            jet_reuse,
            ..
        }) => {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();

            match token_cache.lock().entry(id) {
                Entry::Occupied(bucket) => {
                    if bucket.get().ip != source_ip {
                        warn!("A replay attack may have been attempted");
                        return Err(TokenError::UnexpectedReplay {
                            reason: "different source IP",
                        });
                    }

                    match (disconnected_info, jet_reuse) {
                        (Some(info), ReconnectionPolicy::Allowed { window_in_seconds }) => {
                            // When a reconnection policy is set, the token can be reused under three conditions:
                            // - The associated session was not killed.
                            // - The reconnection window since last disconnection is not exceeded.
                            // - The number of connections during the reconnection window does not
                            //   exceed 10 (hardcoded value).

                            if info.was_killed {
                                return Err(TokenError::UnexpectedReplay {
                                    reason: "session was killed",
                                });
                            }

                            if now > info.date.unix_timestamp() + i64::from(window_in_seconds.get()) {
                                return Err(TokenError::UnexpectedReplay {
                                    reason: "reconnection window is exceeded",
                                });
                            }

                            if MAX_RECONNECTIONS_DURING_RECONNECTION_WINDOW < u32::from(info.count) {
                                return Err(TokenError::UnexpectedReplay {
                                    reason: "exceeded maximum number of reconnections during the reconnection window",
                                });
                            }
                        }
                        _ => {
                            if matches!(jet_ap, ApplicationProtocol::Known(Protocol::Rdp)) {
                                // We allow reconnections for RDP in a limited way.
                                // ~10 seconds since the last _connection_, or usage of the token (not disconnection).
                                if now > bucket.get().last_use_timestamp + RDP_MAX_REUSE_INTERVAL_SECS {
                                    return Err(TokenError::UnexpectedReplay {
                                        reason: "maximum reuse interval is exceeded",
                                    });
                                }
                            } else {
                                return Err(TokenError::UnexpectedReplay {
                                    reason: "reconnection window exceeded or not set",
                                });
                            }
                        }
                    }
                }
                Entry::Vacant(bucket) => {
                    bucket.insert(TokenSource {
                        ip: source_ip,
                        expiration_timestamp: exp,
                        last_use_timestamp: now,
                    });
                }
            }
        }

        // SCOPE, NETSCAN, JMUX, and TASK tokens can never be reused.
        AccessTokenClaims::Scope(ScopeTokenClaims { jti: id, exp, .. })
        | AccessTokenClaims::NetScan(NetScanClaims { jti: id, exp, .. })
        | AccessTokenClaims::Jmux(JmuxTokenClaims { jti: id, exp, .. })
        | AccessTokenClaims::Task(TaskTokenClaims { jti: id, exp, .. }) => match token_cache.lock().entry(id) {
            Entry::Occupied(_) => {
                return Err(TokenError::UnexpectedReplay {
                    reason: "never allowed for this use case",
                });
            }
            Entry::Vacant(bucket) => {
                bucket.insert(TokenSource {
                    ip: source_ip,
                    expiration_timestamp: exp,
                    last_use_timestamp: time::OffsetDateTime::now_utc().unix_timestamp(),
                });
            }
        },

        // Enrollment retry and replay state is persisted by the Agent authorization store.
        AccessTokenClaims::Enrollment(_) => {}

        // JREC push tokens may be re-used as long as recording is considered as ongoing
        AccessTokenClaims::Jrec(JrecTokenClaims {
            jet_aid,
            jet_rop: RecordingOperation::Push,
            jti,
            exp,
            ..
        }) => match token_cache.lock().entry(jti) {
            Entry::Occupied(bucket) => {
                if bucket.get().ip != source_ip {
                    warn!("A replay attack may have been attempted");
                    return Err(TokenError::UnexpectedReplay {
                        reason: "different source IP",
                    });
                }

                let recording_is_active = active_recordings.contains(jet_aid);

                if !recording_is_active {
                    return Err(TokenError::UnexpectedReplay {
                        reason: "attempted to reuse jrec token, but the reuse leeway has expired",
                    });
                }
            }
            Entry::Vacant(bucket) => {
                bucket.insert(TokenSource {
                    ip: source_ip,
                    expiration_timestamp: exp,
                    last_use_timestamp: time::OffsetDateTime::now_utc().unix_timestamp(),
                });
            }
        },

        // JREC pull tokens can be re-used at will until they are expired.
        AccessTokenClaims::Jrec(JrecTokenClaims {
            jet_rop: RecordingOperation::Pull,
            ..
        }) => {}

        // BRIDGE tokens can be re-used at will until they are expired.
        // As a safeguard, they must include the claims `nbf` and `exp`, and the interval must not be too big.
        AccessTokenClaims::Bridge(BridgeTokenClaims { nbf, exp, .. }) => {
            if exp - nbf > BRIDGE_TOKEN_MAX_TOKEN_VALIDITY_DURATION_SECS {
                return Err(TokenError::TooLongLifetime);
            }
        }

        // KDC tokens may be long-lived and reusing them is allowed.
        AccessTokenClaims::Kdc(_) => {}

        // JRL token must be more recent than the current revocation list
        AccessTokenClaims::Jrl(JrlTokenClaims { iat, .. }) => {
            if iat < revocation_list.lock().iat {
                return Err(TokenError::OldJrl);
            }
        }

        // Web application tokens are long-lived and reusing them is allowed
        AccessTokenClaims::WebApp(_) => {}
    }

    Ok(claims)
}

fn extract_payload(token: &str) -> anyhow::Result<serde_json::Value> {
    let jws = RawJws::decode(token)
        .context("failed to parse the provided JWS")?
        .discard_signature();
    serde_json::from_slice::<serde_json::Value>(&jws.payload).context("parse JWS payload")
}

fn extract_uuid(token: &str, field: &str) -> anyhow::Result<Uuid> {
    let payload = extract_payload(token)?;
    let uuid = payload.get(field).context("claim is missing from the token")?;
    let uuid = uuid.as_str().context("value is malformed")?;
    let uuid = Uuid::from_str(uuid).context("value is not a valid UUID string")?;

    Ok(uuid)
}

pub fn extract_jti(token: &str) -> anyhow::Result<Uuid> {
    extract_uuid(token, "jti").context("extract jti")
}

/// Extract the JWT `exp` claim without verifying the signature.
pub fn extract_exp(token: &str) -> anyhow::Result<i64> {
    let payload = extract_payload(token)?;
    let exp = payload.get("exp").context("exp is missing from the token")?;
    exp.as_i64()
        .or_else(|| exp.as_u64().and_then(|value| i64::try_from(value).ok()))
        .context("exp is malformed")
}

/// Latest instant at which Gateway will still accept a token with this `exp`.
///
/// Includes the hardcoded JWT clock-skew leeway.
pub(crate) fn token_acceptance_deadline(exp: i64) -> anyhow::Result<time::OffsetDateTime> {
    let timestamp = exp.saturating_add(i64::from(LEEWAY_SECS));
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .context("token expiration is outside the supported timestamp range")
}

pub fn extract_session_id(token: &str) -> anyhow::Result<Uuid> {
    extract_uuid(token, "jet_aid").context("extract jet_aid")
}

/// Extract the destination host claim (`dst_hst`) from an association token without verifying its
/// signature. Returns `None` if the claim is missing.
///
/// Used by the credential-injection KDC to validate the client's TGS-REQ sname against the target
/// server hostname (the SPN the client actually requested is `TERMSRV/<dst_host>`, not Gateway's own
/// hostname).
pub fn extract_dst_hst(token: &str) -> anyhow::Result<Option<String>> {
    let payload = extract_payload(token)?;
    let Some(value) = payload.get("dst_hst") else {
        return Ok(None);
    };
    let dst_hst = value.as_str().context("dst_hst is malformed")?;
    Ok(Some(dst_hst.to_owned()))
}

/// Extract alternate destination hosts (`dst_alt`) from an association token without verifying its
/// signature.
pub fn extract_dst_alt(token: &str) -> anyhow::Result<Vec<String>> {
    let payload = extract_payload(token)?;
    let Some(value) = payload.get("dst_alt") else {
        return Ok(Vec::new());
    };

    let dst_alt = value.as_array().context("dst_alt is malformed")?;
    dst_alt
        .iter()
        .map(|value| value.as_str().context("dst_alt entry is malformed").map(str::to_owned))
        .collect()
}

/// Validate the association-token claims required by credential injection.
///
/// This is intentionally a token-layer shape check only.
/// The credential-injection KDC still lazily extracts the target hostname from the original token
/// when it builds its per-session state.
pub fn validate_credential_injection_association_token(token: &str) -> anyhow::Result<Uuid> {
    let jti = extract_jti(token).context("read jti from association token")?;
    extract_credential_injection_target_hostname(token)?;
    Ok(jti)
}

/// Extract the target hostname used by credential injection from an association token.
///
/// `dst_alt` is rejected for now because the Kerberos fake-KDC can validate only one target SPN for
/// the current credential-injection session.
pub fn extract_credential_injection_target_hostname(token: &str) -> anyhow::Result<String> {
    let dst_alt = extract_dst_alt(token).context("read dst_alt from association token")?;
    anyhow::ensure!(
        dst_alt.is_empty(),
        "association token dst_alt is not supported for credential injection",
    );

    let raw_dst_hst = extract_dst_hst(token)
        .context("read dst_hst from association token")?
        .context("association token has no dst_hst, required for credential injection")?;

    Ok(TargetAddr::parse(&raw_dst_hst, CREDENTIAL_INJECTION_DEFAULT_DST_PORT)
        .context("parse dst_hst as target address")?
        .host()
        .to_owned())
}

#[deprecated = "make sure this is never used without a deliberate action"]
pub mod unsafe_debug {
    // Any function in this module should only be used at development stage when deliberately
    // enabling debugging options.

    use picky::jose::jwt;

    use super::*;

    /// Dangerous token validation procedure.
    ///
    /// Most security checks are removed.
    /// This will basically only checks for content type and attempt to deserialize into the appropriate struct. No more.
    pub fn dangerous_validate_token(
        token: &str,
        delegation_key: Option<&PrivateKey>,
    ) -> Result<AccessTokenClaims, TokenError> {
        use picky::jose::jwe::Jwe;
        use picky::jose::jwt::JwtSig;
        use serde_json::Value;

        warn!(
            "**DEBUG OPTION** Using dangerous token validation for testing purposes. Make sure this is not happening in production!"
        );

        // === Decoding JWT === //

        let is_encrypted = is_encrypted(token);

        let jwe_token; // pre-declaration for extended lifetime

        let signed_jwt = if is_encrypted {
            let encrypted_jwt = token;
            let delegation_key = delegation_key.ok_or(TokenError::MissingDelegationKey)?;
            jwe_token = Jwe::decode(encrypted_jwt, delegation_key)?;
            std::str::from_utf8(&jwe_token.payload).map_err(|source| TokenError::JwePayload { source })?
        } else {
            token
        };

        let jwt = RawJws::decode(signed_jwt)
            .map(RawJws::discard_signature)
            .map(JwtSig::from)?;

        // === Extracting content type BUT without validating JWT claims === //

        let (claims, content_type) = if let Some(content_type) = jwt.header.cty.as_deref() {
            let content_type = content_type.parse::<ContentType>()?;
            let claims = jwt.validate::<Value>(&jwt::NO_CHECK_VALIDATOR)?.state.claims;
            (claims, content_type)
        } else {
            let mut claims = jwt.validate::<Value>(&jwt::NO_CHECK_VALIDATOR)?.state.claims;

            let content_type = if let Some(Value::String(content_type)) = claims.get_mut("type") {
                content_type.make_ascii_uppercase();
                content_type.parse::<ContentType>()?
            } else {
                ContentType::Association
            };

            (claims, content_type)
        };

        // === Convert json value into an instance of the correct claims type === //

        let claims = match content_type {
            ContentType::Association => serde_json::from_value(claims).map(AccessTokenClaims::Association),
            ContentType::Scope => serde_json::from_value(claims).map(AccessTokenClaims::Scope),
            ContentType::Bridge => serde_json::from_value(claims).map(AccessTokenClaims::Bridge),
            ContentType::Jmux => serde_json::from_value(claims).map(AccessTokenClaims::Jmux),
            ContentType::Jrec => serde_json::from_value(claims).map(AccessTokenClaims::Jrec),
            ContentType::Kdc => serde_json::from_value(claims).map(AccessTokenClaims::Kdc),
            ContentType::Jrl => serde_json::from_value(claims).map(AccessTokenClaims::Jrl),
            ContentType::WebApp => serde_json::from_value(claims).map(AccessTokenClaims::WebApp),
            ContentType::NetScan => serde_json::from_value(claims).map(AccessTokenClaims::NetScan),
            ContentType::Enrollment => serde_json::from_value(claims).map(AccessTokenClaims::Enrollment),
            ContentType::Task => serde_json::from_value(claims).map(AccessTokenClaims::Task),
        }
        .map_err(|source| TokenError::InvalidClaimScheme { content_type, source })?;

        // Other checks are removed as well

        Ok(claims)
    }
}

mod serde_impl {
    use nonempty::NonEmpty;
    use serde::{de, ser};
    use smol_str::SmolStr;
    use uuid::Uuid;

    use super::*;
    use crate::target_addr::TargetAddr;

    #[derive(Serialize, Deserialize, Clone)]
    #[serde(rename_all = "kebab-case")]
    #[serde(tag = "jet_cm")]
    #[allow(clippy::large_enum_variant)]
    enum ConnectionModeHelper {
        Rdv,
        Fwd {
            /// Destination Host
            dst_hst: SmolStr,
            /// Alternate Destination Hosts
            #[serde(default)]
            dst_alt: Vec<SmolStr>,
        },
    }

    #[derive(Serialize, Deserialize)]
    struct AssociationClaimsHelper {
        #[serde(default = "Uuid::new_v4")] // DVLS up to 2021.2.10 do not generate this claim.
        jet_aid: Uuid,
        jet_ap: ApplicationProtocol,
        #[serde(flatten)]
        jet_cm: ConnectionModeHelper,
        #[serde(default)]
        jet_rec: RecordingPolicy,
        #[serde(default)]
        jet_flt: bool,
        #[serde(default)]
        jet_ttl: SessionTtl,
        #[serde(default)]
        jet_reuse: ReconnectionPolicy,
        exp: i64,
        jti: Uuid,
        #[serde(default)]
        cert_thumb256: Option<SmolStr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jet_agent_id: Option<Uuid>,
    }

    #[derive(Deserialize)]
    struct BridgeTokenClaimsHelper {
        target_host: SmolStr,
        jet_aid: Uuid,
        #[serde(default)]
        jet_ap: ApplicationProtocol,
        #[serde(default)]
        jet_rec: RecordingPolicy,
        #[serde(default)]
        jet_ttl: SessionTtl,
        nbf: i64,
        exp: i64,
    }

    #[derive(Serialize, Deserialize)]
    struct JmuxClaimsHelper {
        // Main target host
        dst_hst: SmolStr,
        // Additional target hosts
        #[serde(default)]
        dst_addl: Vec<SmolStr>,
        #[serde(default)]
        jet_ap: ApplicationProtocol,
        #[serde(default)]
        jet_rec: RecordingPolicy,
        jet_aid: Uuid,
        #[serde(default)]
        jet_ttl: SessionTtl,
        exp: i64,
        jti: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jet_agent_id: Option<Uuid>,
    }

    #[derive(Serialize, Deserialize)]
    struct KdcClaimsHelper {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        krb_realm: Option<SmolStr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        krb_kdc: Option<SmolStr>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jet_cred_id: Option<Uuid>,
        #[serde(default = "legacy_kdc_token_jti")]
        jti: Uuid,
    }

    fn legacy_kdc_token_jti() -> Uuid {
        Uuid::new_v4()
    }

    impl ser::Serialize for SessionTtl {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            match self {
                SessionTtl::Unlimited => serializer.serialize_u64(0),
                SessionTtl::Limited { minutes } => serializer.serialize_u64(minutes.get()),
            }
        }
    }

    impl<'de> de::Deserialize<'de> for SessionTtl {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            u64::deserialize(deserializer).map(SessionTtl::from)
        }
    }

    impl ser::Serialize for ReconnectionPolicy {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            match self {
                ReconnectionPolicy::Disallowed => serializer.serialize_u32(0),
                ReconnectionPolicy::Allowed { window_in_seconds } => serializer.serialize_u32(window_in_seconds.get()),
            }
        }
    }

    impl<'de> de::Deserialize<'de> for ReconnectionPolicy {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            u32::deserialize(deserializer).map(ReconnectionPolicy::from)
        }
    }

    impl ser::Serialize for AssociationTokenClaims {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            AssociationClaimsHelper {
                jet_aid: self.jet_aid,
                jet_ap: self.jet_ap.clone(),
                jet_cm: match &self.jet_cm {
                    ConnectionMode::Rdv => ConnectionModeHelper::Rdv,
                    ConnectionMode::Fwd { targets } => ConnectionModeHelper::Fwd {
                        dst_hst: SmolStr::new(targets.first().as_str()),
                        dst_alt: targets
                            .tail()
                            .iter()
                            .map(|target| SmolStr::new(target.as_str()))
                            .collect(),
                    },
                },
                jet_rec: self.jet_rec,
                jet_flt: self.jet_flt,
                jet_ttl: self.jet_ttl,
                jet_reuse: self.jet_reuse,
                exp: self.exp,
                jti: self.jti,
                cert_thumb256: self.cert_thumb256.as_ref().map(|thumb| SmolStr::new(thumb.as_str())),
                jet_agent_id: self.jet_agent_id,
            }
            .serialize(serializer)
        }
    }

    impl<'de> de::Deserialize<'de> for AssociationTokenClaims {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let claims = AssociationClaimsHelper::deserialize(deserializer)?;

            let jet_cm = match claims.jet_cm {
                ConnectionModeHelper::Rdv => ConnectionMode::Rdv,
                ConnectionModeHelper::Fwd { dst_hst, dst_alt } => {
                    let primary_target =
                        TargetAddr::parse(&dst_hst, claims.jet_ap.known_default_port()).map_err(de::Error::custom)?;

                    let mut targets = NonEmpty {
                        head: primary_target,
                        tail: Vec::with_capacity(dst_alt.len()),
                    };

                    for alt in dst_alt {
                        let alt =
                            TargetAddr::parse(&alt, claims.jet_ap.known_default_port()).map_err(de::Error::custom)?;
                        targets.push(alt);
                    }

                    ConnectionMode::Fwd { targets }
                }
            };

            Ok(Self {
                jet_aid: claims.jet_aid,
                jet_ap: claims.jet_ap,
                jet_cm,
                jet_rec: claims.jet_rec,
                jet_flt: claims.jet_flt,
                jet_ttl: claims.jet_ttl,
                jet_reuse: claims.jet_reuse,
                exp: claims.exp,
                jti: claims.jti,
                cert_thumb256: claims
                    .cert_thumb256
                    .as_deref()
                    .map(crate::tls::thumbprint::normalize_sha256_thumbprint)
                    .transpose()
                    .map_err(de::Error::custom)?,
                jet_agent_id: claims.jet_agent_id,
            })
        }
    }

    impl<'de> de::Deserialize<'de> for BridgeTokenClaims {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            use crate::target_addr::BadTargetAddr;

            let claims = BridgeTokenClaimsHelper::deserialize(deserializer)?;

            let target_host = parse_target_address(&claims.target_host, &claims.jet_ap).map_err(de::Error::custom)?;

            return Ok(Self {
                target_host,
                jet_aid: claims.jet_aid,
                jet_ap: claims.jet_ap,
                jet_rec: claims.jet_rec,
                jet_ttl: claims.jet_ttl,
                nbf: claims.nbf,
                exp: claims.exp,
            });

            // -- local helper -- //

            fn parse_target_address(s: &str, jet_ap: &ApplicationProtocol) -> Result<TargetAddr, BadTargetAddr> {
                const PORT_HTTP: u16 = 80;
                const PORT_HTTPS: u16 = 443;
                const DEFAULT_SCHEME: &str = "http";

                let default_port = match s.split("://").next() {
                    Some("http" | "ws") => PORT_HTTP,
                    Some("https" | "wss") => PORT_HTTPS,
                    Some(_) | None => jet_ap.known_default_port().unwrap_or(PORT_HTTP),
                };

                TargetAddr::parse_with_default_scheme(s, DEFAULT_SCHEME, default_port)
            }
        }
    }

    impl ser::Serialize for JmuxTokenClaims {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            JmuxClaimsHelper {
                dst_hst: SmolStr::new(self.hosts.first().as_str()),
                dst_addl: self
                    .hosts
                    .tail()
                    .iter()
                    .map(|target| SmolStr::new(target.as_str()))
                    .collect(),
                jet_ap: self.jet_ap.clone(),
                jet_rec: self.jet_rec,
                jet_aid: self.jet_aid,
                jet_ttl: self.jet_ttl,
                exp: self.exp,
                jti: self.jti,
                jet_agent_id: self.jet_agent_id,
            }
            .serialize(serializer)
        }
    }

    impl<'de> de::Deserialize<'de> for JmuxTokenClaims {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            use crate::target_addr::BadTargetAddr;

            let claims = JmuxClaimsHelper::deserialize(deserializer)?;

            let jet_ap = claims.jet_ap;

            let primary = parse_target_address(&claims.dst_hst, &jet_ap).map_err(de::Error::custom)?;

            let mut hosts = NonEmpty {
                head: primary,
                tail: Vec::with_capacity(claims.dst_addl.len()),
            };

            for additional in claims.dst_addl {
                let additional = parse_target_address(&additional, &jet_ap).map_err(de::Error::custom)?;
                hosts.push(additional);
            }

            return Ok(Self {
                jet_aid: claims.jet_aid,
                hosts,
                jet_ap,
                jet_rec: claims.jet_rec,
                jet_ttl: claims.jet_ttl,
                exp: claims.exp,
                jti: claims.jti,
                jet_agent_id: claims.jet_agent_id,
            });

            // -- local helper -- //

            fn parse_target_address(s: &str, jet_ap: &ApplicationProtocol) -> Result<TargetAddr, BadTargetAddr> {
                const PORT_HTTP: u16 = 80;
                const PORT_HTTPS: u16 = 443;
                const PORT_FTP: u16 = 21;
                const DEFAULT_SCHEME: &str = "tcp";

                let default_port = match s.split("://").next() {
                    Some("http" | "ws") => PORT_HTTP,
                    Some("https" | "wss") => PORT_HTTPS,
                    Some("ftp") => PORT_FTP,
                    Some(_) | None => jet_ap.known_default_port().unwrap_or(PORT_HTTP),
                };

                TargetAddr::parse_with_default_scheme(s, DEFAULT_SCHEME, default_port)
            }
        }
    }

    impl ser::Serialize for KdcTokenClaims {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            let helper = match &self.destination {
                KdcDestination::Real { krb_realm, krb_kdc } => KdcClaimsHelper {
                    krb_realm: Some(krb_realm.clone()),
                    krb_kdc: Some(SmolStr::new(krb_kdc.as_str())),
                    jet_cred_id: None,
                    jti: self.jti,
                },
                KdcDestination::Inject { jti } => KdcClaimsHelper {
                    krb_realm: None,
                    krb_kdc: None,
                    jet_cred_id: Some(*jti),
                    jti: self.jti,
                },
            };

            helper.serialize(serializer)
        }
    }

    impl<'de> de::Deserialize<'de> for KdcTokenClaims {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            const DEFAULT_KDC_PORT: u16 = 88;

            let claims = KdcClaimsHelper::deserialize(deserializer)?;

            let destination = match (claims.krb_realm, claims.krb_kdc, claims.jet_cred_id) {
                (Some(krb_realm), Some(krb_kdc), None) => {
                    // Validate krb_realm value

                    if krb_realm.chars().any(char::is_uppercase) {
                        return Err(de::Error::custom("krb_realm field contains uppercases"));
                    }

                    // Validate krb_kdc field

                    let krb_kdc = TargetAddr::parse(&krb_kdc, DEFAULT_KDC_PORT).map_err(de::Error::custom)?;
                    match krb_kdc.scheme() {
                        "tcp" | "udp" => { /* supported! */ }
                        unsupported_scheme => {
                            return Err(de::Error::custom(format!(
                                "unsupported protocol for KDC proxy: {unsupported_scheme}"
                            )));
                        }
                    }

                    KdcDestination::Real { krb_realm, krb_kdc }
                }
                (None, None, Some(jti)) => KdcDestination::Inject { jti },
                (None, None, None) => {
                    return Err(de::Error::custom(
                        "missing KDC destination: expected `krb_realm`+`krb_kdc` or `jet_cred_id`",
                    ));
                }
                _ => {
                    return Err(de::Error::custom(
                        "conflicting KDC destination fields: `jet_cred_id` is mutually exclusive with `krb_realm`+`krb_kdc`",
                    ));
                }
            };

            Ok(Self {
                destination,
                jti: claims.jti,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    fn unsigned_jws(payload: serde_json::Value) -> String {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(r#"{"alg":"RS256"}"#);
        let payload = engine.encode(serde_json::to_vec(&payload).expect("payload serializes"));
        let signature = engine.encode(b"signature");
        format!("{header}.{payload}.{signature}")
    }

    #[test]
    fn extract_dst_alt_returns_alternate_targets() {
        let token = unsigned_jws(serde_json::json!({
            "jti": "5e3e833f-84c7-4541-b676-acc3299e39b8",
            "dst_hst": "primary.example:3389",
            "dst_alt": ["secondary.example:3389"]
        }));

        assert_eq!(
            extract_dst_alt(&token).expect("dst_alt parses"),
            vec!["secondary.example:3389".to_owned()]
        );
    }

    #[test]
    fn kdc_real_claims_without_jti_deserialize_for_legacy_tokens() {
        let claims: KdcTokenClaims = serde_json::from_value(serde_json::json!({
            "krb_realm": "example.com",
            "krb_kdc": "tcp://dc.example.com:88",
        }))
        .expect("legacy KDC token without jti should still deserialize");

        assert_ne!(claims.jti, Uuid::nil());
        assert!(matches!(claims.destination, KdcDestination::Real { .. }));
    }

    #[test]
    fn kdc_injection_claims_without_jti_deserialize_for_legacy_tokens() {
        let claims: KdcTokenClaims = serde_json::from_value(serde_json::json!({
            "jet_cred_id": Uuid::new_v4(),
        }))
        .expect("legacy injection KDC token without jti should still deserialize");

        assert_ne!(claims.jti, Uuid::nil());
        assert!(matches!(claims.destination, KdcDestination::Inject { .. }));
    }

    #[test]
    fn jmux_claims_without_agent_id_keep_route_matching() {
        let claims: JmuxTokenClaims = serde_json::from_value(serde_json::json!({
            "dst_hst": "tcp://10.0.0.5:3389",
            "jet_aid": Uuid::new_v4(),
            "exp": 0,
            "jti": Uuid::new_v4(),
        }))
        .expect("JMUX token without jet_agent_id should still deserialize");

        assert_eq!(claims.jet_agent_id, None);

        let serialized = serde_json::to_value(&claims).expect("JMUX claims serialize");
        assert!(serialized.get("jet_agent_id").is_none());
    }

    #[test]
    fn jmux_claims_keep_explicit_agent_id() {
        let agent_id = "4f6c4e0a-2b8e-4d49-9a51-2a8b0d9c7e11";
        let claims: JmuxTokenClaims = serde_json::from_value(serde_json::json!({
            "dst_hst": "tcp://10.0.0.5:3389",
            "jet_aid": Uuid::new_v4(),
            "exp": 0,
            "jti": Uuid::new_v4(),
            "jet_agent_id": agent_id,
        }))
        .expect("JMUX token with jet_agent_id should deserialize");

        assert_eq!(
            claims.jet_agent_id,
            Some(Uuid::parse_str(agent_id).expect("valid UUID"))
        );

        let serialized = serde_json::to_value(&claims).expect("JMUX claims serialize");
        assert_eq!(serialized["jet_agent_id"], agent_id);
    }

    #[test]
    fn recording_file_types_have_concrete_content_types() {
        let expected = [
            (RecordingFileType::WebM, "video/webm"),
            (RecordingFileType::TRP, "application/octet-stream"),
            (RecordingFileType::Asciicast, "application/x-asciicast"),
            (RecordingFileType::SessionRecordingLog, "application/x-ndjson"),
        ];

        for (recording_file_type, expected_content_type) in expected {
            assert_eq!(recording_file_type.content_type(), expected_content_type);
        }
    }

    struct TaskTokenFixture {
        provisioner_key: PrivateKey,
        token_cache: TokenCache,
        revocation_list: CurrentJrl,
        active_recordings: Arc<ActiveRecordings>,
    }

    impl TaskTokenFixture {
        fn new() -> Self {
            let (sender, _) = crate::recording::recording_message_channel();

            Self {
                provisioner_key: PrivateKey::generate_ec(picky::key::EcCurve::NistP256).expect("generate EC key"),
                token_cache: new_token_cache(),
                revocation_list: Mutex::new(JrlTokenClaims::default()),
                active_recordings: sender.active_recordings,
            }
        }

        fn sign(&self, claims: &serde_json::Value) -> String {
            picky::jose::jwt::CheckedJwtSig::new_with_cty(picky::jose::jws::JwsAlg::ES256, "TASK", claims)
                .encode(&self.provisioner_key)
                .expect("sign TASK token")
        }

        fn validate(&self, token: &str, gw_id: Option<Uuid>) -> Result<AccessTokenClaims, TokenError> {
            TokenValidator::builder()
                .source_ip(IpAddr::from([127, 0, 0, 1]))
                .provisioner_key(&self.provisioner_key.to_public_key().expect("public key"))
                .token_cache(&self.token_cache)
                .revocation_list(&self.revocation_list)
                .active_recordings(&self.active_recordings)
                .delegation_key(None)
                .subkey(None)
                .gw_id(gw_id)
                .disconnected_info(None)
                .build()
                .validate(token)
        }
    }

    /// SHA-256 of `abc`, the FIPS 180-2 test vector.
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn ai_log_task() -> serde_json::Value {
        serde_json::json!({
            "kind": "ai-log",
            "payload": {
                "session_id": "5e3e833f-84c7-4541-b676-acc3299e39b8",
                "provider": "openai",
                "model": "gpt-5-mini",
                "secret_sha256": ABC_SHA256,
            },
        })
    }

    fn task_claims(extra: serde_json::Value) -> serde_json::Value {
        let mut claims = serde_json::json!({
            "jet_task": ai_log_task(),
            "nbf": time::OffsetDateTime::now_utc().unix_timestamp(),
            "exp": time::OffsetDateTime::now_utc().unix_timestamp() + 600,
            "jti": Uuid::new_v4(),
        });

        claims
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());

        claims
    }

    fn validate_task(task: serde_json::Value) -> Result<AccessTokenClaims, TokenError> {
        let fixture = TaskTokenFixture::new();
        let token = fixture.sign(&task_claims(serde_json::json!({ "jet_task": task })));
        fixture.validate(&token, None)
    }

    #[test]
    fn task_token_claims_parse() {
        let fixture = TaskTokenFixture::new();
        let token = fixture.sign(&task_claims(serde_json::json!({})));

        let claims = fixture.validate(&token, None).expect("valid TASK token");

        let AccessTokenClaims::Task(claims) = claims else {
            panic!("expected TASK claims");
        };
        let TaskSpec::AiLog(payload) = claims.jet_task;
        assert_eq!(
            payload.session_id,
            Uuid::parse_str("5e3e833f-84c7-4541-b676-acc3299e39b8").expect("UUID")
        );
        assert_eq!(payload.provider, AiProvider::OpenAi);
        assert_eq!(payload.model, "gpt-5-mini");
        assert_eq!(payload.base_url, None);
        assert_eq!(payload.max_output_tokens, None);
        assert!(payload.secret_sha256.matches(b"abc"));
        assert!(!payload.secret_sha256.matches(b"abd"));
    }

    #[test]
    fn ai_log_payload_accepts_optional_fields() {
        let mut task = ai_log_task();
        task["payload"]["base_url"] = serde_json::json!("http://localhost:11434/v1");
        task["payload"]["max_output_tokens"] = serde_json::json!(16000);

        let AccessTokenClaims::Task(claims) = validate_task(task).expect("valid TASK token") else {
            panic!("expected TASK claims");
        };
        let TaskSpec::AiLog(payload) = claims.jet_task;
        assert_eq!(
            payload.base_url.as_ref().map(url::Url::as_str),
            Some("http://localhost:11434/v1")
        );
        assert_eq!(payload.max_output_tokens, Some(16000));
    }

    #[test]
    fn task_token_is_rejected_on_second_use() {
        let fixture = TaskTokenFixture::new();
        let token = fixture.sign(&task_claims(serde_json::json!({})));

        fixture.validate(&token, None).expect("first use");
        let error = fixture.validate(&token, None).err().expect("second use is rejected");

        assert!(matches!(error, TokenError::UnexpectedReplay { .. }), "{error:?}");
    }

    #[rstest::rstest]
    #[case::unknown_kind(serde_json::json!({ "kind": "monitoring", "payload": {} }))]
    #[case::missing_payload(serde_json::json!({ "kind": "ai-log" }))]
    #[case::unknown_task_field({ let mut t = ai_log_task(); t["extra"] = serde_json::json!(1); t })]
    #[case::unknown_payload_field({ let mut t = ai_log_task(); t["payload"]["temperature"] = serde_json::json!(1); t })]
    #[case::missing_secret_sha256({ let mut t = ai_log_task(); t["payload"].as_object_mut().expect("object").remove("secret_sha256"); t })]
    #[case::short_secret_sha256({ let mut t = ai_log_task(); t["payload"]["secret_sha256"] = serde_json::json!("ba7816bf"); t })]
    #[case::unknown_provider({ let mut t = ai_log_task(); t["payload"]["provider"] = serde_json::json!("ollama"); t })]
    fn invalid_task_is_rejected(#[case] task: serde_json::Value) {
        let error = validate_task(task).err().expect("invalid task is rejected");

        assert!(matches!(error, TokenError::InvalidClaimScheme { .. }), "{error:?}");
    }

    #[test]
    fn secret_sha256_accepts_uppercase_hex() {
        let digest: SecretSha256 =
            serde_json::from_value(serde_json::json!(ABC_SHA256.to_ascii_uppercase())).expect("digest");

        assert!(digest.matches(b"abc"));
    }

    #[test]
    fn task_token_honors_gateway_id_scope() {
        let fixture = TaskTokenFixture::new();
        let gw_id = Uuid::new_v4();
        let token = fixture.sign(&task_claims(serde_json::json!({ "jet_gw_id": gw_id })));

        let error = fixture
            .validate(&token, Some(Uuid::new_v4()))
            .err()
            .expect("other gateway is rejected");
        assert!(matches!(error, TokenError::GatewayIdScopeMismatch), "{error:?}");

        fixture.validate(&token, Some(gw_id)).expect("this gateway is accepted");
    }
}
