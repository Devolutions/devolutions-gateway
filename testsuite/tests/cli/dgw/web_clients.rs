//! The ironmeta browser clients' WebAssembly builds, run in Node.js by their own test suites (whose WebSocket and
//! fetch are the browser's), through this Gateway's `/jet/fwd` routes with credential injection: the page logs
//! in with the proxy credential, and the Gateway logs in to a local target with the target credential.
//!
//! Each test starts the Gateway and the target, provisions the session, and runs the client crate's tests in the
//! ironmeta workspace with `cargo test --target wasm32-unknown-unknown`, which needs that target,
//! `wasm-bindgen-test-runner` and Node.js 22. Set `DGW_TEST_WEB_CLIENTS` to run them; they return at once
//! otherwise.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context as _;

use super::clean_path::{MsrpcTarget, TARGET_PASSWORD, TARGET_USERNAME, provision_mapping, start_gateway};
use super::jet_fwd::unsigned_token;

/// The proxy credential the clients' test suites log in with.
const WEB_PROXY_USERNAME: &str = "sa";
const WEB_PROXY_PASSWORD: &str = "Passw0rd";

/// How long a client crate's build and tests may take.
const WEB_TIMEOUT: Duration = Duration::from_secs(900);

fn enabled() -> bool {
    std::env::var_os("DGW_TEST_WEB_CLIENTS").is_some()
}

/// The ironmeta workspace that holds the client crates.
fn ironmeta_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// An association token for a forwarding session to `target` for `jet_ap`, with `extra` claims.
fn fwd_token(target: &str, jet_ap: &str, extra: serde_json::Value) -> String {
    let mut claims = serde_json::json!({
        "dst_hst": target,
        "exp": 9999999999u64,
        "jet_aid": uuid::Uuid::new_v4(),
        "jet_ap": jet_ap,
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    if let (Some(claims), Some(extra)) = (claims.as_object_mut(), extra.as_object()) {
        claims.extend(extra.clone());
    }
    unsigned_token("ASSOCIATION", &claims)
}

/// The URL of `route` (`tcp` or `tls`) for `token`.
fn fwd_url(http_port: u16, route: &str, token: &str) -> anyhow::Result<String> {
    let claims = token.split('.').nth(1).context("token body")?;
    let claims: serde_json::Value = serde_json::from_slice(&base64::Engine::decode(
        &base64::prelude::BASE64_URL_SAFE_NO_PAD,
        claims,
    )?)?;
    let session = claims["jet_aid"].as_str().context("jet_aid")?;
    Ok(format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/{route}/{session}?token={token}"
    ))
}

/// Runs the WebAssembly tests of `crate_name` whose names contain `filter`, with `env` set, and fails unless
/// they pass, with the warnings and errors the Gateway logged in `gateway_dir`.
async fn run_web_tests(
    gateway_dir: &std::path::Path,
    crate_name: &str,
    filter: &str,
    env: &[(&str, String)],
) -> anyhow::Result<()> {
    let mut command = tokio::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()));
    command
        .current_dir(ironmeta_root())
        .args([
            "test",
            "-p",
            crate_name,
            "--target",
            "wasm32-unknown-unknown",
            "--",
            filter,
        ])
        .env("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER", "wasm-bindgen-test-runner")
        .env_remove("CARGO_TARGET_DIR")
        .kill_on_drop(true);
    for (name, value) in env {
        command.env(name, value);
    }
    let output = tokio::time::timeout(WEB_TIMEOUT, command.output())
        .await
        .context("the WebAssembly tests timed out")??;
    let stdout = String::from_utf8_lossy(&output.stdout);
    anyhow::ensure!(
        output.status.success(),
        "{crate_name} tests failed:\n{stdout}\n{}\nThe Gateway logged:\n{}",
        String::from_utf8_lossy(&output.stderr),
        gateway_warnings(gateway_dir)
    );
    anyhow::ensure!(
        stdout.contains("test result: ok") && !stdout.contains(" 0 passed"),
        "{crate_name} ran no test matching {filter}:\n{stdout}"
    );
    Ok(())
}

/// The warning and error lines of the Gateway's log files in `dir`.
fn gateway_warnings(dir: &std::path::Path) -> String {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return String::new();
    };
    entries
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path()).ok())
        .flat_map(|text| {
            text.lines()
                .filter(|line| line.contains(" WARN ") || line.contains(" ERROR "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A SQL Server that takes the target credential, offers TLS inside PRELOGIN and TDS 8.0, and answers as the
/// ironsql-web test suite expects of its stand-in: every batch with its text, `SELECT @P1` with its parameter.
struct WebSqlTarget {
    address: std::net::SocketAddr,
    certificate: Vec<u8>,
    _server: ironsql_server::ServerHandle,
}

impl WebSqlTarget {
    async fn start() -> anyhow::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().to_vec();
        let config = ironsql_server::ServerConfig {
            acceptor: ironsql_server::AcceptorConfig {
                encryption: ironsql_server::ServerEncryption::Off,
                mars: true,
                ..ironsql_server::AcceptorConfig::default()
            },
            tls: Some(ironsql_server::ServerTlsConfig::new(
                vec![certificate.clone()],
                certified.signing_key.serialize_der(),
            )?),
            ..ironsql_server::ServerConfig::default()
        };
        let server = ironsql_server::Server::bind("127.0.0.1:0", config, WebSqlHandler)
            .await?
            .spawn()?;
        Ok(Self {
            address: server.local_addr(),
            certificate,
            _server: server,
        })
    }
}

#[derive(Clone)]
struct WebSqlHandler;

impl ironsql_server::Handler for WebSqlHandler {
    fn login(&self, request: &ironsql_server::LoginRequest) -> ironsql_server::LoginDecision {
        match &request.credentials {
            ironsql_server::LoginCredentials::SqlServer { username, password }
                if username == TARGET_USERNAME && password == TARGET_PASSWORD =>
            {
                ironsql_server::LoginDecision::Accept
            }
            _ => ironsql_server::LoginDecision::Reject(ironsql_server::message_with(18456, 14, "Login failed.")),
        }
    }

    async fn query(
        &self,
        session: &mut ironsql_server::Session,
        query: ironsql_server::Query,
    ) -> Vec<ironsql_server::Reply> {
        use ironsql_server::Reply;
        use ironsql_server::pdu::types::{SqlValue, param_type_info};

        if let Some(value) = query.param("P1") {
            return vec![Reply::scalar("p1", value.clone())];
        }
        match query.sql.as_str() {
            "TRAN" => vec![Reply::scalar("transaction", i64::from(session.transaction().is_some()))],
            "FAIL" => vec![Reply::error(50000, "it failed")],
            "BIG" => vec![Reply::rows(
                &["n"],
                (0..20_000i32).map(|n| vec![SqlValue::Int(n)]).collect(),
            )],
            "SELECT TOP 0 * FROM people" => vec![Reply::typed_rows(
                vec![
                    ("name", param_type_info(&SqlValue::String(String::new()))),
                    ("n", param_type_info(&SqlValue::Int(0))),
                ],
                Vec::new(),
            )],
            sql if sql.starts_with("INSERT BULK people ") => vec![Reply::Done],
            "SLOW" => vec![Reply::Delay(Duration::from_secs(60)), Reply::scalar("late", 1i32)],
            sql => vec![Reply::scalar("sql", sql.to_owned())],
        }
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn ironsql_web_runs_through_jet_fwd_with_injection() -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    let target = WebSqlTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let target_address = target.address.to_string();
    let tcp = fwd_token(&target_address, "tds", serde_json::json!({}));
    let tls = fwd_token(
        &target_address,
        "tds",
        serde_json::json!({ "cert_thumb256": hex::encode(super::clean_path::sha256(&target.certificate)) }),
    );
    for token in [&tcp, &tls] {
        provision_mapping(
            http_port,
            token,
            (WEB_PROXY_USERNAME, WEB_PROXY_PASSWORD),
            (TARGET_USERNAME, TARGET_PASSWORD),
            None,
        )
        .await?;
    }

    let env = [
        ("IRONSQL_WEB_TEST_TCP", fwd_url(http_port, "tcp", &tcp)?),
        ("IRONSQL_WEB_TEST_TLS", fwd_url(http_port, "tls", &tls)?),
    ];

    // TDS 8.0 on /jet/fwd/tls: queries, streams, cancellation, prepared statements, a bulk insert.
    run_web_tests(config_handle.config_dir(), "ironsql-web", "through_jet_fwd_tls", &env).await?;
    // The Gateway refuses a password other than the proxy password, a login to a certificate the page cannot
    // check, and Kerberos without a KDC proxy. The suite's test of /jet/fwd/tcp expects TLS inside PRELOGIN,
    // which the Gateway does not offer there: the WebSocket already protects the login.
    run_web_tests(config_handle.config_dir(), "ironsql-web", "refusals", &env).await
}

/// The ironldap-web test suite's directory: `CN=Admin` (`EXAMPLE\admin` for NTLM) and nine users under
/// `CN=Users,DC=example,DC=com`, on LDAP and LDAPS.
struct WebLdapTarget {
    address: std::net::SocketAddr,
    ldaps_address: std::net::SocketAddr,
    certificate: Vec<u8>,
}

impl WebLdapTarget {
    const ADMIN_LOGON_NAME: &str = r"EXAMPLE\admin";
    const ADMIN_PASSWORD: &str = "P@ssw0rd";

    async fn start() -> anyhow::Result<Self> {
        const BASE: &str = "DC=example,DC=com";
        let mut directory = ironldap_server::Directory::new()
            .with_naming_context(BASE, [("objectClass", vec!["domain"])])
            .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
            .with_entry(
                format!("CN=Admin,CN=Users,{BASE}"),
                [
                    ("objectClass", vec!["user"]),
                    ("cn", vec!["Admin"]),
                    ("sAMAccountName", vec!["admin"]),
                    ("userPassword", vec![Self::ADMIN_PASSWORD]),
                ],
            );
        for i in 0..9 {
            directory = directory.with_entry(
                format!("CN=User{i},CN=Users,{BASE}"),
                [
                    ("objectClass", vec!["user".to_owned()]),
                    ("cn", vec![format!("User{i}")]),
                ],
            );
        }
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().to_vec();
        let server = std::sync::Arc::new(
            ironldap_server::Server::new(directory, ironldap_server::ServerConfig::default()).with_tls(
                vec![certificate.clone()],
                certified.signing_key.serialize_der(),
                None,
            )?,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let ldaps_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (address, ldaps_address) = (listener.local_addr()?, ldaps_listener.local_addr()?);
        let ldaps_server = std::sync::Arc::clone(&server);
        tokio::spawn(async move { server.listen(listener).await });
        tokio::spawn(async move { ldaps_server.listen_ldaps(ldaps_listener).await });
        Ok(Self {
            address,
            ldaps_address,
            certificate,
        })
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ironldap_web_runs_through_jet_fwd_with_injection() -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    let target = WebLdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let tcp = fwd_token(&target.address.to_string(), "ldap", serde_json::json!({}));
    let tls = fwd_token(
        &target.ldaps_address.to_string(),
        "ldaps",
        serde_json::json!({ "cert_thumb256": hex::encode(super::clean_path::sha256(&target.certificate)) }),
    );
    // The page and the Gateway's bind to the target use the same account here, so the directory's answers
    // are those the suite expects.
    for token in [&tcp, &tls] {
        provision_mapping(
            http_port,
            token,
            (WebLdapTarget::ADMIN_LOGON_NAME, WebLdapTarget::ADMIN_PASSWORD),
            (WebLdapTarget::ADMIN_LOGON_NAME, WebLdapTarget::ADMIN_PASSWORD),
            None,
        )
        .await?;
    }
    let env = [
        ("IRONLDAP_WEB_TEST_URL", fwd_url(http_port, "tcp", &tcp)?),
        ("IRONLDAP_WEB_TEST_TLS_URL", fwd_url(http_port, "tls", &tls)?),
    ];

    // NTLM over GSS-SPNEGO and Sicily with a security layer, writes, search controls and paging, batches,
    // concurrent calls, extended operations and change notifications, and the binds the Gateway refuses. The
    // suite's other tests check a simple bind as the account's DN, which is not the proxy username, and
    // anonymous answers after a failed rebind, where the Gateway answers with an error instead.
    for filter in [
        "test_server_through_jet_fwd_tcp",
        "search_controls_and_directory_helpers",
        "batches",
        "concurrent_calls",
        "extended_operations_and_change_notifications",
        "refusals",
    ] {
        run_web_tests(config_handle.config_dir(), "ironldap-web", filter, &env).await?;
    }
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
#[tokio::test]
async fn ironmsrpc_web_runs_through_jet_fwd_with_injection() -> anyhow::Result<()> {
    if !enabled() {
        return Ok(());
    }
    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let token = fwd_token(&target.address.to_string(), "msrpc", serde_json::json!({}));
    // The suite binds as `alice` in `EXAMPLE`, with NTLM.
    provision_mapping(
        http_port,
        &token,
        (r"EXAMPLE\alice", "Passw0rd!"),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;

    // NTLM with packet privacy, a call bigger than a fragment, and a fault, on /jet/fwd/tcp.
    run_web_tests(
        config_handle.config_dir(),
        "ironmsrpc-web",
        "through_jet_fwd_tcp",
        &[("IRONMSRPC_WEB_TEST_FWD", fwd_url(http_port, "tcp", &token)?)],
    )
    .await
}
