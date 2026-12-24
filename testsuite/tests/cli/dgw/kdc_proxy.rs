//! `/jet/KdcProxy` tests: KDC tokens pinned to an explicit agent, and the realm a KDC token is issued for.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context as _;

use base64::Engine as _;
use picky::jose::jws::JwsAlg;
use picky::jose::jwt::CheckedJwtSig;
use testsuite::cli::start_dgw;
use testsuite::dgw_config::{AgentTunnelConfig, DgwConfig};
use tokio::net::TcpListener;
use uuid::Uuid;

/// A DER-encoded `KDC-PROXY-MESSAGE` (MS-KKDCP) carrying a dummy Kerberos message for the `example.com` realm.
const KDC_PROXY_REQUEST: &[u8] = &[
    0x30, 0x1B, // SEQUENCE
    0xA0, 0x0A, 0x04, 0x08, 0, 0, 0, 4, b't', b'e', b's', b't', // [0] kerb-message
    0xA1, 0x0D, 0x1B, 0x0B, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', // [1] target-domain
];

/// An unsigned KDC token; the Gateway under test runs with token validation disabled.
fn kdc_token(krb_kdc: &str, jet_agent_id: Uuid) -> String {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let claims = serde_json::json!({
        "krb_realm": "example.com",
        "krb_kdc": krb_kdc,
        "jti": Uuid::new_v4(),
        "jet_agent_id": jet_agent_id,
        "nbf": 1_733_669_999i64,
        "exp": 3_331_553_599i64,
    });

    let header = engine.encode(r#"{"alg":"RS256","cty":"KDC"}"#);
    let payload = engine.encode(serde_json::to_vec(&claims).expect("serialize KDC claims"));
    let signature = engine.encode(b"signature");
    format!("{header}.{payload}.{signature}")
}

#[tokio::test]
async fn kdc_proxy_never_dials_the_kdc_directly_for_a_missing_explicit_agent() {
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .agent_tunnel(AgentTunnelConfig::builder().build())
        .build()
        .init()
        .expect("init gateway config");
    let mut gateway = start_dgw(&config).await.expect("start gateway");
    let kdc = TcpListener::bind("127.0.0.1:0").await.expect("bind fake kdc");
    let kdc_addr = kdc.local_addr().expect("read fake kdc address");

    let token = kdc_token(&format!("tcp://{kdc_addr}"), Uuid::new_v4());
    let response = testsuite::loopback::http_client()
        .post(format!("http://127.0.0.1:{}/jet/KdcProxy/{token}", config.http_port()))
        .body(KDC_PROXY_REQUEST)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .expect("send KDC proxy request");

    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), kdc.accept())
            .await
            .is_err(),
        "a token with an explicit agent must never reach the KDC directly"
    );

    let _ = gateway.start_kill();
    let _ = gateway.wait().await;
}

const REALM_TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// A Gateway that validates tokens, with a KDC token it accepts for the realm `example.test`, whose KDC counts the
/// connections it gets and answers nothing.
struct ValidatedKdcToken {
    url: String,
    kdc_connections: Arc<AtomicUsize>,
    _config: testsuite::dgw_config::DgwConfigHandle,
    _gateway: tokio::process::Child,
}

impl ValidatedKdcToken {
    async fn start() -> anyhow::Result<Self> {
        let key = rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)?;
        let key = picky::key::PrivateKey::from_pkcs8(&key.serialize_der())?;
        // The configuration takes multibase, where `m` announces base64 without padding.
        let public_key = format!(
            "m{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(key.to_public_key()?.to_der()?)
        );
        let config = DgwConfig::builder()
            .provisioner_public_key_data(public_key)
            .build()
            .init()?;
        let gateway = start_dgw(&config).await?;

        let kdc = TcpListener::bind("127.0.0.1:0").await?;
        let kdc_address = kdc.local_addr()?;
        let kdc_connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&kdc_connections);
        tokio::spawn(async move {
            while kdc.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });

        let claims = serde_json::json!({
            "krb_realm": "example.test",
            "krb_kdc": format!("tcp://{kdc_address}"),
            "jti": Uuid::new_v4(),
            "nbf": 1_733_669_999i64,
            "exp": 3_331_553_599i64,
        });
        let token = CheckedJwtSig::new_with_cty(JwsAlg::RS256, "KDC", claims).encode(&key)?;

        Ok(Self {
            url: format!("http://127.0.0.1:{}/jet/KdcProxy/{token}", config.http_port()),
            kdc_connections,
            _config: config,
            _gateway: gateway,
        })
    }

    /// Runs the Kerberos authentication of an SMB client as `username`, which cannot succeed without a real KDC.
    /// Returns how many of its messages went to the Gateway.
    async fn authenticate(&self, username: &str) -> anyhow::Result<usize> {
        let target = super::clean_path::SmbTarget::start().await?;
        let (proxy_port, messages) = super::clean_path::spawn_counting_kdc_proxy(self.url.clone()).await?;
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", target.port)).await?;
        let client = tokio::time::timeout(
            REALM_TEST_TIMEOUT,
            ironsmb_tokio::Client::connect_stream(stream, "127.0.0.1", ironsmb_tokio::ClientConfig::default()),
        )
        .await
        .context("SMB negotiation timed out")??;
        let mut credentials = ironsmb_tokio::Credentials::new(username, "secret")
            .with_package(ironsmb_tokio::connector::SspiPackage::Kerberos);
        credentials.kdc_url = Some(format!("http://127.0.0.1:{proxy_port}/KdcProxy"));
        let result = tokio::time::timeout(REALM_TEST_TIMEOUT, client.authenticate(&credentials))
            .await
            .context("SMB authentication timed out")?;
        anyhow::ensure!(result.is_err(), "authenticated without a KDC");
        Ok(messages.load(Ordering::SeqCst))
    }
}

// oracle: spec docs/API-spec.md, KDC token: `krb_realm` is the Kerberos realm, compared regardless of case
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn kdc_proxy_forwards_a_client_that_names_the_realm_of_the_token() -> anyhow::Result<()> {
    let gateway = ValidatedKdcToken::start().await?;

    let messages = gateway.authenticate("user@EXAMPLE.TEST").await?;

    assert!(messages >= 1, "the client sent nothing to the Gateway");
    assert!(gateway.kdc_connections.load(Ordering::SeqCst) >= 1);
    Ok(())
}

/// A client that only knows the account as `DOMAIN\user` asks for the realm `DOMAIN`, which a KDC would accept as
/// an alias of its own realm, but which is not the realm the token was issued for.
// oracle: spec docs/API-spec.md, KDC token: `krb_realm` is the Kerberos realm, compared regardless of case
#[tokio::test(flavor = "multi_thread")]
async fn kdc_proxy_refuses_a_client_that_names_the_netbios_domain() -> anyhow::Result<()> {
    let gateway = ValidatedKdcToken::start().await?;

    let messages = gateway.authenticate("EXAMPLE\\user").await?;

    assert!(messages >= 1, "the client sent nothing to the Gateway");
    assert_eq!(
        gateway.kdc_connections.load(Ordering::SeqCst),
        0,
        "a request for another realm reached the KDC"
    );
    Ok(())
}
