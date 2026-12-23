//! LDAP credential injection: the Gateway is the directory server the client binds to with the
//! provisioned proxy credential (a simple bind, or NTLM or Kerberos in SASL), and binds to the target with the provisioned target credential.
//!
//! See `docs/CONTRACT.clean-path.md` (`ldap-injection`).

use anyhow::Context as _;
use ironldap_tokio::connector::acceptor::{KerberosService, NtlmUser};
use ironldap_tokio::connector::{Credentials, SspiBackend, SspiPackage, Verdict};
use ironldap_tokio::pdu::{Authentication, BindRequest, LdapResult, ResultCode};
use ironldap_tokio::proxy::{ClientSasl, ProxyConfig, terminate_streams};
use ironldap_tokio::{Auth, CertificateCheck, ClientConfig, TlsMode};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::session_end::end_with_client;
use super::session_kdc::SessionKdc;
use crate::credential_injection::SyntheticKdcRegistry;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::tls::thumbprint::{self, Sha256Thumbprint};
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// The service class of the principal LDAP clients ask a ticket for.
const SERVICE: &str = "ldap";

/// Whether the Gateway injects credentials into LDAP for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::Ldap | Protocol::Ldaps)
    )
}

/// The decrypted credentials and target settings of one LDAP session.
pub(crate) struct LdapInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    ldaps: bool,
    /// The session's KDC, which gives the client tickets for the Gateway as `ldap/<host>`.
    kdc: Option<SessionKdc>,
    /// The digest of the only certificate accepted from the target; any without one.
    certificate_sha256: Option<[u8; 32]>,
}

impl LdapInjection {
    /// The injection of the session `jti` to `target`, the token's destination, whose host the
    /// client names in the service principal it asks a ticket for.
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
        application_protocol: &ApplicationProtocol,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let credentials = MappedCredentials::from_entry(entry)?;
        // The acceptor knows one service principal, so the KDC issues tickets for that one only.
        let kdc = SessionKdc::checkout(
            entry,
            registry,
            jti,
            &credentials,
            target.host(),
            vec![vec![SERVICE.to_owned(), target.host().to_owned()]],
        )?;
        Ok(Self {
            credentials,
            kdc,
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
            ldaps: matches!(application_protocol, ApplicationProtocol::Known(Protocol::Ldaps)),
            certificate_sha256: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.tls_certificate_sha256())
                .copied(),
        })
    }

    /// Pins the target certificate to the token's thumbprint when the provisioned connection options
    /// pin none.
    pub(crate) fn pin_certificate_if_unpinned(&mut self, thumbprint: Option<&Sha256Thumbprint>) {
        if self.certificate_sha256.is_none() {
            self.certificate_sha256 = thumbprint.map(super::certificate_digest);
        }
    }

    /// Runs LDAPS to the target whatever `jet_ap` says, for a route that promises TLS to the
    /// target (`/jet/fwd/tls`): the Gateway's bind must not go out in the clear there.
    pub(crate) fn require_ldaps(&mut self) {
        self.ldaps = true;
    }

    /// The bind to the target: a simple bind over TLS for a distinguished name, a SASL bind
    /// otherwise (Negotiate with a KDC, NTLM without).
    fn upstream_config(&self, target_addr: &TargetAddr) -> ClientConfig {
        let username = self.credentials.target_username.clone();
        let password = self.credentials.target_password.expose_secret().to_owned();

        let mut config = ClientConfig::new(target_addr.host());
        config.port = Some(target_addr.port());
        // The pinned certificate is the only one accepted; without a pin any is, as for RDP credential
        // injection.
        config.tls_options.trust_server_certificate = true;
        config.tls_options.certificate_check = self.certificate_sha256.map(|expected| {
            CertificateCheck::new(move |presented| {
                let accepted = presented.chain.first().is_some_and(|certificate| {
                    super::certificate_digest(&thumbprint::compute_sha256_thumbprint(certificate)) == expected
                });
                if !accepted {
                    warn!("The target does not present the pinned certificate");
                }
                accepted
            })
        });

        if username.contains('=') {
            config.tls = if self.ldaps { TlsMode::Ldaps } else { TlsMode::StartTls };
            config.auth = Auth::Simple {
                name: username,
                password,
            };
        } else {
            config.tls = if self.ldaps { TlsMode::Ldaps } else { TlsMode::None };
            config.auth = Auth::Sasl(Credentials {
                // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
                package: if self.krb_kdc.is_some() {
                    SspiPackage::Negotiate
                } else {
                    SspiPackage::Ntlm
                },
                backend: SspiBackend::Portable,
                kdc_url: self.krb_kdc.clone(),
                ..Credentials::new(username, password)
            });
        }

        config
    }

    /// The SASL binds clients may make as the proxy account: NTLM in `GSS-SPNEGO`, and Kerberos in
    /// `GSS-SPNEGO` or `GSSAPI` with tickets from the session's KDC.
    fn client_sasl(&self, target_addr: &TargetAddr) -> ClientSasl {
        let (username, password) = self.credentials.proxy_credential();
        let (domain, account) = username.split_once('\\').unwrap_or(("", username));
        let mut sasl = ClientSasl::new(COMPUTER_NAME, domain, vec![NtlmUser::new(account, password)]);
        if let Some(kdc) = &self.kdc {
            let spn = format!("{SERVICE}/{}", target_addr.host());
            sasl = sasl.with_kerberos(KerberosService::new(spn, kdc.realm(), kdc.acceptor_key()), [username]);
        }
        sasl
    }

    fn proxy_config(&self, target_addr: &TargetAddr) -> ProxyConfig {
        let mut config = ProxyConfig::new(self.upstream_config(target_addr));
        config.client_sasl = Some(self.client_sasl(target_addr));
        // A client whose connection closes cannot open another with a single-use association token:
        // an idle session lasts as long as its WebSocket, or until the target ends it.
        config.max_idle_time = None;
        config
    }

    fn authenticate(&self, request: &BindRequest) -> Result<(), LdapResult> {
        let Authentication::Simple(password) = &request.authentication else {
            return Err(LdapResult::new(
                ResultCode::AUTH_METHOD_NOT_SUPPORTED,
                "only simple binds are accepted",
            ));
        };

        // A password that is not UTF-8 is not the proxy password, but is still compared so that
        // the refusal takes the same time.
        let password = String::from_utf8_lossy(password);
        if self.credentials.is_proxy_credential(&request.name, &password) {
            Ok(())
        } else {
            debug!("Refused an LDAP bind with a credential other than the proxy credential");
            Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "invalid credentials"))
        }
    }
}

/// Runs the LDAP session between `client` and the target reached through `target`.
pub(crate) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: LdapInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = injection.proxy_config(target_addr);
    let authenticator = |request: &BindRequest| injection.authenticate(request);
    let forward_all = |_: ironldap_tokio::connector::Direction, _: &ironldap_tokio::pdu::LdapMessage| Verdict::Forward;

    end_with_client(client, target, |client, target| async {
        terminate_streams(client, target, &config, authenticator, forward_all)
            .await
            .context("LDAP relay")
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_client_keeps_its_connection() {
        let injection = LdapInjection {
            credentials: MappedCredentials::for_test("proxy", "secret"),
            krb_kdc: None,
            ldaps: false,
            kdc: None,
            certificate_sha256: None,
        };
        let target = TargetAddr::parse("tcp://dc.example.com:389", None).expect("address");

        assert_eq!(injection.proxy_config(&target).max_idle_time, None);
    }

    // The client may wait for its KDC on the thread of its task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_kerberos_client_of_another_realm_is_not_the_proxy_account() {
        use super::super::session_kdc::testing::{
            NAMESAKE, PASSWORD, PROXY_NAME, PROXY_PRINCIPAL, is_reached, serve, session_kdc_of,
        };

        for (proxy_username, is_accepted) in [
            (PROXY_PRINCIPAL, true),
            (PROXY_PRINCIPAL, false),
            (PROXY_NAME, true),
            (PROXY_NAME, false),
        ] {
            let kdc = session_kdc_of(SERVICE, "target.example", proxy_username);
            let principal = if is_accepted {
                format!("{PROXY_NAME}@{}", kdc.realm())
            } else {
                NAMESAKE.to_owned()
            };
            let kdc_url = serve(kdc.kdc_of(&principal)).await;
            let injection = LdapInjection {
                credentials: MappedCredentials::for_test(proxy_username, PASSWORD),
                krb_kdc: None,
                ldaps: false,
                kdc: Some(kdc),
                certificate_sha256: None,
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (target, gateway_target) = tokio::io::duplex(64 * 1024);
            let address = TargetAddr::parse("tcp://target.example:389", None).expect("address");
            tokio::spawn(async move { relay(gateway, gateway_target, &address, injection).await });

            let credentials = Credentials {
                package: SspiPackage::Kerberos,
                kdc_url: Some(kdc_url),
                ..Credentials::new(principal.clone(), PASSWORD.to_owned())
            };
            let config = ClientConfig::new("target.example").with_auth(Auth::Sasl(credentials));
            let login = tokio::spawn(async move {
                ironldap_tokio::Client::connect_with_stream(client, &config)
                    .await
                    .map(drop)
            });

            assert_eq!(
                is_reached(target).await,
                is_accepted,
                "{principal} for {proxy_username}"
            );
            login.await.expect("no panic").expect_err("no target to bind to");
        }
    }
}
