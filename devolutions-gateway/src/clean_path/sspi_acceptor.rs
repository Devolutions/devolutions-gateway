//! Windows authentication of a client to the Gateway with the provisioned proxy credential, as for
//! RDP credential injection, for protocols that carry SSPI tokens: raw NTLM, or SPNEGO selecting
//! NTLM or Kerberos. Kerberos tickets for the proxy account come from the session's synthetic KDC,
//! which the client reaches through `/jet/KdcProxy`.

use std::sync::Arc;

use anyhow::Context as _;
use ironrdp_connector::sspi;

use crate::credential_injection::{CredentialInjectionKdc, CredentialInjectionKdcInterception};

/// The NetBIOS name the Gateway gives itself in NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// What the acceptor answers to one client token.
pub(super) enum Step {
    /// Send this token to the client and wait for its next one.
    Continue(Vec<u8>),
    /// The client proved the proxy credential: send `token`, when not empty, with the success.
    Done {
        token: Vec<u8>,
        /// The key of the established context, from which SMB derives its signing keys.
        session_key: Vec<u8>,
    },
}

/// The Kerberos V5 mechanism OID 1.2.840.113554.1.2.2, which follows the application tag and length
/// of a Kerberos initial context token ([RFC 4121] §4.1).
///
/// [RFC 4121]: https://www.rfc-editor.org/rfc/rfc4121
const KRB5_MECH_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

enum Context {
    Ntlm(Box<(sspi::Ntlm, <sspi::Ntlm as sspi::SspiImpl>::CredentialsHandle)>),
    Kerberos(Box<(sspi::Kerberos, <sspi::Kerberos as sspi::SspiImpl>::CredentialsHandle)>),
    Negotiate(Box<(sspi::Negotiate, <sspi::Negotiate as sspi::SspiImpl>::CredentialsHandle)>),
}

/// Accepts one client's SSPI exchange against the proxy credential.
pub(super) struct ProxyCredentialAcceptor {
    identity: sspi::AuthIdentity,
    kdc: Option<Arc<CredentialInjectionKdc>>,
    context: Option<Context>,
}

impl ProxyCredentialAcceptor {
    /// `username` is the proxy username (`user`, `DOMAIN\user` or `user@realm`). With `kdc`, the
    /// session's synthetic KDC, SPNEGO accepts Kerberos as well as NTLM.
    pub(super) fn new(
        username: &str,
        password: &str,
        kdc: Option<Arc<CredentialInjectionKdc>>,
    ) -> anyhow::Result<Self> {
        let username = sspi::Username::parse(username).context("parse the proxy username")?;
        Ok(Self {
            identity: sspi::AuthIdentity {
                username,
                password: password.to_owned().into(),
            },
            kdc,
            context: None,
        })
    }

    /// Runs one round of the exchange with the client's `token`: an NTLM message, or a SPNEGO
    /// token whose mechanism is NTLM.
    ///
    /// A malformed token is an error, even one the token parsers panic on.
    pub(super) fn step(&mut self, token: &[u8]) -> anyhow::Result<Step> {
        // picky-krb unwraps while it parses the ASN.1 of a SPNEGO token.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.step_inner(token))).unwrap_or_else(|_| {
            // The context may be half updated: start again if the client does.
            self.context = None;
            Err(anyhow::anyhow!("malformed authentication token"))
        })
    }

    fn step_inner(&mut self, token: &[u8]) -> anyhow::Result<Step> {
        if self.context.is_none() {
            self.context = Some(self.new_context(token)?);
        }
        let network = InProcessKdc(self.kdc.clone());
        let status = match self.context.as_mut().expect("set above") {
            Context::Ntlm(ntlm) => {
                let (ntlm, handle) = &mut **ntlm;
                accept(ntlm, handle, token, &network)?
            }
            Context::Kerberos(kerberos) => {
                let (kerberos, handle) = &mut **kerberos;
                accept(kerberos, handle, token, &network)?
            }
            Context::Negotiate(negotiate) => {
                let (negotiate, handle) = &mut **negotiate;
                accept(negotiate, handle, token, &network)?
            }
        };
        if status.0 == sspi::SecurityStatus::Ok {
            self.check_kerberos_client()?;
        }
        match status {
            (sspi::SecurityStatus::ContinueNeeded, token) => Ok(Step::Continue(token)),
            (sspi::SecurityStatus::Ok, token) => Ok(Step::Done {
                token,
                session_key: self.session_key()?,
            }),
            (status, _) => anyhow::bail!("authentication ended with {status:?}"),
        }
    }

    /// Refuses a Kerberos client other than the proxy account: a ticket proves who the client is, and
    /// SPNEGO compares it with the identities of the acceptor only when it exchanges a `mechListMIC`.
    fn check_kerberos_client(&self) -> anyhow::Result<()> {
        let client = match self.context.as_ref().expect("established") {
            Context::Ntlm(_) => return Ok(()),
            Context::Kerberos(kerberos) => kerberos.0.client_principal(),
            Context::Negotiate(negotiate) => match negotiate.0.negotiated_protocol() {
                sspi::NegotiatedProtocol::Kerberos(_) => negotiate.0.client_principal(),
                _ => return Ok(()),
            },
        };
        let client = client.context("a Kerberos client without a name")?.to_string();
        anyhow::ensure!(
            self.kdc.as_ref().is_some_and(|kdc| kdc.is_proxy_principal(&client)),
            "the Kerberos client {client} is not the proxy account"
        );
        Ok(())
    }

    fn session_key(&mut self) -> anyhow::Result<Vec<u8>> {
        use secrecy::ExposeSecret as _;
        use sspi::Sspi as _;

        let keys = match self.context.as_mut().expect("established") {
            Context::Ntlm(ntlm) => ntlm.0.query_context_session_key(),
            Context::Kerberos(kerberos) => kerberos.0.query_context_session_key(),
            Context::Negotiate(negotiate) => negotiate.0.query_context_session_key(),
        }
        .context("query the session key")?;
        Ok(keys.session_key.expose_secret().to_vec())
    }

    /// The accounts a SPNEGO client may name: the proxy username, and for `DOMAIN\user` also `user`
    /// alone, since NTLM matches the domain the client gives.
    fn identities(&self) -> anyhow::Result<Vec<sspi::AuthIdentity>> {
        let mut identities = Vec::new();
        if let Some((_, user)) = self.identity.username.inner().split_once('\\') {
            identities.push(sspi::AuthIdentity {
                username: sspi::Username::parse(user).context("parse the proxy user name")?,
                password: self.identity.password.clone(),
            });
        }
        identities.push(self.identity.clone());
        Ok(identities)
    }

    /// The proxy username, as the acceptor names the client it authenticated.
    pub(super) fn client_name(&self) -> String {
        self.identity.username.inner().to_owned()
    }

    fn new_context(&self, token: &[u8]) -> anyhow::Result<Context> {
        let ntlm_config = || sspi::ntlm::NtlmConfig::new(COMPUTER_NAME.to_owned());
        if token.starts_with(b"NTLMSSP\0") {
            let mut ntlm = sspi::Ntlm::with_config(ntlm_config());
            let handle = inbound(&mut ntlm, &self.identity)?;
            return Ok(Context::Ntlm(Box::new((ntlm, handle))));
        }
        if is_initial_kerberos_token(token) {
            let kdc = self
                .kdc
                .as_ref()
                .context("Kerberos needs the session's synthetic KDC")?;
            let sspi::KerberosServerConfig {
                kerberos_config,
                server_properties,
            } = kdc.server_kerberos_config(([127, 0, 0, 1], 0).into())?;
            let mut kerberos = sspi::Kerberos::new_server_from_config(kerberos_config, server_properties)
                .context("Kerberos acceptor")?;
            let handle = inbound(&mut kerberos, &sspi::Credentials::AuthIdentity(self.identity.clone()))?;
            return Ok(Context::Kerberos(Box::new((kerberos, handle))));
        }
        // SPNEGO: Kerberos with tickets from the session's synthetic KDC when there is one, NTLM
        // otherwise.
        let config = match &self.kdc {
            Some(kdc) => sspi::NegotiateConfig::new(
                Box::new(kdc.server_kerberos_config(([127, 0, 0, 1], 0).into())?),
                None,
                COMPUTER_NAME.to_owned(),
            ),
            None => sspi::NegotiateConfig::new(
                Box::new(ntlm_config()),
                Some("ntlm,!kerberos".to_owned()),
                COMPUTER_NAME.to_owned(),
            ),
        };
        let identities = self.identities()?;
        // The credentials handle carries the first account, as for ironsmb-server's acceptor.
        let first = sspi::Credentials::AuthIdentity(identities[0].clone());
        let mut negotiate = sspi::Negotiate::new_server(config, identities).context("SPNEGO acceptor")?;
        let handle = inbound(&mut negotiate, &first)?;
        Ok(Context::Negotiate(Box::new((negotiate, handle))))
    }
}

/// Whether `token` is a Kerberos initial context token rather than SPNEGO or NTLM.
fn is_initial_kerberos_token(token: &[u8]) -> bool {
    let [0x60, length, rest @ ..] = token else {
        return false;
    };
    // DER length: short form, or long form with that many length octets after it.
    let skip = if *length < 0x80 { 0 } else { usize::from(length & 0x7f) };
    rest.get(skip..).is_some_and(|rest| rest.starts_with(KRB5_MECH_OID))
}

fn inbound<S: sspi::Sspi>(context: &mut S, auth_data: &S::AuthenticationData) -> anyhow::Result<S::CredentialsHandle> {
    Ok(context
        .acquire_credentials_handle()
        .with_credential_use(sspi::CredentialUse::Inbound)
        .with_auth_data(auth_data)
        .execute(context)
        .context("acquire the acceptor's credentials")?
        .credentials_handle)
}

/// The acceptor's KDC traffic, which goes to the session's synthetic KDC only.
pub(super) struct InProcessKdc(pub(super) Option<Arc<CredentialInjectionKdc>>);

impl sspi::network_client::NetworkClient for InProcessKdc {
    fn send(&self, request: &sspi::generator::NetworkRequest) -> sspi::Result<Vec<u8>> {
        let error = |message: String| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message);
        let kdc = self
            .0
            .as_ref()
            .ok_or_else(|| error("no KDC for this session".to_owned()))?;
        match kdc.intercept_network_request(request) {
            Ok(CredentialInjectionKdcInterception::Intercepted(reply)) => Ok(reply),
            Ok(CredentialInjectionKdcInterception::NotInjectionRequest) => Err(error(
                "the acceptor asked for another KDC than the session's".to_owned(),
            )),
            Ok(CredentialInjectionKdcInterception::NotInjectionRealm(mismatch)) => Err(error(mismatch.to_string())),
            Err(e) => Err(error(format!("{e:#}"))),
        }
    }
}

/// One `AcceptSecurityContext` round: the status and the token to send.
fn accept<S: sspi::Sspi>(
    context: &mut S,
    handle: &mut S::CredentialsHandle,
    token: &[u8],
    network: &InProcessKdc,
) -> anyhow::Result<(sspi::SecurityStatus, Vec<u8>)> {
    let mut input = [sspi::SecurityBuffer::new(token.to_vec(), sspi::BufferType::Token)];
    let mut output = [sspi::SecurityBuffer::new(Vec::new(), sspi::BufferType::Token)];
    let builder = context
        .accept_security_context()
        .with_credentials_handle(handle)
        .with_context_requirements(sspi::ServerRequestFlags::ALLOCATE_MEMORY)
        .with_target_data_representation(sspi::DataRepresentation::Native)
        .with_input(&mut input)
        .with_output(&mut output);
    let mut status = context
        .accept_security_context_impl(builder)?
        .resolve_with_client(network)?
        .status;
    if matches!(
        status,
        sspi::SecurityStatus::CompleteAndContinue | sspi::SecurityStatus::CompleteNeeded
    ) {
        let completed = context.complete_auth_token(&mut output)?;
        status = if status == sspi::SecurityStatus::CompleteAndContinue {
            sspi::SecurityStatus::ContinueNeeded
        } else {
            completed
        };
    }
    Ok((status, core::mem::take(&mut output[0].buffer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_spnego_token_is_an_error_rather_than_a_panic() {
        let mut acceptor = ProxyCredentialAcceptor::new("proxy", "secret", None).expect("acceptor");

        assert!(acceptor.step(&[0x60, 0x03, 0x02, 0x01, 0x00]).is_err());
    }

    /// Whether a client with a ticket of `principal` is accepted, with or without SPNEGO around it.
    fn accepts(session: &super::super::session_kdc::SessionKdc, principal: &str, with_spnego: bool) -> bool {
        use super::super::session_kdc::testing::{PASSWORD, PROXY_PRINCIPAL};

        let kdc = session.kdc_of(principal);
        let config = sspi::KerberosConfig::new(
            sspi::KdcResolution::KdcUrl(Some(kdc.url_for_test())),
            "client".to_owned(),
        );
        let identity = sspi::Credentials::AuthIdentity(sspi::AuthIdentity {
            username: sspi::Username::parse(principal).expect("username"),
            password: PASSWORD.to_owned().into(),
        });
        let network = InProcessKdc(Some(kdc));
        let mut acceptor =
            ProxyCredentialAcceptor::new(PROXY_PRINCIPAL, PASSWORD, Some(session.kdc())).expect("acceptor");
        if with_spnego {
            let client = sspi::Negotiate::new_client(sspi::NegotiateConfig::new(
                Box::new(config),
                Some("kerberos,!ntlm".to_owned()),
                "client".to_owned(),
            ));
            log_in(client.expect("client"), &identity, &network, &mut acceptor)
        } else {
            let client = sspi::Kerberos::new_client_from_config(config).expect("client");
            log_in(client, &identity, &network, &mut acceptor)
        }
    }

    fn log_in<S: sspi::Sspi + sspi::SspiImpl<AuthenticationData = sspi::Credentials>>(
        mut client: S,
        identity: &sspi::Credentials,
        network: &InProcessKdc,
        acceptor: &mut ProxyCredentialAcceptor,
    ) -> bool {
        let mut handle = client
            .acquire_credentials_handle()
            .with_credential_use(sspi::CredentialUse::Outbound)
            .with_auth_data(identity)
            .execute(&mut client)
            .expect("client credentials")
            .credentials_handle;
        let mut from_gateway = Vec::new();
        for _ in 0..6 {
            let mut input = [sspi::SecurityBuffer::new(from_gateway, sspi::BufferType::Token)];
            let mut output = [sspi::SecurityBuffer::new(Vec::new(), sspi::BufferType::Token)];
            let mut builder = client
                .initialize_security_context()
                .with_credentials_handle(&mut handle)
                .with_context_requirements(
                    sspi::ClientRequestFlags::ALLOCATE_MEMORY | sspi::ClientRequestFlags::MUTUAL_AUTH,
                )
                .with_target_data_representation(sspi::DataRepresentation::Native)
                .with_target_name("cifs/target.example")
                .with_input(&mut input)
                .with_output(&mut output);
            client
                .initialize_security_context_impl(&mut builder)
                .expect("client step")
                .resolve_with_client(network)
                .expect("client step");
            match acceptor.step(&output[0].buffer) {
                Ok(Step::Continue(token)) => from_gateway = token,
                Ok(Step::Done { .. }) => return true,
                Err(error) => {
                    assert!(
                        error.to_string().contains("is not the proxy account"),
                        "refused for another reason: {error:#}"
                    );
                    return false;
                }
            }
        }
        panic!("the login did not end");
    }

    #[test]
    fn a_kerberos_client_of_another_realm_is_not_the_proxy_account() {
        use super::super::session_kdc::testing::{NAMESAKE, PROXY_PRINCIPAL, session_kdc};

        for with_spnego in [false, true] {
            let session = session_kdc("cifs", "target.example");

            assert!(accepts(&session, PROXY_PRINCIPAL, with_spnego), "SPNEGO: {with_spnego}");
            assert!(!accepts(&session, NAMESAKE, with_spnego), "SPNEGO: {with_spnego}");
        }
    }
}
