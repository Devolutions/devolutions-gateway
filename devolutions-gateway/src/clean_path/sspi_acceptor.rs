//! Windows authentication of a client to the Gateway with the provisioned proxy credential: the
//! Gateway is the NTLM acceptor, as for RDP credential injection, for protocols that carry SSPI
//! tokens (raw NTLM, or SPNEGO that selects NTLM).

use anyhow::Context as _;
use ironrdp_connector::sspi;

/// The NetBIOS name the Gateway gives itself in NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// What the acceptor answers to one client token.
pub(super) enum Step {
    /// Send this token to the client and wait for its next one.
    Continue(Vec<u8>),
    /// The client proved the proxy credential.
    Done,
}

enum Context {
    Ntlm(Box<(sspi::Ntlm, <sspi::Ntlm as sspi::SspiImpl>::CredentialsHandle)>),
    Negotiate(Box<(sspi::Negotiate, <sspi::Negotiate as sspi::SspiImpl>::CredentialsHandle)>),
}

/// Accepts one client's SSPI exchange against the proxy credential.
pub(super) struct ProxyCredentialAcceptor {
    identity: sspi::AuthIdentity,
    context: Option<Context>,
}

impl ProxyCredentialAcceptor {
    /// `username` is the proxy username (`user`, `DOMAIN\user` or `user@realm`).
    pub(super) fn new(username: &str, password: &str) -> anyhow::Result<Self> {
        let username = sspi::Username::parse(username).context("parse the proxy username")?;
        Ok(Self {
            identity: sspi::AuthIdentity {
                username,
                password: password.to_owned().into(),
            },
            context: None,
        })
    }

    /// Runs one round of the exchange with the client's `token`: an NTLM message, or a SPNEGO
    /// token whose mechanism is NTLM.
    pub(super) fn step(&mut self, token: &[u8]) -> anyhow::Result<Step> {
        if self.context.is_none() {
            self.context = Some(self.new_context(token)?);
        }
        let status = match self.context.as_mut().expect("set above") {
            Context::Ntlm(ntlm) => {
                let (ntlm, handle) = &mut **ntlm;
                accept(ntlm, handle, token)?
            }
            Context::Negotiate(negotiate) => {
                let (negotiate, handle) = &mut **negotiate;
                accept(negotiate, handle, token)?
            }
        };
        match status {
            (sspi::SecurityStatus::ContinueNeeded, token) => Ok(Step::Continue(token)),
            (sspi::SecurityStatus::Ok, _) => Ok(Step::Done),
            (status, _) => anyhow::bail!("authentication ended with {status:?}"),
        }
    }

    fn new_context(&self, token: &[u8]) -> anyhow::Result<Context> {
        let ntlm_config = || sspi::ntlm::NtlmConfig::new(COMPUTER_NAME.to_owned());
        if token.starts_with(b"NTLMSSP\0") {
            let mut ntlm = sspi::Ntlm::with_config(ntlm_config());
            let handle = inbound(&mut ntlm, &self.identity)?;
            return Ok(Context::Ntlm(Box::new((ntlm, handle))));
        }
        // SPNEGO: NTLM only, since Kerberos tickets for the Gateway come from a KDC that issues them
        // for this protocol's service, which is not available.
        let config = sspi::NegotiateConfig::new(
            Box::new(ntlm_config()),
            Some("ntlm,!kerberos".to_owned()),
            COMPUTER_NAME.to_owned(),
        );
        let mut negotiate =
            sspi::Negotiate::new_server(config, vec![self.identity.clone()]).context("SPNEGO acceptor")?;
        let handle = inbound(&mut negotiate, &sspi::Credentials::AuthIdentity(self.identity.clone()))?;
        Ok(Context::Negotiate(Box::new((negotiate, handle))))
    }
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

/// One `AcceptSecurityContext` round: the status and the token to send.
fn accept<S: sspi::Sspi>(
    context: &mut S,
    handle: &mut S::CredentialsHandle,
    token: &[u8],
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
        .resolve_to_result()?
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
