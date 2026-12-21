//! MS-RPC credential injection: the Gateway is the RPC server the client binds to and
//! authenticates to with the provisioned proxy credential; at the client's first call, it binds to
//! the target with the provisioned target credential and makes each call again there.
//!
//! See `docs/CONTRACT.clean-path.md` (`msrpc-injection`).

use std::sync::Arc;

use anyhow::Context as _;
use ironmsrpc_proxy::{AllowAll, reoriginate_streams};
use ironmsrpc_server::{ConnectionConfig, SspiAuthenticator, User};
use ironmsrpc_tokio::connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_tokio::pdu::{AuthLevel, SyntaxId};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use super::credentials::MappedCredentials;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// Whether the Gateway injects credentials into MS-RPC for this application protocol.
pub(super) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(application_protocol, ApplicationProtocol::Known(Protocol::Msrpc))
}

/// The decrypted credentials and target settings of one MS-RPC session.
pub(super) struct MsrpcInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
}

impl MsrpcInjection {
    pub(super) fn from_entry(entry: &ProvisioningEntry) -> anyhow::Result<Self> {
        Ok(Self {
            credentials: MappedCredentials::from_entry(entry)?,
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
        })
    }

    /// The authentication to the target: Negotiate with a KDC, NTLM without.
    fn target_credentials(&self) -> Credentials {
        let mut credentials = Credentials::new(
            self.credentials.target_username.clone(),
            self.credentials.target_password.expose_secret().to_owned(),
        );
        // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
        credentials.package = if self.krb_kdc.is_some() {
            AuthPackage::Negotiate
        } else {
            AuthPackage::Ntlm
        };
        credentials.kdc_url = self.krb_kdc.clone();
        credentials
    }

    /// The account clients authenticate to the Gateway with: the proxy credential, as `user` or
    /// `DOMAIN\user`.
    fn proxy_user(&self) -> User {
        let (username, password) = self.credentials.proxy_credential();
        let (domain, username) = username.split_once('\\').unwrap_or(("", username));
        User::new(username, domain, password)
    }
}

/// Runs the MS-RPC session between `client` and the target reached through `target`.
pub(super) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: MsrpcInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let credentials = injection.target_credentials();
    let spn = format!("host/{}", target_addr.host());
    let binder_for = move |interfaces: &[SyntaxId]| {
        let config = BindConfig::new(interfaces.to_vec())
            .with_ndr64(false)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        ironmsrpc_tokio::sspi_binder(config, &credentials, &spn)
    };

    let clients = SspiAuthenticator::new(COMPUTER_NAME, vec![injection.proxy_user()]);
    drop(injection);
    // A client must authenticate before its calls reach the target, since the Gateway binds to the
    // target with the target credential at the first call; the WebSocket already protects the calls.
    let inbound = ConnectionConfig::new(Vec::new())
        .with_authenticator(Arc::new(clients))
        .with_min_auth_level(AuthLevel::CONNECT);

    reoriginate_streams(client, target, binder_for, inbound, &mut AllowAll)
        .await
        .context("MS-RPC relay")
}
