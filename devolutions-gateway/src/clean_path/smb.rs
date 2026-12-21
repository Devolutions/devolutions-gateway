//! SMB2/3 credential injection: the Gateway is the file server the client authenticates to with
//! the provisioned proxy credential (NTLM), and authenticates to the target with the provisioned
//! target credential; each request of the client is made again on the Gateway's own session.
//!
//! See `docs/CONTRACT.clean-path.md` (`smb-injection`).

use std::sync::Arc;

use anyhow::Context as _;
use ironsmb_proxy::{AllowAll, InboundConfig, ntlm_users, reoriginate};
use ironsmb_server::User;
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{Client, ClientConfig, Credentials};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use super::credentials::MappedCredentials;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// Whether the Gateway injects credentials into SMB for this application protocol.
pub(super) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(application_protocol, ApplicationProtocol::Known(Protocol::Smb))
}

/// The decrypted credentials and target settings of one SMB session.
pub(super) struct SmbInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
}

impl SmbInjection {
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
        let password = self.credentials.target_password.expose_secret().to_owned();
        Credentials {
            // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
            package: if self.krb_kdc.is_some() {
                SspiPackage::Negotiate
            } else {
                SspiPackage::Ntlm
            },
            backend: SspiBackend::Portable,
            kdc_url: self.krb_kdc.clone(),
            ..Credentials::new(self.credentials.target_username.clone(), password)
        }
    }

    /// The proxy credential as the account clients authenticate to the Gateway with: `user`, or
    /// `DOMAIN\user`, which also accepts `user` alone.
    fn proxy_user(&self) -> User {
        let (username, password) = self.credentials.proxy_credential();
        match username.split_once('\\') {
            Some((domain, user)) => User {
                username: user.to_owned(),
                domain: Some(domain.to_owned()),
                password: password.to_owned(),
            },
            None => User::new(username, password),
        }
    }
}

/// Runs the SMB session between `client` and the target reached through `target`.
pub(super) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: SmbInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Send + 'static,
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    let outbound = Client::connect_stream(target, target_addr.host(), ClientConfig::default())
        .await
        .context("SMB negotiation with the target")?;
    let session = outbound
        .authenticate(&injection.target_credentials())
        .await
        .context("SMB authentication to the target")?;

    let inbound = InboundConfig::new(ntlm_users(vec![injection.proxy_user()], COMPUTER_NAME));
    drop(injection);

    reoriginate(client, session, Arc::new(inbound), AllowAll)
        .await
        .map(drop)
        .context("SMB relay")
}
