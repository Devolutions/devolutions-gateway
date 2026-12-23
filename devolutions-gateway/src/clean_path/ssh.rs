//! SSH credential injection: the Gateway terminates the client's SSH session, accepts the
//! provisioned proxy credential (its password, or Kerberos as the proxy account) and logs in to the target with the provisioned target credential.
//!
//! See `docs/CONTRACT.clean-path.md` (`ssh-injection`).

use std::io;

use anyhow::Context as _;
use camino::Utf8Path;
use ironssh_pdu::{ChannelRequestKind, ChannelType};
use ironssh_tokio::ChannelId;
use ironssh_tokio::proxy::{AuthAttempt, ChannelExit, ProxyFilter, ProxyStream, ServerConfig, Upstream};
use ironssh_tokio::{AuthMethodKind, Config, Credentials, HostKeyPolicy, KerberosSettings, UserKey};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OnceCell;

use ironssh_connector::KerberosAcceptorSettings;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::credentials::MappedCredentials;
use super::session_kdc::SessionKdc;
use crate::credential_injection::SyntheticKdcRegistry;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// File name of the Gateway's SSH host key in its data directory.
const HOST_KEY_FILE_NAME: &str = "ssh_host_ed25519_key";

/// Software version of the identification line the Gateway sends to SSH clients.
const SOFTWARE_VERSION: &str = "DevolutionsGateway";

/// The service class of the principal SSH clients ask a ticket for.
const SERVICE: &str = "host";

/// Whether the Gateway injects credentials into SSH for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::Ssh | Protocol::Sftp | Protocol::Scp)
    )
}

/// The decrypted credentials and target host key policy of one SSH session.
pub(crate) struct SshInjection {
    credentials: MappedCredentials,
    host_key_policy: HostKeyPolicy,
    /// The session's KDC, which gives the client tickets for the Gateway as `host/<host>`.
    kdc: Option<SessionKdc>,
    target_host: String,
    krb_kdc: Option<String>,
}

impl SshInjection {
    /// The injection of the session `jti` to `target`, the token's destination, whose host the
    /// client names in the service principal it asks a ticket for.
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let credentials = MappedCredentials::from_entry(entry)?;
        // The acceptor checks one service principal, so the KDC issues tickets for that one only.
        let kdc = SessionKdc::checkout(
            entry,
            registry,
            jti,
            &credentials,
            target.host(),
            vec![vec![SERVICE.to_owned(), target.host().to_owned()]],
        )?;

        let host_key_policy = match entry
            .connection_options
            .as_ref()
            .and_then(|options| options.ssh_host_key_sha256())
        {
            Some(fingerprint) => HostKeyPolicy::Sha256Fingerprints(vec![fingerprint.to_vec()]),
            None => HostKeyPolicy::AcceptAny,
        };

        Ok(Self {
            credentials,
            host_key_policy,
            kdc,
            target_host: target.host().to_owned(),
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
        })
    }
}

impl SshInjection {
    /// The login to the target, as the target username: with Kerberos (`gssapi-with-mic`) first
    /// when a KDC is provisioned and the username names a realm (`user@REALM`, or `DOMAIN\user`,
    /// whose domain the KDC takes as its realm), then with the password.
    fn target_config(&self) -> Config {
        let username = &self.credentials.target_username;
        let password = self.credentials.target_password.expose_secret();
        let mut config = Config::new(
            Credentials::password(username.clone(), password.to_owned()),
            self.host_key_policy.clone(),
        );
        let principal = match username.split_once('\\') {
            Some((domain, user)) => Some(format!("{user}@{}", domain.to_uppercase())),
            None => username.contains('@').then(|| username.clone()),
        };
        if let (Some(kdc_url), Some(principal)) = (&self.krb_kdc, principal) {
            config.auth_methods = vec![AuthMethodKind::GssapiWithMic, AuthMethodKind::Password];
            config.kerberos = Some(KerberosSettings {
                principal,
                password: Zeroizing::new(password.to_owned()),
                service_host: self.target_host.clone(),
                kdc_url: Some(kdc_url.clone()),
                client_computer_name: "gateway".to_owned(),
                kdc_proxy_ca_certificate: None,
                kdc_proxy_exclude_system_roots: false,
            });
        }
        config
    }
}

/// The Gateway's SSH host key, loaded from the data directory or generated and saved there on
/// first use.
pub(crate) async fn gateway_host_key() -> anyhow::Result<UserKey> {
    static HOST_KEY: OnceCell<UserKey> = OnceCell::const_new();

    HOST_KEY
        .get_or_try_init(|| async {
            let path = crate::config::get_data_dir().join(HOST_KEY_FILE_NAME);
            tokio::task::spawn_blocking(move || load_or_generate_host_key(&path))
                .await
                .context("host key task")?
        })
        .await
        .cloned()
}

fn load_or_generate_host_key(path: &Utf8Path) -> anyhow::Result<UserKey> {
    match std::fs::read_to_string(path) {
        Ok(pem) => return UserKey::from_openssh(&pem, None).with_context(|| format!("parse SSH host key {path}")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(anyhow::Error::new(error).context(format!("read SSH host key {path}"))),
    }

    let key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).context("generate SSH host key")?;
    let pem = key.to_string().context("encode SSH host key")?;

    if write_private_file_if_absent(path, pem.as_bytes()).with_context(|| format!("write SSH host key {path}"))? {
        info!(%path, "Generated the SSH host key");
        UserKey::from_picky(key).context("load generated SSH host key")
    } else {
        // Another process generated it first: use theirs, so every session presents one key.
        let pem = std::fs::read_to_string(path).with_context(|| format!("read SSH host key {path}"))?;
        UserKey::from_openssh(&pem, None).with_context(|| format!("parse SSH host key {path}"))
    }
}

/// Creates the file at `path`, readable by its owner only on Unix, unless it exists. Returns
/// whether it created it.
///
/// The file appears with all of `contents` or not at all: a reader never sees part of a key, and
/// a crash or a full disk leaves none behind.
fn write_private_file_if_absent(path: &Utf8Path, contents: &[u8]) -> io::Result<bool> {
    use std::io::Write as _;

    let directory = path.parent().filter(|directory| !directory.as_str().is_empty());
    let mut file = tempfile::NamedTempFile::new_in(directory.unwrap_or_else(|| Utf8Path::new(".")))?;
    file.write_all(contents)?;
    file.as_file().sync_all()?;

    match file.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error.error),
    }
}

/// Runs the SSH session between `client` and the target reached through `target`.
pub(crate) async fn relay<C, T>(client: C, target: T, injection: SshInjection, host_key: UserKey) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Send + Unpin,
    T: ProxyStream + 'static,
{
    let mut config = ServerConfig::new(host_key);
    config.software_version = SOFTWARE_VERSION.to_owned();
    config.auth_methods = vec!["password".to_owned()];
    if let Some(kdc) = &injection.kdc {
        config.kerberos = Some(KerberosAcceptorSettings::new(
            injection.target_host.clone(),
            Zeroizing::new(kdc.acceptor_key()),
        ));
        config.auth_methods.insert(0, "gssapi-with-mic".to_owned());
    }

    let filter = InjectionFilter {
        injection,
        target: Some(Box::new(target)),
    };

    ironssh_tokio::proxy::relay(client, config, filter)
        .await
        .context("SSH relay")
}

struct InjectionFilter {
    injection: SshInjection,
    /// The target connection, until a login spends it.
    target: Option<Box<dyn ProxyStream>>,
}

impl ProxyFilter for InjectionFilter {
    async fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> Option<Upstream> {
        let injection = &self.injection;

        let proven = match attempt {
            AuthAttempt::Password(password) => injection.credentials.is_proxy_credential(user, password),
            // A ticket proves who the client is, not that it is the proxy account.
            AuthAttempt::GssapiWithMic { principal } => injection
                .kdc
                .as_ref()
                .is_some_and(|kdc| kdc.is_proxy_principal(principal)),
            attempt => {
                debug!(
                    method = attempt.method(),
                    "Refused an SSH login method other than password or Kerberos"
                );
                return None;
            }
        };
        if !proven {
            debug!(
                method = attempt.method(),
                "Refused an SSH login with a credential other than the proxy credential"
            );
            return None;
        }

        let Some(target) = self.target.take() else {
            debug!("Refused an SSH login after the target connection was spent");
            return None;
        };

        Some(Upstream::new(target, injection.target_config()))
    }

    fn upstream_login_failed(&mut self, reason: &str) {
        warn!(reason, "The target refused the injected SSH login");
    }

    fn channel_opened(&mut self, channel: ChannelId, channel_type: &ChannelType) {
        info!(
            channel = channel.0,
            channel_type = channel_type.name(),
            "SSH channel opened"
        );
    }

    fn channel_request(&mut self, channel: ChannelId, request: &ChannelRequestKind) -> bool {
        match request {
            ChannelRequestKind::Exec { command } => info!(channel = channel.0, command, "SSH command"),
            ChannelRequestKind::Subsystem { name } => info!(channel = channel.0, subsystem = name, "SSH subsystem"),
            ChannelRequestKind::Shell => info!(channel = channel.0, "SSH shell"),
            request => debug!(channel = channel.0, request = request.name(), "SSH channel request"),
        }
        true
    }

    fn channel_exit(&mut self, channel: ChannelId, exit: &ChannelExit) {
        match exit {
            ChannelExit::Status(status) => info!(channel = channel.0, status, "SSH command exited"),
            ChannelExit::Signal { signal, .. } => info!(channel = channel.0, signal, "SSH command killed by a signal"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_first_sessions_all_load_one_complete_host_key() {
        const SESSIONS: usize = 8;

        for _ in 0..20 {
            let directory = tempfile::tempdir().expect("temporary directory");
            let path = Utf8Path::from_path(directory.path())
                .expect("UTF-8 path")
                .join(HOST_KEY_FILE_NAME);
            let barrier = std::sync::Barrier::new(SESSIONS);

            std::thread::scope(|scope| {
                let sessions: Vec<_> = (0..SESSIONS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            load_or_generate_host_key(&path).map(drop)
                        })
                    })
                    .collect();
                for session in sessions {
                    session.join().expect("no panic").expect("a complete host key");
                }
            });
        }
    }

    #[tokio::test]
    async fn a_kerberos_client_of_another_realm_is_not_the_proxy_account() {
        use super::super::session_kdc::testing::{NAMESAKE, PASSWORD, PROXY_PRINCIPAL, is_reached, serve, session_kdc};

        for (principal, is_accepted) in [(PROXY_PRINCIPAL, true), (NAMESAKE, false)] {
            let directory = tempfile::tempdir().expect("temporary directory");
            let path = Utf8Path::from_path(directory.path()).expect("UTF-8 path").join("key");
            let kdc = session_kdc(SERVICE, "target.example");
            let kdc_url = serve(kdc.kdc_of(principal)).await;
            let injection = SshInjection {
                credentials: MappedCredentials::for_test(PROXY_PRINCIPAL, PASSWORD),
                host_key_policy: HostKeyPolicy::AcceptAny,
                kdc: Some(kdc),
                target_host: "target.example".to_owned(),
                krb_kdc: None,
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (target, gateway_target) = tokio::io::duplex(64 * 1024);
            let host_key = load_or_generate_host_key(&path).expect("host key");
            tokio::spawn(relay(gateway, gateway_target, injection, host_key));

            let mut config = Config::new(Credentials::password("proxy-user", ""), HostKeyPolicy::AcceptAny);
            config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
            config.kerberos = Some(KerberosSettings {
                principal: principal.to_owned(),
                password: Zeroizing::new(PASSWORD.to_owned()),
                service_host: "target.example".to_owned(),
                kdc_url: Some(kdc_url),
                client_computer_name: "client".to_owned(),
                kdc_proxy_ca_certificate: None,
                kdc_proxy_exclude_system_roots: false,
            });
            let login = tokio::spawn(ironssh_tokio::Client::connect_stream(client, config));

            assert_eq!(is_reached(target).await, is_accepted, "{principal}");
            let error = login.await.expect("no panic").expect_err("no target to log in to");
            assert!(error.to_string().contains("authentication failed"), "{error}");
        }
    }
}
