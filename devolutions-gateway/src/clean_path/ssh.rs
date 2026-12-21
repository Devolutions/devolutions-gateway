//! SSH credential injection: the Gateway terminates the client's SSH session, accepts the
//! provisioned proxy credential and logs in to the target with the provisioned target credential.
//!
//! See `docs/CONTRACT.clean-path.md` (`ssh-injection`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::Context as _;
use camino::Utf8Path;
use ironssh_pdu::{ChannelRequestKind, ChannelType};
use ironssh_tokio::ChannelId;
use ironssh_tokio::proxy::{AuthAttempt, ChannelExit, ProxyFilter, ProxyStream, ServerConfig, Upstream};
use ironssh_tokio::{Config, Credentials, HostKeyPolicy, UserKey};
use secrecy::{ExposeSecret as _, SecretString};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OnceCell;

use crate::provisioning::ProvisioningEntry;
use crate::token::{ApplicationProtocol, Protocol};

/// File name of the Gateway's SSH host key in its data directory.
const HOST_KEY_FILE_NAME: &str = "ssh_host_ed25519_key";

/// Software version of the identification line the Gateway sends to SSH clients.
const SOFTWARE_VERSION: &str = "DevolutionsGateway";

/// Whether the Gateway injects credentials into SSH for this application protocol.
pub(super) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::Ssh | Protocol::Sftp | Protocol::Scp)
    )
}

/// The decrypted credentials and target host key policy of one SSH session.
pub(super) struct SshInjection {
    proxy_username: String,
    proxy_password: SecretString,
    target_username: String,
    target_password: SecretString,
    host_key_policy: HostKeyPolicy,
}

impl SshInjection {
    pub(super) fn from_entry(entry: &ProvisioningEntry) -> anyhow::Result<Self> {
        let mapping = entry
            .mapping
            .as_ref()
            .context("provisioned entry has no credential mapping")?;

        let (proxy_username, proxy_password) = mapping.proxy.decrypt_password().context("decrypt proxy credential")?;
        let (target_username, target_password) =
            mapping.target.decrypt_password().context("decrypt target credential")?;

        let host_key_policy = match entry
            .connection_options
            .as_ref()
            .and_then(|options| options.ssh_host_key_sha256())
        {
            Some(fingerprint) => HostKeyPolicy::Sha256Fingerprints(vec![fingerprint.to_vec()]),
            None => HostKeyPolicy::AcceptAny,
        };

        Ok(Self {
            proxy_username,
            proxy_password,
            target_username,
            target_password,
            host_key_policy,
        })
    }
}

/// The Gateway's SSH host key, loaded from the data directory or generated and saved there on
/// first use.
pub(super) async fn gateway_host_key() -> anyhow::Result<UserKey> {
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

    match create_private_file(path) {
        Ok(mut file) => {
            use std::io::Write as _;
            file.write_all(pem.as_bytes())
                .with_context(|| format!("write SSH host key {path}"))?;
            info!(%path, "Generated the SSH host key");
            UserKey::from_picky(key).context("load generated SSH host key")
        }
        // Another process generated it first: use theirs, so every session presents one key.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let pem = std::fs::read_to_string(path).with_context(|| format!("read SSH host key {path}"))?;
            UserKey::from_openssh(&pem, None).with_context(|| format!("parse SSH host key {path}"))
        }
        Err(error) => Err(anyhow::Error::new(error).context(format!("create SSH host key {path}"))),
    }
}

fn create_private_file(path: &Utf8Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    options.open(path)
}

/// Runs the SSH session between `client` and the target reached through `target`.
pub(super) async fn relay<C, T>(client: C, target: T, injection: SshInjection, host_key: UserKey) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Send + Unpin,
    T: ProxyStream + 'static,
{
    let mut config = ServerConfig::new(host_key);
    config.software_version = SOFTWARE_VERSION.to_owned();
    config.auth_methods = vec!["password".to_owned()];

    let filter = InjectionFilter {
        injection,
        target: Some(Box::new(target)),
    };

    // The relay writes without flushing, which a buffered transport such as the WebSocket holds back.
    ironssh_tokio::proxy::relay(FlushOnWrite::new(client), config, filter)
        .await
        .context("SSH relay")
}

/// A stream whose writes complete only once flushed, for a writer that never flushes.
struct FlushOnWrite<S> {
    inner: S,
    /// Bytes the inner stream took whose flush is not done yet.
    unflushed: Option<usize>,
}

impl<S> FlushOnWrite<S> {
    fn new(inner: S) -> Self {
        Self { inner, unflushed: None }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FlushOnWrite<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FlushOnWrite<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // UNTESTED: a write that waits on its flush reports the count the inner stream took, without
        // writing again, when the caller polls again with the same buffer as `AsyncWriteExt::write_all` does.
        // Check that the relay still writes through `write_all` when changing it.
        let written = match self.unflushed {
            Some(written) => written,
            None => {
                let written = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
                self.unflushed = Some(written);
                written
            }
        };
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.unflushed = None;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct InjectionFilter {
    injection: SshInjection,
    /// The target connection, until a login spends it.
    target: Option<Box<dyn ProxyStream>>,
}

impl ProxyFilter for InjectionFilter {
    async fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> Option<Upstream> {
        let AuthAttempt::Password(password) = attempt else {
            debug!(
                method = attempt.method(),
                "Refused an SSH login method other than password"
            );
            return None;
        };

        let injection = &self.injection;
        let user_matches = user.as_bytes().ct_eq(injection.proxy_username.as_bytes());
        let password_matches = password
            .as_bytes()
            .ct_eq(injection.proxy_password.expose_secret().as_bytes());

        if !bool::from(user_matches & password_matches) {
            debug!("Refused an SSH login with a credential other than the proxy credential");
            return None;
        }

        let Some(target) = self.target.take() else {
            debug!("Refused an SSH login after the target connection was spent");
            return None;
        };

        let credentials = Credentials::password(
            injection.target_username.clone(),
            injection.target_password.expose_secret().to_owned(),
        );

        Some(Upstream::new(
            target,
            Config::new(credentials, injection.host_key_policy.clone()),
        ))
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
