//! The session's own KDC, through which a client gets Kerberos tickets for the proxy account and
//! for the Gateway as the session's service, as for RDP credential injection.

use std::sync::Arc;

use anyhow::Context as _;
use uuid::Uuid;

use super::credentials::MappedCredentials;
use crate::credential_injection::{CredentialInjectionKdc, SyntheticKdcRegistration, SyntheticKdcRegistry};
use crate::provisioning::ProvisioningEntry;

/// The session's synthetic KDC, published while the connection lasts.
pub(crate) struct SessionKdc {
    kdc: Arc<CredentialInjectionKdc>,
    _registration: SyntheticKdcRegistration,
}

impl SessionKdc {
    /// The KDC of the session `jti`, issuing tickets for `services` (the name components of each
    /// service principal, without the realm), or `None` when the entry is not a checked-out mapping.
    pub(crate) fn checkout(
        entry: &ProvisioningEntry,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        credentials: &MappedCredentials,
        target_host: &str,
        services: Vec<Vec<String>>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(expires_at) = entry.kdc_expires_at else {
            return Ok(None);
        };
        let mapping = entry
            .mapping
            .as_ref()
            .context("provisioned entry has no credential mapping")?;
        let (proxy_username, _) = credentials.proxy_credential();
        let (kdc, registration) = registry.checkout_service_kdc(jti, entry.generation, expires_at, || {
            CredentialInjectionKdc::for_services(jti, target_host.to_owned(), services, proxy_username, &mapping.proxy)
        })?;
        Ok(Some(Self {
            kdc,
            _registration: registration,
        }))
    }

    pub(crate) fn kdc(&self) -> Arc<CredentialInjectionKdc> {
        Arc::clone(&self.kdc)
    }

    /// The key the KDC encrypts service tickets with, for an acceptor that takes the key itself.
    pub(crate) fn acceptor_key(&self) -> Vec<u8> {
        self.kdc.acceptor_key().to_vec()
    }

    /// The realm of the session's service and of the proxy account, for an acceptor that compares the
    /// client with the proxy account itself.
    pub(crate) fn realm(&self) -> &str {
        self.kdc.realm()
    }

    /// Whether `principal` (`user@REALM`, the client of a verified ticket) is the proxy account.
    pub(crate) fn is_proxy_principal(&self, principal: &str) -> bool {
        self.kdc.is_proxy_principal(principal)
    }
}

/// Clients with a ticket for the session's service, of the session's realm and of another one.
#[cfg(test)]
pub(super) mod testing {
    use picky_krb::messages::KdcProxyMessage;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::credential_injection::{CredentialInjectionKdcInterception, CredentialInjectionKdcRequest};

    pub(in super::super) const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";
    /// The same name in another realm.
    pub(in super::super) const NAMESAKE: &str = "proxy-user@OTHER.TEST";
    pub(in super::super) const PASSWORD: &str = "proxy-secret";

    /// The proxy account by its name alone, which the session gives a realm of its own.
    pub(in super::super) const PROXY_NAME: &str = "proxy-user";

    /// The KDC of a session for `service/host`, of which `PROXY_PRINCIPAL` is the proxy account.
    pub(in super::super) fn session_kdc(service: &str, host: &str) -> SessionKdc {
        session_kdc_of(service, host, PROXY_PRINCIPAL)
    }

    /// The KDC of a session for `service/host`, of which `proxy_username` is the proxy account.
    pub(in super::super) fn session_kdc_of(service: &str, host: &str, proxy_username: &str) -> SessionKdc {
        let jti = Uuid::new_v4();
        let services = vec![vec![service.to_owned(), host.to_owned()]];
        let expires_at = time::OffsetDateTime::now_utc() + time::Duration::minutes(5);
        let (kdc, registration) = SyntheticKdcRegistry::new()
            .checkout_service_kdc(jti, 1, expires_at, || {
                Ok(CredentialInjectionKdc::for_test(
                    jti,
                    services,
                    proxy_username,
                    PASSWORD,
                ))
            })
            .expect("KDC");
        SessionKdc {
            kdc,
            _registration: registration,
        }
    }

    impl SessionKdc {
        /// The KDC that gives `principal` tickets for the session's service: the session's own, or
        /// that of another realm which the service trusts.
        pub(in super::super) fn kdc_of(&self, principal: &str) -> Arc<CredentialInjectionKdc> {
            if principal
                .rsplit_once('@')
                .is_some_and(|(_, realm)| realm == self.realm())
            {
                self.kdc()
            } else {
                Arc::new(self.kdc.trusted_realm(principal, PASSWORD))
            }
        }
    }

    /// Serves `kdc` over TCP until the runtime of the test ends; returns its URL.
    pub(in super::super) async fn serve(kdc: Arc<CredentialInjectionKdc>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let length = stream.read_u32().await.expect("length");
                let mut message = length.to_be_bytes().to_vec();
                message.resize(4 + usize::try_from(length).expect("length"), 0);
                stream.read_exact(&mut message[4..]).await.expect("request");
                let request = KdcProxyMessage::from_raw_kerb_message(&message).expect("request");
                let reply = kdc
                    .handle_kdc_proxy_request(CredentialInjectionKdcRequest::from_token(request))
                    .expect("reply");
                let CredentialInjectionKdcInterception::Intercepted(reply) = reply else {
                    panic!("a request for another KDC");
                };
                let reply = KdcProxyMessage::from_raw(&reply).expect("reply");
                stream.write_all(&reply.kerb_message.0.0).await.expect("send the reply");
            }
        });
        format!("tcp://{address}")
    }

    /// Whether anything comes from the Gateway to the `target` before it leaves: the Gateway speaks
    /// to the target only for a client that it accepted.
    pub(in super::super) async fn is_reached(mut target: tokio::io::DuplexStream) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(10), target.read_u8())
            .await
            .expect("the Gateway reaches the target or leaves")
            .is_ok()
    }
}
