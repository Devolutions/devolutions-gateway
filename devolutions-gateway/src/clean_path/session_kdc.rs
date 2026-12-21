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
}

/// `<service>/<host>` for `host` as given and in lower case: a client puts the host it was given in
/// the service principal name, and Active Directory compares names regardless of case.
pub(crate) fn host_service_names(service: &str, host: &str) -> Vec<Vec<String>> {
    let mut names = vec![vec![service.to_owned(), host.to_owned()]];
    let lower = host.to_ascii_lowercase();
    if lower != host {
        names.push(vec![service.to_owned(), lower]);
    }
    names
}
