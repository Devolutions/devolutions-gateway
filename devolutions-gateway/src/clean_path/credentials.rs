//! The decrypted credential mapping a credential-injecting session works with.

use anyhow::Context as _;
use secrecy::{ExposeSecret as _, SecretString};
use subtle::ConstantTimeEq as _;

use crate::provisioning::ProvisioningEntry;

/// The proxy credential the client logs in to the Gateway with, and the target credential the
/// Gateway logs in to the target with.
pub(super) struct MappedCredentials {
    proxy_username: String,
    proxy_password: SecretString,
    pub(super) target_username: String,
    pub(super) target_password: SecretString,
}

impl MappedCredentials {
    pub(super) fn from_entry(entry: &ProvisioningEntry) -> anyhow::Result<Self> {
        let mapping = entry
            .mapping
            .as_ref()
            .context("provisioned entry has no credential mapping")?;

        let (proxy_username, proxy_password) = mapping.proxy.decrypt_password().context("decrypt proxy credential")?;
        let (target_username, target_password) =
            mapping.target.decrypt_password().context("decrypt target credential")?;

        Ok(Self {
            proxy_username,
            proxy_password,
            target_username,
            target_password,
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(proxy_username: &str, proxy_password: &str) -> Self {
        Self {
            proxy_username: proxy_username.to_owned(),
            proxy_password: SecretString::from(proxy_password.to_owned()),
            target_username: "target".to_owned(),
            target_password: SecretString::from("target".to_owned()),
        }
    }

    /// The proxy credential, for a protocol whose own authentication checks it (NTLM).
    pub(super) fn proxy_credential(&self) -> (&str, &str) {
        (&self.proxy_username, self.proxy_password.expose_secret())
    }

    /// Whether `username` and `password` are the proxy credential, compared in constant time.
    pub(super) fn is_proxy_credential(&self, username: &str, password: &str) -> bool {
        let username_matches = username.as_bytes().ct_eq(self.proxy_username.as_bytes());
        let password_matches = password
            .as_bytes()
            .ct_eq(self.proxy_password.expose_secret().as_bytes());
        bool::from(username_matches & password_matches)
    }
}
