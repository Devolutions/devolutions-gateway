#[derive(Clone, Copy, Debug)]
pub enum ProxyType {
    Socks4,
    Socks5,
    Socks, // unknown SOCKS version
    Https,
    Http,
}

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub ty: ProxyType,
    pub addr: String,
}

impl ProxyConfig {
    pub fn to_reqwest_url(&self) -> String {
        if let Some(rest) = self.addr.strip_prefix("socks://") {
            return format!("socks5h://{rest}");
        }
        if self.addr.contains("://") {
            return self.addr.clone();
        }
        let scheme = match self.ty {
            ProxyType::Socks4 => "socks4a",
            ProxyType::Socks5 | ProxyType::Socks => "socks5h",
            ProxyType::Http | ProxyType::Https => "http",
        };
        format!("{scheme}://{}", self.addr)
    }
}

#[cfg(feature = "detect-proxy")]
pub fn detect_proxy_for_url(target_url: &str) -> Option<ProxyConfig> {
    let cfg = proxy_cfg::get_proxy_config().ok()??;
    select_proxy_for_url(cfg, target_url)
}

#[cfg(feature = "detect-proxy")]
fn select_proxy_for_url(mut cfg: proxy_cfg::ProxyConfig, target_url: &str) -> Option<ProxyConfig> {
    if bypasses_proxy(&cfg, target_url) {
        return None;
    }

    let target_scheme = target_url
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .unwrap_or_default();

    if target_scheme.eq_ignore_ascii_case("https")
        && let Some(addr) = cfg.proxies.remove("https")
    {
        return Some(ProxyConfig {
            ty: ProxyType::Https,
            addr,
        });
    }

    if target_scheme.eq_ignore_ascii_case("http")
        && let Some(addr) = cfg.proxies.remove("http")
    {
        return Some(ProxyConfig {
            ty: ProxyType::Http,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("socks5").or_else(|| cfg.proxies.remove("socks5h")) {
        return Some(ProxyConfig {
            ty: ProxyType::Socks5,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("socks4").or_else(|| cfg.proxies.remove("socks4a")) {
        return Some(ProxyConfig {
            ty: ProxyType::Socks4,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("socks") {
        return Some(ProxyConfig {
            ty: ProxyType::Socks,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("all").or_else(|| cfg.proxies.remove("*")) {
        return Some(ProxyConfig {
            ty: ProxyType::Http,
            addr,
        });
    }

    None
}

#[cfg(not(feature = "detect-proxy"))]
pub fn detect_proxy_for_url(_target_url: &str) -> Option<ProxyConfig> {
    None
}

#[cfg(feature = "detect-proxy")]
fn bypasses_proxy(cfg: &proxy_cfg::ProxyConfig, target_url: &str) -> bool {
    if !cfg.use_proxy_for_address(target_url) || cfg.whitelist.contains("*") {
        return true;
    }

    let authority = target_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(target_url)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let hostport = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    let host = if let Some(ipv6) = hostport.strip_prefix('[') {
        ipv6.split_once(']').map(|(h, _)| h).unwrap_or(hostport)
    } else {
        hostport.split_once(':').map(|(h, _)| h).unwrap_or(hostport)
    }
    .to_ascii_lowercase();

    cfg.whitelist.iter().any(|pattern| {
        pattern
            .strip_prefix('.')
            .is_some_and(|domain| !domain.is_empty() && (host == domain || host.ends_with(pattern.as_str())))
    })
}

#[cfg(all(test, feature = "detect-proxy"))]
mod tests {
    use super::*;

    // oracle: mutant bare SOCKS proxy addresses use local DNS schemes instead of proxy-side DNS
    #[test]
    fn bare_socks_addresses_use_proxy_dns_schemes() {
        assert_eq!(
            ProxyConfig {
                ty: ProxyType::Socks5,
                addr: "127.0.0.1:1080".to_owned(),
            }
            .to_reqwest_url(),
            "socks5h://127.0.0.1:1080"
        );
        assert_eq!(
            ProxyConfig {
                ty: ProxyType::Socks4,
                addr: "127.0.0.1:1080".to_owned(),
            }
            .to_reqwest_url(),
            "socks4a://127.0.0.1:1080"
        );
    }

    // oracle: mutant wildcard and leading-dot NO_PROXY entries fail to bypass detected proxies
    #[test]
    fn detected_proxy_honors_wildcard_and_domain_suffix_exclusions() {
        let mut wildcard = proxy_cfg::ProxyConfig::default();
        wildcard.proxies.insert("http".to_owned(), "127.0.0.1:8080".to_owned());
        wildcard.whitelist.insert("*".to_owned());
        assert!(select_proxy_for_url(wildcard, "http://mcp.corp.example/mcp").is_none());

        let mut suffix = proxy_cfg::ProxyConfig::default();
        suffix.proxies.insert("https".to_owned(), "127.0.0.1:8080".to_owned());
        suffix.whitelist.insert(".corp.example".to_owned());
        assert!(select_proxy_for_url(suffix.clone(), "https://corp.example/mcp").is_none());
        assert!(select_proxy_for_url(suffix.clone(), "https://api.corp.example:8443/mcp").is_none());
        assert!(select_proxy_for_url(suffix, "https://evilcorp.example/mcp").is_some());
    }
}

#[cfg(feature = "detect-proxy")]
pub fn detect_proxy() -> Option<ProxyConfig> {
    let mut cfg = proxy_cfg::get_proxy_config().ok()??;

    if let Some(addr) = cfg.proxies.remove("socks5").or_else(|| cfg.proxies.remove("socks5h")) {
        return Some(ProxyConfig {
            ty: ProxyType::Socks5,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("socks4").or_else(|| cfg.proxies.remove("socks4a")) {
        return Some(ProxyConfig {
            ty: ProxyType::Socks4,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("socks") {
        return Some(ProxyConfig {
            ty: ProxyType::Socks,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("https") {
        return Some(ProxyConfig {
            ty: ProxyType::Https,
            addr,
        });
    }

    if let Some(addr) = cfg.proxies.remove("http") {
        return Some(ProxyConfig {
            ty: ProxyType::Http,
            addr,
        });
    }

    None
}

#[cfg(not(feature = "detect-proxy"))]
pub fn detect_proxy() -> Option<ProxyConfig> {
    None
}
