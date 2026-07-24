use serde::{Deserialize as _, de};

use crate::target_addr::TargetAddr;

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TargetConnectionOptions {
    #[serde(default, deserialize_with = "deserialize_optional_krb_kdc")]
    pub(crate) krb_kdc: Option<TargetAddr>,
}

pub(crate) fn is_supported_krb_kdc_scheme(scheme: &str) -> bool {
    matches!(scheme, "tcp" | "udp")
}

fn deserialize_optional_krb_kdc<'de, D>(deserializer: D) -> Result<Option<TargetAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let krb_kdc = Option::<TargetAddr>::deserialize(deserializer)?;

    if let Some(krb_kdc) = &krb_kdc
        && !is_supported_krb_kdc_scheme(krb_kdc.scheme())
    {
        return Err(de::Error::custom(format!(
            "unsupported KDC protocol: {}",
            krb_kdc.scheme()
        )));
    }

    Ok(krb_kdc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_supported_kdc_protocols() {
        for krb_kdc in ["tcp://dc.example.com:88", "udp://dc.example.com:88"] {
            let options: TargetConnectionOptions = serde_json::from_value(serde_json::json!({
                "krb_kdc": krb_kdc,
            }))
            .expect("supported KDC protocol should deserialize");

            assert_eq!(
                options.krb_kdc.expect("KDC address should be present").as_str(),
                krb_kdc
            );
        }
    }

    #[test]
    fn rejects_unsupported_kdc_protocol() {
        let error = serde_json::from_value::<TargetConnectionOptions>(serde_json::json!({
            "krb_kdc": "https://dc.example.com:443",
        }))
        .expect_err("unsupported KDC protocol should be rejected");

        assert!(error.to_string().contains("unsupported KDC protocol: https"));
    }
}
