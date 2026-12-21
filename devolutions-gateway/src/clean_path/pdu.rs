//! Request and response PDUs of the clean path handshake.
//!
//! See `docs/CONTRACT.clean-path.md` §framing, §request and §response.

use std::io;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// The only protocol version.
pub const VERSION: u32 = 1;

/// Largest request body, after the length prefix.
pub const MAX_REQUEST_LEN: u32 = 65536;

/// Largest response body, after the length prefix.
pub const MAX_RESPONSE_LEN: usize = 1048576;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Security {
    None,
    Tls,
    LdapStarttls,
    TdsPrelogin,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Request {
    pub version: u32,
    pub token: String,
    pub security: Security,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "base64_opt")]
    pub tds_prelogin: Option<Vec<u8>>,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Response {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "base64_vec_opt")]
    pub server_cert_chain: Option<Vec<Vec<u8>>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "base64_opt")]
    pub tds_prelogin_response: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_injection: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "base64_opt")]
    pub ssh_host_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ErrorInfo {
    pub kind: ErrorKind,
    pub code: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorKind {
    Http,
    Wsa,
    TlsAlert,
}

impl Response {
    pub fn error(kind: ErrorKind, code: u32, message: Option<String>) -> Self {
        Self {
            version: VERSION,
            error: Some(ErrorInfo { kind, code, message }),
            ..Self::default()
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReadRequestError {
    #[error("request of {0} bytes exceeds the limit")]
    TooLarge(u32),
    #[error("malformed request")]
    Malformed(#[source] anyhow::Error),
    #[error("failed to read the request")]
    Io(#[from] io::Error),
}

/// Reads exactly one request PDU, leaving any following bytes unread in `stream`.
pub async fn read_request(mut stream: impl AsyncRead + Unpin) -> Result<Request, ReadRequestError> {
    let len = stream.read_u32().await?;

    if !(len <= MAX_REQUEST_LEN) {
        return Err(ReadRequestError::TooLarge(len));
    }

    let mut body = vec![0; usize::try_from(len).expect("INVARIANT: len <= MAX_REQUEST_LEN fits in usize")];
    stream.read_exact(&mut body).await?;

    let request: Request = serde_json::from_slice(&body).map_err(|e| ReadRequestError::Malformed(e.into()))?;

    if request.version != VERSION {
        return Err(ReadRequestError::Malformed(anyhow::anyhow!(
            "unsupported version {}",
            request.version
        )));
    }

    match (request.security, request.tds_prelogin.is_some()) {
        (Security::TdsPrelogin, false) => Err(ReadRequestError::Malformed(anyhow::anyhow!(
            "tds_prelogin is required with the tds-prelogin security mode"
        ))),
        (Security::None | Security::Tls | Security::LdapStarttls, true) => Err(ReadRequestError::Malformed(
            anyhow::anyhow!("tds_prelogin is only allowed with the tds-prelogin security mode"),
        )),
        _ => Ok(request),
    }
}

/// Writes one PDU and flushes `stream`.
pub async fn write_pdu(mut stream: impl AsyncWrite + Unpin, pdu: &impl serde::Serialize) -> anyhow::Result<()> {
    let body = serde_json::to_vec(pdu)?;
    anyhow::ensure!(body.len() <= MAX_RESPONSE_LEN, "PDU too large");
    let len = u32::try_from(body.len()).expect("INVARIANT: body.len() <= MAX_RESPONSE_LEN fits in u32");
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

mod base64_opt {
    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
        let value: Option<String> = serde::Deserialize::deserialize(deserializer)?;
        value
            .map(|s| base64::engine::general_purpose::STANDARD.decode(s))
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

mod base64_vec_opt {
    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(
        value: &Option<Vec<Vec<u8>>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;

        match value {
            Some(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&base64::engine::general_purpose::STANDARD.encode(item))?;
                }
                seq.end()
            }
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<Vec<u8>>>, D::Error> {
        let value: Option<Vec<String>> = serde::Deserialize::deserialize(deserializer)?;
        value
            .map(|items| {
                items
                    .into_iter()
                    .map(|s| base64::engine::general_purpose::STANDARD.decode(s))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "allowed in tests")]

    use super::*;

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    // oracle: contract docs/CONTRACT.clean-path.md §framing
    #[tokio::test]
    async fn bytes_after_the_request_stay_unread() {
        let mut input = framed(br#"{"version":1,"token":"t","security":"tls","alpn":["tds/8.0"]}"#);
        input.extend_from_slice(b"first protocol bytes");
        let mut reader = input.as_slice();

        let request = read_request(&mut reader).await.expect("valid request");

        assert_eq!(request.security, Security::Tls);
        assert_eq!(request.alpn, ["tds/8.0"]);
        assert_eq!(reader, b"first protocol bytes");
    }

    // oracle: contract docs/CONTRACT.clean-path.md §framing
    #[tokio::test]
    async fn oversized_request_is_rejected_before_its_body() {
        let input = (MAX_REQUEST_LEN + 1).to_be_bytes();

        let error = read_request(input.as_slice()).await.expect_err("oversized");

        assert!(matches!(error, ReadRequestError::TooLarge(_)));
    }

    // oracle: contract docs/CONTRACT.clean-path.md §request
    #[rstest::rstest]
    #[case::unknown_version(r#"{"version":2,"token":"t","security":"none"}"#)]
    #[case::unknown_security(r#"{"version":1,"token":"t","security":"ssl"}"#)]
    #[case::missing_token(r#"{"version":1,"security":"none"}"#)]
    #[case::tds_without_prelogin(r#"{"version":1,"token":"t","security":"tds-prelogin"}"#)]
    #[case::prelogin_without_tds(r#"{"version":1,"token":"t","security":"tls","tds_prelogin":"EgE="}"#)]
    #[tokio::test]
    async fn malformed_request_is_rejected(#[case] body: &str) {
        let input = framed(body.as_bytes());

        let error = read_request(input.as_slice()).await.expect_err("malformed");

        assert!(matches!(error, ReadRequestError::Malformed(_)));
    }

    // oracle: contract docs/CONTRACT.clean-path.md §response
    #[test]
    fn error_response_has_only_version_and_error() {
        let response = Response::error(ErrorKind::TlsAlert, 40, None);

        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            serde_json::json!({ "version": 1, "error": { "kind": "tls-alert", "code": 40 } })
        );
    }
}
