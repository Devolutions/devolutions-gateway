//! LDAP StartTLS performed by the Gateway on the target connection.
//!
//! See `docs/CONTRACT.clean-path.md` §security-ldap-starttls and [RFC 4511].
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Largest LDAP message accepted as the StartTLS response.
const MAX_RESPONSE_LEN: usize = 65536;

const START_TLS_OID: &[u8] = b"1.3.6.1.4.1.1466.20037";

/// Message ID of the StartTLS request.
const MESSAGE_ID: u8 = 1;

const TAG_SEQUENCE: u8 = 0x30;
const TAG_INTEGER: u8 = 0x02;
const TAG_ENUMERATED: u8 = 0x0A;
/// `[APPLICATION 23]`, constructed: `ExtendedRequest`.
const TAG_EXTENDED_REQUEST: u8 = 0x77;
/// `[APPLICATION 24]`, constructed: `ExtendedResponse`.
const TAG_EXTENDED_RESPONSE: u8 = 0x78;
/// `[0]`, primitive: `requestName`.
const TAG_REQUEST_NAME: u8 = 0x80;

#[derive(Debug, thiserror::Error)]
pub(crate) enum StartTlsError {
    #[error("StartTLS refused with LDAP result code {0}")]
    Refused(u32),
    #[error("unexpected StartTLS response: {0}")]
    Unexpected(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Sends a StartTLS extended request and waits for its successful response.
///
/// On success, the next bytes on `stream` are the TLS handshake.
pub(crate) async fn start_tls(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<(), StartTlsError> {
    stream.write_all(&start_tls_request()).await?;
    stream.flush().await?;

    let message = read_message(&mut stream).await?;
    check_start_tls_response(&message)
}

/// `LDAPMessage { messageID 1, extendedReq { requestName "1.3.6.1.4.1.1466.20037" } }`.
fn start_tls_request() -> Vec<u8> {
    const OID_LEN: u8 = 22; // START_TLS_OID
    const EXTENDED_REQUEST_LEN: u8 = 2 /* requestName tag and length */ + OID_LEN;
    const MESSAGE_LEN: u8 = 3 /* messageID TLV */ + 2 /* extendedReq tag and length */ + EXTENDED_REQUEST_LEN;

    debug_assert_eq!(START_TLS_OID.len(), usize::from(OID_LEN));

    let mut out = Vec::with_capacity(2 + usize::from(MESSAGE_LEN));
    out.extend_from_slice(&[TAG_SEQUENCE, MESSAGE_LEN]);
    out.extend_from_slice(&[TAG_INTEGER, 1, MESSAGE_ID]);
    out.extend_from_slice(&[TAG_EXTENDED_REQUEST, EXTENDED_REQUEST_LEN]);
    out.extend_from_slice(&[TAG_REQUEST_NAME, OID_LEN]);
    out.extend_from_slice(START_TLS_OID);
    out
}

/// Reads one BER-encoded `LDAPMessage` with a definite length and returns its content octets.
async fn read_message(mut stream: impl AsyncRead + Unpin) -> Result<Vec<u8>, StartTlsError> {
    let tag = stream.read_u8().await?;
    if tag != TAG_SEQUENCE {
        return Err(StartTlsError::Unexpected("not an LDAPMessage"));
    }

    let first = stream.read_u8().await?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7F);
        if !(1..=4).contains(&count) {
            return Err(StartTlsError::Unexpected("unsupported length encoding"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | usize::from(stream.read_u8().await?);
        }
        len
    };

    if !(len <= MAX_RESPONSE_LEN) {
        return Err(StartTlsError::Unexpected("response too large"));
    }

    let mut content = vec![0; len];
    stream.read_exact(&mut content).await?;
    Ok(content)
}

fn check_start_tls_response(message: &[u8]) -> Result<(), StartTlsError> {
    let mut reader = Reader(message);

    let message_id = reader.integer(TAG_INTEGER)?;
    if message_id == 0 {
        return Err(StartTlsError::Unexpected("notice of disconnection"));
    }
    if message_id != u32::from(MESSAGE_ID) {
        return Err(StartTlsError::Unexpected("wrong message ID"));
    }

    let mut response = Reader(reader.tlv(TAG_EXTENDED_RESPONSE)?);
    let result_code = response.integer(TAG_ENUMERATED)?;

    if result_code != 0 {
        return Err(StartTlsError::Refused(result_code));
    }

    Ok(())
}

/// Minimal reader for definite-length BER, enough for the StartTLS response.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn tlv(&mut self, expected_tag: u8) -> Result<&'a [u8], StartTlsError> {
        let [tag, first, rest @ ..] = self.0 else {
            return Err(StartTlsError::Unexpected("truncated"));
        };
        if *tag != expected_tag {
            return Err(StartTlsError::Unexpected("unexpected tag"));
        }

        let (len, rest) = if *first < 0x80 {
            (usize::from(*first), rest)
        } else {
            let count = usize::from(first & 0x7F);
            if !((1..=4).contains(&count) && count <= rest.len()) {
                return Err(StartTlsError::Unexpected("unsupported length encoding"));
            }
            let (len_bytes, rest) = rest.split_at(count);
            let len = len_bytes.iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            (len, rest)
        };

        if !(len <= rest.len()) {
            return Err(StartTlsError::Unexpected("truncated"));
        }

        let (value, rest) = rest.split_at(len);
        self.0 = rest;
        Ok(value)
    }

    fn integer(&mut self, expected_tag: u8) -> Result<u32, StartTlsError> {
        let value = self.tlv(expected_tag)?;
        if !(1..=4).contains(&value.len()) || value[0] & 0x80 != 0 {
            return Err(StartTlsError::Unexpected("unsupported integer"));
        }
        Ok(value.iter().fold(0u32, |acc, b| (acc << 8) | u32::from(*b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: spec RFC 4511 §4.14.1, encoded by hand under ITU-T X.690 §8.1
    #[test]
    fn start_tls_request_encoding() {
        let mut expected = vec![
            0x30, 0x1D, // LDAPMessage, 29 bytes
            0x02, 0x01, 0x01, // messageID 1
            0x77, 0x18, // [APPLICATION 23] ExtendedRequest, 24 bytes
            0x80, 0x16, // [0] requestName, 22 bytes
        ];
        expected.extend_from_slice(b"1.3.6.1.4.1.1466.20037");

        assert_eq!(start_tls_request(), expected);
    }

    // oracle: spec RFC 4511 §4.14.2, encoded by hand under ITU-T X.690 §8.1
    #[tokio::test]
    async fn successful_response_is_accepted() {
        let response = [
            0x30, 0x0C, // LDAPMessage
            0x02, 0x01, 0x01, // messageID 1
            0x78, 0x07, // [APPLICATION 24] ExtendedResponse
            0x0A, 0x01, 0x00, // resultCode success
            0x04, 0x00, // matchedDN ""
            0x04, 0x00, // diagnosticMessage ""
        ];

        let message = read_message(response.as_slice()).await.expect("one message");

        check_start_tls_response(&message).expect("success");
    }

    // oracle: spec RFC 4511 §4.14.2, encoded by hand under ITU-T X.690 §8.1
    #[test]
    fn refused_response_reports_its_result_code() {
        let message = [
            0x02, 0x01, 0x01, // messageID 1
            0x78, 0x07, // [APPLICATION 24] ExtendedResponse
            0x0A, 0x01, 0x02, // resultCode protocolError
            0x04, 0x00, 0x04, 0x00,
        ];

        let error = check_start_tls_response(&message).expect_err("refused");

        assert!(matches!(error, StartTlsError::Refused(2)));
    }

    // oracle: spec RFC 4511 §4.4.1
    #[test]
    fn notice_of_disconnection_is_rejected() {
        let message = [
            0x02, 0x01, 0x00, // messageID 0
            0x78, 0x07, // [APPLICATION 24] ExtendedResponse
            0x0A, 0x01, 0x34, // resultCode unavailable
            0x04, 0x00, 0x04, 0x00,
        ];

        let error = check_start_tls_response(&message).expect_err("notice of disconnection");

        assert!(matches!(error, StartTlsError::Unexpected(_)));
    }
}
