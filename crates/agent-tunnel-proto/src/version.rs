/// ALPN protocol identifier used by the current QUIC agent tunnel runtime.
pub const ALPN_PROTOCOL: &[u8] = ALPN_PROTOCOL_V1;

pub const ALPN_PROTOCOL_V1: &[u8] = b"gw-agent-tunnel/1";
pub const ALPN_PROTOCOL_V2: &[u8] = b"gw-agent-tunnel/2";

/// Current protocol version.
pub const CURRENT_PROTOCOL_VERSION: u16 = 1;

/// Protocol version reserved for management messages.
pub const MANAGEMENT_PROTOCOL_VERSION: u16 = 2;

/// Minimum protocol version that is still accepted.
pub const MIN_SUPPORTED_VERSION: u16 = 1;

/// Validate that a received protocol version is within the supported range.
pub fn validate_protocol_version(version: u16) -> Result<(), crate::error::ProtoError> {
    if version < MIN_SUPPORTED_VERSION || CURRENT_PROTOCOL_VERSION < version {
        return Err(crate::error::ProtoError::UnsupportedVersion {
            received: version,
            min: MIN_SUPPORTED_VERSION,
            max: CURRENT_PROTOCOL_VERSION,
        });
    }
    Ok(())
}

pub fn validate_management_protocol_version(version: u16) -> Result<(), crate::error::ProtoError> {
    if version != MANAGEMENT_PROTOCOL_VERSION {
        return Err(crate::error::ProtoError::UnsupportedVersion {
            received: version,
            min: MANAGEMENT_PROTOCOL_VERSION,
            max: MANAGEMENT_PROTOCOL_VERSION,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_current_version() {
        assert!(validate_protocol_version(CURRENT_PROTOCOL_VERSION).is_ok());
    }

    #[test]
    fn reject_zero_version() {
        assert!(validate_protocol_version(0).is_err());
    }

    #[test]
    fn reject_future_version() {
        assert!(validate_protocol_version(CURRENT_PROTOCOL_VERSION + 1).is_err());
    }

    #[test]
    fn management_protocol_uses_distinct_v2_alpn() {
        assert_eq!(MANAGEMENT_PROTOCOL_VERSION, 2);
        assert_eq!(ALPN_PROTOCOL, ALPN_PROTOCOL_V1);
        assert_eq!(ALPN_PROTOCOL_V1, b"gw-agent-tunnel/1");
        assert_eq!(ALPN_PROTOCOL_V2, b"gw-agent-tunnel/2");
        assert_ne!(ALPN_PROTOCOL_V1, ALPN_PROTOCOL_V2);
    }

    #[test]
    fn management_protocol_accepts_only_v2() {
        assert!(validate_management_protocol_version(MANAGEMENT_PROTOCOL_VERSION).is_ok());
        assert!(validate_management_protocol_version(CURRENT_PROTOCOL_VERSION).is_err());
        assert!(validate_management_protocol_version(MANAGEMENT_PROTOCOL_VERSION + 1).is_err());
    }
}
