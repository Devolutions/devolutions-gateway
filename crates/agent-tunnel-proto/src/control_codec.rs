//! Wire-format encoding and decoding for [`ControlMessage`] and [`CertRenewalResult`].
//!
//! Kept separate from `control.rs` so the type definitions there can be read as
//! pure data contracts, and every byte-layout decision is collected in one place.

use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use ipnetwork::Ipv4Network;
use uuid::Uuid;

use crate::codec::{self, Decode, Encode};
use crate::control::{
    CertRenewalResult, ControlMessage, DomainAdvertisement, DomainName, ManagementCommandKind, ManagementEventKind,
};
use crate::error::ProtoError;

// Wire format message type tags.
const TAG_ROUTE_ADVERTISE: u8 = 0x01;
const TAG_HEARTBEAT: u8 = 0x02;
const TAG_HEARTBEAT_ACK: u8 = 0x03;
const TAG_CERT_RENEWAL_REQUEST: u8 = 0x04;
const TAG_CERT_RENEWAL_RESPONSE: u8 = 0x05;
const TAG_MANAGEMENT_EVENT: u8 = 0x10;
const TAG_MANAGEMENT_ACK: u8 = 0x11;
const TAG_MANAGEMENT_COMMAND: u8 = 0x12;
const TAG_MANAGEMENT_CANCEL: u8 = 0x13;

// CertRenewalResult sub-tags.
const TAG_CERT_SUCCESS: u8 = 0x00;
const TAG_CERT_ERROR: u8 = 0x01;

impl Encode for ControlMessage {
    fn encode(&self, buf: &mut BytesMut) {
        match self {
            Self::RouteAdvertise {
                protocol_version,
                epoch,
                subnets,
                domains,
            } => {
                buf.put_u8(TAG_ROUTE_ADVERTISE);
                buf.put_u16(*protocol_version);
                buf.put_u64(*epoch);
                encode_subnets(buf, subnets);
                encode_domains(buf, domains);
            }
            Self::Heartbeat {
                protocol_version,
                timestamp_ms,
                active_stream_count,
            } => {
                buf.put_u8(TAG_HEARTBEAT);
                buf.put_u16(*protocol_version);
                buf.put_u64(*timestamp_ms);
                buf.put_u32(*active_stream_count);
            }
            Self::HeartbeatAck {
                protocol_version,
                timestamp_ms,
            } => {
                buf.put_u8(TAG_HEARTBEAT_ACK);
                buf.put_u16(*protocol_version);
                buf.put_u64(*timestamp_ms);
            }
            Self::CertRenewalRequest {
                protocol_version,
                csr_pem,
            } => {
                buf.put_u8(TAG_CERT_RENEWAL_REQUEST);
                buf.put_u16(*protocol_version);
                codec::put_string(buf, csr_pem);
            }
            Self::CertRenewalResponse {
                protocol_version,
                result,
            } => {
                buf.put_u8(TAG_CERT_RENEWAL_RESPONSE);
                buf.put_u16(*protocol_version);
                encode_cert_renewal_result(buf, result);
            }
            Self::ManagementEvent {
                protocol_version,
                message_id,
                kind,
                payload,
            } => {
                buf.put_u8(TAG_MANAGEMENT_EVENT);
                buf.put_u16(*protocol_version);
                put_uuid(buf, message_id);
                buf.put_u8(*kind as u8);
                put_bytes(buf, payload);
            }
            Self::ManagementAck {
                protocol_version,
                message_id,
            } => {
                buf.put_u8(TAG_MANAGEMENT_ACK);
                buf.put_u16(*protocol_version);
                put_uuid(buf, message_id);
            }
            Self::ManagementCommand {
                protocol_version,
                attempt_id,
                kind,
                issued_at_ms,
                expires_at_ms,
                timeout_ms,
                max_output_bytes,
                payload_sha256,
                payload,
            } => {
                buf.put_u8(TAG_MANAGEMENT_COMMAND);
                buf.put_u16(*protocol_version);
                put_uuid(buf, attempt_id);
                buf.put_u8(*kind as u8);
                buf.put_u64(*issued_at_ms);
                buf.put_u64(*expires_at_ms);
                buf.put_u64(*timeout_ms);
                buf.put_u32(*max_output_bytes);
                buf.put_slice(payload_sha256);
                put_bytes(buf, payload);
            }
            Self::ManagementCancel {
                protocol_version,
                attempt_id,
            } => {
                buf.put_u8(TAG_MANAGEMENT_CANCEL);
                buf.put_u16(*protocol_version);
                put_uuid(buf, attempt_id);
            }
        }
    }
}

impl Decode for ControlMessage {
    fn decode(mut buf: Bytes) -> Result<Self, ProtoError> {
        codec::ensure_remaining(buf.remaining(), 1, "control message tag")?;
        let tag = buf.get_u8();

        match tag {
            TAG_ROUTE_ADVERTISE => {
                codec::ensure_remaining(buf.remaining(), 2 + 8, "RouteAdvertise header")?;
                let protocol_version = buf.get_u16();
                let epoch = buf.get_u64();
                let subnets = decode_subnets(&mut buf)?;
                let domains = decode_domains(&mut buf)?;
                Ok(Self::RouteAdvertise {
                    protocol_version,
                    epoch,
                    subnets,
                    domains,
                })
            }
            TAG_HEARTBEAT => {
                codec::ensure_remaining(buf.remaining(), 2 + 8 + 4, "Heartbeat")?;
                let protocol_version = buf.get_u16();
                let timestamp_ms = buf.get_u64();
                let active_stream_count = buf.get_u32();
                Ok(Self::Heartbeat {
                    protocol_version,
                    timestamp_ms,
                    active_stream_count,
                })
            }
            TAG_HEARTBEAT_ACK => {
                codec::ensure_remaining(buf.remaining(), 2 + 8, "HeartbeatAck")?;
                let protocol_version = buf.get_u16();
                let timestamp_ms = buf.get_u64();
                Ok(Self::HeartbeatAck {
                    protocol_version,
                    timestamp_ms,
                })
            }
            TAG_CERT_RENEWAL_REQUEST => {
                codec::ensure_remaining(buf.remaining(), 2, "CertRenewalRequest version")?;
                let protocol_version = buf.get_u16();
                let csr_pem = codec::get_string(&mut buf)?;
                Ok(Self::CertRenewalRequest {
                    protocol_version,
                    csr_pem,
                })
            }
            TAG_CERT_RENEWAL_RESPONSE => {
                codec::ensure_remaining(buf.remaining(), 2, "CertRenewalResponse version")?;
                let protocol_version = buf.get_u16();
                let result = decode_cert_renewal_result(&mut buf)?;
                Ok(Self::CertRenewalResponse {
                    protocol_version,
                    result,
                })
            }
            TAG_MANAGEMENT_EVENT => {
                codec::ensure_remaining(buf.remaining(), 2, "ManagementEvent version")?;
                let protocol_version = buf.get_u16();
                let message_id = get_uuid(&mut buf, "ManagementEvent message ID")?;
                codec::ensure_remaining(buf.remaining(), 1, "ManagementEvent kind")?;
                let kind = ManagementEventKind::try_from(buf.get_u8())?;
                let payload = get_bytes(&mut buf, "ManagementEvent payload")?;
                Ok(Self::ManagementEvent {
                    protocol_version,
                    message_id,
                    kind,
                    payload,
                })
            }
            TAG_MANAGEMENT_ACK => {
                codec::ensure_remaining(buf.remaining(), 2, "ManagementAck version")?;
                let protocol_version = buf.get_u16();
                let message_id = get_uuid(&mut buf, "ManagementAck message ID")?;
                Ok(Self::ManagementAck {
                    protocol_version,
                    message_id,
                })
            }
            TAG_MANAGEMENT_COMMAND => {
                codec::ensure_remaining(buf.remaining(), 2, "ManagementCommand version")?;
                let protocol_version = buf.get_u16();
                let attempt_id = get_uuid(&mut buf, "ManagementCommand attempt ID")?;
                codec::ensure_remaining(buf.remaining(), 1 + 8 + 8 + 8 + 4 + 32, "ManagementCommand fields")?;
                let kind = ManagementCommandKind::try_from(buf.get_u8())?;
                let issued_at_ms = buf.get_u64();
                let expires_at_ms = buf.get_u64();
                let timeout_ms = buf.get_u64();
                let max_output_bytes = buf.get_u32();
                let mut payload_sha256 = [0; 32];
                buf.copy_to_slice(&mut payload_sha256);
                let payload = get_bytes(&mut buf, "ManagementCommand payload")?;
                Ok(Self::ManagementCommand {
                    protocol_version,
                    attempt_id,
                    kind,
                    issued_at_ms,
                    expires_at_ms,
                    timeout_ms,
                    max_output_bytes,
                    payload_sha256,
                    payload,
                })
            }
            TAG_MANAGEMENT_CANCEL => {
                codec::ensure_remaining(buf.remaining(), 2, "ManagementCancel version")?;
                let protocol_version = buf.get_u16();
                let attempt_id = get_uuid(&mut buf, "ManagementCancel attempt ID")?;
                Ok(Self::ManagementCancel {
                    protocol_version,
                    attempt_id,
                })
            }
            _ => Err(ProtoError::UnknownTag { tag }),
        }
    }
}

fn put_uuid(buf: &mut BytesMut, value: &Uuid) {
    buf.put_slice(value.as_bytes());
}

fn get_uuid(buf: &mut Bytes, expected: &'static str) -> Result<Uuid, ProtoError> {
    codec::ensure_remaining(buf.remaining(), 16, expected)?;
    let mut bytes = [0; 16];
    buf.copy_to_slice(&mut bytes);
    Ok(Uuid::from_bytes(bytes))
}

fn put_bytes(buf: &mut BytesMut, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("control message payload length should fit in u32");
    buf.put_u32(len);
    buf.put_slice(value);
}

fn get_bytes(buf: &mut Bytes, expected: &'static str) -> Result<Vec<u8>, ProtoError> {
    codec::ensure_remaining(buf.remaining(), 4, "byte payload length")?;
    let len = buf.get_u32() as usize;
    codec::ensure_remaining(buf.remaining(), len, expected)?;
    Ok(buf.split_to(len).to_vec())
}

// ---------------------------------------------------------------------------
// Subnet encode/decode
// ---------------------------------------------------------------------------

// Each subnet is encoded as `[4B ipv4_octets][1B prefix]`. No family tag —
// if IPv6 is ever added, `protocol_version` bumps and the format can
// reintroduce a tag cleanly.
#[expect(
    clippy::cast_possible_truncation,
    reason = "count bounded by MAX_CONTROL_MESSAGE_SIZE"
)]
fn encode_subnets(buf: &mut BytesMut, subnets: &[Ipv4Network]) {
    buf.put_u32(subnets.len() as u32);
    for subnet in subnets {
        buf.put_slice(&subnet.ip().octets());
        buf.put_u8(subnet.prefix());
    }
}

fn decode_subnets(buf: &mut Bytes) -> Result<Vec<Ipv4Network>, ProtoError> {
    codec::ensure_remaining(buf.remaining(), 4, "subnet count")?;
    let count = buf.get_u32() as usize;
    let mut subnets = Vec::with_capacity(count);

    for _ in 0..count {
        codec::ensure_remaining(buf.remaining(), 4 + 1, "IPv4 subnet")?;
        let mut octets = [0u8; 4];
        buf.copy_to_slice(&mut octets);
        let prefix = buf.get_u8();
        let ip = std::net::Ipv4Addr::from(octets);
        let network = Ipv4Network::new(ip, prefix).map_err(|_| ProtoError::InvalidField {
            field: "subnet",
            reason: "invalid IPv4 prefix length",
        })?;
        subnets.push(network);
    }

    Ok(subnets)
}

// ---------------------------------------------------------------------------
// Domain encode/decode
// ---------------------------------------------------------------------------

#[expect(
    clippy::cast_possible_truncation,
    reason = "count bounded by MAX_CONTROL_MESSAGE_SIZE"
)]
fn encode_domains(buf: &mut BytesMut, domains: &[DomainAdvertisement]) {
    buf.put_u32(domains.len() as u32);
    for adv in domains {
        codec::put_string(buf, adv.domain.as_str());
        buf.put_u8(u8::from(adv.auto_detected));
    }
}

fn decode_domains(buf: &mut Bytes) -> Result<Vec<DomainAdvertisement>, ProtoError> {
    codec::ensure_remaining(buf.remaining(), 4, "domain count")?;
    let count = buf.get_u32() as usize;
    let mut domains = Vec::with_capacity(count);

    for _ in 0..count {
        let domain_str = codec::get_string(buf)?;
        if !DomainName::is_valid_route(&domain_str) {
            return Err(ProtoError::InvalidField {
                field: "domain",
                reason: "expected an exact DNS name or a single leading *. wildcard",
            });
        }
        codec::ensure_remaining(buf.remaining(), 1, "auto_detected flag")?;
        let auto_detected = buf.get_u8() != 0;
        domains.push(DomainAdvertisement {
            domain: DomainName::new(domain_str),
            auto_detected,
        });
    }

    Ok(domains)
}

// ---------------------------------------------------------------------------
// CertRenewalResult encode/decode
// ---------------------------------------------------------------------------

fn encode_cert_renewal_result(buf: &mut BytesMut, result: &CertRenewalResult) {
    match result {
        CertRenewalResult::Success {
            client_cert_pem,
            gateway_ca_cert_pem,
        } => {
            buf.put_u8(TAG_CERT_SUCCESS);
            codec::put_string(buf, client_cert_pem);
            codec::put_string(buf, gateway_ca_cert_pem);
        }
        CertRenewalResult::Error { reason } => {
            buf.put_u8(TAG_CERT_ERROR);
            codec::put_string(buf, reason);
        }
    }
}

fn decode_cert_renewal_result(buf: &mut Bytes) -> Result<CertRenewalResult, ProtoError> {
    codec::ensure_remaining(buf.remaining(), 1, "CertRenewalResult tag")?;
    let tag = buf.get_u8();
    match tag {
        TAG_CERT_SUCCESS => {
            let client_cert_pem = codec::get_string(buf)?;
            let gateway_ca_cert_pem = codec::get_string(buf)?;
            Ok(CertRenewalResult::Success {
                client_cert_pem,
                gateway_ca_cert_pem,
            })
        }
        TAG_CERT_ERROR => {
            let reason = codec::get_string(buf)?;
            Ok(CertRenewalResult::Error { reason })
        }
        _ => Err(ProtoError::UnknownTag { tag }),
    }
}
