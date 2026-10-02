use std::borrow::Cow;

use devolutions_gateway::interceptor::Inspector as _;
use devolutions_gateway::interceptor::lab_signals::LabSignals;
use ironrdp_pdu::{gcc, mcs, x224};

fn mapping_packet() -> Vec<u8> {
    let blocks = gcc::ServerGccBlocks {
        core: gcc::ServerCoreData {
            version: gcc::RdpVersion(0x0008_0004),
            optional_data: gcc::ServerCoreOptionalData::default(),
        },
        network: gcc::ServerNetworkData {
            io_channel: 1003,
            channel_ids: vec![1007],
        },
        security: gcc::ServerSecurityData::no_security(),
        message_channel: None,
        multi_transport_channel: None,
    };
    let response = mcs::ConnectResponse {
        called_connect_id: 0,
        domain_parameters: mcs::DomainParameters {
            max_channel_ids: 34,
            max_user_ids: 3,
            max_token_ids: 0,
            num_priorities: 1,
            min_throughput: 0,
            max_height: 1,
            max_mcs_pdu_size: 65528,
            protocol_version: 2,
        },
        conference_create_response: gcc::ConferenceCreateResponse::new(1001, blocks).unwrap(),
    };
    let bytes = ironrdp_core::encode_vec(&response).unwrap();
    ironrdp_core::encode_vec(&x224::X224(x224::X224Data {
        data: Cow::Owned(bytes),
    }))
    .unwrap()
}

fn packet(payload: &[u8], server: bool) -> Vec<u8> {
    let mut data = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(payload);
    let mut bytes = vec![
        3,
        0,
        0,
        0,
        2,
        0xf0,
        0x80,
        if server { 0x68 } else { 0x64 },
        0,
        0,
        3,
        0xef,
        0x70,
    ];
    bytes.push(u8::try_from(data.len()).unwrap());
    bytes.extend_from_slice(&data);
    let length = u16::try_from(bytes.len()).unwrap().to_be_bytes();
    bytes[2..4].copy_from_slice(&length);
    bytes
}

fn execute_result(program: &str, status: u16) -> Vec<u8> {
    let name: Vec<u8> = program.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut order = vec![0x80, 0];
    order.extend_from_slice(&u16::try_from(16 + name.len()).unwrap().to_le_bytes());
    order.extend_from_slice(&0u16.to_le_bytes());
    order.extend_from_slice(&status.to_le_bytes());
    order.extend_from_slice(&0u32.to_le_bytes());
    order.extend_from_slice(&0u16.to_le_bytes());
    order.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
    order.extend_from_slice(&name);
    order
}

#[test]
fn lab_signal_rail_response_requires_negotiated_channel_and_exact_program() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (_, mut server) = LabSignals::pair_with_channels(path.to_str().unwrap(), &["rail".to_owned()]).unwrap();
    server.inspect_bytes(&mapping_packet()).unwrap();
    server
        .inspect_bytes(&packet(&execute_result("||powershell", 0), true))
        .unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(rows.contains("synthetic-rail-execute-result"));
    assert!(rows.contains("||powershell result=0 raw=0"));
}

#[test]
fn lab_signal_rail_does_not_record_unapproved_program_or_mislabel_clipboard_channel() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (_, mut server) = LabSignals::pair_with_channels(path.to_str().unwrap(), &["cliprdr".to_owned()]).unwrap();
    server.inspect_bytes(&mapping_packet()).unwrap();
    server
        .inspect_bytes(&packet(&execute_result("||powershell", 0), true))
        .unwrap();
    server
        .inspect_bytes(&packet(&execute_result("PRIVATE_PROGRAM", 0), true))
        .unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(!rows.contains("synthetic-rail-execute-result"));
    assert!(!rows.contains("PRIVATE_PROGRAM"));
}

#[test]
fn lab_signal_rail_dynamic_response_requires_actual_rail_registration() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (_, mut server) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    server.inspect_bytes(&packet(b"\x10\x0erail\0", true)).unwrap();
    let mut data = vec![0x30, 14];
    data.extend_from_slice(&execute_result("||powershell", 0));
    server.inspect_bytes(&packet(&data, true)).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(rows.contains("negotiated-dynamic-rail-channel"));
    assert!(rows.contains("||powershell result=0 raw=0"));
}
