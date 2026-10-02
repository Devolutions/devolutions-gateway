use devolutions_gateway::interceptor::Inspector as _;
use devolutions_gateway::interceptor::lab_signals::LabSignals;

fn packet(payload: &[u8], server: bool) -> Vec<u8> {
    let mut data = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
    data.extend_from_slice(&3_u32.to_le_bytes());
    data.extend_from_slice(payload);
    let mut packet = vec![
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
    let size = u16::try_from(data.len()).unwrap();
    if size < 128 {
        packet.push(u8::try_from(size).unwrap());
    } else {
        packet.extend_from_slice(&(size | 0x8000).to_be_bytes());
    }
    packet.extend_from_slice(&data);
    let length = u16::try_from(packet.len()).unwrap().to_be_bytes();
    packet[2..4].copy_from_slice(&length);
    packet
}

fn message() -> Vec<u8> {
    let text: Vec<u8> = "SYNTHETIC_CLIPRDR_550e8400\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut message = vec![5, 0, 1, 0];
    message.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
    message.extend_from_slice(&text);
    message
}

#[test]
fn lab_signal_dynamic_clipboard_is_registered_then_reassembled_across_both_peers() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, mut server) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let mut create = vec![0x18, 5];
    create.extend_from_slice(b"Microsoft::Windows::RDS::Clipboard\0");
    server.inspect_bytes(&packet(&create, true)).unwrap();
    let message = message();
    let mut first = vec![0x20, 5, u8::try_from(message.len()).unwrap()];
    first.extend_from_slice(&message[..12]);
    client.inspect_bytes(&packet(&first, false)).unwrap();
    let mut last = vec![0x30, 5];
    last.extend_from_slice(&message[12..]);
    client.inspect_bytes(&packet(&last, false)).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(rows.contains("synthetic-dynamic-cliprdr-response"));
}

#[test]
fn lab_signal_dynamic_payload_without_a_known_channel_is_not_a_clipboard_claim() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, _) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let mut data = vec![0x30, 5];
    data.extend_from_slice(&message());
    client.inspect_bytes(&packet(&data, false)).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(!rows.contains("synthetic-dynamic-cliprdr-response"));
}
