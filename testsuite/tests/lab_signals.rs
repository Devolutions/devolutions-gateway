use devolutions_gateway::interceptor::Inspector as _;
use devolutions_gateway::interceptor::lab_signals::LabSignals;

#[test]
fn lab_signals_fragmented_input_has_only_the_approved_literal() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, _) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let mut packet = vec![24, 14];
    for code in [0x2e, 0x12, 0x26, 0x1e, 0x13, 0x1c] {
        packet.extend_from_slice(&[0, code]);
    }
    client.inspect_bytes(&packet[..5]).unwrap();
    client.inspect_bytes(&packet[5..]).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(rows.contains("celar+Enter"));
    assert!(!rows.contains("password"));
}

#[test]
fn lab_signals_tls_is_reported_opaque_and_not_synthetic_plaintext() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, _) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    client.inspect_bytes(&[0x17, 3, 3, 0, 3, 1, 2, 3]).unwrap();
    let rows = std::fs::read_to_string(path).unwrap();
    assert!(rows.contains("opaque-tls-transport"));
    assert!(!rows.contains("celar+Enter"));
}

#[test]
fn lab_signals_reassembles_only_the_approved_cliprdr_response() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (_, mut server) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let text: Vec<u8> = "SYNTHETIC_CLIPRDR_550e8400\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut message = vec![5, 0, 1, 0];
    message.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
    message.extend_from_slice(&text);
    for (part, flags) in [(&message[..12], 1_u32), (&message[12..], 2_u32)] {
        let mut data = u32::try_from(message.len()).unwrap().to_le_bytes().to_vec();
        data.extend_from_slice(&flags.to_le_bytes());
        data.extend_from_slice(part);
        let size = u8::try_from(data.len()).unwrap();
        let mut packet = vec![3, 0, 0, 0, 2, 0xf0, 0x80, 0x68, 0, 0, 3, 0xed, 0x70, size];
        packet.extend_from_slice(&data);
        let length = u16::try_from(packet.len()).unwrap().to_be_bytes();
        packet[2..4].copy_from_slice(&length);
        server.inspect_bytes(&packet).unwrap();
    }
    assert!(
        std::fs::read_to_string(path)
            .unwrap()
            .contains("synthetic-cliprdr-response")
    );
}
