use devolutions_gateway::interceptor::Inspector as _;
use devolutions_gateway::interceptor::lab_signals::LabSignals;

#[test]
fn lab_signal_compressed_cliprdr_is_decompressed_before_whitelist_check() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, _) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let text: Vec<u8> = "SYNTHETIC_CLIPRDR_550e8400\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut message = vec![5, 0, 1, 0];
    message.extend_from_slice(&u32::try_from(text.len()).unwrap().to_le_bytes());
    message.extend_from_slice(&text);
    let mut encoder = ironrdp_bulk::BulkCompressor::new(ironrdp_bulk::CompressionType::Rdp5).unwrap();
    let (size, compression) = encoder.compress(&message).unwrap();
    let chunk = encoder.compressed_data(size);
    let mut data = u32::try_from(message.len()).unwrap().to_le_bytes().to_vec();
    data.extend_from_slice(&((compression << 16) | 3).to_le_bytes());
    data.extend_from_slice(chunk);
    let length = u8::try_from(data.len()).unwrap();
    let mut packet = vec![3, 0, 0, 0, 2, 0xf0, 0x80, 0x64, 0, 0, 3, 0xef, 0x70, length];
    packet.extend_from_slice(&data);
    let total = u16::try_from(packet.len()).unwrap().to_be_bytes();
    packet[2..4].copy_from_slice(&total);
    client.inspect_bytes(&packet).unwrap();
    assert!(
        std::fs::read_to_string(path)
            .unwrap()
            .contains("synthetic-cliprdr-response")
    );
}
