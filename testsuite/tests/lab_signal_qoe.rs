// Kept in the integration suite: modern mstsc prepends QoE events to input packets.
use devolutions_gateway::interceptor::Inspector as _;
use devolutions_gateway::interceptor::lab_signals::LabSignals;

#[test]
fn lab_signal_qoe_does_not_hide_the_following_synthetic_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signals.jsonl");
    let (mut client, _) = LabSignals::pair(path.to_str().unwrap()).unwrap();
    let mut packet = vec![0x5c, 19, 0xc0, 0, 0, 0, 0];
    for code in [0x2e, 0x12, 0x26, 0x1e, 0x13, 0x1c] {
        packet.extend_from_slice(&[0, code]);
    }
    client.inspect_bytes(&packet).unwrap();
    assert!(std::fs::read_to_string(path).unwrap().contains("celar+Enter"));
}
