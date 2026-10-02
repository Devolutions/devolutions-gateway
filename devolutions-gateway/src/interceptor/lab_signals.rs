//! Lab-only synthetic signal observer. No raw transport or arbitrary text is persisted.
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{Inspector, PeerSide};

#[derive(Clone, Copy)]
enum DynamicProtocol {
    Clipboard,
    Rail,
}

pub struct LabSignals {
    side: PeerSide,
    output: Arc<Mutex<File>>,
    pending: Vec<u8>,
    channels: HashMap<u16, Vec<u8>>,
    decompressors: HashMap<u16, ironrdp_bulk::BulkCompressor>,
    dynamic_protocols: Arc<Mutex<HashMap<(u16, u32), DynamicProtocol>>>,
    dynamic_fragments: HashMap<(u16, u32), (usize, Vec<u8>)>,
    sequence: usize,
    clock: Instant,
    opaque_logged: bool,
    clipboard_marker: String,
    whitelist_tail: Vec<u8>,
    raw_marker_seen: bool,
    categories: std::collections::HashSet<String>,
    requested_names: Vec<String>,
    static_channels: Arc<Mutex<HashMap<u16, String>>>,
}

impl LabSignals {
    pub fn pair(path: &str) -> anyhow::Result<(Self, Self)> {
        Self::pair_with_channels(path, &[])
    }

    pub fn pair_with_channels(path: &str, names: &[String]) -> anyhow::Result<(Self, Self)> {
        let output = Arc::new(Mutex::new(OpenOptions::new().create(true).append(true).open(path)?));
        let clock = Instant::now();
        let dynamic_protocols = Arc::new(Mutex::new(HashMap::new()));
        let static_channels = Arc::new(Mutex::new(HashMap::new()));
        let clipboard_marker = std::env::var("SESSION_ACTION_LAB_CLIPBOARD_MARKER")
            .ok()
            .filter(|value| value.starts_with("SYNTHETIC_CLIPRDR_") && value.len() <= 96)
            .unwrap_or_else(|| "SYNTHETIC_CLIPRDR_550e8400".to_owned());
        let make = |side| Self {
            side,
            output: Arc::clone(&output),
            pending: Vec::new(),
            channels: HashMap::new(),
            decompressors: HashMap::new(),
            dynamic_protocols: Arc::clone(&dynamic_protocols),
            dynamic_fragments: HashMap::new(),
            sequence: 0,
            clock,
            opaque_logged: false,
            clipboard_marker: clipboard_marker.clone(),
            whitelist_tail: Vec::new(),
            raw_marker_seen: false,
            categories: std::collections::HashSet::new(),
            requested_names: names.to_vec(),
            static_channels: Arc::clone(&static_channels),
        };
        Ok((make(PeerSide::Client), make(PeerSide::Server)))
    }

    fn emit(&self, kind: &str, literal: &str, channel: Option<u16>) -> anyhow::Result<()> {
        let row = serde_json::json!({"kind":kind,"literal":literal,"channel":channel,"side":format!("{:?}",self.side),
            "elapsed_ms":self.clock.elapsed().as_millis(),"scope":"lab synthetic whitelist only; not command completion"});
        let mut output = self
            .output
            .lock()
            .map_err(|_| anyhow::anyhow!("lab signal writer poisoned"))?;
        writeln!(output, "{row}")?;
        output.flush()?;
        Ok(())
    }

    fn fastpath(&mut self, packet: &[u8], offset: usize) -> anyhow::Result<()> {
        if !matches!(self.side, PeerSide::Client) || packet[0] & 0x83 != 0 {
            return Ok(());
        }
        let mut position = offset;
        let mut count = usize::from((packet[0] >> 2) & 15);
        if count == 0 {
            let Some(value) = packet.get(position) else {
                return Ok(());
            };
            count = usize::from(*value);
            position += 1;
        }
        for _ in 0..count {
            let Some(header) = packet.get(position).copied() else {
                return Ok(());
            };
            position += 1;
            let kind = header >> 5;
            let size = match kind {
                0 | 3 => 1,
                1 | 2 | 5 => 6,
                4 => 2,
                6 => 4,
                _ => return Ok(()),
            };
            let Some(data) = packet.get(position..position + size) else {
                return Ok(());
            };
            position += size;
            if kind == 0 && header & 3 == 0 {
                let approved = [0x2e, 0x12, 0x26, 0x1e, 0x13, 0x1c];
                self.sequence = if data[0] == approved[self.sequence] {
                    self.sequence + 1
                } else {
                    usize::from(data[0] == approved[0])
                };
                if self.sequence == approved.len() {
                    self.emit("synthetic-fastpath-input", "celar+Enter", None)?;
                    self.sequence = 0;
                }
            }
        }
        Ok(())
    }

    fn channel(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        if matches!(self.side, PeerSide::Server)
            && packet.get(7).copied() == Some(0x7f)
            && let Ok(x224) = ironrdp_core::decode::<ironrdp_pdu::x224::X224<ironrdp_pdu::x224::X224Data<'_>>>(packet)
            && let Ok(response) = ironrdp_core::decode::<ironrdp_pdu::mcs::ConnectResponse>(&x224.0.data)
        {
            let ids = response.channel_ids();
            if ids.len() == self.requested_names.len() && ids.len() <= 32 {
                let mut channels = self
                    .static_channels
                    .lock()
                    .map_err(|_| anyhow::anyhow!("lab static channel registry poisoned"))?;
                for (id, name) in ids.iter().zip(&self.requested_names) {
                    if matches!(name.as_str(), "rail" | "rail_ri" | "rail_wi" | "cliprdr" | "drdynvc") {
                        channels.insert(*id, name.clone());
                    }
                }
            }
            let category = format!("server-static-channel-ids-{ids:?}");
            if self.categories.insert(category.clone()) {
                self.emit("protocol-category", &category, None)?;
            }
        }
        if packet.len() < 15 || packet.get(4..7) != Some(&[2, 0xf0, 0x80]) || !matches!(packet[7], 0x64 | 0x68) {
            return Ok(());
        }
        let channel = u16::from_be_bytes([packet[10], packet[11]]);
        let category = format!("mcs-channel-{channel}");
        if self.categories.insert(category.clone()) {
            self.emit("protocol-category", &category, Some(channel))?;
        }
        if channel == 1003 {
            return Ok(());
        } // Global channel may include authentication/client-info data.
        let first = packet[13];
        let (length, offset) = if first & 0x80 == 0 {
            (usize::from(first), 14)
        } else {
            (usize::from(first & 0x7f) * 256 + usize::from(packet[14]), 15)
        };
        let Some(data) = packet.get(offset..offset + length) else {
            return Ok(());
        };
        if data.len() < 8 {
            return Ok(());
        }
        let total = u32::from_le_bytes(data[0..4].try_into()?) as usize;
        let flags = u32::from_le_bytes(data[4..8].try_into()?);
        let category = format!("vc-flags-{flags:08x}-length-{total}");
        if self.categories.insert(category.clone()) {
            self.emit("protocol-category", &category, Some(channel))?;
        }
        if total > 65536 {
            self.channels.remove(&channel);
            return Ok(());
        }
        if flags & 1 != 0 {
            self.channels.insert(channel, Vec::new());
        }
        let chunk = if flags & 0x00e0_0000 != 0 {
            let decoder = match self.decompressors.entry(channel) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(ironrdp_bulk::BulkCompressor::new(ironrdp_bulk::CompressionType::Rdp5)?)
                }
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            };
            match decoder.decompress(&data[8..], (flags >> 16) & 0xff) {
                Ok(value) => value.to_vec(),
                Err(_) => {
                    self.channels.remove(&channel);
                    return Ok(());
                }
            }
        } else {
            data[8..].to_vec()
        };
        let buffer = self.channels.entry(channel).or_default();
        buffer.extend_from_slice(&chunk);
        if buffer.len() > total {
            self.channels.remove(&channel);
            return Ok(());
        }
        if flags & 2 == 0 {
            return Ok(());
        }
        let Some(buffer) = self.channels.remove(&channel) else {
            return Ok(());
        };
        if buffer.len() != total {
            return Ok(());
        }
        let name = self
            .static_channels
            .lock()
            .map_err(|_| anyhow::anyhow!("lab static channel registry poisoned"))?
            .get(&channel)
            .cloned();
        if name.as_deref() == Some("rail") {
            return self.rail_message(channel, &buffer);
        }
        self.dynamic_channel(channel, &buffer)?;
        if buffer.len() < 8 {
            return Ok(());
        }
        let kind = u16::from_le_bytes([buffer[0], buffer[1]]);
        let category = format!("channel-message-type-{kind}-bytes-{}", buffer.len());
        if self.categories.insert(category.clone()) {
            self.emit("protocol-category", &category, Some(channel))?;
        }
        self.clipboard_message(channel, &buffer, "synthetic-cliprdr-response")
    }

    fn clipboard_message(&self, channel: u16, buffer: &[u8], kind_label: &str) -> anyhow::Result<()> {
        if buffer.len() < 8 {
            return Ok(());
        }
        let kind = u16::from_le_bytes([buffer[0], buffer[1]]);
        let status = u16::from_le_bytes([buffer[2], buffer[3]]);
        let payload_length = u32::from_le_bytes(buffer[4..8].try_into()?) as usize;
        if kind != 5 || status & 1 == 0 || payload_length != buffer.len() - 8 {
            return Ok(());
        }
        let marker: Vec<u8> = format!("{}\0", self.clipboard_marker)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        if buffer[8..] == marker {
            self.emit(kind_label, &self.clipboard_marker, Some(channel))?;
        }
        Ok(())
    }

    fn rail_message(&self, channel: u16, mut buffer: &[u8]) -> anyhow::Result<()> {
        let approved: Vec<u8> = "||powershell".encode_utf16().flat_map(u16::to_le_bytes).collect();
        while buffer.len() >= 4 {
            let kind = u16::from_le_bytes([buffer[0], buffer[1]]);
            let size = usize::from(u16::from_le_bytes([buffer[2], buffer[3]]));
            if size < 4 || size > buffer.len() {
                break;
            }
            let order = &buffer[..size];
            buffer = &buffer[size..];
            match kind {
                5 if size == 8 => self.emit("rail-handshake", "RAIL handshake observed", Some(channel))?,
                1 if matches!(self.side, PeerSide::Client) && size >= 12 => {
                    let name_length = usize::from(u16::from_le_bytes([order[6], order[7]]));
                    let work_length = usize::from(u16::from_le_bytes([order[8], order[9]]));
                    let args_length = usize::from(u16::from_le_bytes([order[10], order[11]]));
                    if size == 12 + name_length + work_length + args_length
                        && order.get(12..12 + name_length) == Some(approved.as_slice())
                    {
                        self.emit("synthetic-rail-execute-request", "||powershell", Some(channel))?;
                    }
                }
                0x80 if matches!(self.side, PeerSide::Server) && size >= 16 => {
                    let name_length = usize::from(u16::from_le_bytes([order[14], order[15]]));
                    if size == 16 + name_length && order.get(16..) == Some(approved.as_slice()) {
                        let result = u16::from_le_bytes([order[6], order[7]]);
                        let raw = u32::from_le_bytes(order[8..12].try_into()?);
                        self.emit(
                            "synthetic-rail-execute-result",
                            &format!("||powershell result={result} raw={raw}"),
                            Some(channel),
                        )?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn dynamic_channel(&mut self, channel: u16, buffer: &[u8]) -> anyhow::Result<()> {
        fn field(bytes: &[u8], code: u8) -> Option<(u32, usize)> {
            let size = match code {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return None,
            };
            let input = bytes.get(..size)?;
            let mut value = [0u8; 4];
            value[..size].copy_from_slice(input);
            Some((u32::from_le_bytes(value), size))
        }
        let Some(header) = buffer.first().copied() else {
            return Ok(());
        };
        let Some((id, size)) = field(&buffer[1..], header & 3) else {
            return Ok(());
        };
        let key = (channel, id);
        let mut payload = &buffer[1 + size..];
        if header >> 4 == 1 && matches!(self.side, PeerSide::Server) {
            if let Some(name) = payload
                .strip_suffix(&[0])
                .and_then(|value| std::str::from_utf8(value).ok())
                && name.len() <= 96
                && (name.starts_with("Microsoft::Windows::RDS::")
                    || self.requested_names.iter().any(|value| value == name))
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":_-.".contains(&byte))
            {
                self.emit(
                    "negotiated-known-dynamic-protocol-name",
                    &format!("{name} id={id}"),
                    Some(channel),
                )?;
            }
            let protocol = match payload {
                b"Microsoft::Windows::RDS::Clipboard\0" | b"cliprdr\0" => Some(DynamicProtocol::Clipboard),
                b"rail\0" => Some(DynamicProtocol::Rail),
                _ => None,
            };
            if let Some(protocol) = protocol {
                let mut registered = self
                    .dynamic_protocols
                    .lock()
                    .map_err(|_| anyhow::anyhow!("lab channel registry poisoned"))?;
                if registered.len() < 32 {
                    registered.insert(key, protocol);
                }
                drop(registered);
                self.emit(
                    match protocol {
                        DynamicProtocol::Clipboard => "negotiated-dynamic-clipboard-channel",
                        DynamicProtocol::Rail => "negotiated-dynamic-rail-channel",
                    },
                    &format!("{} id={id}", std::str::from_utf8(&payload[..payload.len() - 1])?),
                    Some(channel),
                )?;
            }
            return Ok(());
        }
        let protocol = self
            .dynamic_protocols
            .lock()
            .map_err(|_| anyhow::anyhow!("lab channel registry poisoned"))?
            .get(&key)
            .copied();
        let Some(protocol) = protocol else {
            return Ok(());
        };
        match header >> 4 {
            2 => {
                let Some((total, width)) = field(payload, (header >> 2) & 3) else {
                    return Ok(());
                };
                let total = usize::try_from(total)?;
                payload = &payload[width..];
                if !(8..=65536).contains(&total) || payload.len() > total {
                    self.dynamic_fragments.remove(&key);
                    return Ok(());
                }
                self.dynamic_fragments.insert(key, (total, payload.to_vec()));
                if total == payload.len() {
                    self.dynamic_fragments.remove(&key);
                    self.dynamic_message(protocol, channel, payload)?;
                }
            }
            3 => {
                if let Some((total, collected)) = self.dynamic_fragments.get_mut(&key) {
                    if collected.len() + payload.len() > *total {
                        self.dynamic_fragments.remove(&key);
                        return Ok(());
                    }
                    collected.extend_from_slice(payload);
                    if collected.len() == *total
                        && let Some((_, message)) = self.dynamic_fragments.remove(&key)
                    {
                        self.dynamic_message(protocol, channel, &message)?;
                    }
                } else if payload.len() <= 65536 {
                    self.dynamic_message(protocol, channel, payload)?;
                }
            }
            4 => {
                self.dynamic_protocols
                    .lock()
                    .map_err(|_| anyhow::anyhow!("lab channel registry poisoned"))?
                    .remove(&key);
                self.dynamic_fragments.remove(&key);
            }
            6 | 7 => {
                self.emit(
                    "unsupported-dynamic-compression",
                    "no protocol decode claim",
                    Some(channel),
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn dynamic_message(&self, protocol: DynamicProtocol, channel: u16, payload: &[u8]) -> anyhow::Result<()> {
        match protocol {
            DynamicProtocol::Clipboard => {
                self.clipboard_message(channel, payload, "synthetic-dynamic-cliprdr-response")
            }
            DynamicProtocol::Rail => self.rail_message(channel, payload),
        }
    }
}

impl Inspector for LabSignals {
    fn inspect_bytes(&mut self, data: &[u8]) -> anyhow::Result<()> {
        if !self.raw_marker_seen {
            self.whitelist_tail.extend_from_slice(data);
            let approved: Vec<u8> = self
                .clipboard_marker
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            if self
                .whitelist_tail
                .windows(approved.len())
                .any(|window| window == approved)
            {
                self.emit(
                    "approved-marker-present-in-plaintext-stream",
                    &self.clipboard_marker,
                    None,
                )?;
                self.raw_marker_seen = true;
            }
            let keep = approved.len().saturating_sub(1);
            if self.whitelist_tail.len() > keep {
                self.whitelist_tail.drain(..self.whitelist_tail.len() - keep);
            }
        }
        self.pending.extend_from_slice(data);
        if self.pending.len() > 1_048_576 {
            self.pending.clear();
            return Ok(());
        }
        loop {
            if self.pending.len() < 2 {
                break;
            }
            if matches!(self.pending[0], 20..=23) && self.pending[1] == 3 {
                if !self.opaque_logged {
                    self.emit("opaque-tls-transport", "no plaintext signal claim", None)?;
                    self.opaque_logged = true;
                }
                self.pending.clear();
                break;
            }
            let tpkt = self.pending[0] == 3 && self.pending[1] == 0;
            let (length, offset) = if tpkt {
                if self.pending.len() < 4 {
                    break;
                }
                (usize::from(u16::from_be_bytes([self.pending[2], self.pending[3]])), 4)
            } else if self.pending[1] & 0x80 == 0 {
                (usize::from(self.pending[1]), 2)
            } else {
                if self.pending.len() < 3 {
                    break;
                }
                (
                    usize::from(self.pending[1] & 0x7f) * 256 + usize::from(self.pending[2]),
                    3,
                )
            };
            if length < offset || length > 65535 {
                self.pending.clear();
                break;
            }
            if self.pending.len() < length {
                break;
            }
            let packet: Vec<u8> = self.pending.drain(..length).collect();
            let approved: Vec<u8> = self
                .clipboard_marker
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            if let Some(marker_offset) = packet.windows(approved.len()).position(|window| window == approved) {
                let channel = if tpkt && packet.len() >= 12 && matches!(packet[7], 0x64 | 0x68) {
                    Some(u16::from_be_bytes([packet[10], packet[11]]))
                } else {
                    None
                };
                self.emit(
                    "approved-marker-packet-metadata",
                    &format!("tpkt-{tpkt}-length-{length}-marker-offset-{marker_offset}"),
                    channel,
                )?;
            }
            let category = if tpkt {
                format!("tpkt-opcode-{:02x}", packet.get(7).copied().unwrap_or_default())
            } else {
                format!("fastpath-header-{:02x}", packet[0])
            };
            if self.categories.insert(category.clone()) {
                self.emit("protocol-category", &category, None)?;
            }
            if tpkt {
                self.channel(&packet)?;
            } else {
                self.fastpath(&packet, offset)?;
            }
        }
        Ok(())
    }
}
