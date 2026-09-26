//! Turns the terminal recordings of a session into the transcript sent to the AI.
//!
//! Each transcript line reads `[<seconds since the session start>] <text>`.

use camino::Utf8Path;

use crate::recording::JrecManifest;
use crate::token::RecordingFileType;

/// Longest text kept from one terminal line, in characters.
const MAX_LINE_CHARS: usize = 500;

#[derive(Debug, thiserror::Error)]
pub(crate) enum TranscriptError {
    #[error("session has no recording")]
    NoRecording,
    #[error("unsupported recording type: {0}")]
    Unsupported(&'static str),
    #[error("failed to read {file_name}: {reason}")]
    Invalid { file_name: String, reason: String },
}

/// Reads the manifest of a finished session and builds the transcript of its terminal recordings.
pub(crate) fn read_session(recording_dir: &Utf8Path) -> Result<(JrecManifest, String), TranscriptError> {
    let manifest_path = recording_dir.join("recording.json");

    if !manifest_path.exists() {
        return Err(TranscriptError::NoRecording);
    }

    let manifest = JrecManifest::read_from_file(&manifest_path).map_err(|error| TranscriptError::Invalid {
        file_name: "recording.json".to_owned(),
        reason: format!("{error:#}"),
    })?;

    let mut transcript = Transcript::default();
    let mut has_terminal_recording = false;
    let mut unsupported = None;

    for file in &manifest.files {
        let file_type = Utf8Path::new(&file.file_name)
            .extension()
            .and_then(RecordingFileType::from_extension);

        let invalid = |reason: String| TranscriptError::Invalid {
            file_name: file.file_name.clone(),
            reason,
        };

        let cast = match file_type {
            Some(RecordingFileType::Asciicast) => {
                let bytes = std::fs::read(recording_dir.join(&file.file_name)).map_err(|e| invalid(e.to_string()))?;
                String::from_utf8_lossy(&bytes).into_owned()
            }
            Some(RecordingFileType::TRP) => {
                let bytes = std::fs::read(recording_dir.join(&file.file_name)).map_err(|e| invalid(e.to_string()))?;
                terminal_streamer::trp_decoder::decode_to_asciicast(&bytes).map_err(|e| invalid(format!("{e:#}")))?
            }
            Some(RecordingFileType::WebM) => {
                unsupported.get_or_insert("webm");
                continue;
            }
            Some(RecordingFileType::SessionRecordingLog) | None => continue,
        };

        let offset = u32::try_from(file.start_time.saturating_sub(manifest.start_time).max(0)).unwrap_or(u32::MAX);

        transcript.add_cast(&cast, f64::from(offset)).map_err(invalid)?;
        has_terminal_recording = true;
    }

    if !has_terminal_recording {
        return Err(unsupported.map_or(TranscriptError::NoRecording, TranscriptError::Unsupported));
    }

    Ok((manifest, transcript.text))
}

/// Splits a transcript on line boundaries into chunks of at most `max_len` bytes.
pub(crate) fn chunks(transcript: &str, max_len: usize) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut start = 0;
    let mut end = 0;

    for line in transcript.split_inclusive('\n') {
        if end > start && end - start + line.len() > max_len {
            chunks.push(&transcript[start..end]);
            start = end;
        }

        end += line.len();
    }

    if end > start {
        chunks.push(&transcript[start..end]);
    }

    chunks
}

#[derive(Default)]
struct Transcript {
    text: String,
    last_line: String,
}

impl Transcript {
    /// Adds the terminal output of an asciicast v2 or v3 recording that started `offset` seconds into the session.
    fn add_cast(&mut self, cast: &str, offset: f64) -> Result<(), String> {
        let mut lines = cast.lines().filter(|line| !line.trim().is_empty());

        let header = lines.next().ok_or("empty asciicast")?;
        let header: serde_json::Value =
            serde_json::from_str(header).map_err(|error| format!("invalid asciicast header: {error}"))?;
        let relative_times = header["version"].as_u64() == Some(3);

        let mut terminal = TerminalText::default();
        let mut time = 0.0;

        for line in lines {
            // Only the output is used: typed passwords are not echoed there, but they are in the input events.
            let Ok((event_time, code, data)) = serde_json::from_str::<(f64, String, String)>(line) else {
                continue;
            };

            time = if relative_times { time + event_time } else { event_time };

            if code == "o" {
                terminal.feed(offset + time, &data, self);
            }
        }

        terminal.end_line(self);

        Ok(())
    }

    fn push_line(&mut self, time: f64, text: &str) {
        let text = text.trim();

        if text.is_empty() || text == self.last_line {
            return;
        }

        let text = match text.char_indices().nth(MAX_LINE_CHARS) {
            Some((cut, _)) => &text[..cut],
            None => text,
        };

        self.text.push_str(&format!("[{time:.1}] {text}\n"));
        text.clone_into(&mut self.last_line);
    }
}

#[derive(Default, Clone, Copy)]
enum EscapeState {
    #[default]
    Text,
    Escape,
    EscapeArgument,
    ControlSequence,
    OperatingSystemCommand,
    OperatingSystemCommandEscape,
}

/// Rebuilds the text lines of a terminal output stream, without escape sequences.
#[derive(Default)]
struct TerminalText {
    state: EscapeState,
    line: String,
    line_start: Option<f64>,
    carriage_return: bool,
}

impl TerminalText {
    fn feed(&mut self, time: f64, data: &str, transcript: &mut Transcript) {
        for c in data.chars() {
            self.state = match (self.state, c) {
                (EscapeState::Text, '\x1b') => EscapeState::Escape,
                (EscapeState::Text, '\n') => {
                    self.end_line(transcript);
                    EscapeState::Text
                }
                (EscapeState::Text, '\r') => {
                    self.carriage_return = true;
                    EscapeState::Text
                }
                (EscapeState::Text, '\x08') => {
                    self.line.pop();
                    EscapeState::Text
                }
                (EscapeState::Text, '\t') => {
                    self.put(' ', time);
                    EscapeState::Text
                }
                (EscapeState::Text, c) => {
                    if !c.is_control() {
                        self.put(c, time);
                    }
                    EscapeState::Text
                }
                (EscapeState::Escape, '[') => EscapeState::ControlSequence,
                (EscapeState::Escape, ']') => EscapeState::OperatingSystemCommand,
                (EscapeState::Escape, '(' | ')' | '*' | '+' | '#' | '%') => EscapeState::EscapeArgument,
                (EscapeState::Escape | EscapeState::EscapeArgument | EscapeState::OperatingSystemCommandEscape, _) => {
                    EscapeState::Text
                }
                (EscapeState::ControlSequence, '\x40'..='\x7e') => EscapeState::Text,
                (EscapeState::ControlSequence, _) => EscapeState::ControlSequence,
                (EscapeState::OperatingSystemCommand, '\x07') => EscapeState::Text,
                (EscapeState::OperatingSystemCommand, '\x1b') => EscapeState::OperatingSystemCommandEscape,
                (EscapeState::OperatingSystemCommand, _) => EscapeState::OperatingSystemCommand,
            };
        }
    }

    fn put(&mut self, c: char, time: f64) {
        // A carriage return not followed by a line feed means the line is redrawn.
        if self.carriage_return {
            self.carriage_return = false;
            self.line.clear();
            self.line_start = None;
        }

        self.line_start.get_or_insert(time);
        self.line.push(c);
    }

    fn end_line(&mut self, transcript: &mut Transcript) {
        self.carriage_return = false;

        if let Some(start) = self.line_start.take() {
            transcript.push_line(start, &self.line);
        }

        self.line.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript_of(cast: &str, offset: f64) -> String {
        let mut transcript = Transcript::default();
        transcript.add_cast(cast, offset).expect("valid cast");
        transcript.text
    }

    const CAST: &str = r#"{"version": 2, "width": 80, "height": 24}
[0.3,"o","\u001b]0;user@host: ~\u0007\u001b[01;32muser@host\u001b[00m:~$ "]
[1.0,"i","l"]
[1.1,"o","l"]
[1.2,"o","s\r\n"]
[1.5,"o","file-a  file-b\r\n"]
[2.0,"o","user@host:~$ sudo passwd david\r\n[sudo] password for user: "]
[3.0,"i","hunter2\r"]
[3.5,"o","\r\n"]
[4.0,"o","progress 10%\rprogress 100%\r\n"]
[5.0,"o","same\r\nsame\r\n"]
[6.0,"o","typo\b\b\u001b[Kps\r\n"]
[7.0,"r","100x30"]
"#;

    #[test]
    fn cast_output_becomes_timed_plain_lines() {
        assert_eq!(
            transcript_of(CAST, 10.0),
            concat!(
                "[10.3] user@host:~$ ls\n",
                "[11.5] file-a  file-b\n",
                "[12.0] user@host:~$ sudo passwd david\n",
                "[12.0] [sudo] password for user:\n",
                "[14.0] progress 100%\n",
                "[15.0] same\n",
                "[16.0] typs\n",
            )
        );
    }

    #[test]
    fn asciicast_v3_times_are_intervals() {
        let cast = "{\"version\": 3, \"term\": {\"cols\": 80, \"rows\": 24}}\n[1.0,\"o\",\"a\\r\\n\"]\n[0.5,\"o\",\"b\\r\\n\"]\n";

        assert_eq!(transcript_of(cast, 0.0), "[1.0] a\n[1.5] b\n");
    }

    #[test]
    fn long_lines_are_cut() {
        let cast = format!(
            "{{\"version\": 2}}\n[0,\"o\",\"{}\"]\n",
            "é".repeat(MAX_LINE_CHARS + 10)
        );

        let transcript = transcript_of(&cast, 0.0);

        assert_eq!(transcript.trim_end().chars().count(), "[0.0] ".len() + MAX_LINE_CHARS);
    }

    #[test]
    fn chunks_keep_whole_lines_within_the_budget() {
        let transcript = "[1.0] aaaa\n[2.0] bbbb\n[3.0] cccc\n";

        assert_eq!(chunks(transcript, 22), ["[1.0] aaaa\n[2.0] bbbb\n", "[3.0] cccc\n"]);
        assert_eq!(chunks(transcript, 1000), [transcript]);
        assert_eq!(chunks(transcript, 5), ["[1.0] aaaa\n", "[2.0] bbbb\n", "[3.0] cccc\n"]);
        assert!(chunks("", 10).is_empty());
    }

    fn session_dir(manifest: &str, files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("recording.json"), manifest).expect("write manifest");
        for (name, contents) in files {
            std::fs::write(dir.path().join(name), contents).expect("write recording");
        }
        dir
    }

    fn read(dir: &tempfile::TempDir) -> Result<String, TranscriptError> {
        let path = Utf8Path::from_path(dir.path()).expect("utf8 path");
        read_session(path).map(|(_, transcript)| transcript)
    }

    #[test]
    fn recordings_are_offset_by_their_start_time() {
        let manifest = r#"{"sessionId":"22fcd533-5e72-4db7-aa0f-29952dbbca9f","startTime":100,"duration":90,
            "files":[{"fileName":"recording-0.cast","startTime":100,"duration":10},
                     {"fileName":"recording-1.cast","startTime":160,"duration":30}],
            "logs":[{"fileName":"log-0.slog"}]}"#;
        let first: &[u8] = b"{\"version\": 2}\n[1.5,\"o\",\"whoami\\r\\n\"]\n";
        let second: &[u8] = b"{\"version\": 2}\n[2.0,\"o\",\"exit\\r\\n\"]\n";
        let dir = session_dir(manifest, &[("recording-0.cast", first), ("recording-1.cast", second)]);

        assert_eq!(read(&dir).expect("transcript"), "[1.5] whoami\n[62.0] exit\n");
    }

    #[test]
    fn trp_recordings_are_decoded() {
        let manifest = r#"{"sessionId":"22fcd533-5e72-4db7-aa0f-29952dbbca9f","startTime":100,"duration":9,
            "files":[{"fileName":"recording-0.trp","startTime":100,"duration":9}]}"#;
        let mut trp = Vec::new();
        for (time_delta, event_type, payload) in [(0u32, 4u16, &b""[..]), (2500, 0, &b"uptime\r\n"[..])] {
            trp.extend_from_slice(&time_delta.to_le_bytes());
            trp.extend_from_slice(&event_type.to_le_bytes());
            trp.extend_from_slice(&u16::try_from(payload.len()).expect("small").to_le_bytes());
            trp.extend_from_slice(payload);
        }
        let dir = session_dir(manifest, &[("recording-0.trp", &trp)]);

        assert_eq!(read(&dir).expect("transcript"), "[2.5] uptime\n");
    }

    #[test]
    fn video_only_sessions_are_unsupported() {
        let manifest = r#"{"sessionId":"22fcd533-5e72-4db7-aa0f-29952dbbca9f","startTime":1,"duration":5,
            "files":[{"fileName":"recording-0.webm","startTime":1,"duration":5}]}"#;
        let dir = session_dir(manifest, &[]);

        assert_eq!(
            read(&dir).expect_err("webm only").to_string(),
            "unsupported recording type: webm"
        );
    }

    #[test]
    fn missing_sessions_have_no_recording() {
        let dir = tempfile::tempdir().expect("temp dir");

        assert!(matches!(read(&dir), Err(TranscriptError::NoRecording)));
    }
}
