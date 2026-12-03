//! Per-operation event channel.
//!
//! For each executed operation the broker opens a dedicated local named pipe and
//! streams `NOW_BROKER` event frames to the client (see the `event_channel` module
//! of `now-policy-api`): a `Hello` frame first, then `Stdout`/`Stderr` data frames
//! (only when the request opted in via `CaptureOutput`), a `StatusUpdated` frame on
//! every status transition, and a final `Finish` frame once the operation reaches a
//! terminal status.
//!
//! Writing is strictly best-effort: a client that never connects, connects late,
//! reads too slowly, or disconnects early must never stall or fail the operation.
//! Producers push into a bounded in-memory queue; when the per-stream byte budget
//! is exhausted, the oldest queued data is dropped and accounted for with
//! `StdoutOverflow` / `StderrOverflow` frames marking the gap. When the client
//! disconnects or stops reading, the queue is abandoned and producers become
//! no-ops.

use std::collections::VecDeque;
use std::mem;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use now_policy_api::event_channel::{EventFrame, MAX_EVENT_FRAME_BODY_BYTES};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Prefix of per-operation event pipe names (without the `\\.\pipe\` namespace).
pub const OPERATION_PIPE_PREFIX: &str = "Devolutions.Now.PackageBroker.Operation.";

/// Maximum bytes of not-yet-written output buffered per stream (stdout / stderr).
///
/// When the budget is exhausted (client absent or reading too slowly), the oldest
/// queued data is dropped and reported through overflow frames, so a client always
/// receives the most recent output.
const PER_STREAM_BUDGET_BYTES: usize = 1024 * 1024;

/// Bare pipe name for an operation's event channel, as returned to clients in the
/// `EventChannel` descriptor (no `\\.\pipe\` prefix, matching the protocol samples).
pub fn operation_pipe_name(operation_id: &str) -> String {
    format!("{OPERATION_PIPE_PREFIX}{operation_id}")
}

/// UTF-8-safe splitter turning a stream of raw bytes into `String` chunks.
///
/// Bytes may arrive split in the middle of a multi-byte UTF-8 sequence; the
/// incomplete trailing sequence is buffered until more bytes arrive. Invalid
/// sequences are replaced with U+FFFD (lossy). Yielded chunks never exceed
/// [`MAX_EVENT_FRAME_BODY_BYTES`] and never split a character across chunks.
#[derive(Debug, Default)]
pub struct Utf8StreamChunker {
    /// Incomplete trailing UTF-8 sequence carried over to the next push (< 4 bytes).
    pending: Vec<u8>,
}

impl Utf8StreamChunker {
    /// Feed raw bytes; returns zero or more complete UTF-8 chunks.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        let mut buffer = mem::take(&mut self.pending);
        buffer.extend_from_slice(bytes);

        let mut decoded = String::new();
        let mut rest: &[u8] = &buffer;
        loop {
            match core::str::from_utf8(rest) {
                Ok(valid) => {
                    decoded.push_str(valid);
                    break;
                }
                Err(error) => {
                    let (valid, after_valid) = rest.split_at(error.valid_up_to());
                    // INVARIANT: `valid` covers `error.valid_up_to()` bytes, which
                    // `from_utf8` guarantees to be valid UTF-8.
                    decoded.push_str(core::str::from_utf8(valid).expect("validated prefix"));
                    match error.error_len() {
                        Some(invalid_len) => {
                            decoded.push(char::REPLACEMENT_CHARACTER);
                            rest = &after_valid[invalid_len..];
                        }
                        None => {
                            // Unexpected end of input: possibly a character split
                            // across reads; wait for more bytes.
                            self.pending = after_valid.to_vec();
                            break;
                        }
                    }
                }
            }
        }

        split_at_char_boundaries(decoded, MAX_EVENT_FRAME_BODY_BYTES)
    }

    /// Like [`Self::push`], but fails instead of substituting invalid sequences.
    pub fn push_strict(&mut self, bytes: &[u8]) -> Result<Vec<String>, InvalidUtf8> {
        let mut buffer = mem::take(&mut self.pending);
        buffer.extend_from_slice(bytes);

        let (valid_len, incomplete_tail) = match core::str::from_utf8(&buffer) {
            Ok(_) => (buffer.len(), false),
            Err(error) if error.error_len().is_none() => (error.valid_up_to(), true),
            Err(_) => return Err(InvalidUtf8),
        };

        if incomplete_tail {
            self.pending = buffer.split_off(valid_len);
        }
        // INVARIANT: the first `valid_len` bytes were validated above.
        let decoded = String::from_utf8(buffer).expect("validated prefix");
        Ok(split_at_char_boundaries(decoded, MAX_EVENT_FRAME_BODY_BYTES))
    }

    /// Whether a character is still waiting for its remaining bytes.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Flush the buffered incomplete sequence (if any) at end of stream.
    pub fn flush(&mut self) -> Option<String> {
        if self.pending.is_empty() {
            return None;
        }
        self.pending.clear();
        // The pending bytes can no longer be completed: they decode lossily to a
        // single replacement character.
        Some(char::REPLACEMENT_CHARACTER.to_string())
    }
}

/// Output that is not valid UTF-8 and so cannot be forwarded without alteration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidUtf8;

/// Split `text` into chunks of at most `max_bytes` bytes, cutting only at
/// character boundaries.
fn split_at_char_boundaries(text: String, max_bytes: usize) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    if text.len() <= max_bytes {
        return vec![text];
    }

    let mut chunks = Vec::new();
    let mut rest = text.as_str();
    while rest.len() > max_bytes {
        let mut cut = max_bytes;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        chunks.push(rest[..cut].to_owned());
        rest = &rest[cut..];
    }
    if !rest.is_empty() {
        chunks.push(rest.to_owned());
    }
    chunks
}

/// Which output stream a data chunk belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// State of one output stream inside the queue.
#[derive(Debug, Default)]
struct StreamState {
    chunker: Utf8StreamChunker,
    /// Bytes of queued (not yet consumed) data frames for this stream.
    queued_bytes: usize,
    /// Bytes dropped by evictions that were not yet reported to the client.
    ///
    /// Emitted lazily as a single overflow frame right before the next data
    /// frame of this stream (or before `Finish`), so evictions never grow the
    /// queue and consecutive gaps coalesce regardless of stream interleaving.
    pending_overflow: u64,
}

#[derive(Debug)]
struct QueueState {
    items: VecDeque<EventFrame>,
    stdout: StreamState,
    stderr: StreamState,
    /// Set once `finish` was queued (or the channel was abandoned); no further
    /// items are accepted.
    closed: bool,
    /// Strict sinks never alter or drop output: any loss closes the queue without
    /// a `Finish` frame, so a reader sees end-of-stream before `Finish`.
    strict: bool,
}

impl QueueState {
    fn stream_mut(&mut self, stream: OutputStream) -> &mut StreamState {
        match stream {
            OutputStream::Stdout => &mut self.stdout,
            OutputStream::Stderr => &mut self.stderr,
        }
    }
}

/// Shared bounded event queue between producers (executor, tracker) and the
/// pipe writer task.
#[derive(Debug)]
struct EventQueue {
    state: Mutex<QueueState>,
    /// Signalled whenever an item is queued or the queue is closed.
    notify: Notify,
    /// Fired when the queue is closed (operation reached a terminal status).
    finished: CancellationToken,
}

/// Cloneable producer handle for an operation's event channel.
///
/// All methods are non-blocking and infallible: they enqueue frames for the
/// writer task (or drop data once the bounded budget is exhausted) and are safe
/// to call from blocking threads.
#[derive(Debug, Clone)]
pub struct OperationEventSink {
    queue: Arc<EventQueue>,
}

impl OperationEventSink {
    fn new() -> Self {
        Self::with_strictness(false)
    }

    /// Sink for consumers that must know the output is complete.
    ///
    /// Output is never altered or evicted: invalid UTF-8, a full queue, or
    /// [`Self::mark_incomplete`] closes the stream without `Finish`, and no
    /// overflow frames are ever emitted.
    // UNTESTED: Strict output must be exclusive to the submitting process; a same-user reader can take pipe bytes.
    // Before exposing a strict channel, verify connected-handle duplication against the real service.
    #[cfg(test)]
    pub(crate) fn new_strict() -> Self {
        Self::with_strictness(true)
    }

    fn with_strictness(strict: bool) -> Self {
        Self {
            queue: Arc::new(EventQueue {
                state: Mutex::new(QueueState {
                    items: VecDeque::new(),
                    stdout: StreamState::default(),
                    stderr: StreamState::default(),
                    closed: false,
                    strict,
                }),
                notify: Notify::new(),
                finished: CancellationToken::new(),
            }),
        }
    }

    /// Queue raw stdout bytes (chunked into UTF-8-safe data frames).
    pub fn stdout(&self, bytes: &[u8]) {
        self.push_output(OutputStream::Stdout, bytes);
    }

    /// Queue raw stderr bytes (chunked into UTF-8-safe data frames).
    pub fn stderr(&self, bytes: &[u8]) {
        self.push_output(OutputStream::Stderr, bytes);
    }

    /// Queue a `StatusUpdated` notification frame.
    ///
    /// Never panics: an operation may be ended while a panic unwinds, where a second panic aborts the process.
    /// A queue whose lock is poisoned is used as it is.
    pub fn status_updated(&self) {
        let mut state = self.queue.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return;
        }
        state.items.push_back(EventFrame::StatusUpdated);
        drop(state);
        self.queue.notify.notify_one();
    }

    /// Queue the final `Finish` frame and close the queue.
    ///
    /// Flushes buffered incomplete UTF-8 sequences first, so `Finish` is always
    /// the last frame.
    ///
    /// Never panics, for the reason [`Self::status_updated`] does not.
    pub fn finish(&self) {
        let mut state = self.queue.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return;
        }
        if state.strict {
            if state.stdout.chunker.has_pending() || state.stderr.chunker.has_pending() {
                Self::close_incomplete(state, &self.queue);
            } else {
                state.items.push_back(EventFrame::Finish);
                state.closed = true;
                drop(state);
                self.queue.finished.cancel();
                self.queue.notify.notify_one();
            }
            return;
        }
        for stream in [OutputStream::Stdout, OutputStream::Stderr] {
            let tail = state.stream_mut(stream).chunker.flush();
            if let Some(tail) = tail {
                Self::enqueue_chunk(&mut state, stream, tail);
            }
        }
        state.items.push_back(EventFrame::Finish);
        state.closed = true;
        drop(state);
        self.queue.finished.cancel();
        self.queue.notify.notify_one();
    }

    /// Whether the sink requires complete output.
    pub fn is_strict(&self) -> bool {
        self.queue.state.lock().unwrap_or_else(PoisonError::into_inner).strict
    }

    /// Record that output was lost or could not be read completely.
    ///
    /// On a strict sink this closes the stream without `Finish` (already queued
    /// frames are still delivered first). On a legacy sink it does nothing.
    pub fn mark_incomplete(&self) {
        let state = self.queue.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed || !state.strict {
            return;
        }
        Self::close_incomplete(state, &self.queue);
    }

    fn close_incomplete(mut state: MutexGuard<'_, QueueState>, queue: &EventQueue) {
        state.closed = true;
        drop(state);
        queue.finished.cancel();
        queue.notify.notify_one();
    }

    /// Abandon the queue: the client is gone, so buffered frames are released and
    /// all further producer calls become no-ops.
    fn abandon(&self) {
        let mut state = self.queue.state.lock().expect("event queue lock poisoned");
        state.items.clear();
        state.stdout = StreamState::default();
        state.stderr = StreamState::default();
        state.closed = true;
        drop(state);
        self.queue.finished.cancel();
        self.queue.notify.notify_one();
    }

    fn push_output(&self, stream: OutputStream, bytes: &[u8]) {
        let mut state = self.queue.state.lock().expect("event queue lock poisoned");
        if state.closed {
            return;
        }
        if state.strict {
            let chunks = match state.stream_mut(stream).chunker.push_strict(bytes) {
                Ok(chunks) => chunks,
                Err(InvalidUtf8) => {
                    Self::close_incomplete(state, &self.queue);
                    return;
                }
            };
            let needed: usize = chunks.iter().map(String::len).sum();
            if state.stream_mut(stream).queued_bytes + needed > PER_STREAM_BUDGET_BYTES {
                Self::close_incomplete(state, &self.queue);
                return;
            }
            let queued_any = !chunks.is_empty();
            for chunk in chunks {
                state.stream_mut(stream).queued_bytes += chunk.len();
                state.items.push_back(data_frame(stream, chunk));
            }
            drop(state);
            if queued_any {
                self.queue.notify.notify_one();
            }
            return;
        }
        let chunks = state.stream_mut(stream).chunker.push(bytes);
        let mut queued_any = false;
        for chunk in chunks {
            Self::enqueue_chunk(&mut state, stream, chunk);
            queued_any = true;
        }
        drop(state);
        if queued_any {
            self.queue.notify.notify_one();
        }
    }

    /// Queue one data chunk, respecting the per-stream byte budget.
    ///
    /// When the chunk does not fit, the *oldest* queued data frames of the same
    /// stream are evicted to make room, so a slow client always receives the most
    /// recent output. Dropped bytes accumulate in the stream's `pending_overflow`
    /// counter and are reported lazily by `next_frame`, so evictions strictly
    /// shrink the queue.
    fn enqueue_chunk(state: &mut QueueState, stream: OutputStream, chunk: String) {
        // INVARIANT: chunk.len() <= MAX_EVENT_FRAME_BODY_BYTES <= PER_STREAM_BUDGET_BYTES,
        // so evicting queued data always frees enough room.
        while state.stream_mut(stream).queued_bytes + chunk.len() > PER_STREAM_BUDGET_BYTES {
            if !Self::evict_oldest_data_frame(state, stream) {
                // Defensive: nothing left to evict; drop the new chunk instead.
                let stream_state = state.stream_mut(stream);
                stream_state.pending_overflow = stream_state.pending_overflow.saturating_add(chunk.len() as u64);
                return;
            }
        }
        state.stream_mut(stream).queued_bytes += chunk.len();
        state.items.push_back(data_frame(stream, chunk));
    }

    /// Evict the oldest queued data frame of `stream`, accounting the dropped
    /// bytes in the stream's `pending_overflow` counter.
    ///
    /// Returns false when no data frame of that stream is queued.
    fn evict_oldest_data_frame(state: &mut QueueState, stream: OutputStream) -> bool {
        let position = state.items.iter().position(|frame| {
            matches!(
                (stream, frame),
                (OutputStream::Stdout, EventFrame::Stdout(_)) | (OutputStream::Stderr, EventFrame::Stderr(_))
            )
        });
        let Some(position) = position else {
            return false;
        };

        let Some(evicted) = state.items.remove(position) else {
            return false;
        };
        let evicted_len = match &evicted {
            EventFrame::Stdout(data) | EventFrame::Stderr(data) => data.len(),
            // INVARIANT: `position` was found by matching a data frame of `stream`.
            _ => unreachable!("evicted frame is a data frame"),
        };
        let stream_state = state.stream_mut(stream);
        stream_state.queued_bytes -= evicted_len;
        stream_state.pending_overflow = stream_state.pending_overflow.saturating_add(evicted_len as u64);
        true
    }

    /// Take the pending overflow of `stream` as a protocol frame, if any.
    fn take_pending_overflow(state: &mut QueueState, stream: OutputStream) -> Option<EventFrame> {
        let stream_state = state.stream_mut(stream);
        if stream_state.pending_overflow == 0 {
            return None;
        }
        let bytes_skipped = u32::try_from(stream_state.pending_overflow).unwrap_or(u32::MAX);
        stream_state.pending_overflow = stream_state.pending_overflow.saturating_sub(u64::from(bytes_skipped));
        Some(overflow_frame(stream, bytes_skipped))
    }

    /// Wait for and take the next queued frame; `None` once the queue is closed
    /// and fully drained.
    pub(crate) async fn next_frame(&self) -> Option<EventFrame> {
        loop {
            let notified = self.queue.notify.notified();
            {
                let mut state = self.queue.state.lock().expect("event queue lock poisoned");
                // Report accumulated gaps right before the data they precede
                // (or before `Finish`, when no data of that stream survived).
                let overflow = match state.items.front() {
                    Some(EventFrame::Stdout(_)) => Self::take_pending_overflow(&mut state, OutputStream::Stdout),
                    Some(EventFrame::Stderr(_)) => Self::take_pending_overflow(&mut state, OutputStream::Stderr),
                    Some(EventFrame::Finish) => Self::take_pending_overflow(&mut state, OutputStream::Stdout)
                        .or_else(|| Self::take_pending_overflow(&mut state, OutputStream::Stderr)),
                    _ => None,
                };
                if let Some(frame) = overflow {
                    // The frame at the queue front is left in place for the next call.
                    self.queue.notify.notify_one();
                    return Some(frame);
                }
                if let Some(frame) = state.items.pop_front() {
                    match &frame {
                        EventFrame::Stdout(data) => state.stdout.queued_bytes -= data.len(),
                        EventFrame::Stderr(data) => state.stderr.queued_bytes -= data.len(),
                        _ => {}
                    }
                    // Wake any further waiter (Notify stores a single permit).
                    if !state.items.is_empty() {
                        self.queue.notify.notify_one();
                    }
                    return Some(frame);
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Completes once [`OperationEventSink::finish`] was called.
    async fn finished(&self) {
        self.queue.finished.cancelled().await;
    }
}

fn data_frame(stream: OutputStream, chunk: String) -> EventFrame {
    match stream {
        OutputStream::Stdout => EventFrame::Stdout(chunk),
        OutputStream::Stderr => EventFrame::Stderr(chunk),
    }
}

fn overflow_frame(stream: OutputStream, bytes_skipped: u32) -> EventFrame {
    match stream {
        OutputStream::Stdout => EventFrame::StdoutOverflow { bytes_skipped },
        OutputStream::Stderr => EventFrame::StderrOverflow { bytes_skipped },
    }
}

/// The protocol version an event channel announces in its `Hello` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelVersion {
    /// The version of the channel of an operation started on a 1.x route.
    V1_0,
    /// The version of the channel of an operation started by a 2.0 request ([§frames]).
    ///
    /// [§frames]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#frames
    V2_0,
}

impl ChannelVersion {
    /// The major and minor numbers of the version.
    #[cfg(windows)]
    fn numbers(self) -> (u16, u16) {
        use now_policy_api::event_channel::{EVENT_CHANNEL_VERSION_MAJOR, EVENT_CHANNEL_VERSION_MINOR};

        match self {
            Self::V1_0 => (EVENT_CHANNEL_VERSION_MAJOR, EVENT_CHANNEL_VERSION_MINOR),
            Self::V2_0 => (2, 0),
        }
    }
}

#[cfg(windows)]
pub use windows_channel::{
    AdmitClient, Audience, ChannelPipe, open_operation_channel, open_operation_channel_announcing,
    open_operation_channel_serving,
};

#[cfg(windows)]
mod windows_channel {
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Context as _;
    use now_policy_api::event_channel::EventFrame;
    use now_policy_api::{EventChannel, EventChannelKind};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, trace, warn};
    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::security::acl::{Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee};
    use win_api_wrappers::security::attributes::SecurityAttributesInit;
    use windows::Win32::Foundation::GENERIC_ALL;
    use windows::Win32::Security;
    use windows::Win32::Security::Authorization::SET_ACCESS;
    use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

    use super::{ChannelVersion, OperationEventSink, operation_pipe_name};

    /// How long the channel stays available for a late client connection after the
    /// operation finished without any client having connected.
    const NEVER_CONNECTED_LINGER: Duration = Duration::from_secs(60);

    /// After the final `Finish` frame is written, how long the writer waits for the
    /// client to drain the pipe and close its end before tearing the pipe down.
    const CLIENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

    /// How long a single frame write may remain pending before the client is
    /// considered stalled and the channel is abandoned. Writes only block once
    /// the kernel pipe buffer is full, i.e. the client stopped reading.
    const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

    /// After the channel refused a connection, how long its pipe does not listen ([§event-channel]).
    ///
    /// Telling who a client is costs the broker far more than connecting costs a client, so a process that connects in
    /// a loop would otherwise keep a thread of the broker busy.
    /// The pipe does not listen during the wait: a client that opens it then gets a busy pipe, not a late first frame.
    /// A pipe that listened would let a client connect up to this long before the channel tells who it is, and the
    /// process that connected could be gone by then, with its id given to another process.
    ///
    /// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
    // UNTESTED: The pause of a channel of the broker is the one second the contract states.
    // A shorter one lets a process that keeps connecting make the broker identify it more often than the contract
    // allows, and a longer one keeps the pipe busy for the owner longer than the contract says.
    // Every test of the pause gives its channel another one; when changing this value, check it against the contract.
    const REFUSAL_PAUSE: Duration = Duration::from_secs(1);

    /// How long the channel waits for the read of a refused connection to end once it closed the connection, after
    /// which it gives the pipe up.
    const REFUSED_READ_TIMEOUT: Duration = Duration::from_secs(5);

    /// How long the channel waits for the identification of a client connected to its pipe to complete, after which
    /// it gives the pipe up ([§event-channel]).
    ///
    /// An identification that does not complete would otherwise leave the pipe connected to a client the channel
    /// knows nothing of, and busy for every other client, for as long as the broker runs.
    /// An identification reads the executable of the client and validates its signature, which can take seconds, so
    /// the deadline is well above that.
    /// It is below the 60 seconds that the channel of an ended operation lives without a client it serves, which an
    /// identification makes later by its length at most.
    ///
    /// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
    // UNTESTED: The deadline of a channel of the broker is longer than an identification that completes takes, and
    // shorter than the 60 seconds the channel of an ended operation lives.
    // A shorter one closes the channel of an owner whose identification is slow, who then reads no output of the
    // operation; a longer one keeps a pipe that serves nobody busy for longer than a channel without a client lives.
    // Every test of the deadline gives its channel another one; when changing this value, check it against the time
    // the identification of a signed client takes on a loaded machine.
    const IDENTIFICATION_DEADLINE: Duration = Duration::from_secs(30);

    /// How long after the deadline of its channel an identification that the channel still waited for would be
    /// interrupted.
    ///
    /// The channel abandons an identification at its deadline, and interrupts it then.
    /// An identification interrupted while its channel waits for it could answer like one that refuses its client, and
    /// the channel would listen again where it must close, so this is a time that never comes.
    //
    // UNTESTED: No identification is interrupted while its channel waits for it.
    // One interrupted at the deadline of the channel, by a deadline of its own, races the channel closing, and the
    // channel listens again when the interruption wins.
    // No test tells that race from the channel closing first; when changing this value or the deadline given to the
    // identification, check that the deadline comes long after the channel abandoned the identification.
    const UNABANDONED_INTERRUPTION_DELAY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

    /// The pipe of a channel, for the identification of the client connected to it.
    ///
    /// The identification reaches the pipe through [`ChannelPipe::with`] only, so the pipe is the channel's to take
    /// back or to close whenever the identification asks it nothing, whether or not the identification ever returns.
    pub struct ChannelPipe {
        /// Where the pipe is, locked for each change and never while a query of the pipe runs.
        state: parking_lot::Mutex<PipeState>,
    }

    struct PipeState {
        /// The pipe, unless a query of it runs, or the channel took it back or gave it up.
        server: Option<NamedPipeServer>,
        /// Whether the channel gave the pipe up.
        given_up: bool,
    }

    impl ChannelPipe {
        pub(super) fn holding(server: NamedPipeServer) -> Self {
            Self {
                state: parking_lot::Mutex::new(PipeState {
                    server: Some(server),
                    given_up: false,
                }),
            }
        }

        /// Returns what `query` returns for the pipe, or `None` once the channel took the pipe back or gave it up.
        ///
        /// The pipe stays open while `query` runs, so `query` asks the pipe one thing and returns.
        /// One query runs at a time: a query made while another one runs finds no pipe.
        pub fn with<T>(&self, query: impl FnOnce(&NamedPipeServer) -> T) -> Option<T> {
            // The query has the pipe, and the lock is free while it runs, so the channel gives the pipe up without
            // waiting for the query.
            let server = self.state.lock().server.take()?;
            let answer = query(&server);

            let mut state = self.state.lock();
            if !state.given_up {
                state.server = Some(server);
            }
            // Otherwise the pipe closes here: the channel gave it up while `query` ran.

            Some(answer)
        }

        /// Takes the pipe back.
        ///
        /// The channel takes the pipe once the identification returned, when no query of it runs: a query that ran
        /// would put the pipe back afterwards, where nothing takes it.
        fn take(&self) -> Option<NamedPipeServer> {
            self.state.lock().server.take()
        }

        /// Closes the pipe without waiting for the identification: now, or as soon as the query of the pipe that
        /// runs now returns.
        pub(super) fn give_up(&self) {
            let mut state = self.state.lock();
            state.given_up = true;
            state.server.take();
        }
    }

    /// Tells whether the client of a connected event pipe is one the channel sends its frames to.
    ///
    /// The channel calls it off the async runtime, so it may block.
    /// A channel in which it panics, or does not return before the deadline of the channel, serves nobody.
    /// From that deadline on, the synchronous I/O it waits on is cancelled until it returns.
    pub type AdmitClient = Arc<dyn Fn(&ChannelPipe) -> bool + Send + Sync>;

    /// The connections an event channel sends its frames on ([§event-channel]).
    ///
    /// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
    #[derive(Clone)]
    pub enum Audience {
        /// The first connection, whatever process it is from.
        FirstConnection,
        /// The first connection whose client the function admits.
        ///
        /// The channel closes a connection whose client is not admitted without sending a frame on it, and after a
        /// pause listens again on the same pipe instance.
        Admitted(AdmitClient),
    }

    /// Create the event channel for an operation.
    ///
    /// The named pipe instance is created (with its security descriptor) before this
    /// function returns, so the path in the returned descriptor is immediately
    /// connectable. A background task then serves at most one client, best-effort.
    ///
    /// `client_sid` is the authenticated requesting user; only that user (plus
    /// SYSTEM and Administrators) can open the pipe.
    pub fn open_operation_channel(
        operation_id: &str,
        client_sid: &Sid,
    ) -> anyhow::Result<(OperationEventSink, EventChannel)> {
        open_operation_channel_announcing(ChannelVersion::V1_0, operation_id, client_sid)
    }

    /// Create the event channel for an operation, whose `Hello` frame announces `version`.
    ///
    /// It is otherwise [`open_operation_channel`], except that SYSTEM and Administrators open the pipe of a channel
    /// announcing 2.0 for reading only, as the client user does.
    pub fn open_operation_channel_announcing(
        version: ChannelVersion,
        operation_id: &str,
        client_sid: &Sid,
    ) -> anyhow::Result<(OperationEventSink, EventChannel)> {
        open_operation_channel_serving(Audience::FirstConnection, version, operation_id, client_sid)
    }

    /// Create the event channel for an operation, which sends its frames on a connection of `audience`.
    ///
    /// It is otherwise [`open_operation_channel_announcing`].
    pub fn open_operation_channel_serving(
        audience: Audience,
        version: ChannelVersion,
        operation_id: &str,
        client_sid: &Sid,
    ) -> anyhow::Result<(OperationEventSink, EventChannel)> {
        open_operation_channel_pausing(
            audience,
            REFUSAL_PAUSE,
            IDENTIFICATION_DEADLINE,
            version,
            operation_id,
            client_sid,
        )
    }

    /// Create the event channel for an operation, which waits `refusal_pause` after it refused a connection, and
    /// `identification_deadline` for the identification of a client to complete.
    ///
    /// It is otherwise [`open_operation_channel_serving`], whose channels wait [`REFUSAL_PAUSE`] and
    /// [`IDENTIFICATION_DEADLINE`].
    pub(super) fn open_operation_channel_pausing(
        audience: Audience,
        refusal_pause: Duration,
        identification_deadline: Duration,
        version: ChannelVersion,
        operation_id: &str,
        client_sid: &Sid,
    ) -> anyhow::Result<(OperationEventSink, EventChannel)> {
        let sink = OperationEventSink::new();
        let pipe_name = operation_pipe_name(operation_id);
        let pipe_path = format!(r"\\.\pipe\{pipe_name}");

        let security_attributes = build_channel_security_attributes(version, client_sid)
            .context("failed to build event channel security attributes")?;

        // SAFETY: `create_with_security_attributes_raw` requires a pointer to a valid
        // `SECURITY_ATTRIBUTES` living across the call. `security_attributes` owns the
        // structure and its descriptor and outlives the call; `CreateNamedPipeW` copies
        // the descriptor and does not retain the pointer.
        //
        // The pipe is created duplex even though the protocol is one-way (server to
        // client): the DACL grants the client read access only, so nothing can be
        // written back, while the server end keeps read access so the post-`Finish`
        // drain wait below can block until the client closes its end.
        let server = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .create_with_security_attributes_raw(&pipe_path, security_attributes.as_mut_ptr().cast())
        }
        .with_context(|| format!("failed to create event channel pipe '{pipe_path}'"))?;

        let descriptor = EventChannel {
            kind: EventChannelKind::LocalPipe,
            path: pipe_name,
        };

        let writer_sink = sink.clone();
        let operation_id = operation_id.to_owned();
        tokio::spawn(async move {
            run_channel(
                audience,
                refusal_pause,
                identification_deadline,
                version,
                server,
                writer_sink,
                &operation_id,
            )
            .await;
        });

        Ok((sink, descriptor))
    }

    /// Serve one client connection on the operation's event pipe, best-effort.
    async fn run_channel(
        audience: Audience,
        refusal_pause: Duration,
        identification_deadline: Duration,
        version: ChannelVersion,
        server: NamedPipeServer,
        sink: OperationEventSink,
        operation_id: &str,
    ) {
        let connected = match audience {
            Audience::FirstConnection => Ok(accept_first(server, &sink).await),
            Audience::Admitted(admit) => {
                accept_admitted(
                    server,
                    &sink,
                    &admit,
                    refusal_pause,
                    identification_deadline,
                    operation_id,
                )
                .await
            }
        };
        let mut server = match connected {
            Ok(Some(server)) => server,
            Ok(None) => {
                debug!(operation_id, "No client connected to the event channel");
                return;
            }
            Err(error) => {
                // Nobody will read the queue, so it takes no more output.
                sink.abandon();
                warn!(
                    operation_id,
                    error = format!("{error:#}"),
                    "Event channel failed before it served a client, continuing without streaming"
                );
                return;
            }
        };

        debug!(operation_id, "Client connected to the event channel");

        let (version_major, version_minor) = version.numbers();
        let hello = EventFrame::Hello {
            version_major,
            version_minor,
        };
        if let Err(error) = write_frame(&mut server, &hello).await {
            sink.abandon();
            debug!(
                operation_id,
                %error,
                "Event channel client disconnected or stalled, continuing without streaming"
            );
            return;
        }

        while let Some(frame) = sink.next_frame().await {
            if let Err(error) = write_frame(&mut server, &frame).await {
                // Best-effort: an abrupt client disconnect is the normal teardown
                // path (clients close the pipe on cancel/completion); release the
                // queue and let the operation run to completion unaffected.
                sink.abandon();
                debug!(
                    operation_id,
                    %error,
                    "Event channel client disconnected or stalled, continuing without streaming"
                );
                return;
            }
        }

        // All frames (ending with `Finish`) were handed to the pipe; give the
        // client a bounded amount of time to drain and close its end so buffered
        // data is not discarded by our handle closing first. The client is
        // restricted to read access by the DACL, so this read only ever completes
        // when the client closes the pipe.
        let _ = tokio::time::timeout(CLIENT_DRAIN_TIMEOUT, async {
            let mut scratch = [0u8; 16];
            loop {
                match server.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        debug!(operation_id, "Event channel closed");
    }

    /// Waits for the first connection on `server`, and returns the pipe once a client is connected.
    ///
    /// Returns `None` when no client connects before the channel stops waiting for one.
    async fn accept_first(server: NamedPipeServer, sink: &OperationEventSink) -> Option<NamedPipeServer> {
        // Wait for a client; once the operation finishes without one, linger only
        // for a bounded grace period so late clients can still fetch the frames.
        let connected = tokio::select! {
            result = server.connect() => result.is_ok(),
            () = sink.finished() => {
                matches!(
                    tokio::time::timeout(NEVER_CONNECTED_LINGER, server.connect()).await,
                    Ok(Ok(()))
                )
            }
        };

        connected.then_some(server)
    }

    /// Waits for the first connection on `server` whose client `admit` admits, and returns the pipe connected to it.
    ///
    /// The channel asks `admit` about a client as soon as that client is connected, and waits
    /// `identification_deadline` for the answer.
    /// After it refused a connection, its pipe listens again once `refusal_pause` has passed.
    ///
    /// Returns `Ok(None)` when no such client connects before the channel stops waiting for one.
    /// Returns an error when the channel can no longer tell who its pipe is connected to: the pipe is then closed,
    /// and the channel serves nobody.
    async fn accept_admitted(
        server: NamedPipeServer,
        sink: &OperationEventSink,
        admit: &AdmitClient,
        refusal_pause: Duration,
        identification_deadline: Duration,
        operation_id: &str,
    ) -> anyhow::Result<Option<NamedPipeServer>> {
        // UNTESTED: The wait for the end of the channel is one wait for the whole loop: its 60 seconds start the first
        // time the loop looks at the wait once the status is terminal, and no refused connection starts them again.
        // A wait that started again with each refused connection would let a process that connects in a loop keep the
        // pipe and the queued output for as long as it likes.
        // The loop looks at the wait only where it pauses and where it listens.
        // A status that becomes terminal while the channel identifies a client it then refuses, or closes the
        // connection of that client, therefore starts the 60 seconds once that is over, and a wait that ends at such
        // a time closes the channel once that is over.
        // The start is late once at most, and the end is late once at most, whatever the clients do.
        // No test waits 60 seconds; when changing this function, keep one wait for the whole loop, and let it win over
        // the pause and over the listening.
        let linger = async {
            sink.finished().await;
            tokio::time::sleep(NEVER_CONNECTED_LINGER).await;
        };
        tokio::pin!(linger);

        let mut server = server;
        // When the pipe listens again, once the channel refused a connection.
        let mut listens_from = None;

        loop {
            if let Some(listens_from) = listens_from {
                // The pipe accepts no client until it listens.
                tokio::select! {
                    biased;
                    () = &mut linger => return Ok(None),
                    () = tokio::time::sleep_until(listens_from) => {}
                }
            }

            let connected = tokio::select! {
                // A client that connects in a loop is always there, and must not keep the wait from ending.
                biased;
                () = &mut linger => return Ok(None),
                connected = server.connect() => connected,
            };
            // UNTESTED: A channel that fails to listen, to close a connection it refused, or to see the read of that
            // connection end with nothing read, serves nobody and gives its pipe up: each of these exits returns its
            // error at once, which drops the pipe, and the caller closes the queue.
            // After any of them the channel no longer knows who its pipe is connected to, and the frames it would
            // write next could reach a client it refused.
            // These are the failures for which the contract has the broker close the channel (CONTRACT.wire.md
            // §event-channel).
            // No test makes a pipe fail in these ways; when changing this function, check that none of these exits
            // listens again or returns the pipe.
            connected.context("failed to listen on the event pipe")?;
            if listens_from.is_some() {
                // The pipe still holds the result of a read it started while no client was connected.
                // Taking it makes the pipe read for this connection, which the wait for the served client to close
                // its end relies on.
                let _ = server.try_read(&mut [0u8; 1]);
            }

            // UNTESTED: The channel hands a client to its identification as soon as the client is connected: this
            // function awaits nothing between the two, and the identification starts when a thread of the blocking
            // pool takes it.
            // In any time left between them, the process that connected may exit and its id go to another process,
            // which the channel would then identify in its place.
            // No test bounds that time; when changing this function, keep every wait, the pause after a refusal
            // included, out of the lines between the connection and this call.
            let pipe = Arc::new(ChannelPipe::holding(server));
            // Cancelled once the channel no longer waits for the identification, however this function ends.
            let abandoned = CancellationToken::new();
            let _abandoned = abandoned.clone().drop_guard();
            // The identification is interrupted once the channel abandoned it, and not at a deadline of its own.
            let admission = crate::pipe::spawn_cancellable_capture(
                std::time::Instant::now() + identification_deadline + UNABANDONED_INTERRUPTION_DELAY,
                abandoned.clone(),
                {
                    let admit = Arc::clone(admit);
                    let pipe = Arc::clone(&pipe);
                    move || Ok(admit(&pipe))
                },
            );
            let admitted = match tokio::time::timeout(identification_deadline, admission).await {
                // An identification that panics, or that no thread could run, leaves the pipe to this function, which
                // drops it with the error it returns, so the channel serves nobody.
                Ok(admitted) => admitted
                    .context("failed to tell whether the event channel admits a client")?
                    .context("failed to run the identification of a client of the event channel")?,
                Err(_) => {
                    // UNTESTED: The identification that the broker gives its channels waits for other processes in
                    // synchronous file I/O only, which this cancellation interrupts until the identification returns.
                    // One that also waited for something else, such as a lock or an event, would keep its thread of
                    // the blocking pool for as long as that wait lasts, and a client that makes it wait on every
                    // channel would leave the pool without a thread.
                    // The test of this cancellation blocks its identification in a read; when changing what
                    // identifies the clients of a channel, check what it waits for.
                    abandoned.cancel();
                    // Nothing here waits for the identification to end.
                    pipe.give_up();
                    anyhow::bail!(
                        "the identification of a client of the event channel did not complete within {identification_deadline:?}"
                    );
                }
            };
            // A channel that gave its pipe up returned above, so none is found here only when a query of the pipe
            // panicked, which closed the pipe, and the identification returned all the same.
            server = pipe
                .take()
                .context("the event channel no longer holds the pipe of the client it identified")?;
            if admitted {
                return Ok(Some(server));
            }

            // A process that is refused may connect again after every pause, for as long as the operation runs.
            trace!(operation_id, "Refused a connection to the event channel");
            // The same instance listens again: the pipe never has a second one.
            server
                .disconnect()
                .context("failed to close a refused connection to the event channel")?;
            // The pipe started a read when the client connected, which the disconnection ends.
            // Its end is awaited here, so that it is not taken for something the next client did.
            // A client has no write access to the pipe, and a disconnection ends a read at once.
            match tokio::time::timeout(REFUSED_READ_TIMEOUT, server.read(&mut [0u8; 1])).await {
                Ok(Ok(0) | Err(_)) => {}
                Ok(Ok(_)) => anyhow::bail!("a refused connection to the event channel sent bytes"),
                Err(_) => anyhow::bail!(
                    "the read of a refused connection to the event channel did not end within {REFUSED_READ_TIMEOUT:?}"
                ),
            }
            listens_from = Some(tokio::time::Instant::now() + refusal_pause);
        }
    }

    /// Write one frame with a bounded deadline.
    ///
    /// A connected client that stops reading would otherwise leave the write
    /// pending forever once the kernel pipe buffer fills, retaining the writer
    /// task, pipe handle, and queued data indefinitely.
    async fn write_frame(server: &mut NamedPipeServer, frame: &EventFrame) -> anyhow::Result<()> {
        let bytes = frame.encode().context("failed to encode event frame")?;
        // No explicit flush: named pipe writes go straight to the kernel pipe
        // buffer, and tokio's named pipe `flush` is a no-op anyway.
        tokio::time::timeout(WRITE_STALL_TIMEOUT, server.write_all(&bytes))
            .await
            .map_err(|_| anyhow::anyhow!("client stopped reading (write pending for {WRITE_STALL_TIMEOUT:?})"))?
            .context("failed to write event frame")?;
        Ok(())
    }

    /// The access the event pipe of an operation grants, when its channel announces `version`:
    /// - SYSTEM and Administrators: read on a channel that announces 2.0 ([§event-channel]), and full control on
    ///   one that announces 1.0, which 1.x clients may depend on
    /// - requesting client user: read (the channel is one-way, server to client)
    ///
    /// The broker's own end is the handle that created the pipe, whose access these entries do not decide.
    ///
    /// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
    pub(super) fn channel_access_entries(
        version: ChannelVersion,
        client_sid: &Sid,
    ) -> anyhow::Result<[ExplicitAccess; 3]> {
        let system_sid =
            Sid::from_well_known(Security::WinLocalSystemSid, None).context("failed to create SYSTEM SID")?;
        let admins_sid = Sid::from_well_known(Security::WinBuiltinAdministratorsSid, None)
            .context("failed to create Administrators SID")?;

        // UNTESTED: A process of the local system or of an elevated member of the Administrators group opens the pipe
        // of a 2.0 operation for reading, and no entry grants it write access to the data of the pipe.
        // Full control would let those two principals write to the channel.
        // The entries do not decide what the owner of the pipe can do: it keeps the right to read and to change the
        // DACL.
        // The tests read these entries and open the pipe as the user that runs them only; when changing the entries
        // or how the descriptor is built from them, open such a pipe for reading and for writing from a process of
        // each of the two principals.
        //
        // Full control is for the version existing 1.x clients use, and no other: a version added to the type gets
        // its access decided here.
        let privileged_access = match version {
            ChannelVersion::V1_0 => GENERIC_ALL.0,
            ChannelVersion::V2_0 => FILE_GENERIC_READ.0,
        };

        Ok([
            ExplicitAccess {
                access_permissions: privileged_access,
                access_mode: SET_ACCESS,
                inheritance: Security::ACE_FLAGS(0),
                trustee: Trustee::Sid(system_sid),
            },
            ExplicitAccess {
                access_permissions: privileged_access,
                access_mode: SET_ACCESS,
                inheritance: Security::ACE_FLAGS(0),
                trustee: Trustee::Sid(admins_sid),
            },
            ExplicitAccess {
                access_permissions: FILE_GENERIC_READ.0,
                access_mode: SET_ACCESS,
                inheritance: Security::ACE_FLAGS(0),
                trustee: Trustee::Sid(client_sid.clone()),
            },
        ])
    }

    /// Security descriptor for a per-operation event pipe, whose DACL is protected and has the entries of
    /// [`channel_access_entries`] only.
    fn build_channel_security_attributes(
        version: ChannelVersion,
        client_sid: &Sid,
    ) -> anyhow::Result<win_api_wrappers::security::attributes::SecurityAttributes> {
        let entries = channel_access_entries(version, client_sid)?;

        let empty_acl = Acl::new().context("failed to create empty ACL")?;
        let dacl = empty_acl.set_entries(&entries).context("failed to set ACL entries")?;

        Ok(SecurityAttributesInit {
            dacl: Some(InheritableAcl {
                kind: InheritableAclKind::Protected,
                acl: dacl,
            }),
            ..Default::default()
        }
        .init())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(chunker: &mut Utf8StreamChunker, parts: &[&[u8]]) -> Vec<String> {
        let mut out = Vec::new();
        for part in parts {
            out.extend(chunker.push(part));
        }
        if let Some(tail) = chunker.flush() {
            out.push(tail);
        }
        out
    }

    #[test]
    fn chunker_passes_ascii_through() {
        let mut chunker = Utf8StreamChunker::default();
        assert_eq!(collect(&mut chunker, &[b"hello world"]), ["hello world"]);
    }

    #[test]
    fn chunker_reassembles_char_split_across_pushes() {
        let bytes = "héllo π".as_bytes();
        for split in 1..bytes.len() {
            let mut chunker = Utf8StreamChunker::default();
            let chunks = collect(&mut chunker, &[&bytes[..split], &bytes[split..]]);
            assert_eq!(chunks.concat(), "héllo π", "split at {split}");
        }
    }

    #[test]
    fn chunker_replaces_invalid_bytes() {
        let mut chunker = Utf8StreamChunker::default();
        let chunks = collect(&mut chunker, &[&[b'a', 0xff, 0xfe, b'b']]);
        assert_eq!(chunks.concat(), "a\u{FFFD}\u{FFFD}b");
    }

    #[test]
    fn chunker_flushes_incomplete_trailing_sequence_as_replacement() {
        let mut chunker = Utf8StreamChunker::default();
        // First two bytes of a three-byte character.
        let chunks = collect(&mut chunker, &[&[b'x', 0xE2, 0x82]]);
        assert_eq!(chunks.concat(), "x\u{FFFD}");
    }

    #[test]
    fn chunker_respects_max_frame_body_size_and_char_boundaries() {
        // 'é' is 2 bytes; an odd max forces the boundary check to back off.
        let text = "é".repeat(MAX_EVENT_FRAME_BODY_BYTES); // 2 * MAX bytes total.
        let mut chunker = Utf8StreamChunker::default();
        let chunks = chunker.push(text.as_bytes());
        assert!(chunks.len() >= 2);
        for chunk in &chunks {
            assert!(chunk.len() <= MAX_EVENT_FRAME_BODY_BYTES);
            assert!(chunk.chars().all(|c| c == 'é'));
        }
        assert_eq!(chunks.concat(), text);
    }

    #[test]
    fn split_at_char_boundaries_never_splits_chars() {
        let text = "aπ".repeat(10);
        let chunks = split_at_char_boundaries(text.clone(), 4);
        assert!(chunks.iter().all(|c| c.len() <= 4));
        assert_eq!(chunks.concat(), text);
    }

    #[tokio::test]
    async fn sink_orders_data_status_and_finish() {
        let sink = OperationEventSink::new();
        sink.stdout(b"out");
        sink.status_updated();
        sink.stderr(b"err");
        sink.finish();

        let mut frames = Vec::new();
        while let Some(frame) = sink.next_frame().await {
            frames.push(frame);
        }
        assert_eq!(
            frames,
            [
                EventFrame::Stdout("out".to_owned()),
                EventFrame::StatusUpdated,
                EventFrame::Stderr("err".to_owned()),
                EventFrame::Finish,
            ]
        );
    }

    #[tokio::test]
    async fn sink_ignores_events_after_finish() {
        let sink = OperationEventSink::new();
        sink.finish();
        sink.stdout(b"late");
        sink.status_updated();
        sink.finish();

        assert_eq!(sink.next_frame().await, Some(EventFrame::Finish));
        assert_eq!(sink.next_frame().await, None);
    }

    #[tokio::test]
    async fn sink_accounts_overflow_when_budget_is_exhausted() {
        let sink = OperationEventSink::new();
        let chunk = vec![b'a'; 64 * 1024];
        let pushes = 64; // 4 MiB total, way over the 1 MiB budget.
        for _ in 0..pushes {
            sink.stdout(&chunk);
        }
        sink.finish();

        let mut received = 0usize;
        let mut skipped = 0u64;
        let mut saw_finish = false;
        while let Some(frame) = sink.next_frame().await {
            match frame {
                EventFrame::Stdout(data) => received += data.len(),
                EventFrame::StdoutOverflow { bytes_skipped } => skipped += u64::from(bytes_skipped),
                EventFrame::Finish => saw_finish = true,
                other => panic!("unexpected frame: {other:?}"),
            }
        }

        assert!(saw_finish);
        assert!(skipped > 0, "expected dropped bytes");
        assert!(received <= PER_STREAM_BUDGET_BYTES);
        assert_eq!(received as u64 + skipped, (chunk.len() * pushes) as u64);
    }

    #[tokio::test]
    async fn sink_drops_oldest_data_and_keeps_most_recent() {
        let sink = OperationEventSink::new();
        let frame_len = 64 * 1024;
        // Fill the budget exactly, then push one more chunk of a distinct byte.
        let old = vec![b'o'; PER_STREAM_BUDGET_BYTES];
        sink.stdout(&old);
        sink.stdout(&vec![b'n'; frame_len]);
        sink.finish();

        let mut frames = Vec::new();
        while let Some(frame) = sink.next_frame().await {
            frames.push(frame);
        }

        // The oldest frame was evicted: overflow first, then the surviving data.
        assert_eq!(
            frames.first(),
            Some(&EventFrame::StdoutOverflow {
                bytes_skipped: u32::try_from(frame_len).expect("frame length fits in u32"),
            })
        );
        match frames.get(1) {
            Some(EventFrame::Stdout(data)) => assert!(data.bytes().all(|b| b == b'o')),
            other => panic!("unexpected frame: {other:?}"),
        }
        match frames.iter().rev().nth(1) {
            Some(EventFrame::Stdout(data)) => {
                assert!(data.bytes().all(|b| b == b'n'), "newest data must survive");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
        assert_eq!(frames.last(), Some(&EventFrame::Finish));
    }

    #[tokio::test]
    async fn sink_merges_consecutive_overflow_frames() {
        let sink = OperationEventSink::new();
        let frame_len = 64 * 1024;
        sink.stdout(&vec![b'o'; PER_STREAM_BUDGET_BYTES]);
        // Two more chunks evict two oldest frames; the gaps must coalesce into a
        // single overflow report.
        sink.stdout(&vec![b'n'; frame_len]);
        sink.stdout(&vec![b'n'; frame_len]);
        sink.finish();

        let mut overflow_frames = 0;
        let mut skipped = 0u64;
        while let Some(frame) = sink.next_frame().await {
            if let EventFrame::StdoutOverflow { bytes_skipped } = frame {
                overflow_frames += 1;
                skipped += u64::from(bytes_skipped);
            }
        }
        assert_eq!(overflow_frames, 1, "consecutive gaps must merge into one frame");
        assert_eq!(skipped, 2 * frame_len as u64);
    }

    #[tokio::test]
    async fn sink_bounds_overflow_frames_with_interleaved_streams() {
        let sink = OperationEventSink::new();
        let frame_len = 64 * 1024;
        // Fill both stream budgets, then keep alternating: every push evicts, and
        // the queue must not grow by an overflow frame per eviction.
        let evictions_per_stream = 32;
        sink.stdout(&vec![b'a'; PER_STREAM_BUDGET_BYTES]);
        sink.stderr(&vec![b'b'; PER_STREAM_BUDGET_BYTES]);
        for _ in 0..evictions_per_stream {
            sink.stdout(&vec![b'a'; frame_len]);
            sink.stderr(&vec![b'b'; frame_len]);
        }
        sink.finish();

        let mut stdout_overflow_frames = 0u32;
        let mut stderr_overflow_frames = 0u32;
        let mut stdout_skipped = 0u64;
        let mut stderr_skipped = 0u64;
        while let Some(frame) = sink.next_frame().await {
            match frame {
                EventFrame::StdoutOverflow { bytes_skipped } => {
                    stdout_overflow_frames += 1;
                    stdout_skipped += u64::from(bytes_skipped);
                }
                EventFrame::StderrOverflow { bytes_skipped } => {
                    stderr_overflow_frames += 1;
                    stderr_skipped += u64::from(bytes_skipped);
                }
                _ => {}
            }
        }

        assert_eq!(stdout_overflow_frames, 1, "interleaved gaps must still coalesce");
        assert_eq!(stderr_overflow_frames, 1, "interleaved gaps must still coalesce");
        assert_eq!(stdout_skipped, (evictions_per_stream * frame_len) as u64);
        assert_eq!(stderr_skipped, (evictions_per_stream * frame_len) as u64);
    }

    async fn drain(sink: &OperationEventSink) -> Vec<EventFrame> {
        let mut frames = Vec::new();
        while let Some(frame) = sink.next_frame().await {
            frames.push(frame);
        }
        frames
    }

    // oracle: mutant omitted complete output or Finish from the strict event queue
    #[tokio::test]
    async fn strict_sink_delivers_complete_output_with_finish() {
        let sink = OperationEventSink::new_strict();
        let text = "héllo".as_bytes();
        sink.stdout(&text[..2]); // splits 'é'
        sink.stdout(&text[2..]);
        sink.stderr(b"err");
        sink.finish();

        let frames = drain(&sink).await;
        let stdout: String = frames
            .iter()
            .filter_map(|f| {
                if let EventFrame::Stdout(s) = f {
                    Some(s.as_str())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(stdout, "héllo");
        assert_eq!(frames.last(), Some(&EventFrame::Finish));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn strict_sink_never_finishes_after_invalid_utf8() {
        let sink = OperationEventSink::new_strict();
        sink.stdout(b"ok");
        sink.stdout(&[b'a', 0xff, b'b']);
        sink.stdout(b"late");
        sink.finish();

        assert!(!drain(&sink).await.contains(&EventFrame::Finish));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn strict_sink_never_finishes_with_truncated_trailing_character() {
        let sink = OperationEventSink::new_strict();
        sink.stdout(&[b'x', 0xE2, 0x82]);
        sink.finish();

        assert!(!drain(&sink).await.contains(&EventFrame::Finish));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn strict_sink_never_finishes_on_overflow() {
        let sink = OperationEventSink::new_strict();
        for _ in 0..=(PER_STREAM_BUDGET_BYTES / (64 * 1024)) {
            sink.stdout(&vec![b'a'; 64 * 1024]);
        }
        sink.finish();

        assert!(!drain(&sink).await.contains(&EventFrame::Finish));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn strict_sink_mark_incomplete_suppresses_finish() {
        let sink = OperationEventSink::new_strict();
        sink.stdout(b"partial");
        sink.mark_incomplete();
        sink.stdout(b"more");
        sink.finish();

        assert!(!drain(&sink).await.contains(&EventFrame::Finish));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn legacy_sink_ignores_mark_incomplete() {
        let sink = OperationEventSink::new();
        sink.stdout(b"x");
        sink.mark_incomplete();
        sink.finish();

        assert_eq!(
            drain(&sink).await,
            [EventFrame::Stdout("x".to_owned()), EventFrame::Finish]
        );
    }

    #[tokio::test]
    async fn sink_ignores_events_after_abandon() {
        let sink = OperationEventSink::new();
        sink.stdout(b"buffered");
        sink.abandon();
        sink.stdout(b"late");
        sink.status_updated();
        sink.finish();

        assert_eq!(sink.next_frame().await, None);
    }

    // oracle: mutant panicking in a status update or a finish on a poisoned queue lock, which aborts the broker when an operation is ended while a panic unwinds
    #[test]
    fn a_status_update_and_a_finish_close_a_queue_whose_lock_is_poisoned() {
        let sink = OperationEventSink::new();
        let poisoner = sink.clone();
        std::thread::spawn(move || {
            let _state = poisoner.queue.state.lock().expect("lock the queue");
            panic!("poison the queue lock");
        })
        .join()
        .expect_err("the thread panics");
        assert!(sink.queue.state.is_poisoned());

        sink.status_updated();
        sink.finish();

        assert!(sink.queue.finished.is_cancelled());
    }
}

#[cfg(all(test, windows))]
pub(crate) mod pipe_tests {
    use std::time::Duration;

    use now_policy_api::EventChannelKind;
    use now_policy_api::event_channel::{
        EVENT_CHANNEL_VERSION_MAJOR, EVENT_CHANNEL_VERSION_MINOR, EventFrame, EventFrameDecoder,
    };
    use tokio::io::AsyncReadExt as _;
    use win_api_wrappers::identity::sid::Sid;
    use win_api_wrappers::process::Process;
    use windows::Win32::Security::TOKEN_QUERY;

    use super::*;

    fn current_user_sid() -> Sid {
        Process::current_process()
            .token(TOKEN_QUERY)
            .expect("open current process token")
            .sid_and_attributes()
            .expect("query token user SID")
            .sid
    }

    fn test_operation_id(tag: &str) -> String {
        format!("test-{tag}-{}", uuid::Uuid::new_v4())
    }

    async fn read_all_frames(pipe_name: &str) -> Vec<EventFrame> {
        let path = format!(r"\\.\pipe\{pipe_name}");
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(&path)
            .expect("connect to event channel pipe");

        read_frames(&mut client).await
    }

    /// Reads the frames `client` receives, up to `Finish` or to the end of the stream.
    async fn read_frames(client: &mut tokio::net::windows::named_pipe::NamedPipeClient) -> Vec<EventFrame> {
        let mut decoder = EventFrameDecoder::new();
        let mut frames = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = match client.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => break,
            };
            decoder.extend(&buffer[..read]);
            while let Some(frame) = decoder.next_frame().expect("valid frame stream") {
                let finish = frame == EventFrame::Finish;
                frames.push(frame);
                if finish {
                    return frames;
                }
            }
        }
        assert!(!decoder.has_buffered_data(), "stream truncated mid-frame");
        frames
    }

    fn assert_hello_first(frames: &[EventFrame]) {
        assert_eq!(
            frames.first(),
            Some(&EventFrame::Hello {
                version_major: EVENT_CHANNEL_VERSION_MAJOR,
                version_minor: EVENT_CHANNEL_VERSION_MINOR,
            })
        );
    }

    // oracle: contract Devolutions/now-libraries@bd8760e46648:policies/CONTRACT.wire.md §frames
    #[tokio::test]
    async fn the_channel_of_a_2_0_operation_announces_version_2_0() {
        let operation_id = test_operation_id("hello-2-0");
        let (sink, descriptor) =
            open_operation_channel_announcing(ChannelVersion::V2_0, &operation_id, &current_user_sid())
                .expect("open channel");

        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(format!(r"\\.\pipe\{}", descriptor.path))
            .expect("connect to event channel pipe");
        let mut frame = [0u8; 10];
        client.read_exact(&mut frame).await.expect("first frame");
        sink.finish();

        assert_eq!(
            frame,
            [
                0x04, 0x00, 0x00, 0x00, // Body size.
                0x00, 0x00, // HELLO.
                0x02, 0x00, // Major version.
                0x00, 0x00, // Minor version.
            ]
        );
    }

    /// Checks that the pipe of a channel announcing `version` grants the local system and Administrators the access
    /// `privileged_access`, the client user read access, and nobody else anything.
    fn assert_channel_access(version: ChannelVersion, privileged_access: u32) {
        use win_api_wrappers::security::acl::Trustee;
        use windows::Win32::Security::Authorization::SET_ACCESS;
        use windows::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};
        use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

        let client = current_user_sid();

        let entries = windows_channel::channel_access_entries(version, &client).expect("entries");

        assert!(
            entries.iter().all(|entry| entry.access_mode == SET_ACCESS),
            "{entries:?}"
        );
        let granted: Vec<(Sid, u32)> = entries
            .into_iter()
            .map(|entry| {
                let Trustee::Sid(sid) = entry.trustee;
                (sid, entry.access_permissions)
            })
            .collect();
        let expected = [
            (
                Sid::from_well_known(WinLocalSystemSid, None).expect("local system"),
                privileged_access,
            ),
            (
                Sid::from_well_known(WinBuiltinAdministratorsSid, None).expect("Administrators"),
                privileged_access,
            ),
            (client, FILE_GENERIC_READ.0),
        ];
        assert_eq!(granted.len(), expected.len(), "{granted:?}");
        for principal in &expected {
            assert!(granted.contains(principal), "{principal:?} is not in {granted:?}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[test]
    fn the_pipe_of_a_2_0_operation_grants_its_three_principals_read_access_and_no_other() {
        assert_channel_access(
            ChannelVersion::V2_0,
            windows::Win32::Storage::FileSystem::FILE_GENERIC_READ.0,
        );
    }

    // oracle: mutant narrowing the access to the pipe of a 1.x operation, which 1.x clients may depend on
    #[test]
    fn the_pipe_of_a_1_x_operation_grants_the_local_system_and_administrators_full_control() {
        assert_channel_access(ChannelVersion::V1_0, windows::Win32::Foundation::GENERIC_ALL.0);
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn the_user_of_a_2_0_operation_opens_its_pipe_for_reading_and_never_for_writing() {
        use tokio::net::windows::named_pipe::ClientOptions;

        let operation_id = test_operation_id("read-only-2-0");
        let (sink, descriptor) =
            open_operation_channel_announcing(ChannelVersion::V2_0, &operation_id, &current_user_sid())
                .expect("open channel");
        let path = format!(r"\\.\pipe\{}", descriptor.path);

        for (read, write) in [(true, true), (false, true)] {
            let error = ClientOptions::new()
                .read(read)
                .write(write)
                .open(&path)
                .expect_err("the pipe opened for writing");

            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "read {read}, write {write}: {error}"
            );
        }
        ClientOptions::new().write(false).open(&path).expect("open for reading");
        sink.finish();
    }

    // oracle: reference now-policy-api 0.7.1 EVENT_CHANNEL_VERSION_MAJOR and EVENT_CHANNEL_VERSION_MINOR
    #[tokio::test]
    async fn the_channel_of_a_1_x_operation_announces_version_1_0() {
        let operation_id = test_operation_id("hello-1-0");
        let (sink, descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");
        sink.finish();

        let frames = read_all_frames(&descriptor.path).await;

        assert_eq!(
            frames.first(),
            Some(&EventFrame::Hello {
                version_major: 1,
                version_minor: 0,
            })
        );
    }

    #[tokio::test]
    async fn channel_streams_hello_data_status_and_finish() {
        let operation_id = test_operation_id("stream");
        let (sink, descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");
        assert_eq!(descriptor.kind, EventChannelKind::LocalPipe);
        assert_eq!(descriptor.path, operation_pipe_name(&operation_id));
        assert!(
            !descriptor.path.contains('\\'),
            "descriptor path must be the bare pipe name"
        );

        let reader = tokio::spawn({
            let pipe_name = descriptor.path.clone();
            async move { read_all_frames(&pipe_name).await }
        });

        sink.status_updated(); // Running.
        sink.stdout("hello π".as_bytes());
        sink.stderr(b"warning");
        sink.status_updated(); // Completed.
        sink.finish();

        let frames = reader.await.expect("reader task");
        assert_hello_first(&frames);
        assert_eq!(
            frames[1..],
            [
                EventFrame::StatusUpdated,
                EventFrame::Stdout("hello π".to_owned()),
                EventFrame::Stderr("warning".to_owned()),
                EventFrame::StatusUpdated,
                EventFrame::Finish,
            ]
        );
    }

    #[tokio::test]
    async fn channel_without_client_does_not_block_operation() {
        let operation_id = test_operation_id("noclient");
        let (sink, _descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");

        // No client ever connects; all sink calls must return immediately.
        sink.status_updated();
        sink.stdout(&vec![b'x'; 1024 * 1024]);
        sink.finish();
    }

    #[tokio::test]
    async fn channel_serves_frames_to_late_client_after_finish() {
        let operation_id = test_operation_id("late");
        let (sink, descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");

        sink.stdout(b"already done");
        sink.status_updated();
        sink.finish();

        // Client connects only after the operation finished (within the linger window).
        let frames = read_all_frames(&descriptor.path).await;
        assert_hello_first(&frames);
        assert_eq!(
            frames[1..],
            [
                EventFrame::Stdout("already done".to_owned()),
                EventFrame::StatusUpdated,
                EventFrame::Finish,
            ]
        );
    }

    #[tokio::test]
    async fn abrupt_client_disconnect_does_not_affect_producers() {
        let operation_id = test_operation_id("disconnect");
        let (sink, descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");

        // Connect, read a little, then abruptly drop the pipe mid-stream (the
        // normal client teardown on cancel/completion).
        let path = format!(r"\\.\pipe\{}", descriptor.path);
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(&path)
            .expect("connect to event channel pipe");
        sink.stdout(b"first");
        let mut buffer = [0u8; 256];
        let read = client.read(&mut buffer).await.expect("read some frames");
        assert!(read > 0);
        drop(client);

        // Producers must keep working as silent no-ops; nothing may panic or block.
        for _ in 0..64 {
            sink.stdout(&vec![b'x'; 64 * 1024]);
            sink.status_updated();
        }
        sink.finish();

        // The writer task abandons the queue once the broken pipe is observed.
        tokio::time::timeout(Duration::from_secs(10), sink.finished())
            .await
            .expect("sink must be closed after finish");
    }

    #[tokio::test]
    async fn slow_reader_gets_overflow_frames_and_operation_is_unaffected() {
        let operation_id = test_operation_id("slow");
        let (sink, descriptor) = open_operation_channel(&operation_id, &current_user_sid()).expect("open channel");

        // Connect but do not read yet.
        let path = format!(r"\\.\pipe\{}", descriptor.path);
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(&path)
            .expect("connect to event channel pipe");

        // Push far more than the per-stream budget plus any pipe buffering.
        let chunk = vec![b'a'; 64 * 1024];
        let pushes = 256; // 16 MiB.
        for _ in 0..pushes {
            sink.stdout(&chunk);
        }
        sink.finish();

        // Now read everything.
        let mut decoder = EventFrameDecoder::new();
        let mut received = 0u64;
        let mut skipped = 0u64;
        let mut saw_finish = false;
        let mut buffer = [0u8; 4096];
        'outer: loop {
            let read = match client.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => break,
            };
            decoder.extend(&buffer[..read]);
            while let Some(frame) = decoder.next_frame().expect("valid frame stream") {
                match frame {
                    EventFrame::Hello { .. } => {}
                    EventFrame::Stdout(data) => received += data.len() as u64,
                    EventFrame::StdoutOverflow { bytes_skipped } => skipped += u64::from(bytes_skipped),
                    EventFrame::Finish => {
                        saw_finish = true;
                        break 'outer;
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        }

        assert!(saw_finish, "finish frame must arrive even for slow readers");
        assert!(skipped > 0, "slow reader must observe overflow");
        assert_eq!(received + skipped, (chunk.len() * pushes) as u64);
    }

    /// An audience that admits the client of each connection as `answers` says, in the order of the connections.
    fn admitting(answers: &'static [bool]) -> Audience {
        let asked = std::sync::atomic::AtomicUsize::new(0);

        Audience::Admitted(Arc::new(move |pipe| {
            // An identification asks the pipe for its client more than once, and the channel has the pipe after each.
            for _ in 0..2 {
                pipe.with(|_pipe| ()).expect("the channel holds its pipe");
            }
            let connection = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *answers.get(connection).expect("the test opens no other connection")
        }))
    }

    /// Opens the channel of a 2.0 operation that sends its frames on a connection of `audience`.
    fn open_serving(audience: Audience, tag: &str) -> (OperationEventSink, String) {
        let (sink, descriptor) = open_operation_channel_serving(
            audience,
            ChannelVersion::V2_0,
            &test_operation_id(tag),
            &current_user_sid(),
        )
        .expect("open channel");

        (sink, descriptor.path)
    }

    /// Opens the channel of a 2.0 operation like [`open_serving`], which waits `refusal_pause` after it refused a
    /// connection.
    fn open_pausing(audience: Audience, refusal_pause: Duration, tag: &str) -> (OperationEventSink, String) {
        // The deadline does not pass while the test runs.
        open_waiting(audience, refusal_pause, Duration::from_secs(600), tag)
    }

    /// Opens the channel of a 2.0 operation like [`open_pausing`], which waits `identification_deadline` for the
    /// identification of a client to complete.
    fn open_waiting(
        audience: Audience,
        refusal_pause: Duration,
        identification_deadline: Duration,
        tag: &str,
    ) -> (OperationEventSink, String) {
        let (sink, descriptor) = windows_channel::open_operation_channel_pausing(
            audience,
            refusal_pause,
            identification_deadline,
            ChannelVersion::V2_0,
            &test_operation_id(tag),
            &current_user_sid(),
        )
        .expect("open channel");

        (sink, descriptor.path)
    }

    /// What opening a pipe fails with when the pipe has no instance that listens.
    const ERROR_PIPE_BUSY: i32 = 231;

    /// Opens the event pipe `pipe_name` for reading, once the pipe listens.
    pub(crate) async fn connect(pipe_name: &str) -> tokio::net::windows::named_pipe::NamedPipeClient {
        let path = format!(r"\\.\pipe\{pipe_name}");
        let connected = async {
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new()
                    .write(false)
                    .open(&path)
                {
                    Ok(client) => return client,
                    // The pipe has one instance, which serves another client or does not listen yet.
                    Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("connect to event channel pipe: {error}"),
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(10), connected)
            .await
            .expect("the pipe listens again")
    }

    /// Connects to the event pipe `pipe_name`, and returns the bytes the channel sent before it closed the connection.
    pub(crate) async fn bytes_of_a_closed_connection(pipe_name: &str) -> Vec<u8> {
        let mut client = connect(pipe_name).await;
        let mut received = Vec::new();
        // The read ends with an error when the channel closes the connection, and keeps what it read before.
        let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut received))
            .await
            .expect("the channel closes the connection");

        received
    }

    const HELLO_2_0: EventFrame = EventFrame::Hello {
        version_major: 2,
        version_minor: 0,
    };

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_channel_for_admitted_clients_sends_its_frames_on_the_connection_of_one() {
        let (sink, pipe_name) = open_serving(admitting(&[true]), "admitted");
        sink.stdout(b"output");
        sink.finish();

        let frames = read_frames(&mut connect(&pipe_name).await).await;

        assert_eq!(
            frames,
            [HELLO_2_0, EventFrame::Stdout("output".to_owned()), EventFrame::Finish]
        );
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_refused_connection_gets_no_frame_and_the_next_admitted_one_gets_them_all() {
        let (sink, pipe_name) = open_serving(admitting(&[false, false, true]), "refused");
        sink.stdout(b"output");
        sink.finish();

        for _ in 0..2 {
            let received = bytes_of_a_closed_connection(&pipe_name).await;
            assert_eq!(received, [0u8; 0]);
            // The channel kept its pipe to refuse the connection: the access control of the pipe gives the user of
            // the test no right to create an instance of it, however many instances it allows, so creating one
            // fails for as long as the pipe exists.
            // It would succeed after a channel closed its pipe, until that channel created another.
            tokio::net::windows::named_pipe::ServerOptions::new()
                .create(format!(r"\\.\pipe\{pipe_name}"))
                .expect_err("the channel closed its pipe to refuse the connection");
        }
        let frames = read_frames(&mut connect(&pipe_name).await).await;

        assert_eq!(
            frames,
            [HELLO_2_0, EventFrame::Stdout("output".to_owned()), EventFrame::Finish]
        );
    }

    // oracle: mutant leaving in the pipe the result of the read it started for a refused connection, which ends the wait for the served client to read its last frames as soon as FINISH is written
    #[tokio::test]
    async fn the_channel_waits_for_the_client_it_serves_to_close_after_it_refused_a_connection() {
        let (sink, pipe_name) = open_serving(admitting(&[false, true]), "refused-drain");
        sink.finish();
        bytes_of_a_closed_connection(&pipe_name).await;

        let mut client = connect(&pipe_name).await;
        let frames = read_frames(&mut client).await;
        let closed = tokio::time::timeout(Duration::from_millis(500), client.read(&mut [0u8; 1])).await;

        assert_eq!(frames, [HELLO_2_0, EventFrame::Finish]);
        assert!(closed.is_err(), "the channel closed its end first: {closed:?}");
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn the_pipe_of_a_channel_is_busy_during_the_pause_after_a_refusal() {
        // The pause does not end while the test runs.
        let (_sink, pipe_name) = open_pausing(admitting(&[false]), Duration::from_secs(600), "busy");
        bytes_of_a_closed_connection(&pipe_name).await;

        let path = format!(r"\\.\pipe\{pipe_name}");
        for _ in 0..20 {
            let error = tokio::net::windows::named_pipe::ClientOptions::new()
                .write(false)
                .open(&path)
                .expect_err("the pipe listens during the pause");
            assert_eq!(error.raw_os_error(), Some(ERROR_PIPE_BUSY), "{error}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §event-channel
    // The pipe does not listen for the pause, so no client connects, and none is identified, before the pause ends.
    #[tokio::test]
    async fn the_channel_identifies_no_client_within_one_pause_of_a_refusal() {
        const PAUSE: Duration = Duration::from_millis(300);

        let identified = Arc::new(Mutex::new(Vec::new()));
        let audience = Audience::Admitted(Arc::new({
            let identified = Arc::clone(&identified);
            move |_pipe| {
                let mut identified = identified.lock().expect("no identification panics");
                identified.push(std::time::Instant::now());
                // The first client is refused, and the second one admitted.
                identified.len() == 2
            }
        }));
        let (sink, pipe_name) = open_pausing(audience, PAUSE, "pause");
        sink.finish();

        bytes_of_a_closed_connection(&pipe_name).await;
        let frames = read_frames(&mut connect(&pipe_name).await).await;

        let identified = identified.lock().expect("no identification panics");
        assert_eq!(frames, [HELLO_2_0, EventFrame::Finish]);
        let [first, second] = identified[..] else {
            panic!("the channel identified {} clients", identified.len());
        };
        // The channel refused the first client after it identified it.
        let apart = second.duration_since(first);
        assert!(PAUSE <= apart, "the identifications are {apart:?} apart");
    }

    /// Waits until the event pipe `pipe_name` no longer exists.
    async fn pipe_is_gone(pipe_name: &str) {
        const ERROR_FILE_NOT_FOUND: i32 = 2;

        let path = format!(r"\\.\pipe\{pipe_name}");
        let gone = async {
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new()
                    .write(false)
                    .open(&path)
                {
                    Ok(_) => panic!("the pipe listens"),
                    Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return,
                    // The last handle of the pipe is not closed yet.
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(10), gone)
            .await
            .expect("the channel gives its pipe up");
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_channel_whose_identification_of_a_client_panics_sends_no_frame_and_gives_its_pipe_up() {
        let audience = Audience::Admitted(Arc::new(|_pipe| panic!("the identification fails")));
        let (sink, pipe_name) = open_serving(audience, "panic");
        sink.stdout(b"output");

        let received = bytes_of_a_closed_connection(&pipe_name).await;
        // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §event-channel
        // The broker closes the channel of an identification that does not complete.
        pipe_is_gone(&pipe_name).await;
        let queue_closed = tokio::time::timeout(Duration::from_secs(10), sink.finished()).await;
        sink.stdout(b"more output");

        assert_eq!(received, [0u8; 0]);
        // oracle: mutant leaving open the queue of a channel that serves nobody, which goes on taking output that nobody reads
        queue_closed.expect("the channel left its queue open");
        assert_eq!(sink.next_frame().await, None);
    }

    /// An audience whose identification of a client returns once the sender it comes with is dropped, and not before.
    fn never_identifying() -> (Audience, std::sync::mpsc::Sender<()>) {
        let (until_dropped, dropped) = std::sync::mpsc::channel::<()>();
        let dropped = Mutex::new(dropped);
        let audience = Audience::Admitted(Arc::new(move |_pipe| {
            let _ = dropped.lock().expect("no identification panics").recv();
            true
        }));

        (audience, until_dropped)
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §event-channel
    #[tokio::test]
    async fn a_channel_whose_identification_of_a_client_does_not_complete_sends_no_frame_and_gives_its_pipe_up() {
        const DEADLINE: Duration = Duration::from_millis(300);

        // The identification runs until the test ends, so the channel never sees it complete.
        let (audience, _until_the_test_ends) = never_identifying();
        let (sink, pipe_name) = open_waiting(audience, Duration::from_secs(600), DEADLINE, "no-identification");
        sink.stdout(b"output");

        // Each of these waits ends within 10 seconds of the connection, while the identification still runs.
        let received = bytes_of_a_closed_connection(&pipe_name).await;
        pipe_is_gone(&pipe_name).await;
        let queue_closed = tokio::time::timeout(Duration::from_secs(10), sink.finished()).await;
        sink.stdout(b"more output");

        assert_eq!(received, [0u8; 0]);
        // oracle: mutant leaving open the queue of a channel that serves nobody, which goes on taking output that nobody reads
        queue_closed.expect("the channel left its queue open");
        assert_eq!(sink.next_frame().await, None);
    }

    // oracle: mutant taking the pipe back when the deadline passes, which leaves the pipe connected when a query of it runs then
    #[tokio::test]
    async fn a_channel_whose_deadline_passes_while_the_identification_asks_its_pipe_something_gives_its_pipe_up() {
        // Long enough for the identification to reach its query on a loaded machine.
        const DEADLINE: Duration = Duration::from_secs(1);

        let (asked, is_asked) = std::sync::mpsc::channel::<()>();
        let (until_the_pipe_answers, answered) = std::sync::mpsc::channel::<()>();
        let (_until_the_test_ends, ended) = std::sync::mpsc::channel::<()>();
        let waits = Mutex::new((asked, answered, ended));
        let audience = Audience::Admitted(Arc::new(move |pipe| {
            let waits = waits.lock().expect("no identification panics");
            let (asked, answered, ended) = &*waits;
            pipe.with(|_pipe| {
                let _ = asked.send(());
                // A channel that waited for this query would wait on the thread that lets the pipe answer, so the query
                // ends on its own, well after the deadline.
                let _ = answered.recv_timeout(Duration::from_secs(20));
            });
            // The identification runs until the test ends, so the channel never sees it complete.
            let _ = ended.recv();
            true
        }));
        let (sink, pipe_name) = open_waiting(audience, Duration::from_secs(600), DEADLINE, "asked");
        let _client = connect(&pipe_name).await;

        // The channel closes its queue as it gives its pipe up.
        tokio::time::timeout(Duration::from_secs(10), sink.finished())
            .await
            .expect("the deadline passes");
        is_asked
            .try_recv()
            .expect("the identification asked the pipe something before the deadline passed");
        drop(until_the_pipe_answers);

        pipe_is_gone(&pipe_name).await;
    }

    // oracle: mutant leaving an identification that its channel abandoned at the deadline blocked in synchronous I/O, which keeps its thread for as long as another process holds that I/O up
    #[tokio::test]
    async fn an_identification_blocked_in_synchronous_io_ends_once_its_channel_closed_at_the_deadline() {
        use std::io::Read as _;

        const DEADLINE: Duration = Duration::from_millis(300);

        // Nothing is ever written to this pipe, so a read of it blocks for as long as the test holds its server end.
        let unanswered_path = format!(r"\\.\pipe\now-package-broker-{}", test_operation_id("unanswered"));
        let _unanswering = tokio::net::windows::named_pipe::ServerOptions::new()
            .create(&unanswered_path)
            .expect("create the pipe");
        let unanswered = std::fs::File::open(&unanswered_path).expect("open the pipe");
        let (ended, mut has_ended) = tokio::sync::mpsc::unbounded_channel();
        let audience = Audience::Admitted(Arc::new(move |_pipe| {
            let read = (&unanswered).read(&mut [0u8; 1]);
            let _ = ended.send(read);
            false
        }));
        let (sink, pipe_name) = open_waiting(audience, Duration::from_secs(600), DEADLINE, "blocked");
        let _client = connect(&pipe_name).await;

        // The channel closes its queue as it gives its pipe up.
        tokio::time::timeout(Duration::from_secs(10), sink.finished())
            .await
            .expect("the deadline passes");
        let read = tokio::time::timeout(Duration::from_secs(5), has_ended.recv())
            .await
            .expect("the identification ends once its channel closed");

        // The identification read nothing: its read was cancelled, or the channel closed before a thread took the
        // identification, which then never ran.
        assert!(!matches!(read, Some(Ok(_))), "{read:?}");
    }

    // oracle: mutant putting back, when the query of it returns, a pipe that the channel gave up while that query ran
    #[tokio::test]
    async fn a_pipe_given_up_while_it_is_asked_something_closes_once_it_has_answered() {
        let pipe_name = format!("now-package-broker-{}", test_operation_id("given-up"));
        let server = tokio::net::windows::named_pipe::ServerOptions::new()
            .create(format!(r"\\.\pipe\{pipe_name}"))
            .expect("create the pipe");
        let pipe = Arc::new(ChannelPipe::holding(server));
        let (asked, is_asked) = std::sync::mpsc::channel::<()>();
        let (until_the_pipe_answers, answered) = std::sync::mpsc::channel::<()>();
        let query = std::thread::spawn({
            let pipe = Arc::clone(&pipe);
            move || {
                pipe.with(|_pipe| {
                    asked.send(()).expect("the test waits for the query");
                    let _ = answered.recv();
                })
            }
        });
        is_asked
            .recv_timeout(Duration::from_secs(10))
            .expect("the query of the pipe runs");

        // The query runs until the test lets the pipe answer, so the pipe is given up during it.
        // oracle: mutant waiting, to give a pipe up, for the query of it that runs, which may never return
        let given_up = tokio::task::spawn_blocking({
            let pipe = Arc::clone(&pipe);
            move || pipe.give_up()
        });
        tokio::time::timeout(Duration::from_secs(10), given_up)
            .await
            .expect("the channel waits for no query to give its pipe up")
            .expect("giving a pipe up does not panic");
        drop(until_the_pipe_answers);
        let answer = query.join().expect("the query does not panic");

        assert_eq!(answer, Some(()));
        pipe_is_gone(&pipe_name).await;
        assert_eq!(pipe.with(|_pipe| ()), None);
    }
}
