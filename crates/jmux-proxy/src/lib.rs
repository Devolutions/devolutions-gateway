//! [Specification document][source]
//!
//! [source]: https://github.com/Devolutions/devolutions-gateway/blob/master/docs/JMUX-spec.md

#[macro_use]
extern crate tracing;

mod codec;
mod config;
mod event;
mod id_allocator;
mod receive_queue;

use std::collections::HashMap;
use std::convert::TryFrom;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;

use anyhow::Context as _;
use bytes::{Bytes, BytesMut};
use jmux_proto::{ChannelData, DistantChannelId, Header, LocalChannelId, Message, ReasonCode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::codec::FramedRead;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{Instrument as _, Span};

use self::codec::JmuxCodec;
use self::event::TrafficCallback;
use self::id_allocator::IdAllocator;
use self::receive_queue::{Overrun, QueueReceiver, QueueSender, RECEIVE_WINDOW_SIZE, receive_queue};

#[rustfmt::skip]
pub use jmux_proto::DestinationUrl;
#[rustfmt::skip]
pub use self::config::{FilteringRule, JmuxConfig};
#[rustfmt::skip]
pub use self::event::{EventOutcome, TrafficEvent, TransportProtocol};

const MAXIMUM_PACKET_SIZE_IN_BYTES: u16 = 4 * 1024; // 4 kiB

/// Backstop for flushing buffered messages, measured from the first unflushed byte.
///
/// Never reset by later messages, so a steady stream cannot postpone a flush indefinitely.
/// Tokio's timer granularity is around a millisecond, so this bounds latency rather than
/// providing fine control; the drain check in `JmuxSenderTask` keeps latency low in practice.
const JMUX_FLUSH_COALESCING_WINDOW: core::time::Duration = core::time::Duration::from_millis(1);

/// Minimum time since the last flush before a drained send queue triggers another one.
///
/// Flushing every time the queue drains is ideal for latency but ruinous for throughput: a
/// relay's producer is paced by the network, so under a bulk transfer the queue drains
/// constantly and each drain would write out a partial buffer. Spacing those flushes lets
/// bulk traffic keep filling the write buffer while a lone message still goes out promptly.
const JMUX_FLUSH_MIN_SPACING: core::time::Duration = core::time::Duration::from_micros(50);

// The JMUX channel will require at most `MAXIMUM_PACKET_SIZE_IN_BYTES × JMUX_MESSAGE_CHANNEL_SIZE` bytes to be kept alive.
const JMUX_MESSAGE_MPSC_CHANNEL_SIZE: usize = 512;
const INTERNAL_MPSC_CHANNEL_SIZE: usize = 32;

/// How long a target may take nothing of what is left for it once the tunnel is closed.
const CLOSED_TUNNEL_STALL_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(30);

pub type ApiResponseSender = oneshot::Sender<JmuxApiResponse>;
pub type ApiResponseReceiver = oneshot::Receiver<JmuxApiResponse>;
pub type ApiRequestSender = mpsc::Sender<JmuxApiRequest>;
pub type ApiRequestReceiver = mpsc::Receiver<JmuxApiRequest>;

// A supertrait is required because trait objects may include only one non-auto trait.
trait TargetStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> TargetStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

type ErasedTargetStream = Box<dyn TargetStream>;
type TargetConnectorOverrideFuture = Pin<Box<dyn Future<Output = anyhow::Result<Option<ErasedTargetStream>>> + Send>>;
type TargetConnectorOverride = Arc<dyn Fn(DestinationUrl) -> TargetConnectorOverrideFuture + Send + Sync>;

#[derive(Debug)]
pub enum JmuxApiRequest {
    OpenChannel {
        destination_url: DestinationUrl,
        api_response_tx: ApiResponseSender,
    },
    Start {
        id: LocalChannelId,
        stream: TcpStream,
        /// Leftover bytes to be sent to target
        leftover: Option<Bytes>,
    },
}

#[derive(Debug)]
pub enum JmuxApiResponse {
    Success {
        id: LocalChannelId,
    },
    Failure {
        id: LocalChannelId,
        reason_code: ReasonCode,
    },
}

pub struct JmuxProxy {
    cfg: JmuxConfig,
    api_request_rx: Option<ApiRequestReceiver>,
    jmux_reader: Box<dyn AsyncRead + Unpin + Send>,
    jmux_writer: Box<dyn AsyncWrite + Unpin + Send>,
    traffic_callback: Option<TrafficCallback>,
    target_connector_override: Option<TargetConnectorOverride>,
}

impl JmuxProxy {
    #[must_use]
    pub fn new(
        jmux_reader: Box<dyn AsyncRead + Unpin + Send>,
        jmux_writer: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        Self {
            cfg: JmuxConfig::default(),
            api_request_rx: None,
            jmux_reader,
            jmux_writer,
            traffic_callback: None,
            target_connector_override: None,
        }
    }

    #[must_use]
    pub fn with_config(mut self, cfg: JmuxConfig) -> Self {
        self.cfg = cfg;
        self
    }

    #[must_use]
    pub fn with_requester_api(mut self, api_request_rx: ApiRequestReceiver) -> Self {
        self.api_request_rx = Some(api_request_rx);
        self
    }

    /// Overrides the default direct TCP connector when applicable.
    ///
    /// Return `Ok(Some(stream))` to use the override, `Ok(None)` to delegate to the default connector, or an error to reject the connection without falling back.
    /// Connection attempts handled by the override do not emit outgoing traffic events because their resolved target IP is unknown.
    #[must_use]
    pub fn with_target_connector_override<C, F, S>(mut self, connector: C) -> Self
    where
        C: Fn(DestinationUrl) -> F + Send + Sync + 'static,
        F: Future<Output = anyhow::Result<Option<S>>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.target_connector_override = Some(Arc::new(move |destination_url| {
            let connect = connector(destination_url);

            Box::pin(async move {
                connect
                    .await
                    .map(|stream| stream.map(|stream| Box::new(stream) as ErasedTargetStream))
            })
        }));
        self
    }

    /// Configures an outgoing-traffic callback for lifecycle event monitoring.
    ///
    /// The provided callback is invoked exactly once at the end of each outgoing stream whose resolved target IP is known.
    /// It provides connection metadata, byte counts, timing, and termination classification.
    ///
    /// # Event Emission
    ///
    /// Events are emitted for:
    /// - **ConnectFailure**: DNS resolves but TCP connection fails (port refused, timeout, etc.)
    /// - **NormalTermination**: Streams that complete successfully with graceful shutdown  
    /// - **AbnormalTermination**: Streams that terminate due to network errors or resets
    ///
    /// Events are **NOT** emitted for:
    /// - DNS resolution failures (no concrete IP address available)
    /// - Connection attempts handled by a target connector override (no concrete IP address available)
    /// - Internal JMUX protocol errors before stream establishment
    ///
    /// For hostnames with multiple IP addresses, connection attempts follow a Happy Eyeballs
    /// approach, and ConnectFailure events report the last failed address.
    ///
    /// # Callback Contract
    ///
    /// - **Exactly once**: Each eligible traffic item generates one event, protected by atomic guards
    /// - **At stream end**: Events are emitted during cleanup, not during operation
    /// - **Synchronous**: The callback is called synchronously from JMUX task contexts
    /// - **Thread safe**: Must be `Send + Sync + 'static` for multi-threaded access
    ///
    /// # Async Handling
    ///
    /// The callback itself is synchronous, but consumers can handle async work by spawning
    /// tasks or using message passing patterns:
    ///
    /// ```rust,ignore
    /// proxy.with_traffic_event_callback(|event| {
    ///     // Option 1: Spawn async work
    ///     tokio::spawn(async move {
    ///         database.log_traffic_event(event).await;
    ///     });
    ///     
    ///     // Option 2: Send to async processor
    ///     audit_channel.try_send(event).ok();
    ///     
    ///     // Option 3: Synchronous logging
    ///     log::info!("Stream completed: {} bytes", event.bytes_tx + event.bytes_rx);
    /// });
    /// ```
    ///
    /// # Performance Considerations
    ///
    /// Keep callback implementations lightweight to avoid blocking the JMUX event loop.
    /// Heavy processing should be offloaded to background tasks or queues.
    #[must_use]
    pub fn with_outgoing_traffic_event_callback<C>(mut self, callback: C) -> Self
    where
        C: Fn(TrafficEvent) + Send + Sync + 'static,
    {
        self.traffic_callback = Some(Arc::new(callback));
        self
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let span = Span::current();
        run_proxy_impl(self, span.clone()).instrument(span).await
    }
}

async fn run_proxy_impl(proxy: JmuxProxy, span: Span) -> anyhow::Result<()> {
    let JmuxProxy {
        cfg,
        api_request_rx,
        jmux_reader,
        jmux_writer,
        traffic_callback,
        target_connector_override,
    } = proxy;

    let (msg_to_send_tx, msg_to_send_rx) = mpsc::channel::<Message>(JMUX_MESSAGE_MPSC_CHANNEL_SIZE);

    let jmux_stream = FramedRead::new(jmux_reader, JmuxCodec);

    let sender_task_handle = JmuxSenderTask {
        jmux_writer,
        msg_to_send_rx,
    }
    .spawn(span.clone());

    let api_request_rx = api_request_rx.unwrap_or_else(|| mpsc::channel(1).1);

    let tunnel_closed = CancellationToken::new();
    let proxy_ended = CancellationToken::new();
    // Also when this future is dropped, which ends the proxy at once.
    let _proxy_ended_guard = proxy_ended.clone().drop_guard();
    let (writer_alive_tx, mut writer_alive_rx) = mpsc::channel(1);

    let scheduler_task_handle = JmuxSchedulerTask {
        cfg,
        jmux_stream,
        msg_to_send_tx,
        api_request_rx,
        traffic_callback,
        target_connector_override,
        writer_lifetime: WriterLifetime {
            tunnel_closed,
            proxy_ended,
            _alive: writer_alive_tx,
        },
        parent_span: span,
    }
    .spawn();

    let results =
        tokio::try_join!(scheduler_task_handle.join(), sender_task_handle.join()).context("task join failed")?;

    // What the peer sent before it left still goes to the targets.
    let _ = writer_alive_rx.recv().await;

    match results {
        (Ok(_), Err(e)) => debug!("Sender task failed: {e:#}"),
        (Err(e), Ok(_)) => debug!("Scheduler task failed: {e:#}"),
        (Err(scheduler_e), Err(sender_e)) => {
            // Usually, it's only of interest when both tasks are failed.
            anyhow::bail!("both scheduler and sender tasks failed: {} & {}", scheduler_e, sender_e)
        }
        (Ok(_), Ok(_)) => {}
    }

    Ok(())
}

// === implementation details === //

#[derive(PartialEq, Eq, Debug)]
enum JmuxChannelState {
    Streaming,
    Eof,
    Closed,
}

#[derive(Debug)]
struct JmuxChannelCtx {
    /// Tells apart the channels that used the same local ID one after the other.
    serial: u64,

    distant_id: DistantChannelId,
    distant_state: JmuxChannelState,

    local_id: LocalChannelId,
    local_state: JmuxChannelState,

    window_size_updated: Arc<Notify>,
    /// What the peer still accepts.
    window_size: Arc<AtomicUsize>,

    maximum_packet_size: u16,

    /// What the peer sends, until the task writing to the target takes it: from the start for the channels the peer
    /// opened, and once JmuxApiRequest::Start is received for the others.
    data_rx: Option<QueueReceiver>,

    span: Span,

    // Traffic audit metadata
    target_host: String,
    /// Target server resolved address IP
    target_ip: Option<IpAddr>,
    /// Target server port
    target_port: u16,
    /// Time the connection with target peer was established at
    connect_at: SystemTime,
    /// Number of bytes sent to the target server.
    bytes_tx: Arc<AtomicU64>,
    /// Number of bytes received from the target server.
    bytes_rx: Arc<AtomicU64>,
    /// Whether the callback was called and the event emitted.
    audit_emitted: Arc<AtomicBool>,

    /// Reads for the peer for as long as the channel exists: a target may never end its side.
    reading: Option<DropGuard>,
}

impl JmuxChannelCtx {
    /// Emits the audit event if there is a callback and it was not emitted yet. Streams without a known target
    /// IP do not emit an event.
    fn emit_traffic_event(&self, traffic_callback: &Option<TrafficCallback>, outcome: EventOutcome) {
        if let Some(callback) = traffic_callback
            && let Some(target_ip) = self.target_ip
            && !self.audit_emitted.swap(true, Ordering::SeqCst)
        {
            let disconnect_at = SystemTime::now();
            let active_duration = disconnect_at.duration_since(self.connect_at).unwrap_or_default();

            callback(TrafficEvent {
                outcome,
                protocol: TransportProtocol::Tcp,
                target_host: self.target_host.clone(),
                target_ip,
                target_port: self.target_port,
                connect_at: self.connect_at,
                disconnect_at,
                active_duration,
                bytes_tx: self.bytes_tx.load(Ordering::SeqCst),
                bytes_rx: self.bytes_rx.load(Ordering::SeqCst),
            });
        }
    }
}

struct JmuxCtx {
    id_allocator: IdAllocator<LocalChannelId>,
    channels: HashMap<LocalChannelId, JmuxChannelCtx>,
    next_serial: u64,
}

impl JmuxCtx {
    fn new() -> Self {
        Self {
            id_allocator: IdAllocator::<LocalChannelId>::new(),
            channels: HashMap::new(),
            next_serial: 0,
        }
    }

    fn allocate_serial(&mut self) -> u64 {
        let serial = self.next_serial;
        self.next_serial += 1;
        serial
    }

    fn allocate_id(&mut self) -> Option<LocalChannelId> {
        self.id_allocator.alloc()
    }

    fn register_channel(&mut self, channel: JmuxChannelCtx) -> anyhow::Result<()> {
        if let Some(replaced_channel) = self.channels.insert(channel.local_id, channel) {
            anyhow::bail!(
                "detected two streams with the same local ID {}",
                replaced_channel.local_id
            );
        };

        Ok(())
    }

    fn get_channel_mut(&mut self, id: LocalChannelId) -> Option<&mut JmuxChannelCtx> {
        self.channels.get_mut(&id)
    }

    /// The channel a task of the channel `serial` reports about, unless it is gone: its tasks run on their own,
    /// and its ID may already belong to another channel.
    fn get_reporting_channel_mut(&mut self, id: LocalChannelId, serial: u64) -> Option<&mut JmuxChannelCtx> {
        self.channels.get_mut(&id).filter(|channel| channel.serial == serial)
    }

    fn unregister(&mut self, id: LocalChannelId, traffic_callback: &Option<TrafficCallback>) {
        if let Some(channel) = self.channels.remove(&id) {
            channel.emit_traffic_event(traffic_callback, EventOutcome::NormalTermination);
        }

        self.id_allocator.free(id);
    }
}

type MessageReceiver = mpsc::Receiver<Message>;
type MessageSender = mpsc::Sender<Message>;
type InternalMessageSender = mpsc::Sender<InternalMessage>;

enum InternalMessage {
    Eof {
        id: LocalChannelId,
        serial: u64,
    },
    StreamResolved {
        // Boxing reduces enum size from 224 bytes to ~16 bytes
        // (clippy::large_enum_variant)
        channel: Box<JmuxChannelCtx>,
        stream: ErasedTargetStream,
    },
    StreamResolutionFailed {
        id: LocalChannelId,
        distant_id: DistantChannelId,
        reason_code: ReasonCode,
        description: String,
    },
    AbnormalTermination {
        id: LocalChannelId,
        serial: u64,
    },
}

// === internal tasks === //

// ---------------------- //

struct JmuxSenderTask<T: AsyncWrite + Unpin + Send + 'static> {
    jmux_writer: T,
    msg_to_send_rx: MessageReceiver,
}

impl<T: AsyncWrite + Unpin + Send + 'static> JmuxSenderTask<T> {
    fn spawn(self, span: Span) -> ChildTask<anyhow::Result<()>> {
        let fut = self.run().instrument(span);
        ChildTask::from(tokio::spawn(fut))
    }

    #[instrument("sender", skip_all)]
    async fn run(self) -> anyhow::Result<()> {
        let Self {
            jmux_writer,
            mut msg_to_send_rx,
        } = self;

        let mut jmux_writer = tokio::io::BufWriter::with_capacity(16 * 1024, jmux_writer);
        let mut buf = BytesMut::new();
        let mut needs_flush = false;
        // `None` until the first flush, so the first message out is never held back.
        let mut last_flush: Option<tokio::time::Instant> = None;
        let flush_deadline = tokio::time::sleep(JMUX_FLUSH_COALESCING_WINDOW);
        tokio::pin!(flush_deadline);

        loop {
            tokio::select! {
                biased;

                _ = flush_deadline.as_mut(), if needs_flush => {
                    jmux_writer.flush().await?;
                    needs_flush = false;
                    last_flush = Some(tokio::time::Instant::now());
                }
                msg = msg_to_send_rx.recv() => {
                    let Some(msg) = msg else {
                        break;
                    };

                    trace!(?msg, "Send channel message");

                    buf.clear();
                    msg.encode(&mut buf)?;

                    jmux_writer.write_all(&buf).await?;

                    if !needs_flush {
                        flush_deadline
                            .as_mut()
                            .reset(tokio::time::Instant::now() + JMUX_FLUSH_COALESCING_WINDOW);
                        needs_flush = true;
                    }

                    // Flush when the queue runs dry unless the deadline is already covering
                    // bytes written shortly after the previous flush.
                    let flushed_recently = last_flush
                        .is_some_and(|instant| instant.elapsed() < JMUX_FLUSH_MIN_SPACING);

                    if msg_to_send_rx.is_empty() && !flushed_recently {
                        jmux_writer.flush().await?;
                        needs_flush = false;
                        last_flush = Some(tokio::time::Instant::now());
                    }
                }
            }
        }

        info!("Closing JMUX sender task...");

        jmux_writer.flush().await?;

        Ok(())
    }
}

// ---------------------- //

struct JmuxSchedulerTask<T: AsyncRead + Unpin + Send + 'static> {
    cfg: JmuxConfig,
    jmux_stream: FramedRead<T, JmuxCodec>,
    msg_to_send_tx: MessageSender,
    api_request_rx: ApiRequestReceiver,
    traffic_callback: Option<TrafficCallback>,
    target_connector_override: Option<TargetConnectorOverride>,
    writer_lifetime: WriterLifetime,
    parent_span: Span,
}

impl<T: AsyncRead + Unpin + Send + 'static> JmuxSchedulerTask<T> {
    fn spawn(self) -> ChildTask<anyhow::Result<()>> {
        let parent_span = self.parent_span.clone();
        let fut = scheduler_task_impl(self).instrument(parent_span);
        ChildTask::from(tokio::spawn(fut))
    }
}

#[instrument("scheduler", skip_all)]
async fn scheduler_task_impl<T: AsyncRead + Unpin + Send + 'static>(task: JmuxSchedulerTask<T>) -> anyhow::Result<()> {
    use futures_util::StreamExt as _;

    let JmuxSchedulerTask {
        cfg,
        mut jmux_stream,
        msg_to_send_tx,
        mut api_request_rx,
        traffic_callback,
        target_connector_override,
        writer_lifetime,
        parent_span,
    } = task;

    let _tunnel_closed_guard = writer_lifetime.tunnel_closed.clone().drop_guard();

    let mut jmux_ctx = JmuxCtx::new();
    let mut data_senders: HashMap<LocalChannelId, QueueSender> = HashMap::new();
    let mut pending_channels: HashMap<LocalChannelId, (DestinationUrl, ApiResponseSender)> = HashMap::new();
    // Set when a peer sends more than the window of a channel. Its tunnel is not read until the target catches up:
    // nothing is lost, and what the channel holds stays bounded. Channels that respect their window never cause this.
    let mut overrun: Option<Overrun> = None;
    let (internal_msg_tx, mut internal_msg_rx) = mpsc::channel::<InternalMessage>(INTERNAL_MPSC_CHANNEL_SIZE);

    // Safety net against poor AsyncRead trait implementations.
    const MAX_CONSECUTIVE_PIPE_FAILURES: u8 = 5;
    let mut nb_consecutive_pipe_failures = 0;

    loop {
        // NOTE: Current task is the "jmux scheduler" or "jmux orchestrator".
        // It handles the JMUX context and communicates with other tasks.
        // As such, it should process messages continuously and never `await` for long-running tasks during processing inside the select block.
        // It’s okay to use the `await` keyword on mpsc channels for backpressure: those will typically return immediately, and
        // when they do not, it means that the JMUX proxy is already under very high load as the subtasks are not able to follow.
        // It's also expected to be resilient and `?` operator should be used only for unrecoverable failures.

        tokio::select! {
            Some(request) = api_request_rx.recv() => {
                match request {
                    JmuxApiRequest::OpenChannel { destination_url, api_response_tx } => {
                        match jmux_ctx.allocate_id() {
                            Some(id) => {
                                trace!("Allocated local ID {}", id);
                                debug!("{} request {}", id, destination_url);
                                pending_channels.insert(id, (destination_url.clone(), api_response_tx));
                                msg_to_send_tx
                                    .send(Message::open(id, MAXIMUM_PACKET_SIZE_IN_BYTES, destination_url))
                                    .await
                                    .context("couldn’t send CHANNEL OPEN message through mpsc channel")?;
                            }
                            None => warn!("Couldn’t allocate ID for API request: {}", destination_url),
                        }
                    }
                    JmuxApiRequest::Start { id, stream, leftover } => {
                        // The peer may close the channel at any time, also before the requester starts it. Only this
                        // client is concerned: dropping the stream closes its connection.
                        let Some(channel) = jmux_ctx.get_channel_mut(id) else {
                            debug!(channel.id = %id, "The channel to start is gone");
                            continue;
                        };
                        let Some(data_rx) = channel.data_rx.take() else {
                            warn!(channel.id = %id, "The channel is started already");
                            continue;
                        };

                        let stream = Box::new(stream) as ErasedTargetStream;
                        let (reader, writer) = tokio::io::split(stream);
                        let writer_done = CancellationToken::new();

                        DataWriterTask {
                            writer,
                            data_rx,
                            bytes_tx: Arc::clone(&channel.bytes_rx), // Invert rx and tx on "client side".
                            internal_msg_tx: internal_msg_tx.clone(),
                            msg_to_send_tx: msg_to_send_tx.clone(),
                            local_id: channel.local_id,
                            serial: channel.serial,
                            lifetime: writer_lifetime.clone(),
                            done: writer_done.clone().drop_guard(),
                        }
                        .spawn(channel.span.clone())
                        .detach();

                        let channel_over = CancellationToken::new();
                        channel.reading = Some(channel_over.clone().drop_guard());

                        DataReaderTask {
                            leftover,
                            reader,
                            local_id: channel.local_id,
                            serial: channel.serial,
                            distant_id: channel.distant_id,
                            window_size_updated: Arc::clone(&channel.window_size_updated),
                            window_size: Arc::clone(&channel.window_size),
                            maximum_packet_size: channel.maximum_packet_size,
                            msg_to_send_tx: msg_to_send_tx.clone(),
                            internal_msg_tx: internal_msg_tx.clone(),
                            bytes_rx: Arc::clone(&channel.bytes_tx), // Invert rx and tx on "client side".
                            channel_over,
                            writer_done,
                            lifetime: writer_lifetime.clone(),
                        }
                        .spawn(channel.span.clone())
                        .detach();
                    }
                }
            }
            Some(internal_msg) = internal_msg_rx.recv() => {
                match internal_msg {
                    InternalMessage::Eof { id, serial } => {
                        let Some(channel) = jmux_ctx.get_reporting_channel_mut(id, serial) else {
                            debug!(channel.id = %id, "Target EOF for a channel that is gone");
                            continue;
                        };
                        if channel.local_state == JmuxChannelState::Closed {
                            continue;
                        }
                        let channel_span = channel.span.clone();
                        let local_id = channel.local_id;
                        let distant_id = channel.distant_id;

                        match channel.distant_state {
                            JmuxChannelState::Streaming => {
                                channel.local_state = JmuxChannelState::Eof;
                                msg_to_send_tx
                                    .send(Message::eof(distant_id))
                                    .await
                                    .context("couldn’t send EOF message")?;
                            },
                            JmuxChannelState::Eof => {
                                channel.local_state = JmuxChannelState::Closed;
                                msg_to_send_tx
                                    .send(Message::close(distant_id))
                                    .await
                                    .context("couldn’t send CLOSE message")?;
                            },
                            JmuxChannelState::Closed => {
                                jmux_ctx.unregister(local_id, &traffic_callback); // Normal termination via EOF
                                msg_to_send_tx
                                    .send(Message::close(distant_id))
                                    .await
                                    .context("couldn't send CLOSE message")?;
                                channel_span.in_scope(|| {
                                    debug!("Channel closed");
                                });
                            },
                        }
                    }
                    InternalMessage::AbnormalTermination { id, serial } => {
                        let Some(channel) = jmux_ctx.get_reporting_channel_mut(id, serial) else {
                            debug!(channel.id = %id, "Abnormal termination of a channel that is gone");
                            continue;
                        };

                        // Signal abnormal termination and close this side of the channel. The peer may still use the
                        // ID until it sends its own CLOSE, so that it cannot be given to another channel before.
                        channel.emit_traffic_event(&traffic_callback, EventOutcome::AbnormalTermination);
                        channel.reading = None;
                        data_senders.remove(&id);
                        channel.span.in_scope(|| {
                            debug!("Channel closed due to abnormal termination");
                        });

                        if channel.local_state == JmuxChannelState::Closed {
                            continue; // The peer was told already.
                        }
                        let peer_closed = channel.distant_state == JmuxChannelState::Closed;
                        channel.local_state = JmuxChannelState::Closed;
                        msg_to_send_tx
                            .send(Message::close(channel.distant_id))
                            .await
                            .context("couldn't send CLOSE message for abnormal termination")?;

                        if peer_closed {
                            jmux_ctx.unregister(id, &traffic_callback);
                        }
                    }
                    InternalMessage::StreamResolved {
                        channel, stream
                    } => {
                        let channel = *channel; // Unbox
                        let local_id = channel.local_id;
                        let serial = channel.serial;
                        let distant_id = channel.distant_id;
                        let maximum_packet_size = channel.maximum_packet_size;
                        let window_size_updated = Arc::clone(&channel.window_size_updated);
                        let window_size = Arc::clone(&channel.window_size);
                        let channel_span = channel.span.clone();
                        let bytes_tx = Arc::clone(&channel.bytes_tx);
                        let bytes_rx = Arc::clone(&channel.bytes_rx);

                        let (data_tx, data_rx) = receive_queue(distant_id);

                        if data_senders.insert(channel.local_id, data_tx).is_some() {
                            anyhow::bail!("detected two streams with the same local ID {}", channel.local_id);
                        };

                        jmux_ctx.register_channel(channel)?;

                        msg_to_send_tx
                            .send(Message::open_success(distant_id, local_id, RECEIVE_WINDOW_SIZE, maximum_packet_size))
                            .await
                            .context("couldn’t send OPEN SUCCESS message through mpsc channel")?;

                        channel_span.in_scope(|| {
                            debug!("Channel accepted");
                        });

                        let (reader, writer) = tokio::io::split(stream);
                        let writer_done = CancellationToken::new();

                        DataWriterTask {
                            writer,
                            data_rx,
                            bytes_tx,
                            internal_msg_tx: internal_msg_tx.clone(),
                            msg_to_send_tx: msg_to_send_tx.clone(),
                            local_id,
                            serial,
                            lifetime: writer_lifetime.clone(),
                            done: writer_done.clone().drop_guard(),
                        }
                        .spawn(channel_span.clone())
                        .detach();

                        let channel_over = CancellationToken::new();
                        if let Some(channel) = jmux_ctx.get_channel_mut(local_id) {
                            channel.reading = Some(channel_over.clone().drop_guard());
                        }

                        DataReaderTask {
                            leftover: None,
                            reader,
                            local_id,
                            serial,
                            distant_id,
                            window_size_updated,
                            window_size,
                            maximum_packet_size,
                            msg_to_send_tx: msg_to_send_tx.clone(),
                            internal_msg_tx: internal_msg_tx.clone(),
                            bytes_rx,
                            channel_over,
                            writer_done,
                            lifetime: writer_lifetime.clone(),
                        }
                        .spawn(channel_span)
                        .detach();
                    }
                    InternalMessage::StreamResolutionFailed {
                        id,
                        distant_id,
                        reason_code,
                        description,
                    } => {
                        jmux_ctx.id_allocator.free(id);
                        msg_to_send_tx
                            .send(Message::open_failure(distant_id, reason_code, description))
                            .await
                            .context("couldn't send OPEN FAILURE message through mpsc channel")?;
                    }
                }
            }
            () = async { overrun.as_ref().expect("checked by the branch condition").ended().await }, if overrun.is_some() => {
                overrun = None;
            }
            msg = jmux_stream.next(), if overrun.is_none() => {
                let msg = match msg {
                    Some(msg) => msg,
                    None => {
                        info!("JMUX pipe was closed by peer");
                        break;
                    }
                };

                let msg = match msg {
                    Ok(msg) => {
                        nb_consecutive_pipe_failures = 0;
                        msg
                    },
                    Err(error) => {
                        let really_an_error = is_really_an_error(&error);

                        let error = anyhow::Error::new(error);

                        if really_an_error {
                            error!(error = format!("{error:#}"), "JMUX pipe error");
                        } else {
                            info!(reason = format!("{error:#}"), "JMUX pipe closed abruptly");
                        }

                        nb_consecutive_pipe_failures += 1;
                        if nb_consecutive_pipe_failures > MAX_CONSECUTIVE_PIPE_FAILURES {
                            // Some underlying `AsyncRead` implementations might handle errors poorly and cause infinite polling on errors such as broken pipe.
                            // (This should stop instead of returning the same error indefinitely.)
                            // Hence, this safety net to escape from such infinite loops.
                            anyhow::bail!("forced JMUX proxy shutdown because of too many consecutive pipe failures");
                        } else {
                            continue;
                        }
                    }
                };

                trace!(?msg, "Received channel message");

                match msg {
                    Message::Open(msg) => {
                        let peer_id = DistantChannelId::from(msg.sender_channel_id);

                        if let Err(error) = cfg.filtering.validate_destination(&msg.destination_url) {
                            debug!(error = format!("{error:#}"), %msg.destination_url, %peer_id, "Invalid destination requested");
                            msg_to_send_tx
                                .send(Message::open_failure(peer_id, ReasonCode::CONNECTION_NOT_ALLOWED_BY_RULESET, error.to_string()))
                                .await
                                .context("couldn’t send OPEN FAILURE message through mpsc channel")?;
                            continue;
                        }

                        if usize::from(msg.maximum_packet_size) <= DATA_OVERHEAD {
                            debug!(%peer_id, msg.maximum_packet_size, "Maximum packet size too small to carry data");
                            msg_to_send_tx
                                .send(Message::open_failure(peer_id, ReasonCode::GENERAL_FAILURE, "maximum packet size too small"))
                                .await
                                .context("couldn’t send OPEN FAILURE message through mpsc channel")?;
                            continue;
                        }

                        let local_id = match jmux_ctx.allocate_id() {
                            Some(id) => id,
                            None => {
                                warn!("Couldn’t allocate local ID for distant peer {}: no more ID available", peer_id);
                                msg_to_send_tx
                                    .send(Message::open_failure(peer_id, ReasonCode::GENERAL_FAILURE, "no more ID available"))
                                    .await
                                    .context("couldn’t send OPEN FAILURE message through mpsc channel")?;
                                continue;
                            }
                        };

                        trace!("Allocated ID {} for peer {}", local_id, peer_id);
                        info!("({} {}) request {}", local_id, peer_id, msg.destination_url);

                        let channel_span = info_span!(parent: parent_span.clone(), "channel", %local_id, %peer_id, url = %msg.destination_url);

                        let window_size_updated = Arc::new(Notify::new());
                        let window_size = Arc::new(AtomicUsize::new(usize::try_from(msg.initial_window_size).expect("usize-to-u32")));

                        let channel = JmuxChannelCtx {
                            serial: jmux_ctx.allocate_serial(),
                            distant_id: peer_id,
                            distant_state: JmuxChannelState::Streaming,

                            local_id,
                            local_state: JmuxChannelState::Streaming,

                            window_size_updated: Arc::clone(&window_size_updated),
                            window_size: Arc::clone(&window_size),

                            maximum_packet_size: msg.maximum_packet_size,

                            data_rx: None,

                            span: channel_span,

                            // Traffic audit metadata.
                            target_host: msg.destination_url.host().to_owned(),
                            target_ip: None, // Will be set when connection succeeds.
                            target_port: msg.destination_url.port(),
                            connect_at: std::time::UNIX_EPOCH, // Sentinel value.
                            bytes_tx: Arc::new(AtomicU64::new(0)),
                            bytes_rx: Arc::new(AtomicU64::new(0)),
                            audit_emitted: Arc::new(AtomicBool::new(false)),

                            reading: None,
                        };

                        StreamResolverTask {
                            channel,
                            destination_url: msg.destination_url,
                            internal_msg_tx: internal_msg_tx.clone(),
                            traffic_callback: traffic_callback.clone(),
                            target_connector_override: target_connector_override.clone(),
                        }
                        .spawn()
                        .detach();
                    }
                    Message::OpenSuccess(msg) => {
                        let local_id = LocalChannelId::from(msg.recipient_channel_id);
                        let peer_id = DistantChannelId::from(msg.sender_channel_id);

                        let Some((destination_url, api_response_tx)) = pending_channels.remove(&local_id) else {
                            warn!(channel.id = %local_id, "Couldn’t find pending channel");
                            continue;
                        };

                        let channel_span = info_span!(parent: parent_span.clone(), "channel", %local_id, %peer_id, url = %destination_url).entered();

                        let is_usable = if usize::from(msg.maximum_packet_size) <= DATA_OVERHEAD {
                            warn!(msg.maximum_packet_size, "Maximum packet size too small to carry data");
                            let _ = api_response_tx.send(JmuxApiResponse::Failure {
                                id: local_id,
                                reason_code: ReasonCode::GENERAL_FAILURE,
                            });
                            false
                        } else if api_response_tx.send(JmuxApiResponse::Success { id: local_id }).is_err() {
                            debug!("Nobody waits for this channel any more");
                            false
                        } else {
                            trace!("Successfully opened channel");
                            true
                        };

                        let (data_tx, data_rx) = receive_queue(peer_id);

                        // A channel that is not used is closed at once, and exists until the peer closes it too.
                        let local_state = if is_usable {
                            data_senders.insert(local_id, data_tx);
                            JmuxChannelState::Streaming
                        } else {
                            JmuxChannelState::Closed
                        };

                        let serial = jmux_ctx.allocate_serial();
                        jmux_ctx.register_channel(JmuxChannelCtx {
                            serial,
                            distant_id: peer_id,
                            distant_state: JmuxChannelState::Streaming,

                            local_id,
                            local_state,

                            window_size_updated: Arc::new(Notify::new()),
                            window_size: Arc::new(AtomicUsize::new(usize::try_from(msg.initial_window_size).expect("u32-to-usize"))),

                            maximum_packet_size: msg.maximum_packet_size,

                            data_rx: Some(data_rx),

                            span: channel_span.exit(),

                            // Traffic audit metadata (for external API channels)
                            target_host: destination_url.host().to_owned(),
                            target_ip: None, // Not available for external API.
                            target_port: destination_url.port(),
                            connect_at: SystemTime::now(),
                            bytes_tx: Arc::new(AtomicU64::new(0)),
                            bytes_rx: Arc::new(AtomicU64::new(0)),
                            audit_emitted: Arc::new(AtomicBool::new(false)),

                            reading: None,
                        })?;

                        if !is_usable {
                            msg_to_send_tx
                                .send(Message::close(peer_id))
                                .await
                                .context("couldn’t send CLOSE message")?;
                        }
                    }
                    Message::WindowAdjust(msg) => {
                        let id = LocalChannelId::from(msg.recipient_channel_id);
                        let Some(channel) = jmux_ctx.get_channel_mut(id) else {
                            warn!(channel.id = %id, "Couldn’t find channel");
                            continue;
                        };

                        channel.window_size.fetch_add(usize::try_from(msg.window_adjustment).expect("u32-to-usize"), Ordering::SeqCst);
                        channel.window_size_updated.notify_one();
                    }
                    Message::Data(msg) => {
                        let id = LocalChannelId::from(msg.recipient_channel_id);
                        let Some(channel) = jmux_ctx.get_channel_mut(id) else {
                            warn!(channel.id = %id, "Couldn’t find channel");
                            continue;
                        };

                        if channel.local_state == JmuxChannelState::Closed {
                            // Sent before the peer learned that the channel failed.
                            continue;
                        }

                        let packet_size = Header::SIZE + msg.size();
                        if usize::from(channel.maximum_packet_size) < packet_size {
                            channel.span.in_scope(|| {
                                warn!(packet_size, "Packet's size is exceeding the maximum size for this channel and was dropped");
                            });
                            continue;
                        }

                        if let Some(data_tx) = data_senders.get(&id)
                            && let Err(error) = data_tx.push(&msg.transfer_data)
                        {
                            channel.span.in_scope(|| {
                                warn!("The peer sent more than the window of this channel; the tunnel waits for the target");
                            });
                            overrun = Some(error);
                        }
                    }
                    Message::Eof(msg) => {
                        // Per the spec:
                        // > No explicit response is sent to this message.
                        // > However, the application may send EOF to whatever is at the other end of the channel.
                        // > Note that the channel remains open after this message, and more data may still be sent in the other direction.
                        // > This message does not consume window space and can be sent even if no window space is available.

                        let id = LocalChannelId::from(msg.recipient_channel_id);
                        let Some(channel) = jmux_ctx.get_channel_mut(id) else {
                            warn!(channel.id = %id, "Couldn’t find channel");
                            continue;
                        };

                        channel.distant_state = JmuxChannelState::Eof;
                        channel.span.in_scope(|| {
                            debug!("Distant peer EOFed");
                        });

                        // Remove associated data sender.
                        data_senders.remove(&id);

                        match channel.local_state {
                            JmuxChannelState::Streaming => {},
                            JmuxChannelState::Eof => {
                                channel.local_state = JmuxChannelState::Closed;
                                msg_to_send_tx
                                    .send(Message::close(channel.distant_id))
                                    .await
                                    .context("couldn’t send CLOSE message")?;
                            },
                            JmuxChannelState::Closed => {},
                        }
                    }
                    Message::OpenFailure(msg) => {
                        let id = LocalChannelId::from(msg.recipient_channel_id);

                        let Some((destination_url, api_response_tx)) = pending_channels.remove(&id) else {
                            warn!(channel.id = %id, "Couldn’t find pending channel");
                            continue;
                        };

                        warn!(local_id = %id, %destination_url, %msg.reason_code, "Channel opening failed: {}", msg.description);

                        let _ = api_response_tx.send(JmuxApiResponse::Failure { id, reason_code: msg.reason_code });
                        jmux_ctx.id_allocator.free(id);
                    }
                    Message::Close(msg) => {
                        let local_id = LocalChannelId::from(msg.recipient_channel_id);
                        let Some(channel) = jmux_ctx.get_channel_mut(local_id) else {
                            warn!(channel.id = %local_id, "Couldn’t find channel");
                            continue;
                        };
                        let distant_id = channel.distant_id;
                        let channel_span = channel.span.clone();
                        let _enter = channel_span.enter();

                        channel.distant_state = JmuxChannelState::Closed;
                        debug!("Distant peer closed");

                        // This will also shutdown the associated TCP stream.
                        data_senders.remove(&local_id);

                        // Also when the target did not end its side: the peer takes nothing more from it.
                        if channel.local_state != JmuxChannelState::Closed {
                            channel.local_state = JmuxChannelState::Closed;
                            msg_to_send_tx
                                .send(Message::close(distant_id))
                                .await
                                .context("couldn’t send CLOSE message")?;
                        }

                        jmux_ctx.unregister(local_id, &traffic_callback); // Normal close
                        trace!("Channel closed");
                    }
                }
            }
        }
    }

    info!("Closing JMUX scheduler task...");

    Ok(())
}

// ---------------------- //

/// What a DATA message adds to the bytes it carries.
const DATA_OVERHEAD: usize = Header::SIZE + ChannelData::FIXED_PART_SIZE;

struct DataReaderTask {
    /// Sent before what the reader gives.
    leftover: Option<Bytes>,
    reader: tokio::io::ReadHalf<ErasedTargetStream>,
    local_id: LocalChannelId,
    serial: u64,
    distant_id: DistantChannelId,
    window_size_updated: Arc<Notify>,
    window_size: Arc<AtomicUsize>,
    maximum_packet_size: u16,
    msg_to_send_tx: MessageSender,
    internal_msg_tx: InternalMessageSender,
    /// Tracks bytes read from the stream.
    bytes_rx: Arc<AtomicU64>,
    /// Nothing more is sent to the peer for this channel.
    channel_over: CancellationToken,
    /// Nothing more is written to the target.
    writer_done: CancellationToken,
    lifetime: WriterLifetime,
}

impl DataReaderTask {
    fn spawn(self, span: Span) -> ChildTask<()> {
        let internal_msg_tx = self.internal_msg_tx.clone();
        let local_id = self.local_id;
        let serial = self.serial;
        let handle = tokio::spawn(
            async move {
                if let Err(error) = self.run().await {
                    debug!(error = format!("{error:#}"), "Reader task failed");

                    // Check if this is a "real error" that should trigger abnormal termination.
                    // Need to check the source error since anyhow::Error wraps the original error.
                    let is_abnormal = if let Some(source_error) = error.source() {
                        is_really_an_error(source_error)
                    } else {
                        // If no source error, treat as abnormal.
                        true
                    };

                    if is_abnormal {
                        let _ = internal_msg_tx
                            .send(InternalMessage::AbnormalTermination { id: local_id, serial })
                            .await;
                    }
                }
            }
            .instrument(span),
        );
        ChildTask::from(handle)
    }

    async fn run(self) -> anyhow::Result<()> {
        use futures_util::StreamExt as _;

        let Self {
            leftover,
            reader,
            local_id,
            serial,
            distant_id,
            window_size_updated,
            window_size,
            maximum_packet_size,
            msg_to_send_tx,
            internal_msg_tx,
            bytes_rx,
            channel_over,
            writer_done,
            lifetime,
        } = self;

        let codec = tokio_util::codec::BytesCodec::new();
        let mut bytes_stream = FramedRead::new(reader, codec);
        let maximum_packet_size = usize::from(maximum_packet_size);

        trace!("Started forwarding");

        let forward = async {
            let leftover = futures_util::stream::iter(leftover.map(|bytes| Ok(BytesMut::from(bytes))));
            let mut bytes_stream = leftover.chain(&mut bytes_stream);

            while let Some(bytes) = bytes_stream.next().await {
                let mut bytes = match bytes {
                    Ok(bytes) => bytes,
                    Err(error) if is_really_an_error(&error) => {
                        return Err(anyhow::Error::new(error).context("couldn’t read next bytes from stream"));
                    }
                    Err(error) => {
                        debug!(%error, "Couldn’t read next bytes from stream (not really an error)");
                        break;
                    }
                };

                let chunk_size = maximum_packet_size - DATA_OVERHEAD;

                while !bytes.is_empty() {
                    let split_at = core::cmp::min(chunk_size, bytes.len());
                    let mut chunk = bytes.split_to(split_at);

                    loop {
                        let window_size_now = window_size.load(Ordering::SeqCst);

                        if window_size_now < chunk.len() {
                            debug!(
                                window_size_now,
                                chunk_length = chunk.len(),
                                "Window size insufficient to send full chunk; truncate and wait"
                            );

                            if window_size_now > 0 {
                                let to_send_now = chunk.split_to(window_size_now);
                                bytes_rx.fetch_add(to_send_now.len() as u64, Ordering::SeqCst);
                                window_size.fetch_sub(to_send_now.len(), Ordering::SeqCst);
                                msg_to_send_tx
                                    .send(Message::data(distant_id, to_send_now.freeze()))
                                    .await
                                    .context("couldn't send DATA message")?;
                            }

                            window_size_updated.notified().await;
                        } else {
                            bytes_rx.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                            window_size.fetch_sub(chunk.len(), Ordering::SeqCst);
                            msg_to_send_tx
                                .send(Message::data(distant_id, chunk.freeze()))
                                .await
                                .context("couldn't send DATA message")?;
                            break;
                        }
                    }
                }
            }

            anyhow::Ok(())
        };

        let ended = tokio::select! {
            biased;
            () = channel_over.cancelled() => Ok(false),
            result = forward => result.map(|()| true),
        };

        if !matches!(ended, Ok(true)) {
            // The sender task ends once nobody can send any more.
            drop((msg_to_send_tx, internal_msg_tx));
            trace!("The channel is over; reading what the target still sends");
            let _ = lifetime.run(discard(bytes_stream.into_inner(), writer_done)).await;
            return ended.map(drop);
        }

        trace!("Finished forwarding (EOF)");

        // Attempt to send the EOF message to the JMUX peer.
        // When the JMUX pipe is closed, it is common for the internal channel receiver to have already been dropped and closed.
        // Therefore, we ignore the "SendError" returned by `send`.
        let _ = internal_msg_tx
            .send(InternalMessage::Eof { id: local_id, serial })
            .await;

        Ok(())
    }
}

// ---------------------- //

/// How long a target may take to close its connection once it got everything.
const TARGET_CLOSE_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);

/// Reads until the target closes, for nobody.
///
/// A connection that is closed before everything it received is read is reset, and a target that is behind would
/// lose the end of what it was sent.
async fn discard(mut reader: impl AsyncRead + Unpin, writer_done: CancellationToken) -> io::Result<()> {
    let mut nobody = tokio::io::sink();
    let ended = tokio::io::copy(&mut reader, &mut nobody);
    let too_late = async {
        writer_done.cancelled().await;
        tokio::time::sleep(TARGET_CLOSE_TIMEOUT).await;
    };
    tokio::select! {
        result = ended => result.map(drop),
        () = too_late => Ok(()),
    }
}

/// How long the tasks that write to the targets live. They outlive their channel, to write what is left.
#[derive(Clone)]
struct WriterLifetime {
    /// The peer sends nothing more: a target that takes nothing is given up after a while.
    tunnel_closed: CancellationToken,
    /// The proxy is over, and every connection with it.
    proxy_ended: CancellationToken,
    /// Tells the proxy when no writer is left.
    _alive: mpsc::Sender<()>,
}

impl WriterLifetime {
    /// Runs one operation on the stream to a target.
    async fn run<T>(&self, operation: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let stalled = async {
            self.tunnel_closed.cancelled().await;
            tokio::time::sleep(CLOSED_TUNNEL_STALL_TIMEOUT).await;
        };

        tokio::select! {
            biased;
            () = self.proxy_ended.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the proxy is over")),
            result = operation => result,
            () = stalled => Err(io::Error::new(io::ErrorKind::TimedOut, "the target takes nothing")),
        }
    }

    /// Like `write_all`, with the limit of [`Self::run`] on each part the target takes.
    async fn write_all(&self, writer: &mut (impl AsyncWrite + Unpin), mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match self.run(writer.write(data)).await? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => data = &data[n..],
            }
        }
        Ok(())
    }
}

struct DataWriterTask {
    writer: tokio::io::WriteHalf<ErasedTargetStream>,
    data_rx: QueueReceiver,
    /// Tracks bytes written into the stream.
    bytes_tx: Arc<AtomicU64>,
    internal_msg_tx: InternalMessageSender,
    msg_to_send_tx: MessageSender,
    local_id: LocalChannelId,
    serial: u64,
    lifetime: WriterLifetime,
    /// Dropped once nothing more is written to the target.
    done: DropGuard,
}

impl DataWriterTask {
    fn spawn(self, span: Span) -> ChildTask<()> {
        let Self {
            mut writer,
            mut data_rx,
            bytes_tx,
            internal_msg_tx,
            msg_to_send_tx,
            local_id,
            serial,
            lifetime,
            done,
        } = self;

        let handle = tokio::spawn(
            async move {
                while let Some(data) = data_rx.recv().await {
                    if let Err(error) = lifetime.write_all(&mut writer, &data).await {
                        warn!(%error, "Writer task failed");

                        // Check if this is a "real error" that should trigger abnormal termination.
                        if is_really_an_error(&error) {
                            let _ = internal_msg_tx
                                .send(InternalMessage::AbnormalTermination { id: local_id, serial })
                                .await;
                        }

                        break;
                    }

                    bytes_tx.fetch_add(data.len() as u64, Ordering::SeqCst);
                    data_rx.taken(data.len(), &msg_to_send_tx).await;
                }

                let _ = lifetime.run(writer.shutdown()).await;
                drop(done);
            }
            .instrument(span),
        );

        ChildTask::from(handle)
    }
}

// ---------------------- //

struct StreamResolverTask {
    channel: JmuxChannelCtx,
    destination_url: DestinationUrl,
    internal_msg_tx: InternalMessageSender,
    traffic_callback: Option<TrafficCallback>,
    target_connector_override: Option<TargetConnectorOverride>,
}

struct StreamResolutionFailure {
    error: anyhow::Error,
    reason_code: ReasonCode,
    description: String,
}

impl StreamResolverTask {
    fn spawn(self) -> ChildTask<()> {
        let span = self.channel.span.clone();

        let handle = tokio::spawn(
            async move {
                if let Err(error) = self.run().await {
                    warn!(error = format!("{error:#}"), "Resolver task failed");
                }
            }
            .instrument(span),
        );

        ChildTask::from(handle)
    }

    async fn run(self) -> anyhow::Result<()> {
        let Self {
            mut channel,
            destination_url,
            internal_msg_tx,
            traffic_callback,
            target_connector_override,
        } = self;

        let scheme = destination_url.scheme();
        let host = destination_url.host();
        let port = destination_url.port();

        let resolution = if scheme != "tcp" {
            let description = format!("unsupported scheme: {scheme}");
            Err(StreamResolutionFailure {
                error: anyhow::anyhow!(description.clone()),
                reason_code: ReasonCode::GENERAL_FAILURE,
                description,
            })
        } else if let Some(connector) = target_connector_override {
            match connector(destination_url.clone()).await {
                Ok(Some(stream)) => Ok(stream),
                Ok(None) => Self::connect_direct(host, port, &mut channel, traffic_callback.as_ref()).await,
                Err(error) => Err(StreamResolutionFailure {
                    error: error.context(format!("couldn't connect to {host}:{port}")),
                    reason_code: ReasonCode::GENERAL_FAILURE,
                    description: "target connection failed".to_owned(),
                }),
            }
        } else {
            Self::connect_direct(host, port, &mut channel, traffic_callback.as_ref()).await
        };

        match resolution {
            Ok(stream) => {
                channel.connect_at = SystemTime::now();
                internal_msg_tx
                    .send(InternalMessage::StreamResolved {
                        channel: Box::new(channel),
                        stream,
                    })
                    .await
                    .ok()
                    .context("couldn't send back resolved stream through internal mpsc channel")
            }
            Err(StreamResolutionFailure {
                error,
                reason_code,
                description,
            }) => {
                internal_msg_tx
                    .send(InternalMessage::StreamResolutionFailed {
                        id: channel.local_id,
                        distant_id: channel.distant_id,
                        reason_code,
                        description,
                    })
                    .await
                    .ok()
                    .context("couldn't report stream resolution failure through internal mpsc channel")?;
                Err(error)
            }
        }
    }

    async fn connect_direct(
        host: &str,
        port: u16,
        channel: &mut JmuxChannelCtx,
        traffic_callback: Option<&TrafficCallback>,
    ) -> Result<ErasedTargetStream, StreamResolutionFailure> {
        let socket_addrs = match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => addrs,
            Err(error) => {
                debug!(?error, "DNS resolution failed");
                // No event emission for DNS failures - cannot determine target IP.
                return Err(StreamResolutionFailure {
                    reason_code: ReasonCode::from(error.kind()),
                    description: error.to_string(),
                    error: anyhow::Error::new(error).context(format!("couldn't resolve {host}:{port}")),
                });
            }
        };

        let mut last_error = None;

        for socket_addr in socket_addrs {
            match TcpStream::connect(socket_addr).await {
                Ok(stream) => {
                    // Nagle's algorithm would hold back each small part of a message until the target acknowledged
                    // the one before, which targets put off for 40 ms or more. Bulk transfers do without it: the
                    // receive queue gathers what the target does not take at once into larger writes.
                    if let Err(error) = stream.set_nodelay(true) {
                        debug!(%error, "Couldn’t set TCP_NODELAY");
                    }
                    channel.target_ip = Some(socket_addr.ip());
                    return Ok(Box::new(stream));
                }
                Err(error) => {
                    debug!(?error, ?socket_addr, "TcpStream::connect failed");
                    last_error = Some((socket_addr, error));
                }
            }
        }

        if let Some((failed_addr, error)) = last_error {
            if let Some(callback) = traffic_callback {
                let connect_and_disconnect_time = SystemTime::now();

                callback(TrafficEvent {
                    outcome: EventOutcome::ConnectFailure,
                    protocol: TransportProtocol::Tcp,
                    target_host: channel.target_host.clone(),
                    target_ip: failed_addr.ip(),
                    target_port: failed_addr.port(),
                    connect_at: connect_and_disconnect_time,
                    disconnect_at: connect_and_disconnect_time,
                    active_duration: std::time::Duration::ZERO,
                    bytes_tx: 0,
                    bytes_rx: 0,
                });
            }

            Err(StreamResolutionFailure {
                reason_code: ReasonCode::from(error.kind()),
                description: error.to_string(),
                error: anyhow::Error::new(error).context(format!("couldn't open TCP stream to {host}:{port}")),
            })
        } else {
            Err(StreamResolutionFailure {
                error: anyhow::anyhow!("no addresses resolved for {host}:{port}"),
                reason_code: ReasonCode::GENERAL_FAILURE,
                description: "no addresses resolved".to_owned(),
            })
        }
    }
}

/// Aborts the running task when dropped, unless it was detached.
/// Also see https://github.com/tokio-rs/tokio/issues/1830 for some background.
#[must_use]
#[derive(Debug)]
struct ChildTask<T> {
    handle: JoinHandle<T>,
    detached: bool,
}

impl<T> ChildTask<T> {
    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.handle).await
    }

    fn abort(&self) {
        self.handle.abort()
    }

    fn detach(mut self) {
        // The handle is still dropped, because a forgotten `JoinHandle` keeps the finished task allocated.
        self.detached = true;
    }
}

impl<T> From<JoinHandle<T>> for ChildTask<T> {
    fn from(value: JoinHandle<T>) -> Self {
        Self {
            handle: value,
            detached: false,
        }
    }
}

impl<T> Drop for ChildTask<T> {
    fn drop(&mut self) {
        if !self.detached {
            self.abort();
        }
    }
}

/// Walks source chain and check for status codes like ECONNRESET or ECONNABORTED that we don’t consider to be actual errors
fn is_really_an_error(original_error: &(dyn std::error::Error + 'static)) -> bool {
    let mut dyn_error: Option<&dyn std::error::Error> = Some(original_error);

    while let Some(source_error) = dyn_error.take() {
        if let Some(io_error) = source_error.downcast_ref::<io::Error>() {
            match io_error.kind() {
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionAborted => {
                    return false;
                }
                _ => {}
            }
        }

        dyn_error = source_error.source();
    }

    true
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;
    use tokio::io::AsyncReadExt as _;

    use super::*;

    fn open_message(id: u32) -> (Message, BytesMut) {
        let message = Message::open(
            LocalChannelId::from(id),
            MAXIMUM_PACKET_SIZE_IN_BYTES,
            DestinationUrl::new("tcp", "127.0.0.1", 1),
        );
        let mut encoded = BytesMut::new();
        message.encode(&mut encoded).expect("encode message");
        (message, encoded)
    }

    async fn assert_immediate_flush(
        msg_to_send_tx: &mpsc::Sender<Message>,
        reader: &mut tokio::io::DuplexStream,
        id: u32,
    ) {
        let (message, expected) = open_message(id);
        msg_to_send_tx.send(message).await.expect("queue message");
        let started_at = tokio::time::Instant::now();
        let mut actual = vec![0; expected.len()];
        tokio::time::timeout(core::time::Duration::from_secs(5), reader.read_exact(&mut actual))
            .await
            .expect("sender never flushed the message")
            .expect("read flushed message");

        assert_eq!(actual, expected);
        assert_eq!(
            started_at.elapsed(),
            core::time::Duration::ZERO,
            "sender waited on its flush deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sender_flushes_a_drained_queue_with_bounded_coalescing() {
        let (writer, mut reader) = tokio::io::duplex(1024);
        let (msg_to_send_tx, msg_to_send_rx) = mpsc::channel(1);
        let sender_task = tokio::spawn(
            JmuxSenderTask {
                jmux_writer: writer,
                msg_to_send_rx,
            }
            .run(),
        );

        assert_immediate_flush(&msg_to_send_tx, &mut reader, 1).await;

        let (message, expected) = open_message(2);
        msg_to_send_tx.send(message).await.expect("queue message");
        let mut actual = vec![0; expected.len()];
        let read = reader.read_exact(&mut actual);
        tokio::pin!(read);
        let before_deadline = JMUX_FLUSH_COALESCING_WINDOW
            .checked_sub(core::time::Duration::from_nanos(1))
            .expect("coalescing window is nonzero");

        tokio::select! {
            biased;
            result = &mut read => panic!("sender flushed within the minimum spacing: {result:?}"),
            () = tokio::time::sleep(before_deadline) => {}
        }

        tokio::time::advance(core::time::Duration::from_nanos(1)).await;
        tokio::time::timeout(core::time::Duration::from_secs(5), &mut read)
            .await
            .expect("sender did not flush at the coalescing deadline")
            .expect("read coalesced message");
        assert_eq!(actual, expected);

        tokio::time::advance(JMUX_FLUSH_MIN_SPACING).await;
        assert_immediate_flush(&msg_to_send_tx, &mut reader, 3).await;

        drop(msg_to_send_tx);
        sender_task
            .await
            .expect("sender task panicked")
            .expect("sender task failed");
    }

    // oracle: regression #1973
    #[tokio::test]
    async fn detached_task_releases_its_output_once_finished() {
        let output = Arc::new(());
        let task_output = Arc::clone(&output);
        let (finished_tx, finished_rx) = oneshot::channel();

        ChildTask::from(tokio::spawn(async move {
            let _ = finished_tx.send(());
            task_output
        }))
        .detach();

        finished_rx.await.expect("detached task was aborted");

        // The current-thread runtime completes the task before this test resumes.
        assert_eq!(Arc::strong_count(&output), 1, "detached task kept its output alive");
    }
}
