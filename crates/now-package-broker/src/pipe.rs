//! Named pipe transport for Windows.
//!
//! Creates a named pipe server with appropriate ACLs and accepts connections,
//! forwarding them to the HTTP server.

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Context as _;
use axum::extract::Request;
use axum::response::Response;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower_service::Service as _;
use tracing::{debug, error, info, warn};
use win_api_wrappers::identity::sid::Sid;
use win_api_wrappers::security::acl::{Acl, ExplicitAccess, InheritableAcl, InheritableAclKind, Trustee};
use win_api_wrappers::security::attributes::SecurityAttributesInit;
use win_api_wrappers::thread::Thread;
use windows::Win32::Foundation::GENERIC_ALL;
use windows::Win32::Security;
use windows::Win32::Security::Authorization::SET_ACCESS;
use windows::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA};

use crate::auth::{PipeClient, connected_pipe_client_user_sid};
use crate::bypass_token::PendingBypassToken;
use crate::server::{
    BrokerState, PipeIdentity, build_router_for_pipe, busy_response, presented_bypass_token, serve_connection,
    unauthenticated_client_response,
};

/// Default pipe name for the package broker.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\Devolutions.Now.PackageBroker.v1";

/// Maximum number of concurrently served pipe connections.
///
/// Connection setup performs unauthenticated work (client process identity lookups)
/// before any signature gate, so a connection flood could otherwise trigger unbounded
/// work and task spawning. While all slots are taken, further clients receive a busy
/// reply, so a server instance keeps listening on the pipe name.
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Maximum number of concurrently served connections per client user.
///
/// Keeps a single user from holding every connection slot.
const MAX_CONCURRENT_CONNECTIONS_PER_USER: usize = 8;

/// Maximum number of connections served over the connection limits because their request presents a pending bypass token.
///
/// Only the Agent issues bypass tokens, and it never runs more concurrent package operations than this.
/// Connections presenting none of its pending bypass tokens therefore never get the Agent's bypass tokens refused as busy.
pub const MAX_CONCURRENT_BYPASS_CONNECTIONS: usize = 8;

/// Maximum number of clients over the connection limits whose request is being read or answered busy.
///
/// Beyond this, further clients are disconnected without a reply.
const MAX_CONCURRENT_BUSY_REPLIES: usize = 16;

/// Deadline for sending a busy reply, from accept to response completion, unless the request presents a pending bypass token.
const BUSY_REPLY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Consecutive connect failures tolerated before the accept loop backs off.
const CONNECT_FAILURES_BEFORE_BACKOFF: u32 = 3;

/// Initial and maximum delays between connect attempts after repeated connect failures.
const CONNECT_RETRY_INITIAL_DELAY: std::time::Duration = std::time::Duration::from_millis(10);
const CONNECT_RETRY_MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Minimum interval between two entries of a repeated warning or error log, such as connect
/// failures or rejected connections.
const REPEATED_LOG_REPORT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Initial delay before retrying after a pipe instance could not be created or recycled.
const INSTANCE_RETRY_INITIAL_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// Maximum delay between pipe instance retries.
const INSTANCE_RETRY_MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(30);

/// Deadline for serving a single pipe connection, from accept to response completion.
///
/// Each connection serves exactly one HTTP request (`keep_alive` is disabled) and all
/// endpoints respond without blocking on package operations (execution is asynchronous,
/// tracked via the operation tracker), so a healthy exchange completes well within this
/// deadline. Without it, idle clients holding their connection open without sending a
/// request would each pin a connection slot indefinitely and could exhaust the pool.
const CONNECTION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long shutdown waits for the connections that are still serving a request, then for the
/// aborted ones to actually stop.
///
/// A healthy exchange completes in milliseconds, and each connection is already bounded by
/// `CONNECTION_DEADLINE`, so this only has to cover the tail of a request already in progress;
/// connections still stuck at the end of it are aborted rather than allowed to hold the shutdown.
/// The same budget then bounds the wait for those aborts to take effect, so a connection stuck in
/// synchronous work costs the shutdown one grace period. Each connection holds an audit lease for
/// its whole lifetime, so the queued events of a connection the shutdown gave up on are flushed
/// instead of being dropped (see [`crate::audit::AuditLease`]).
const CONNECTION_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Start the named pipe server and accept connections until shutdown.
pub async fn run_pipe_server(state: Arc<BrokerState>, shutdown: CancellationToken) -> anyhow::Result<()> {
    // Serving a connection can record policy audit events, and the caller stops the audit recorder
    // as soon as this function returns, so a connection that outlives it must be known to the
    // recorder. Each connection holds an audit lease for as long as it can record, which keeps its
    // terminal event from being rejected. The accept loop runs in its own function, so that every
    // one of its exit paths reaches the drain below instead of returning straight out.
    let mut connections = tokio::task::JoinSet::new();
    let result = accept_connections(&state, &shutdown, &mut connections).await;

    drain_after_accept_loop(&mut connections, CONNECTION_SHUTDOWN_GRACE, result).await
}

/// Accept connections until `shutdown` is cancelled.
async fn accept_connections(
    state: &Arc<BrokerState>,
    shutdown: &CancellationToken,
    connections: &mut tokio::task::JoinSet<()>,
) -> anyhow::Result<()> {
    let pipe_name = state.pipe_name.clone();
    info!(%pipe_name, "Starting named pipe server");

    let busy_replies = Arc::new(Semaphore::new(MAX_CONCURRENT_BUSY_REPLIES));
    let bypass_admission = Arc::new(BypassAdmission::for_broker(
        Arc::clone(state),
        PipeClient::from_connected_pipe,
    ));
    let admission = Arc::new(UserAdmission::new(
        MAX_CONCURRENT_CONNECTIONS_PER_USER,
        Arc::clone(&busy_replies),
        Arc::clone(&bypass_admission),
    ));

    accept_loop(
        &pipe_name,
        shutdown,
        AcceptLimits {
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            busy_replies,
        },
        &create_pipe_instance,
        RetryDelay::default(),
        |server, accepted| {
            // Reap the connections that already finished, so completed tasks do not accumulate here
            // for the lifetime of the process.
            while connections.try_join_next().is_some() {}

            let permit = match accepted {
                Admission::Serve(permit) => permit,
                Admission::Busy(permit) => {
                    connections.spawn(reply_over_limit(server, permit, Arc::clone(&bypass_admission)));
                    return;
                }
            };

            let state = Arc::clone(state);
            let admission = Arc::clone(&admission);
            let connection_deadline = tokio::time::Instant::now() + CONNECTION_DEADLINE;
            connections.spawn(async move {
                // Serving this connection can commit a policy and record its terminal
                // event, which is blocking work the shutdown cannot interrupt, so the
                // lease keeps the recorder from closing the queue under that event.
                let _audit_lease = crate::audit::AuditLease::acquire();

                let serve = admission.serve(
                    server,
                    permit,
                    connected_pipe_client_user_sid,
                    PipeClient::from_connected_pipe,
                    PipeClient::user_sid,
                    |server, client| async move {
                        info!("Client connected to named pipe");
                        let router = build_router_for_pipe(state, client, PipeIdentity::of(&server));
                        serve_connection(server, router).await;
                        info!("Client disconnected from named pipe");
                    },
                );

                // Enforce a deadline so idle or slow clients cannot pin
                // a connection slot indefinitely.
                if tokio::time::timeout_at(connection_deadline, serve).await.is_err() {
                    warn!("Closed named pipe connection: deadline exceeded");
                }
            });
        },
    )
    .await;

    info!("Pipe server shutting down");

    Ok(())
}

/// Concurrency limits applied by [`accept_loop`].
struct AcceptLimits {
    /// Connections served concurrently.
    max_connections: usize,
    /// Slots for clients over a connection limit, shared with the per-user limit.
    busy_replies: Arc<Semaphore>,
}

/// Answer a client over a connection limit, holding a busy reply slot.
///
/// The client's request is classified before routing.
/// A request presenting a pending bypass token is served in a bypass slot, which replaces the busy reply slot, until the connection deadline.
/// That slot stops counting when its bypass token expires; see [`BypassAdmission`].
/// It gets a busy reply instead when every bypass slot is taken or another connection holds one for the same bypass token.
/// Any other request gets a busy reply, which never consumes a bypass token, since the bypass route is never reached.
async fn reply_over_limit(
    server: NamedPipeServer,
    busy_permit: OwnedSemaphorePermit,
    bypass_admission: Arc<BypassAdmission>,
) {
    reply_over_limit_within(
        server,
        busy_permit,
        bypass_admission,
        BUSY_REPLY_DEADLINE,
        CONNECTION_DEADLINE,
    )
    .await;
}

/// Answer a client over a connection limit as [`reply_over_limit`] does, with the given deadlines.
///
/// The connection closes `busy_deadline` after accept unless it holds a bypass slot, and `connection_deadline` after accept otherwise.
/// A connection cut short is disconnected, so its client sees it end even while the capture of its identity still holds the pipe.
async fn reply_over_limit_within(
    server: NamedPipeServer,
    busy_permit: OwnedSemaphorePermit,
    bypass_admission: Arc<BypassAdmission>,
    busy_deadline: std::time::Duration,
    connection_deadline: std::time::Duration,
) {
    let accepted_at = tokio::time::Instant::now();
    let pipe = Arc::new(server);
    let mut cut_short = DisconnectOnDrop(Some(Arc::clone(&pipe)));
    let slot = Arc::new(parking_lot::Mutex::new(OverLimitSlot::Busy { _permit: busy_permit }));
    let router = axum::Router::new().fallback({
        let pipe = Arc::clone(&pipe);
        let slot = Arc::clone(&slot);
        move |request: Request| {
            serve_over_limit(
                request,
                Arc::clone(&bypass_admission),
                Arc::clone(&pipe),
                Arc::clone(&slot),
            )
        }
    });

    let serve = serve_connection(SharedPipe(pipe), router);
    tokio::pin!(serve);
    tokio::select! {
        () = &mut serve => {
            cut_short.disarm();
            return;
        }
        () = tokio::time::sleep_until(accepted_at + busy_deadline) => {}
    }
    if matches!(*slot.lock(), OverLimitSlot::Busy { .. }) {
        debug!("Closed named pipe busy reply: deadline exceeded");
        return;
    }
    if tokio::time::timeout_at(accepted_at + connection_deadline, serve)
        .await
        .is_err()
    {
        warn!("Closed named pipe connection: deadline exceeded");
    } else {
        cut_short.disarm();
    }
}

/// Disconnects a pipe when dropped, unless disarmed.
///
/// Disconnecting discards the data the client has not read yet, so only a connection cut short is disconnected.
struct DisconnectOnDrop(Option<Arc<NamedPipeServer>>);

impl DisconnectOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for DisconnectOnDrop {
    fn drop(&mut self) {
        if let Some(pipe) = self.0.take()
            && let Err(error) = pipe.disconnect()
        {
            debug!(%error, "Failed to disconnect a named pipe connection cut short");
        }
    }
}

/// Serve the request of a client over a connection limit, or answer it busy; see [`reply_over_limit`].
async fn serve_over_limit(
    request: Request,
    bypass_admission: Arc<BypassAdmission>,
    pipe: Arc<NamedPipeServer>,
    slot: Arc<parking_lot::Mutex<OverLimitSlot>>,
) -> Response {
    let Some(bypass_slot) = bypass_admission.try_claim(&request) else {
        return busy_response();
    };
    let capture_deadline = bypass_slot.bypass_token.expires_at();
    *slot.lock() = OverLimitSlot::Bypass {
        _slot: bypass_slot,
        // Serving the bypass route can record policy audit events, as any served connection can.
        _audit_lease: crate::audit::AuditLease::acquire(),
    };
    debug!("Client presenting a pending bypass token connected to named pipe over the connection limit");

    // The blocking capture holds the pipe, so that its handle stays valid even when the connection is dropped first.
    // It also holds the bypass slot, so that the slot stays taken until the capture ends or the bypass token expires.
    let capture = {
        let bypass_admission = Arc::clone(&bypass_admission);
        spawn_interruptible_capture(capture_deadline, bypass_admission.now, move || {
            let _slot = slot;
            (bypass_admission.router)(&pipe)
        })
    };
    let mut router = match capture.await {
        Ok(Ok(router)) => router,
        Ok(Err(error)) => {
            if let Some(suppressed) = bypass_admission.rejections.lock().record(std::time::Instant::now()) {
                warn!(
                    error = format!("{error:#}"),
                    suppressed, "Rejected named pipe client presenting a pending bypass token"
                );
            }
            return unauthenticated_client_response();
        }
        Err(error) => {
            error!(
                error = format!("{error:#}"),
                "Named pipe client identity capture task failed"
            );
            return unauthenticated_client_response();
        }
    };

    match router.call(request).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    }
}

/// How often the synchronous I/O of a capture past its deadline is cancelled again.
const CAPTURE_CANCEL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// The thread of a capture, as seen by the task that interrupts it.
enum CaptureThread {
    NotStarted,
    Running(Thread),
    Finished,
}

/// Marks a capture finished when dropped, including when it panics.
struct CaptureFinished(Arc<parking_lot::Mutex<CaptureThread>>);

impl Drop for CaptureFinished {
    fn drop(&mut self) {
        *self.0.lock() = CaptureThread::Finished;
    }
}

/// Run blocking `capture` work that ends by `deadline`.
///
/// A capture whose thread starts at or after `deadline`, as `now` reads the time, fails without running.
/// The cancellation follows the runtime clock instead, which `now` does not cover.
/// From the deadline on, the synchronous I/O the capture's thread waits on is cancelled until the capture returns.
/// A file open that another process holds up, for example with an oplock, then fails instead of waiting.
///
/// UNTESTED: the identity capture of a pipe client waits on other processes only in synchronous file I/O, which this interrupts.
/// A capture that also waited on something else, such as an event or a lock, would not end at its deadline and would keep a blocking thread.
/// Check the waits of `PipeClient::from_connected_pipe` when changing it.
fn spawn_interruptible_capture<T>(
    deadline: std::time::Instant,
    now: fn() -> std::time::Instant,
    capture: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> JoinHandle<anyhow::Result<T>>
where
    T: Send + 'static,
{
    use windows::Win32::System::IO::CancelSynchronousIo;
    use windows::Win32::System::Threading::{GetCurrentThreadId, THREAD_TERMINATE};

    let state = Arc::new(parking_lot::Mutex::new(CaptureThread::NotStarted));

    let watched = Arc::clone(&state);
    tokio::spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        loop {
            {
                let state = watched.lock();
                match &*state {
                    CaptureThread::Finished => return,
                    CaptureThread::NotStarted => {}
                    // The lock keeps the capture from finishing, so the thread is still running it.
                    CaptureThread::Running(thread) => {
                        // Fails with `ERROR_NOT_FOUND` while the thread is not waiting on I/O, which the next round retries.
                        // SAFETY: The handle is open with `THREAD_TERMINATE`, which `CancelSynchronousIo` requires.
                        let _ = unsafe { CancelSynchronousIo(thread.handle.raw()) };
                    }
                }
            }
            tokio::time::sleep(CAPTURE_CANCEL_INTERVAL).await;
        }
    });

    tokio::task::spawn_blocking(move || {
        let _finished = CaptureFinished(Arc::clone(&state));
        if deadline <= now() {
            anyhow::bail!("identity capture deadline exceeded before it started");
        }
        // SAFETY: No preconditions.
        let thread_id = unsafe { GetCurrentThreadId() };
        let thread = Thread::get_by_id(thread_id, THREAD_TERMINATE).context("failed to open the capture thread")?;
        *state.lock() = CaptureThread::Running(thread);

        capture()
    })
}

/// What a client over a connection limit holds while it is answered.
enum OverLimitSlot {
    /// A busy reply slot, until the client's request presents a pending bypass token.
    Busy { _permit: OwnedSemaphorePermit },
    /// A bypass slot, for the rest of the connection.
    Bypass {
        _slot: BypassSlot,
        _audit_lease: crate::audit::AuditLease,
    },
}

/// Looks up a pending bypass token from the value a request presents.
type PendingBypassTokenLookup = Box<dyn Fn(&str) -> Option<PendingBypassToken> + Send + Sync>;

/// Captures the connected client and builds the router that serves its request; blocking.
type BypassRouterBuilder = Box<dyn Fn(&NamedPipeServer) -> anyhow::Result<axum::Router> + Send + Sync>;

/// Serves the clients over a connection limit whose request presents a pending bypass token.
///
/// Only the Agent issues bypass tokens, so connections presenting none of them cannot take these slots.
/// Each bypass token holds at most one of them at a time.
///
/// A slot is free from its bypass token's expiry on, even while its connection is still being served, because the bypass token can no longer be consumed.
/// The Agent issues a bypass token before it dispatches the operation and gives up waiting for its start 60 seconds after dispatch, which is no earlier than the bypass token's expiry.
/// Work that cannot be interrupted, such as the account lookup that authenticating the client may wait on, therefore never leaves the slot taken after the Agent gives up on the operation.
struct BypassAdmission {
    max_connections: usize,
    claimed: parking_lot::Mutex<HashSet<PendingBypassToken>>,
    pending: PendingBypassTokenLookup,
    router: BypassRouterBuilder,
    /// Clients presenting a pending bypass token whose identity could not be captured.
    rejections: parking_lot::Mutex<LogRateLimit>,
    /// Reads the time that other claims' expiries are compared against when a slot is claimed, and that the capture start check compares its deadline against.
    /// The pending lookup compares the presented bypass token's expiry on the store's own clock, and the cancellation of a capture follows the runtime clock.
    now: fn() -> std::time::Instant,
}

impl BypassAdmission {
    fn new(
        max_connections: usize,
        pending: impl Fn(&str) -> Option<PendingBypassToken> + Send + Sync + 'static,
        router: impl Fn(&NamedPipeServer) -> anyhow::Result<axum::Router> + Send + Sync + 'static,
    ) -> Self {
        Self {
            max_connections,
            claimed: parking_lot::Mutex::new(HashSet::new()),
            pending: Box::new(pending),
            router: Box::new(router),
            rejections: parking_lot::Mutex::new(LogRateLimit::default()),
            now: std::time::Instant::now,
        }
    }

    fn for_broker(state: Arc<BrokerState>, capture: fn(&NamedPipeServer) -> anyhow::Result<PipeClient>) -> Self {
        let bypass_tokens = state.bypass_tokens.clone();

        Self::new(
            MAX_CONCURRENT_BYPASS_CONNECTIONS,
            move |bypass_token| bypass_tokens.pending(bypass_token),
            move |server| {
                let client = capture(server)?;
                Ok(build_router_for_pipe(
                    Arc::clone(&state),
                    client,
                    PipeIdentity::of(server),
                ))
            },
        )
    }

    /// Take a bypass slot for the pending bypass token that `request` presents.
    ///
    /// Returns `None` when that bypass token already holds a slot or none is left.
    fn try_claim<B>(self: &Arc<Self>, request: &axum::http::Request<B>) -> Option<BypassSlot> {
        let bypass_token = (self.pending)(presented_bypass_token(request)?)?;
        let mut claimed = self.claimed.lock();
        let now = (self.now)();
        claimed.retain(|claim| now < claim.expires_at());
        if self.max_connections <= claimed.len() || !claimed.insert(bypass_token) {
            return None;
        }

        Some(BypassSlot {
            admission: Arc::clone(self),
            bypass_token,
        })
    }
}

/// A bypass slot, released on drop.
struct BypassSlot {
    admission: Arc<BypassAdmission>,
    bypass_token: PendingBypassToken,
}

impl Drop for BypassSlot {
    fn drop(&mut self) {
        self.admission.claimed.lock().remove(&self.bypass_token);
    }
}

/// A connected pipe instance that its connection and the blocking capture of its client both hold.
struct SharedPipe(Arc<NamedPipeServer>);

impl AsyncRead for SharedPipe {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        loop {
            std::task::ready!(self.0.poll_read_ready(cx))?;
            match self.0.try_read(buf.initialize_unfilled()) {
                Ok(read) => {
                    buf.advance(read);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl AsyncWrite for SharedPipe {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        loop {
            std::task::ready!(self.0.poll_write_ready(cx))?;
            match self.0.try_write(buf) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// How a connected client handed off by [`accept_loop`] must be handled.
enum Admission {
    /// Serve the client, holding a connection slot.
    Serve(OwnedSemaphorePermit),
    /// Send the client a busy reply, holding a busy reply slot.
    Busy(OwnedSemaphorePermit),
}

/// Accept clients on `pipe_name` until `shutdown` is cancelled, handing each one to `dispatch`.
///
/// The pipe name always keeps a listening server instance owned by this loop.
/// Two instances listen at once, so that a client can connect while the other one is
/// handed off: the remaining instance keeps listening and a new spare is created right
/// after the handoff. A burst of more simultaneous clients than listening instances can
/// still briefly see `ERROR_PIPE_BUSY`, which clients wait out with `WaitNamedPipeW`,
/// as `NamedPipeClientStream.Connect` does.
/// A client that cannot be handed off is disconnected, and its instance is replaced rather than
/// listening again (see [`replace_instance`]).
/// Clients over the connection limit are handed off as over the limit while busy reply slots remain (see
/// [`reply_over_limit`]). Instance failures are retried with backoff instead of ending the loop.
/// While neither a spare nor a replacement instance can be created, no instance listens, so
/// clients see `ERROR_PIPE_BUSY` until creation succeeds, and the unserved instance keeps the pipe name.
/// Repeated connect failures and rejections are rate-limited in the log, and connect failures
/// are slowed down with backoff.
async fn accept_loop(
    pipe_name: &str,
    shutdown: &CancellationToken,
    limits: AcceptLimits,
    create_instance: &(dyn Fn(&str, bool) -> anyhow::Result<NamedPipeServer> + Sync),
    mut retry: RetryDelay,
    mut dispatch: impl FnMut(NamedPipeServer, Admission),
) {
    let connection_permits = Arc::new(Semaphore::new(limits.max_connections));
    let busy_permits = limits.busy_replies;
    let mut connect_failures = ConnectFailures::default();
    let mut busy_log = LogRateLimit::default();
    let mut rejection_log = LogRateLimit::default();

    // The first instance claims the pipe name, so it alone is created with `first_pipe_instance`.
    let mut server = loop {
        match create_instance(pipe_name, true) {
            Ok(server) => break server,
            Err(error) => {
                error!(
                    error = format!("{error:#}"),
                    %pipe_name,
                    "Failed to create the first named pipe instance; retrying"
                );
                if !retry.wait(shutdown).await {
                    return;
                }
            }
        }
    };
    retry.reset();
    let mut spare = SpareInstance::default();
    spare.replenish(pipe_name, create_instance, &mut retry);

    loop {
        let spare_retry_at = spare.retry_at;
        let (spare_connected, result) = tokio::select! {
            result = server.connect() => (false, result),
            result = async {
                match spare.instance.as_ref() {
                    Some(instance) => instance.connect().await,
                    None => std::future::pending().await,
                }
            } => (true, result),
            () = async move {
                match spare_retry_at {
                    Some(retry_at) => tokio::time::sleep_until(retry_at).await,
                    None => std::future::pending().await,
                }
            } => {
                spare.replenish(pipe_name, create_instance, &mut retry);
                continue;
            }
            _ = shutdown.cancelled() => return,
        };
        if spare_connected {
            // Continue with the connected instance as `server`, and the other one as the listening spare.
            if let Some(instance) = spare.instance.as_mut() {
                std::mem::swap(&mut server, instance);
            }
        }

        if let Err(error) = result {
            let action = connect_failures.record(std::time::Instant::now());
            match action.report {
                Some(0) => error!(%error, "Failed to accept pipe connection"),
                Some(suppressed) => error!(
                    %error,
                    suppressed,
                    "Failed to accept pipe connection; similar failures were suppressed"
                ),
                None => {}
            }
            if !replace_instance(
                pipe_name,
                &mut server,
                &mut spare,
                &mut retry,
                create_instance,
                shutdown,
            )
            .await
            {
                return;
            }
            if let Some(delay) = action.delay {
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    () = shutdown.cancelled() => return,
                }
            }
            continue;
        }
        if let Some(suppressed) = connect_failures.reset() {
            warn!(
                suppressed,
                "Named pipe connections are accepted again after repeated failures"
            );
        }

        let admission = match Arc::clone(&connection_permits).try_acquire_owned() {
            Ok(permit) => Admission::Serve(permit),
            Err(_) => match Arc::clone(&busy_permits).try_acquire_owned() {
                Ok(permit) => {
                    if let Some(suppressed) = busy_log.record(std::time::Instant::now()) {
                        warn!(
                            suppressed,
                            "Named pipe client over the connection limit: replying busy unless it presents a pending bypass token"
                        );
                    }
                    Admission::Busy(permit)
                }
                Err(_) => {
                    if let Some(suppressed) = rejection_log.record(std::time::Instant::now()) {
                        warn!(
                            suppressed,
                            "Rejected named pipe client: too many concurrent connections and busy replies"
                        );
                    }
                    if !replace_instance(
                        pipe_name,
                        &mut server,
                        &mut spare,
                        &mut retry,
                        create_instance,
                        shutdown,
                    )
                    .await
                    {
                        return;
                    }
                    continue;
                }
            },
        };

        if spare
            .retry_at
            .is_some_and(|retry_at| tokio::time::Instant::now() >= retry_at)
        {
            spare.replenish(pipe_name, create_instance, &mut retry);
        }
        let Some(next) = spare.instance.take() else {
            if let Some(suppressed) = rejection_log.record(std::time::Instant::now()) {
                warn!(
                    suppressed,
                    "Rejected named pipe client: waiting to retry the spare named pipe instance"
                );
            }
            drop(admission);
            if !replace_instance(
                pipe_name,
                &mut server,
                &mut spare,
                &mut retry,
                create_instance,
                shutdown,
            )
            .await
            {
                return;
            }
            continue;
        };

        // The spare keeps listening, so the connected instance can be handed off.
        dispatch(std::mem::replace(&mut server, next), admission);
        spare.replenish(pipe_name, create_instance, &mut retry);
    }
}

/// A second listening pipe instance, so that clients can connect while another one is handed off.
#[derive(Default)]
struct SpareInstance {
    instance: Option<NamedPipeServer>,
    /// When to retry creating the spare after a failure, if it is missing.
    retry_at: Option<tokio::time::Instant>,
}

impl SpareInstance {
    /// Create the spare instance, or schedule another attempt with backoff.
    fn replenish(
        &mut self,
        pipe_name: &str,
        create_instance: &(dyn Fn(&str, bool) -> anyhow::Result<NamedPipeServer> + Sync),
        retry: &mut RetryDelay,
    ) {
        match create_instance(pipe_name, false) {
            Ok(instance) => {
                self.instance = Some(instance);
                self.retry_at = None;
                retry.reset();
            }
            Err(error) => {
                error!(
                    error = format!("{error:#}"),
                    "Failed to create a spare named pipe instance; retrying"
                );
                self.retry_at = Some(tokio::time::Instant::now() + retry.advance());
            }
        }
    }
}

/// What the accept loop does after a connect failure.
#[derive(Debug, PartialEq, Eq)]
struct ConnectFailureAction {
    /// Log the failure, with the number of failures suppressed since the last report.
    report: Option<u64>,
    /// Wait before listening again.
    delay: Option<std::time::Duration>,
}

/// Tracks consecutive connect failures to rate-limit their logs and slow the loop down.
struct ConnectFailures {
    consecutive: u32,
    log: LogRateLimit,
    delay: RetryDelay,
}

impl Default for ConnectFailures {
    fn default() -> Self {
        Self {
            consecutive: 0,
            log: LogRateLimit::default(),
            delay: RetryDelay::new(CONNECT_RETRY_INITIAL_DELAY, CONNECT_RETRY_MAX_DELAY),
        }
    }
}

impl ConnectFailures {
    fn record(&mut self, now: std::time::Instant) -> ConnectFailureAction {
        self.consecutive = self.consecutive.saturating_add(1);
        let report = self.log.record(now);
        let delay = (self.consecutive > CONNECT_FAILURES_BEFORE_BACKOFF).then(|| self.delay.advance());

        ConnectFailureAction { report, delay }
    }

    /// Record a successful connect. Returns the number of unreported failures, if any.
    fn reset(&mut self) -> Option<u64> {
        if self.consecutive == 0 {
            return None;
        }
        self.consecutive = 0;
        self.delay.reset();
        let suppressed = std::mem::take(&mut self.log.suppressed);
        (suppressed > 0).then_some(suppressed)
    }
}

/// Limits a repeated log entry to one per `REPEATED_LOG_REPORT_INTERVAL`, counting the suppressed ones.
#[derive(Default)]
struct LogRateLimit {
    suppressed: u64,
    last_report: Option<std::time::Instant>,
}

impl LogRateLimit {
    /// Record an occurrence. Returns the number of occurrences suppressed since the last report
    /// when this one must be logged.
    fn record(&mut self, now: std::time::Instant) -> Option<u64> {
        if self
            .last_report
            .is_none_or(|last| now.saturating_duration_since(last) >= REPEATED_LOG_REPORT_INTERVAL)
        {
            self.last_report = Some(now);
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed += 1;
            None
        }
    }
}

/// Per-user count of concurrently served connections.
struct UserConnectionSlots {
    max_per_user: usize,
    counts: parking_lot::Mutex<std::collections::HashMap<String, usize>>,
}

impl UserConnectionSlots {
    fn new(max_per_user: usize) -> Self {
        Self {
            max_per_user,
            counts: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Take a connection slot for `user_sid`, unless the user already holds all of theirs.
    fn try_acquire(self: &Arc<Self>, user_sid: &Sid) -> Option<UserConnectionSlot> {
        let key = user_sid.to_string();
        let mut counts = self.counts.lock();
        let count = counts.entry(key.clone()).or_insert(0);
        if *count >= self.max_per_user {
            return None;
        }
        *count += 1;

        Some(UserConnectionSlot {
            slots: Arc::clone(self),
            key,
        })
    }
}

/// A connection slot held by one user, released on drop.
struct UserConnectionSlot {
    slots: Arc<UserConnectionSlots>,
    key: String,
}

impl Drop for UserConnectionSlot {
    fn drop(&mut self) {
        let mut counts = self.slots.counts.lock();
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// Per-user admission of the clients that hold a connection slot.
struct UserAdmission {
    user_slots: Arc<UserConnectionSlots>,
    /// Slots for clients over a connection limit, shared with the connection limit of the accept loop.
    busy_replies: Arc<Semaphore>,
    bypass_admission: Arc<BypassAdmission>,
    rejections: parking_lot::Mutex<LogRateLimit>,
    /// Clients whose user or identity could not be established, which any local process can cause.
    unauthenticated_rejections: parking_lot::Mutex<LogRateLimit>,
}

impl UserAdmission {
    fn new(max_per_user: usize, busy_replies: Arc<Semaphore>, bypass_admission: Arc<BypassAdmission>) -> Self {
        Self {
            user_slots: Arc::new(UserConnectionSlots::new(max_per_user)),
            busy_replies,
            bypass_admission,
            rejections: parking_lot::Mutex::new(LogRateLimit::default()),
            unauthenticated_rejections: parking_lot::Mutex::new(LogRateLimit::default()),
        }
    }

    fn report_unauthenticated(&self, error: &anyhow::Error) {
        let report = self.unauthenticated_rejections.lock().record(std::time::Instant::now());
        if let Some(suppressed) = report {
            warn!(error = format!("{error:#}"), suppressed, "Rejected named pipe client");
        }
    }

    /// Serve a connected client, or answer it as over the limit when its user already holds all of their
    /// connection slots (see [`reply_over_limit`]).
    ///
    /// Blocking unauthenticated work stays off the async runtime and keeps the connection slots until
    /// it actually completes. The client user is looked up first, so that the per-user limit applies
    /// before the expensive identity `capture`, which must report the same user.
    async fn serve<C, Fut>(
        &self,
        server: NamedPipeServer,
        permit: OwnedSemaphorePermit,
        lookup_user: fn(&NamedPipeServer) -> anyhow::Result<Sid>,
        capture: fn(&NamedPipeServer) -> anyhow::Result<C>,
        client_user: fn(&C) -> &Sid,
        serve: impl FnOnce(NamedPipeServer, C) -> Fut,
    ) where
        C: Send + 'static,
        Fut: Future<Output = ()>,
    {
        let lookup = spawn_bounded_capture(permit, move || {
            let user_sid = lookup_user(&server);
            (server, user_sid)
        });
        let (permit, server, user_sid) = match lookup.await {
            Ok((permit, (server, Ok(user_sid)))) => (permit, server, user_sid),
            Ok((_permit, (_server, Err(error)))) => {
                self.report_unauthenticated(&error);
                return;
            }
            Err(error) => {
                error!(
                    error = format!("{error:#}"),
                    "Named pipe client user lookup task failed"
                );
                return;
            }
        };

        let Some(user_slot) = self.user_slots.try_acquire(&user_sid) else {
            // Release the connection slot so the busy reply cannot hold it for other users.
            drop(permit);
            let busy_permit = Arc::clone(&self.busy_replies).try_acquire_owned().ok();
            let report = self.rejections.lock().record(std::time::Instant::now());
            if let Some(suppressed) = report {
                if busy_permit.is_some() {
                    warn!(
                        %user_sid,
                        suppressed,
                        "Named pipe client over the per-user connection limit: replying busy unless it presents a pending bypass token"
                    );
                } else {
                    warn!(
                        %user_sid,
                        suppressed,
                        "Rejected named pipe client: too many concurrent connections for the user and busy replies"
                    );
                }
            }
            if let Some(busy_permit) = busy_permit {
                reply_over_limit(server, busy_permit, Arc::clone(&self.bypass_admission)).await;
            }
            return;
        };

        let capture = spawn_bounded_capture((permit, user_slot), move || {
            let client = capture(&server);
            (server, client)
        });
        let (_slots, server, client) = match capture.await {
            Ok((slots, (server, Ok(client)))) => (slots, server, client),
            Ok((_slots, (_server, Err(error)))) => {
                self.report_unauthenticated(&error);
                return;
            }
            Err(error) => {
                error!(
                    error = format!("{error:#}"),
                    "Named pipe client identity capture task failed"
                );
                return;
            }
        };
        if *client_user(&client) != user_sid {
            warn!(
                %user_sid,
                captured_user_sid = %client_user(&client),
                "Rejected named pipe client: user changed while its identity was captured"
            );
            return;
        }

        serve(server, client).await;
    }
}

/// Replace `server`, whose client is not served, with a listening instance.
///
/// A disconnected instance never listens again, because the read the pipe started for its
/// previous client keeps that client's bytes or error, and the next client would read them as its own.
/// The replacement is created before the old instance closes, so the pipe name stays held.
/// When creation fails, the spare takes its place and is itself replaced with backoff.
/// Without a spare, the client is disconnected and the old instance only holds the pipe name,
/// without listening, until a replacement is created with backoff.
/// Returns `false` when `shutdown` is cancelled first.
async fn replace_instance(
    pipe_name: &str,
    server: &mut NamedPipeServer,
    spare: &mut SpareInstance,
    retry: &mut RetryDelay,
    create_instance: &(dyn Fn(&str, bool) -> anyhow::Result<NamedPipeServer> + Sync),
    shutdown: &CancellationToken,
) -> bool {
    let error = match create_instance(pipe_name, false) {
        Ok(next) => {
            *server = next;
            return true;
        }
        Err(error) => error,
    };
    error!(
        error = format!("{error:#}"),
        "Failed to create a replacement named pipe instance"
    );

    if let Some(next) = spare.instance.take() {
        *server = next;
        spare.retry_at = Some(tokio::time::Instant::now() + retry.advance());
        return true;
    }

    if let Err(error) = server.disconnect() {
        debug!(%error, "Failed to disconnect an unserved named pipe client");
    }
    loop {
        if !retry.wait(shutdown).await {
            return false;
        }
        match create_instance(pipe_name, false) {
            Ok(next) => {
                *server = next;
                return true;
            }
            Err(error) => error!(
                error = format!("{error:#}"),
                "Failed to create a replacement named pipe instance; retrying"
            ),
        }
    }
}

/// Exponential backoff between pipe instance retries.
struct RetryDelay {
    initial: std::time::Duration,
    max: std::time::Duration,
    next: std::time::Duration,
}

impl Default for RetryDelay {
    fn default() -> Self {
        Self::new(INSTANCE_RETRY_INITIAL_DELAY, INSTANCE_RETRY_MAX_DELAY)
    }
}

impl RetryDelay {
    fn new(initial: std::time::Duration, max: std::time::Duration) -> Self {
        Self {
            initial,
            max,
            next: initial,
        }
    }

    fn reset(&mut self) {
        self.next = self.initial;
    }

    /// Return the current delay and double the next one.
    fn advance(&mut self) -> std::time::Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(self.max);
        delay
    }

    /// Sleep for the current delay, then double it. Returns `false` when `shutdown` is cancelled first.
    async fn wait(&mut self, shutdown: &CancellationToken) -> bool {
        let delay = self.advance();

        tokio::select! {
            () = tokio::time::sleep(delay) => true,
            () = shutdown.cancelled() => false,
        }
    }
}

/// Drain the connections the accept loop spawned, then report what the loop returned.
///
/// An accept loop that fails after accepting a connection has to wait for that connection too,
/// rather than let the `?` on the failing call drop the set and abandon a served request mid-flight.
async fn drain_after_accept_loop(
    connections: &mut tokio::task::JoinSet<()>,
    grace: std::time::Duration,
    loop_result: anyhow::Result<()>,
) -> anyhow::Result<()> {
    wait_for_connections(connections, grace).await;

    loop_result
}

/// Wait for the connection tasks to finish, then abort the ones that outlive the grace.
///
/// Waiting is bounded on both sides: a task inside synchronous work, such as authenticating a
/// client or writing the policy storage, never reaches a cancellation point, so the settle after
/// the abort cannot be left unbounded either. A connection given up on here holds an audit lease,
/// so the recorder flushes its queued events and keeps accepting, rather than closing the queue
/// under the terminal event of the policy write that connection is still finishing. The agent
/// gives the whole shutdown a fixed budget before it stops the runtime.
async fn wait_for_connections(connections: &mut tokio::task::JoinSet<()>, grace: std::time::Duration) {
    let drained = tokio::time::timeout(grace, async { while connections.join_next().await.is_some() {} }).await;

    if drained.is_err() {
        warn!("Aborted named pipe connections still serving at shutdown");
        connections.abort_all();

        let settled = tokio::time::timeout(grace, async { while connections.join_next().await.is_some() {} }).await;

        if settled.is_err() {
            error!(
                "Named pipe connections are still running blocking work; their policy audit events may not reach the Windows Event Log before the agent stops the process"
            );
        }
    }
}

/// Run blocking `capture` work while holding `slots`, which are released only once the work completes.
pub(crate) fn spawn_bounded_capture<S, T, F>(slots: S, capture: F) -> JoinHandle<(S, T)>
where
    S: Send + 'static,
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(move || (slots, capture()))
}

fn create_pipe_instance(pipe_name: &str, first_instance: bool) -> anyhow::Result<NamedPipeServer> {
    let security_attributes = build_pipe_security_attributes().context("failed to build pipe security attributes")?;

    // SAFETY: `create_with_security_attributes_raw` requires a pointer to a valid
    // `SECURITY_ATTRIBUTES` that stays alive for the duration of the call. The pointer
    // comes from `security_attributes` (a `win_api_wrappers::security::SecurityAttributes`),
    // a local binding that owns the structure and its security descriptor and is dropped
    // only at the end of this function, well after the call returns. `CreateNamedPipeW`
    // copies the descriptor at creation, so the pointer is not retained afterwards.
    let server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first_instance)
            .create_with_security_attributes_raw(pipe_name, security_attributes.as_mut_ptr().cast())
    }?;

    Ok(server)
}

/// Access granted to `BUILTIN\Users` on the broker pipe.
///
/// Clients need to read, write data, and set the pipe read mode through `FILE_WRITE_ATTRIBUTES`.
/// `FILE_GENERIC_WRITE` is deliberately not granted because it includes `FILE_APPEND_DATA`,
/// which for named pipes is `FILE_CREATE_PIPE_INSTANCE`.
const PIPE_CLIENT_ACCESS: u32 = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0 | FILE_WRITE_ATTRIBUTES.0;

/// Build a security descriptor that grants:
/// - SYSTEM: full control
/// - Administrators: full control
/// - BUILTIN\Users: client read and write access, without the right to create pipe instances
fn build_pipe_security_attributes() -> anyhow::Result<win_api_wrappers::security::attributes::SecurityAttributes> {
    let users_sid = Sid::from_well_known(Security::WinBuiltinUsersSid, None).context("failed to create Users SID")?;
    let admins_sid = Sid::from_well_known(Security::WinBuiltinAdministratorsSid, None)
        .context("failed to create Administrators SID")?;

    build_security_attributes(Some(admins_sid), users_sid)
}

fn build_security_attributes(
    full_control_sid: Option<Sid>,
    client_sid: Sid,
) -> anyhow::Result<win_api_wrappers::security::attributes::SecurityAttributes> {
    let system_sid = Sid::from_well_known(Security::WinLocalSystemSid, None).context("failed to create SYSTEM SID")?;

    let mut entries = vec![ExplicitAccess {
        access_permissions: GENERIC_ALL.0,
        access_mode: SET_ACCESS,
        inheritance: Security::ACE_FLAGS(0),
        trustee: Trustee::Sid(system_sid),
    }];
    if let Some(full_control_sid) = full_control_sid {
        entries.push(ExplicitAccess {
            access_permissions: GENERIC_ALL.0,
            access_mode: SET_ACCESS,
            inheritance: Security::ACE_FLAGS(0),
            trustee: Trustee::Sid(full_control_sid),
        });
    }
    entries.push(ExplicitAccess {
        access_permissions: PIPE_CLIENT_ACCESS,
        access_mode: SET_ACCESS,
        inheritance: Security::ACE_FLAGS(0),
        trustee: Trustee::Sid(client_sid),
    });

    let empty_acl = Acl::new().context("failed to create empty ACL")?;
    let dacl = empty_acl.set_entries(&entries).context("failed to set ACL entries")?;

    let attrs = SecurityAttributesInit {
        dacl: Some(InheritableAcl {
            kind: InheritableAclKind::Protected,
            acl: dacl,
        }),
        ..Default::default()
    }
    .init();

    Ok(attrs)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use tokio::task::JoinSet;

    use super::*;

    /// Blocking work a connection can be stuck in that aborting it cannot interrupt.
    const NON_ABORTABLE_CONNECTION_WORK: Duration = Duration::from_secs(1);

    fn current_user_sid() -> Sid {
        use win_api_wrappers::process::Process;
        use windows::Win32::Security::TOKEN_QUERY;

        Process::current_process()
            .token(TOKEN_QUERY)
            .expect("open current process token")
            .sid_and_attributes()
            .expect("query current token user")
            .sid
    }

    fn unique_pipe_name(tag: &str) -> String {
        format!(
            r"\\.\pipe\Devolutions.Now.PackageBroker.test.{tag}.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time after epoch")
                .as_nanos()
        )
    }

    /// Create a first pipe instance granting only client access to the current user,
    /// without the Administrators entry, so that the checks below hold for elevated test runs too.
    fn create_client_access_pipe(pipe_name: &str) -> NamedPipeServer {
        let security_attributes =
            build_security_attributes(None, current_user_sid()).expect("build pipe security attributes");

        // SAFETY: `security_attributes` owns a valid `SECURITY_ATTRIBUTES` that outlives the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .create_with_security_attributes_raw(pipe_name, security_attributes.as_mut_ptr().cast())
        }
        .expect("create first pipe instance")
    }

    /// Open a broker pipe client with the access the broker grants to standard users.
    fn open_client(pipe_name: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::os::windows::io::IntoRawHandle as _;

        use windows::Win32::Foundation::GENERIC_READ;
        use windows::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};

        let file = std::fs::OpenOptions::new()
            .access_mode(GENERIC_READ.0 | FILE_WRITE_DATA.0)
            .custom_flags(FILE_FLAG_OVERLAPPED.0)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(pipe_name)?;

        // SAFETY: The handle is a freshly opened, exclusively owned overlapped named pipe client handle.
        unsafe { tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
    }

    /// Open a client, waiting while the pipe does not exist yet or its instance is not listening.
    async fn open_client_when_listening(pipe_name: &str) -> tokio::net::windows::named_pipe::NamedPipeClient {
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match open_client(pipe_name) {
                Ok(client) => return client,
                Err(error)
                    if Instant::now() < deadline
                        && (error.raw_os_error() == Some(ERROR_PIPE_BUSY.0.cast_signed())
                            || error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND.0.cast_signed())) =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("failed to open {pipe_name}: {error}"),
            }
        }
    }

    type Dispatched = (NamedPipeServer, Admission);

    /// Create an instance with the broker client ACE, plus full control for the current user
    /// so that a non-elevated test process can create additional instances like the service does.
    fn create_owned_test_instance(pipe_name: &str, first_instance: bool) -> anyhow::Result<NamedPipeServer> {
        let users_sid = Sid::from_well_known(Security::WinBuiltinUsersSid, None).context("Users SID")?;
        let security_attributes = build_security_attributes(Some(current_user_sid()), users_sid)?;

        // SAFETY: `security_attributes` owns a valid `SECURITY_ATTRIBUTES` that outlives the call.
        let server = unsafe {
            ServerOptions::new()
                .first_pipe_instance(first_instance)
                .create_with_security_attributes_raw(pipe_name, security_attributes.as_mut_ptr().cast())
        }?;

        Ok(server)
    }

    fn limits(max_connections: usize, max_busy_replies: usize) -> AcceptLimits {
        AcceptLimits {
            max_connections,
            busy_replies: Arc::new(Semaphore::new(max_busy_replies)),
        }
    }

    fn spawn_accept_loop(
        pipe_name: &str,
        limits: AcceptLimits,
    ) -> (
        CancellationToken,
        tokio::sync::mpsc::UnboundedReceiver<Dispatched>,
        JoinHandle<()>,
    ) {
        spawn_accept_loop_with(pipe_name, limits, create_owned_test_instance, RetryDelay::default())
    }

    fn spawn_accept_loop_with(
        pipe_name: &str,
        limits: AcceptLimits,
        create_instance: impl Fn(&str, bool) -> anyhow::Result<NamedPipeServer> + Send + Sync + 'static,
        retry: RetryDelay,
    ) -> (
        CancellationToken,
        tokio::sync::mpsc::UnboundedReceiver<Dispatched>,
        JoinHandle<()>,
    ) {
        let shutdown = CancellationToken::new();
        let (dispatched_tx, dispatched_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn({
            let pipe_name = pipe_name.to_owned();
            let shutdown = shutdown.clone();
            async move {
                accept_loop(
                    &pipe_name,
                    &shutdown,
                    limits,
                    &create_instance,
                    retry,
                    move |server, admission| {
                        dispatched_tx
                            .send((server, admission))
                            .expect("test holds the receiver");
                    },
                )
                .await;
            }
        });
        (shutdown, dispatched_rx, task)
    }

    async fn next_dispatched(dispatched: &mut tokio::sync::mpsc::UnboundedReceiver<Dispatched>) -> Dispatched {
        tokio::time::timeout(Duration::from_secs(10), dispatched.recv())
            .await
            .expect("a connection is dispatched")
            .expect("the accept loop is running")
    }

    // oracle: regression #2029
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_keeps_a_listening_instance_while_connections_are_held() {
        use tokio::io::AsyncReadExt as _;

        let pipe_name = unique_pipe_name("listen");
        let (shutdown, mut dispatched, task) = spawn_accept_loop(&pipe_name, limits(2, 1));

        let _first_client = open_client_when_listening(&pipe_name).await;
        let first = next_dispatched(&mut dispatched).await;
        assert!(matches!(first.1, Admission::Serve(_)));

        // The next instance exists before the connected one is handed off, so no wait is needed.
        let _second_client = open_client(&pipe_name).expect("a listening instance follows each handoff");
        let second = next_dispatched(&mut dispatched).await;
        assert!(matches!(second.1, Admission::Serve(_)));

        // Over the connection limit, the client is handed off for a busy reply.
        let _busy_client = open_client(&pipe_name).expect("over-limit clients still find a listening instance");
        let busy = next_dispatched(&mut dispatched).await;
        assert!(matches!(busy.1, Admission::Busy(_)));

        // Over both limits, the client is accepted and disconnected, and the loop keeps listening.
        let mut rejected = open_client(&pipe_name).expect("over-limit clients still find a listening instance");
        let mut buffer = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(10), rejected.read(&mut buffer))
            .await
            .expect("an over-limit client is disconnected promptly");
        assert!(matches!(read, Ok(0) | Err(_)), "unexpected read: {read:?}");
        assert!(
            dispatched.try_recv().is_err(),
            "an over-limit client must not be dispatched"
        );

        drop(first);
        let _third_client = open_client_when_listening(&pipe_name).await;
        let _third = next_dispatched(&mut dispatched).await;

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    // oracle: regression #2029
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_keeps_a_spare_instance_for_clients_arriving_during_a_handoff() {
        use std::sync::atomic::AtomicUsize;

        let pipe_name = unique_pipe_name("spare");
        let created = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut dispatched, task) = spawn_accept_loop_with(
            &pipe_name,
            limits(8, 0),
            {
                let created = Arc::clone(&created);
                move |pipe_name, first_instance| {
                    let instance = create_owned_test_instance(pipe_name, first_instance)?;
                    created.fetch_add(1, Ordering::SeqCst);
                    Ok(instance)
                }
            },
            RetryDelay::default(),
        );

        for round in 1..=2 {
            // Wait until the listening instance and its spare both exist.
            let expected = round * 2;
            let deadline = Instant::now() + Duration::from_secs(10);
            while created.load(Ordering::SeqCst) < expected {
                assert!(
                    Instant::now() < deadline,
                    "the spare instance is created (round {round})"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            // Two clients arriving at once both connect, without waiting for the loop to catch up.
            let _first = open_client(&pipe_name).expect("the listening instance accepts a client");
            let _second = open_client(&pipe_name).expect("the spare instance accepts a concurrent client");
            next_dispatched(&mut dispatched).await;
            next_dispatched(&mut dispatched).await;
        }

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    /// Create instances like [`create_owned_test_instance`], failing the first `failures` non-first creations.
    fn failing_spare_creations(
        failures: usize,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl Fn(&str, bool) -> anyhow::Result<NamedPipeServer> + Send + Sync + 'static {
        move |pipe_name, first_instance| {
            if first_instance {
                return create_owned_test_instance(pipe_name, true);
            }
            if attempts.fetch_add(1, Ordering::SeqCst) < failures {
                anyhow::bail!("injected pipe instance failure");
            }
            create_owned_test_instance(pipe_name, false)
        }
    }

    // oracle: mutant listening again on the unserved instance, or dropping it without a replacement, which releases the pipe name
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_holds_the_pipe_name_without_listening_while_instance_creation_fails() {
        use std::sync::atomic::AtomicUsize;

        use tokio::io::AsyncReadExt as _;
        use windows::Win32::Foundation::ERROR_PIPE_BUSY;

        let pipe_name = unique_pipe_name("backoff");
        let attempts = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut dispatched, task) = spawn_accept_loop_with(
            &pipe_name,
            limits(4, 4),
            failing_spare_creations(usize::MAX, Arc::clone(&attempts)),
            // Long enough that every client below arrives during the backoff.
            RetryDelay::new(Duration::from_secs(60), Duration::from_secs(60)),
        );

        // Without a spare, the client cannot be handed off, so it is disconnected promptly.
        let mut client = open_client_when_listening(&pipe_name).await;
        let mut buffer = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer))
            .await
            .expect("the client is disconnected promptly");
        assert!(matches!(read, Ok(0) | Err(_)), "unexpected read: {read:?}");

        // The disconnected instance does not listen again, but it keeps the pipe name.
        for _ in 0..3 {
            let error = open_client(&pipe_name).expect_err("no instance listens during the backoff");
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_PIPE_BUSY.0.cast_signed()),
                "the pipe name stays held: {error}"
            );
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "one spare and one replacement attempt are made before the delay elapses"
        );
        assert!(dispatched.try_recv().is_err(), "no client is dispatched");

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown during the backoff")
            .expect("the accept loop does not panic");
    }

    // oracle: mutant giving up on instance creation after a failure instead of retrying it with backoff
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_recovers_after_transient_instance_creation_failures() {
        use std::sync::atomic::AtomicUsize;

        let pipe_name = unique_pipe_name("recover");
        let attempts = Arc::new(AtomicUsize::new(0));
        let (shutdown, mut dispatched, task) = spawn_accept_loop_with(
            &pipe_name,
            limits(4, 0),
            failing_spare_creations(3, Arc::clone(&attempts)),
            RetryDelay::new(Duration::from_millis(10), Duration::from_millis(50)),
        );

        // Clients arriving during the failures are disconnected or wait; once creation succeeds,
        // both instances listen and each new client is served.
        let deadline = Instant::now() + Duration::from_secs(10);
        #[expect(
            clippy::collection_is_never_read,
            reason = "keeps each client connected until the end of the test"
        )]
        let mut clients = Vec::new();
        let mut served = 0;
        while served < 4 {
            assert!(Instant::now() < deadline, "clients are served after the failures stop");
            if let Ok(client) = open_client(&pipe_name) {
                clients.push(client);
            }
            while let Ok((_server, admission)) = dispatched.try_recv() {
                assert!(matches!(admission, Admission::Serve(_)));
                served += 1;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            attempts.load(Ordering::SeqCst) > 3,
            "creation is retried after each failure"
        );

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    // oracle: regression #2029
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rejected_client_bytes_never_reach_the_next_client() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const ROUNDS: usize = 30;

        let pipe_name = unique_pipe_name("stale");
        let (shutdown, mut dispatched, task) = spawn_accept_loop(&pipe_name, limits(1, 0));

        let mut held_client = open_client_when_listening(&pipe_name).await;
        let mut held = next_dispatched(&mut dispatched).await;
        for round in 0..ROUNDS {
            // Over both limits, each rejected client writes before the loop disconnects it.
            // On a reused instance, the next first read returns these bytes when the write landed,
            // or fails with a stale `ERROR_PIPE_NOT_CONNECTED` when it did not; both fail below.
            for rejected in 0..2 {
                let mut client = open_client_when_listening(&pipe_name).await;
                let _ = client
                    .write_all(format!("REJECTED-{round}-{rejected}").as_bytes())
                    .await;
                let mut buffer = [0u8; 1];
                let read = tokio::time::timeout(Duration::from_secs(10), client.read(&mut buffer))
                    .await
                    .expect("a rejected client is disconnected promptly");
                assert!(matches!(read, Ok(0) | Err(_)), "unexpected read: {read:?}");
            }
            assert!(dispatched.try_recv().is_err(), "a rejected client is not dispatched");

            drop(held);
            drop(held_client);
            let message = format!("SERVED-{round:04}");
            held_client = open_client_when_listening(&pipe_name).await;
            held_client.write_all(message.as_bytes()).await.expect("write request");
            held = next_dispatched(&mut dispatched).await;
            assert!(matches!(held.1, Admission::Serve(_)));

            let mut received = vec![0u8; message.len()];
            tokio::time::timeout(Duration::from_secs(10), held.0.read_exact(&mut received))
                .await
                .expect("the served client's bytes arrive")
                .unwrap_or_else(|error| panic!("round {round}: first read failed: {error}"));
            assert_eq!(
                String::from_utf8_lossy(&received),
                message,
                "round {round}: the first read returns the served client's own bytes"
            );
        }

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_survives_a_connect_and_close_storm() {
        let pipe_name = unique_pipe_name("storm");
        let (shutdown, mut dispatched, task) = spawn_accept_loop(&pipe_name, limits(64, 0));

        drop(open_client_when_listening(&pipe_name).await);
        for _ in 0..50 {
            if let Ok(client) = open_client(&pipe_name) {
                drop(client);
            }
        }

        // Some storm clients may have been handed off; a regular client is still served afterwards.
        let _client = open_client_when_listening(&pipe_name).await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let (server, _admission) = next_dispatched(&mut dispatched).await;
            drop(server);
            if dispatched.is_empty() {
                break;
            }
        }
        assert!(!task.is_finished(), "the accept loop keeps running");

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    #[test]
    fn connect_failures_back_off_and_rate_limit_their_log() {
        let mut failures = ConnectFailures::default();
        let start = Instant::now();

        let actions: Vec<_> = (0..6).map(|_| failures.record(start)).collect();
        assert_eq!(actions[0].report, Some(0), "the first failure is logged");
        assert!(
            actions[1..].iter().all(|action| action.report.is_none()),
            "repeats are suppressed"
        );
        let delays: Vec<_> = actions.iter().map(|action| action.delay).collect();
        assert_eq!(
            delays,
            [
                None,
                None,
                None,
                Some(CONNECT_RETRY_INITIAL_DELAY),
                Some(CONNECT_RETRY_INITIAL_DELAY * 2),
                Some(CONNECT_RETRY_INITIAL_DELAY * 4),
            ]
        );

        let later = failures.record(start + REPEATED_LOG_REPORT_INTERVAL);
        assert_eq!(
            later.report,
            Some(5),
            "a periodic report counts the suppressed failures"
        );

        assert_eq!(failures.reset(), None, "everything was reported");
        assert_eq!(failures.reset(), None);
        let after_reset = failures.record(start + REPEATED_LOG_REPORT_INTERVAL);
        assert_eq!(after_reset.delay, None, "backoff restarts after a success");
        assert_eq!(after_reset.report, None, "the log stays rate-limited across a success");
        assert_eq!(
            failures.reset(),
            Some(1),
            "unreported failures are summarized on recovery"
        );
    }

    // oracle: regression #2029
    #[test]
    fn user_connection_slots_are_capped_per_user() {
        let slots = Arc::new(UserConnectionSlots::new(2));
        let alice = Sid::from_well_known(Security::WinLocalSystemSid, None).expect("SYSTEM SID");
        let bob = Sid::from_well_known(Security::WinBuiltinUsersSid, None).expect("Users SID");

        let first = slots.try_acquire(&alice).expect("first slot");
        let _second = slots.try_acquire(&alice).expect("second slot");
        assert!(slots.try_acquire(&alice).is_none(), "the per-user cap is enforced");
        let _other = slots.try_acquire(&bob).expect("other users are not affected");

        drop(first);
        let _third = slots.try_acquire(&alice).expect("a released slot can be reused");
    }

    fn same_user(user_sid: &Sid) -> &Sid {
        user_sid
    }

    static ANOTHER_USER_CAPTURED: AtomicBool = AtomicBool::new(false);

    // A group SID is never a token's user SID, so it differs from the caller's whatever account runs the tests.
    fn capture_another_user(_server: &NamedPipeServer) -> anyhow::Result<Sid> {
        ANOTHER_USER_CAPTURED.store(true, Ordering::SeqCst);
        Sid::from_well_known(Security::WinBuiltinAdministratorsSid, None).context("Administrators SID")
    }

    // oracle: mutant serving a client whose captured identity belongs to another user than the one admitted
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn user_admission_rejects_a_client_whose_user_changed_during_capture() {
        use tokio::io::AsyncReadExt as _;

        let pipe_name = unique_pipe_name("user-change");
        let connection_permits = Arc::new(Semaphore::new(1));
        let admission = UserAdmission::new(1, Arc::new(Semaphore::new(1)), no_bypass_admission());
        let server = create_owned_test_instance(&pipe_name, true).expect("create pipe instance");
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::clone(&connection_permits)
            .try_acquire_owned()
            .expect("connection slot");

        let was_served = AtomicBool::new(false);
        admission
            .serve(
                server,
                permit,
                connected_pipe_client_user_sid,
                capture_another_user,
                same_user,
                |_server, _user| async {
                    was_served.store(true, Ordering::SeqCst);
                },
            )
            .await;

        assert!(
            ANOTHER_USER_CAPTURED.load(Ordering::SeqCst),
            "the client's identity is captured after its user is admitted"
        );
        assert!(
            !was_served.load(Ordering::SeqCst),
            "a client whose user changed is not served"
        );
        let mut buffer = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer))
            .await
            .expect("the rejected client is disconnected");
        assert!(matches!(read, Ok(0) | Err(_)), "unexpected read: {read:?}");
        assert_eq!(
            connection_permits.available_permits(),
            1,
            "the connection slot is released"
        );
        assert!(
            admission.user_slots.try_acquire(&current_user_sid()).is_some(),
            "the user slot is released"
        );
    }

    /// Connect a client and admit it like the pipe server does, with the current user as the client user.
    ///
    /// A served client reports on `on_served`, then holds its connection until `release` grants a permit.
    async fn connect_admitted(
        pipe_name: &str,
        admission: &Arc<UserAdmission>,
        connection_permits: &Arc<Semaphore>,
        on_served: tokio::sync::mpsc::UnboundedSender<()>,
        release: Arc<Semaphore>,
    ) -> (tokio::net::windows::named_pipe::NamedPipeClient, JoinHandle<()>) {
        let server = create_owned_test_instance(pipe_name, false).expect("create pipe instance");
        let client = open_client(pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::clone(connection_permits)
            .try_acquire_owned()
            .expect("connection slot");

        let admission = Arc::clone(admission);
        let task = tokio::spawn(async move {
            admission
                .serve(
                    server,
                    permit,
                    connected_pipe_client_user_sid,
                    connected_pipe_client_user_sid,
                    same_user,
                    |server, _user_sid| async move {
                        let _server = server;
                        on_served.send(()).expect("the test holds the receiver");
                        release.acquire().await.expect("release semaphore").forget();
                    },
                )
                .await;
        });

        (client, task)
    }

    // oracle: regression #2029
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn user_admission_replies_busy_over_the_per_user_limit_and_reuses_released_slots() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const MAX_PER_USER: usize = 2;
        const MAX_CONNECTIONS: usize = 8;

        let pipe_name = unique_pipe_name("admission");
        let connection_permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let admission = Arc::new(UserAdmission::new(
            MAX_PER_USER,
            Arc::new(Semaphore::new(1)),
            no_bypass_admission(),
        ));
        let (served_tx, mut served_rx) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let next_served = async |served_rx: &mut tokio::sync::mpsc::UnboundedReceiver<()>| {
            tokio::time::timeout(Duration::from_secs(10), served_rx.recv())
                .await
                .expect("the client is served")
                .expect("a serving task reports");
        };

        let mut connections = Vec::new();
        for _ in 0..MAX_PER_USER {
            let (client, task) = connect_admitted(
                &pipe_name,
                &admission,
                &connection_permits,
                served_tx.clone(),
                Arc::clone(&release),
            )
            .await;
            next_served(&mut served_rx).await;
            connections.push((client, task));
        }

        // The user already holds all of their slots, so the next client receives a busy reply.
        let (mut busy_client, busy_task) = connect_admitted(
            &pipe_name,
            &admission,
            &connection_permits,
            served_tx.clone(),
            Arc::clone(&release),
        )
        .await;
        busy_client
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), busy_client.read_to_end(&mut response))
            .await
            .expect("the busy reply completes promptly")
            .expect("read busy reply");
        let response = String::from_utf8(response).expect("UTF-8 response");
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("\r\nretry-after: 1\r\n"),
            "{response}"
        );
        tokio::time::timeout(Duration::from_secs(10), busy_task)
            .await
            .expect("the busy reply task ends")
            .expect("the busy reply task does not panic");
        assert!(served_rx.try_recv().is_err(), "an over-limit client is not served");
        assert_eq!(
            connection_permits.available_permits(),
            MAX_CONNECTIONS - MAX_PER_USER,
            "a busy reply does not keep its connection slot"
        );

        // Once a served connection ends, its slot serves the next client of the same user.
        release.add_permits(1);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !connections.iter().any(|(_client, task)| task.is_finished()) {
            assert!(Instant::now() < deadline, "a released connection ends");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_client, _task) = connect_admitted(
            &pipe_name,
            &admission,
            &connection_permits,
            served_tx.clone(),
            Arc::clone(&release),
        )
        .await;
        next_served(&mut served_rx).await;

        release.add_permits(MAX_PER_USER);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn busy_reply_is_a_well_formed_service_unavailable_response() {
        let pipe_name = unique_pipe_name("busy");
        let server = create_client_access_pipe(&pipe_name);
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("busy reply slot");
        let serving = tokio::spawn(reply_over_limit(server, permit, no_bypass_admission()));

        let response = exchange(&mut client, HEALTH_REQUEST).await;

        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("\r\nretry-after: 1\r\n"),
            "{response}"
        );
        let body = response.split_once("\r\n\r\n").expect("response body").1;
        let error: now_policy_api::ErrorResponse = serde_json::from_str(body).expect("JSON error response");
        assert_eq!(error.code, now_policy_api::ErrorCode::BrokerBusy);

        serving.await.expect("serving task");
    }

    const HEALTH_REQUEST: &str = "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    fn bypass_request(bypass_token: &str) -> String {
        format!(
            "POST /v1/package-operations/execute-grant HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{}: {bypass_token}\r\nContent-Length: 0\r\n\r\n",
            now_policy_api::PACKAGE_GRANT_HEADER
        )
    }

    /// Send `request` and read the whole response.
    async fn exchange(client: &mut tokio::net::windows::named_pipe::NamedPipeClient, request: &str) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        client.write_all(request.as_bytes()).await.expect("write request");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the response completes promptly")
            .expect("read response");

        String::from_utf8(response).expect("UTF-8 response")
    }

    fn no_bypass_admission() -> Arc<BypassAdmission> {
        Arc::new(BypassAdmission::new(
            MAX_CONCURRENT_BYPASS_CONNECTIONS,
            |_| None,
            |_| anyhow::bail!("no bypass token is pending"),
        ))
    }

    fn issue_bypass_token(store: &crate::bypass_token::BypassTokenStore) -> String {
        let spec = crate::bypass_token::BypassTokenSpec {
            request: crate::bypass_token::BypassRequest {
                operation: now_policy_api::Operation::Uninstall,
                manager: now_policy_api::ManagerName::Winget,
                source_name: String::new(),
                source_url: None,
                package_id: now_policy_api::PackageIdentifier("Contoso.Tools".to_owned()),
                version: None,
                scope: None,
                requested_elevation: now_policy_api::Elevation::Standard,
                no_upgrade: false,
            },
            target_sid: current_user_sid(),
        };

        store
            .issue(spec)
            .expect("issue bypass token")
            .bypass_token
            .expose_secret()
            .to_owned()
    }

    async fn recv_within<T>(receiver: &mut tokio::sync::mpsc::UnboundedReceiver<T>, what: &str) -> T {
        tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}"))
            .expect("the sender is alive")
    }

    /// A bypass admission over `store` whose router reports each bypass request it serves on the returned receiver,
    /// then holds it until the returned semaphore grants a permit.
    fn held_bypass_admission(
        max_connections: usize,
        store: crate::bypass_token::BypassTokenStore,
    ) -> (
        Arc<BypassAdmission>,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        Arc<Semaphore>,
    ) {
        let (served_tx, served) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let admission = Arc::new(BypassAdmission::new(
            max_connections,
            move |bypass_token| store.pending(bypass_token),
            {
                let release = Arc::clone(&release);
                move |_server| {
                    let served_tx = served_tx.clone();
                    let release = Arc::clone(&release);
                    Ok(axum::Router::new().route(
                        "/v1/package-operations/execute-grant",
                        axum::routing::post(move || async move {
                            served_tx.send(()).expect("the test holds the receiver");
                            release.acquire().await.expect("release semaphore").forget();
                            "served"
                        }),
                    ))
                }
            },
        ));

        (admission, served, release)
    }

    async fn write_request(client: &mut tokio::net::windows::named_pipe::NamedPipeClient, request: &str) {
        use tokio::io::AsyncWriteExt as _;

        client.write_all(request.as_bytes()).await.expect("write request");
    }

    /// A WinGet install for `user_sid` that the bypass route accepts.
    fn install_spec(user_sid: &Sid) -> crate::bypass_token::BypassTokenSpec {
        crate::bypass_token::BypassTokenSpec {
            request: crate::bypass_token::BypassRequest {
                operation: now_policy_api::Operation::Install,
                manager: now_policy_api::ManagerName::Winget,
                source_name: "winget".to_owned(),
                source_url: None,
                package_id: now_policy_api::PackageIdentifier("Contoso.Tools".to_owned()),
                version: None,
                scope: Some(now_policy_api::Scope::User),
                requested_elevation: now_policy_api::Elevation::Standard,
                no_upgrade: true,
            },
            target_sid: user_sid.clone(),
        }
    }

    /// The request that `client` sends for the bypass token issued for `spec` with `request_id`.
    fn bypass_package_request(
        spec: &crate::bypass_token::BypassTokenSpec,
        request_id: &uuid::Uuid,
        client: &PipeClient,
    ) -> now_policy_api::PackageRequest {
        now_policy_api::PackageRequest {
            request_kind: now_policy_api::PackageRequestKind,
            request_version: now_policy_api::API_VERSION_STR.into(),
            request_id: now_policy_api::ResourceId::from(request_id.to_string().as_str()),
            created_at: chrono::Utc::now(),
            operation: spec.request.operation,
            manager: spec.request.manager,
            source: now_policy_api::RequestSource {
                name: spec.request.source_name.clone(),
                url: None,
            },
            package: now_policy_api::RequestPackage {
                id: spec.request.package_id.clone(),
                version: None,
                architecture: None,
                channel: None,
            },
            options: now_policy_api::RequestOptions {
                scope: spec.request.scope,
                interactive: false,
                skip_hash_check: false,
                pre_release: false,
                custom_install_location: None,
                custom_parameters: Vec::new(),
                pre_operation_command: None,
                post_operation_command: None,
                kill_before_operation: Vec::new(),
                uninstall_previous: false,
                no_upgrade: spec.request.no_upgrade,
            },
            client: now_policy_api::ClientContext {
                transport: now_policy_api::Transport::HttpNamedPipe,
                requested_elevation: spec.request.requested_elevation,
                effective_user: client.display_name().expect("resolve the test account"),
                client_executable_path: client.executable_path().to_string_lossy().into_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: true,
        }
    }

    /// Connect a client to a new instance of `pipe_name` and answer it as over the connection limit.
    async fn connect_over_limit(
        pipe_name: &str,
        bypass_admission: &Arc<BypassAdmission>,
    ) -> (tokio::net::windows::named_pipe::NamedPipeClient, JoinHandle<()>) {
        let server = create_owned_test_instance(pipe_name, false).expect("create pipe instance");
        let client = open_client(pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("busy reply slot");

        (
            client,
            tokio::spawn(reply_over_limit(server, permit, Arc::clone(bypass_admission))),
        )
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_bypass_token_the_agent_can_run_at_once_is_served_while_one_user_holds_all_of_its_connections() {
        let pipe_name = unique_pipe_name("bypass-token-per-user");
        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_tokens: Vec<_> = (0..MAX_CONCURRENT_BYPASS_CONNECTIONS)
            .map(|_| issue_bypass_token(&store))
            .collect();
        let (bypass_admission, mut bypass_served, release_bypass_tokens) =
            held_bypass_admission(MAX_CONCURRENT_BYPASS_CONNECTIONS, store);
        let connection_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let admission = Arc::new(UserAdmission::new(
            MAX_CONCURRENT_CONNECTIONS_PER_USER,
            Arc::new(Semaphore::new(MAX_CONCURRENT_BUSY_REPLIES)),
            bypass_admission,
        ));
        let (served_tx, mut served) = tokio::sync::mpsc::unbounded_channel();
        let release_local = Arc::new(Semaphore::new(0));

        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS_PER_USER {
            held.push(
                connect_admitted(
                    &pipe_name,
                    &admission,
                    &connection_permits,
                    served_tx.clone(),
                    Arc::clone(&release_local),
                )
                .await,
            );
            recv_within(&mut served, "a local client is served").await;
        }

        for bypass_token in &bypass_tokens {
            let (mut client, task) = connect_admitted(
                &pipe_name,
                &admission,
                &connection_permits,
                served_tx.clone(),
                Arc::clone(&release_local),
            )
            .await;
            write_request(&mut client, &bypass_request(bypass_token)).await;
            recv_within(
                &mut bypass_served,
                "a client presenting a pending bypass token is served",
            )
            .await;
            held.push((client, task));
        }

        assert!(served.try_recv().is_err(), "no bypass client is served as a local one");
        release_bypass_tokens.add_permits(MAX_CONCURRENT_BYPASS_CONNECTIONS);
        release_local.add_permits(MAX_CONCURRENT_CONNECTIONS_PER_USER);
        for (_client, task) in held {
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect("a released connection ends")
                .expect("the connection task does not panic");
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_bypass_token_the_agent_can_run_at_once_is_served_while_local_connections_hold_every_slot() {
        let pipe_name = unique_pipe_name("bypass-token-overall");
        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_tokens: Vec<_> = (0..MAX_CONCURRENT_BYPASS_CONNECTIONS)
            .map(|_| issue_bypass_token(&store))
            .collect();
        let (bypass_admission, mut bypass_served, release_bypass_tokens) =
            held_bypass_admission(MAX_CONCURRENT_BYPASS_CONNECTIONS, store);
        let (shutdown, mut dispatched, task) = spawn_accept_loop(
            &pipe_name,
            limits(MAX_CONCURRENT_CONNECTIONS, MAX_CONCURRENT_BUSY_REPLIES),
        );

        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            let client = open_client_when_listening(&pipe_name).await;
            let (server, admission) = next_dispatched(&mut dispatched).await;
            assert!(matches!(admission, Admission::Serve(_)));
            held.push((client, server, admission));
        }

        let mut bypass_clients = Vec::new();
        for bypass_token in &bypass_tokens {
            let mut client = open_client_when_listening(&pipe_name).await;
            let (server, admission) = next_dispatched(&mut dispatched).await;
            let Admission::Busy(permit) = admission else {
                panic!("a client over the connection limit is handed off as over the limit");
            };
            let serving = tokio::spawn(reply_over_limit(server, permit, Arc::clone(&bypass_admission)));
            write_request(&mut client, &bypass_request(bypass_token)).await;
            recv_within(
                &mut bypass_served,
                "a client presenting a pending bypass token is served",
            )
            .await;
            bypass_clients.push((client, serving));
        }

        release_bypass_tokens.add_permits(MAX_CONCURRENT_BYPASS_CONNECTIONS);
        for (mut client, serving) in bypass_clients {
            let mut response = Vec::new();
            {
                use tokio::io::AsyncReadExt as _;
                client.read_to_end(&mut response).await.expect("read bypass response");
            }
            assert!(
                response.starts_with(b"HTTP/1.1 200"),
                "{}",
                String::from_utf8_lossy(&response)
            );
            serving.await.expect("serving task");
        }
        drop(held);
        shutdown.cancel();
        task.await.expect("accept loop task");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_over_the_per_user_limit_presenting_a_pending_bypass_token_is_served() {
        use tokio::io::AsyncReadExt as _;

        const MAX_BYPASS_CONNECTIONS: usize = 2;

        let pipe_name = unique_pipe_name("bypass");
        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_tokens = [
            issue_bypass_token(&store),
            issue_bypass_token(&store),
            issue_bypass_token(&store),
        ];
        let (admission, mut bypass_served, release_bypass_token) = held_bypass_admission(MAX_BYPASS_CONNECTIONS, store);
        let busy_replies = Arc::new(Semaphore::new(1));
        let connection_permits = Arc::new(Semaphore::new(8));
        let admission = Arc::new(UserAdmission::new(1, Arc::clone(&busy_replies), admission));
        let (served_tx, mut served) = tokio::sync::mpsc::unbounded_channel();
        let release_local = Arc::new(Semaphore::new(0));
        let connect = async || {
            connect_admitted(
                &pipe_name,
                &admission,
                &connection_permits,
                served_tx.clone(),
                Arc::clone(&release_local),
            )
            .await
        };

        // A local connection holds the user's only connection slot.
        let _local = connect().await;
        recv_within(&mut served, "the local client is served").await;

        let start_bypass = async |bypass_token: &str| {
            use tokio::io::AsyncWriteExt as _;

            let (mut client, task) = connect().await;
            client
                .write_all(bypass_request(bypass_token).as_bytes())
                .await
                .expect("write request");
            (client, task)
        };
        // Each connection's task is joined before the next one opens, so that its busy reply slot is released.
        let busy = async |request: &str| {
            let (mut client, task) = connect().await;
            let response = exchange(&mut client, request).await;
            assert!(response.starts_with("HTTP/1.1 503"), "{request}: {response}");
            task.await.expect("the connection task does not panic");
        };

        let first = start_bypass(&bypass_tokens[0]).await;
        recv_within(
            &mut bypass_served,
            "a client presenting a pending bypass token is served",
        )
        .await;
        assert_eq!(
            busy_replies.available_permits(),
            1,
            "a served bypass token releases its busy reply slot"
        );

        // A bypass token holds one slot at a time, and only pending bypass tokens open one.
        busy(&bypass_request(&bypass_tokens[0])).await;
        busy(&bypass_request(&"00".repeat(32))).await;
        busy(HEALTH_REQUEST).await;

        let second = start_bypass(&bypass_tokens[1]).await;
        recv_within(&mut bypass_served, "another pending bypass token takes the other slot").await;
        busy(&bypass_request(&bypass_tokens[2])).await;

        release_bypass_token.add_permits(2);
        for (mut client, task) in [first, second] {
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
                .await
                .expect("the bypass response completes")
                .expect("read bypass response");
            let response = String::from_utf8(response).expect("UTF-8 response");
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.ends_with("served"), "{response}");
            task.await.expect("the connection task does not panic");
        }

        // The finished connections released their bypass slots.
        let (mut client, _task) = connect().await;
        release_bypass_token.add_permits(1);
        let response = exchange(&mut client, &bypass_request(&bypass_tokens[2])).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            served.try_recv().is_err(),
            "no client over the limit is served as a local one"
        );
        release_local.add_permits(1);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_broker_executes_a_pending_bypass_token_over_the_limit_on_its_bypass_route() {
        let state = Arc::new(BrokerState {
            policy_store: crate::policy_store::PolicyStore::for_tests(None),
            executor: Arc::new(crate::executor::DryRunExecutor),
            pipe_name: "test-pipe".to_owned(),
            tracker: crate::operation_tracker::OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache: Default::default(),
            bypass_tokens: crate::bypass_token::BypassTokenStore::new(),
            agent_product_code: || Ok(None),
        });
        // The test process is the client, and its executable is not signed.
        let client = PipeClient::from_current_process().expect("capture the test process");
        let spec = install_spec(client.user_sid());
        let issued = state.bypass_tokens.issue(spec.clone()).expect("issue bypass token");
        let bypass_token = issued.bypass_token.expose_secret().to_owned();
        let body = serde_json::to_string(&bypass_package_request(&spec, &issued.request_id, &client))
            .expect("serialize request");
        let valid_request = format!(
            "POST /v1/package-operations/execute-grant HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json\r\n{}: {bypass_token}\r\nContent-Length: {}\r\n\r\n{body}",
            now_policy_api::PACKAGE_GRANT_HEADER,
            body.len()
        );
        let bypass_admission = Arc::new(BypassAdmission::for_broker(Arc::clone(&state), |_server| {
            PipeClient::from_current_process()
        }));
        let pipe_name = unique_pipe_name("broker-bypass-token");

        let mut responses = Vec::new();
        for request in [valid_request, bypass_request(&"00".repeat(32))] {
            let (mut client, serving) = connect_over_limit(&pipe_name, &bypass_admission).await;
            responses.push(exchange(&mut client, &request).await);
            serving.await.expect("serving task");
        }

        assert!(responses[0].starts_with("HTTP/1.1 200"), "{}", responses[0]);
        assert!(
            state.bypass_tokens.pending(&bypass_token).is_none(),
            "the bypass token is consumed"
        );
        assert_ne!(
            state.bypass_tokens.outcome(&issued.bypass_token, &issued.request_id),
            crate::bypass_token::OutcomeSummary::Unknown,
            "the bypass token's operation is recorded"
        );
        assert!(responses[1].starts_with("HTTP/1.1 503"), "{}", responses[1]);
    }

    // oracle: mutant releasing the bypass slot when the connection is dropped while its identity is still captured
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bypass_slot_stays_taken_until_a_cancelled_capture_finishes() {
        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_token = issue_bypass_token(&store);
        let (capturing_tx, mut capturing) = tokio::sync::mpsc::unbounded_channel();
        let (finish_tx, finish) = mpsc::channel::<()>();
        let finish = parking_lot::Mutex::new(finish);
        let bypass_admission = Arc::new(BypassAdmission::new(
            1,
            move |bypass_token| store.pending(bypass_token),
            move |_server| {
                capturing_tx.send(()).expect("the test holds the receiver");
                finish.lock().recv().expect("the test finishes the capture");
                Ok(axum::Router::new())
            },
        ));
        let pipe_name = unique_pipe_name("bypass-token-cancel");

        let (mut cancelled_client, cancelled) = connect_over_limit(&pipe_name, &bypass_admission).await;
        write_request(&mut cancelled_client, &bypass_request(&bypass_token)).await;
        recv_within(&mut capturing, "the client's identity is being captured").await;
        cancelled.abort();
        assert!(cancelled.await.expect_err("the connection is cancelled").is_cancelled());

        let (mut client, serving) = connect_over_limit(&pipe_name, &bypass_admission).await;
        let response = exchange(&mut client, &bypass_request(&bypass_token)).await;
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        serving.await.expect("serving task");

        finish_tx.send(()).expect("the capture is waiting");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !bypass_admission.claimed.lock().is_empty() {
            assert!(
                Instant::now() < deadline,
                "the slot is released once the capture finishes"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bypass_slot_held_by_blocked_authentication_is_free_once_its_bypass_token_expires() {
        let store = crate::bypass_token::BypassTokenStore::new();
        let pipe_client = PipeClient::from_current_process().expect("capture the test process");
        let spec = install_spec(pipe_client.user_sid());
        // The account name is resolved before the expiring bypass token's clock starts.
        let mut expiring_request = bypass_package_request(&spec, &uuid::Uuid::nil(), &pipe_client);
        let expiring = store
            .issue_expiring_in(Duration::from_secs(2), spec.clone())
            .expect("issue the expiring bypass token");
        expiring_request.request_id = now_policy_api::ResourceId::from(expiring.request_id.to_string().as_str());
        let expiring_bypass_token = expiring.bypass_token.expose_secret().to_owned();
        let expires_at = store
            .pending(&expiring_bypass_token)
            .expect("pending bypass token")
            .expires_at();
        let other = store.issue(spec.clone()).expect("issue another bypass token");
        let (authenticating_tx, mut authenticating) = tokio::sync::mpsc::unbounded_channel();
        let (finish_tx, finish) = mpsc::channel::<()>();
        let finish = Arc::new(parking_lot::Mutex::new(finish));
        let (consumed_tx, mut consumed) = tokio::sync::mpsc::unbounded_channel();
        let bypass_admission = Arc::new(BypassAdmission::new(
            1,
            {
                let store = store.clone();
                move |bypass_token| store.pending(bypass_token)
            },
            {
                let store = store.clone();
                let caller = crate::bypass_token::VerifiedCaller::new(pipe_client.user_sid().clone());
                let expiring_bypass_token = expiring_bypass_token.clone();
                move |_server| {
                    let (store, caller, request) = (store.clone(), caller.clone(), expiring_request.clone());
                    let (expiring_bypass_token, finish) = (expiring_bypass_token.clone(), Arc::clone(&finish));
                    let (authenticating_tx, consumed_tx) = (authenticating_tx.clone(), consumed_tx.clone());
                    Ok(axum::Router::new().route(
                        "/v1/package-operations/execute-grant",
                        axum::routing::post(move |headers: axum::http::HeaderMap| async move {
                            if headers[now_policy_api::PACKAGE_GRANT_HEADER] != expiring_bypass_token.as_str() {
                                return "served";
                            }
                            // Authentication blocks the connection's thread, as an account lookup can.
                            authenticating_tx.send(()).expect("the test holds the receiver");
                            finish.lock().recv().expect("the test finishes the authentication");
                            let result = store.consume(&expiring_bypass_token, &caller, &request);
                            consumed_tx.send(result.is_ok()).expect("the test holds the receiver");
                            "blocked"
                        }),
                    ))
                }
            },
        ));
        let pipe_name = unique_pipe_name("bypass-token-expiry");

        let (mut blocked_client, blocked) = connect_over_limit(&pipe_name, &bypass_admission).await;
        write_request(&mut blocked_client, &bypass_request(&expiring_bypass_token)).await;
        recv_within(
            &mut authenticating,
            "the client presenting the expiring bypass token is authenticated",
        )
        .await;
        tokio::time::sleep_until(expires_at.into()).await;

        let (mut client, serving) = connect_over_limit(&pipe_name, &bypass_admission).await;
        let response = exchange(&mut client, &bypass_request(other.bypass_token.expose_secret())).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        serving.await.expect("serving task");

        finish_tx.send(()).expect("the authentication is waiting");
        assert!(
            !recv_within(&mut consumed, "the blocked authentication ends").await,
            "the bypass token cannot be consumed once it expired"
        );
        blocked.await.expect("blocked connection task");
        // The request built for the expired bypass token would have consumed a pending one.
        store
            .consume(
                other.bypass_token.expose_secret(),
                &crate::bypass_token::VerifiedCaller::new(pipe_client.user_sid().clone()),
                &bypass_package_request(&spec, &other.request_id, &pipe_client),
            )
            .expect("a pending bypass token is consumed");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bypass_token_presented_shortly_before_it_expires_is_served() {
        static PRESENTED_AT: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

        let store = crate::bypass_token::BypassTokenStore::new();
        let issued = store
            .issue(install_spec(&current_user_sid()))
            .expect("issue bypass token");
        let expires_at = store
            .pending(issued.bypass_token.expose_secret())
            .expect("pending bypass token")
            .expires_at();
        // The store reads the real clock (`Instant::now`), on which the bypass token has its whole 60-second lifetime left, so only a delay longer than that expires it in the store's lookup.
        // The admission reads the time as 1 millisecond before the bypass token expires, so no delay before the claim or the capture start can expire the bypass token in the admission's own checks.
        // Only the claim step, which drops other expired claims, and the capture start check see that time, so a capture deadline earlier than the expiry by 1 millisecond or more fails the test.
        PRESENTED_AT.get_or_init(|| expires_at - Duration::from_millis(1));
        let bypass_admission = Arc::new(BypassAdmission {
            now: || *PRESENTED_AT.get().expect("the clock is set"),
            ..BypassAdmission::new(
                1,
                move |bypass_token| store.pending(bypass_token),
                |_server| {
                    Ok(axum::Router::new().route(
                        "/v1/package-operations/execute-grant",
                        axum::routing::post(|| async { "served" }),
                    ))
                },
            )
        });
        let (mut client, serving) =
            connect_over_limit(&unique_pipe_name("bypass-token-last-second"), &bypass_admission).await;

        let response = exchange(&mut client, &bypass_request(issued.bypass_token.expose_secret())).await;

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("served"), "{response}");
        serving.await.expect("serving task");
    }

    /// Runs a test of a capture whose thread may never end, so that a failure ends the test instead of hanging it.
    /// Dropping a runtime waits for its blocking threads without limit, as a `#[tokio::test]` runtime does even after a failed assertion.
    /// So after a failure this runtime is shut down in the background, which leaves a capture thread that never ends behind.
    fn run_capture_test(test: impl Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build the test's runtime");
        // UNTESTED: a failed capture test ends without waiting for its capture thread; a capture thread that never ends would otherwise hang the whole test binary.
        // No test makes a capture thread wait forever, since that thread would stay behind in the test binary.
        // When changing this, make the capture thread wait forever in a copy and check that the test fails within its wait and the binary goes on and exits.
        if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runtime.block_on(test))) {
            runtime.shutdown_background();
            std::panic::resume_unwind(panic);
        }
    }

    // oracle: mutant starting a capture whose thread begins at its deadline, which runs identity work after the bypass token expired
    #[test]
    fn a_capture_starting_at_its_deadline_is_refused_without_running() {
        run_capture_test(async {
            // The deadline is two minutes ahead on the real clock, beyond the minute the test waits for the capture, so a start check that read the real clock instead of `now` would run the capture.
            // It is a `static` because a plain `fn` cannot capture a value.
            static DEADLINE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            let deadline = *DEADLINE.get_or_init(|| Instant::now() + Duration::from_secs(120));
            let ran = Arc::new(AtomicBool::new(false));

            let capture = spawn_interruptible_capture(deadline, || *DEADLINE.get().expect("the deadline is set"), {
                let ran = Arc::clone(&ran);
                move || {
                    ran.store(true, Ordering::SeqCst);
                    Ok(())
                }
            });
            // A thread that has not ended after a minute is stuck, not slow: under a 0.1% CPU cap the slowest start seen was over 7 seconds.
            let result = tokio::time::timeout(Duration::from_secs(60), capture)
                .await
                .expect("the capture's thread did not end within a minute")
                .expect("the capture does not panic");

            assert!(result.is_err(), "a capture starting at its deadline fails: {result:?}");
            assert!(!ran.load(Ordering::SeqCst), "the capture never ran");
        });
    }

    // oracle: mutant leaving a capture blocked in synchronous I/O past its deadline, which keeps a blocking thread after its bypass token expired
    #[test]
    fn a_capture_blocked_in_synchronous_io_ends_at_its_deadline() {
        run_capture_test(async {
            use std::io::Read as _;
            use std::os::windows::io::FromRawHandle as _;

            let mut read = windows::Win32::Foundation::HANDLE::default();
            let mut write = windows::Win32::Foundation::HANDLE::default();
            // SAFETY: Both output pointers are valid, and no security attributes are passed.
            unsafe { windows::Win32::System::Pipes::CreatePipe(&mut read, &mut write, None, 0) }
                .expect("create an anonymous pipe");
            // SAFETY: `CreatePipe` returned this new handle, which nothing else owns.
            let mut reader = unsafe { std::fs::File::from_raw_handle(read.0) };
            // SAFETY: `CreatePipe` returned this new handle, which nothing else owns.
            let _writer = unsafe { std::fs::File::from_raw_handle(write.0) };
            // The start check reads this frozen time, which is before the deadline, so a late thread start cannot skip the read.
            // The time is a `static` because a plain `fn` cannot capture a value, so the frozen time is stored where the `fn` can read it.
            static SPAWNED_AT: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
            let deadline = *SPAWNED_AT.get_or_init(Instant::now) + Duration::from_millis(200);
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let mut capture = spawn_interruptible_capture(
                deadline,
                || *SPAWNED_AT.get().expect("the time is frozen"),
                move || {
                    started_tx.send(()).expect("the test waits for the read");
                    let mut byte = [0u8; 1];
                    reader.read(&mut byte).context("read the pipe")
                },
            );
            // A loaded machine can start the capture's thread late, so the wait for the capture to end starts once it reads.
            // A thread that has not started after a minute is stuck, not slow: under a 0.1% CPU cap the slowest start seen was over 7 seconds.
            tokio::time::timeout(Duration::from_secs(60), started)
                .await
                .expect("the capture's thread did not start reading within a minute")
                .expect("the capture ended without reading the pipe");
            // The capture then gets 50 cancellation intervals, the 5 seconds of an unstalled runtime, counted on this runtime as the task that cancels it counts its rounds.
            // A stall of the runtime past the deadline then costs one interval instead of expiring a wall-clock timeout together with that task's first round.
            let mut rounds = tokio::time::interval(CAPTURE_CANCEL_INTERVAL);
            rounds.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut rounds_left = 50;
            let result = loop {
                tokio::select! {
                    biased;
                    result = &mut capture => break result.expect("the capture does not panic"),
                    _ = rounds.tick() => {
                        assert!(0 < rounds_left, "the blocked capture ends at its deadline");
                        rounds_left -= 1;
                    }
                }
            };

            assert!(result.is_err(), "the blocked read is cancelled: {result:?}");
            assert!(deadline <= Instant::now());
        });
    }

    // oracle: mutant leaving the client of a connection cut short connected until the capture of its identity ends
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_cut_short_during_capture_is_disconnected_before_the_capture_ends() {
        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_token = issue_bypass_token(&store);
        let (capturing_tx, mut capturing) = tokio::sync::mpsc::unbounded_channel();
        let (finish_tx, finish) = mpsc::channel::<()>();
        let finish = parking_lot::Mutex::new(finish);
        let bypass_admission = Arc::new(BypassAdmission::new(
            1,
            move |bypass_token| store.pending(bypass_token),
            move |_server| {
                capturing_tx.send(()).expect("the test holds the receiver");
                finish.lock().recv().expect("the test finishes the capture");
                Ok(axum::Router::new())
            },
        ));
        let pipe_name = unique_pipe_name("bypass-token-cut-short");
        let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("busy reply slot");
        let serving = tokio::spawn(reply_over_limit_within(
            server,
            permit,
            Arc::clone(&bypass_admission),
            Duration::from_millis(100),
            Duration::from_millis(300),
        ));

        write_request(&mut client, &bypass_request(&bypass_token)).await;
        recv_within(&mut capturing, "the client's identity is being captured").await;
        let mut response = Vec::new();
        let read = {
            use tokio::io::AsyncReadExt as _;
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
                .await
                .expect("the client sees its connection end while the capture still runs")
        };
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "unexpected read: {read:?} {}",
            String::from_utf8_lossy(&response)
        );
        serving.await.expect("serving task");

        finish_tx.send(()).expect("the capture is waiting");
    }

    // oracle: mutant closing an admitted bypass connection at the busy deadline, or keeping a busy one past it
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_a_connection_without_a_bypass_slot_closes_at_the_busy_deadline() {
        const BUSY_DEADLINE: Duration = Duration::from_millis(200);

        let store = crate::bypass_token::BypassTokenStore::new();
        let bypass_token = issue_bypass_token(&store);
        let (bypass_admission, mut bypass_served, release_bypass_token) = held_bypass_admission(1, store);
        let pipe_name = unique_pipe_name("bypass-token-deadline");
        let over_limit = async || {
            let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
            let client = open_client(&pipe_name).expect("open client");
            server.connect().await.expect("accept client");
            let permit = Arc::new(Semaphore::new(1))
                .try_acquire_owned()
                .expect("busy reply slot");
            let serving = tokio::spawn(reply_over_limit_within(
                server,
                permit,
                Arc::clone(&bypass_admission),
                BUSY_DEADLINE,
                Duration::from_secs(10),
            ));
            (client, serving)
        };

        let (mut bypass_client, bypass_serving) = over_limit().await;
        write_request(&mut bypass_client, &bypass_request(&bypass_token)).await;
        recv_within(
            &mut bypass_served,
            "the client presenting a pending bypass token is served",
        )
        .await;

        // A client that sends nothing is closed at the busy deadline, well before the request header timeout.
        let started = Instant::now();
        let (_idle, idle_serving) = over_limit().await;
        tokio::time::timeout(Duration::from_secs(3), idle_serving)
            .await
            .expect("the idle connection is closed at the busy deadline")
            .expect("serving task");
        assert!(BUSY_DEADLINE <= started.elapsed());

        release_bypass_token.add_permits(1);
        let mut response = Vec::new();
        {
            use tokio::io::AsyncReadExt as _;
            bypass_client
                .read_to_end(&mut response)
                .await
                .expect("read bypass response");
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        bypass_serving.await.expect("serving task");
    }

    fn lookup_fails(_server: &NamedPipeServer) -> anyhow::Result<Sid> {
        anyhow::bail!("injected user lookup failure")
    }

    fn capture_fails(_server: &NamedPipeServer) -> anyhow::Result<Sid> {
        anyhow::bail!("injected capture failure")
    }

    /// Counts the warnings emitted on the thread it is the default subscriber of.
    struct WarningCounter(Arc<std::sync::atomic::AtomicUsize>);

    impl tracing::Subscriber for WarningCounter {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    // oracle: mutant logging every rejected client, at either site, which lets a local flood of failing connections fill the log
    #[tokio::test]
    async fn rejections_of_clients_whose_user_or_identity_cannot_be_captured_are_rate_limited_in_the_log() {
        let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _subscriber = tracing::subscriber::set_default(WarningCounter(Arc::clone(&warnings)));
        let pipe_name = unique_pipe_name("unauthenticated");
        let connection_permits = Arc::new(Semaphore::new(1));
        let admission = UserAdmission::new(1, Arc::new(Semaphore::new(1)), no_bypass_admission());
        let was_served = AtomicBool::new(false);

        type Lookup = fn(&NamedPipeServer) -> anyhow::Result<Sid>;
        let failures: [(Lookup, Lookup); 4] = [
            (lookup_fails, capture_fails),
            (lookup_fails, capture_fails),
            (connected_pipe_client_user_sid, capture_fails),
            (connected_pipe_client_user_sid, capture_fails),
        ];
        for (lookup_user, capture) in failures {
            let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
            let _client = open_client(&pipe_name).expect("open client");
            server.connect().await.expect("accept client");
            let permit = Arc::clone(&connection_permits)
                .try_acquire_owned()
                .expect("connection slot");
            admission
                .serve(
                    server,
                    permit,
                    lookup_user,
                    capture,
                    same_user,
                    |_server, _user| async {
                        was_served.store(true, Ordering::SeqCst);
                    },
                )
                .await;
        }

        assert!(!was_served.load(Ordering::SeqCst), "a rejected client is not served");
        assert_eq!(
            warnings.load(Ordering::SeqCst),
            1,
            "only the first of the rejections is logged, whichever step failed"
        );
    }

    // oracle: regression #2029
    #[tokio::test]
    async fn connected_client_user_is_looked_up_from_the_pipe() {
        let pipe_name = unique_pipe_name("user");
        let server = create_client_access_pipe(&pipe_name);
        let _client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");

        let user_sid = connected_pipe_client_user_sid(&server).expect("look up the client user");

        assert!(user_sid == current_user_sid());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_connections_are_closed_after_the_header_timeout() {
        use tokio::io::AsyncReadExt as _;

        let pipe_name = unique_pipe_name("idle");
        let server = create_client_access_pipe(&pipe_name);
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");

        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(10),
            crate::server::serve_connection_with_header_timeout(
                server,
                axum::Router::new(),
                Duration::from_millis(200),
            ),
        )
        .await
        .expect("an idle connection is closed after the header timeout");
        assert!(started.elapsed() >= Duration::from_millis(200));

        let mut buffer = Vec::new();
        let _ = client.read_to_end(&mut buffer).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accept_loop_retries_until_it_owns_the_first_instance() {
        let pipe_name = unique_pipe_name("retry");
        let squatter = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_name)
            .expect("create the competing first instance");

        let (shutdown, mut dispatched, task) = spawn_accept_loop(&pipe_name, limits(1, 0));
        tokio::time::sleep(INSTANCE_RETRY_INITIAL_DELAY * 3).await;
        assert!(!task.is_finished(), "a failed first instance must be retried");
        drop(squatter);

        let _client = open_client_when_listening(&pipe_name).await;
        let _connection = next_dispatched(&mut dispatched).await;

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the accept loop stops on shutdown")
            .expect("the accept loop does not panic");
    }

    #[tokio::test]
    async fn retry_delay_doubles_up_to_the_maximum_and_resets() {
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        let mut retry = RetryDelay::default();

        let mut delays = Vec::new();
        for _ in 0..12 {
            delays.push(retry.next);
            assert!(!retry.wait(&shutdown).await, "a cancelled shutdown interrupts the wait");
        }

        assert_eq!(delays[0], INSTANCE_RETRY_INITIAL_DELAY);
        assert_eq!(delays[1], INSTANCE_RETRY_INITIAL_DELAY * 2);
        assert_eq!(*delays.last().expect("delays"), INSTANCE_RETRY_MAX_DELAY);
        retry.reset();
        assert_eq!(retry.next, INSTANCE_RETRY_INITIAL_DELAY);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn pipe_client_access_never_includes_pipe_instance_creation() {
        use windows::Win32::Storage::FileSystem::{FILE_APPEND_DATA, FILE_CREATE_PIPE_INSTANCE, FILE_GENERIC_WRITE};

        assert_eq!(PIPE_CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE.0, 0);
        assert_eq!(PIPE_CLIENT_ACCESS & FILE_APPEND_DATA.0, 0);
        assert_ne!(PIPE_CLIENT_ACCESS & FILE_GENERIC_WRITE.0, FILE_GENERIC_WRITE.0);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn client_access_cannot_create_additional_pipe_instances() {
        let pipe_name = unique_pipe_name("instance");
        let _server = create_client_access_pipe(&pipe_name);

        let error = ServerOptions::new()
            .create(&pipe_name)
            .expect_err("client access must not allow creating another pipe instance");
        assert_eq!(
            error.raw_os_error(),
            Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0.cast_signed())
        );
    }

    #[tokio::test]
    async fn client_access_allows_read_and_write_data_clients() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let pipe_name = unique_pipe_name("client");
        let mut server = create_client_access_pipe(&pipe_name);

        let mut client = open_client(&pipe_name).expect("open the pipe with GENERIC_READ | FILE_WRITE_DATA");
        server.connect().await.expect("accept the client");

        client.write_all(b"ping").await.expect("client write");
        let mut request = [0u8; 4];
        server.read_exact(&mut request).await.expect("server read");
        assert_eq!(&request, b"ping");

        server.write_all(b"pong").await.expect("server write");
        let mut response = [0u8; 4];
        client.read_exact(&mut response).await.expect("client read");
        assert_eq!(&response, b"pong");
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[tokio::test]
    async fn client_access_rejects_generic_write_clients() {
        use tokio::net::windows::named_pipe::ClientOptions;

        let pipe_name = unique_pipe_name("generic");
        let _server = create_client_access_pipe(&pipe_name);

        let error = ClientOptions::new()
            .open(&pipe_name)
            .expect_err("GENERIC_WRITE requests FILE_CREATE_PIPE_INSTANCE, which clients are not granted");
        assert_eq!(
            error.raw_os_error(),
            Some(windows::Win32::Foundation::ERROR_ACCESS_DENIED.0.cast_signed())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn timed_out_capture_keeps_its_permit_until_blocking_work_finishes() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&permits).acquire_owned().await.expect("acquire permit");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let capture = spawn_bounded_capture(permit, move || {
            started_tx.send(()).expect("signal capture start");
            release_rx.recv().expect("wait for capture release");
        });
        started_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("blocking capture should start");

        assert!(tokio::time::timeout(Duration::from_millis(10), capture).await.is_err());
        assert_eq!(permits.available_permits(), 0);

        release_tx.send(()).expect("release blocking capture");
        for _ in 0..100 {
            if permits.available_permits() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("detached capture did not release its permit after completing");
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_waits_for_the_connections_that_are_still_serving() {
        let release = CancellationToken::new();
        let mut connections = JoinSet::new();
        connections.spawn({
            let release = release.clone();
            async move { release.cancelled().await }
        });

        let waited = tokio::spawn(async move {
            wait_for_connections(&mut connections, Duration::from_secs(30)).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !waited.is_finished(),
            "the wait must last as long as a connection is being served"
        );

        release.cancel();
        tokio::time::timeout(Duration::from_secs(5), waited)
            .await
            .expect("the wait completes once the connection is done")
            .expect("the wait task does not panic");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_aborts_the_connections_that_outlive_the_grace() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut connections = JoinSet::new();
        connections.spawn({
            let dropped = Arc::clone(&dropped);
            async move {
                let _flag = DropFlag(dropped);
                std::future::pending::<()>().await;
            }
        });

        let started = Instant::now();
        wait_for_connections(&mut connections, Duration::from_millis(200)).await;

        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the grace must elapse first"
        );
        assert!(dropped.load(Ordering::SeqCst), "the connection task must be aborted");
        assert!(connections.is_empty(), "no connection task may outlive shutdown");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_gives_up_on_a_connection_stuck_in_blocking_work() {
        // A connection inside synchronous work, such as authenticating a client or reading the
        // policy storage, never reaches a cancellation point, so aborting it does not stop it.
        // The wait still has to return, because the caller drains the audit queue right after.
        let mut connections = JoinSet::new();
        connections.spawn(async {
            tokio::task::block_in_place(|| std::thread::sleep(NON_ABORTABLE_CONNECTION_WORK));
        });

        let started = Instant::now();
        wait_for_connections(&mut connections, Duration::from_millis(200)).await;

        // Returning with the task still in the set is the regression: an unbounded settle only
        // returns once every connection has finished.
        assert!(
            !connections.is_empty(),
            "the wait must not be held by a connection that cannot be aborted"
        );
        assert!(
            started.elapsed() < NON_ABORTABLE_CONNECTION_WORK,
            "the wait must return long before the blocking work is over"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accept_loop_failure_waits_for_the_connections_it_accepted() {
        // Mirrors `create_pipe_instance` failing after a connection was accepted: the error may
        // reach the caller only once no connection can still record an audit event.
        let dropped = Arc::new(AtomicBool::new(false));
        let mut connections = JoinSet::new();
        connections.spawn({
            let dropped = Arc::clone(&dropped);
            async move {
                let _flag = DropFlag(dropped);
                std::future::pending::<()>().await;
            }
        });

        let started = Instant::now();
        let result = drain_after_accept_loop(
            &mut connections,
            Duration::from_millis(200),
            Err(anyhow::anyhow!("failed to create the next pipe instance")),
        )
        .await;

        assert!(result.is_err(), "the accept loop failure is still reported");
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "the accepted connections have to settle first"
        );
        assert!(dropped.load(Ordering::SeqCst), "the connection task must be aborted");
        assert!(connections.is_empty(), "no connection task may outlive the accept loop");
    }

    #[tokio::test]
    async fn completed_capture_returns_its_permit_to_the_connection_task() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&permits).acquire_owned().await.expect("acquire permit");

        let (permit, value) = spawn_bounded_capture(permit, || 42)
            .await
            .expect("join blocking capture");

        assert_eq!(value, 42);
        assert_eq!(permits.available_permits(), 0);
        drop(permit);
        assert_eq!(permits.available_permits(), 1);
    }
}
