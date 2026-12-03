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
use crate::remote_grant::PendingGrant;
use crate::server::{
    BrokerState, PipeIdentity, build_router_for_pipe, busy_response, presented_grant, serve_connection,
    serve_unidentified_connection, unauthenticated_client_response,
};
use crate::v2::bypass::TokenDigest;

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

/// Maximum number of connections served over the connection limits because their request presents a pending grant.
///
/// Only the Agent issues grants, and it never runs more concurrent package operations than this.
/// Connections presenting none of its pending grants therefore never get the Agent's grants refused as busy.
pub const MAX_CONCURRENT_GRANT_CONNECTIONS: usize = 8;

/// Maximum number of clients over the connection limits whose request is being read or answered busy.
///
/// Beyond this, further clients are disconnected without a reply.
/// A client served in a grant slot or in the slot of a bypass token is not counted.
const MAX_CONCURRENT_BUSY_REPLIES: usize = 16;

/// Deadline for sending a busy reply, from accept to response completion, unless the request takes a grant slot or the
/// slot of a bypass token.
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
    let grants = Arc::new(GrantAdmission::for_broker(
        Arc::clone(state),
        PipeClient::from_connected_pipe,
    ));
    let unidentified = Arc::new(UnidentifiedClientLog::default());
    let bypasses = Arc::new(BypassAdmission::for_broker(
        Arc::clone(state),
        capture_connected_client,
        Arc::clone(&unidentified),
    ));
    let admission = Arc::new(UserAdmission::new(
        MAX_CONCURRENT_CONNECTIONS_PER_USER,
        Arc::clone(&busy_replies),
        Arc::clone(&grants),
        Arc::clone(&bypasses),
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
                    connections.spawn(reply_over_limit(
                        server,
                        permit,
                        Arc::clone(&grants),
                        Arc::clone(&bypasses),
                    ));
                    return;
                }
            };

            let state = Arc::clone(state);
            let admission = Arc::clone(&admission);
            let unidentified = Arc::clone(&unidentified);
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
                    capture_connected_client,
                    ConnectedClient::user_sid,
                    |server, client| serve_client(state, server, client, &unidentified),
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

/// A connected client, as far as the broker identified its process.
enum ConnectedClient {
    Identified(Box<PipeClient>),
    /// A client whose process the broker failed to identify, and which it therefore never authenticates.
    Unidentified {
        /// The user the client process seemed to run as when it connected.
        user_sid: Sid,
        /// Why the broker failed to identify the process.
        error: anyhow::Error,
    },
}

impl ConnectedClient {
    /// Identifies the process on the other end of `server` with `identify`.
    ///
    /// A client whose process is not identified stays connected, because the broker answers some requests whoever
    /// sends them.
    /// It is refused when its user cannot be looked up either, since the limit of connections per user needs one.
    ///
    /// Nothing is logged here: whoever serves the client reports why its process was not identified, through an
    /// [`UnidentifiedClientLog`].
    fn capture(
        server: &NamedPipeServer,
        identify: fn(&NamedPipeServer) -> anyhow::Result<PipeClient>,
    ) -> anyhow::Result<Self> {
        let error = match identify(server) {
            Ok(client) => return Ok(Self::Identified(Box::new(client))),
            Err(error) => error,
        };

        match connected_pipe_client_user_sid(server) {
            Ok(user_sid) => Ok(Self::Unidentified { user_sid, error }),
            Err(_) => Err(error),
        }
    }

    fn user_sid(&self) -> &Sid {
        match self {
            Self::Identified(client) => client.user_sid(),
            Self::Unidentified { user_sid, .. } => user_sid,
        }
    }
}

/// Reports the clients whose process the broker failed to identify, which any local process can be.
///
/// It logs one of them at most in each [`REPEATED_LOG_REPORT_INTERVAL`], with the number of those it left out, so
/// that the failure to identify such clients cannot fill the log.
/// A connection that fails or outlives its deadline is logged like that of any other client.
#[derive(Default)]
struct UnidentifiedClientLog(parking_lot::Mutex<LogRateLimit>);

impl UnidentifiedClientLog {
    fn report(&self, user_sid: &Sid, error: &anyhow::Error) {
        let report = self.0.lock().record(std::time::Instant::now());
        if let Some(suppressed) = report {
            warn!(
                error = format!("{error:#}"),
                %user_sid,
                suppressed,
                "Failed to identify named pipe client; none of its requests is authenticated"
            );
        }
    }
}

// UNTESTED: The pipe server identifies a client process with `PipeClient::from_connected_pipe`, and a process that
// capture refuses, such as one whose executable is on a network share, is served as an unidentified client.
// A weaker capture here would let the routes trust a process the broker did not verify.
// The tests pass their own capture to `ConnectedClient::capture`, so none runs this function or a capture that fails
// on a real process.
// When changing this, check that the accept loop still captures with this function, for the clients it admits and
// for those it serves over a limit for a bypass token, and that it passes the full identity capture.
fn capture_connected_client(server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
    ConnectedClient::capture(server, PipeClient::from_connected_pipe)
}

/// Serve the requests of an admitted client until its connection ends.
///
/// A client whose process the broker failed to identify is reported to `unidentified`.
async fn serve_client(
    state: Arc<BrokerState>,
    server: NamedPipeServer,
    client: ConnectedClient,
    unidentified: &UnidentifiedClientLog,
) {
    match client {
        ConnectedClient::Identified(client) => {
            info!("Client connected to named pipe");
            let router = build_router_for_pipe(state, *client, PipeIdentity::of(&server));
            serve_connection(server, router).await;
            info!("Client disconnected from named pipe");
        }
        ConnectedClient::Unidentified { user_sid, error } => {
            unidentified.report(&user_sid, &error);
            // Any local process can connect as such a client as often as it likes, so the lines of each connection
            // are below `INFO`.
            debug!(
                error = format!("{error:#}"),
                %user_sid,
                "Unidentified client connected to named pipe"
            );
            serve_unidentified_connection(server, state, user_sid).await;
            debug!("Unidentified client disconnected from named pipe");
        }
    }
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
/// A request presenting a pending grant is served in a grant slot, which replaces the busy reply slot, until the connection deadline.
/// It gets a busy reply instead when every grant slot is taken or another connection holds one for the same grant.
/// A bypass request of the 2.0 encoding that carries a bypass token the broker holds is served in the slot of that
/// token, which replaces the busy reply slot, until the connection deadline.
/// It gets a busy reply instead while another connection holds the slot of the same token.
/// A connection holds that slot until the broker answers its request or finds the connection ended.
/// The broker finds that a client left before it sent its whole body only when it reads that body, which it does once
/// it has captured the client, or at the connection deadline.
/// Any other request gets a busy reply, which never consumes a grant or uses up a token, since no route is reached.
/// A request of the 2.0 encoding gets that reply in the 2.0 encoding.
async fn reply_over_limit(
    server: NamedPipeServer,
    busy_permit: OwnedSemaphorePermit,
    grants: Arc<GrantAdmission>,
    bypasses: Arc<BypassAdmission>,
) {
    reply_over_limit_within(
        server,
        busy_permit,
        grants,
        bypasses,
        BUSY_REPLY_DEADLINE,
        CONNECTION_DEADLINE,
    )
    .await;
}

/// Answer a client over a connection limit as [`reply_over_limit`] does, with the given deadlines.
///
/// The connection closes `busy_deadline` after accept unless it holds a grant slot or the slot of a bypass token, and
/// `connection_deadline` after accept otherwise.
/// A connection cut short is disconnected, so its client sees it end even while the capture of its identity still holds the pipe.
async fn reply_over_limit_within(
    server: NamedPipeServer,
    busy_permit: OwnedSemaphorePermit,
    grants: Arc<GrantAdmission>,
    bypasses: Arc<BypassAdmission>,
    busy_deadline: std::time::Duration,
    connection_deadline: std::time::Duration,
) {
    let accepted_at = tokio::time::Instant::now();
    // The capture of a client served in the slot of a bypass token is cancelled when its connection ends, so this
    // deadline only bounds a capture whose connection lasts until its own.
    let bypass_capture_deadline = std::time::Instant::now() + connection_deadline;
    let pipe = Arc::new(server);
    let mut cut_short = DisconnectOnDrop(Some(Arc::clone(&pipe)));
    let slot = Arc::new(parking_lot::Mutex::new(OverLimitSlot::Busy { _permit: busy_permit }));
    let router = axum::Router::new().fallback({
        let pipe = Arc::clone(&pipe);
        let slot = Arc::clone(&slot);
        move |request: Request| {
            serve_over_limit(
                request,
                Arc::clone(&grants),
                Arc::clone(&bypasses),
                Arc::clone(&pipe),
                Arc::clone(&slot),
                bypass_capture_deadline,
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
    grants: Arc<GrantAdmission>,
    bypasses: Arc<BypassAdmission>,
    pipe: Arc<NamedPipeServer>,
    slot: Arc<parking_lot::Mutex<OverLimitSlot>>,
    bypass_capture_deadline: std::time::Instant,
) -> Response {
    // No request of the 2.0 encoding presents a grant, and each gets the answers of its own encoding.
    if crate::v2::routes::is_v2(&request) {
        return serve_v2_over_limit(request, bypasses, pipe, slot, bypass_capture_deadline).await;
    }

    let Some(grant_slot) = grants.try_claim(&request) else {
        return busy_response();
    };
    let capture_deadline = grant_slot
        .grant
        .expires_at()
        .checked_sub(GRANT_CAPTURE_MARGIN)
        .unwrap_or_else(std::time::Instant::now);
    *slot.lock() = OverLimitSlot::Grant {
        _slot: grant_slot,
        // Serving the grant route can record policy audit events, as any served connection can.
        _audit_lease: crate::audit::AuditLease::acquire(),
    };
    debug!("Client presenting a pending grant connected to named pipe over the connection limit");

    // The blocking capture holds the pipe, so that its handle stays valid even when the connection is dropped first.
    // It also holds the grant slot, so that the slot stays taken until the capture ends.
    let capture = {
        let grants = Arc::clone(&grants);
        spawn_interruptible_capture(capture_deadline, move || {
            let _slot = slot;
            (grants.router)(&pipe)
        })
    };
    let mut router = match capture.await {
        Ok(Ok(router)) => router,
        Ok(Err(error)) => {
            if let Some(suppressed) = grants.rejections.lock().record(std::time::Instant::now()) {
                warn!(
                    error = format!("{error:#}"),
                    suppressed, "Rejected named pipe client presenting a pending grant"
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

/// Serve the request of the 2.0 encoding of a client over a connection limit, or answer it busy; see
/// [`reply_over_limit`].
async fn serve_v2_over_limit(
    request: Request,
    bypasses: Arc<BypassAdmission>,
    pipe: Arc<NamedPipeServer>,
    slot: Arc<parking_lot::Mutex<OverLimitSlot>>,
    capture_deadline: std::time::Instant,
) -> Response {
    let Some(token_slot) = bypasses.try_claim(&request) else {
        return crate::v2::routes::busy();
    };
    *slot.lock() = OverLimitSlot::BypassToken {
        _slot: token_slot,
        // A connection served for a token holds what any served connection holds.
        _audit_lease: crate::audit::AuditLease::acquire(),
    };
    debug!("Client whose bypass request carries a held token connected to named pipe over the connection limit");

    // Cancelled when this request is answered or its connection ends, whichever comes first.
    let ended = CancellationToken::new();
    let _ended = ended.clone().drop_guard();
    // The blocking capture holds the pipe, so that its handle stays valid even when the connection is dropped first.
    // It does not hold the slot: the connection alone does, so the slot is free as soon as the broker stops serving
    // the request, and the capture is cancelled then, so that it does not keep its thread.
    let capture = {
        let bypasses = Arc::clone(&bypasses);
        spawn_cancellable_capture(capture_deadline, ended, move || (bypasses.router)(&pipe))
    };
    let mut router = match capture.await {
        Ok(Ok(router)) => router,
        Ok(Err(error)) => {
            if let Some(suppressed) = bypasses.rejections.lock().record(std::time::Instant::now()) {
                warn!(
                    error = format!("{error:#}"),
                    suppressed, "Failed to capture the named pipe client of a bypass request that carries a held token"
                );
            }
            return crate::v2::routes::refuse_unknown_client(request);
        }
        Err(error) => {
            error!(
                error = format!("{error:#}"),
                "Named pipe client identity capture task failed"
            );
            return crate::v2::routes::refuse_unknown_client(request);
        }
    };

    match router.call(request).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    }
}

/// How long before its grant expires the identity capture of a client presenting that grant is interrupted.
///
/// The Agent dispatches an operation after issuing its grant, and waits for its start until 60 seconds after dispatch.
/// A grant lives 60 seconds, so a capture interrupted before its grant expires frees its grant slot before the Agent gives up on the operation.
const GRANT_CAPTURE_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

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

/// Run blocking `capture` work that ends by `deadline`; see [`spawn_cancellable_capture`].
fn spawn_interruptible_capture<T>(
    deadline: std::time::Instant,
    capture: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> JoinHandle<anyhow::Result<T>>
where
    T: Send + 'static,
{
    spawn_cancellable_capture(deadline, CancellationToken::new(), capture)
}

/// Run blocking `capture` work that ends by `deadline`, or once `cancelled` is cancelled when that comes first.
///
/// From then on, the synchronous I/O the capture's thread waits on is cancelled until the capture returns.
/// A file open that another process holds up, for example with an oplock, then fails instead of waiting.
///
/// UNTESTED: the identity capture of a pipe client waits on other processes only in synchronous file I/O, which this
/// interrupts.
/// A capture that also waited on something else, such as an event or a lock, would not end when it must: it would keep
/// its thread, and its grant slot when it holds one.
/// Check the waits of `PipeClient::from_connected_pipe` when changing it.
pub(crate) fn spawn_cancellable_capture<T>(
    deadline: std::time::Instant,
    cancelled: CancellationToken,
    capture: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> JoinHandle<anyhow::Result<T>>
where
    T: Send + 'static,
{
    use windows::Win32::System::IO::CancelSynchronousIo;
    use windows::Win32::System::Threading::{GetCurrentThreadId, THREAD_TERMINATE};

    let state = Arc::new(parking_lot::Mutex::new(CaptureThread::NotStarted));

    let watched = Arc::clone(&state);
    let watched_cancellation = cancelled.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = tokio::time::sleep_until(deadline.into()) => {}
            () = watched_cancellation.cancelled() => {}
        }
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
        if deadline <= std::time::Instant::now() {
            anyhow::bail!("identity capture deadline exceeded before it started");
        }
        if cancelled.is_cancelled() {
            anyhow::bail!("identity capture cancelled before it started");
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
    /// A busy reply slot, until the client's request presents a pending grant or carries a bypass token the broker
    /// holds.
    Busy { _permit: OwnedSemaphorePermit },
    /// A grant slot, for the rest of the connection.
    Grant {
        _slot: GrantSlot,
        _audit_lease: crate::audit::AuditLease,
    },
    /// The slot of a bypass token, for the rest of the connection.
    BypassToken {
        _slot: BypassTokenSlot,
        _audit_lease: crate::audit::AuditLease,
    },
}

/// Looks up a pending grant from the value a request presents.
type PendingGrantLookup = Box<dyn Fn(&str) -> Option<PendingGrant> + Send + Sync>;

/// Captures the connected client and builds the router that serves its request; blocking.
type ClientRouterBuilder = Box<dyn Fn(&NamedPipeServer) -> anyhow::Result<axum::Router> + Send + Sync>;

/// Serves the clients over a connection limit whose request presents a pending grant.
///
/// Only the Agent issues grants, so connections presenting none of them cannot take these slots.
/// Each grant holds at most one of them at a time.
struct GrantAdmission {
    max_connections: usize,
    claimed: parking_lot::Mutex<HashSet<PendingGrant>>,
    pending: PendingGrantLookup,
    router: ClientRouterBuilder,
    /// Clients presenting a pending grant whose identity could not be captured.
    rejections: parking_lot::Mutex<LogRateLimit>,
}

impl GrantAdmission {
    fn new(
        max_connections: usize,
        pending: impl Fn(&str) -> Option<PendingGrant> + Send + Sync + 'static,
        router: impl Fn(&NamedPipeServer) -> anyhow::Result<axum::Router> + Send + Sync + 'static,
    ) -> Self {
        Self {
            max_connections,
            claimed: parking_lot::Mutex::new(HashSet::new()),
            pending: Box::new(pending),
            router: Box::new(router),
            rejections: parking_lot::Mutex::new(LogRateLimit::default()),
        }
    }

    fn for_broker(state: Arc<BrokerState>, capture: fn(&NamedPipeServer) -> anyhow::Result<PipeClient>) -> Self {
        let grants = state.remote_grants.clone();

        Self::new(
            MAX_CONCURRENT_GRANT_CONNECTIONS,
            move |grant| grants.pending(grant),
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

    /// Take a grant slot for the pending grant that `request` presents.
    ///
    /// Returns `None` when that grant already holds a slot or none is left.
    fn try_claim<B>(self: &Arc<Self>, request: &axum::http::Request<B>) -> Option<GrantSlot> {
        let grant = (self.pending)(presented_grant(request)?)?;
        let mut claimed = self.claimed.lock();
        if self.max_connections <= claimed.len() || !claimed.insert(grant) {
            return None;
        }

        Some(GrantSlot {
            admission: Arc::clone(self),
            grant,
        })
    }
}

/// A grant slot, released on drop.
struct GrantSlot {
    admission: Arc<GrantAdmission>,
    grant: PendingGrant,
}

impl Drop for GrantSlot {
    fn drop(&mut self) {
        self.admission.claimed.lock().remove(&self.grant);
    }
}

/// Looks up the bypass token a request carries, when the request is a bypass request and the broker holds the token.
type HeldBypassTokenLookup = Box<dyn Fn(&Request) -> Option<TokenDigest> + Send + Sync>;

/// Serves the clients over a connection limit whose bypass request carries a bypass token the broker holds.
///
/// Only the Agent gives the broker tokens, so connections carrying none of them cannot take these slots.
/// Every token has a slot, and holds it for at most one connection at a time, so such a request is answered busy only
/// while the broker serves another one with the same token.
/// A connection takes a slot only for a token the broker holds then, and keeps it until the connection deadline at
/// most, so the tokens the Agent gives the broker bound the slots taken at once.
struct BypassAdmission {
    claimed: parking_lot::Mutex<HashSet<TokenDigest>>,
    held: HeldBypassTokenLookup,
    router: ClientRouterBuilder,
    /// Clients whose bypass request carries a held token, and of which neither the identity nor the user was captured.
    rejections: parking_lot::Mutex<LogRateLimit>,
}

impl BypassAdmission {
    fn new(
        held: impl Fn(&Request) -> Option<TokenDigest> + Send + Sync + 'static,
        router: impl Fn(&NamedPipeServer) -> anyhow::Result<axum::Router> + Send + Sync + 'static,
    ) -> Self {
        Self {
            claimed: parking_lot::Mutex::new(HashSet::new()),
            held: Box::new(held),
            router: Box::new(router),
            rejections: parking_lot::Mutex::new(LogRateLimit::default()),
        }
    }

    fn for_broker(
        state: Arc<BrokerState>,
        capture: fn(&NamedPipeServer) -> anyhow::Result<ConnectedClient>,
        unidentified: Arc<UnidentifiedClientLog>,
    ) -> Self {
        let tokens = Arc::clone(&state);

        Self::new(
            move |request| crate::v2::routes::held_bypass_token(&tokens, request),
            move |server| {
                // Only a request of the 2.0 encoding reaches this router, so it needs no route of another encoding.
                let other = axum::Router::new();
                let router = match capture(server)? {
                    ConnectedClient::Identified(client) => {
                        crate::v2::routes::route_connection(Arc::clone(&state), *client, other)
                    }
                    // UNTESTED: A client whose process is not identified, and which is served over a connection limit
                    // for the bypass token it carries, is reported to the same log as the clients served within the
                    // limits, and this arm logs nothing else for it above `DEBUG`.
                    // A line for each such connection would let a process that has a held token fill the log for as
                    // long as the broker holds the token.
                    // The test of that log serves its clients within the limits; when changing this arm, check that
                    // it still reports to `unidentified` and logs nothing else for each client.
                    ConnectedClient::Unidentified { user_sid, error } => {
                        unidentified.report(&user_sid, &error);
                        crate::v2::routes::route_unidentified(Arc::clone(&state), user_sid, other)
                    }
                };

                Ok(router)
            },
        )
    }

    /// Take the slot of the bypass token that `request` carries, when the broker holds that token.
    ///
    /// Returns `None` when another connection holds that slot.
    fn try_claim(self: &Arc<Self>, request: &Request) -> Option<BypassTokenSlot> {
        let token = (self.held)(request)?;
        if !self.claimed.lock().insert(token) {
            return None;
        }

        Some(BypassTokenSlot {
            admission: Arc::clone(self),
            token,
        })
    }
}

/// The slot of a bypass token, released on drop.
struct BypassTokenSlot {
    admission: Arc<BypassAdmission>,
    token: TokenDigest,
}

impl Drop for BypassTokenSlot {
    fn drop(&mut self) {
        self.admission.claimed.lock().remove(&self.token);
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
                            "Named pipe client over the connection limit: replying busy unless it presents a pending grant or a held bypass token"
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
    grants: Arc<GrantAdmission>,
    bypasses: Arc<BypassAdmission>,
    rejections: parking_lot::Mutex<LogRateLimit>,
    /// Clients whose user or identity could not be established, which any local process can cause.
    unauthenticated_rejections: parking_lot::Mutex<LogRateLimit>,
}

impl UserAdmission {
    fn new(
        max_per_user: usize,
        busy_replies: Arc<Semaphore>,
        grants: Arc<GrantAdmission>,
        bypasses: Arc<BypassAdmission>,
    ) -> Self {
        Self {
            user_slots: Arc::new(UserConnectionSlots::new(max_per_user)),
            busy_replies,
            grants,
            bypasses,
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
                        "Named pipe client over the per-user connection limit: replying busy unless it presents a pending grant or a held bypass token"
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
                reply_over_limit(
                    server,
                    busy_permit,
                    Arc::clone(&self.grants),
                    Arc::clone(&self.bypasses),
                )
                .await;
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
        let admission = UserAdmission::new(1, Arc::new(Semaphore::new(1)), no_grants(), no_bypasses());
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
            no_grants(),
            no_bypasses(),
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
        let serving = tokio::spawn(reply_over_limit(server, permit, no_grants(), no_bypasses()));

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

    const BYPASS_TOKEN: &str = "t0ken.A_b~c:d-e";

    /// The members of a bypass request of the 2.0 encoding.
    fn bypass_body(request_id: &str) -> serde_json::Value {
        serde_json::json!({
            "RequestId": request_id,
            "Operation": "Install",
            "Manager": "Winget",
            "Source": { "Name": "winget" },
            "Package": { "Id": "Git.Git", "Version": "2.45.1" },
            "Elevation": "NonElevated",
        })
    }

    /// The header section of a request of the 2.0 encoding that announces `body`, with one bypass token header for
    /// each of `tokens`.
    fn v2_header(method: &str, path: &str, content_type: &str, tokens: &[&str], body: &str) -> String {
        let token_headers: String = tokens
            .iter()
            .map(|token| format!("X-Devolutions-Bypass-Token: {token}\r\n"))
            .collect();

        format!(
            "{method} {path} HTTP/1.1\r\nHost: broker\r\nConnection: close\r\nContent-Type: {content_type}\r\n{token_headers}Content-Length: {}\r\n\r\n",
            body.len()
        )
    }

    /// The header section of a bypass request whose body is `body`.
    fn bypass_header(tokens: &[&str], body: &str) -> String {
        v2_header(
            "POST",
            "/v2/package-requests/execute-bypass",
            "application/json",
            tokens,
            body,
        )
    }

    fn bypass_request(tokens: &[&str], body: &str) -> String {
        format!("{}{body}", bypass_header(tokens, body))
    }

    /// Gives the broker `token` bound to the bypass request `body` and to the user of the test process, as
    /// Devolutions Agent does.
    fn give_bypass_token(state: &Arc<BrokerState>, token: &str, body: &serde_json::Value) {
        assert!(
            state
                .operations
                .give_bypass_token(state, token, body, current_user_sid()),
            "the broker holds the token"
        );
    }

    /// A broker that answers every client as one over a connection limit.
    struct OverLimit {
        pipe_name: String,
        bypasses: Arc<BypassAdmission>,
    }

    impl OverLimit {
        fn of(
            tag: &str,
            state: &Arc<BrokerState>,
            capture: fn(&NamedPipeServer) -> anyhow::Result<ConnectedClient>,
        ) -> Self {
            Self {
                pipe_name: unique_pipe_name(tag),
                bypasses: Arc::new(BypassAdmission::for_broker(Arc::clone(state), capture, Arc::default())),
            }
        }

        /// Connects a client, which the broker answers with the deadlines of the pipe server.
        async fn connect(&self) -> (tokio::net::windows::named_pipe::NamedPipeClient, JoinHandle<()>) {
            self.connect_within(BUSY_REPLY_DEADLINE, CONNECTION_DEADLINE).await
        }

        async fn connect_within(
            &self,
            busy_deadline: Duration,
            connection_deadline: Duration,
        ) -> (tokio::net::windows::named_pipe::NamedPipeClient, JoinHandle<()>) {
            let server = create_owned_test_instance(&self.pipe_name, false).expect("create pipe instance");
            let client = open_client(&self.pipe_name).expect("open client");
            server.connect().await.expect("accept client");
            let permit = Arc::new(Semaphore::new(1))
                .try_acquire_owned()
                .expect("busy reply slot");
            let serving = tokio::spawn(reply_over_limit_within(
                server,
                permit,
                no_grants(),
                Arc::clone(&self.bypasses),
                busy_deadline,
                connection_deadline,
            ));

            (client, serving)
        }

        /// Sends `request` on a connection of its own, and returns the whole response.
        async fn exchange(&self, request: &str) -> String {
            let (mut client, serving) = self.connect().await;
            let response = exchange(&mut client, request).await;
            serving.await.expect("serving task");

            response
        }

        /// Waits until the broker serves a connection for each of `count` bypass tokens.
        async fn serves(&self, count: usize) {
            wait_for_bypass_slots(&self.bypasses, count).await;
        }
    }

    async fn wait_for_bypass_slots(bypasses: &BypassAdmission, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while bypasses.claimed.lock().len() != count {
            assert!(
                Instant::now() < deadline,
                "the broker serves a connection for {count} bypass tokens"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn assert_error(response: &str, status: u16, code: &str, case: &str) {
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{case}: {response}"
        );
        let body = json_body(response);
        let mut members: Vec<&String> = body.as_object().expect("a JSON object").keys().collect();
        members.sort_unstable();
        assert_eq!(members, ["Code", "Message"], "{case}: {response}");
        assert_eq!(body["Code"], code, "{case}: {response}");
    }

    fn assert_started(response: &str) {
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(json_body(response)["OperationId"].is_string(), "{response}");
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_of_the_2_0_encoding_over_the_limit_is_broker_busy_unless_it_is_a_bypass_request_with_a_held_token()
     {
        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let broker = OverLimit::of("busy-v2", &state, capture_the_test_process);

        for (case, request) in [
            (
                "an endpoint that answers any client",
                "GET /v2/health HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "no endpoint",
                "GET /v2/unknown HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "a request that announces a body and sends none",
                v2_header(
                    "POST",
                    "/v2/package-requests/evaluate",
                    "application/json",
                    &[],
                    "sixteen bytes...",
                ),
            ),
            ("a bypass request without a token", bypass_request(&[], &body)),
            (
                "a bypass request with the held token in two headers",
                bypass_request(&[BYPASS_TOKEN, BYPASS_TOKEN], &body),
            ),
            (
                "a bypass request with a token the broker does not hold",
                bypass_request(&["t0ken.never-given"], &body),
            ),
            (
                "an execution request with the held token",
                format!(
                    "{}{body}",
                    v2_header(
                        "POST",
                        "/v2/package-requests/execute",
                        "application/json",
                        &[BYPASS_TOKEN],
                        &body
                    )
                ),
            ),
            (
                "another method on the path of a bypass request, with the held token",
                v2_header(
                    "GET",
                    "/v2/package-requests/execute-bypass",
                    "application/json",
                    &[BYPASS_TOKEN],
                    "",
                ),
            ),
        ] {
            let response = broker.exchange(&request).await;

            assert_error(&response, 503, "BrokerBusy", case);
        }

        // None of these replies used up the token, which still authorizes its request.
        let response = broker.exchange(&bypass_request(&[BYPASS_TOKEN], &body)).await;
        assert_started(&response);
    }

    // oracle: mutant answering in the 2.0 encoding a request over the limit whose path does not start with `/v2/`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_over_the_limit_whose_path_is_outside_the_2_0_prefix_gets_the_1_x_busy_reply() {
        let broker = OverLimit::of("busy-prefix", &broker_state(), capture_the_test_process);

        for path in ["/v1/health", "/v2", "/v20/health", "/V2/health", "/"] {
            let response = broker
                .exchange(&format!(
                    "GET {path} HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n"
                ))
                .await;

            assert!(response.starts_with("HTTP/1.1 503"), "{path}: {response}");
            // Every 1.x error names its kind, and no response of the 2.0 encoding has this member.
            assert_eq!(json_body(&response)["ResponseKind"], "ErrorResponse", "{path}");
        }
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bypass_request_over_the_limit_with_a_held_token_is_broker_busy_only_while_another_one_with_that_token_is_served()
     {
        const OTHER_TOKEN: &str = "another-t0ken";

        let state = broker_state();
        let body = bypass_body("request-1");
        let other_body = bypass_body("request-2");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        give_bypass_token(&state, OTHER_TOKEN, &other_body);
        let body = body.to_string();
        let other_body = other_body.to_string();
        let broker = OverLimit::of("bypass-token", &state, capture_the_test_process);

        // The broker serves the first request from its header on, and until its body has arrived.
        let (mut first, first_serving) = broker.connect().await;
        write_request(&mut first, &bypass_header(&[BYPASS_TOKEN], &body)).await;
        broker.serves(1).await;

        let busy = broker.exchange(&bypass_request(&[BYPASS_TOKEN], &body)).await;
        assert_error(&busy, 503, "BrokerBusy", "the same token");

        // A request with another token the broker holds is served meanwhile.
        let other = broker.exchange(&bypass_request(&[OTHER_TOKEN], &other_body)).await;
        assert_started(&other);

        // The busy reply left the token to the request the broker was serving.
        let served = exchange(&mut first, &body).await;
        assert_started(&served);
        first_serving.await.expect("serving task");
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bypass_request_over_the_limit_is_served_once_the_broker_serves_no_other_one_with_its_token() {
        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let broker = OverLimit::of("bypass-token-again", &state, capture_the_test_process);

        // A request that starts no operation does not use up its token.
        let refused = broker
            .exchange(&format!(
                "{}{body}",
                v2_header(
                    "POST",
                    "/v2/package-requests/execute-bypass",
                    "text/plain",
                    &[BYPASS_TOKEN],
                    &body
                )
            ))
            .await;
        assert_error(&refused, 415, "UnsupportedMediaType", "another media type");

        let served = broker.exchange(&bypass_request(&[BYPASS_TOKEN], &body)).await;
        assert_started(&served);
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_held_bypass_token_gets_a_connection_beyond_those_the_broker_allows() {
        let state = broker_state();
        let bypasses = Arc::new(BypassAdmission::for_broker(
            Arc::clone(&state),
            capture_the_test_process,
            Arc::default(),
        ));
        let pipe_name = unique_pipe_name("bypass-slots");
        // The broker reads the request of one client over the connection limit at a time.
        let (shutdown, mut dispatched, task) = spawn_accept_loop(&pipe_name, limits(1, 1));
        let admitted = open_client_when_listening(&pipe_name).await;
        let (admitted_server, admission) = next_dispatched(&mut dispatched).await;
        assert!(matches!(admission, Admission::Serve(_)));

        let mut clients = Vec::new();
        for index in 0..3 {
            let token = format!("t0ken-{index}");
            let body = bypass_body(&format!("request-{index}"));
            give_bypass_token(&state, &token, &body);
            let body = body.to_string();
            let mut client = open_client_when_listening(&pipe_name).await;
            let (server, admission) = next_dispatched(&mut dispatched).await;
            let Admission::Busy(permit) = admission else {
                panic!("a client over the connection limit is handed off as over the limit");
            };
            let serving = tokio::spawn(reply_over_limit(server, permit, no_grants(), Arc::clone(&bypasses)));
            // The broker serves the request until its body has arrived.
            write_request(&mut client, &bypass_header(&[&token], &body)).await;
            wait_for_bypass_slots(&bypasses, index + 1).await;
            clients.push((client, serving, body));
        }

        for (mut client, serving, body) in clients {
            let response = exchange(&mut client, &body).await;
            assert_started(&response);
            serving.await.expect("serving task");
        }
        drop((admitted, admitted_server, admission));
        shutdown.cancel();
        task.await.expect("accept loop task");
    }

    // oracle: mutant closing at the busy deadline a connection the broker serves for a bypass token
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_served_for_a_bypass_token_outlives_the_busy_deadline() {
        const BUSY_DEADLINE: Duration = Duration::from_millis(200);

        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let broker = OverLimit::of("bypass-deadline", &state, capture_the_test_process);

        let (mut client, serving) = broker.connect_within(BUSY_DEADLINE, Duration::from_secs(10)).await;
        write_request(&mut client, &bypass_header(&[BYPASS_TOKEN], &body)).await;
        broker.serves(1).await;

        // A client that connects later and sends nothing is closed at the busy deadline.
        let (_idle, idle_serving) = broker.connect_within(BUSY_DEADLINE, Duration::from_secs(10)).await;
        tokio::time::timeout(Duration::from_secs(3), idle_serving)
            .await
            .expect("the idle connection is closed at the busy deadline")
            .expect("serving task");

        let response = exchange(&mut client, &body).await;
        assert_started(&response);
        serving.await.expect("serving task");
    }

    fn capture_no_client(_server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
        anyhow::bail!("the test looks up neither the client process nor its user")
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §authentication
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bypass_request_over_the_limit_from_a_client_the_broker_does_not_authenticate_is_unauthenticated() {
        type Capture = fn(&NamedPipeServer) -> anyhow::Result<ConnectedClient>;

        let captures: [(&str, Capture); 2] = [
            (
                "a client whose process the broker does not identify",
                capture_no_process,
            ),
            ("a client the broker can look up nothing of", capture_no_client),
        ];

        for (case, capture) in captures {
            let state = broker_state();
            let body = bypass_body("request-1");
            give_bypass_token(&state, BYPASS_TOKEN, &body);
            let body = body.to_string();
            let broker = OverLimit::of("bypass-unauthenticated", &state, capture);

            let response = broker.exchange(&bypass_request(&[BYPASS_TOKEN], &body)).await;
            assert_error(&response, 401, "Unauthenticated", case);

            // `UnsupportedMediaType` comes before `Unauthenticated` in the order of the outcomes.
            let response = broker
                .exchange(&format!(
                    "{}{body}",
                    v2_header(
                        "POST",
                        "/v2/package-requests/execute-bypass",
                        "text/plain",
                        &[BYPASS_TOKEN],
                        &body
                    )
                ))
                .await;
            assert_error(&response, 415, "UnsupportedMediaType", case);
        }
    }

    static FIRST_CAPTURE_STARTED: AtomicBool = AtomicBool::new(false);
    static FIRST_CAPTURE_RELEASED: AtomicBool = AtomicBool::new(false);
    static FIRST_CAPTURE_RETURNED: AtomicBool = AtomicBool::new(false);

    /// Captures the test process, the first time only once `FIRST_CAPTURE_RELEASED` is set.
    fn capture_the_first_client_late(server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
        if !FIRST_CAPTURE_STARTED.swap(true, Ordering::SeqCst) {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !FIRST_CAPTURE_RELEASED.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            FIRST_CAPTURE_RETURNED.store(true, Ordering::SeqCst);
        }

        capture_the_test_process(server)
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bypass_request_over_the_limit_is_served_once_the_connection_that_carried_its_token_has_ended() {
        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let broker = OverLimit::of("bypass-left", &state, capture_the_first_client_late);

        // The first client leaves while the broker still looks up who it is.
        let (mut first, first_serving) = broker.connect().await;
        write_request(&mut first, &bypass_request(&[BYPASS_TOKEN], &body)).await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !FIRST_CAPTURE_STARTED.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the broker looks up the first client");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(first);
        tokio::time::timeout(Duration::from_secs(10), first_serving)
            .await
            .expect("the connection ends once its client has left")
            .expect("serving task");

        // The broker serves no request with the token now, although that lookup has not returned.
        let response = broker.exchange(&bypass_request(&[BYPASS_TOKEN], &body)).await;
        let lookup_had_returned = FIRST_CAPTURE_RETURNED.load(Ordering::SeqCst);
        FIRST_CAPTURE_RELEASED.store(true, Ordering::SeqCst);

        assert_started(&response);
        assert!(!lookup_had_returned, "the lookup of the first client was still pending");
    }

    // oracle: mutant leaving the capture of a client served for a bypass token blocked after its connection ended, which keeps its thread until the connection deadline
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_capture_of_a_client_served_for_a_bypass_token_ends_when_its_connection_does() {
        use std::io::Read as _;

        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let (reader, _writer) = anonymous_pipe();
        let (capturing_tx, mut capturing) = tokio::sync::mpsc::unbounded_channel();
        let (returned_tx, mut returned) = tokio::sync::mpsc::unbounded_channel();
        let broker = OverLimit {
            pipe_name: unique_pipe_name("bypass-capture-cancelled"),
            bypasses: Arc::new(BypassAdmission::new(
                move |request| crate::v2::routes::held_bypass_token(&state, request),
                // A capture that waits in synchronous I/O for as long as nothing cancels it.
                move |_server| {
                    capturing_tx.send(()).expect("the test holds the receiver");
                    let mut byte = [0u8; 1];
                    let read = (&reader).read(&mut byte).context("read the pipe");
                    returned_tx.send(()).expect("the test holds the receiver");
                    read.map(|_read| axum::Router::new())
                },
            )),
        };

        let (mut client, serving) = broker.connect().await;
        write_request(&mut client, &bypass_request(&[BYPASS_TOKEN], &body)).await;
        recv_within(&mut capturing, "the broker captures the client").await;
        drop(client);

        // The wait is shorter than the connection deadline, at which any capture ends.
        recv_within(&mut returned, "the capture ends once its connection has").await;
        serving.await.expect("serving task");
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bypass_request_over_the_per_user_limit_with_a_held_token_is_served() {
        let state = broker_state();
        let body = bypass_body("request-1");
        give_bypass_token(&state, BYPASS_TOKEN, &body);
        let body = body.to_string();
        let pipe_name = unique_pipe_name("bypass-per-user");
        let bypasses = Arc::new(BypassAdmission::for_broker(
            Arc::clone(&state),
            capture_the_test_process,
            Arc::default(),
        ));
        let busy_replies = Arc::new(Semaphore::new(1));
        let connection_permits = Arc::new(Semaphore::new(8));
        // The user of the test process may have one connection.
        let admission = Arc::new(UserAdmission::new(
            1,
            Arc::clone(&busy_replies),
            no_grants(),
            Arc::clone(&bypasses),
        ));
        let (served_tx, mut served) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let connect = async || {
            connect_admitted(
                &pipe_name,
                &admission,
                &connection_permits,
                served_tx.clone(),
                Arc::clone(&release),
            )
            .await
        };
        let (_admitted, admitted_task) = connect().await;
        recv_within(&mut served, "the first client of the user is served").await;

        // The broker serves the bypass request from its header on, and until its body has arrived.
        let (mut held, held_task) = connect().await;
        write_request(&mut held, &bypass_header(&[BYPASS_TOKEN], &body)).await;
        wait_for_bypass_slots(&bypasses, 1).await;
        // Its connection left the only busy reply slot to the next client over the limit.
        let (mut other, other_task) = connect().await;
        let busy = exchange(
            &mut other,
            "GET /v2/health HTTP/1.1\r\nHost: broker\r\nConnection: close\r\n\r\n",
        )
        .await;
        let response = exchange(&mut held, &body).await;

        assert_error(&busy, 503, "BrokerBusy", "another request over the per-user limit");
        assert_started(&response);

        other_task.await.expect("serving task");
        held_task.await.expect("serving task");
        release.add_permits(1);
        admitted_task.await.expect("serving task");
    }

    const HEALTH_REQUEST: &str = "GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    fn grant_request(grant: &str) -> String {
        format!(
            "POST /v1/package-operations/execute-grant HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{}: {grant}\r\nContent-Length: 0\r\n\r\n",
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

    fn no_grants() -> Arc<GrantAdmission> {
        Arc::new(GrantAdmission::new(
            MAX_CONCURRENT_GRANT_CONNECTIONS,
            |_| None,
            |_| anyhow::bail!("no grant is pending"),
        ))
    }

    fn no_bypasses() -> Arc<BypassAdmission> {
        Arc::new(BypassAdmission::new(
            |_| None,
            |_| anyhow::bail!("the broker holds no bypass token"),
        ))
    }

    fn issue_grant(store: &crate::remote_grant::RemoteGrantStore) -> String {
        let spec = crate::remote_grant::GrantSpec {
            operation: now_policy_api::Operation::Uninstall,
            manager: now_policy_api::ManagerName::Winget,
            source_name: String::new(),
            source_url: None,
            package_id: now_policy_api::PackageIdentifier("Contoso.Tools".to_owned()),
            version: None,
            scope: None,
            requested_elevation: now_policy_api::Elevation::Standard,
            target_sid: current_user_sid(),
            no_upgrade: false,
        };

        store.issue(spec).expect("issue grant").grant.expose_secret().to_owned()
    }

    async fn recv_within<T>(receiver: &mut tokio::sync::mpsc::UnboundedReceiver<T>, what: &str) -> T {
        tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .unwrap_or_else(|_| panic!("{what}"))
            .expect("the sender is alive")
    }

    /// A grant admission over `store` whose router reports each grant request it serves on the returned receiver,
    /// then holds it until the returned semaphore grants a permit.
    fn held_grant_admission(
        max_connections: usize,
        store: crate::remote_grant::RemoteGrantStore,
    ) -> (
        Arc<GrantAdmission>,
        tokio::sync::mpsc::UnboundedReceiver<()>,
        Arc<Semaphore>,
    ) {
        let (served_tx, served) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let admission = Arc::new(GrantAdmission::new(
            max_connections,
            move |grant| store.pending(grant),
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

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_grant_the_agent_can_run_at_once_is_served_while_one_user_holds_all_of_its_connections() {
        let pipe_name = unique_pipe_name("grant-per-user");
        let store = crate::remote_grant::RemoteGrantStore::new();
        let grants: Vec<_> = (0..MAX_CONCURRENT_GRANT_CONNECTIONS)
            .map(|_| issue_grant(&store))
            .collect();
        let (grant_admission, mut grant_served, release_grants) =
            held_grant_admission(MAX_CONCURRENT_GRANT_CONNECTIONS, store);
        let connection_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let admission = Arc::new(UserAdmission::new(
            MAX_CONCURRENT_CONNECTIONS_PER_USER,
            Arc::new(Semaphore::new(MAX_CONCURRENT_BUSY_REPLIES)),
            grant_admission,
            no_bypasses(),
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

        for grant in &grants {
            let (mut client, task) = connect_admitted(
                &pipe_name,
                &admission,
                &connection_permits,
                served_tx.clone(),
                Arc::clone(&release_local),
            )
            .await;
            write_request(&mut client, &grant_request(grant)).await;
            recv_within(&mut grant_served, "a client presenting a pending grant is served").await;
            held.push((client, task));
        }

        assert!(served.try_recv().is_err(), "no grant client is served as a local one");
        release_grants.add_permits(MAX_CONCURRENT_GRANT_CONNECTIONS);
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
    async fn every_grant_the_agent_can_run_at_once_is_served_while_local_connections_hold_every_slot() {
        let pipe_name = unique_pipe_name("grant-overall");
        let store = crate::remote_grant::RemoteGrantStore::new();
        let grants: Vec<_> = (0..MAX_CONCURRENT_GRANT_CONNECTIONS)
            .map(|_| issue_grant(&store))
            .collect();
        let (grant_admission, mut grant_served, release_grants) =
            held_grant_admission(MAX_CONCURRENT_GRANT_CONNECTIONS, store);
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

        let mut grant_clients = Vec::new();
        for grant in &grants {
            let mut client = open_client_when_listening(&pipe_name).await;
            let (server, admission) = next_dispatched(&mut dispatched).await;
            let Admission::Busy(permit) = admission else {
                panic!("a client over the connection limit is handed off as over the limit");
            };
            let serving = tokio::spawn(reply_over_limit(
                server,
                permit,
                Arc::clone(&grant_admission),
                no_bypasses(),
            ));
            write_request(&mut client, &grant_request(grant)).await;
            recv_within(&mut grant_served, "a client presenting a pending grant is served").await;
            grant_clients.push((client, serving));
        }

        release_grants.add_permits(MAX_CONCURRENT_GRANT_CONNECTIONS);
        for (mut client, serving) in grant_clients {
            let mut response = Vec::new();
            {
                use tokio::io::AsyncReadExt as _;
                client.read_to_end(&mut response).await.expect("read grant response");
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
    async fn a_client_over_the_per_user_limit_presenting_a_pending_grant_is_served() {
        use tokio::io::AsyncReadExt as _;

        const MAX_GRANT_CONNECTIONS: usize = 2;

        let pipe_name = unique_pipe_name("grant");
        let store = crate::remote_grant::RemoteGrantStore::new();
        let grants = [issue_grant(&store), issue_grant(&store), issue_grant(&store)];
        let (admission, mut grant_served, release_grant) = held_grant_admission(MAX_GRANT_CONNECTIONS, store);
        let busy_replies = Arc::new(Semaphore::new(1));
        let connection_permits = Arc::new(Semaphore::new(8));
        let admission = Arc::new(UserAdmission::new(
            1,
            Arc::clone(&busy_replies),
            admission,
            no_bypasses(),
        ));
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

        let start_grant = async |grant: &str| {
            use tokio::io::AsyncWriteExt as _;

            let (mut client, task) = connect().await;
            client
                .write_all(grant_request(grant).as_bytes())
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

        let first = start_grant(&grants[0]).await;
        recv_within(&mut grant_served, "a client presenting a pending grant is served").await;
        assert_eq!(
            busy_replies.available_permits(),
            1,
            "a served grant releases its busy reply slot"
        );

        // A grant holds one slot at a time, and only pending grants open one.
        busy(&grant_request(&grants[0])).await;
        busy(&grant_request(&"00".repeat(32))).await;
        busy(HEALTH_REQUEST).await;

        let second = start_grant(&grants[1]).await;
        recv_within(&mut grant_served, "another pending grant takes the other slot").await;
        busy(&grant_request(&grants[2])).await;

        release_grant.add_permits(2);
        for (mut client, task) in [first, second] {
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
                .await
                .expect("the grant response completes")
                .expect("read grant response");
            let response = String::from_utf8(response).expect("UTF-8 response");
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            assert!(response.ends_with("served"), "{response}");
            task.await.expect("the connection task does not panic");
        }

        // The finished connections released their grant slots.
        let (mut client, _task) = connect().await;
        release_grant.add_permits(1);
        let response = exchange(&mut client, &grant_request(&grants[2])).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            served.try_recv().is_err(),
            "no client over the limit is served as a local one"
        );
        release_local.add_permits(1);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §broker-grant-errors
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_broker_executes_a_pending_grant_over_the_limit_on_its_grant_route() {
        let state = Arc::new(BrokerState {
            policy_store: crate::policy_store::PolicyStore::for_tests(None),
            executor: Arc::new(crate::executor::DryRunExecutor),
            pipe_name: "test-pipe".to_owned(),
            tracker: crate::operation_tracker::OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache: Default::default(),
            remote_grants: crate::remote_grant::RemoteGrantStore::new(),
            agent_product_code: || Ok(None),
            agent_version: now_policy_api::v2::ServerVersion::parse("1.2.3").expect("a server version"),
            operations: Default::default(),
        });
        // The test process is the client, and its executable is not signed.
        let client = PipeClient::from_current_process().expect("capture the test process");
        let spec = crate::remote_grant::GrantSpec {
            operation: now_policy_api::Operation::Install,
            manager: now_policy_api::ManagerName::Winget,
            source_name: "winget".to_owned(),
            source_url: None,
            package_id: now_policy_api::PackageIdentifier("Contoso.Tools".to_owned()),
            version: None,
            scope: Some(now_policy_api::Scope::User),
            requested_elevation: now_policy_api::Elevation::Standard,
            target_sid: client.user_sid().clone(),
            no_upgrade: true,
        };
        let issued = state.remote_grants.issue(spec.clone()).expect("issue grant");
        let grant = issued.grant.expose_secret().to_owned();
        let body = serde_json::to_string(&now_policy_api::PackageRequest {
            request_kind: now_policy_api::PackageRequestKind,
            request_version: now_policy_api::API_VERSION_STR.into(),
            request_id: now_policy_api::ResourceId::from(issued.request_id.to_string().as_str()),
            created_at: chrono::Utc::now(),
            operation: spec.operation,
            manager: spec.manager,
            source: now_policy_api::RequestSource {
                name: spec.source_name.clone(),
                url: None,
            },
            package: now_policy_api::RequestPackage {
                id: spec.package_id.clone(),
                version: None,
                architecture: None,
                channel: None,
            },
            options: now_policy_api::RequestOptions {
                scope: spec.scope,
                interactive: false,
                skip_hash_check: false,
                pre_release: false,
                custom_install_location: None,
                custom_parameters: Vec::new(),
                pre_operation_command: None,
                post_operation_command: None,
                kill_before_operation: Vec::new(),
                uninstall_previous: false,
                no_upgrade: true,
            },
            client: now_policy_api::ClientContext {
                transport: now_policy_api::Transport::HttpNamedPipe,
                requested_elevation: spec.requested_elevation,
                effective_user: client.display_name().expect("resolve the test account"),
                client_executable_path: client.executable_path().to_string_lossy().into_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: true,
        })
        .expect("serialize request");
        let valid_request = format!(
            "POST /v1/package-operations/execute-grant HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json\r\n{}: {grant}\r\nContent-Length: {}\r\n\r\n{body}",
            now_policy_api::PACKAGE_GRANT_HEADER,
            body.len()
        );
        let grants = Arc::new(GrantAdmission::for_broker(Arc::clone(&state), |_server| {
            PipeClient::from_current_process()
        }));
        let pipe_name = unique_pipe_name("broker-grant");

        let mut responses = Vec::new();
        for request in [valid_request, grant_request(&"00".repeat(32))] {
            let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
            let mut client = open_client(&pipe_name).expect("open client");
            server.connect().await.expect("accept client");
            let permit = Arc::new(Semaphore::new(1))
                .try_acquire_owned()
                .expect("busy reply slot");
            let serving = tokio::spawn(reply_over_limit(server, permit, Arc::clone(&grants), no_bypasses()));
            responses.push(exchange(&mut client, &request).await);
            serving.await.expect("serving task");
        }

        assert!(responses[0].starts_with("HTTP/1.1 200"), "{}", responses[0]);
        assert!(state.remote_grants.pending(&grant).is_none(), "the grant is consumed");
        assert_ne!(
            state.remote_grants.outcome(&issued.grant, &issued.request_id),
            crate::remote_grant::OutcomeSummary::Unknown,
            "the grant's operation is recorded"
        );
        assert!(responses[1].starts_with("HTTP/1.1 503"), "{}", responses[1]);
    }

    // oracle: mutant releasing the grant slot when the connection is dropped while its identity is still captured
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_grant_slot_stays_taken_until_a_cancelled_capture_finishes() {
        let store = crate::remote_grant::RemoteGrantStore::new();
        let grant = issue_grant(&store);
        let (capturing_tx, mut capturing) = tokio::sync::mpsc::unbounded_channel();
        let (finish_tx, finish) = mpsc::channel::<()>();
        let finish = parking_lot::Mutex::new(finish);
        let grants = Arc::new(GrantAdmission::new(
            1,
            move |grant| store.pending(grant),
            move |_server| {
                capturing_tx.send(()).expect("the test holds the receiver");
                finish.lock().recv().expect("the test finishes the capture");
                Ok(axum::Router::new())
            },
        ));
        let pipe_name = unique_pipe_name("grant-cancel");
        let over_limit = async || {
            let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
            let client = open_client(&pipe_name).expect("open client");
            server.connect().await.expect("accept client");
            let permit = Arc::new(Semaphore::new(1))
                .try_acquire_owned()
                .expect("busy reply slot");
            (
                client,
                tokio::spawn(reply_over_limit(server, permit, Arc::clone(&grants), no_bypasses())),
            )
        };

        let (mut cancelled_client, cancelled) = over_limit().await;
        write_request(&mut cancelled_client, &grant_request(&grant)).await;
        recv_within(&mut capturing, "the client's identity is being captured").await;
        cancelled.abort();
        assert!(cancelled.await.expect_err("the connection is cancelled").is_cancelled());

        let (mut client, serving) = over_limit().await;
        let response = exchange(&mut client, &grant_request(&grant)).await;
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");
        serving.await.expect("serving task");

        finish_tx.send(()).expect("the capture is waiting");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !grants.claimed.lock().is_empty() {
            assert!(
                Instant::now() < deadline,
                "the slot is released once the capture finishes"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // oracle: mutant leaving a capture blocked in synchronous I/O past its deadline, which keeps its grant slot after the Agent gives up on the operation
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_capture_blocked_in_synchronous_io_ends_at_its_deadline() {
        use std::io::Read as _;

        let (mut reader, _writer) = anonymous_pipe();
        let deadline = Instant::now() + Duration::from_millis(200);
        let capture = spawn_interruptible_capture(deadline, move || {
            let mut byte = [0u8; 1];
            reader.read(&mut byte).context("read the pipe")
        });
        let result = tokio::time::timeout(Duration::from_secs(5), capture)
            .await
            .expect("the blocked capture ends at its deadline")
            .expect("the capture does not panic");

        assert!(result.is_err(), "the blocked read is cancelled: {result:?}");
        assert!(deadline <= Instant::now());
    }

    // oracle: mutant leaving the capture of a client whose connection ended blocked in synchronous I/O until its deadline, which keeps its thread
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_capture_blocked_in_synchronous_io_ends_when_it_is_cancelled() {
        use std::io::Read as _;

        let (mut reader, _writer) = anonymous_pipe();
        let deadline = Instant::now() + Duration::from_secs(60);
        let cancelled = CancellationToken::new();
        let capture = spawn_cancellable_capture(deadline, cancelled.clone(), move || {
            let mut byte = [0u8; 1];
            reader.read(&mut byte).context("read the pipe")
        });

        cancelled.cancel();
        let result = tokio::time::timeout(Duration::from_secs(5), capture)
            .await
            .expect("the blocked capture ends once it is cancelled")
            .expect("the capture does not panic");

        assert!(result.is_err(), "the blocked read is cancelled: {result:?}");
        assert!(Instant::now() < deadline);
    }

    /// The two ends of an anonymous pipe: one to read from, which blocks while the other one is open and writes
    /// nothing.
    fn anonymous_pipe() -> (std::fs::File, std::fs::File) {
        use std::os::windows::io::FromRawHandle as _;

        let mut read = windows::Win32::Foundation::HANDLE::default();
        let mut write = windows::Win32::Foundation::HANDLE::default();
        // SAFETY: Both output pointers are valid, and no security attributes are passed.
        unsafe { windows::Win32::System::Pipes::CreatePipe(&mut read, &mut write, None, 0) }
            .expect("create an anonymous pipe");
        // SAFETY: `CreatePipe` returned this new handle, which nothing else owns.
        let reader = unsafe { std::fs::File::from_raw_handle(read.0) };
        // SAFETY: `CreatePipe` returned this new handle, which nothing else owns.
        let writer = unsafe { std::fs::File::from_raw_handle(write.0) };

        (reader, writer)
    }

    // oracle: mutant leaving the client of a connection cut short connected until the capture of its identity ends
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_cut_short_during_capture_is_disconnected_before_the_capture_ends() {
        let store = crate::remote_grant::RemoteGrantStore::new();
        let grant = issue_grant(&store);
        let (capturing_tx, mut capturing) = tokio::sync::mpsc::unbounded_channel();
        let (finish_tx, finish) = mpsc::channel::<()>();
        let finish = parking_lot::Mutex::new(finish);
        let grants = Arc::new(GrantAdmission::new(
            1,
            move |grant| store.pending(grant),
            move |_server| {
                capturing_tx.send(()).expect("the test holds the receiver");
                finish.lock().recv().expect("the test finishes the capture");
                Ok(axum::Router::new())
            },
        ));
        let pipe_name = unique_pipe_name("grant-cut-short");
        let server = create_owned_test_instance(&pipe_name, false).expect("create pipe instance");
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("busy reply slot");
        let serving = tokio::spawn(reply_over_limit_within(
            server,
            permit,
            Arc::clone(&grants),
            no_bypasses(),
            Duration::from_millis(100),
            Duration::from_millis(300),
        ));

        write_request(&mut client, &grant_request(&grant)).await;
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

    // oracle: mutant closing an admitted grant connection at the busy deadline, or keeping a busy one past it
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_a_connection_without_a_grant_slot_closes_at_the_busy_deadline() {
        const BUSY_DEADLINE: Duration = Duration::from_millis(200);

        let store = crate::remote_grant::RemoteGrantStore::new();
        let grant = issue_grant(&store);
        let (grants, mut grant_served, release_grant) = held_grant_admission(1, store);
        let pipe_name = unique_pipe_name("grant-deadline");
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
                Arc::clone(&grants),
                no_bypasses(),
                BUSY_DEADLINE,
                Duration::from_secs(10),
            ));
            (client, serving)
        };

        let (mut granted, granted_serving) = over_limit().await;
        write_request(&mut granted, &grant_request(&grant)).await;
        recv_within(&mut grant_served, "the client presenting a pending grant is served").await;

        // A client that sends nothing is closed at the busy deadline, well before the request header timeout.
        let started = Instant::now();
        let (_idle, idle_serving) = over_limit().await;
        tokio::time::timeout(Duration::from_secs(3), idle_serving)
            .await
            .expect("the idle connection is closed at the busy deadline")
            .expect("serving task");
        assert!(BUSY_DEADLINE <= started.elapsed());

        release_grant.add_permits(1);
        let mut response = Vec::new();
        {
            use tokio::io::AsyncReadExt as _;
            granted.read_to_end(&mut response).await.expect("read grant response");
        }
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        granted_serving.await.expect("serving task");
    }

    fn lookup_fails(_server: &NamedPipeServer) -> anyhow::Result<Sid> {
        anyhow::bail!("injected user lookup failure")
    }

    fn capture_fails(_server: &NamedPipeServer) -> anyhow::Result<Sid> {
        anyhow::bail!("injected capture failure")
    }

    /// Counts the events at least as severe as a level that are emitted on the thread it is the default subscriber of.
    struct EventCounter {
        events: Arc<std::sync::atomic::AtomicUsize>,
        least_severe: tracing::Level,
    }

    impl EventCounter {
        fn of_warnings(events: Arc<std::sync::atomic::AtomicUsize>) -> Self {
            Self {
                events,
                least_severe: tracing::Level::WARN,
            }
        }

        /// Counts every event that a log at the level `INFO` holds.
        fn above_debug(events: Arc<std::sync::atomic::AtomicUsize>) -> Self {
            Self {
                events,
                least_severe: tracing::Level::INFO,
            }
        }
    }

    impl tracing::Subscriber for EventCounter {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            // A more severe level compares as the lesser one.
            if *event.metadata().level() <= self.least_severe {
                self.events.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    // oracle: mutant logging every rejected client, at either site, which lets a local flood of failing connections fill the log
    #[tokio::test]
    async fn rejections_of_clients_whose_user_or_identity_cannot_be_captured_are_rate_limited_in_the_log() {
        let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _subscriber = tracing::subscriber::set_default(EventCounter::of_warnings(Arc::clone(&warnings)));
        let pipe_name = unique_pipe_name("unauthenticated");
        let connection_permits = Arc::new(Semaphore::new(1));
        let admission = UserAdmission::new(1, Arc::new(Semaphore::new(1)), no_grants(), no_bypasses());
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

    // oracle: mutant logging every client whose process the broker fails to identify, where it identifies them or where it serves them, or logging its connection and its disconnection at `INFO`, which lets a local flood of such connections fill the log
    #[tokio::test]
    async fn clients_whose_process_is_not_identified_are_rate_limited_in_the_log() {
        static EVENTS: std::sync::LazyLock<Arc<std::sync::atomic::AtomicUsize>> =
            std::sync::LazyLock::new(Arc::default);

        /// Identifies no client process, like [`capture_no_process`], and counts the events of the capture.
        ///
        /// The capture runs on another thread than the test, where the subscriber of the test counts nothing.
        fn capture(server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
            let _subscriber = tracing::subscriber::set_default(EventCounter::above_debug(Arc::clone(&EVENTS)));
            capture_no_process(server)
        }

        let _subscriber = tracing::subscriber::set_default(EventCounter::above_debug(Arc::clone(&EVENTS)));
        let unidentified = Arc::new(UnidentifiedClientLog::default());

        for tag in ["unidentified-first", "unidentified-second"] {
            let health = exchange_reporting(
                tag,
                capture,
                "GET /v2/health HTTP/1.1\r\nHost: broker\r\n\r\n",
                Arc::clone(&unidentified),
            )
            .await;

            assert!(health.starts_with("HTTP/1.1 200"), "the client is served: {health}");
        }

        // The lines of each connection are below `INFO`, so the warning for the first client is the only event counted.
        assert_eq!(
            EVENTS.load(Ordering::SeqCst),
            1,
            "only the first of the clients is logged"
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

    /// A broker without a policy that authenticates the test process.
    fn broker_state() -> Arc<BrokerState> {
        Arc::new(BrokerState {
            policy_store: crate::policy_store::PolicyStore::for_tests(None),
            executor: Arc::new(crate::executor::DryRunExecutor),
            pipe_name: "test-pipe".to_owned(),
            tracker: crate::operation_tracker::OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache: Default::default(),
            remote_grants: crate::remote_grant::RemoteGrantStore::new(),
            agent_product_code: || Ok(None),
            agent_version: now_policy_api::v2::ServerVersion::parse("1.2.3").expect("a server version"),
            operations: Default::default(),
        })
    }

    fn capture_the_test_process(server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
        ConnectedClient::capture(server, |_server| PipeClient::from_current_process())
    }

    fn capture_no_process(server: &NamedPipeServer) -> anyhow::Result<ConnectedClient> {
        ConnectedClient::capture(server, |_server| anyhow::bail!("the test identifies no client process"))
    }

    /// Connects a client, admits and serves it like the pipe server does with `capture` as the identity capture,
    /// and returns what the client reads once it wrote `request`, up to the end of the connection.
    async fn exchange_captured(
        tag: &str,
        capture: fn(&NamedPipeServer) -> anyhow::Result<ConnectedClient>,
        request: &str,
    ) -> String {
        exchange_reporting(tag, capture, request, Arc::default()).await
    }

    /// Exchanges `request` like [`exchange_captured`], with a broker that reports to `unidentified` the clients
    /// whose process it fails to identify.
    async fn exchange_reporting(
        tag: &str,
        capture: fn(&NamedPipeServer) -> anyhow::Result<ConnectedClient>,
        request: &str,
        unidentified: Arc<UnidentifiedClientLog>,
    ) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let pipe_name = unique_pipe_name(tag);
        let connection_permits = Arc::new(Semaphore::new(1));
        let admission = UserAdmission::new(1, Arc::new(Semaphore::new(1)), no_grants(), no_bypasses());
        let server = create_owned_test_instance(&pipe_name, true).expect("create pipe instance");
        let mut client = open_client(&pipe_name).expect("open client");
        server.connect().await.expect("accept client");
        let permit = Arc::clone(&connection_permits)
            .try_acquire_owned()
            .expect("connection slot");
        let state = broker_state();
        let serving = tokio::spawn(async move {
            admission
                .serve(
                    server,
                    permit,
                    connected_pipe_client_user_sid,
                    capture,
                    ConnectedClient::user_sid,
                    |server, client| serve_client(state, server, client, &unidentified),
                )
                .await;
        });

        client.write_all(request.as_bytes()).await.expect("write request");
        let mut response = Vec::new();
        // The end of a pipe whose server closed reads as an error or as the end of the stream.
        let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the connection is closed promptly");
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .expect("the serving task ends")
            .expect("the serving task does not panic");

        String::from_utf8(response).expect("UTF-8 response")
    }

    fn json_body(response: &str) -> serde_json::Value {
        let body = response.split_once("\r\n\r\n").expect("response body").1;
        serde_json::from_str(body).expect("JSON response body")
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_whose_process_is_not_identified_is_answered_as_one_the_broker_does_not_authenticate() {
        let health = exchange_captured(
            "unidentified-health",
            capture_no_process,
            "GET /v2/health HTTP/1.1\r\nHost: broker\r\n\r\n",
        )
        .await;
        let capabilities = exchange_captured(
            "unidentified-capabilities",
            capture_no_process,
            "GET /v2/capabilities HTTP/1.1\r\nHost: broker\r\n\r\n",
        )
        .await;

        assert!(health.starts_with("HTTP/1.1 200"), "{health}");
        assert_eq!(json_body(&health), serde_json::json!({ "Status": "Paused" }));
        assert!(capabilities.starts_with("HTTP/1.1 401"), "{capabilities}");
        assert_eq!(json_body(&capabilities)["Code"], "Unauthenticated", "{capabilities}");
    }

    // oracle: mutant sending a response to a 1.x request of a client whose process is not identified, which no 1.x route serves
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_whose_process_is_not_identified_gets_no_response_to_a_1_x_request() {
        let response = exchange_captured(
            "unidentified-v1",
            capture_no_process,
            "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;

        assert_eq!(response, "");
    }

    // oracle: mutant serving a client whose process is identified as one whose process is not, so that no request of its is authenticated
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_whose_process_is_identified_is_served_as_that_process() {
        let v1_health = exchange_captured(
            "identified-v1",
            capture_the_test_process,
            "GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        let capabilities = exchange_captured(
            "identified-capabilities",
            capture_the_test_process,
            "GET /v2/capabilities HTTP/1.1\r\nHost: broker\r\n\r\n",
        )
        .await;

        assert!(v1_health.starts_with("HTTP/1.1 200"), "{v1_health}");
        assert!(capabilities.starts_with("HTTP/1.1 200"), "{capabilities}");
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
