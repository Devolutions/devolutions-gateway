//! Handles device-management requests for UniGetUI discovery, package inventory and software catalogs.

#[cfg(windows)]
mod catalog;
mod context;
#[cfg(windows)]
mod operation;
#[cfg(any(windows, test))]
mod operation_journal;
#[cfg(windows)]
mod ownership;
#[cfg(any(windows, test))]
mod rescan;
#[cfg(any(windows, test))]
mod unigetui;
#[cfg(any(windows, test))]
mod user_registry;

#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

use agent_channel_client::Reporter;
#[cfg(any(windows, test))]
use agent_channel_proto::UniGetUiInstance;
use agent_channel_proto::device_management_report::Report;
use agent_channel_proto::device_management_request::Request;
use agent_channel_proto::{
    CatalogSyncResult, DeviceManagementReport, DeviceManagementRequest, InstalledPackage, InventoryReport,
    InventoryUnavailable, InventoryUnavailableReason, PackageManager, PackageOperationRequest, PackageOperationResult,
    PackageOperationStatus, PackageSource, UniGetUiInstances, UniGetUiInstancesUnavailable,
    UniGetUiInstancesUnavailableReason,
};
use anyhow::Context as _;
pub(crate) use context::DeviceManagementContext;
use prost::Message as _;
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use uuid::Uuid;

/// The Hello capability that tells Devolutions Server that this agent handles device management requests.
pub const CAPABILITY: &str = "device_management";

/// Largest encoded inventory part. The channel rejects an envelope over 64 KiB.
const MAX_INVENTORY_PART_BYTES: usize = 60_000;
const MAX_CHANNEL_ENVELOPE_BYTES: usize = 65_536;

#[derive(Debug, Clone)]
struct Snapshot {
    packages: Vec<InstalledPackage>,
    managers: Vec<PackageManager>,
    sources: Vec<PackageSource>,
}

/// Longest wait for the ownership checks of one inventory reply.
#[cfg(windows)]
const OWNERSHIP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Most ownership workers that may run at once, including workers whose request already timed out.
#[cfg(windows)]
const MAX_OWNERSHIP_WORKERS: usize = 4;

#[cfg(windows)]
static OWNERSHIP_WORKERS: Semaphore = Semaphore::const_new(MAX_OWNERSHIP_WORKERS);

/// Maximum number of concurrent workers for each class of device-management request.
const MAX_CONCURRENT_REQUESTS: usize = 8;
// UNTESTED: The non-operation request cap prevents their workers from growing without bound.
// Check that permits stay held for each worker's lifetime when changing dispatch.

// Each package-operation worker causes at most one concurrent Broker execution pipe connection presenting its grant.
#[cfg(windows)]
const _: () = assert!(
    MAX_CONCURRENT_REQUESTS <= now_package_broker::pipe::MAX_CONCURRENT_GRANT_CONNECTIONS,
    "the Broker could refuse concurrent package operations as busy"
);

pub(crate) fn has_unrecorded_malformed_operation_id(
    context: &DeviceManagementContext,
    request: &DeviceManagementRequest,
) -> bool {
    let Some(Request::PackageOperation(operation)) = &request.request else {
        return false;
    };
    let id = operation.operation_id.as_str();
    #[cfg(windows)]
    // A refused journal cannot prove that an ID was never recorded.
    if !id.is_empty()
        && context
            .journal()
            .is_none_or(|journal| journal.is_unavailable() || journal.may_contain(id))
    {
        return false;
    }
    #[cfg(not(windows))]
    let _ = context;
    parse_canonical_uuid(id).is_none()
}

/// Parses a UUID written in its lowercase hyphenated form, the only form the channel accepts.
///
/// `Uuid::parse_str` also accepts uppercase, simple, braced and URN forms, which the channel treats as malformed.
fn parse_canonical_uuid(value: &str) -> Option<Uuid> {
    Uuid::try_parse(value)
        .ok()
        .filter(|uuid| *uuid.hyphenated().encode_lower(&mut Uuid::encode_buffer()) == *value)
}

pub(crate) struct ChannelReporter {
    pub reporter: Reporter,
    #[cfg(windows)]
    pub journal_full_warned: Arc<AtomicBool>,
}

/// Serves one device management request, answering the request message `id` through `reporter`.
pub(crate) fn handle(
    context: DeviceManagementContext,
    _identity_id: Uuid,
    authority_id: Uuid,
    id: String,
    request: DeviceManagementRequest,
    channel_reporter: ChannelReporter,
    shutdown: watch::Receiver<bool>,
) {
    let ChannelReporter {
        reporter,
        #[cfg(windows)]
        journal_full_warned,
    } = channel_reporter;
    let Some(request) = request.request else {
        debug!(%id, "Device management request without content");
        return;
    };

    #[cfg(windows)]
    let request = match request {
        Request::PackageOperation(request) => {
            if !*shutdown.borrow() {
                dispatch_package_operation(context, authority_id, id, request, reporter, journal_full_warned);
            }
            return;
        }
        request => request,
    };

    let Some(permit) = request_permit() else {
        warn!(%id, "Device-management request limit reached");
        reject_busy_request(&id, request, |correlation_id, report| {
            reporter.send(correlation_id, report);
        });
        return;
    };

    tokio::spawn(async move {
        let _permit = permit;
        if *shutdown.borrow() {
            return;
        }
        let settles_through_shutdown = settles_through_shutdown(&request);
        #[cfg(windows)]
        let catalog_shutdown = shutdown.clone();
        let processing = async move {
            match request {
                Request::SyncInventory(request) => {
                    send_inventory(&context, &id, &request, |correlation_id, report| {
                        reporter.send(correlation_id, report);
                    })
                    .await;
                }
                Request::DiscoverUnigetuiInstances(_) => send_instances(&context, &reporter, &id).await,
                Request::PackageOperation(request) => {
                    #[cfg(windows)]
                    dispatch_package_operation(context, authority_id, id, request, reporter, journal_full_warned);
                    #[cfg(not(windows))]
                    {
                        let result = run_package_operation(&context, authority_id, request).await;
                        send_operation_result(&id, result, &mut |correlation_id, report| {
                            reporter.send(correlation_id, report);
                        });
                    }
                }
                Request::CatalogSync(request) => {
                    // UNTESTED: revisions are kept for the sending authority, so this passes `authority_id`, never the
                    // receiving identity, whose successor would otherwise accept a stale request the outgoing one left
                    // queued.
                    // Tests call `catalog::sync` directly; when changing this, keep the authority's ID here.
                    #[cfg(windows)]
                    let response = sync_catalog(authority_id, request, catalog_shutdown).await;
                    #[cfg(not(windows))]
                    let response = catalog_unavailable_report(request.revision);
                    reporter.send(Some(id), response);
                }
            }
        };
        finish_request(settles_through_shutdown, processing, shutdown).await;
    });
}

/// Reports whether a request runs to its end once started, even when its identity's workers are shutting down.
///
/// A package operation must settle its journal entry, and a catalog synchronization runs a blocking job that dropping its
/// future would not stop, so its worker permit is held until that job ends.
fn settles_through_shutdown(request: &Request) -> bool {
    matches!(request, Request::PackageOperation(_) | Request::CatalogSync(_))
}

async fn finish_request(
    settles_through_shutdown: bool,
    processing: impl Future<Output = ()>,
    mut shutdown: watch::Receiver<bool>,
) {
    if settles_through_shutdown {
        processing.await;
    } else {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {}
            () = processing => {},
        }
    }
}

fn reject_busy_request(id: &str, request: Request, mut send: impl FnMut(Option<String>, DeviceManagementReport)) {
    let error = "device-management request capacity reached".to_owned();
    let response = match request {
        Request::PackageOperation(request) => Some(package_operation_report(PackageOperationResult {
            operation_id: request.operation_id,
            success: false,
            error,
            status: PackageOperationStatus::Unknown.into(),
            execution_started: None,
        })),
        Request::CatalogSync(request) => Some(report(Report::CatalogSyncResult(CatalogSyncResult {
            revision: request.revision,
            ok: false,
            error,
        }))),
        Request::SyncInventory(request) => {
            send_bounded_report(
                id,
                inventory_unavailable_report(
                    &request.target_user_uuid,
                    &request.registry_epoch,
                    InventoryUnavailableReason::Busy,
                ),
                &mut send,
            );
            return;
        }
        Request::DiscoverUnigetuiInstances(_) => {
            Some(instances_unavailable_report(UniGetUiInstancesUnavailableReason::Busy))
        }
    };
    if let Some(report) = response {
        send(Some(id.to_owned()), report);
    }
}

fn request_permit() -> Option<SemaphorePermit<'static>> {
    static REQUEST_PERMITS: Semaphore = Semaphore::const_new(MAX_CONCURRENT_REQUESTS);
    REQUEST_PERMITS.try_acquire().ok()
}

fn report(report: Report) -> DeviceManagementReport {
    DeviceManagementReport { report: Some(report) }
}

/// Applies a catalog synchronization, and reports whether the catalog is left as it asks.
///
/// Dropping the returned future doesn't stop a synchronization already started, so it is cancelled once `shutdown`
/// says the identity's workers are stopping, before it changes anything.
#[cfg(windows)]
async fn sync_catalog(
    authority_id: Uuid,
    request: agent_channel_proto::CatalogSync,
    shutdown: watch::Receiver<bool>,
) -> DeviceManagementReport {
    let revision = request.revision;
    let applied = tokio::task::spawn_blocking(move || {
        let locations = catalog::Locations::system()?;
        catalog::sync(&locations, &catalog::Rules::system(), authority_id, request, &|| {
            *shutdown.borrow()
        })
    })
    .await
    .context("software catalog synchronization task failed")
    .and_then(|applied| applied);
    catalog_report(revision, applied)
}

/// Reports `applied`, the outcome of synchronizing `revision`, as the result that tells the authority whether to retry.
#[cfg(any(windows, test))]
fn catalog_report(revision: i64, applied: anyhow::Result<()>) -> DeviceManagementReport {
    let (ok, error) = match applied {
        Ok(()) => {
            debug!(revision, "Applied software catalog");
            (true, String::new())
        }
        Err(error) => {
            let error = format!("{error:#}");
            warn!(revision, %error, "Software catalog synchronization failed");
            (false, error)
        }
    };
    report(Report::CatalogSyncResult(CatalogSyncResult { revision, ok, error }))
}

#[cfg(not(windows))]
fn catalog_unavailable_report(revision: i64) -> DeviceManagementReport {
    report(Report::CatalogSyncResult(CatalogSyncResult {
        revision,
        ok: false,
        error: "software catalog synchronization is unavailable".to_owned(),
    }))
}

fn package_operation_report(result: PackageOperationResult) -> DeviceManagementReport {
    let report = if result.status == i32::from(PackageOperationStatus::Unknown) {
        Report::PackageOperationUnknown(result)
    } else {
        Report::PackageOperationResult(result)
    };
    DeviceManagementReport { report: Some(report) }
}

fn inventory_unavailable_report(
    target_user_uuid: &str,
    registry_epoch: &str,
    reason: InventoryUnavailableReason,
) -> DeviceManagementReport {
    report(Report::InventoryUnavailable(InventoryUnavailable {
        target_user_uuid: target_user_uuid.to_owned(),
        registry_epoch: registry_epoch.to_owned(),
        reason: reason.into(),
    }))
}

fn instances_unavailable_report(reason: UniGetUiInstancesUnavailableReason) -> DeviceManagementReport {
    report(Report::UnigetuiInstancesUnavailable(UniGetUiInstancesUnavailable {
        reason: reason.into(),
    }))
}

/// Sends `report` only when its whole envelope, including the outer ID and correlation, fits the channel limit.
///
/// Returns whether the report was sent.
fn send_bounded_report(
    correlation_id: &str,
    report: DeviceManagementReport,
    send: &mut impl FnMut(Option<String>, DeviceManagementReport),
) -> bool {
    // The reporter assigns a hyphenated UUID, which encodes to the same length as the nil UUID.
    let envelope = agent_channel_proto::AgentMessage {
        id: Uuid::nil().to_string(),
        correlation_id: Some(correlation_id.to_owned()),
        payload: Some(agent_channel_proto::agent_message::Payload::DeviceManagement(
            report.clone(),
        )),
    };
    if MAX_CHANNEL_ENVELOPE_BYTES < envelope.encoded_len() {
        // UNTESTED: The warning explains why the Authority will receive no report.
        // The size tests don't capture logs; retain the warning when changing this path.
        warn!(
            correlation_id,
            "Cannot send device-management report because it exceeds the channel envelope limit"
        );
        return false;
    }
    send(Some(correlation_id.to_owned()), report);
    true
}

/// Sends an operation result, leaving it unanswered when a recorded ID outside the UUID form makes it too large.
fn send_operation_result(
    correlation_id: &str,
    result: PackageOperationResult,
    send: &mut impl FnMut(Option<String>, DeviceManagementReport),
) {
    send_bounded_report(correlation_id, package_operation_report(result), send);
}

/// Sends the inventory in parts that each fit in one channel envelope.
async fn send_inventory(
    context: &DeviceManagementContext,
    correlation_id: &str,
    request: &agent_channel_proto::SyncInventory,
    mut send: impl FnMut(Option<String>, DeviceManagementReport),
) {
    let inventory = match collect_inventory(context, request).await {
        Ok(inventory) => inventory,
        Err(error) => {
            warn!(
                correlation_id,
                error = format!("{error:#}"),
                "UniGetUI inventory is unavailable"
            );
            send_bounded_report(
                correlation_id,
                inventory_unavailable_report(
                    &request.target_user_uuid,
                    &request.registry_epoch,
                    InventoryUnavailableReason::SafeEndpointUnavailable,
                ),
                &mut send,
            );
            return;
        }
    };

    let parts = match inventory_parts(inventory, &request.target_user_uuid, &request.registry_epoch) {
        Ok(parts) => parts,
        Err(error) => {
            warn!(
                correlation_id,
                error = format!("{error:#}"),
                "Failed to paginate UniGetUI inventory"
            );
            send_bounded_report(
                correlation_id,
                inventory_unavailable_report(
                    &request.target_user_uuid,
                    &request.registry_epoch,
                    InventoryUnavailableReason::CollectionFailed,
                ),
                &mut send,
            );
            return;
        }
    };
    for part in parts {
        send_bounded_report(correlation_id, report(Report::Inventory(part)), &mut send);
    }
}

async fn send_instances(context: &DeviceManagementContext, reporter: &Reporter, correlation_id: &str) {
    report_instances(
        correlation_id,
        collect_instances(context).await,
        |correlation_id, report| {
            reporter.send(correlation_id, report);
        },
    );
}

/// Reports a complete discovery as one bounded list, and anything else as unavailable.
fn report_instances(
    correlation_id: &str,
    instances: anyhow::Result<UniGetUiInstances>,
    mut send: impl FnMut(Option<String>, DeviceManagementReport),
) {
    let reason = match instances {
        Ok(instances) => {
            let list = report(Report::UnigetuiInstances(instances));
            if send_bounded_report(correlation_id, list, &mut send) {
                return;
            }
            UniGetUiInstancesUnavailableReason::TooLarge
        }
        Err(error) => {
            warn!(
                correlation_id,
                error = format!("{error:#}"),
                "UniGetUI discovery is unavailable"
            );
            UniGetUiInstancesUnavailableReason::CollectionFailed
        }
    };
    send_bounded_report(correlation_id, instances_unavailable_report(reason), &mut send);
}

fn inventory_parts(
    inventory: Snapshot,
    target_user_uuid: &str,
    registry_epoch: &str,
) -> anyhow::Result<Vec<InventoryReport>> {
    let report_id = Uuid::new_v4().to_string();
    let mut parts = Vec::new();
    // Reserve the largest page header, including the final-page flag, before assigning indexes.
    let mut current = InventoryReport {
        report_id: report_id.clone(),
        last: true,
        packages: Vec::new(),
        managers: inventory.managers,
        sources: inventory.sources,
        target_user_uuid: target_user_uuid.to_owned(),
        registry_epoch: registry_epoch.to_owned(),
        page_index: u32::MAX,
        page_count: u32::MAX,
    };

    if MAX_INVENTORY_PART_BYTES < current.encoded_len() {
        anyhow::bail!("inventory metadata exceeds the channel payload limit");
    }

    for package in inventory.packages {
        // A package within the size limit needs at most four bytes for its tag and length.
        let package_len = package.encoded_len() + 4;
        if MAX_INVENTORY_PART_BYTES < package_len {
            anyhow::bail!("package exceeds the inventory part size limit");
        }
        if MAX_INVENTORY_PART_BYTES < current.encoded_len() + package_len {
            let next = InventoryReport {
                report_id: report_id.clone(),
                last: true,
                packages: Vec::new(),
                managers: Vec::new(),
                sources: Vec::new(),
                target_user_uuid: target_user_uuid.to_owned(),
                registry_epoch: registry_epoch.to_owned(),
                page_index: u32::MAX,
                page_count: u32::MAX,
            };
            parts.push(std::mem::replace(&mut current, next));
        }
        current.packages.push(package);
    }

    parts.push(current);
    let page_count = u32::try_from(parts.len()).context("too many inventory pages")?;
    for (page_index, part) in (0..page_count).zip(&mut parts) {
        part.page_index = page_index;
        part.page_count = page_count;
        part.last = page_index + 1 == page_count;
        anyhow::ensure!(
            part.encoded_len() <= MAX_INVENTORY_PART_BYTES,
            "inventory page exceeds the channel payload limit"
        );
    }
    Ok(parts)
}

#[cfg(windows)]
async fn collect_instances(context: &DeviceManagementContext) -> anyhow::Result<UniGetUiInstances> {
    let registration = context
        .registration()
        .cloned()
        .context("UniGetUI registration is unavailable")?;
    let users = context.users().cloned().context("user registry is unavailable")?;
    tokio::task::spawn_blocking(move || {
        let instances = registration
            .snapshot()?
            .into_iter()
            .map(|endpoint| {
                let sid = user_registry::UserSid::parse(&endpoint.user_sid().to_string())?;
                let user_uuid = users.get_or_create(&sid)?.as_uuid().to_string();
                Ok(UniGetUiInstance {
                    user_uuid,
                    session_id: endpoint.session_id(),
                    display_name: endpoint.display_name().unwrap_or_default().to_owned(),
                    signature_verified: true,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(UniGetUiInstances {
            instances,
            registry_epoch: users.epoch().to_string(),
        })
    })
    .await
    .context("UniGetUI discovery worker failed")?
}

#[cfg(not(windows))]
async fn collect_instances(_context: &DeviceManagementContext) -> anyhow::Result<UniGetUiInstances> {
    anyhow::bail!("UniGetUI registration is only supported on Windows")
}

#[cfg(windows)]
async fn resolve_target(
    context: &DeviceManagementContext,
    target_user_uuid: &str,
    registry_epoch: &str,
) -> anyhow::Result<now_package_broker::registration::RegisteredEndpoint> {
    let target = parse_canonical_uuid(target_user_uuid).context("invalid target user UUID")?;
    anyhow::ensure!(!target.is_nil(), "target user UUID is nil");
    let epoch = parse_canonical_uuid(registry_epoch).context("invalid registry epoch")?;
    let registration = context
        .registration()
        .cloned()
        .context("UniGetUI registration is unavailable")?;
    let users = context.users().cloned().context("user registry is unavailable")?;
    tokio::task::spawn_blocking(move || {
        anyhow::ensure!(epoch == users.epoch(), "registry epoch does not match");
        let sid = users
            .resolve(user_registry::UserId::from_uuid(target))
            .context("unknown target user UUID")?;
        registration
            .snapshot()?
            .into_iter()
            .find(|endpoint| endpoint.user_sid().to_string() == sid.as_str())
            .context("no live UniGetUI instance belongs to the target user")
    })
    .await
    .context("UniGetUI target resolution worker failed")?
}

#[cfg(windows)]
async fn collect_inventory(
    context: &DeviceManagementContext,
    request: &agent_channel_proto::SyncInventory,
) -> anyhow::Result<Snapshot> {
    anyhow::ensure!(context.remote_inventory_enabled(), "remote inventory is disabled");
    let endpoint = resolve_target(context, &request.target_user_uuid, &request.registry_epoch).await?;
    let snapshot = endpoint
        .request("GetInventorySnapshot", serde_json::json!({}))
        .await
        .context("safe UniGetUI inventory snapshot is unavailable")?;
    // UNTESTED: `parse_evidence` and `parse_snapshot` both keep the order of `installedPackages`, so each row's evidence lines up with that row; a parser that reorders or drops rows without changing the count would attach one row's installation to another.
    // Tests cover each parser alone; check that neither sorts or filters rows when changing either.
    let evidence = ownership::parse_evidence(&snapshot);
    let snapshot = unigetui::parse_snapshot(snapshot)?;

    // UNTESTED: Every inventory reply passes through the ownership proof, and a row keeps the unknown scope `parse_snapshot` gave it unless the proof replaces it.
    // Tests reach neither UniGetUI nor the registry here; check that no other path builds an inventory reply when changing this function.
    let user_sid = endpoint.user_sid().clone();
    let session_id = endpoint.session_id();
    let unproven = snapshot.clone();
    // UNTESTED: An install folder behind a link to an unresponsive share can stall a worker past the request, so at most `MAX_OWNERSHIP_WORKERS` workers run at once, a worker starts no folder lookup once the timeout has passed, and a reply that finds no worker free or waits too long reports every row as unknown.
    // Check that a worker keeps its slot until it exits and that the timeout still bounds the request when changing this function.
    let Ok(slot) = OWNERSHIP_WORKERS.try_acquire() else {
        warn!("Too many ownership checks are still running; every package reports an unknown scope");
        return Ok(unproven);
    };
    let deadline = std::time::Instant::now() + OWNERSHIP_TIMEOUT;
    let classified = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut snapshot = snapshot;
        ownership::classify_device_rows(&user_sid, session_id, deadline, &mut snapshot.packages, &evidence);
        // Rows checked after the deadline were skipped, so a later row could have shared an installation with a proven one.
        (std::time::Instant::now() < deadline).then_some(snapshot)
    });
    match tokio::time::timeout(OWNERSHIP_TIMEOUT, classified).await {
        Ok(Ok(Some(classified))) => Ok(classified),
        Ok(Ok(None)) | Err(_) => {
            warn!("Ownership checks timed out; every package reports an unknown scope");
            Ok(unproven)
        }
        Ok(Err(error)) => Err(error).context("ownership worker failed"),
    }
}

#[cfg(not(windows))]
async fn collect_inventory(
    _context: &DeviceManagementContext,
    _request: &agent_channel_proto::SyncInventory,
) -> anyhow::Result<Snapshot> {
    anyhow::bail!("UniGetUI inventory is only supported on Windows")
}

#[cfg(windows)]
fn dispatch_package_operation(
    context: DeviceManagementContext,
    authority_id: Uuid,
    id: String,
    request: PackageOperationRequest,
    reporter: Reporter,
    journal_full_warned: Arc<AtomicBool>,
) {
    operation::submit(
        context,
        authority_id,
        request,
        Box::new(move |result| {
            if result.error == operation::JOURNAL_FULL_ERROR && !journal_full_warned.swap(true, Ordering::Relaxed) {
                warn!("Package operation journal is full; nothing was started");
            }
            send_operation_result(&id, result, &mut |correlation_id, report| {
                reporter.send(correlation_id, report);
            });
        }),
    );
}

#[cfg(not(windows))]
async fn run_package_operation(
    _context: &DeviceManagementContext,
    _authority_id: Uuid,
    request: PackageOperationRequest,
) -> PackageOperationResult {
    PackageOperationResult {
        operation_id: request.operation_id,
        success: false,
        error: String::new(),
        status: PackageOperationStatus::Unknown.into(),
        execution_started: None,
    }
}

/// The system temporary directory can be writable by other accounts, which fails the journal's check.
/// Use the user's local application data directory when available.
#[cfg(all(test, windows))]
fn test_tempdir() -> std::io::Result<tempfile::TempDir> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    tempfile::Builder::new().prefix("operation-").tempdir_in(base)
}

/// Bounds a test wait that must end, generously enough to absorb slow journal I/O.
///
/// INVARIANT: Shorter than the operation start wait, so an operation that waits for its start deadline still exceeds it.
#[cfg(test)]
const SETTLE_GUARD: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use agent_channel_proto::ManagerScanState;
    use rstest::rstest;

    use super::*;

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[rstest]
    #[case::uppercase("67E55044-10B1-426F-9247-BB680E5FE0C8")]
    #[case::simple("67e5504410b1426f9247bb680e5fe0c8")]
    #[case::braced("{67e55044-10b1-426f-9247-bb680e5fe0c8}")]
    #[case::urn("urn:uuid:67e55044-10b1-426f-9247-bb680e5fe0c8")]
    #[case::empty("")]
    fn a_uuid_not_in_lowercase_hyphenated_form_is_malformed(#[case] value: &str) {
        assert_eq!(parse_canonical_uuid(value), None);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[test]
    fn a_lowercase_hyphenated_uuid_is_accepted() {
        assert_eq!(
            parse_canonical_uuid("67e55044-10b1-426f-9247-bb680e5fe0c8"),
            Some(Uuid::from_u128(0x67e55044_10b1_426f_9247_bb680e5fe0c8))
        );
    }

    // oracle: mutant package operations reserve a shared non-operation request permit
    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[cfg(windows)]
    #[tokio::test]
    async fn package_dispatch_does_not_take_a_shared_request_permit() -> anyhow::Result<()> {
        use agent_channel_client::{ChannelClient, HelloFields, Settings, Target};

        let root = test_tempdir()?;
        let data = camino::Utf8Path::from_path(root.path()).expect("test path is UTF-8");
        let recorded = PackageOperationRequest {
            operation_id: Uuid::new_v4().to_string(),
            ..Default::default()
        };
        let (context, _entered, resume) = DeviceManagementContext::default()
            .with_remote_features(true, false)
            .with_recorded_operation_for_test(data, &recorded)?;
        let coordinator = Arc::clone(context.operations());
        let request = PackageOperationRequest {
            operation_id: Uuid::new_v4().to_string(),
            ..Default::default()
        };
        let key = device_key::generate(
            &device_key::KeyBackend::File { dir: data.join("keys") },
            &device_key::new_key_name("test"),
        )?;
        let client = ChannelClient::new(http_client_proxy::ProxyConfig::Off, &[], Settings::default())?;
        let channel = client.connect(Target {
            url: url::Url::parse("https://127.0.0.1:1")?,
            key: Arc::from(key),
            leaf_certificate_der: Vec::new(),
            hello: Arc::new(|| HelloFields {
                metadata: Default::default(),
                config_revision: 0,
                capabilities: Vec::new(),
            }),
        })?;
        let request_permits = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let mut permits = Vec::new();
            while permits.len() < MAX_CONCURRENT_REQUESTS {
                match request_permit() {
                    Some(permit) => permits.push(permit),
                    None => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
            permits
        })
        .await?;
        let (_shutdown, shutdown) = watch::channel(false);
        handle(
            context.clone(),
            Uuid::nil(),
            Uuid::nil(),
            Uuid::new_v4().to_string(),
            DeviceManagementRequest {
                request: Some(Request::PackageOperation(request.clone())),
            },
            ChannelReporter {
                reporter: channel.reporter(),
                journal_full_warned: Arc::new(AtomicBool::new(false)),
            },
            shutdown,
        );

        let mut other_workers = Vec::new();
        while let Some(permit) = coordinator.try_worker() {
            other_workers.push(permit);
        }
        assert_eq!(other_workers.len() + 1, MAX_CONCURRENT_REQUESTS);

        drop(other_workers);
        drop(request_permits);
        resume.send(())?;
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            context.submit_operation_for_test(request),
        )
        .await?;
        Ok(())
    }

    fn inventory(
        packages: Vec<InstalledPackage>,
        managers: Vec<PackageManager>,
        sources: Vec<PackageSource>,
    ) -> Snapshot {
        Snapshot {
            packages,
            managers,
            sources,
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
    #[tokio::test]
    async fn unavailable_inventory_reports_reason_and_request_correlation() {
        let target_user_uuid = "bb195c19-20e1-4ad9-8eca-d8396c153881";
        let registry_epoch = "e154c84b-c928-40b5-9171-c970d960bd16";
        let request = agent_channel_proto::SyncInventory {
            target_user_uuid: target_user_uuid.to_owned(),
            registry_epoch: registry_epoch.to_owned(),
        };
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let mut sent = Vec::new();

        send_inventory(
            &DeviceManagementContext::default(),
            request_id,
            &request,
            |correlation_id, report| {
                sent.push((correlation_id, report));
            },
        )
        .await;

        let [
            (
                correlation_id,
                DeviceManagementReport {
                    report: Some(Report::InventoryUnavailable(unavailable)),
                },
            ),
        ] = sent.as_slice()
        else {
            panic!("expected an unavailable report");
        };
        assert_eq!(correlation_id.as_deref(), Some(request_id));
        assert_eq!(unavailable.target_user_uuid, target_user_uuid);
        assert_eq!(unavailable.registry_epoch, registry_epoch);
        assert_eq!(unavailable.reason, 1);
        assert_eq!(sent[0].1.encode_to_vec().first(), Some(&0x32));
    }

    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §channel-service
    #[tokio::test]
    async fn oversized_inventory_target_never_produces_an_oversized_report() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let target_user_uuid = "x".repeat(65_440);
        let sync = agent_channel_proto::SyncInventory {
            target_user_uuid,
            registry_epoch: "e154c84b-c928-40b5-9171-c970d960bd16".to_owned(),
        };
        let mut sent = Vec::new();
        let request = agent_channel_proto::ServerMessage {
            id: request_id.to_owned(),
            correlation_id: None,
            payload: Some(agent_channel_proto::server_message::Payload::DeviceManagement(
                DeviceManagementRequest {
                    request: Some(Request::SyncInventory(sync.clone())),
                },
            )),
        };
        assert!(request.encoded_len() <= 65_536);

        send_inventory(
            &DeviceManagementContext::default(),
            request_id,
            &sync,
            |correlation_id, report| {
                sent.push((correlation_id, report));
            },
        )
        .await;
        reject_busy_request(request_id, Request::SyncInventory(sync), |correlation_id, report| {
            sent.push((correlation_id, report));
        });

        assert!(sent.is_empty());
    }

    // An authority retries a revision until the Agent reports it applied, so a failure reported as success stops retries.
    // oracle: reference Devolutions/RDM@90dbb49ba1ba:DVLS/Server/server/Common/V2/Infractructure/Persistence/DeviceManagementCatalogDeploymentDataStore.cs
    #[test]
    fn a_failed_catalog_synchronization_is_reported_as_failed_for_its_revision() {
        let Some(Report::CatalogSyncResult(result)) =
            catalog_report(42, Err(anyhow::anyhow!("catalog directory is locked"))).report
        else {
            panic!("expected a catalog synchronization result");
        };
        assert_eq!(result.revision, 42);
        assert!(!result.ok);
        assert!(result.error.contains("catalog directory is locked"));
    }

    // oracle: reference Devolutions/RDM@90dbb49ba1ba:DVLS/Server/server/Common/V2/Infractructure/Persistence/DeviceManagementCatalogDeploymentDataStore.cs
    #[test]
    fn an_applied_catalog_synchronization_is_reported_as_applied_for_its_revision() {
        let Some(Report::CatalogSyncResult(result)) = catalog_report(43, Ok(())).report else {
            panic!("expected a catalog synchronization result");
        };
        assert_eq!(result.revision, 43);
        assert!(result.ok);
        assert!(result.error.is_empty());
    }

    // A catalog synchronization's blocking job outlives a dropped future, so its permit must outlive the job.
    // oracle: mutant a catalog synchronization dropped at shutdown while its blocking job still runs
    #[test]
    fn a_catalog_synchronization_runs_to_its_end_through_shutdown() {
        assert!(settles_through_shutdown(&Request::CatalogSync(
            agent_channel_proto::CatalogSync::default()
        )));
    }

    // oracle: mutant unavailable catalog synchronization is reported as successful
    #[cfg(not(windows))]
    #[test]
    fn catalog_sync_is_reported_unavailable() {
        let response = catalog_unavailable_report(42);
        let Some(Report::CatalogSyncResult(result)) = response.report else {
            panic!("expected a catalog synchronization result");
        };
        assert_eq!(result.revision, 42);
        assert!(!result.ok);
        assert!(!result.error.is_empty());
    }

    // oracle: mutant stream shutdown drops an active package operation before it is settled
    #[tokio::test]
    async fn package_operation_continues_after_stream_shutdown() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(finish_request(
            true,
            async move { release_rx.await.expect("release signal is sent") },
            shutdown_rx,
        ));

        shutdown_tx.send(true).expect("shutdown receiver is alive");
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        release_tx.send(()).expect("release receiver is alive");
        task.await.expect("request task completes");
    }

    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §channel-service
    #[test]
    fn report_limit_counts_the_outer_id_and_correlation() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let discovery = |name_len: usize| {
            report(Report::UnigetuiInstances(UniGetUiInstances {
                instances: vec![UniGetUiInstance {
                    user_uuid: "bb195c19-20e1-4ad9-8eca-d8396c153881".to_owned(),
                    session_id: 1,
                    display_name: "n".repeat(name_len),
                    signature_verified: true,
                }],
                registry_epoch: "e154c84b-c928-40b5-9171-c970d960bd16".to_owned(),
            }))
        };
        // Measures the envelope the reporter sends: a fresh UUID ID plus the request correlation.
        let envelope_len = |report: DeviceManagementReport| {
            agent_channel_proto::AgentMessage {
                id: Uuid::new_v4().to_string(),
                correlation_id: Some(request_id.to_owned()),
                payload: Some(agent_channel_proto::agent_message::Payload::DeviceManagement(report)),
            }
            .encoded_len()
        };
        let largest = (65_000..65_536)
            .rev()
            .find(|&name_len| envelope_len(discovery(name_len)) == 65_536)
            .expect("a discovery report fills the envelope exactly");
        assert_eq!(envelope_len(discovery(largest + 1)), 65_537);
        // Without the outer fields, the over-limit report would still fit.
        assert!(discovery(largest + 1).encoded_len() < 65_536);

        let mut sent = Vec::new();
        for name_len in [largest, largest + 1] {
            send_bounded_report(request_id, discovery(name_len), &mut |correlation_id, report| {
                sent.push((correlation_id, report));
            });
        }

        let [(correlation_id, report)] = sent.as_slice() else {
            panic!("expected only the report that fits");
        };
        assert_eq!(correlation_id.as_deref(), Some(request_id));
        assert_eq!(report, &discovery(largest));
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[test]
    fn busy_discovery_reports_unavailability_with_correlation() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let mut sent = Vec::new();

        reject_busy_request(
            request_id,
            Request::DiscoverUnigetuiInstances(agent_channel_proto::DiscoverUniGetUiInstances {}),
            |correlation_id, report| sent.push((correlation_id, report)),
        );

        assert_eq!(
            sent,
            [(
                Some(request_id.to_owned()),
                instances_unavailable_report(UniGetUiInstancesUnavailableReason::Busy)
            )]
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[test]
    fn incomplete_discovery_reports_unavailability_instead_of_a_list() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let mut sent = Vec::new();

        report_instances(
            request_id,
            Err(anyhow::anyhow!("an endpoint is unresolved")),
            |correlation_id, report| sent.push((correlation_id, report)),
        );

        assert_eq!(
            sent,
            [(
                Some(request_id.to_owned()),
                instances_unavailable_report(UniGetUiInstancesUnavailableReason::CollectionFailed)
            )]
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[test]
    fn oversized_discovery_reports_unavailability_instead_of_a_partial_list() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let instances = UniGetUiInstances {
            instances: (0..2_000)
                .map(|index| UniGetUiInstance {
                    user_uuid: Uuid::new_v4().to_string(),
                    session_id: index,
                    display_name: format!("DOMAIN\\user{index} (session {index})"),
                    signature_verified: true,
                })
                .collect(),
            registry_epoch: Uuid::new_v4().to_string(),
        };
        let mut sent = Vec::new();

        report_instances(request_id, Ok(instances), |correlation_id, report| {
            sent.push((correlation_id, report));
        });

        assert_eq!(
            sent,
            [(
                Some(request_id.to_owned()),
                instances_unavailable_report(UniGetUiInstancesUnavailableReason::TooLarge)
            )]
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §instances
    #[test]
    fn complete_discovery_reports_the_whole_list() {
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let instances = UniGetUiInstances {
            instances: vec![UniGetUiInstance {
                user_uuid: "bb195c19-20e1-4ad9-8eca-d8396c153881".to_owned(),
                session_id: 1,
                display_name: "DOMAIN\\user (session 1)".to_owned(),
                signature_verified: true,
            }],
            registry_epoch: "e154c84b-c928-40b5-9171-c970d960bd16".to_owned(),
        };
        let mut sent = Vec::new();

        report_instances(request_id, Ok(instances.clone()), |correlation_id, report| {
            sent.push((correlation_id, report));
        });

        assert_eq!(
            sent,
            [(
                Some(request_id.to_owned()),
                report(Report::UnigetuiInstances(instances))
            )]
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
    #[test]
    fn busy_inventory_request_reports_unavailability_with_correlation() {
        let target_user_uuid = "bb195c19-20e1-4ad9-8eca-d8396c153881";
        let registry_epoch = "e154c84b-c928-40b5-9171-c970d960bd16";
        let request_id = "91948c6a-7c54-409d-bbd6-a42dd9b73e32";
        let request = Request::SyncInventory(agent_channel_proto::SyncInventory {
            target_user_uuid: target_user_uuid.to_owned(),
            registry_epoch: registry_epoch.to_owned(),
        });
        let mut sent = Vec::new();

        reject_busy_request(request_id, request, |correlation_id, report| {
            sent.push((correlation_id, report));
        });

        let [
            (
                correlation_id,
                DeviceManagementReport {
                    report: Some(Report::InventoryUnavailable(unavailable)),
                },
            ),
        ] = sent.as_slice()
        else {
            panic!("expected an unavailable report");
        };
        assert_eq!(correlation_id.as_deref(), Some(request_id));
        assert_eq!(unavailable.target_user_uuid, target_user_uuid);
        assert_eq!(unavailable.registry_epoch, registry_epoch);
        assert_eq!(unavailable.reason, 2);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
    #[test]
    fn inventory_page_indexes_use_the_agreed_wire_fields() {
        let page = InventoryReport {
            page_index: 1,
            page_count: 2,
            ..Default::default()
        };

        assert_eq!(page.encode_to_vec(), [0x38, 1, 0x40, 2]);
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
    #[test]
    fn empty_inventory_has_one_complete_page() {
        let inventory = inventory(Vec::new(), Vec::new(), Vec::new());

        let pages = inventory_parts(inventory, "user", "epoch").expect("inventory fits in one page");

        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].page_count, 1);
        assert_eq!(pages[0].page_index, 0);
        assert!(pages[0].last);
        assert!(!pages[0].report_id.is_empty());
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyReport {
        #[prost(message, optional, tag = "2")]
        package_operation_result: Option<PackageOperationResult>,
    }

    #[test]
    fn unknown_result_does_not_decode_as_a_legacy_failure() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
        let report = package_operation_report(PackageOperationResult {
            operation_id: "operation-1".to_owned(),
            success: false,
            error: String::new(),
            status: PackageOperationStatus::Unknown.into(),
            execution_started: None,
        });

        assert!(matches!(report.report, Some(Report::PackageOperationUnknown(_))));
        let encoded = report.encode_to_vec();
        assert_eq!(encoded.first(), Some(&0x2a));
        let legacy = LegacyReport::decode(encoded.as_slice()).expect("decode legacy report");
        assert!(legacy.package_operation_result.is_none());
    }

    #[test]
    fn known_result_uses_the_existing_report_field() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
        let report = package_operation_report(PackageOperationResult {
            operation_id: "operation-1".to_owned(),
            success: true,
            error: String::new(),
            status: PackageOperationStatus::Unspecified.into(),
            execution_started: None,
        });

        assert!(matches!(report.report, Some(Report::PackageOperationResult(_))));
        let legacy = LegacyReport::decode(report.encode_to_vec().as_slice()).expect("decode legacy report");
        assert_eq!(
            legacy.package_operation_result.map(|result| result.operation_id),
            Some("operation-1".to_owned())
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §channel-service
    #[test]
    fn capacity_failures_fit_the_channel_envelope() {
        use agent_channel_proto::{AgentMessage, agent_message};

        let id = "550e8400-e29b-11d4-a716-446655440000";
        for error in [
            "agent busy: nothing was started",
            "agent journal full: nothing was started",
        ] {
            let report = package_operation_report(PackageOperationResult {
                operation_id: id.to_owned(),
                success: false,
                error: error.to_owned(),
                status: PackageOperationStatus::Unspecified.into(),
                execution_started: None,
            });
            let envelope = AgentMessage {
                id: id.to_owned(),
                correlation_id: Some(id.to_owned()),
                payload: Some(agent_message::Payload::DeviceManagement(report)),
            };
            assert!(envelope.encoded_len() <= MAX_CHANNEL_ENVELOPE_BYTES);
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §channel-service
    #[test]
    fn operation_result_too_large_for_the_envelope_is_left_unanswered() {
        let correlation_id = "550e8400-e29b-11d4-a716-446655440000";
        let result = |operation_id: String| PackageOperationResult {
            operation_id,
            success: false,
            error: "agent busy: nothing was started".to_owned(),
            status: PackageOperationStatus::Unspecified.into(),
            execution_started: None,
        };
        let mut reports = Vec::new();
        let mut send = |correlation_id, report| reports.push((correlation_id, report));

        send_operation_result(
            correlation_id,
            result("x".repeat(MAX_CHANNEL_ENVELOPE_BYTES)),
            &mut send,
        );
        send_operation_result(correlation_id, result(correlation_id.to_owned()), &mut send);

        assert_eq!(
            reports,
            [(
                Some(correlation_id.to_owned()),
                package_operation_report(result(correlation_id.to_owned()))
            )]
        );
    }

    #[test]
    fn inventory_pages_identify_a_complete_collection() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let manager = PackageManager {
            name: "winget".to_owned(),
            installed: true,
            enabled: true,
            version: String::new(),
            installed_scan: ManagerScanState::Completed.into(),
            installed_scan_completed_at: Some(prost_types::Timestamp {
                seconds: 1_704_067_200,
                nanos: 0,
            }),
            update_scan_completed_at: None,
        };
        let source = PackageSource {
            manager: "winget".to_owned(),
            name: "winget".to_owned(),
            url: String::new(),
        };
        let inventory = inventory(
            (0..500)
                .map(|index| InstalledPackage {
                    manager: "winget".to_owned(),
                    source: "winget".to_owned(),
                    source_name: "winget".to_owned(),
                    id: format!("package-{index}"),
                    name: "n".repeat(128),
                    version: "1.0".to_owned(),
                    available_version: String::new(),
                    scope: "UNKNOWN".to_owned(),
                    reported_scope: String::new(),
                })
                .collect(),
            vec![manager.clone()],
            vec![source.clone()],
        );
        let target_user_uuid = "bb195c19-20e1-4ad9-8eca-d8396c153881";
        let registry_epoch = "e154c84b-c928-40b5-9171-c970d960bd16";

        let pages = inventory_parts(inventory, target_user_uuid, registry_epoch).expect("inventory fits in pages");

        assert!(pages.len() > 1);
        assert_eq!(pages[0].managers, [manager]);
        assert_eq!(pages[0].sources, [source]);
        assert!(
            pages[1..]
                .iter()
                .all(|page| page.managers.is_empty() && page.sources.is_empty())
        );
        for (index, page) in pages.iter().enumerate() {
            assert_eq!(page.target_user_uuid, target_user_uuid);
            assert_eq!(page.registry_epoch, registry_epoch);
            assert_eq!(page.report_id, pages[0].report_id);
            assert_eq!(usize::try_from(page.page_index).expect("page index fits"), index);
            assert_eq!(usize::try_from(page.page_count).expect("page count fits"), pages.len());
            assert_eq!(page.last, index + 1 == pages.len());
            // oracle: mutant omitted the final page-size bound
            assert!(page.encoded_len() <= MAX_INVENTORY_PART_BYTES);
            let envelope = agent_channel_proto::AgentMessage {
                id: "888351ae-4a56-43a7-926e-cb461403b60d".to_owned(),
                correlation_id: Some("91948c6a-7c54-409d-bbd6-a42dd9b73e32".to_owned()),
                payload: Some(agent_channel_proto::agent_message::Payload::DeviceManagement(report(
                    Report::Inventory(page.clone()),
                ))),
            };
            // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §channel-service
            assert!(envelope.encoded_len() <= 65_536);
        }
    }

    // oracle: mutant omitted page header from the size check
    #[test]
    fn package_must_fit_with_the_next_page_header() {
        let inventory = inventory(
            vec![InstalledPackage {
                id: "p".repeat(59_950),
                ..Default::default()
            }],
            vec![PackageManager {
                name: "m".repeat(1_000),
                ..Default::default()
            }],
            Vec::new(),
        );

        assert!(inventory_parts(inventory, "user", "epoch").is_err());
    }

    #[test]
    fn oversized_package_prevents_an_incomplete_inventory_report() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let inventory = inventory(
            vec![InstalledPackage {
                manager: "winget".to_owned(),
                source: "winget".to_owned(),
                source_name: "winget".to_owned(),
                id: "oversized".to_owned(),
                name: "n".repeat(MAX_INVENTORY_PART_BYTES),
                version: "1.0".to_owned(),
                available_version: String::new(),
                scope: "UNKNOWN".to_owned(),
                reported_scope: String::new(),
            }],
            Vec::new(),
            Vec::new(),
        );

        assert!(inventory_parts(inventory, "user", "epoch").is_err());
    }

    #[test]
    fn oversized_inventory_metadata_is_rejected() {
        // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §inventory
        let inventory = inventory(
            Vec::new(),
            Vec::new(),
            vec![PackageSource {
                manager: "winget".to_owned(),
                name: "n".repeat(MAX_INVENTORY_PART_BYTES),
                url: String::new(),
            }],
        );

        assert!(inventory_parts(inventory, "user", "epoch").is_err());
    }
}
