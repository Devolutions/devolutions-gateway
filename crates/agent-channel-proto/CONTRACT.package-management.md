# Package management contract

This contract defines the package-management interface between the Agent and DVLS, with UniGetUI and the package broker participating in operation execution.
The provisional decisions below are proposals and are not normative until confirmed.
`channel.proto` defines the Agent-to-Authority package-management messages.
The UniGetUI IPC and broker request details below describe cross-component behavior, not additional protobuf messages.

<a id="definitions"></a>
## Definitions

- **Authority**: DVLS, which sends package-management requests and stores reported inventory.
- **Agent**: Devolutions Agent, which discovers UniGetUI instances, routes requests and reports results.
- **Broker**: the Agent package broker, which validates authorization tokens and executes operations.
- **Instance**: one running UniGetUI process and its IPC endpoint.
- **Target user SID**: the Windows user SID whose session supplies the UniGetUI instance for an operation.
- **Scope**: proven user or machine installation ownership, or unknown when ownership cannot be established.
- **Bypass token**: the single-use authorization that the Agent gives the Broker for one request on the bypass route, as [`CONTRACT.wire.md §def-bypass-token`][wire def bypass token] defines it.
- **Grant**: the single-use authorization that the Agent mints for one request on the grant route.

<a id="channel"></a>
## Channel

The Agent and Authority exchange package-management requests and reports on the Agent Identity stream.
The package-management payloads use their own namespace inside `agent-channel-proto` and do not require a separate NuGet package.
Each report correlates with the request that caused it.
Inventory, install, update and uninstall all use UniGetUI IPC, and package writes do not go directly to WinGet.
UniGetUI runs unelevated in the target user's session.
The Authority-facing target is an opaque Agent-issued user UUID, not a platform SID.
The following table describes the Agent-to-Authority messages.
The extension framing and any UniGetUI-to-Broker request details not specified below remain provisional.

| Message | Direction | Fields |
| --- | --- | --- |
| `DiscoverUniGetUiInstances` | Authority to Agent | none |
| `UniGetUiInstances` | Agent to Authority | `instances`, `registry_epoch` |
| `UniGetUiInstancesUnavailable` | Agent to Authority | `reason` |
| `UniGetUiInstance` | Agent to Authority | `user_uuid`, `display_name`, `session_id`, `signature_verified` |
| `SyncInventory` | Authority to Agent | `target_user_uuid`, `registry_epoch` |
| `InventoryReport` | Agent to Authority | `report_id`, `last`, `target_user_uuid`, `registry_epoch`, `page_index`, `page_count`, `scan_completed_at`, `update_scan_completed_at`, `packages`, `managers`, `sources` |
| `InventoryUnavailable` | Agent to Authority | `target_user_uuid`, `registry_epoch`, `reason` |
| `InstalledPackage` | Agent to Authority | `manager`, `source`, `source_name`, `id`, `name`, `version`, `available_version`, `scope`, `reported_scope` |
| `PackageOperationRequest` | Authority to Agent | `operation_id`, `type`, `manager`, `source`, `package_id`, `version`, `scope`, `target_user_uuid`, `registry_epoch`, `reported_scope` |
| `UniGetUIOperationRequest` | Agent to UniGetUI | `request` and `token`, or `operation` and `grant` |
| `BrokerOperationRequest` | UniGetUI to Broker | `request` and `token`, or `operation` and `grant` |
| `PackageOperationResult` | Agent to Authority | `operation_id`, `success`, `error`, `status`, `execution_started` |

User UUIDs and registry epochs are non-nil UUIDs encoded as lowercase hyphenated strings.
The new fields use the following protobuf numbers; the former SID field numbers and names are reserved.

| Message | User UUID field | Registry epoch field |
| --- | --- | --- |
| `UniGetUiInstances` | — | `registry_epoch` (2) |
| `UniGetUiInstance` | `user_uuid` (5) | — |
| `SyncInventory` | `target_user_uuid` (2) | `registry_epoch` (3) |
| `InventoryReport` | `target_user_uuid` (9) | `registry_epoch` (10) |
| `InventoryUnavailable` | `target_user_uuid` (3) | `registry_epoch` (4) |
| `PackageOperationRequest` | `target_user_uuid` (9) | `registry_epoch` (10) |

`UniGetUiInstance.user_sid` (1), `SyncInventory.target_user_sid` (1), `InventoryReport.target_user_sid` (6), `InventoryUnavailable.target_user_sid` (1) and `PackageOperationRequest.target_user_sid` (7) are reserved.
Agent and Authority versions that do not both enforce the UUID and epoch fields are unsupported.

Remote inventory and remote writes have separate Agent configuration switches, both enabled by default.
They are `DeviceManagement.RemoteInventoryEnabled` and `DeviceManagement.RemoteWritesEnabled` in the Agent configuration.
When inventory is disabled, the Agent reports `SAFE_ENDPOINT_UNAVAILABLE` without querying UniGetUI.
When writes are disabled, the Agent rejects a new operation without contacting UniGetUI, and neither gives the Broker a bypass token nor issues a grant for it.
Previously journaled operation IDs retain their recorded status.
Neither switch disables discovery.

<a id="instances"></a>
## Instance discovery and targeting

The Agent reports discovered, unelevated UniGetUI instances in logged-on user sessions with their user UUID, session ID, display name and signature-verification result.
The Agent answers each `DiscoverUniGetUiInstances` request with one report, `UniGetUiInstances` or `UniGetUiInstancesUnavailable`, never with a partial list.
It sends `UniGetUiInstances` only when it can report the complete registered set.
That list replaces the previous instance set; an empty list means no instance.
Otherwise, including when the whole channel envelope would exceed its size limit, the Agent sends `UniGetUiInstancesUnavailable`.
It is `DeviceManagementReport.unigetui_instances_unavailable` field 7, with `reason` field 1: `UNSPECIFIED` (0), `BUSY` (1), `COLLECTION_FAILED` (2) or `TOO_LARGE` (3).
The Authority maps `UNSPECIFIED` and unrecognized reasons to generic unavailability, and an unavailable report preserves the previous instance set.
The response envelope's `correlation_id` is the request UUID.
The Authority records the active epoch and its revision when it dispatches a discovery request.
It applies either report only to its current pending discovery request for that Agent Identity when the active epoch and revision still match the recorded values, and ignores stale, unsolicited and duplicate reports.
It uses those recorded values for a per-Agent compare-and-swap when changing the active registry epoch, incrementing the revision on each change.
After a channel reconnect, the receiving Authority node disables targeting until it accepts a fresh complete discovery report from that connection.
Pending requests on different Authority nodes are not globally fenced.
An older stream can issue a new discovery, reinstate an earlier epoch, remove newer observations and enable targeting of its own instances.
Reports can be lost when a stream closes, so the Authority times out discovery requests without a report.
The Agent and Authority must both understand the unavailable report; mixed versions are unsupported.
The Agent obtains the SID and session ID from the authenticated connection and verifies the endpoint-owning process as described in `CONTRACT.package-management.md §registration`.
It verifies the executable signature before reporting an instance or accepting it as a target.
The Authority stores and selects the target user UUID and may display a safe user name and session ID.
Every package operation includes a target user UUID, including a machine-scope operation.
The Agent maps a known UUID to a user SID and resolves a live instance for that user when it executes the request.
It rejects a missing, malformed, nil or unknown user UUID, or a request for a different registry epoch, before Broker execution.
While its operation journal retains the operation ID, the Agent sends the write at most once to one resolved instance and does not retry it against that or another endpoint, except for the fallback of `CONTRACT.package-management.md §bypass-route`, which follows proof that the first send can start nothing.
Inventory covers the package managers and scopes exposed by UniGetUI.
Remote writes are limited to operations supported by the existing package broker and fail closed when unsupported.
Remote writes never fall back to local package execution.

The Agent persists its SID-to-UUID mapping across restarts in state whose DACL allows only SYSTEM to read or write it.
Each newly mapped user receives a random UUIDv4, and the Agent never reassigns a known UUID to a different user.
The mapping store has its own random UUIDv4 registry epoch, created with the store.
Discovery reports that epoch, and inventory and operation requests carry the epoch in which their target was discovered.
Only a complete, current discovery report can establish or change the Authority's active epoch for an Agent Identity.
When the active epoch changes, the Authority atomically removes that Agent's observations, sync state and instance rows from the previous epoch and replaces the instance set, while retaining operation and journal evidence.
An unavailable discovery report does not change the active epoch.
Within an unchanged epoch, an absent user remains historical and discovery absence does not prove its observations were removed.
Restoring an older mapping store with the same epoch can lose mappings without a detectable epoch change; the Agent still rejects unknown UUIDs rather than remapping them.

<a id="registration"></a>
## UniGetUI registration

### Endpoint

UniGetUI connects to `\\.\pipe\Devolutions.Now.PackageBroker.Registration.v1`, served by the Broker inside the `DevolutionsAgent` service.
It is separate from the Broker execution pipe, which serves one HTTP request per connection from a small shared pool, so held connections would starve it.
Grant and bypass execution stay on the Broker execution pipe.
The Agent creates the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if that fails, registration is unavailable and discovery reports `COLLECTION_FAILED`.
The pipe rejects remote clients, and its DACL denies NETWORK access while granting SYSTEM and Administrators full control and `BUILTIN\Users` only `FILE_GENERIC_READ` and `FILE_WRITE_DATA`, never `FILE_APPEND_DATA`, which for pipes is `FILE_CREATE_PIPE_INSTANCE`.
UniGetUI opens the pipe with `GENERIC_READ | FILE_WRITE_DATA` and `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.

### Authentication

Before sending any frame, UniGetUI authenticates the server.
After connecting, it obtains the server process ID with `GetNamedPipeServerProcessId` and the server session ID with `GetNamedPipeServerSessionId`.
It then queries the `DevolutionsAgent` service with `QueryServiceStatusEx` and accepts the server only when the service is running, its process ID equals the server process ID, and the server session ID is 0.
The service name is fixed in UniGetUI and never taken from the server.
UniGetUI does not open the server process, because a standard user cannot obtain the process access needed to pin a SYSTEM service process.
On any failure, UniGetUI closes the connection without sending data and retries under the reconnect rules.
UniGetUI applies the same check to every Broker execution pipe connection before writing to it.
On the execution pipe, a failed check is a transport failure that is never retried on another route; after the request was sent, UniGetUI does not know the outcome, and the Agent learns it only as `CONTRACT.package-management.md §operations` specifies.
The issuing Broker keeps grants in memory, and a grant becomes invalid when that Broker instance stops.
The grant client applies the same server check to the event connection and requires its server PID to match the execution connection; an event authentication failure after submission is `UNKNOWN`.
Same-user code can duplicate UniGetUI's pipe handles, so these checks do not guarantee process-exclusive output confidentiality.
The Agent obtains the connected process ID with `GetNamedPipeClientProcessId`, opens the process immediately and retains that handle for the connection.
It reads only the bounded `Hello` before authenticating the client, and sends no response until authentication succeeds.
The Agent impersonates the named-pipe client, reads its token SID and session ID, checks that the impersonation level permits identification, and reverts impersonation.
It compares that SID and session ID with the retained process token before using them.
It accepts the client only when the retained process image is a signature-verified `UniGetUI.exe`, the token is not elevated, and the session is a logged-on user session.
The executable and its containing directory must pass the Broker's trusted-writer checks, which reject write access by standard users.
Its ancestor directories must also pass those checks.
UniGetUI must be installed for all users in an administrator-protected directory.
The Agent logs the reason when those checks reject a registration.
Signature verification uses the retained image file and rejects a different signed file substituted at its path.
Values that UniGetUI reports about itself are never used for identity or targeting.
The client process ID identifies only the process that connected; same-user code may be able to duplicate the connected handle and read or write later frames, including `Request` arguments that carry a grant or a bypass token.
Such a process may redeem a grant or a bypass token only for its bound SID and effectful payload.
An operation response on this connection alone does not establish the operation's outcome.
Registration does not prove which process sends a later frame.

### Framing

Each frame is a 4-byte unsigned little-endian length `N`, followed by `N` bytes of a UTF-8 JSON object.
`N` is 1 to 1,048,576; a frame outside that range, invalid JSON, a missing `kind` or an unknown `kind` closes the connection.
Unknown members in a frame envelope or non-operation command are ignored and are never interpreted or forwarded.
For `ExecuteBypassRequest` and `ExecutePackageOperation` arguments, `CONTRACT.package-management.md §operations` takes precedence.
All identifiers are lowercase hyphenated UUIDs.

| `kind` | Direction | Members |
| --- | --- | --- |
| `Hello` | UniGetUI to Agent | `protocolVersion` (integer), `clientVersion` (string, at most 128 characters) |
| `Welcome` | Agent to UniGetUI | `protocolVersion` (integer) |
| `Request` | Agent to UniGetUI | `id`, `command` (string), `arguments` (object) |
| `Response` | UniGetUI to Agent | `id`, `ok` (boolean), `result` (any JSON value when `ok`), `error` (object when not `ok`) |
| `Ping` | either | none |
| `Pong` | either | none |

UniGetUI sends `Hello` with `protocolVersion` 1 within 10 seconds of connecting.
The Agent closes the connection if it has not received the complete `Hello` within 10 seconds of connection.
The Agent answers with `Welcome` after accepting the client identity, or closes the connection, including for any other `protocolVersion`.
The instance is registered from `Welcome` until the connection closes.
No `Request` is sent before `Welcome`.

### Commands

UniGetUI answers each `Request` with exactly one `Response` carrying the same `id`.
Responses may arrive in any order, and the Agent has at most 8 outstanding requests per connection.
`error` has a `code` string and a `message` string of at most 2,048 characters with no credentials, local paths or captured output.
`code` is `UnsupportedCommand`, `InvalidArguments`, `Busy` or `Failed`.
An unlisted command receives `UnsupportedCommand`, and UniGetUI answers `UnsupportedCommand` only to a request for which it started no work.

| `command` | `arguments` | `result` |
| --- | --- | --- |
| `GetInventorySnapshot` | none | `{ "completedAt": string, "updateCompletedAt": string or null, "managers": array, "sources": array, "installedPackages": array, "updates": array }` |
| `RescanInventory` | none | `{}` |
| `ExecutePackageOperation` | `operationId`, `brokerRequestId`, `operation`, `manager`, `sourceName`, `packageId`, `version`, `scope`, `reportedScope`, `grant` | `{ "status": "Succeeded" \| "Failed" \| "Unknown", "error": string }` |
| `ExecuteBypassRequest` | `operationId`, `request`, `token` | `{}` |

Each `GetInventorySnapshot.managers` item has exactly the members `name`, `displayName`, `enabled`, `ready`, `notificationsSuppressed`, `executablePath`, `executableArguments`, `capabilities` and `health`.
`name` and `displayName` are strings, and `enabled`, `ready` and `notificationsSuppressed` are booleans.
`executablePath` and `executableArguments` are always empty strings.
`capabilities` has exactly the boolean members `canRunAsAdmin`, `canSkipIntegrityChecks`, `canRunInteractively`, `canRemoveDataOnUninstall`, `canDownloadInstaller`, `supportsCustomVersions`, `supportsCustomArchitectures`, `supportsCustomScopes`, `supportsPreRelease`, `supportsCustomLocations`, `supportsCustomSources` and `mustInstallSourcesAsAdmin`.
`health` has exactly the members `state`, `needsAttention`, `failingListing`, `reason`, `consecutiveFailures`, `search`, `installed` and `updates`, always at their unknown defaults.
`state` is `unknown`, `needsAttention` is false, `failingListing` and `reason` are null, and `consecutiveFailures` is zero.
Each of `search`, `installed` and `updates` has exactly the members `lastSuccessUtc`, `lastFailureUtc`, `lastFailureReason`, `lastFailureWasTimeout`, `consecutiveFailures`, `failureStreakStartUtc`, `lastPackageCount`, `lastFastRepairUtc`, `lastFastRepairReason` and `recentDurationsMs`.
In each, `lastSuccessUtc`, `lastFailureUtc`, `lastFailureReason`, `failureStreakStartUtc`, `lastPackageCount`, `lastFastRepairUtc` and `lastFastRepairReason` are null, `lastFailureWasTimeout` is false, `consecutiveFailures` is zero, and `recentDurationsMs` is an empty array.
UniGetUI sends no other manager member, so executable paths, arguments and captured health output never reach the Agent.

The `sources`, `installedPackages` and `updates` arrays use the item shapes of `GET /uniget/v1/sources`, `GET /uniget/v1/packages/installed` and `GET /uniget/v1/packages/updates`, respectively.
The source-safety rules in `CONTRACT.package-management.md §inventory` apply.
An installed-package item may omit `systemRestartPending` when no value was captured in memory.
`GetInventorySnapshot` returns scan timestamps as RFC 3339 strings with UTC offset zero, at most nine fractional digits and no leap seconds.
`updateCompletedAt` may be omitted or null when no complete update scan is available; in that case, `updates` is empty.
When UniGetUI cannot produce the installed snapshot required by `CONTRACT.package-management.md §inventory`, it answers `Failed` or `UnsupportedCommand` without a snapshot.
`CONTRACT.package-management.md §inventory-rescan` specifies `RescanInventory`.
`CONTRACT.package-management.md §bypass-route` specifies `ExecuteBypassRequest`.
`operation` is `Install`, `Update` or `Uninstall`; `version` is empty when not requested.
`scope` is the administrator's requested execution scope, `User` or `Machine`.
`sourceName` is empty for uninstall and may be empty for update, as specified in `CONTRACT.package-management.md §operations`.
For update and uninstall, `reportedScope` is the selected inventory row's `reported_scope`, including an empty string when no scope was reported.
For install, `reportedScope` is omitted.
UniGetUI submits `ExecutePackageOperation` to the Broker with the grant under `CONTRACT.package-management.md §operations`.
When the Broker accepts or rejects the request, or its response is lost or times out after the request may have been sent, UniGetUI answers `Unknown` without waiting for the package process to exit.
UniGetUI answers `Failed` only when it can prove that the request was not sent.
`Unknown` means UniGetUI cannot establish the outcome; `error` is empty unless `status` is `Failed`.
A rejected or unanswered `ExecutePackageOperation`, or one whose connection closes first, is reported to the Authority as `UNKNOWN` unless trusted Broker evidence establishes the outcome.
While its operation journal retains the operation ID, the Agent never resends it on this or another connection.

### Source identity

Every package and update entry carries `source`, a display label, and `sourceName`, the canonical Broker `Source.Name`.
`sourceName` is empty when the canonical name is unknown, ambiguous within the manager, or unsafe to report.
There is no separate opaque source reference.
For `ExecutePackageOperation`, an install requires a nonempty `sourceName`.
When an `ExecutePackageOperation` request names a source, UniGetUI resolves it by ordinal comparison against the manager's source names and rejects the request with `InvalidArguments` when no source or more than one matches.
Update and uninstall do not require proof of the installed package's original source.
UniGetUI never substitutes another source or the display label.

### Liveness and duplicates

Either side sends `Ping` after 30 seconds without sending a frame and answers every `Ping` with `Pong`.
Either side closes the connection after 90 seconds without receiving a frame.
UniGetUI keeps one registration connection per process.
After a close or failed attempt, it reconnects with exponential backoff from 1 to 60 seconds with random jitter, and authenticates the server and sends `Hello` again.
When a process opens a new connection, the Agent closes its older one.
Several processes may register for the same user SID and session.
`UniGetUiInstances` lists one entry per registered user SID and session, and is complete by construction because the registered set is the Agent's own state.
The Agent accepts at most 4 connections per user SID and 64 in total, and closes excess connections after identifying the client.

<a id="inventory"></a>
## Inventory

Each package entry contains its manager, source, package ID, name, installed version, available version, ownership scope and reported scope.
`source` is a display label; `source_name` is the canonical Broker `Source.Name` or empty when that identity cannot be safely reported.
UniGetUI supplies the canonical name as `sourceName`; the Agent does not derive it from the display label.
Source names, URLs and labels containing credentials or local paths are not sent to the Authority.
An inventory response copies UniGetUI's last completed installed-package scan, which may be stale.
An inventory request does not start a package-manager scan, launch a package manager, change its state or log raw source details.
UniGetUI does not use unclassified local tasks unless their isolation is established.
It may copy already-finished local scan values without invoking, joining or inspecting those tasks during the request.
When no endpoint can satisfy those requirements, it reports inventory unavailable without running the unsafe path.
The installed scan covers every manager reported as both enabled and installed for that scan; disabled and uninstalled managers do not require a scan.
When no completed installed scan exists, its completion time is unavailable, any required manager is unready, its scan failed, or UniGetUI cannot establish that distinct reported scopes survived the scan, it reports inventory unavailable without sending a partial or empty replacement snapshot.
The installed list is a consistent copy of that completed scan.
Safe source information may be omitted when unavailable; an omitted source does not prove that the source is absent.
Update information is advisory and may come from an independently completed update scan.
When no complete update scan is available, `available_version` is empty for every package.
The Authority does not treat an available version as proof or authorization.
Every inventory request includes the target user UUID, as do install, update and uninstall requests.
The ownership `scope` is `USER`, `MACHINE` or `UNKNOWN`.
The Agent reports `UNKNOWN` for every installation.
`reported_scope` preserves UniGetUI's raw `reportedScope` value separately from ownership.
When `reportedScope` is null or absent, `reported_scope` is empty.
UniGetUI aliases `Global` to `Machine` and `Local` to `User`, but those labels do not establish ownership across managers.
The Agent does not use `reported_scope` to associate updates with installed rows.
The Authority does not use `reported_scope` to merge inventory rows, deduplicate machine-wide installations or authorize machine-wide changes.
The scope-label definitions are in [UniGetUI package scope aliases].
For each Agent Identity and target user UUID, the Authority transactionally allocates a durable generation and records the identity, request UUID, target user UUID, registry epoch, epoch revision and generation as pending before enqueueing a sync request.
Every retry after a timeout uses a new request UUID and generation.
The Agent sets the response envelope's `correlation_id` to the request UUID, including after a stream reconnect.
Each page and unavailable response echoes the requested target user UUID and registry epoch.
Reports can be lost when a stream closes, so the Authority times out requests without a terminal outcome.
The Authority accepts a report only when its authenticated Agent Identity and correlation UUID match a pending request, its target user UUID and epoch match that request, and the active epoch and revision still match.
It ignores stale, unsolicited, mismatched and already completed reports without changing inventory or newer requests.

Each collection has a nonempty `report_id` identifying the snapshot independently of the request UUID.
All pages of that collection carry the same `report_id` and `page_count`.
Only page 0 carries the `managers` and `sources` lists; later pages leave both lists empty.
`scan_completed_at` is `InventoryReport` field 11, a `google.protobuf.Timestamp` that is present and valid on every page.
It is the completion time of the copied installed scan, not the time the Agent reads or sends the snapshot.
`update_scan_completed_at` is `InventoryReport` field 12, an optional `google.protobuf.Timestamp` containing the completion time of the update scan.
It is present and valid on every page when the response uses a complete update scan, and absent on every page otherwise.
The Agent carries both completion times from UniGetUI unchanged, and their presence and values are identical on every page of the collection.
If either timestamp violates `CONTRACT.package-management.md §registration` or the `google.protobuf.Timestamp` range, the Agent reports inventory unavailable without rounding or adjusting it.
The Authority derives each scan's age from its timestamp, not from the time of upload or the last successful sync.
If a timestamp is in the Authority's future, the Authority reports that scan's age as unknown.
`page_index` and `page_count` are `InventoryReport` fields 7 and 8, respectively.
`page_count` is at least one, including for an empty inventory, and `page_index` is zero-based and less than `page_count`.
`last` is true exactly when `page_index` is the final index.
The Authority stages at most one collection for a request, bounds its staged page count and size, accepts identical duplicate pages and rejects conflicting duplicates or inconsistent scan timestamps.
It atomically replaces observations for that Agent Identity and target user and updates that target's last-successful sync only after all indexes for that collection are present and the pending request, generation, active epoch and epoch revision still match.
When staging is lost after restart or failover, the Authority abandons the incomplete attempt, ignores later pages from it and preserves the last completed inventory.

The Agent sends `InventoryUnavailable` as `DeviceManagementReport.inventory_unavailable` field 6, with `target_user_uuid` field 3, `registry_epoch` field 4 and `reason` field 2.
`reason` is `UNSPECIFIED` (0), `SAFE_ENDPOINT_UNAVAILABLE` (1), `BUSY` (2) or `COLLECTION_FAILED` (3).
The Authority maps `UNSPECIFIED` and unrecognized reasons to generic unavailability, never success or authorization.
It stores or displays only an allowlisted reason or a generic label, not raw diagnostics.
An unavailable result discards only that request's staged pages and preserves the last completed inventory and last-successful sync.
The Agent and Authority must both understand unavailable reports and complete-page validation; mixed versions are unsupported.

Any refresh after a package operation uses a new `SyncInventory` request with its own correlation and generation.
Such a refresh neither determines the operation's outcome nor retries the write.
Connection activity or a last-seen timestamp is not an inventory-sync outcome.
The Authority stores observations separately for each reporting target user for every scope, including `MACHINE`.
It preserves multiple versions reported for a target and does not replace another target's observations.
The device view keeps every observation in a separate row; a count of those rows is a count of observations, not confirmed distinct installations.
Equal source names do not establish a shared feed or prove an installed package's origin.
An unmapped scope does not establish either ownership class.
Omission from a snapshot does not prove that a package was uninstalled.

<a id="inventory-rescan"></a>
## Inventory rescan

`RescanInventory` is a registration command with empty `arguments`.
On `RescanInventory`, UniGetUI reloads its installed-package list and its available-update list.
It answers `ok` true with an empty object as `result` only after both scans completed and `GetInventorySnapshot` returns their results.
The scans that answer a `RescanInventory` start after UniGetUI received that request.
When a scan is running at that time, UniGetUI waits for it to end and then starts the new scans.
Requests received while scans are waiting to start share those scans, so UniGetUI has at most one rescan waiting to start.
When a scan fails or cannot start, UniGetUI answers with an error, and the Agent treats every error code alike.
Besides listing installed packages and available updates, a rescan only refreshes package indexes: because of it, UniGetUI runs no repair or recovery action and installs, updates or uninstalls nothing.
A Reload is the reload of the package lists that the UniGetUI user requests.
The package-index refresh a Reload performs runs only for managers whose refresh updates a catalogue and nothing else, and is skipped for any manager whose refresh updates the manager itself or a working tree.

The Agent sends `RescanInventory` when a package operation that it sent to UniGetUI as `ExecuteBypassRequest` or `ExecutePackageOperation` reaches its final result, whether success, failure or `UNKNOWN`.
It sends the request on the connection that carried the operation, after it recorded the result in its operation journal and before it reports the result to the Authority.
When that connection is closed, the Agent sends no `RescanInventory`, including on another connection of the same instance.
The Agent waits for the response at most 3 minutes from recording the result, including the time the request is held unsent, and no longer than until 30 minutes after it sent the operation's last command, `ExecuteBypassRequest` or, after a fallback, `ExecutePackageOperation`.
The wait ends when the response arrives, when the connection closes or when that time has passed, and the Agent then reports the result.
On an error response, including the `UnsupportedCommand` that `CONTRACT.package-management.md §registration` specifies for a command UniGetUI does not list, the Agent ends the wait without sending another `RescanInventory`.
The response never changes the reported result: a rejected, unanswered or unsent `RescanInventory` only delays the report by the time the Agent waited.
The Agent also sends no `RescanInventory` when it could not record the result in its operation journal, when none of the operation's commands was written to the connection, when the delivery repeats an operation ID, when remote inventory is disabled, when the Agent service is already stopping once the result is recorded, or when the connection already has 8 outstanding requests.
When 8 operations are already waiting for a rescan, the Agent reports a further operation's result without sending `RescanInventory`.
The Authority does not infer from an operation result that a rescan completed.
An inventory request after the result still returns the last completed scan, as `CONTRACT.package-management.md §inventory` specifies.

The Agent has at most one outstanding `RescanInventory` per connection, and it counts as one of that connection's 8 outstanding requests.
An operation waits for a `RescanInventory` that the Agent sent after that operation reached its final result, never for one sent earlier.
While one is outstanding, the Agent holds at most one further `RescanInventory` unsent, which every operation finalized meanwhile shares.
It sends the held `RescanInventory` when the outstanding one ends, whether or not an operation still waits for it, so that its scans cover every operation finalized meanwhile.
A `RescanInventory` that is unanswered when an operation's wait ends stays outstanding.
The Agent closes a connection whose `RescanInventory` is unanswered 30 minutes after the Agent sent it.
Operations that wait for a rescan do not count toward the Agent's limits on concurrent discovery, inventory and package-operation requests, so none of those requests is refused as busy because of them.
When the Agent service stops during the wait, the Agent stops waiting, and the recorded result is unchanged and is returned to a later delivery of the operation ID as `CONTRACT.package-management.md §operations` specifies.

<a id="operations"></a>
## Package operations

The Agent runs each package operation on the bypass route, `CONTRACT.package-management.md §bypass-route`, on which UniGetUI forwards a request that the Agent wrote.
It runs an operation on the grant route, `CONTRACT.package-management.md §grant-route`, on which UniGetUI builds the request from the operation's fields, only as the bypass route's fallback for a UniGetUI that lacks the bypass route's command.
The operation type is exactly one of `install`, `update` or `uninstall`.
An install may replace an existing installation when the manager cannot prevent it.
The Authority-to-Agent request contains an operation ID, operation type, manager, source, package ID, requested version when applicable, scope, target user UUID, registry epoch and selected row's reported scope when applicable, but no bypass token.
An update may name its current execution feed or leave the source empty to use the manager's normal default feed.
Uninstall uses no feed and carries an empty source.
A nonempty source is a canonical Broker `Source.Name`, the identity that an inventory entry's `source_name` reports, never a display label.
`PackageOperationRequest.reported_scope` is optional string field 11 and is present for update and uninstall, even when empty, and absent for install.
The Authority copies that field from the selected observation without changing it.
The Agent rejects an update or uninstall when that field is absent.
The Agent accepts Broker manager names ignoring ASCII case and maps the inventory IDs `winps`, `pwsh` and `dotnet-tool` to `PowerShell`, `PowerShell7` and `Dotnet`, respectively, also ignoring ASCII case.
Broker manager names are spelled as the manager identifiers of [`CONTRACT.policy.md §managers`][policy managers].
An alias without an agreed mapping is rejected.

The Agent and the Broker refuse every remote uninstall that names the Devolutions Agent, and no local policy, setting or grant lifts this rule.
An uninstall names the Devolutions Agent when its manager and package ID are WinGet `Devolutions.Agent` or Chocolatey `devo-agent`, compared ignoring ASCII case after removing from the package ID a reference suffix that starts at its first `#` and then a version suffix that starts at its last `@`.
A WinGet uninstall also names it when its package ID contains the product code of the installed Devolutions Agent MSI in hyphenated form, compared ignoring ASCII case.
A read that finds no installed Devolutions Agent MSI finds no product code, which is not a failure to read it.
Only a WinGet uninstall can name the Devolutions Agent by its product code, so when the Agent cannot read the installed product code, it refuses every WinGet uninstall with the known failure `cannot verify that the operation does not uninstall the Devolutions Agent: nothing was started`.
It refuses any other uninstall that names the Devolutions Agent with the known failure `the Devolutions Agent cannot be uninstalled remotely: nothing was started`.
The Agent decides both refusals before it gives the Broker a bypass token or mints a grant, and each is the reported failure even when the Broker, the target user or every UniGetUI instance is unavailable.
An uninstall that the Agent does not admit, that arrives while remote writes are disabled, or that the Agent rejects as invalid gets the result of that check instead, and nothing is started for it either.
Unlike the capacity failures, the Agent records both refusals, so a repeated delivery of the operation ID returns the recorded failure.
The Broker applies the same rule on the grant route without consulting local policy, before it consumes a grant.
When the Broker cannot read the installed product code, it rejects every `Uninstall` grant request whose `Manager` is `Winget` with HTTP 422, `Code` `ValidationFailed` and the `Message` `the package broker cannot verify that the request does not uninstall the Devolutions Agent`.
It rejects any other `Uninstall` grant request that names the Devolutions Agent with the same status and code and the `Message` `the package broker does not uninstall the Devolutions Agent`.
On the bypass route, the Broker refuses the same uninstalls, including every WinGet uninstall while it cannot read the installed product code, with `ProtectedPackage` ([`CONTRACT.wire.md §protected-package`][wire protected package]), without using the bypass token.
A remote install or update of the Devolutions Agent is not refused by this rule.

<a id="bypass-route"></a>
### Bypass route

On the bypass route, the Agent writes a bypass request, gives the Broker a bypass token bound to it, and has UniGetUI send the request unchanged to the Broker's `POST /v2/package-requests/execute-bypass`, as [`CONTRACT.wire.md §bypass`][wire bypass] specifies.
The Broker runs the request without consulting local policy, and its reading of the request ([`CONTRACT.wire.md §bypass-reading`][wire bypass reading]) decides what runs, so the only checks that the Agent makes on this route alone are those it needs to write the request.

The bypass request is a JSON object with exactly the members of this table, which the Agent takes from the Authority request.

| Member | Value |
| --- | --- |
| `RequestId` | a new random UUID in lowercase hyphenated form |
| `Operation` | `Install`, `Update` or `Uninstall`, the operation type |
| `Manager` | the canonical Broker name of the manager, as `CONTRACT.package-management.md §operations` maps it |
| `Source` | for an install or update with a nonempty source, an object whose only member is `Name`, the source; absent otherwise |
| `Package` | an object whose members are `Id`, the package ID, and, for an install or update with a nonempty requested version, `Version`, that version |
| `Scope` | `User` for the scope `user`, and `Machine` for the scope `machine` |
| `Elevation` | `NonElevated` for the scope `user`, and `Elevated` for the scope `machine` |
| `OptIns` | for a WinGet install, an object whose only member is `NoUpgrade`, whose value is `{}`; absent otherwise |

The Agent compares the scope with `user` and `machine` ignoring ASCII case and rejects any other scope.
The scope is the only elevation choice that the Authority request makes, so a machine-scope operation runs with the target user's elevated token, a user-scope operation runs with the target user's own rights, and the Agent never writes `Elevation` `Elevated` with `Scope` `User`.
When the Broker cannot run a machine-scope operation with that token, the operation launches no manager process and ends `Failed`, as [`CONTRACT.wire.md §bypass`][wire bypass] specifies.
An uninstall's request has no `Source` and no `Package.Version`, whatever source and requested version the Authority sent, and [`CONTRACT.wire.md §bypass`][wire bypass] forbids `Source` on an uninstall.
An install or update without a source has no `Source`, which leaves the choice of source to the manager.
No member carries `reported_scope`, and UniGetUI does not check the selected row, so an update or uninstall acts on what the manager finds for `Package.Id` in `Scope`, which may be an installation other than the selected row.
`NoUpgrade` keeps a WinGet install from replacing an existing installation, as on the grant route.
The Agent rejects an operation whose package ID, or whose source or requested version when the request carries it, is outside the domain that [`CONTRACT.wire.md §package-request`][wire package request] gives the member it fills, so that it never sends a request that the Broker answers `BadRequest`.
It does not check whether the Broker can read the request, such as an elevated install or update without `Source` ([`CONTRACT.wire.md §bypass-reading`][wire bypass reading]), and the outcome table below covers the Broker's answer.
Elevated installs and updates use only sources from machine-wide configuration ([`CONTRACT.wire.md §bypass-reading`][wire bypass reading]), and the Agent does not verify the effective feed.

The Agent generates each bypass token from a cryptographically secure random source, with at least 128 random bits, in the form that [`CONTRACT.wire.md §bypass`][wire bypass] gives a bypass token, so that no process can guess a token it was not given.
It gives the Broker the token in process, bound to the bypass request, `RequestId` included, and to the SID of the target user, as [`CONTRACT.wire.md §bypass`][wire bypass] expects.
It never gives the Broker a token with the characters of one it gave before, and binds each token to one request, because [`CONTRACT.wire.md §bypass`][wire bypass] relies on the Agent for a token to start at most one operation.
How long the Broker holds a token that no request used is what [`CONTRACT.wire.md §bypass`][wire bypass] states.
The Agent records the operation in its journal before it gives the Broker the token, and gives the Broker the token before it sends `ExecuteBypassRequest`.
When the Broker does not hold the token it was given, the Agent sends nothing for the operation and reports the result that the outcome table below gives when no request used the token.

The `ExecuteBypassRequest` arguments are exactly `operationId`, the Authority's operation ID, `request`, the bypass request as JSON text, and `token`, the bypass token, each a string.
`request` is a string rather than an object so that UniGetUI passes on the Agent's text without parsing it.
UniGetUI answers `InvalidArguments` without sending anything when the arguments are not exactly these or when `token` is not in the form that [`CONTRACT.wire.md §bypass`][wire bypass] gives a bypass token.
Otherwise, UniGetUI sends `POST /v2/package-requests/execute-bypass` over the Broker execution pipe with `Content-Type: application/json`, exactly one `X-Devolutions-Bypass-Token` header whose value is `token`, and the UTF-8 encoding of `request`, without a byte order mark, as the body.
UniGetUI does not rebuild, reinterpret or check the body, so that the Broker receives exactly the request that the token binds.
It opens the execution pipe with the access rights and security quality of service of the grant route, and authenticates the pipe server as `CONTRACT.package-management.md §registration` states.
It sends `token` with no other request and `request` with no other token, does not copy the token into exceptions, traces or logs, and never runs the operation locally or on the grant route.
Before it answers, UniGetUI may send the same request again with the same token where [`CONTRACT.wire.md §transport`][wire transport] or [`CONTRACT.wire.md §bypass`][wire bypass] lets a client send a request again; once it has answered, it sends the request no more.
UniGetUI answers once it has stopped sending the request, without waiting for the operation to end: with `ok` true and the result `{}` when the Broker's last response to the request was a bypass response or a replayed bypass response, and with the error `Failed` otherwise.
An answer to `ExecuteBypassRequest` says what UniGetUI saw, not whether an operation started, because same-user code may write frames on the connection (`CONTRACT.package-management.md §registration`).

When UniGetUI answers, whatever the answer, the Agent withdraws the token unless a request has used it.
A withdrawal and a request presenting the token never both take effect: either the request used the token first, or the request starts no operation, and no request uses the token after the withdrawal.
A withdrawal tells the Agent whether a request had used the token.
When the answer is `UnsupportedCommand` and the withdrawal found the token unused, the Agent falls back to the grant route: it issues a new grant and sends `ExecutePackageOperation` on the same connection, and the operation continues as `CONTRACT.package-management.md §grant-route` specifies.
On any other answer, without an answer, or when a request used the token, the Agent does not fall back.
After the withdrawal, no request can start an operation with the token, so the fallback does not run the operation twice, even when the answer did not come from UniGetUI.
An answer that arrives after the Agent recorded the operation's result changes nothing.
Neither `Hello` nor `Welcome` says which commands an instance supports, so the Agent learns that an instance lacks `ExecuteBypassRequest` only from this answer.
While its operation journal retains the operation ID, the Agent sends `ExecuteBypassRequest` for it at most once and only to the resolved instance.

The Agent learns the outcome from the Broker in process, never from UniGetUI's answer or the operation's event channel.
Until the Agent's wait ends, however long the Broker holds or remembers the token on the bypass route, the Broker shows the Agent whether a request used the token and, once one did, the operation it started: its `OperationId`, its status ([`CONTRACT.wire.md §operations`][wire operations]), whether its manager process was launched, and that process's exit code once it exited on its own, as the `StartedAt` and `ExitCode` members of [`CONTRACT.wire.md §status`][wire status] state them.
The Agent waits until the operation's status is terminal, the Broker does not hold the token and no request used it, the Agent stops, or 30 minutes have passed since it gave the Broker the token, whichever comes first.
When the Agent proves that it did not write `ExecuteBypassRequest` to the connection, it withdraws the token and the wait ends.
When the wait ends while no request has used the token, the Agent withdraws the token first, so that no request uses it afterwards.
The Agent durably records start evidence before it continues to wait.
Unless it falls back to the grant route, it reports the result of the first row of this table that matches what the Broker shows when the wait ends.

| The Broker shows | Result | `execution_started` |
| --- | --- | --- |
| no request used the token | known failure `the package broker did not start the package manager: nothing was started` | absent |
| a request used the token, and the Broker no longer holds the operation it started | `UNKNOWN` | true when the Agent recorded start evidence, absent otherwise |
| a terminal status, and no launched manager process | the known failure of the first row | absent |
| `Completed` | known success | true |
| `Failed`, and an exit code | known failure in the exit-code format of `CONTRACT.package-management.md §grant-route` | true |
| `Failed` or `Canceled`, and a launched manager process without an exit code | `UNKNOWN` | true |
| a status that is not terminal | `UNKNOWN` | true when the manager process was launched, absent otherwise |

For a manager that `CONTRACT.package-management.md §grant-route` does not list among the managers whose exit code establishes the outcome, the Agent reports `UNKNOWN` instead of a known success or of a known failure with an exit code, because only for the listed managers are the Broker's launch paths known to return the manager's own exit code.
Each response to UniGetUI's request ([`CONTRACT.wire.md §bypass`][wire bypass]) reaches the Agent only through what the Broker shows:

- the bypass response used the token and started the operation;
- the replayed bypass response started nothing and names the operation that the token started;
- `BypassTokenRejected`, `ProtectedPackage`, `BypassRequestUnreadable` and `BrokerBusy` started nothing and did not use the token, so unless another request has used or uses the token, the operation ends with the known failure when the wait ends;
- after any other response, such as `InternalError`, or none, whether a request used the token is only what the Broker shows.

[`CONTRACT.wire.md §bypass`][wire bypass] limits when a request presenting a token that the Broker holds is `BrokerBusy`, so requests that present another token, or none, do not make UniGetUI's request `BrokerBusy`; they can still make the Broker close the connection of UniGetUI's request without reading it or responding ([`CONTRACT.wire.md §transport`][wire transport], `CONTRACT.package-management.md §broker-grant-errors`).

<a id="grant-route"></a>
### Grant route

The grant route runs an operation for a UniGetUI that answers `ExecuteBypassRequest` with `UnsupportedCommand`, and the Agent uses it only as the fallback of `CONTRACT.package-management.md §bypass-route`.
A check by which this section has the Agent reject an operation applies only on this route: on the fallback, the operation ends with the result of that check, and the Agent sends nothing more for it.
`CONTRACT.package-management.md §broker-grant-response` and `CONTRACT.package-management.md §broker-grant-errors` give the Broker's responses on this route.
`ExecutePackageOperation` accepts only the argument members listed in `CONTRACT.package-management.md §registration`.
UniGetUI rejects any other argument member before submitting the request to the Broker.
Remote writes allow install, update and uninstall for Broker-supported managers when they run unelevated with the target user's token.
An operation runs elevated only when its manager is WinGet and the administrator requests `Machine` execution scope.
The Agent rejects `Machine` execution scope for other managers.
When a Broker builder supports an installed-scope selector, it passes the selected row's reported scope to the manager.
WinGet instead uses the administrator's requested execution scope.
An install requires a nonempty canonical Broker source name, not the inventory display label.
For WinGet update and uninstall, the administrator selects the package by manager and package ID and chooses its execution scope independently of the row's reported scope.
For other managers, update and uninstall identify the installed package by manager, package ID and the selected inventory row's raw `reported_scope` without proving its original source.
The Agent forwards `reported_scope` to UniGetUI unchanged as `reportedScope`.
UniGetUI rejects a write targeting an existing installation when it cannot identify the authorized row.
An installation with `UNKNOWN` ownership may be updated or uninstalled unelevated.
The administrator may request an elevated WinGet update or uninstall without a claim about the row's ownership.
When the manager cannot select the authorized row by scope, UniGetUI checks its current installed list immediately before submission.
It rejects the operation unless exactly one listed installation matches the manager and package ID and that installation is the authorized row.
The installed list may omit an installation that the manager can act on, so the manager may affect another installation accessible to the target user's unelevated token.
The Agent mints an opaque, short-lived, single-use grant held in the Broker's memory.
The grant binds the target user SID, operation type, manager, source, package ID, version, scope, requested elevation and Broker request ID.
UniGetUI sends `POST /v1/package-operations/execute-grant` over the Broker's named pipe while running unelevated as the target user.
UniGetUI opens the execution pipe with `GENERIC_READ | FILE_WRITE_DATA` and `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, never `GENERIC_WRITE`, which includes `FILE_CREATE_PIPE_INSTANCE`; the Broker grants that right only to SYSTEM and Administrators, so an open requesting it fails for standard users.
The request uses `Content-Type: application/json`, `Accept: application/json` and exactly one `X-Devolutions-Package-Grant` header.
Before sending the grant, UniGetUI authenticates the pipe server as the live Broker service.
It uses the server authentication in `CONTRACT.package-management.md §registration`.
The Broker accepts `application/json` content types with parameters, including `charset=utf-8`; the JSON body is UTF-8.
The `Accept` value is exactly `application/json`, ignoring case and surrounding whitespace.
The grant is 1 to 2,048 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9._~:-]*`.
Header names are case-insensitive; duplicate grant or `Accept` headers are rejected.
The client validates the grant before sending it and does not send it with any other Broker request.
The Broker independently validates the decoded request and the pipe caller's SID against the grant before execution, and atomically consumes a matching grant while creating its outcome record.
The caller is the named pipe's connected client security context, which must also match the captured connecting process.
A client that delegates its connected handle delegates that connection's authority.
The Broker rejects an invalid, expired, reused or mismatched grant rather than applying local policy.
The Broker rejects missing, duplicate, invalid or unsupported grant requests before consuming a grant or starting work.
Once consumed, a grant is never restored, even if submission or response delivery fails.
The legacy `POST /v1/package-operations/execute` route rejects any request carrying the grant header.
If the grant route is unavailable, including an older Broker's 404 response, UniGetUI does not retry through the legacy route or execute locally.
The Agent, UniGetUI and Broker reject execution-affecting fields not authorized by the grant.
The Authority request does not authorize custom parameters or hooks, so remote requests carrying them are rejected.
UniGetUI's broker request builder maps source, custom parameters and pre-operation, post-operation and kill-before-operation commands into the request.
These execution-affecting fields are visible in the [UniGetUI broker request builder][UniGetUI broker request fields].

The Broker request's `Operation` must match the Authority operation type.
The Agent sends the canonical Broker name to UniGetUI.
The Broker compares `Manager` to the authorized manager using ASCII case-insensitive comparison of the Broker enum spelling.
`Source.Name`, `Package.Id` and a nonempty requested version are compared exactly as decoded Unicode strings, without trimming or case folding.
For an update with an empty source, `Source.Name` is empty and `Source.Url` is absent; the grant binds the choice of the manager's default feed.
For uninstall, `Source.Name` is empty and `Source.Url` is absent.
An empty requested version requires an absent Broker `Package.Version`; a nonempty requested version must not be dropped or replaced.
The Broker compares `Options.Scope` to the scope bound by the grant.
For WinGet and all installs, that scope is the administrator's requested execution scope.
For PowerShell and PowerShell 7 updates, and PowerShell 7 uninstalls, `reported_scope` selects the Broker scope: `user` or `machine` ignoring ASCII case maps to `User` or `Machine`, an empty value maps to an absent scope, and any other nonempty value is rejected.
When that scope is absent, UniGetUI applies the unique-row rule before submission.
For other updates and uninstalls, the Broker scope is `User` and UniGetUI applies the unique-row rule.
The Broker rejects any `Source.Url` the grant does not authorize.
Matching a source name or URL in the request alone does not establish the feed the manager uses.
For install and update, the grant binds the requested source name or the choice of the target user's default feed.
Elevated operations are limited to WinGet in machine scope.
Elevated WinGet installs and updates rely on WinGet's administrator-protected source configuration; the Agent and Broker do not verify the effective feed or whether the installed WinGet version enforces that protection.
A user-scope operation that requires elevation is rejected.
It rejects `Package.Architecture`, `Package.Channel`, a custom install location, custom parameters, pre-operation or post-operation commands, and kill-before-operation entries.
It also rejects `Interactive`, `SkipHashCheck`, `PreRelease` and `UninstallPrevious` when true.
When the manager's Broker builder supports `NoUpgrade`, the Agent binds it as true and the Broker requires it for an install.
Any future execution-affecting request field must be explicitly authorized or rejected.

The Broker requires `RequestKind` to be `PackageRequest` and `RequestVersion` to be `1.0`.
The request is a JSON `PackageRequest`; unknown or duplicate fields at any object level are rejected.
The Agent generates a Broker request ID as a lowercase, hyphenated UUID and binds it to the grant.
UniGetUI preserves that ID, and the Broker rejects a different `RequestId`.
`CreatedAt` is excluded from the grant; the Broker parses it as an RFC 3339 timestamp and measures grant expiry independently of it.
The Broker's request-ID deduplication includes `CreatedAt` in its request fingerprint.
The Broker requires `Client.Transport` to be `HttpNamedPipe` and `Client.RequestedElevation` to match the grant.
It resolves `Client.EffectiveUser` to the authenticated pipe caller's SID and verifies `Client.ClientExecutablePath` against the retained process image.
Those two string values are excluded from the grant; their verified SID and image must match the authenticated process, and the SID must match the grant.
`Client.ClientVersion` is excluded from the grant and is not evidence of authorization.
The actual execution token must have exactly the elevation bound to the grant.
The Broker rejects an elevated request unless the Authority requested WinGet `Machine` execution scope.
`IncludeCommandPreview` must be false, and `CaptureOutput` must be true.
UniGetUI uses captured stdout and stderr only for local result parsing; it does not send them to the Agent or Authority or write them to logs.
For grant operations, the Broker authenticates the connecting process before sending any event frames and rejects an unverified connector without disclosing output.
This check does not prevent another process with a duplicate connected handle from reading the frames.
The grant client authenticates the event pipe as described in `CONTRACT.package-management.md §registration`.
The legacy event pipe and its user-SID access rules remain unchanged.
For grant operations, the Broker emits `Finish` only after both output readers have completed without losing data.
On a read failure, reader panic, invalid UTF-8, output overflow or other loss, it closes the event stream without `Finish`.
The grant client accepts output only after a valid `Hello` and `Finish` with no overflow or malformed frames and only when it can establish that no output was lost or injected.
The v1 event stream cannot establish completeness: another reader can consume whole frames without leaving a gap visible to the client.
Output never establishes a package outcome; when the operation's verdict depends on output, the Agent reports `UNKNOWN`.
When the Broker record shows that the process exited, its exit code establishes the outcome.
This rule applies only when the Broker launches the manager directly or through a wrapper that returns exactly the manager's exit code when it starts and a nonzero code when it cannot start.
Because the record does not identify the launch path, the rule applies to a manager only when every Broker launch path for that manager meets this condition.
The managers that meet it are `Winget`, `PowerShell`, `PowerShell7`, `Bun`, `Cargo`, `Dotnet`, `Npm`, `Pip`, `Scoop` and `Vcpkg`, named as in `CONTRACT.package-management.md §operations`'s manager mapping.
`PowerShell` and `PowerShell7` run PowerShell commands in the PowerShell process that the Broker launches, so for them the manager's exit code is that process's: 0 when every command completes without error and nonzero otherwise.
Otherwise the Agent reports `UNKNOWN`.
A nonzero code from such a wrapper may mean that the manager could not start, such as 9009 from `cmd.exe`, and is a known failure in the format below.
Exit code 0 is a known success.
Any other exit code is a known failure whose error is exactly `<manager> exited with code <N>`.
`<manager>` is the Authority request's `manager` string, unchanged.
`<N>` is the exit code as an unsigned 32-bit integer in plain decimal.
For example, a `Winget` request whose process exits with `0x8A150010` fails with `Winget exited with code 2316632080`, not `-1978335216`.
An exit code does not prove the package's state: exit code 0 can mean that nothing changed, and a nonzero code can be a success that needs a restart.

The Broker atomically records consumption of each grant in memory before starting its authorized operation.
The record is bound to the issued grant and Broker request ID and records positive evidence of process start and termination, including the exit code when available.
The Agent reads the record in process; a registration response alone cannot establish start, failure or success.
A missing, evicted or restart-lost record, a mismatch, or an outcome that cannot otherwise be verified is `UNKNOWN`.
A Broker rejection establishes only that the rejected request started no work; it does not prove that another request did not or cannot consume the same grant.
After a grant has been made available to UniGetUI, the Agent reports an unverified outcome as `UNKNOWN`, not a definite failure.
The in-memory Broker record need not survive a restart.
The Agent waits up to 60 seconds from dispatch to observe a Broker record.
When the first record observed within that wait is `Consumed`, the Agent waits up to 60 seconds from that observation for `Started` or `Exited`, without exceeding 30 minutes from dispatch.
Once the Broker proves the process started, the Agent waits for it to exit while its record remains available and has not become `Unobservable`, until the Agent stops or 30 minutes have elapsed since dispatch began.
When an execution fails or is cancelled without a recorded exit, the Broker marks its retained record `Unobservable`.
The Agent reports `UNKNOWN` when it observes `Unobservable`.
When the Agent proves that it did not send `ExecutePackageOperation` to UniGetUI, it withdraws the grant and stops waiting once it has recorded the current state of the Broker record, keeping any start evidence or exit that record shows.
The Agent durably records observed start evidence before continuing to wait for termination.
A wait that ends without evidence of exit reports `UNKNOWN`.

The .NET broker passes `--source` for install and for updates with an explicit source, which overrides NuGet configuration including Package Source Mapping.
The source override is documented in [dotnet tool install].
The Broker-owned record is looked up by the issued grant and Broker request ID, not by an operation ID supplied in a registration response.
A rejection is a failure only before a grant for that operation has been made available and when the journal confirms that no earlier submission could have started.

<a id="operation-results"></a>
### Results and the operation journal

An operation result identifies the operation ID.
When the outcome is known, it reports success or failure with a nonempty error on failure.
When the Agent cannot recover an operation's outcome, it reports `UNKNOWN`.
The Agent treats a journal record of failure with an empty error as unrecoverable.
The Authority treats a known-failure result with an absent or empty error as malformed, records `UNKNOWN`, and does not retry automatically.
`PackageOperationResult.execution_started` is optional field 5.
The Agent sets it to true only when the Broker's in-process record proves that the operation's process started; otherwise it is absent.
The Authority treats false like absence; neither proves that the operation did not start or permits a retry.
The Agent sends an `UNKNOWN` result in `DeviceManagementReport.package_operation_unknown` with field number 5.
It sends a known result with status `UNSPECIFIED` in `DeviceManagementReport.package_operation_result` with field number 2.
The Authority does not record success or failure for a result whose field and status disagree.
The Authority ignores `success` when the status is `UNKNOWN`.
Agent and Authority versions must both understand `UNKNOWN` when they exchange operation results, including queued results after reconnect or rollback.
Mixed versions that do not satisfy this requirement are unsupported.
The Agent durably records an operation before giving the Broker a bypass token for it or making a grant for it available, and does not submit another operation for the same operation ID.
The Authority's new operation ID is a UUID in 36-character lowercase 8-4-4-4-12 hexadecimal form.
The Agent compares and echoes the ID exactly as sent.
A recorded operation retains its replay rules even when its ID is outside that form.
An ID proven not to be recorded and outside that form is malformed.
The Agent neither starts nor journals a malformed request, logs a warning once per connection, and sends no report for it.
Correlated-report and capacity-failure guarantees do not apply to malformed requests.
A recorded ID too long to fit in a channel report cannot be answered.
For a repeated delivery with the same operation ID and payload, the Agent returns the recorded result or attaches it to the active operation.
The Agent checks for a recorded operation before applying operation capacity limits.
While a journal lookup or operation is in flight, the Agent retains only the most recent response attachment for that operation ID.
When the final journal write fails, the Agent reports `UNKNOWN` for that delivery.
The write may nevertheless have installed the record, so a later delivery returns its valid recorded result or `UNKNOWN` if none can be recovered.
When journal writes cannot preserve observed start evidence, a later redelivery may omit evidence reported by the original delivery.
When the journal's deduplication index budget cannot fit another operation, an ID proven not to be recorded or in flight receives the known failure `agent journal full: nothing was started`.
Otherwise, when operation or journal-admission capacity is full, an ID proven not to be recorded or in flight receives the known failure `agent busy: nothing was started`.
While the journal refuses new writes, as described below, `UNKNOWN` takes precedence over both failures.
The budget counts orphan record names as well as indexed names.
The Agent logs a warning about the full journal once per connection.
The Agent does not record either failure.
Either answer means this Agent process had not admitted or started an operation with that ID when it decided to refuse the delivery.
After any Authority receives a known result for an operation ID, including either capacity failure, no Authority sends that ID again.
An administrator's retry is a new operation with a new ID.
An operation ID identifies one operation across all of an Agent's Authorities.
Authorities that send the same ID coordinate its deliveries and results.
Because the Agent does not record either failure, a later delivery of that ID is treated as new unless the ID has since been recorded, even if the Authority violates that rule by sending it after receiving the failure.
If an ID has been sent to the Agent more than once and the Authority cannot prove that at most one delivery reached the Agent, it treats either capacity failure as provisional.
It does not record or display a provisional capacity failure as the operation's outcome.
Any result for that ID other than these two capacity failures, including `UNKNOWN`, takes precedence over a provisional capacity failure regardless of arrival order.
The Authority ignores either capacity failure after a result that is not one of those two failures.
If the Authority knows that at most one delivery reached the Agent, either capacity failure is a final known result.
DVLS does not redeliver an operation ID, so either failure is final for DVLS.
Saturated journal admission does not itself block the Agent from processing channel traffic.
The Agent imposes no package-operation rate limit on the Authority.
The journal assumes that, while the Agent holds it open, this Agent process is its only writer.
The in-memory membership does not see records another process creates under a privileged account until the next Agent start.
A delivery whose operation ID matches a recorded or in-flight operation but has a different payload is rejected without submission and reports `UNKNOWN`.
When the Authority has recorded a known result for an operation ID, a later `UNKNOWN` for that ID does not replace it.
When an operation's index entry survives but its record is missing or corrupt, that operation reports `UNKNOWN` without dispatch, and other operations continue without recovery.
When the Agent detects an unindexed record, or a records directory or index that is missing, replaced, corrupt or inconsistent with its records, it refuses new remote package writes on that device and reports `UNKNOWN`.
After detecting a missing index, the Agent does not recreate it during that process's lifetime.
When an index write fails, the Agent also refuses new remote package writes.
During refusal, a repeated delivery with the same payload and an intact, valid record returns its recorded status without dispatch.
A delivery without a record, or with a missing or corrupt record, reports `UNKNOWN` without dispatch.
An intact record without a recorded outcome reports `UNKNOWN` during refusal, unless this Agent process still has that operation in flight; a delivery with the same payload then attaches to it, and the most recent attachment receives its result without another dispatch.
The refusal lasts for the life of the Agent process; a later Agent start that finds the index intact and listing every record accepts writes again.
Discovery and inventory remain available when their own dependencies are healthy.
Already active operations are not assumed to have stopped.
An operation admitted before the refusal still records its start evidence and outcome when those writes succeed.
After restart, if an index entry and its record are both lost, the surviving journal cannot identify that operation and the operation ID may execute again.
If the Agent detects during admission that the index or records directory was removed or replaced, it reports `UNKNOWN` for that delivery without dispatch.
An interrupted index replacement does not discard the entries that the Agent persisted before it began the replacement.
When the operation journal is missing, the Agent creates a new one; operations recorded only in the missing journal may execute again.
The Authority may submit a new operation ID after an `UNKNOWN` outcome only by explicitly accepting that the earlier operation may have completed.
The Broker's request-ID replay tracking does not replace this Authority operation-ID tracking.
A lost or malformed response after submission is not evidence of failure.
An unrecoverable record in an existing journal is `UNKNOWN`, and any UniGetUI recovery query uses the same resolved instance.
Local broker policy is bypassed only for a valid DVLS-authorized operation; local policy continues to govern user self-service operations.
The exact requested-version semantics for each operation are provisional as described in `CONTRACT.package-management.md §provisional-decisions`.

<a id="broker-grant-response"></a>
## Broker grant response

A successful grant execution returns HTTP 200, `Content-Type: application/json` and a JSON object with the following fields.
All fields are required and non-null unless marked optional.
Unknown or duplicate members are rejected at every object level.

| Field | Value |
| --- | --- |
| `ResponseKind` | The string `GrantExecutionResponse`. |
| `ResponseVersion` | The string `1.0`. |
| `Server` | An object with `ServerVersion`, a string of 1 to 128 characters, and `Transport`, either `HttpNamedPipe` or `HttpLoopbackSimulator`. |
| `RequestId` | The submitted Broker request ID. |
| `ReceivedAt`, `CompletedAt` | RFC 3339 UTC timestamps. |
| `Request` | An object with optional nullable `Manager` (Broker manager enum), `Source` (string), `PackageId` (package-identifier string) and `Operation` (`Install`, `Update` or `Uninstall`). |
| `Authorization` | An object containing only `Kind`, whose value is `RemoteGrant`. |
| `Operation` | An object containing `OperationId`, `Status`, `SubmittedAt` and optional nullable `EventChannel`. |
| `Operation.OperationId` | The Broker-issued operation ID. |
| `Operation.Status` | One of `Starting`, `Running`, `Canceling`, `Completed`, `Failed` or `Canceled`. |
| `Operation.SubmittedAt` | An RFC 3339 UTC timestamp. |
| `Operation.EventChannel` | When present, an object with `Kind: LocalPipe` and a `Path` string of 1 to 1,024 characters. |

`Policy`, `Decision`, `RuleId` and `Diagnostics` are forbidden, including as null values.
Responses contain no grant value, captured stdout or stderr, command preview or execution command line.
The client checks the route, HTTP status, response kind, version, authorization, echoed request ID and operation before using the response.
It does not rely on response headers, which the named-pipe transport may not expose.
If required output is unavailable, truncated, overflowed, stolen or unparseable, the result is `UNKNOWN` unless another trusted source establishes the outcome.

<a id="broker-grant-errors"></a>
## Broker grant errors

Except for an older Broker's 404, a rejected request returns an `ErrorResponse` JSON object with required `ResponseKind`, `ResponseVersion`, `Server`, `Code` and `Message` fields.
`ResponseKind` is `ErrorResponse`, `ResponseVersion` is `1.0`, and `Server` has the same shape as in `CONTRACT.package-management.md §broker-grant-response`.
`Message` is a nonempty string of at most 2,048 characters.
An optional non-null `Details` array contains objects with optional nullable `Code` and `Path` strings of at most 128 and 512 characters, respectively, and a required nonempty `Message` of at most 2,048 characters.
Unknown members, `Validation` and `Management` are rejected.
Messages and details contain no grant value, captured output, command preview or execution command line.

| Rejection | HTTP | `Code` |
| --- | --- | --- |
| Missing grant | 401 | `Unauthenticated` |
| Duplicate, malformed, empty or oversized grant header | 400 | `BadRequest` |
| Invalid, expired, consumed or mismatched grant, or unauthorized request fields | 403 | `Forbidden` |
| Any grant header on legacy `/execute` | 400 | `BadRequest` |
| Missing, duplicate or unsupported `Accept`, or unsupported request version | 400 | `BadRequest` |
| Failed pipe-client authentication | 401 | `Unauthorized` |
| Ambiguous source name or other non-policy security validation failure | 422 | `ValidationFailed` |
| Malformed request JSON or unknown request field | 400 | `BadRequest` |
| Request body over the Broker limit | 413 | `PayloadTooLarge` |
| Unsupported request content type | 415 | `UnsupportedMediaType` |
| Conflicting request or operation identity | 409 | `Conflict` |
| Grant route not implemented by a rebuilt Broker | 501 | `UnsupportedEndpoint` |
| Grant route absent on an older Broker | 404 | No structured body is required. |
| Broker over its connection limit, overall or for the caller's user, for a request it does not serve over the limit as described below | 503 | `BrokerBusy` |

The Broker classifies a connection over its connection limit from its request line and headers, before routing the request.
A `POST /v1/package-operations/execute-grant` request with exactly one grant header naming a pending grant, one that is issued, unexpired, unconsumed and not revoked, is served instead of refused, unless 8 such connections are already being served or another one presents the same grant.
A connection stops counting against these 8 when its grant expires, even while the Broker is still serving it, and the Broker never consumes an expired grant.
A `POST /v2/package-requests/execute-bypass` request with exactly one `X-Devolutions-Bypass-Token` header whose value is a token that the Broker holds is also served instead of refused, except while [`CONTRACT.wire.md §bypass`][wire bypass] lets the Broker answer it `BrokerBusy`.
A request over the limit that is served in neither of these ways gets the busy reply, which therefore never consumes a grant.
The Broker sends `BrokerBusy` only in the busy reply, so a client tells that reply from any other 503 by its code, without reading headers.
The Agent never runs more than 8 concurrent package operations, so while UniGetUI presents each of its grants once, before it expires, and no other connection presents them, the Broker never answers the Agent's grant requests busy, whatever other connections it has.
A busy reply to a grant request therefore means that one of these conditions did not hold; like any other rejection, it does not establish the operation's outcome.
While the Broker is already reading or answering 16 connections over its limit, not counting those it serves over the limit as described above, it closes a further one without reading its request or responding, whatever request the connection carries, which also consumes no grant; when that request's path starts with `/v2/`, this is the close that [`CONTRACT.wire.md §transport`][wire transport] allows.
Each rejection starts no work for that request.
It consumes no grant, except that a consumed grant may have been used by an earlier request.
Another concurrent request may independently consume the same grant.
No rejection establishes that the overall granted operation did not or cannot start.
When several defects apply, the Broker may return any corresponding error from the table.
An HTTP parser may close the connection or return a transport-level error for an oversized wire header.
The client does not copy an untrusted response body or grant into exceptions, traces or logs.
Other errors, disconnects, timeouts and malformed or lost responses do not prove that work did not start.
The client reports an unresolvable outcome as `UNKNOWN` and does not retry either execute route.
The shared SDK exposes `ExecuteGrant(request, grant, cancellationToken)` returning `GrantExecutionResponse`, and `OpenGrantEventChannel(response, cancellationToken)` returning an operation event channel.
Existing status and cancellation requests use the Broker-issued operation ID without a grant header.

<a id="provisional-errors"></a>
## Provisional error-code proposal

No error-code spelling or operation-status vocabulary other than `UNKNOWN` is agreed yet.
The following codes are proposals only and must not be treated as a final wire contract:

| Code | Proposed meaning |
| --- | --- |
| `INVALID_BYPASS_TOKEN` | The token is invalid, expired or already used. |
| `TARGET_USER_MISMATCH` | The named-pipe caller SID differs from the token's target user SID. |
| `NO_INSTANCE_FOR_TARGET` | No live UniGetUI instance belongs to the requested target user SID. |
| `UNIGETUI_NOT_RUNNING` | No live UniGetUI instance is available. |
| `UNSUPPORTED_MANAGER` | The package manager cannot be routed through the Broker. |
| `BROKER_ROUTE_UNAVAILABLE` | The operation cannot use the Broker route. |
| `UNAUTHORIZED_OPERATION_FIELDS` | The request contains execution-affecting fields that are not covered by its token. |

<a id="provisional-decisions"></a>
## Provisional decisions (confirm with Benoit)

The following defaults are proposals and are not normative until confirmed.
Extension framing lands after beta; beta package-management messages remain in their own namespace.
The target extension framing has the Agent advertise each extension name and supported version range in `Hello`.
The Authority opens a channel with a channel ID, extension name and version, and the Agent accepts or refuses the open.
The Agent refuses an unknown extension or one disabled by local configuration.
Data messages carry a channel ID and opaque payload, and either party may close a channel with a reason.
Package management is the first separately versioned extension.
An operation result does not itself update package records.
The requested-version field is optional where an operation does not use a version; its exact meaning for each operation is unresolved.
The endpoint errors use the proposed codes in `CONTRACT.package-management.md §provisional-errors`, and neither permits retrying the write against another endpoint.
A transport disconnection does not prove that an operation failed.
While its operation journal retains the operation ID, the Agent does not replay it automatically after disconnection or restart.

<a id="external-changes"></a>
## Required changes outside this repository

UniGetUI must expose each safely reportable canonical Broker source name as `sourceName` independently of its display label, or leave `sourceName` empty when it cannot establish that identity.
UniGetUI must pass the Agent-minted operation token through IPC to the package broker's named pipe without elevating its process.
For `ExecutePackageOperation`, UniGetUI must reject remote operations when broker routing is disabled, the manager is unsupported, the source cannot use broker routing, or the token does not authorize all execution-affecting fields; it must not fall back to local process execution.
This fail-closed requirement covers the existing local-fallback paths in [PackageOperations.cs][UniGetUI operation fallback].
UniGetUI must implement `ExecuteBypassRequest` as `CONTRACT.package-management.md §bypass-route` specifies.
The current fixed mapping is in [`BrokerRequestBuilder.TryMapManagerName`][UniGetUI manager mapping] at commit `da6be7b86100302a79a208e7ab4d5c6fcd695fd5`.
A Broker route for the UniGetUI `Installer` manager requires feed-item resolution, installer hash, identity and signature verification, and installed-version receipt handling; adding a manager enum value alone is insufficient.
These operations are implemented in the pinned [WinInstaller runner], [WinInstaller manager] and [Installer receipt] sources.
DVLS stores the target user UUID and package scope without storing the target user SID.
DVLS/RDM shows the Agent-reported user and session in an instance picker and sends the selected target user UUID and registry epoch with every operation.

[UniGetUI manager mapping]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.AgentBroker/BrokerRequestBuilder.cs#L201-L221
[UniGetUI operation fallback]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Operations/PackageOperations.cs#L387-L514
[UniGetUI broker request fields]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.AgentBroker/BrokerRequestBuilder.cs#L53-L84
[UniGetUI package scope aliases]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Enums/Enums.cs#L11-L18
[dotnet tool install]: https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-tool-install#options
[WinInstaller runner]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/Internal/WinInstallerRunner.cs#L30-L106
[WinInstaller manager]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/WinInstaller.cs
[Installer receipt]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/Internal/InstallReceipts.cs
[wire def bypass token]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#def-bypass-token
[wire transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
[wire package request]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#package-request
[wire protected package]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#protected-package
[wire bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
[wire bypass reading]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass-reading
[wire operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations
[wire status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
[policy managers]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.policy.md#managers
