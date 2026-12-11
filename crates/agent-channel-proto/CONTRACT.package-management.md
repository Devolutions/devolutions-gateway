# Package management contract

This contract defines the package-management interface between the Agent and DVLS, with UniGetUI and the package broker participating in operation execution.
The provisional decisions below are proposals and are not normative until confirmed.
`channel.proto` defines the Agent-to-Authority package-management messages.
The UniGetUI IPC and broker request details below describe cross-component behavior, not additional protobuf messages.

<a id="definitions"></a>
## Definitions

- **Authority**: DVLS, which sends package-management requests and stores reported inventory.
- **Agent**: Devolutions Agent, which discovers UniGetUI instances, routes requests and reports results.
- **Broker**: the Agent package broker, which validates bypass tokens and executes operations.
- **Bypass token**: the single-use authorization the Agent issues for one Authority-ordered package operation, which the Broker runs without evaluating local policy.
- **Instance**: one running UniGetUI process and its IPC endpoint.
- **Target user SID**: the Windows user SID whose session supplies the UniGetUI instance for an operation.
- **Scope**: proven user or machine installation ownership, or unknown when ownership cannot be established.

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
| `InventoryReport` | Agent to Authority | `report_id`, `last`, `target_user_uuid`, `registry_epoch`, `page_index`, `page_count`, `packages`, `managers`, `sources` |
| `PackageManager` | Agent to Authority | `name`, `installed`, `enabled`, `version`, `installed_scan`, `installed_scan_completed_at`, `update_scan_completed_at` |
| `InventoryUnavailable` | Agent to Authority | `target_user_uuid`, `registry_epoch`, `reason` |
| `InstalledPackage` | Agent to Authority | `manager`, `source`, `source_name`, `id`, `name`, `version`, `available_version`, `scope`, `reported_scope` |
| `PackageOperationRequest` | Authority to Agent | `operation_id`, `type`, `manager`, `source`, `package_id`, `version`, `scope`, `target_user_uuid`, `registry_epoch`, `reported_scope` |
| `UniGetUIOperationRequest` | Agent to UniGetUI | `operation`, `grant` |
| `BrokerOperationRequest` | UniGetUI to Broker | `operation`, `grant` |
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
When writes are disabled, the Agent rejects a new operation without contacting UniGetUI or issuing a bypass token.
Previously journaled operation IDs retain their recorded status.
Neither switch disables discovery.
Neither switch gates software catalog synchronization, because a catalog changes what users are offered but installs nothing by itself.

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
While its operation journal retains the operation ID, the Agent sends the write at most once to one resolved instance and does not retry it against that or another endpoint.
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
Bypass execution stays on the Broker execution pipe.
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
On the execution pipe, a failed check is a transport failure that is never retried on another route; after the request was sent, the outcome is `UNKNOWN`.
The issuing Broker keeps bypass tokens in memory, and a bypass token becomes invalid when that Broker instance stops.
The bypass client applies the same server check to the event connection and requires its server PID to match the execution connection; an event authentication failure after submission is `UNKNOWN`.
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
The client process ID identifies only the process that connected; same-user code may be able to duplicate the connected handle and read or write later frames, including `Request` arguments that carry a bypass token.
Such a process may redeem a bypass token only for its bound SID and effectful payload.
An operation response on this connection alone does not establish the operation's outcome.
Registration does not prove which process sends a later frame.

### Framing

Each frame is a 4-byte unsigned little-endian length `N`, followed by `N` bytes of a UTF-8 JSON object.
`N` is 1 to 1,048,576; a frame outside that range, invalid JSON, a missing `kind` or an unknown `kind` closes the connection.
Unknown members in a frame envelope or non-operation command are ignored and are never interpreted or forwarded.
For `ExecutePackageOperation` arguments, `CONTRACT.package-management.md §operations` takes precedence.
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
An unlisted command receives `UnsupportedCommand` without starting work.

| `command` | `arguments` | `result` |
| --- | --- | --- |
| `GetInventorySnapshot` | none | `{ "managers": array, "sources": array, "installedPackages": array, "updates": array }` |
| `RescanInventory` | none | `{}` |
| `ExecutePackageOperation` | `operationId`, `brokerRequestId`, `operation`, `manager`, `sourceName`, `packageId`, `version`, `scope`, `reportedScope`, `grant` | `{ "status": "Succeeded" \| "Failed" \| "Unknown", "error": string }` |

Each `GetInventorySnapshot.managers` item has exactly the members `name`, `displayName`, `enabled`, `ready`, `notificationsSuppressed`, `executablePath`, `executableArguments`, `capabilities`, `health`, `installedScan`, `installedCompletedAt` and `updatesCompletedAt`.
`name` is the manager identifier that package and update items carry in `manager`.
`name` and `displayName` are strings, and `enabled`, `ready` and `notificationsSuppressed` are booleans.
`executablePath` and `executableArguments` are always empty strings.
`capabilities` has exactly the boolean members `canRunAsAdmin`, `canSkipIntegrityChecks`, `canRunInteractively`, `canRemoveDataOnUninstall`, `canDownloadInstaller`, `supportsCustomVersions`, `supportsCustomArchitectures`, `supportsCustomScopes`, `supportsPreRelease`, `supportsCustomLocations`, `supportsCustomSources` and `mustInstallSourcesAsAdmin`.
`health` has exactly the members `state`, `needsAttention`, `failingListing`, `reason`, `consecutiveFailures`, `search`, `installed` and `updates`, always at their unknown defaults.
`state` is `unknown`, `needsAttention` is false, `failingListing` and `reason` are null, and `consecutiveFailures` is zero.
Each of `search`, `installed` and `updates` has exactly the members `lastSuccessUtc`, `lastFailureUtc`, `lastFailureReason`, `lastFailureWasTimeout`, `consecutiveFailures`, `failureStreakStartUtc`, `lastPackageCount`, `lastFastRepairUtc`, `lastFastRepairReason` and `recentDurationsMs`.
In each, `lastSuccessUtc`, `lastFailureUtc`, `lastFailureReason`, `failureStreakStartUtc`, `lastPackageCount`, `lastFastRepairUtc` and `lastFastRepairReason` are null, `lastFailureWasTimeout` is false, `consecutiveFailures` is zero, and `recentDurationsMs` is an empty array.
`installedScan` is `Completed`, `Failed`, `TimedOut`, `NotScanned`, `Disabled` or `NotInstalled`, the manager's installed-scan state defined in `CONTRACT.package-management.md §inventory`.
The Agent reports any other string value of `installedScan` as `UNSPECIFIED`, and reports inventory unavailable when `installedScan` is missing or not a string.
`installedCompletedAt` is a string when `installedScan` is `Completed`, and null otherwise.
`updatesCompletedAt` is the completion time of the last completed update scan when that scan listed the manager without failure and `installedScan` is `Completed`, and null otherwise.
UniGetUI sends no other manager member, so executable paths, arguments and captured health output never reach the Agent.

The `sources`, `installedPackages` and `updates` arrays use the item shapes of `GET /uniget/v1/sources`, `GET /uniget/v1/packages/installed` and `GET /uniget/v1/packages/updates`, respectively.
The source-safety rules in `CONTRACT.package-management.md §inventory` apply.
An installed-package item may omit `systemRestartPending` when no value was captured in memory.
An installed-package item may carry an `installedEntry` member naming the installation the row describes, copied from the last completed installed scan.
UniGetUI omits it when unknown, never sends it as null, and sends it on no `updates` item.
It is evidence for the Agent only, which never forwards it to the Authority.

| `kind` | Other members | Meaning |
| --- | --- | --- |
| `Arp` | `hive` (`Machine` or `User`), `view` (`Registry64` or `Registry32`), `key` (string) | The uninstall entry WinGet or the `installer` manager matched to the row, in the registry view that holds it. |
| `Msix` | `packageFamilyName` (string), `packageFullName` (string) | The MSIX package WinGet matched to the row. |

`view` is the registry view to open: WinGet's architecture `X64` or `Arm64` maps to `Registry64`, and `X86` to `Registry32`.
WinGet lists no machine entry with the architecture `Arm` on a supported system, and UniGetUI sends no `installedEntry` for one.
`key` is the uninstall subkey name, verbatim.
UniGetUI sends `installedEntry` for every WinGet row whose matched installation it knows, including rows linked to a catalog package.
When evidence members would make the response exceed the frame size in `CONTRACT.package-management.md §registration`, UniGetUI omits `installLocation` from every row instead of failing, and then `installedEntry` from every row if the response is still too large.
The Agent treats an `installedEntry` as absent for that row, without failing the snapshot, when it is not an object, its `kind` is neither `Arp` nor `Msix`, or a member its `kind` requires is missing, not a string, or not one of the values above.
For `Arp`, `key` must also be 1 to 255 characters with no backslash and no NUL; for `Msix`, both names must be nonempty with no backslash and no NUL.
Other members are ignored.

An installed-package item may also carry `installLocation`, an absolute local folder the manager reported for the package or derived from the root its listing read, without surrounding quotes.
That folder may be shared by other packages of the same root.
UniGetUI sends it on every row of a manager in the table below whose folder it knows, omits it when unknown, never sends it as null, and sends it on no `updates` item.
It is evidence for the Agent only, which never forwards it to the Authority.
For the managers below, `installLocation` is the folder that holds the package:

| Manager | `installLocation` |
| --- | --- |
| `scoop` | `<root>\apps\<name>`, where `<root>` is the user or global Scoop root |
| `pip` | the `site-packages` directory that holds the package's `<name>-<version>.dist-info` |
| `uv` | the tool's environment, `<uv tool dir>\<tool>` |
| `npm`, `bun` | `<prefix>\node_modules\<name>`, or `<prefix>\node_modules\@<scope>\<name>` for a scoped package |
| `winps`, `pwsh` | the module's `InstalledLocation`, `...\<name>\<version>` |
| `chocolatey` | `<ChocolateyInstall>\lib\<id>` |
| `dotnet-tool` | `<tools root>\.store\<id>\<version>` for a global tool |

For other managers, such as WinGet, the `installer` manager, Cargo (its root's `bin`) and vcpkg (`installed\<triplet>`), the folder is not specific to the package, so the Agent does not use it.
The Agent treats an `installLocation` that is not a drive-letter path, `<letter>:\...` with no other `:` and no NUL, as absent for that row.
This is looser than the plain local drive path rule for uninstall entries in §inventory, because the Agent compares the folder's resolved final path rather than the path as written.
`GetInventorySnapshot` returns scan timestamps as RFC 3339 strings with UTC offset zero, at most nine fractional digits and no leap seconds.
`installedPackages` lists packages only of managers whose `installedScan` is `Completed`, and `updates` lists updates only of managers whose `updatesCompletedAt` is a string.
When UniGetUI cannot report its managers and copy their scans as `CONTRACT.package-management.md §inventory` requires, it answers `Failed` or `UnsupportedCommand` without a snapshot.
A manager whose scan failed or timed out does not prevent the snapshot.
The Agent reports inventory unavailable when the result has a `completedAt` or `updateCompletedAt` member, when an installed package names a manager that is absent or not `Completed`, or when a manager's completion times contradict its `installedScan`.
It ignores updates of a manager that the result does not list or whose `updatesCompletedAt` is null.
`CONTRACT.package-management.md §inventory-rescan` specifies `RescanInventory`.
`operation` is `Install`, `Update` or `Uninstall`; `version` is empty when not requested.
`scope` is the administrator's requested execution scope, `User` or `Machine`.
`sourceName` is empty for uninstall and may be empty for update, as specified in `CONTRACT.package-management.md §operations`.
For update and uninstall, `reportedScope` is the selected inventory row's `reported_scope`, including an empty string when no scope was reported.
For install, `reportedScope` is omitted.
UniGetUI submits `ExecutePackageOperation` to the Broker with the bypass token under `CONTRACT.package-management.md §operations`.
When the Broker accepts or rejects the request, or its response is lost or times out after the request may have been sent, UniGetUI answers `Unknown` without waiting for the package process to exit.
UniGetUI answers `Failed` only when it can prove that the request was not sent.
`Unknown` means UniGetUI cannot establish the outcome; `error` is empty unless `status` is `Failed`.
A rejected or unanswered `ExecutePackageOperation`, or one whose connection closes first, is reported to the Authority as `UNKNOWN` unless trusted Broker evidence establishes the outcome.
While its operation journal retains the operation ID, the Agent never resends it on this or another connection.

### Source identity

Every package and update entry carries `source`, a display label, and `sourceName`, the canonical Broker `Source.Name`.
`sourceName` is empty when the canonical name is unknown, ambiguous within the manager, or unsafe to report.
There is no separate opaque source reference.
An install requires a nonempty `sourceName`.
When a request names a source, UniGetUI resolves it by ordinal comparison against the manager's source names and rejects the request with `InvalidArguments` when no source or more than one matches.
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
An inventory response reports, for each manager, the outcome of UniGetUI's last completed installed-package scan, the latest one that finished whether or not each manager's listing succeeded, and, for each `COMPLETED` manager, copies the packages that scan listed for it, which may be stale.
An inventory request does not start a package-manager scan, launch a package manager, change its state or log raw source details.
UniGetUI does not use unclassified local tasks unless their isolation is established.
It may copy already-finished local scan values without invoking, joining or inspecting those tasks during the request.
When no endpoint can satisfy those requirements, it reports inventory unavailable without running the unsafe path.
Each manager's `installed_scan` state is one of the following, or `UNSPECIFIED` when the Agent cannot name the state.

| State | Meaning |
| --- | --- |
| `COMPLETED` | The last completed scan listed the manager without failure, and UniGetUI can establish that distinct reported scopes survived it. |
| `FAILED` | The manager's listing failed in the last completed scan, or it succeeded but UniGetUI cannot establish that distinct reported scopes survived it. |
| `TIMED_OUT` | The manager's listing timed out in the last completed scan. |
| `NOT_SCANNED` | No scan has completed, or the last completed scan did not list the manager, for example because it was not ready. |
| `DISABLED` | The manager is disabled. |
| `NOT_INSTALLED` | The manager is enabled but not installed. |

A disabled manager is `DISABLED`, and an enabled manager that UniGetUI has established is not installed is `NOT_INSTALLED`, whatever the outcome of its last scan.
While UniGetUI has not established whether an enabled manager is installed, the manager is `NOT_SCANNED` unless the last completed scan listed it.
A report contains packages only of `COMPLETED` managers, so a manager that failed or timed out never withholds the packages of another.
The installed list of each `COMPLETED` manager is a consistent copy of that manager's listing in the copied scan.
Safe source information may be omitted when unavailable; an omitted source does not prove that the source is absent.
Update information is advisory and may come from an independently completed update scan.
`available_version` is empty for every package of a manager without `update_scan_completed_at`.
An empty `available_version` never proves that a package is up to date, because the Agent also leaves it empty when it cannot attribute an update to exactly one installation at its installed version.
The Agent sets `available_version` only from an update whose installed version equals the package's `version`, since otherwise the two scans saw different installations and the update may not apply.
The Authority does not treat an available version as proof or authorization.
Every inventory request includes the target user UUID, as do install, update and uninstall requests.
The ownership `scope` is `USER`, `MACHINE` or `UNKNOWN`.
The Agent establishes ownership only from state it reads itself; no value UniGetUI sends, including `reported_scope`, the package ID, name, version, installed entry or install location, establishes it alone.

The Agent opens every uninstall, Windows Installer registration and `ProfileList` key below without following a registry link at any level of its path; it reads `TSUserEnabled` through the system's own resolution of `CurrentControlSet`, which is itself a link.
To tell whether two rows name the same installation, the Agent compares registry key names, MSIX package full names and package IDs after full Unicode uppercasing, which treats as one every pair of names the registry treats as one, and a few more, such as `ß` and `SS`.

A trusted machine entry is a key `<key>` under `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`, in the 64-bit or the 32-bit registry view, for which all of the following hold:

- `<key>` contains no backslash and no NUL.
- The key has a `REG_SZ` `DisplayName` and a `REG_SZ` `DisplayVersion`.
- Only SYSTEM, the Administrators group and `NT SERVICE\TrustedInstaller` own the key or are granted a right to change its values or security descriptor or to delete it, apart from `TERMINAL SERVER USER`, which Windows adds to the tokens of Remote Desktop users who log on while `TSUserEnabled` under `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server` is nonzero.
- `TSUserEnabled` is absent or zero.
- The key belongs to the machine rather than to one user.
  Windows Installer writes the uninstall key of a product installed for one user under `HKLM` too, with the same security, and registers the product under `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\UserData\<SID>\Products\<packed code>` in the 64-bit view, with `S-1-5-18` for a machine-wide installation.
  `<packed code>` is the product code with the digits of its first three groups reversed and the two digits of each byte of its last two groups swapped.
  When `<key>` is a braced product code registered under any SID, it must be registered under `S-1-5-18` alone, and each registration must be reached without following a registry link and pass the ownership check above.
  When `<key>` has a `WindowsInstaller` value, it must be such a product code.
  When `<key>` has neither a `WindowsInstaller` value nor a registration, an elevated installer may still have written it for an installation in one user's profile, so it must have a `REG_SZ` `InstallLocation` that is a plain local drive path, optionally in double quotes: `<letter>:\` followed by components with no `:`, `/`, NUL or `~`, none of them empty or ending in `.` or a space, and an optional trailing `\`, since Windows resolves those spellings to other directories, and that path must lie outside the directory `ProfilesDirectory` names and outside every profile directory `ProfileImagePath` names under `HKLM\Software\Microsoft\Windows NT\CurrentVersion\ProfileList` in the 64-bit view.
  The Agent expands those values as Windows expands a `REG_EXPAND_SZ` value, compares paths as written with `CompareStringOrdinal` ignoring case, a path being inside a directory when it is that directory or continues it after a `\`, and requires the `ProfileList` key and each of its subkeys to be reached without a registry link and to pass the ownership check above.
  The subkeys of `ProfileList` must not change while the Agent lists them, and when `ProfileList` or one of its subkeys changes between that listing and the end of the Agent's checks, every row is `UNKNOWN`.
  The directory `InstallLocation` names must exist and be reached without a reparse point at any level, the Agent opening each component on its own without following one and holding it open with read sharing only until the check ends, and its final path must equal the `InstallLocation` path as written, ignoring a trailing `\`, so that no link, junction, mount point, drive mapping or short name can lead it into a profile.
  Such an entry is machine-wide even when the installation's security lets only one user run it, because ownership is who installed the package and where, not who may run it.
  A failure to read the `WindowsInstaller` value or a registration other than its absence, a registry link on the way to a registration, even one whose target is missing, and a change to the subkeys of `UserData` while the Agent lists them each count as a mismatch.
  When the subkeys of `UserData`, of a SID key below it or of that SID's `Products` key change between that listing and the end of the Agent's checks, including when a `Products` key is created, every row is `UNKNOWN`.
- The Agent reads `DisplayName`, `DisplayVersion`, `WindowsInstaller` and `InstallLocation` again after the ownership check, and they are unchanged.

A trusted per-user product is a key that meets every condition of a trusted machine entry except one: its braced product code is registered under the target user's SID alone instead of `S-1-5-18`, and that registration passes the same checks.
Windows Installer, running as SYSTEM, writes that registration.
A user entry is a key `<key>` under `Software\Microsoft\Windows\CurrentVersion\Uninstall` in the target user's loaded hive with a `REG_SZ` `DisplayVersion`.

A row names an installation through its `installedEntry`, when the Agent considers it, and a WinGet row also through its package ID when that ID is WinGet's local ID for an installation: `ARP\Machine\<architecture>\<key>` a machine entry, `ARP\User\<architecture>\<key>` a user entry and `MSIX\<package full name>` an MSIX package.
The components before the key or package full name compare after full Unicode uppercasing.
In a package ID, the architecture `X64` or `Arm64` selects the 64-bit view and `X86` the 32-bit view; any other architecture, or a key that is empty, longer than 255 characters or contains a backslash or NUL, names nothing, and the key is checked before its case is folded; an `MSIX\<package full name>` ID whose full name is empty or contains a backslash or NUL names nothing either.
A machine entry's view is part of its identity.
The Agent considers the `installedEntry` of WinGet and `installer` rows only.
A row that names an installation another row of the same manager also names is `UNKNOWN`, and so is a WinGet row whose `installedEntry` names another installation than its package ID does.
Within a row, an `installedEntry` and a package ID name the same installation only when they are of the same kind, name the same view for a machine entry, and their keys or package full names are equal ignoring ASCII case only, because full uppercasing also merges names the registry keeps apart.

A row with an `installedEntry` the Agent considers is classified from it alone:

- `Arp` with `hive` `Machine`: `MACHINE` when `key`, in the 64-bit view for `Registry64` and the 32-bit view for `Registry32`, is a trusted machine entry whose `DisplayVersion` equals the row's `version`, and `USER` when it is such a trusted per-user product instead.
- `Arp` with `hive` `User`: `USER` when `key` is a user entry whose `DisplayVersion` equals the row's `version`, whatever the `view`.
- `Msix`: `USER` when the package `packageFullName`, of family `packageFamilyName`, is registered for the target user, and the version field of `packageFullName` equals the row's `version`; a package an administrator provisioned for every user is registered per user, so it is `USER` too.

A row of a manager in the `installLocation` table is classified from its `installLocation` when it has one.
The Agent resolves the `installLocation` path with the rights of the user logged on to the endpoint's session, never its own, and requires that user to be the target user and the session to be active or disconnected.
It resolves the folder's final path, after links and junctions, and reports `UNKNOWN` unless that path and the folder's contents hold the row's package and version:

| Manager | The final path | The folder contains |
| --- | --- | --- |
| `scoop` | ends with `apps\<package ID>` | a file `<version>\scoop-manifest.json` or `<version>\manifest.json` |
| `chocolatey` | ends with `lib\<package ID>` | a file `<package ID>.nuspec` declaring the row's version |
| `uv` | ends with `<package ID>` | a file `uv-receipt.toml` and a file `Lib\site-packages\<name>-<version>.dist-info\METADATA` recording the package and version |
| `npm`, `bun` | ends with `node_modules\<package ID>` and holds no other `node_modules` component, where `/` in a scoped package ID `@<scope>/<name>` separates two components | a file `package.json` whose `name` is the package ID and whose `version` is the row's version |
| `winps`, `pwsh` | ends with `Modules\<package ID>\<version>` | a file `<package ID>.psd1` |
| `dotnet-tool` | ends with `.store\<package ID>\<version>` | a file `<package ID>\<version>\<package ID>.nuspec` declaring the row's version |
| `pip` | any | a file `<name>-<version>.dist-info\METADATA` recording the package and version |

For `uv` and `pip`, `<name>` is the package ID lowercased with each run of `-`, `_` and `.` replaced by one `_`, or the package ID with each `-` replaced by `_`.
A `METADATA` file records the package and version when, among the header lines before its first empty line, exactly one `Name` field and exactly one `Version` field appear, field names comparing ignoring ASCII case.
The `Name` value must normalize as `<name>` does to the package ID's normalized name, and the trimmed `Version` value must equal the row's version.
A `.nuspec` file declares the row's version when all of the following hold, reading it after skipping XML comments and processing instructions, and `CDATA` sections outside the `version` element.
Its elements nest properly and are all closed, a `>` inside a quoted attribute value does not end a tag, and a comment or processing instruction ends only at a terminator after its whole opener.
It holds exactly one `version` element and no prefixed one, such as `n:version`.
That element is closed by `</version` with optional whitespace and `>`, holds neither a `CDATA` section nor another element, and its trimmed text equals the row's version.
A manifest with a document type declaration declares no version.
Path components compare ignoring ASCII case, and a file read for its content is at most 1 MiB.
A package ID or version that is empty, `.` or `..`, or contains `\`, `/` (other than the one in a scoped npm or Bun package ID), `:` or NUL is never used, and its row is `UNKNOWN`; the Agent still resolves its folder to tell which installation the row names.

The folder's owner then decides the row's scope, from the profile directories that `ProfileImagePath`, expanded as Windows expands a `REG_EXPAND_SZ` value, names in `HKLM\Software\Microsoft\Windows NT\CurrentVersion\ProfileList`.
The profile directories are those read for trusted machine entries, from the same listing of `ProfileList`, so a change to it during the checks makes every row `UNKNOWN`.
The Agent compares the folder's final path with each profile directory as written, without resolving the profile directory, because doing so with its own rights could follow a link to a remote share and with the user's rights could follow a drive letter that user redefined; a path is inside a directory when it is that directory or continues it after a `\`, comparing with `CompareStringOrdinal` ignoring case.
A folder in a profile reached through a link is therefore outside every profile.

- `USER` when the final path is inside the target user's profile directory and outside every other account's profile directory; the Agent checks the folder's contents with the target user's rights, and each entry it checks must resolve to exactly the folder's final path followed by the entry's relative path.
- `MACHINE` when the final path is outside every profile directory, is in its manager's directory for every user, and the Agent, with its own rights, opens the same folder by its volume GUID path one directory at a time from the volume root, without following a link, and keeps each directory open so that it cannot be renamed or replaced; it opens each directory and file below the volume root relative to the handle of its held parent, so that no ancestor is resolved again, and each must resolve to exactly the volume GUID path it named.
  No directory on the way may be a link, be owned by a principal other than SYSTEM, the Administrators group, `NT SERVICE\TrustedInstaller` or a Windows process trust label, or grant any other principal a right to delete, rename or re-permission it or to delete its entries; the folder also grants no other principal a right to add entries or write its attributes, since an empty folder whose attributes can be written could become a junction.
  The Agent checks the folder's contents the same way: each subdirectory it opens below the folder must meet the folder's own rules, including granting no other principal a right to add entries or write its attributes, and each file it checks grants no other principal a right to change it.
- `UNKNOWN` when the final path is inside another account's profile, even when it is also inside the target user's; when the folder is missing, unreadable or not on a local disk volume; when the Agent cannot act as the target user; or when the `ProfileList` key, one of its subkeys or the `TSUserEnabled` value cannot be read, or the `ProfileList` key or one of its subkeys, reached without a link, is not a trusted key as defined for trusted machine entries.

A manager's directory for every user is, as the Agent's environment expands it, for `scoop` the folder's parent equal to `%SCOOP_GLOBAL%\apps`, or to `%ProgramData%\scoop\apps` when `SCOOP_GLOBAL` is unset; for `chocolatey` the parent equal to `%ChocolateyInstall%\lib`, or to `%ProgramData%\chocolatey\lib` when `ChocolateyInstall` is unset; for `winps` the grandparent equal to `%ProgramFiles%\WindowsPowerShell\Modules` or `%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules`; and for `pwsh` the grandparent equal to one of those or to `%ProgramFiles%\PowerShell\Modules` or `%ProgramFiles%\PowerShell\7\Modules`.
The other managers have none.
An application can ship its own copy of any manager's layout without it being a device-wide installation of the package, so a folder outside every profile and outside those directories is `UNKNOWN`.

A row whose folder resolves but is inside another account's profile, or fails the machine checks, is `UNKNOWN` and still names the installation its final path identifies.
A row whose folder identifies the same installation as another row of its manager, by its final path and, for `pip`, the package's normalized `<name>`, is `UNKNOWN`, whether or not either row's contents check passes.
When the Agent's checks take longer than 20 seconds, or the checks of four earlier replies are still running, it reports `UNKNOWN` for every row of that reply; it starts no folder lookup for that reply after the 20 seconds, and discards checks that finish after them.

A WinGet row without an `installedEntry` is `MACHINE` when its package ID is `ARP\Machine\<architecture>\<key>` and that key is a trusted machine entry whose `DisplayName` and `DisplayVersion` equal the row's `name` and `version`, and `USER` when that key is such a trusted per-user product instead.
That is the ID WinGet gives an uninstall entry under `HKLM` it does not link to a catalog package, including one Windows Installer wrote for a product installed for one user.
Every other row is `UNKNOWN`, including any row whose evidence disagrees with what the Agent reads.

Names and versions compare exactly, including case.
The Agent reads each `REG_SZ` value of an uninstall entry, `DisplayName`, `DisplayVersion` and `InstallLocation`, only up to 2,048 UTF-16 code units, trailing NULs included, and treats a longer value, or one whose data is an odd number of bytes, as absent; it ignores trailing NULs.
An `installedEntry` is compared by version only, because a row linked to a catalog package carries the catalog's name.
A scope proven from an `installedEntry` means that the installation the entry names exists, is owned as that scope says, and has the row's version; it does not prove that WinGet linked the row's package to that installation, which only WinGet's matching in the target user's session establishes and the Agent does not run.
A forged `installedEntry` can therefore name any trusted machine entry with the row's version that no other row of its manager names.
A row describes the one installation its `installedEntry` names.
When the same package and version are installed both machine-wide and for the target user, UniGetUI may report one row that names either entry; its scope is that of the entry it names, and it says nothing about the other installation.
When the Agent cannot read `TSUserEnabled`, no row is `MACHINE`, and no install location proves a scope.
The Agent reads `TSUserEnabled` again once it has checked every row, and reports `UNKNOWN` for every row unless it is still absent or zero.
A key whose `SymbolicLinkValue` the Agent cannot query, other than because it is absent, counts as a registry link.
A key changed by a Remote Desktop user while `TSUserEnabled` was nonzero, or by a session that logged on then and has not logged off, can still prove a row.
The Authority accepts `USER`, `MACHINE` and `UNKNOWN`, and rejects a collection containing any other scope value.
An Authority that accepts only `UNKNOWN` rejects every collection that contains a `MACHINE` or `USER` row, so the Agent requires an Authority that accepts all three values.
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
`installed_scan` is `PackageManager` field 5, a `ManagerScanState`: `UNSPECIFIED` (0), `COMPLETED` (1), `FAILED` (2), `TIMED_OUT` (3), `NOT_SCANNED` (4), `DISABLED` (5) or `NOT_INSTALLED` (6).
`installed_scan_completed_at` is `PackageManager` field 6, a `google.protobuf.Timestamp` that is present and valid exactly when `installed_scan` is `COMPLETED`.
It is the completion time of the copied scan, not the time the Agent reads or sends the snapshot.
`update_scan_completed_at` is `PackageManager` field 7, an optional `google.protobuf.Timestamp` containing the completion time of the manager's update scan.
It is present only for a `COMPLETED` manager that the last completed update scan listed without failure.
`InventoryReport` fields 11 and 12 are reserved: a report covering managers whose scans have different outcomes has no single scan time.
The Agent carries every completion time from UniGetUI unchanged.
If a timestamp violates `CONTRACT.package-management.md §registration` or the `google.protobuf.Timestamp` range, the Agent reports inventory unavailable without rounding or adjusting it.
The Authority derives each scan's age from its timestamp, not from the time of upload or the last successful sync.
If a timestamp is in the Authority's future, the Authority reports that scan's age as unknown.
`page_index` and `page_count` are `InventoryReport` fields 7 and 8, respectively.
`page_count` is at least one, including for an empty inventory, and `page_index` is zero-based and less than `page_count`.
`last` is true exactly when `page_index` is the final index.
The Authority stages at most one collection for a request, bounds its staged page count and size, and accepts identical duplicate pages.
It rejects conflicting duplicates, a manager that page 0 lists twice, a package of a manager that page 0 does not list as `COMPLETED`, a nonempty `available_version` of a manager without `update_scan_completed_at`, and a manager whose completion times contradict its state.
Once all indexes for that collection are present and the pending request, generation, active epoch and epoch revision still match, it atomically replaces, for that Agent Identity and target user, the observations of each `COMPLETED` manager with that manager's packages, and updates that target's last-successful sync.
It keeps the observations of every other manager, including a manager the report does not list, and shows them as out of date with the manager's reported state as the reason, or as not reported.
It maps `UNSPECIFIED` and unrecognized states to an unknown reason, never to `COMPLETED`.
A `COMPLETED` manager without packages has no observations after the collection is applied.
The `managers` and `sources` lists of page 0 replace the target's previous lists as a whole, whatever each manager's state.
When staging is lost after restart or failover, the Authority abandons the incomplete attempt, ignores later pages from it and preserves the last completed inventory.

The Agent sends `InventoryUnavailable` as `DeviceManagementReport.inventory_unavailable` field 6, with `target_user_uuid` field 3, `registry_epoch` field 4 and `reason` field 2.
`reason` is `UNSPECIFIED` (0), `SAFE_ENDPOINT_UNAVAILABLE` (1), `BUSY` (2) or `COLLECTION_FAILED` (3).
The Authority maps `UNSPECIFIED` and unrecognized reasons to generic unavailability, never success or authorization.
It stores or displays only an allowlisted reason or a generic label, not raw diagnostics.
An unavailable result discards only that request's staged pages and preserves the last completed inventory and last-successful sync.
The Agent and Authority must both understand unavailable reports, complete-page validation, per-manager scan states and `USER` and `MACHINE` ownership; mixed versions are unsupported.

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
It answers `ok` true with an empty object as `result` only after both scans completed, each listed every enabled and installed manager without failure, and `GetInventorySnapshot` returns their results.
The scans that answer a `RescanInventory` start after UniGetUI received that request.
When a scan is running at that time, UniGetUI waits for it to end and then starts the new scans.
Requests received while scans are waiting to start share those scans, so UniGetUI has at most one rescan waiting to start.
When a scan cannot start, or either scan does not list an enabled and installed manager without failure, including a manager that was not ready, UniGetUI answers with an error, and the Agent treats every error code alike.
Besides listing installed packages and available updates, a rescan only refreshes package indexes: because of it, UniGetUI runs no repair or recovery action and installs, updates or uninstalls nothing.
A Reload is the reload of the package lists that the UniGetUI user requests.
The package-index refresh a Reload performs runs only for managers whose refresh updates a catalogue and nothing else, and is skipped for any manager whose refresh updates the manager itself or a working tree.

The Agent sends `RescanInventory` when a package operation that it sent to UniGetUI as `ExecutePackageOperation` reaches its final result, whether success, failure or `UNKNOWN`.
It sends the request on the connection that carried the operation, after it recorded the result in its operation journal and before it reports the result to the Authority.
When that connection is closed, the Agent sends no `RescanInventory`, including on another connection of the same instance.
The Agent waits for the response at most 3 minutes from recording the result, including the time the request is held unsent, and no longer than until 30 minutes after it sent the operation's `ExecutePackageOperation`.
The wait ends when the response arrives, when the connection closes or when that time has passed, and the Agent then reports the result.
On an error response, including the `UnsupportedCommand` that `CONTRACT.package-management.md §registration` specifies for a command UniGetUI does not list, the Agent ends the wait without sending another `RescanInventory`.
The response never changes the reported result: a rejected, unanswered or unsent `RescanInventory` only delays the report by the time the Agent waited.
The Agent also sends no `RescanInventory` when it could not record the result in its operation journal, when the operation's `ExecutePackageOperation` was never written to the connection, when the delivery repeats an operation ID, when remote inventory is disabled, when the Agent service is already stopping once the result is recorded, or when the connection already has 8 outstanding requests.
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

`ExecutePackageOperation` accepts only the argument members listed in `CONTRACT.package-management.md §registration`.
UniGetUI rejects any other argument member before submitting the request to the Broker.
The operation type is exactly one of `install`, `update` or `uninstall`.
Remote writes allow install, update and uninstall for Broker-supported managers when they run unelevated with the target user's token.
The Agent rejects every remote write for Chocolatey, because Chocolatey does not meet the exit-code condition below.
An operation runs elevated only when its manager is WinGet and the administrator requests `Machine` execution scope.
The Agent rejects `Machine` execution scope for other managers.
When a Broker builder supports an installed-scope selector, it passes the selected row's reported scope to the manager.
WinGet instead uses the administrator's requested execution scope.
An install may replace an existing installation when the manager cannot prevent it.
The Authority-to-Agent request contains an operation ID, operation type, manager, source, package ID, requested version when applicable, scope, target user UUID, registry epoch and selected row's reported scope when applicable, but no bypass token.
An install requires a nonempty canonical Broker source name, not the inventory display label.
An update may name its current execution feed or leave the source empty to use the manager's normal default feed.
Every Chocolatey update the Broker runs fails without installing the package when it is not installed, but may still install the dependencies its new version declares.
Uninstall uses no feed and carries an empty source.
For WinGet update and uninstall, the administrator selects the package by manager and package ID and chooses its execution scope independently of the row's reported scope.
For other managers, update and uninstall identify the installed package by manager, package ID and the selected inventory row's raw `reported_scope` without proving its original source.
`PackageOperationRequest.reported_scope` is optional string field 11 and is present for update and uninstall, even when empty, and absent for install.
The Authority copies that field from the selected observation without changing it.
The Agent rejects an update or uninstall when that field is absent, and forwards it to UniGetUI unchanged as `reportedScope`.
UniGetUI rejects a write targeting an existing installation when it cannot identify the authorized row.
An installation with `UNKNOWN` ownership may be updated or uninstalled unelevated.
The administrator may request an elevated WinGet update or uninstall without a claim about the row's ownership.
When the manager cannot select the authorized row by scope, UniGetUI checks its current installed list immediately before submission.
It rejects the operation unless exactly one listed installation matches the manager and package ID and that installation is the authorized row.
The installed list may omit an installation that the manager can act on, so the manager may affect another installation accessible to the target user's unelevated token.
The Agent mints an opaque, short-lived, single-use bypass token, held in the Broker's memory.
The bypass token binds the target user SID, operation type, manager, source, package ID, version, scope, requested elevation and Broker request ID.
For an admitted operation while remote writes are enabled, when the Broker's source-name or bypass command validation rejects the bound request, the Agent records and reports a known failure without minting a bypass token or sending `ExecutePackageOperation`, even when the Broker, the target user or every UniGetUI instance is unavailable.
UniGetUI sends `POST /v1/package-operations/execute-grant` over the Broker's named pipe while running unelevated as the target user.
UniGetUI opens the execution pipe with `GENERIC_READ | FILE_WRITE_DATA` and `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, never `GENERIC_WRITE`, which includes `FILE_CREATE_PIPE_INSTANCE`; the Broker grants that right only to SYSTEM and Administrators, so an open requesting it fails for standard users.
The request uses `Content-Type: application/json`, `Accept: application/json` and exactly one `X-Devolutions-Package-Grant` header.
The 1.x wire names keep the spelling they shipped with: the `execute-grant` route, the `X-Devolutions-Package-Grant` header, the `GrantExecutionResponse` and `RemoteGrant` values, and the `grant` argument of `ExecutePackageOperation`.
The 2.0 bypass route, `POST /v2/package-requests/execute-bypass`, and its request, response and errors are specified in [`policies/CONTRACT.wire.md` §bypass][Broker wire contract bypass] of now-libraries, not here.
For the 2.0 route, this contract specifies only how the Agent issues a bypass token, what the token binds, and the Agent's side of the operation.
Unless a rule names the 2.0 route, the rules of this section apply to the 1.x route.
The 1.x route's request, response and errors remain specified in this contract.
Before sending the bypass token, UniGetUI authenticates the pipe server as the live Broker service.
It uses the server authentication in `CONTRACT.package-management.md §registration`.
The Broker accepts `application/json` content types with parameters, including `charset=utf-8`; the JSON body is UTF-8.
The `Accept` value is exactly `application/json`, ignoring case and surrounding whitespace.
The bypass token is 1 to 2,048 ASCII characters matching `[A-Za-z0-9][A-Za-z0-9._~:-]*`.
Header names are case-insensitive; duplicate bypass token or `Accept` headers are rejected.
The client validates the bypass token before sending it and does not send it with any other Broker request.
The Broker independently validates the decoded request and the pipe caller's SID against the bypass token before execution, and atomically consumes a matching bypass token while creating its outcome record.
The caller is the named pipe's connected client security context, which must also match the captured connecting process.
A client that delegates its connected handle delegates that connection's authority.
The Broker rejects an invalid, expired, reused or mismatched bypass token rather than applying local policy.
The Broker rejects missing, duplicate, invalid or unsupported bypass requests before consuming a bypass token or starting work.
Once consumed, a bypass token is never restored, even if submission or response delivery fails.
The legacy `POST /v1/package-operations/execute` route rejects any request carrying the bypass token header.
If the bypass route is unavailable, including an older Broker's 404 response, UniGetUI does not retry through the legacy route or execute locally.
The Agent, UniGetUI and Broker reject execution-affecting fields not authorized by the bypass token.
The Authority request does not authorize custom parameters or hooks, so remote requests carrying them are rejected.
UniGetUI's broker request builder maps source, custom parameters and pre-operation, post-operation and kill-before-operation commands into the request.
These execution-affecting fields are visible in the [UniGetUI broker request builder][UniGetUI broker request fields].

The Broker request's `Operation` must match the Authority operation type.
The Agent accepts Broker manager names ignoring ASCII case and maps the inventory IDs `winps`, `pwsh` and `dotnet-tool` to `PowerShell`, `PowerShell7` and `Dotnet`, respectively, also ignoring ASCII case.
It sends the canonical Broker name to UniGetUI.
The Broker compares `Manager` to the authorized manager using ASCII case-insensitive comparison of the Broker enum spelling.
An alias without an agreed mapping is rejected.
`Source.Name`, `Package.Id` and a nonempty requested version are compared exactly as decoded Unicode strings, without trimming or case folding.
For an update with an empty source, `Source.Name` is empty and `Source.Url` is absent; the bypass token binds the choice of the manager's default feed.
For uninstall, `Source.Name` is empty and `Source.Url` is absent.
An empty requested version requires an absent Broker `Package.Version`; a nonempty requested version must not be dropped or replaced.
The Broker compares `Options.Scope` to the scope bound by the bypass token.
For WinGet and all installs, that scope is the administrator's requested execution scope.
For PowerShell and PowerShell 7 updates, and PowerShell 7 uninstalls, `reported_scope` selects the Broker scope: `user` or `machine` ignoring ASCII case maps to `User` or `Machine`, an empty value maps to an absent scope, and any other nonempty value is rejected.
When that scope is absent, UniGetUI applies the unique-row rule before submission.
For other updates and uninstalls, the Broker scope is `User` and UniGetUI applies the unique-row rule.
The Broker rejects any `Source.Url` the bypass token does not authorize.
Matching a source name or URL in the request alone does not establish the feed the manager uses.
For install and update, the bypass token binds the requested source name or the choice of the target user's default feed.
On every route, a Chocolatey install or update that the Broker would otherwise run is rejected when its `Source.Name` is `cygwin`, `python`, `ruby`, `webpi`, `windowsfeature` or `windowsfeatures` ignoring ASCII case, or consists only of ASCII digits, because Chocolatey reads such a name as a source type that runs another installer; the response is HTTP 422, `Code` `ValidationFailed` and the `Message` `Chocolatey package source name '<name>' selects a Chocolatey source type, not a configured source`, where `<name>` is the `Source.Name`.
Chocolatey 1.0 and 1.1 read the name with .NET `Enum.TryParse`, which also accepts a sign, surrounding spaces and comma lists, but those need no rule of their own: the Broker rejects a source name with surrounding whitespace and accepts only Chocolatey source names that start with an ASCII letter or digit and contain only ASCII letters, digits, `.`, `-`, `_` and spaces, and the all-digit rule also covers numbers that select no type.
On every route, a `PowerShell` install, update or uninstall that would run elevated is rejected before anything runs, because the elevated run uses the target user's linked administrator token and so reads that user's own registry, where the user's unelevated processes can register the package provider assemblies that Windows PowerShell's PackageManagement loads without checking their signatures, and redirect the folders it searches for them, so code running unelevated as that user could get code loaded into the elevated run.
On every route, a `PowerShell7` install or update that would run elevated is rejected before anything runs, because PSResourceGet resolves a repository name only through the target user's own registrations, which the user's unelevated processes can change; an uninstall resolves no repository, so this rule does not apply to it.
Elevated operations are limited to WinGet in machine scope.
Elevated WinGet installs and updates rely on WinGet's administrator-protected source configuration; the Agent and Broker do not verify the effective feed or whether the installed WinGet version enforces that protection.
A user-scope operation that requires elevation is rejected.
It rejects `Package.Architecture`, `Package.Channel`, a custom install location, custom parameters, pre-operation or post-operation commands, and kill-before-operation entries.
It also rejects `Interactive`, `SkipHashCheck`, `PreRelease` and `UninstallPrevious` when true.
When the manager's Broker builder supports `NoUpgrade`, the Agent binds it as true and the Broker requires it for an install.
Any future execution-affecting request field must be explicitly authorized or rejected.

The Agent and the Broker refuse every remote uninstall that names the Devolutions Agent, and no local policy, setting or bypass token lifts this rule.
An uninstall names the Devolutions Agent when its manager and package ID are WinGet `Devolutions.Agent` or Chocolatey `devo-agent`, compared ignoring ASCII case after removing from the package ID a reference suffix that starts at its first `#` and then a version suffix that starts at its last `@`.
A WinGet uninstall also names it when its package ID contains the product code of the installed Devolutions Agent MSI in hyphenated form, compared ignoring ASCII case.
When the Agent cannot read the installed product code, it refuses every uninstall with the known failure `cannot verify that the operation does not uninstall the Devolutions Agent: nothing was started`.
Otherwise, it refuses an uninstall that names the Devolutions Agent with the known failure `the Devolutions Agent cannot be uninstalled remotely: nothing was started`.
The Agent decides both refusals before it mints a bypass token, and each is the reported failure even when the Broker, the target user or every UniGetUI instance is unavailable.
An uninstall that the Agent does not admit, that arrives while remote writes are disabled, or that the Agent rejects as invalid gets the result of that check instead, and nothing is started for it either.
Unlike the capacity failures, the Agent records both refusals, so a repeated delivery of the operation ID returns the recorded failure.
The Broker applies the same rule on the 1.x bypass route without consulting local policy, before it consumes a bypass token.
When the Broker cannot read the installed product code, it rejects every `Uninstall` 1.x bypass request with HTTP 422, `Code` `ValidationFailed` and the `Message` `the package broker cannot verify that the request does not uninstall the Devolutions Agent`.
Otherwise, it rejects an `Uninstall` 1.x bypass request that names the Devolutions Agent with the same status and code and the `Message` `the package broker does not uninstall the Devolutions Agent`.
A remote install or update of the Devolutions Agent is not refused by this rule.

The Broker requires `RequestKind` to be `PackageRequest` and `RequestVersion` to be `1.0`.
The request is a JSON `PackageRequest`; unknown or duplicate fields at any object level are rejected.
The Agent generates a Broker request ID as a lowercase, hyphenated UUID and binds it to the bypass token.
UniGetUI preserves that ID, and the Broker rejects a different `RequestId`.
`CreatedAt` is excluded from the bypass token; the Broker parses it as an RFC 3339 timestamp and measures bypass token expiry independently of it.
The Broker's request-ID deduplication includes `CreatedAt` in its request fingerprint.
The Broker requires `Client.Transport` to be `HttpNamedPipe` and `Client.RequestedElevation` to match the bypass token.
It resolves `Client.EffectiveUser` to the authenticated pipe caller's SID and verifies `Client.ClientExecutablePath` against the retained process image.
Those two string values are excluded from the bypass token; their verified SID and image must match the authenticated process, and the SID must match the bypass token.
`Client.ClientVersion` is excluded from the bypass token and is not evidence of authorization.
The actual execution token must have exactly the elevation bound to the bypass token.
The Broker rejects an elevated request unless the Authority requested WinGet `Machine` execution scope.
`IncludeCommandPreview` must be false, and `CaptureOutput` must be true.
UniGetUI uses captured stdout and stderr only for local result parsing; it does not send them to the Agent or Authority or write them to logs.
For bypass operations, the Broker authenticates the connecting process before sending any event frames and rejects an unverified connector without disclosing output.
This check does not prevent another process with a duplicate connected handle from reading the frames.
The bypass client authenticates the event pipe as described in `CONTRACT.package-management.md §registration`.
The legacy event pipe and its user-SID access rules remain unchanged.
For bypass operations, the Broker emits `Finish` only after both output readers have completed without losing data.
On a read failure, reader panic, invalid UTF-8, output overflow or other loss, it closes the event stream without `Finish`.
The bypass client accepts output only after a valid `Hello` and `Finish` with no overflow or malformed frames and only when it can establish that no output was lost or injected.
The v1 event stream cannot establish completeness: another reader can consume whole frames without leaving a gap visible to the client.
Output never establishes a package outcome; when the operation's verdict depends on output, the Agent reports `UNKNOWN`.
When the Broker record shows that the process exited, its exit code establishes the outcome.
This rule applies only when the Broker launches the manager directly or through a wrapper that returns exactly the manager's exit code when it starts and a nonzero code when it cannot start.
Because the record does not identify the launch path, the rule applies to a manager only when every Broker launch path for that manager meets this condition.
The managers that meet it are `Winget`, `PowerShell`, `PowerShell7`, `Bun`, `Cargo`, `Dotnet`, `Npm`, `Pip`, `Scoop` and `Vcpkg`, named as in `CONTRACT.package-management.md §operations`'s manager mapping.
`PowerShell` and `PowerShell7` run PowerShell commands rather than a manager process, so for them the manager's exit code is 0 when every command completes without error and nonzero otherwise.
Otherwise the Agent reports `UNKNOWN`.
A nonzero code from such a wrapper may mean that the manager could not start, such as 9009 from `cmd.exe`, and is a known failure in the format below.
Exit code 0 is a known success.
Any other exit code is a known failure whose error is exactly `<manager> exited with code <N>`.
`<manager>` is the request's `manager` string, unchanged.
`<N>` is the exit code as an unsigned 32-bit integer in plain decimal.
For example, a `Winget` request whose process exits with `0x8A150010` fails with `Winget exited with code 2316632080`, not `-1978335216`.
An exit code does not prove the package's state: exit code 0 can mean that nothing changed, and a nonzero code can be a success that needs a restart.

The Broker atomically records consumption of each bypass token in memory before starting its authorized operation.
The record is bound to the issued bypass token and Broker request ID and records positive evidence of process start and termination, including the exit code when available.
The Agent reads the record in process; a registration response alone cannot establish start, failure or success.
A missing, evicted or restart-lost record, a mismatch, or an outcome that cannot otherwise be verified is `UNKNOWN`.
A Broker rejection establishes only that the rejected request started no work; it does not prove that another request did not or cannot consume the same bypass token.
After a bypass token has been made available to UniGetUI, the Agent reports an unverified outcome as `UNKNOWN`, not a definite failure.
The in-memory Broker record need not survive a restart.
The Agent waits up to 60 seconds from dispatch to observe a Broker record.
When the first record observed within that wait is `Consumed`, the Agent waits up to 60 seconds from that observation for `Started` or `Exited`, without exceeding 30 minutes from dispatch.
Once the Broker proves the process started, the Agent waits for it to exit while its record remains available and has not become `Unobservable`, until the Agent stops or 30 minutes have elapsed since dispatch began.
When an execution fails or is cancelled without a recorded exit, the Broker marks its retained record `Unobservable`.
The Agent reports `UNKNOWN` when it observes `Unobservable`.
When the Agent proves that it did not send `ExecutePackageOperation` to UniGetUI, it withdraws the bypass token and stops waiting once it has recorded the current state of the Broker record, keeping any start evidence or exit that record shows.
The Agent durably records observed start evidence before continuing to wait for termination.
A wait that ends without evidence of exit reports `UNKNOWN`.

The .NET broker passes `--source` for install and for updates with an explicit source, which overrides NuGet configuration including Package Source Mapping.
The source override is documented in [dotnet tool install].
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
The Agent durably records an operation before making a bypass token for it available and does not submit another operation for the same operation ID.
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
The Broker-owned record is looked up by the issued bypass token and Broker request ID, not by an operation ID supplied in a registration response.
A rejection is a failure only before a bypass token for that operation has been made available and when the journal confirms that no earlier submission could have started.
A lost or malformed response after submission is not evidence of failure.
An unrecoverable record in an existing journal is `UNKNOWN`, and any UniGetUI recovery query uses the same resolved instance.
Local broker policy is bypassed only for a valid DVLS-authorized operation; local policy continues to govern user self-service operations.
The exact requested-version semantics for each operation are provisional as described in `CONTRACT.package-management.md §provisional-decisions`.

<a id="local-elevated-updates"></a>
## Local-policy elevated updates

Local policy can allow elevated WinGet updates without naming packages, so the Broker proves before each one that an administrator installed the package machine-wide.
The rule applies to a request on the local-policy route whose manager is WinGet, whose operation is `Update` and that runs elevated; audit mode does not lift it.
Bypass requests follow `CONTRACT.package-management.md §operations` instead.
When such a request selects no scope, neither typed nor through custom parameters, the Broker treats it as a request for the machine scope, both when it matches policy rules and in the `--scope machine` it passes to WinGet.

Before the update starts, the Broker asks WinGet which installed package the update would act on.
It takes `WindowsPackageManager.dll` from the folder of the `winget.exe` it resolved for the update, so the query correlates packages as that `winget.exe` does.
The DLL must be `WindowsPackageManager.dll` directly in an App Installer package folder, `Microsoft.DesktopAppInstaller_<version>_<architecture>__8wekyb3d8bbwe` for the machine's architecture, and one that only SYSTEM, the Administrators group and `NT SERVICE\TrustedInstaller` can change, with a valid Authenticode signature whose signing certificate's first organization (`O`) attribute is exactly `Microsoft Corporation` and whose chain ends at Microsoft Root Certificate Authority 2010 or 2011, in a folder every entry of which is one only those principals can change and is no reparse point, since the DLL loads its dependencies from it, and the Broker keeps it and that `winget.exe` pinned until the update ends; the update must run that `winget.exe`.
For the DLL, its folder and the folder's entries, as for `winget.exe`, a write ACE for a process trust label SID (`S-1-19-...`) also counts as one of those principals, since Windows gives such ACEs to Store package files and grants those SIDs only to protected processes it signs.
A child process running as SYSTEM checks the DLL again, loads it and asks WinGet's in-process API for the installed version of the catalog package whose ID equals the request's, including case, in the request's source as WinGet has it configured for SYSTEM, among machine-scope installations.
The query accepts the source's agreements, as the update does with `--accept-source-agreements`.
The query reads the sources as SYSTEM last stored them and never waits for WinGet to update them.
The child writes only the WinGet local ID of that installed version followed by a line feed, and nothing when no installed package correlates; a local ID containing a carriage return or line feed, output that doesn't end in its line feed, and output the Broker can't read whole each fail the query.
The query fails when the DLL lacks the in-process exports, when the child exits with a failure, writes anything else or runs longer than 60 seconds, or when the operation is cancelled.
What the Broker checks is that installed version, as WinGet running as SYSTEM correlates it, in the registry view its local ID names.
The local ID must be `ARP\Machine\<architecture>\<key>`, and the key must meet every condition `CONTRACT.package-management.md §inventory` sets for a `MACHINE` row, including those on its security, `TSUserEnabled`, its Windows Installer registration, its install location and profiles, and reading its values again after the ownership check, except the conditions that compare it with the row's name and version or with other rows.
An update can run the previous version's uninstaller or files in its folder, so the Broker also checks these files before the update starts.
An empty `InstallLocation` counts as none, and a recorded one that isn't a `REG_SZ` plain local drive path the Broker can read fails, whatever the key.
When the key's `WindowsInstaller` value is a nonzero `REG_DWORD`, WinGet uninstalls it through Windows Installer, which runs the package it cached under the Windows folder; its custom actions can also run files the product installed, so a recorded `InstallLocation` must pass the first check below, and a product that records none relies on Windows Installer's own protection of what it installed.
Any other key must pass every check below:

- `InstallLocation`, without a trailing `\` except at a drive root, must name a folder that only SYSTEM, the Administrators group and `NT SERVICE\TrustedInstaller` can change, reached without a reparse point, whose ancestors no one else can rename or delete, whose parent gives no one else the right to create an entry in the root's place, and every entry below which passes the same owner and DACL check and is no reparse point.
- `UninstallString` and `QuietUninstallString`, when present, must be `REG_SZ` values, and a present value of another type fails.
  Each must name its executable by an absolute local drive path: the text between an opening double quote and the next one, or, without a quote, the text before the first space.
  Either must end in `.exe`, since WinGet starts the command through `ShellExecuteExW`, which would open a shortcut's target or a document's handler instead.
  Its arguments end at spaces outside double quotes, and a command with an unbalanced double quote fails.
  An argument names a path when it contains a drive letter followed by `:\` that starts the argument or follows a character other than an ASCII letter or digit, and the path runs to the end of the argument; an argument containing `:/`, `\\` or any other `:\` fails, as does one whose text before that path, or whole text when it names none, holds a `\`, a `:`, or a `/` other than its first character.
  That executable must not be in the Windows folder, which holds the interpreters and loaders that run whatever their arguments name.
  Its file name must not start, ignoring ASCII case, with `python`, `py.exe`, `pyw.exe`, `pwsh`, `powershell`, `node`, `perl`, `ruby`, `java`, `php`, `autohotkey`, `bun`, `deno`, `lua`, `bash`, `sh.exe` or `zsh`, since such an interpreter runs a script and the modules it imports through options, search paths and environment the Broker can't check.
  It, and every path in the command's arguments, must be a plain local drive path as `CONTRACT.package-management.md §inventory` defines one for `InstallLocation`, must exist and must be reached without a reparse point; a file must be one that only SYSTEM, the Administrators group and `NT SERVICE\TrustedInstaller` can change, in folders no one else can rename, and a file outside the install location must have its folder, or a folder outside it must itself, pass the first check above.

The Broker pins none of these files, so the update can replace them, and once only administrators can change a file and the folders leading to it, no one else can replace it afterwards, except through a handle opened while someone else could still write it.
The Broker first opens each of these paths as the requesting user, and keeps the verified folders leading to it in place while it checks below them, so a link it would refuse never leads the Broker's own account anywhere, such as to a network share.
A cancellation during these checks stops them, and the operation reports the cancellation.
Otherwise the operation fails before anything runs, including when WinGet finds no installed package, or the installation is MSIX, in a user profile or unproven.
The proof rests on the installed entry itself, so WinGet may correlate it with the catalog package by product code or by name and publisher.

The proof has four limits.
When several installations correlate with one catalog package, WinGet reports only the highest installed version, so the Broker proves only that one.
SYSTEM sees machine-wide installations and its own profile, not the requesting user's, so the `winget.exe` running as that user may correlate the package differently; `--scope machine` keeps the update away from installations in the user's profile.
A session that logged on while `TSUserEnabled` was nonzero keeps `TERMINAL SERVER USER` in its token until it logs off, so until then it can still write machine uninstall entries that pass the proof; only an administrator can turn that legacy mode on.
SYSTEM keeps its own WinGet sources, and opening them for the first time needs the network and can take several minutes.
The Broker therefore opens them as SYSTEM in the same kind of child process 30 seconds after it starts and every hour after that, each source on its own so that one that fails doesn't keep the others from opening, letting WinGet update those that are out of date, with a 15-minute limit.
After a failed attempt, it tries again after 1, 2, 5 and 15 minutes, then hourly.
An update that arrives before the sources exist fails after the 60-second limit, with a message to try again shortly.

<a id="broker-grant-response"></a>
## Broker 1.x bypass response

A successful 1.x bypass execution returns HTTP 200, `Content-Type: application/json` and a JSON object with the following fields.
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
Responses contain no bypass token value, captured stdout or stderr, command preview or execution command line.
The client checks the route, HTTP status, response kind, version, authorization, echoed request ID and operation before using the response.
It does not rely on response headers, which the named-pipe transport may not expose.
If required output is unavailable, truncated, overflowed, stolen or unparseable, the result is `UNKNOWN` unless another trusted source establishes the outcome.

<a id="broker-grant-errors"></a>
## Broker 1.x bypass errors

Except for an older Broker's 404, a rejected 1.x bypass request returns an `ErrorResponse` JSON object with required `ResponseKind`, `ResponseVersion`, `Server`, `Code` and `Message` fields.
`ResponseKind` is `ErrorResponse`, `ResponseVersion` is `1.0`, and `Server` has the same shape as in `CONTRACT.package-management.md §broker-grant-response`.
`Message` is a nonempty string of at most 2,048 characters.
An optional non-null `Details` array contains objects with optional nullable `Code` and `Path` strings of at most 128 and 512 characters, respectively, and a required nonempty `Message` of at most 2,048 characters.
Unknown members, `Validation` and `Management` are rejected.
Messages and details contain no bypass token value, captured output, command preview or execution command line.

| Rejection | HTTP | `Code` |
| --- | --- | --- |
| Missing bypass token | 401 | `Unauthenticated` |
| Duplicate, malformed, empty or oversized bypass token header | 400 | `BadRequest` |
| Invalid, expired, consumed or mismatched bypass token, or unauthorized request fields | 403 | `Forbidden` |
| Any bypass token header on legacy `/execute` | 400 | `BadRequest` |
| Missing, duplicate or unsupported `Accept`, or unsupported request version | 400 | `BadRequest` |
| Failed pipe-client authentication | 401 | `Unauthorized` |
| Ambiguous source name or other non-policy security validation failure | 422 | `ValidationFailed` |
| Malformed request JSON or unknown request field | 400 | `BadRequest` |
| Request body over the Broker limit | 413 | `PayloadTooLarge` |
| Unsupported request content type | 415 | `UnsupportedMediaType` |
| Conflicting request or operation identity | 409 | `Conflict` |
| Bypass route not implemented by a rebuilt Broker | 501 | `UnsupportedEndpoint` |
| Bypass route absent on an older Broker | 404 | No structured body is required. |
| Broker over its connection limit, overall or for the caller's user, and not serving the request in a bypass slot as described below | 503 | `BrokerBusy` |

The Broker classifies a connection over its connection limit from its request line and headers, before routing the request.
A `POST /v1/package-operations/execute-grant` request with exactly one bypass token header naming a pending bypass token, one that is issued, unexpired, unconsumed and not revoked, is served instead of refused, unless 8 such connections are already being served or another one presents the same bypass token.
A connection stops counting against these 8 when its bypass token expires, even while the Broker is still serving it, and the Broker never consumes an expired bypass token.
A request over the limit that is not served this way gets the busy reply, which therefore never consumes a bypass token.
The Broker sends `BrokerBusy` only in the busy reply, so a client tells that reply from any other 503 by its code, without reading headers.
The Agent never runs more than 8 concurrent package operations, so while UniGetUI presents each of its bypass tokens once, before it expires, and no other connection presents them, the Broker never answers the Agent's bypass requests busy, whatever other connections it has.
A busy reply to a bypass request therefore means that one of these conditions did not hold; like any other rejection, it does not establish the operation's outcome.
While the Broker is already reading or answering 16 connections over its limit, not counting those served in bypass slots, it closes a further one without reading its request or responding, which also consumes no bypass token.
Each rejection starts no work for that request.
It consumes no bypass token, except that a consumed bypass token may have been used by an earlier request.
Another concurrent request may independently consume the same bypass token.
No rejection establishes that the overall authorized operation did not or cannot start.
When several defects apply, the Broker may return any corresponding error from the table.
An HTTP parser may close the connection or return a transport-level error for an oversized wire header.
The client does not copy an untrusted response body or bypass token into exceptions, traces or logs.
Other errors, disconnects, timeouts and malformed or lost responses do not prove that work did not start.
The client reports an unresolvable outcome as `UNKNOWN` and does not retry either execute route.
The shared SDK exposes `ExecuteGrant(request, grant, cancellationToken)` returning `GrantExecutionResponse`, and `OpenGrantEventChannel(response, cancellationToken)` returning an operation event channel.
Existing status and cancellation requests use the Broker-issued operation ID without a bypass token header.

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
UniGetUI must pass the Agent-minted bypass token through IPC to the package broker's named pipe without elevating its process.
UniGetUI must reject remote operations when broker routing is disabled, the manager is unsupported, the source cannot use broker routing, or the bypass token does not authorize all execution-affecting fields; it must not fall back to local process execution.
This fail-closed requirement covers the existing local-fallback paths in [PackageOperations.cs][UniGetUI operation fallback].
The current fixed mapping is in [`BrokerRequestBuilder.TryMapManagerName`][UniGetUI manager mapping] at commit `da6be7b86100302a79a208e7ab4d5c6fcd695fd5`.
A Broker route for the UniGetUI `Installer` manager requires feed-item resolution, installer hash, identity and signature verification, and installed-version receipt handling; adding a manager enum value alone is insufficient.
These operations are implemented in the pinned [WinInstaller runner], [WinInstaller manager] and [Installer receipt] sources.
DVLS stores the target user UUID and package scope without storing the target user SID.
DVLS/RDM shows the Agent-reported user and session in an instance picker and sends the selected target user UUID and registry epoch with every operation.

[UniGetUI manager mapping]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.AgentBroker/BrokerRequestBuilder.cs#L201-L221
[UniGetUI operation fallback]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Operations/PackageOperations.cs#L387-L514
[UniGetUI broker request fields]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.AgentBroker/BrokerRequestBuilder.cs#L53-L84
[UniGetUI package scope aliases]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Enums/Enums.cs#L11-L18
[Broker wire contract bypass]: https://github.com/Devolutions/now-libraries/blob/bd8760e4664835d3b420aa481ed00c753848a115/policies/CONTRACT.wire.md#bypass
[dotnet tool install]: https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-tool-install#options
[WinInstaller runner]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/Internal/WinInstallerRunner.cs#L30-L106
[WinInstaller manager]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/WinInstaller.cs
[Installer receipt]: https://github.com/Devolutions/UniGetUI/blob/da6be7b86100302a79a208e7ab4d5c6fcd695fd5/src/UniGetUI.PackageEngine.Managers.WinInstaller/Internal/InstallReceipts.cs
