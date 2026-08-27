# Agent Tunnel Stable Authorization Design

> [!CAUTION]
> **DO NOT COMMIT THIS FILE.**
> This is a temporary design workspace.
> The human-owned contract belongs in [`crates/agent-tunnel/agent-tunnel.intent.md`](crates/agent-tunnel/agent-tunnel.intent.md).

## Status

This design is ready for implementation after the human-owned intent is complete and confirmed.
It replaces the current connection-only Agent registry with a durable authorization registry while preserving a separate in-memory connection registry.

The design supports:

- durable Agent enrollment and deletion;
- rejection of deleted Agent credentials after Gateway restarts;
- safe certificate renewal without authorization writes;
- online and offline Agent management;
- idempotent enrollment retries;
- fail-closed database and CA consistency checks.

## Problem

The current Agent registry contains only live QUIC peers.
An Agent is added after connecting and removed after disconnecting.
Gateway restart therefore erases all knowledge of Agents that were previously enrolled or deleted.

The current `DELETE /jet/tunnel/agents/{agent_id}` handler removes only the in-memory registry entry.
It does not close the live QUIC connection, terminate active streams, or prevent the same certificate from reconnecting.

This behavior cannot support a stable `DeleteAgent` contract.
Deletion must remain effective after process restart and must not depend on the Agent deleting its local certificate.

## Design principles

### Gateway owns authorization

An Agent proposes an identity, key, and CSR during enrollment.
A provisioner-signed enrollment token authorizes Gateway to accept that identity and key.

The Agent does not participate in deletion or revocation.
It may retain its certificate, private key, and local configuration after deletion, but Gateway will reject them.

### Certificates prove credentials; the database grants access

The Agent certificate proves:

- the certificate was issued by the current Gateway Agent Tunnel CA;
- the certificate is within its validity period;
- the holder possesses the corresponding private key;
- the certificate carries an Agent ID in its SAN.

The authorization database additionally proves:

- Gateway currently accepts that Agent ID;
- Gateway currently accepts the certificate public key for that ID.

A connection is admitted only when both proofs succeed.

### Durable and runtime state remain separate

Durable state contains only authorization and management identity:

- Agent ID;
- canonical Agent name;
- accepted client public-key SPKI hash;
- enrollment retry metadata;
- the CA identity associated with the database.

Runtime state contains:

- live QUIC connections;
- heartbeat timestamps;
- advertised subnets and domains;
- active tunnel streams;
- internal route epochs;
- current client certificate fingerprints used for logs.

Runtime state is never required to reconstruct authorization after restart.

## Terminology

**Agent identity** is the UUID carried in the Agent certificate SAN.

**Agent name** is the unique management name assigned by the successful enrollment token.
Names are compared without ASCII case and may not contain leading or trailing spaces.

**Accepted Agent** is an Agent identity and public key present in the durable authorization registry.

**Connected Agent** is an Accepted Agent with a live tunnel connection to the current Gateway process.

**Agent certificate renewal** replaces an expiring certificate without changing the accepted Agent identity or public key.

**Agent re-enrollment** uses a new provisioner authorization to bind a deleted identity to a newly generated public key.

**Agent deletion** durably removes the accepted identity and key, then terminates its current connection and sessions.

## Storage

### Location and ownership

Gateway stores the authorization database at:

```text
<Gateway data directory>/agent_tunnel.db
```

It is a sibling of:

```text
job_queue.db
traffic_audit.db
```

Agent Tunnel exclusively owns the database schema and migrations.
The database path is not a public configuration option in the first stable version.

One Gateway data directory has one writer.
Sharing one CA or authorization database among multiple Gateway processes is not supported.

### SQLite settings

Use libSQL/SQLite with:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 15000;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
```

`synchronous = FULL` is intentional.
Once DELETE returns HTTP 204, the authorization removal must survive process failure and power loss.

The database relies on the protected Gateway data directory for local integrity.
It does not use application-level encryption or signatures because it contains no secret key material and the threat model excludes an attacker who controls the Gateway service account or data directory.

### Proposed schema

Use `PRAGMA user_version` for strict schema migration.
An unknown newer version is a startup error rather than a warning.

```sql
CREATE TABLE metadata (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE TABLE accepted_agents (
    agent_id TEXT PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    client_spki_sha256 BLOB NOT NULL,
    enrollment_jti TEXT NOT NULL UNIQUE,
    CHECK (length(name) BETWEEN 1 AND 255),
    CHECK (name = trim(name)),
    CHECK (length(client_spki_sha256) = 32)
);

CREATE TABLE enrollment_attempts (
    jti TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    request_sha256 BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    CHECK (length(request_sha256) = 32),
    CHECK (deleted IN (0, 1))
);
```

Application validation still enforces printable ASCII Agent names.
The database constraints enforce identity, case-insensitive name uniqueness, and fixed digest sizes.

The metadata table stores the current Agent Tunnel CA SPKI SHA-256 hash.

### CA consistency

The CA certificate/key and `agent_tunnel.db` form one Gateway identity and must be backed up and restored together.

Startup follows these rules:

| CA | Database | Result |
| --- | --- | --- |
| Missing | Missing | Generate CA and create an empty database |
| Present | Missing | Create an empty database bound to the existing CA |
| Missing | Present | Fail startup |
| Present | Present, matching CA hash | Start normally |
| Present | Present, different CA hash | Fail startup |
| Present | Corrupt or unsupported database | Fail startup |

The database must never silently reset after corruption or schema mismatch.

## Accepted credential

Gateway authorizes a pair:

```text
(agent_id, client_public_key_spki_sha256)
```

Authorizing only `agent_id` is insufficient.
If a deleted Agent were re-enrolled with a new key, an ID-only allowlist would also restore every unexpired certificate issued for the old compromised key.

Authorizing an exact certificate fingerprint is also unsuitable.
Certificate renewal changes certificate bytes while preserving the key, which would require a database write on every renewal.

SPKI authorization gives the intended behavior:

| Credential | Result |
| --- | --- |
| Current ID and current key | Accepted |
| Current ID and old key | Rejected |
| Deleted ID and any key | Rejected |
| Unknown ID signed by the CA | Rejected |
| Current ID and renewed certificate using the same key | Accepted |

## Enrollment

### Validation

Gateway validates:

1. the provisioner signature, expiry, and content type of the enrollment token;
2. the Agent name from the token;
3. the Agent-generated UUID;
4. the CSR signature and public key;
5. the optional Agent hostname;
6. Agent ID uniqueness;
7. case-insensitive Agent name uniqueness;
8. enrollment token retry rules.

An Agent ID or name that already belongs to an Accepted Agent returns HTTP 409.
An accepted identity cannot be overwritten by another enrollment token.

The official Agent currently generates a new ECDSA P-256 key and UUID for each enrollment.

### Transaction order

Enrollment uses this order:

```text
validate token and request
derive SPKI SHA-256 from the CSR
prepare the signed certificate in memory
durably insert the enrollment attempt and accepted Agent
update the authorization view used for admission
return the certificate response
```

If the database transaction fails, Gateway does not return the certificate.

An Agent becomes visible as an offline Accepted Agent immediately after the database commit, before its first tunnel connection.

### Idempotent retries

Enrollment tokens carry a JTI.
Gateway persists a time-bounded enrollment attempt so a lost HTTP response does not leave an unrecoverable Agent name reservation.

The request digest covers canonical enrollment material:

- token JTI;
- Agent ID;
- canonical Agent name;
- CSR public-key SPKI hash;
- optional Agent hostname.

Retry behavior:

| Existing attempt | Retry material | Accepted row | Result |
| --- | --- | --- | --- |
| None | Any valid material | No conflict | Create enrollment |
| Same JTI | Exact match | Still accepted for this JTI | Return a newly signed equivalent certificate |
| Same JTI | Different material | Any | HTTP 409 |
| Same JTI | Exact match | Deleted | Reject |
| New JTI | Reused accepted ID or name | Present | HTTP 409 |
| New JTI | Deleted ID with available name | Absent | Create re-enrollment |

DELETE prevents the original enrollment token from restoring the Agent.
Re-enrollment after deletion requires a new token and new key.

Expired enrollment-attempt rows may be purged after token expiry and validation leeway.
Accepted Agent rows remain until DELETE.

The official Agent should retry transient enrollment failures within one `up` invocation while reusing the same UUID, key, CSR, and request body.

## Certificate renewal

Renewal extends certificate validity only.
The renewal CSR SPKI must equal the Agent's accepted SPKI and the current authenticated connection key.

Gateway rejects a renewal CSR that changes the key.
Key rotation requires:

```text
DELETE Agent
obtain new enrollment token
generate new key and CSR
enroll Agent
```

This rule prevents the renewal control stream from becoming an authorization or key-rotation mechanism.

## Connection admission

### Admission sequence

Gateway performs:

```text
QUIC/TLS certificate-chain and expiry validation
extract Agent ID from certificate SAN
compute client certificate SPKI SHA-256
query the authorization registry
require an exact ID and SPKI match
load canonical Agent name from the database
register the live connection
accept the Agent control stream
```

The certificate Common Name is not authoritative.
The database name from the latest accepted enrollment is used for management and logs.

An unauthorized client may complete the cryptographic TLS handshake before the asynchronous database check, but Gateway must reject it before registering the Agent or accepting control/session streams.

### Admission and DELETE race

Admission and deletion for one Agent must be serialized through the same lifecycle seam.

The following interleaving must be impossible:

```text
admission checks accepted
DELETE commits and sees no registered connection
admission registers after DELETE
```

The Agent Tunnel lifecycle module should coordinate:

- the final authorization check;
- live connection registration;
- durable deletion;
- live connection removal and closure.

The database remains the durable authority.
The lifecycle seam provides process-local atomicity.

### Duplicate live connections

A newly admitted connection for an already connected Agent supersedes the previous connection.
Gateway closes the previous connection and ensures cleanup from the old connection cannot remove the new connection entry.

Each connection registration therefore needs an instance identifier or equivalent compare-before-remove guard.

## Agent listing

`GET /jet/tunnel/agents` returns every Accepted Agent, including offline Agents.
`GET /jet/tunnel/agents/{agent_id}` reads the same durable identity and merges any live connection snapshot.

The first stable version assumes a small Agent population and returns an unpaginated array.
Ordering is not part of the public contract, although the implementation should return deterministic output for tests and operators.

### Stable Agent model

Durable fields are always present:

```json
{
  "agent_id": "7fe4b3df-1935-427a-853e-c9fb600d1b3c",
  "name": "montreal-office",
  "is_online": false
}
```

Runtime fields are nullable:

```json
{
  "agent_id": "7fe4b3df-1935-427a-853e-c9fb600d1b3c",
  "name": "montreal-office",
  "is_online": true,
  "last_seen_ms": 1787760000000,
  "subnets": ["10.0.0.0/8"],
  "domains": [
    {
      "domain": "*.example.com",
      "auto_detected": false
    }
  ]
}
```

For an offline Agent without a live connection snapshot:

```json
{
  "agent_id": "7fe4b3df-1935-427a-853e-c9fb600d1b3c",
  "name": "montreal-office",
  "is_online": false,
  "last_seen_ms": null,
  "subnets": null,
  "domains": null
}
```

An online Agent that advertises no routes returns empty arrays rather than null arrays.

`is_online` retains the existing heartbeat-based behavior.
It means the Agent has a live connection with a recent heartbeat within Gateway's offline timeout.
The current 90-second timeout is not part of the stable public contract.

The stable response removes:

- `cert_fingerprint`, because it identifies one certificate and has no management consumer;
- `route_epoch`, because it is internal control-protocol bookkeeping.

Certificate fingerprints remain available in structured Gateway logs.

## Deletion

### API semantics

`DELETE /jet/tunnel/agents/{agent_id}` supports online and offline Accepted Agents.

Responses:

- HTTP 204 when an Accepted Agent was durably deleted;
- HTTP 404 when the Agent ID is unknown or already deleted;
- HTTP 500 when the authorization database cannot durably commit the deletion.

### Deletion sequence

Gateway performs:

```text
authenticate gateway.agent.delete scope
acquire the Agent lifecycle operation
delete the accepted Agent row in a durable transaction
mark the original enrollment attempt as deleted when still retained
remove the Agent from the authorization view
close and remove its live QUIC connection, if any
remove its runtime registry state
release the lifecycle operation
return HTTP 204
```

The durable database commit occurs before connection closure and before HTTP 204.

Closing the QUIC connection immediately terminates every active stream routed through the Agent.
DELETE is intentionally disruptive.

The Agent is not asked to delete its certificate or approve the operation.
Repeated reconnect attempts using the deleted credential fail authorization.

### Concurrent enrollment and deletion

Enrollment and deletion are serialized through the same lifecycle seam.
The last operation that successfully commits durable state determines the final authorization.

A retry of the enrollment token that originally created a deleted Agent does not count as a new authorization and cannot win after DELETE.
A new provisioner token may re-enroll the identity after deletion.

## Failure behavior

### Startup failures

Gateway fails startup when:

- `agent_tunnel.db` cannot be opened;
- migrations fail;
- the schema version is newer than supported;
- database integrity cannot be trusted;
- the CA is missing while an initialized database exists;
- the database CA hash differs from the current CA.

A genuinely missing database is initialized as an empty allowlist.
All pre-stable Agents must then be re-enrolled.

### Runtime database failures

If the database becomes unavailable after startup:

- established Agent connections and active sessions continue;
- new Agent connections fail closed;
- enrollment fails;
- listing and lookup fail rather than returning incomplete data;
- DELETE fails without reporting success.

Gateway does not treat an in-memory startup snapshot as sufficient authority for new authorization decisions after database failure.

## Security model

The design protects against:

- a remote client holding a certificate and private key for a deleted Agent;
- certificate replay after Gateway restart;
- reactivation through the original enrollment token;
- replacement of an accepted ID or name by another enrollment token;
- unauthorized key rotation through certificate renewal;
- local users without write access to the Gateway data directory.

The design does not claim to protect against:

- root or local Administrators;
- compromise of the Gateway service account;
- replacement of the Gateway binary;
- coordinated replacement or rollback of both the CA and authorization database;
- a malicious provisioner authorized to issue new enrollment tokens.

An attacker with those capabilities already controls the Gateway trust root or its authorization state.

## Module shape

Keep the authorization interface small and hide SQL and migration details behind it.

A conceptual interface is:

```rust
trait AgentAuthorizationStore {
    async fn enroll(&self, request: EnrollmentAttempt) -> Result<EnrollmentOutcome>;
    async fn authorize(&self, agent_id: Uuid, client_spki_sha256: [u8; 32]) -> Result<Option<AcceptedAgent>>;
    async fn get(&self, agent_id: Uuid) -> Result<Option<AcceptedAgent>>;
    async fn list(&self) -> Result<Vec<AcceptedAgent>>;
    async fn delete(&self, agent_id: Uuid) -> Result<Option<AcceptedAgent>>;
}
```

The interface communicates domain operations rather than raw SQL CRUD.

Use two adapters:

- a libSQL adapter for production;
- an in-memory adapter for protocol and lifecycle tests.

The Agent Tunnel lifecycle module combines this store with the existing live connection registry.
HTTP handlers call lifecycle operations rather than independently editing the database and connection maps.

## Validation plan

### Authorization store tests

Use a temporary real libSQL database to verify:

- a missing database initializes empty;
- accepted Agents survive reopen;
- Agent names are case-insensitively unique;
- leading and trailing spaces are rejected;
- duplicate Agent IDs are rejected;
- SPKI hashes must be 32 bytes;
- an identical enrollment retry succeeds;
- the same JTI with different material fails;
- DELETE prevents replay of the original JTI;
- a new token can re-enroll a deleted ID with a new key;
- deletion survives reopen;
- unknown DELETE returns no record;
- expired enrollment attempts are purged safely;
- unsupported schema versions fail;
- corrupt databases fail;
- CA metadata mismatches fail.

### Listener and lifecycle tests

Exercise the public lifecycle seam with real QUIC connections:

- a CA-signed but unaccepted certificate is rejected;
- an accepted ID and SPKI connect;
- the correct ID with an old key is rejected;
- the correct key under another ID is rejected;
- renewal with the same key succeeds;
- renewal with another key fails;
- duplicate live connection replacement closes the old connection;
- DELETE closes the current connection and active streams;
- a connection racing DELETE cannot register afterward;
- database failure rejects new admission without killing existing sessions.

### HTTP and process-level tests

Start real Gateway and Agent processes to verify:

- enrollment creates an offline Agent record;
- connection changes the record to online and exposes runtime routes;
- disconnect retains the offline accepted record;
- DELETE removes online and offline Agents;
- DELETE immediately breaks active tunnel traffic;
- the deleted Agent cannot reconnect;
- the deleted Agent remains rejected after Gateway restart;
- the original enrollment token cannot restore it;
- a new token and key can re-enroll it;
- duplicate names differing only by ASCII case return HTTP 409;
- database failures surface as server errors rather than empty lists or successful deletes.

### Existing regression coverage

Retain and adapt:

- Agent Tunnel routing tests;
- enrollment CLI tests;
- Gateway restart/reconnect tests;
- Docker DNS and subnet isolation E2E;
- certificate renewal tests;
- Gateway configuration tests.

## Pull request stack

### Lower PR: harden Agent authorization lifecycle

Keep Agent Tunnel unstable while adding:

- the authorization database and migrations;
- ID and SPKI admission;
- durable online/offline Agent inventory;
- deletion lifecycle;
- enrollment idempotency;
- certificate renewal key checks;
- stable DTO preparation;
- regression tests.

This PR should include the human-owned intent after the human author finishes it.

### Existing PR #1947: stabilize Agent Tunnel

Rebase the stable promotion on the hardening PR and keep it atomic:

- remove `AgentTunnel.Enabled`;
- start Agent Tunnel unconditionally;
- fail Gateway startup when initialization or UDP binding fails;
- move `/jet/tunnel` outside `enable_unstable`;
- publish the stable schema and README;
- register OpenAPI paths and schemas;
- regenerate API documentation and .NET/TypeScript clients;
- remove unstable flags from integration tests.

OpenAPI generation remains in the stabilization PR because public documentation and SDK publication must occur at the same moment the feature becomes stable.

### Top PR: PowerShell configuration

Keep the PowerShell management surface separate:

- export `New-DGatewayAgentTunnelConfig`;
- configure the UDP listen port;
- enforce the 1–65535 range;
- add Pester round-trip and validation coverage.

## Implementation order

Use vertical red-to-green slices:

1. Add the store seam and a failing persistence test.
2. Implement database creation, strict migrations, and CA binding.
3. Add a failing enrollment uniqueness and retry test.
4. Implement durable enrollment and retry records.
5. Add a failing ID-and-SPKI admission test.
6. Implement asynchronous post-handshake authorization.
7. Add a failing DELETE-and-reconnect test.
8. Implement serialized deletion and live connection closure.
9. Add failing offline listing tests.
10. Implement durable/listed identities merged with runtime snapshots.
11. Add renewal key-rotation rejection.
12. Run the process-level restart and Docker E2E coverage.
13. Reshape the stable and PowerShell stack layers only after the hardening layer is green.

## Decisions intentionally deferred

The first stable version does not include:

- pagination for Agent listing;
- shared authorization across multiple Gateway processes;
- durable route, heartbeat, or last-seen history;
- certificate fingerprint fields in the management model;
- key rotation through certificate renewal;
- a configurable Agent Tunnel database path;
- database encryption or application-level record signatures;
- backward-compatible import of pre-stable Agent certificates.
