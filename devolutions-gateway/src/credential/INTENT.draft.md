# Credential injection intent draft

This file is Irving's scratch pad for credential-injection intent.
It is not an authoritative `INTENT.md` file.

## Context

DVLS prepares Gateway for an RDP credential-injected logical session before the client connects.
Gateway must preserve credential support for the full logical session while removing secrets when they are no longer needed.

The design separates material waiting for its first connection from material owned by an established logical session.
The preflight provisioning TTL governs the first state, while the session lifecycle governs the second state.

## Terminology

**Preflight token** authenticates the request to Gateway's preflight API.
It is not the token that identifies the RDP logical session.

**Association token** authorizes an RDP logical session.
Its claims include the `jti`, `exp`, and `jet_reuse` values discussed in this document.

**JTI** is the association token identifier that binds provisioned material to one logical session.

**Provisioning** is the preflight operation in which DVLS gives Gateway material for a future credential-injected logical session.
Provisioning is not agent enrollment, connection establishment, or an update to an active logical session.

**Provisioning TTL** is the caller-supplied TTL in the preflight provisioning operation.
It controls how long Gateway keeps staged material while waiting for its first checkout.

**Staged material** is provisioned material that no logical session has checked out yet.

**Checkout** transfers the required provisioned material from the staging lifecycle to the logical session lifecycle.

**Logical session** is one credential-injected RDP session that may continue across permitted transport reconnects.

**New logical session** is a new connection intent, even when it targets the same underlying host.
It requires a new association token and a new `jti`.

**Reconnect** continues an existing logical session under its `jet_reuse` policy.
It is not a new logical session and does not provision the same `jti` again.

**Credential support** includes every secret and derived facility required for the selected injection mode.
For Kerberos, this includes the synthetic KDC state required by the logical session.

## Decisions

### 1. Credential support is part of the logical session

A credential-injected logical session must retain credential support for its full lifetime.
The lifetime of such a session without its required credential support is meaningless.

### 2. The preflight provisioning TTL governs staged material

DVLS supplies the provisioning TTL through the existing preflight provisioning operation.
Gateway uses that TTL while the provisioned material waits for its first checkout.
After checkout, the provisioning TTL no longer governs material owned by the established logical session.

### 3. Missing required credentials fail the connection

If a connection requires credential injection and its required credentials are unavailable, Gateway must fail the connection immediately.
Gateway must not continue that connection without the required injection support.

### 4. One JTI permits one provisioning

DVLS must provision a `jti` only once.
Gateway must reject every repeated provisioning attempt for the same `jti` instead of replacing the existing material.
A new logical session requires a new association token and `jti`, even when it targets the same underlying host.
A reconnect reuses the existing logical session without provisioning its `jti` again.

### 5. Gateway actively removes secrets from memory

Gateway must actively remove staged material from memory when its provisioning TTL expires.
Material already owned by an established logical session follows that session's lifecycle instead of the staging TTL.
Gateway must actively remove the session-owned material when that lifecycle no longer requires it.

### 6. Association-token expiry does not end an established reuse window

The association token's `exp` limits establishment of the logical session.
After successful establishment, the association token's expiry does not end that logical session's permitted reconnect window.
A reconnect within the applicable `jet_reuse` policy continues the same logical session and retains its credential support.

## Boundaries still requiring precise wording

This draft does not yet define the exact event that establishes a logical session.
This draft does not yet define the exact event or deadline that ends the session-owned credential lifecycle.
This draft does not yet define a maximum accepted provisioning TTL.
"Fail immediately" does not yet specify whether failure must occur before Gateway opens the upstream target connection.
