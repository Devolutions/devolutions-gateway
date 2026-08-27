# Devolutions Gateway

Devolutions Gateway relays authenticated sessions and manages the Agents that extend its network reach.

## Language

**Agent identity**:
The stable identity of an enrolled Agent, preserved across certificate renewal.
_Avoid_: Agent certificate, certificate identity

**Agent certificate**:
A renewable credential that proves an Agent identity.
_Avoid_: Agent identity

**Agent name**:
The unique management name assigned during enrollment, compared without ASCII case and without leading or trailing spaces.
_Avoid_: Certificate name, certificate common name

**Agent revocation**:
A durable denial of an Agent identity and every certificate previously issued for its accepted public key.
_Avoid_: Certificate deletion, unregister

**Agent re-enrollment**:
An explicit reauthorization of a revoked Agent identity that binds it to a newly accepted public key without restoring older certificates.
_Avoid_: Reconnection, certificate renewal

**Agent authorization registry**:
The durable set of Agent identities and public keys that Gateway accepts, including each identity's current Agent name.
_Avoid_: Connection registry, certificate revocation list

**Enrollment attempt**:
A time-bounded record that makes retries of one provisioner authorization safe without allowing a deleted Agent to restore itself.
_Avoid_: Accepted Agent, enrollment token

**Agent certificate renewal**:
Replacement of an Agent certificate without changing the Agent identity or its accepted public key.
_Avoid_: Re-enrollment, key rotation

**Accepted Agent**:
An Agent identity that Gateway currently authorizes to establish tunnel connections.
_Avoid_: Connected Agent, valid certificate

**Connected Agent**:
An Accepted Agent with a live tunnel connection to the current Gateway process.
_Avoid_: Accepted Agent, enrolled Agent

**Agent deletion**:
The durable removal of an Agent identity from the Agent authorization registry and immediate termination of its active tunnel connection and sessions.
_Avoid_: Disconnect, unregister
