# Clean path handshake

The clean path handshake lets a client that can only open a WebSocket, such as a browser, reach a TCP target through Devolutions Gateway while the Gateway performs the target's transport security and reports what it saw.
Parties: Devolutions Gateway, the server; any client of an application protocol over the Gateway, such as a WebAssembly LDAP, SQL Server, SSH or WS-Management client, or a native client.
RDP has its own handshake, RDCleanPath on `/jet/rdp`, and is out of scope.

<a id="definitions"></a>
## Definitions

**Target**: the TCP endpoint the association token names in `dst_hst`, or else the first `dst_alt` that accepts a connection.

**Security mode**: what the Gateway does on the target connection before the relay starts, one of the values of [`security`](#request).

**Target certificate chain**: the certificates the target sent in its TLS `Certificate` message, in the order received, leaf first, each as its DER encoding.

**Relay**: the phase after the response, in which the Gateway copies the client's bytes to the target session and the target session's bytes to the client.

**Target session**: the TCP connection to the target, wrapped in the TLS session the Gateway established when the security mode performed one.

<a id="route"></a>
## Route

The client opens a WebSocket with `GET /jet/cleanpath` on any Gateway HTTP listener.
The upgrade request carries no token; the Gateway authorizes from the request PDU.
After the upgrade, binary messages carry one byte stream in each direction, and message boundaries carry no meaning, except that they set the TLS record boundaries toward a target whose TLS the Gateway runs (see [`tls`](#security-tls)).
The Gateway ignores text messages.

<a id="framing"></a>
## Framing

A PDU is a 4-byte unsigned big-endian length `N` followed by `N` bytes of a UTF-8 JSON object.
The first bytes from the client are one request PDU, and the first bytes from the Gateway are one response PDU.
A request with `N` greater than 65536 is rejected with error `http` 400 before its body is read.
A response is at most 1048576 bytes after the length.
Bytes the client sends after the request PDU belong to the relay: the Gateway delivers them to the target session after the response, in order, so a client may send its first protocol bytes without waiting for the response.
Unknown JSON members in a request or a response are ignored by the receiver.

<a id="request"></a>
## Request

| Member | Type | Presence | Meaning |
| --- | --- | --- | --- |
| `version` | integer | required | `1` |
| `token` | string | required | association token with `jet_cm` = `fwd` |
| `security` | string | required | `none`, `tls`, `ldap-starttls` or `tds-prelogin` |
| `alpn` | array of strings | optional | ALPN protocol names offered in the TLS ClientHello, in order; for example `["tds/8.0"]` for TDS 8.0 strict encryption |
| `tds_prelogin` | string | required when `security` is `tds-prelogin`, absent otherwise | base64 of the client's complete PRELOGIN message, as one or more TDS packets |

<a id="response"></a>
## Response

A success response has these members.

| Member | Type | Presence | Meaning |
| --- | --- | --- | --- |
| `version` | integer | required | `1` |
| `server_addr` | string | required | the target address the Gateway connected to, as `ip:port`, or `0.0.0.0:port` when an agent tunnel resolved the name |
| `server_cert_chain` | array of strings | present exactly when the Gateway performed a TLS handshake with the target and credential injection is inactive | base64 of each certificate of the target certificate chain |
| `tds_prelogin_response` | string | present exactly when `security` is `tds-prelogin` | base64 of the target's PRELOGIN response message, as received |
| `credential_injection` | boolean | required | `true` when the Gateway terminates the application protocol's authentication for this session |
| `ssh_host_key` | string | present exactly when `credential_injection` is `true` and `jet_ap` is an SSH protocol | base64 of the public host key blob ([RFC 4253] §6.6) the Gateway presents to the client in the SSH session |

An error response has `version` and `error`, and no other member.
`error` is an object with `kind`, `code` and an optional `message` string for logs, never for program decisions.

| `kind` | `code` |
| --- | --- |
| `http` | an HTTP status: 400 malformed request, 401 missing or invalid token, 403 token not allowed on this route, 500 Gateway failure, 502 the target refused the security mode |
| `wsa` | a Windows Sockets error number for a failed connection to the target, such as 10061 for a refused connection; a failure with no socket error, such as an agent tunnel refusing the target, is `http` 502 instead |
| `tls-alert` | the TLS alert number the target sent during the handshake |

The client has 10 seconds to send its request; after that the response is the `http` 400 of a malformed one.
A connected target has 15 seconds to complete the security mode; after that the response is the `http` 502 of a refused one.

After an error response the Gateway closes the WebSocket.
After a success response the relay starts.

<a id="outcome-precedence"></a>
## Outcome precedence

When several failures apply, the response reports the first of these that applies: a malformed or oversized request (`http` 400), a missing or invalid token (`http` 401), a token that is not an association token or whose `jet_cm` is not `fwd` (`http` 403), a failed connection to every target (`wsa`), a refused security mode (`http` 502 or `tls-alert`).
A request whose `version` is not `1` is malformed.
A `security` mode that credential injection does not allow for the token's `jet_ap` (see [SSH](#ssh-injection), [MS-TDS](#tds-injection), [LDAP](#ldap-injection), [SMB2/3](#smb-injection), [WinRM](#winrm-injection) and [MS-RPC](#msrpc-injection)) is malformed too, but is found only once the token is valid: it is reported after the 403 checks and before the connection to the target.

<a id="security-modes"></a>
## Security modes

<a id="security-none"></a>
### `none`

The Gateway connects to the target and starts the relay; the response has no `server_cert_chain`.

<a id="security-tls"></a>
### `tls`

The Gateway sends a TLS ClientHello as the first bytes on the target connection, with the target host as the server name when it is a DNS name and the request's `alpn` when present.
The Gateway does not verify the target certificate chain against any trust store: the client receives it in `server_cert_chain` and decides whether to trust it.
The target must have the key of its leaf certificate, though: a handshake whose signature that key does not verify fails with `http` 502, as does one with an RSA key of fewer than 2048 or more than 8192 bits.
When the token carries `cert_thumb256`, a handshake whose leaf certificate has another SHA-256 thumbprint fails with `http` 502.
The relay carries the application protocol's plaintext; the Gateway encrypts it to the target.
Each binary message the client sends after the one holding the request PDU reaches the target in TLS records of its own, sent before the next message is read: a message of at most 16384 bytes is one record, and a longer one is cut into records of 16384 bytes and a last shorter one. Some targets need that, such as SQL Server, which reads one TDS packet per TLS record and ends the session on a record that holds part of a packet or two packets; a client sends one such packet per message.
For a token whose `jet_ap` is `tds` (or its alias `mssql`), message boundaries carry no meaning here either: the Gateway reads the TDS packets, or the SMP frames that hold them with MARS, and sends each in one record of its own.
A TDS packet or SMP frame longer than 16384 bytes does not fit a record and is cut the same way, with a warning in the Gateway's log: a client of SQL Server negotiates a packet size of at most 16368 bytes with MARS, and 16384 without.
A client stream that is not made of TDS packets ends the session.

The Gateway offers the hybrid post-quantum group X25519MLKEM768 first on every TLS connection it opens or accepts, and classical groups after it, so a peer without it still connects.
TLS 1.3 only carries that group: a TDS 7.x target selects TLS 1.2 inside PRELOGIN, and CredSSP with WinRM runs TLS 1.2, so neither is post-quantum. TDS 8.0 is.

<a id="security-ldap-starttls"></a>
### `ldap-starttls`

The Gateway sends one LDAP StartTLS extended request ([RFC 4511] §4.14.1, request name `1.3.6.1.4.1.1466.20037`) with message ID 1, and reads one LDAP message.
When that message is an extended response with message ID 1 and result code `success` (0), the Gateway performs the TLS handshake of [`tls`](#security-tls).
Any other message, including a Notice of Disconnection, fails with `http` 502.
The client starts the relay inside the TLS session; it does not send its own StartTLS request, and it may use message ID 1 again, since that request is complete.

<a id="security-tds-prelogin"></a>
### `tds-prelogin`

The Gateway sends `tds_prelogin` to the target unchanged and reads the target's PRELOGIN response message ([MS-TDS] §2.2.6.5), up to the packet with the end-of-message status bit, and returns it in `tds_prelogin_response`.
The `ENCRYPTION` option of that response selects what follows.

| Target `ENCRYPTION` | Gateway action |
| --- | --- |
| `ENCRYPT_ON` (1) or `ENCRYPT_REQ` (3) | TLS handshake of [`tls`](#security-tls), with each TLS handshake record sent and received inside TDS packets of type PRELOGIN (18), as [MS-TDS] §3.2.5.3 describes, and TLS 1.2 at most; after the handshake, TLS records travel unwrapped |
| `ENCRYPT_NOT_SUP` (2) | no TLS; the relay carries TDS in plaintext |
| `ENCRYPT_OFF` (0), any other value, or no `ENCRYPTION` option | `http` 502, because the target would encrypt only the login packet and the Gateway cannot tell where encryption stops |

A client that wants encryption sends `ENCRYPT_ON` or `ENCRYPT_REQ` in its PRELOGIN.
After a TLS handshake the client continues with LOGIN7 in plaintext inside the relay, as if its own TLS session were established.
TDS 8.0 strict encryption is not this mode: it is [`tls`](#security-tls) with `alpn` `["tds/8.0"]`.

<a id="channel-binding"></a>
## Channel binding

A target TLS session terminated by the Gateway is still the session the target binds to, so a client may compute `tls-server-end-point` channel bindings ([RFC 5929] §4) from the leaf of `server_cert_chain` and the target verifies them as for a direct connection.
While `credential_injection` is `true` the client authenticates to the Gateway, not to the target, and sends no channel bindings.
With credential injection the Gateway checks no channel bindings from the client, on this route or on the forwarding routes, by design: the client's authentication is with the Gateway, over a connection whose TLS, where there is any, is the Gateway's own listener or the WebSocket's, which a browser page cannot read, so there is no certificate both sides could bind to; the token's validation and the proxy credential are what tie the client to the session.
On its own leg to the target the Gateway sends the `tls-server-end-point` binding of the target's certificate where the protocol runs authentication inside TLS it established first: TDS 8.0 strict targets with Windows authentication (`/jet/fwd/tls`). It sends none for TDS 7.x, whose TLS is negotiated inside PRELOGIN. A SQL Server whose Extended Protection is set to Required therefore refuses Windows authentication over TDS 7.x (error 18452) and accepts it over TDS 8.0: such a target needs `/jet/fwd/tls`.
Without credential injection, on `/jet/fwd/tls` the client's authentication reaches the target inside the Gateway's TLS, so a page that binds needs the target certificate's end-point hash from whoever issued the token: the token's `cert_thumb256` (SHA-256 of the certificate's DER) is that hash for a certificate signed with SHA-256, SHA-1 or MD5, and not for one signed with SHA-384 or SHA-512 ([RFC 5929] §4.1).

<a id="credential-injection"></a>
## Credential injection

When the provisioning store holds a credential mapping for the token's `jti`, and the token's `jet_ap` is a protocol for which the Gateway injects credentials, the Gateway accepts the application protocol's authentication from the client with the mapping's proxy credential and authenticates to the target with the mapping's target credential.
The response then has `credential_injection` `true` and no `server_cert_chain`.
When the provisioning store holds a mapping for a `jet_ap` for which the Gateway does not inject credentials, the handshake fails with `http` 403 rather than connect without injection.
The provisioned connection option `krb_kdc`, which the sections below use as the KDC for Kerberos, is either a KDC (`tcp://host:port` or `udp://host:port`) or a KDC proxy URL ([MS-KKDCP], `http://` or `https://`, such as `https://dc.example.com/KdcProxy`), to which the Gateway posts its Kerberos messages.
A KDC proxy that answers with a redirect fails the login: the messages go to the provisioned URL only.

<a id="session-kdc"></a>
Where a section below says that the client may use Kerberos, it does so as the proxy account with tickets from a KDC of the session's own, as for RDP credential injection.
The client reaches that KDC through `/jet/KdcProxy` with a KDC token whose `jet_cred_id` is the association token's `jti`.
The KDC is there once the Gateway accepted the connection; a request that comes up to 5 seconds earlier waits for it, so a client may ask for its tickets while it connects; without a connection by then, it is refused with 400.
Its realm is the part of the proxy username after `@`, so the proxy username is then a user principal name, and it issues tickets for the proxy account and for the service principals the section names, built from the host of the token's destination.
A ticket of a client of another realm is refused, even when its user name is that of the proxy account.
Connections of the same provisioning keep the same KDC, so tickets a client cached stay valid for its next connection.

<a id="fwd-injection"></a>
The forwarding routes `/jet/fwd/tcp` and `/jet/fwd/tls` inject credentials for `jet_ap` `ssh`, `sftp`, `scp`, `tds`, `ldap`, `ldaps`, `msrpc`, `smb`, `winrm-http` and `winrm-https` as the sections below describe, when the association token's `jti` has a provisioned credential mapping for that token.
A mapping for another `jet_ap` refuses the WebSocket upgrade with 403, so a session whose credentials were provisioned never connects without injection.
An association token opens one WebSocket on these routes: the same token again is refused, unless its `jet_reuse` claim gives a window in seconds, within which a new WebSocket from the same client address may use it after the previous one closed, as long as the session was not killed. A client that recovers a dropped session on a new WebSocket therefore needs a token with `jet_reuse`, or a new token.

<a id="ssh-injection"></a>
### SSH

The Gateway injects credentials for `jet_ap` `ssh`, `sftp` and `scp`.
The request's `security` must be `none`: SSH protects itself, and any other mode is malformed (`http` 400).

After the response the client runs an SSH session with the Gateway over the WebSocket.
The Gateway presents the Ed25519 host key named by `ssh_host_key`: a client that trusts the Gateway's WebSocket endpoint checks the SSH host key against it instead of a `known_hosts` entry.
The Gateway keeps that key in its data directory, so it stays the same across sessions and restarts.

The client logs in as the proxy account: with the `password` method, as the proxy credential's username with its password, or with `gssapi-with-mic` and [Kerberos](#session-kdc), with a ticket for `host/<target host>`, the destination's host as given.
Any other username, password or method is refused as a failed login, and the client may try again.
On an accepted login the Gateway logs in to the target with the target credential over the connection it opened before the response, as the target username: with `gssapi-with-mic` and Kerberos first when the provisioned connection option `krb_kdc` is present and the username names a realm (`user@REALM`, or `DOMAIN\user`, whose domain the KDC takes as its realm), then with the password.
When that login fails, the client's attempt is refused as a failed login and no further attempt is accepted, since the target connection is spent.

The Gateway checks the target's host key against the provisioned connection option `ssh_host_key_sha256`, written as OpenSSH prints it (`SHA256:` followed by the unpadded base64 of the SHA-256 digest of the public host key blob).
Without that option it accepts any target host key.
A key that does not match ends the target login, which the client sees as a failed login.

Channels, requests and data then go through as in a direct SSH session.

On the [forwarding routes](#fwd-injection) the WebSocket carries the same SSH session, and the Gateway connects to the target as the route does without injection, through TLS on `/jet/fwd/tls`.
Those routes give no `ssh_host_key`: the client relies on the WebSocket endpoint to authenticate the Gateway.

<a id="tds-injection"></a>
### MS-TDS

The Gateway injects credentials for `jet_ap` `tds`.
The request's `security` must be `none`, and any other mode is malformed (`http` 400): the client runs its PRELOGIN with the Gateway, which answers that it does not support encryption (`ENCRYPT_NOT_SUP`, [MS-TDS] §2.2.6.5), since the WebSocket already protects the login.

The client logs in with the proxy credential, either with SQL Server authentication, as the proxy credential's username with its password, or with Windows authentication ([MS-TDS] §2.2.6.4 integrated security) as the proxy account: NTLM, [Kerberos](#session-kdc), or SPNEGO selecting either, the Gateway being the acceptor.
The session's KDC issues tickets for `MSSQLSvc/<host>:<port>` and `MSSQLSvc/<host>`, with the destination's host as given and in lower case.
Any other login fails with error 18456, and the Gateway closes the connection.
On an accepted login the Gateway logs in to the target over the connection it opened before the response, encrypting the whole connection.
When the provisioned connection option `tls_certificate_sha256` is present (the SHA-256 of the target certificate's DER, as 64 hexadecimal digits), the target must present exactly that certificate and the login fails otherwise; without it, the token's `cert_thumb256` pins the certificate the same way, and without either the Gateway does not verify the target certificate.
It uses Windows authentication when the target credential's username names a domain (`DOMAIN\user` or `user@realm`), Negotiate with the provisioned connection option `krb_kdc` as the KDC when it is present and NTLM otherwise, and SQL Server authentication otherwise.
The client's database, language, application name and packet size apply to that login.
When that login fails, the client gets error 18456, with the target's message when the target sent one, and the Gateway closes the connection.

Requests and responses then go through as on a direct connection.

On the [forwarding routes](#fwd-injection), on `/jet/fwd/tcp` the Gateway's login to the target negotiates encryption in PRELOGIN; on `/jet/fwd/tls` it is a TDS 8.0 strict connection, TLS first.

<a id="ldap-injection"></a>
### LDAP

The Gateway injects credentials for `jet_ap` `ldap` and `ldaps`.
The request's `security` must be `none`, and any other mode is malformed (`http` 400): the client speaks plain LDAP to the Gateway, since the WebSocket already protects its bind, and a StartTLS request from the client is answered `unavailable`.

Until it binds, the client may only read the root DSE.
It binds as the proxy account: with a simple bind, as the proxy credential's username with its password, or with SASL, either `GSS-SPNEGO` with NTLM, as that username and password (a proxy username of the form `DOMAIN\user` also accepts `user` alone), or `GSS-SPNEGO` or `GSSAPI` with [Kerberos](#session-kdc), with tickets for `ldap/<target host>`, the destination's host as given.
Any other name or password gets `invalidCredentials`, and any other bind method `authMethodNotSupported`.
After the response the Gateway logs in to the target over the connection it opened before the response; when that login fails, the Gateway closes the connection without answering the client.

The target login depends on the target credential's username:

- A distinguished name (it contains `=`) binds with a simple bind, over TLS: LDAPS for `ldaps`, StartTLS ([RFC 4511] §4.14) for `ldap`.
- Any other username (`DOMAIN\user`, `user@realm` or `user`) binds with SASL `GSS-SPNEGO`: Negotiate with the provisioned connection option `krb_kdc` as the KDC when it is present, NTLM otherwise; over LDAPS for `ldaps`, and over plain LDAP with a sealing security layer for `ldap`.
- On `/jet/fwd/tls` the Gateway's bind uses LDAPS whatever `jet_ap` says, since that route promises TLS to the target.

When the target login uses TLS (LDAPS or StartTLS), the target must present the certificate that the provisioned connection option `tls_certificate_sha256`, or else the token's `cert_thumb256`, names, and the login fails otherwise, before the Gateway sends any credential; without either, the Gateway does not verify the target certificate.
A login over plain LDAP has no certificate to compare, so neither has an effect there.
Requests and responses then go through as on a direct connection.
On the [forwarding routes](#fwd-injection) the client speaks plain LDAP inside the WebSocket on both routes, and the target login uses TLS as `jet_ap` says.

<a id="smb-injection"></a>
### SMB2/3

The Gateway injects credentials for `jet_ap` `smb`.
The request's `security` must be `none`, and any other mode is malformed (`http` 400).

After the response the Gateway negotiates with the target and authenticates to it with the target credential over the connection it opened: Negotiate with the provisioned connection option `krb_kdc` as the KDC when it is present, NTLM otherwise.
When the target refuses the login, or none can be made with the target credential, the Gateway still negotiates with the client and answers each of its session setups with `STATUS_LOGON_FAILURE`, without the target account or its reason; when the connection to the target fails, it closes the client's before reading from it.

The client negotiates with the Gateway, which offers SMB 2.0.2 to 3.1.1 and requires signing, and authenticates in SPNEGO as the proxy account, with NTLM, as the proxy credential's username with its password, or [Kerberos](#session-kdc), with tickets for `cifs/<target host>`; a proxy username of the form `DOMAIN\user` also accepts `user` alone.
Any other authentication fails as with a file server.
The Gateway then makes each request of the client again on its own session to the target ([MS-SMB2]), without oplocks, leases or durable handles, which belong to a connection the client does not have.

A named pipe is relayed like a file, except one that the client starts with an RPC bind ([MS-RPCE]) authenticated with NTLM, Kerberos or SPNEGO: there the Gateway injects credentials as for [MS-RPC](#msrpc-injection), so the client authenticates RPC as the proxy account too, with Kerberos tickets for `host/<target host>` from the same KDC, and the calls reach the target through the same pipe with the target credential, at packet privacy.
RPC without authentication, and the Netlogon secure channel, are relayed.
The client's session key is not the target's, so a call that encrypts a password with the session key of the pipe's SMB session, as some of the account management interfaces do, fails.

On the [forwarding routes](#fwd-injection), the Gateway connects to the target as the route does without injection, through TLS on `/jet/fwd/tls`.

<a id="winrm-injection"></a>
### WS-Management (WinRM)

The Gateway injects credentials for `jet_ap` `winrm-http` and `winrm-https`.
The request's `security` must be `none`, and any other mode is malformed (`http` 400): the client speaks WinRM over HTTP to the Gateway, with the message encryption of its authentication, as to a WinRM server on port 5985.

The client authenticates as the proxy account with NTLM, as the proxy credential's username with its password, or [Kerberos](#session-kdc), with tickets for `HTTP/<target host>`, through SPNEGO (`Negotiate`) or the `Kerberos` scheme; a proxy username of the form `DOMAIN\user` also accepts `user` alone.
The client may also use CredSSP ([MS-CSSP]), version 5 or later, in TLS with a certificate the Gateway generates and the client binds to the exchange rather than verify: NTLM inside, as above, with the proxy credential as the delegated credentials, or Kerberos inside, with tickets for `WSMAN/<target host>` from the session's KDC.
Any other authentication gets HTTP 401, as from a WinRM server.
The Gateway ends the session of a client that has not made an authenticated request two minutes after the response.

The Gateway forwards each request on its own connection to the target, authenticated with the target credential: Negotiate with the provisioned connection option `krb_kdc` as the KDC when it is present, NTLM otherwise.
For `winrm-http` it uses HTTP with message encryption; for `winrm-https` it runs TLS with the target and binds the authentication to the target certificate, which must be the one that the provisioned connection option `tls_certificate_sha256`, or else the token's `cert_thumb256`, names; without either, the Gateway does not verify it.
With another certificate the Gateway sends nothing more to the target, and the client's request fails.
The first connection is the one the Gateway opened before the response.
When the target closes it, as WinRM does with idle connections, the Gateway opens another to the same target, counted in the same traffic event.
On the [forwarding routes](#fwd-injection) the client speaks WinRM over HTTP inside the WebSocket on both routes; on `/jet/fwd/tls` the Gateway runs TLS with the target as for `winrm-https`.

<a id="msrpc-injection"></a>
### MS-RPC

The Gateway injects credentials for `jet_ap` `msrpc`, over `ncacn_ip_tcp` ([MS-RPCE]): the endpoint mapper or any RPC endpoint, since a token names one target address and port.
The request's `security` must be `none`, and any other mode is malformed (`http` 400).

The client binds to the Gateway any interface it wants, and authenticates as the proxy account with NTLM, as the proxy credential's username with its password, or [Kerberos](#session-kdc), with tickets for `host/<target host>`, or SPNEGO offering either, at authentication level `RPC_C_AUTHN_LEVEL_CONNECT` or higher.
A bind with any other credential fails, and a call on an association below that level is refused with `ERROR_ACCESS_DENIED`; the Gateway sends nothing to the target for such a client.
It ends the session of a client that has not authenticated two minutes after the response.

At the client's first call, the Gateway binds the interfaces the client bound to the target, over the connection it opened before the response, authenticated with the target credential at packet privacy: Negotiate with the provisioned connection option `krb_kdc` as the KDC when it is present, NTLM otherwise, and the service principal `host/<target host>`.
It then makes each call of the client again there, adding later interfaces with `alter_context`; a call on an interface the target does not offer faults with `nca_s_unk_if`.
When that bind fails, or takes more than 30 seconds, every call faults with `RPC_S_SERVER_UNAVAILABLE` (1722); the target's refusal of the target credential may instead reach the client as `ERROR_ACCESS_DENIED` at its first call.
On the [forwarding routes](#fwd-injection), the Gateway connects to the target as the route does without injection, through TLS on `/jet/fwd/tls`.

[RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253
[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
[MS-KKDCP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-kkdcp/
[MS-CSSP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-cssp/
[MS-RPCE]: https://learn.microsoft.com/openspecs/windows_protocols/ms-rpce/290c38b1-92fe-4229-91e6-4fc376610c15
[MS-SMB2]: https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962
[MS-TDS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-tds/b46a581a-39de-4745-b076-ec4dbb7d13ec
