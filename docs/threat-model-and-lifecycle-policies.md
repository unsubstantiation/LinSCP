# Threat models and lifecycle policies: viewers, tunnels, credentials, Kerberos and S3 tokens

**Status: analysis only.** This document is the chunk-7 product/evidence
deliverable from the [post-PR-192 audit](incomplete-feature-audit-acfb38c.md). It
records assets, actors, trust boundaries, threats, the controls that exist in the
source, the residual risks that are accepted on purpose, and the lifecycle
policy for each class of secret. It is **not** an independent security review, a
production acceptance record or a capability promotion: no ledger entry moves
because of it, and every "verified" line below names bounded source, fixture or
host evidence, never a live deployment.

Reviewed source state: branch `arena/2d5de61e-sshboss` after chunk 6 (`1f0351c`).
Line-level anchors are deliberately avoided; file and function names are used
because they survive edits.

## Method and evidence classes

| Class | Meaning here |
| --- | --- |
| Source control | The behaviour is visible in the named Rust module and is the only path that can produce it. |
| Host test | A Rust or JavaScript test in this repository exercises the behaviour without a network peer (loopback fixtures allowed only where stated). |
| Fixture | An isolated CI fixture (Linux MIT KDC/OpenSSH, loopback WebDAV/FTP/S3 servers, Android emulator) exercises it; several are not part of the default local run. |
| Not established | No evidence of this kind exists in the repository. Treated as an open item, not as a mitigation. |

Threats use the following actors: **A1** a process running as the same OS user
(the practical boundary on every desktop platform), **A2** another local user or
an unprivileged process, **A3** the remote destination server or an attacker who
controls it, **A4** the SSH jump host or a party that can watch or change it,
**A5** a network attacker on the path, **A6** someone who obtains a copy of the
user's configuration directory or a backup, **A7** the Kerberos KDC or a party
who can impersonate one.

## 1. Viewer and tunnel combinations

### Components and trust boundaries

| Component | Implementation | Boundary |
| --- | --- | --- |
| SSH destination transport | `crates/sshboss-proto/src/ssh.rs`, `sftp.rs`, `scp.rs` | One SSH connection per tab; destination host key and jump host key are verified separately. |
| SSH jump (`direct-tcpip`) | `crates/sshboss-proto/src/tunnel.rs` (`SshJumpTunnel`) | The jump resolves and relays the destination; destination credentials are used only on the destination transport. |
| Loopback SOCKS5h relay for FTP/FTPS/WebDAV/S3 | `SshJumpTunnel::start_socks5_relay`, `handle_socks5_jump_client` | `127.0.0.1` only, one fresh 32-byte random password per relay, at most 128 concurrent client handshakes, every accepted `CONNECT` opens its own `direct-tcpip` channel. |
| Explicit local listen (`-L`) | `start_local_listen_tunnel` | Binds loopback and accepts only the source endpoint the client reserved for itself. |
| External remote-desktop viewer forward (RDP/VNC/SPICE) | `start_local_forward_relay` (`LocalForwardRelay`) | Ephemeral `127.0.0.1` port, **no authentication of its own**, idle lease, dials only the configured endpoint, and aborts every relayed stream when the relay closes. |
| Built-in X2Go/KDrive viewer | `crates/sshboss-proto/src/x2go_control.rs`, `kdrive_wire.rs` | In-process protocol handling; wire types redact cookies and channel payloads in `Debug`. |
| X11 / Waypipe | — | Jump forwarding is not implemented and requests are refused; no silent direct fallback. |

### Threats

| # | Threat | Actors | Control in source | Residual risk |
| --- | --- | --- | --- | --- |
| T1.1 | A local process connects to the unauthenticated viewer forward and drives the forwarded desktop for the length of the lease | A1, A2 | Lease is bounded, is refreshed by a connection, and only runs while the launch sequence holds it; closing the tab or `/api/desktop/tunnel-close` closes the listener **and aborts the established streams**, so no relayed connection outlives the tab (covered by `local_forward_relay_ends_established_streams_on_shutdown`), and at most 64 streams are relayed at once so one local process cannot exhaust the connection's channels (covered by `local_forward_relay_refuses_streams_beyond_its_client_cap`) | Anyone on the same machine can drive the forwarded desktop while the forward is open and the lease is alive. Documented and accepted: external viewers are for trusted local environments only. |
| T1.2 | The forward is turned into an open proxy to reach hosts the session never named | A1, A2 | The connector is a fixed closure over one host/port; the relay never parses a destination out of client bytes, so SOCKS/HTTP probes are forwarded verbatim to that endpoint | None for destination selection; the endpoint itself can still be attacked by a local client. Covered by `local_forward_relay_is_not_an_open_proxy`. |
| T1.3 | Relay password guessing against the SOCKS5h relay | A1, A2 | Fixed user name plus a 32-byte `OsRng` password compared in constant time (`subtle::ConstantTimeEq`), a 10-second handshake timeout, a 128-connection cap, and a listener closed on shutdown with active clients aborted | Loopback reachability is the real boundary; the password stops unrelated local tooling, not an actor who can read process memory. |
| T1.4 | A local process opens its own connection through an explicit `-L` port | A1, A2 | The client reserves its source endpoint; a different peer is refused | A same-user process can bind/imitate the reserved endpoint first; that is a denial of the user's own forward, not a path to another destination. |
| T1.5 | Forwarding failure silently degrades to a direct connection | A5 | Forward failure is reported and the launch fails; no direct fallback exists for a configured jump | None observed; requires network-level testing to demonstrate for every protocol. |
| T1.6 | Viewer passwords reach argv or logs | A1, A2, A6 | RDP/VNC/SPICE credentials are typed into the launched viewer, never placed in argv; `.rdp`/`.vv` files carry no password | Viewer applications may log or cache credentials themselves; that is outside SSHBoss's control. |
| T1.7 | A tunneled SPICE session silently loses TLS because the separate TLS port cannot be carried | A5 | A tunneled SPICE target with a separate TLS port is refused | None; the refusal is the mitigation. |
| T1.8 | Idle lease outlives the launch | A2 | The accept loop expires the lease when no client is connected; shutdown is signalled by `Drop` and by tab close | A client that stays connected keeps the lease alive by design; closing the tab is the user's revocation control. |
| T1.9 | Jump host sees destination credentials | A4 | Destination transport authenticates separately; destination GSSAPI settings do not enable GSSAPI or delegation to the jump | The jump sees traffic metadata and, for unencrypted inner protocols behind a broken outer channel, plaintext. Keep end-to-end TLS inside tunnels where the protocol allows it. |
| T1.10 | Android viewer intents widen exposure | A1 | Android tunnels bind an ephemeral `127.0.0.1` forwarder per launch; X2Go/X11 intents are not offered | Emulator-only evidence; real viewer apps and other providers are unverified. |

### Lifecycle policy

- **Creation.** A relay exists only for a live tab or a desktop launch. Ports are
  ephemeral (`:0`) and never persisted, with the single exception of a port the
  user explicitly asks to reserve for the client's own `-L` connection.
- **Use.** One relay per purpose: SOCKS5h for file protocols, an
  unauthenticated forward for external viewers, `direct-tcpip` for the SSH
  destination transport. Nothing multiplexes purposes.
- **Expiry.** Viewer forwards expire on idle lease; file relays and jump tunnels
  live with the tab; every relay is dropped on tab close and on explicit
  `/api/desktop/tunnel-close`.
- **Revocation.** Closing the tab or the tunnel is the only revocation; there is
  no remote revocation channel. Closing the relay now terminates the connections
  it carries, so the viewer's own session ends with it; SSHBoss still cannot make
  a viewer application discard what it already rendered or cached.
- **Persistence.** No tunnel state, relay password or viewer command line is
  written to configuration. Reconnecting creates new relays and new passwords.
- **Incident response.** Treat a suspected local compromise as full compromise of
  any forward that was live at the time; close tabs, then rotate the destination
  credentials.

## 2. Stored credentials and the vault

### Assets

| Asset | Location | Protection |
| --- | --- | --- |
| Master key (32 bytes) | Memory only while unlocked (`Zeroizing`), sealed in `sessions.key` | Argon2id (m=64 MiB, t=3, p=1, 16-byte salt, v=0x13) wrapping key, AES-256-GCM envelope, `SSHBOSSVLT1` magic. Source control in `crates/sshboss-platform/src/password_vault.rs`. |
| Android master-key envelope | `sessions.key` (`SSHBOSSKST1`) | The Argon2id envelope is double-wrapped by an `AndroidKeyStore` AES-256-GCM key; hardware backing depends on device and configuration. Fixture: emulator tests. |
| Vault password | Never stored | 6–1024 UTF-16 units, validated on setup, unlock and change. |
| Stored session passwords, passphrases, proxy/tunnel passwords | Session store, encrypted per field with the session master key (`sshboss_crypto::encrypt_password`) | On Android the whole INI can live in an authenticated container instead (`SecretVault::read_session_ini`/`write_session_ini`). |
| Vault SSH/TLS key material (`vaultkey://`, `vaulttls://`) | Encrypted blobs in the config directory | Decrypted only into private temporary files for the duration of one connection (`crates/sshboss-engine/src/vault_material.rs`). |
| Backups | User-chosen file | `/api/backup/export` requires an unlocked vault plus an independent backup password (6–3072 bytes, matching the vault's 6-to-1024 UTF-16-unit policy, Argon2id with the same 64 MiB/three-pass parameters, AES-256-GCM with the header as AAD); plaintext key export is refused. |

### Threats

| # | Threat | Actors | Control in source | Residual risk |
| --- | --- | --- | --- | --- |
| T2.1 | Offline guessing against a stolen `sessions.key` or backup | A6 | Argon2id with 64 MiB memory and three passes on both the vault envelope and backup files; the password never leaves the KDF call | A weak user password is still guessable offline. No password-strength policy beyond the length bounds; policy guidance only. |
| T2.2 | Config-directory or backup theft | A6 | Field-level encryption; whole-store container on Android; backups refuse plaintext key export; import requires an unlocked vault and explicit confirmation | A stolen backup plus a weak vault password is the same offline attack as T2.1. |
| T2.3 | Another process of the same user reads decrypted material from memory or a staged file | A1 | Staged material is written with owner-only permissions, removed on drop, and any refused removal is recorded through `note_unwiped_secret_material` and retried by the next unlock's recovery scan | Same-user memory inspection and a crash that leaves a file before removal are not preventable here; the leftover is at least nameable. |
| T2.4 | Leftover private-key file after a crash | A1, A6 | Private-directory creation, exclusive private temp files, `Drop`-time removal, recovery scan on next unlock, explicit report slot | A power loss between publish and removal can leave a file until the next unlock. Time-bounded by use, not by a timer. |
| T2.5 | Secret written to a log or an XML action log | A1, A6 | Secrets are stripped from session JSON before it reaches the page (`tabs.rs` redaction list); S3 tokens are refused at save/export; the XML action log records operations, not credentials | Log redaction has not been independently reviewed (see the [delegation review brief](gssapi-delegation-review.md)); treat action logs as sensitive. |
| T2.6 | Password change leaves old ciphertext readable | A6 | `/api/vault/change-password` re-wraps the master key; per-field ciphertext is unchanged and remains protected by the same master key | Anyone who already copied the config directory plus the old password keeps access. Rotation of the *master* key is not offered, so there is no re-encryption sweep. |
| T2.7 | Locked vault treated as empty | A1 | A locked or corrupt store is never read as an empty store; `/api/vault/retry-lock` exists for a lock that could not complete | Process abort without lock leaves nothing behind, because the key is memory-only. |
| T2.8 | Unreferenced vault keys leak through a backup or the UI | A6 | Session JSON never carries key material; backups cover vault keys only after the password check; `/api/vault/keys` exposes labels and references only | A user who exports a backup hands over every vault key by design. |

### Lifecycle policy

- **Creation.** First use generates a random master key and seals it with the
  user's password; Android adds the Keystore envelope and upgrades legacy
  envelopes on the next unlock.
- **Storage.** Owner-only directories and atomic replace
  (`write_private_file_atomic`); no secret in argv, environment or the IPC
  payload beyond the password the user types.
- **Use.** The master key is copied only for the duration of a seal/open call;
  staged key files live for one connection.
- **Locking.** Lock drops the in-memory key; every read after that fails closed
  instead of returning an empty store. There is no idle auto-lock timer.
- **Rotation.** The vault password can be changed (re-wrap only). Rotating a
  compromised credential means changing it at the server and re-saving the
  session; rotating the master key is not implemented.
- **Deletion.** `/api/cleanup` deletes named stored locations one at a time after
  confirmation; deleting a session removes its fields from the store, not the
  server-side credential.
- **Retention.** Nothing expires on a timer. The user owns retention.
- **Backup.** Export is password-protected and plaintext key export is refused;
  restore requires an unlocked vault and explicit confirmation.
- **Incident response.** Assume a stolen config directory is an offline attack on
  the vault password: change the vault password, then rotate every credential
  stored in it, then rebuild the directory from a clean backup.

## 3. GSSAPI / Kerberos, including Android

The delegated-credential brief lives in
[gssapi-delegation-review.md](gssapi-delegation-review.md); this section adds the
lifecycle view and does not restate its findings.

| Asset | Where it lives | SSHBoss's access |
| --- | --- | --- |
| User's Kerberos credentials (TGT) | OS credential cache (Linux MIT/Heimdal) or Windows logon session | Read through the system library only (`libgssapi_krb5.so.2` via `dlopen`, or SSPI); never stored, copied or exported by SSHBoss |
| Delegated TGT at the destination | Destination server's credential cache | Only if the site sets `GSSAPIFwdTGT=1`; off by default |
| Service principal name | Derived as `host@<service_host>` or from `LogicalHostName` | Chosen per connection |

| # | Threat | Actors | Control in source | Residual risk |
| --- | --- | --- | --- | --- |
| T3.1 | Delegation hands a renewable TGT to a hostile server | A3 | `GSSAPIFwdTGT` is opt-in per site and off by default; destination settings do not enable delegation to the jump host | A user who enables it hands over a credential the server can replay until the TGT expires. Policy: never enable it for a server you do not operate. |
| T3.2 | Authentication completes without mutual authentication | A5, A7 | Linux GSSAPI and Windows SSPI request `GSS_C_MUTUAL_FLAG|REPLAY|INTEG` and refuse to emit the RFC 4462 MIC unless the context negotiated mutual authentication | Fixture-level evidence only (`tools/live_kerberos_ci.sh`); production KDCs and cross-realm trust are not established. |
| T3.3 | Kerberos key exchange silently used without a host key | A4, A5 | GSSAPI KEX is not implemented; a pinned host key plus `AuthGSSAPIKEX` is refused rather than ignored | None; the refusal is the control. |
| T3.4 | A wrong service principal authenticates against another host | A3, A7 | `LogicalHostName` changes only the service host; the network destination is unchanged and shown in the session | Misconfiguration is possible; there is no warning that the logical name differs from the destination. |
| T3.5 | Android silently falls back to password auth | A1, A3 | Android system GSSAPI is unavailable and requests fail closed; no fallback is attempted | Kerberos on Android is therefore unsupported, not "degraded". |
| T3.6 | Jump host receives the destination's delegated credentials | A4 | Destination GSSAPI settings do not apply to the jump; the jump authenticates on its own settings | The jump is still the first hop; verify its host key independently. |

### Lifecycle policy

- **Acquisition.** The user obtains credentials with the OS (`kinit`, Windows
  logon). SSHBoss never prompts for a Kerberos password and never caches a TGT.
- **Use.** A GSSAPI context exists for one SSH connection; the service closes it
  on disconnect.
- **Expiry.** TGT and ticket lifetimes are the KDC's. SSHBoss has no refresh path:
  an expired ticket surfaces as an authentication failure, and re-authentication
  means a new connection.
- **Delegation.** Off by default, per-site opt-in, never enabled by an importer
  and never enabled for the jump host by a destination setting. The delegated
  credential's lifetime is the destination server's responsibility; revoking it
  means waiting for expiry or destroying it at that server.
- **Persistence.** No Kerberos material is written to SSHBoss configuration,
  logs, backups or exports.
- **Retention of evidence.** Production-KDC and AD acceptance, cross-realm
  behaviour, encryption-type coverage and an independent review remain open; this
  document does not close them.

## 4. Temporary S3 session tokens

Temporary credentials (`s3_session_token`, an STS token) are stored only when
the user keeps them on a saved site. The decision is deliberate: the session
form already offers the field, the alternative is retyping a long token for
every connection, and the value is sealed by the same vault that protects the
secret key. Export, which hands a session to another application, still refuses
a token because the interchange format has no field for one.

| Stage | Behaviour | Source |
| --- | --- | --- |
| Entry | Supplied per connection in the session dialog or raw `S3SessionToken` setting; kept as `Zeroizing<String>` | `crates/sshboss-proto/src/s3.rs`, `crates/sshboss-engine/src/url_and_raw.rs` |
| Use | Sent as the signed `x-amz-security-token` header on every S3 request, so it participates in Signature V4 | `S3Session::request` signing path |
| Display | Stripped from session JSON before the page sees it (`tabs.rs` redaction and `has_s3_session_token` instead of the value) | `crates/sshboss-service/src/tabs.rs` |
| Save | Accepted on an S3 session, trimmed, at most 4096 bytes and free of control characters; an absent field keeps the stored token, an empty value clears it (the remember switch's rule) | `crates/sshboss-service/src/lib.rs` (`/api/sessions/save`) |
| Export | Refused: "the interchange format has no field for a saved S3 session token" | `/api/backup/export`/key export paths |
| Memory lifetime | Zeroized on drop, but the token lives inside the `S3Session` for as long as the tab, a queued transfer, a retained upload capture or a pending conflict decision holds that session | `S3Config::session_token`, queue job `Arc<dyn RemoteSession>` |

| # | Threat | Actors | Control in source | Residual risk |
| --- | --- | --- | --- | --- |
| T4.1 | Token persisted to disk and outliving the credential's validity | A6 | Persistence is opt-in per saved site, the value lives only in the vault-sealed session store, export refuses it, and the remember switch clears it. An expired stored token fails authentication instead of being used | A saved token is as durable as the vault: a leaked vault password exposes it alongside every other stored secret. A crash dump or swap can still contain it; that is an OS-level exposure. |
| T4.2 | Token leaked to the page, a log or argv | A1, A6 | Redacted from session JSON; supplied over IPC/in-process, not argv; `Zeroizing` on drop | Log redaction is not independently reviewed; treat action logs as sensitive. |
| T4.3 | Token keeps working after the tab appears closed | A3, A6 | Closing the tab drops the session and cancels its queue work; queue cleanup removes retained captures | A pending conflict operation or a running transfer holds the session until it is decided or finishes; the token remains usable for that window. |
| T4.4 | Expired token surfaces as a confusing failure | None | Requests fail with the server's authentication error; there is no silent refresh | Expected: SSHBoss cannot refresh an STS token without the user's credential source. |
| T4.5 | A token reaches a different account or region than intended | A3, A6 | The signing scope is derived from TLS mode, host, port, region, path style and access-key identifier; upload operation state is bound to that scope | Nothing prevents a user from pasting another account's token; scope binding protects state ownership, not intent. |

### Lifecycle policy

- **Acquisition.** Outside SSHBoss (`aws sts assume-role` or an equivalent). SSHBoss
  holds no refresh credential for it.
- **Use.** Connect-time only, bound to one tab's session, signed into every
  request from that session.
- **Expiry.** Governed by the STS policy. SSHBoss does not track expiry and cannot
  extend it; an expired token produces authentication failures until the tab is
  reopened with a fresh token.
- **Revocation.** Close the tab, cancel or let finish the queue work that holds
  the session, decide or cancel pending conflict operations, then revoke the
  token at the identity provider. Revoking first is safe: in-flight requests
  fail.
- **Persistence.** Opt-in per saved site. The sealed session store holds it next
  to the secret key, so an encrypted full backup carries it and an export never
  does. Nothing else writes it: not logs, not argv, not diagnostics. Clearing the
  remember switch on the session form removes the stored value.
- **Retention of evidence.** The refusal paths are covered by host tests; no
  live STS acceptance (real token, real expiry behaviour, credential-provider
  interoperability) exists.

## 5. Cross-cutting rules and what remains open

1. **Fail closed, never fall back.** A refused tunnel, unsupported GSSAPI
   mechanism, unreadable vault or unstorable token produces an error, not a
   weaker path.
2. **The local user is the trust boundary.** Every desktop control above assumes
   the same-user process is trusted; the controls stop other users, remote
   parties and accidents, not a local adversary with memory access.
3. **Secrets are never in argv, and are not persisted unless the vault holds
   them.** Kerberos credentials never persist. S3 session tokens persist only
   inside the sealed session store of a site the user chose to keep them on, and
   never in an export.
4. **Deletion is user-driven.** No timer expires stored credentials, sessions or
   backups. Only relays, pending conflict decisions and staged material expire on
   their own.

Remaining open items, none of which this document claims to close:

- Independent security review of credential handling, GSSAPI delegation and log
  redaction (the [delegation review brief](gssapi-delegation-review.md) records
  what a reviewer must establish).
- Production-KDC, Active Directory, cross-realm and encryption-type acceptance.
- Real Android viewer applications, share-sheet providers and physical devices
  (emulator evidence only).
- Production servers, proxies and non-library file managers for the tunnel and
  viewer combinations above.
- A master-key rotation path (re-encrypt every stored field) for the case where
  the vault password itself is believed compromised.
- Live STS-token acceptance, including expiry and revocation behaviour after a
  queued transfer has already started.

See also [authentication and IPC boundaries](authentication-ipc-security.md),
[SSH jump hosts](ssh-tunnels.md), [Android notes](android.md) and
[transfer safety](transfer-safety.md).
