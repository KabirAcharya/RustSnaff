# RustSnaff changes to smb 0.13.0

Source: crates.io `smb` 0.13.0, MIT license, upstream
https://github.com/afiffon/smb-rs. Original license retained in `LICENSE.md`.

The portable backend needs functionality absent from the password-only client
interface, and real Samba interoperability exposed additional problems:

* Use the vendored `sspi` 0.24.0 with per-client generic credentials and Negotiate
  configuration. Keys, certificate credentials, FILE caches, and explicit KDCs
  propagate to DFS referral sessions without changing process environment.
* Use ordinary service Kerberos instead of forcing Kerberos user-to-user mode.
  A Kerberos SESSION_SETUP can succeed on its first response, before the client
  knows its session ID. That response is retained, its AP-REP is validated, keys
  are installed, and its raw SMB signature is then verified. No authenticated
  session is accepted before the final response signature is checked.
* Explicit anonymous NTLM uses the MS-NLMP null-identity form rather than an
  invalid empty-password NTLMv2 computation. Unsigned guest/null access remains
  opt-in; credential-bearing sessions retain their normal signature checks.
  Samba's omitted IS_NULL flag is normalized only for an explicitly selected
  anonymous exchange with unsigned-guest access enabled.
* DFS CREATE uses the required complete namespace path. A bounded v1-v4
  referral decoder replaces the upstream reversed v3 union and panic-prone
  typed IOCTL parser, preserves UTF-16 suffixes, and tries alternative targets.
  Nested referrals are limited to 16 hops and 256 visited paths. Resolved
  resources expose their physical UNC so the scanner can deduplicate namespace
  cycles. Only a positive DFS referral permits traversing a namespace reparse
  point; ordinary filesystem symlinks retain no-follow behavior.
* Expose bounded named-pipe byte reads/writes for the NDR32 srvsvc adapter in
  RustSnaff. That adapter supports response fragmentation, pagination, and UTF-16
  names; the upstream NDR64-only interface fails against Samba.
* Resolve SMB host names asynchronously and retain each connection's chosen
  address, avoiding blocking resolver calls on async scan workers.
* Use RustCrypto-backed rustls for HTTPS KDC proxies, bound KDC responses and
  timeouts, send complete TCP requests, and bind UDP clients to a routable local
  address instead of loopback.
* Resource/connection-drop cleanup has a deadline and does not panic outside a
  Tokio runtime. Explicit client close drains connection maps and stops local
  transports, avoiding one network timeout per TREE_DISCONNECT/LOGOFF. Backend
  close shuts all hosts down concurrently with deadlines and remains idempotent.
  Transport cancellation covers an already-started socket write and receive
  callback as well as waiting for the next message. A pending-write regression
  test checks that shutdown finishes after the write has actually started.
* A first QUERY_DIRECTORY answered STATUS_NO_SUCH_FILE (a directory with no
  matching entries, such as an empty share root without "." or "..") ends the
  listing like STATUS_NO_MORE_FILES instead of failing it.
* A client lists a connection only once it is negotiated, and callers that need
  the same new connection take turns making it. Upstream listed it first, so a
  concurrent caller, or one following a caller that timed out, got a half-made
  connection and panicked in `Connection::authenticate`, which now returns an
  error for one.
* `query_security_bytes()` returns a security descriptor's bytes undecoded.
  smb-dtyp rejects a whole descriptor for a NULL DACL or an entry of a type it
  does not know; RustSnaff decodes descriptors itself (`src/security.rs`).
* Expose `file_attributes()`, `max_read_size()`, and `max_transact_size()` on
  `ResourceHandle` so callers avoid an extra `QUERY_INFO` round-trip after
  `CREATE` and size SMB2 `READ` / `QUERY_DIRECTORY` buffers up to negotiated
  multi-credit limits.

Interoperability is exercised by `tests/network_live.rs` against the disposable
Samba AD fixture, including signed and encrypted SMB. Platform CI is separate
from these protocol tests; passing the local fixture does not establish testing
against every Windows/NAS server implementation.
