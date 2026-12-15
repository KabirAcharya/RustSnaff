# Validation

The interoperability suite uses a disposable Samba domain with public synthetic
credentials. Runtime RustSnaff uses neither Samba libraries nor external SMB,
LDAP, or Kerberos programs. Samba, OpenSSL, and `kinit` are fixture-generation
tools only.

## Reproduce locally

Prerequisites: a Rust toolchain, Python 3, and a running Docker daemon with
Docker Compose. From the repository root:

```sh
cargo test --locked --all-targets
cargo test --locked --doc
python3 test-support/samba/run.py up
python3 test-support/samba/run.py test
python3 test-support/samba/run.py down
```

To run the tests with a Linux Rust toolchain from a macOS or Windows host, use
`python3 test-support/samba/run.py test-linux` while the fixture is running. This
uses a pinned Rust container, a read-only source mount, and separate Docker
volumes for Cargo downloads and build output. It runs both ordinary tests and
the live authentication suite.

The Python runner works on Linux, macOS, and Windows. It does not modify host
DNS, credential stores, domain membership, firewall configuration, or installed
Kerberos configuration. The fixture project is `rustsnaff-fixtures`. Only its
containers and network are removed by `down`.

The fixture exposes TCP ports on **127.0.0.1 only**:

| Port | Service |
| --- | --- |
| 1445 | AD DC SMB; signing mandatory |
| 1446 | Separate anonymous SMB server |
| 1088 | Kerberos KDC |
| 1389 | LDAP; authenticated connections require integrity/confidentiality |
| 1636 | LDAPS |

Only `test-support/samba/artifacts` is bind-mounted into the fixture. It contains
the generated test keytab, FILE cache, CA certificate, and credential metadata;
it is excluded from Git and the Docker build context. These are intentionally
disposable fixture credentials. Certificates expire after seven days and the
TGT expires after ten hours; recreate the DC to refresh them:

```sh
docker compose -f test-support/samba/compose.yml up -d --build --force-recreate --wait dc
```

Never use this fixture configuration as a production domain. Its passwords are
public and its service principal names explicitly include `127.0.0.1` so testing
does not require host DNS changes.

## What the live suite checks

`tests/network_live.rs` contains independently named tests for:

| Credentials | Signed SMB + encrypted SMB | Sealed LDAP | STARTTLS LDAP | LDAPS |
| --- | --- | --- | --- | --- |
| NTLM password | Exercised | Exercised | Exercised | Exercised |
| NT hash | Exercised | Exercised | Exercised | Exercised |
| Kerberos password | Exercised | Exercised | Exercised | Exercised |
| Kerberos AES key | Exercised | Exercised | Exercised | Exercised |
| Kerberos keytab | Exercised | Exercised | Exercised | Exercised |
| Kerberos FILE cache | Exercised | Exercised | Exercised | Exercised |
| Kerberos RSA certificate (PFX / PKINIT) | Exercised | Exercised | Exercised | Exercised |

This table describes coverage in the test suite, not a claim that each platform
has already passed. See the run record below for observed results.

Each SMB test enumerates shares through `srvsvc`, lists directories, checks file
metadata and readability, reads exact expected content, verifies a size limit,
and lists an empty share. The encrypted share requires encryption at the server.

Each LDAP test discovers the DC and service account, performs paged queries with
two entries per page, and reads schema-valid DFSv2 namespace/link objects. It
asserts that a DFS target's subdirectory is retained. Separate NTLM and Kerberos
tests read files, enumerate directories, and inspect metadata through an actual
SMB DFS referral. The fixture covers a single-server referral into a nested
target directory; it does not cover every multi-server referral topology.
Another test scans the DFS root using the public `Scanner`, follows its directory
referral, and terminates after deduplicating a referral cycle back to that root.
The public `run(Config, AuthConfig, ...)` entry point is also exercised against
SMB, checking findings, one completion event, and clean connection shutdown.

Additional tests verify that bad credentials fail without anonymous fallback,
untrusted LDAP TLS and PKINIT KDC certificates fail, and unsigned anonymous
access requires an explicit opt-in. Every SMB/LDAP authentication test has an
outer deadline to make a hang fail the suite.

A loopback TCP proxy also corrupts the signature of a real, successful Kerberos
SMB `SESSION_SETUP` response without changing its AP-REP. The test requires an
explicit signature-verification failure, proving that deferred setup-response
verification does not accept tampering.

Ordinary `cargo test` marks live tests **ignored**. Running `--ignored` without
`RUSTSNAFF_LIVE=1` fails; it does not silently report success. The runner sets the
flag and fixture directory for the test subprocess only.

## CI

`.github/workflows/ci.yml` runs formatting, Clippy, tests, doctests, and release
builds on Linux, Windows, and macOS. A separate Linux job provisions the Samba
fixture and runs all live tests. Workflow configuration alone is not evidence
that those remote jobs have executed.

## Run record

Final validation on **2026-12-15**, after the transport cancellation, Kerberos
sequence verification, DFS referral, and certificate-trust fixes:

| Platform | Observed result |
| --- | --- |
| macOS arm64, Rust 1.100.1 | All 115 ordinary tests passed: 90 library, 4 CLI, 3 DFS decoder, 18 scanner. One doctest passed. Formatting, Clippy with warnings denied, and the locked release build passed. All 24 live tests passed in 21.06 seconds. |
| Linux arm64, Rust 1.100.1, pinned Debian 12 Rust container | All 115 ordinary tests passed. All 24 live tests passed in 7.85 seconds. |
| Windows x86_64 MSVC | `cargo check --locked --all-targets --target x86_64-pc-windows-msvc` passed with Rust 1.100.1 from macOS. Windows execution was not tested locally. |

The 24 live tests include all seven credential forms across signed/encrypted
SMB and all three LDAP transports, plus the negative and public-API cases
described above. Ordinary test runs report these 24 tests as ignored; they were
then explicitly executed against the fixture. Complete final live logs are
retained locally in the ignored `test-support/samba/artifacts/macos-validation.log`
and `linux-validation.log` files.

The fixture used Docker Engine 29.8.2 and Samba
4.22.11-Debian-4.22.11+dfsg-0+deb13u2 on Debian 13 arm64. Both fixture services
were healthy. MIT `kinit` independently obtained TGTs using the exported keytab
and the RSA client certificate with an explicitly trusted KDC CA before the
Rust clients were tested. RSA PKINIT interoperability passed. An additional
P-256 client certificate was rejected by this Samba KDC using both MIT and the
native client; successful P-256 PKINIT interoperability is therefore unverified.

Separate vendored protocol regression runs also passed: 45 certificate-trust
tests, 23 message-protection tests, 35 Kerberos acceptor tests, and 18 SMB unit
tests. These include replay/sequence rejection and cancellation of an SMB
transport whose write has started but never completes. They are additional to
the 115 root-package tests. The three DFS decoder tests above cover malformed
and truncated referral responses.

These results establish interoperability with this Samba fixture on macOS and
Linux. They do not establish Windows runtime behavior, every AD server policy,
hardware smart-card integration, or every DFS deployment. The configured CI
workflow has not been executed remotely as part of this local validation.

Fixture implementation references:

- [Debian Samba AD DC package](https://packages.debian.org/trixie/samba-ad-dc)
- [Samba domain and keytab administration](https://www.samba.org/samba/docs/current/man-html/samba-tool.8.html)
