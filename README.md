<img src="assets/icon.svg" width="64" height="64" alt="">

# RustSnaff

A Rust library and CLI port of [Snaffler](https://github.com/SnaffCon/Snaffler),
referenced to commit `50ed78372b2cdf6df5a61cfdf6fd49c0d575331f`.
It discovers readable SMB shares, walks local and remote directories, evaluates
Snaffler's classifier chains, and optionally copies matching files.

The port embeds all **86 default rule files / 88 classifiers**. It includes
native SMB2/3, SRVSVC share discovery, LDAP computer and user discovery, DFS v1/v2,
SCCM content-library mapping, content inspection, and private-key inspection.
The CLI and library share the same scan engine. The detailed source contract is
in [UPSTREAM_PARITY.md](docs/UPSTREAM_PARITY.md); completed tests and remaining
interoperability gaps are recorded separately in [VALIDATION.md](docs/VALIDATION.md).

## Build and run

Rust 1.93 or newer is required. Builds use Cargo; no .NET runtime, Samba client,
`libsmbclient`, OpenSSL, or system Kerberos development library is required.

```sh
cargo build --release --locked
cargo test --locked
./target/release/rustsnaff --help

# Optionally install the CLI into Cargo's bin directory.
cargo install --path . --locked

# Scan a local directory with one worker.
./target/release/rustsnaff -i ./documents -x 1 -s

# Copy matching files up to 10 MB into a new scan directory under ./copies.
./target/release/rustsnaff -i ./documents -m ./copies -l 10000000 -s

# Generate a complete TOML template; never overwrites an existing file.
./target/release/rustsnaff -z generate
```

Windows uses `target\release\rustsnaff.exe`. Local paths use the host's native
path rules. UNC paths (`\\server\share\directory`) and `smb://server/share/path`
use the native SMB client on every platform, without mounting a share. Use a
DNS hostname for Kerberos so the service principal can match the server.

DFS namespace links are followed only after the authenticated server supplies a
valid referral. Findings use the resolved physical share path, which also lets
the scanner deduplicate namespace cycles. Ordinary filesystem symlinks are skipped.

## Authentication

The same explicit credential object drives SMB and LDAP. Authentication does
not depend on the caller's OS login session. These are the implemented inputs;
the validation document distinguishes parser/unit coverage from live server
tests on each platform.

| Input | CLI | Notes |
| --- | --- | --- |
| NTLM username/password | `--auth ntlm --username 'DOMAIN\user'` | Password from `RUSTSNAFF_PASSWORD` or `--password`. |
| NTLM NT hash | `--auth ntlm --username 'DOMAIN\user' --nt-hash HEX` | 16-byte NT hash; also accepts `LM:NT`. Environment: `RUSTSNAFF_NT_HASH`. |
| Kerberos password | `--auth kerberos --username user --auth-domain EXAMPLE.TEST` | Acquires tickets with the native Kerberos client. Password from `RUSTSNAFF_PASSWORD`. |
| Kerberos AES key | `--auth kerberos --username user --auth-domain EXAMPLE.TEST --aes-key HEX` | AES128/AES256 long-term keys. Environment: `RUSTSNAFF_AES_KEY`. |
| Kerberos keytab | `--auth kerberos --keytab account.keytab` | FILE keytab v2; supported AES entries, optional principal selection with `--username`. |
| Kerberos ticket cache | `--auth kerberos --ccache account.ccache` | MIT FILE ccache v3/v4 with usable AES tickets; also reads `KRB5CCNAME=FILE:...`. |
| Kerberos certificate / PKINIT | `--auth kerberos --pkinit-pfx account.pfx --username user@EXAMPLE.TEST` | Native software RSA or EC P-256 key from PFX; live interoperability verified with RSA-2048. PFX password: `RUSTSNAFF_PKINIT_PASSWORD` or `--pkinit-password`. |
| Anonymous | `--auth anonymous` | Only where server policy permits. Unsigned SMB guest access additionally requires `--allow-unsigned-guest`. |
| Negotiation | `--auth auto` | Default. Selects from explicit credentials; password negotiation may fall back to NTLM. Explicit Kerberos mode disables NTLM fallback. |

Supply **one** of password, NT hash, AES key, keytab, ccache, or PKINIT PFX. `--kdc` selects a
KDC, for example `--kdc dc.example.test` or `--kdc tcp://dc.example.test:88`.
`--domain` selects AD discovery and supplies the default authentication domain;
`--auth-domain` can override it. `DOMAIN\user` and `user@REALM` usernames are also
accepted. Password/hash/AES environment variables avoid placing those values in
command arguments. `AuthConfig` debug output redacts secrets; explicitly
serializing an `AuthConfig` does include its configured credentials.

PKINIT requires a UPN or a username plus authentication realm. KDC certificate
verification is always enforced. `--pkinit-ca` supplies a trusted CA certificate
in PEM/DER form; otherwise the system trust store is used. A software-backed
credential container performs the private-key operations without a hardware
smartcard library. The software signer imposes no fixed 2048-bit RSA limit;
other RSA sizes have not been exercised in the live fixture. P-256 import,
signing, and ECDH have unit coverage, but live P-256 PKINIT interoperability
remains unverified: both MIT and Rust clients were rejected by the disposable
Samba fixture. Multiple distinct keypairs in one PFX are rejected. Consult
the validation matrix for platform-specific results.

```sh
# RUSTSNAFF_PASSWORD is already set in this process's environment.
rustsnaff -n files.example.test --auth ntlm --username 'EXAMPLE\auditor' -s

# Discover domain computers and DFS, then scan their readable shares.
rustsnaff -d example.test -c dc.example.test --auth kerberos \
  --ccache ./auditor.ccache -t json -o findings.jsonl

# DFS-only discovery, with interesting domain account names added to rules.
rustsnaff -d example.test --auth kerberos --keytab ./auditor.keytab -f -u -s

# A specific share bypasses AD and host share enumeration.
rustsnaff -i smb://files.example.test/Engineering --auth kerberos \
  --ccache ./auditor.ccache -s

# List readable shares without walking their files.
rustsnaff -n ./hosts.txt --auth ntlm --username 'EXAMPLE\auditor' -a -s
```

LDAP defaults to verified LDAPS. `--ldap-url ldap://dc.example.test` uses
StartTLS by default; `--ca-cert company-ca.pem` adds a private CA. With
`--no-starttls`, the native SASL context provides LDAP signing/sealing instead.
`--tls-skip-verify` is an explicit opt-out of certificate verification.
SMB supports signing and encryption; `--require-encryption` makes encryption a
connection requirement. The default SMB port is 445; `--smb-port` overrides it.

**Portability limits:** automatic Windows SSPI/LSA identity reuse and system
GSSAPI credential acquisition are not implemented. KCM, KEYRING, macOS API,
and Windows LSA caches must be exported to a FILE cache. Hardware smartcards,
PKCS#11 tokens, and SMB1 are not exposed. Consequently, this is not a
claim of support for every authentication mechanism or every system credential
store. The supported explicit credential formats take the same native Rust
code paths on Linux, Windows, and macOS; live interoperability coverage remains
the matrix in [VALIDATION.md](docs/VALIDATION.md).

TLS uses `rustls` with the pure Rust `rustls-rustcrypto` provider, currently
`0.1.0-pre.0`. This avoids C cryptographic backends, but that provider is a
prerelease dependency. Normal OS socket, filesystem, and certificate-store
access still goes through Rust's platform abstractions.

## Import as a crate

The whole source tree is directly usable as a path dependency:

```toml
[dependencies]
rustsnaff = { path = "../rustsnaff" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

A Git dependency also works when its repository contains this complete tree,
including `vendor/`. Substitute your repository URL and pinned commit:

```toml
rustsnaff = { git = "https://YOUR_HOST/YOUR_ORG/rustsnaff.git", rev = "PINNED_COMMIT" }
```

The package is **not published to crates.io**. Patched local dependencies mean
`cargo publish` is not currently a standalone release path; those dependencies
must first be released or their patches accepted upstream. Path/Git consumers
do not need to add `[patch]` entries to their own manifests.

### Local scans

`Scanner::new` uses `LocalBackend` by default. It does not implicitly create
network connections, install signal handlers, print results, or exit the process.

```rust,no_run
use rustsnaff::{ScanConfig, Scanner, Target};

#[tokio::main]
async fn main() -> rustsnaff::Result<()> {
    let scanner = Scanner::new(ScanConfig {
        max_threads: 4,
        interest_level: 2,
        ..Default::default()
    })?;
    let report = scanner.scan(vec![Target::local("./documents")]).await?;
    for finding in report.findings {
        println!("{}: {}", finding.rule.rule_name, finding.path);
    }
    Ok(())
}
```

### Discovery and streaming events

`run` accepts the complete CLI-compatible configuration. Pass credentials
separately and receive owned, serializable events. Setting `collect_findings`
to false avoids retaining all findings/shares/errors in the final report while
preserving statistics and callback events. Keep callbacks short; a slow callback
pauses the scan coordinator.

Set `collect_security` (`CollectSecurity = true` in a configuration file, off by
default) to learn who owns and who may access what the scan reports. Each file
and directory finding then has a `security` field, and every share visited is
streamed as a `ScanEvent::ShareRecord` with the permissions of its root
directory. Accounts are SIDs. Each is one more read over the same connection,
of the owner and access list only; one that fails or takes over 5 seconds
leaves its reason in the field and never costs the finding. Local paths are not
supported and say so there.

```rust,no_run
use rustsnaff::{run, Config, CancellationToken, ScanEvent};
use rustsnaff::auth::{AuthConfig, AuthMode};

#[tokio::main]
async fn main() -> rustsnaff::Result<()> {
    let config = Config {
        computer_targets: vec!["files.example.test".into()],
        collect_findings: false,
        ..Default::default()
    };
    let auth = AuthConfig {
        mode: AuthMode::Kerberos,
        ccache: Some("./auditor.ccache".into()),
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    // Another task can call cancel.clone().cancel().
    let report = run(config, auth, cancel, |event| {
        if let ScanEvent::Finding(finding) = event {
            println!("{}: {}", finding.rule.rule_name, finding.path);
        }
    }).await?;
    println!("{} files inspected", report.statistics.files);
    Ok(())
}
```

To see what a scan is doing while it runs, and where it is if it stops
making progress, call `run_with_activity` with an `Activity` and read
`Activity::snapshot()` from any task or thread. A snapshot gives the phase,
what the coordinator is doing and for how long (`waiting for operations` is
normal), the queue sizes and the 20 oldest operations in flight with their
current step:

```rust,no_run
use rustsnaff::{run_with_activity, Activity, Config, CancellationToken};
use rustsnaff::auth::AuthConfig;

async fn watched(config: Config, auth: AuthConfig) -> rustsnaff::Result<()> {
    let activity = Activity::new();
    let watcher = activity.clone();
    tokio::spawn(async move {
        loop {
            let now = watcher.snapshot();
            eprintln!("{}: {} ({}s), {} in flight", now.phase, now.coordinator, now.coordinator_secs, now.in_flight);
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        }
    });
    run_with_activity(config, auth, CancellationToken::new(), activity, |_| {}).await?;
    Ok(())
}
```

For explicit remote scans, construct a reusable backend and close it after all
operations have completed:

```rust,no_run
use std::sync::Arc;
use rustsnaff::{Scanner, ScanConfig, Target};
use rustsnaff::auth::{AuthConfig, AuthMode};
use rustsnaff::backend::{CompositeBackend, local::LocalBackend, smb::{SmbBackend, SmbOptions}};

async fn example() -> rustsnaff::Result<()> {
let remote = Arc::new(SmbBackend::new(
    AuthConfig {
        mode: AuthMode::Kerberos,
        ccache: Some("./auditor.ccache".into()),
        ..Default::default()
    },
    SmbOptions::default(),
)?);
let scanner = Scanner::new(ScanConfig::default())?.with_backend(Arc::new(
    CompositeBackend { local: LocalBackend, remote: remote.clone() }
));
let result = scanner.scan(vec!["smb://files.example.test/Engineering".parse::<Target>()?]).await;
let closed = remote.close().await;
let report = result?;
closed?;
Ok(())
}
```

Implement the public asynchronous `Backend` trait to scan another storage system.
Use `with_rules(RuleSet::from_toml(...)? )` or `RuleSet::load_dir` for custom rules.
Rule methods return `RuleError`; convert it as appropriate for your application's
error type.

## Rules, configuration, and output

Existing PascalCase TOML settings are accepted, with snake_case aliases. Unknown
top-level settings and invalid ranges are errors. Explicit CLI flags override
the loaded file. `-p` recursively loads replacement rules; inline
`[[ClassifierRules]]` takes precedence over `RuleDir` and the embedded corpus.
All Snaffler `WordListType` modes keep their regex semantics, including `Exact`.
See [rules/README.md](rules/README.md) for matching details.

The original short options are retained: `-s -o -v -m -l -i -n -y -b -f -a -u
-d -c -r -j -z -t -x -p -k -e`. Run `--help` for the complete long-option surface.
Defaults worth noting:

- `MaxThreads = 60`; values down to **1** are supported.
- `MaxSizeToGrep = 1000000`, matching upstream source, not its outdated 500k help.
- `MaxSizeToSnaffle = 10000000`; copying is disabled unless requested.
- `TimeOut = 5` minutes controls LDAP timeout and progress interval;
  `OperationTimeoutSecs = 30` separately bounds scan operations.
- `DomainUsersWordlistRules = ["KeepPassOrKeyInCode"]` repairs upstream's default
  reference to the nonexistent `KeepConfigRegexRed` rule.
- `CurrentUser` is accepted as legacy configuration metadata; it does not
  impersonate a user or change the supplied authentication context.

Plain, escaped TSV, and JSON Lines output are streamed and flushed per event.
JSON output is **JSONL**, not upstream's completion-time `{"entries": [...]}`
rewrite. `-t json` applies to stdout as well as the file. Logs append to existing
files; newly created logs and generated configurations are owner-only on Unix.
`-o` alone selects file output; `-s -o` enables both. Other scans default to stdout.
`-v data` suppresses progress/summary records; info/debug/trace currently expose
the same structured operational events, without additional protocol tracing.

Exit codes: `0` completed without reported errors, `1` configuration/setup/output
failure, `2` completed with per-target errors, `130` interrupted. Ctrl+C cancels
in-flight scan work. Library callers receive typed errors and cancellation
statistics rather than process exit codes.

## Scheduler and intentional fixes

Upstream directory and SCCM workers can enqueue into their own full bounded
queues, leaving every worker blocked while no worker can drain the queue. The
Rust coordinator owns the pending queues; workers return discovered children
instead of waiting to enqueue them. Completion requires both empty pending
queues and no in-flight operations. There is no global scan singleton, thread
rebalance timer, or busy-wait scheduling lock.

Positive `MaxShareQueue`, `MaxTreeQueue`, and `MaxFileQueue` values bound each
in-memory pending queue; overflow spills to temporary files. Zero retains the
upstream meaning of an unlimited in-memory queue. `MaxPendingDiskBytes` defaults
to 1 GiB **per stage queue**; exhausting it produces an explicit error. Stage
thread counts of zero share the overall `MaxThreads` budget; positive counts
further cap that stage. This is not a strict O(worker count) memory bound:
directory listings currently return vectors, the visited set grows with targets,
and collected reports grow with findings. Use streaming events for large scans.

Other deliberate corrections include relay cycle/missing-target checks,
post-match exclusions for content findings, deterministic rule ordering,
bounded regex backtracking, per-file certificate password lists, correct AD
disabled-account filtering, and malformed input diagnostics. Public-only or
malformed certificates are not reported as verified private keys. Unopened
encrypted containers are distinguished from verified keys.

Ordinary symlinks and reparse points are not traversed; validated SMB DFS
referrals are followed and deduplicated by their resolved paths. The copy destination and output
log are excluded from local scanning. Copies use per-scan directories and
collision-resistant source identities; findings record the actual copy path.
SCCM findings retain both logical filenames and physical content locations.

Archive traversal and Office/PDF text extraction are not included. They were
unimplemented or conditional experimental paths in the pinned normal Snaffler
build. `EnterArchive` rules are rejected explicitly rather than silently ignored.
Expand archives before scanning them.

## License and attribution

RustSnaff and the derived default rules are distributed under GPL-3.0-only.
Original Snaffler and SnaffRules credit belongs to SnaffCon, Mike Loss (`l0ss`),
`Sh3r4`, and contributors. [LICENSE](LICENSE), [COPYING](COPYING), and
[THIRD_PARTY.md](THIRD_PARTY.md) preserve license and dependency provenance.
Vendored components retain their original permissive licenses.
