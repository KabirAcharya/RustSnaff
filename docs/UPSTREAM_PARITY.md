# Snaffler functional contract

Reference: [SnaffCon/Snaffler](https://github.com/SnaffCon/Snaffler/tree/50ed78372b2cdf6df5a61cfdf6fd49c0d575331f), commit `50ed78372b2cdf6df5a61cfdf6fd49c0d575331f`, inspected 2026-12-15. This inventory describes the normal Snaffler build, not the conditional UltraSnaffler experiment. Source behavior takes precedence over stale README descriptions. The upstream project and bundled SnaffRules carry GPL-3.0 license text; retain their license and attribution with derived rules and code.

This is a source-derived acceptance contract. An item below is **not a claim that the Rust implementation has passed a live interoperability test**. Rust implementation and validation evidence belong in the project README and test suite. Items explicitly marked “upstream placeholder” were not working functionality at the pinned revision.

## Execution and targeting

The pipeline is computer discovery → share discovery → directory traversal → file classification → optionally content/certificate inspection → findings/copying. Multiple matching rules can produce multiple findings for one file. Unmatched files produce no findings. A matching discard rule stops subsequent work on that object.

| Input or option | Upstream behavior and Rust acceptance requirement |
| --- | --- |
| Explicit `PathTargets` / `-i` | Start directly at each local or UNC directory. Skip computer/share discovery. Explicit paths take precedence over computer targets. Traverse descendants and classify files. |
| Explicit `ComputerTargets` / `-n` | Enumerate shares on named hosts without LDAP computer discovery. A single hostname, comma-separated list, or file is accepted. Upstream recognizes a file by presence of an OS directory separator, which should be corrected to filesystem existence or an explicit file option. |
| No explicit targets | Discover DFS from AD, then discover computers unless `DfsOnly`. DFS-only scans discovered DFS paths directly. |
| `TargetDomain` / `TargetDc` | Control AD directory and endpoint. Upstream defaults to the current Windows domain, and resolves a supplied domain/DC to IPv4. Rust must preserve DNS names for Kerberos SPNs and support IPv6 instead of inheriting this limitation. |
| `DfsOnly` | Do not enumerate every domain computer; scan DFS shares. |
| `DfsShareDiscovery` | Enable DFS discovery alongside explicit paths. The source condition actually invokes DFS when explicit paths are present and either DFS flag is set, despite a contradictory comment. |
| `DfsNamespacePaths` | Namespace paths used as a mutable deduplication list upstream. Rust should retain immutable discovery data and a separate synchronized visited set. |
| `ComputerExclusions` / `-k` | File containing hosts or IPs. Resolve hostname exclusions to IPs. Before share discovery, reject targets if any resolved IP is excluded; upstream also rejects names that fail resolution. Explicit name matching and deterministic errors avoid silently losing exclusions. |
| IP computer targets | Attempt reverse DNS and use the hostname if available; otherwise retain the IP. Authentication requires a service hostname independent of the transport address. |
| `ScanFoundShares = false` / `-a` | Enumerate and report shares without walking their contents. |
| `ScanSysvol`, `ScanNetlogon` | Scan only one replica of each per run when enabled. These bypass ordinary share classifiers. Upstream mutates booleans unsafely; Rust should atomically claim a readable replica and permit another if the first fails. |
| `ShareFinderEnabled` | Present in config and set false by `-i`; the pinned controller does not actually consult it. Honor the intended behavior or reject combinations without explicit paths/hosts. |

Errors reading one host, directory, or file should not discard successful results from other targets. Empty discovery must return a completed scan with a diagnostic, not spin indefinitely. Repeated and concurrent library scans must not share singleton state.

## CLI surface

The following are the options registered in `Snaffler/Config.cs`.

| Short | Long | Meaning |
| --- | --- | --- |
| `-h` | `--help` | Help; upstream also accepts `help`, `/?`, or no arguments. |
| `-z` | `--config` | Read TOML config; `generate` writes `default.toml`. |
| `-o` | `--outfile` | Enable output to a specified file. |
| `-s` | `--stdout` | Enable console findings and diagnostics. |
| `-v` | `--verbosity` | `trace`, `debug`/`degub`, `info`, `data`. `data` is findings only. |
| `-t` | `--logtype` | Plain or JSON file output. |
| `-y` | `--tsv` | Tabular plain output. |
| `-b` | `--interest` | Minimum severity, 0 green, 1 yellow, 2 red, 3 black. |
| `-m` | `--snaffle` | Copy matched files into this destination directory. |
| `-l` | `--snafflesize` | Maximum bytes to copy; default 10,000,000. |
| `-i` | `--dirtarget` | Local or UNC path(s), comma-separated upstream. |
| `-n` | `--comptarget` | Computer name(s) or input file. |
| `-k` | `--exclusions` | Computer exclusion file. |
| `-d` | `--domain` | AD domain. |
| `-c` | `--domaincontroller` | DC endpoint. |
| `-f` | `--dfs` | DFS-only discovery. |
| `-a` | `--sharesonly` | Skip file traversal. |
| `-u` | `--domainusers` | Add interesting AD account names to selected content rules. |
| `-r` | `--maxgrepsize` | Maximum content-inspection bytes. Source default **1,000,000**, despite help/README saying 500k. |
| `-j` | `--grepcontext` | Context length; default 200. Upstream measures .NET characters despite the option calling them bytes. |
| `-x` | `--maxthreads` | Default 60; CLI divides by three for each stage. Rust must work with one worker, rather than inherit the “less than 4 breaks” restriction. |
| `-p` | `--rulespath` | Recursively load `.toml` files from directory, replacing bundled rules. |
| `-e` | `--timeout` | Claimed LDAP timeout and status interval in minutes, default 5. Source uses it for status updates; active LDAP code hardcodes 10-minute request/send timeouts. Separate those concerns in Rust. |

Upstream processes CLI settings first, then **replaces the complete config** when `-z` names a file. A conventional Rust config → explicit CLI override order is an intentional usability fix and must be documented. Upstream requires either `-s` or `-o`; a library must not require either, and a CLI can default to stdout explicitly.

## TOML configuration

Support upstream PascalCase names when importing existing configurations. Default values below come from `SnaffCore/Config/Options.cs`; thread-stage counts are populated by CLI processing rather than the constructor.

| Group | Fields and defaults |
| --- | --- |
| Targets | `PathTargets=[]`, `ComputerTargets` absent, `ComputerTargetsLdapFilter="(objectClass=computer)"`, `ComputerExclusionFile` absent, `ComputerExclusions=[]`, `TargetDomain` absent, `TargetDc` absent, `ShareFinderEnabled=true`. |
| Share/DFS | `ScanSysvol=true`, `ScanNetlogon=true`, `ScanFoundShares=true`, `LogDeniedShares=false`, `DfsOnly=false`, `DfsShareDiscovery=false`, `DfsNamespacePaths=[]`. `DfsSharesDict` is runtime-only. |
| Concurrency | `MaxThreads=60`, `ShareThreads`, `TreeThreads`, `FileThreads`, `MaxFileQueue=200000`, `MaxTreeQueue=0`, `MaxShareQueue=0`; zero queue size means unlimited upstream. `TimeOut=5` minutes. |
| Logging | `LogToFile=false`, `LogFilePath` absent, `LogType="Plain"`, `LogTSV=false`, `Separator=32` (space), `LogToConsole=true` in class defaults but CLI overwrites with presence of `-s`, `LogLevelString="info"`, `CurrentUser` current Windows identity. |
| Classification | `InterestLevel=0`, `RuleDir` absent, `ClassifierRules=[]`, `MaxSizeToGrep=1000000`, `MatchContextBytes=200`. |
| Copying | `Snaffle=false`, `SnafflePath` absent, `MaxSizeToSnaffle=10000000`. |
| Domain users | `DomainUserRules=false`, `DomainUserMinLen=6`, `DomainUserNameFormats=["sAMAccountName"]`, `DomainUsersWordlistRules=["KeepConfigRegexRed"]`, `DomainUserStrictStrings` **null upstream**, `DomainUserMatchStrings` below. `DomainUsersToMatch` is constructed dynamically. |

Default user substrings: `sql`, `svc`, `service`, `backup`, `ccm`, `scom`, `opsmgr`, `adm`, `adcs`, `MSOL`, `adsync`, `thycotic`, `secretserver`, `cyberark`, `configmgr`.

Default certificate password candidates, plus the current filename without extension: empty string, `password`, `mimikatz`, `1234`, `abcd`, `secret`, `MyPassword`, `myPassword`, `MyClearTextPassword`, `ThePasswordToKeyonPFXFile`, `P@ssw0rd`, `testpassword`, `@OurPassword1`, `@de08nt2128`, `changeme`, `changeit`, `SolarWinds.R0cks`. Candidate lists must be per-operation, not globally mutated.

## Rules and matching

Pinned upstream contains **86 TOML files, 88 unique rules**, with no missing relay targets. Scope counts: 60 file, 21 content, 2 directory, 2 post-match, 3 share. Action counts: 7 discard, 61 snaffle, 19 relay, 1 certificate inspection. Severities: 29 green, 12 yellow, 34 red, 13 black. All built-in content rules match text; there are no built-in archive, byte, length, or MD5 rules.

`[[ClassifierRules]]` accepts:

| Field | Default / accepted values |
| --- | --- |
| `EnumerationScope` | Default `FileEnumeration`; `ShareEnumeration`, `DirectoryEnumeration`, `FileEnumeration`, `ContentsEnumeration`, `PostMatch`. |
| `RuleName` | Default `Default`; should be unique and required in Rust for relay integrity. |
| `MatchAction` | Default `Snaffle`; `Discard`, `SendToNextScope`, `Snaffle`, `Relay`, `CheckForKeys`, `EnterArchive`. |
| `RelayTargets` | Optional array of rule names. |
| `Description` | Human-readable metadata. |
| `MatchLocation` | Default `FileName`; `ShareName`, `FilePath`, `FileName`, `FileExtension`, `FileContentAsString`, `FileContentAsBytes`, `FileLength`, `FileMD5`. |
| `WordListType` | Default `Contains`; `Exact`, `Contains`, `Regex`, `EndsWith`, `StartsWith`. |
| `MatchLength` | Default 0; exact file length in bytes. |
| `MatchMD5` | Expected MD5 hex string, case-insensitive. |
| `WordList` | Patterns, default empty. |
| `Triage` | Default `Green`; `Black`, `Green`, `Yellow`, `Red`, `Gray`. Severity order is green < yellow < red < black; enum numeric order is not severity. Gray marks unconfirmed/denied shares. |

Matching semantics:

1. Every wordlist item is a **regular expression**, including `Contains`, `Exact`, `StartsWith`, and `EndsWith`. The latter three wrap the expression with `^...$`, `^...`, or `...$`; they do not escape it. Built-in rules rely on escaped dots, backslashes, and metacharacters. Compile once with case-insensitive culture-invariant matching. Reject unsupported custom syntax explicitly instead of silently changing meaning.
2. Search patterns in listed order and return the first successful pattern and first matching position. Findings identify the pattern, not only the matched substring. Context is bounded around that match and escaped for single-line logs.
3. Load inline `ClassifierRules` if nonempty; otherwise custom rule directory if supplied; otherwise embedded defaults. Custom directories recurse. Establish deterministic file/rule order in Rust because upstream resource/filesystem iteration and same-action unstable sorting do not guarantee it.
4. Upstream sorts share, directory, file, and content scopes by action enum: discard first, then send-to-next, snaffle, relay, certificate, archive. Post-match stays in load order. Preserve discard precedence, deterministic ordering, and multiple findings.
5. File extension matching treats `secret.kdbx.bak` as `.kdbx`; strips only the final `.bak`, and restores `.bak` if the prior filename has no extension. Correct case-insensitive `.BAK` handling in Rust. Empty extension does not match an extension rule.
6. Share matching receives the complete UNC share path, even for `ShareName`; directory matching receives full directory path. Cross-platform local path matching should normalize separators for rules written against Windows paths, without changing native I/O paths.
7. File `Relay` dispatches to named file or content rules. Content rules do not run on every file automatically. File-to-file relay is recursive; validate missing targets and cycles before scanning. A child discard should have defined propagation instead of being silently ignored as upstream does.
8. Content reads occur only at or below `MaxSizeToGrep`. Text reads honor BOMs like .NET `ReadAllText`. Exact length and MD5 are also checked in content scope and inherit the size limit upstream. All content matches are reported irrespective of `MatchAction` upstream; Rust should validate meaningful combinations.
9. `PostMatch` supports only discard, on name/path/extension/exact length. Upstream invokes it only for direct file `Snaffle`, omitting content and certificate findings. Apply it before every final finding and before copying as an intentional bug fix.
10. Interest thresholds suppress low-triage snaffle/certificate results while retaining traversal, discards, and necessary relay edges. Upstream relay filtering can remove targets and then fail lookup; Rust should filter emissions, or compute reachable surviving targets safely.
11. `SendToNextScope` is an enum value but has no handler in the pinned classifiers. `EnterArchive` throws `NotImplementedException`; `FileContentAsBytes` also throws. These are **upstream placeholders**, not working baseline features. A Rust implementation may add them, but must document and test them or reject them at configuration time.

## Discovery, authentication, and transport

The upstream CLI exposes **no explicit username, password, hash, ticket, keytab, or certificate authentication options**. It executes under the current Windows identity and impersonates it on worker threads. Share discovery calls `NetShareEnum` level 1 via `Netapi32.dll`; files are accessed through Windows UNC filesystem APIs; LDAP uses .NET `LdapConnection`. Cross-platform native Rust authentication is therefore an added requirement, not something satisfied by translating a CLI flag.

For every supported authentication mode, the Rust backend must use the same credential context for LDAP, SMB session setup, RPC share enumeration, directory reads, and file reads. Password, NT hash, Kerberos password/key material/ticket-cache/keytab, and certificate modes must have explicit validation and error behavior. System credential acquisition is platform-specific; do not label a Windows-only SSPI or Unix-only GSSAPI path “portable native Rust.” A mode is not implemented merely because config parses it. Document exact transport integration and test each usable mode on Windows/Linux/macOS against a controlled server before claiming complete interoperability.

### AD computer and user discovery

- Query the configured base domain with `ComputerTargetsLdapFilter` and paged LDAP results, 500 entries per page upstream. Required computer attributes: `name`, `dNSHostName`, `lastLogonTimeStamp`, and **`userAccountControl`**. The last is omitted from the upstream request despite subsequent disabled-account filtering, a bug to correct.
- Skip disabled computers and accounts whose `lastLogonTimeStamp` is older than four calendar months; add nonempty DNS hostnames. Define missing/invalid timestamp behavior explicitly. The source adds 1–4 random nonexistent attribute GUIDs; they are irrelevant to discovery correctness and need not be retained.
- Lookup NetBIOS domain name under `CN=Partitions,CN=Configuration,...` using crossRef `dnsRoot` and `netBIOSName`.
- Query users with `(&(objectClass=user)(objectCategory=person))`; request `name`, `adminCount`, `sAMAccountName`, `userAccountControl`, `servicePrincipalName`, `userPrincipalName`.
- Skip missing account names, disabled accounts, names ending `$`, and names containing `mailbox` or `mbx`.
- Keep users with an SPN, `adminCount=1`, password-never-expires, no-preauth, trusted-for-delegation, trusted-to-authenticate-for-delegation, or a configured name substring.
- Output requested formats: bare `sAMAccountName`, `NETBIOS\user`, UPN (fallback to bare name when absent). `DomainUserStrictStrings` forces NetBIOS and available UPN formats. Its null default currently makes upstream discard selected users through exceptions; default to an empty list.
- Append escaped interesting names meeting `DomainUserMinLen` to `DomainUsersWordlistRules`. The upstream regex `(| |'|")name(| |'|")` has empty alternatives and does not impose actual word boundaries; a boundary correction must be documented/tested.
- LDAP referral chasing is disabled. No trust enumeration is implemented. Errors, unsupported paging, expired credentials, partial results, and empty searches must be distinguishable.

### SMB shares and DFS

- Enumerate share names, types, and comments using SRVSVC `NetShareEnum` equivalent. Preserve paginated results; upstream handles only successful single responses and drops `ERROR_MORE_DATA`.
- Never traverse IPC$ or PRINT$. Disk/admin shares remain eligible unless a rule discards them. Share classification can emit a high-interest finding and still scan the share. A successful root directory listing is the readability check, including empty shares. Ordinary readable shares emit green results; optionally report denied shares as gray.
- Report only observed read/list rights. Upstream write/modify fields are always false; do not claim effective writable rights without checking them. A read check must close its handle.
- DFS v1: LDAP `fTDfs`, attributes `remoteservername`, `pkt`, `cn`, `name`. Read namespace root targets plus bounded binary `pkt` namespace/link records and target lists.
- DFS v2: LDAP `msDFS-Linkv2`, attributes `msdfs-linkpathv2`, `msDFS-TargetListv2`, `cn`, `name`. Decode BOM-prefixed UTF-16 XML target list and link paths. Preserve target subdirectories; the upstream parser drops everything after server/share.
- Represent namespace → target mappings, normalize short/FQDN host aliases, deduplicate case-insensitively. Shared namespace target lists are mutated without synchronization upstream. Do not `break` out of an entire host's share loop merely because one DFS namespace was already scanned (another source bug).
- Native SMB needs referral handling or an explicit DFS mapping resolution layer; listing LDAP namespace names alone does not make native SMB traversal work.

## SCCM content libraries

`TreeWalker` recognizes directories named `SCCMContentLib` or `SCCMContentLib$`, enters `DataLib`, and walks it instead of the ordinary directory tree. Files representing content have an `.INI` extension, start with `[File]`, and contain `Hash=<hex>`. For a hash `ABCDEF...`, physical bytes are at `FileLib/ABCD/ABCDEF...` under that content-library root. The logical classification path is the DataLib metadata path with its final `.INI` removed. Rules, findings, and extension handling must use the logical name; reads, lengths, and copy provenance use physical content.

Skip unrelated metadata, directories, and INIs without `[File]`/hash. Correct case-sensitive `.INI`, BOM handling, insufficient hash-length slicing, and unbounded INI reads. Do not follow malicious metadata paths outside the library root. A structured result should retain physical and logical paths separately. SCCM resolution must work for both local and SMB targets.

## Certificate inspection and upstream gaps

`CheckForKeys` matches extensions `.pem`, `.der`, `.pfx`, `.pk12`, `.p12`, `.pkcs12`. Upstream imports certificates, tries blank/default/filename passwords, and reports reasons including private-key presence, password status, subject, issuer, expiry, CA flag, key usage, EKUs, and SANs. A valid certificate without a private key should not be reported as a private-key finding. Invalid ASN.1/PEM should produce a parse diagnostic rather than a credential finding.

Upstream incorrectly tests `reasons.Count >= 0`, so it emits findings even for public-only or malformed input. Failed import is assumed to mean password protection; do not reproduce that assumption. Encrypted-but-unopened containers must be distinguishable from verified private keys. Certificate parsing should occur in memory, use no temporary key stores, and avoid the upstream shared password-list mutation. The upstream PEM helper only handles certificate + RSA private-key labels; additional PKCS#8/EC/encrypted PEM support is an extension.

`ArchiveClassifier` is conditional UltraSnaffler code, private/unwired, and does not read archive-entry content correctly; the normal `EnterArchive` path throws. Document/PDF text extraction exists only behind `ULTRASNAFFLER` and third-party parser references. Neither archive traversal nor Office/PDF parsing is normal-build parity.

## Findings, logging, and copying

- File finding: UTC event time, user@host source, triage, matched rule, observed rights, matching expression, byte length, UTC modification time, physical path, optional SCCM logical path, context.
- Directory finding: path and triage. Share finding: path, triage, listability/readability, comment, and optional observed rights.
- Plain format roughly follows `[user@host] time [File] {Triage}<Rule|R|pattern|size|modified>(path#_as_#logical) context`; TSV uses raw byte lengths and fields instead of pretty sizes. Escape newlines/tabs in machine-readable fields rather than permit record injection.
- JSON upstream records events and rewrites the output file at completion into `{ "entries": [...] }`; this is fragile on interruption and reads the whole file. Streaming JSONL is an intentional Rust improvement, provided it is identified clearly. Provide stable typed/serializable events for library callers.
- Copies are opt-in and limited by `MaxSizeToSnaffle`. Mirror provenance under the destination root. Upstream replaces `:` and `$` with `.`, collapses UNC prefix, creates parent directories, and overwrites existing copies; this can collide and must not be ported blindly. Reject path escape, sanitize components without collapsing distinct sources, close handles, and copy once per physical/logical entry despite multiple findings. Prevent the output tree from being recursively scanned.
- Access-denied, disappeared files, long paths, malformed rules, network errors, and broken output consumers should return structured errors/events. The library must not print, exit the process, mutate global identity, or install signal handlers.

## Concurrency defects to fix and regressions to exercise

These are source-derived failure mechanisms, not claims that an upstream live scan was reproduced.

| Source defect | Required replacement / regression |
| --- | --- |
| `BlockingStaticTaskScheduler.New` spins on a full queue and uses one static lock for all scheduler instances. | No busy waiting and no shared global scheduling lock. Test slow consumers and saturated queues. |
| Tree workers enqueue child directories into their own bounded queue. Every worker can block while only those workers could drain it. | Coordinator-owned queue or a nonblocking work-stealing/inline fallback. Test workers=1, queue=1, deep and broad trees. |
| SCCM file workers enqueue resolved content into their own bounded file queue. | Same no-self-enqueue-block guarantee; test many SCCM INIs with tiny queue limits. |
| Completion is inferred by a periodic timer from mutable counters. A producer may still be discovering work while queue counters temporarily reach zero. | Completion must account for all producers plus queued/in-flight work. Test slow initial discovery and empty targets. |
| Timer can set share concurrency to zero during a temporary idle period, and independently mutates all stage maxima. | Fixed validated concurrency or explicit safe permits; no zero-worker stage while future work is possible. |
| `_tasks`, counters, and worker counts use inconsistent lock coverage; returned `TaskCounters` is a mutable shared reference. | Atomic/snapshot progress and one ownership discipline. Test simultaneous progress reads and scans. |
| Singleton options, AD cache, MQ, schedulers, DFS lists, replica flags, and certificate candidates cross-contaminate runs. | Per-scan state; test two concurrent scans with different rules/targets and repeated scans in one process. |
| No public effective cancellation, infinite terminate loops on empty discovery, unclosed MQ, timer never disposed. | Explicit cancellation token/handle, close/drop semantics, graceful event-stream termination. Test cancellation during enumeration/read and dropped receiver. |
| `FileResult` calls `File.OpenRead` and never disposes it; cert import historically exhausts temporary files. | RAII file/network handles and in-memory certificate parsing. Test many findings and resource cleanup. |
| No symlink/reparse-point cycle protection. | Default no-follow or identity-based visited tracking; test local symlink loops and output nested under target. |
| Relay cycles and pathological backtracking regex have no bounds. | Validate relay graph; use bounded/linear-time regex where supported, reject unsafe unsupported syntax explicitly. |

## Evidence boundaries for release claims

Unit fixtures prove parser/rule/queue behavior, not a working AD/SMB login. Local macOS execution does not prove Windows or Linux runtime behavior. Cross-compilation proves type/build portability, not authentication interoperability. A credible release matrix separates build tests, local scanner tests, protocol fixtures, and live SMB/LDAP/Kerberos tests per platform and credential mode, retaining failures and unsupported combinations instead of silently downgrading authentication.
