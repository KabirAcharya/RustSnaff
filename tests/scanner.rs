//! Regressions exercise the public scanner and real coordinator queues. The
//! memory backend isolates scheduling/access behavior from network availability.

use std::{
    collections::{BTreeSet, HashMap},
    future::pending,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use rustsnaff::{
    Backend, CancellationToken, Entry, EntryKind, Error, Result, ScanConfig, ScanEvent, ScanReport,
    Scanner, Security, SecurityRead, Share, ShareRecord, Target,
    backend::{DirectoryIssue, DirectoryListing},
    rules::RuleSet,
    scanner::ScanPlan,
};
use tokio::{sync::Notify, time::timeout};

const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct Node {
    kind: EntryKind,
    children: Vec<Target>,
    bytes: Vec<u8>,
    modified: Option<SystemTime>,
    denied: bool,
    blocked: bool,
    panics: bool,
}

#[derive(Default)]
struct MemoryBackend {
    nodes: HashMap<Target, Node>,
    shares: HashMap<String, Vec<Share>>,
    directory_issues: HashMap<Target, Vec<DirectoryIssue>>,
    metadata_calls: AtomicUsize,
    active_waits: AtomicUsize,
    started: Notify,
    /// Each backend call's host (lowercase) in order, and whether it was a release.
    calls: Mutex<Vec<(String, bool)>>,
    /// Share enumerations and directory listings, in order.
    log: Mutex<Vec<String>>,
    /// What reading a target's permissions does; denied when absent.
    permissions: HashMap<Target, Permissions>,
    permission_reads: Mutex<Vec<Target>>,
}

#[derive(Clone)]
enum Permissions {
    Of(&'static str),
    Hang,
    Panic,
}

impl MemoryBackend {
    fn directory(&mut self, target: Target, children: Vec<Target>) {
        self.nodes.insert(
            target,
            Node {
                kind: EntryKind::Directory,
                children,
                bytes: Vec::new(),
                modified: None,
                denied: false,
                blocked: false,
                panics: false,
            },
        );
    }

    fn file(&mut self, target: Target, bytes: impl Into<Vec<u8>>) {
        self.nodes.insert(
            target,
            Node {
                kind: EntryKind::File,
                children: Vec::new(),
                bytes: bytes.into(),
                modified: None,
                denied: false,
                blocked: false,
                panics: false,
            },
        );
    }

    fn called(&self, target: &Target) {
        if let Target::Smb { host, .. } = target {
            self.calls
                .lock()
                .unwrap()
                .push((host.to_lowercase(), false));
        }
    }

    fn node(&self, target: &Target) -> Result<&Node> {
        self.nodes.get(target).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "fixture entry missing").into()
        })
    }

    fn entry(&self, target: &Target) -> Result<Entry> {
        let node = self.node(target)?;
        Ok(Entry {
            target: target.clone(),
            kind: node.kind,
            len: node.bytes.len() as u64,
            modified: node.modified,
        })
    }
}

struct WaitGuard<'a>(&'a AtomicUsize);
impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl Backend for MemoryBackend {
    async fn metadata(&self, target: &Target) -> Result<Entry> {
        self.called(target);
        self.metadata_calls.fetch_add(1, Ordering::SeqCst);
        self.entry(target)
    }

    async fn read_dir(&self, target: &Target) -> Result<Vec<Entry>> {
        self.called(target);
        let node = self.node(target)?;
        assert!(!node.panics, "fixture panic");
        if node.denied {
            return Err(permission_denied());
        }
        if node.blocked {
            self.active_waits.fetch_add(1, Ordering::SeqCst);
            let _guard = WaitGuard(&self.active_waits);
            self.started.notify_one();
            pending::<()>().await;
        }
        node.children
            .iter()
            .map(|child| self.entry(child))
            .collect()
    }

    async fn read_file(&self, target: &Target, max_bytes: u64) -> Result<Vec<u8>> {
        self.called(target);
        let node = self.node(target)?;
        if node.denied {
            return Err(permission_denied());
        }
        if node.bytes.len() as u64 > max_bytes {
            return Err(Error::Limit("fixture read exceeds byte limit".into()));
        }
        Ok(node.bytes.clone())
    }

    async fn list_dir(&self, target: &Target) -> Result<DirectoryListing> {
        self.log.lock().unwrap().push(format!("list {target}"));
        Ok(DirectoryListing {
            entries: self.read_dir(target).await?,
            issues: self
                .directory_issues
                .get(target)
                .cloned()
                .unwrap_or_default(),
        })
    }

    async fn can_read(&self, target: &Target) -> Result<bool> {
        self.called(target);
        Ok(!self.node(target)?.denied)
    }

    async fn security(&self, target: &Target) -> Result<Security> {
        self.permission_reads.lock().unwrap().push(target.clone());
        match self.permissions.get(target) {
            Some(Permissions::Of(owner)) => Ok(owned_by(owner)),
            Some(Permissions::Hang) => pending().await,
            Some(Permissions::Panic) => panic!("fixture panic"),
            None => Err(permission_denied()),
        }
    }

    async fn shares(&self, host: &str) -> Result<Vec<Share>> {
        self.log.lock().unwrap().push(format!("shares {host}"));
        self.calls
            .lock()
            .unwrap()
            .push((host.to_lowercase(), false));
        Ok(self.shares.get(host).cloned().unwrap_or_default())
    }

    async fn release(&self, host: &str) {
        self.calls.lock().unwrap().push((host.to_owned(), true));
    }
}

fn permission_denied() -> Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fixture denied").into()
}

fn owned_by(owner: &str) -> Security {
    Security {
        owner: Some(owner.into()),
        ..Security::default()
    }
}

fn tiny_queues() -> ScanConfig {
    ScanConfig {
        max_threads: 1,
        share_threads: 1,
        tree_threads: 1,
        file_threads: 1,
        max_share_queue: 1,
        max_tree_queue: 1,
        max_file_queue: 1,
        max_pending_disk_bytes: 4 * 1024 * 1024,
        ..ScanConfig::default()
    }
}

fn matching_rules(name: &str, expression: &str) -> RuleSet {
    RuleSet::from_toml(&format!(
        "[[ClassifierRules]]\nRuleName = '{name}'\nMatchLocation = 'FileName'\nWordListType = 'Regex'\nWordList = ['{expression}']\nTriage = 'Red'\n"
    ))
    .unwrap()
}

fn scanner(config: ScanConfig) -> Scanner {
    Scanner::new(config)
        .unwrap()
        .with_rules(matching_rules("FixtureFile", r"\.txt$"))
}

fn remote(path: &str) -> Target {
    Target::smb("fixture.example.test", "files", path).unwrap()
}

async fn scan_ok(scanner: &Scanner, targets: Vec<Target>) -> ScanReport {
    let report = timeout(DEADLINE, scanner.scan(targets))
        .await
        .expect("scan exceeded 10 seconds; probable scheduler regression")
        .expect("scan failed");
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(!report.statistics.cancelled);
    report
}

fn populate_tree(backend: &mut MemoryBackend, target: Target, depth: usize) -> usize {
    let file = target.join("match.txt").unwrap();
    backend.file(file.clone(), b"fixture".to_vec());
    let mut children = vec![file];
    let mut count = 1;
    if depth > 0 {
        for branch in 0..3 {
            let child = target.join(&format!("d{branch}")).unwrap();
            count += populate_tree(backend, child.clone(), depth - 1);
            children.push(child);
        }
    }
    backend.directory(target, children);
    count
}

#[tokio::test]
async fn one_worker_one_item_queues_complete_branching_and_deep_trees() {
    let root = remote("branching");
    let mut backend = MemoryBackend::default();
    let broad_count = populate_tree(&mut backend, root.clone(), 4);
    let deep = remote("deep");
    let mut cursor = deep.clone();
    for _ in 0..64 {
        let next = cursor.join("d").unwrap();
        backend.directory(cursor, vec![next.clone()]);
        cursor = next;
    }
    let final_file = cursor.join("leaf.txt").unwrap();
    backend.directory(cursor, vec![final_file.clone()]);
    backend.file(final_file, b"deep fixture".to_vec());

    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = scan_ok(&scanner, vec![root, deep]).await;
    assert_eq!(report.statistics.files, broad_count as u64 + 1);
    assert_eq!(report.statistics.directories, broad_count as u64 + 65);
    assert_eq!(report.findings.len(), broad_count + 1);
    assert_eq!(
        report
            .findings
            .iter()
            .map(|finding| finding.path.identity())
            .collect::<BTreeSet<_>>()
            .len(),
        broad_count + 1
    );
}

#[tokio::test]
async fn one_worker_resolves_many_sccm_files_without_self_queue_deadlock() {
    let fixture = tempfile::tempdir().unwrap();
    let library = fixture.path().join("SCCMContentLib$");
    let data = library.join("DataLib");
    let contents = library.join("FileLib").join("0000");
    std::fs::create_dir_all(&contents).unwrap();
    let count = 64;
    for index in 0..count {
        let package = data.join(format!("PACKAGE.{}", index % 4));
        std::fs::create_dir_all(&package).unwrap();
        let hash = format!("{:064X}", index + 1);
        std::fs::write(
            package.join(format!("app-{index}.config.INI")),
            format!("[File]\r\nHash={hash}\r\n"),
        )
        .unwrap();
        std::fs::write(contents.join(hash), format!("secret=value{index}")).unwrap();
    }
    std::fs::write(data.join("unrelated.INI"), "[Folder]\nHash=ABCD").unwrap();
    std::fs::write(data.join("missing.config.INI"), "[File]\nSize=4").unwrap();
    let rules = RuleSet::from_toml(
        r#"
[[ClassifierRules]]
RuleName = "Configuration"
MatchAction = "Relay"
MatchLocation = "FileExtension"
WordListType = "Exact"
WordList = ['\.config']
RelayTargets = ["FixtureContents"]

[[ClassifierRules]]
RuleName = "FixtureContents"
EnumerationScope = "ContentsEnumeration"
MatchLocation = "FileContentAsString"
WordListType = "Regex"
WordList = ['secret=value[0-9]+']
Triage = "Red"
"#,
    )
    .unwrap();
    let scanner = scanner(tiny_queues()).with_rules(rules);
    let report = scan_ok(&scanner, vec![Target::local(&library)]).await;
    assert_eq!(report.findings.len(), count);
    assert_eq!(report.statistics.files, count as u64);
    let contents = std::fs::canonicalize(contents).unwrap();
    for finding in report.findings {
        assert!(finding.path.file_name().ends_with(".config"));
        let Target::Local(physical) = finding.physical_path.unwrap() else {
            panic!("expected local SCCM content target")
        };
        assert!(physical.starts_with(&contents));
        assert!(finding.rule.context.contains("secret=value"));
    }
}

#[tokio::test]
async fn cancellation_drops_blocked_backend_future_and_emits_one_finished_event() {
    let root = remote("blocked");
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), Vec::new());
    backend.nodes.get_mut(&root).unwrap().blocked = true;
    let backend = Arc::new(backend);
    let scanner = scanner(tiny_queues()).with_backend(backend.clone());
    let cancel = CancellationToken::new();
    let scan_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let mut events = Vec::new();
        let report = scanner
            .scan_with_cancel(vec![root], scan_cancel, |event| events.push(event))
            .await;
        (report, events)
    });
    timeout(Duration::from_secs(5), backend.started.notified())
        .await
        .expect("backend operation never started");
    assert_eq!(backend.active_waits.load(Ordering::SeqCst), 1);
    cancel.cancel();
    let (report, events) = timeout(Duration::from_secs(2), task)
        .await
        .expect("cancel failed to interrupt backend wait")
        .unwrap();
    assert!(report.unwrap().statistics.cancelled);
    assert_eq!(backend.active_waits.load(Ordering::SeqCst), 0);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, ScanEvent::Finished(_)))
            .count(),
        1
    );
    assert!(matches!(events.last(), Some(ScanEvent::Finished(_))));
}

#[tokio::test]
async fn denied_directory_and_missing_root_do_not_discard_accessible_results() {
    let root = remote("accessible");
    let good = root.join("good.txt").unwrap();
    let denied = root.join("denied-directory").unwrap();
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![denied.clone(), good.clone()]);
    backend.directory(denied.clone(), Vec::new());
    backend.nodes.get_mut(&denied).unwrap().denied = true;
    backend.file(good.clone(), b"fixture".to_vec());
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = timeout(DEADLINE, scanner.scan(vec![remote("missing"), root]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].path, good);
    assert_eq!(report.errors.len(), 2);
    assert_eq!(report.statistics.errors, 2);
    assert!(!report.statistics.cancelled);
}

#[tokio::test]
async fn failed_dfs_replica_does_not_suppress_an_accessible_replica() {
    let mut backend = MemoryBackend::default();
    let first = Share {
        host: "first.example.test".into(),
        name: "data".into(),
        remark: String::new(),
        kind: 0,
    };
    let second = Share {
        host: "second.example.test".into(),
        name: "data".into(),
        remark: String::new(),
        kind: 0,
    };
    backend
        .shares
        .insert(first.host.clone(), vec![first.clone()]);
    backend
        .shares
        .insert(second.host.clone(), vec![second.clone()]);
    backend.directory(first.target(), Vec::new());
    backend.nodes.get_mut(&first.target()).unwrap().denied = true;
    let file = second.target().join("available.txt").unwrap();
    backend.directory(second.target(), vec![file.clone()]);
    backend.file(file.clone(), b"fixture".to_vec());
    let plan = ScanPlan {
        hosts: vec![first.host.clone(), second.host.clone()],
        dfs_aliases: [
            (
                first.target().to_string().to_lowercase(),
                "\\\\domain.example.test\\namespace\\data".into(),
            ),
            (
                second.target().to_string().to_lowercase(),
                "\\\\domain.example.test\\namespace\\data".into(),
            ),
        ]
        .into(),
        ..Default::default()
    };
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = timeout(
        DEADLINE,
        scanner.scan_plan(plan, CancellationToken::new(), |_| {}),
    )
    .await
    .expect("DFS failover did not finish")
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].path, file);
    assert_eq!(report.shares.len(), 1);
    assert_eq!(report.shares[0].path, second.target());
    assert_eq!(report.errors.len(), 1);
}

#[tokio::test]
async fn list_only_files_are_not_reported_as_readable_findings() {
    let root = remote("files");
    let good = root.join("good.txt").unwrap();
    let denied = root.join("denied.txt").unwrap();
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![good.clone(), denied.clone()]);
    backend.file(good.clone(), b"fixture".to_vec());
    backend.file(denied.clone(), b"unreadable".to_vec());
    backend.nodes.get_mut(&denied).unwrap().denied = true;
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = timeout(DEADLINE, scanner.scan(vec![root]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].path, good);
    assert!(report.findings[0].readable);
}

#[tokio::test]
async fn duplicate_and_overlapping_roots_emit_each_file_once() {
    let root = remote("root");
    let child = root.join("child").unwrap();
    let file = child.join("file.txt").unwrap();
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![child.clone()]);
    backend.directory(child.clone(), vec![file.clone()]);
    backend.file(file.clone(), b"fixture".to_vec());
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = scan_ok(&scanner, vec![root.clone(), child, file, root]).await;
    assert_eq!(report.statistics.files, 1);
    assert_eq!(report.statistics.directories, 2);
    assert_eq!(report.findings.len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn root_and_descendant_symlinks_do_not_create_traversal_loops() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("file.txt"), "fixture").unwrap();
    std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
    let root_link = fixture.path().join("root-link");
    std::os::unix::fs::symlink(&root, &root_link).unwrap();
    let scanner = scanner(tiny_queues());
    let report = scan_ok(
        &scanner,
        vec![Target::local(&root), Target::local(root_link)],
    )
    .await;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.statistics.directories, 1);
    assert_eq!(report.statistics.skipped, 2);
}

#[tokio::test]
async fn streaming_and_collecting_have_same_results_without_retaining_streamed_findings() {
    let root = remote("root");
    let mut backend = MemoryBackend::default();
    populate_tree(&mut backend, root.clone(), 2);
    let backend = Arc::new(backend);
    let collected = scan_ok(
        &scanner(tiny_queues()).with_backend(backend.clone()),
        vec![root.clone()],
    )
    .await;
    let mut config = tiny_queues();
    config.collect_findings = false;
    let streaming = scanner(config).with_backend(backend);
    let mut events = Vec::new();
    let report = timeout(
        DEADLINE,
        streaming.scan_with_cancel(vec![root], CancellationToken::new(), |event| {
            events.push(event)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(report.findings.is_empty());
    assert!(report.shares.is_empty());
    assert!(report.errors.is_empty());
    let observed: BTreeSet<_> = events
        .iter()
        .filter_map(|event| match event {
            ScanEvent::Finding(finding) => Some(finding.path.identity()),
            _ => None,
        })
        .collect();
    let expected: BTreeSet<_> = collected
        .findings
        .iter()
        .map(|finding| finding.path.identity())
        .collect();
    assert_eq!(observed, expected);
    assert_eq!(report.statistics.findings, collected.statistics.findings);
    assert_eq!(report.statistics.files, collected.statistics.files);
    assert!(matches!(events.last(), Some(ScanEvent::Finished(_))));
}

fn all_files(root: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            result.extend(all_files(&entry.path()));
        } else {
            result.push(entry.path());
        }
    }
    result
}

#[tokio::test]
async fn copies_obey_byte_limits_are_not_duplicated_and_exclude_nested_output() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    std::fs::write(root.join("small.txt"), b"12345678").unwrap();
    std::fs::write(root.join("boundary.txt"), b"1234567890abcdef").unwrap();
    std::fs::write(root.join("too-large.txt"), b"1234567890abcdef!").unwrap();
    let output = root.join("copies");
    std::fs::create_dir(&output).unwrap();
    let sentinel = output.join("do-not-scan.txt");
    std::fs::write(&sentinel, "existing output").unwrap();
    let mut config = tiny_queues();
    config.snaffle = true;
    config.snaffle_path = Some(output.clone());
    config.max_size_to_snaffle = 16;
    let rules = RuleSet::from_toml(
        r#"
[[ClassifierRules]]
RuleName = "First"
WordListType = "Regex"
WordList = ['\.txt$']
[[ClassifierRules]]
RuleName = "Second"
WordListType = "Regex"
WordList = ['\.txt$']
"#,
    )
    .unwrap();
    let report = scan_ok(
        &scanner(config).with_rules(rules),
        vec![Target::local(root)],
    )
    .await;
    assert_eq!(report.statistics.files, 3);
    assert_eq!(report.findings.len(), 6);
    let output = std::fs::canonicalize(output).unwrap();
    let copied: BTreeSet<_> = report
        .findings
        .iter()
        .filter_map(|finding| finding.copied_to.clone())
        .collect();
    assert_eq!(copied.len(), 2);
    for path in &copied {
        assert!(path.starts_with(&output));
        assert!(std::fs::metadata(path).unwrap().len() <= 16);
    }
    assert_eq!(all_files(&output).len(), 3);
    assert_eq!(
        std::fs::read_to_string(sentinel).unwrap(),
        "existing output"
    );
    for finding in report.findings {
        if finding.size > 16 {
            assert!(finding.copied_to.is_none());
        }
    }
}

#[tokio::test]
async fn concurrent_and_repeated_scans_have_independent_rules_and_state() {
    let root = remote("root");
    let a = root.join("a.txt").unwrap();
    let b = root.join("b.txt").unwrap();
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![a.clone(), b.clone()]);
    backend.file(a.clone(), b"fixture a".to_vec());
    backend.file(b.clone(), b"fixture b".to_vec());
    let backend = Arc::new(backend);
    let first = scanner(tiny_queues())
        .with_backend(backend.clone())
        .with_rules(matching_rules("RuleA", r"^a\.txt$"));
    let second = scanner(tiny_queues())
        .with_backend(backend)
        .with_rules(matching_rules("RuleB", r"^b\.txt$"));
    let (left, right) = tokio::join!(
        scan_ok(&first, vec![root.clone()]),
        scan_ok(&second, vec![root.clone()])
    );
    assert_eq!(left.findings.len(), 1);
    assert_eq!(right.findings.len(), 1);
    assert_eq!(left.findings[0].path, a);
    assert_eq!(left.findings[0].rule.rule_name, "RuleA");
    assert_eq!(right.findings[0].path, b);
    assert_eq!(right.findings[0].rule.rule_name, "RuleB");
    let again = scan_ok(&first, vec![root]).await;
    assert_eq!(again.findings.len(), 1);
    assert_eq!(again.findings[0].path, a);
}

#[tokio::test]
async fn timed_out_operation_is_dropped_and_other_targets_finish() {
    let blocked = remote("blocked");
    let file = remote("good.txt");
    let mut backend = MemoryBackend::default();
    backend.directory(blocked.clone(), Vec::new());
    backend.nodes.get_mut(&blocked).unwrap().blocked = true;
    backend.file(file.clone(), b"fixture".to_vec());
    let backend = Arc::new(backend);
    let mut config = tiny_queues();
    config.operation_timeout_secs = 1;
    let scanner = scanner(config).with_backend(backend.clone());
    let report = timeout(DEADLINE, scanner.scan(vec![blocked, file.clone()]))
        .await
        .expect("per-operation timeout did not release worker")
        .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].path, file);
    assert_eq!(report.errors.len(), 1);
    assert!(report.errors[0].message.contains("timed out"));
    assert_eq!(backend.active_waits.load(Ordering::SeqCst), 0);
    assert!(!report.statistics.cancelled);
}

#[tokio::test]
async fn a_panicking_operation_is_an_issue_and_the_scan_goes_on() {
    let mut backend = MemoryBackend::default();
    let bad = remote("bad");
    backend.directory(bad.clone(), Vec::new());
    backend.nodes.get_mut(&bad).unwrap().panics = true;
    let good = remote("good");
    let expected = populate_tree(&mut backend, good.clone(), 2);
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = timeout(DEADLINE, scanner.scan(vec![bad.clone(), good]))
        .await
        .expect("scan exceeded 10 seconds")
        .expect("one operation's panic ended the scan");
    assert_eq!(report.findings.len(), expected);
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    let issue = &report.errors[0];
    assert_eq!(issue.path.as_ref(), Some(&bad));
    assert!(
        issue.message.contains("panicked: fixture panic"),
        "{}",
        issue.message
    );
}

#[tokio::test]
async fn pre_cancelled_and_empty_scans_finish_without_backend_calls() {
    let backend = Arc::new(MemoryBackend::default());
    let scanner = scanner(tiny_queues()).with_backend(backend.clone());
    let cancel = CancellationToken::new();
    cancel.cancel();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    let report = timeout(
        DEADLINE,
        scanner.scan_with_cancel(vec![remote("never-access")], cancel, move |event| {
            observed.lock().unwrap().push(event)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(report.statistics.cancelled);
    assert_eq!(events.lock().unwrap().len(), 1);
    assert!(matches!(events.lock().unwrap()[0], ScanEvent::Finished(_)));
    let empty = scan_ok(&scanner, Vec::new()).await;
    assert_eq!(empty.statistics.files, 0);
    assert_eq!(backend.metadata_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exhausted_work_spool_returns_limit_error_instead_of_blocking() {
    let mut config = tiny_queues();
    config.max_pending_disk_bytes = 1;
    let scanner = scanner(config).with_backend(Arc::new(MemoryBackend::default()));
    let result = timeout(
        DEADLINE,
        scanner.scan(vec![remote("first"), remote("second")]),
    )
    .await
    .expect("queue exhaustion blocked instead of returning an error");
    assert!(matches!(result, Err(Error::Limit(_))));
}

#[test]
fn scanner_uses_public_scan_config_validation() {
    let mut config = tiny_queues();
    config.max_pending_disk_bytes = 0;
    assert!(Scanner::new(config).is_err());
    let mut config = tiny_queues();
    config.snaffle = true;
    config.snaffle_path = Some(PathBuf::new());
    assert!(Scanner::new(config).is_err());
}

#[tokio::test]
async fn partial_directory_listing_reports_entry_error_and_preserves_siblings() {
    let root = remote("partial-listing");
    let first = root.join("first.txt").unwrap();
    let second = root.join("second.txt").unwrap();
    let failed = root.join("unavailable.txt").unwrap();
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![first.clone(), second.clone()]);
    backend.file(first.clone(), b"first fixture".to_vec());
    backend.file(second.clone(), b"second fixture".to_vec());
    backend.directory_issues.insert(
        root.clone(),
        vec![DirectoryIssue {
            target: failed.clone(),
            message: "fixture child metadata access denied".into(),
        }],
    );
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let mut events = Vec::new();
    let report = timeout(
        DEADLINE,
        scanner.scan_with_cancel(vec![root], CancellationToken::new(), |event| {
            events.push(event)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(report.findings.len(), 2);
    let targets: std::collections::HashSet<_> = report
        .findings
        .iter()
        .map(|finding| finding.path.clone())
        .collect();
    assert_eq!(targets, [first, second].into());
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.statistics.errors, 1);
    assert_eq!(report.errors[0].path, Some(failed.clone()));
    let errors: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ScanEvent::Error(issue) => Some(issue),
            _ => None,
        })
        .collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].path, Some(failed));
    assert!(
        errors[0]
            .message
            .contains("fixture child metadata access denied")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn non_utf8_paths_remain_distinct_through_work_spooling_and_finding_json() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    // Synthetic targets avoid depending on the host filesystem's accepted
    // filename encodings (APFS rejects some byte sequences accepted by Linux).
    let root_path = PathBuf::from("/rustsnaff-virtual-nonutf8");
    let root = Target::local(&root_path);
    let ordinary = root.join("ordinary.txt").unwrap();
    let first = Target::local(root_path.join(OsString::from_vec(b"invalid-\xff.txt".to_vec())));
    let second = Target::local(root_path.join(OsString::from_vec(b"invalid-\xfe.txt".to_vec())));
    assert_eq!(
        first.to_string(),
        second.to_string(),
        "fixture must expose lossy-display collisions"
    );
    assert_ne!(first.identity(), second.identity());
    let expected: std::collections::HashSet<_> =
        [ordinary.clone(), first.clone(), second.clone()].into();
    let mut backend = MemoryBackend::default();
    // With queue size 1, both raw filenames go through JSON work spool records.
    backend.directory(
        root.clone(),
        vec![ordinary.clone(), first.clone(), second.clone()],
    );
    for target in [ordinary, first, second] {
        backend.file(target, b"fixture".to_vec());
    }
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = scan_ok(&scanner, vec![root]).await;
    assert_eq!(report.statistics.files, 3);
    assert_eq!(report.findings.len(), 3);
    let wire = serde_json::to_vec(&report).expect("raw filesystem paths must serialize");
    let round_trip: ScanReport = serde_json::from_slice(&wire).unwrap();
    let found: std::collections::HashSet<_> = round_trip
        .findings
        .iter()
        .map(|finding| finding.path.clone())
        .collect();
    assert_eq!(found, expected);
    for finding in report.findings {
        let event = ScanEvent::Finding(finding.clone());
        let decoded: ScanEvent =
            serde_json::from_slice(&serde_json::to_vec(&event).unwrap()).unwrap();
        let ScanEvent::Finding(decoded) = decoded else {
            panic!("expected finding event")
        };
        assert_eq!(decoded.path, finding.path);
    }
}

#[tokio::test]
async fn pre_epoch_file_times_survive_work_spooling_and_finding_json() {
    let root = remote("old-files");
    let ordinary = root.join("ordinary.txt").unwrap();
    let old = root.join("before-epoch.txt").unwrap();
    let before_epoch = UNIX_EPOCH - Duration::new(315_619_200, 123_456_789);
    let mut backend = MemoryBackend::default();
    backend.directory(root.clone(), vec![ordinary.clone(), old.clone()]);
    backend.file(ordinary.clone(), b"ordinary fixture".to_vec());
    backend.file(old.clone(), b"historic fixture".to_vec());
    backend.nodes.get_mut(&ordinary).unwrap().modified = Some(UNIX_EPOCH);
    backend.nodes.get_mut(&old).unwrap().modified = Some(before_epoch);
    let scanner = scanner(tiny_queues()).with_backend(Arc::new(backend));
    let report = scan_ok(&scanner, vec![root]).await;
    assert_eq!(report.findings.len(), 2);
    let historical = report
        .findings
        .iter()
        .find(|finding| finding.path == old)
        .unwrap();
    assert_eq!(historical.modified, Some(before_epoch));
    let wire = serde_json::to_vec(&report).expect("pre-epoch timestamps must serialize");
    let round_trip: ScanReport = serde_json::from_slice(&wire).unwrap();
    assert_eq!(
        round_trip
            .findings
            .iter()
            .find(|finding| finding.path == old)
            .unwrap()
            .modified,
        Some(before_epoch)
    );
    assert_eq!(
        round_trip
            .findings
            .iter()
            .find(|finding| finding.path == ordinary)
            .unwrap()
            .modified,
        Some(UNIX_EPOCH)
    );
    let event = ScanEvent::Finding(historical.clone());
    let decoded: ScanEvent = serde_json::from_slice(&serde_json::to_vec(&event).unwrap()).unwrap();
    let ScanEvent::Finding(decoded) = decoded else {
        panic!("expected finding event")
    };
    assert_eq!(decoded.modified, Some(before_epoch));
}

#[tokio::test]
async fn each_host_is_released_once_after_its_last_work() {
    for config in [
        tiny_queues(),
        ScanConfig {
            max_threads: 8,
            ..ScanConfig::default()
        },
    ] {
        let mut backend = MemoryBackend::default();
        let mut hosts = Vec::new();
        for (listed, share_host) in [
            ("A.EXAMPLE.TEST", "a.example.test"),
            ("b.example.test", "B.example.test"),
            ("empty.example.test", "empty.example.test"),
        ] {
            let shares: Vec<Share> = ["one", "two"]
                .into_iter()
                .filter(|_| !listed.starts_with("empty"))
                .map(|name| Share {
                    host: share_host.into(),
                    name: name.into(),
                    remark: String::new(),
                    kind: 0,
                })
                .collect();
            for share in &shares {
                populate_tree(&mut backend, share.target(), 2);
            }
            backend.shares.insert(listed.into(), shares);
            hosts.push(listed.to_owned());
        }
        let plan = ScanPlan {
            hosts,
            ..Default::default()
        };
        let backend = Arc::new(backend);
        let scanner = scanner(config).with_backend(backend.clone());
        let report = timeout(
            DEADLINE,
            scanner.scan_plan(plan, CancellationToken::new(), |_| {}),
        )
        .await
        .expect("scan exceeded 10 seconds")
        .unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.findings.len(), 2 * 2 * 13);

        let calls = backend.calls.lock().unwrap().clone();
        for host in ["a.example.test", "b.example.test", "empty.example.test"] {
            let releases: Vec<usize> = (0..calls.len())
                .filter(|&i| calls[i] == (host.to_owned(), true))
                .collect();
            assert_eq!(releases.len(), 1, "{host} released {releases:?}");
            let last_use = calls
                .iter()
                .rposition(|(h, release)| h == host && !release)
                .expect("host was used");
            assert!(
                last_use < releases[0],
                "{host} released at {} before its last use at {last_use}",
                releases[0]
            );
        }
        assert_eq!(calls.iter().filter(|(_, release)| *release).count(), 3);
    }
}

#[tokio::test]
async fn a_hosts_shares_are_listed_before_the_next_host_is_enumerated() {
    let mut backend = MemoryBackend::default();
    let hosts = ["h1.example.test", "h2.example.test", "h3.example.test"];
    for host in hosts {
        let share = Share {
            host: host.into(),
            name: "files".into(),
            remark: String::new(),
            kind: 0,
        };
        populate_tree(&mut backend, share.target(), 1);
        backend.shares.insert(host.into(), vec![share]);
    }
    let plan = ScanPlan {
        hosts: hosts.iter().map(|h| h.to_string()).collect(),
        ..Default::default()
    };
    let backend = Arc::new(backend);
    let scanner = scanner(tiny_queues()).with_backend(backend.clone());
    let report = timeout(
        DEADLINE,
        scanner.scan_plan(plan, CancellationToken::new(), |_| {}),
    )
    .await
    .expect("scan exceeded 10 seconds")
    .unwrap();
    assert!(report.errors.is_empty(), "{:?}", report.errors);

    // Servers close idle connections (Windows after 15 minutes): a share
    // queued behind the rest of a domain's hosts would find its host's
    // connection gone.
    let log = backend.log.lock().unwrap().clone();
    let at = |entry: &str| {
        log.iter()
            .position(|e| e == entry)
            .unwrap_or_else(|| panic!("{entry} missing from {log:?}"))
    };
    for pair in hosts.windows(2) {
        assert!(
            at(&format!(r"list \\{}\files", pair[0])) < at(&format!("shares {}", pair[1])),
            "{log:?}"
        );
    }
}

/// Two servers with the same SYSVOL, a share with a matching directory and
/// file, and a share that cannot be listed.
fn shares_with_permissions() -> (MemoryBackend, ScanPlan) {
    let mut backend = MemoryBackend::default();
    let hosts = ["one.example.test", "two.example.test"];
    for host in hosts {
        let root = Target::smb(host, "SYSVOL", "").unwrap();
        backend.directory(root.clone(), Vec::new());
        backend
            .permissions
            .insert(root, Permissions::Of("S-1-5-18"));
    }
    let root = Target::smb(hosts[0], "files", "").unwrap();
    let directory = root.join("secrets").unwrap();
    let file = directory.join("match.txt").unwrap();
    backend.directory(root.clone(), vec![directory.clone()]);
    backend.directory(directory.clone(), vec![file.clone()]);
    backend.file(file.clone(), b"fixture".to_vec());
    for (target, owner) in [(root, "S-1-5-1"), (directory, "S-1-5-2"), (file, "S-1-5-3")] {
        backend.permissions.insert(target, Permissions::Of(owner));
    }
    let closed = Target::smb(hosts[0], "closed", "").unwrap();
    backend.directory(closed.clone(), Vec::new());
    backend.nodes.get_mut(&closed).unwrap().denied = true;
    let share = |host: &str, name: &str| Share {
        host: host.into(),
        name: name.into(),
        remark: format!("{name} remark"),
        kind: 0,
    };
    backend.shares.insert(
        hosts[0].into(),
        ["SYSVOL", "files", "closed"]
            .map(|name| share(hosts[0], name))
            .into(),
    );
    backend
        .shares
        .insert(hosts[1].into(), vec![share(hosts[1], "SYSVOL")]);
    let plan = ScanPlan {
        hosts: hosts.map(String::from).into(),
        ..ScanPlan::default()
    };
    (backend, plan)
}

fn secret_rules() -> RuleSet {
    RuleSet::from_toml(
        "[[ClassifierRules]]\nRuleName = 'Directory'\nEnumerationScope = 'DirectoryEnumeration'\nMatchLocation = 'FilePath'\nWordListType = 'Regex'\nWordList = ['secrets$']\nTriage = 'Red'\n\
         [[ClassifierRules]]\nRuleName = 'First'\nMatchLocation = 'FileName'\nWordListType = 'Regex'\nWordList = ['\\.txt$']\nTriage = 'Red'\n\
         [[ClassifierRules]]\nRuleName = 'Second'\nMatchLocation = 'FileName'\nWordListType = 'Regex'\nWordList = ['^match']\nTriage = 'Green'\n",
    )
    .unwrap()
}

async fn events_of(
    backend: Arc<MemoryBackend>,
    config: ScanConfig,
    plan: ScanPlan,
) -> Vec<ScanEvent> {
    let scanner = scanner(config)
        .with_rules(secret_rules())
        .with_backend(backend);
    let mut events = Vec::new();
    timeout(
        DEADLINE,
        scanner.scan_plan(plan, CancellationToken::new(), |event| events.push(event)),
    )
    .await
    .expect("scan exceeded 10 seconds")
    .expect("scan failed");
    events
}

fn collecting_security() -> ScanConfig {
    ScanConfig {
        collect_security: true,
        ..tiny_queues()
    }
}

#[tokio::test]
async fn shares_and_findings_carry_their_owner() {
    let (backend, plan) = shares_with_permissions();
    let backend = Arc::new(backend);
    let events = events_of(backend.clone(), collecting_security(), plan).await;
    let owned = |owner| SecurityRead::Read(owned_by(owner));

    let mut shares: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ScanEvent::ShareRecord(share) => Some(share),
            _ => None,
        })
        .collect();
    shares.sort_by_key(|share| (&share.host, &share.share));
    let seen: Vec<_> = shares
        .iter()
        .map(|s| {
            (
                &s.host[..3],
                s.share.as_str(),
                s.listable,
                s.security.clone(),
            )
        })
        .collect();
    let denied = SecurityRead::Missing {
        reason: "fixture denied".into(),
    };
    assert_eq!(
        seen,
        [
            ("one", "SYSVOL", true, owned("S-1-5-18")),
            ("one", "closed", false, denied),
            ("one", "files", true, owned("S-1-5-1")),
            // The second SYSVOL is a replica: recorded, not scanned again.
            ("two", "SYSVOL", true, owned("S-1-5-18")),
        ]
    );
    assert_eq!(shares[2].remark.as_deref(), Some("files remark"));

    let found: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ScanEvent::Directory(d) => Some((d.rule.rule_name.as_str(), d.security.clone())),
            ScanEvent::Finding(f) => Some((f.rule.rule_name.as_str(), f.security.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        found,
        [
            ("Directory", Some(owned("S-1-5-2"))),
            ("First", Some(owned("S-1-5-3"))),
            ("Second", Some(owned("S-1-5-3"))),
        ]
    );
    // One read each: three listable shares, the directory, and the file with
    // its two findings.
    assert_eq!(backend.permission_reads.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn a_share_given_as_a_path_is_recorded_too() {
    let (backend, _) = shares_with_permissions();
    let targets = ["", "secrets"]
        .map(|path| Target::smb("one.example.test", "files", path).unwrap())
        .into();
    let plan = ScanPlan {
        targets,
        ..ScanPlan::default()
    };
    let events = events_of(Arc::new(backend), collecting_security(), plan).await;
    let shares: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            ScanEvent::ShareRecord(share) => Some(share),
            _ => None,
        })
        .collect();
    let [
        ShareRecord {
            share,
            remark: None,
            listable: true,
            security,
            ..
        },
    ] = shares[..]
    else {
        panic!("{shares:?}");
    };
    assert_eq!(share, "files");
    assert_eq!(security, &SecurityRead::Read(owned_by("S-1-5-1")));
}

#[tokio::test]
async fn failed_permission_reads_lose_no_finding_and_are_no_issue() {
    let mut backend = MemoryBackend::default();
    let root = remote("");
    let cases = [
        ("denied.txt", None, "fixture denied"),
        (
            "hangs.txt",
            Some(Permissions::Hang),
            "reading permissions timed out",
        ),
        (
            "panics.txt",
            Some(Permissions::Panic),
            "reading permissions panicked: fixture panic",
        ),
    ];
    let mut children = Vec::new();
    for (name, permissions, _) in &cases {
        let file = root.join(name).unwrap();
        backend.file(file.clone(), b"fixture".to_vec());
        if let Some(permissions) = permissions {
            backend
                .permissions
                .insert(file.clone(), permissions.clone());
        }
        children.push(file);
    }
    backend.directory(root.clone(), children);
    let config = ScanConfig {
        // The read that hangs may take half of the operation's time.
        operation_timeout_secs: 2,
        ..collecting_security()
    };
    let scanner = scanner(config).with_backend(Arc::new(backend));
    let report = scan_ok(&scanner, vec![root]).await;
    let found: Vec<_> = report
        .findings
        .iter()
        .map(|f| (f.path.file_name(), f.security.clone()))
        .collect();
    let expected = cases.map(|(name, _, reason)| {
        let reason = reason.into();
        (name.to_string(), Some(SecurityRead::Missing { reason }))
    });
    assert_eq!(found, expected);
}

#[tokio::test]
async fn permissions_are_not_read_unless_asked_for() {
    let (backend, plan) = shares_with_permissions();
    let backend = Arc::new(backend);
    let events = events_of(backend.clone(), tiny_queues(), plan).await;
    assert!(backend.permission_reads.lock().unwrap().is_empty());
    let wire = serde_json::to_string(&events).unwrap();
    assert!(wire.contains(r#""event":"finding""#) && wire.contains(r#""event":"directory""#));
    assert!(
        !wire.contains("security") && !wire.contains("share_record"),
        "{wire}"
    );
}

#[tokio::test]
async fn a_share_whose_listing_hangs_is_recorded() {
    let (mut backend, _) = shares_with_permissions();
    let host = "one.example.test";
    let slow = Target::smb(host, "files", "").unwrap();
    backend.nodes.get_mut(&slow).unwrap().blocked = true;
    let plan = ScanPlan {
        hosts: vec![host.into()],
        ..ScanPlan::default()
    };
    let config = ScanConfig {
        operation_timeout_secs: 1,
        ..collecting_security()
    };
    let events = events_of(Arc::new(backend), config, plan).await;
    let record = events
        .iter()
        .find_map(|event| match event {
            ScanEvent::ShareRecord(share) if share.share == "files" => Some(share),
            _ => None,
        })
        .expect("a record of the share");
    assert!(!record.listable);
    assert!(
        matches!(&record.security, SecurityRead::Missing { reason } if reason.contains("timed out")),
        "{record:?}"
    );
}
