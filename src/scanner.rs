//! Scan orchestration with bounded concurrency, cancellation, and structured events.
//!
//! Only the coordinator owns pending queues. A worker returns its children in
//! its result and never waits to submit work to its own queue. Completion is
//! exactly “no pending work and no in-flight work”, not a timer or idle counter.

use crate::{
    activity::{Activity, Queued},
    backend::{Backend, Entry, EntryKind, Share, Target, local::LocalBackend},
    config::ScanConfig,
    error::{Error, Result},
    queue::PendingQueue,
    rules::{EvalConfig, FileContext, RuleError, RuleMatch, RuleSet, Triage},
    sccm,
    security::SecurityRead,
};
use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    any::Any,
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio_util::sync::CancellationToken;

/// Files up to this size that do not invoke `CheckForKeys` (KDF/PKCS#12) or
/// backtracking regexes are classified inline without a `spawn_blocking` hop.
const INLINE_CONTENT_THRESHOLD: usize = 32 * 1024;

/// The longest a finding waits for its owner and access list.
const SECURITY_READ_LIMIT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: Target,
    pub physical_path: Option<Target>,
    pub size: u64,
    #[serde(with = "crate::backend::system_time")]
    pub modified: Option<SystemTime>,
    pub readable: bool,
    pub rule: RuleMatch,
    pub copied_to: Option<PathBuf>,
    /// The file's owner and access list; `None` unless
    /// [`ScanConfig::collect_security`] is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityRead>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareFinding {
    pub path: Target,
    pub remark: String,
    pub listable: bool,
    pub triage: Triage,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryFinding {
    pub path: Target,
    pub rule: RuleMatch,
    /// As [`Finding::security`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityRead>,
}
/// A share the scan visited, whether or not it is a finding. Streamed only,
/// never kept in the [`ScanReport`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareRecord {
    pub host: String,
    pub share: String,
    /// `None` when the scan was given the share's path, so did not read it
    /// from the host's share list.
    pub remark: Option<String>,
    /// False when listing the share's root failed.
    pub listable: bool,
    /// The owner and access list of the share's root directory. The share's
    /// own permissions, which can only narrow them, are not read.
    pub security: SecurityRead,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanIssue {
    pub path: Option<Target>,
    pub operation: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStatistics {
    pub hosts: u64,
    pub shares: u64,
    pub directories: u64,
    pub files: u64,
    pub bytes_read: u64,
    pub findings: u64,
    pub errors: u64,
    pub skipped: u64,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}
impl ScanStatistics {
    fn add(&mut self, other: &Self) {
        self.hosts += other.hosts;
        self.shares += other.shares;
        self.directories += other.directories;
        self.files += other.files;
        self.bytes_read += other.bytes_read;
        self.skipped += other.skipped;
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum ScanEvent {
    Finding(Finding),
    Share(ShareFinding),
    /// Only with [`ScanConfig::collect_security`].
    ShareRecord(ShareRecord),
    Directory(DirectoryFinding),
    Error(ScanIssue),
    Progress(ScanStatistics),
    Finished(ScanStatistics),
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {
    pub statistics: ScanStatistics,
    pub findings: Vec<Finding>,
    pub shares: Vec<ShareFinding>,
    pub errors: Vec<ScanIssue>,
}

/// Explicit targets and optional host share discovery. DFS aliases map physical
/// UNC paths to namespace paths and are used to avoid scanning replicas twice.
#[derive(Debug, Clone, Default)]
pub struct ScanPlan {
    pub targets: Vec<Target>,
    pub hosts: Vec<String>,
    pub dfs_aliases: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct Scanner {
    config: ScanConfig,
    rules: Arc<RuleSet>,
    backend: Arc<dyn Backend>,
    activity: Arc<Activity>,
}
impl Scanner {
    pub fn new(config: ScanConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            rules: Arc::new(RuleSet::bundled().map_err(|e| Error::Rule(e.to_string()))?),
            backend: Arc::new(LocalBackend),
            activity: Activity::new(),
        })
    }
    pub fn with_backend(mut self, backend: Arc<dyn Backend>) -> Self {
        self.backend = backend;
        self
    }
    /// Report what the scan is doing to `activity` (see [`Activity`]).
    pub fn with_activity(mut self, activity: Arc<Activity>) -> Self {
        self.activity = activity;
        self
    }
    pub fn with_rules(mut self, rules: RuleSet) -> Self {
        self.rules = Arc::new(rules);
        self
    }
    pub fn config(&self) -> &ScanConfig {
        &self.config
    }
    pub async fn scan(&self, targets: Vec<Target>) -> Result<ScanReport> {
        self.scan_with_cancel(targets, CancellationToken::new(), |_| {})
            .await
    }
    pub async fn scan_with_cancel<F>(
        &self,
        targets: Vec<Target>,
        cancel: CancellationToken,
        callback: F,
    ) -> Result<ScanReport>
    where
        F: FnMut(ScanEvent) + Send,
    {
        self.scan_plan(
            ScanPlan {
                targets,
                ..Default::default()
            },
            cancel,
            callback,
        )
        .await
    }

    pub async fn scan_plan<F>(
        &self,
        plan: ScanPlan,
        cancel: CancellationToken,
        mut callback: F,
    ) -> Result<ScanReport>
    where
        F: FnMut(ScanEvent) + Send,
    {
        self.config.validate()?;
        self.activity.phase("scanning");
        let started = Instant::now();
        let mut report = ScanReport::default();
        if cancel.is_cancelled() {
            report.statistics.cancelled = true;
            callback(ScanEvent::Finished(report.statistics.clone()));
            return Ok(report);
        }
        let copy_root = if self.config.snaffle {
            let base = self.config.snaffle_path.as_ref().ok_or_else(|| {
                Error::Config("SnafflePath required when Snaffle is enabled".into())
            })?;
            tokio::fs::create_dir_all(base).await?;
            Some(
                tempfile::Builder::new()
                    .prefix("rustsnaff-")
                    .tempdir_in(tokio::fs::canonicalize(base).await?)?
                    .keep(),
            )
        } else {
            None
        };
        let exclude_copy = if let Some(base) = self
            .config
            .snaffle_path
            .as_ref()
            .filter(|_| self.config.snaffle)
        {
            Some(tokio::fs::canonicalize(base).await?)
        } else {
            None
        };
        let excluded_paths = self
            .config
            .excluded_paths
            .iter()
            .map(|path| normalize_local(path))
            .collect::<Result<Vec<_>>>()?;
        let cpu_count = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(self.config.max_threads);
        let fast_metadata = self.rules.is_fast_metadata();
        let context = Arc::new(WorkerContext {
            config: self.config.clone(),
            rules: self.rules.clone(),
            backend: self.backend.clone(),
            copy_root,
            exclude_copy,
            excluded_paths,
            cancel: cancel.clone(),
            classifiers: Arc::new(tokio::sync::Semaphore::new(cpu_count)),
            activity: self.activity.clone(),
        });
        let disk = self.config.max_pending_disk_bytes;
        // One queue per stage, plus hosts still to enumerate (`HOST_QUEUE`),
        // which the share stage takes only when no share is waiting.
        let mut queues = [
            PendingQueue::new(self.config.max_share_queue, disk),
            PendingQueue::new(self.config.max_tree_queue, disk),
            PendingQueue::new(self.config.max_file_queue, disk),
            PendingQueue::new(self.config.max_share_queue, disk),
        ];
        let mut seen = Seen::default();
        let mut host_work = HostWork::default();
        for host in plan.hosts {
            enqueue(&mut queues, &mut seen, &mut host_work, Work::Host { host })?;
        }
        for mut target in plan.targets {
            if let Target::Local(path) = &target {
                // Canonicalize the parent only: following a root symlink would
                // defeat the explicit no-symlink traversal policy.
                let absolute = normalize_local(path)?;
                target = Target::Local(absolute);
            }
            enqueue(
                &mut queues,
                &mut seen,
                &mut host_work,
                Work::Inspect {
                    target,
                    depth: 0,
                    library: None,
                    logical: None,
                },
            )?;
        }
        let mut tasks = FuturesUnordered::new();
        let mut active = [0usize; 3];
        let caps = [
            self.config.share_threads,
            self.config.tree_threads,
            self.config.file_threads,
        ]
        .map(|n| {
            if n == 0 {
                self.config.max_threads
            } else {
                n.min(self.config.max_threads)
            }
        });
        let mut next_stage = 0;
        let mut replicas = HashSet::new();
        let mut progress =
            tokio::time::interval(Duration::from_secs(self.config.progress_interval_secs));
        progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        progress.tick().await;
        let op_duration = Duration::from_secs(self.config.operation_timeout_secs);
        loop {
            while tasks.len() < self.config.max_threads && !cancel.is_cancelled() {
                let mut selected = None;
                for offset in 0..3 {
                    let stage = (next_stage + offset) % 3;
                    let waiting =
                        !queues[stage].is_empty() || (stage == 0 && !queues[HOST_QUEUE].is_empty());
                    if active[stage] < caps[stage] && waiting {
                        selected = Some(stage);
                        break;
                    }
                }
                let Some(stage) = selected else {
                    break;
                };
                next_stage = (stage + 1) % 3;
                // A host's shares are listed before the next host is enumerated,
                // while its connection is fresh. Taking hosts first would list
                // every share only after the whole domain was enumerated, by
                // when servers have closed the idle connections.
                let queue = if stage == 0 && queues[0].is_empty() {
                    HOST_QUEUE
                } else {
                    stage
                };
                let work = queues[queue].pop()?.expect("nonempty coordinator queue");
                active[stage] += 1;
                tasks.push(run_work(context.clone(), work, op_duration));
            }
            if cancel.is_cancelled() {
                report.statistics.cancelled = true;
                break;
            }
            if tasks.is_empty() {
                debug_assert!(queues.iter().all(PendingQueue::is_empty));
                break;
            }
            self.activity.queued(Queued {
                shares: queues[0].len() as u64,
                directories: queues[1].len() as u64,
                files: queues[2].len() as u64,
                hosts: queues[HOST_QUEUE].len() as u64,
            });
            self.activity.coordinator("waiting for operations");
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    report.statistics.cancelled = true;
                    break;
                },
                completed = tasks.next() => {
                    let (work, result) = completed.expect("nonempty in-flight set");
                    self.activity.coordinator("taking an operation's result");
                    active[work.stage()] -= 1;
                    match result {
                        Err(error) => {
                            if self.config.collect_security
                                && let Work::OpenShare { share, .. } = &work
                            {
                                callback(unlisted(share, &error));
                            }
                            emit(
                                &mut report,
                                &mut callback,
                                ScanEvent::Error(ScanIssue {
                                    path: work.target().cloned(),
                                    operation: work.label(),
                                    message: error.to_string(),
                                }),
                                self.config.collect_findings,
                            )
                        }
                        Ok(mut output) => {
                            report.statistics.add(&output.statistics);
                            if let Some(replica) = output.replica.take()
                                && !replicas.insert(replica)
                            {
                                report.statistics.skipped += 1;
                                // The replica is not scanned again, but the
                                // share was visited all the same.
                                for event in output.events {
                                    if matches!(event, ScanEvent::ShareRecord(_)) {
                                        callback(event);
                                    }
                                }
                                host_work.finish(&work, &context).await;
                                continue;
                            }
                            for event in output.events {
                                emit(&mut report, &mut callback, event, self.config.collect_findings);
                            }
                            for share in output.shares {
                                let unwanted = !share.is_disk()
                                    || ["ipc$", "print$"].iter().any(|x| share.name.eq_ignore_ascii_case(x))
                                    || (share.name.eq_ignore_ascii_case("sysvol") && !self.config.scan_sysvol)
                                    || (share.name.eq_ignore_ascii_case("netlogon") && !self.config.scan_netlogon);
                                if unwanted {
                                    report.statistics.skipped += 1;
                                    continue;
                                }
                                let target = share.target();
                                let alias = plan.dfs_aliases.get(&target.to_string().to_lowercase()).cloned();
                                enqueue(&mut queues, &mut seen, &mut host_work, Work::OpenShare { share, alias })?;
                            }
                            if !output.children.is_empty() {
                                let inline_cfg = fast_metadata.then(|| context.eval_config(None));
                                for child in output.children {
                                    if let Some(cfg) = inline_cfg
                                        && let Work::File { ref entry, ref logical } = child
                                    {
                                        if !seen.insert(&child.key()) {
                                            continue;
                                        }
                                        if let Target::Local(path) = &entry.target
                                            && context
                                                .excluded_paths
                                                .iter()
                                                .any(|excluded| path.starts_with(excluded))
                                        {
                                            report.statistics.skipped += 1;
                                            continue;
                                        }
                                        let target = logical.as_ref().unwrap_or(&entry.target);
                                        let path_cow = target.as_display_cow();
                                        match context.rules.evaluate_file_with_config(
                                            FileContext {
                                                path: &path_cow,
                                                size: entry.len,
                                            },
                                            None,
                                            cfg,
                                        ) {
                                            Ok(ev) if ev.discarded => {
                                                report.statistics.files += 1;
                                                report.statistics.skipped += 1;
                                                continue;
                                            }
                                            Ok(ev) if !ev.needs_content && ev.matches.is_empty() => {
                                                report.statistics.files += 1;
                                                continue;
                                            }
                                            Ok(_) => {
                                                host_work.add(&child);
                                                queues[2].push(child)?;
                                                continue;
                                            }
                                            Err(RuleError::Cancelled) => {
                                                report.statistics.cancelled = true;
                                                break;
                                            }
                                            Err(e) => {
                                                emit(
                                                    &mut report,
                                                    &mut callback,
                                                    ScanEvent::Error(ScanIssue {
                                                        path: Some(entry.target.clone()),
                                                        operation: child.label(),
                                                        message: Error::Rule(e.to_string()).to_string(),
                                                    }),
                                                    self.config.collect_findings,
                                                );
                                                continue;
                                            }
                                        }
                                    }
                                    enqueue(&mut queues, &mut seen, &mut host_work, child)?;
                                }
                            }
                        }
                    }
                    // Only now, with the work's children queued and counted.
                    host_work.finish(&work, &context).await;
                },
                _ = progress.tick() => {
                    report.statistics.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    callback(ScanEvent::Progress(report.statistics.clone()));
                }
            }
        }
        // Dropping futures cancels network waits. Bounded CPU work checks the
        // cancellation token and deadline between rules and KDF operations.
        drop(tasks);
        self.activity.coordinator("finished");
        self.activity.phase("finished");
        report.statistics.elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        callback(ScanEvent::Finished(report.statistics.clone()));
        Ok(report)
    }
}

/// Run one operation within its time limit. Every operation runs in the
/// coordinator's own task, so a panic is caught here: it becomes the
/// operation's error instead of ending the scan.
async fn run_work(
    context: Arc<WorkerContext>,
    work: Work,
    duration: Duration,
) -> (Work, Result<WorkOutput>) {
    let operation = AssertUnwindSafe(execute(&context, &work)).catch_unwind();
    let result = match context
        .activity
        .track(work.label(), tokio::time::timeout(duration, operation))
        .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(panic)) => Err(Error::Panicked(format!(
            "{} panicked: {}",
            work.label(),
            panic_message(panic.as_ref())
        ))),
        Err(_) => Err(Error::Timeout(work.label())),
    };
    (work, result)
}

/// The record of a share whose root could not be listed.
fn unlisted(share: &Share, error: &Error) -> ScanEvent {
    ScanEvent::ShareRecord(ShareRecord {
        host: share.host.clone(),
        share: share.name.clone(),
        remark: Some(share.remark.clone()),
        listable: false,
        security: SecurityRead::Missing {
            reason: error.to_string(),
        },
    })
}

fn panic_message(panic: &(dyn Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message")
}

fn normalize_local(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name())
        && let Ok(parent) = std::fs::canonicalize(parent)
    {
        return Ok(parent.join(name));
    }
    Ok(absolute)
}

fn emit<F: FnMut(ScanEvent)>(
    report: &mut ScanReport,
    callback: &mut F,
    event: ScanEvent,
    collect: bool,
) {
    match &event {
        ScanEvent::Finding(v) => {
            report.statistics.findings += 1;
            if collect {
                report.findings.push(v.clone());
            }
        }
        ScanEvent::Share(v) if collect => {
            report.shares.push(v.clone());
        }
        ScanEvent::Error(v) => {
            report.statistics.errors += 1;
            if collect {
                report.errors.push(v.clone());
            }
        }
        _ => {}
    }
    callback(event)
}

/// Compact lossless deduplication key for `Target` (avoids hex-encoding and
/// string formatting on every discovered file and directory).
#[derive(PartialEq, Eq, Hash)]
enum TargetKey {
    #[cfg(unix)]
    LocalUnix(Box<[u8]>),
    #[cfg(windows)]
    LocalWindows(Box<[u16]>),
    #[cfg(not(any(unix, windows)))]
    LocalOther(Box<str>),
    Smb {
        host: Box<str>,
        share: Box<str>,
        path: Box<str>,
    },
}

impl TargetKey {
    fn from_target(target: &Target) -> Self {
        match target {
            Target::Local(path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    Self::LocalUnix(path.as_os_str().as_bytes().into())
                }
                #[cfg(windows)]
                {
                    use std::os::windows::ffi::OsStrExt;
                    let mut units = Vec::new();
                    for scalar in char::decode_utf16(path.as_os_str().encode_wide()) {
                        match scalar {
                            Ok('/') | Ok('\\') => units.push(b'\\' as u16),
                            Ok(ch) => {
                                for lower in ch.to_lowercase() {
                                    let mut buffer = [0u16; 2];
                                    units.extend_from_slice(lower.encode_utf16(&mut buffer));
                                }
                            }
                            Err(surrogate) => units.push(surrogate.unpaired_surrogate()),
                        }
                    }
                    Self::LocalWindows(units.into_boxed_slice())
                }
                #[cfg(not(any(unix, windows)))]
                {
                    Self::LocalOther(path.display().to_string().into_boxed_str())
                }
            }
            Target::Smb { host, share, path } => Self::Smb {
                host: host.to_lowercase().into_boxed_str(),
                share: share.to_lowercase().into_boxed_str(),
                path: path.to_lowercase().into_boxed_str(),
            },
        }
    }
}

/// The work a scan has already taken on, so that nothing is done twice.
///
/// It keeps a 128-bit hash of each key, not the key: it has an entry for every
/// file in the scan, a domain's shares hold tens of millions, and their paths
/// took about 500 bytes each. The hashes are two independently keyed 64-bit
/// ones. Among a billion files, the chance that any two collide (and one is
/// missed) is below 1 in 10^20.
#[derive(Default)]
struct Seen {
    hashes: HashSet<[u64; 2]>,
    hashers: [RandomState; 2],
}

impl Seen {
    /// Whether `key` is new.
    fn insert(&mut self, key: &WorkKey) -> bool {
        let hash = self.hashers.each_ref().map(|hasher| hasher.hash_one(key));
        self.hashes.insert(hash)
    }
}

#[derive(PartialEq, Eq, Hash)]
enum WorkKey {
    Host(Box<str>),
    OpenShare(TargetKey),
    Inspect(TargetKey, Option<TargetKey>),
    Directory(TargetKey),
    File(TargetKey, Option<TargetKey>),
    SccmMetadata(TargetKey),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Work {
    Host {
        host: String,
    },
    OpenShare {
        share: Share,
        alias: Option<String>,
    },
    Inspect {
        target: Target,
        depth: usize,
        library: Option<Target>,
        logical: Option<Target>,
    },
    Directory {
        entry: Entry,
        depth: usize,
        library: Option<Target>,
    },
    File {
        entry: Entry,
        logical: Option<Target>,
    },
    SccmMetadata {
        entry: Entry,
        library: Target,
        depth: usize,
    },
}
/// The coordinator's queue of hosts still to enumerate; their work runs in the
/// share stage (0).
const HOST_QUEUE: usize = 3;

impl Work {
    /// The stage whose thread cap the work counts against.
    fn stage(&self) -> usize {
        match self {
            Self::Host { .. } | Self::OpenShare { .. } => 0,
            Self::Inspect { .. } | Self::Directory { .. } => 1,
            _ => 2,
        }
    }
    /// The coordinator queue the work waits in.
    fn queue(&self) -> usize {
        match self {
            Self::Host { .. } => HOST_QUEUE,
            _ => self.stage(),
        }
    }
    fn target(&self) -> Option<&Target> {
        match self {
            Self::Inspect { target, .. } => Some(target),
            Self::Directory { entry, .. }
            | Self::File { entry, .. }
            | Self::SccmMetadata { entry, .. } => Some(&entry.target),
            _ => None,
        }
    }
    /// The SMB host whose connection this work uses.
    fn smb_host(&self) -> Option<&str> {
        match self {
            Self::Host { host } => Some(host),
            Self::OpenShare { share, .. } => Some(&share.host),
            _ => match self.target()? {
                Target::Smb { host, .. } => Some(host),
                Target::Local(_) => None,
            },
        }
    }
    fn label(&self) -> String {
        match self {
            Self::Host { host } => format!("enumerate shares on {host}"),
            Self::OpenShare { share, .. } => format!("list {}", share.target()),
            Self::Inspect { target, .. } => format!("stat {target}"),
            Self::Directory { entry, .. } => format!("list {}", entry.target),
            Self::File { entry, .. } => format!("scan {}", entry.target),
            Self::SccmMetadata { entry, .. } => format!("resolve SCCM {}", entry.target),
        }
    }
    fn key(&self) -> WorkKey {
        match self {
            Self::Host { host } => WorkKey::Host(host.to_lowercase().into_boxed_str()),
            Self::OpenShare { share, .. } => WorkKey::OpenShare(TargetKey::Smb {
                host: share.host.to_lowercase().into_boxed_str(),
                share: share.name.to_lowercase().into_boxed_str(),
                path: Box::from(""),
            }),
            Self::Inspect {
                target, logical, ..
            } => WorkKey::Inspect(
                TargetKey::from_target(target),
                logical.as_ref().map(TargetKey::from_target),
            ),
            Self::File { entry, logical } => WorkKey::File(
                TargetKey::from_target(&entry.target),
                logical.as_ref().map(TargetKey::from_target),
            ),
            Self::Directory { entry, .. } => {
                WorkKey::Directory(TargetKey::from_target(&entry.target))
            }
            Self::SccmMetadata { entry, .. } => {
                WorkKey::SccmMetadata(TargetKey::from_target(&entry.target))
            }
        }
    }
}
fn enqueue(
    queues: &mut [PendingQueue<Work>; 4],
    seen: &mut Seen,
    host_work: &mut HostWork,
    work: Work,
) -> Result<()> {
    if seen.insert(&work.key()) {
        host_work.add(&work);
        queues[work.queue()].push(work)?;
    }
    Ok(())
}

/// Queued and running work per SMB host (lowercase), so the backend can close
/// a host's connection as soon as the scan has nothing more for it. A scan of
/// a domain would otherwise hold a connection to every host until it ends.
#[derive(Default)]
struct HostWork(HashMap<String, usize>);
impl HostWork {
    fn add(&mut self, work: &Work) {
        let Some(host) = work.smb_host() else {
            return;
        };
        let host = host_key(host);
        match self.0.get_mut(host.as_ref()) {
            Some(count) => *count += 1,
            None => {
                self.0.insert(host.into_owned(), 1);
            }
        }
    }
    /// `work` has finished and its children are queued: release its host if
    /// that was the host's last work.
    async fn finish(&mut self, work: &Work, context: &WorkerContext) {
        let Some(host) = work.smb_host() else {
            return;
        };
        let host = host_key(host);
        let Some(count) = self.0.get_mut(host.as_ref()) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            self.0.remove(host.as_ref());
            context
                .activity
                .coordinator(format!("closing the connection to {host}"));
            context.backend.release(&host).await;
        }
    }
}

/// Host names compare case-insensitively. Most are lowercase ASCII already.
fn host_key(host: &str) -> Cow<'_, str> {
    if host
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_uppercase())
    {
        Cow::Owned(host.to_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}
#[derive(Default)]
struct WorkOutput {
    children: Vec<Work>,
    shares: Vec<Share>,
    events: Vec<ScanEvent>,
    statistics: ScanStatistics,
    replica: Option<String>,
}
struct WorkerContext {
    config: ScanConfig,
    rules: Arc<RuleSet>,
    backend: Arc<dyn Backend>,
    copy_root: Option<PathBuf>,
    exclude_copy: Option<PathBuf>,
    excluded_paths: Vec<PathBuf>,
    cancel: CancellationToken,
    classifiers: Arc<tokio::sync::Semaphore>,
    activity: Arc<Activity>,
}
impl WorkerContext {
    #[inline]
    fn eval_config(&self, deadline: Option<Instant>) -> EvalConfig<'_> {
        EvalConfig {
            interest_level: self.config.interest_level,
            max_content_size: self.config.max_size_to_grep,
            context_bytes: self.config.match_context_bytes,
            cert_passwords: &self.config.cert_passwords,
            cancellation: Some(&self.cancel),
            deadline,
        }
    }

    #[inline]
    fn operation_deadline(&self) -> Option<Instant> {
        Instant::now().checked_add(Duration::from_secs(self.config.operation_timeout_secs))
    }

    /// The owner and access list of `target`, if the scan collects them. A read
    /// that fails, hangs or panics ends in the reason, and soon enough for the
    /// operation to report its findings before its `deadline`.
    async fn security(&self, target: &Target, deadline: Option<Instant>) -> Option<SecurityRead> {
        if !self.config.collect_security {
            return None;
        }
        crate::activity::step("reading permissions");
        let limit = deadline.map_or(SECURITY_READ_LIMIT, |deadline| {
            let left = deadline.saturating_duration_since(Instant::now());
            SECURITY_READ_LIMIT.min(left / 2)
        });
        let read = AssertUnwindSafe(self.backend.security(target)).catch_unwind();
        let reason = match tokio::time::timeout(limit, read).await {
            Ok(Ok(Ok(security))) => return Some(SecurityRead::Read(security)),
            Ok(Ok(Err(error))) => error.to_string(),
            Ok(Err(panic)) => format!("reading permissions panicked: {}", panic_message(&*panic)),
            Err(_) => "reading permissions timed out".into(),
        };
        Some(SecurityRead::Missing { reason })
    }
}
fn add_entry(
    out: &mut WorkOutput,
    entry: Entry,
    depth: usize,
    library: Option<Target>,
    logical: Option<Target>,
) {
    match entry.kind {
        EntryKind::Directory => out.children.push(Work::Directory {
            entry,
            depth,
            library,
        }),
        EntryKind::File => {
            if let Some(library) = library {
                out.children.push(Work::SccmMetadata {
                    entry,
                    library,
                    depth,
                })
            } else {
                out.children.push(Work::File { entry, logical })
            }
        }
        _ => out.statistics.skipped += 1,
    }
}
async fn execute(ctx: &Arc<WorkerContext>, work: &Work) -> Result<WorkOutput> {
    let mut out = WorkOutput::default();
    if let Some(Target::Local(path)) = work.target()
        && ctx
            .excluded_paths
            .iter()
            .any(|excluded| path.starts_with(excluded))
    {
        out.statistics.skipped = 1;
        return Ok(out);
    }
    match work {
        Work::Host { host } => {
            out.statistics.hosts = 1;
            out.shares = ctx.backend.shares(host).await?;
        }
        Work::OpenShare { share, alias } => {
            out.statistics.shares = 1;
            let target = share.target();
            let replica = ["sysvol", "netlogon"]
                .iter()
                .find(|name| share.name.eq_ignore_ascii_case(name))
                .map(|s| s.to_string());
            let deadline = ctx.operation_deadline();
            let eval_cfg = ctx.eval_config(deadline);
            let target_str = target.as_display_cow();
            let evaluation = ctx
                .rules
                .evaluate_share_with_config(&target_str, eval_cfg)
                .map_err(|e| Error::Rule(e.to_string()))?;
            if evaluation.discarded && replica.is_none() {
                out.statistics.skipped += 1;
                return Ok(out);
            }
            match ctx.backend.list_dir(&target).await {
                Ok(listing) => {
                    for issue in listing.issues {
                        out.events.push(ScanEvent::Error(ScanIssue {
                            path: Some(issue.target),
                            operation: "list share entry".into(),
                            message: issue.message,
                        }));
                    }
                    out.replica = replica
                        .or_else(|| alias.as_ref().map(|v| format!("dfs:{}", v.to_lowercase())));
                    let triage = evaluation
                        .matches
                        .first()
                        .map(|m| m.triage)
                        .unwrap_or(Triage::Green);
                    out.events.push(ScanEvent::Share(ShareFinding {
                        path: target.clone(),
                        remark: share.remark.clone(),
                        listable: true,
                        triage,
                    }));
                    if let Some(security) = ctx.security(&target, deadline).await {
                        out.events.push(ScanEvent::ShareRecord(ShareRecord {
                            host: share.host.clone(),
                            share: share.name.clone(),
                            remark: Some(share.remark.clone()),
                            listable: true,
                            security,
                        }));
                    }
                    if ctx.config.scan_found_shares {
                        if sccm::is_content_library(&target) {
                            out.children.push(Work::Inspect {
                                target: sccm::data_library_root(&target).unwrap(),
                                depth: 0,
                                library: Some(target),
                                logical: None,
                            });
                        } else {
                            out.statistics.directories = 1;
                            out.children.reserve(listing.entries.len());
                            for entry in listing.entries {
                                add_entry(&mut out, entry, 1, None, None);
                            }
                        }
                    }
                }
                Err(e) => {
                    if ctx.config.log_denied_shares {
                        out.events.push(ScanEvent::Share(ShareFinding {
                            path: target.clone(),
                            remark: share.remark.clone(),
                            listable: false,
                            triage: Triage::Gray,
                        }));
                    }
                    if ctx.config.collect_security {
                        out.events.push(unlisted(share, &e));
                    }
                    out.events.push(ScanEvent::Error(ScanIssue {
                        path: Some(target),
                        operation: "list share".into(),
                        message: e.to_string(),
                    }));
                }
            }
        }
        Work::Inspect {
            target,
            depth,
            library,
            logical,
        } => {
            let entry = ctx.backend.metadata(target).await?;
            add_entry(&mut out, entry, *depth, library.clone(), logical.clone());
        }
        Work::Directory {
            entry,
            depth,
            library,
        } => {
            if ctx.config.max_depth > 0 && *depth > ctx.config.max_depth {
                out.statistics.skipped += 1;
                return Ok(out);
            }
            if let (Some(excluded), Target::Local(path)) = (&ctx.exclude_copy, &entry.target)
                && path.starts_with(excluded)
            {
                out.statistics.skipped += 1;
                return Ok(out);
            }
            let deadline = ctx.operation_deadline();
            let eval_cfg = ctx.eval_config(deadline);
            let dir_str = entry.target.as_display_cow();
            let evaluation = ctx
                .rules
                .evaluate_directory_with_config(&dir_str, eval_cfg)
                .map_err(|e| Error::Rule(e.to_string()))?;
            if evaluation.discarded {
                out.statistics.skipped += 1;
                return Ok(out);
            }
            for rule in evaluation.matches {
                out.events.push(ScanEvent::Directory(DirectoryFinding {
                    path: entry.target.clone(),
                    rule,
                    security: None,
                }));
            }
            if library.is_none() && sccm::is_content_library(&entry.target) {
                out.children.push(Work::Inspect {
                    target: sccm::data_library_root(&entry.target).unwrap(),
                    depth: *depth,
                    library: Some(entry.target.clone()),
                    logical: None,
                });
            } else {
                let listing = ctx.backend.list_dir(&entry.target).await?;
                out.statistics.directories = 1;
                for issue in listing.issues {
                    out.events.push(ScanEvent::Error(ScanIssue {
                        path: Some(issue.target),
                        operation: "list directory entry".into(),
                        message: issue.message,
                    }));
                }
                out.children.reserve(listing.entries.len());
                for entry in listing.entries {
                    add_entry(&mut out, entry, depth + 1, library.clone(), None);
                }
            }
            // After the listing, which matters more if the server is slow.
            let share_root = match &entry.target {
                Target::Smb { host, share, path } if path.is_empty() => Some((host, share)),
                _ => None,
            };
            let found = |event: &ScanEvent| matches!(event, ScanEvent::Directory(_));
            if (share_root.is_some() || out.events.iter().any(found))
                && let Some(security) = ctx.security(&entry.target, deadline).await
            {
                for event in &mut out.events {
                    if let ScanEvent::Directory(finding) = event {
                        finding.security = Some(security.clone());
                    }
                }
                if let Some((host, share)) = share_root {
                    out.events.push(ScanEvent::ShareRecord(ShareRecord {
                        host: host.clone(),
                        share: share.clone(),
                        remark: None,
                        listable: true,
                        security,
                    }));
                }
            }
        }
        Work::SccmMetadata {
            entry,
            library,
            depth,
        } => {
            if !entry.target.file_name_ends_with_ascii_ci(".ini") {
                out.statistics.skipped += 1;
                return Ok(out);
            }
            let bytes = ctx
                .backend
                .read_file(&entry.target, sccm::MAX_METADATA_BYTES)
                .await?;
            out.statistics.bytes_read = bytes.len() as u64;
            if let Some(mapping) =
                sccm::resolve_content_library_entry(library, &entry.target, &bytes)
                    .map_err(|e| Error::Backend(e.to_string()))?
            {
                out.children.push(Work::Inspect {
                    target: mapping.physical,
                    depth: *depth,
                    library: None,
                    logical: Some(mapping.logical),
                });
            }
        }
        Work::File { entry, logical } => scan_file(ctx, entry, logical.as_ref(), &mut out).await?,
    }
    Ok(out)
}

async fn scan_file(
    ctx: &Arc<WorkerContext>,
    entry: &Entry,
    logical: Option<&Target>,
    out: &mut WorkOutput,
) -> Result<()> {
    out.statistics.files = 1;
    let target = logical.unwrap_or(&entry.target);
    let path_cow = target.as_display_cow();
    let deadline = ctx.operation_deadline();
    let eval_cfg = ctx.eval_config(deadline);
    let (mut evaluation, needs_keys) = ctx
        .rules
        .evaluate_file_detailed(
            FileContext {
                path: &path_cow,
                size: entry.len,
            },
            None,
            eval_cfg,
        )
        .map_err(|e| Error::Rule(e.to_string()))?;
    if evaluation.discarded {
        out.statistics.skipped += 1;
        return Ok(());
    }
    let mut content = None;
    if evaluation.needs_content && entry.len <= ctx.config.max_size_to_grep {
        match ctx
            .backend
            .read_file(&entry.target, ctx.config.max_size_to_grep)
            .await
        {
            Ok(bytes) => {
                out.statistics.bytes_read += bytes.len() as u64;
                let heavy = needs_keys
                    || bytes.len() > INLINE_CONTENT_THRESHOLD
                    || ctx.rules.has_fancy_content();
                if heavy {
                    crate::activity::step("waiting for a classifier");
                    let permit = ctx
                        .classifiers
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|e| Error::Backend(e.to_string()))?;
                    crate::activity::step("classifying the content");
                    let ctx_owned = ctx.clone();
                    let path_owned = path_cow.into_owned();
                    let (result, bytes) = tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        let cfg = ctx_owned.eval_config(deadline);
                        let result = ctx_owned.rules.evaluate_file_with_config(
                            FileContext {
                                path: &path_owned,
                                size: bytes.len() as u64,
                            },
                            Some(&bytes),
                            cfg,
                        );
                        (result, bytes)
                    })
                    .await
                    .map_err(|e| Error::Rule(format!("classifier task failed: {e}")))?;
                    evaluation = result.map_err(|e| Error::Rule(e.to_string()))?;
                    content = Some(bytes);
                } else {
                    evaluation = ctx
                        .rules
                        .evaluate_file_with_config(
                            FileContext {
                                path: &path_cow,
                                size: bytes.len() as u64,
                            },
                            Some(&bytes),
                            eval_cfg,
                        )
                        .map_err(|e| Error::Rule(e.to_string()))?;
                    content = Some(bytes);
                }
            }
            Err(e) => out.events.push(ScanEvent::Error(ScanIssue {
                path: Some(entry.target.clone()),
                operation: "read content".into(),
                message: e.to_string(),
            })),
        }
    }
    if evaluation.discarded || evaluation.matches.is_empty() {
        return Ok(());
    }
    let readable = if content.is_some() {
        true
    } else {
        match ctx.backend.can_read(&entry.target).await {
            Ok(value) => value,
            Err(e) => {
                out.events.push(ScanEvent::Error(ScanIssue {
                    path: Some(entry.target.clone()),
                    operation: "probe file read access".into(),
                    message: e.to_string(),
                }));
                false
            }
        }
    };
    if !readable {
        out.statistics.skipped += 1;
        return Ok(());
    }
    let mut copied_to = None;
    if let Some(copy_root) = &ctx.copy_root
        && readable
        && entry.len <= ctx.config.max_size_to_snaffle
    {
        let bytes = match content {
            Some(bytes) if bytes.len() as u64 <= ctx.config.max_size_to_snaffle => Ok(bytes),
            _ => {
                let result = ctx
                    .backend
                    .read_file(&entry.target, ctx.config.max_size_to_snaffle)
                    .await;
                if let Ok(bytes) = &result {
                    out.statistics.bytes_read += bytes.len() as u64;
                }
                result
            }
        };
        match bytes {
            Ok(bytes) => match write_copy(copy_root, target, &bytes).await {
                Ok(path) => copied_to = Some(path),
                Err(e) => out.events.push(ScanEvent::Error(ScanIssue {
                    path: Some(target.clone()),
                    operation: "copy finding".into(),
                    message: e.to_string(),
                })),
            },
            Err(e) => out.events.push(ScanEvent::Error(ScanIssue {
                path: Some(entry.target.clone()),
                operation: "read for copy".into(),
                message: e.to_string(),
            })),
        }
    }
    let security = ctx.security(&entry.target, deadline).await;
    for rule in evaluation.matches {
        out.events.push(ScanEvent::Finding(Finding {
            path: target.clone(),
            physical_path: logical.map(|_| entry.target.clone()),
            size: entry.len,
            modified: entry.modified,
            readable,
            rule,
            copied_to: copied_to.clone(),
            security: security.clone(),
        }));
    }
    Ok(())
}

async fn write_copy(root: &Path, target: &Target, bytes: &[u8]) -> Result<PathBuf> {
    use tokio::io::AsyncWriteExt;
    let source = target.identity();
    let digest = hex::encode(Sha256::digest(source.as_bytes()));
    let directory = root
        .join(match target {
            Target::Local(_) => "local",
            _ => "smb",
        })
        .join(&digest[..32]);
    tokio::fs::create_dir_all(&directory).await?;
    let name = safe_component(&target.file_name());
    let destination = directory.join(name);
    // A cancelled write drops the temporary file, never exposing partial output.
    let temporary = tempfile::NamedTempFile::new_in(&directory)?;
    let mut file = tokio::fs::File::from_std(temporary.reopen()?);
    file.write_all(bytes).await?;
    file.flush().await?;
    drop(file);
    temporary
        .persist_noclobber(&destination)
        .map_err(|e| Error::Io(e.error))?;
    Ok(destination)
}
fn safe_component(name: &str) -> String {
    let mut value = String::from("file-");
    for b in name.bytes().take(80) {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            value.push(b as char);
        } else {
            value.push_str(&format!("%{b:02X}"));
        }
    }
    value.trim_end_matches('.').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_is_new_once_and_only_for_the_same_kind_and_target() {
        let target = |path: &str| {
            TargetKey::from_target(&Target::smb("files.example.test", "Team", path).unwrap())
        };
        let mut seen = Seen::default();
        assert!(seen.insert(&WorkKey::File(target(r"a\b.txt"), None)));
        assert!(!seen.insert(&WorkKey::File(target(r"A\B.TXT"), None)));
        assert!(seen.insert(&WorkKey::File(target(r"a\c.txt"), None)));
        assert!(seen.insert(&WorkKey::Directory(target(r"a\b.txt"))));
        assert!(seen.insert(&WorkKey::File(target(r"a\b.txt"), Some(target("x.ini")))));
        assert!(!seen.insert(&WorkKey::File(target(r"a\b.txt"), Some(target("X.INI")))));
    }
}
