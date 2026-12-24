#[path = "smb_rpc.rs"]
mod rpc;
// Native SMB2/3 backend, including share enumeration over the srvsvc named pipe.

use super::{Backend, DirectoryIssue, DirectoryListing, Entry, EntryKind, Share, Target};
use crate::{
    auth::{AuthConfig, AuthMode},
    error::{Error, Result},
    security::Security,
};
use async_trait::async_trait;
use futures::StreamExt;
use smb::{
    AdditionalInfo, Client, ClientConfig, ConnectionConfig, CreateOptions, Directory,
    FileAccessMask, FileCreateArgs, FileDirectoryInformation, GetLen, ReadAt, Resource,
    ResourceHandle, Status, UncPath, transport::TransportError,
};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::OnceCell;

#[derive(Debug, Clone)]
pub struct SmbOptions {
    pub port: u16,
    pub timeout: Duration,
    pub require_encryption: bool,
    pub allow_unsigned_guest: bool,
}
impl Default for SmbOptions {
    fn default() -> Self {
        Self {
            port: 445,
            timeout: Duration::from_secs(30),
            require_encryption: false,
            allow_unsigned_guest: false,
        }
    }
}

/// Room for a security descriptor. An access list is at most 64 KiB, and a
/// larger reply would need more than one SMB credit.
const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;

struct HostClient {
    client: Arc<Client>,
    /// Per-share initialization cells so connecting to one share never blocks
    /// concurrent operations on other already-connected shares on the same host.
    shares: RwLock<HashMap<String, Arc<OnceCell<()>>>>,
    /// Authenticates over NTLM: the host turned away the Kerberos ticket.
    ntlm: bool,
}

// The host and share maps use `std::sync` locks, held for a few lines and
// never across an await. An async lock here can deadlock the scan: the
// scanner's coordinator polls every operation inside one task and, between
// polls, releases hosts through this backend. Since tokio's FIFO change for
// exhausted co-operative budgets, a `read()` can take its permit and still
// return `Pending`, so an operation the coordinator is not polling holds the
// lock while the coordinator waits on it for good.
fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

/// Fast ASCII-lowercase lookup helper for `HashMap<String, V>` avoiding heap
/// allocation on the common read-lock path.
fn get_ascii_ci<'a, V>(map: &'a HashMap<String, V>, key: &str) -> Option<&'a V> {
    if key.is_ascii() && key.len() <= 128 {
        let mut buf = [0u8; 128];
        for (dst, &src) in buf[..key.len()].iter_mut().zip(key.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        // SAFETY: input is verified ASCII and to_ascii_lowercase preserves ASCII.
        let lower = unsafe { std::str::from_utf8_unchecked(&buf[..key.len()]) };
        map.get(lower)
    } else {
        map.get(&key.to_lowercase())
    }
}

/// A reusable asynchronous backend. File reads and directory enumerations use
/// independent handles and run concurrently; authentication is serialized only
/// per-share while a new share is connected. No scan worker waits for a child
/// work queue.
///
/// A host's connection is reused until the scanner releases the host. When the
/// server has dropped it (servers close idle connections; sessions expire), an
/// operation that finds it gone runs once more on a new connection.
pub struct SmbBackend {
    auth: AuthConfig,
    options: SmbOptions,
    config: OnceCell<ClientConfig>,
    /// `auth` over NTLM only, for hosts that turn away its Kerberos tickets.
    ntlm_config: OnceCell<ClientConfig>,
    hosts: RwLock<HashMap<String, Arc<HostClient>>>,
    /// Hosts (lowercase) that turned away Kerberos: their clients use NTLM.
    ntlm_hosts: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for SmbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmbBackend")
            .field("auth", &self.auth)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl SmbBackend {
    pub fn new(auth: AuthConfig, options: SmbOptions) -> Result<Self> {
        auth.validate()?;
        if options.timeout.is_zero() || options.port == 0 {
            return Err(Error::Config("SMB timeout and port must be nonzero".into()));
        }
        Ok(Self {
            auth,
            options,
            config: OnceCell::new(),
            ntlm_config: OnceCell::new(),
            hosts: RwLock::new(HashMap::new()),
            ntlm_hosts: Mutex::new(HashSet::new()),
        })
    }

    fn client_config(&self, auth: &AuthConfig) -> Result<ClientConfig> {
        let connection = ConnectionConfig {
            port: Some(self.options.port),
            timeout: Some(self.options.timeout),
            credentials: Some(auth.credentials()?),
            negotiate_config: Some(auth.negotiate_config()?),
            encryption_mode: if self.options.require_encryption {
                smb::connection::EncryptionMode::Required
            } else {
                smb::connection::EncryptionMode::Allowed
            },
            allow_unsigned_guest_access: self.options.allow_unsigned_guest,
            client_name: Some("rustsnaff".into()),
            smb2_only_negotiate: true,
            credits_backlog: Some(512),
            ..Default::default()
        };
        Ok(ClientConfig {
            connection,
            ..Default::default()
        })
    }

    fn ntlm_hosts(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.ntlm_hosts.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn host(&self, host: &str) -> Result<Arc<HostClient>> {
        if host.is_empty() || host.contains(['\\', '/', '\0']) {
            return Err(Error::Config("invalid SMB host".into()));
        }
        // Fast read-lock path for already-known hosts.
        if let Some(existing) = get_ascii_ci(&read(&self.hosts), host) {
            return Ok(existing.clone());
        }
        let ntlm = self.ntlm_hosts().contains(&host.to_lowercase());
        let config = if ntlm {
            let fallback = self
                .auth
                .ntlm_fallback()
                .ok_or_else(|| Error::Config("this identity does not fall back to NTLM".into()))?;
            self.ntlm_config
                .get_or_try_init(|| async { self.client_config(&fallback) })
                .await?
        } else {
            self.config
                .get_or_try_init(|| async { self.client_config(&self.auth) })
                .await?
        };
        Ok(write(&self.hosts)
            .entry(host.to_lowercase())
            .or_insert_with(|| {
                Arc::new(HostClient {
                    client: Arc::new(Client::new(config.clone())),
                    shares: RwLock::new(HashMap::new()),
                    ntlm,
                })
            })
            .clone())
    }

    /// The host client's connection to the target's share, connected on first use.
    async fn open_share(
        &self,
        host_client: &HostClient,
        target: &Target,
    ) -> std::result::Result<UncPath, Failure> {
        let Target::Smb { host, share, path } = target else {
            return Err(Error::Backend("SMB backend requires an SMB target".into()).into());
        };
        let unc = UncPath::new(host)
            .and_then(|p| p.with_share(share))?
            .with_path(path);

        // Fast read-lock path: share already has an initialized OnceCell.
        let known = get_ascii_ci(&read(&host_client.shares), share).cloned();
        let cell = match known {
            Some(existing) if existing.initialized() => return Ok(unc),
            Some(existing) => existing,
            None => write(&host_client.shares)
                .entry(share.to_lowercase())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone(),
        };

        cell.get_or_try_init(|| async {
            // Real credentials live in the per-client configuration, shared by
            // DFS referral connections too. This dummy identity supplies only a
            // display name to the upstream password-shaped compatibility API.
            let username =
                self.auth
                    .username
                    .as_deref()
                    .unwrap_or(if self.auth.mode == AuthMode::Anonymous {
                        ""
                    } else {
                        "rustsnaff-cache"
                    });
            host_client
                .client
                .share_connect(&unc, username, String::new())
                .await
        })
        .await?;

        Ok(unc)
    }

    /// Run `op` on the host's connection to the target's share, within the
    /// timeout. When the server has dropped the connection or session, `op`
    /// runs once more on a new connection. When the host turns away the
    /// Kerberos ticket, it is tried once more over NTLM, as Windows' Negotiate
    /// would.
    async fn on_host<T, F, Fut>(&self, target: &Target, op: F) -> Result<T>
    where
        F: Fn(Arc<Client>, UncPath) -> Fut,
        Fut: Future<Output = std::result::Result<T, Failure>>,
    {
        let Target::Smb { host, .. } = target else {
            return Err(Error::Backend("SMB backend requires an SMB target".into()));
        };
        let (mut reconnected, mut fell_back) = (false, false);
        loop {
            crate::activity::step("getting the host's client");
            let host_client = self.host(host).await?;
            let attempt = self.bounded(target, async {
                crate::activity::step("connecting");
                let unc = self
                    .open_share(&host_client, target)
                    .await
                    .map_err(|failure| Attempt {
                        failure,
                        opened: false,
                    })?;
                crate::activity::step("waiting for the server");
                op(host_client.client.clone(), unc)
                    .await
                    .map_err(|failure| Attempt {
                        failure,
                        opened: true,
                    })
            });
            let Attempt { failure, opened } = match attempt.await {
                Ok(value) => return Ok(value),
                Err(attempt) => attempt,
            };
            if !fell_back
                && !host_client.ntlm
                && failure.kerberos_turned_away()
                && self.auth.ntlm_fallback().is_some()
            {
                fell_back = true;
                crate::activity::step("retrying over NTLM");
                self.ntlm_hosts().insert(host.to_lowercase());
            } else if !reconnected && failure.connection_lost(opened) {
                reconnected = true;
                crate::activity::step("reconnecting");
            } else {
                return Err(failure.into_error());
            }
            self.evict(host, &host_client);
        }
    }

    async fn bounded<T, E: From<Error>>(
        &self,
        target: impl std::fmt::Display,
        future: impl Future<Output = std::result::Result<T, E>>,
    ) -> std::result::Result<T, E> {
        tokio::time::timeout(self.options.timeout, future)
            .await
            .map_err(|_| E::from(Error::Timeout(format!("SMB operation on {target}"))))?
    }

    /// Drop `stale` if it is still the host's client. Operations that already
    /// replaced it keep their new connection.
    fn evict(&self, host: &str, stale: &Arc<HostClient>) {
        let key = host.to_lowercase();
        let removed = {
            let mut hosts = write(&self.hosts);
            if hosts
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, stale))
            {
                hosts.remove(&key)
            } else {
                None
            }
        };
        if let Some(removed) = removed {
            self.close_detached(removed);
        }
    }

    /// Close a client the backend no longer holds. Detached, with the same
    /// deadline as `close`: the scanner's coordinator never waits on a slow
    /// server, and a failed close only loses a connection nothing uses.
    fn close_detached(&self, host: Arc<HostClient>) {
        let deadline = self.options.timeout;
        tokio::spawn(async move {
            let _ = tokio::time::timeout(deadline, host.client.close()).await;
        });
    }

    /// Close sessions and transports. Call after outstanding backend operations
    /// complete when embedding the scanner in a long-running process.
    pub async fn close(&self) -> Result<()> {
        let hosts = std::mem::take(&mut *write(&self.hosts));
        // Detached cleanup tasks keep their finite deadline if the caller
        // cancels close(). Draining the map makes a repeated close idempotent.
        let mut tasks = futures::stream::FuturesUnordered::new();
        for (name, host) in hosts {
            let deadline = self.options.timeout;
            tasks.push(tokio::spawn(async move {
                tokio::time::timeout(deadline, host.client.close())
                    .await
                    .map_err(|_| Error::Timeout(format!("SMB shutdown on {name}")))?
                    .map_err(smb_error)
            }));
        }
        let mut first_error = None;
        while let Some(result) = tasks.next().await {
            let result = result
                .map_err(|e| Error::Backend(format!("SMB shutdown task failed: {e}")))
                .and_then(|r| r);
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }
}

/// A failed attempt at an operation, and whether its share was opened first.
struct Attempt {
    failure: Failure,
    opened: bool,
}
impl From<Error> for Attempt {
    fn from(error: Error) -> Self {
        Self {
            failure: Failure::Other(error),
            opened: false,
        }
    }
}

/// An SMB operation's failure, kept typed until the backend has decided
/// whether a new connection could succeed.
enum Failure {
    Smb(Box<smb::Error>),
    Other(Error),
}
impl From<smb::Error> for Failure {
    fn from(error: smb::Error) -> Self {
        Self::Smb(Box::new(error))
    }
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

const SESSION_EXPIRED: u32 = Status::NetworkSessionExpired as u32;
const SESSION_DELETED: u32 = Status::UserSessionDeleted as u32;
const SHARE_DISCONNECTED: u32 = Status::NetworkNameDeleted as u32;
const MORE_PROCESSING: u32 = Status::MoreProcessingRequired as u32;

impl Failure {
    fn into_error(self) -> Error {
        match self {
            Self::Smb(error) => smb_error(*error),
            Self::Other(error) => error,
        }
    }

    /// The server dropped the connection or the session under it: closed it
    /// while idle (Windows after 15 minutes), reset it, or expired or deleted
    /// the session or tree. Once the share was `opened`, a reply that fails
    /// its signature check counts too: a server cannot sign for a session it
    /// has already deleted. While a session is being set up, the same failure
    /// stays an error: it is what tampering looks like.
    fn connection_lost(&self, opened: bool) -> bool {
        let Self::Smb(error) = self else {
            return false;
        };
        match error.as_ref() {
            smb::Error::TranformFailed(_) | smb::Error::SignatureVerificationFailed => opened,
            smb::Error::ConnectionStopped
            | smb::Error::TransportError(TransportError::NotConnected) => true,
            smb::Error::IoError(error)
            | smb::Error::TransportError(TransportError::IoError(error)) => io_lost(error),
            smb::Error::ReceivedErrorMessage(status, _)
            | smb::Error::UnexpectedMessageStatus(status) => {
                matches!(
                    *status,
                    SESSION_EXPIRED | SESSION_DELETED | SHARE_DISCONNECTED
                )
            }
            _ => false,
        }
    }

    /// Session setup answered the Kerberos ticket by asking for more: the
    /// host could not accept the ticket and offered NTLM instead.
    fn kerberos_turned_away(&self) -> bool {
        matches!(self, Self::Smb(error)
            if matches!(error.as_ref(), smb::Error::UnexpectedMessageStatus(MORE_PROCESSING)))
    }
}

fn io_lost(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::NotConnected
    )
}

fn smb_error(error: smb::Error) -> Error {
    Error::Backend(format!("SMB: {error}"))
}
fn handle(resource: &Resource) -> &ResourceHandle {
    match resource {
        Resource::File(f) => f.handle(),
        Resource::Directory(d) => d.handle(),
        Resource::Pipe(p) => p.handle(),
    }
}
fn target_from_unc(unc: &UncPath) -> Result<Target> {
    Target::smb(
        unc.server(),
        unc.share().unwrap_or_default(),
        unc.path().unwrap_or_default(),
    )
}
fn modified(nanos: i128) -> Option<SystemTime> {
    let absolute = nanos.unsigned_abs();
    let secs = u64::try_from(absolute / 1_000_000_000).ok()?;
    let duration = Duration::new(secs, (absolute % 1_000_000_000) as u32);
    if nanos >= 0 {
        UNIX_EPOCH.checked_add(duration)
    } else {
        UNIX_EPOCH.checked_sub(duration)
    }
}

#[async_trait]
impl Backend for SmbBackend {
    async fn metadata(&self, target: &Target) -> Result<Entry> {
        self.on_host(target, |client, path| async move {
            let args = FileCreateArgs::make_open_existing(
                FileAccessMask::new().with_file_read_attributes(true),
            )
            .with_options(CreateOptions::new().with_open_reparse_point(true));
            let (mut resource, mut physical) = client.create_file_resolved(&path, &args).await?;
            // Use attributes and timestamps returned directly in the SMB2
            // CREATE response, avoiding an extra QUERY_INFO round-trip.
            if handle(&resource).file_attributes().reparse_point()
                && client.get_tree(&physical).await?.is_dfs_root()?
            {
                let directory_args = args.clone().with_options(
                    CreateOptions::new()
                        .with_directory_file(true)
                        .with_open_reparse_point(true),
                );
                if let Ok((directory, resolved)) = client
                    .create_file_resolved(&physical, &directory_args)
                    .await
                {
                    if directory.is_dir() && resolved != physical {
                        handle(&resource).close().await?;
                        resource = directory;
                        physical = resolved;
                    } else {
                        handle(&directory).close().await?;
                    }
                }
            }
            let h = handle(&resource);
            let kind = if h.file_attributes().reparse_point() {
                EntryKind::Symlink
            } else if resource.is_dir() {
                EntryKind::Directory
            } else if resource.is_file() {
                EntryKind::File
            } else {
                EntryKind::Other
            };
            let len = if let Resource::File(file) = &resource {
                file.get_len().await?
            } else {
                0
            };
            let entry = Entry {
                target: target_from_unc(&physical)?,
                kind,
                len,
                modified: modified(h.modified().assume_utc().unix_timestamp_nanos()),
            };
            h.close().await?;
            Ok::<_, Failure>(entry)
        })
        .await
    }

    async fn read_dir(&self, target: &Target) -> Result<Vec<Entry>> {
        let listing = self.list_dir(target).await?;
        if let Some(issue) = listing.issues.first() {
            return Err(Error::Backend(issue.message.clone()));
        }
        Ok(listing.entries)
    }

    async fn list_dir(&self, target: &Target) -> Result<DirectoryListing> {
        self.on_host(target, |client, path| async move {
            let directory_args = FileCreateArgs::make_list_dir().with_options(
                CreateOptions::new()
                    .with_directory_file(true)
                    .with_open_reparse_point(true),
            );
            let (resource, resolved_path) =
                client.create_file_resolved(&path, &directory_args).await?;
            let physical_target = target_from_unc(&resolved_path)?;
            let is_dfs_root = client.get_tree(&resolved_path).await?.is_dfs_root()?;
            let Resource::Directory(directory) = resource else {
                return Err(Error::Backend(format!("{target} is not a directory")).into());
            };
            let directory = Arc::new(directory);
            let query_buf_size = directory.max_transact_size().clamp(64 * 1024, 1024 * 1024);
            let mut stream = Directory::query_with_options::<FileDirectoryInformation>(
                &directory,
                "*",
                query_buf_size,
            )
            .await?;
            let mut listing = DirectoryListing::default();
            while let Some(item) = stream.next().await {
                let item = match item {
                    Ok(item) => item,
                    Err(error) => {
                        let failure = Failure::from(error);
                        // Nothing listed yet: list again on a new connection.
                        if listing.entries.is_empty() && failure.connection_lost(true) {
                            return Err(failure);
                        }
                        listing.issues.push(DirectoryIssue {
                            target: target.clone(),
                            message: failure.into_error().to_string(),
                        });
                        break;
                    }
                };
                let name = item.file_name.to_string();
                if name == "." || name == ".." {
                    continue;
                }
                let mut child = match physical_target.join(&name) {
                    Ok(child) => child,
                    Err(error) => {
                        listing.issues.push(DirectoryIssue {
                            target: target.clone(),
                            message: error.to_string(),
                        });
                        continue;
                    }
                };
                let mut kind = if item.file_attributes.reparse_point() {
                    EntryKind::Symlink
                } else if item.file_attributes.directory() {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                };
                if kind == EntryKind::Symlink && is_dfs_root {
                    let link = resolved_path.clone().with_add_path(&name);
                    // No-follow remains set throughout. Only a positive DFS
                    // referral can change this UNC to a physical directory.
                    if let Ok((resource, physical)) =
                        client.create_file_resolved(&link, &directory_args).await
                    {
                        if resource.is_dir() && physical != link {
                            child = target_from_unc(&physical)?;
                            kind = EntryKind::Directory;
                        }
                        if let Err(error) = handle(&resource).close().await {
                            listing.issues.push(DirectoryIssue {
                                target: child.clone(),
                                message: smb_error(error).to_string(),
                            });
                        }
                    }
                }
                listing.entries.push(Entry {
                    target: child,
                    kind,
                    len: item.end_of_file,
                    modified: modified(
                        item.last_write_time
                            .date_time()
                            .assume_utc()
                            .unix_timestamp_nanos(),
                    ),
                });
            }
            drop(stream);
            if let Err(error) = directory.close().await {
                listing.issues.push(DirectoryIssue {
                    target: target.clone(),
                    message: smb_error(error).to_string(),
                });
            }
            Ok::<_, Failure>(listing)
        })
        .await
    }

    async fn read_file(&self, target: &Target, max_bytes: u64) -> Result<Vec<u8>> {
        self.on_host(target, |client, path| async move {
            let args = FileCreateArgs::make_open_existing(
                FileAccessMask::new()
                    .with_file_read_data(true)
                    .with_file_read_attributes(true),
            )
            .with_options(
                CreateOptions::new()
                    .with_non_directory_file(true)
                    .with_open_reparse_point(true),
            );
            let resource = client.create_file(&path, &args).await?;
            let Resource::File(file) = resource else {
                return Err(Error::Backend(format!("{target} is not a file")).into());
            };
            let len = file.get_len().await?;
            if len > max_bytes {
                return Err(Error::Limit(format!(
                    "{target} exceeds read limit of {max_bytes} bytes"
                ))
                .into());
            }
            let max_chunk = (file.max_read_size() as usize).clamp(64 * 1024, 1024 * 1024);
            let initial_cap = usize::try_from(len.min(max_bytes).min(1024 * 1024)).unwrap_or(0);
            let mut bytes = Vec::with_capacity(initial_cap);
            // Read directly into `bytes` using up to the server's negotiated
            // multi-credit max_read_size (capped at 1 MiB).
            loop {
                let offset = bytes.len();
                let remaining = max_bytes
                    .saturating_sub(offset as u64)
                    .saturating_add(1)
                    .min(max_chunk as u64) as usize;
                bytes.resize(offset + remaining, 0);
                let read = file
                    .read_at(&mut bytes[offset..offset + remaining], offset as u64)
                    .await?;
                bytes.truncate(offset + read);
                if read == 0 {
                    break;
                }
                if bytes.len() as u64 > max_bytes {
                    return Err(Error::Limit(format!(
                        "{target} grew beyond read limit of {max_bytes} bytes"
                    ))
                    .into());
                }
                // On regular disk files, a short read that already satisfies
                // the reported file length indicates EOF without an extra RTT.
                if read < remaining && bytes.len() as u64 >= len {
                    break;
                }
            }
            file.close().await?;
            Ok::<_, Failure>(bytes)
        })
        .await
    }

    async fn can_read(&self, target: &Target) -> Result<bool> {
        self.on_host(target, |client, path| async move {
            let args =
                FileCreateArgs::make_open_existing(FileAccessMask::new().with_file_read_data(true))
                    .with_options(CreateOptions::new().with_open_reparse_point(true));
            let resource = client.create_file(&path, &args).await?;
            handle(&resource).close().await?;
            Ok::<_, Failure>(true)
        })
        .await
    }

    async fn security(&self, target: &Target) -> Result<Security> {
        self.on_host(target, |client, path| async move {
            let args =
                FileCreateArgs::make_open_existing(FileAccessMask::new().with_read_control(true))
                    .with_options(CreateOptions::new().with_open_reparse_point(true));
            let resource = client.create_file(&path, &args).await?;
            let wanted = AdditionalInfo::new()
                .with_owner_security_information(true)
                .with_dacl_security_information(true);
            let bytes = handle(&resource)
                .query_security_bytes(wanted, MAX_DESCRIPTOR_BYTES)
                .await;
            // What was read stays valid if closing the file fails.
            let _ = handle(&resource).close().await;
            Ok::<_, Failure>(Security::from_bytes(&bytes?)?)
        })
        .await
    }

    async fn shares(&self, host: &str) -> Result<Vec<Share>> {
        let target = Target::smb(host, "IPC$", "")?;
        self.on_host(&target, |client, _| async move {
            Ok::<_, Failure>(rpc::list_shares(&client, host).await?)
        })
        .await
    }

    /// Close the host's sessions and connection, so a scan of many hosts holds
    /// connections only to hosts it still has work for.
    async fn release(&self, host: &str) {
        let released = write(&self.hosts).remove(&host.to_lowercase());
        let Some(released) = released else {
            return;
        };
        self.close_detached(released);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scanner's coordinator releases hosts between polls of the
    /// operations it runs. A host lookup polled after the task's co-operative
    /// budget ran out must not leave the host map locked while nobody polls it.
    #[tokio::test]
    async fn an_unpolled_host_lookup_never_blocks_a_release() {
        let auth = AuthConfig {
            mode: AuthMode::Anonymous,
            ..AuthConfig::default()
        };
        let backend = SmbBackend::new(auth, SmbOptions::default()).unwrap();
        let mut lookup = std::pin::pin!(backend.host("server.example.test"));
        std::future::poll_fn(|cx| {
            while let std::task::Poll::Ready(budget) = tokio::task::coop::poll_proceed(cx) {
                budget.made_progress();
            }
            let _ = lookup.as_mut().poll(cx);
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::timeout(
            Duration::from_secs(5),
            backend.release("other.example.test"),
        )
        .await
        .expect("a release waited on a host lookup nobody polls");
    }
    #[test]
    fn zero_timeout_rejected() {
        let options = SmbOptions {
            timeout: Duration::ZERO,
            ..Default::default()
        };
        assert!(SmbBackend::new(AuthConfig::default(), options).is_err());
    }
    #[test]
    fn timestamp_handles_pre_epoch() {
        assert_eq!(
            modified(-1),
            UNIX_EPOCH.checked_sub(Duration::from_nanos(1))
        );
    }
    #[test]
    fn dropped_connections_and_sessions_are_reconnected() {
        use std::io::{Error as IoError, ErrorKind};
        let lost = |error: smb::Error| Failure::from(error).connection_lost(true);
        assert!(lost(smb::Error::ConnectionStopped));
        assert!(lost(smb::Error::TransportError(
            TransportError::NotConnected
        )));
        assert!(lost(smb::Error::IoError(IoError::from(
            ErrorKind::ConnectionReset
        ))));
        assert!(lost(smb::Error::UnexpectedMessageStatus(SESSION_EXPIRED)));
        assert!(lost(smb::Error::UnexpectedMessageStatus(SESSION_DELETED)));
        assert!(lost(smb::Error::UnexpectedMessageStatus(
            SHARE_DISCONNECTED
        )));
        assert!(lost(smb::Error::SignatureVerificationFailed));
        // A host that is down or refuses access gains nothing from another try.
        assert!(!lost(smb::Error::IoError(IoError::from(
            ErrorKind::ConnectionRefused
        ))));
        assert!(!lost(smb::Error::TransportError(TransportError::Timeout(
            Duration::from_secs(30)
        ))));
        assert!(!lost(smb::Error::UnexpectedMessageStatus(
            Status::AccessDenied as u32
        )));
        assert!(!Failure::from(Error::Timeout("op".into())).connection_lost(true));
        // During session setup a bad signature is an error, never retried.
        assert!(!Failure::from(smb::Error::SignatureVerificationFailed).connection_lost(false));
        assert!(Failure::from(smb::Error::ConnectionStopped).connection_lost(false));
    }
    #[test]
    fn a_kerberos_ticket_turned_away_is_recognised() {
        assert!(
            Failure::from(smb::Error::UnexpectedMessageStatus(MORE_PROCESSING))
                .kerberos_turned_away()
        );
        assert!(!Failure::from(smb::Error::ConnectionStopped).kerberos_turned_away());
        assert!(
            !Failure::from(smb::Error::UnexpectedMessageStatus(SESSION_EXPIRED))
                .kerberos_turned_away()
        );
    }
}
