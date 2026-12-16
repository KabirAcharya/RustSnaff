use super::{Backend, DirectoryIssue, DirectoryListing, Entry, EntryKind, Target};
use crate::error::{Error, Result};
use async_trait::async_trait;
use std::io::Read;

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalBackend;

fn path(t: &Target) -> Result<&std::path::Path> {
    match t {
        Target::Local(p) => Ok(p),
        _ => Err(Error::Backend("expected a local path".into())),
    }
}

fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_symlink()
    }
}

fn entry(target: Target, m: std::fs::Metadata) -> Entry {
    let kind = if is_reparse_point(&m) {
        EntryKind::Symlink
    } else if m.is_dir() {
        EntryKind::Directory
    } else if m.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    Entry {
        target,
        kind,
        len: m.len(),
        modified: m.modified().ok(),
    }
}

/// Open first, then validate that handle. Never rely on a prior path stat to
/// establish the type of the opened object. Nonblocking Unix opens also prevent
/// a file replaced by a FIFO from trapping Tokio's blocking filesystem worker.
fn open_regular_sync(p: &std::path::Path) -> Result<(std::fs::File, std::fs::Metadata)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // FILE_FLAG_OPEN_REPARSE_POINT: open the link itself, never its target.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(p)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read a symlink, reparse point, or non-regular file",
        )
        .into());
    }
    Ok((file, metadata))
}

fn inaccessible(error: &Error) -> bool {
    let Error::Io(error) = error else {
        return false;
    };
    #[cfg(unix)]
    let looped = error.raw_os_error() == Some(libc::ELOOP);
    #[cfg(not(unix))]
    let looped = false;
    looped
        || matches!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::InvalidInput
        )
}

#[async_trait]
impl Backend for LocalBackend {
    async fn metadata(&self, target: &Target) -> Result<Entry> {
        let p = path(target)?.to_path_buf();
        let target = target.clone();
        tokio::task::spawn_blocking(move || {
            let meta = std::fs::symlink_metadata(&p)?;
            Ok(entry(target, meta))
        })
        .await
        .map_err(|e| Error::Backend(format!("local metadata task failed: {e}")))?
    }

    async fn read_dir(&self, target: &Target) -> Result<Vec<Entry>> {
        let listing = self.list_dir(target).await?;
        if let Some(issue) = listing.issues.into_iter().next() {
            return Err(Error::Backend(format!(
                "{}: {}",
                issue.target, issue.message
            )));
        }
        Ok(listing.entries)
    }

    async fn list_dir(&self, target: &Target) -> Result<DirectoryListing> {
        let dir_path = path(target)?.to_path_buf();
        let dir_target = target.clone();
        // Run the entire directory enumeration inside a single blocking task to
        // avoid per-entry Tokio spawn_blocking and channel round-trips.
        tokio::task::spawn_blocking(move || {
            let metadata = std::fs::symlink_metadata(&dir_path)?;
            if !metadata.is_dir() || is_reparse_point(&metadata) {
                return Err(Error::Backend(
                    "refusing to list a symlink, reparse point, or non-directory".into(),
                ));
            }
            let iter = std::fs::read_dir(&dir_path)?;
            let mut listing = DirectoryListing::default();
            for item in iter {
                let item = match item {
                    Ok(item) => item,
                    Err(error) => {
                        listing.issues.push(DirectoryIssue {
                            target: dir_target.clone(),
                            message: error.to_string(),
                        });
                        break;
                    }
                };
                // On Unix, `file_type()` reads `d_type` from `getdents` with
                // zero `lstat` syscalls on modern filesystems; skip `lstat` for
                // directories and symlinks since the scanner never needs their
                // size or mtime.
                let child_path = item.path();
                #[cfg(unix)]
                if let Ok(ft) = item.file_type() {
                    if ft.is_symlink() {
                        listing.entries.push(Entry {
                            target: Target::Local(child_path),
                            kind: EntryKind::Symlink,
                            len: 0,
                            modified: None,
                        });
                        continue;
                    }
                    if ft.is_dir() {
                        listing.entries.push(Entry {
                            target: Target::Local(child_path),
                            kind: EntryKind::Directory,
                            len: 0,
                            modified: None,
                        });
                        continue;
                    }
                }
                // DirEntry::metadata() never traverses symlinks (uses lstat on
                // Unix and cached directory entry attributes on Windows).
                match item.metadata() {
                    Ok(m) => listing.entries.push(entry(Target::Local(child_path), m)),
                    Err(e) => listing.issues.push(DirectoryIssue {
                        target: Target::Local(child_path),
                        message: e.to_string(),
                    }),
                }
            }
            Ok(listing)
        })
        .await
        .map_err(|e| Error::Backend(format!("local list_dir task failed: {e}")))?
    }

    async fn read_file(&self, target: &Target, max_bytes: u64) -> Result<Vec<u8>> {
        let p = path(target)?.to_path_buf();
        let target_display = target.clone();
        tokio::task::spawn_blocking(move || {
            let (file, metadata) = open_regular_sync(&p)?;
            let len = metadata.len();
            if len > max_bytes {
                return Err(Error::Limit(format!(
                    "{target_display} exceeds {max_bytes} bytes"
                )));
            }
            let cap = usize::try_from(len.min(max_bytes).min(4 * 1024 * 1024)).unwrap_or(0);
            let mut bytes = Vec::with_capacity(cap);
            file.take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > max_bytes {
                return Err(Error::Limit(format!(
                    "{target_display} grew past {max_bytes} bytes"
                )));
            }
            Ok(bytes)
        })
        .await
        .map_err(|e| Error::Backend(format!("local read_file task failed: {e}")))?
    }

    async fn can_read(&self, target: &Target) -> Result<bool> {
        let p = path(target)?.to_path_buf();
        tokio::task::spawn_blocking(move || match open_regular_sync(&p) {
            Ok(_) => Ok(true),
            Err(e) if inaccessible(&e) => Ok(false),
            Err(e) => Err(e),
        })
        .await
        .map_err(|e| Error::Backend(format!("local can_read task failed: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn regular_files_and_read_limits_work_with_handle_validation() {
        let directory = tempfile::tempdir().unwrap();
        let target = Target::local(directory.path().join("fixture.txt"));
        tokio::fs::write(path(&target).unwrap(), b"fixture")
            .await
            .unwrap();
        assert!(LocalBackend.can_read(&target).await.unwrap());
        assert_eq!(
            LocalBackend.read_file(&target, 7).await.unwrap(),
            b"fixture"
        );
        assert!(matches!(
            LocalBackend.read_file(&target, 6).await,
            Err(Error::Limit(_))
        ));
        assert!(
            !LocalBackend
                .can_read(&Target::local(directory.path()))
                .await
                .unwrap()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_static_symlinks_without_reading_their_target() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.txt");
        let link = directory.path().join("link.txt");
        tokio::fs::write(&source, b"must not follow").await.unwrap();
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let target = Target::local(link);
        assert!(!LocalBackend.can_read(&target).await.unwrap());
        assert!(LocalBackend.read_file(&target, 100).await.is_err());
        let link = directory.path().join("directory-link");
        std::os::unix::fs::symlink(directory.path(), &link).unwrap();
        assert!(LocalBackend.list_dir(&Target::local(link)).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fifo_never_blocks_a_filesystem_worker() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, time::Duration};
        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("file-shaped-pipe.txt");
        let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is NUL-terminated and points to our temporary directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let target = Target::local(fifo);
        let result =
            tokio::time::timeout(Duration::from_secs(2), LocalBackend.read_file(&target, 100))
                .await
                .expect("FIFO open must be nonblocking");
        assert!(result.is_err());
        assert!(
            !tokio::time::timeout(Duration::from_secs(2), LocalBackend.can_read(&target))
                .await
                .unwrap()
                .unwrap()
        );
    }
}
