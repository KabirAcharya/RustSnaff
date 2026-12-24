//! A scan's memory must not grow with the text of every path it has seen: a
//! domain's shares hold tens of millions of files. The only test in its binary,
//! because it counts every allocation the process makes.

use async_trait::async_trait;
use rustsnaff::{Backend, Entry, EntryKind, Result, ScanConfig, Scanner, Share, Target};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const FOLDERS: usize = 200;
const FILES: usize = 1000;

/// One share of `FOLDERS` folders with `FILES` files each, made up as listed.
struct Library;

#[async_trait]
impl Backend for Library {
    async fn metadata(&self, target: &Target) -> Result<Entry> {
        Ok(entry(target.clone(), EntryKind::Directory))
    }
    async fn read_dir(&self, target: &Target) -> Result<Vec<Entry>> {
        let root = matches!(target, Target::Smb { path, .. } if path.is_empty());
        let (count, kind) = if root {
            (FOLDERS, EntryKind::Directory)
        } else {
            (FILES, EntryKind::File)
        };
        (0..count)
            .map(|i| {
                let name = format!("a name as long as those in a software library {i:06}.xyz");
                Ok(entry(target.join(&name)?, kind))
            })
            .collect()
    }
    async fn read_file(&self, _: &Target, _: u64) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    async fn can_read(&self, _: &Target) -> Result<bool> {
        Ok(true)
    }
    async fn shares(&self, _: &str) -> Result<Vec<Share>> {
        Ok(Vec::new())
    }
}

fn entry(target: Target, kind: EntryKind) -> Entry {
    Entry {
        target,
        kind,
        len: 0,
        modified: None,
    }
}

#[tokio::test]
async fn a_scan_does_not_keep_the_path_of_every_file() {
    let scanner = Scanner::new(ScanConfig::default())
        .unwrap()
        .with_backend(Arc::new(Library));
    let root = Target::smb("files.example.test", "Library", "").unwrap();
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let report = scanner.scan(vec![root]).await.unwrap();
    let files = FOLDERS * FILES;
    assert_eq!(report.statistics.files, files as u64);
    let per_file = (PEAK.load(Ordering::Relaxed) - before) / files;
    // About 300 when the paths were kept.
    assert!(per_file < 120, "{per_file} bytes a file");
}
