//! Coordinator-owned bounded memory FIFO with private temporary disk overflow.
//! Workers never enqueue into this queue, hence bounded queues cannot deadlock.

use crate::error::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::VecDeque,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    marker::PhantomData,
};

pub(crate) struct PendingQueue<T> {
    memory: VecDeque<T>,
    limit: usize,
    spool: Option<File>,
    read: u64,
    write: u64,
    cursor: u64,
    count: usize,
    disk_limit: u64,
    scratch: Vec<u8>,
    _item: PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> PendingQueue<T> {
    pub fn new(limit: usize, disk_limit: u64) -> Self {
        Self {
            memory: VecDeque::new(),
            limit,
            spool: None,
            read: 0,
            write: 0,
            cursor: 0,
            count: 0,
            disk_limit,
            scratch: Vec::new(),
            _item: PhantomData,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.memory.is_empty() && self.count == 0
    }
    pub fn len(&self) -> usize {
        self.memory.len() + self.count
    }
    pub fn push(&mut self, value: T) -> Result<()> {
        if self.count == 0 && (self.limit == 0 || self.memory.len() < self.limit) {
            self.memory.push_back(value);
            return Ok(());
        }
        // Frame `[u64 len][json bytes]` into a single reusable buffer so each
        // push issues at most one write syscall.
        self.scratch.clear();
        self.scratch.extend_from_slice(&[0u8; 8]);
        serde_json::to_writer(&mut self.scratch, &value)
            .map_err(|e| Error::Backend(format!("serialize queued work: {e}")))?;
        let payload_len = (self.scratch.len() - 8) as u64;
        self.scratch[..8].copy_from_slice(&payload_len.to_le_bytes());
        let needed = self.scratch.len() as u64;
        if needed > self.disk_limit.saturating_sub(self.write - self.read) {
            return Err(Error::Limit(
                "pending work spool full; increase MaxPendingDiskBytes or reduce target scope"
                    .into(),
            ));
        }
        if self.spool.is_none() {
            self.spool = Some(tempfile::tempfile()?);
            self.cursor = 0;
        }
        // Compact consumed records before the physical spool exceeds its limit.
        if self.write + needed > self.disk_limit && self.read > 0 {
            let file = self.spool.as_mut().unwrap();
            let mut buffer = vec![0u8; 64 * 1024];
            let mut source = self.read;
            let mut dest = 0;
            while source < self.write {
                let n = ((self.write - source) as usize).min(buffer.len());
                file.seek(SeekFrom::Start(source))?;
                file.read_exact(&mut buffer[..n])?;
                file.seek(SeekFrom::Start(dest))?;
                file.write_all(&buffer[..n])?;
                source += n as u64;
                dest += n as u64;
            }
            file.set_len(dest)?;
            self.write = dest;
            self.read = 0;
            self.cursor = dest;
        }
        let file = self.spool.as_mut().unwrap();
        if self.cursor != self.write {
            file.seek(SeekFrom::Start(self.write))?;
        }
        file.write_all(&self.scratch)?;
        self.write += needed;
        self.cursor = self.write;
        self.count += 1;
        Ok(())
    }
    pub fn pop(&mut self) -> Result<Option<T>> {
        if let Some(value) = self.memory.pop_front() {
            return Ok(Some(value));
        }
        if self.count == 0 {
            return Ok(None);
        }
        let file = self.spool.as_mut().unwrap();
        if self.cursor != self.read {
            file.seek(SeekFrom::Start(self.read))?;
        }
        let mut length = [0u8; 8];
        file.read_exact(&mut length)?;
        let len = u64::from_le_bytes(length);
        if len > self.write - self.read - 8 {
            return Err(Error::Backend("corrupt pending work spool".into()));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| Error::Limit("spool record exceeds address space".into()))?;
        self.scratch.resize(len_usize, 0);
        file.read_exact(&mut self.scratch)?;
        let value = serde_json::from_slice(&self.scratch)
            .map_err(|e| Error::Backend(format!("deserialize queued work: {e}")))?;
        self.read += 8 + len;
        self.cursor = self.read;
        self.count -= 1;
        if self.count == 0 {
            // Truncating leaves the file position where it was: rewind it, or
            // the next record lands past a hole that reads back as zeros.
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            self.read = 0;
            self.write = 0;
            self.cursor = 0;
        }
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_fifo_overflow_and_reuse() {
        let mut q = PendingQueue::new(1, 128);
        for x in 0u64..10 {
            q.push(x).unwrap();
        }
        for x in 0u64..5 {
            assert_eq!(q.pop().unwrap(), Some(x));
        }
        for x in 10u64..15 {
            q.push(x).unwrap();
        }
        for x in 5u64..15 {
            assert_eq!(q.pop().unwrap(), Some(x));
        }
        assert!(q.is_empty());
        q.push(99).unwrap();
        assert_eq!(q.pop().unwrap(), Some(99));
    }
    #[test]
    fn a_spool_emptied_by_pop_is_reused_from_its_start() {
        let mut q = PendingQueue::new(1, 1024);
        for round in 0u64..3 {
            // One in memory, two spilled; popping all empties the spool.
            for x in 0..3 {
                q.push(round * 10 + x).unwrap();
            }
            for x in 0..3 {
                assert_eq!(q.pop().unwrap(), Some(round * 10 + x));
            }
            assert!(q.is_empty());
        }
    }
    #[test]
    fn full_spool_returns_error_without_waiting() {
        let mut q = PendingQueue::new(1, 10);
        q.push(1u64).unwrap();
        q.push(2).unwrap();
        assert!(q.push(3).is_err());
    }
}
