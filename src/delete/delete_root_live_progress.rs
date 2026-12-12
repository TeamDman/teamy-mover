use super::delete_root_id::DeleteRootId;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Lock-free per-root deletion progress counters shared between workers and the inline UI.
#[derive(Debug)]
pub struct DeleteRootLiveProgress {
    pub root_id: Option<DeleteRootId>,
    pub label: String,
    pub planned_entries: u64,
    pub planned_files: u64,
    pub planned_bytes: u64,
    pub completed_entries: AtomicU64,
    pub failed_entries: AtomicU64,
    pub files_verified: AtomicU64,
    pub files_deleted: AtomicU64,
    pub bytes_deleted: AtomicU64,
}

impl DeleteRootLiveProgress {
    #[must_use]
    pub fn new(
        root_id: Option<DeleteRootId>,
        label: String,
        planned_entries: u64,
        planned_files: u64,
        planned_bytes: u64,
    ) -> Self {
        Self {
            root_id,
            label,
            planned_entries,
            planned_files,
            planned_bytes,
            completed_entries: AtomicU64::new(0),
            failed_entries: AtomicU64::new(0),
            files_verified: AtomicU64::new(0),
            files_deleted: AtomicU64::new(0),
            bytes_deleted: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn completed_entries(&self) -> u64 {
        self.completed_entries.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn failed_entries(&self) -> u64 {
        self.failed_entries.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn files_verified(&self) -> u64 {
        self.files_verified.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn files_deleted(&self) -> u64 {
        self.files_deleted.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn bytes_deleted(&self) -> u64 {
        self.bytes_deleted.load(Ordering::Relaxed)
    }
}
