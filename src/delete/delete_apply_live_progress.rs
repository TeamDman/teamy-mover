use super::delete_apply_phase::DeleteApplyPhase;
use super::delete_mode::DeleteMode;
use super::delete_root_id::DeleteRootId;
use super::delete_root_live_progress::DeleteRootLiveProgress;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Lock-free aggregate and per-root progress state for `teamy-mover delete apply`.
///
/// Workers update atomic file/byte counters directly on the hot path so UI rendering never stalls
/// deletion I/O.
#[derive(Debug)]
pub struct DeleteApplyLiveProgress {
    phase: AtomicU8,
    mode: Mutex<Option<DeleteMode>>,
    total_entries: AtomicU64,
    completed_entries: AtomicU64,
    failed_entries: AtomicU64,
    total_files: AtomicU64,
    files_verified: AtomicU64,
    files_deleted: AtomicU64,
    total_bytes: AtomicU64,
    bytes_deleted: AtomicU64,
    empty_dirs_pruned: AtomicU64,
    roots_ordered: RwLock<Vec<Arc<DeleteRootLiveProgress>>>,
    roots_by_id: RwLock<HashMap<Option<DeleteRootId>, Arc<DeleteRootLiveProgress>>>,
    active_entries: Mutex<Vec<String>>,
}

impl Default for DeleteApplyLiveProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl DeleteApplyLiveProgress {
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: AtomicU8::new(DeleteApplyPhase::LoadingPlan.as_u8()),
            mode: Mutex::new(None),
            total_entries: AtomicU64::new(0),
            completed_entries: AtomicU64::new(0),
            failed_entries: AtomicU64::new(0),
            total_files: AtomicU64::new(0),
            files_verified: AtomicU64::new(0),
            files_deleted: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            bytes_deleted: AtomicU64::new(0),
            empty_dirs_pruned: AtomicU64::new(0),
            roots_ordered: RwLock::new(Vec::new()),
            roots_by_id: RwLock::new(HashMap::new()),
            active_entries: Mutex::new(Vec::new()),
        }
    }

    pub fn set_phase(&self, phase: DeleteApplyPhase) {
        self.phase.store(phase.as_u8(), Ordering::Release);
    }

    #[must_use]
    pub fn phase(&self) -> DeleteApplyPhase {
        DeleteApplyPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    #[must_use]
    pub fn mode(&self) -> Option<DeleteMode> {
        *self
            .mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn configure_plan(
        &self,
        mode: DeleteMode,
        total_entries: u64,
        total_files: u64,
        total_bytes: u64,
        mut roots: Vec<Arc<DeleteRootLiveProgress>>,
    ) {
        *self
            .mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(mode);
        self.total_entries.store(total_entries, Ordering::Release);
        self.total_files.store(total_files, Ordering::Release);
        self.total_bytes.store(total_bytes, Ordering::Release);
        roots.sort_by(|a, b| {
            b.planned_bytes
                .cmp(&a.planned_bytes)
                .then_with(|| a.label.cmp(&b.label))
        });
        let map: HashMap<Option<DeleteRootId>, Arc<DeleteRootLiveProgress>> = roots
            .iter()
            .map(|root| (root.root_id, Arc::clone(root)))
            .collect();
        *self
            .roots_by_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = map;
        *self
            .roots_ordered
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = roots;
    }

    #[must_use]
    pub fn root_handle(&self, root_id: Option<DeleteRootId>) -> Option<Arc<DeleteRootLiveProgress>> {
        self.roots_by_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&root_id)
            .cloned()
    }

    #[must_use]
    pub fn roots(&self) -> Vec<Arc<DeleteRootLiveProgress>> {
        self.roots_ordered
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn entry_started(&self, display_label: String) {
        let mut active = self
            .active_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active.push(display_label);
    }

    pub fn entry_finished(
        &self,
        display_label: &str,
        root_id: Option<DeleteRootId>,
        succeeded: bool,
    ) {
        {
            let mut active = self
                .active_entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = active.iter().position(|item| item == display_label) {
                active.remove(pos);
            }
        }
        if succeeded {
            self.completed_entries.fetch_add(1, Ordering::Relaxed);
            if let Some(root) = self.root_handle(root_id) {
                root.completed_entries.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.failed_entries.fetch_add(1, Ordering::Relaxed);
            if let Some(root) = self.root_handle(root_id) {
                root.failed_entries.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_verified_files(&self, root: Option<&DeleteRootLiveProgress>, count: u64) {
        if count == 0 {
            return;
        }
        self.files_verified.fetch_add(count, Ordering::Relaxed);
        if let Some(root) = root {
            root.files_verified.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn record_deleted_files(
        &self,
        root: Option<&DeleteRootLiveProgress>,
        files: u64,
        bytes: u64,
    ) {
        if files > 0 {
            self.files_deleted.fetch_add(files, Ordering::Relaxed);
            if let Some(root) = root {
                root.files_deleted.fetch_add(files, Ordering::Relaxed);
            }
        }
        if bytes > 0 {
            self.bytes_deleted.fetch_add(bytes, Ordering::Relaxed);
            if let Some(root) = root {
                root.bytes_deleted.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn record_empty_dir_pruned(&self) {
        self.empty_dirs_pruned.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn total_entries(&self) -> u64 {
        self.total_entries.load(Ordering::Relaxed)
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
    pub fn total_files(&self) -> u64 {
        self.total_files.load(Ordering::Relaxed)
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
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn bytes_deleted(&self) -> u64 {
        self.bytes_deleted.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn empty_dirs_pruned(&self) -> u64 {
        self.empty_dirs_pruned.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn active_entries(&self) -> Vec<String> {
        self.active_entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}
