use super::ApkVersionInfo;
use super::extract_apk_version_from_path;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

const DEFAULT_MAX_APK_CACHE_ENTRIES: usize = 512;

type ApkVersionCacheKey = (PathBuf, u64, Option<i64>);

/// Bounded, thread-safe in-memory cache of extracted `.apk` manifest versions keyed by
/// `(canonical_path, size_bytes, modified_unix_ms)`.
///
/// Rebuilding or replacing an `.apk` in place changes its size or modification timestamp and
/// automatically misses the stale entry.
#[derive(Debug)]
pub struct ApkVersionCache {
    capacity: usize,
    clock: AtomicU64,
    entries: Mutex<HashMap<ApkVersionCacheKey, (u64, Option<ApkVersionInfo>)>>,
}

impl Default for ApkVersionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ApkVersionCache {
    /// Construct a new cache with the default bounded capacity (`512` entries).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_APK_CACHE_ENTRIES)
    }

    /// Construct a new cache bounded to at most `capacity` entries (minimum `1`).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            clock: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Return cached [`ApkVersionInfo`] for `(canonical_path, size_bytes, modified_unix_ms)` or
    /// extract it from disk without holding the cache lock during file I/O.
    #[must_use]
    pub fn get_or_extract(
        &self,
        canonical_path: &Path,
        size_bytes: u64,
        modified_unix_ms: Option<i64>,
    ) -> Option<ApkVersionInfo> {
        self.get_or_extract_with(
            canonical_path,
            size_bytes,
            modified_unix_ms,
            extract_apk_version_from_path,
        )
    }

    fn get_or_extract_with<F>(
        &self,
        canonical_path: &Path,
        size_bytes: u64,
        modified_unix_ms: Option<i64>,
        extractor: F,
    ) -> Option<ApkVersionInfo>
    where
        F: FnOnce(&Path) -> Option<ApkVersionInfo>,
    {
        let key = (canonical_path.to_path_buf(), size_bytes, modified_unix_ms);

        if let Ok(mut guard) = self.entries.lock()
            && let Some((last_used, value)) = guard.get_mut(&key)
        {
            *last_used = self.clock.fetch_add(1, Ordering::Relaxed);
            return value.clone();
        }

        let extracted = extractor(canonical_path);

        if let Ok(mut guard) = self.entries.lock() {
            if !guard.contains_key(&key) {
                // Evict stale entries for the same path first so in-place APK rebuilds don't waste slots.
                guard.retain(|(existing_path, _, _), _| existing_path != canonical_path);
                if guard.len() >= self.capacity
                    && let Some(evict_key) = guard
                        .iter()
                        .min_by_key(|(_, (last_used, _))| *last_used)
                        .map(|(k, _)| k.clone())
                {
                    guard.remove(&evict_key);
                }
            }
            let tick = self.clock.fetch_add(1, Ordering::Relaxed);
            guard.insert(key, (tick, extracted.clone()));
        }

        extracted
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().map_or(0, |guard| guard.len())
    }
}

#[cfg(test)]
mod tests {
    use super::ApkVersionCache;
    use super::ApkVersionInfo;
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    fn sample_info(ver: &str, code: u64) -> ApkVersionInfo {
        ApkVersionInfo {
            package_name: Some("app.teamy.mover".to_owned()),
            version_name: Some(ver.to_owned()),
            version_code: Some(code),
        }
    }

    #[test]
    fn caches_hits_and_invalidates_on_size_or_mtime_change() {
        let cache = ApkVersionCache::with_capacity(4);
        let calls = AtomicUsize::new(0);
        let path = Path::new("builds/app.apk");

        let first = cache.get_or_extract_with(path, 1000, Some(100), |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(sample_info("0.3.2", 6))
        });
        assert_eq!(first, Some(sample_info("0.3.2", 6)));
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Identical key hits cache without calling extractor.
        let second = cache.get_or_extract_with(path, 1000, Some(100), |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(sample_info("0.9.9", 99))
        });
        assert_eq!(second, Some(sample_info("0.3.2", 6)));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.len(), 1);

        // Updated modified timestamp misses and replaces stale slot for same path.
        let rebuilt = cache.get_or_extract_with(path, 1000, Some(200), |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(sample_info("0.3.3", 7))
        });
        assert_eq!(rebuilt, Some(sample_info("0.3.3", 7)));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(cache.len(), 1);

        // Updated size also misses.
        let resized = cache.get_or_extract_with(path, 1024, Some(200), |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            Some(sample_info("0.3.4", 8))
        });
        assert_eq!(resized, Some(sample_info("0.3.4", 8)));
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn evicts_least_recently_used_entry_at_capacity() {
        let cache = ApkVersionCache::with_capacity(2);
        let a = Path::new("a.apk");
        let b = Path::new("b.apk");
        let c = Path::new("c.apk");

        let _ = cache.get_or_extract_with(a, 10, Some(1), |_| Some(sample_info("1.0", 1)));
        let _ = cache.get_or_extract_with(b, 10, Some(1), |_| Some(sample_info("2.0", 2)));
        // Touch `a` so `b` becomes least recently used.
        let _ = cache.get_or_extract_with(a, 10, Some(1), |_| panic!("a should hit cache"));
        // Insert `c` -> evicts `b`, keeps `a` and `c`.
        let _ = cache.get_or_extract_with(c, 10, Some(1), |_| Some(sample_info("3.0", 3)));
        assert_eq!(cache.len(), 2);

        let a_hit = cache.get_or_extract_with(a, 10, Some(1), |_| panic!("a should remain cached"));
        assert_eq!(a_hit, Some(sample_info("1.0", 1)));

        let b_calls = AtomicUsize::new(0);
        let _ = cache.get_or_extract_with(b, 10, Some(1), |_| {
            b_calls.fetch_add(1, Ordering::Relaxed);
            Some(sample_info("2.0", 2))
        });
        assert_eq!(b_calls.load(Ordering::Relaxed), 1);
    }
}
