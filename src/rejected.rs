//! Runtimes this device refused or rolled back, so a re-send of the same
//! runtime is not tried again.
//!
//! The outcome record keeps only the latest result, so the next unrelated
//! update would erase the memory. An unreadable file loads as empty: failing
//! closed would refuse every update and strand a device that can no longer be
//! fixed remotely.

use crate::outcome::{Outcome, OutcomeRecord, COMMIT_FAILED_NOTE};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMAT_VERSION: u32 = 1;
/// Entries kept; the oldest are dropped first.
pub const MAX_ENTRIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedEntry {
    pub runtime_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    pub rejected_at_unix: u64,
}

impl RejectedEntry {
    /// An entry stamped with the system clock.
    pub fn new(runtime_id: &str, reason: &str, update_id: Option<String>) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            runtime_id: runtime_id.to_string(),
            reason: reason.to_string(),
            update_id,
            rejected_at_unix: now,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Stored {
    format_version: u32,
    entries: Vec<RejectedEntry>,
}

pub fn rejected_path(base_dir: &Path) -> PathBuf {
    base_dir.join("rejected-runtimes.json")
}

/// The entries, oldest first. A missing file is empty; one that cannot be read
/// or parsed is empty too, with one warning naming the file.
pub fn load(base_dir: &Path) -> Vec<RejectedEntry> {
    match load_checked(base_dir) {
        Ok(entries) => entries,
        Err(e) => {
            warn_unreadable(&rejected_path(base_dir), &e.to_string());
            Vec::new()
        }
    }
}

/// Like [`load`], but a file that exists and cannot be read is an error, so a
/// writer refuses to replace entries it never saw. A missing, empty or
/// unparseable file is empty.
fn load_checked(base_dir: &Path) -> io::Result<Vec<RejectedEntry>> {
    let path = rejected_path(base_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    match serde_json::from_slice::<Stored>(&bytes) {
        Ok(stored) => Ok(stored.entries),
        Err(e) => {
            warn_unreadable(&path, &e.to_string());
            Ok(Vec::new())
        }
    }
}

/// The entry that refuses `runtime_id`, unless it is the active runtime: a
/// re-send of the active runtime is the already-current no-op, not a refusal.
/// The one rule behind every add path (TUF and varlink).
pub fn refusing_entry(
    base_dir: &Path,
    runtime_id: &str,
    active_runtime_id: Option<&str>,
) -> Option<RejectedEntry> {
    if active_runtime_id == Some(runtime_id) {
        return None;
    }
    load(base_dir)
        .into_iter()
        .find(|e| e.runtime_id == runtime_id)
}

/// Held while the store is read, changed and written, so the gate, `runtime
/// reject` and `runtime unreject` (each under a different lock of their own)
/// never lose each other's entries.
struct StoreLock(fs::File);

const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn lock_store(base_dir: &Path) -> io::Result<StoreLock> {
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(base_dir.join(".rejected.lock"))?;
    let deadline = std::time::Instant::now() + LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(StoreLock(file)),
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "the rejected-runtime record is locked by another writer",
                ))
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn warn_unreadable(path: &Path, error: &str) {
    eprintln!(
        "warning: ignoring unreadable rejected-runtime record {}: {error}",
        path.display()
    );
}

pub fn is_rejected(base_dir: &Path, runtime_id: &str) -> bool {
    load(base_dir).iter().any(|e| e.runtime_id == runtime_id)
}

/// Record `entry`, replacing any entry for the same runtime and keeping the
/// `MAX_ENTRIES` most recent. Refuses, writing nothing, when the existing file
/// cannot be read.
pub fn add(base_dir: &Path, entry: RejectedEntry) -> io::Result<()> {
    let _lock = lock_store(base_dir)?;
    let mut entries = load_checked(base_dir)?;
    entries.retain(|e| e.runtime_id != entry.runtime_id);
    entries.push(entry);
    if entries.len() > MAX_ENTRIES {
        let excess = entries.len() - MAX_ENTRIES;
        entries.drain(..excess);
    }
    save(base_dir, entries)
}

/// Forget `runtime_id`; true when an entry was removed.
pub fn remove(base_dir: &Path, runtime_id: &str) -> io::Result<bool> {
    let _lock = match lock_store(base_dir) {
        Ok(lock) => lock,
        // No base directory means nothing was ever recorded.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let mut entries = load_checked(base_dir)?;
    let before = entries.len();
    entries.retain(|e| e.runtime_id != runtime_id);
    if entries.len() == before {
        return Ok(false);
    }
    save(base_dir, entries)?;
    Ok(true)
}

/// Reject the runtime `record` concerns when it ended in `rolled_back`,
/// `rollback_failed` or `failed_no_rollback`. True when an entry was written.
/// A failed bootloader commit is recorded as `rolled_back` with
/// [`COMMIT_FAILED_NOTE`] and is not a rejection.
pub fn reject_for_outcome(base_dir: &Path, record: &OutcomeRecord) -> bool {
    if !matches!(
        record.outcome,
        Outcome::RolledBack | Outcome::RollbackFailed | Outcome::FailedNoRollback
    ) || record.note.as_deref() == Some(COMMIT_FAILED_NOTE)
    {
        return false;
    }
    let Some(runtime_id) = record.runtime_id.as_deref() else {
        return false;
    };
    let reason = record
        .reason
        .clone()
        .unwrap_or_else(|| format!("{:?}", record.outcome));
    let entry = RejectedEntry::new(runtime_id, &reason, record.update_id.clone());
    match add(base_dir, entry) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "warning: could not record rejected runtime at {}: {e}",
                rejected_path(base_dir).display()
            );
            false
        }
    }
}
/// Move a file that exists but cannot be parsed to `<name>.bad`, replacing an
/// older one, so the write that follows does not silently erase earlier
/// rejections. Warns once naming both files; a failed move only warns, since
/// the write must still be attempted.
fn set_aside_unparseable(path: &Path) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    if bytes.is_empty() || serde_json::from_slice::<Stored>(&bytes).is_ok() {
        return;
    }
    let mut bad_name = path.as_os_str().to_os_string();
    bad_name.push(".bad");
    let bad = PathBuf::from(bad_name);
    match fs::rename(path, &bad) {
        Ok(()) => eprintln!(
            "warning: rejected-runtime record {} is unreadable; moved it to {} and starting a new one",
            path.display(),
            bad.display()
        ),
        Err(e) => eprintln!(
            "warning: rejected-runtime record {} is unreadable and could not be moved to {}: {e}",
            path.display(),
            bad.display()
        ),
    }
}

/// The refusal text for a rejected runtime, shared by every refusal site so the
/// message names the runtime, the reason and the way out.
pub fn refusal(runtime: &str, reason: &str) -> String {
    format!(
        "runtime {runtime} is rejected ({reason}); run 'avocadoctl runtime unreject {runtime}' to allow it again"
    )
}

const TEMP_MARKER: &str = ".new";

/// A temp-file suffix no other write shares: the process id plus a counter, so
/// two writers never truncate each other's file even if the lock is skipped.
fn temp_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{TEMP_MARKER}.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Remove temp files a crashed write left behind. Runs under the store lock,
/// so none belongs to a live writer.
fn sweep_stale_temporaries(path: &Path, file_name: &std::ffi::OsStr) {
    let Some(dir) = path.parent() else { return };
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{}{TEMP_MARKER}", file_name.to_string_lossy());
    for entry in read_dir.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Write so a reader never sees a partial file: temp file in the same
/// directory, fsync, rename over the target, fsync the directory.
fn save(base_dir: &Path, entries: Vec<RejectedEntry>) -> io::Result<()> {
    let path = rejected_path(base_dir);
    set_aside_unparseable(&path);
    let json = serde_json::to_vec_pretty(&Stored {
        format_version: FORMAT_VERSION,
        entries,
    })
    .map_err(io::Error::other)?;
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "record path has no file name"))?
        .to_os_string();
    sweep_stale_temporaries(&path, &tmp_name);
    tmp_name.push(temp_suffix());
    let tmp = path.with_file_name(tmp_name);
    let written = fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(&json)?;
        f.sync_all()
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outcome::UpdateKind;
    use tempfile::TempDir;

    fn entry(id: &str, at: u64) -> RejectedEntry {
        RejectedEntry {
            runtime_id: id.to_string(),
            reason: format!("reason {id}"),
            update_id: Some(format!("u-{id}")),
            rejected_at_unix: at,
        }
    }

    fn record(outcome: Outcome, runtime_id: Option<&str>) -> OutcomeRecord {
        let mut r = OutcomeRecord::new_at(outcome, 10, None).with_runtime(
            UpdateKind::Runtime,
            runtime_id.map(str::to_string),
            Some("rt-prev".to_string()),
        );
        r.reason = Some("health check failed".to_string());
        r.update_id = Some("upd-1".to_string());
        r
    }

    #[test]
    fn rejected_store_add_then_load_returns_entry() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        assert_eq!(load(dir.path()), vec![entry("rt-1", 5)]);
        assert!(is_rejected(dir.path(), "rt-1"));
        assert!(!is_rejected(dir.path(), "rt-2"));
    }

    #[test]
    fn rejected_store_add_over_a_corrupt_file_keeps_the_old_bytes_aside() {
        let dir = TempDir::new().unwrap();
        let path = rejected_path(dir.path());
        fs::write(&path, "{not json").unwrap();

        add(dir.path(), entry("rt-1", 5)).unwrap();

        let bad = dir.path().join("rejected-runtimes.json.bad");
        assert_eq!(fs::read(&bad).unwrap(), b"{not json");
        assert_eq!(load(dir.path()), vec![entry("rt-1", 5)]);
    }

    #[test]
    fn rejected_store_a_second_corruption_replaces_the_older_bad_file() {
        let dir = TempDir::new().unwrap();
        let path = rejected_path(dir.path());
        let bad = dir.path().join("rejected-runtimes.json.bad");
        fs::write(&bad, "first").unwrap();
        fs::write(&path, "second").unwrap();

        add(dir.path(), entry("rt-1", 5)).unwrap();

        assert_eq!(fs::read(&bad).unwrap(), b"second");
    }

    #[test]
    fn rejected_store_a_healthy_file_is_never_moved_aside() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        add(dir.path(), entry("rt-2", 6)).unwrap();
        assert!(remove(dir.path(), "rt-1").unwrap());

        assert!(!dir.path().join("rejected-runtimes.json.bad").exists());
        assert_eq!(load(dir.path()), vec![entry("rt-2", 6)]);
    }

    #[test]
    fn rejected_store_refusal_names_the_runtime_reason_and_the_way_out() {
        assert_eq!(
            refusal("rt-1", "why"),
            "runtime rt-1 is rejected (why); run 'avocadoctl runtime unreject rt-1' to allow it again"
        );
    }

    #[test]
    fn rejected_store_missing_file_loads_empty() {
        let dir = TempDir::new().unwrap();
        assert!(load(dir.path()).is_empty());
    }

    #[test]
    fn rejected_store_add_same_id_replaces_entry() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        add(dir.path(), entry("rt-2", 6)).unwrap();
        let mut again = entry("rt-1", 9);
        again.reason = "second".to_string();
        add(dir.path(), again.clone()).unwrap();
        assert_eq!(load(dir.path()), vec![entry("rt-2", 6), again]);
    }

    #[test]
    fn rejected_store_33rd_add_drops_oldest() {
        let dir = TempDir::new().unwrap();
        for i in 0..33u64 {
            add(dir.path(), entry(&format!("rt-{i}"), i)).unwrap();
        }
        let ids: Vec<_> = load(dir.path()).into_iter().map(|e| e.runtime_id).collect();
        assert_eq!(ids.len(), 32);
        assert_eq!(ids.first().map(String::as_str), Some("rt-1"));
        assert_eq!(ids.last().map(String::as_str), Some("rt-32"));
        assert!(!is_rejected(dir.path(), "rt-0"));
    }

    #[test]
    fn rejected_store_damaged_file_loads_empty() {
        let dir = TempDir::new().unwrap();
        fs::write(rejected_path(dir.path()), "{ not json").unwrap();
        assert!(load(dir.path()).is_empty());
        assert!(!is_rejected(dir.path(), "rt-1"));
    }

    #[test]
    fn rejected_store_wrong_shape_loads_empty() {
        let dir = TempDir::new().unwrap();
        fs::write(rejected_path(dir.path()), r#"{"entries":"x"}"#).unwrap();
        assert!(load(dir.path()).is_empty());
    }

    #[test]
    fn rejected_store_add_over_damaged_file_starts_fresh() {
        let dir = TempDir::new().unwrap();
        fs::write(rejected_path(dir.path()), "garbage").unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        assert_eq!(load(dir.path()), vec![entry("rt-1", 5)]);
    }

    #[test]
    fn rejected_store_remove_reports_whether_it_removed() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        assert!(remove(dir.path(), "rt-1").unwrap());
        assert!(!is_rejected(dir.path(), "rt-1"));
        assert!(!remove(dir.path(), "rt-1").unwrap());
        assert!(!remove(dir.path(), "never-there").unwrap());
    }

    #[test]
    fn rejected_store_save_leaves_no_temporary_file() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        let mut names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                std::ffi::OsString::from(".rejected.lock"),
                std::ffi::OsString::from("rejected-runtimes.json")
            ]
        );
    }

    #[test]
    fn rejected_store_temporary_names_are_unique_per_write() {
        let a = temp_suffix();
        let b = temp_suffix();
        assert_ne!(a, b);
        assert!(a.contains(&std::process::id().to_string()), "{a}");
    }

    #[test]
    fn rejected_store_concurrent_adds_from_threads_all_persist() {
        let dir = TempDir::new().unwrap();
        let base = dir.path().to_path_buf();
        let handles: Vec<_> = (0..8u64)
            .map(|i| {
                let base = base.clone();
                std::thread::spawn(move || {
                    add(&base, entry(&format!("rt-{i}"), i)).unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let mut ids: Vec<_> = load(&base).into_iter().map(|e| e.runtime_id).collect();
        ids.sort();
        let want: Vec<_> = (0..8).map(|i| format!("rt-{i}")).collect();
        assert_eq!(ids, want);
    }

    #[test]
    fn rejected_store_add_waits_for_a_held_lock_then_writes() {
        let dir = TempDir::new().unwrap();
        let held = lock_store(dir.path()).unwrap();
        let base = dir.path().to_path_buf();
        let writer = std::thread::spawn(move || add(&base, entry("rt-1", 5)));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(load(dir.path()).is_empty(), "wrote while the lock was held");
        drop(held);
        writer.join().unwrap().unwrap();
        assert_eq!(load(dir.path()), vec![entry("rt-1", 5)]);
    }

    #[test]
    fn rejected_store_add_over_an_unreadable_file_refuses_and_keeps_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        let path = rejected_path(dir.path());
        let before = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&path).is_ok() {
            // Running as root: the permission bits do not stop the read.
            return;
        }

        assert!(add(dir.path(), entry("rt-2", 6)).is_err());
        assert!(remove(dir.path(), "rt-1").is_err());
        assert!(load(dir.path()).is_empty(), "load still reads as empty");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn rejected_store_refusing_entry_exempts_the_active_runtime() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        assert!(refusing_entry(dir.path(), "rt-1", Some("rt-1")).is_none());
        assert_eq!(
            refusing_entry(dir.path(), "rt-1", Some("rt-9")),
            Some(entry("rt-1", 5))
        );
        assert!(refusing_entry(dir.path(), "rt-1", None).is_some());
        assert!(refusing_entry(dir.path(), "rt-2", None).is_none());
    }

    #[test]
    fn rejected_store_a_commit_failed_rollback_is_not_a_rejection() {
        let dir = TempDir::new().unwrap();
        let mut rec = record(Outcome::RolledBack, Some("rt-2"));
        rec.note = Some(COMMIT_FAILED_NOTE.to_string());
        assert!(!reject_for_outcome(dir.path(), &rec));
        assert!(load(dir.path()).is_empty());
        assert!(!rejected_path(dir.path()).exists());

        let mut plain = record(Outcome::RolledBack, Some("rt-2"));
        plain.note = Some("something else".to_string());
        assert!(reject_for_outcome(dir.path(), &plain));
        assert!(is_rejected(dir.path(), "rt-2"));
    }

    #[test]
    fn rejected_store_stray_temporary_file_does_not_change_load() {
        let dir = TempDir::new().unwrap();
        add(dir.path(), entry("rt-1", 5)).unwrap();
        let stray = dir.path().join("rejected-runtimes.json.new");
        fs::write(&stray, "{ partial").unwrap();
        assert_eq!(load(dir.path()), vec![entry("rt-1", 5)]);
        add(dir.path(), entry("rt-2", 6)).unwrap();
        assert!(!stray.exists());
    }

    #[test]
    fn rejected_store_add_to_missing_directory_errors() {
        let dir = TempDir::new().unwrap();
        assert!(add(&dir.path().join("absent"), entry("rt-1", 5)).is_err());
    }

    #[test]
    fn rejected_store_outcomes_that_reject() {
        for outcome in [
            Outcome::RolledBack,
            Outcome::RollbackFailed,
            Outcome::FailedNoRollback,
        ] {
            let dir = TempDir::new().unwrap();
            assert!(
                reject_for_outcome(dir.path(), &record(outcome, Some("rt-2"))),
                "{outcome:?}"
            );
            let entries = load(dir.path());
            assert_eq!(entries.len(), 1, "{outcome:?}");
            assert_eq!(entries[0].runtime_id, "rt-2");
            assert_eq!(entries[0].reason, "health check failed");
            assert_eq!(entries[0].update_id.as_deref(), Some("upd-1"));
        }
    }

    #[test]
    fn rejected_store_outcomes_that_do_not_reject() {
        for outcome in [
            Outcome::Verified,
            Outcome::CommitFailed,
            Outcome::Interrupted,
            Outcome::Rejected,
        ] {
            let dir = TempDir::new().unwrap();
            assert!(
                !reject_for_outcome(dir.path(), &record(outcome, Some("rt-2"))),
                "{outcome:?}"
            );
            assert!(load(dir.path()).is_empty(), "{outcome:?}");
            assert!(!rejected_path(dir.path()).exists(), "{outcome:?}");
        }
    }

    #[test]
    fn rejected_store_record_without_runtime_id_rejects_nothing() {
        let dir = TempDir::new().unwrap();
        assert!(!reject_for_outcome(
            dir.path(),
            &record(Outcome::RolledBack, None)
        ));
        assert!(load(dir.path()).is_empty());
    }

    #[test]
    fn rejected_store_reject_for_outcome_reports_false_when_write_fails() {
        let dir = TempDir::new().unwrap();
        assert!(!reject_for_outcome(
            &dir.path().join("absent"),
            &record(Outcome::RolledBack, Some("rt-2"))
        ));
    }
}
