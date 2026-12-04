//! Durable record of how the last OS update ended.
//!
//! `avocadoctl update status` reads this file, so it must survive a reboot and
//! never be observable half-written. Recording is best effort: a failure to
//! write must never change the commit or rollback decision.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMAT_VERSION: u32 = 1;
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Verified,
    CommitFailed,
    RolledBack,
    RollbackFailed,
    Interrupted,
    FailedNoRollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRecord {
    pub format_version: u32,
    pub outcome: Outcome,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub os_build_id: Option<String>,
    #[serde(default)]
    pub previous_slot: Option<String>,
    #[serde(default)]
    pub new_slot: Option<String>,
    pub recorded_at_unix: u64,
    #[serde(default)]
    pub boot_id: Option<String>,
    /// The `update_id` of the marker this outcome was recorded for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
}

impl OutcomeRecord {
    /// A record stamped with the system clock and the current boot ID.
    pub fn new(outcome: Outcome) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::new_at(outcome, now, current_boot_id())
    }

    /// Same as `new` with the clock and boot ID supplied, for tests.
    pub fn new_at(outcome: Outcome, recorded_at_unix: u64, boot_id: Option<String>) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            outcome,
            reason: None,
            note: None,
            os_build_id: None,
            previous_slot: None,
            new_slot: None,
            recorded_at_unix,
            boot_id,
            update_id: None,
        }
    }
}

/// Note on a commit that ran without a health trial because the marker named
/// no conditions.
pub const NO_CONDITIONS: &str = "no conditions";
/// Note on an update rolled back because its commit actions failed, so a
/// consumer can tell that cause from a failed verification without parsing
/// the reason text.
pub const COMMIT_FAILED_NOTE: &str = "commit failed";
/// Reason recorded when a streamed body does not match its signed entry.
pub const STREAM_DIGEST_MISMATCH: &str = "stream digest mismatch";

impl OutcomeRecord {
    /// A record for the update `marker` describes.
    pub fn for_marker(marker: &crate::os_update::PendingUpdate, outcome: Outcome) -> Self {
        let mut record = OutcomeRecord::new(outcome);
        record.os_build_id = Some(marker.os_build_id.clone());
        record.previous_slot = Some(marker.previous_slot.clone());
        record.new_slot = marker.new_slot.clone();
        record.update_id = marker.update_id.clone();
        record
    }
}

/// The reason of a `rollback_failed` record: why the rollback was started and
/// why it failed, so neither is lost.
pub fn rollback_failed_reason(cause: &str, error: &str) -> String {
    format!("{cause}; rollback failed: {error}")
}

/// The kernel's ID of the running boot, if readable.
pub fn current_boot_id() -> Option<String> {
    fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug)]
pub enum Loaded {
    /// No file, or an empty one: no update outcome has been recorded.
    Missing,
    Present(OutcomeRecord),
    /// The file exists but cannot be parsed; carries the reason.
    Unreadable(String),
}

pub fn outcome_path(base_dir: &Path) -> PathBuf {
    base_dir.join("last-update-outcome.json")
}

pub fn load(path: &Path) -> Loaded {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Missing,
        Err(e) => return Loaded::Unreadable(format!("cannot read {}: {e}", path.display())),
    };
    if bytes.is_empty() {
        return Loaded::Missing;
    }
    match serde_json::from_slice(&bytes) {
        Ok(v) => Loaded::Present(v),
        Err(e) => Loaded::Unreadable(format!("cannot parse {}: {e}", path.display())),
    }
}

/// Write the record so a reader never sees a partial file: temp file in the
/// same directory, fsync, rename over the target, fsync the directory.
pub fn save(path: &Path, record: &OutcomeRecord) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(record).map_err(io::Error::other)?;
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "record path has no file name"))?
        .to_os_string();
    tmp_name.push(".new");
    let tmp = path.with_file_name(tmp_name);
    let written = fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(&json)?;
        f.sync_all()
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Save the record under `base_dir`, reporting a failure on stderr only.
pub fn record_best_effort(base_dir: &Path, record: &OutcomeRecord) {
    let path = outcome_path(base_dir);
    if let Err(e) = save(&path, record) {
        eprintln!(
            "warning: could not record update outcome at {}: {e}",
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn sample() -> OutcomeRecord {
        OutcomeRecord {
            format_version: 1,
            outcome: Outcome::RolledBack,
            reason: Some("unit foo.service not active".to_string()),
            note: Some("slot reverted".to_string()),
            os_build_id: Some("build-42".to_string()),
            previous_slot: Some("a".to_string()),
            new_slot: Some("b".to_string()),
            recorded_at_unix: 1_700_000_000,
            boot_id: Some("boot-1".to_string()),
            update_id: None,
        }
    }

    #[test]
    fn outcome_record_outcomes_serialize_to_exact_names() {
        let cases = [
            (Outcome::Verified, "verified"),
            (Outcome::CommitFailed, "commit_failed"),
            (Outcome::RolledBack, "rolled_back"),
            (Outcome::RollbackFailed, "rollback_failed"),
            (Outcome::Interrupted, "interrupted"),
            (Outcome::FailedNoRollback, "failed_no_rollback"),
        ];
        for (o, name) in cases {
            assert_eq!(serde_json::to_string(&o).unwrap(), format!("\"{name}\""));
        }
    }

    #[test]
    fn outcome_record_path_is_under_base_dir() {
        assert_eq!(
            outcome_path(Path::new("/var/lib/avocado")),
            PathBuf::from("/var/lib/avocado/last-update-outcome.json")
        );
    }

    #[test]
    fn outcome_record_save_then_load_round_trips() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(dir.path());
        save(&path, &sample()).unwrap();
        match load(&path) {
            Loaded::Present(r) => assert_eq!(r, sample()),
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn outcome_record_second_save_replaces_first() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(dir.path());
        save(&path, &sample()).unwrap();
        let mut second = sample();
        second.outcome = Outcome::Verified;
        second.reason = None;
        save(&path, &second).unwrap();
        match load(&path) {
            Loaded::Present(r) => assert_eq!(r, second),
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn outcome_record_save_leaves_no_temporary_file() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(dir.path());
        save(&path, &sample()).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            vec![std::ffi::OsString::from("last-update-outcome.json")]
        );
    }

    #[test]
    fn outcome_record_stray_temporary_file_does_not_change_load() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(dir.path());
        save(&path, &sample()).unwrap();
        let stray = dir.path().join("last-update-outcome.json.new");
        fs::write(&stray, "{ partial").unwrap();
        match load(&path) {
            Loaded::Present(r) => assert_eq!(r, sample()),
            other => panic!("expected Present, got {other:?}"),
        }
        save(&path, &sample()).unwrap();
        assert!(!stray.exists());
    }

    #[test]
    fn outcome_record_missing_file_loads_as_missing() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(load(&outcome_path(dir.path())), Loaded::Missing));
    }

    #[test]
    fn outcome_record_non_json_loads_as_unreadable_with_path() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(dir.path());
        fs::write(&path, "this is not json").unwrap();
        match load(&path) {
            Loaded::Unreadable(reason) => {
                assert!(reason.contains(&path.display().to_string()), "{reason}")
            }
            other => panic!("expected Unreadable, got {other:?}"),
        }
    }

    #[test]
    fn outcome_record_save_to_missing_directory_errors() {
        let dir = TempDir::new().unwrap();
        let path = outcome_path(&dir.path().join("absent"));
        assert!(save(&path, &sample()).is_err());
    }

    #[test]
    fn outcome_record_best_effort_does_not_panic_on_failure() {
        let dir = TempDir::new().unwrap();
        record_best_effort(&dir.path().join("absent"), &sample());
    }

    #[test]
    fn outcome_record_best_effort_writes_record() {
        let dir = TempDir::new().unwrap();
        record_best_effort(dir.path(), &sample());
        assert!(matches!(
            load(&outcome_path(dir.path())),
            Loaded::Present(_)
        ));
    }

    #[test]
    fn outcome_record_new_at_fills_clock_and_boot_id() {
        let r = OutcomeRecord::new_at(Outcome::Verified, 1234, Some("bid".to_string()));
        assert_eq!(r.format_version, 1);
        assert_eq!(r.outcome, Outcome::Verified);
        assert_eq!(r.recorded_at_unix, 1234);
        assert_eq!(r.boot_id.as_deref(), Some("bid"));
        assert_eq!(r.reason, None);
        let now = OutcomeRecord::new(Outcome::Verified);
        assert!(now.recorded_at_unix > 1_700_000_000);
    }
}
