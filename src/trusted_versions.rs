//! Persistent record of the highest metadata versions an update has accepted.
//!
//! The update path compares freshly fetched versions against this store to
//! reject a rollback to older metadata. A damaged store must never block an
//! update, so `load` reports an unreadable file instead of failing.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedVersions {
    #[serde(default)]
    pub timestamp: Option<u64>,
    #[serde(default)]
    pub snapshot: Option<u64>,
    #[serde(default)]
    pub targets: Option<u64>,
    #[serde(default)]
    pub last_update_unix: Option<u64>,
    /// sha256 of the `root.json` the versions above were accepted under. A
    /// different root (a rotation) starts a new baseline.
    #[serde(default)]
    pub root_sha256: Option<String>,
    /// During rotation the store is written before root.json. Either root
    /// can survive a restart. The next accepted update clears this binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_root_sha256: Option<String>,
}

impl TrustedVersions {
    pub fn binds_to(&self, hash: &str) -> bool {
        self.root_sha256.as_deref() == Some(hash)
            || self.previous_root_sha256.as_deref() == Some(hash)
    }
}

#[derive(Debug)]
pub enum Loaded {
    /// No file, or an empty one: nothing to compare against.
    Missing,
    Present(TrustedVersions),
    /// The file exists but cannot be parsed; carries the reason.
    Unreadable(String),
}

pub fn store_path(base_dir: &Path) -> PathBuf {
    base_dir.join("metadata").join("trusted-versions.json")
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

/// Write the store so a reader never sees a partial file: temp file in the
/// same directory, fsync, rename over the target, fsync the directory.
pub fn save(path: &Path, v: &TrustedVersions) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(v).map_err(io::Error::other)?;
    write_atomic(path, &json)
}

/// Replace `path` with `bytes` so a crash leaves either the old or the new
/// file, never a partial one: write a sibling, sync it, rename it over `path`,
/// then sync the directory.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_file(path, bytes, None)?;
    sync_parent(path)
}

pub fn sync_parent(path: &Path) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Return success exactly when rename commits. The caller syncs the parent
/// separately so a sync failure cannot be mistaken for a failed rename.
pub fn replace_file(
    path: &Path,
    bytes: &[u8],
    mtime: Option<std::time::SystemTime>,
) -> io::Result<()> {
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_os_string();
    tmp_name.push(".new");
    let tmp = path.with_file_name(tmp_name);
    let written = fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        if let Some(time) = mtime {
            f.set_modified(time)?;
        }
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn sample() -> TrustedVersions {
        TrustedVersions {
            timestamp: Some(7),
            snapshot: Some(5),
            targets: Some(3),
            last_update_unix: Some(1_700_000_000),
            previous_root_sha256: None,
            root_sha256: Some("ab".repeat(32)),
        }
    }

    #[test]
    fn trusted_versions_save_then_load_round_trips() {
        let dir = TempDir::new().unwrap();
        let path = store_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        save(&path, &sample()).unwrap();
        match load(&path) {
            Loaded::Present(v) => assert_eq!(v, sample()),
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn trusted_versions_store_path_is_under_metadata() {
        assert_eq!(
            store_path(Path::new("/var/lib/avocado")),
            PathBuf::from("/var/lib/avocado/metadata/trusted-versions.json")
        );
    }

    #[test]
    fn trusted_versions_missing_file_loads_as_missing() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(
            load(&dir.path().join("nope.json")),
            Loaded::Missing
        ));
    }

    #[test]
    fn trusted_versions_empty_file_loads_as_missing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.json");
        fs::write(&path, "").unwrap();
        assert!(matches!(load(&path), Loaded::Missing));
    }

    #[test]
    fn trusted_versions_non_json_loads_as_unreadable() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.json");
        fs::write(&path, "this is not json").unwrap();
        match load(&path) {
            Loaded::Unreadable(reason) => assert!(!reason.is_empty()),
            other => panic!("expected Unreadable, got {other:?}"),
        }
    }

    #[test]
    fn trusted_versions_unknown_fields_are_ignored() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.json");
        fs::write(&path, r#"{"timestamp":2,"future":"x"}"#).unwrap();
        match load(&path) {
            Loaded::Present(v) => {
                assert_eq!(v.timestamp, Some(2));
                assert_eq!(v.snapshot, None);
            }
            other => panic!("expected Present, got {other:?}"),
        }
    }

    #[test]
    fn trusted_versions_save_leaves_no_temporary_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.json");
        save(&path, &sample()).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("t.json")]);
    }

    #[test]
    fn trusted_versions_stray_temporary_file_does_not_change_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.json");
        save(&path, &sample()).unwrap();
        fs::write(dir.path().join("t.json.new"), "{ partial").unwrap();
        match load(&path) {
            Loaded::Present(v) => assert_eq!(v, sample()),
            other => panic!("expected Present, got {other:?}"),
        }
        // A later save still succeeds and replaces the stray file.
        save(&path, &sample()).unwrap();
        assert!(!dir.path().join("t.json.new").exists());
    }

    #[test]
    fn trusted_versions_save_to_missing_directory_errors() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("absent").join("t.json");
        assert!(save(&path, &sample()).is_err());
    }

    #[test]
    fn trusted_versions_save_to_read_only_directory_errors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let ro = dir.path().join("ro");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
        // Root ignores directory permissions; only assert when they bind.
        let enforced = fs::write(ro.join("probe"), "x").is_err();
        let result = save(&ro.join("t.json"), &sample());
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
        if enforced {
            assert!(result.is_err());
            assert!(!ro.join("t.json").exists());
        }
    }
}
