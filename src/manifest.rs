use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_AVOCADO_DIR: &str = "/var/lib/avocado";
pub const ACTIVE_LINK_NAME: &str = "active";
pub const RUNTIMES_DIR_NAME: &str = "runtimes";
pub const MANIFEST_FILENAME: &str = "manifest.json";
pub const IMAGES_DIR_NAME: &str = "images";
pub const METADATA_FILENAME: &str = "metadata.json";

/// Highest `manifest_version` this build understands.
///
/// Contract with the producer (avocado-cli): a version bump means the manifest
/// carries something an older reader would silently get wrong — a new image
/// type it has no adaptor for, an integrity mechanism it does not check. Fields
/// this build already honors on existing versions are NOT a bump: `root_hash`
/// is an optional v2 field, and a producer that bumped to 3 just for adding it
/// would be refused by the very binaries built to enforce it. Bumping this
/// constant is how a future format becomes acceptable.
pub const MAX_SUPPORTED_MANIFEST_VERSION: u32 = 2;

/// Fixed namespace UUID for generating content-addressable image IDs.
/// Must match the constant used in avocado-cli.
pub const AVOCADO_IMAGE_NAMESPACE: uuid::Uuid = uuid::uuid!("7488fa35-6390-425b-bbbf-b156cfe1eed2");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsBundleRef {
    pub image_id: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_build_id: Option<String>,
}

/// The `bundle_json_sha256` an avocado-cli records in the manifest's
/// `os_bundle` entry: the sha256 of the bundle's `bundle.json`. Read from the
/// raw JSON rather than from [`OsBundleRef`], which is built by literal in many
/// places. `None` when the entry or the field is absent, or the value is not a
/// string, so a malformed value never counts as a digest.
pub fn os_bundle_json_sha256(manifest_json: &str) -> Option<String> {
    let manifest: serde_json::Value = serde_json::from_str(manifest_json).ok()?;
    manifest
        .get("os_bundle")?
        .get("bundle_json_sha256")?
        .as_str()
        .map(str::to_string)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeManifest {
    pub manifest_version: u32,
    pub id: String,
    pub built_at: String,
    pub runtime: RuntimeInfo,
    pub extensions: Vec<ManifestExtension>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_bundle: Option<OsBundleRef>,
    /// Health gate this runtime asks for after activation. Checked in
    /// [`RuntimeManifest::preflight`] with the same bounds as a bundle's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<crate::os_update::HealthConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestExtension {
    pub name: String,
    pub version: String,
    /// UUIDv5 content-addressable image identifier
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// Image type: absent/null = raw squashfs/erofs, "kab" = KAB-wrapped image
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_type: Option<String>,
    /// SHA256 hash of the extension image for integrity verification
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// dm-verity root hash, hex-encoded. When present the image is mounted
    /// through a verity device and every block is checked on every read for as
    /// long as it stays mounted, rather than hashed once before mount.
    ///
    /// The hash tree lives in a sidecar next to the image — see
    /// [`ManifestExtension::resolve_verity_path`]. Absent means no verity, which
    /// is every manifest written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_hash: Option<String>,
    /// Build-time default activation state. Absent/true = auto-activated
    /// at refresh; false = present-but-inactive (user must opt in via
    /// `avocadoctl ext enable`). Skipped from JSON when true to keep
    /// existing manifests serializing byte-identical.
    #[serde(
        default = "ManifestExtension::default_enabled",
        skip_serializing_if = "ManifestExtension::is_default_enabled"
    )]
    pub enabled: bool,
}

impl ManifestExtension {
    fn default_enabled() -> bool {
        true
    }

    fn is_default_enabled(v: &bool) -> bool {
        *v
    }

    /// Returns true if this extension image is a KAB file.
    pub fn is_kab(&self) -> bool {
        self.image_type.as_deref() == Some("kab")
    }

    /// Returns true if this extension carries a dm-verity root hash.
    pub fn has_verity(&self) -> bool {
        self.root_hash.as_deref().is_some_and(|h| !h.is_empty())
    }

    /// Resolve the on-disk path of the dm-verity hash tree sidecar, if this
    /// extension has one. Derived from the image path the same way the image
    /// extension is, so the two always travel together.
    pub fn resolve_verity_path(&self, base_dir: &Path) -> Option<PathBuf> {
        if !self.has_verity() {
            return None;
        }
        let image = self.resolve_path(base_dir);
        Some(image.with_extension("verity"))
    }

    /// Root hash and sidecar path together, or None when the extension is not
    /// verity-backed. The one place that pairs the two, so callers cannot end up
    /// with a hash and no tree or a tree and no hash.
    pub fn verity_spec(
        &self,
        base_dir: &Path,
    ) -> Option<crate::commands::image_adaptor::VeritySpec> {
        let hash_device = self.resolve_verity_path(base_dir)?;
        Some(crate::commands::image_adaptor::VeritySpec {
            root_hash: self.root_hash.clone()?,
            hash_device,
        })
    }

    /// Resolve the on-disk path for this extension image.
    pub fn resolve_path(&self, base_dir: &Path) -> PathBuf {
        let ext = if self.is_kab() { "kab" } else { "raw" };
        if let Some(ref id) = self.image_id {
            base_dir.join(IMAGES_DIR_NAME).join(format!("{id}.{ext}"))
        } else {
            base_dir
                .join(IMAGES_DIR_NAME)
                .join(format!("{}-{}.{ext}", self.name, self.version))
        }
    }
}

impl RuntimeManifest {
    /// Whether this build understands the manifest's format version.
    pub fn is_version_supported(&self) -> bool {
        self.manifest_version <= MAX_SUPPORTED_MANIFEST_VERSION
    }
    /// The `health` section as a trial will read it: known keys only and within
    /// the bounds a bundle's is held to. `manifest_json` is the text the
    /// manifest was parsed from, since parsing drops keys this build does not
    /// know. Run before `runtime_trial::begin` on every path that can start a
    /// trial, because the marker it writes is evaluated as root.
    pub fn check_health(&self, manifest_json: &str) -> Result<(), String> {
        let Some(health) = &self.health else {
            return Ok(());
        };
        let as_bundle = serde_json::from_str::<serde_json::Value>(manifest_json)
            .ok()
            .and_then(|v| v.get("health").cloned())
            .map(|h| serde_json::json!({ "update": { "health": h } }).to_string());
        if let Some(bundle) = as_bundle {
            crate::os_update::check_health_keys(&bundle)
                .map_err(|e| format!("runtime manifest health: {e}"))?;
        }
        crate::os_update::validate_health(health)
            .map_err(|e| format!("runtime manifest health: {e}"))
    }

    /// Everything that must hold before this manifest is activated or merged:
    /// a format version this build understands, and every verity-backed
    /// extension's hash tree present next to its image. Cheap on purpose (no
    /// hashing) so it can run before an unmerge or an activation, where a
    /// failure discovered later would leave the device on a runtime it cannot
    /// use.
    pub fn preflight(&self, base_dir: &Path) -> Result<(), String> {
        if !self.is_version_supported() {
            return Err(format!(
                "runtime manifest version {} is newer than this avocadoctl supports \
                 (max {MAX_SUPPORTED_MANIFEST_VERSION}). It may declare protections \
                 this build cannot enforce. Update avocadoctl.",
                self.manifest_version
            ));
        }
        if let Some(health) = &self.health {
            crate::os_update::validate_health(health)
                .map_err(|e| format!("runtime manifest health: {e}"))?;
        }
        let missing: Vec<String> = self
            .extensions
            .iter()
            .filter_map(|e| e.resolve_verity_path(base_dir))
            .filter(|p| !p.exists())
            .map(|p| p.display().to_string())
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "dm-verity hash tree missing for {} extension(s):\n  {}",
                missing.len(),
                missing.join("\n  ")
            ));
        }
        Ok(())
    }

    /// Resolve the on-disk path for the OS bundle image, if present.
    pub fn resolve_os_bundle_path(&self, base_dir: &Path) -> Option<PathBuf> {
        self.os_bundle.as_ref().map(|b| {
            base_dir
                .join(IMAGES_DIR_NAME)
                .join(format!("{}.raw", b.image_id))
        })
    }

    /// Load a manifest from a specific directory containing manifest.json.
    pub fn load_from(dir: &Path) -> Option<Self> {
        let manifest_path = dir.join(MANIFEST_FILENAME);
        let content = fs::read_to_string(&manifest_path).ok()?;
        serde_json::from_str(&content).ok()
    }

    /// Load the active runtime manifest by following the `active` symlink.
    /// Returns None if no active symlink or manifest file exists.
    pub fn load_active(base_dir: &Path) -> Option<Self> {
        Self::load_active_checked(base_dir).ok().flatten()
    }

    /// Read a stat result as presence, keeping "absent" and "unreadable" apart.
    ///
    /// Only `NotFound` means the entry is not there. A permission or I/O error
    /// says the entry could not be examined, which is the same mistake this
    /// whole change is about: an error read as absence sends the caller down
    /// the legacy path, and legacy means "merge whatever is lying around".
    fn presence_from(res: std::io::Result<fs::Metadata>, what: &str) -> Result<bool, String> {
        match res {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("cannot examine {what}: {e}")),
        }
    }

    /// Whether the `active` entry exists, WITHOUT following it.
    ///
    /// `Path::exists` follows the link, so a dangling `active` - the entry is
    /// there, its target is gone - reads as "this device has no active
    /// runtime". That is the one thing it does not mean: a device with a
    /// manifest it cannot resolve is broken.
    fn active_entry_present(active_path: &Path) -> Result<bool, String> {
        Self::presence_from(
            fs::symlink_metadata(active_path),
            &format!("the active link {}", active_path.display()),
        )
    }

    /// Like `load_active`, but an `active` link that is present and does not
    /// parse is an error rather than "no manifest". A future format that changed
    /// a field's shape would otherwise collapse into legacy discovery, which is
    /// exactly the case the version ceiling exists to refuse. Legacy devices
    /// have no `active` link and still get `Ok(None)`.
    pub fn load_active_checked(base_dir: &Path) -> Result<Option<Self>, String> {
        let active_path = base_dir.join(ACTIVE_LINK_NAME);
        if !Self::active_entry_present(&active_path)? {
            return Ok(None);
        }
        // Follows the link: NotFound here means dangling, and anything else is
        // a link that could not be resolved - both are errors, but they are not
        // the same error and should not read as one.
        if !Self::presence_from(
            fs::metadata(&active_path),
            &format!("the target of the active link {}", active_path.display()),
        )? {
            return Err(format!(
                "the active link {} points at a runtime that is not there. \
                 Refusing to fall back to legacy extension discovery: this device \
                 has an active runtime, and what it names cannot be resolved.",
                active_path.display()
            ));
        }
        let manifest_path = active_path.join(MANIFEST_FILENAME);
        let content = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
        serde_json::from_str(&content).map(Some).map_err(|e| {
            format!(
                "active runtime manifest {} does not parse ({e}). Refusing to fall \
                 back to legacy extension discovery; it may be a format this \
                 avocadoctl does not understand. Update avocadoctl.",
                manifest_path.display()
            )
        })
    }

    /// Resolve the UUID directory name that the `active` symlink points to.
    fn resolve_active_id(base_dir: &Path) -> Option<String> {
        let active_path = base_dir.join(ACTIVE_LINK_NAME);
        let target = fs::read_link(&active_path).ok()?;
        // target is relative like "runtimes/<uuid>" -- extract the last component
        target
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_string())
    }

    /// List all available runtime manifests.
    /// Returns each manifest paired with a bool indicating whether it is the active runtime.
    /// Sorted by (name ASC, version ASC, built_at DESC).
    /// [`list_all`], but an `active` entry that is present and cannot be read
    /// is an error rather than absence.
    ///
    /// `list_all` drops a manifest that does not parse. For display that is
    /// harmless; for garbage collection it is not. GC derives what is still
    /// referenced from this list, so an unreadable active manifest means the
    /// running runtime contributes no references and every image only it uses -
    /// its extensions, its OS bundle - is collected as an orphan. Callers that
    /// delete things must use this and refuse rather than guess.
    pub fn list_all_checked(base_dir: &Path) -> Result<Vec<(Self, bool)>, String> {
        // Surfaces both shapes of the problem: a dangling link, and a link
        // whose manifest does not parse.
        Self::load_active_checked(base_dir)?;
        let all = Self::list_all(base_dir);
        if let Some(active_id) = Self::resolve_active_id(base_dir) {
            let listed = all
                .iter()
                .any(|(m, is_active)| *is_active || m.id == active_id);
            if !listed {
                return Err(format!(
                    "the active runtime {active_id} is not among the readable manifests. \
                     Refusing to act on a list that is missing the one runtime this device \
                     is running."
                ));
            }
        }
        Ok(all)
    }

    pub fn list_all(base_dir: &Path) -> Vec<(Self, bool)> {
        let active_id = Self::resolve_active_id(base_dir);
        let runtimes_dir = base_dir.join(RUNTIMES_DIR_NAME);

        let mut results: Vec<(Self, bool)> = Vec::new();

        let entries = match fs::read_dir(&runtimes_dir) {
            Ok(entries) => entries,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if let Some(manifest) = Self::load_from(&path) {
                let dir_name = entry.file_name().to_str().unwrap_or_default().to_string();
                let is_active = active_id.as_deref() == Some(&dir_name);
                results.push((manifest, is_active));
            }
        }

        results.sort_by(|(a, a_active), (b, b_active)| {
            // Active runtime always first, then newest-built first
            b_active
                .cmp(a_active)
                .then_with(|| b.built_at.cmp(&a.built_at))
        });

        results
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_entry_that_cannot_be_examined_is_not_reported_as_absent() {
        // The mistake this whole change is about, one level down: a permission
        // or I/O error read as "no active runtime" sends the caller to legacy
        // discovery, which merges whatever is lying around.
        use std::io::{Error, ErrorKind};
        let md = fs::metadata(".").map(Some).unwrap().unwrap();
        assert_eq!(
            RuntimeManifest::presence_from(Ok(md), "x"),
            Ok(true),
            "a readable entry is present"
        );
        assert_eq!(
            RuntimeManifest::presence_from(Err(Error::from(ErrorKind::NotFound)), "x"),
            Ok(false),
            "only NotFound means absent"
        );
        for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
            let err = RuntimeManifest::presence_from(Err(Error::from(kind)), "the active link")
                .unwrap_err();
            assert!(
                err.contains("cannot examine the active link"),
                "{kind:?} was swallowed as absence: {err}"
            );
        }
    }

    #[test]
    fn a_dangling_active_link_is_an_error_not_an_absent_manifest() {
        // Path::exists follows the link, so a dangling `active` used to read as
        // "legacy device, no manifest" - and the merge then discovered whatever
        // extensions were lying around, with none of the manifest's checks.
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();
        fs::create_dir_all(base.join(RUNTIMES_DIR_NAME)).unwrap();
        unix_fs::symlink("runtimes/gone-id", base.join(ACTIVE_LINK_NAME)).unwrap();

        let err = RuntimeManifest::load_active_checked(base).unwrap_err();
        assert!(
            err.contains("points at a runtime that is not there"),
            "{err}"
        );
        assert!(RuntimeManifest::list_all_checked(base).is_err());
    }

    #[test]
    fn no_active_link_at_all_is_still_absence() {
        // A genuine legacy device must keep working.
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join(RUNTIMES_DIR_NAME)).unwrap();
        assert!(RuntimeManifest::load_active_checked(tmp.path())
            .unwrap()
            .is_none());
        assert!(RuntimeManifest::list_all_checked(tmp.path())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn an_active_manifest_that_does_not_parse_is_not_dropped_from_the_list() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();
        let live = base.join(RUNTIMES_DIR_NAME).join("live-id");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join(MANIFEST_FILENAME), b"{ not json").unwrap();
        unix_fs::symlink("runtimes/live-id", base.join(ACTIVE_LINK_NAME)).unwrap();

        // list_all keeps its lenient behaviour for display paths...
        assert!(RuntimeManifest::list_all(base).is_empty());
        // ...but the checked form refuses, so nothing deletes on that basis.
        assert!(RuntimeManifest::list_all_checked(base).is_err());
    }

    use super::*;
    use std::os::unix::fs as unix_fs;
    use tempfile::TempDir;

    #[test]
    fn manifest_without_root_hash_has_no_verity() {
        // Every manifest written before the field existed must keep working and
        // must not be mistaken for a verity-backed one.
        let json = r#"{
            "manifest_version": 1,
            "id": "r1",
            "built_at": "2026-01-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [
                { "name": "app", "version": "0.1.0", "image_id": "abc", "sha256": "de" }
            ]
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let ext = &parsed.extensions[0];
        assert_eq!(ext.root_hash, None);
        assert!(!ext.has_verity());
        assert_eq!(ext.resolve_verity_path(Path::new("/var/lib/avocado")), None);
    }

    #[test]
    fn root_hash_round_trips_and_derives_a_sibling_tree_path() {
        let json = r#"{
            "manifest_version": 2,
            "id": "r1",
            "built_at": "2026-01-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [
                { "name": "app", "version": "0.1.0", "image_id": "abc",
                  "sha256": "de",
                  "root_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }
            ]
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let ext = &parsed.extensions[0];
        assert!(ext.has_verity());
        assert_eq!(
            ext.root_hash.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            ext.resolve_verity_path(Path::new("/var/lib/avocado"))
                .unwrap(),
            Path::new("/var/lib/avocado/images/abc.verity")
        );
        // The image path itself must be untouched by the sidecar derivation.
        assert_eq!(
            ext.resolve_path(Path::new("/var/lib/avocado")),
            Path::new("/var/lib/avocado/images/abc.raw")
        );
    }

    #[test]
    fn an_empty_root_hash_is_not_verity() {
        // Guards against a producer emitting "" and us building a VeritySpec
        // with no hash, which systemd-dissect would reject far from the cause.
        let ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: Some("abc".to_string()),
            image_type: None,
            sha256: None,
            root_hash: Some(String::new()),
            enabled: true,
        };
        assert!(!ext.has_verity());
        assert_eq!(ext.resolve_verity_path(Path::new("/var/lib/avocado")), None);
    }

    #[test]
    fn manifest_version_ceiling_accepts_current_and_refuses_future() {
        let mut m = make_manifest("r1", "dev", "0.1.0", "2026-01-01T00:00:00Z");
        for v in 1..=MAX_SUPPORTED_MANIFEST_VERSION {
            m.manifest_version = v;
            assert!(m.is_version_supported(), "version {v} should be supported");
        }
        m.manifest_version = MAX_SUPPORTED_MANIFEST_VERSION + 1;
        assert!(
            !m.is_version_supported(),
            "a manifest newer than this build must be refused, not merged"
        );
    }

    fn write_manifest(dir: &Path, manifest: &RuntimeManifest) {
        fs::create_dir_all(dir).unwrap();
        let json = serde_json::to_string_pretty(manifest).unwrap();
        fs::write(dir.join(MANIFEST_FILENAME), json).unwrap();
    }

    fn make_manifest(id: &str, name: &str, version: &str, built_at: &str) -> RuntimeManifest {
        RuntimeManifest {
            manifest_version: 1,
            id: id.to_string(),
            built_at: built_at.to_string(),
            runtime: RuntimeInfo {
                name: name.to_string(),
                version: version.to_string(),
            },
            extensions: vec![ManifestExtension {
                name: "app".to_string(),
                version: "0.1.0".to_string(),
                image_id: Some("a1b2c3d4-e5f6-5789-abcd-ef0123456789".to_string()),
                image_type: None,
                sha256: None,
                root_hash: None,
                enabled: true,
            }],
            os_bundle: None,
            health: None,
        }
    }

    #[test]
    fn test_load_from() {
        let tmp = TempDir::new().unwrap();
        let rt_dir = tmp.path().join("runtimes").join("abc-123");
        let manifest = make_manifest("abc-123", "dev", "0.1.0", "2026-02-18T15:00:00Z");
        write_manifest(&rt_dir, &manifest);

        let loaded = RuntimeManifest::load_from(&rt_dir).unwrap();
        assert_eq!(loaded.id, "abc-123");
        assert_eq!(loaded.runtime.name, "dev");
        assert_eq!(loaded.runtime.version, "0.1.0");
        assert_eq!(loaded.extensions.len(), 1);
    }

    #[test]
    fn test_load_from_missing() {
        let tmp = TempDir::new().unwrap();
        assert!(RuntimeManifest::load_from(tmp.path()).is_none());
    }

    #[test]
    fn test_load_active() {
        let tmp = TempDir::new().unwrap();
        let rt_dir = tmp.path().join("runtimes").join("uuid-1");
        let manifest = make_manifest("uuid-1", "dev", "0.1.0", "2026-02-18T15:00:00Z");
        write_manifest(&rt_dir, &manifest);

        unix_fs::symlink("runtimes/uuid-1", tmp.path().join("active")).unwrap();

        let loaded = RuntimeManifest::load_active(tmp.path()).unwrap();
        assert_eq!(loaded.id, "uuid-1");
    }

    #[test]
    fn test_load_active_missing_symlink() {
        let tmp = TempDir::new().unwrap();
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn test_list_all_sorted() {
        let tmp = TempDir::new().unwrap();
        let runtimes = tmp.path().join("runtimes");

        let m1 = make_manifest("aaa", "dev", "0.1.0", "2026-02-17T10:00:00Z");
        let m2 = make_manifest("bbb", "dev", "0.1.0", "2026-02-18T15:00:00Z");
        let m3 = make_manifest("ccc", "dev", "0.2.0", "2026-02-16T09:00:00Z");

        write_manifest(&runtimes.join("aaa"), &m1);
        write_manifest(&runtimes.join("bbb"), &m2);
        write_manifest(&runtimes.join("ccc"), &m3);

        unix_fs::symlink("runtimes/bbb", tmp.path().join("active")).unwrap();

        let list = RuntimeManifest::list_all(tmp.path());
        assert_eq!(list.len(), 3);

        // Active first, then newest-built first
        assert_eq!(list[0].0.id, "bbb");
        assert!(list[0].1); // active
        assert_eq!(list[1].0.id, "aaa"); // 2026-02-17
        assert!(!list[1].1);
        assert_eq!(list[2].0.id, "ccc"); // 2026-02-16
        assert!(!list[2].1);
    }

    #[test]
    fn test_list_all_no_runtimes_dir() {
        let tmp = TempDir::new().unwrap();
        let list = RuntimeManifest::list_all(tmp.path());
        assert!(list.is_empty());
    }

    #[test]
    fn test_manifest_serialization_roundtrip() {
        let manifest = make_manifest("test-id", "prod", "1.2.3", "2026-01-01T00:00:00Z");
        let json = serde_json::to_string(&manifest).unwrap();
        let parsed: RuntimeManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.id, "test-id");
        assert_eq!(parsed.runtime.name, "prod");
        assert_eq!(parsed.runtime.version, "1.2.3");
        assert_eq!(parsed.built_at, "2026-01-01T00:00:00Z");
    }

    #[test]
    fn test_manifest_deserialize_image_id() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-02-19T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.2.0" },
            "extensions": [
                { "name": "app", "version": "0.1.0", "image_id": "a1b2c3d4-e5f6-5789-abcd-ef0123456789" }
            ]
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.manifest_version, 1);
        let ext = &parsed.extensions[0];
        assert_eq!(
            ext.image_id,
            Some("a1b2c3d4-e5f6-5789-abcd-ef0123456789".to_string())
        );
    }

    #[test]
    fn test_manifest_serialization_contains_image_id() {
        let manifest = make_manifest("test-id", "dev", "0.2.0", "2026-02-19T00:00:00Z");
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(
            json.contains("image_id"),
            "manifest should contain image_id"
        );
    }

    #[test]
    fn test_resolve_path_image_id() {
        let ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: Some("a1b2c3d4-e5f6-5789-abcd-ef0123456789".to_string()),
            image_type: None,
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        let base = Path::new("/var/lib/avocado");
        let path = ext.resolve_path(base);
        assert_eq!(
            path,
            Path::new("/var/lib/avocado/images/a1b2c3d4-e5f6-5789-abcd-ef0123456789.raw")
        );
    }

    #[test]
    fn test_os_bundle_deserialization() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-03-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [],
            "os_bundle": {
                "image_id": "deadbeef-1234-5678-abcd-000000000000",
                "sha256": "abcdef1234567890"
            }
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let bundle = parsed.os_bundle.unwrap();
        assert_eq!(bundle.image_id, "deadbeef-1234-5678-abcd-000000000000");
        assert_eq!(bundle.sha256, "abcdef1234567890");
    }

    #[test]
    fn test_os_bundle_optional() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-03-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": []
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        assert!(parsed.os_bundle.is_none());
    }

    #[test]
    fn test_resolve_os_bundle_path() {
        let mut manifest = make_manifest("test", "dev", "0.1.0", "2026-03-01T00:00:00Z");
        assert!(manifest
            .resolve_os_bundle_path(Path::new("/var/lib/avocado"))
            .is_none());

        manifest.os_bundle = Some(OsBundleRef {
            image_id: "deadbeef-1234-5678-abcd-000000000000".to_string(),
            sha256: "abc".to_string(),
            os_build_id: None,
            initramfs_build_id: None,
        });
        assert_eq!(
            manifest
                .resolve_os_bundle_path(Path::new("/var/lib/avocado"))
                .unwrap(),
            Path::new("/var/lib/avocado/images/deadbeef-1234-5678-abcd-000000000000.raw")
        );
    }

    #[test]
    fn test_os_bundle_with_initramfs_build_id() {
        let json = r#"{
            "manifest_version": 2,
            "id": "test-id",
            "built_at": "2026-03-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [],
            "os_bundle": {
                "image_id": "deadbeef-1234-5678-abcd-000000000000",
                "sha256": "abcdef1234567890",
                "os_build_id": "rootfs-abc",
                "initramfs_build_id": "initramfs-def"
            }
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let bundle = parsed.os_bundle.unwrap();
        assert_eq!(bundle.os_build_id, Some("rootfs-abc".to_string()));
        assert_eq!(bundle.initramfs_build_id, Some("initramfs-def".to_string()));
    }

    #[test]
    fn test_os_bundle_without_initramfs_build_id() {
        // Backward compatibility
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-03-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [],
            "os_bundle": {
                "image_id": "deadbeef-1234-5678-abcd-000000000000",
                "sha256": "abcdef1234567890",
                "os_build_id": "rootfs-abc"
            }
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let bundle = parsed.os_bundle.unwrap();
        assert_eq!(bundle.os_build_id, Some("rootfs-abc".to_string()));
        assert!(bundle.initramfs_build_id.is_none());
    }

    #[test]
    fn test_resolve_path_fallback_without_image_id() {
        let ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: None,
            image_type: None,
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        let base = Path::new("/var/lib/avocado");
        let path = ext.resolve_path(base);
        assert_eq!(path, Path::new("/var/lib/avocado/images/app-0.1.0.raw"));
    }

    #[test]
    fn test_is_kab() {
        let raw_ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: None,
            image_type: None,
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        assert!(!raw_ext.is_kab());

        let kab_ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: None,
            image_type: Some("kab".to_string()),
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        assert!(kab_ext.is_kab());
    }

    #[test]
    fn test_resolve_path_kab_with_image_id() {
        let ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: Some("a1b2c3d4-e5f6-5789-abcd-ef0123456789".to_string()),
            image_type: Some("kab".to_string()),
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        let base = Path::new("/var/lib/avocado");
        let path = ext.resolve_path(base);
        assert_eq!(
            path,
            Path::new("/var/lib/avocado/images/a1b2c3d4-e5f6-5789-abcd-ef0123456789.kab")
        );
    }

    #[test]
    fn test_resolve_path_kab_without_image_id() {
        let ext = ManifestExtension {
            name: "app".to_string(),
            version: "0.1.0".to_string(),
            image_id: None,
            image_type: Some("kab".to_string()),
            sha256: None,
            root_hash: None,
            enabled: true,
        };
        let base = Path::new("/var/lib/avocado");
        let path = ext.resolve_path(base);
        assert_eq!(path, Path::new("/var/lib/avocado/images/app-0.1.0.kab"));
    }

    #[test]
    fn test_manifest_deserialize_image_type() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-02-19T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.2.0" },
            "extensions": [
                { "name": "app", "version": "0.1.0", "image_id": "a1b2c3d4-e5f6-5789-abcd-ef0123456789", "image_type": "kab" }
            ]
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let ext = &parsed.extensions[0];
        assert!(ext.is_kab());
        assert_eq!(ext.image_type, Some("kab".to_string()));
    }

    #[test]
    fn test_manifest_deserialize_missing_image_type() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-02-19T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.2.0" },
            "extensions": [
                { "name": "app", "version": "0.1.0", "image_id": "a1b2c3d4-e5f6-5789-abcd-ef0123456789" }
            ]
        }"#;
        let parsed: RuntimeManifest = serde_json::from_str(json).unwrap();
        let ext = &parsed.extensions[0];
        assert!(!ext.is_kab());
        assert_eq!(ext.image_type, None);
    }

    #[test]
    fn test_manifest_serialization_skips_none_image_type() {
        let manifest = make_manifest("test-id", "dev", "0.2.0", "2026-02-19T00:00:00Z");
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(
            !json.contains("image_type"),
            "manifest should not contain image_type when None"
        );
    }

    fn manifest_with_os_bundle(os_bundle: &str) -> String {
        format!(
            r#"{{
                "manifest_version": 1,
                "id": "test-id",
                "built_at": "2026-03-01T00:00:00Z",
                "runtime": {{ "name": "dev", "version": "0.1.0" }},
                "extensions": [],
                "os_bundle": {os_bundle}
            }}"#
        )
    }

    #[test]
    fn bundle_json_digest_is_read_from_the_os_bundle_entry() {
        let json = manifest_with_os_bundle(
            r#"{ "image_id": "deadbeef", "sha256": "ab", "bundle_json_sha256": "cd12" }"#,
        );
        assert_eq!(os_bundle_json_sha256(&json), Some("cd12".to_string()));
    }

    #[test]
    fn bundle_json_digest_is_none_without_the_field() {
        let json = manifest_with_os_bundle(r#"{ "image_id": "deadbeef", "sha256": "ab" }"#);
        assert_eq!(os_bundle_json_sha256(&json), None);
    }

    #[test]
    fn bundle_json_digest_is_none_without_an_os_bundle_entry() {
        let json = r#"{
            "manifest_version": 1,
            "id": "test-id",
            "built_at": "2026-03-01T00:00:00Z",
            "runtime": { "name": "dev", "version": "0.1.0" },
            "extensions": [],
            "bundle_json_sha256": "a top-level value is not the entry's"
        }"#;
        assert_eq!(os_bundle_json_sha256(json), None);
    }

    #[test]
    fn bundle_json_digest_is_none_when_the_value_is_not_a_string() {
        for value in ["7", "null", r#"["ab"]"#, "{}", "true"] {
            let json = manifest_with_os_bundle(&format!(
                r#"{{ "image_id": "deadbeef", "sha256": "ab", "bundle_json_sha256": {value} }}"#
            ));
            assert_eq!(os_bundle_json_sha256(&json), None, "value {value}");
        }
    }

    #[test]
    fn bundle_json_digest_is_none_for_text_that_is_not_json() {
        assert_eq!(os_bundle_json_sha256("not json"), None);
    }

    #[test]
    fn bundle_json_digest_manifest_parses_with_and_without_the_field() {
        for os_bundle in [
            r#"{ "image_id": "deadbeef", "sha256": "ab" }"#,
            r#"{ "image_id": "deadbeef", "sha256": "ab", "bundle_json_sha256": "cd12" }"#,
        ] {
            let parsed: RuntimeManifest =
                serde_json::from_str(&manifest_with_os_bundle(os_bundle)).unwrap();
            let bundle = parsed.os_bundle.unwrap();
            assert_eq!(bundle.image_id, "deadbeef");
            assert_eq!(bundle.sha256, "ab");
        }
    }

    fn manifest_with_health(health: &str) -> RuntimeManifest {
        let json = format!(
            r#"{{
                "manifest_version": 1,
                "id": "test-id",
                "built_at": "2026-03-01T00:00:00Z",
                "runtime": {{ "name": "dev", "version": "0.1.0" }},
                "extensions": [],
                "health": {health}
            }}"#
        );
        serde_json::from_str(&json).expect("manifest parses")
    }

    #[test]
    fn manifest_health_unit_condition_parses_with_defaults() {
        let m = manifest_with_health(r#"{ "units": ["app.service"] }"#);
        let h = m.health.as_ref().expect("health present");
        assert_eq!(h.units, vec!["app.service".to_string()]);
        assert_eq!(h.settle_seconds, 10);
        assert_eq!(h.deadline_seconds, 300);
        assert!(m.preflight(Path::new("/nonexistent")).is_ok());
    }

    #[test]
    fn manifest_health_deadline_below_bound_is_refused_naming_the_key() {
        let m = manifest_with_health(r#"{ "units": ["app.service"], "deadline_seconds": 5 }"#);
        let err = m.preflight(Path::new("/nonexistent")).unwrap_err();
        assert!(err.contains("health"), "{err}");
        assert!(err.contains("deadline_seconds"), "{err}");
    }

    #[test]
    fn manifest_health_seventeen_commands_are_refused_naming_the_key() {
        let cmds = vec!["[\"/bin/true\"]"; 17].join(",");
        let m = manifest_with_health(&format!(r#"{{ "commands": [{cmds}] }}"#));
        let err = m.preflight(Path::new("/nonexistent")).unwrap_err();
        assert!(err.contains("health"), "{err}");
        assert!(err.contains("commands"), "{err}");
    }

    fn health_json(health: &str) -> String {
        format!(
            r#"{{"manifest_version":1,"id":"x","built_at":"2026-03-01T00:00:00Z",
            "runtime":{{"name":"dev","version":"0.1.0"}},"extensions":[],"health":{health}}}"#
        )
    }

    #[test]
    fn manifest_check_health_refuses_an_unknown_key_naming_it() {
        let json = health_json(r#"{ "units": ["app.service"], "future_condition": 1 }"#);
        let m: RuntimeManifest = serde_json::from_str(&json).unwrap();
        let err = m.check_health(&json).unwrap_err();
        assert!(err.contains("future_condition"), "{err}");
        assert!(err.contains("health"), "{err}");
    }

    #[test]
    fn manifest_check_health_refuses_out_of_bounds_values() {
        for health in [
            r#"{ "units": ["a.service"], "deadline_seconds": 5 }"#,
            r#"{ "units": ["a.service"], "deadline_seconds": 3601 }"#,
        ] {
            let json = health_json(health);
            let m: RuntimeManifest = serde_json::from_str(&json).unwrap();
            let err = m.check_health(&json).unwrap_err();
            assert!(err.contains("deadline_seconds"), "{err}");
        }
    }

    #[test]
    fn manifest_check_health_accepts_known_keys_and_a_missing_section() {
        let json = health_json(
            r#"{ "units": ["a.service"], "settle_seconds": 1, "deadline_seconds": 60 }"#,
        );
        let m: RuntimeManifest = serde_json::from_str(&json).unwrap();
        assert!(m.check_health(&json).is_ok());
        let none = make_manifest("a", "dev", "1", "2026-01-01T00:00:00Z");
        assert!(none.check_health("{}").is_ok());
    }

    #[test]
    fn manifest_health_none_leaves_the_manifest_unchanged() {
        let m = make_manifest("a", "dev", "1", "2026-01-01T00:00:00Z");
        assert!(m.health.is_none());
        assert!(m.preflight(Path::new("/nonexistent")).is_ok());
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("health"), "{json}");
    }
}
