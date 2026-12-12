use crate::config::Config;
use crate::config::RebootPolicy;
use crate::gc;
use crate::manifest::{RuntimeManifest, IMAGES_DIR_NAME};
use crate::reboot::{self, RebootHost, SystemReboot};
use crate::service::error::AvocadoError;
use crate::service::types::{ApplyResult, RuntimeEntry, RuntimeExtensionInfo};
use crate::update::UpdateOutcome;
use crate::{staging, update};
use std::path::Path;
use std::sync::mpsc;
use std::thread;

/// A streaming operation: a channel receiver for log messages and a join handle for the result.
type StreamHandle = (
    mpsc::Receiver<String>,
    thread::JoinHandle<Result<(), AvocadoError>>,
);

/// Convert a RuntimeManifest + active flag to a RuntimeEntry.
pub fn manifest_to_entry(manifest: &RuntimeManifest, active: bool) -> RuntimeEntry {
    RuntimeEntry {
        id: manifest.id.clone(),
        manifest_version: manifest.manifest_version,
        built_at: manifest.built_at.clone(),
        name: manifest.runtime.name.clone(),
        version: manifest.runtime.version.clone(),
        extensions: manifest
            .extensions
            .iter()
            .map(|e| RuntimeExtensionInfo {
                name: e.name.clone(),
                version: e.version.clone(),
                image_id: e.image_id.clone(),
                image_type: e.image_type.clone(),
                sha256: e.sha256.clone(),
            })
            .collect(),
        active,
        os_build_id: manifest
            .os_bundle
            .as_ref()
            .and_then(|b| b.os_build_id.clone()),
        initramfs_build_id: manifest
            .os_bundle
            .as_ref()
            .and_then(|b| b.initramfs_build_id.clone()),
    }
}

/// List all available runtimes.
pub fn list_runtimes(config: &Config) -> Result<Vec<RuntimeEntry>, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    Ok(runtimes
        .iter()
        .map(|(m, active)| manifest_to_entry(m, *active))
        .collect())
}

// ── Streaming service functions ──────────────────────────────────────────────

/// A streaming handle that emits one message and completes. Used where there is
/// no work to stream, so no extensions are touched.
fn message_streaming(message: &str) -> StreamHandle {
    let msg = message.to_string();
    let (tx, rx) = mpsc::sync_channel(4);
    let handle = thread::spawn(move || {
        let _ = tx.send(msg);
        Ok(())
    });
    (rx, handle)
}

/// What the daemon tells the caller once an OS apply is staged. The daemon
/// never prompts, so the gate's decision follows the override, else the policy.
fn reboot_message(policy: RebootPolicy, override_reboot: Option<bool>, applied: &str) -> String {
    match reboot::decide(policy, override_reboot, false) {
        reboot::Decision::Reboot => format!("{applied} Rebooting to activate new OS..."),
        _ => format!("{applied} A reboot is required to activate the new OS; reboot when ready."),
    }
}

/// Send the reboot decision for a staged OS apply through the gate. The daemon
/// is never interactive: a present override decides, otherwise `auto` reboots
/// and `manual` leaves the device running.
fn request_os_reboot(
    policy: RebootPolicy,
    override_reboot: Option<bool>,
    host: &impl RebootHost,
    applied: &str,
) -> ApplyResult {
    reboot::finish_os_apply(policy, override_reboot, false, || false, host);
    ApplyResult {
        log: vec![reboot_message(policy, override_reboot, applied)],
        reboot_required: true,
    }
}

/// Turn the outcome of a TUF update into the batch result. `on_activated`
/// runs the extension refresh, which only an activated runtime needs.
fn apply_update_outcome(
    outcome: UpdateOutcome,
    policy: RebootPolicy,
    override_reboot: Option<bool>,
    host: &impl RebootHost,
    on_activated: impl FnOnce() -> Result<Vec<String>, AvocadoError>,
) -> Result<ApplyResult, AvocadoError> {
    match outcome {
        UpdateOutcome::RebootRequired => Ok(request_os_reboot(
            policy,
            override_reboot,
            host,
            "OS update applied.",
        )),
        // Nothing changed, so nothing to refresh. See the streaming path.
        UpdateOutcome::AlreadyCurrent => Ok(ApplyResult {
            log: vec!["Runtime already at target version, nothing to do.".to_string()],
            reboot_required: false,
        }),
        UpdateOutcome::Activated => Ok(ApplyResult {
            log: on_activated()?,
            reboot_required: false,
        }),
    }
}

/// A streaming handle that sends one message, then hands the reboot decision
/// to the gate, and completes. The message goes first so the caller sees it
/// before an `auto` reboot takes the daemon down.
fn reboot_streaming(
    policy: RebootPolicy,
    override_reboot: Option<bool>,
    applied: &str,
) -> StreamHandle {
    let msg = reboot_message(policy, override_reboot, applied);
    let (tx, rx) = mpsc::sync_channel(4);
    let handle = thread::spawn(move || {
        let _ = tx.send(msg);
        reboot::finish_os_apply(policy, override_reboot, false, || false, &SystemReboot);
        Ok(())
    });
    (rx, handle)
}

/// Add a runtime from a TUF repository URL with streaming output.
/// Performs the TUF update synchronously, then streams the refresh operation.
pub fn add_from_url_streaming(
    url: &str,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    override_reboot: Option<bool>,
    config: &Config,
) -> Result<StreamHandle, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    // Capture the currently-active runtime BEFORE perform_update activates the new
    // one, so the refresh can narrate the extension diff (old → new).
    let previous = RuntimeManifest::load_active(base_path);
    let outcome = update::perform_update(
        url,
        base_path,
        auth_token,
        artifacts_url,
        config.stream_os_to_partition(),
        false,
        config.get_spot_check_bytes(),
        &update::UpdatePolicy::from_config(config),
    )
    .map_err(|e| {
        eprintln!("✗ Update failed: {e}");
        e
    })?;

    match outcome {
        UpdateOutcome::RebootRequired => Ok(reboot_streaming(
            config.reboot_policy(),
            override_reboot,
            "OS update applied.",
        )),
        // Nothing changed, so nothing to refresh. Refreshing here would tear down
        // and re-merge every extension — including the one the caller is running
        // from — for no reason.
        UpdateOutcome::AlreadyCurrent => Ok(message_streaming(
            "Runtime already at target version, nothing to do.",
        )),
        UpdateOutcome::Activated => {
            if config.auto_gc() {
                let _ = garbage_collect(config);
            }
            Ok(super::ext::refresh_extensions_streaming_with_previous(
                config, previous, true,
            ))
        }
    }
}

/// Add a runtime from a local manifest file with streaming output.
/// Performs staging synchronously, then streams the refresh operation.
pub fn add_from_manifest_streaming(
    manifest_path: &str,
    config: &Config,
) -> Result<StreamHandle, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let manifest_content =
        std::fs::read_to_string(manifest_path).map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Failed to read manifest: {e}"),
        })?;

    let manifest: RuntimeManifest =
        serde_json::from_str(&manifest_content).map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Invalid manifest.json: {e}"),
        })?;

    staging::validate_manifest_images(&manifest, base_path)?;
    staging::stage_manifest(&manifest, &manifest_content, base_path, false)?;

    // Best-effort spot hash cache generation
    if let Ok(cache) =
        staging::generate_spot_hashes(&manifest, base_path, config.get_spot_check_bytes())
    {
        let runtime_dir = base_path.join("runtimes").join(&manifest.id);
        let _ = cache.save(&runtime_dir);
    }

    let previous = RuntimeManifest::load_active(base_path);
    staging::activate_runtime(&manifest.id, base_path)?;
    if config.auto_gc() {
        let _ = garbage_collect(config);
    }
    Ok(super::ext::refresh_extensions_streaming_with_previous(
        config, previous, true,
    ))
}

/// Activate a staged runtime by ID (or prefix) with streaming output.
/// If the runtime requires a different OS, applies the OS update and reboots.
/// Otherwise activates immediately and streams the refresh operation.
pub fn activate_runtime_streaming(
    id_prefix: &str,
    override_reboot: Option<bool>,
    config: &Config,
) -> Result<Option<StreamHandle>, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = resolve_runtime_with_active(id_prefix, &runtimes)?;
    if is_active {
        return Ok(None); // Already active, nothing to do
    }

    if refuse_other_pending_reboot(base_path, &matched.id)? {
        return Ok(Some(reboot_streaming(
            config.reboot_policy(),
            override_reboot,
            "OS update already applied.",
        )));
    }

    if runtime_requires_os_change(matched, base_path, &update::apply_options(config))? {
        return Ok(Some(reboot_streaming(
            config.reboot_policy(),
            override_reboot,
            "OS change required.",
        )));
    }

    // Pre-flight: verify target runtime's images before tearing down current extensions
    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    staging::verify_runtime_integrity(
        matched,
        base_path,
        &runtime_dir,
        config.get_spot_check_bytes(),
        false,
    )?;

    let previous = RuntimeManifest::load_active(base_path);
    staging::activate_runtime(&matched.id, base_path)?;
    Ok(Some(
        super::ext::refresh_extensions_streaming_with_previous(config, previous, true),
    ))
}

// ── Batch service functions ──────────────────────────────────────────────────

/// Add a runtime from a TUF repository URL.
/// Returns log messages from the refresh operation and whether a reboot is
/// still needed to finish the update.
pub fn add_from_url(
    url: &str,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    override_reboot: Option<bool>,
    config: &Config,
) -> Result<ApplyResult, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    // Capture the active runtime before activation so the refresh can diff old → new.
    let previous = RuntimeManifest::load_active(base_path);
    let outcome = update::perform_update(
        url,
        base_path,
        auth_token,
        artifacts_url,
        config.stream_os_to_partition(),
        false,
        config.get_spot_check_bytes(),
        &update::UpdatePolicy::from_config(config),
    )
    .map_err(|e| {
        eprintln!("✗ Update failed: {e}");
        e
    })?;

    apply_update_outcome(
        outcome,
        config.reboot_policy(),
        override_reboot,
        &SystemReboot,
        || {
            let result = super::ext::refresh_extensions_with_previous(config, previous, true);
            if config.auto_gc() {
                let _ = garbage_collect(config);
            }
            result
        },
    )
}

/// Add a runtime from a local manifest file.
/// Returns log messages from the refresh operation.
pub fn add_from_manifest(
    manifest_path: &str,
    config: &Config,
) -> Result<Vec<String>, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let manifest_content =
        std::fs::read_to_string(manifest_path).map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Failed to read manifest: {e}"),
        })?;

    let manifest: RuntimeManifest =
        serde_json::from_str(&manifest_content).map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Invalid manifest.json: {e}"),
        })?;

    staging::validate_manifest_images(&manifest, base_path)?;
    staging::stage_manifest(&manifest, &manifest_content, base_path, false)?;

    // Best-effort spot hash cache generation
    if let Ok(cache) =
        staging::generate_spot_hashes(&manifest, base_path, config.get_spot_check_bytes())
    {
        let runtime_dir = base_path.join("runtimes").join(&manifest.id);
        let _ = cache.save(&runtime_dir);
    }

    let previous = RuntimeManifest::load_active(base_path);
    staging::activate_runtime(&manifest.id, base_path)?;
    let result = super::ext::refresh_extensions_with_previous(config, previous, true);
    if config.auto_gc() {
        let _ = garbage_collect(config);
    }
    result
}

/// Remove a staged runtime by ID (or prefix).
pub fn remove_runtime(id_prefix: &str, config: &Config) -> Result<(), AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let matched = resolve_runtime(id_prefix, &runtimes)?;
    staging::remove_runtime(&matched.id, base_path)?;
    Ok(())
}

/// Activate a staged runtime by ID (or prefix).
/// If the runtime requires a different OS, applies the OS update and asks the
/// reboot gate what to do. Returns log messages and whether a reboot is needed.
pub fn activate_runtime(
    id_prefix: &str,
    override_reboot: Option<bool>,
    config: &Config,
) -> Result<ApplyResult, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = resolve_runtime_with_active(id_prefix, &runtimes)?;
    if is_active {
        // Already active, nothing to do
        return Ok(ApplyResult {
            log: Vec::new(),
            reboot_required: false,
        });
    }

    if refuse_other_pending_reboot(base_path, &matched.id)? {
        return Ok(request_os_reboot(
            config.reboot_policy(),
            override_reboot,
            &SystemReboot,
            "OS update already applied.",
        ));
    }

    if runtime_requires_os_change(matched, base_path, &update::apply_options(config))? {
        return Ok(request_os_reboot(
            config.reboot_policy(),
            override_reboot,
            &SystemReboot,
            "OS change required.",
        ));
    }

    // Pre-flight: verify target runtime's images before tearing down current extensions
    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    staging::verify_runtime_integrity(
        matched,
        base_path,
        &runtime_dir,
        config.get_spot_check_bytes(),
        false,
    )?;

    let previous = RuntimeManifest::load_active(base_path);
    staging::activate_runtime(&matched.id, base_path)?;
    Ok(ApplyResult {
        log: super::ext::refresh_extensions_with_previous(config, previous, true)?,
        reboot_required: false,
    })
}

/// Inspect a runtime's details by ID (or prefix).
/// If `id_prefix` is `None`, inspects the active runtime.
pub fn inspect_runtime(
    id_prefix: Option<&str>,
    config: &Config,
) -> Result<RuntimeEntry, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = match id_prefix {
        Some(prefix) => resolve_runtime_with_active(prefix, &runtimes)?,
        None => runtimes
            .iter()
            .find(|(_, active)| *active)
            .map(|(m, _)| (m, true))
            .ok_or_else(|| AvocadoError::RuntimeNotFound {
                id: "active".to_string(),
            })?,
    };
    Ok(manifest_to_entry(matched, is_active))
}

/// Gate activation on an earlier OS update that waits on a reboot. Returns
/// `Ok(true)` when the target IS the pending runtime: its OS is already
/// applied, so the caller applies nothing and answers with the reboot gate.
/// Returns `Ok(false)` when no reboot is pending, and refuses with
/// `RebootPending` when the pending runtime is a different one. That covers a
/// staged runtime needing no OS change, which the OS apply's own pending-update
/// check never sees. Shared by the daemon paths and the CLI.
pub(crate) fn refuse_other_pending_reboot(
    base_dir: &Path,
    target_id: &str,
) -> Result<bool, AvocadoError> {
    match crate::os_update::pending_reboot_runtime(base_dir) {
        Some(pending) if pending != target_id => {
            Err(AvocadoError::RebootPending { runtime: pending })
        }
        Some(_) => Ok(true),
        None => Ok(false),
    }
}

/// Check if activating a runtime requires an OS change (different os_build_id,
/// or a different initramfs than the active runtime's).
/// If so, applies the OS update from the on-disk image and sets up the pending
/// runtime marker for verification on next boot.
/// Returns true if a reboot is required (caller should reboot, not refresh).
fn runtime_requires_os_change(
    manifest: &RuntimeManifest,
    base_dir: &Path,
    apply_options: &crate::os_update::ApplyOptions,
) -> Result<bool, AvocadoError> {
    let os_bundle = match &manifest.os_bundle {
        Some(b) => b,
        None => return Ok(false),
    };
    if let Some(reason) = crate::os_update::direct_boot_os_mismatch(os_bundle) {
        return Err(AvocadoError::StagingFailed { reason });
    }
    // No early return when the bundle carries no os_build_id: os_bundle_satisfied
    // is the source of truth and treats an unverifiable bundle as not satisfied.
    // Returning "no OS change" here is how an initramfs-only runtime went active
    // with its bundle never applied.
    let expected_id = os_bundle.os_build_id.as_ref();

    // Check if the running rootfs already matches
    let already_matches = expected_id.is_some_and(|expected| {
        crate::os_update::verify_os_release(&crate::os_update::VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "AVOCADO_OS_BUILD_ID".to_string(),
            expected: expected.clone(),
        })
        .unwrap_or(false)
    });

    if crate::os_update::os_bundle_satisfied(os_bundle, base_dir) {
        return Ok(false);
    }

    // OS differs — apply the update from the on-disk image
    let aos_path = base_dir
        .join(IMAGES_DIR_NAME)
        .join(format!("{}.raw", os_bundle.image_id));

    if !aos_path.exists() {
        return Err(AvocadoError::StagingFailed {
            reason: format!("OS bundle image not found: {}", aos_path.display()),
        });
    }

    if already_matches {
        println!(
            "  OS change required: the initramfs differs from the active runtime's (target initramfs_build_id={})",
            os_bundle.initramfs_build_id.as_deref().unwrap_or("-")
        );
    } else if let Some(expected_id) = expected_id {
        println!(
            "  OS change required: current rootfs does not match target AVOCADO_OS_BUILD_ID={}",
            expected_id
        );
    } else {
        println!(
            "  OS change required: the bundle carries no AVOCADO_OS_BUILD_ID to verify the running rootfs against"
        );
    }
    println!("  Applying OS update from {}...", aos_path.display());

    crate::os_update::apply_os_update_with(
        &aos_path,
        base_dir,
        false,
        Some(os_bundle),
        apply_options,
    )
    .map_err(|e| match e {
        crate::os_update::OsUpdateError::RebootPending { runtime_id } => {
            AvocadoError::RebootPending {
                runtime: runtime_id.unwrap_or_default(),
            }
        }
        other => AvocadoError::StagingFailed {
            reason: format!("OS update failed: {other}"),
        },
    })?;

    // Mark the runtime as pending — it will be promoted to active on next boot
    // after the OS build ID is verified.
    crate::os_update::set_pending_runtime_id(&manifest.id, base_dir).map_err(|e| {
        AvocadoError::StagingFailed {
            reason: format!("Failed to set pending runtime: {e}"),
        }
    })?;

    Ok(true)
}

// ── Garbage collection ─────────────────────────────────────────────────────

/// Run garbage collection to remove old runtimes and unreferenced images.
pub fn garbage_collect(config: &Config) -> Result<gc::GcResult, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let retention = config.runtime_retention();
    gc::collect_garbage(base_path, retention).map_err(|e| e.into())
}

// ── Metadata service functions ──────────────────────────────────────────────

/// Set a metadata key-value pair on a runtime.
pub fn metadata_set(
    id_prefix: &str,
    key: &str,
    value: &str,
    config: &Config,
) -> Result<(), AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);
    let matched = resolve_runtime(id_prefix, &runtimes)?;

    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    let mut metadata = crate::metadata::RuntimeMetadata::load(&runtime_dir);
    metadata.entries.insert(key.to_string(), value.to_string());
    metadata
        .save(&runtime_dir)
        .map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Failed to save metadata: {e}"),
        })?;
    Ok(())
}

/// Get a metadata value by key.
pub fn metadata_get(id_prefix: &str, key: &str, config: &Config) -> Result<String, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);
    let matched = resolve_runtime(id_prefix, &runtimes)?;

    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    let metadata = crate::metadata::RuntimeMetadata::load(&runtime_dir);
    metadata
        .entries
        .get(key)
        .cloned()
        .ok_or_else(|| AvocadoError::MetadataKeyNotFound {
            id: matched.id.clone(),
            key: key.to_string(),
        })
}

/// List all metadata for a runtime.
pub fn metadata_list(
    id_prefix: &str,
    config: &Config,
) -> Result<Vec<(String, String)>, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);
    let matched = resolve_runtime(id_prefix, &runtimes)?;

    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    let metadata = crate::metadata::RuntimeMetadata::load(&runtime_dir);
    let mut entries: Vec<(String, String)> = metadata.entries.into_iter().collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Delete a metadata key from a runtime.
pub fn metadata_delete(id_prefix: &str, key: &str, config: &Config) -> Result<(), AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);
    let matched = resolve_runtime(id_prefix, &runtimes)?;

    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    let mut metadata = crate::metadata::RuntimeMetadata::load(&runtime_dir);
    if metadata.entries.remove(key).is_none() {
        return Err(AvocadoError::MetadataKeyNotFound {
            id: matched.id.clone(),
            key: key.to_string(),
        });
    }
    metadata
        .save(&runtime_dir)
        .map_err(|e| AvocadoError::StagingFailed {
            reason: format!("Failed to save metadata: {e}"),
        })?;
    Ok(())
}

/// Resolve a runtime ID prefix to a unique RuntimeManifest.
fn resolve_runtime<'a>(
    id_prefix: &str,
    runtimes: &'a [(RuntimeManifest, bool)],
) -> Result<&'a RuntimeManifest, AvocadoError> {
    let (matched, _) = resolve_runtime_with_active(id_prefix, runtimes)?;
    Ok(matched)
}

/// Resolve a runtime ID prefix, returning the manifest and its active status.
fn resolve_runtime_with_active<'a>(
    id_prefix: &str,
    runtimes: &'a [(RuntimeManifest, bool)],
) -> Result<(&'a RuntimeManifest, bool), AvocadoError> {
    let matches: Vec<&(RuntimeManifest, bool)> = runtimes
        .iter()
        .filter(|(m, _)| m.id.starts_with(id_prefix))
        .collect();

    match matches.len() {
        0 => Err(AvocadoError::RuntimeNotFound {
            id: id_prefix.to_string(),
        }),
        1 => Ok((&matches[0].0, matches[0].1)),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|(m, _)| m.id[..8.min(m.id.len())].to_string())
                .collect();
            Err(AvocadoError::AmbiguousRuntimeId {
                id: id_prefix.to_string(),
                candidates,
            })
        }
    }
}

#[cfg(test)]
mod initramfs_change_tests {
    use super::*;
    use crate::manifest::OsBundleRef;
    use crate::os_update::initramfs_differs_from_active;

    fn bundle(initramfs: Option<&str>) -> OsBundleRef {
        OsBundleRef {
            image_id: "img".into(),
            sha256: "00".into(),
            os_build_id: Some("os-1".into()),
            initramfs_build_id: initramfs.map(str::to_string),
        }
    }

    fn active_with(initramfs: Option<&str>) -> RuntimeManifest {
        let mut m: RuntimeManifest = serde_json::from_str(
            r#"{"manifest_version":1,"id":"active","runtime":{"name":"dev","version":"1"},"built_at":"2026-01-01T00:00:00Z","extensions":[]}"#,
        )
        .expect("minimal manifest");
        m.os_bundle = Some(bundle(initramfs));
        m
    }

    #[test]
    fn same_rootfs_different_initramfs_is_an_os_change() {
        let active = active_with(Some("initrd-a"));
        assert!(initramfs_differs_from_active(
            &bundle(Some("initrd-b")),
            Some(&active)
        ));
        assert!(!initramfs_differs_from_active(
            &bundle(Some("initrd-a")),
            Some(&active)
        ));
    }

    #[test]
    fn unknown_sides_never_force_a_reboot() {
        let active = active_with(None);
        assert!(!initramfs_differs_from_active(
            &bundle(Some("initrd-b")),
            Some(&active)
        ));
        assert!(!initramfs_differs_from_active(
            &bundle(None),
            Some(&active_with(Some("x")))
        ));
        assert!(!initramfs_differs_from_active(
            &bundle(Some("initrd-b")),
            None
        ));
    }
}

#[cfg(test)]
mod apply_options_tests {
    use super::*;

    /// A base dir with one staged, inactive runtime whose OS bundle this host
    /// is not running and whose bundle image is not a real bundle, so
    /// activating it reaches the OS apply, which fails.
    fn staged_runtime_needing_an_os_change() -> (tempfile::TempDir, Config) {
        let tmp = tempfile::TempDir::new().unwrap();
        let rt = tmp.path().join("runtimes").join("rt-needs-os");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::write(
            rt.join("manifest.json"),
            r#"{"manifest_version":1,"id":"rt-needs-os","runtime":{"name":"dev","version":"1"},
                "built_at":"2026-01-01T00:00:00Z","extensions":[],
                "os_bundle":{"image_id":"osimg","sha256":"00","os_build_id":"not-the-running-os"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(tmp.path().join(IMAGES_DIR_NAME)).unwrap();
        std::fs::write(
            tmp.path().join(IMAGES_DIR_NAME).join("osimg.raw"),
            b"not a real bundle",
        )
        .unwrap();
        let mut config = Config::default();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());
        config.avocado.update.verify_written = false;
        (tmp, config)
    }

    // The base comes from the config only while no other test has
    // AVOCADO_BASE_DIR set, so these hold the shared env lock.
    #[test]
    fn verify_written_false_reaches_the_os_apply_of_activate_runtime() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (_tmp, config) = staged_runtime_needing_an_os_change();
        assert!(activate_runtime("rt-needs-os", None, &config).is_err());
        let options = crate::os_update::last_apply_options().expect("OS apply not reached");
        assert!(!options.verify_written);
    }

    #[test]
    fn verify_written_false_reaches_the_os_apply_of_activate_runtime_streaming() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (_tmp, config) = staged_runtime_needing_an_os_change();
        assert!(activate_runtime_streaming("rt-needs-os", None, &config).is_err());
        let options = crate::os_update::last_apply_options().expect("OS apply not reached");
        assert!(!options.verify_written);
    }
}

#[cfg(test)]
mod reboot_gate_tests {
    use super::*;
    use std::cell::Cell;

    /// Counts reboot requests; never runs a real `reboot`.
    struct FakeHost(Cell<u32>);

    impl RebootHost for FakeHost {
        fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
            use std::os::unix::process::ExitStatusExt;
            self.0.set(self.0.get() + 1);
            Ok(std::process::ExitStatus::from_raw(0))
        }
    }

    fn run(outcome: UpdateOutcome, policy: RebootPolicy) -> (ApplyResult, u32, bool) {
        let host = FakeHost(Cell::new(0));
        let refreshed = Cell::new(false);
        let result = apply_update_outcome(outcome, policy, None, &host, || {
            refreshed.set(true);
            Ok(vec!["refreshed".to_string()])
        })
        .unwrap();
        (result, host.0.get(), refreshed.get())
    }

    #[test]
    fn reboot_required_under_auto_requests_the_reboot() {
        let (result, reboots, refreshed) = run(UpdateOutcome::RebootRequired, RebootPolicy::Auto);
        assert!(result.reboot_required);
        assert_eq!(reboots, 1);
        assert!(!refreshed);
        assert_eq!(
            result.log,
            vec!["OS update applied. Rebooting to activate new OS...".to_string()]
        );
    }

    #[test]
    fn reboot_required_under_manual_leaves_the_device_running_and_says_so() {
        let (result, reboots, refreshed) = run(UpdateOutcome::RebootRequired, RebootPolicy::Manual);
        assert!(result.reboot_required);
        assert_eq!(reboots, 0);
        assert!(!refreshed);
        assert_eq!(result.log.len(), 1);
        assert!(
            result.log[0].contains("A reboot is required"),
            "{:?}",
            result.log
        );
    }

    #[test]
    fn activated_refreshes_and_never_touches_the_host() {
        for policy in [RebootPolicy::Auto, RebootPolicy::Manual] {
            let (result, reboots, refreshed) = run(UpdateOutcome::Activated, policy);
            assert!(!result.reboot_required);
            assert_eq!(reboots, 0);
            assert!(refreshed);
            assert_eq!(result.log, vec!["refreshed".to_string()]);
        }
    }

    #[test]
    fn already_current_does_not_refresh_or_touch_the_host() {
        for policy in [RebootPolicy::Auto, RebootPolicy::Manual] {
            let (result, reboots, refreshed) = run(UpdateOutcome::AlreadyCurrent, policy);
            assert!(!result.reboot_required);
            assert_eq!(reboots, 0);
            assert!(!refreshed);
            assert_eq!(
                result.log,
                vec!["Runtime already at target version, nothing to do.".to_string()]
            );
        }
    }

    fn run_override(policy: RebootPolicy, override_reboot: Option<bool>) -> (ApplyResult, u32) {
        let host = FakeHost(Cell::new(0));
        let result = apply_update_outcome(
            UpdateOutcome::RebootRequired,
            policy,
            override_reboot,
            &host,
            || Ok(vec![]),
        )
        .unwrap();
        (result, host.0.get())
    }

    #[test]
    fn override_false_under_auto_never_calls_the_host_and_says_reboot_required() {
        let (result, reboots) = run_override(RebootPolicy::Auto, Some(false));
        assert_eq!(reboots, 0);
        assert!(result.reboot_required);
        assert!(
            result.log[0].contains("A reboot is required"),
            "{:?}",
            result.log
        );
        assert!(!result.log[0].contains("Rebooting"), "{:?}", result.log);
    }

    #[test]
    fn override_true_under_manual_calls_the_host_once_and_says_rebooting() {
        let (result, reboots) = run_override(RebootPolicy::Manual, Some(true));
        assert_eq!(reboots, 1);
        assert!(result.reboot_required);
        assert!(result.log[0].contains("Rebooting"), "{:?}", result.log);
    }

    #[test]
    fn override_absent_follows_the_setting() {
        let (auto, auto_reboots) = run_override(RebootPolicy::Auto, None);
        assert_eq!(auto_reboots, 1);
        assert!(auto.log[0].contains("Rebooting"));
        let (manual, manual_reboots) = run_override(RebootPolicy::Manual, None);
        assert_eq!(manual_reboots, 0);
        assert!(manual.log[0].contains("A reboot is required"));
    }

    #[test]
    fn override_reaches_the_activate_path_gate() {
        let host = FakeHost(Cell::new(0));
        let r = request_os_reboot(
            RebootPolicy::Auto,
            Some(false),
            &host,
            "OS change required.",
        );
        assert!(r.reboot_required);
        assert_eq!(host.0.get(), 0);
        let r = request_os_reboot(
            RebootPolicy::Manual,
            Some(true),
            &host,
            "OS change required.",
        );
        assert!(r.reboot_required);
        assert_eq!(host.0.get(), 1);
    }

    #[test]
    fn activate_path_os_change_goes_through_the_same_gate() {
        let host = FakeHost(Cell::new(0));
        let manual = request_os_reboot(RebootPolicy::Manual, None, &host, "OS change required.");
        assert!(manual.reboot_required);
        assert_eq!(host.0.get(), 0);
        let auto = request_os_reboot(RebootPolicy::Auto, None, &host, "OS change required.");
        assert!(auto.reboot_required);
        assert_eq!(host.0.get(), 1);
    }
}

#[cfg(test)]
mod pending_reboot_guard_tests {
    use super::*;
    use tempfile::TempDir;

    fn plant_activated_marker(base: &Path, runtime_id: &str) {
        let json = format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated","runtime_id":"{runtime_id}"}}"#
        );
        std::fs::write(crate::os_update::pending_update_path_in(base), json).unwrap();
    }

    #[test]
    fn another_runtime_is_refused_with_the_typed_error_naming_the_pending_one() {
        let base = TempDir::new().unwrap();
        plant_activated_marker(base.path(), "rt-pending");
        match refuse_other_pending_reboot(base.path(), "rt-other") {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
    }

    #[test]
    fn the_pending_runtime_itself_is_reported_as_pending() {
        let base = TempDir::new().unwrap();
        plant_activated_marker(base.path(), "rt-pending");
        assert!(matches!(
            refuse_other_pending_reboot(base.path(), "rt-pending"),
            Ok(true)
        ));
    }

    #[test]
    fn no_marker_means_no_refusal() {
        let base = TempDir::new().unwrap();
        assert!(matches!(
            refuse_other_pending_reboot(base.path(), "rt-any"),
            Ok(false)
        ));
    }

    fn staged_base(ids: &[&str]) -> (TempDir, Config) {
        let tmp = TempDir::new().unwrap();
        for id in ids {
            let rt = tmp.path().join("runtimes").join(id);
            std::fs::create_dir_all(&rt).unwrap();
            std::fs::write(
                rt.join("manifest.json"),
                format!(
                    r#"{{"manifest_version":1,"id":"{id}","runtime":{{"name":"dev","version":"1"}},
                    "built_at":"2026-01-01T00:00:00Z","extensions":[]}}"#
                ),
            )
            .unwrap();
        }
        let mut config = Config::default();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());
        config.avocado.update.reboot = RebootPolicy::Manual;
        (tmp, config)
    }

    #[test]
    fn pending_runtime_activation_requires_reboot_and_writes_nothing() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending"]);
        plant_activated_marker(tmp.path(), "rt-pending");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();

        let result = activate_runtime("rt-pending", None, &config).unwrap();

        assert!(result.reboot_required);
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn pending_runtime_streaming_activation_requires_reboot_and_writes_nothing() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending"]);
        plant_activated_marker(tmp.path(), "rt-pending");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();

        let (rx, handle) = activate_runtime_streaming("rt-pending", None, &config)
            .unwrap()
            .expect("a pending runtime must yield a reboot message");
        let msg = rx.recv().unwrap();
        handle.join().unwrap().unwrap();

        assert!(msg.contains("reboot"), "{msg}");
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn pending_other_runtime_activation_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending", "rt-other"]);
        plant_activated_marker(tmp.path(), "rt-pending");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();

        match activate_runtime("rt-other", None, &config) {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn pending_absent_marker_leaves_the_normal_flow() {
        let base = TempDir::new().unwrap();
        assert!(matches!(
            refuse_other_pending_reboot(base.path(), "rt-any"),
            Ok(false)
        ));
    }
}
