use crate::config::Config;
use crate::config::RebootPolicy;
use crate::gc;
use crate::manifest::{RuntimeManifest, IMAGES_DIR_NAME};
use crate::reboot::{self, RebootHost, RebootRequest, SystemReboot};
use crate::runtime_trial::{self, RuntimeTrialHost, SystemHost, TrialRefresh};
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

/// A stream plus whether THIS call left a reboot pending. The stream's final
/// reply reports it, so it cannot be read back from the pending-update marker
/// afterwards: by then another caller's OS apply may have written one.
pub type RebootStream = (
    mpsc::Receiver<String>,
    thread::JoinHandle<Result<(), AvocadoError>>,
    bool,
);

/// The stream of a branch that went through the reboot gate.
fn reboot_stream((rx, handle): StreamHandle) -> RebootStream {
    (rx, handle, true)
}

/// The stream of a branch that finished without leaving a reboot pending.
fn no_reboot_stream((rx, handle): StreamHandle) -> RebootStream {
    (rx, handle, false)
}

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

/// What the reads of the `reboot` setting decided.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Setting {
    pub policy: RebootPolicy,
    /// A read found `manual` itself, not an unusable value decided like it.
    pub manual_read: bool,
}

impl From<RebootPolicy> for Setting {
    fn from(policy: RebootPolicy) -> Self {
        Self {
            policy,
            manual_read: policy == RebootPolicy::Manual,
        }
    }
}

/// The `reboot` setting for one call, read from the file as it is now. A value
/// that cannot be used is decided as `manual` rather than refusing the call:
/// the update may never reach the reboot gate, and a typo in the confext that
/// would fix itself must stay deliverable through the update path. The problem
/// goes to the journal here and is returned for the caller's own log.
fn decided_policy(config: &Config) -> (Setting, Option<String>) {
    let (policy, error) = config.decision_reboot_policy();
    let warning = error.map(|e| unusable_reboot_message(&e));
    if let Some(w) = &warning {
        eprintln!("✗ {w}");
    }
    let setting = Setting {
        policy,
        manual_read: warning.is_none() && policy == RebootPolicy::Manual,
    };
    (setting, warning)
}

/// The setting for the reboot gate, read again once the apply is done. The
/// download and the OS write can take long enough for the file to change, or
/// for the first read to fall in a refresh that has its confext unmerged and
/// see no file. `manual` from either read defers.
pub(crate) fn policy_for_gate(
    config: &Config,
    before: (Setting, Option<String>),
) -> (Setting, Option<String>) {
    // An unusable value already decided `manual` and was reported.
    if before.1.is_some() {
        return before;
    }
    let (after, warning) = decided_policy(config);
    let policy = match before.0.policy {
        RebootPolicy::Manual => RebootPolicy::Manual,
        RebootPolicy::Auto => after.policy,
    };
    let manual_read = before.0.manual_read || after.manual_read;
    (
        Setting {
            policy,
            manual_read,
        },
        warning,
    )
}

/// What an operator reads when the `reboot` setting could not be used. It names
/// the key and both allowed values even for a parse error, whose own text does
/// not. Shared with the CLI so both report the same words.
pub(crate) fn unusable_reboot_message(error: &crate::config::ConfigError) -> String {
    format!(
        "{error}. The 'reboot' setting must be 'auto' or 'manual'; treating it as 'manual' for this call, so nothing reboots unless the request asks for it."
    )
}

/// Put a call's policy warning first in its operator-visible log.
fn with_policy_warning(mut result: ApplyResult, warning: Option<String>) -> ApplyResult {
    if let Some(w) = warning {
        result.log.insert(0, w);
    }
    result
}

/// The reboot value one request is decided by at the gate, recording in the
/// pending update what must outlive the request: a declined reboot, and a
/// deferral `manual` made, because the confext that says so can be unmerged when
/// the pending runtime is applied again.
pub(crate) fn gate_override(
    base_dir: &Path,
    setting: Setting,
    request: RebootRequest,
) -> Result<Option<bool>, String> {
    let explicit = if request.prompt_follows {
        None
    } else {
        request.reboot
    };
    let record = explicit.or(setting.manual_read.then_some(false));
    let decided = match crate::os_update::remember_reboot_choice(base_dir, record) {
        Ok(decided) => decided,
        // A lost no lets a re-send reboot the device, so the caller must know.
        Err(e) if explicit == Some(false) => {
            return Err(format!(
                "The OS update is applied and nothing reboots now, but the choice not to \
                 reboot could not be recorded, so a re-send of this update may reboot the \
                 device: {e}"
            ))
        }
        Err(e) => {
            eprintln!("    Warning: could not record the reboot choice: {e}");
            record
        }
    };
    Ok(if request.prompt_follows {
        Some(false)
    } else {
        decided
    })
}

/// [`crate::commands::ext::settle_abandoned_apply`] as a request's answer.
fn settle_abandoned(base_dir: &Path) -> Result<(), AvocadoError> {
    crate::commands::ext::settle_abandoned_apply(base_dir)
        .map_err(|reason| AvocadoError::StagingFailed { reason })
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
    base_dir: &Path,
    setting: impl Into<Setting>,
    request: impl Into<RebootRequest>,
    host: &impl RebootHost,
    applied: &str,
) -> Result<ApplyResult, AvocadoError> {
    let setting = setting.into();
    let policy = setting.policy;
    let override_reboot = gate_override(base_dir, setting, request.into())
        .map_err(|reason| AvocadoError::UpdateFailed { reason })?;
    reboot::finish_os_apply(policy, override_reboot, false, || false, host);
    Ok(ApplyResult {
        log: vec![reboot_message(policy, override_reboot, applied)],
        reboot_required: true,
    })
}

/// Turn the outcome of a TUF update into the batch result. `on_activated`
/// runs the extension refresh, which only an activated runtime needs.
fn apply_update_outcome(
    base_dir: &Path,
    outcome: UpdateOutcome,
    policy: impl Into<Setting>,
    request: impl Into<RebootRequest>,
    host: &impl RebootHost,
    on_activated: impl FnOnce(Option<TrialRefresh>) -> Result<Vec<String>, AvocadoError>,
) -> Result<ApplyResult, AvocadoError> {
    match outcome {
        UpdateOutcome::RebootRequired => {
            request_os_reboot(base_dir, policy, request, host, "OS update applied.")
        }
        // Nothing changed, so nothing to refresh. See the streaming path.
        UpdateOutcome::AlreadyCurrent => Ok(ApplyResult {
            log: vec!["Runtime already at target version, nothing to do.".to_string()],
            reboot_required: false,
        }),
        UpdateOutcome::Activated => Ok(ApplyResult {
            log: on_activated(None)?,
            reboot_required: false,
        }),
        UpdateOutcome::ActivatedOnTrial(trial) => Ok(ApplyResult {
            log: on_activated(Some(trial))?,
            reboot_required: false,
        }),
    }
}

/// A streaming handle that sends one message, then hands the reboot decision
/// to the gate, and completes. The message goes first so the caller sees it
/// before an `auto` reboot takes the daemon down.
fn reboot_streaming(
    base_dir: &Path,
    setting: impl Into<Setting>,
    request: impl Into<RebootRequest>,
    applied: &str,
) -> Result<StreamHandle, AvocadoError> {
    let setting = setting.into();
    let policy = setting.policy;
    let override_reboot = gate_override(base_dir, setting, request.into())
        .map_err(|reason| AvocadoError::UpdateFailed { reason })?;
    let msg = reboot_message(policy, override_reboot, applied);
    let (tx, rx) = mpsc::sync_channel(4);
    let handle = thread::spawn(move || {
        let _ = tx.send(msg);
        reboot::finish_os_apply(policy, override_reboot, false, || false, &SystemReboot);
        Ok(())
    });
    Ok((rx, handle))
}

/// Add a runtime from a TUF repository URL with streaming output.
/// Performs the TUF update synchronously, then streams the refresh operation.
pub fn add_from_url_streaming(
    url: &str,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    request: impl Into<RebootRequest>,
    config: &Config,
) -> Result<RebootStream, AvocadoError> {
    // Read the setting before anything is written; read again at the gate.
    let before = decided_policy(config);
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
    let (policy, _warning) = policy_for_gate(config, before);
    stream_update_outcome(base_path, outcome, policy, request, |trial| {
        if config.auto_gc() {
            let _ = garbage_collect(config);
        }
        refresh_activated_streaming(config, previous, trial, &SystemHost)
    })
}

/// [`apply_update_outcome`] with streaming output.
fn stream_update_outcome(
    base_dir: &Path,
    outcome: UpdateOutcome,
    policy: impl Into<Setting>,
    request: impl Into<RebootRequest>,
    on_activated: impl FnOnce(Option<TrialRefresh>) -> StreamHandle,
) -> Result<RebootStream, AvocadoError> {
    Ok(match outcome {
        UpdateOutcome::RebootRequired => reboot_stream(reboot_streaming(
            base_dir,
            policy,
            request,
            "OS update applied.",
        )?),
        // Nothing changed, so nothing to refresh. Refreshing here would tear down
        // and re-merge every extension — including the one the caller is running
        // from — for no reason.
        UpdateOutcome::AlreadyCurrent => no_reboot_stream(message_streaming(
            "Runtime already at target version, nothing to do.",
        )),
        UpdateOutcome::Activated => no_reboot_stream(on_activated(None)),
        UpdateOutcome::ActivatedOnTrial(trial) => no_reboot_stream(on_activated(Some(trial))),
    })
}

/// Add a runtime from a local manifest file with streaming output.
/// Performs staging synchronously, then streams the refresh operation.
pub fn add_from_manifest_streaming(
    manifest_path: &str,
    config: &Config,
) -> Result<StreamHandle, AvocadoError> {
    add_from_manifest_streaming_with(manifest_path, config, &crate::runtime_trial::SystemHost)
}

fn add_from_manifest_streaming_with(
    manifest_path: &str,
    config: &Config,
    trial_host: &(impl RuntimeTrialHost + Clone + Send + 'static),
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

    check_manifest_health(&manifest, &manifest_content)?;

    let lock = update::acquire_update_lock(base_path)?;
    settle_abandoned(base_path)?;
    if refuse_other_pending_reboot(base_path, &manifest.id)? {
        return Ok(message_streaming(&pending_manifest_message(&manifest.id)));
    }
    refuse_rejected_runtime(base_path, &manifest.id)?;
    if let TrialStanding::TrialRuntime = runtime_trial_standing(base_path, &manifest)? {
        return Ok(resume_trial_streaming(&manifest.id, config, trial_host)
            .unwrap_or_else(|| message_streaming(&trial_runtime_message(&manifest.id))));
    }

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
    let trial = activate_with_trial(&manifest, base_path, trial_host)?;
    // The extension refresh can run long; the lock guards only staging and activation.
    drop(lock);
    if config.auto_gc() {
        let _ = garbage_collect(config);
    }
    Ok(refresh_activated_streaming(
        config, previous, trial, trial_host,
    ))
}

/// Activate a staged runtime by ID (or prefix) with streaming output.
/// If the runtime requires a different OS, applies the OS update and reboots.
/// Otherwise activates immediately and streams the refresh operation.
pub fn activate_runtime_streaming(
    id_prefix: &str,
    request: impl Into<RebootRequest>,
    config: &Config,
) -> Result<Option<RebootStream>, AvocadoError> {
    activate_runtime_streaming_with(
        id_prefix,
        request,
        config,
        &crate::runtime_trial::SystemHost,
    )
}

fn activate_runtime_streaming_with(
    id_prefix: &str,
    request: impl Into<RebootRequest>,
    config: &Config,
    trial_host: &(impl RuntimeTrialHost + Clone + Send + 'static),
) -> Result<Option<RebootStream>, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = resolve_runtime_with_active(id_prefix, &runtimes)?;
    // Nothing pending: the no-op touches nothing, so it needs no lock and
    // stays an answer while an update holds it. A trial this activation left
    // open without a gate run is taken up again.
    if is_active && crate::os_update::pending_reboot(base_path).is_none() {
        return Ok(resume_trial_streaming(&matched.id, config, trial_host).map(no_reboot_stream));
    }
    let lock = update::acquire_update_lock(base_path)?;
    settle_abandoned(base_path)?;
    // Before the active-runtime shortcut: naming the active runtime while
    // another waits on a reboot is refused like any other activation. The
    // pending runtime can also be the active one, when an add repaired the OS
    // under it, and then it goes to the reboot gate.
    let reapplies_pending = refuse_other_pending_reboot(base_path, &matched.id)?;
    if is_active && !reapplies_pending {
        return Ok(None); // Already active, nothing to do
    }
    refuse_rejected_runtime(base_path, &matched.id)?;
    // The pending runtime's own marker is what the trial check would refuse.
    if !reapplies_pending {
        if let TrialStanding::TrialRuntime = runtime_trial_standing(base_path, matched)? {
            return Ok(
                resume_trial_streaming(&matched.id, config, trial_host).map(no_reboot_stream)
            );
        }
    }
    // Read the setting before the OS is written; read again at the gate.
    let before = decided_policy(config);
    if reapplies_pending {
        return Ok(Some(reboot_stream(reboot_streaming(
            base_path,
            before.0,
            request,
            "OS update already applied.",
        )?)));
    }

    if runtime_requires_os_change(matched, base_path, &update::apply_options(config))? {
        let (policy, _warning) = policy_for_gate(config, before);
        return Ok(Some(reboot_stream(reboot_streaming(
            base_path,
            policy,
            request,
            "OS change required.",
        )?)));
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
    let trial = activate_with_trial(matched, base_path, trial_host)?;
    // The extension refresh can run long; the lock guards only the activation.
    drop(lock);
    Ok(Some(no_reboot_stream(refresh_activated_streaming(
        config, previous, trial, trial_host,
    ))))
}

// ── Batch service functions ──────────────────────────────────────────────────

/// Add a runtime from a TUF repository URL.
/// Returns log messages from the refresh operation and whether a reboot is
/// still needed to finish the update.
pub fn add_from_url(
    url: &str,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    request: impl Into<RebootRequest>,
    config: &Config,
) -> Result<ApplyResult, AvocadoError> {
    // Read the setting before anything is written; read again at the gate.
    let before = decided_policy(config);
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

    let (policy, warning) = policy_for_gate(config, before);
    apply_update_outcome(
        base_path,
        outcome,
        policy,
        request,
        &SystemReboot,
        |trial| {
            let result = refresh_activated(config, previous, trial, &SystemHost);
            if config.auto_gc() {
                let _ = garbage_collect(config);
            }
            result
        },
    )
    .map(|result| with_policy_warning(result, warning))
}

/// Add a runtime from a local manifest file.
/// Returns log messages from the refresh operation.
pub fn add_from_manifest(
    manifest_path: &str,
    config: &Config,
) -> Result<Vec<String>, AvocadoError> {
    add_from_manifest_with(manifest_path, config, &crate::runtime_trial::SystemHost)
}

fn add_from_manifest_with(
    manifest_path: &str,
    config: &Config,
    trial_host: &impl RuntimeTrialHost,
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

    check_manifest_health(&manifest, &manifest_content)?;

    let lock = update::acquire_update_lock(base_path)?;
    settle_abandoned(base_path)?;
    if refuse_other_pending_reboot(base_path, &manifest.id)? {
        return Ok(vec![pending_manifest_message(&manifest.id)]);
    }
    refuse_rejected_runtime(base_path, &manifest.id)?;
    if let TrialStanding::TrialRuntime = runtime_trial_standing(base_path, &manifest)? {
        drop(lock);
        return resume_trial(&manifest.id, config, trial_host)
            .unwrap_or_else(|| Ok(vec![trial_runtime_message(&manifest.id)]));
    }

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
    let trial = activate_with_trial(&manifest, base_path, trial_host)?;
    // The extension refresh can run long; the lock guards only staging and activation.
    drop(lock);
    let result = refresh_activated(config, previous, trial, trial_host);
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
    // An update stages its runtime directory before it records the runtime in
    // the pending marker, so without the lock a removal can delete a runtime
    // the update is about to depend on.
    let _lock = update::acquire_update_lock(base_path)?;
    refuse_pending_runtime_removal(base_path, &matched.id)?;
    staging::remove_runtime(&matched.id, base_path)?;
    Ok(())
}

/// Activate a staged runtime by ID (or prefix).
/// If the runtime requires a different OS, applies the OS update and asks the
/// reboot gate what to do. Returns log messages and whether a reboot is needed.
pub fn activate_runtime(
    id_prefix: &str,
    request: impl Into<RebootRequest>,
    config: &Config,
) -> Result<ApplyResult, AvocadoError> {
    activate_runtime_with_host(id_prefix, request, config, &SystemReboot)
}

fn activate_runtime_with_host(
    id_prefix: &str,
    request: impl Into<RebootRequest>,
    config: &Config,
    host: &impl RebootHost,
) -> Result<ApplyResult, AvocadoError> {
    activate_runtime_with_hosts(
        id_prefix,
        request,
        config,
        host,
        &crate::runtime_trial::SystemHost,
    )
}

fn activate_runtime_with_hosts(
    id_prefix: &str,
    request: impl Into<RebootRequest>,
    config: &Config,
    host: &impl RebootHost,
    trial_host: &impl RuntimeTrialHost,
) -> Result<ApplyResult, AvocadoError> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = resolve_runtime_with_active(id_prefix, &runtimes)?;
    let no_op = || ApplyResult {
        log: Vec::new(),
        reboot_required: false,
    };
    let resumed_or_no_op = || match resume_trial(&matched.id, config, trial_host) {
        Some(refreshed) => Ok(ApplyResult {
            log: refreshed?,
            reboot_required: false,
        }),
        None => Ok(no_op()),
    };
    // See the streaming path: no lock for a no-op with nothing pending.
    if is_active && crate::os_update::pending_reboot(base_path).is_none() {
        return resumed_or_no_op();
    }
    let lock = update::acquire_update_lock(base_path)?;
    settle_abandoned(base_path)?;
    // See the streaming path: the pending check precedes the active shortcut.
    let reapplies_pending = refuse_other_pending_reboot(base_path, &matched.id)?;
    if is_active && !reapplies_pending {
        // Already active, nothing to do
        return Ok(no_op());
    }
    refuse_rejected_runtime(base_path, &matched.id)?;
    // See the streaming path: a pending runtime passed this check already.
    if !reapplies_pending {
        if let TrialStanding::TrialRuntime = runtime_trial_standing(base_path, matched)? {
            drop(lock);
            return resumed_or_no_op();
        }
    }
    // Read the setting before the OS is written; read again at the gate.
    let (policy, warning) = decided_policy(config);
    if reapplies_pending {
        return Ok(with_policy_warning(
            request_os_reboot(
                base_path,
                policy,
                request,
                host,
                "OS update already applied.",
            )?,
            warning,
        ));
    }

    if runtime_requires_os_change(matched, base_path, &update::apply_options(config))? {
        let (policy, warning) = policy_for_gate(config, (policy, warning));
        return Ok(with_policy_warning(
            request_os_reboot(base_path, policy, request, host, "OS change required.")?,
            warning,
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
    let trial = activate_with_trial(matched, base_path, trial_host)?;
    // The extension refresh can run long; the lock guards only the activation.
    drop(lock);
    Ok(with_policy_warning(
        ApplyResult {
            log: refresh_activated(config, previous, trial, trial_host)?,
            reboot_required: false,
        },
        warning,
    ))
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
    match crate::os_update::pending_reboot(base_dir) {
        Some(Some(pending)) if pending == target_id => Ok(true),
        Some(pending) => Err(AvocadoError::RebootPending {
            runtime: pending.unwrap_or_default(),
        }),
        None => Ok(false),
    }
}

/// How an add or activation of a runtime stands against an open runtime trial.
enum TrialStanding {
    Proceed,
    /// The runtime is the one in its trial: answer success, write nothing.
    TrialRuntime,
}

/// While a runtime is in its health trial, another runtime is refused and the
/// trial runtime itself is a no-op; a runtime declaring health is also refused
/// while an OS trial or a rejected OS update holds the marker. Called before
/// anything is staged, fetched or switched. The messages are the ones the TUF
/// update path uses.
fn runtime_trial_standing(
    base_dir: &Path,
    manifest: &RuntimeManifest,
) -> Result<TrialStanding, AvocadoError> {
    if let Some(reason) = crate::runtime_trial::refusal(base_dir) {
        let trial_runtime = match crate::os_update::load_pending_update_from(
            &crate::os_update::pending_update_path_in(base_dir),
        ) {
            crate::os_update::PendingLoad::Present(m) => m.runtime_id,
            _ => None,
        };
        if trial_runtime.as_deref() == Some(manifest.id.as_str()) {
            return Ok(TrialStanding::TrialRuntime);
        }
        return Err(AvocadoError::StagingFailed { reason });
    }
    if manifest.health.is_some() {
        crate::os_update::ensure_no_pending_update(base_dir).map_err(|e| match e {
            crate::os_update::OsUpdateError::RebootPending { runtime_id } => {
                AvocadoError::RebootPending {
                    runtime: runtime_id.unwrap_or_default(),
                }
            }
            other => AvocadoError::StagingFailed {
                reason: format!("OS update failed: {other}"),
            },
        })?;
    }
    Ok(TrialStanding::Proceed)
}

fn trial_runtime_message(runtime_id: &str) -> String {
    format!("Runtime {runtime_id} is in its health trial, nothing to do.")
}

/// Activate a runtime that needs no OS change. One that declares health goes
/// live under a trial: the marker is written before the active runtime
/// switches, and the returned refresh starts the gate once the caller has
/// refreshed the extensions. A failed switch removes the marker again so it
/// never names a trial no gate will decide.
fn activate_with_trial(
    manifest: &RuntimeManifest,
    base_dir: &Path,
    host: &impl RuntimeTrialHost,
) -> Result<Option<TrialRefresh>, AvocadoError> {
    use crate::runtime_trial::{begin, Begin};
    // The marker `begin` writes is evaluated as root, so the health it carries
    // is checked here whichever path got the runtime staged.
    let staged_json = std::fs::read_to_string(
        base_dir
            .join("runtimes")
            .join(&manifest.id)
            .join(crate::manifest::MANIFEST_FILENAME),
    )
    .unwrap_or_default();
    check_manifest_health(manifest, &staged_json)?;
    let previous_runtime_id = RuntimeManifest::load_active(base_dir)
        .map(|active| active.id)
        .filter(|id| *id != manifest.id);
    let began = begin(
        base_dir,
        manifest,
        previous_runtime_id.as_deref(),
        None,
        host,
    );
    if let Err(e) = staging::activate_runtime(&manifest.id, base_dir) {
        if matches!(began, Begin::Started(_)) {
            let _ = crate::os_update::clear_pending_update_at(
                &crate::os_update::pending_update_path_in(base_dir),
            );
        }
        return Err(e.into());
    }
    Ok(began.activated(base_dir))
}

/// Refresh the extensions of a runtime that just went active, then hand the
/// result to its trial, which fails when the refresh did.
pub(crate) fn refresh_activated(
    config: &Config,
    active_before: Option<RuntimeManifest>,
    trial: Option<TrialRefresh>,
    trial_host: &impl RuntimeTrialHost,
) -> Result<Vec<String>, AvocadoError> {
    let Some(trial) = trial else {
        return super::ext::refresh_extensions_with_previous(config, active_before, true);
    };
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let previous = trial.previous(base_path, active_before);
    let result = super::ext::refresh_extensions_with_previous(config, previous, true);
    trial.finish(base_path, result.as_ref().map(|_| ()), trial_host);
    result
}

/// [`refresh_activated`] with streaming output. The gate starts from a thread
/// of its own, so it starts even when the caller stops reading the stream.
fn refresh_activated_streaming(
    config: &Config,
    active_before: Option<RuntimeManifest>,
    trial: Option<TrialRefresh>,
    trial_host: &(impl RuntimeTrialHost + Clone + Send + 'static),
) -> StreamHandle {
    let Some(trial) = trial else {
        return super::ext::refresh_extensions_streaming_with_previous(config, active_before, true);
    };
    let base_dir = config.get_avocado_base_dir();
    let previous = trial.previous(Path::new(&base_dir), active_before);
    let (rx, refresh) =
        super::ext::refresh_extensions_streaming_with_previous(config, previous, true);
    let trial_host = trial_host.clone();
    let handle = thread::spawn(move || {
        let result = refresh.join().unwrap_or_else(|_| {
            Err(AvocadoError::MergeFailed {
                reason: "internal panic".into(),
            })
        });
        trial.finish(
            Path::new(&base_dir),
            result.as_ref().map(|_| ()),
            &trial_host,
        );
        result
    });
    (rx, handle)
}

/// The stream of a retried activation whose trial still waits for its refresh;
/// `None` when there is nothing to redo.
fn resume_trial_streaming(
    runtime_id: &str,
    config: &Config,
    trial_host: &(impl RuntimeTrialHost + Clone + Send + 'static),
) -> Option<StreamHandle> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let trial = runtime_trial::resume(base_path, runtime_id, trial_host)?;
    let active = RuntimeManifest::load_active(base_path);
    Some(refresh_activated_streaming(
        config,
        active,
        Some(trial),
        trial_host,
    ))
}

/// [`resume_trial_streaming`] without streaming output.
fn resume_trial(
    runtime_id: &str,
    config: &Config,
    trial_host: &impl RuntimeTrialHost,
) -> Option<Result<Vec<String>, AvocadoError>> {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let trial = runtime_trial::resume(base_path, runtime_id, trial_host)?;
    let active = RuntimeManifest::load_active(base_path);
    Some(refresh_activated(config, active, Some(trial), trial_host))
}

/// Refuse a manifest whose `health` section is out of bounds or carries a key
/// this build does not know, the same check the TUF path applies.
fn check_manifest_health(
    manifest: &RuntimeManifest,
    manifest_json: &str,
) -> Result<(), AvocadoError> {
    manifest
        .check_health(manifest_json)
        .map_err(|reason| AvocadoError::StagingFailed { reason })
}

/// Refuse a runtime that is in the rejected store, before any work is done. A
/// damaged store loads as empty, so it never blocks an update.
fn refuse_rejected_runtime(base_dir: &Path, runtime_id: &str) -> Result<(), AvocadoError> {
    let active_id = RuntimeManifest::load_active(base_dir).map(|active| active.id);
    match crate::rejected::refusing_entry(base_dir, runtime_id, active_id.as_deref()) {
        Some(entry) => Err(AvocadoError::RuntimeRejected {
            runtime: entry.runtime_id,
            reason: entry.reason,
        }),
        None => Ok(()),
    }
}

/// What an add from a manifest answers when the manifest is the runtime that
/// already waits on a reboot: nothing is staged, the operator is told to reboot.
fn pending_manifest_message(runtime_id: &str) -> String {
    format!("Runtime {runtime_id} is already applied; a reboot is required to activate it.")
}

/// Refuse removing a runtime a pending update depends on: the pending or trial
/// one, and the previous one, which a rollback restores. Without the refusal
/// `status` could silently show nothing pending, and a failed trial would have
/// nothing to go back to.
fn refuse_pending_runtime_removal(base_dir: &Path, target_id: &str) -> Result<(), AvocadoError> {
    use crate::os_update::{load_pending_update_from, pending_update_path_in, PendingLoad, Phase};
    let PendingLoad::Present(p) = load_pending_update_from(&pending_update_path_in(base_dir))
    else {
        return Ok(());
    };
    // An OS trial keeps its runtime in `promoted_runtime_id`.
    let Some(pending) = p.runtime_id.or(p.promoted_runtime_id) else {
        return Ok(());
    };
    if pending != target_id && p.previous_runtime_id.as_deref() != Some(target_id) {
        return Ok(());
    }
    match p.phase.effective() {
        Phase::Activated => Err(AvocadoError::RebootPending { runtime: pending }),
        Phase::Trial => Err(AvocadoError::StagingFailed {
            reason: format!(
                "runtime {pending} is in its health trial; it and the runtime it replaced \
                 cannot be removed until the trial ends"
            ),
        }),
        _ => Ok(()),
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
    crate::os_update::set_pending_runtime_id(&manifest.id, None, base_dir).map_err(|e| {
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
        let result = apply_update_outcome(
            Path::new("/nonexistent"),
            outcome,
            policy,
            None,
            &host,
            |_| {
                refreshed.set(true);
                Ok(vec!["refreshed".to_string()])
            },
        )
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
            Path::new("/nonexistent"),
            UpdateOutcome::RebootRequired,
            policy,
            override_reboot,
            &host,
            |_| Ok(vec![]),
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
            Path::new("/nonexistent"),
            RebootPolicy::Auto,
            Some(false),
            &host,
            "OS change required.",
        )
        .unwrap();
        assert!(r.reboot_required);
        assert_eq!(host.0.get(), 0);
        let r = request_os_reboot(
            Path::new("/nonexistent"),
            RebootPolicy::Manual,
            Some(true),
            &host,
            "OS change required.",
        )
        .unwrap();
        assert!(r.reboot_required);
        assert_eq!(host.0.get(), 1);
    }

    #[test]
    fn activate_path_os_change_goes_through_the_same_gate() {
        let host = FakeHost(Cell::new(0));
        let manual = request_os_reboot(
            Path::new("/nonexistent"),
            RebootPolicy::Manual,
            None,
            &host,
            "OS change required.",
        )
        .unwrap();
        assert!(manual.reboot_required);
        assert_eq!(host.0.get(), 0);
        let auto = request_os_reboot(
            Path::new("/nonexistent"),
            RebootPolicy::Auto,
            None,
            &host,
            "OS change required.",
        )
        .unwrap();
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

    /// The marker as an apply under `manual` leaves it.
    fn plant_marker_of_a_manual_apply(base: &Path, runtime_id: &str) {
        let json = format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated","runtime_id":"{runtime_id}","reboot_deferred":true}}"#
        );
        std::fs::write(crate::os_update::pending_update_path_in(base), json).unwrap();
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
        plant_marker_of_a_manual_apply(tmp.path(), "rt-pending");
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
        plant_marker_of_a_manual_apply(tmp.path(), "rt-pending");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();

        let (rx, handle, _) = activate_runtime_streaming("rt-pending", None, &config)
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

    /// An active runtime `rt-active`, a staged `rt-pending`, and nothing
    /// pending yet.
    fn base_with_an_active_runtime() -> (TempDir, Config) {
        let (tmp, config) = staged_base(&["rt-active", "rt-pending"]);
        staging::activate_runtime("rt-active", tmp.path()).unwrap();
        (tmp, config)
    }

    #[test]
    fn activating_the_active_runtime_with_nothing_pending_is_a_no_op() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();

        let result = activate_runtime("rt-active", None, &config).unwrap();
        assert!(!result.reboot_required);
        assert!(result.log.is_empty());
        assert!(activate_runtime_streaming("rt-active", None, &config)
            .unwrap()
            .is_none());
        assert!(!crate::os_update::pending_update_path_in(tmp.path()).exists());
    }

    #[test]
    fn activating_the_active_runtime_while_another_is_pending_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        plant_activated_marker(tmp.path(), "rt-pending");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();

        match activate_runtime("rt-active", None, &config) {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
        match activate_runtime_streaming("rt-active", None, &config) {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {:?}", other.map(|_| ())),
        }
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    /// The pending runtime is the active one when an add repaired the OS under
    /// the runtime already in use.
    #[test]
    fn activating_a_pending_runtime_that_is_also_active_answers_with_the_reboot_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        plant_activated_marker(tmp.path(), "rt-active");

        // No `true` case here: it would run a real `reboot`.
        let result = activate_runtime("rt-active", Some(false), &config).unwrap();
        assert!(result.reboot_required);

        let (rx, handle, reboot_required) =
            activate_runtime_streaming("rt-active", Some(false), &config)
                .unwrap()
                .expect("a pending runtime must yield a reboot message");
        for _ in rx {}
        handle.join().unwrap().unwrap();
        assert!(reboot_required);
    }

    #[test]
    fn a_streamed_pending_runtime_reapply_reports_a_reboot_is_required() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        plant_activated_marker(tmp.path(), "rt-pending");

        let (rx, handle, reboot_required) = activate_runtime_streaming("rt-pending", None, &config)
            .unwrap()
            .expect("a pending runtime must yield a reboot message");
        for _ in rx {}
        handle.join().unwrap().unwrap();

        assert!(reboot_required);
    }

    #[test]
    fn a_streamed_extension_only_activation_reports_no_reboot() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        // A manifest version this build refuses keeps the streamed refresh from
        // touching the host's extensions, whatever the test runs as.
        std::fs::write(
            tmp.path()
                .join("runtimes")
                .join("rt-pending")
                .join("manifest.json"),
            r#"{"manifest_version":999,"id":"rt-pending","runtime":{"name":"dev","version":"1"},
                "built_at":"2026-01-01T00:00:00Z","extensions":[]}"#,
        )
        .unwrap();

        let (rx, handle, reboot_required) = activate_runtime_streaming("rt-pending", None, &config)
            .unwrap()
            .expect("an inactive runtime must stream");
        for _ in rx {}
        let _ = handle.join();

        assert!(!reboot_required);
    }

    #[test]
    fn activating_the_active_runtime_with_nothing_pending_does_not_wait_for_the_update_lock() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        // Held for the whole test, like guard_removal_while_the_update_lock_is_held_is_refused.
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        let result = activate_runtime("rt-active", None, &config).unwrap();
        assert!(!result.reboot_required);
        assert!(result.log.is_empty());
        assert!(activate_runtime_streaming("rt-active", None, &config)
            .unwrap()
            .is_none());
    }

    #[test]
    fn activating_the_active_runtime_while_one_is_pending_still_takes_the_update_lock_first() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        plant_activated_marker(tmp.path(), "rt-pending");
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        assert!(matches!(
            activate_runtime("rt-active", None, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        assert!(matches!(
            activate_runtime_streaming("rt-active", None, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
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

#[cfg(test)]
mod guard_tests {
    use super::*;
    use tempfile::TempDir;

    // The base comes from the config only while no other test has
    // AVOCADO_BASE_DIR set, and these tests write into that base, so each
    // holds the shared env lock.

    fn plant_marker(base: &Path, runtime_id: &str, previous: Option<&str>) {
        let previous = previous
            .map(|p| format!(r#","previous_runtime_id":"{p}""#))
            .unwrap_or_default();
        let json = format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated","runtime_id":"{runtime_id}"{previous}}}"#
        );
        std::fs::write(crate::os_update::pending_update_path_in(base), json).unwrap();
    }

    fn staged_base(ids: &[&str]) -> (TempDir, Config) {
        let tmp = TempDir::new().unwrap();
        for id in ids {
            let rt = tmp.path().join("runtimes").join(id);
            std::fs::create_dir_all(&rt).unwrap();
            std::fs::write(rt.join("manifest.json"), manifest_json(id)).unwrap();
        }
        let mut config = Config::default();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());
        config.avocado.update.reboot = RebootPolicy::Manual;
        (tmp, config)
    }

    fn manifest_json(id: &str) -> String {
        format!(
            r#"{{"manifest_version":1,"id":"{id}","runtime":{{"name":"dev","version":"1"}},
            "built_at":"2026-01-01T00:00:00Z","extensions":[]}}"#
        )
    }

    fn manifest_file(dir: &Path, id: &str) -> String {
        let path = dir.join(format!("{id}.json"));
        std::fs::write(&path, manifest_json(id)).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn guard_manifest_add_of_another_runtime_is_refused_and_not_staged() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending"]);
        plant_marker(tmp.path(), "rt-pending", None);
        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-new");

        match add_from_manifest(&path, &config) {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
        assert!(!tmp.path().join("runtimes").join("rt-new").exists());

        match add_from_manifest_streaming(&path, &config) {
            Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
            other => panic!("expected RebootPending, got {:?}", other.map(|_| ())),
        }
        assert!(!tmp.path().join("runtimes").join("rt-new").exists());
    }

    #[test]
    fn guard_manifest_add_of_the_pending_runtime_changes_nothing() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending"]);
        plant_marker(tmp.path(), "rt-pending", None);
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();
        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-pending");

        let log = add_from_manifest(&path, &config).unwrap();
        assert!(log.iter().any(|l| l.contains("reboot")), "{log:?}");
        assert!(!tmp.path().join("active").exists());
        assert_eq!(std::fs::read(&marker).unwrap(), before);

        let (rx, handle) = add_from_manifest_streaming(&path, &config).unwrap();
        let msg = rx.recv().unwrap();
        handle.join().unwrap().unwrap();
        assert!(msg.contains("reboot"), "{msg}");
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    fn base_with_an_active_runtime() -> (TempDir, Config) {
        let (tmp, config) = staged_base(&["rt-active", "rt-pending"]);
        staging::activate_runtime("rt-active", tmp.path()).unwrap();
        (tmp, config)
    }

    fn reject(base: &Path, id: &str) {
        crate::rejected::add(
            base,
            crate::rejected::RejectedEntry::new(id, "health trial failed", None),
        )
        .unwrap();
    }

    fn assert_rejected_err<T: std::fmt::Debug>(result: Result<T, AvocadoError>, id: &str) {
        match result {
            Err(AvocadoError::RuntimeRejected { runtime, reason }) => {
                assert_eq!(runtime, id);
                assert_eq!(reason, "health trial failed");
            }
            other => panic!("expected RuntimeRejected, got {other:?}"),
        }
    }

    #[test]
    fn rejected_service_activating_a_rejected_runtime_fails_typed_and_keeps_the_active_one() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        reject(tmp.path(), "rt-pending");

        assert_rejected_err(
            activate_runtime_with_host("rt-pending", None, &config, &SystemReboot),
            "rt-pending",
        );
        assert_rejected_err(
            activate_runtime_streaming("rt-pending", None, &config).map(|_| ()),
            "rt-pending",
        );
        assert_eq!(
            RuntimeManifest::load_active(tmp.path()).map(|m| m.id),
            Some("rt-active".to_string())
        );
    }

    #[test]
    fn rejected_service_activating_another_runtime_still_works() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        reject(tmp.path(), "rt-active");

        // The extension refresh after the switch needs privileges the test
        // lacks, so only the refusal and the switch itself are asserted.
        let result = activate_runtime_with_host("rt-pending", None, &config, &SystemReboot);
        assert!(
            !matches!(result, Err(AvocadoError::RuntimeRejected { .. })),
            "an unrejected runtime must not be refused: {result:?}"
        );
        assert_eq!(
            RuntimeManifest::load_active(tmp.path()).map(|m| m.id),
            Some("rt-pending".to_string())
        );
    }

    #[test]
    fn rejected_service_adding_a_rejected_manifest_fails_typed_and_stages_nothing() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&[]);
        reject(tmp.path(), "rt-new");
        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-new");

        assert_rejected_err(add_from_manifest(&path, &config), "rt-new");
        assert_rejected_err(
            add_from_manifest_streaming(&path, &config).map(|_| ()),
            "rt-new",
        );
        assert!(!tmp.path().join("runtimes").join("rt-new").exists());
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn rejected_service_adding_the_active_rejected_manifest_is_not_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base_with_an_active_runtime();
        reject(tmp.path(), "rt-active");
        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-active");

        // The extension refresh needs privileges the test lacks, so only the
        // absence of the refusal is asserted.
        let added = add_from_manifest(&path, &config);
        assert!(
            !matches!(added, Err(AvocadoError::RuntimeRejected { .. })),
            "{added:?}"
        );
        let streamed = add_from_manifest_streaming(&path, &config);
        assert!(
            !matches!(streamed, Err(AvocadoError::RuntimeRejected { .. })),
            "{:?}",
            streamed.map(|_| ())
        );
        assert_eq!(
            RuntimeManifest::load_active(tmp.path()).map(|m| m.id),
            Some("rt-active".to_string())
        );
    }

    #[test]
    fn guard_removing_the_pending_or_previous_runtime_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-pending", "rt-prev", "rt-free"]);
        plant_marker(tmp.path(), "rt-pending", Some("rt-prev"));

        for id in ["rt-pending", "rt-prev"] {
            match remove_runtime(id, &config) {
                Err(AvocadoError::RebootPending { runtime }) => assert_eq!(runtime, "rt-pending"),
                other => panic!("expected RebootPending for {id}, got {other:?}"),
            }
            assert!(tmp.path().join("runtimes").join(id).exists(), "{id}");
        }
        remove_runtime("rt-free", &config).unwrap();
        assert!(!tmp.path().join("runtimes").join("rt-free").exists());
    }

    #[test]
    fn guard_activation_while_the_update_lock_is_held_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-a"]);
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        assert!(matches!(
            activate_runtime("rt-a", None, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        assert!(matches!(
            activate_runtime_streaming("rt-a", None, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-b");
        assert!(matches!(
            add_from_manifest(&path, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        assert!(matches!(
            add_from_manifest_streaming(&path, &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        assert!(!tmp.path().join("runtimes").join("rt-b").exists());
    }

    #[test]
    fn guard_removal_while_the_update_lock_is_held_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = staged_base(&["rt-a"]);
        // Held for the whole test: a flock outlives the closing of its file
        // for as long as a forked child still shares the open file, and other
        // tests spawn processes, so a removal right after a drop is not
        // reliably unlocked.
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        assert!(matches!(
            remove_runtime("rt-a", &config),
            Err(AvocadoError::UpdateFailed { .. })
        ));
        assert!(tmp.path().join("runtimes").join("rt-a").exists());
    }
}

#[cfg(test)]
mod effective_reboot_policy_tests {
    use super::*;
    use std::cell::Cell;
    use tempfile::TempDir;

    /// Counts reboot requests; never runs a real `reboot`.
    struct FakeHost(Cell<u32>);

    impl RebootHost for FakeHost {
        fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
            use std::os::unix::process::ExitStatusExt;
            self.0.set(self.0.get() + 1);
            Ok(std::process::ExitStatus::from_raw(0))
        }
    }

    /// A base holding a staged runtime `rt-pending` that an OS apply already
    /// marked, and a configuration read from `conf` (written with `initial`).
    fn pending_base_with_config_file(initial: &str) -> (TempDir, std::path::PathBuf, Config) {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path().join("runtimes").join("rt-pending");
        std::fs::create_dir_all(&rt).unwrap();
        std::fs::write(
            rt.join("manifest.json"),
            r#"{"manifest_version":1,"id":"rt-pending","runtime":{"name":"dev","version":"1"},
            "built_at":"2026-01-01T00:00:00Z","extensions":[]}"#,
        )
        .unwrap();
        let marker = r#"{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated","runtime_id":"rt-pending"}"#;
        std::fs::write(crate::os_update::pending_update_path_in(tmp.path()), marker).unwrap();

        let conf = tmp.path().join("avocadoctl.conf");
        std::fs::write(&conf, initial).unwrap();
        let mut config = Config::load_with_override(conf.to_str()).unwrap();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());
        (tmp, conf, config)
    }

    #[test]
    fn a_file_rewritten_from_auto_to_manual_after_load_defers_instead_of_rebooting() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (_tmp, conf, config) =
            pending_base_with_config_file("[avocado.update]\nreboot = \"auto\"\n");
        std::fs::write(&conf, "[avocado.update]\nreboot = \"manual\"\n").unwrap();
        let host = FakeHost(Cell::new(0));

        let result = activate_runtime_with_host("rt-pending", None, &config, &host).unwrap();

        assert!(result.reboot_required);
        assert_eq!(host.0.get(), 0);
        assert!(
            result.log[0].contains("reboot when ready"),
            "{:?}",
            result.log
        );
    }

    #[test]
    fn an_unknown_reboot_value_defers_the_apply_and_reports_the_error() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, _conf, config) =
            pending_base_with_config_file("[avocado.update]\nreboot = \"later\"\n");
        let marker = crate::os_update::pending_update_path_in(tmp.path());
        let before = std::fs::read(&marker).unwrap();
        let host = FakeHost(Cell::new(0));

        let result = activate_runtime_with_host("rt-pending", None, &config, &host).unwrap();

        assert!(result.reboot_required);
        assert_eq!(host.0.get(), 0, "an unusable value must never reboot");
        let reported = result.log.join("\n");
        for needle in ["reboot", "auto", "manual", "later"] {
            assert!(reported.contains(needle), "{needle} missing: {reported}");
        }
        assert!(reported.contains("reboot when ready"), "{reported}");
        assert_eq!(std::fs::read(&marker).unwrap(), before);

        let (rx, handle, reboot_required) = activate_runtime_streaming("rt-pending", None, &config)
            .unwrap()
            .expect("a pending runtime must yield a reboot message");
        let msg = rx.recv().unwrap();
        handle.join().unwrap().unwrap();
        assert!(reboot_required);
        assert!(msg.contains("reboot when ready"), "{msg}");
        assert_eq!(std::fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn the_override_still_wins_over_an_unknown_reboot_value() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (_tmp, _conf, config) =
            pending_base_with_config_file("[avocado.update]\nreboot = \"later\"\n");
        let host = FakeHost(Cell::new(0));

        activate_runtime_with_host("rt-pending", Some(true), &config, &host).unwrap();
        assert_eq!(host.0.get(), 1, "reboot: true reboots");

        activate_runtime_with_host("rt-pending", Some(false), &config, &host).unwrap();
        assert_eq!(host.0.get(), 1, "reboot: false defers");
    }

    #[test]
    fn an_extension_only_activation_succeeds_under_an_unknown_reboot_value() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        for id in ["rt-active", "rt-next"] {
            let rt = tmp.path().join("runtimes").join(id);
            std::fs::create_dir_all(&rt).unwrap();
            // A manifest version this build refuses keeps the streamed refresh
            // from touching the host's extensions, whatever the test runs as.
            let version = if id == "rt-next" { 999 } else { 1 };
            std::fs::write(
                rt.join("manifest.json"),
                format!(
                    r#"{{"manifest_version":{version},"id":"{id}","runtime":{{"name":"dev","version":"1"}},
                    "built_at":"2026-01-01T00:00:00Z","extensions":[]}}"#
                ),
            )
            .unwrap();
        }
        staging::activate_runtime("rt-active", tmp.path()).unwrap();
        let conf = tmp.path().join("avocadoctl.conf");
        std::fs::write(&conf, "[avocado.update]\nreboot = \"later\"\n").unwrap();
        let mut config = Config::load_with_override(conf.to_str()).unwrap();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());

        let (rx, handle, reboot_required) = activate_runtime_streaming("rt-next", None, &config)
            .expect("an unusable reboot value must not refuse an extension-only activation")
            .expect("an inactive runtime must stream");
        for _ in rx {}
        let _ = handle.join();

        assert!(!reboot_required);
        assert_eq!(
            RuntimeManifest::load_active(tmp.path()).map(|m| m.id),
            Some("rt-next".to_string())
        );
        assert!(!crate::os_update::pending_update_path_in(tmp.path()).exists());
    }
}

#[cfg(test)]
mod runtime_trial_tests {
    use super::*;
    use crate::boot_verify::GateState;
    use crate::runtime_trial::RuntimeTrialHost;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, MutexGuard};
    use tempfile::TempDir;

    fn append(path: &Path, line: &str) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{line}").unwrap();
    }

    /// Mock systemd tools that log to `<base>/tool-calls`, where the host logs
    /// the gate start too. Hold the env lock while it lives.
    struct MockTools {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl MockTools {
        fn install(base: &Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let bin = base.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            for tool in [
                "mock-systemctl",
                "mock-systemd-sysext",
                "mock-systemd-confext",
            ] {
                let script = format!(
                    "#!/bin/sh\necho \"{tool} $1\" >> '{}'\necho '{{}}'\n",
                    base.join("tool-calls").display()
                );
                std::fs::write(bin.join(tool), script).unwrap();
                std::fs::set_permissions(bin.join(tool), std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let mut path = bin.into_os_string();
            path.push(":");
            path.push(std::env::var_os("PATH").unwrap_or_default());
            let vars = [
                ("PATH", path),
                ("AVOCADO_TEST_MODE", "1".into()),
                ("AVOCADO_MERGED_ROOT", base.join("merged").into_os_string()),
                ("AVOCADO_TEST_TMPDIR", base.join("tmp").into_os_string()),
            ];
            std::fs::create_dir_all(base.join("tmp")).unwrap();
            let saved = vars
                .into_iter()
                .map(|(key, value)| {
                    let old = std::env::var_os(key);
                    std::env::set_var(key, value);
                    (key, old)
                })
                .collect();
            Self { saved }
        }
    }

    impl Drop for MockTools {
        fn drop(&mut self) {
            for (key, old) in self.saved.drain(..) {
                match old {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    /// Position of the merge and of the single gate start in the tool log.
    fn assert_gate_started_after_the_merge(base: &Path, name: &str) {
        let log = std::fs::read_to_string(base.join("tool-calls")).unwrap();
        let calls: Vec<&str> = log.lines().collect();
        assert!(
            calls.contains(&"mock-systemd-sysext merge"),
            "{name}: {calls:?}"
        );
        assert_eq!(calls.last(), Some(&"start gate"), "{name}: {calls:?}");
        assert_eq!(
            calls.iter().filter(|c| **c == "start gate").count(),
            1,
            "{name}: {calls:?}"
        );
    }

    /// A gate host that records what it saw when asked: whether the marker was
    /// on disk and which runtime was active.
    #[derive(Clone)]
    struct Host {
        base: PathBuf,
        gate: GateState,
        calls: Calls,
        /// Another activation of this runtime that ends during the gate probe.
        /// The gate start then notes whether the update lock is free.
        switched_by_another: Option<&'static str>,
    }

    /// Shared with the clone the streaming paths move into their thread.
    #[derive(Clone, Default)]
    struct Calls(Arc<Mutex<Vec<String>>>);

    impl Calls {
        fn borrow(&self) -> MutexGuard<'_, Vec<String>> {
            self.0.lock().unwrap()
        }
    }

    impl Host {
        fn new(base: &Path) -> Self {
            Self {
                base: base.to_path_buf(),
                gate: GateState::Enabled,
                calls: Calls::default(),
                switched_by_another: None,
            }
        }

        fn snapshot(&self, what: &str) {
            let marker = crate::os_update::pending_update_path_in(&self.base).exists();
            let active = RuntimeManifest::load_active(&self.base).map(|m| m.id);
            self.calls
                .borrow()
                .push(format!("{what} marker={marker} active={active:?}"));
        }
    }

    impl RuntimeTrialHost for Host {
        fn gate_state(&self) -> GateState {
            self.snapshot("gate_state");
            self.gate
        }

        fn gate_running(&self) -> bool {
            if let Some(id) = self.switched_by_another {
                staging::activate_runtime(id, &self.base).unwrap();
            }
            false
        }

        fn start_gate_unit(&self) -> Result<(), String> {
            self.snapshot("start");
            append(&self.base.join("tool-calls"), "start gate");
            if self.switched_by_another.is_some() {
                // Retried: a child forked by another test can hold a released
                // lock for a moment.
                let free = (0..50).any(|_| {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    update::acquire_update_lock(&self.base).is_ok()
                });
                append(&self.base.join("lock"), if free { "free" } else { "held" });
            }
            Ok(())
        }
    }

    fn manifest_json(id: &str, health: bool) -> String {
        let health = if health {
            r#","health":{"units":["app.service"]}"#
        } else {
            ""
        };
        format!(
            r#"{{"manifest_version":1,"id":"{id}","runtime":{{"name":"dev","version":"1"}},
            "built_at":"2026-01-01T00:00:00Z","extensions":[]{health}}}"#
        )
    }

    /// A base with each `(id, health)` runtime staged and `active` switched on.
    fn base(runtimes: &[(&str, bool)], active: Option<&str>) -> (TempDir, Config) {
        let tmp = TempDir::new().unwrap();
        for (id, health) in runtimes {
            let rt = tmp.path().join("runtimes").join(id);
            std::fs::create_dir_all(&rt).unwrap();
            std::fs::write(rt.join("manifest.json"), manifest_json(id, *health)).unwrap();
        }
        if let Some(active) = active {
            staging::activate_runtime(active, tmp.path()).unwrap();
        }
        let mut config = Config::default();
        config.avocado.runtimes_dir = Some(tmp.path().to_string_lossy().into_owned());
        config.avocado.update.reboot = RebootPolicy::Manual;
        (tmp, config)
    }

    fn manifest_file(dir: &Path, id: &str, health: bool) -> String {
        let path = dir.join(format!("{id}.json"));
        std::fs::write(&path, manifest_json(id, health)).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn plant_marker(base: &Path, kind: &str, phase: &str, runtime_id: &str) {
        std::fs::write(
            crate::os_update::pending_update_path_in(base),
            format!(
                r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"{phase}","runtime_id":"{runtime_id}","kind":"{kind}","update_id":"u-1"}}"#
            ),
        )
        .unwrap();
    }

    fn marker_path(base: &Path) -> PathBuf {
        crate::os_update::pending_update_path_in(base)
    }

    fn marker_json(base: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(marker_path(base)).unwrap()).unwrap()
    }

    fn active_id(base: &Path) -> Option<String> {
        RuntimeManifest::load_active(base).map(|m| m.id)
    }

    // The extension refresh after the switch needs privileges the test lacks,
    // so each call's result is ignored: the marker, the switch and the host
    // calls are what these tests assert.
    type Call = fn(&Path, &Config, &Host) -> Result<(), AvocadoError>;

    fn via_activate(_: &Path, config: &Config, host: &Host) -> Result<(), AvocadoError> {
        activate_runtime_with_hosts("rt-new", None, config, &SystemReboot, host).map(|_| ())
    }

    fn via_activate_streaming(_: &Path, config: &Config, host: &Host) -> Result<(), AvocadoError> {
        drain_opt(activate_runtime_streaming_with(
            "rt-new", None, config, host,
        )?);
        Ok(())
    }

    fn drain_opt(stream: Option<RebootStream>) {
        if let Some((rx, handle, _)) = stream {
            for _ in rx {}
            let _ = handle.join();
        }
    }

    fn via_add(src: &Path, config: &Config, host: &Host) -> Result<(), AvocadoError> {
        let path = manifest_file(src, "rt-new", true);
        add_from_manifest_with(&path, config, host).map(|_| ())
    }

    fn via_add_streaming(src: &Path, config: &Config, host: &Host) -> Result<(), AvocadoError> {
        let path = manifest_file(src, "rt-new", true);
        let (rx, handle) = add_from_manifest_streaming_with(&path, config, host)?;
        for _ in rx {}
        let _ = handle.join();
        Ok(())
    }

    const PATHS: [(&str, Call); 4] = [
        ("activate", via_activate),
        ("activate_streaming", via_activate_streaming),
        ("add", via_add),
        ("add_streaming", via_add_streaming),
    ];

    /// The base for an activation of a health-declaring `rt-new` over `rt-old`.
    /// The add paths stage `rt-new` themselves, so it is staged here only for
    /// the activation paths; staging it for both is harmless to the add.
    fn health_base() -> (TempDir, Config) {
        base(&[("rt-old", false), ("rt-new", true)], Some("rt-old"))
    }

    #[test]
    fn runtime_trial_activate_with_health_writes_the_marker_then_switches_then_starts_the_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());

            let _ = call(src.path(), &config, &host);

            assert_eq!(
                *host.calls.borrow(),
                vec![
                    "gate_state marker=false active=Some(\"rt-old\")".to_string(),
                    "start marker=true active=Some(\"rt-new\")".to_string(),
                ],
                "{name}"
            );
            let marker = marker_json(tmp.path());
            assert_eq!(marker["kind"], "runtime", "{name}");
            assert_eq!(marker["phase"], "trial", "{name}");
            assert_eq!(marker["runtime_id"], "rt-new", "{name}");
            assert_eq!(marker["previous_runtime_id"], "rt-old", "{name}");
            assert_eq!(
                marker["health"]["units"],
                serde_json::json!(["app.service"]),
                "{name}"
            );
            assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-new"), "{name}");
        }
    }

    #[test]
    fn runtime_trial_activate_starts_the_gate_only_after_the_extensions_are_merged() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            let _tools = MockTools::install(tmp.path());
            let src = TempDir::new().unwrap();

            call(src.path(), &config, &Host::new(tmp.path())).unwrap();

            assert_gate_started_after_the_merge(tmp.path(), name);
        }
    }

    #[test]
    fn runtime_trial_activate_marks_the_trial_failed_and_starts_the_gate_when_the_refresh_fails() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            let _tools = MockTools::install(tmp.path());
            std::fs::write(
                tmp.path().join("bin/mock-systemd-sysext"),
                "#!/bin/sh\nexit 1\n",
            )
            .unwrap();
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());

            // The streaming calls report the failure in the stream's handle.
            let result = call(src.path(), &config, &host);

            assert!(result.is_err() || name.ends_with("streaming"), "{name}");
            let calls = host.calls.borrow();
            assert_eq!(
                calls.last().map(String::as_str),
                Some("start marker=true active=Some(\"rt-new\")"),
                "{name}: {calls:?}"
            );
            let marker = marker_json(tmp.path());
            let reason = marker["reject_reason"].as_str().unwrap_or_default();
            assert!(
                reason.starts_with("extension refresh failed: "),
                "{name}: {marker}"
            );
        }
    }

    /// The outcome of an update that put `rt-new` on trial.
    fn trial_outcome(base: &Path) -> UpdateOutcome {
        let manifest: RuntimeManifest =
            serde_json::from_str(&manifest_json("rt-new", true)).unwrap();
        let trial = activate_with_trial(&manifest, base, &Host::new(base)).unwrap();
        UpdateOutcome::ActivatedOnTrial(trial.expect("a trial was started"))
    }

    #[test]
    fn runtime_trial_of_an_update_is_handed_to_the_refresh() {
        let (tmp, _config) = health_base();
        let mut handed = None;

        apply_update_outcome(
            Path::new("/nonexistent"),
            trial_outcome(tmp.path()),
            RebootPolicy::Manual,
            None,
            &SystemReboot,
            |trial| {
                handed = trial;
                Ok(vec![])
            },
        )
        .unwrap();

        assert!(handed.is_some(), "no gate would start");
    }

    #[test]
    fn runtime_trial_of_a_streamed_update_is_handed_to_the_refresh() {
        let (tmp, _config) = health_base();
        let mut handed = None;

        let stream = stream_update_outcome(
            Path::new("/nonexistent"),
            trial_outcome(tmp.path()),
            RebootPolicy::Manual,
            None,
            |trial| {
                handed = trial;
                message_streaming("refreshed")
            },
        )
        .unwrap();
        let reboot_required = stream.2;
        drain_opt(Some(stream));

        assert!(handed.is_some(), "no gate would start");
        assert!(!reboot_required);
    }

    #[test]
    fn runtime_trial_activate_retry_after_a_crash_refreshes_and_then_starts_the_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            // Activated and marked, but no refresh and no gate run followed.
            let (tmp, config) = base(&[("rt-old", false), ("rt-new", true)], Some("rt-new"));
            let marker = marker_path(tmp.path());
            std::fs::write(
                &marker,
                format!(
                    r#"{{"os_build_id":"b","verify":null,"previous_slot":"","phase":"trial",
                        "kind":"runtime","runtime_id":"rt-new","previous_runtime_id":"rt-old",
                        "update_id":"crashed-{name}"}}"#
                ),
            )
            .unwrap();
            let before = std::fs::read(&marker).unwrap();
            let _tools = MockTools::install(tmp.path());
            let src = TempDir::new().unwrap();

            call(src.path(), &config, &Host::new(tmp.path())).unwrap();

            assert_gate_started_after_the_merge(tmp.path(), name);
            assert_eq!(std::fs::read(&marker).unwrap(), before, "{name}");
        }
    }

    #[test]
    fn runtime_trial_activate_resumed_refresh_does_not_hold_the_update_lock() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = health_base();
        plant_marker(tmp.path(), "runtime", "trial", "rt-new");
        let _tools = MockTools::install(tmp.path());
        let mut host = Host::new(tmp.path());
        host.switched_by_another = Some("rt-new");

        activate_runtime_with_hosts("rt-new", None, &config, &SystemReboot, &host).unwrap();

        assert_gate_started_after_the_merge(tmp.path(), "activate");
        let lock = std::fs::read_to_string(tmp.path().join("lock")).unwrap();
        assert_eq!(lock, "free\n");
    }

    #[test]
    fn runtime_trial_of_a_first_runtime_starts_its_units_before_the_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS.into_iter().take(2) {
            let (tmp, config) = base(&[("rt-new", true)], None);
            let manifest = manifest_json("rt-new", true).replace(
                r#""extensions":[]"#,
                r#""extensions":[{"name":"app","version":"1.0"}]"#,
            );
            let staged = tmp.path().join("runtimes/rt-new/manifest.json");
            std::fs::write(staged, manifest).unwrap();
            std::fs::create_dir_all(tmp.path().join("images")).unwrap();
            std::fs::write(tmp.path().join("images/app-1.0.raw"), "app").unwrap();
            let releases = tmp.path().join("merged/usr/lib/extension-release.d");
            std::fs::create_dir_all(&releases).unwrap();
            std::fs::write(
                releases.join("extension-release.app-1.0"),
                "AVOCADO_ENABLE_SERVICES=\"app.service\"\n",
            )
            .unwrap();
            let _tools = MockTools::install(tmp.path());

            call(tmp.path(), &config, &Host::new(tmp.path())).unwrap();

            assert_gate_started_after_the_merge(tmp.path(), name);
            let calls = std::fs::read_to_string(tmp.path().join("tool-calls")).unwrap();
            assert!(
                calls.contains("mock-systemctl restart\n"),
                "{name}: {calls}"
            );
        }
    }

    #[test]
    fn runtime_trial_removal_of_the_trial_or_the_previous_runtime_is_refused() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for ids in [
            r#""kind":"runtime","runtime_id":"rt-trial""#,
            r#""promoted_runtime_id":"rt-trial""#,
        ] {
            let (tmp, config) = base(
                &[("rt-old", false), ("rt-trial", true), ("rt-free", false)],
                Some("rt-free"),
            );
            std::fs::write(
                marker_path(tmp.path()),
                format!(
                    r#"{{"os_build_id":"b","verify":null,"previous_slot":"a","phase":"trial",
                        "previous_runtime_id":"rt-old",{ids}}}"#
                ),
            )
            .unwrap();

            for id in ["rt-old", "rt-trial"] {
                match remove_runtime(id, &config) {
                    Err(AvocadoError::StagingFailed { reason }) => assert!(
                        reason.contains("runtime rt-trial is in its health trial"),
                        "{ids} {id}: {reason}"
                    ),
                    other => panic!("{ids} {id}: expected a refusal, got {other:?}"),
                }
                assert!(tmp.path().join("runtimes").join(id).exists(), "{ids} {id}");
            }
        }
    }

    #[test]
    fn runtime_trial_removal_of_an_unrelated_runtime_still_works() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base(&[("rt-trial", true), ("rt-free", false)], Some("rt-trial"));
        plant_marker(tmp.path(), "runtime", "trial", "rt-trial");

        remove_runtime("rt-free", &config).unwrap();

        assert!(!tmp.path().join("runtimes").join("rt-free").exists());
    }

    #[test]
    fn runtime_trial_activate_without_health_starts_no_gate_and_writes_no_marker() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base(&[("rt-old", false), ("rt-new", false)], Some("rt-old"));
        let host = Host::new(tmp.path());

        let _ = activate_runtime_with_hosts("rt-new", None, &config, &SystemReboot, &host);
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-new"));
        drain_opt(activate_runtime_streaming_with("rt-old", None, &config, &host).unwrap());
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-old"));

        let src = TempDir::new().unwrap();
        let path = manifest_file(src.path(), "rt-added", false);
        let _ = add_from_manifest_with(&path, &config, &host);
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-added"));
        let path = manifest_file(src.path(), "rt-added-2", false);
        let _ = add_from_manifest_streaming_with(&path, &config, &host).map(|(rx, h)| {
            for _ in rx {}
            let _ = h.join();
        });
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-added-2"));

        assert!(host.calls.borrow().is_empty(), "{:?}", host.calls.borrow());
        assert!(!marker_path(tmp.path()).exists());
    }

    /// Stands in for `reboot`, so no test here can restart the machine.
    struct NoReboot;

    impl RebootHost for NoReboot {
        fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
            panic!("no test here may reboot");
        }
    }

    /// A health-declaring OS runtime waits on its reboot with the marker the
    /// trial would use, so the trial check must not refuse re-applying it.
    #[test]
    fn a_pending_runtime_with_health_can_be_applied_again() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = health_base();
        plant_marker(tmp.path(), "os", "activated", "rt-new");
        let host = Host::new(tmp.path());

        let batch = activate_runtime_with_hosts("rt-new", Some(false), &config, &NoReboot, &host)
            .expect("the batch activation");
        assert!(batch.reboot_required);

        let streamed = activate_runtime_streaming_with("rt-new", Some(false), &config, &host)
            .expect("the streamed activation");
        assert!(streamed.as_ref().is_some_and(|s| s.2), "reboot required");
        drain_opt(streamed);

        assert_eq!(marker_json(tmp.path())["reboot_deferred"], true);
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-old"));
    }

    /// What an apply cut short after activating leaves, in the running boot.
    fn plant_abandoned_marker(base: &Path) {
        let boot = crate::outcome::current_boot_id().expect("a boot id");
        std::fs::write(
            marker_path(base),
            format!(
                r#"{{"os_build_id":"b","verify":null,"previous_slot":"a","new_slot":"b",
                    "rollback":[{{"type":"command","command":["touch","{}"]}}],
                    "phase":"activated","update_id":"u-1","applied_boot_id":"{boot}"}}"#,
                base.join("rolled-back").display()
            ),
        )
        .unwrap();
    }

    /// Every request that takes the update lock rolls an abandoned apply back
    /// first, then goes on.
    #[test]
    fn every_activation_and_manifest_add_rolls_an_abandoned_apply_back_first() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = base(&[("rt-old", false), ("rt-new", false)], Some("rt-old"));
            plant_abandoned_marker(tmp.path());
            let _tools = MockTools::install(tmp.path());
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());
            let path = manifest_file(src.path(), "rt-new", false);

            let result = match name {
                "add" => add_from_manifest_with(&path, &config, &host).map(|_| ()),
                "add_streaming" => add_from_manifest_streaming_with(&path, &config, &host)
                    .map(|(rx, handle)| drain_opt(Some((rx, handle, false)))),
                _ => call(src.path(), &config, &host),
            };

            assert!(result.is_ok(), "{name}: {result:?}");
            assert!(tmp.path().join("rolled-back").exists(), "{name}");
            assert!(!marker_path(tmp.path()).exists(), "{name}");
            assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-new"), "{name}");
            let outcome =
                std::fs::read_to_string(crate::outcome::outcome_path(tmp.path())).unwrap();
            assert!(
                outcome.contains("update activated its slot but did not complete"),
                "{name}: {outcome}"
            );
        }
    }

    #[test]
    fn runtime_trial_activate_failed_switch_removes_the_marker_and_starts_no_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            // A directory where the staged link goes makes the switch fail.
            std::fs::create_dir(tmp.path().join(".active.new")).unwrap();
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());

            let result = call(src.path(), &config, &host);

            assert!(result.is_err(), "{name}: the switch must fail");
            assert!(!marker_path(tmp.path()).exists(), "{name}");
            assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-old"), "{name}");
            assert_eq!(host.calls.borrow().len(), 1, "{name}: only the gate probe");
        }
    }

    #[test]
    fn runtime_trial_activate_another_runtime_is_refused_while_a_runtime_trial_is_open() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = base(
                &[("rt-old", false), ("rt-trial", true), ("rt-new", true)],
                Some("rt-trial"),
            );
            plant_marker(tmp.path(), "runtime", "trial", "rt-trial");
            let before = std::fs::read(marker_path(tmp.path())).unwrap();
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());

            let result = call(src.path(), &config, &host);

            match result {
                Err(AvocadoError::StagingFailed { reason }) => {
                    assert_eq!(reason, "runtime rt-trial is in its health trial", "{name}")
                }
                other => panic!("{name}: expected the trial refusal, got {other:?}"),
            }
            assert_eq!(
                std::fs::read(marker_path(tmp.path())).unwrap(),
                before,
                "{name}"
            );
            assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-trial"), "{name}");
            assert!(host.calls.borrow().is_empty(), "{name}");
        }
    }

    #[test]
    fn runtime_trial_activate_a_runtime_without_health_is_refused_during_a_runtime_trial() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base(&[("rt-trial", true), ("rt-new", false)], Some("rt-trial"));
        plant_marker(tmp.path(), "runtime", "trial", "rt-trial");
        let host = Host::new(tmp.path());

        assert!(matches!(
            activate_runtime_with_hosts("rt-new", None, &config, &SystemReboot, &host),
            Err(AvocadoError::StagingFailed { .. })
        ));
        assert!(activate_runtime_streaming_with("rt-new", None, &config, &host).is_err());
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-trial"));
    }

    #[test]
    fn runtime_trial_activate_an_inactive_trial_runtime_writes_nothing_and_starts_the_gate() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        // The switch never happened: another runtime is active, so there is
        // nothing to refresh and the gate closes the trial as interrupted.
        let (tmp, config) = base(&[("rt-old", false), ("rt-trial", true)], Some("rt-old"));
        plant_marker(tmp.path(), "runtime", "trial", "rt-trial");
        let before = std::fs::read(marker_path(tmp.path())).unwrap();
        let host = Host::new(tmp.path());
        let src = TempDir::new().unwrap();

        let result =
            activate_runtime_with_hosts("rt-trial", None, &config, &SystemReboot, &host).unwrap();
        assert!(!result.reboot_required);
        let streamed = activate_runtime_streaming_with("rt-trial", None, &config, &host).unwrap();
        assert!(streamed.is_none());
        let path = manifest_file(src.path(), "rt-trial", true);
        let log = add_from_manifest_with(&path, &config, &host).unwrap();
        assert_eq!(
            log,
            vec!["Runtime rt-trial is in its health trial, nothing to do.".to_string()]
        );
        let (rx, handle) = add_from_manifest_streaming_with(&path, &config, &host).unwrap();
        let messages: Vec<String> = rx.iter().collect();
        handle.join().unwrap().unwrap();
        assert_eq!(
            messages,
            vec!["Runtime rt-trial is in its health trial, nothing to do.".to_string()]
        );

        assert_eq!(std::fs::read(marker_path(tmp.path())).unwrap(), before);
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-old"));
        assert_eq!(
            *host.calls.borrow(),
            vec!["start marker=true active=Some(\"rt-old\")".to_string(); 4]
        );
        assert!(!src.path().join("runtimes").exists());
    }

    #[test]
    fn runtime_trial_activate_a_health_runtime_is_refused_during_an_os_trial() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            plant_marker(tmp.path(), "os", "trial", "rt-old");
            let before = std::fs::read(marker_path(tmp.path())).unwrap();
            let src = TempDir::new().unwrap();
            let host = Host::new(tmp.path());

            let result = call(src.path(), &config, &host);

            match result {
                Err(AvocadoError::StagingFailed { reason }) => assert!(
                    reason.contains("the running OS is in its health trial"),
                    "{name}: {reason}"
                ),
                other => panic!("{name}: expected the OS trial refusal, got {other:?}"),
            }
            assert_eq!(
                std::fs::read(marker_path(tmp.path())).unwrap(),
                before,
                "{name}"
            );
            assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-old"), "{name}");
            assert!(host.calls.borrow().is_empty(), "{name}");
        }
    }

    #[test]
    fn runtime_trial_activate_a_runtime_without_health_proceeds_during_an_os_trial() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = base(&[("rt-old", false), ("rt-new", false)], Some("rt-old"));
        plant_marker(tmp.path(), "os", "trial", "rt-old");
        let before = std::fs::read(marker_path(tmp.path())).unwrap();
        let host = Host::new(tmp.path());

        let result = activate_runtime_with_hosts("rt-new", None, &config, &SystemReboot, &host);

        assert!(
            !matches!(result, Err(AvocadoError::StagingFailed { .. })),
            "{result:?}"
        );
        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-new"));
        assert_eq!(std::fs::read(marker_path(tmp.path())).unwrap(), before);
        assert!(host.calls.borrow().is_empty());
    }

    #[test]
    fn runtime_trial_failed_switch_with_an_unavailable_gate_records_nothing() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        for (name, call) in PATHS {
            let (tmp, config) = health_base();
            std::fs::create_dir(tmp.path().join(".active.new")).unwrap();
            let src = TempDir::new().unwrap();
            let mut host = Host::new(tmp.path());
            host.gate = GateState::Unavailable;

            let result = call(src.path(), &config, &host);

            assert!(result.is_err(), "{name}: the switch must fail");
            assert!(
                matches!(
                    crate::outcome::load(&crate::outcome::outcome_path(tmp.path())),
                    crate::outcome::Loaded::Missing
                ),
                "{name}: an outcome was recorded for a runtime that never went live"
            );
        }
    }

    fn manifest_with_health(id: &str, health: &str) -> String {
        format!(
            r#"{{"manifest_version":1,"id":"{id}","runtime":{{"name":"dev","version":"1"}},
            "built_at":"2026-01-01T00:00:00Z","extensions":[],"health":{health}}}"#
        )
    }

    #[test]
    fn runtime_trial_an_invalid_health_section_is_refused_on_every_path_and_writes_no_marker() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let bad = [
            r#"{"units":["app.service"],"deadline_seconds":5}"#,
            r#"{"units":["app.service"],"deadline_seconds":99999}"#,
            r#"{"units":["app.service"],"future_condition":true}"#,
        ];
        for health in bad {
            for (name, call) in PATHS {
                let (tmp, config) = health_base();
                // The activation paths read the staged copy; the add paths the file.
                let staged = tmp
                    .path()
                    .join("runtimes")
                    .join("rt-new")
                    .join("manifest.json");
                std::fs::write(&staged, manifest_with_health("rt-new", health)).unwrap();
                let src = TempDir::new().unwrap();
                std::fs::write(
                    src.path().join("rt-new.json"),
                    manifest_with_health("rt-new", health),
                )
                .unwrap();
                let host = Host::new(tmp.path());

                let result = match name {
                    "add" => add_from_manifest_with(
                        &src.path().join("rt-new.json").to_string_lossy(),
                        &config,
                        &host,
                    )
                    .map(|_| ()),
                    "add_streaming" => add_from_manifest_streaming_with(
                        &src.path().join("rt-new.json").to_string_lossy(),
                        &config,
                        &host,
                    )
                    .map(|_| ()),
                    _ => call(src.path(), &config, &host),
                };

                match result {
                    Err(AvocadoError::StagingFailed { reason }) => {
                        assert!(reason.contains("health"), "{name} {health}: {reason}")
                    }
                    other => panic!("{name} {health}: expected StagingFailed, got {other:?}"),
                }
                assert!(!marker_path(tmp.path()).exists(), "{name} {health}");
                assert_eq!(
                    active_id(tmp.path()).as_deref(),
                    Some("rt-old"),
                    "{name} {health}"
                );
                assert!(host.calls.borrow().is_empty(), "{name} {health}");
            }
        }
    }

    #[test]
    fn runtime_trial_activate_without_a_gate_unit_activates_untried_and_records_verified() {
        let _guard = crate::commands::test_env::ENV_VAR_MUTEX.lock().unwrap();
        let (tmp, config) = health_base();
        let mut host = Host::new(tmp.path());
        host.gate = GateState::Unavailable;

        let _ = activate_runtime_with_hosts("rt-new", None, &config, &SystemReboot, &host);

        assert_eq!(active_id(tmp.path()).as_deref(), Some("rt-new"));
        assert!(!marker_path(tmp.path()).exists());
        assert_eq!(host.calls.borrow().len(), 1, "no gate start");
        match crate::outcome::load(&crate::outcome::outcome_path(tmp.path())) {
            crate::outcome::Loaded::Present(rec) => {
                assert_eq!(rec.outcome, crate::outcome::Outcome::Verified);
                assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
            }
            _ => panic!("no outcome recorded"),
        }
    }
}
