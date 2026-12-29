use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant};
use thiserror::Error;

use crate::manifest::DEFAULT_AVOCADO_DIR;
use crate::outcome::UpdateKind;

const PENDING_UPDATE_FILENAME: &str = "pending-update.json";
const OS_UPDATE_STAGING_DIR: &str = ".os-update-staging";

// --- Error types ---

#[derive(Error, Debug)]
pub enum OsUpdateError {
    #[error("OS update failed: {0}")]
    UpdateFailed(String),

    #[error(
        "OS update failed: an earlier OS update is activated and a reboot is pending; reboot \
         before applying another OS update"
    )]
    RebootPending { runtime_id: Option<String> },

    #[error("Bundle extraction failed: {0}")]
    ExtractionFailed(String),

    #[error("Slot detection failed: {0}")]
    SlotDetectionFailed(String),

    #[error("Artifact write failed: {0}")]
    ArtifactWriteFailed(String),

    #[error("SHA256 mismatch for {artifact}: expected {expected}, got {actual}")]
    Sha256Mismatch {
        artifact: String,
        expected: String,
        actual: String,
    },

    #[error("Slot activation failed: {0}")]
    ActivationFailed(String),

    #[error("Rollback failed: {0}")]
    RollbackFailed(String),
}

// --- Bundle JSON types (mirrors stone's bundle.json output) ---

#[derive(Debug, Deserialize)]
pub struct OsBundle {
    pub format_version: u32,
    pub platform: String,
    pub architecture: String,
    pub os_build_id: String,
    #[serde(default)]
    pub initramfs_build_id: Option<String>,
    pub update: Option<UpdateConfig>,
    pub verify: Option<VerifyConfig>,
    #[serde(default)]
    pub verify_initramfs: Option<VerifyConfig>,
    #[serde(default)]
    pub layout: Option<BundleLayout>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateConfig {
    pub strategy: String,
    pub slot_detection: SlotDetection,
    pub artifacts: Vec<Artifact>,
    pub activate: Vec<SlotAction>,
    #[serde(default)]
    pub rollback: Option<Vec<SlotAction>>,
    /// Actions to run once the new OS has booted and verified.
    ///
    /// A/B update has three states, not two: staged, and then either confirmed
    /// or rejected. `activate` runs before the reboot and `rollback` when
    /// verification fails, but until now nothing ran on success -- the marker
    /// was simply cleared. That leaves every "this slot is good, stop watching
    /// it" mechanism unexpressible: Qualcomm's boot_control successful flag
    /// (`qbootctl -m`), a u-boot bootcount reset, or clearing the Boot Loader
    /// Specification boot counter on a systemd-boot entry. Without it a
    /// loader-level retry counter keeps counting down across later reboots and
    /// eventually demotes an entry that has been working for months.
    #[serde(default)]
    pub commit: Option<Vec<SlotAction>>,
    /// Gate the new OS must pass before `commit` runs.
    #[serde(default)]
    pub health: Option<HealthConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BundleLayout {
    pub device: String,
    #[serde(default)]
    pub block_size: Option<u32>,
    #[serde(default)]
    pub partitions: Vec<LayoutPartition>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LayoutPartition {
    pub name: Option<String>,
    pub offset: Option<f64>,
    pub offset_unit: Option<String>,
    pub size: f64,
    pub size_unit: String,
    #[serde(default)]
    pub expand: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum SlotDetection {
    #[serde(rename = "uboot-env")]
    UbootEnv { var: String },
    #[serde(rename = "command")]
    Command { command: Vec<String> },
    #[serde(rename = "sdboot-efi")]
    SdbootEfi { partitions: HashMap<String, String> },
}

#[derive(Debug, Deserialize)]
pub struct Artifact {
    pub name: String,
    pub file: String,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub slot_targets: HashMap<String, SlotTarget>,
}

#[derive(Debug, Deserialize)]
pub struct SlotTarget {
    pub partition: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum SlotAction {
    #[serde(rename = "uboot-env")]
    UbootEnv { set: HashMap<String, String> },
    #[serde(rename = "command")]
    Command { command: Vec<String> },
    #[serde(rename = "mbr-switch")]
    MbrSwitch {
        devpath: String,
        slot_layouts: HashMap<String, Vec<String>>,
    },
    /// On `activate` and `rollback` this writes BootNext; on `commit` it
    /// writes BootOrder. See `EfiBootVariable`.
    #[serde(rename = "efibootmgr")]
    Efibootmgr {
        slot_entries: HashMap<String, String>,
    },
}

/// The UEFI variable an `efibootmgr` slot action writes.
///
/// `BootNext` is a one-shot: the firmware boots the entry once and then falls
/// back to BootOrder, which is what makes an activation safe to try. It is also
/// why an update never sticks on its own - the reboot after a verified boot
/// follows BootOrder straight back to the old slot. `BootOrder` is the
/// permanent choice, made only by `commit`.
///
/// The phase picks the variable rather than a manifest field because the
/// pending marker is written by the avocadoctl that applied the update, i.e.
/// the previous release: a field it does not know would be dropped on the way
/// through, and the first update would commit with BootNext and silently
/// revert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EfiBootVariable {
    BootNext,
    BootOrder,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VerifyConfig {
    #[serde(rename = "type")]
    pub verify_type: String,
    pub field: String,
    pub expected: String,
}

/// Where an update stands. `Writing` is set before any artifact is written,
/// `Activated` once the boot slot flipped, `Trial` while the new OS is being
/// health-checked, `Rejected` after a rollback decision. A string this build
/// does not know reads as `Unknown`; use `effective()` to act on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Writing,
    #[default]
    Activated,
    Trial,
    Rejected,
    #[serde(other)]
    Unknown,
}

impl Phase {
    /// The phase to act on: a phase written by a newer avocadoctl is treated
    /// as `Activated`, the behaviour every marker had before phases existed.
    pub fn effective(self) -> Phase {
        match self {
            Phase::Unknown => Phase::Activated,
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthNetwork {
    #[default]
    None,
    DefaultRoute,
}

fn default_settle_seconds() -> u32 {
    10
}

fn default_deadline_seconds() -> u32 {
    300
}

/// The health gate the update asks for. Types only here; bounds are checked
/// when the bundle is parsed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HealthConfig {
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub commands: Vec<Vec<String>>,
    #[serde(default)]
    pub network: HealthNetwork,
    #[serde(default = "default_settle_seconds")]
    pub settle_seconds: u32,
    #[serde(default = "default_deadline_seconds")]
    pub deadline_seconds: u32,
}

/// Most health commands one bundle may declare; stone enforces the same bound.
pub const MAX_HEALTH_COMMANDS: usize = 16;
/// Most health units one bundle may declare; stone enforces the same bound.
pub const MAX_HEALTH_UNITS: usize = 16;
/// Least time between the settle delay and the deadline, one command limit,
/// so the first check can run. stone enforces the same bound.
pub const MIN_HEALTH_WINDOW_SECONDS: u32 = 30;

/// Longest unit name systemd accepts.
const MAX_UNIT_NAME_BYTES: usize = 255;

/// The unit-name rule stone applies too: letters, digits and `: - _ . @ \`
/// (the backslash for systemd-escaped names), at most 255 characters, a prefix
/// before any `@`, and an `@` followed by an instance. `getty@.service` and `getty@` name the template, whose state
/// systemctl cannot report, so the condition could never hold.
fn check_unit_name(unit: &str) -> Result<(), &'static str> {
    let charset_ok = !unit.is_empty()
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '@' | '\\'));
    if !charset_ok {
        return Err("must be a non-empty unit name of letters, digits and : - _ . @ \\");
    }
    // systemd's UNIT_NAME_MAX is 256 bytes with the terminating NUL.
    if unit.len() > MAX_UNIT_NAME_BYTES {
        return Err("is longer than 255 characters, which systemd refuses");
    }
    if unit.starts_with('@') {
        return Err("has no unit prefix before '@'");
    }
    if unit.ends_with('@') || unit.contains("@.") {
        return Err("is a template unit without an instance");
    }
    Ok(())
}

/// Every key `HealthConfig` reads.
const HEALTH_KEYS: [&str; 5] = [
    "units",
    "commands",
    "network",
    "settle_seconds",
    "deadline_seconds",
];

/// Refuse a bundle whose `update.health` carries a key this build does not
/// know. stone refuses unknown keys itself, so one only comes from a newer
/// stone that added a condition, and committing on the subset this build
/// understands would pass an OS the manifest meant to hold to more. Checked on
/// the bundle only: `HealthConfig` is shared with the marker, which the new
/// slot's `avocadoctl` reads after the reboot and can be older than the writer.
pub fn check_health_keys(bundle_json: &str) -> Result<(), OsUpdateError> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(bundle_json) else {
        return Ok(());
    };
    let Some(health) = value
        .get("update")
        .and_then(|u| u.get("health"))
        .and_then(|h| h.as_object())
    else {
        return Ok(());
    };
    match health.keys().find(|k| !HEALTH_KEYS.contains(&k.as_str())) {
        Some(key) => Err(OsUpdateError::UpdateFailed(format!(
            "invalid update.health: unknown key {key:?}; this avocadoctl does not know it, \
             so update avocadoctl before applying this bundle"
        ))),
        None => Ok(()),
    }
}

/// Bounds on a bundle's health gate. Refused at apply time so a bundle that
/// could never pass (or never fail) is not written.
pub fn validate_health(health: &HealthConfig) -> Result<(), OsUpdateError> {
    let bad = |msg: String| {
        Err(OsUpdateError::UpdateFailed(format!(
            "invalid update.health: {msg}"
        )))
    };
    if !(30..=3600).contains(&health.deadline_seconds) {
        return bad(format!(
            "deadline_seconds must be between 30 and 3600, got {}",
            health.deadline_seconds
        ));
    }
    // Both durations count from the gate start, so the first check after the
    // settle delay needs a window as long as one command limit.
    if health
        .deadline_seconds
        .saturating_sub(health.settle_seconds)
        < MIN_HEALTH_WINDOW_SECONDS
    {
        return bad(format!(
            "deadline_seconds ({}) must be at least {MIN_HEALTH_WINDOW_SECONDS} more than \
             settle_seconds ({})",
            health.deadline_seconds, health.settle_seconds
        ));
    }
    if health.units.is_empty()
        && health.commands.is_empty()
        && health.network == HealthNetwork::None
    {
        return bad("no condition: declare units, commands or a network check".to_string());
    }
    // Units are probed one after another inside one check, like commands.
    if health.units.len() > MAX_HEALTH_UNITS {
        return bad(format!(
            "units has {} entries, at most {MAX_HEALTH_UNITS} are allowed",
            health.units.len()
        ));
    }
    for (i, unit) in health.units.iter().enumerate() {
        if let Err(why) = check_unit_name(unit) {
            return bad(format!("units[{i}] {unit:?} {why}"));
        }
    }
    // Commands run one after another inside one check; a short list keeps a
    // check well inside the deadline.
    if health.commands.len() > MAX_HEALTH_COMMANDS {
        return bad(format!(
            "commands has {} entries, at most {MAX_HEALTH_COMMANDS} are allowed",
            health.commands.len()
        ));
    }
    for (i, cmd) in health.commands.iter().enumerate() {
        if cmd.first().is_none_or(|prog| prog.is_empty()) {
            return bad(format!(
                "commands[{i}] must be a non-empty argument vector with a non-empty program"
            ));
        }
    }
    Ok(())
}

fn default_format_version() -> u32 {
    1
}

/// Result of loading the marker: a missing file and an unreadable one are
/// different facts and must not both read as "no update pending".
// devtool-debt: PendingLoad is loaded once per boot or gate run, so the size of
// the Present variant costs nothing. Ceiling: a caller that loads it in a loop.
// Upgrade trigger: a second caller that loads the marker repeatedly.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum PendingLoad {
    Missing,
    Present(PendingUpdate),
    Unreadable(String),
}

// --- Pending update marker ---

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PendingUpdate {
    pub os_build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs_build_id: Option<String>,
    pub verify: Option<VerifyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_initramfs: Option<VerifyConfig>,
    pub rollback: Option<Vec<SlotAction>>,
    /// Actions for the next boot to run if verification passes. Carried here
    /// because by then the bundle is gone: the marker is all that boot has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<Vec<SlotAction>>,
    pub previous_slot: String,
    /// The slot this update activated, i.e. the one being verified. Optional so
    /// a marker written by an older avocadoctl still parses; commit actions
    /// then see an empty slot rather than the wrong one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<BundleLayout>,
    /// Runtime ID to activate on successful OS verification.
    /// When set, the runtime is not yet active — it becomes active only after
    /// the OS build ID is verified on the next boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_id: Option<String>,
    /// Marker format: 1 before phases existed, 2 once written with a phase.
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthConfig>,
    /// Runtime active before this update, for restoring it on rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_runtime_id: Option<String>,
    /// Unique to the apply that wrote this marker, copied into every outcome
    /// recorded for it, so a record is never mistaken for one of an earlier
    /// update of the same build and slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    /// The deployment whose signed metadata started this update, copied into
    /// every outcome recorded for it. Absent when the metadata named none, or
    /// the update was started on the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    /// Why the marker was moved to `Rejected`, recorded by the next boot's
    /// rollback in place of the generic stream-digest reason. On a runtime
    /// trial, why its extension refresh failed: the gate fails the trial on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_reason: Option<String>,
    /// The runtime the boot pass promoted when it entered the trial. A
    /// rollback restores the previous runtime only while this one is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_runtime_id: Option<String>,
    /// The kernel boot ID of the boot that moved the marker to `Activated`. A
    /// merge in that same boot leaves the marker alone: the reboot that
    /// decides it has not happened yet. Absent on markers older than this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_boot_id: Option<String>,
    /// The operator declined the reboot (`--no-reboot`, or no at the prompt).
    /// A re-send of this update carries no reboot value, and this keeps it from
    /// rebooting under `auto`; only an explicit `reboot: true` ends it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reboot_deferred: bool,
    /// What the marker guards. A marker without the key is an OS marker, which
    /// is every marker written before runtime trials existed; the key is
    /// written only for a runtime one.
    #[serde(default = "default_update_kind", skip_serializing_if = "kind_is_os")]
    pub kind: UpdateKind,
}

fn default_update_kind() -> UpdateKind {
    UpdateKind::Os
}

fn kind_is_os(kind: &UpdateKind) -> bool {
    *kind == UpdateKind::Os
}

impl PendingUpdate {
    /// A runtime trial: a runtime was promoted and awaits its verdict. Its
    /// `runtime_id` is the trial runtime, `previous_runtime_id` the one to
    /// restore, `os_build_id` the running OS build, `previous_slot` empty.
    pub fn is_runtime_trial(&self) -> bool {
        self.kind == UpdateKind::Runtime && self.phase.effective() == Phase::Trial
    }

    pub fn is_os_marker(&self) -> bool {
        self.kind == UpdateKind::Os
    }
}

// --- Public API ---

/// Apply an OS update from an .aos bundle file.
///
/// Extracts the bundle, parses bundle.json, writes artifacts to the inactive
/// A/B slot, activates the new slot, and writes a pending-update marker for
/// verification on next boot.
///
/// Returns `Ok(true)` if the update was applied and a reboot is needed,
/// or `Ok(false)` if the OS was already at the target version (skipped).
pub fn apply_os_update(
    aos_path: &Path,
    base_dir: &Path,
    verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
) -> Result<bool, OsUpdateError> {
    apply_os_update_with(
        aos_path,
        base_dir,
        verbose,
        target,
        &ApplyOptions::default(),
    )
}

/// Knobs for an OS update that the caller takes from the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Read every written slot back and compare it with the artifact digest
    /// before the slot is activated. Costs one extra read of every artifact.
    pub verify_written: bool,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            verify_written: true,
        }
    }
}

/// [`apply_os_update`] with explicit [`ApplyOptions`].
pub fn apply_os_update_with(
    aos_path: &Path,
    base_dir: &Path,
    verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
    options: &ApplyOptions,
) -> Result<bool, OsUpdateError> {
    apply_os_update_in(
        &running_host(),
        aos_path,
        base_dir,
        verbose,
        target,
        options,
    )
}

fn apply_os_update_in(
    host: &BlockHost,
    aos_path: &Path,
    base_dir: &Path,
    _verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
    options: &ApplyOptions,
) -> Result<bool, OsUpdateError> {
    #[cfg(test)]
    LAST_APPLY_OPTIONS.with(|o| o.set(Some(*options)));
    ensure_no_pending_update(base_dir)?;
    let staging_dir = base_dir.join(OS_UPDATE_STAGING_DIR);

    // Clean up any previous staging
    let _ = fs::remove_dir_all(&staging_dir);
    fs::create_dir_all(&staging_dir).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to create staging dir: {e}"))
    })?;
    // From here on this call owns the staging dir: drop it on every return. A
    // failure would otherwise leave a partly unpacked bundle (hundreds of MB on
    // a small /var, where ENOSPC is the likeliest failure) until the next
    // attempt. Refusals above return before this point, so they never touch a
    // dir another update may be spooling into.
    let _staging = StagingDir(&staging_dir);

    // Extract .aos (tar.zst)
    println!("    Extracting OS bundle: {}", aos_path.display());
    extract_aos(aos_path, &staging_dir)?;

    // Parse bundle.json
    let bundle_json_path = staging_dir.join("bundle.json");
    let bundle_content = fs::read_to_string(&bundle_json_path)
        .map_err(|e| OsUpdateError::ExtractionFailed(format!("Failed to read bundle.json: {e}")))?;
    let bundle: OsBundle = serde_json::from_str(&bundle_content).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to parse bundle.json: {e}"))
    })?;

    println!(
        "    Bundle: platform={}, arch={}, os_build_id={}",
        bundle.platform, bundle.architecture, bundle.os_build_id
    );

    // Check if OS is already at the target version — skip if BUILD_ID matches
    if let Some(ref verify) = bundle.verify {
        let rootfs_matches = verify_os_release(verify).unwrap_or(false);
        if write_can_be_skipped(
            rootfs_matches,
            bundle.initramfs_build_id.as_deref(),
            active_manifest(base_dir).as_ref(),
            target,
        ) {
            println!(
                "  OS already up to date ({}={}), skipping write",
                verify.field, verify.expected
            );
            return Ok(false);
        }
        if rootfs_matches {
            println!(
                "  Rootfs already at {}={}, but the initramfs differs — writing the bundle",
                verify.field, verify.expected
            );
        }
    }

    let update = bundle
        .update
        .as_ref()
        .ok_or_else(|| OsUpdateError::UpdateFailed("Bundle has no update section".to_string()))?;

    // Refuse a bad health gate before anything is written: once the marker
    // exists the next boot acts on it.
    check_health_keys(&bundle_content)?;
    if let Some(health) = &update.health {
        validate_health(health)?;
    }

    // Detect current slot
    let current_slot = detect_current_slot(&update.slot_detection)?;
    let inactive_slot = determine_inactive_slot(&current_slot, &update.strategy)?;

    println!("    Current slot: {current_slot}, inactive slot: {inactive_slot}");

    let targets = resolve_slot_targets(host, update, &inactive_slot, bundle.layout.as_ref())?;

    // Write the pending-update marker BEFORE any artifact is written. On a
    // sorting loader (systemd-boot picks the highest-versioned UKI) the `file:`
    // artifact write IS the activation -- there is no later pointer flip -- so a
    // marker written after the write loop would leave a window where a crash, a
    // full partition, an EBUSY unmount, or a failed later artifact activates the
    // new OS with no breadcrumb for the next boot to verify or roll it back.
    // Writing it first means the next boot always has a marker to act on; a
    // failed update that never really activated just costs one verify/rollback.
    let pending = PendingUpdate {
        os_build_id: bundle.os_build_id.clone(),
        initramfs_build_id: bundle.initramfs_build_id.clone(),
        verify: bundle.verify.clone(),
        verify_initramfs: bundle.verify_initramfs.clone(),
        rollback: update.rollback.clone(),
        commit: update.commit.clone(),
        previous_slot: current_slot.clone(),
        new_slot: Some(inactive_slot.clone()),
        layout: bundle.layout.clone(),
        runtime_id: None,
        format_version: 2,
        phase: Phase::Writing,
        health: update.health.clone(),
        previous_runtime_id: None,
        update_id: Some(uuid::Uuid::new_v4().to_string()),
        deployment_id: None,
        reject_reason: None,
        promoted_runtime_id: None,
        applied_boot_id: None,
        reboot_deferred: false,
        kind: UpdateKind::Os,
    };
    write_pending_update(&pending, base_dir)?;

    // Write each artifact to the inactive slot's partition
    let mut promoted = false;
    for (artifact, write_target) in update.artifacts.iter().zip(targets) {
        let target = slot_target(artifact, &inactive_slot)?;

        let source_path = staging_dir.join(&artifact.file);

        // Verify SHA256 of source file
        verify_sha256(&source_path, &artifact.sha256, &artifact.name)?;
        promote_before_boot_write(base_dir, &write_target, &mut promoted)?;

        match write_target {
            WriteTarget::Partition(partition_path) => {
                println!(
                    "    Writing {} -> {} (partition: {})",
                    artifact.name,
                    partition_path.display(),
                    target.partition
                );
                write_to_partition(
                    &source_path,
                    &partition_path,
                    &artifact.name,
                    &artifact.sha256,
                    options,
                )?;
            }
            WriteTarget::Offset {
                device,
                byte_offset,
            } => {
                println!(
                    "    Writing {} -> {}@{} (partition: {})",
                    artifact.name, device, byte_offset, target.partition
                );
                write_to_device_at_offset(
                    &source_path,
                    &device,
                    byte_offset,
                    &artifact.name,
                    &artifact.sha256,
                    options,
                )?;
            }
            WriteTarget::EmmcBoot(dev) => {
                println!(
                    "    Writing {} -> {} (eMMC boot partition {})",
                    artifact.name,
                    dev.display(),
                    target.partition
                );
                write_to_emmc_boot(&source_path, &dev, &artifact.name)?;
            }
            WriteTarget::FsFile { label, rel_path } => {
                println!(
                    "    Writing {} -> {}:/{} (file in partition '{}')",
                    artifact.name, label, rel_path, label
                );
                write_to_fs_file(&source_path, &label, &rel_path, &artifact.name)?;
            }
            WriteTarget::NotOnThisMedium(reason) => {
                println!(
                    "    Skipping {} ({}): {reason}",
                    artifact.name, target.partition
                );
            }
        }
    }

    // No write activated the boot, so the activate actions (and the BLS patch
    // before them) are what can: the marker says so before either runs.
    if !promoted {
        promote_marker_phase(base_dir, Phase::Activated)?;
    }

    // Patch BLS entries if needed (sdboot-ab: fix rootfs PARTLABEL in boot partition)
    maybe_patch_bls_entries(update, &inactive_slot)?;

    // Activate the new slot. The marker is already on disk (written before the
    // write loop above).
    println!("    Activating slot: {inactive_slot}");
    activate_slot(
        update,
        &current_slot,
        &inactive_slot,
        bundle.layout.as_ref(),
        &base_dir.join(PENDING_UPDATE_FILENAME),
    )?;

    println!(
        "  OS update applied (build_id: {}). Reboot required.",
        bundle.os_build_id
    );

    Ok(true)
}

/// Run the activate actions. If one fails on a pointer loader, point the boot
/// back at the running slot and drop the marker: an earlier action may already
/// have flipped the pointer (a U-Boot env var set before a later command
/// failed), and with the marker gone nothing would ever flip it back, so the
/// next reboot would land on a slot no update finished activating.
///
/// On a sorting loader (sdboot-ab) the `file:` write already activated, so the
/// marker stays for the next boot to verify and roll back.
fn activate_slot(
    update: &UpdateConfig,
    current_slot: &str,
    inactive_slot: &str,
    layout: Option<&BundleLayout>,
    marker: &Path,
) -> Result<(), OsUpdateError> {
    let Err(e) = execute_slot_actions(&update.activate, inactive_slot, layout) else {
        return Ok(());
    };
    if update.strategy != "sdboot-ab" {
        if let Some(rollback) = update.rollback.as_deref() {
            if let Err(re) =
                execute_slot_actions_for(rollback, current_slot, Some(inactive_slot), layout)
            {
                eprintln!("    Restoring slot {current_slot} after the failed activation also failed: {re}");
            }
        }
        let _ = clear_pending_update_at(marker);
    }
    Err(e)
}

/// Read the pending-update marker if it exists.
pub fn read_pending_update() -> Option<PendingUpdate> {
    read_pending_update_from(&pending_update_path())
}

/// Read the pending-update marker from a specific base directory (for testing).
pub fn read_pending_update_from(path: &Path) -> Option<PendingUpdate> {
    let content = fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

/// Load the marker, telling a missing file from an unreadable one.
pub fn load_pending_update_from(path: &Path) -> PendingLoad {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PendingLoad::Missing,
        Err(e) => {
            return PendingLoad::Unreadable(format!(
                "cannot read pending-update marker {}: {e}",
                path.display()
            ))
        }
    };
    match serde_json::from_str(&content) {
        Ok(p) => PendingLoad::Present(p),
        Err(e) => PendingLoad::Unreadable(format!(
            "cannot parse pending-update marker {}: {e}",
            path.display()
        )),
    }
}

/// Remove the pending-update marker.
pub fn clear_pending_update() -> Result<(), OsUpdateError> {
    clear_pending_update_at(&pending_update_path())
}

/// Set the runtime_id on an existing pending-update marker, and the deployment
/// that asked for it, if any.
/// Called after apply_os_update writes the marker, to associate the pending runtime.
pub fn set_pending_runtime_id(
    runtime_id: &str,
    deployment_id: Option<&str>,
    base_dir: &Path,
) -> Result<(), OsUpdateError> {
    let path = base_dir.join(PENDING_UPDATE_FILENAME);
    let content = fs::read_to_string(&path).map_err(|e| {
        OsUpdateError::UpdateFailed(format!("Failed to read pending-update marker: {e}"))
    })?;
    let mut pending: PendingUpdate = serde_json::from_str(&content).map_err(|e| {
        OsUpdateError::UpdateFailed(format!("Failed to parse pending-update marker: {e}"))
    })?;
    // The runtime being left behind, which a rollback returns to: name it in
    // the marker so garbage collection keeps it whatever the retention.
    pending.previous_runtime_id = fs::read_link(base_dir.join("active"))
        .ok()
        .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|id| id != runtime_id);
    pending.runtime_id = Some(runtime_id.to_string());
    pending.deployment_id = deployment_id.map(str::to_string);
    // Through the same atomic writer as everything else: this runs AFTER the
    // boot slot has been flipped, so an in-place truncating write that fails
    // half way would destroy the only marker the next boot can roll back from.
    write_pending_update_at(&pending, &path)
}

/// The marker file inside `base_dir`.
pub fn pending_update_path_in(base_dir: &Path) -> PathBuf {
    base_dir.join(PENDING_UPDATE_FILENAME)
}

/// Move the marker into the health trial: phase Trial, no runtime to promote.
///
/// The runtime is promoted once, by the pass that enters the trial, whether or
/// not that promotion succeeded - the same single attempt the commit path
/// makes. Clearing `runtime_id` is what keeps a later pass from trying again.
pub fn enter_trial(base_dir: &Path) -> Result<(), OsUpdateError> {
    let path = pending_update_path_in(base_dir);
    let mut pending = match load_pending_update_from(&path) {
        PendingLoad::Present(p) => p,
        PendingLoad::Missing => {
            return Err(OsUpdateError::UpdateFailed(format!(
                "no pending-update marker at {}",
                path.display()
            )))
        }
        PendingLoad::Unreadable(reason) => return Err(OsUpdateError::UpdateFailed(reason)),
    };
    pending.phase = Phase::Trial;
    // Kept under another name: a rollback restores the previous runtime only
    // while this one is still the active runtime.
    pending.promoted_runtime_id = pending.runtime_id.take();
    write_pending_update_at(&pending, &path)
}

/// Move the marker to `phase`, keeping everything else.
fn promote_marker_phase(base_dir: &Path, phase: Phase) -> Result<(), OsUpdateError> {
    rewrite_marker_phase(base_dir, phase, None)
}

/// Move the marker to `phase`; a `reject_reason` given here is kept in the
/// marker for the boot that rolls a rejected update back.
pub(crate) fn rewrite_marker_phase(
    base_dir: &Path,
    phase: Phase,
    reject_reason: Option<&str>,
) -> Result<(), OsUpdateError> {
    #[cfg(test)]
    if FAIL_MARKER_PROMOTION.with(|f| f.get()) {
        return Err(OsUpdateError::UpdateFailed(
            "injected pending-update marker failure".to_string(),
        ));
    }
    let path = pending_update_path_in(base_dir);
    let mut pending = match load_pending_update_from(&path) {
        PendingLoad::Present(p) => p,
        PendingLoad::Missing => {
            return Err(OsUpdateError::UpdateFailed(format!(
                "no pending-update marker at {}",
                path.display()
            )))
        }
        PendingLoad::Unreadable(reason) => return Err(OsUpdateError::UpdateFailed(reason)),
    };
    pending.phase = phase;
    if phase == Phase::Activated {
        pending.applied_boot_id = crate::outcome::current_boot_id();
    }
    if let Some(reason) = reject_reason {
        pending.reject_reason = Some(reason.to_string());
    }
    write_pending_update_at(&pending, &path)
}

#[cfg(test)]
thread_local! {
    /// Makes `promote_marker_phase` fail, to prove a failed rewrite stops the
    /// update before anything can change what boots.
    static FAIL_MARKER_PROMOTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Makes `clear_pending_update_at` fail, to prove a marker that cannot be
    /// removed is never left in a phase the next boot would commit.
    static FAIL_MARKER_CLEAR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A directory that stands in for the mounted filesystem of every `file:`
    /// target, so a boot-file write can succeed without a real mount.
    static FS_FILE_ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    /// A marker whose phase every `file:` write records as it starts, so a
    /// test can see what the marker said at the moment a boot entry landed.
    static OBSERVED_MARKER: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static PHASES_AT_FS_WRITE: std::cell::RefCell<Vec<Option<Phase>>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The options the last OS apply on this thread was given, so a caller's
    /// test can prove its configuration reached the apply.
    static LAST_APPLY_OPTIONS: std::cell::Cell<Option<ApplyOptions>> = const { std::cell::Cell::new(None) };
}

/// The options the last OS apply on this thread received, if any.
#[cfg(test)]
pub(crate) fn last_apply_options() -> Option<ApplyOptions> {
    LAST_APPLY_OPTIONS.with(|o| o.get())
}

/// Whether writing to `target` can change what the next boot runs. Only a file
/// in the boot filesystem can: a sorting loader picks the highest-versioned
/// entry, so the file write is itself the activation. Raw partitions, offsets
/// and eMMC boot partitions are selected by the activate actions.
fn activates_boot(target: &WriteTarget) -> bool {
    matches!(target, WriteTarget::FsFile { .. })
}

/// Move the marker to `Activated` before the first write that can change what
/// boots, so a boot that follows an interrupted write reads a marker that says
/// the new slot may already be live.
fn promote_before_boot_write(
    base_dir: &Path,
    target: &WriteTarget,
    promoted: &mut bool,
) -> Result<(), OsUpdateError> {
    if !*promoted && activates_boot(target) {
        promote_marker_phase(base_dir, Phase::Activated)?;
        *promoted = true;
    }
    Ok(())
}

/// The pending reboot, when the marker's effective phase is `Activated` (a
/// marker with no phase counts as such). `None` for any other phase and for a
/// missing or unreadable marker. The inner value is the runtime the marker
/// waits to promote: an apply cut short after activating records none, and the
/// reboot is pending all the same.
pub(crate) fn pending_reboot(base_dir: &Path) -> Option<Option<String>> {
    match load_pending_update_from(&pending_update_path_in(base_dir)) {
        PendingLoad::Present(p) if p.phase.effective() == Phase::Activated => Some(p.runtime_id),
        _ => None,
    }
}

/// The runtime named by [`pending_reboot`], when it names one.
pub(crate) fn pending_reboot_runtime(base_dir: &Path) -> Option<String> {
    pending_reboot(base_dir).flatten()
}

/// Record an explicit reboot choice in a pending update and answer the choice
/// this call is decided by: the explicit one, else `Some(false)` when an
/// earlier call declined the reboot. A marker that cannot be written only warns;
/// the choice still holds for this call.
pub(crate) fn remember_reboot_choice(base_dir: &Path, choice: Option<bool>) -> Option<bool> {
    let path = pending_update_path_in(base_dir);
    let PendingLoad::Present(mut pending) = load_pending_update_from(&path) else {
        return choice;
    };
    if pending.phase.effective() != Phase::Activated {
        return choice;
    }
    let Some(reboot) = choice else {
        return pending.reboot_deferred.then_some(false);
    };
    if pending.reboot_deferred == reboot {
        pending.reboot_deferred = !reboot;
        if let Err(e) = write_pending_update_at(&pending, &path) {
            eprintln!("    Warning: could not record the reboot choice: {e}");
        }
    }
    choice
}

/// Refuse an OS update while an earlier one is still waiting on a boot: in the
/// health trial the running OS has not yet earned its commit, and a second
/// update would overwrite the slot a rollback needs. Over an `activated` marker
/// the activate action already moved the boot target, so the slot a second
/// apply would call inactive can be the running one, and a raw-offset target
/// never passes the running-root refusal that saves the GPT boards.
pub(crate) fn ensure_no_pending_update(base_dir: &Path) -> Result<(), OsUpdateError> {
    // A runtime-kind trial marker is also in phase `trial`; name the runtime
    // rather than claim the running OS is in its trial.
    if let Some(reason) = crate::runtime_trial::refusal(base_dir) {
        return Err(OsUpdateError::UpdateFailed(reason));
    }
    match load_pending_update_from(&pending_update_path_in(base_dir)) {
        PendingLoad::Present(p) if p.phase == Phase::Trial => Err(OsUpdateError::UpdateFailed(
            "the running OS is in its health trial; wait for it to commit or roll back \
             before applying another OS update"
                .to_string(),
        )),
        // A rejected update may still be the live sdboot slot until the next
        // boot rolls it back, so a new apply must wait for that reboot.
        PendingLoad::Present(p) if p.phase == Phase::Rejected => Err(OsUpdateError::UpdateFailed(
            "the previous update was rejected and must be rolled back by a reboot \
             before applying another OS update"
                .to_string(),
        )),
        // A legacy marker with no phase reads as activated too.
        PendingLoad::Present(p) if p.phase.effective() == Phase::Activated => {
            Err(OsUpdateError::RebootPending {
                runtime_id: p.runtime_id,
            })
        }
        PendingLoad::Unreadable(reason) => {
            eprintln!("    Warning: {reason}; not treating it as a pending update");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Remove the pending-update marker at a specific path (for testing).
pub fn clear_pending_update_at(path: &Path) -> Result<(), OsUpdateError> {
    #[cfg(test)]
    if FAIL_MARKER_CLEAR.with(|f| f.get()) {
        return Err(OsUpdateError::UpdateFailed(
            "injected pending-update marker removal failure".to_string(),
        ));
    }
    if path.exists() {
        fs::remove_file(path).map_err(|e| {
            OsUpdateError::UpdateFailed(format!("Failed to clear pending-update marker: {e}"))
        })?;
    }
    Ok(())
}

/// Verify an os-release field matches the expected value.
/// In the initrd, the rootfs is mounted at /sysroot, so check there.
pub fn verify_os_release(verify: &VerifyConfig) -> Result<bool, OsUpdateError> {
    if Path::new("/etc/initrd-release").exists() {
        let paths = [
            Path::new("/sysroot/etc/os-release"),
            Path::new("/sysroot/usr/lib/os-release"),
        ];
        for path in &paths {
            if path.exists() {
                return verify_os_release_from(verify, path);
            }
        }
        Ok(false)
    } else {
        verify_os_release_from(verify, Path::new("/etc/os-release"))
    }
}

/// Verify an initramfs os-release field matches the expected value.
/// Checks /etc/initrd-release first, then /usr/lib/initrd-release.
pub fn verify_os_release_initrd(verify: &VerifyConfig) -> Result<bool, OsUpdateError> {
    let paths = [
        Path::new("/etc/initrd-release"),
        Path::new("/usr/lib/initrd-release"),
    ];
    for path in &paths {
        if path.exists() {
            return verify_os_release_from(verify, path);
        }
    }
    // File not found — cannot verify
    Ok(false)
}

/// Verify an os-release field from a specific file (for testing).
pub fn verify_os_release_from(
    verify: &VerifyConfig,
    os_release_path: &Path,
) -> Result<bool, OsUpdateError> {
    let contents = fs::read_to_string(os_release_path)
        .map_err(|e| OsUpdateError::UpdateFailed(format!("Failed to read os-release: {e}")))?;

    let actual = parse_os_release_field(&contents, &verify.field);
    match actual {
        Some(value) => Ok(value == verify.expected),
        None => Ok(false),
    }
}

/// Run the update's commit actions after the new OS has booted and verified.
///
/// An error fails the update: the caller rolls back and keeps the current
/// runtime. A missed commit is not cosmetic: every loader reverts an
/// uncommitted slot by itself within a few boots, so the only choice is
/// whether that happens now, with the runtime kept consistent, or later,
/// behind avocadoctl's back.
pub fn commit_os_update(pending: &PendingUpdate, verbose: bool) -> Result<(), OsUpdateError> {
    let Some(actions) = pending.commit.as_ref() else {
        return Ok(());
    };
    if actions.is_empty() {
        return Ok(());
    }
    let slot = pending.new_slot.as_deref().unwrap_or_default();
    if verbose {
        println!("    Committing slot: {slot}");
    }
    // The integration tests run the real binary with this set, and a failing
    // commit there should not sleep through its retries.
    let delay = if std::env::var_os("AVOCADO_TEST_MODE").is_some() {
        Duration::ZERO
    } else {
        COMMIT_RETRY_DELAY
    };
    commit_or_undo(&SystemEfiHost, actions, slot, pending, delay)
}

/// How many times the commit actions run before the update is failed. One
/// transient error (an NVRAM write returning EIO, efivarfs busy, a lock held
/// for a moment) must not roll back an OS that booted and verified.
const COMMIT_ATTEMPTS: u32 = 3;

/// Pause between two tries of the commit actions.
const COMMIT_RETRY_DELAY: Duration = Duration::from_secs(2);

/// [`commit_slot_actions`], tried up to [`COMMIT_ATTEMPTS`] times and undone
/// when every try failed. Running the actions again is safe: a BootOrder
/// write, a bless and a boot-loader environment set give the same result each
/// time. Each failed try is logged so a flaky NVRAM shows up.
///
/// A rollback only sets the one-shot BootNext, so a BootOrder promotion made
/// by an earlier action would bring the uncommitted slot back on the boot
/// after next: put the previous slot first again before reporting the error.
fn commit_or_undo(
    host: &impl EfiBootHost,
    actions: &[SlotAction],
    slot: &str,
    pending: &PendingUpdate,
    retry_delay: Duration,
) -> Result<(), OsUpdateError> {
    let mut attempt = 1;
    let e = loop {
        match commit_slot_actions(host, actions, slot, pending.layout.as_ref()) {
            Ok(()) => return Ok(()),
            Err(e) if attempt >= COMMIT_ATTEMPTS => break e,
            Err(e) => {
                eprintln!(
                    "warning: commit of slot {slot} failed (try {attempt} of {COMMIT_ATTEMPTS}), \
                     trying again: {e}"
                );
                std::thread::sleep(retry_delay);
                attempt += 1;
            }
        }
    };
    let promotions: Vec<SlotAction> = actions
        .iter()
        .filter(|a| matches!(a, SlotAction::Efibootmgr { .. }))
        .cloned()
        .collect();
    match commit_slot_actions(
        host,
        &promotions,
        &pending.previous_slot,
        pending.layout.as_ref(),
    ) {
        Ok(()) => Err(e),
        // Reported, not retried: the same write just succeeded for the new
        // slot, so this is a double fault, and the error tells the operator
        // BootOrder may still name the uncommitted slot.
        Err(undo) => Err(OsUpdateError::UpdateFailed(format!(
            "{e}; restoring BootOrder to slot {} also failed: {undo}",
            pending.previous_slot
        ))),
    }
}

/// Run commit actions for `slot`. An efibootmgr action commits by moving the
/// slot to the head of BootOrder; every other action runs as it would anywhere.
fn commit_slot_actions(
    host: &impl EfiBootHost,
    actions: &[SlotAction],
    slot: &str,
    layout: Option<&BundleLayout>,
) -> Result<(), OsUpdateError> {
    for action in actions {
        match action {
            SlotAction::Efibootmgr { slot_entries } => {
                apply_efibootmgr_action(host, slot_entries, EfiBootVariable::BootOrder, slot)?
            }
            other => execute_slot_action(other, slot, layout)?,
        }
    }
    Ok(())
}

/// Point the next boot back at the previous slot and clear the pending marker.
///
/// Returns `Ok(true)` when rollback actions ran and succeeded, i.e. the next
/// boot now targets the previous slot, and `Ok(false)` when the update carried
/// no rollback actions, so nothing changed. The caller reboots only on `true`:
/// rebooting after `false` would come straight back up on the failed slot.
pub fn rollback_os_update(pending: &PendingUpdate, verbose: bool) -> Result<bool, OsUpdateError> {
    let moved = run_rollback_actions(pending, verbose);
    // Always clear pending marker to prevent boot loops
    clear_pending_update()?;
    moved
}

/// Undo a slot that may boot although its stream failed after an activating
/// write: a boot entry write that failed once the marker was promoted. Runs the
/// manifest rollback actions, records `rolled_back` with `cause`, then clears
/// the marker; when the rollback cannot be done, or the marker cannot be
/// removed, the marker is promoted to `Rejected` so the next boot rolls back
/// and never commits. Returns the sentence to append to the refusal error.
fn reject_unauthenticated_slot(pending: &PendingUpdate, base_dir: &Path, cause: &str) -> String {
    use crate::outcome::{record_best_effort, rollback_failed_reason, Outcome, OutcomeRecord};
    let record = |outcome: Outcome, reason: String| {
        let mut r = OutcomeRecord::for_marker(pending, outcome);
        r.reason = Some(reason);
        record_best_effort(base_dir, &r);
    };
    // A marker left activated could be committed by the next boot; say so in
    // the refusal rather than only in a log line.
    let reject = || match rewrite_marker_phase(base_dir, Phase::Rejected, Some(cause)) {
        Ok(()) => String::new(),
        Err(e) => format!("; marking the pending update rejected also failed ({e})"),
    };
    match run_rollback_actions(pending, false) {
        Ok(true) => {
            record(Outcome::RolledBack, cause.to_string());
            match clear_pending_update_at(&pending_update_path_in(base_dir)) {
                Ok(()) => {
                    "; the bundle was already written and the update was rolled back".to_string()
                }
                Err(e) => format!(
                    "; the bundle was already written and the update was rolled back, but the \
                     pending-update marker could not be removed ({e}), so it is kept as \
                     rejected{}",
                    reject()
                ),
            }
        }
        Ok(false) => {
            record(Outcome::FailedNoRollback, cause.to_string());
            format!(
                "; the bundle was already written and the update has no rollback actions, so the \
                 pending-update marker is kept as rejected for the next boot{}",
                reject()
            )
        }
        Err(e) => {
            record(
                Outcome::RollbackFailed,
                rollback_failed_reason(cause, &e.to_string()),
            );
            format!(
                "; the bundle was already written and rolling it back failed ({e}); \
                 the next boot will roll back{}",
                reject()
            )
        }
    }
}

/// After a rollback that moved the boot target, make the runtime that was
/// active before the update active again, when the marker records it, it is
/// still on disk, and the runtime this update promoted is still the active one. The merge on the previous OS falls back by build ID too, but
/// that fallback is skipped when either build ID is missing. Best effort: the
/// caller logs an error and goes on with the rollback. Returns the id restored.
pub(crate) fn restore_previous_runtime(
    marker: &PendingUpdate,
    base_dir: &Path,
) -> Result<Option<String>, String> {
    let Some(id) = marker.previous_runtime_id.as_deref() else {
        return Ok(None);
    };
    // Only undo what this update did: if another runtime was activated since
    // (a runtime-only update), it stays.
    let Some(promoted) = marker
        .promoted_runtime_id
        .as_deref()
        .or(marker.runtime_id.as_deref())
    else {
        return Ok(None);
    };
    let active = fs::read_link(base_dir.join(crate::manifest::ACTIVE_LINK_NAME))
        .ok()
        .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()));
    if active.as_deref() == Some(id) {
        // Nothing to restore: the update never got as far as promoting.
        return Ok(None);
    }
    if active.as_deref() != Some(promoted) {
        eprintln!(
            "    Not restoring runtime {id}: the active runtime is {}, not {promoted}, \
             the runtime this update staged",
            active.as_deref().unwrap_or("none")
        );
        return Ok(None);
    }
    if !base_dir
        .join(crate::manifest::RUNTIMES_DIR_NAME)
        .join(id)
        .is_dir()
    {
        return Ok(None);
    }
    crate::staging::activate_runtime(id, base_dir)
        .map(|()| Some(id.to_string()))
        .map_err(|e| format!("could not restore the previous runtime {id}: {e}"))
}

pub(crate) fn run_rollback_actions(
    pending: &PendingUpdate,
    verbose: bool,
) -> Result<bool, OsUpdateError> {
    let Some(rollback_actions) = pending.rollback.as_deref() else {
        return Ok(false);
    };
    if rollback_actions.is_empty() {
        return Ok(false);
    }
    if verbose {
        println!("    Rolling back to slot: {}", pending.previous_slot);
    }
    execute_slot_actions_for(
        rollback_actions,
        &pending.previous_slot,
        pending.new_slot.as_deref(),
        pending.layout.as_ref(),
    )
    .map_err(|e| OsUpdateError::RollbackFailed(e.to_string()))?;
    Ok(true)
}

// --- Internal helpers ---

fn pending_update_path() -> PathBuf {
    let base =
        std::env::var("AVOCADO_BASE_DIR").unwrap_or_else(|_| DEFAULT_AVOCADO_DIR.to_string());
    Path::new(&base).join(PENDING_UPDATE_FILENAME)
}

fn write_pending_update(pending: &PendingUpdate, base_dir: &Path) -> Result<(), OsUpdateError> {
    write_pending_update_at(pending, &base_dir.join(PENDING_UPDATE_FILENAME))
}

/// Write the marker so a reader never sees a partial one.
///
/// Every writer goes through here, including the runtime-id update that runs
/// after the slot has already been flipped: an `fs::write` truncates in place,
/// so a crash or ENOSPC there would leave a flipped slot with a marker that no
/// longer parses - the next boot would find nothing to verify against and
/// nothing to roll back to. Write a sibling temp file, then rename it over the
/// old one, which is atomic within the directory.
pub(crate) fn write_pending_update_at(
    pending: &PendingUpdate,
    path: &Path,
) -> Result<(), OsUpdateError> {
    let json = serde_json::to_string_pretty(pending).map_err(|e| {
        OsUpdateError::UpdateFailed(format!("Failed to serialize pending update: {e}"))
    })?;
    let tmp = path.with_extension("json.new");
    // fsync before the rename and fsync the directory after it: this marker is
    // the power-loss boundary for a slot flip, so "written" has to mean on the
    // medium, not in page cache. Without the first sync a crash can leave a
    // renamed but empty file; without the second the rename itself can be lost.
    {
        let mut f = fs::File::create(&tmp).map_err(|e| {
            OsUpdateError::UpdateFailed(format!("Failed to write pending-update marker: {e}"))
        })?;
        f.write_all(json.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                OsUpdateError::UpdateFailed(format!("Failed to write pending-update marker: {e}"))
            })?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        OsUpdateError::UpdateFailed(format!("Failed to install pending-update marker: {e}"))
    })?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn extract_aos(aos_path: &Path, dest_dir: &Path) -> Result<(), OsUpdateError> {
    let file = fs::File::open(aos_path).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to open {}: {e}", aos_path.display()))
    })?;
    let decoder = zstd::stream::Decoder::new(BufReader::new(file)).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to create zstd decoder: {e}"))
    })?;
    let mut archive = tar::Archive::new(decoder);
    archive.unpack(dest_dir).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to extract tar archive: {e}"))
    })?;
    Ok(())
}

fn detect_current_slot(detection: &SlotDetection) -> Result<String, OsUpdateError> {
    match detection {
        SlotDetection::UbootEnv { var } => {
            let output = ProcessCommand::new("fw_printenv")
                .args(["-n", var])
                .output()
                .map_err(|e| {
                    OsUpdateError::SlotDetectionFailed(format!("Failed to run fw_printenv: {e}"))
                })?;
            if !output.status.success() {
                return Err(OsUpdateError::SlotDetectionFailed(format!(
                    "fw_printenv -n {var} failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        }
        SlotDetection::Command { command } => {
            if command.is_empty() {
                return Err(OsUpdateError::SlotDetectionFailed(
                    "Empty slot detection command".to_string(),
                ));
            }
            let output = ProcessCommand::new(&command[0])
                .args(&command[1..])
                .output()
                .map_err(|e| {
                    OsUpdateError::SlotDetectionFailed(format!(
                        "Failed to run slot detection command: {e}"
                    ))
                })?;
            if !output.status.success() {
                return Err(OsUpdateError::SlotDetectionFailed(format!(
                    "Slot detection command failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        }
        SlotDetection::SdbootEfi { partitions } => {
            let uuid = read_loader_device_part_uuid()?;
            let slot = partitions.get(&uuid).ok_or_else(|| {
                OsUpdateError::SlotDetectionFailed(format!(
                    "LoaderDevicePartUUID '{uuid}' not found in partition map. \
                     Known UUIDs: {:?}",
                    partitions.keys().collect::<Vec<_>>()
                ))
            })?;
            Ok(slot.clone())
        }
    }
}

/// Read the LoaderDevicePartUUID EFI variable set by systemd-boot.
/// This variable contains the GPT partition UUID of the ESP that was booted from.
/// EFI variable path: /sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
/// Format: 4 bytes of EFI variable attributes, followed by UTF-16LE encoded UUID string.
fn read_loader_device_part_uuid() -> Result<String, OsUpdateError> {
    let efi_var_path =
        "/sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
    let raw = fs::read(efi_var_path).map_err(|e| {
        OsUpdateError::SlotDetectionFailed(format!(
            "Failed to read EFI variable at {efi_var_path}: {e}. \
             Is this an EFI system with systemd-boot?"
        ))
    })?;

    if raw.len() < 6 {
        return Err(OsUpdateError::SlotDetectionFailed(format!(
            "EFI variable too short ({} bytes), expected at least 6",
            raw.len()
        )));
    }

    // Skip the first 4 bytes (EFI variable attributes), rest is UTF-16LE
    let utf16_bytes = &raw[4..];
    let utf16: Vec<u16> = utf16_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk))
        .collect();

    let uuid_str = String::from_utf16(&utf16)
        .map_err(|e| {
            OsUpdateError::SlotDetectionFailed(format!(
                "Failed to decode LoaderDevicePartUUID as UTF-16LE: {e}"
            ))
        })?
        .trim_end_matches('\0')
        .trim()
        .to_lowercase();

    if uuid_str.is_empty() {
        return Err(OsUpdateError::SlotDetectionFailed(
            "LoaderDevicePartUUID is empty".to_string(),
        ));
    }

    Ok(uuid_str)
}

fn determine_inactive_slot(current: &str, strategy: &str) -> Result<String, OsUpdateError> {
    match strategy {
        "tegra-ab" => match current {
            "0" => Ok("1".to_string()),
            "1" => Ok("0".to_string()),
            _ => Err(OsUpdateError::SlotDetectionFailed(format!(
                "Unknown tegra slot: {current}"
            ))),
        },
        // Default: uboot-ab and variants
        _ => match current {
            "a" => Ok("b".to_string()),
            "b" => Ok("a".to_string()),
            _ => Err(OsUpdateError::SlotDetectionFailed(format!(
                "Unknown boot slot: {current}"
            ))),
        },
    }
}

/// Where an artifact for `partition_name` gets written.
#[derive(Debug)]
enum WriteTarget {
    Partition(PathBuf),
    Offset {
        device: String,
        byte_offset: u64,
    },
    /// An eMMC hardware boot partition (`/dev/mmcblkXbootN`), named in the
    /// manifest as `emmc-boot:<N>`. Written with force_ro lifted and verified
    /// by read-back; the BootROM reads the bootloader from offset 0 of it.
    EmmcBoot(PathBuf),
    /// A file inside a filesystem, named in the manifest as
    /// `file:<partlabel>:<path>`.
    ///
    /// This is how an artifact reaches a boot medium whose loader reads FILES
    /// rather than raw partitions: a Boot Loader Specification entry (a UKI in
    /// `EFI/Linux/`) on an ESP, a kernel or FIT on a u-boot FAT partition, an
    /// extlinux config. Those platforms cannot use a raw A/B pair, because
    /// nothing selects between two partitions the loader was never told about
    /// -- the two versions have to coexist as two files the loader can see.
    FsFile {
        label: String,
        rel_path: String,
    },
    /// The target describes hardware this boot medium does not have (an eMMC
    /// boot partition while running from an SD card). The artifact is skipped
    /// with a message, not failed: a manifest describes every medium the
    /// machine can be provisioned on, and the update must keep working on all
    /// of them - only the pieces that exist on this one are written.
    NotOnThisMedium(String),
}

/// `emmc-boot:<n>` -> the n-th hardware boot partition of the disk that holds
/// the `var` partition (the disk the system runs from). Resolved at run time
/// because the kernel's numbering (mmcblk1 vs mmcblk2) is not stable across
/// kernels. `Ok(None)` when `spec` is not an emmc-boot target at all.
fn resolve_emmc_boot(spec: &str) -> Result<Option<WriteTarget>, OsUpdateError> {
    let Some(index) = spec.strip_prefix("emmc-boot:") else {
        return Ok(None);
    };
    let n: u8 = index.parse().map_err(|_| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': expected emmc-boot:<0|1>"
        ))
    })?;
    let disk = root_disk_name()?;
    Ok(Some(emmc_boot_device(&disk, n)))
}

/// Whether `s` is a single, safe path component: non-empty, no `/`, not `.`
/// or `..`, and no control characters. Used to keep a partlabel or an
/// artifact name from being interpreted as path syntax when it is
/// interpolated into a filesystem path.
fn is_single_path_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && !s.chars().any(|c| c.is_control())
}

/// `file:<partlabel>:<path>` -> a file inside that partition's filesystem.
/// `Ok(None)` when `spec` is not a file target at all.
///
/// The path is relative to the filesystem root even when written with a
/// leading slash, and `..` is refused outright: a manifest is data that
/// arrives with an update, and a target that can climb out of the mounted
/// filesystem is a way to write anywhere on the device.
fn resolve_fs_file(host: &BlockHost, spec: &str) -> Result<Option<WriteTarget>, OsUpdateError> {
    let Some(rest) = spec.strip_prefix("file:") else {
        return Ok(None);
    };
    let (label, path) = rest.split_once(':').ok_or_else(|| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': expected file:<partlabel>:<path>"
        ))
    })?;
    let rel_path = path.trim_start_matches('/');
    if label.is_empty() || rel_path.is_empty() {
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': partlabel and path must both be non-empty"
        )));
    }
    // The label is interpolated into /dev/disk/by-partlabel/<label>, so it has
    // to be a single path component: a label like `../../sda1` would climb out
    // of by-partlabel/ and select an arbitrary device. A partlabel is never a
    // path -- reject any separator, dot-component, or control character.
    if !is_single_path_component(label) {
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': partlabel '{label}' must be a single name, not a path"
        )));
    }
    if Path::new(rel_path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': path must not contain '..'"
        )));
    }
    if label_absent_in(host, label) {
        // Unlike an eMMC boot target (the disk decides whether it exists), a
        // file: partlabel is a string the manifest author typed. Silently
        // skipping an absent one turns a typo (file:esp on a board labeled ESP)
        // into a success that writes nothing and reboots onto the old OS -- the
        // silent no-op this change exists to remove. Fail loudly instead.
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "slot target '{spec}': no partition labeled '{label}' on this device"
        )));
    }
    // The same resolution the write does through with_mounted_partition, run
    // here so a refusal (the running root, a duplicate label, a label on
    // another disk) comes before the pending marker and the first artifact
    // instead of after them.
    resolve_partition_in(host, label)?;
    Ok(Some(WriteTarget::FsFile {
        label: label.to_string(),
        rel_path: rel_path.to_string(),
    }))
}

/// `/dev/<disk>boot<n>` when the disk has hardware boot partitions, otherwise
/// the reason this medium has no such target. Pure over the disk name and the
/// existence check so it can be tested without an eMMC.
fn emmc_boot_target(disk: &str, n: u8, exists: impl Fn(&Path) -> bool) -> WriteTarget {
    let dev = PathBuf::from(format!("/dev/{disk}boot{n}"));
    if exists(&dev) {
        WriteTarget::EmmcBoot(dev)
    } else {
        WriteTarget::NotOnThisMedium(format!(
            "{disk} has no eMMC hardware boot partitions ({} does not exist) - running from \
             an SD card or another medium whose bootloader is not updated by the OS update",
            dev.display()
        ))
    }
}

fn emmc_boot_device(disk: &str, n: u8) -> WriteTarget {
    emmc_boot_target(disk, n, |p| p.exists())
}

/// Name of the whole disk holding the `var` partition, e.g. `mmcblk2`.
fn root_disk_name() -> Result<String, OsUpdateError> {
    let part = fs::canonicalize("/dev/disk/by-partlabel/var").map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot resolve /dev/disk/by-partlabel/var to find the boot disk: {e}"
        ))
    })?;
    let part_name = part
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| OsUpdateError::ArtifactWriteFailed("odd var partition path".into()))?
        .to_string();
    // /sys/class/block/<part>/.. is the parent disk for partition devices.
    let parent = fs::canonicalize(format!("/sys/class/block/{part_name}/..")).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("no parent disk for {part_name}: {e}"))
    })?;
    parent
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| {
            OsUpdateError::ArtifactWriteFailed(format!("no parent disk for {part_name}"))
        })
}

/// The kernel `maj:min` for a device's rdev, decoded the way
/// `/proc/*/mountinfo` prints it. `rdev & 0xff` alone drops the high minor
/// bits, so e.g. major 8 minor 257 would alias minor 1.
fn dev_maj_min(rdev: u64) -> String {
    format!("{}:{}", libc::major(rdev), libc::minor(rdev))
}

/// Root-only scratch root for this updater. `/run` is a root-owned tmpfs, so
/// unlike world-writable `/tmp` an unprivileged user cannot pre-plant a
/// symlink at a path we are about to create.
/// Persistent spool directory for streamed boot artifacts, under `base_dir`
/// (`/var/lib/avocado`, on the big `/var` partition). Unlike `/run` (tmpfs), a
/// 50-150 MB UKI spooled here does not consume RAM and cannot ENOSPC on a small
/// board; and `base_dir` is root-owned, so it keeps the not-world-writable
/// property that moved these spools off `/tmp`.
fn os_update_spool_dir(base_dir: &Path) -> Result<PathBuf, OsUpdateError> {
    let dir = base_dir.join(OS_UPDATE_STAGING_DIR);
    fs::create_dir_all(&dir).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot create spool dir {}: {e}",
            dir.display()
        ))
    })?;
    Ok(dir)
}

/// The staged apply's unpack dir, removed when it goes out of scope, so a
/// staged update leaves nothing behind on any return.
struct StagingDir<'a>(&'a Path);

impl Drop for StagingDir<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0);
    }
}

/// A spool file removed when it goes out of scope, so a streamed update that
/// returns early leaves none behind.
struct SpoolFile(PathBuf);

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run_avocado_dir() -> Result<PathBuf, OsUpdateError> {
    let dir = PathBuf::from("/run/avocado");
    fs::create_dir_all(&dir).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("cannot create {}: {e}", dir.display()))
    })?;
    Ok(dir)
}

/// An exclusive, whole-disk-partition lock held for a mount/write/unmount.
///
/// Keyed on the partition's `maj:min`, so two runtime activations racing to
/// write the same boot partition serialize here instead of both mounting the
/// same FAT read-write (which corrupts it) or racing the same mount point.
/// `flock` is released by the kernel if this process dies, so a crashed
/// updater never wedges the next one -- unlike a lock *file* left on disk.
struct DeviceLock(#[allow(dead_code)] fs::File);

impl DeviceLock {
    fn acquire(device: &Path) -> Result<Self, OsUpdateError> {
        let rdev = fs::metadata(device)
            .map_err(|e| {
                OsUpdateError::ArtifactWriteFailed(format!(
                    "cannot stat {} for locking: {e}",
                    device.display()
                ))
            })?
            .rdev();
        let path = run_avocado_dir()?.join(format!("os-update-{}.lock", dev_maj_min(rdev)));
        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| {
                OsUpdateError::ArtifactWriteFailed(format!(
                    "cannot open lock {}: {e}",
                    path.display()
                ))
            })?;
        // Blocking exclusive lock; released when `file` drops or the process dies.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(OsUpdateError::ArtifactWriteFailed(format!(
                "cannot lock {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        Ok(DeviceLock(file))
    }
}

/// Mount `label`'s partition, hand its mount point to `f`, unmount.
///
/// An existing read-write mount is reused rather than stacking a second one:
/// on a running system the boot partition may well already be mounted, and
/// two concurrent read-write mounts of the same FAT filesystem corrupt it.
fn with_mounted_partition<T>(
    label: &str,
    f: impl FnOnce(&Path) -> Result<T, OsUpdateError>,
) -> Result<T, OsUpdateError> {
    let device = resolve_partition(label)?;

    // Serialize all writers to this partition for the whole mount/write/unmount.
    let _lock = DeviceLock::acquire(&device)?;

    if let Some(existing) = existing_rw_mount(&device) {
        return f(&existing);
    }

    // A unique directory in the root-only scratch root, created exclusively so
    // it cannot be a pre-planted symlink to somewhere else.
    let mount_point = run_avocado_dir()?.join(format!("mnt-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&mount_point).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot create mount point {}: {e}",
            mount_point.display()
        ))
    })?;
    let out = ProcessCommand::new("mount")
        .args([
            device.to_str().unwrap_or_default(),
            mount_point.to_str().unwrap_or_default(),
        ])
        .output()
        .map_err(|e| OsUpdateError::ArtifactWriteFailed(format!("cannot run mount: {e}")))?;
    if !out.status.success() {
        let _ = fs::remove_dir(&mount_point);
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "mount {} {} failed: {}",
            device.display(),
            mount_point.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let result = f(&mount_point);

    // Unmount the mount we created. A left-behind rw mount would be reused by
    // the next update as an "existing" one (never seeing a stale write) and
    // defeats the no-concurrent-rw-mount invariant, so a failed unmount is an
    // error -- but it must never mask the original write error.
    let umount_ok = ProcessCommand::new("umount")
        .arg(&mount_point)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let _ = fs::remove_dir(&mount_point);
    match result {
        Err(e) => Err(e),
        Ok(v) if umount_ok => Ok(v),
        Ok(_) => Err(OsUpdateError::ArtifactWriteFailed(format!(
            "failed to unmount {} after writing; refusing to leave a stale mount",
            mount_point.display()
        ))),
    }
}

/// Mount point of an existing read-write mount of `device`, if there is one.
/// Matched on the device's `maj:min` rather than its path, so a mount made
/// through a different name for the same partition (by-partlabel, by-uuid,
/// /dev/sda1) is still recognised.
fn existing_rw_mount(device: &Path) -> Option<PathBuf> {
    let rdev = fs::metadata(device).ok()?.rdev();
    let want = dev_maj_min(rdev);
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok()?;
    mountinfo.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let _id = fields.next()?;
        let _parent = fields.next()?;
        if fields.next()? != want {
            return None;
        }
        // `rel_path` is relative to the filesystem root, so only a mount of the
        // whole filesystem (root `/`) addresses it correctly; a bind/subtree
        // mount (root `/sub`) would send the write to the wrong directory.
        if fields.next()? != "/" {
            return None;
        }
        let point = fields.next()?;
        let opts = fields.next()?;
        opts.split(',')
            .any(|o| o == "rw")
            .then(|| PathBuf::from(point.replace("\\040", " ")))
    })
}

/// Write `source` to `rel_path` inside `label`'s filesystem, atomically.
///
/// Written to a temporary name in the same directory, fsynced, then renamed
/// over the target and the directory fsynced. A boot entry is the one file on
/// the device that must never be observed half-written: a crash during a
/// straight overwrite leaves a truncated image that the firmware will still
/// try to execute, which is unrecoverable without physical access. Rename is
/// the only step the loader can observe, and it is a directory update.
///
/// Read back and compared afterwards, like the eMMC boot partition write, so a
/// silently short write is caught here rather than at the next boot.
fn write_to_fs_file(
    source: &Path,
    label: &str,
    rel_path: &str,
    artifact_name: &str,
) -> Result<(), OsUpdateError> {
    #[cfg(test)]
    if let Some(marker) = OBSERVED_MARKER.with(|m| m.borrow().clone()) {
        let phase = match load_pending_update_from(&marker) {
            PendingLoad::Present(p) => Some(p.phase),
            _ => None,
        };
        PHASES_AT_FS_WRITE.with(|p| p.borrow_mut().push(phase));
    }
    #[cfg(test)]
    if let Some(root) = FS_FILE_ROOT.with(|r| r.borrow().clone()) {
        return write_data_into_mount(&root, rel_path, source, label, artifact_name);
    }
    with_mounted_partition(label, |mount_point| {
        write_data_into_mount(mount_point, rel_path, source, label, artifact_name)
    })
}

/// The atomic write itself, given a mounted directory: temp file in the
/// destination dir (created exclusively, no symlink followed), fsync, rename
/// over the target, dir fsync, read back and compare. Split out from
/// [`write_to_fs_file`] so it can be exercised against a plain directory
/// without a real mount.
fn write_data_into_mount(
    mount_point: &Path,
    rel_path: &str,
    source: &Path,
    label: &str,
    artifact_name: &str,
) -> Result<(), OsUpdateError> {
    let dest = mount_point.join(rel_path);
    let dir = dest.parent().ok_or_else(|| {
        OsUpdateError::ArtifactWriteFailed(format!("{rel_path} has no parent directory"))
    })?;
    // Refuse to write through a symlinked path component: an existing `EFI`
    // symlink could redirect the create/rename off the mounted partition.
    // (`rel_path` has already been checked for `..`.) FAT holds no symlinks,
    // so this never fires on a real ESP; it guards non-FAT FsFile targets.
    if let Ok(rel_dir) = dir.strip_prefix(mount_point) {
        let mut probe = mount_point.to_path_buf();
        for comp in rel_dir.components() {
            probe.push(comp);
            if probe
                .symlink_metadata()
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(OsUpdateError::ArtifactWriteFailed(format!(
                    "refusing to write through symlinked component {}",
                    probe.display()
                )));
            }
        }
    }
    fs::create_dir_all(dir).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot create {} in {label}: {e}",
            dir.display()
        ))
    })?;

    // Same directory as the destination, so the rename cannot cross a
    // filesystem boundary and degrade into a copy.
    let tmp = dir.join(format!(
        ".{}.avocado-new",
        dest.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact")
    ));
    // Under the per-device lock no concurrent writer exists, so a leftover
    // `.avocado-new` is stale from a crashed run: clear it, then create the
    // temp exclusively so a planted symlink is never followed or truncated.
    let _ = fs::remove_file(&tmp);
    let write = (|| -> Result<(), OsUpdateError> {
        // Stream source -> tmp in bounded chunks: a boot artifact can be
        // hundreds of MB, and loading it (plus a read-back copy) into memory
        // risks OOM on a constrained board.
        let mut src = BufReader::new(fs::File::open(source).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to open {artifact_name}: {e}"))
        })?);
        let mut f = fs::File::create_new(&tmp).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("cannot create {}: {e}", tmp.display()))
        })?;
        io::copy(&mut src, &mut f).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to write {artifact_name} to {}: {e}",
                tmp.display()
            ))
        })?;
        f.sync_all().map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to flush {}: {e}", tmp.display()))
        })
    })();
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot rename {} to {}: {e}",
            tmp.display(),
            dest.display()
        ))
    })?;
    // fsync the directory so the rename itself is durable. On vfat (the ESP)
    // directory fsync is unavailable and returns an error; there durability
    // comes from the file's own fsync plus the rename, so this is best-effort.
    // Log rather than fail, so a real error on a fsync-capable filesystem is at
    // least visible instead of silently swallowed.
    if let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all()) {
        eprintln!(
            "note: directory fsync of {} unavailable or failed: {e}",
            dir.display()
        );
    }

    // Read back and compare by streaming hash, so neither the source nor the
    // destination is held whole in memory.
    let want = sha256_of(source).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to hash source {artifact_name}: {e}"))
    })?;
    let got = sha256_of(&dest).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to read back {}: {e}", dest.display()))
    })?;
    if got != want {
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "{artifact_name} read back from {} does not match what was written",
            dest.display()
        )));
    }
    Ok(())
}

/// Write `source` to an eMMC boot partition: lift force_ro, write, fsync,
/// read back and compare, restore force_ro whatever happened.
fn write_to_emmc_boot(source: &Path, dev: &Path, artifact_name: &str) -> Result<(), OsUpdateError> {
    let name = dev
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();
    let force_ro = format!("/sys/block/{name}/force_ro");
    fs::write(&force_ro, "0").map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("cannot lift force_ro on {name}: {e}"))
    })?;
    let result = (|| -> Result<(), OsUpdateError> {
        let data = fs::read(source).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to read {artifact_name}: {e}"))
        })?;
        let mut f = fs::OpenOptions::new().write(true).open(dev).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to open {}: {e}", dev.display()))
        })?;
        f.write_all(&data).and_then(|_| f.sync_all()).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to write {artifact_name} to {}: {e}",
                dev.display()
            ))
        })?;
        drop(f);
        let mut back = vec![0u8; data.len()];
        fs::File::open(dev)
            .and_then(|mut r| r.read_exact(&mut back))
            .map_err(|e| {
                OsUpdateError::ArtifactWriteFailed(format!(
                    "Failed to read back {}: {e}",
                    dev.display()
                ))
            })?;
        if back != data {
            return Err(OsUpdateError::ArtifactWriteFailed(format!(
                "{artifact_name} read back from {} does not match what was written",
                dev.display()
            )));
        }
        Ok(())
    })();
    let _ = fs::write(&force_ro, "1");
    result
}

/// The kernel's view of the disk wins over the bundle's. A GPT partition is
/// addressed by its PARTLABEL whenever udev has one for it; the bundle's
/// `layout` (device path + computed offsets) is only for layouts that carry no
/// labels (MBR). Preferring the layout when a label exists wrote to the wrong
/// disk on i.MX: the manifest's devpath names the eMMC as /dev/mmcblk1, the
/// running kernel enumerates it as /dev/mmcblk2, and the computed offsets need
/// not match where the flasher actually placed the partitions.
fn locate_target_in(
    host: &BlockHost,
    partition_name: &str,
    layout: Option<&BundleLayout>,
) -> Result<WriteTarget, OsUpdateError> {
    // An artifact that exists for one slot only.
    //
    // Every artifact needs a target for the slot being written or the update
    // fails, which is right for a typo and wrong for an artifact that is
    // genuinely per-slot. A boot entry whose kernel command line names its own
    // rootfs partition is the case that forces it: the two slots need
    // different BYTES, so they cannot share an image_key, and each of the two
    // artifacts has nothing to write when the other slot is the target.
    //
    // Spelled explicitly rather than inferred from a missing key, so a
    // misspelled slot name is still an error.
    if partition_name == "skip" {
        return Ok(WriteTarget::NotOnThisMedium(
            "declared 'skip' for this slot".to_string(),
        ));
    }
    if let Some(target) = resolve_emmc_boot(partition_name)? {
        return Ok(target);
    }
    if let Some(target) = resolve_fs_file(host, partition_name)? {
        return Ok(target);
    }
    // Only a DEFINITELY ABSENT label may fall back. A label entry that exists
    // but cannot be resolved (dangling symlink, EACCES, I/O error) is a real
    // error to surface, not a reason to start writing by computed offset.
    if !label_absent_in(host, partition_name) {
        return resolve_partition_in(host, partition_name).map(WriteTarget::Partition);
    }
    match layout {
        // Offsets are only trusted on a disk that carries no labels at all.
        // A labeled disk missing this one label is a layout mismatch (a
        // device provisioned before a partition was added), and writing by
        // computed offset there would land on whatever lives at that offset
        // now.
        Some(layout) if !disk_has_any_label_in(host, layout) => Ok(WriteTarget::Offset {
            device: layout.device.clone(),
            byte_offset: resolve_partition_offset(partition_name, layout)?,
        }),
        Some(_) => Err(OsUpdateError::ArtifactWriteFailed(format!(
            "Partition '{partition_name}' has no PARTLABEL on this device but its \
             neighbours do: the device's partition layout predates this bundle. \
             Reprovision to the new layout; an OS update cannot add partitions."
        ))),
        None => Err(not_found(partition_name)),
    }
}

/// `artifact`'s target in `slot`.
fn slot_target<'a>(artifact: &'a Artifact, slot: &str) -> Result<&'a SlotTarget, OsUpdateError> {
    artifact.slot_targets.get(slot).ok_or_else(|| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "No slot target for slot '{}' in artifact '{}'",
            slot, artifact.name
        ))
    })
}

/// Every artifact's write target in `slot`, in manifest order, resolved before
/// the pending marker or any byte is written. Resolution is where a target is
/// refused (the running root, a label on another disk, a duplicate), and a
/// refusal halfway through the writes would leave the slot half written behind
/// a marker. The boot partition sdboot-ab patches after the writes is resolved
/// here too, for the same reason.
fn resolve_slot_targets(
    host: &BlockHost,
    update: &UpdateConfig,
    slot: &str,
    layout: Option<&BundleLayout>,
) -> Result<Vec<WriteTarget>, OsUpdateError> {
    let mut targets = Vec::with_capacity(update.artifacts.len());
    for artifact in &update.artifacts {
        let target = slot_target(artifact, slot)?;
        targets.push(locate_target_in(host, &target.partition, layout)?);
    }
    if update.strategy == "sdboot-ab" {
        for artifact in update.artifacts.iter().filter(|a| a.name == "boot") {
            if let Some(target) = artifact.slot_targets.get(slot) {
                if has_bls_entry(&target.partition) {
                    resolve_partition_in(host, &target.partition)?;
                }
            }
        }
    }
    Ok(targets)
}

/// The paths label resolution reads: the directory whose device number names
/// the booted disk, sysfs, and /dev. The running system's in production; a
/// scratch tree in tests.
struct BlockHost<'a> {
    root: &'a Path,
    sys: &'a Path,
    dev: &'a Path,
}

fn running_host() -> BlockHost<'static> {
    BlockHost {
        root: Path::new("/"),
        sys: Path::new("/sys"),
        dev: Path::new("/dev"),
    }
}

impl BlockHost<'_> {
    fn by_partlabel(&self, label: &str) -> PathBuf {
        // Formatted rather than joined: joining a label that starts with `/`
        // would replace the whole path instead of naming a missing link.
        self.dev.join(format!("disk/by-partlabel/{label}"))
    }
}

/// Whether `/dev/disk/by-partlabel/<name>` is definitely absent. Only a clean
/// NotFound counts: `Path::exists()` also says "no" for a dangling symlink or
/// a metadata error, and treating those as absent would enable raw offset
/// writes on a disk that is in fact labeled.
///
/// This deliberately looks at every disk, not just the booted one: it gates the
/// raw by-offset write, and a label carried by any attached medium must keep
/// that write refused. Which disk a present label is written on is decided in
/// resolve_partition.
fn label_absent_in(host: &BlockHost, partition_name: &str) -> bool {
    matches!(
        fs::symlink_metadata(host.by_partlabel(partition_name)),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

fn not_found(partition_name: &str) -> OsUpdateError {
    OsUpdateError::ArtifactWriteFailed(format!(
        "Partition not found: /dev/disk/by-partlabel/{partition_name}"
    ))
}

/// Whether any partition the bundle's layout names has a PARTLABEL entry here,
/// i.e. the disk is GPT with labels and offsets are not the way to address it.
/// Anything short of a definite NotFound counts as evidence of a label.
fn disk_has_any_label_in(host: &BlockHost, layout: &BundleLayout) -> bool {
    layout
        .partitions
        .iter()
        .filter_map(|p| p.name.as_deref())
        .any(|name| !label_absent_in(host, name))
}

fn resolve_partition(partition_name: &str) -> Result<PathBuf, OsUpdateError> {
    resolve_partition_in(&running_host(), partition_name)
}

/// The device a partition label names. by-partlabel decides whether the label
/// exists at all; which partition carrying it is written is decided on the disk
/// `/` was booted from, because a board provisioned to two media carries every
/// slot label twice and udev keeps one by-partlabel link per label, so the link
/// alone can name the disk the system did not boot from.
fn resolve_partition_in(host: &BlockHost, partition_name: &str) -> Result<PathBuf, OsUpdateError> {
    if label_absent_in(host, partition_name) {
        return Err(not_found(partition_name));
    }
    let root_dev = root_device(host.root).ok_or_else(|| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "cannot stat {} to find the booted disk",
            host.root.display()
        ))
    })?;
    match resolve_label(host.sys, root_dev, partition_name)
        .map_err(OsUpdateError::ArtifactWriteFailed)?
    {
        LabelTarget::OnBootedDisk(part) => return Ok(host.dev.join(part)),
        LabelTarget::ByPartlabel => {}
    }
    // Resolve the symlink to get the actual device
    fs::canonicalize(host.by_partlabel(partition_name)).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to resolve partition {partition_name}: {e}"
        ))
    })
}

/// Streaming SHA-256 of a file, in bounded memory.
fn sha256_of(path: &Path) -> io::Result<String> {
    let mut reader = BufReader::new(fs::File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn verify_sha256(path: &Path, expected: &str, artifact_name: &str) -> Result<(), OsUpdateError> {
    let actual = sha256_of(path).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to read artifact {artifact_name}: {e}"))
    })?;
    if actual != expected {
        return Err(OsUpdateError::Sha256Mismatch {
            artifact: artifact_name.to_string(),
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

/// `BLKFLSBUF` is `_IO(0x12, 97)` on x86, arm, aarch64 and riscv; the libc
/// crate does not define it.
const BLKFLSBUF: libc::Ioctl = 0x1261;

/// Drop the block device's cached pages so a following read reaches the
/// medium. `ENOTTY` (not a block device) and `EINVAL` (a device that does not
/// take the request) mean there is nothing to flush and are not errors.
fn flush_device_cache(file: &fs::File) -> io::Result<()> {
    // SAFETY: BLKFLSBUF takes no argument and the fd is open for the call.
    if unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF, 0) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTTY) | Some(libc::EINVAL) => Ok(()),
        _ => Err(err),
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: flip one byte of what `verify_read_back` sees.
    static READ_BACK_FLIP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Test hook: how many times `verify_read_back` ran.
    static READ_BACK_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Read `len` bytes at `offset` of `path` and compare their sha256 with
/// `expected_sha256`. A short file is a failure, not a partial pass.
fn verify_read_back(
    path: &Path,
    offset: u64,
    len: u64,
    expected_sha256: &str,
    artifact: &str,
) -> Result<(), OsUpdateError> {
    #[cfg(test)]
    READ_BACK_CALLS.with(|c| c.set(c.get() + 1));

    let fail = |detail: String| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "read-back of {artifact} from {} failed: {detail}",
            path.display()
        ))
    };
    let file = fs::File::open(path).map_err(|e| fail(format!("cannot open: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut pos: u64 = 0;
    while pos < len {
        let want = (len - pos).min(buf.len() as u64) as usize;
        let n = match file.read_at(&mut buf[..want], offset + pos) {
            Ok(0) => {
                return Err(fail(format!(
                    "the medium holds {pos} bytes where {len} were written"
                )))
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(fail(format!("cannot read: {e}"))),
        };
        #[cfg(test)]
        if pos == 0 && READ_BACK_FLIP.with(|f| f.get()) {
            buf[0] ^= 0xFF;
        }
        hasher.update(&buf[..n]);
        pos += n as u64;
    }
    let actual = format!("{:x}", hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(fail(format!(
            "does not match what was written: expected sha256 {expected_sha256}, got {actual}"
        )));
    }
    Ok(())
}

/// After a slot write: flush the device cache so the read reaches the medium,
/// then read the written bytes back. A failed flush is only reported, since the
/// read-back is what decides; with `verify_written` off nothing runs.
fn flush_and_read_back(
    file: &fs::File,
    path: &Path,
    offset: u64,
    len: u64,
    expected_sha256: &str,
    artifact: &str,
    options: &ApplyOptions,
) -> Result<(), OsUpdateError> {
    if !options.verify_written {
        return Ok(());
    }
    if let Err(e) = flush_device_cache(file) {
        eprintln!(
            "note: flushing the device cache of {} failed: {e}",
            path.display()
        );
    }
    verify_read_back(path, offset, len, expected_sha256, artifact)
}

fn write_to_partition(
    source: &Path,
    partition: &Path,
    artifact_name: &str,
    expected_sha256: &str,
    options: &ApplyOptions,
) -> Result<(), OsUpdateError> {
    let src = fs::File::open(source).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to open source for {artifact_name}: {e}"
        ))
    })?;
    let dest = fs::OpenOptions::new()
        .write(true)
        .open(partition)
        .map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to open partition {} for {artifact_name}: {e}",
                partition.display()
            ))
        })?;

    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, src);
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, dest);

    let written = io::copy(&mut reader, &mut writer).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to write {artifact_name} to {}: {e}",
            partition.display()
        ))
    })?;

    let dest = writer.into_inner().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to flush {artifact_name}: {e}"))
    })?;
    dest.sync_all().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to sync {artifact_name}: {e}"))
    })?;

    flush_and_read_back(
        &dest,
        partition,
        0,
        written,
        expected_sha256,
        artifact_name,
        options,
    )
}

fn resolve_partition_offset(
    partition_name: &str,
    layout: &BundleLayout,
) -> Result<u64, OsUpdateError> {
    // First, try to find the partition with an explicit offset
    if let Some(part) = layout
        .partitions
        .iter()
        .find(|p| p.name.as_deref() == Some(partition_name))
    {
        if let Some(offset) = part.offset {
            return Ok(convert_to_bytes(offset, part.offset_unit.as_deref()));
        }
    }

    // Fallback: compute sequential offsets by walking partitions in order
    let mut cursor: u64 = 0;
    for p in &layout.partitions {
        let offset = if let Some(o) = p.offset {
            convert_to_bytes(o, p.offset_unit.as_deref())
        } else {
            cursor
        };

        if p.name.as_deref() == Some(partition_name) {
            return Ok(offset);
        }

        let size = convert_size_to_bytes(p);
        cursor = offset + size;
    }

    Err(OsUpdateError::ArtifactWriteFailed(format!(
        "Partition '{partition_name}' not found in layout"
    )))
}

fn convert_to_bytes(value: f64, unit: Option<&str>) -> u64 {
    let multiplier: u64 = match unit {
        Some("tebibytes") => 1024 * 1024 * 1024 * 1024,
        Some("gibibytes") => 1024 * 1024 * 1024,
        Some("mebibytes") => 1024 * 1024,
        Some("kibibytes") => 1024,
        Some("terabytes") => 1_000_000_000_000,
        Some("gigabytes") => 1_000_000_000,
        Some("megabytes") => 1_000_000,
        Some("kilobytes") => 1_000,
        Some("bytes") | None => 1,
        _ => 1,
    };
    (value as u64) * multiplier
}

fn convert_size_to_bytes(part: &LayoutPartition) -> u64 {
    convert_to_bytes(part.size, Some(&part.size_unit))
}

fn write_to_device_at_offset(
    source: &Path,
    devpath: &str,
    byte_offset: u64,
    artifact_name: &str,
    expected_sha256: &str,
    options: &ApplyOptions,
) -> Result<(), OsUpdateError> {
    let src = fs::File::open(source).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to open source for {artifact_name}: {e}"
        ))
    })?;
    let mut dest = fs::OpenOptions::new()
        .write(true)
        .open(devpath)
        .map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to open device {devpath} for {artifact_name}: {e}"
            ))
        })?;

    dest.seek(SeekFrom::Start(byte_offset)).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to seek to offset {byte_offset} on {devpath} for {artifact_name}: {e}"
        ))
    })?;

    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, src);
    let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, &mut dest);

    let written = io::copy(&mut reader, &mut writer).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to write {artifact_name} to {devpath}@{byte_offset}: {e}"
        ))
    })?;

    let dest = writer.into_inner().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to flush {artifact_name}: {e}"))
    })?;
    dest.sync_all().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to sync {artifact_name}: {e}"))
    })?;

    flush_and_read_back(
        dest,
        Path::new(devpath),
        byte_offset,
        written,
        expected_sha256,
        artifact_name,
        options,
    )
}

fn write_mbr_partition_table(
    devpath: &str,
    partition_names: &[String],
    layout: &BundleLayout,
) -> Result<(), OsUpdateError> {
    // Read existing MBR (preserve bootstrap code in bytes 0-445)
    let mut mbr = [0u8; 512];
    {
        let mut dev = fs::File::open(devpath).map_err(|e| {
            OsUpdateError::ActivationFailed(format!("Failed to open {devpath} for MBR read: {e}"))
        })?;
        dev.read_exact(&mut mbr).map_err(|e| {
            OsUpdateError::ActivationFailed(format!("Failed to read MBR from {devpath}: {e}"))
        })?;
    }

    let block_size = layout.block_size.unwrap_or(512) as u64;

    // Get total device size for expand partitions
    let device_total_sectors = {
        let mut dev = fs::File::open(devpath).map_err(|e| {
            OsUpdateError::ActivationFailed(format!("Failed to open {devpath} for size query: {e}"))
        })?;
        let size = dev.seek(SeekFrom::End(0)).map_err(|e| {
            OsUpdateError::ActivationFailed(format!("Failed to get device size for {devpath}: {e}"))
        })?;
        size / block_size
    };

    // Clear partition table entries (bytes 446-509)
    mbr[446..510].fill(0);

    // Write up to 4 partition entries
    for (i, part_name) in partition_names.iter().enumerate().take(4) {
        let part = layout
            .partitions
            .iter()
            .find(|p| p.name.as_deref() == Some(part_name.as_str()))
            .ok_or_else(|| {
                OsUpdateError::ActivationFailed(format!(
                    "MBR layout references unknown partition '{part_name}'"
                ))
            })?;

        let offset_bytes = part
            .offset
            .map(|o| convert_to_bytes(o, part.offset_unit.as_deref()))
            .unwrap_or(0);
        let lba_start = (offset_bytes / block_size) as u32;

        // For partitions with expand=true, use remaining device space
        let lba_count = if part.expand.as_deref() == Some("true") {
            (device_total_sectors - lba_start as u64) as u32
        } else {
            let size_bytes = convert_size_to_bytes(part);
            (size_bytes / block_size) as u32
        };

        // Determine partition type from name convention
        let part_type: u8 = if part_name.starts_with("boot") {
            0x0C // FAT32 LBA
        } else {
            0x83 // Linux
        };

        let entry_offset = 446 + i * 16;

        // Status: 0x80 = bootable for first entry, 0x00 otherwise
        mbr[entry_offset] = if i == 0 { 0x80 } else { 0x00 };

        // CHS start (use LBA-mode filler)
        mbr[entry_offset + 1] = 0xFE;
        mbr[entry_offset + 2] = 0xFF;
        mbr[entry_offset + 3] = 0xFF;

        // Partition type
        mbr[entry_offset + 4] = part_type;

        // CHS end (use LBA-mode filler)
        mbr[entry_offset + 5] = 0xFE;
        mbr[entry_offset + 6] = 0xFF;
        mbr[entry_offset + 7] = 0xFF;

        // LBA start (little-endian u32)
        mbr[entry_offset + 8..entry_offset + 12].copy_from_slice(&lba_start.to_le_bytes());

        // LBA size (little-endian u32)
        mbr[entry_offset + 12..entry_offset + 16].copy_from_slice(&lba_count.to_le_bytes());
    }

    // Boot signature
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    // Write MBR back atomically
    let mut dev = fs::OpenOptions::new()
        .write(true)
        .open(devpath)
        .map_err(|e| {
            OsUpdateError::ActivationFailed(format!("Failed to open {devpath} for MBR write: {e}"))
        })?;
    dev.write_all(&mbr).map_err(|e| {
        OsUpdateError::ActivationFailed(format!("Failed to write MBR to {devpath}: {e}"))
    })?;
    dev.sync_all().map_err(|e| {
        OsUpdateError::ActivationFailed(format!("Failed to sync MBR on {devpath}: {e}"))
    })?;

    Ok(())
}

/// Execute a sequence of slot actions.
pub fn execute_slot_actions(
    actions: &[SlotAction],
    slot: &str,
    layout: Option<&BundleLayout>,
) -> Result<(), OsUpdateError> {
    execute_slot_actions_for(actions, slot, None, layout)
}

/// As `execute_slot_actions`, and `new_slot` additionally names the slot the
/// update installed.
///
/// Rollback needs both: it switches TO the previous slot, and on a platform
/// where selection comes from sorting rather than a pointer -- systemd-boot
/// picking the highest-versioned Boot Loader Specification entry, say -- making
/// the previous slot win means demoting the one that failed, which the actions
/// cannot name from `{previous_slot}` alone.
pub fn execute_slot_actions_for(
    actions: &[SlotAction],
    slot: &str,
    new_slot: Option<&str>,
    layout: Option<&BundleLayout>,
) -> Result<(), OsUpdateError> {
    for action in actions {
        execute_slot_action_for(action, slot, new_slot, layout)?;
    }
    Ok(())
}

/// Execute a slot action, replacing `{inactive_slot}` or `{previous_slot}`
/// placeholders with the provided slot value.
pub fn execute_slot_action(
    action: &SlotAction,
    slot: &str,
    layout: Option<&BundleLayout>,
) -> Result<(), OsUpdateError> {
    execute_slot_action_for(action, slot, None, layout)
}

/// Resolve the slot placeholders in one argument string. `{inactive_slot}` and
/// `{previous_slot}` are both the slot in hand; `{new_slot}` is the slot the
/// action is *about* (on rollback, the slot being demoted -- distinct from the
/// one returned to), falling back to `slot` when the marker did not record one.
fn resolve_slot_placeholders(s: &str, slot: &str, new_slot: Option<&str>) -> String {
    s.replace("{inactive_slot}", slot)
        .replace("{previous_slot}", slot)
        .replace("{new_slot}", new_slot.unwrap_or(slot))
}

pub fn execute_slot_action_for(
    action: &SlotAction,
    slot: &str,
    new_slot: Option<&str>,
    layout: Option<&BundleLayout>,
) -> Result<(), OsUpdateError> {
    let replace_placeholders = |s: &str| resolve_slot_placeholders(s, slot, new_slot);

    match action {
        SlotAction::UbootEnv { set } => {
            for (key, value) in set {
                let resolved_value = replace_placeholders(value);
                let output = ProcessCommand::new("fw_setenv")
                    .args([key, &resolved_value])
                    .output()
                    .map_err(|e| {
                        OsUpdateError::ActivationFailed(format!("Failed to run fw_setenv: {e}"))
                    })?;
                if !output.status.success() {
                    return Err(OsUpdateError::ActivationFailed(format!(
                        "fw_setenv {key} {resolved_value} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
            }
            Ok(())
        }
        SlotAction::Command { command } => {
            if command.is_empty() {
                return Err(OsUpdateError::ActivationFailed(
                    "Empty slot action command".to_string(),
                ));
            }
            let resolved: Vec<String> = command.iter().map(|s| replace_placeholders(s)).collect();
            let output = ProcessCommand::new(&resolved[0])
                .args(&resolved[1..])
                .output()
                .map_err(|e| {
                    OsUpdateError::ActivationFailed(format!(
                        "Failed to run slot action command: {e}"
                    ))
                })?;
            if !output.status.success() {
                return Err(OsUpdateError::ActivationFailed(format!(
                    "Slot action command failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            Ok(())
        }
        SlotAction::MbrSwitch {
            devpath,
            slot_layouts,
        } => {
            let layout = layout.ok_or_else(|| {
                OsUpdateError::ActivationFailed("MBR switch requires layout in bundle".to_string())
            })?;
            let partition_names = slot_layouts.get(slot).ok_or_else(|| {
                OsUpdateError::ActivationFailed(format!("No MBR layout for slot '{slot}'"))
            })?;
            write_mbr_partition_table(devpath, partition_names, layout)
        }
        SlotAction::Efibootmgr { slot_entries } => apply_efibootmgr_action(
            &SystemEfiHost,
            slot_entries,
            EfiBootVariable::BootNext,
            slot,
        ),
    }
}

/// The removable-media loader path, which is where Avocado's ESPs carry their
/// bootloader, so an entry created for a slot boots the same binary the
/// firmware's own fallback would.
#[cfg(target_arch = "x86_64")]
const EFI_REMOVABLE_LOADER: &str = "\\EFI\\BOOT\\BOOTX64.EFI";
#[cfg(target_arch = "aarch64")]
const EFI_REMOVABLE_LOADER: &str = "\\EFI\\BOOT\\BOOTAA64.EFI";
#[cfg(target_arch = "riscv64")]
const EFI_REMOVABLE_LOADER: &str = "\\EFI\\BOOT\\BOOTRISCV64.EFI";
#[cfg(target_arch = "arm")]
const EFI_REMOVABLE_LOADER: &str = "\\EFI\\BOOT\\BOOTARM.EFI";
#[cfg(target_arch = "x86")]
const EFI_REMOVABLE_LOADER: &str = "\\EFI\\BOOT\\BOOTIA32.EFI";

/// A slot's ESP on the disk this system booted from.
#[derive(Debug, Clone, PartialEq)]
struct SlotPartition {
    /// Whole-disk device, e.g. `/dev/sda`.
    disk: String,
    /// GPT partition number.
    number: u32,
    /// Lower-case PARTUUID, as efibootmgr's HD() device path carries it.
    partuuid: String,
}

/// What the efibootmgr slot action needs from the machine. A seam so the
/// NVRAM writes it issues can be asserted without touching real firmware.
trait EfiBootHost {
    /// Run efibootmgr with `args`, returning its stdout.
    fn efibootmgr(&self, args: &[&str]) -> Result<String, OsUpdateError>;
    /// The partition whose GPT name is `label` on the booted disk.
    fn locate_partition(&self, label: &str) -> Result<SlotPartition, OsUpdateError>;
    /// Exclusive hold on the Boot#### variables for one read-modify-write.
    fn lock_nvram(&self) -> Result<NvramLock, OsUpdateError>;
}

/// Lock file under /run/avocado shared with meta-avocado's
/// avocado-efi-slot-entries, which repairs the slot entries at boot. Both
/// list NVRAM and write from that listing, so without one lock an activation
/// racing the repair acts on an entry number the repair is deleting.
const EFI_NVRAM_LOCK_NAME: &str = "efi-nvram.lock";

/// How long to wait for the NVRAM lock before going ahead without it. Holders
/// keep it for a few efibootmgr calls; a holder stuck far longer than that is
/// wedged, and waiting on it would stall a rollback in the initrd.
const EFI_NVRAM_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// An `flock` on the NVRAM lock file, released when dropped or when the
/// process dies.
struct NvramLock(#[allow(dead_code)] fs::File);

impl NvramLock {
    fn acquire_at(path: &Path, timeout: Duration) -> Result<Self, OsUpdateError> {
        // 0600 and no symlink following: anyone who can open the file can
        // flock it, and the directory is under /run.
        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| {
                OsUpdateError::ActivationFailed(format!("cannot open lock {}: {e}", path.display()))
            })?;
        let deadline = Instant::now() + timeout;
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(NvramLock(file));
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EWOULDBLOCK) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Some(libc::EINTR) => {}
                _ => {
                    return Err(OsUpdateError::ActivationFailed(format!(
                        "cannot lock {}: {err}",
                        path.display()
                    )));
                }
            }
        }
    }
}

struct SystemEfiHost;

impl EfiBootHost for SystemEfiHost {
    fn efibootmgr(&self, args: &[&str]) -> Result<String, OsUpdateError> {
        let shown = args.join(" ");
        let output = ProcessCommand::new("efibootmgr")
            .args(args)
            .output()
            .map_err(|e| {
                OsUpdateError::ActivationFailed(format!("Failed to run efibootmgr {shown}: {e}"))
            })?;
        if !output.status.success() {
            return Err(OsUpdateError::ActivationFailed(format!(
                "efibootmgr {shown} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn locate_partition(&self, label: &str) -> Result<SlotPartition, OsUpdateError> {
        // The booted disk comes from the ESP systemd-boot was loaded from, not
        // from /dev/disk/by-partlabel: udev points that single link at
        // whichever disk carrying the label it saw last, which can be a USB
        // stick flashed with any Avocado image.
        let booted = read_loader_device_part_uuid().map_err(|e| {
            OsUpdateError::ActivationFailed(format!("the booted disk is unknown: {e}"))
        })?;
        slot_partition_on_booted_disk(
            Path::new("/sys/class/block"),
            Path::new("/dev"),
            partuuid_source(
                &fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default(),
                &proc_cmdline(),
            ),
            &booted,
            label,
        )
        .map_err(OsUpdateError::ActivationFailed)
    }

    fn lock_nvram(&self) -> Result<NvramLock, OsUpdateError> {
        let dir = run_avocado_dir().map_err(|e| OsUpdateError::ActivationFailed(e.to_string()))?;
        NvramLock::acquire_at(&dir.join(EFI_NVRAM_LOCK_NAME), EFI_NVRAM_LOCK_TIMEOUT)
    }
}

/// Point the firmware at `slot`'s boot entry through `variable`, creating the
/// entry first when NVRAM has none.
///
/// Firmware owns NVRAM and may wipe it (a setup-defaults reset, a CMOS clear),
/// and nothing else re-creates Avocado's entries once the system is running,
/// so an activation that required them to exist would fail on exactly the
/// boards where recovery matters most. The entry label doubles as the GPT
/// name of the slot's ESP, which is how the partition to point it at is found.
///
/// An entry counts only when its device path names that partition. A label
/// alone can belong to a stale entry, or to one for a same-named partition on
/// another disk, and the initrd runs verify/commit/rollback before the boot
/// oneshot has removed those.
///
/// When the partition cannot be found - no LoaderDevicePartUUID, a cloned
/// disk, an unreadable disk - an entry is still matched by label alone, as
/// before, and none is created.
/// Failing instead would turn a rollback in the initrd into a failed image
/// left running, which is worse than the stale-entry risk.
fn apply_efibootmgr_action(
    host: &impl EfiBootHost,
    slot_entries: &HashMap<String, String>,
    variable: EfiBootVariable,
    slot: &str,
) -> Result<(), OsUpdateError> {
    let label = slot_entries.get(slot).ok_or_else(|| {
        OsUpdateError::ActivationFailed(format!("No EFI boot entry label for slot '{slot}'"))
    })?;

    // Also not fatal: a wedged holder must not block a rollback.
    let _lock = host
        .lock_nvram()
        .inspect_err(|e| eprintln!("Warning: editing EFI boot entries unlocked: {e}"))
        .ok();
    let part = host.locate_partition(label);
    let mut listing = host.efibootmgr(&["-v"])?;
    let partuuid = part.as_ref().ok().map(|p| p.partuuid.clone());
    let found = parse_efi_boot_num(&listing, label, partuuid.as_deref());
    let boot_num = match (found, part) {
        (Some(num), Ok(_)) => num,
        (Some(num), Err(e)) => {
            eprintln!("Warning: EFI boot entry '{label}' matched by label only: {e}");
            num
        }
        (None, Ok(part)) => {
            listing = create_efi_boot_entry(host, label, &part)?;
            parse_efi_boot_num(&listing, label, partuuid.as_deref()).ok_or_else(|| {
                OsUpdateError::ActivationFailed(format!(
                    "created EFI boot entry '{label}', but efibootmgr does not list it:\n{listing}"
                ))
            })?
        }
        (None, Err(e)) => return Err(e),
    };

    match variable {
        EfiBootVariable::BootNext => {
            host.efibootmgr(&["-n", &boot_num])?;
        }
        EfiBootVariable::BootOrder => {
            let order = parse_boot_order(&listing);
            let promoted = promoted_boot_order(&order, &boot_num);
            if promoted != order {
                host.efibootmgr(&["-o", &promoted.join(",")])?;
            }
            // BootNext will boot an inactive entry for verification, but the
            // ordinary BootOrder walk skips one whose LOAD_OPTION_ACTIVE bit
            // is clear - so a commit that only reorders can leave the update
            // unable to survive the next reboot on its own.
            if !is_boot_entry_active(&listing, &boot_num) {
                host.efibootmgr(&["-b", &boot_num, "-a"])?;
            }
        }
    }
    Ok(())
}

/// Create the boot entry `label` and return the fresh `efibootmgr -v` listing.
///
/// `-C` creates without touching BootOrder. `-c` would prepend the entry,
/// making an unverified slot the permanent default the moment it is created.
fn create_efi_boot_entry(
    host: &impl EfiBootHost,
    label: &str,
    part: &SlotPartition,
) -> Result<String, OsUpdateError> {
    host.efibootmgr(&[
        "-q",
        "-C",
        "-d",
        &part.disk,
        "-p",
        &part.number.to_string(),
        "-L",
        label,
        "-l",
        EFI_REMOVABLE_LOADER,
    ])?;
    host.efibootmgr(&["-v"])
}

/// Parse efibootmgr -v output for the entry labelled `label` whose HD() device
/// path names the partition `partuuid`, or by label alone when that is `None`.
/// Lines look like: "Boot0001* boot-a\tHD(1,GPT,<uuid>,...)/File(\EFI\BOOT\BOOTX64.EFI)"
/// Returns the 4-digit hex number (e.g. "0001").
fn parse_efi_boot_num(
    efibootmgr_output: &str,
    label: &str,
    partuuid: Option<&str>,
) -> Option<String> {
    let names_partition = |line: &str| match partuuid {
        None => true,
        Some(uuid) => {
            let line = line.to_ascii_lowercase();
            let field = format!(",gpt,{},", uuid.to_ascii_lowercase());
            let last = format!(",gpt,{})", uuid.to_ascii_lowercase());
            line.contains(&field) || line.contains(&last)
        }
    };
    for line in efibootmgr_output.lines() {
        // Match lines like "Boot0001* boot-a" or "Boot0001  boot-a"
        if let Some(rest) = line.strip_prefix("Boot") {
            if rest.len() < 5 {
                continue;
            }
            let num = &rest[..4];
            // Skip the status character (* or space) after the number
            let after_num = &rest[4..];
            let description = after_num
                .trim_start_matches('*')
                .trim_start_matches(' ')
                .trim_start();
            // The description may contain a tab before the device path
            let desc_label = description.split('\t').next().unwrap_or(description).trim();
            if desc_label == label && names_partition(line) {
                return Some(num.to_string());
            }
        }
    }
    None
}

/// The `BootOrder:` line of efibootmgr output, as entry numbers. Empty when
/// the variable is unset.
fn parse_boot_order(efibootmgr_output: &str) -> Vec<String> {
    efibootmgr_output
        .lines()
        .find_map(|line| line.strip_prefix("BootOrder:"))
        .map(|order| {
            order
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `boot_num`'s `LOAD_OPTION_ACTIVE` bit is set in `efibootmgr -v`
/// output. efibootmgr marks the entry line with `*` right after the number
/// when the bit is set, and a plain space when it is clear.
fn is_boot_entry_active(efibootmgr_output: &str, boot_num: &str) -> bool {
    let prefix = format!("Boot{boot_num}");
    efibootmgr_output
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .and_then(|rest| rest.chars().next())
        .is_some_and(|c| c == '*')
}

/// `order` with `boot_num` first and every other entry kept in its place, so
/// the firmware still has the old slot and its own entries to fall back to.
fn promoted_boot_order(order: &[String], boot_num: &str) -> Vec<String> {
    std::iter::once(boot_num.to_string())
        .chain(order.iter().filter(|n| *n != boot_num).cloned())
        .collect()
}

/// `cannot read <path>: <e>`, the error every sysfs read below reports.
fn read_err(path: &Path, e: io::Error) -> String {
    format!("cannot read {}: {e}", path.display())
}

/// Whether a sysfs read failed because the attribute is not there, which is
/// how sysfs says a device is not a partition or not stacked on anything. Any
/// other failure must stay an error: read as absence it would turn the booted
/// partition into an unanchored root, or hide a device from a uniqueness check.
fn is_absent(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Whole-disk name and GPT partition number of the partition device `part`
/// (e.g. `sda2` -> (`sda`, 2)), read from a sysfs block class directory.
/// `<sysblock>/<part>` links into its disk's directory, so `..` is the disk.
/// `None` when `part` is not a partition (a disk, a dm device).
fn partition_location(sysblock: &Path, part: &str) -> Result<Option<(String, u32)>, String> {
    let dir = sysblock.join(part);
    let path = dir.join("partition");
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if is_absent(&e) => return Ok(None),
        Err(e) => return Err(read_err(&path, e)),
    };
    let number = text
        .trim()
        .parse()
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let parent = dir.join("..");
    let disk = fs::canonicalize(&parent)
        .map_err(|e| read_err(&parent, e))?
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} names no disk", parent.display()))?
        .to_string();
    Ok(Some((disk, number)))
}

/// `key`'s value in a uevent file's text.
fn uevent_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

/// `key`'s value in the uevent file of `<sysblock>/<dev>`, which is where the
/// kernel publishes a partition's PARTNAME and (since 6.13) PARTUUID. Decoded
/// lossily: a uevent can carry raw device bytes (an MMC card's MMC_NAME), and
/// the keys looked up here are ASCII either way.
fn uevent_value(dir: &Path, key: &str) -> io::Result<Option<String>> {
    let bytes = fs::read(dir.join("uevent"))?;
    Ok(uevent_field(&String::from_utf8_lossy(&bytes), key).map(str::to_string))
}

/// The entries of `dir` whose uevent `key` satisfies `matches`, sorted.
///
/// An entry with no uevent (a plain file such as `size`, or a directory such
/// as `queue/`) is not a device and is skipped. Any other read failure is an
/// error: reading it as "no such device" would let an unreadable sysfs pass a
/// uniqueness check or hide the partition a label names.
fn devices_where(
    dir: &Path,
    key: &str,
    matches: impl Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| read_err(dir, e))? {
        let entry = entry.map_err(|e| read_err(dir, e))?;
        let value = match uevent_value(&entry.path(), key) {
            Ok(value) => value,
            Err(e) if is_absent(&e) => continue,
            Err(e) => return Err(read_err(&entry.path().join("uevent"), e)),
        };
        if value.as_deref().is_some_and(&matches) {
            if let Ok(name) = entry.file_name().into_string() {
                names.push(name);
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Where partition PARTUUIDs are read from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PartuuidSource {
    Uevent,
    /// The uevent, else the GPT entry covering the partition. `force_gpt` is
    /// the kernel's `gpt` parameter.
    UeventOrGpt {
        force_gpt: bool,
    },
}

/// Partition uevents carry PARTUUID from 6.13 on (758737d86f8a, "block: add
/// partition uuid into uevent as "PARTUUID""). Before that the GPT is read.
fn partuuid_source(osrelease: &str, cmdline: &str) -> PartuuidSource {
    match kernel_version(osrelease) {
        Some(version) if version < (6, 13) => PartuuidSource::UeventOrGpt {
            force_gpt: kernel_forces_gpt(cmdline),
        },
        // Unparseable: uevent only, which never reads a disk.
        _ => PartuuidSource::Uevent,
    }
}

/// (major, minor) of a kernel release such as `6.6.151-yocto-standard`.
fn kernel_version(osrelease: &str) -> Option<(u32, u32)> {
    let number = |s: &str| {
        let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        s[..end].parse().ok()
    };
    let mut parts = osrelease.trim().splitn(3, '.');
    Some((number(parts.next()?)?, number(parts.next()?)?))
}

fn read_sysfs_u64(path: &Path) -> Result<u64, String> {
    fs::read_to_string(path)
        .map_err(|e| read_err(path, e))?
        .trim()
        .parse()
        .map_err(|e| format!("cannot parse {}: {e}", path.display()))
}

/// `part`'s PARTUUID: from its uevent, or with [`PartuuidSource::UeventOrGpt`]
/// from the entry in the disk's GPT, read through `dev`, that the partition
/// was created from. `None` for a device that is not a partition or has no
/// such entry.
fn partition_uuid(
    sysblock: &Path,
    dev: &Path,
    part: &str,
    source: PartuuidSource,
) -> Result<Option<String>, String> {
    let dir = sysblock.join(part);
    match uevent_value(&dir, "PARTUUID") {
        Ok(Some(uuid)) => return Ok(Some(uuid)),
        Ok(None) => {}
        Err(e) if is_absent(&e) => return Ok(None),
        Err(e) => return Err(read_err(&dir.join("uevent"), e)),
    }
    let PartuuidSource::UeventOrGpt { force_gpt } = source else {
        return Ok(None);
    };
    let Some((disk, number)) = partition_location(sysblock, part)? else {
        return Ok(None);
    };
    let sectors = (
        read_sysfs_u64(&dir.join("start"))?,
        read_sysfs_u64(&dir.join("size"))?,
    );
    gpt_entry_uuid(sysblock, dev, &disk, number, sectors, force_gpt)
}

const GPT_HEADER_MIN_SIZE: usize = 92;
const GPT_ENTRY_SIZE: usize = 128;
/// The kernel's cap on a GPT entry array (KMALLOC_MAX_SIZE with 4 KiB pages).
const GPT_MAX_ENTRIES_BYTES: u64 = 4 << 20;

/// Whether `cmdline` carries the kernel's `gpt` parameter (`force_gpt`).
fn kernel_forces_gpt(cmdline: &str) -> bool {
    // __setup() matches by prefix.
    kernel_param_names(cmdline)
        .iter()
        .any(|name| name.starts_with(b"gpt"))
}

/// Parameter names on a kernel command line, split as the kernel's
/// next_arg() splits them, up to the `--` that starts init's arguments.
fn kernel_param_names(cmdline: &str) -> Vec<&[u8]> {
    let is_space = |b: u8| matches!(b, b'\t'..=b'\r' | b' ' | 0xa0);
    let mut rest = cmdline.as_bytes();
    let mut names = Vec::new();
    loop {
        let Some(start) = rest.iter().position(|&b| !is_space(b)) else {
            return names;
        };
        rest = &rest[start..];
        let quoted = rest[0] == b'"';
        let arg = if quoted { &rest[1..] } else { rest };
        let (mut in_quote, mut equals, mut end) = (quoted, 0, 0);
        while end < arg.len() && (in_quote || !is_space(arg[end])) {
            if equals == 0 && arg[end] == b'=' {
                equals = end;
            }
            if arg[end] == b'"' {
                in_quote = !in_quote;
            }
            end += 1;
        }
        let name = match &arg[..end] {
            _ if equals > 0 => &arg[..equals],
            [name @ .., b'"'] if quoted => name,
            name => name,
        };
        if equals == 0 && name == b"--" {
            return names;
        }
        names.push(name);
        rest = arg.get(end + 1..).unwrap_or_default();
    }
}

fn le32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4-byte slice"))
}

fn le64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8-byte slice"))
}

/// The unique GUID of GPT entry `number` (1-based, as the kernel numbers
/// partitions) on `disk`, from the table the kernel's find_valid_gpt() picks.
/// `None` when the disk has no GPT, or the entry is unused or does not span
/// `sectors`, the partition's (start, size) in 512-byte sectors.
fn gpt_entry_uuid(
    sysblock: &Path,
    dev: &Path,
    disk: &str,
    number: u32,
    sectors: (u64, u64),
    force_gpt: bool,
) -> Result<Option<String>, String> {
    let lbs_path = sysblock.join(disk).join("queue/logical_block_size");
    let lbs = read_sysfs_u64(&lbs_path)?;
    if lbs < 512 {
        return Err(format!("{} is {lbs}", lbs_path.display()));
    }
    let path = dev.join(disk);
    let mut file = fs::File::open(&path).map_err(|e| read_err(&path, e))?;
    let blocks = file
        .seek(SeekFrom::End(0))
        .map_err(|e| read_err(&path, e))?
        / lbs;
    let read_at = |offset: u64, len: usize| -> Result<Vec<u8>, String> {
        let mut buf = vec![0; len];
        file.read_exact_at(&mut buf, offset)
            .map_err(|e| read_err(&path, e))?;
        Ok(buf)
    };

    let mbr = read_at(0, 512)?;
    let signed = mbr[510..] == [0x55, 0xaa];
    let records = mbr[446..510].as_chunks::<16>().0;
    let pmbr = signed && records.iter().any(|r| r[4] == 0xee && le32_at(r, 8) == 1);
    let mut entries = None;
    if pmbr || force_gpt {
        entries = gpt_entries(&read_at, &path, 1, lbs, blocks)?;
    }
    if entries.is_none() && force_gpt && blocks > 0 {
        entries = gpt_entries(&read_at, &path, blocks - 1, lbs, blocks)?;
    }
    let Some(entries) = entries else {
        // The MBR parser skips any disk with an 0xEE record, so the kernel
        // found this partition in a table we did not.
        if signed && records.iter().any(|r| r[4] == 0xee) {
            return Err(format!(
                "{} has a GPT protective MBR but no GPT the kernel accepts",
                path.display()
            ));
        }
        return Ok(None);
    };
    // A partition from partx, addpart or blkdevparts= can share a number with
    // an entry it does not cover.
    let ssz = lbs / 512;
    let covers = |e: &[u8]| {
        let (first, last) = (le64_at(e, 32), le64_at(e, 40));
        let size = last.checked_sub(first).and_then(|n| n.checked_add(1));
        first.checked_mul(ssz) == Some(sectors.0)
            && size.and_then(|n| n.checked_mul(ssz)) == Some(sectors.1)
    };
    let entry = (number as usize)
        .checked_sub(1)
        .and_then(|i| entries.as_chunks::<GPT_ENTRY_SIZE>().0.get(i))
        .filter(|e| e[..16].iter().any(|&b| b != 0) && covers(*e));
    Ok(entry.map(|e| {
        let guid: [u8; 16] = e[16..32].try_into().expect("16-byte slice");
        uuid::Uuid::from_bytes_le(guid).to_string()
    }))
}

/// The entry array of the GPT header at `lba` on a disk of `blocks` blocks,
/// or `None` when the kernel's is_gpt_valid() rejects the header or array.
fn gpt_entries(
    read_at: &impl Fn(u64, usize) -> Result<Vec<u8>, String>,
    disk: &Path,
    lba: u64,
    lbs: u64,
    blocks: u64,
) -> Result<Option<Vec<u8>>, String> {
    if lba >= blocks {
        return Ok(None);
    }
    let block = read_at(lba * lbs, lbs as usize)?;
    let (le32, le64) = (|o| le32_at(&block, o), |o| le64_at(&block, o));
    let size = le32(12) as usize;
    if &block[..8] != b"EFI PART" || !(GPT_HEADER_MIN_SIZE..=block.len()).contains(&size) {
        return Ok(None);
    }
    let mut header = block[..size].to_vec();
    header[16..20].fill(0);
    let (first_usable, last_usable) = (le64(40), le64(48));
    if crc32fast::hash(&header) != le32(16)
        || le64(24) != lba
        || first_usable >= blocks
        || last_usable >= blocks
        || last_usable < first_usable
        || le32(84) as usize != GPT_ENTRY_SIZE
    {
        return Ok(None);
    }
    let len = u64::from(le32(80)) * GPT_ENTRY_SIZE as u64;
    if len > GPT_MAX_ENTRIES_BYTES {
        // Skipping it could hide a duplicate PARTUUID on a kernel with a higher cap.
        return Err(format!(
            "the GPT header at LBA {lba} of {} declares a {len}-byte entry array, \
             more than the {GPT_MAX_ENTRIES_BYTES} bytes checked",
            disk.display()
        ));
    }
    let offset = le64(72).checked_mul(lbs);
    let end = offset.and_then(|o| o.checked_add(len));
    let (Some(offset), Some(end)) = (offset, end) else {
        return Ok(None);
    };
    if len == 0 || end > blocks * lbs {
        return Ok(None);
    }
    let entries = read_at(offset, len as usize)?;
    Ok((crc32fast::hash(&entries) == le32(88)).then_some(entries))
}

/// The one partition carrying `partuuid`, read per partition rather than from
/// /dev/disk/by-partuuid, which names only one of several. More than one means
/// a disk flashed from the same image is attached; neither firmware's HD()
/// path nor udev can tell the copies apart, so nothing may be pointed at
/// either.
fn unique_partition_with_partuuid(
    sysblock: &Path,
    dev: &Path,
    source: PartuuidSource,
    partuuid: &str,
) -> Result<String, String> {
    let matches = |u: &str| u.eq_ignore_ascii_case(partuuid);
    if source == PartuuidSource::Uevent {
        return only_one(devices_where(sysblock, "PARTUUID", matches)?, partuuid);
    }
    let mut parts = Vec::new();
    for entry in fs::read_dir(sysblock).map_err(|e| read_err(sysblock, e))? {
        let entry = entry.map_err(|e| read_err(sysblock, e))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if partition_uuid(sysblock, dev, &name, source)?.is_some_and(|u| matches(&u)) {
            parts.push(name);
        }
    }
    parts.sort();
    only_one(parts, partuuid)
}

fn only_one(mut parts: Vec<String>, partuuid: &str) -> Result<String, String> {
    match parts.len() {
        0 => Err(format!("no partition carries PARTUUID {partuuid}")),
        1 => Ok(parts.remove(0)),
        _ => Err(format!(
            "PARTUUID {partuuid} is carried by more than one partition ({}): a disk cloned \
             from this image is attached; detach it",
            parts.join(", ")
        )),
    }
}

/// The partition whose GPT name is `label` on the disk holding the booted ESP
/// `booted_esp`, the way meta-avocado's avocado-efi-slot-entries finds it.
fn slot_partition_on_booted_disk(
    sysblock: &Path,
    dev: &Path,
    source: PartuuidSource,
    booted_esp: &str,
    label: &str,
) -> Result<SlotPartition, String> {
    let esp = unique_partition_with_partuuid(sysblock, dev, source, booted_esp)?;
    let (disk, _) = partition_location(sysblock, &esp)?
        .ok_or_else(|| format!("cannot find the disk holding the booted ESP {esp}"))?;
    let part = partition_on_disk(sysblock, &disk, label)?;
    let partuuid = partition_uuid(sysblock, dev, &part, source)?
        .filter(|u| u.len() == 36)
        .ok_or_else(|| format!("{part} has no PARTUUID"))?
        .to_ascii_lowercase();
    // A second disk carrying just this partition's copy is refused too.
    unique_partition_with_partuuid(sysblock, dev, source, &partuuid)?;
    let (_, number) = partition_location(sysblock, &part)?
        .ok_or_else(|| format!("cannot find the partition number of {part}"))?;
    Ok(SlotPartition {
        disk: format!("/dev/{disk}"),
        number,
        partuuid,
    })
}

/// The partition `/` is mounted from, and the disk holding it.
#[derive(Debug, PartialEq)]
struct BootedPartition {
    part: String,
    disk: String,
}

/// How many stacked device-mapper layers (dm-crypt over dm-verity, say) are
/// followed down from `/` to the partitions underneath.
const MAX_DM_DEPTH: usize = 8;

/// The name of the block device `/` is mounted from, found from its device
/// number through `<sys>/dev/block/MAJ:MIN`. `None` for an anonymous device
/// (an overlay or tmpfs root), which has no entry there.
fn root_block_device(sys: &Path, root_dev: u64) -> Result<Option<String>, String> {
    let link = sys.join("dev/block").join(dev_maj_min(root_dev));
    match fs::canonicalize(&link) {
        Ok(path) => Ok(path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)),
        Err(e) if is_absent(&e) => Ok(None),
        Err(e) => Err(read_err(&link, e)),
    }
}

/// The partition behind `/`. A device-mapper root (dm-verity, dm-crypt) is
/// followed through `slaves/` while it is stacked on exactly one device, so it
/// anchors to the partition it is built on. `None` when `/` is not a partition
/// and does not reduce to one: an overlay or tmpfs root has an anonymous device
/// with no entry there, and a dm device over several devices (a verity hash
/// tree on a partition of its own) names no single booted partition.
///
/// `/` is the evidence because it is what the bootloader actually booted:
/// Tegra's initrd mounts the APP partition straight onto /sysroot. The `var`
/// partition's label is as ambiguous as the slot labels on a board provisioned
/// to two media, and LoaderDevicePartUUID exists only under systemd-boot.
fn booted_partition(sys: &Path, root_dev: u64) -> Result<Option<BootedPartition>, String> {
    let sysblock = sys.join("class/block");
    let Some(mut part) = root_block_device(sys, root_dev)? else {
        return Ok(None);
    };
    for _ in 0..MAX_DM_DEPTH {
        if let Some((disk, _)) = partition_location(&sysblock, &part)? {
            return Ok(Some(BootedPartition { part, disk }));
        }
        let mut below = slaves(&sysblock, &part)?;
        if below.len() != 1 {
            return Ok(None);
        }
        part = below.remove(0);
    }
    Ok(None)
}

/// The devices `dev` is stacked on, from `<sysblock>/<dev>/slaves/`, sorted:
/// none for a disk or partition, several for a dm device spanning more than
/// one.
fn slaves(sysblock: &Path, dev: &str) -> Result<Vec<String>, String> {
    let dir = sysblock.join(dev).join("slaves");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if is_absent(&e) => return Ok(Vec::new()),
        Err(e) => return Err(read_err(&dir, e)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| read_err(&dir, e))?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Every device `/` is built from: its own device and everything stacked
/// beneath it, so a verity root's hash partition counts as much as its data
/// partition. A stack deeper than MAX_DM_DEPTH is an error rather than a
/// partial answer, which could leave a running partition writable.
fn root_stack(sys: &Path, root_dev: u64) -> Result<Vec<String>, String> {
    let sysblock = sys.join("class/block");
    let mut stack: Vec<String> = root_block_device(sys, root_dev)?.into_iter().collect();
    let mut layer = stack.clone();
    for _ in 0..=MAX_DM_DEPTH {
        let mut below = Vec::new();
        for dev in &layer {
            for slave in slaves(&sysblock, dev)? {
                if !stack.contains(&slave) {
                    stack.push(slave.clone());
                    below.push(slave);
                }
            }
        }
        if below.is_empty() {
            return Ok(stack);
        }
        layer = below;
    }
    Err(format!(
        "/ is stacked more than {MAX_DM_DEPTH} device-mapper layers deep; cannot tell which \
         partitions it runs from"
    ))
}

/// The one partition on `disk` whose GPT name is `label`. Zero is an error
/// that names any other disk carrying the label; more than one is refused,
/// since nothing tells the copies apart.
fn partition_on_disk(sysblock: &Path, disk: &str, label: &str) -> Result<String, String> {
    let mut on_disk = devices_where(&sysblock.join(disk), "PARTNAME", |n| n == label)?;
    match on_disk.len() {
        1 => Ok(on_disk.remove(0)),
        0 => {
            let elsewhere = devices_where(sysblock, "PARTNAME", |n| n == label)?;
            let mut err = format!("no partition labeled '{label}' on /dev/{disk}, the booted disk");
            if !elsewhere.is_empty() {
                let names: Vec<String> = elsewhere.iter().map(|p| format!("/dev/{p}")).collect();
                err.push_str(&format!(
                    "; {} on another disk carries it and is not written",
                    names.join(", ")
                ));
            }
            Err(err)
        }
        _ => Err(format!(
            "more than one partition on /dev/{disk} is labeled '{label}' ({}); refusing to pick one",
            on_disk.join(", ")
        )),
    }
}

/// Where a partition label resolves for writing.
#[derive(Debug, PartialEq)]
enum LabelTarget {
    /// The partition device name (under /dev) on the disk `/` was booted from.
    OnBootedDisk(String),
    /// `/` reduces to no partition and the label is unique: /dev/disk/by-partlabel
    /// names the only candidate, as it always has.
    ByPartlabel,
}

/// Resolve `label` against the disk `/` (device `root_dev`) lives on, so a
/// second medium provisioned with the same GPT names is never written. When `/`
/// does not reduce to a partition (see booted_partition) there is no booted
/// disk to anchor to, and the label is accepted only when exactly one partition
/// carries it and that partition is not part of what `/` runs from.
fn resolve_label(sys: &Path, root_dev: u64, label: &str) -> Result<LabelTarget, String> {
    let sysblock = sys.join("class/block");
    let Some(root) = booted_partition(sys, root_dev)? else {
        let mut all = devices_where(&sysblock, "PARTNAME", |n| n == label)?;
        let part = match all.len() {
            1 => all.remove(0),
            0 => {
                return Err(format!(
                    "no partition reports PARTNAME '{label}' in sysfs; cannot verify it is \
                     unique"
                ));
            }
            _ => {
                return Err(format!(
                    "partition label '{label}' is carried by more than one partition ({}) and / \
                     is not a partition, so the booted disk cannot be told apart; detach the \
                     other medium",
                    all.join(", ")
                ));
            }
        };
        if root_stack(sys, root_dev)?.contains(&part) {
            return Err(format!(
                "refusing to write '{label}': /dev/{part} backs the running root filesystem"
            ));
        }
        return Ok(LabelTarget::ByPartlabel);
    };
    let part = partition_on_disk(&sysblock, &root.disk, label)?;
    if part == root.part {
        return Err(format!(
            "refusing to write '{label}': /dev/{part} is the running root filesystem"
        ));
    }
    Ok(LabelTarget::OnBootedDisk(part))
}

/// The device number of the filesystem holding `root`, for anchoring label
/// lookups to the booted disk. This is `st_dev`, the device the filesystem is
/// mounted from; `st_rdev` is only meaningful for a device node and is 0 for a
/// directory, so it would never name a disk.
fn root_device(root: &Path) -> Option<u64> {
    fs::metadata(root).ok().map(|m| m.dev())
}

/// Patch the BLS entry on a boot partition to reference the correct rootfs slot.
/// This is needed for sdboot-ab: the boot.img in the bundle always references rootfs-a,
/// but when written to slot b's boot partition, we need it to point at rootfs-b.
///
/// Mounts the target boot partition (FAT32), replaces root=PARTLABEL=rootfs-{old}
/// with root=PARTLABEL=rootfs-{new} in loader/entries/avocado.conf, then unmounts.
fn patch_bls_entry_for_slot(
    boot_partition_label: &str,
    target_slot: &str,
) -> Result<(), OsUpdateError> {
    let partition_path = resolve_partition(boot_partition_label)?;
    let mount_point = format!("/tmp/avocado-bls-patch-{target_slot}");

    // Create mount point
    fs::create_dir_all(&mount_point).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to create mount point: {e}"))
    })?;

    // Mount the FAT32 partition
    let output = ProcessCommand::new("mount")
        .args([partition_path.to_str().unwrap_or(""), &mount_point])
        .output()
        .map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to mount boot partition: {e}"))
        })?;
    if !output.status.success() {
        let _ = fs::remove_dir(&mount_point);
        return Err(OsUpdateError::ArtifactWriteFailed(format!(
            "mount {} {} failed: {}",
            partition_path.display(),
            mount_point,
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    // Patch the BLS entry
    let bls_path = format!("{mount_point}/loader/entries/avocado.conf");
    let patch_result = (|| -> Result<(), OsUpdateError> {
        let content = fs::read_to_string(&bls_path).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to read BLS entry {bls_path}: {e}"))
        })?;

        // Replace root=PARTLABEL=rootfs-X with root=PARTLABEL=rootfs-{target_slot}
        let patched = content
            .lines()
            .map(|line| {
                if line.starts_with("options ") && line.contains("root=PARTLABEL=rootfs-") {
                    let replacement = format!("root=PARTLABEL=rootfs-{target_slot}");
                    // Simple string replacement since pattern is well-known
                    if let Some(start) = line.find("root=PARTLABEL=rootfs-") {
                        let end = start + "root=PARTLABEL=rootfs-a".len();
                        if end <= line.len() {
                            return format!("{}{}{}", &line[..start], replacement, &line[end..]);
                        }
                    }
                    line.to_string()
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        // Add trailing newline if original had one
        let patched = if content.ends_with('\n') && !patched.ends_with('\n') {
            patched + "\n"
        } else {
            patched
        };

        fs::write(&bls_path, &patched).map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!("Failed to write BLS entry {bls_path}: {e}"))
        })?;

        println!("    Patched BLS entry: root=PARTLABEL=rootfs-{target_slot}");
        Ok(())
    })();

    // Always unmount, even if patching failed
    let umount_output = ProcessCommand::new("umount").arg(&mount_point).output();
    let _ = fs::remove_dir(&mount_point);

    if let Err(e) = umount_output {
        eprintln!("Warning: failed to unmount {mount_point}: {e}");
    }

    patch_result
}

/// Check if this update strategy requires BLS entry patching and do it if so.
/// Called after all artifacts are written, before slot activation.
fn maybe_patch_bls_entries(
    update: &UpdateConfig,
    inactive_slot: &str,
) -> Result<(), OsUpdateError> {
    if update.strategy != "sdboot-ab" {
        return Ok(());
    }

    // Find the boot artifact's target partition for the inactive slot
    for artifact in &update.artifacts {
        if artifact.name == "boot" {
            if let Some(target) = artifact.slot_targets.get(inactive_slot) {
                // BLS patching rewrites root=PARTLABEL= in a loader/entries/*.conf
                // and needs a real boot PARTITION label. A `file:` target is a
                // UKI (cmdline embedded, no .conf to patch) and `skip` isn't on
                // this medium; passing either to resolve_partition would fail the
                // update after the file was already written.
                let p = &target.partition;
                if !has_bls_entry(p) {
                    println!("    Boot target {p}: no BLS entry to patch, skipping");
                    continue;
                }
                println!("    Patching BLS entry on partition: {p}");
                patch_bls_entry_for_slot(p, inactive_slot)?;
            }
        }
    }

    Ok(())
}

/// Whether a boot artifact's target is a partition with a BLS entry to patch.
fn has_bls_entry(partition: &str) -> bool {
    partition != "skip" && !partition.starts_with("file:")
}

pub(crate) fn parse_os_release_field<'a>(contents: &'a str, field: &str) -> Option<&'a str> {
    let prefix = format!("{field}=");
    for line in contents.lines() {
        if let Some(value) = line.strip_prefix(&prefix) {
            let value = value.trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

// --- Streaming update support ---

/// A writer that computes SHA256 inline as data is written through it.
struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    /// Consume the writer, returning the inner writer, hex-encoded SHA256, and total bytes written.
    fn finalize(self) -> (W, String, u64) {
        let hash = format!("{:x}", self.hasher.finalize());
        (self.inner, hash, self.bytes_written)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Stream data from a reader directly to a GPT partition, verifying SHA256 inline.
fn stream_to_partition(
    source: &mut impl Read,
    partition: &Path,
    expected_sha256: &str,
    artifact_name: &str,
    options: &ApplyOptions,
) -> Result<(), OsUpdateError> {
    let dest = fs::OpenOptions::new()
        .write(true)
        .open(partition)
        .map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to open partition {} for {artifact_name}: {e}",
                partition.display()
            ))
        })?;

    let buf_writer = BufWriter::with_capacity(4 * 1024 * 1024, dest);
    let mut hashing_writer = HashingWriter::new(buf_writer);

    io::copy(source, &mut hashing_writer).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to stream {artifact_name} to {}: {e}",
            partition.display()
        ))
    })?;

    let (buf_writer, actual_hash, written) = hashing_writer.finalize();
    let dest = buf_writer.into_inner().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to flush {artifact_name}: {e}"))
    })?;
    dest.sync_all().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to sync {artifact_name}: {e}"))
    })?;

    if actual_hash != expected_sha256 {
        return Err(OsUpdateError::Sha256Mismatch {
            artifact: artifact_name.to_string(),
            expected: expected_sha256.to_string(),
            actual: actual_hash,
        });
    }

    // Read back exactly the bytes streamed: the declared artifact size is not
    // authenticated and plays no part.
    flush_and_read_back(
        &dest,
        partition,
        0,
        written,
        expected_sha256,
        artifact_name,
        options,
    )
}

/// Stream data from a reader directly to a device at a byte offset (MBR), verifying SHA256 inline.
fn stream_to_device_at_offset(
    source: &mut impl Read,
    devpath: &str,
    byte_offset: u64,
    expected_sha256: &str,
    artifact_name: &str,
    options: &ApplyOptions,
) -> Result<(), OsUpdateError> {
    let mut dest = fs::OpenOptions::new()
        .write(true)
        .open(devpath)
        .map_err(|e| {
            OsUpdateError::ArtifactWriteFailed(format!(
                "Failed to open device {devpath} for {artifact_name}: {e}"
            ))
        })?;

    dest.seek(SeekFrom::Start(byte_offset)).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to seek to offset {byte_offset} on {devpath} for {artifact_name}: {e}"
        ))
    })?;

    let buf_writer = BufWriter::with_capacity(4 * 1024 * 1024, &mut dest);
    let mut hashing_writer = HashingWriter::new(buf_writer);

    io::copy(source, &mut hashing_writer).map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!(
            "Failed to stream {artifact_name} to {devpath}@{byte_offset}: {e}"
        ))
    })?;

    let (buf_writer, actual_hash, written) = hashing_writer.finalize();
    let dest = buf_writer.into_inner().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to flush {artifact_name}: {e}"))
    })?;
    dest.sync_all().map_err(|e| {
        OsUpdateError::ArtifactWriteFailed(format!("Failed to sync {artifact_name}: {e}"))
    })?;

    if actual_hash != expected_sha256 {
        return Err(OsUpdateError::Sha256Mismatch {
            artifact: artifact_name.to_string(),
            expected: expected_sha256.to_string(),
            actual: actual_hash,
        });
    }

    // Read back exactly the bytes streamed: the declared artifact size is not
    // authenticated and plays no part.
    flush_and_read_back(
        dest,
        Path::new(devpath),
        byte_offset,
        written,
        expected_sha256,
        artifact_name,
        options,
    )
}

/// What the signed `targets` entry for a streamed `.aos` says the whole body
/// is: its length and lowercase-hex sha256. The streamed bytes are checked
/// against it before any slot action runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamExpectation {
    pub sha256: String,
    pub length: u64,
    /// The sha256 of the bundle's `bundle.json`, from the signed manifest.
    /// Streaming refuses to start without it: the whole-body check above only
    /// completes at the end of the stream, after the writes.
    pub bundle_json_sha256: Option<String>,
}

/// Length and sha256 of every byte taken from a [`DigestReader`]'s source.
struct StreamDigest {
    hasher: Sha256,
    length: u64,
}

/// A reader that counts and hashes what passes through it. The tar archive
/// consumes the reader, so the running totals live behind a shared handle the
/// caller keeps.
struct DigestReader<R> {
    inner: R,
    digest: std::rc::Rc<std::cell::RefCell<StreamDigest>>,
}

impl<R: Read> DigestReader<R> {
    fn new(inner: R) -> (Self, std::rc::Rc<std::cell::RefCell<StreamDigest>>) {
        let digest = std::rc::Rc::new(std::cell::RefCell::new(StreamDigest {
            hasher: Sha256::new(),
            length: 0,
        }));
        (
            Self {
                inner,
                digest: digest.clone(),
            },
            digest,
        )
    }
}

impl<R: Read> Read for DigestReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let mut digest = self.digest.borrow_mut();
        digest.hasher.update(&buf[..n]);
        digest.length += n as u64;
        Ok(n)
    }
}

/// Apply an OS update by streaming an .aos bundle directly from a reader to partitions.
///
/// Instead of downloading the full .aos to disk and extracting, this function processes
/// the tar.zst stream entry-by-entry: parses bundle.json (first entry), then streams
/// each artifact directly to its target partition while computing SHA256 inline.
///
/// This mode is not resumable — if interrupted, the entire stream must be restarted.
/// The A/B slot design ensures safety: writes target the inactive partition, and slot
/// activation only happens after all artifacts are verified.
///
/// Returns `Ok(true)` if the update was applied and a reboot is needed,
/// or `Ok(false)` if the OS was already at the target version (skipped).
pub fn apply_os_update_streaming<R: Read>(
    reader: R,
    base_dir: &Path,
    verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
    expected: &StreamExpectation,
) -> Result<bool, OsUpdateError> {
    apply_os_update_streaming_with(
        reader,
        base_dir,
        verbose,
        target,
        expected,
        &ApplyOptions::default(),
    )
}

/// [`apply_os_update_streaming`] with explicit [`ApplyOptions`].
pub fn apply_os_update_streaming_with<R: Read>(
    reader: R,
    base_dir: &Path,
    verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
    expected: &StreamExpectation,
    options: &ApplyOptions,
) -> Result<bool, OsUpdateError> {
    apply_os_update_streaming_in(
        &running_host(),
        reader,
        base_dir,
        verbose,
        target,
        expected,
        options,
    )
}

fn apply_os_update_streaming_in<R: Read>(
    host: &BlockHost,
    reader: R,
    base_dir: &Path,
    _verbose: bool,
    target: Option<&crate::manifest::OsBundleRef>,
    expected: &StreamExpectation,
    options: &ApplyOptions,
) -> Result<bool, OsUpdateError> {
    #[cfg(test)]
    LAST_APPLY_OPTIONS.with(|o| o.set(Some(*options)));
    // Refuse before reading a byte, during a health trial too.
    ensure_no_pending_update(base_dir)?;

    // Refuse before reading a byte: without the signed digest nothing in the
    // bundle's bundle.json can be trusted, whatever the rest of the stream says.
    let expected_bundle_json = expected.bundle_json_sha256.as_deref().ok_or_else(|| {
        OsUpdateError::UpdateFailed(
            "stream_os_to_partition needs the runtime manifest to record bundle_json_sha256, \
             and this one does not; disable stream_os_to_partition, or rebuild the runtime \
             with a current avocado-cli"
                .to_string(),
        )
    })?;

    // Build streaming pipeline: reader → digest → zstd decoder → tar archive.
    // The source is capped one byte past the signed length: a longer body is
    // refused by the length check below, and an endless one cannot hold the
    // update lock open.
    let reader = reader.take(expected.length.saturating_add(1));
    let (reader, stream_digest) = DigestReader::new(reader);
    let decoder = zstd::stream::Decoder::new(BufReader::new(reader)).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to create zstd decoder: {e}"))
    })?;
    let mut archive = tar::Archive::new(decoder);
    let mut entries = archive
        .entries()
        .map_err(|e| OsUpdateError::ExtractionFailed(format!("Failed to read tar entries: {e}")))?;

    // 1. First entry must be bundle.json
    let first_entry = entries.next().ok_or_else(|| {
        OsUpdateError::ExtractionFailed("Empty archive — no bundle.json found".to_string())
    })?;
    let mut first_entry = first_entry.map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to read first tar entry: {e}"))
    })?;

    let first_path = first_entry
        .path()
        .map_err(|e| {
            OsUpdateError::ExtractionFailed(format!("Failed to read tar entry path: {e}"))
        })?
        .to_path_buf();
    if first_path != Path::new("bundle.json") {
        return Err(OsUpdateError::ExtractionFailed(format!(
            "Expected bundle.json as first archive entry, got: {}",
            first_path.display()
        )));
    }

    // bundle.json is a small manifest. Reading it is capped because the tar
    // header's size is not authenticated yet; a larger file cannot match the
    // signed digest and is refused below.
    const MAX_BUNDLE_JSON_BYTES: u64 = 16 * 1024 * 1024;
    let mut bundle_bytes = Vec::new();
    (&mut first_entry)
        .take(MAX_BUNDLE_JSON_BYTES)
        .read_to_end(&mut bundle_bytes)
        .map_err(|e| {
            OsUpdateError::ExtractionFailed(format!("Failed to read bundle.json from stream: {e}"))
        })?;

    // bundle.json supplies the partitions written and the commands run as root,
    // and the whole-body check below only completes after the writes, so it is
    // authenticated by the signed manifest's digest before it is parsed or acted on.
    let actual_bundle_json = format!("{:x}", Sha256::digest(&bundle_bytes));
    if !actual_bundle_json.eq_ignore_ascii_case(expected_bundle_json) {
        return Err(OsUpdateError::UpdateFailed(format!(
            "bundle.json does not match the signed bundle_json_sha256: expected \
             {expected_bundle_json}, got {actual_bundle_json}; refusing to apply the bundle"
        )));
    }
    let bundle_content = String::from_utf8(bundle_bytes).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("bundle.json is not valid UTF-8: {e}"))
    })?;

    let bundle: OsBundle = serde_json::from_str(&bundle_content).map_err(|e| {
        OsUpdateError::ExtractionFailed(format!("Failed to parse bundle.json: {e}"))
    })?;

    println!(
        "    Bundle: platform={}, arch={}, os_build_id={}",
        bundle.platform, bundle.architecture, bundle.os_build_id
    );

    // 2. Check if OS is already at the target version. Same rule as the staged
    // path and as os_bundle_satisfied: a matching rootfs is only half of it, or
    // an initramfs-only bundle streams in and is thrown away here.
    if let Some(ref verify) = bundle.verify {
        let rootfs_matches = verify_os_release(verify).unwrap_or(false);
        if write_can_be_skipped(
            rootfs_matches,
            bundle.initramfs_build_id.as_deref(),
            active_manifest(base_dir).as_ref(),
            target,
        ) {
            println!(
                "  OS already up to date ({}={}), skipping write",
                verify.field, verify.expected
            );
            return Ok(false);
        }
        if rootfs_matches {
            println!(
                "  Rootfs already at {}={}, but the initramfs differs — writing the bundle",
                verify.field, verify.expected
            );
        }
    }

    let update = bundle
        .update
        .as_ref()
        .ok_or_else(|| OsUpdateError::UpdateFailed("Bundle has no update section".to_string()))?;

    // Refuse a bad health gate before anything is written: once the marker
    // exists the next boot acts on it.
    check_health_keys(&bundle_content)?;
    if let Some(health) = &update.health {
        validate_health(health)?;
    }

    // 3. Detect current/inactive slot
    let current_slot = detect_current_slot(&update.slot_detection)?;
    let inactive_slot = determine_inactive_slot(&current_slot, &update.strategy)?;

    println!("    Current slot: {current_slot}, inactive slot: {inactive_slot}");

    let targets = resolve_slot_targets(host, update, &inactive_slot, bundle.layout.as_ref())?;

    // Write the pending-update marker BEFORE streaming any artifact, for the
    // same reason as the staged path: on a sorting loader the `file:` write is
    // the activation, so a marker written after the loop leaves a window where a
    // failure activates an unverified OS with no breadcrumb to roll back.
    let pending = PendingUpdate {
        os_build_id: bundle.os_build_id.clone(),
        initramfs_build_id: bundle.initramfs_build_id.clone(),
        verify: bundle.verify.clone(),
        verify_initramfs: bundle.verify_initramfs.clone(),
        rollback: update.rollback.clone(),
        commit: update.commit.clone(),
        previous_slot: current_slot.clone(),
        new_slot: Some(inactive_slot.clone()),
        layout: bundle.layout.clone(),
        runtime_id: None,
        format_version: 2,
        phase: Phase::Writing,
        health: update.health.clone(),
        previous_runtime_id: None,
        update_id: Some(uuid::Uuid::new_v4().to_string()),
        deployment_id: None,
        reject_reason: None,
        promoted_runtime_id: None,
        applied_boot_id: None,
        reboot_deferred: false,
        kind: UpdateKind::Os,
    };
    write_pending_update(&pending, base_dir)?;

    // 4. Build lookup: archive path → artifact metadata and its resolved target
    let artifact_map: HashMap<&str, (&Artifact, &WriteTarget)> = update
        .artifacts
        .iter()
        .zip(&targets)
        .map(|(a, t)| (a.file.as_str(), (a, t)))
        .collect();

    let deferred = stream_artifacts(
        entries,
        &artifact_map,
        &update.artifacts,
        &inactive_slot,
        base_dir,
        options,
    )?;

    // 7. Authenticate the whole body against the signed targets entry. The
    // activate, rollback and commit actions run as root, so the boot entries
    // are not patched and the slot is not activated until the stream has been
    // read to its end and matched. The partitions and the pending marker are
    // already written by now; the bundle.json digest checked at the start is
    // what protects those writes. Everything the tar reader left unread is
    // drained here (the end of the zstd frame, bytes appended after it); each
    // of them passes through the DigestReader.
    let drained = io::copy(&mut archive.into_inner().finish(), &mut io::sink());
    let (actual_length, actual_sha256) = {
        let digest = stream_digest.borrow();
        (
            digest.length,
            format!("{:x}", digest.hasher.clone().finalize()),
        )
    };
    let mismatch = if actual_length != expected.length {
        Some("length")
    } else if !actual_sha256.eq_ignore_ascii_case(&expected.sha256) {
        Some("sha256")
    } else {
        None
    };
    // An unreadable tail is unauthenticated for the same reason a wrong one is.
    if drained.is_err() || mismatch.is_some() {
        // No activating write has happened yet (boot entries are held back
        // until this check), so the activate actions have not run and dropping
        // the marker leaves nothing to undo.
        let _ = clear_pending_update_at(&base_dir.join(PENDING_UPDATE_FILENAME));
        let outcome = match (&drained, mismatch) {
            (Err(e), _) => format!("the end of the stream could not be read: {e}"),
            (Ok(_), what) => format!(
                "{} differs: expected length {} sha256 {}, got length {actual_length} sha256 {actual_sha256}",
                what.unwrap_or_default(),
                expected.length,
                expected.sha256,
            ),
        };
        return Err(OsUpdateError::UpdateFailed(format!(
            "streamed OS bundle does not match the signed targets entry: {outcome}"
        )));
    }

    // The body is authentic: write the held-back boot entries. Doing it last
    // makes sdboot-ab activate after the check like the pointer loaders. The
    // boot entry write is the activation there, so the marker says so first,
    // and a write that fails after that is rolled back at once.
    let mut promoted = false;
    for (spool, label, rel_path, name) in &deferred {
        if !promoted {
            promote_marker_phase(base_dir, Phase::Activated)?;
            promoted = true;
        }
        if let Err(e) = write_to_fs_file(&spool.0, label, rel_path, name) {
            let tail = reject_unauthenticated_slot(
                &pending,
                base_dir,
                &format!("boot entry write failed after activation: {e}"),
            );
            return Err(OsUpdateError::UpdateFailed(format!("{e}{tail}")));
        }
    }

    // The stream is authenticated; no write activated the boot, so the marker
    // says so before the BLS patch and the activate actions.
    if !promoted {
        promote_marker_phase(base_dir, Phase::Activated)?;
    }

    // 8. Patch BLS entries if needed (sdboot-ab: fix rootfs PARTLABEL in boot partition)
    maybe_patch_bls_entries(update, &inactive_slot)?;

    // 9. Activate the new slot. The marker is already on disk (written before
    // the stream loop above).
    println!("    Activating slot: {inactive_slot}");
    activate_slot(
        update,
        &current_slot,
        &inactive_slot,
        bundle.layout.as_ref(),
        &base_dir.join(PENDING_UPDATE_FILENAME),
    )?;

    println!(
        "  OS update streamed to partitions (build_id: {}). Reboot required.",
        bundle.os_build_id
    );

    Ok(true)
}

/// A boot entry spooled during the stream and written only once the whole
/// body is authenticated: the spool file, the partition label, the path in
/// it, and the artifact name.
type DeferredWrite<'b> = (SpoolFile, &'b str, &'b str, &'b str);

/// Stream every remaining archive entry to its target and check that every
/// artifact arrived. Boot entries (`file:` targets) are only spooled and
/// verified here; they come back to be written after the whole-body check.
fn stream_artifacts<'a, 'b, R: Read + 'a>(
    entries: impl Iterator<Item = io::Result<tar::Entry<'a, R>>>,
    artifact_map: &HashMap<&'b str, (&'b Artifact, &'b WriteTarget)>,
    artifacts: &[Artifact],
    inactive_slot: &str,
    base_dir: &Path,
    options: &ApplyOptions,
) -> Result<Vec<DeferredWrite<'b>>, OsUpdateError> {
    let mut seen = std::collections::HashSet::new();
    // Boot entry writes held back until the whole body is authenticated.
    let mut deferred: Vec<DeferredWrite<'b>> = Vec::new();
    // 5. Process remaining tar entries — stream each artifact to its partition
    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| {
            OsUpdateError::ExtractionFailed(format!("Failed to read tar entry: {e}"))
        })?;

        let entry_path = entry
            .path()
            .map_err(|e| {
                OsUpdateError::ExtractionFailed(format!("Failed to read tar entry path: {e}"))
            })?
            .to_path_buf();

        let entry_path_str = entry_path.to_string_lossy().to_string();

        // Skip entries that aren't in the artifact list (e.g. directories)
        let (artifact, write_target) = match artifact_map.get(entry_path_str.as_str()) {
            Some(&found) => found,
            None => continue,
        };

        // A bundle artifact name is a plain token, not a path. Spool files are
        // named by UUID rather than by this name, so it no longer reaches the
        // filesystem, but reject a pathological name up front regardless: the
        // bundle is TUF-signed, so this is belt-and-suspenders.
        if !is_single_path_component(&artifact.name) {
            return Err(OsUpdateError::ArtifactWriteFailed(format!(
                "artifact name '{}' must be a single name, not a path",
                artifact.name
            )));
        }

        let target = slot_target(artifact, inactive_slot)?;

        println!(
            "    Streaming {} -> partition {}",
            artifact.name, target.partition
        );
        // No promotion here: a boot entry is spooled now and written only
        // after the whole-body check, where the marker is promoted first.

        match write_target {
            WriteTarget::Partition(partition_path) => {
                stream_to_partition(
                    &mut entry,
                    partition_path,
                    &artifact.sha256,
                    &artifact.name,
                    options,
                )?;
            }
            WriteTarget::Offset {
                device,
                byte_offset,
            } => {
                stream_to_device_at_offset(
                    &mut entry,
                    device,
                    *byte_offset,
                    &artifact.sha256,
                    &artifact.name,
                    options,
                )?;
            }
            WriteTarget::EmmcBoot(dev) => {
                // A few MiB and it needs read-back verification: spool to a
                // file and take the staged path.
                let tmp = os_update_spool_dir(base_dir)?
                    .join(format!("spool-{}.emmc-boot", uuid::Uuid::new_v4()));
                let spooled = (|| -> Result<(), OsUpdateError> {
                    let mut out = fs::File::create_new(&tmp).map_err(|e| {
                        OsUpdateError::ArtifactWriteFailed(format!(
                            "spool file {}: {e}",
                            tmp.display()
                        ))
                    })?;
                    io::copy(&mut entry, &mut out).map_err(|e| {
                        OsUpdateError::ArtifactWriteFailed(format!(
                            "spooling {}: {e}",
                            artifact.name
                        ))
                    })?;
                    verify_sha256(&tmp, &artifact.sha256, &artifact.name)?;
                    write_to_emmc_boot(&tmp, dev, &artifact.name)
                })();
                let _ = fs::remove_file(&tmp);
                spooled?;
            }
            WriteTarget::FsFile { label, rel_path } => {
                // Same reason as the eMMC boot arm: the write is a rename over
                // a live boot entry and is read back afterwards, so it needs a
                // whole file on disk with a verified digest before it starts.
                // On a sorting loader (sdboot-ab) the write is also the
                // activation, so it waits in `deferred` until the whole body
                // has been authenticated (step 7). The guard removes the spool
                // file on every way out of this function.
                let tmp = SpoolFile(
                    os_update_spool_dir(base_dir)?
                        .join(format!("spool-{}.fsfile", uuid::Uuid::new_v4())),
                );
                let mut out = fs::File::create_new(&tmp.0).map_err(|e| {
                    OsUpdateError::ArtifactWriteFailed(format!(
                        "spool file {}: {e}",
                        tmp.0.display()
                    ))
                })?;
                io::copy(&mut entry, &mut out).map_err(|e| {
                    OsUpdateError::ArtifactWriteFailed(format!("spooling {}: {e}", artifact.name))
                })?;
                verify_sha256(&tmp.0, &artifact.sha256, &artifact.name)?;
                deferred.push((
                    tmp,
                    label.as_str(),
                    rel_path.as_str(),
                    artifact.name.as_str(),
                ));
            }
            WriteTarget::NotOnThisMedium(reason) => {
                println!(
                    "    Skipping {} ({}): {reason}",
                    artifact.name, target.partition
                );
                // Drain the entry so the archive stream stays in sync.
                io::copy(&mut entry, &mut io::sink()).map_err(|e| {
                    OsUpdateError::ArtifactWriteFailed(format!("skipping {}: {e}", artifact.name))
                })?;
            }
        }

        seen.insert(entry_path_str);
    }

    // 6. Verify all expected artifacts were seen
    for artifact in artifacts {
        if !seen.contains(artifact.file.as_str()) {
            return Err(OsUpdateError::UpdateFailed(format!(
                "Artifact '{}' ({}) missing from bundle archive",
                artifact.name, artifact.file
            )));
        }
    }
    Ok(deferred)
}

/// Whether the running system already satisfies a manifest's OS bundle, so it
/// need not be downloaded or applied. Three necessary conditions: the rootfs is
/// checked against the running os-release, the initramfs against the currently
/// active runtime's record (because the running system keeps no trace of its
/// initramfs id), and the bundle as a whole against the hash the active runtime
/// recorded. Unknown ids count as "not satisfied" for the rootfs (an OS rollback
/// must be repaired) and as "no difference" for the initramfs (never reboot on a
/// guess); see [`active_bundle_matches`] for which way the third one goes.
pub fn os_bundle_satisfied(os_bundle: &crate::manifest::OsBundleRef, base_dir: &Path) -> bool {
    os_bundle_satisfied_on(os_bundle, base_dir, &proc_cmdline())
}

fn os_bundle_satisfied_on(
    os_bundle: &crate::manifest::OsBundleRef,
    base_dir: &Path,
    cmdline: &str,
) -> bool {
    if is_direct_boot(cmdline) {
        return true;
    }
    let active = active_manifest(base_dir);
    let rootfs_matches = os_bundle.os_build_id.as_ref().is_some_and(|expected| {
        verify_os_release(&VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "AVOCADO_OS_BUILD_ID".to_string(),
            expected: expected.clone(),
        })
        .unwrap_or(false)
    });
    rootfs_matches
        && !initramfs_differs_from_active(os_bundle, active.as_ref())
        && active_bundle_matches(os_bundle, active.as_ref())
}

/// A direct-boot guest (a VM started from a host-supplied kernel and disk, such
/// as an avocado-vm agent VM) has no A/B slots and no bootloader state; its
/// host replaces the kernel, initramfs and rootfs. The launcher says so with
/// `avocado.boot=direct` on the kernel command line, and avocadoctl then never
/// writes or reboots for an OS bundle: there is nowhere to write it.
fn is_direct_boot(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|arg| arg == "avocado.boot=direct")
}

fn proc_cmdline() -> String {
    fs::read_to_string("/proc/cmdline").unwrap_or_default()
}

/// Whether this host is a direct-boot guest (see [`is_direct_boot`]).
pub fn is_direct_boot_host() -> bool {
    is_direct_boot(&proc_cmdline())
}

/// On a direct-boot guest, why a runtime cannot be deployed: it was built for
/// an OS other than the one the host supplies. avocadoctl cannot change that
/// OS, and activating the runtime anyway only lets the merge-time fallback
/// switch back to a runtime matching the running OS, a deploy that reports
/// success and silently did not happen. `None` when the host is not
/// direct-boot or either build id is unknown.
pub fn direct_boot_os_mismatch(os_bundle: &crate::manifest::OsBundleRef) -> Option<String> {
    let running = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|c| parse_os_release_field(&c, "AVOCADO_OS_BUILD_ID").map(str::to_string));
    direct_boot_os_mismatch_on(os_bundle, &proc_cmdline(), running.as_deref())
}

fn direct_boot_os_mismatch_on(
    os_bundle: &crate::manifest::OsBundleRef,
    cmdline: &str,
    running: Option<&str>,
) -> Option<String> {
    if !is_direct_boot(cmdline) {
        return None;
    }
    let (want, have) = (os_bundle.os_build_id.as_deref()?, running?);
    (want != have).then(|| {
        format!(
            "this runtime was built for AVOCADO_OS_BUILD_ID={want}, but this direct-boot guest \
             runs {have} and its host manages the OS; update the guest's OS image or rebuild \
             the runtime against it"
        )
    })
}

/// Whether the active runtime recorded the same OS bundle, compared by the
/// bundle's own content hash.
///
/// The two build ids above are proxies for the bundle's payload, and they cover
/// exactly two of its artifacts. A bundle artifact that is neither the rootfs
/// nor the initramfs changes the bundle without moving either id, so both
/// proxies report "satisfied" over a bundle the device has never written:
///
///   - the device tree. On a UKI platform it is a section of the UKI; on a FIT
///     or boot-partition platform it is a file in the boot image (imx8mp-evk's
///     `boot` FAT carries `imx8mp-evk.dtb` beside `Image` and the initramfs).
///     Neither location is the rootfs.
///   - the kernel command line, the bootloader and its configuration, and
///     anything else a platform packs into its boot artifact.
///
/// A kernel bump escapes this only by accident: it also moves the modules in
/// the rootfs, so `AVOCADO_OS_BUILD_ID` changes and the rootfs proxy catches it.
/// A device-tree-only change has no such side effect and was undeliverable over
/// OTA on every platform until this check existed -- the bundle was built
/// correctly, carried the new artifact, and was skipped before anything read it.
///
/// `sha256` is mandatory on `OsBundleRef` and written unconditionally by the
/// build, so the only unknown is an active runtime with no `os_bundle` at all.
/// That counts as differing, following the rootfs rule rather than the
/// initramfs one: a missing initramfs id means an initrd older than the
/// publisher, a fleet-wide capability gap where a reboot would be a guess,
/// while a runtime that recorded no bundle simply cannot vouch for what is on
/// the boot slot. The cost is one apply of identical content, once, on a device
/// whose active runtime predates this.
fn active_bundle_matches(
    target: &crate::manifest::OsBundleRef,
    active: Option<&crate::manifest::RuntimeManifest>,
) -> bool {
    active
        .and_then(|m| m.os_bundle.as_ref())
        .is_some_and(|b| b.sha256 == target.sha256)
}

/// Where the initrd publishes the build id of the initramfs that is actually
/// running (`avocado-initramfs-id` in meta-avocado). `/run` is created by the
/// initrd and carried across switch-root, so this describes THIS boot: unlike a
/// persisted stamp it cannot survive into a boot it does not describe, which
/// matters after an A/B rollback.
const RUNNING_INITRAMFS_ID_PATH: &str = "/run/avocado/initramfs-build-id";

/// The running initramfs's build id, or `None` on an initramfs from before the
/// publisher existed.
fn running_initramfs_build_id() -> Option<String> {
    read_initramfs_id_file(Path::new(RUNNING_INITRAMFS_ID_PATH))
}

fn read_initramfs_id_file(path: &Path) -> Option<String> {
    let id = fs::read_to_string(path).ok()?.trim().to_string();
    // An empty file is "the initrd had nothing to publish", not an id that
    // happens to be empty - it must not compare equal to anything.
    (!id.is_empty()).then_some(id)
}

/// Whether writing a bundle can be skipped because the running OS already is it.
///
/// The rootfs matching is only half the question. An initramfs-only change ships
/// the same rootfs and a different initramfs, so a rootfs-only skip here writes
/// nothing while every caller upstream has already decided the bundle must be
/// applied - the runtime then goes active over an initramfs that was never
/// written. Same rule as [`os_bundle_satisfied`], which is what the callers use.
///
/// `target` is the manifest's record of the bundle being written, and when it is
/// present it settles the question: the caller reached
/// [`os_bundle_satisfied`] first and is only here because that said to apply.
/// Re-deriving the decision from `bundle.json` alone gets strictly less
/// information -- a bundle cannot carry its own hash, so the two build ids are
/// all this sees -- and a device-tree-only change moves neither, so this skipped
/// the write, returned `Ok(false)`, and left the caller to activate a runtime
/// over an ESP that was never touched. The bundle downloaded, the gate upstream
/// passed, and nothing was written. Only when `target` is `None` -- no caller
/// does that today, but the function is public -- do the two ids stand alone.
fn write_can_be_skipped(
    rootfs_matches: bool,
    target_initramfs_id: Option<&str>,
    active: Option<&crate::manifest::RuntimeManifest>,
    target: Option<&crate::manifest::OsBundleRef>,
) -> bool {
    rootfs_matches
        && !initramfs_id_differs_from_active(target_initramfs_id, active)
        && target.is_none_or(|t| active_bundle_matches(t, active))
}

/// [`initramfs_differs_from_active`] for a target known only by its initramfs
/// id - an on-disk bundle carries one but is not a manifest `OsBundleRef`.
fn initramfs_id_differs_from_active(
    target_id: Option<&str>,
    active: Option<&crate::manifest::RuntimeManifest>,
) -> bool {
    initramfs_id_differs_from_running(target_id, active, running_initramfs_build_id().as_deref())
}

/// [`initramfs_id_differs_from_active`] with the running id passed in.
///
/// `running` is what the initrd published for this boot and is authoritative
/// when present: it describes the initramfs in memory, where the active manifest
/// only records what some earlier update intended to install. Without it the
/// comparison falls back to the manifest, where an unknown id still counts as
/// "no difference" - a device whose initramfs predates the publisher must not be
/// pushed into a reboot on a guess.
fn initramfs_id_differs_from_running(
    target_id: Option<&str>,
    active: Option<&crate::manifest::RuntimeManifest>,
    running: Option<&str>,
) -> bool {
    let Some(target_id) = target_id else {
        return false;
    };
    if let Some(running_id) = running {
        return running_id != target_id;
    }
    match active
        .and_then(|m| m.os_bundle.as_ref())
        .and_then(|b| b.initramfs_build_id.as_deref())
    {
        Some(id) => id != target_id,
        None => false,
    }
}

/// See [`os_bundle_satisfied`]: the initramfs half of the comparison.
pub fn initramfs_differs_from_active(
    target: &crate::manifest::OsBundleRef,
    active: Option<&crate::manifest::RuntimeManifest>,
) -> bool {
    initramfs_id_differs_from_active(target.initramfs_build_id.as_deref(), active)
}

/// The currently active runtime's manifest, if any.
pub fn active_manifest(base_dir: &Path) -> Option<crate::manifest::RuntimeManifest> {
    crate::manifest::RuntimeManifest::list_all(base_dir)
        .into_iter()
        .find(|(_, active)| *active)
        .map(|(m, _)| m)
}

#[cfg(test)]
mod tests {
    #[test]
    fn emmc_boot_targets_are_recognised_and_validated() {
        // Not an emmc-boot spec: falls through to the label/layout logic.
        assert!(resolve_emmc_boot("rootfs-b").unwrap().is_none());
        // Malformed index is an error, not a fallback.
        assert!(resolve_emmc_boot("emmc-boot:x").is_err());
    }

    #[test]
    fn emmc_boot_target_is_skipped_on_a_medium_without_boot_partitions() {
        // eMMC: the hardware boot partition is the target.
        match emmc_boot_target("mmcblk2", 1, |p| p == Path::new("/dev/mmcblk2boot1")) {
            WriteTarget::EmmcBoot(dev) => assert_eq!(dev, PathBuf::from("/dev/mmcblk2boot1")),
            _ => panic!("eMMC must yield the boot partition"),
        }
        // SD card: no such device, the artifact is skipped - never an error.
        match emmc_boot_target("mmcblk1", 1, |_| false) {
            WriteTarget::NotOnThisMedium(reason) => {
                assert!(reason.contains("mmcblk1"), "{reason}");
                assert!(reason.contains("SD card"), "{reason}");
            }
            _ => panic!("a disk without boot partitions must be skipped"),
        }
    }

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn setting_the_runtime_id_never_writes_the_marker_in_place() {
        // This runs after the boot slot has flipped, so a truncating rewrite
        // that fails half way destroys the only marker the next boot can roll
        // back from. It must go through the same atomic writer.
        let tmp = TempDir::new().unwrap();
        let pending: PendingUpdate = serde_json::from_str(
            r#"{"os_build_id":"os-2","verify":null,"rollback":null,"previous_slot":"a"}"#,
        )
        .unwrap();
        write_pending_update(&pending, tmp.path()).unwrap();
        set_pending_runtime_id("runtime-7", None, tmp.path()).unwrap();

        let marker = tmp.path().join(PENDING_UPDATE_FILENAME);
        let back = read_pending_update_from(&marker).expect("marker still parses");
        assert_eq!(back.runtime_id.as_deref(), Some("runtime-7"));
        assert_eq!(back.os_build_id, "os-2", "the rest of the marker survived");
        assert!(
            !marker.with_extension("json.new").exists(),
            "the temp file was left behind"
        );
    }

    fn marker_without_runtime(base: &Path) {
        let pending: PendingUpdate = serde_json::from_str(
            r#"{"os_build_id":"os-2","verify":null,"rollback":null,"previous_slot":"a"}"#,
        )
        .unwrap();
        write_pending_update(&pending, base).unwrap();
    }

    #[test]
    fn previous_runtime_id_records_the_active_runtime() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("runtimes/rt-1")).unwrap();
        std::os::unix::fs::symlink("runtimes/rt-1", tmp.path().join("active")).unwrap();
        marker_without_runtime(tmp.path());

        set_pending_runtime_id("rt-2", None, tmp.path()).unwrap();

        let back = read_pending_update_from(&tmp.path().join(PENDING_UPDATE_FILENAME)).unwrap();
        assert_eq!(back.runtime_id.as_deref(), Some("rt-2"));
        assert_eq!(back.previous_runtime_id.as_deref(), Some("rt-1"));
    }

    #[test]
    fn deployment_id_of_an_os_update_reaches_the_outcome_after_the_trial_starts() {
        let tmp = TempDir::new().unwrap();
        marker_without_runtime(tmp.path());
        set_pending_runtime_id("rt-2", Some("dep-1"), tmp.path()).unwrap();
        enter_trial(tmp.path()).unwrap();

        let marker = read_pending_update_from(&tmp.path().join(PENDING_UPDATE_FILENAME)).unwrap();
        let record = crate::health_gate::gate_record(&marker, crate::outcome::Outcome::RolledBack);

        assert_eq!(record.deployment_id.as_deref(), Some("dep-1"));
        assert_eq!(record.runtime_id.as_deref(), Some("rt-2"));
    }

    #[test]
    fn previous_runtime_id_stays_unset_without_an_active_runtime() {
        let tmp = TempDir::new().unwrap();
        marker_without_runtime(tmp.path());

        set_pending_runtime_id("rt-2", None, tmp.path()).unwrap();

        let back = read_pending_update_from(&tmp.path().join(PENDING_UPDATE_FILENAME)).unwrap();
        assert_eq!(back.runtime_id.as_deref(), Some("rt-2"));
        assert_eq!(back.previous_runtime_id, None);
    }

    #[test]
    fn a_failed_activation_points_the_boot_back_at_the_running_slot() {
        // The env flip succeeds, the next activate command fails: the env must
        // not be left pointing at the slot that never finished activating.
        let tmp = TempDir::new().unwrap();
        let log = tmp.path().join("env");
        let set = |slot: &str| {
            format!(
                r#"{{"type":"command","command":["sh","-c","echo {slot} > {}"]}}"#,
                log.display()
            )
        };
        let update: UpdateConfig = serde_json::from_str(&format!(
            r#"{{"strategy":"uboot-ab","slot_detection":{{"type":"uboot-env","var":"s"}},"artifacts":[],
                "activate":[{},{{"type":"command","command":["false"]}}],
                "rollback":[{}]}}"#,
            set("{inactive_slot}"),
            set("{previous_slot}")
        ))
        .unwrap();
        let marker = tmp.path().join(PENDING_UPDATE_FILENAME);
        fs::write(&marker, "{}").unwrap();

        assert!(activate_slot(&update, "a", "b", None, &marker).is_err());
        assert_eq!(fs::read_to_string(&log).unwrap().trim(), "a");
        assert!(!marker.exists());
    }

    #[test]
    fn a_failed_activation_clears_the_marker_it_wrote() {
        // apply_os_update writes the marker into base_dir before flipping the
        // slot and clears that same path if the flip fails. The clear must target
        // the file the write produced, not the AVOCADO_BASE_DIR-derived default.
        let tmp = TempDir::new().unwrap();
        let pending: PendingUpdate = serde_json::from_str(
            r#"{"os_build_id":"os-2","verify":null,"rollback":null,"previous_slot":"a"}"#,
        )
        .unwrap();
        write_pending_update(&pending, tmp.path()).unwrap();
        let marker = tmp.path().join(PENDING_UPDATE_FILENAME);
        assert!(
            marker.exists(),
            "marker was not written where apply writes it"
        );
        clear_pending_update_at(&marker).unwrap();
        assert!(
            !marker.exists(),
            "a failed slot flip would leave the next boot verifying against an update that never happened"
        );
    }

    fn active_with_initramfs(id: Option<&str>) -> crate::manifest::RuntimeManifest {
        let mut m: crate::manifest::RuntimeManifest = serde_json::from_str(
            r#"{"manifest_version":1,"id":"active","runtime":{"name":"dev","version":"1"},"built_at":"2026-01-01T00:00:00Z","extensions":[]}"#,
        )
        .expect("minimal manifest");
        m.os_bundle = Some(crate::manifest::OsBundleRef {
            image_id: "img".into(),
            sha256: "00".into(),
            os_build_id: Some("os-1".into()),
            initramfs_build_id: id.map(str::to_string),
        });
        m
    }

    #[test]
    fn the_running_initramfs_id_beats_the_manifests() {
        // The manifest records what an update intended to install; /run records
        // what booted. When they disagree the running one is the truth.
        let claims_match = active_with_initramfs(Some("initrd-b"));
        assert!(initramfs_id_differs_from_running(
            Some("initrd-b"),
            Some(&claims_match),
            Some("initrd-a")
        ));
        let unknown = active_with_initramfs(None);
        assert!(initramfs_id_differs_from_running(
            Some("initrd-b"),
            Some(&unknown),
            Some("initrd-a")
        ));
        assert!(!initramfs_id_differs_from_running(
            Some("initrd-b"),
            Some(&unknown),
            Some("initrd-b")
        ));
    }

    #[test]
    fn without_a_published_id_the_manifest_comparison_is_unchanged() {
        // An initramfs from before the publisher behaves exactly as it did, so
        // no fielded device takes a reboot it would not have taken before.
        let active = active_with_initramfs(Some("initrd-a"));
        assert!(initramfs_id_differs_from_running(
            Some("initrd-b"),
            Some(&active),
            None
        ));
        assert!(!initramfs_id_differs_from_running(
            Some("initrd-a"),
            Some(&active),
            None
        ));
        assert!(!initramfs_id_differs_from_running(
            Some("initrd-b"),
            Some(&active_with_initramfs(None)),
            None
        ));
        assert!(!initramfs_id_differs_from_running(
            None,
            Some(&active),
            Some("initrd-z")
        ));
    }

    #[test]
    fn an_empty_published_id_is_not_an_id() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("initramfs-build-id");
        assert_eq!(read_initramfs_id_file(&p), None, "missing file");
        fs::write(&p, "").unwrap();
        assert_eq!(read_initramfs_id_file(&p), None, "empty file");
        fs::write(&p, "  \n").unwrap();
        assert_eq!(read_initramfs_id_file(&p), None, "whitespace only");
        fs::write(&p, "initrd-a\n").unwrap();
        assert_eq!(read_initramfs_id_file(&p), Some("initrd-a".to_string()));
    }

    #[test]
    fn a_matching_rootfs_does_not_skip_an_initramfs_only_change() {
        // The bug this pins: three callers correctly decide the bundle must be
        // applied, apply_os_update sees the rootfs id match and writes nothing,
        // and the runtime goes active over an initramfs that never landed.
        let active = active_with_initramfs(Some("initrd-a"));
        assert!(
            !write_can_be_skipped(true, Some("initrd-b"), Some(&active), None),
            "rootfs matches but the initramfs differs: the bundle must be written"
        );
        assert!(
            write_can_be_skipped(true, Some("initrd-a"), Some(&active), None),
            "same rootfs and same initramfs is genuinely nothing to do"
        );
        // A rootfs that does not match is written regardless of the initramfs.
        assert!(!write_can_be_skipped(
            false,
            Some("initrd-a"),
            Some(&active),
            None
        ));
        // Unknown on either side keeps the old behaviour: never write on a guess.
        assert!(write_can_be_skipped(true, None, Some(&active), None));
        assert!(write_can_be_skipped(
            true,
            Some("initrd-b"),
            Some(&active_with_initramfs(None)),
            None
        ));
        assert!(write_can_be_skipped(true, Some("initrd-b"), None, None));
    }

    #[test]
    fn a_bundle_without_an_os_build_id_is_never_satisfied() {
        // Both activation paths call os_bundle_satisfied unconditionally and
        // rely on this: a bundle whose rootfs identity cannot be verified must
        // be applied rather than assumed current.
        let tmp = TempDir::new().unwrap();
        let bundle = crate::manifest::OsBundleRef {
            image_id: "cf136cbe-0000-0000-0000-000000000000".to_string(),
            sha256: "0".repeat(64),
            os_build_id: None,
            initramfs_build_id: Some("initramfs-1".to_string()),
        };
        assert!(
            !os_bundle_satisfied(&bundle, tmp.path()),
            "an unverifiable bundle must not count as already running"
        );
    }

    #[test]
    fn a_direct_boot_guest_never_needs_its_os_bundle() {
        // A bundle this host cannot be running: unknown rootfs id, no active
        // runtime. On a slotted device that means "write the OS and reboot".
        let tmp = TempDir::new().unwrap();
        let bundle = crate::manifest::OsBundleRef {
            image_id: "cf136cbe-0000-0000-0000-000000000000".to_string(),
            sha256: "0".repeat(64),
            os_build_id: Some("not-this-host".to_string()),
            initramfs_build_id: None,
        };
        let vm = "console=ttyAMA0 root=/dev/vda rw avocado.boot=direct";
        assert!(os_bundle_satisfied_on(&bundle, tmp.path(), vm));
        // Without the marker, or with a near miss, the OS is still applied.
        for cmdline in [
            "console=ttyAMA0 root=/dev/vda rw",
            "avocado.boot=directly",
            "xavocado.boot=direct",
        ] {
            assert!(
                !os_bundle_satisfied_on(&bundle, tmp.path(), cmdline),
                "{cmdline}"
            );
        }
    }

    #[test]
    fn a_direct_boot_guest_refuses_a_runtime_for_another_os() {
        let bundle = crate::manifest::OsBundleRef {
            image_id: "cf136cbe-0000-0000-0000-000000000000".to_string(),
            sha256: "0".repeat(64),
            os_build_id: Some("build-b".to_string()),
            initramfs_build_id: None,
        };
        let vm = "root=/dev/vda avocado.boot=direct";
        let why = direct_boot_os_mismatch_on(&bundle, vm, Some("build-a")).unwrap();
        assert!(why.contains("build-b") && why.contains("build-a"), "{why}");
        // The same OS deploys; a slotted device and unknown ids are not refused.
        assert_eq!(
            direct_boot_os_mismatch_on(&bundle, vm, Some("build-b")),
            None
        );
        assert_eq!(
            direct_boot_os_mismatch_on(&bundle, "root=/dev/vda", Some("build-a")),
            None
        );
        assert_eq!(direct_boot_os_mismatch_on(&bundle, vm, None), None);
        let unknown = crate::manifest::OsBundleRef {
            os_build_id: None,
            ..bundle
        };
        assert_eq!(
            direct_boot_os_mismatch_on(&unknown, vm, Some("build-a")),
            None
        );
    }

    fn bundle_with_sha(sha: &str) -> crate::manifest::OsBundleRef {
        crate::manifest::OsBundleRef {
            image_id: "img".into(),
            sha256: sha.into(),
            os_build_id: Some("os-1".into()),
            initramfs_build_id: Some("initrd-a".into()),
        }
    }

    /// The regression this check exists for: a device-tree-only change moves
    /// neither `AVOCADO_OS_BUILD_ID` (it is not in the rootfs) nor the
    /// initramfs id (it is not in the initramfs), so both proxies report
    /// satisfied and the bundle is skipped before anything reads it. Only the
    /// bundle's own hash distinguishes the two.
    #[test]
    fn a_bundle_whose_only_change_is_outside_the_rootfs_and_initramfs_differs() {
        // `active_with_initramfs` records sha256 "00".
        let active = active_with_initramfs(Some("initrd-a"));

        assert!(
            active_bundle_matches(&bundle_with_sha("00"), Some(&active)),
            "the same bundle is genuinely nothing to do"
        );
        assert!(
            !active_bundle_matches(&bundle_with_sha("ff"), Some(&active)),
            "a bundle with different content must be applied even though both \
             build ids are unchanged -- this is the device-tree case"
        );
    }

    /// The writer's own gate must not second-guess the caller. Every caller
    /// reaches `os_bundle_satisfied` first and is only here because it said to
    /// apply; re-deriving the answer from bundle.json sees only the two build
    /// ids, and a device-tree-only change moves neither -- so this returned
    /// Ok(false), wrote nothing, and the caller activated a runtime over an ESP
    /// that was never touched. Observed on rb3gen2: bundle downloaded (157 MB
    /// on disk), runtime activated, ESP unchanged, no reboot.
    #[test]
    fn the_writer_does_not_skip_a_bundle_the_caller_already_decided_to_apply() {
        let active = active_with_initramfs(Some("initrd-a")); // records sha "00"

        // Both build ids match, so the old two-proxy test says "skip".
        assert!(
            write_can_be_skipped(true, Some("initrd-a"), Some(&active), None),
            "with no target to compare, the two ids are all there is"
        );
        // Handed the bundle the caller is applying, it must not skip.
        assert!(
            !write_can_be_skipped(
                true,
                Some("initrd-a"),
                Some(&active),
                Some(&bundle_with_sha("ff"))
            ),
            "the caller already decided to apply this; the writer must write it"
        );
        // ...and still skips a genuine no-op.
        assert!(write_can_be_skipped(
            true,
            Some("initrd-a"),
            Some(&active),
            Some(&bundle_with_sha("00"))
        ));
    }

    /// Unknown follows the rootfs rule (repair), not the initramfs rule
    /// (never guess): a runtime that recorded no bundle cannot vouch for what
    /// is on the boot slot.
    #[test]
    fn an_active_runtime_with_no_recorded_bundle_does_not_match() {
        let mut no_bundle = active_with_initramfs(Some("initrd-a"));
        no_bundle.os_bundle = None;

        assert!(!active_bundle_matches(
            &bundle_with_sha("00"),
            Some(&no_bundle)
        ));
        assert!(
            !active_bundle_matches(&bundle_with_sha("00"), None),
            "no active runtime at all is equally unable to vouch"
        );
    }

    #[test]
    fn test_determine_inactive_slot_uboot() {
        assert_eq!(determine_inactive_slot("a", "uboot-ab").unwrap(), "b");
        assert_eq!(determine_inactive_slot("b", "uboot-ab").unwrap(), "a");
        assert!(determine_inactive_slot("c", "uboot-ab").is_err());
    }

    #[test]
    fn test_determine_inactive_slot_tegra() {
        assert_eq!(determine_inactive_slot("0", "tegra-ab").unwrap(), "1");
        assert_eq!(determine_inactive_slot("1", "tegra-ab").unwrap(), "0");
        assert!(determine_inactive_slot("2", "tegra-ab").is_err());
    }

    #[test]
    fn test_parse_os_release_field() {
        let content = r#"NAME="Avocado Linux"
VERSION_ID="2024.1"
BUILD_ID=abc123-def456
PRETTY_NAME="Avocado Linux 2024.1"
"#;
        assert_eq!(
            parse_os_release_field(content, "BUILD_ID"),
            Some("abc123-def456")
        );
        assert_eq!(
            parse_os_release_field(content, "VERSION_ID"),
            Some("2024.1")
        );
        assert_eq!(parse_os_release_field(content, "MISSING"), None);
    }

    #[test]
    fn test_verify_os_release_match() {
        let tmp = TempDir::new().unwrap();
        let os_release = tmp.path().join("os-release");
        fs::write(&os_release, "BUILD_ID=test-build-123\n").unwrap();

        let verify = VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "BUILD_ID".to_string(),
            expected: "test-build-123".to_string(),
        };
        assert!(verify_os_release_from(&verify, &os_release).unwrap());
    }

    #[test]
    fn test_verify_os_release_mismatch() {
        let tmp = TempDir::new().unwrap();
        let os_release = tmp.path().join("os-release");
        fs::write(&os_release, "BUILD_ID=old-build\n").unwrap();

        let verify = VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "BUILD_ID".to_string(),
            expected: "new-build".to_string(),
        };
        assert!(!verify_os_release_from(&verify, &os_release).unwrap());
    }

    /// `file:<partlabel>:<path>` parses into an FsFile target with the path
    /// normalised relative to the filesystem root; an absent label is a loud
    /// error (a typo must not be a silent skip), not NotOnThisMedium.
    #[test]
    fn test_resolve_fs_file_parses_label_and_path() {
        match resolve_fs_file(&running_host(), "file:efi:/EFI/Linux/avocado+3.efi") {
            Ok(Some(WriteTarget::FsFile { label, rel_path })) => {
                assert_eq!(label, "efi");
                assert_eq!(rel_path, "EFI/Linux/avocado+3.efi");
            }
            // On a machine without an `efi` partition the label is absent, which
            // is now an error rather than a skipped NotOnThisMedium target.
            Err(e) => assert!(e.to_string().contains("efi"), "unexpected error: {e}"),
            other => panic!("expected an FsFile target or an absent-label error, got {other:?}"),
        }
    }

    /// A per-slot artifact declares `skip` for the slot it does not apply to,
    /// and that must not fail the update the way a missing target does.
    #[test]
    fn test_skip_target_is_not_an_error() {
        match locate_target_in(&running_host(), "skip", None).expect("skip must resolve") {
            WriteTarget::NotOnThisMedium(reason) => assert!(reason.contains("skip")),
            other => panic!("expected NotOnThisMedium, got {other:?}"),
        }
    }

    /// Not a file target at all: every other scheme must fall through
    /// untouched, or a plain partition name would stop resolving.
    #[test]
    fn test_resolve_fs_file_ignores_other_targets() {
        assert!(resolve_fs_file(&running_host(), "rootfs-a")
            .unwrap()
            .is_none());
        assert!(resolve_fs_file(&running_host(), "emmc-boot:0")
            .unwrap()
            .is_none());
    }

    /// A manifest arrives with an update, so a target that can climb out of
    /// the mounted filesystem is a way to write anywhere on the device.
    #[test]
    fn test_resolve_fs_file_refuses_parent_dir_and_empty() {
        assert!(resolve_fs_file(&running_host(), "file:efi:../../etc/shadow").is_err());
        assert!(resolve_fs_file(&running_host(), "file:efi:EFI/../../etc/shadow").is_err());
        assert!(resolve_fs_file(&running_host(), "file:efi:").is_err());
        assert!(resolve_fs_file(&running_host(), "file::/EFI/x.efi").is_err());
        assert!(resolve_fs_file(&running_host(), "file:efi").is_err());
        // The partlabel is interpolated into /dev/disk/by-partlabel/<label>, so
        // it must be a single component too, not a path that escapes it.
        assert!(resolve_fs_file(&running_host(), "file:x/../../../sda1:/boot/x.efi").is_err());
        assert!(resolve_fs_file(&running_host(), "file:..:/boot/x.efi").is_err());
        assert!(resolve_fs_file(&running_host(), "file:a/b:/boot/x.efi").is_err());
    }

    /// The atomic write: a temp file in the destination directory, renamed
    /// over the target. Exercised against a plain directory, which is what
    /// with_mounted_partition hands the closure.
    #[test]
    fn dev_maj_min_keeps_high_minor_bits() {
        // makedev(8, 257): the high minor bit must survive, not alias to 8:1.
        let rdev = ((8u64) << 8) | (257u64 & 0xff) | (((257u64) >> 8) << 20);
        assert_eq!(dev_maj_min(rdev), "8:257");
        assert_eq!(dev_maj_min(((8u64) << 8) | 1), "8:1");
    }

    #[test]
    fn test_fs_file_write_is_atomic_and_verified() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("payload.efi");
        fs::write(&src, b"new-uki-bytes").unwrap();
        let dest_dir = tmp.path().join("mnt/EFI/Linux");
        fs::create_dir_all(&dest_dir).unwrap();
        let dest = dest_dir.join("avocado+3.efi");
        fs::write(&dest, b"old-uki").unwrap();

        // Exercise the real production writer against the mount directory.
        let mount = tmp.path().join("mnt");
        let data = fs::read(&src).unwrap();
        write_data_into_mount(&mount, "EFI/Linux/avocado+3.efi", &src, "efi", "uki").unwrap();

        assert_eq!(fs::read(&dest).unwrap(), data);
        let staged = dest_dir.join(".avocado+3.efi.avocado-new");
        assert!(
            !staged.exists(),
            "the temporary file must not be left behind"
        );

        // A symlinked path component is refused rather than followed off-mount.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let mount2 = tmp.path().join("mnt2");
        fs::create_dir_all(&mount2).unwrap();
        std::os::unix::fs::symlink(&outside, mount2.join("EFI")).unwrap();
        let err = write_data_into_mount(&mount2, "EFI/x.efi", &src, "efi", "uki");
        assert!(err.is_err(), "symlinked component must be refused");
        assert!(!outside.join("x.efi").exists(), "must not write off-mount");
    }

    /// A rollback action can name the slot that failed, not just the one being
    /// returned to. On a platform where selection comes from sorting rather
    /// than a pointer, returning to the previous slot means demoting the new
    /// one, which `{previous_slot}` cannot express.
    #[test]
    fn test_new_slot_placeholder_is_distinct_from_previous() {
        let action = SlotAction::Command {
            command: vec![
                "avocado-bls".to_string(),
                "demote".to_string(),
                "{new_slot}".to_string(),
            ],
        };
        let SlotAction::Command { command } = &action else {
            panic!("expected a command action");
        };
        // The production resolver, not a copy of it.
        let with_new: Vec<String> = command
            .iter()
            .map(|c| resolve_slot_placeholders(c, "a", Some("b")))
            .collect();
        assert_eq!(with_new[2], "b", "{{new_slot}} must be the failed slot");

        // With no new_slot recorded -- a marker written by an older avocadoctl
        // -- it falls back to the slot being switched to rather than expanding
        // to an empty argument.
        let without: Vec<String> = command
            .iter()
            .map(|c| resolve_slot_placeholders(c, "a", None))
            .collect();
        assert_eq!(without[2], "a");
    }

    /// Commit actions are best-effort and a marker without them is a no-op,
    /// so an older marker (or a manifest that declares none) stays valid.
    #[test]
    fn test_commit_os_update_without_actions_is_a_noop() {
        let pending = PendingUpdate {
            os_build_id: "b".to_string(),
            initramfs_build_id: None,
            verify: None,
            verify_initramfs: None,
            rollback: None,
            commit: None,
            previous_slot: "a".to_string(),
            new_slot: Some("b".to_string()),
            layout: None,
            runtime_id: None,
            format_version: 1,
            phase: Phase::Activated,
            health: None,
            previous_runtime_id: None,
            update_id: None,
            deployment_id: None,
            reject_reason: None,
            promoted_runtime_id: None,
            applied_boot_id: None,
            reboot_deferred: false,
            kind: UpdateKind::Os,
        };
        assert!(commit_os_update(&pending, false).is_ok());

        let empty = PendingUpdate {
            commit: Some(vec![]),
            ..pending
        };
        assert!(commit_os_update(&empty, false).is_ok());
    }

    /// The commit actions reach the marker, because by the next boot the
    /// bundle they came from is gone.
    #[test]
    fn test_commit_actions_survive_the_marker_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let pending = PendingUpdate {
            os_build_id: "b".to_string(),
            initramfs_build_id: None,
            verify: None,
            verify_initramfs: None,
            rollback: None,
            commit: Some(vec![SlotAction::Command {
                command: vec![
                    "avocado-bls-bless".to_string(),
                    "{inactive_slot}".to_string(),
                ],
            }]),
            previous_slot: "a".to_string(),
            new_slot: Some("b".to_string()),
            layout: None,
            runtime_id: None,
            format_version: 1,
            phase: Phase::Activated,
            health: None,
            previous_runtime_id: None,
            update_id: None,
            deployment_id: None,
            reject_reason: None,
            promoted_runtime_id: None,
            applied_boot_id: None,
            reboot_deferred: false,
            kind: UpdateKind::Os,
        };
        let path = tmp.path().join("pending.json");
        write_pending_update_at(&pending, &path).unwrap();
        let back = read_pending_update_from(&path).expect("marker should parse");
        assert_eq!(back.new_slot.as_deref(), Some("b"));
        match back.commit.as_deref() {
            Some([SlotAction::Command { command }]) => {
                assert_eq!(command[0], "avocado-bls-bless");
            }
            other => panic!("commit actions did not survive: {other:?}"),
        }
    }

    #[test]
    fn test_pending_update_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let pending = PendingUpdate {
            os_build_id: "build-123".to_string(),
            initramfs_build_id: Some("initramfs-456".to_string()),
            verify: Some(VerifyConfig {
                verify_type: "os-release".to_string(),
                field: "BUILD_ID".to_string(),
                expected: "build-123".to_string(),
            }),
            verify_initramfs: Some(VerifyConfig {
                verify_type: "os-release".to_string(),
                field: "AVOCADO_OS_BUILD_ID".to_string(),
                expected: "initramfs-456".to_string(),
            }),
            rollback: Some(vec![SlotAction::UbootEnv {
                set: HashMap::from([(
                    "avocado_boot_slot".to_string(),
                    "{previous_slot}".to_string(),
                )]),
            }]),
            commit: None,
            new_slot: Some("b".to_string()),
            previous_slot: "a".to_string(),
            layout: None,
            runtime_id: Some("test-runtime-uuid".to_string()),
            format_version: 1,
            phase: Phase::Activated,
            health: None,
            previous_runtime_id: None,
            update_id: None,
            deployment_id: None,
            reject_reason: None,
            promoted_runtime_id: None,
            applied_boot_id: None,
            reboot_deferred: false,
            kind: UpdateKind::Os,
        };

        write_pending_update(&pending, tmp.path()).unwrap();

        let path = tmp.path().join(PENDING_UPDATE_FILENAME);
        let loaded = read_pending_update_from(&path).unwrap();
        assert_eq!(loaded.os_build_id, "build-123");
        assert_eq!(loaded.initramfs_build_id, Some("initramfs-456".to_string()));
        assert_eq!(loaded.previous_slot, "a");
        assert!(loaded.verify.is_some());
        assert_eq!(loaded.runtime_id, Some("test-runtime-uuid".to_string()));
        assert!(loaded.verify_initramfs.is_some());
        assert!(loaded.rollback.is_some());

        clear_pending_update_at(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn test_pending_update_missing() {
        let path = Path::new("/nonexistent/pending-update.json");
        assert!(read_pending_update_from(path).is_none());
    }

    fn pending_with_rollback(rollback: Option<Vec<SlotAction>>) -> PendingUpdate {
        PendingUpdate {
            os_build_id: "build-123".to_string(),
            initramfs_build_id: None,
            verify: None,
            verify_initramfs: None,
            rollback,
            commit: None,
            new_slot: Some("b".to_string()),
            previous_slot: "a".to_string(),
            layout: None,
            runtime_id: None,
            format_version: 1,
            phase: Phase::Activated,
            health: None,
            previous_runtime_id: None,
            update_id: None,
            deployment_id: None,
            reject_reason: None,
            promoted_runtime_id: None,
            applied_boot_id: None,
            reboot_deferred: false,
            kind: UpdateKind::Os,
        }
    }

    /// A base dir holding runtimes r1 and r2 with r2 active.
    fn two_runtimes() -> TempDir {
        let base = TempDir::new().unwrap();
        for id in ["r1", "r2"] {
            fs::create_dir_all(base.path().join("runtimes").join(id)).unwrap();
        }
        std::os::unix::fs::symlink("runtimes/r2", base.path().join("active")).unwrap();
        base
    }

    fn active_target(base: &Path) -> PathBuf {
        fs::read_link(base.join("active")).unwrap()
    }

    /// A trial marker whose update promoted r2 and left r1 behind.
    fn marker_with_previous(previous: Option<&str>) -> PendingUpdate {
        let mut m: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        m.previous_runtime_id = previous.map(str::to_string);
        m.promoted_runtime_id = Some("r2".to_string());
        m
    }

    #[test]
    fn restore_previous_runtime_leaves_a_runtime_activated_after_the_update() {
        // A runtime-only update activated r3 after this update promoted r2:
        // rolling the OS back must not revert it.
        let base = two_runtimes();
        fs::create_dir_all(base.path().join("runtimes").join("r3")).unwrap();
        fs::remove_file(base.path().join("active")).unwrap();
        std::os::unix::fs::symlink("runtimes/r3", base.path().join("active")).unwrap();
        let restored = restore_previous_runtime(&marker_with_previous(Some("r1")), base.path());
        assert_eq!(restored, Ok(None));
        assert_eq!(active_target(base.path()), Path::new("runtimes/r3"));
    }

    #[test]
    fn restore_previous_runtime_does_nothing_when_the_update_promoted_no_runtime() {
        let base = two_runtimes();
        let mut m = marker_with_previous(Some("r1"));
        m.promoted_runtime_id = None;
        assert_eq!(restore_previous_runtime(&m, base.path()), Ok(None));
        assert_eq!(active_target(base.path()), Path::new("runtimes/r2"));
    }

    #[test]
    fn restore_previous_runtime_activates_the_recorded_runtime() {
        let base = two_runtimes();
        let restored = restore_previous_runtime(&marker_with_previous(Some("r1")), base.path());
        assert_eq!(restored, Ok(Some("r1".to_string())));
        assert_eq!(active_target(base.path()), Path::new("runtimes/r1"));
    }

    #[test]
    fn restore_previous_runtime_leaves_the_active_runtime_when_the_recorded_one_is_gone() {
        let base = two_runtimes();
        let restored = restore_previous_runtime(&marker_with_previous(Some("r0")), base.path());
        assert_eq!(restored, Ok(None));
        assert_eq!(active_target(base.path()), Path::new("runtimes/r2"));
    }

    #[test]
    fn restore_previous_runtime_does_nothing_for_a_marker_that_records_none() {
        let base = two_runtimes();
        assert_eq!(
            restore_previous_runtime(&marker_with_previous(None), base.path()),
            Ok(None)
        );
        assert_eq!(active_target(base.path()), Path::new("runtimes/r2"));
    }

    #[test]
    fn enter_trial_sets_phase_and_clears_runtime_id() {
        let tmp = TempDir::new().unwrap();
        let mut p = pending_with_rollback(None);
        p.runtime_id = Some("rt-1".to_string());
        write_pending_update_at(&p, &pending_update_path_in(tmp.path())).unwrap();

        enter_trial(tmp.path()).unwrap();

        match load_pending_update_from(&pending_update_path_in(tmp.path())) {
            PendingLoad::Present(after) => {
                assert_eq!(after.phase, Phase::Trial);
                assert_eq!(after.runtime_id, None);
                assert_eq!(after.promoted_runtime_id.as_deref(), Some("rt-1"));
                assert_eq!(after.os_build_id, "build-123");
            }
            other => panic!("expected a readable marker, got {other:?}"),
        }
    }

    #[test]
    fn enter_trial_without_a_marker_is_an_error() {
        let tmp = TempDir::new().unwrap();
        assert!(enter_trial(tmp.path()).is_err());
        assert!(!pending_update_path_in(tmp.path()).exists());
    }

    fn command(argv: &[&str]) -> SlotAction {
        SlotAction::Command {
            command: argv.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn rollback_actions_that_succeed_report_the_boot_target_moved() {
        let pending = pending_with_rollback(Some(vec![command(&["true"])]));
        assert!(run_rollback_actions(&pending, false).unwrap());
    }

    #[test]
    fn no_rollback_actions_report_nothing_moved() {
        let pending = pending_with_rollback(None);
        assert!(!run_rollback_actions(&pending, false).unwrap());
    }

    #[test]
    fn empty_rollback_actions_report_nothing_moved() {
        let pending = pending_with_rollback(Some(vec![]));
        assert!(!run_rollback_actions(&pending, false).unwrap());
    }

    #[test]
    fn a_failing_rollback_action_is_an_error_not_a_move() {
        let pending = pending_with_rollback(Some(vec![command(&["false"])]));
        assert!(matches!(
            run_rollback_actions(&pending, false),
            Err(OsUpdateError::RollbackFailed(_))
        ));
    }

    #[test]
    fn test_bundle_json_deserialization() {
        let json = r#"{
            "format_version": 1,
            "platform": "avocado-qemux86-64",
            "architecture": "x86_64",
            "os_build_id": "abc-123",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": {
                    "type": "uboot-env",
                    "var": "avocado_boot_slot"
                },
                "artifacts": [
                    {
                        "name": "boot",
                        "file": "images/boot.img",
                        "sha256": "deadbeef",
                        "slot_targets": {
                            "a": { "partition": "boot-a" },
                            "b": { "partition": "boot-b" }
                        }
                    },
                    {
                        "name": "rootfs",
                        "file": "images/rootfs.erofs",
                        "sha256": "cafebabe",
                        "slot_targets": {
                            "a": { "partition": "rootfs-a" },
                            "b": { "partition": "rootfs-b" }
                        }
                    }
                ],
                "activate": [
                    {
                        "type": "uboot-env",
                        "set": { "avocado_boot_slot": "{inactive_slot}" }
                    }
                ],
                "rollback": [
                    {
                        "type": "uboot-env",
                        "set": { "avocado_boot_slot": "{previous_slot}" }
                    }
                ]
            },
            "verify": {
                "type": "os-release",
                "field": "BUILD_ID",
                "expected": "abc-123"
            }
        }"#;

        let bundle: OsBundle = serde_json::from_str(json).unwrap();
        assert_eq!(bundle.format_version, 1);
        assert_eq!(bundle.platform, "avocado-qemux86-64");
        assert_eq!(bundle.os_build_id, "abc-123");

        let update = bundle.update.unwrap();
        assert_eq!(update.strategy, "uboot-ab");
        assert_eq!(update.artifacts.len(), 2);
        assert_eq!(update.activate.len(), 1);

        let boot = &update.artifacts[0];
        assert_eq!(boot.name, "boot");
        assert_eq!(boot.slot_targets["a"].partition, "boot-a");
        assert_eq!(boot.slot_targets["b"].partition, "boot-b");

        let verify = bundle.verify.unwrap();
        assert_eq!(verify.field, "BUILD_ID");
        assert_eq!(verify.expected, "abc-123");
    }

    #[test]
    fn test_bundle_json_tegra_deserialization() {
        let json = r#"{
            "format_version": 1,
            "platform": "avocado-jetson-orin",
            "architecture": "arm64",
            "os_build_id": "xyz-789",
            "update": {
                "strategy": "tegra-ab",
                "slot_detection": {
                    "type": "command",
                    "command": ["nvbootctrl", "get-current-slot"]
                },
                "artifacts": [
                    {
                        "name": "rootfs",
                        "file": "images/rootfs.erofs",
                        "sha256": "aabbccdd",
                        "slot_targets": {
                            "0": { "partition": "APP" },
                            "1": { "partition": "APP_b" }
                        }
                    }
                ],
                "activate": [
                    {
                        "type": "command",
                        "command": ["nvbootctrl", "set-active-boot-slot", "{inactive_slot}"]
                    }
                ],
                "rollback": [
                    {
                        "type": "command",
                        "command": ["nvbootctrl", "set-active-boot-slot", "{previous_slot}"]
                    }
                ]
            },
            "verify": {
                "type": "os-release",
                "field": "BUILD_ID",
                "expected": "xyz-789"
            }
        }"#;

        let bundle: OsBundle = serde_json::from_str(json).unwrap();
        assert_eq!(bundle.platform, "avocado-jetson-orin");
        let update = bundle.update.unwrap();
        assert_eq!(update.strategy, "tegra-ab");

        if let SlotDetection::Command { command } = &update.slot_detection {
            assert_eq!(command[0], "nvbootctrl");
        } else {
            panic!("Expected Command slot detection");
        }

        assert_eq!(update.artifacts[0].slot_targets["0"].partition, "APP");
        assert_eq!(update.artifacts[0].slot_targets["1"].partition, "APP_b");
    }

    #[test]
    fn test_sha256_verification() {
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("test.img");
        let content = b"test image content";
        fs::write(&file_path, content).unwrap();

        let mut hasher = Sha256::new();
        hasher.update(content);
        let expected = format!("{:x}", hasher.finalize());

        // Should pass with correct hash
        verify_sha256(&file_path, &expected, "test").unwrap();

        // Should fail with wrong hash
        assert!(verify_sha256(&file_path, "wrong_hash", "test").is_err());
    }

    #[test]
    fn test_bundle_json_with_initramfs_build_id() {
        let json = r#"{
            "format_version": 1,
            "platform": "avocado-qemux86-64",
            "architecture": "x86_64",
            "os_build_id": "rootfs-abc",
            "initramfs_build_id": "initramfs-def",
            "verify": {
                "type": "os-release",
                "field": "AVOCADO_OS_BUILD_ID",
                "expected": "rootfs-abc"
            },
            "verify_initramfs": {
                "type": "os-release",
                "field": "AVOCADO_OS_BUILD_ID",
                "expected": "initramfs-def"
            }
        }"#;

        let bundle: OsBundle = serde_json::from_str(json).unwrap();
        assert_eq!(bundle.os_build_id, "rootfs-abc");
        assert_eq!(bundle.initramfs_build_id, Some("initramfs-def".to_string()));

        let verify = bundle.verify.unwrap();
        assert_eq!(verify.expected, "rootfs-abc");

        let verify_initramfs = bundle.verify_initramfs.unwrap();
        assert_eq!(verify_initramfs.expected, "initramfs-def");
    }

    #[test]
    fn test_bundle_json_without_initramfs_build_id() {
        // Backward compatibility: old bundle.json without initramfs fields
        let json = r#"{
            "format_version": 1,
            "platform": "avocado-qemux86-64",
            "architecture": "x86_64",
            "os_build_id": "abc-123"
        }"#;

        let bundle: OsBundle = serde_json::from_str(json).unwrap();
        assert_eq!(bundle.os_build_id, "abc-123");
        assert!(bundle.initramfs_build_id.is_none());
        assert!(bundle.verify_initramfs.is_none());
    }

    #[test]
    fn test_pending_update_without_initramfs_fields() {
        // Backward compatibility: old pending-update.json without initramfs fields
        let json = r#"{
            "os_build_id": "build-old",
            "verify": {
                "type": "os-release",
                "field": "BUILD_ID",
                "expected": "build-old"
            },
            "rollback": [
                {
                    "type": "uboot-env",
                    "set": { "avocado_boot_slot": "{previous_slot}" }
                }
            ],
            "previous_slot": "a"
        }"#;

        let pending: PendingUpdate = serde_json::from_str(json).unwrap();
        assert_eq!(pending.os_build_id, "build-old");
        assert!(pending.initramfs_build_id.is_none());
        assert!(pending.verify_initramfs.is_none());
        assert!(pending.verify.is_some());
    }

    #[test]
    fn test_verify_os_release_initrd_from_file() {
        let tmp = TempDir::new().unwrap();
        let initrd_release = tmp.path().join("os-release-initrd");
        fs::write(&initrd_release, "AVOCADO_OS_BUILD_ID=initramfs-test-123\n").unwrap();

        let verify = VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "AVOCADO_OS_BUILD_ID".to_string(),
            expected: "initramfs-test-123".to_string(),
        };

        // Direct verification via verify_os_release_from works
        assert!(verify_os_release_from(&verify, &initrd_release).unwrap());

        // Mismatch
        let verify_wrong = VerifyConfig {
            verify_type: "os-release".to_string(),
            field: "AVOCADO_OS_BUILD_ID".to_string(),
            expected: "wrong-id".to_string(),
        };
        assert!(!verify_os_release_from(&verify_wrong, &initrd_release).unwrap());
    }

    #[test]
    fn test_hashing_writer() {
        let mut buf = Vec::new();
        let mut hw = HashingWriter::new(&mut buf);
        hw.write_all(b"hello world").unwrap();
        let (_inner, hash, bytes) = hw.finalize();
        assert_eq!(bytes, 11);
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(buf, b"hello world");
    }

    #[test]
    fn test_hashing_writer_empty() {
        let mut buf = Vec::new();
        let hw = HashingWriter::new(&mut buf);
        let (_inner, hash, bytes) = hw.finalize();
        assert_eq!(bytes, 0);
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_apply_os_update_streaming_with_synthetic_bundle() {
        // Build a synthetic .aos (tar.zst) in memory with bundle.json + fake artifacts.
        // We can't test actual partition writes without devices, but we can test that:
        // - bundle.json is parsed correctly from the stream
        // - OS version check causes early return when already up to date
        let tmp = TempDir::new().unwrap();

        // Create a fake os-release that matches the bundle's expected version
        let os_release_path = tmp.path().join("os-release");
        fs::write(&os_release_path, "AVOCADO_OS_BUILD_ID=test-build-1\n").unwrap();

        // Build bundle.json that expects an OS version we already have
        let bundle_json = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-1",
            "verify": {
                "type": "os-release",
                "field": "AVOCADO_OS_BUILD_ID",
                "expected": "test-build-1"
            }
        });

        // Create tar.zst in memory
        let tar_buf = build_streaming_bundle(&bundle_json, &[]);

        // Streaming apply should succeed (early return: OS already up to date)
        // We use verify_os_release_from which checks a specific file, but the public
        // verify_os_release checks /etc/os-release. For this test we rely on the fact
        // that if the system's /etc/os-release doesn't have the field, it won't match
        // and the function will try to proceed (and fail on slot detection since we have
        // no uboot). Let's test the parsing path at minimum.
        let expected = expectation_of(&tar_buf);
        let reader = std::io::Cursor::new(tar_buf);
        let result = apply_os_update_streaming(reader, tmp.path(), true, None, &expected);

        // Either succeeds (OS already up to date) or fails on slot detection —
        // both are valid outcomes that prove the streaming pipeline works up to that point.
        match &result {
            Ok(_) => {} // OS matched (skipped) or applied
            Err(OsUpdateError::UpdateFailed(msg)) if msg.contains("no update section") => {}
            Err(OsUpdateError::SlotDetectionFailed(_)) => {} // Expected when no uboot
            Err(e) => panic!("Unexpected error: {e}"),
        }
    }

    #[test]
    fn test_apply_os_update_streaming_rejects_bad_first_entry() {
        // Archive where first entry is NOT bundle.json
        let mut tar_buf = Vec::new();
        {
            let encoder = zstd::stream::Encoder::new(&mut tar_buf, 3).unwrap();
            let mut tar_builder = tar::Builder::new(encoder);

            let data = b"not a bundle";
            let mut header = tar::Header::new_gnu();
            header.set_path("wrong.txt").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar_builder.append(&header, data.as_slice()).unwrap();

            let encoder = tar_builder.into_inner().unwrap();
            encoder.finish().unwrap();
        }

        let expected = expectation_of(&tar_buf);
        let reader = std::io::Cursor::new(tar_buf);
        let tmp = TempDir::new().unwrap();
        let result = apply_os_update_streaming(reader, tmp.path(), false, None, &expected);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Expected bundle.json"),
            "Error should mention bundle.json: {err}"
        );
    }

    #[test]
    fn test_artifact_with_size_field() {
        // Verify that the optional size field deserializes correctly
        let json = r#"{
            "name": "rootfs",
            "file": "images/rootfs.img",
            "sha256": "abc123",
            "size": 104857600,
            "slot_targets": { "a": { "partition": "rootfs-a" } }
        }"#;
        let artifact: Artifact = serde_json::from_str(json).unwrap();
        assert_eq!(artifact.size, Some(104857600));

        // Without size field (backward compat)
        let json_no_size = r#"{
            "name": "rootfs",
            "file": "images/rootfs.img",
            "sha256": "abc123",
            "slot_targets": {}
        }"#;
        let artifact: Artifact = serde_json::from_str(json_no_size).unwrap();
        assert_eq!(artifact.size, None);
    }

    // --- efibootmgr slot action ---

    const R8000_SLOTS: &str = include_str!("../tests/fixtures/efibootmgr/r8000-slots.txt");
    const R8000_FIRMWARE_ONLY: &str =
        include_str!("../tests/fixtures/efibootmgr/r8000-firmware-only.txt");
    const R8000_AFTER_CREATE_ONLY_B: &str =
        include_str!("../tests/fixtures/efibootmgr/r8000-after-create-only-boot-b.txt");

    fn order(s: &str) -> Vec<String> {
        s.split(',').map(str::to_string).collect()
    }

    fn slot_entries() -> HashMap<String, String> {
        HashMap::from([
            ("a".to_string(), "boot-a".to_string()),
            ("b".to_string(), "boot-b".to_string()),
        ])
    }

    /// PARTUUIDs of the R8000's two ESPs, as the fixtures' HD() paths carry them.
    const A_UUID: &str = "a2e0a8c1-0003-4b01-a000-000000000001";
    const B_UUID: &str = "a2e0a8c1-0003-4b01-b000-000000000001";
    /// Marker the fake records when the NVRAM lock is taken.
    const LOCK: &str = "<nvram-lock>";
    /// Prefix the fake puts on an efibootmgr call made without the lock.
    const UNLOCKED: &str = "<unlocked>";

    fn slot_partition(number: u32, partuuid: &str) -> SlotPartition {
        SlotPartition {
            disk: "/dev/sda".to_string(),
            number,
            partuuid: partuuid.to_string(),
        }
    }

    /// Stands in for efibootmgr, the partition lookup and the NVRAM lock. Each
    /// `-v` returns the next scripted listing (the last one repeats); every
    /// call is recorded so a test can assert exactly which NVRAM writes were
    /// issued. `fail_on` makes every call carrying that flag fail.
    ///
    /// The lock is a real `NvramLock` on a scratch file, and every efibootmgr
    /// call made while it is not held is recorded with an `UNLOCKED` prefix,
    /// so every test's expected call list also asserts the lock spans them.
    struct FakeEfiHost {
        listings: Vec<&'static str>,
        partitions: HashMap<&'static str, Result<SlotPartition, String>>,
        fail_on: Option<&'static str>,
        lock_fails: bool,
        lock_dir: TempDir,
        calls: std::cell::RefCell<Vec<Vec<String>>>,
        reads: std::cell::Cell<usize>,
    }

    impl FakeEfiHost {
        fn new(listings: Vec<&'static str>) -> Self {
            Self {
                listings,
                partitions: HashMap::from([
                    ("boot-a", Ok(slot_partition(1, A_UUID))),
                    ("boot-b", Ok(slot_partition(2, B_UUID))),
                ]),
                fail_on: None,
                lock_fails: false,
                lock_dir: TempDir::new().unwrap(),
                calls: Default::default(),
                reads: Default::default(),
            }
        }

        fn lock_path(&self) -> PathBuf {
            self.lock_dir.path().join(EFI_NVRAM_LOCK_NAME)
        }

        /// Whether another open of the lock file is refused an flock now.
        fn lock_is_held(&self) -> bool {
            let Ok(probe) = fs::OpenOptions::new().read(true).open(self.lock_path()) else {
                return false;
            };
            let rc = unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            rc != 0
        }

        fn writes(&self) -> Vec<Vec<String>> {
            self.calls
                .borrow()
                .iter()
                .filter(|c| c.as_slice() != ["-v"] && c.as_slice() != [LOCK])
                .cloned()
                .collect()
        }
    }

    impl EfiBootHost for FakeEfiHost {
        fn efibootmgr(&self, args: &[&str]) -> Result<String, OsUpdateError> {
            let mut call: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            if !self.lock_fails && !self.lock_is_held() {
                call.insert(0, UNLOCKED.to_string());
            }
            self.calls.borrow_mut().push(call);
            if self.fail_on.is_some_and(|flag| args.contains(&flag)) {
                return Err(OsUpdateError::ActivationFailed(format!(
                    "efibootmgr {} failed: Read-only file system",
                    args.join(" ")
                )));
            }
            if args == ["-v"] {
                let i = self.reads.get().min(self.listings.len() - 1);
                self.reads.set(self.reads.get() + 1);
                return Ok(self.listings[i].to_string());
            }
            Ok(String::new())
        }

        fn locate_partition(&self, label: &str) -> Result<SlotPartition, OsUpdateError> {
            self.partitions
                .get(label)
                .cloned()
                .unwrap_or_else(|| Err(format!("no partition labeled '{label}'")))
                .map_err(OsUpdateError::ActivationFailed)
        }

        fn lock_nvram(&self) -> Result<NvramLock, OsUpdateError> {
            self.calls.borrow_mut().push(vec![LOCK.to_string()]);
            if self.lock_fails {
                return Err(OsUpdateError::ActivationFailed("lock wedged".into()));
            }
            NvramLock::acquire_at(&self.lock_path(), Duration::from_secs(1))
        }
    }

    fn w(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    fn create_b() -> Vec<String> {
        w(&[
            "-q",
            "-C",
            "-d",
            "/dev/sda",
            "-p",
            "2",
            "-L",
            "boot-b",
            "-l",
            EFI_REMOVABLE_LOADER,
        ])
    }

    fn efibootmgr_commit() -> Vec<SlotAction> {
        vec![SlotAction::Efibootmgr {
            slot_entries: slot_entries(),
        }]
    }

    #[test]
    fn boot_order_is_read_from_the_r8000_listing() {
        assert_eq!(parse_boot_order(R8000_SLOTS), order("0001,0000,0002"));
    }

    #[test]
    fn a_listing_without_boot_order_yields_an_empty_order() {
        assert!(parse_boot_order("BootCurrent: 0001\nBoot0001* boot-a\tHD()\n").is_empty());
    }

    #[test]
    fn slot_labels_resolve_on_the_r8000_listing_despite_dp_lines() {
        assert_eq!(
            parse_efi_boot_num(R8000_SLOTS, "boot-b", Some(B_UUID)).as_deref(),
            Some("0000")
        );
        assert_eq!(
            parse_efi_boot_num(R8000_SLOTS, "boot-a", Some(A_UUID)).as_deref(),
            Some("0001")
        );
        assert_eq!(
            parse_efi_boot_num(R8000_FIRMWARE_ONLY, "boot-a", Some(A_UUID)),
            None
        );
    }

    #[test]
    fn a_label_pointing_at_another_partition_is_not_the_slot_entry() {
        assert_eq!(
            parse_efi_boot_num(R8000_SLOTS, "boot-b", Some(A_UUID)),
            None
        );
    }

    #[test]
    fn a_partition_pointing_entry_under_another_label_is_not_the_slot_entry() {
        // The firmware's own `UEFI OS` entry points at boot-a's ESP.
        assert_eq!(
            parse_efi_boot_num(R8000_FIRMWARE_ONLY, "boot-a", Some(A_UUID)),
            None
        );
    }

    #[test]
    fn the_partuuid_matches_whatever_case_efibootmgr_prints() {
        assert_eq!(
            parse_efi_boot_num(R8000_SLOTS, "boot-b", Some(&B_UUID.to_uppercase())).as_deref(),
            Some("0000")
        );
    }

    /// Two `boot-b` entries, the first pointing at the same-named partition on
    /// another disk (a USB stick flashed from a different image).
    const STALE_B_FIRST: &str = concat!(
        "BootCurrent: 0001\n",
        "BootOrder: 0001,0003,0000\n",
        "Boot0003* boot-b\tHD(2,GPT,5f0c7e11-9d2a-4c55-8f00-00000000beef,0x80800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
        "Boot0000* boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001,0x80800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
        "Boot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001,0x800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
    );

    #[test]
    fn activation_sets_boot_next_to_the_entry_on_the_booted_disk_not_the_first_label() {
        let host = FakeEfiHost::new(vec![STALE_B_FIRST]);
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(host.writes(), vec![w(&["-n", "0000"])]);
    }

    #[test]
    fn commit_promotes_the_entry_on_the_booted_disk_not_the_first_label() {
        let host = FakeEfiHost::new(vec![STALE_B_FIRST]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(host.writes(), vec![w(&["-o", "0000,0001,0003"])]);
    }

    #[test]
    fn only_a_stale_label_means_the_slot_entry_is_created() {
        let only_stale: &'static str = concat!(
            "BootCurrent: 0001\n",
            "BootOrder: 0001,0003\n",
            "Boot0003* boot-b\tHD(2,GPT,5f0c7e11-9d2a-4c55-8f00-00000000beef,0x80800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
            "Boot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001,0x800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
        );
        let host = FakeEfiHost::new(vec![only_stale, STALE_B_FIRST]);
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(host.writes(), vec![create_b(), w(&["-n", "0000"])]);
    }

    #[test]
    fn the_nvram_lock_is_taken_before_the_first_listing() {
        let host = FakeEfiHost::new(vec![R8000_SLOTS]);
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(
            *host.calls.borrow(),
            vec![w(&[LOCK]), w(&["-v"]), w(&["-n", "0000"])]
        );
    }

    #[test]
    fn a_wedged_lock_does_not_stop_the_action() {
        let mut host = FakeEfiHost::new(vec![R8000_SLOTS]);
        host.lock_fails = true;
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(host.writes(), vec![w(&["-n", "0000"])]);
    }

    #[test]
    fn a_held_nvram_lock_excludes_a_second_holder_until_dropped() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(EFI_NVRAM_LOCK_NAME);
        let held = NvramLock::acquire_at(&path, Duration::from_secs(1)).unwrap();
        let other = fs::OpenOptions::new().read(true).open(&path).unwrap();
        let try_lock = || unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            try_lock(),
            -1,
            "a second holder got the lock while it was held"
        );
        drop(held);
        // A test running in parallel may fork between our open and its exec,
        // and its child shares the lock's open file description until exec
        // closes it (O_CLOEXEC), so the release can trail the drop briefly.
        let deadline = Instant::now() + Duration::from_secs(2);
        while try_lock() != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(try_lock(), 0, "the lock was not released on drop");
    }

    #[test]
    fn a_lock_held_elsewhere_times_out_instead_of_blocking() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(EFI_NVRAM_LOCK_NAME);
        let _held = NvramLock::acquire_at(&path, Duration::from_secs(1)).unwrap();
        let start = Instant::now();
        let err = NvramLock::acquire_at(&path, Duration::from_millis(300))
            .err()
            .expect("a second acquire succeeded while the lock was held");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert!(err.to_string().contains("cannot lock"), "{err}");
    }

    #[test]
    fn the_lock_file_is_created_owner_only() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(EFI_NVRAM_LOCK_NAME);
        let _held = NvramLock::acquire_at(&path, Duration::from_secs(1)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn the_lock_refuses_to_follow_a_planted_symlink() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("victim");
        let path = tmp.path().join(EFI_NVRAM_LOCK_NAME);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(NvramLock::acquire_at(&path, Duration::from_secs(1)).is_err());
        assert!(!target.exists(), "the lock created the symlink's target");
    }

    #[test]
    fn an_unlocatable_partition_falls_back_to_the_label_for_an_existing_entry() {
        // No LoaderDevicePartUUID, or a cloned disk: a rollback must still
        // reach the previous slot.
        let mut host = FakeEfiHost::new(vec![R8000_SLOTS]);
        host.partitions
            .insert("boot-a", Err("the booted disk is unknown".to_string()));
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "a").unwrap();
        assert_eq!(host.writes(), vec![w(&["-n", "0001"])]);
    }

    #[test]
    fn an_unlocatable_partition_with_no_entry_fails_without_creating() {
        let mut host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY]);
        host.partitions
            .insert("boot-a", Err("the booted disk is unknown".to_string()));
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "a")
            .unwrap_err();
        assert!(
            err.to_string().contains("the booted disk is unknown"),
            "{err}"
        );
        assert!(host.writes().is_empty());
    }

    #[test]
    fn an_uppercase_guid_in_the_listing_still_matches() {
        let upper: &'static str = concat!(
            "BootCurrent: 0001\n",
            "BootOrder: 0001,0000\n",
            "Boot0000* boot-b\tHD(2,GPT,A2E0A8C1-0003-4B01-B000-000000000001,0x80800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFI\n",
        );
        assert_eq!(
            parse_efi_boot_num(upper, "boot-b", Some(B_UUID)).as_deref(),
            Some("0000")
        );
    }

    #[test]
    fn a_partuuid_outside_the_hd_guid_field_does_not_match() {
        // The GUID appears only in the optional data, not as HD()'s signature.
        let elsewhere: &'static str = concat!(
            "BootCurrent: 0001\n",
            "Boot0003* boot-b\tHD(2,GPT,5f0c7e11-9d2a-4c55-8f00-00000000beef,0x80800,0x80000)/\\EFI\\BOOT\\BOOTX64.EFIa2e0a8c1-0003-4b01-b000-000000000001\n",
        );
        assert_eq!(parse_efi_boot_num(elsewhere, "boot-b", Some(B_UUID)), None);
    }

    #[test]
    fn active_entries_on_the_r8000_listing_report_active() {
        assert!(is_boot_entry_active(R8000_SLOTS, "0000"));
        assert!(is_boot_entry_active(R8000_SLOTS, "0001"));
    }

    #[test]
    fn an_entry_with_no_asterisk_is_inactive() {
        assert!(!is_boot_entry_active(
            "BootCurrent: 0001\nBoot0000  boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001)\n",
            "0000"
        ));
    }

    #[test]
    fn a_boot_num_absent_from_the_listing_is_treated_as_inactive() {
        assert!(!is_boot_entry_active(R8000_FIRMWARE_ONLY, "0000"));
    }

    #[test]
    fn promoting_moves_the_entry_first_and_keeps_the_rest_in_order() {
        assert_eq!(
            promoted_boot_order(&order("0001,0000,0002"), "0000"),
            order("0000,0001,0002")
        );
    }

    #[test]
    fn promoting_the_first_entry_changes_nothing() {
        assert_eq!(
            promoted_boot_order(&order("0000,0001,0002"), "0000"),
            order("0000,0001,0002")
        );
    }

    #[test]
    fn promoting_an_entry_missing_from_boot_order_prepends_it() {
        assert_eq!(
            promoted_boot_order(&order("0001,0002"), "0000"),
            order("0000,0001,0002")
        );
    }

    #[test]
    fn the_manifest_efibootmgr_action_keeps_its_existing_shape() {
        let action: SlotAction = serde_json::from_str(
            r#"{"type":"efibootmgr","slot_entries":{"a":"boot-a","b":"boot-b"}}"#,
        )
        .unwrap();
        match action {
            SlotAction::Efibootmgr { slot_entries: e } => assert_eq!(e, slot_entries()),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn activation_writes_only_boot_next_for_an_existing_entry() {
        let host = FakeEfiHost::new(vec![R8000_SLOTS]);
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(host.writes(), vec![w(&["-n", "0000"])]);
    }

    #[test]
    fn commit_promotes_the_verified_slot_in_boot_order() {
        let host = FakeEfiHost::new(vec![R8000_SLOTS]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(host.writes(), vec![w(&["-o", "0000,0001,0002"])]);
    }

    #[test]
    fn a_commit_that_fails_after_promoting_puts_the_previous_slot_back_first() {
        // The second listing is NVRAM after the promotion: b first.
        let promoted: &'static str = Box::leak(
            R8000_SLOTS
                .replace("BootOrder: 0001,0000,0002", "BootOrder: 0000,0001,0002")
                .into_boxed_str(),
        );
        let host = FakeEfiHost::new(vec![R8000_SLOTS, promoted]);
        let mut actions = efibootmgr_commit();
        actions.push(SlotAction::Command {
            command: vec!["false".to_string()],
        });
        let mut pending = pending_with_rollback(None);
        pending.previous_slot = "a".to_string();
        pending.new_slot = Some("b".to_string());
        assert!(commit_or_undo(&host, &actions, "b", &pending, Duration::ZERO).is_err());
        assert_eq!(
            host.writes(),
            vec![w(&["-o", "0000,0001,0002"]), w(&["-o", "0001,0000,0002"])]
        );
    }

    /// A commit whose command action fails the first `failures` times it runs,
    /// counting each run in `counter`.
    fn flaky_commit(counter: &Path, failures: u32) -> Vec<SlotAction> {
        let mut actions = efibootmgr_commit();
        actions.push(SlotAction::Command {
            command: vec![
                "sh".to_string(),
                "-c".to_string(),
                format!(
                    "n=$(cat '{0}' 2>/dev/null || echo 0); echo $((n+1)) > '{0}'; [ \"$n\" -ge {1} ]",
                    counter.display(),
                    failures
                ),
            ],
        });
        actions
    }

    fn promoted_listing() -> &'static str {
        Box::leak(
            R8000_SLOTS
                .replace("BootOrder: 0001,0000,0002", "BootOrder: 0000,0001,0002")
                .into_boxed_str(),
        )
    }

    fn pending_a_to_b() -> PendingUpdate {
        let mut pending = pending_with_rollback(None);
        pending.previous_slot = "a".to_string();
        pending.new_slot = Some("b".to_string());
        pending
    }

    #[test]
    fn a_commit_that_fails_twice_then_succeeds_is_retried_and_never_undone() {
        let dir = TempDir::new().unwrap();
        let counter = dir.path().join("runs");
        let host = FakeEfiHost::new(vec![R8000_SLOTS, promoted_listing()]);
        let actions = flaky_commit(&counter, 2);
        commit_or_undo(&host, &actions, "b", &pending_a_to_b(), Duration::ZERO).unwrap();
        assert_eq!(fs::read_to_string(&counter).unwrap().trim(), "3");
        // The promotion is the only NVRAM write: no undo ran between the tries.
        assert_eq!(host.writes(), vec![w(&["-o", "0000,0001,0002"])]);
    }

    #[test]
    fn a_commit_that_keeps_failing_gives_up_after_three_tries_and_undoes_once() {
        let dir = TempDir::new().unwrap();
        let counter = dir.path().join("runs");
        let host = FakeEfiHost::new(vec![R8000_SLOTS, promoted_listing()]);
        let actions = flaky_commit(&counter, u32::MAX);
        let err = commit_or_undo(&host, &actions, "b", &pending_a_to_b(), Duration::ZERO)
            .unwrap_err()
            .to_string();
        assert_eq!(fs::read_to_string(&counter).unwrap().trim(), "3");
        assert_eq!(
            host.writes(),
            vec![w(&["-o", "0000,0001,0002"]), w(&["-o", "0001,0000,0002"])]
        );
        assert!(!err.is_empty());
    }

    #[test]
    fn commit_of_the_slot_already_first_writes_nothing() {
        let host = FakeEfiHost::new(vec![R8000_SLOTS]);
        commit_slot_actions(&host, &efibootmgr_commit(), "a", None).unwrap();
        assert!(host.writes().is_empty());
    }

    #[test]
    fn commit_activates_an_inactive_entry_already_first_in_boot_order() {
        let host = FakeEfiHost::new(vec![concat!(
            "BootCurrent: 0001\n",
            "BootOrder: 0000,0001\n",
            "Boot0000  boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001)\n",
            "Boot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001)\n",
        )]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(host.writes(), vec![w(&["-b", "0000", "-a"])]);
    }

    #[test]
    fn commit_promotes_and_activates_an_inactive_entry() {
        let host = FakeEfiHost::new(vec![concat!(
            "BootCurrent: 0001\n",
            "BootOrder: 0001,0000\n",
            "Boot0000  boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001)\n",
            "Boot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001)\n",
        )]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(
            host.writes(),
            vec![w(&["-o", "0000,0001"]), w(&["-b", "0000", "-a"])]
        );
    }

    #[test]
    fn a_failed_activate_write_fails_the_commit() {
        let mut host = FakeEfiHost::new(vec![concat!(
            "BootCurrent: 0001\n",
            "BootOrder: 0000,0001\n",
            "Boot0000  boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001)\n",
            "Boot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001)\n",
        )]);
        host.fail_on = Some("-a");
        let err = commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap_err();
        assert!(
            err.to_string().contains("efibootmgr -b 0000 -a failed"),
            "{err}"
        );
    }

    #[test]
    fn a_missing_entry_is_created_outside_boot_order_and_tried_once() {
        let host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY, R8000_AFTER_CREATE_ONLY_B]);
        apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b").unwrap();
        assert_eq!(host.writes(), vec![create_b(), w(&["-n", "0000"])]);
    }

    #[test]
    fn a_missing_entry_at_commit_is_created_and_put_first() {
        let host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY, R8000_AFTER_CREATE_ONLY_B]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(
            host.writes(),
            vec![create_b(), w(&["-o", "0000,0002,0003"])]
        );
    }

    #[test]
    fn commit_with_boot_order_unset_writes_just_the_slot() {
        let host = FakeEfiHost::new(vec![
            "BootCurrent: 0001\nBoot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001)\n",
            "BootCurrent: 0001\nBoot0000* boot-b\tHD(2,GPT,a2e0a8c1-0003-4b01-b000-000000000001)\nBoot0001* boot-a\tHD(1,GPT,a2e0a8c1-0003-4b01-a000-000000000001)\n",
        ]);
        commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap();
        assert_eq!(host.writes(), vec![create_b(), w(&["-o", "0000"])]);
    }

    #[test]
    fn a_slot_without_a_label_fails_before_touching_nvram() {
        let host = FakeEfiHost::new(vec![R8000_SLOTS]);
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "c")
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            OsUpdateError::ActivationFailed("No EFI boot entry label for slot 'c'".into())
                .to_string()
        );
        assert!(host.calls.borrow().is_empty());
    }

    #[test]
    fn a_missing_entry_with_no_partition_fails_without_creating() {
        let mut host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY]);
        host.partitions
            .insert("boot-b", Err("no partition labeled 'boot-b'".to_string()));
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b")
            .unwrap_err();
        assert!(err.to_string().contains("no partition labeled 'boot-b'"));
        assert!(host.writes().is_empty());
    }

    #[test]
    fn a_created_entry_that_never_appears_is_an_error_and_sets_nothing() {
        let host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY]);
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b")
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("created EFI boot entry 'boot-b', but efibootmgr does not list it"),
            "{err}"
        );
        assert_eq!(host.writes(), vec![create_b()]);
    }

    #[test]
    fn a_failed_create_stops_before_boot_next() {
        let mut host = FakeEfiHost::new(vec![R8000_FIRMWARE_ONLY]);
        host.fail_on = Some("-C");
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b")
            .unwrap_err();
        assert!(err.to_string().contains("Read-only file system"), "{err}");
        assert_eq!(host.writes(), vec![create_b()]);
    }

    #[test]
    fn a_failed_boot_next_write_is_reported() {
        let mut host = FakeEfiHost::new(vec![R8000_SLOTS]);
        host.fail_on = Some("-n");
        let err = apply_efibootmgr_action(&host, &slot_entries(), EfiBootVariable::BootNext, "b")
            .unwrap_err();
        assert!(
            err.to_string().contains("efibootmgr -n 0000 failed"),
            "{err}"
        );
    }

    #[test]
    fn a_failed_boot_order_write_fails_the_commit() {
        let mut host = FakeEfiHost::new(vec![R8000_SLOTS]);
        host.fail_on = Some("-o");
        let err = commit_slot_actions(&host, &efibootmgr_commit(), "b", None).unwrap_err();
        assert!(
            err.to_string()
                .contains("efibootmgr -o 0000,0001,0002 failed"),
            "{err}"
        );
    }

    fn fake_sysblock(disk: &str, parts: &[(&str, u32)]) -> TempDir {
        let tmp = TempDir::new().unwrap();
        let disk_dir = tmp.path().join("devices").join(disk);
        for (name, num) in parts {
            let dir = disk_dir.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("partition"), format!("{num}\n")).unwrap();
            std::os::unix::fs::symlink(&dir, tmp.path().join(name)).unwrap();
        }
        std::os::unix::fs::symlink(&disk_dir, tmp.path().join(disk)).unwrap();
        tmp
    }

    #[test]
    fn a_partition_resolves_to_its_disk_and_number() {
        let sys = fake_sysblock("sda", &[("sda1", 1), ("sda2", 2)]);
        assert_eq!(
            partition_location(sys.path(), "sda2"),
            Ok(Some(("sda".to_string(), 2)))
        );
    }

    #[test]
    fn an_nvme_partition_resolves_to_the_namespace() {
        let sys = fake_sysblock("nvme0n1", &[("nvme0n1p2", 2)]);
        assert_eq!(
            partition_location(sys.path(), "nvme0n1p2"),
            Ok(Some(("nvme0n1".to_string(), 2)))
        );
    }

    #[test]
    fn a_whole_disk_is_not_a_partition() {
        let sys = fake_sysblock("sda", &[("sda1", 1)]);
        assert_eq!(partition_location(sys.path(), "sda"), Ok(None));
    }

    /// A sysfs block class with a uevent per partition, the way the kernel
    /// publishes PARTNAME and PARTUUID. Each disk: (name, [(part, number,
    /// GPT name, PARTUUID)]).
    type FakePart<'a> = (&'a str, u32, &'a str, &'a str);

    fn fake_sysblock_uevents(disks: &[(&str, &[FakePart])]) -> TempDir {
        let tmp = TempDir::new().unwrap();
        populate_sysblock(tmp.path(), disks);
        tmp
    }

    fn populate_sysblock(sysblock: &Path, disks: &[(&str, &[FakePart])]) {
        for (disk, parts) in disks {
            let disk_dir = sysblock.join("devices").join(disk);
            fs::create_dir_all(&disk_dir).unwrap();
            fs::write(
                disk_dir.join("uevent"),
                format!("DEVNAME={disk}\nDEVTYPE=disk\n"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&disk_dir, sysblock.join(disk)).unwrap();
            for (name, num, partname, partuuid) in *parts {
                let dir = disk_dir.join(name);
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("partition"), format!("{num}\n")).unwrap();
                fs::write(
                    dir.join("uevent"),
                    format!(
                        "DEVNAME={name}\nDEVTYPE=partition\nPARTN={num}\nPARTNAME={partname}\nPARTUUID={partuuid}\n"
                    ),
                )
                .unwrap();
                std::os::unix::fs::symlink(&dir, sysblock.join(name)).unwrap();
            }
        }
    }

    const BOOTED_SDA: (&str, &[FakePart]) = (
        "sda",
        &[("sda1", 1, "boot-a", A_UUID), ("sda2", 2, "boot-b", B_UUID)],
    );

    #[test]
    fn the_slot_partition_is_found_on_the_booted_disk() {
        let sys = fake_sysblock_uevents(&[BOOTED_SDA]);
        assert_eq!(
            slot_partition_on_booted_disk(
                sys.path(),
                Path::new(NO_DEV),
                PRE_6_13,
                A_UUID,
                "boot-b"
            ),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_same_named_partition_on_another_disk_is_never_chosen() {
        // The stick sorts first and carries the same GPT names.
        let stick: (&str, &[FakePart]) = (
            "sdb",
            &[
                ("sdb1", 1, "boot-a", "11111111-0000-4000-8000-000000000001"),
                ("sdb2", 2, "boot-b", "11111111-0000-4000-8000-000000000002"),
            ],
        );
        let sys = fake_sysblock_uevents(&[stick, BOOTED_SDA]);
        assert_eq!(
            slot_partition_on_booted_disk(
                sys.path(),
                Path::new(NO_DEV),
                PRE_6_13,
                A_UUID,
                "boot-b"
            ),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn the_booted_esp_being_found_on_nvme_names_the_namespace() {
        let nvme: (&str, &[FakePart]) = (
            "nvme0n1",
            &[
                ("nvme0n1p1", 1, "boot-a", A_UUID),
                ("nvme0n1p2", 2, "boot-b", B_UUID),
            ],
        );
        let sys = fake_sysblock_uevents(&[nvme]);
        assert_eq!(
            slot_partition_on_booted_disk(
                sys.path(),
                Path::new(NO_DEV),
                PRE_6_13,
                A_UUID,
                "boot-b"
            ),
            Ok(SlotPartition {
                disk: "/dev/nvme0n1".to_string(),
                number: 2,
                partuuid: B_UUID.to_string(),
            })
        );
    }

    #[test]
    fn a_disk_cloned_from_the_booted_one_is_refused() {
        let clone: (&str, &[FakePart]) = (
            "sdb",
            &[("sdb1", 1, "boot-a", A_UUID), ("sdb2", 2, "boot-b", B_UUID)],
        );
        let sys = fake_sysblock_uevents(&[BOOTED_SDA, clone]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            A_UUID,
            "boot-b",
        )
        .unwrap_err();
        assert!(err.contains("sda1") && err.contains("sdb1"), "{err}");
    }

    #[test]
    fn an_unreadable_uevent_never_passes_the_partuuid_uniqueness_check() {
        // Read as "no PARTUUID", the clone's copy would vanish and sda1 pass.
        let clone: (&str, &[FakePart]) = (
            "sdb",
            &[("sdb1", 1, "boot-a", A_UUID), ("sdb2", 2, "boot-b", B_UUID)],
        );
        let sys = fake_sysblock_uevents(&[BOOTED_SDA, clone]);
        let uevent = sys.path().join("sdb1/uevent");
        fs::remove_file(&uevent).unwrap();
        fs::create_dir(&uevent).unwrap();
        let err = unique_partition_with_partuuid(sys.path(), Path::new(NO_DEV), PRE_6_13, A_UUID)
            .unwrap_err();
        assert!(err.starts_with("cannot read "), "{err}");
        assert!(err.contains("sdb1/uevent"), "{err}");
    }

    #[test]
    fn a_clone_of_only_the_slot_partition_is_refused() {
        let partial: (&str, &[FakePart]) = ("sdb", &[("sdb2", 2, "boot-b", B_UUID)]);
        let sys = fake_sysblock_uevents(&[BOOTED_SDA, partial]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            A_UUID,
            "boot-b",
        )
        .unwrap_err();
        assert!(err.contains("sda2") && err.contains("sdb2"), "{err}");
    }

    #[test]
    fn a_booted_esp_no_partition_carries_is_an_error() {
        let sys = fake_sysblock_uevents(&[BOOTED_SDA]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            "ffffffff-0000-4000-8000-000000000000",
            "boot-b",
        )
        .unwrap_err();
        assert!(
            err.contains("ffffffff-0000-4000-8000-000000000000"),
            "{err}"
        );
    }

    #[test]
    fn a_label_absent_from_the_booted_disk_is_an_error_even_if_another_disk_has_it() {
        let only_a: (&str, &[FakePart]) = ("sda", &[("sda1", 1, "boot-a", A_UUID)]);
        let stick: (&str, &[FakePart]) = (
            "sdb",
            &[("sdb2", 2, "boot-b", "11111111-0000-4000-8000-000000000002")],
        );
        let sys = fake_sysblock_uevents(&[only_a, stick]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            A_UUID,
            "boot-b",
        )
        .unwrap_err();
        assert!(
            err.contains("no partition labeled 'boot-b' on /dev/sda"),
            "{err}"
        );
    }

    #[test]
    fn a_gpt_name_is_matched_exactly_not_as_a_prefix() {
        let prefixed: (&str, &[FakePart]) = (
            "sda",
            &[
                ("sda1", 1, "boot-a", A_UUID),
                (
                    "sda3",
                    3,
                    "boot-b-old",
                    "22222222-0000-4000-8000-000000000003",
                ),
            ],
        );
        let sys = fake_sysblock_uevents(&[prefixed]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            A_UUID,
            "boot-b",
        )
        .unwrap_err();
        assert!(
            err.contains("no partition labeled 'boot-b' on /dev/sda"),
            "{err}"
        );
    }

    #[test]
    fn a_slot_partition_with_an_empty_partuuid_is_not_located() {
        // An empty value would otherwise match every HD() path by substring.
        let empty: (&str, &[FakePart]) = (
            "sda",
            &[("sda1", 1, "boot-a", A_UUID), ("sda2", 2, "boot-b", "")],
        );
        let sys = fake_sysblock_uevents(&[empty]);
        let err = slot_partition_on_booted_disk(
            sys.path(),
            Path::new(NO_DEV),
            PRE_6_13,
            A_UUID,
            "boot-b",
        )
        .unwrap_err();
        assert!(err.contains("sda2 has no PARTUUID"), "{err}");
    }

    /// Stands in for /dev where no disk may be read.
    const NO_DEV: &str = "/nonexistent/dev";

    const SECTOR: usize = 512;

    const PRE_6_13: PartuuidSource = PartuuidSource::UeventOrGpt { force_gpt: false };
    const PRE_6_13_GPT: PartuuidSource = PartuuidSource::UeventOrGpt { force_gpt: true };

    /// First and last LBA of GPT entry `n` in [`gpt_disk`]. The reader does
    /// not bound entries by the disk size, so the images stay small.
    fn entry_lbas(n: u32) -> (u64, u64) {
        let first = u64::from(n) * 2048;
        (first, first + 1023)
    }

    /// Writes the sysfs start and size of `part`, in 512-byte sectors, as the
    /// kernel derives them from GPT entry `n` of a disk with `lbs`-byte blocks.
    fn set_part_sectors_from_entry(sysblock: &Path, part: &str, n: u32, lbs: u64) {
        let (first, last) = entry_lbas(n);
        let ssz = lbs / 512;
        set_part_sectors(sysblock, part, first * ssz, (last - first + 1) * ssz);
    }

    fn set_part_sectors(sysblock: &Path, part: &str, start: u64, size: u64) {
        let dir = sysblock.join(part);
        fs::write(dir.join("start"), format!("{start}\n")).unwrap();
        fs::write(dir.join("size"), format!("{size}\n")).unwrap();
    }

    fn strip_uevent_partuuid(sysblock: &Path, part: &str) {
        let uevent = sysblock.join(part).join("uevent");
        let text = fs::read_to_string(&uevent).unwrap();
        let kept: String = text
            .lines()
            .filter(|l| !l.starts_with("PARTUUID="))
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(&uevent, kept).unwrap();
    }

    /// A disk image with a protective MBR and primary and backup GPTs of
    /// `slots` entries giving entry `n` (1-based) the GUID `uuid` for each
    /// `(n, uuid)`.
    fn gpt_disk(parts: &[(u32, &str)], slots: usize) -> Vec<u8> {
        gpt_disk_with_block_size(parts, slots, SECTOR)
    }

    fn gpt_disk_with_block_size(parts: &[(u32, &str)], slots: usize, lbs: usize) -> Vec<u8> {
        let mut entries = vec![0u8; slots * GPT_ENTRY_SIZE];
        for (n, uuid) in parts {
            let e = &mut entries[(*n as usize - 1) * GPT_ENTRY_SIZE..][..GPT_ENTRY_SIZE];
            e[..16].fill(0xaa);
            e[16..32].copy_from_slice(&uuid::Uuid::parse_str(uuid).unwrap().to_bytes_le());
            let (first, last) = entry_lbas(*n);
            e[32..40].copy_from_slice(&first.to_le_bytes());
            e[40..48].copy_from_slice(&last.to_le_bytes());
        }
        let array = entries.len().div_ceil(lbs);
        let last = 2 * array + 66;
        let mut img = vec![0u8; (last + 1) * lbs];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[510..512].copy_from_slice(&[0x55, 0xaa]);
        for (lba, other, entries_lba) in [(1, last, 2), (last, 1, last - array)] {
            let mut h = vec![0u8; GPT_HEADER_MIN_SIZE];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&(GPT_HEADER_MIN_SIZE as u32).to_le_bytes());
            h[24..32].copy_from_slice(&(lba as u64).to_le_bytes());
            h[32..40].copy_from_slice(&(other as u64).to_le_bytes());
            h[40..48].copy_from_slice(&(array as u64 + 2).to_le_bytes());
            h[48..56].copy_from_slice(&((last - array - 1) as u64).to_le_bytes());
            h[72..80].copy_from_slice(&(entries_lba as u64).to_le_bytes());
            h[80..84].copy_from_slice(&(slots as u32).to_le_bytes());
            h[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
            h[88..92].copy_from_slice(&crc32fast::hash(&entries).to_le_bytes());
            let crc = crc32fast::hash(&h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            img[lba * lbs..][..h.len()].copy_from_slice(&h);
            img[entries_lba * lbs..][..entries.len()].copy_from_slice(&entries);
        }
        img
    }

    fn gpt_image(parts: &[(u32, &str)]) -> Vec<u8> {
        gpt_disk(parts, 128)
    }

    /// Applies `edit` to the primary GPT header of `disk` and re-seals its CRC.
    fn edit_primary_gpt_header(dev: &Path, disk: &str, edit: impl Fn(&mut [u8])) {
        let mut img = fs::read(dev.join(disk)).unwrap();
        let h = &mut img[SECTOR..SECTOR + GPT_HEADER_MIN_SIZE];
        edit(h);
        h[16..20].fill(0);
        let crc = crc32fast::hash(h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        fs::write(dev.join(disk), img).unwrap();
    }

    /// `disks` as a kernel before 6.13 shows them: no PARTUUID in any uevent,
    /// each GUID only in the GPT of the disk image at `<dev>/<disk>`.
    fn fake_pre_6_13(disks: &[(&str, &[FakePart])]) -> (TempDir, TempDir) {
        let sys = fake_sysblock_uevents(disks);
        let dev = TempDir::new().unwrap();
        for (disk, parts) in disks {
            let queue = sys.path().join(disk).join("queue");
            fs::create_dir_all(&queue).unwrap();
            fs::write(queue.join("logical_block_size"), "512\n").unwrap();
            for &(name, n, ..) in *parts {
                strip_uevent_partuuid(sys.path(), name);
                set_part_sectors_from_entry(sys.path(), name, n, 512);
            }
            let guids: Vec<(u32, &str)> = parts.iter().map(|&(_, n, _, u)| (n, u)).collect();
            fs::write(dev.path().join(disk), gpt_image(&guids)).unwrap();
        }
        (sys, dev)
    }

    const CLONE_SDB: (&str, &[FakePart]) = (
        "sdb",
        &[("sdb1", 1, "boot-a", A_UUID), ("sdb2", 2, "boot-b", B_UUID)],
    );

    #[test]
    fn without_uevent_partuuids_the_slot_partition_is_found_from_the_gpt() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn without_uevent_partuuids_a_cloned_disk_is_still_refused() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA, CLONE_SDB]);
        let err = slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b")
            .unwrap_err();
        assert!(err.contains("sda1") && err.contains("sdb1"), "{err}");
    }

    #[test]
    fn without_uevent_partuuids_a_booted_esp_no_gpt_carries_is_an_error() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let missing = "ffffffff-0000-4000-8000-000000000000";
        let err =
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, missing, "boot-b")
                .unwrap_err();
        assert_eq!(err, format!("no partition carries PARTUUID {missing}"));
    }

    #[test]
    fn without_uevent_partuuids_an_unreadable_disk_fails_the_uniqueness_check() {
        // Skipped, sdb's copy of the booted ESP would go unseen.
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA, CLONE_SDB]);
        fs::remove_file(dev.path().join("sdb")).unwrap();
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert!(
            err.starts_with("cannot read ") && err.contains("sdb"),
            "{err}"
        );
    }

    #[test]
    fn an_unused_gpt_entry_gives_its_partition_no_partuuid() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        fs::write(dev.path().join("sda"), gpt_image(&[(1, A_UUID)])).unwrap();
        let err = slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b")
            .unwrap_err();
        assert!(err.contains("sda2 has no PARTUUID"), "{err}");
    }

    const NOT_ACCEPTED: &str = "has a GPT protective MBR but no GPT the kernel accepts";

    #[test]
    fn a_corrupt_primary_gpt_header_is_an_error_without_the_gpt_parameter() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let mut img = fs::read(dev.path().join("sda")).unwrap();
        img[SECTOR + 40] ^= 0xff;
        fs::write(dev.path().join("sda"), img).unwrap();
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert!(err.contains(NOT_ACCEPTED), "{err}");
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13_GPT, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_primary_gpt_with_usable_lbas_beyond_the_disk_is_rejected() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let stale = "5a1e0000-0000-4000-8000-000000000002";
        let mut img = fs::read(dev.path().join("sda")).unwrap();
        let array = &mut img[2 * SECTOR..][..128 * GPT_ENTRY_SIZE];
        array[GPT_ENTRY_SIZE + 16..][..16]
            .copy_from_slice(&uuid::Uuid::parse_str(stale).unwrap().to_bytes_le());
        let array_crc = crc32fast::hash(array);
        let beyond = (img.len() / SECTOR) as u64;
        fs::write(dev.path().join("sda"), img).unwrap();
        edit_primary_gpt_header(dev.path(), "sda", |h| {
            h[48..56].copy_from_slice(&beyond.to_le_bytes());
            h[88..92].copy_from_slice(&array_crc.to_le_bytes());
        });
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert!(err.contains(NOT_ACCEPTED), "{err}");
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13_GPT, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_gpt_with_16384_entries_is_read() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let big = gpt_disk(&[(1, A_UUID), (2, B_UUID)], 16384);
        fs::write(dev.path().join("sda"), big).unwrap();
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_gpt_entry_array_beyond_the_kernel_cap_is_an_error() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        edit_primary_gpt_header(dev.path(), "sda", |h| {
            h[80..84].copy_from_slice(&32769u32.to_le_bytes());
        });
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert!(err.contains("declares a 4194432-byte entry array"), "{err}");
    }

    #[test]
    fn a_protective_mbr_record_starting_at_lba_0_is_rejected() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let mut img = fs::read(dev.path().join("sda")).unwrap();
        img[446 + 8..446 + 12].fill(0);
        fs::write(dev.path().join("sda"), img).unwrap();
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert!(err.contains(NOT_ACCEPTED), "{err}");
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13_GPT, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_gpt_without_a_protective_mbr_is_ignored() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        let mut img = fs::read(dev.path().join("sda")).unwrap();
        img[446 + 4] = 0x83;
        fs::write(dev.path().join("sda"), img).unwrap();
        let err =
            unique_partition_with_partuuid(sys.path(), dev.path(), PRE_6_13, A_UUID).unwrap_err();
        assert_eq!(err, format!("no partition carries PARTUUID {A_UUID}"));
    }

    #[test]
    fn from_6_13_a_partition_without_a_uevent_partuuid_never_reads_its_disk() {
        // sdb1 was added by partx, and sdb cannot be read.
        let partx: (&str, &[FakePart]) = ("sdb", &[("sdb1", 1, "", "")]);
        let sys = fake_sysblock_uevents(&[BOOTED_SDA, partx]);
        strip_uevent_partuuid(sys.path(), "sdb1");
        assert_eq!(
            slot_partition_on_booted_disk(
                sys.path(),
                Path::new(NO_DEV),
                PartuuidSource::Uevent,
                A_UUID,
                "boot-b"
            ),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn before_6_13_a_partition_its_gpt_entry_does_not_span_gets_no_partuuid() {
        // sdb carries a copy of the booted GPT, but its partitions came from
        // blkdevparts=.
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA, CLONE_SDB]);
        let (first, last) = entry_lbas(1);
        set_part_sectors(sys.path(), "sdb1", first, last - first);
        let (first, last) = entry_lbas(2);
        set_part_sectors(sys.path(), "sdb2", first + 1, last - first + 1);
        assert_eq!(
            partition_uuid(sys.path(), dev.path(), "sdb1", PRE_6_13),
            Ok(None)
        );
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn a_gpt_entry_is_matched_in_512_byte_sectors_on_a_4096_byte_block_disk() {
        let (sys, dev) = fake_pre_6_13(&[BOOTED_SDA]);
        fs::write(sys.path().join("sda/queue/logical_block_size"), "4096\n").unwrap();
        let img = gpt_disk_with_block_size(&[(1, A_UUID), (2, B_UUID)], 128, 4096);
        fs::write(dev.path().join("sda"), img).unwrap();
        set_part_sectors_from_entry(sys.path(), "sda1", 1, 4096);
        set_part_sectors_from_entry(sys.path(), "sda2", 2, 4096);
        assert_eq!(
            slot_partition_on_booted_disk(sys.path(), dev.path(), PRE_6_13, A_UUID, "boot-b"),
            Ok(slot_partition(2, B_UUID))
        );
    }

    #[test]
    fn the_kernel_version_is_read_from_plain_and_vendor_releases() {
        assert_eq!(kernel_version("6.6.151-yocto-standard\n"), Some((6, 6)));
        assert_eq!(kernel_version("6.12.9"), Some((6, 12)));
        assert_eq!(kernel_version("6.13-rc1"), Some((6, 13)));
        assert_eq!(kernel_version("5.15.0-91-generic"), Some((5, 15)));
        assert_eq!(kernel_version("6.10+"), Some((6, 10)));
        assert_eq!(kernel_version("7.0"), Some((7, 0)));
        assert_eq!(kernel_version(""), None);
        assert_eq!(kernel_version("6"), None);
        assert_eq!(kernel_version("v6.6"), None);
        assert_eq!(kernel_version("6.x"), None);
    }

    #[test]
    fn only_kernels_before_6_13_read_the_gpt() {
        assert_eq!(partuuid_source("6.6.151-yocto-standard", "quiet"), PRE_6_13);
        assert_eq!(partuuid_source("6.12.30", "gpt quiet"), PRE_6_13_GPT);
        assert_eq!(partuuid_source("6.13.0", "gpt"), PartuuidSource::Uevent);
        assert_eq!(
            partuuid_source("6.18.2-yocto-standard", ""),
            PartuuidSource::Uevent
        );
        assert_eq!(partuuid_source("7.0.1", ""), PartuuidSource::Uevent);
        assert_eq!(partuuid_source("", "gpt"), PartuuidSource::Uevent);
    }

    #[test]
    fn the_gpt_kernel_parameter_is_found_before_init_arguments() {
        assert!(kernel_forces_gpt("gpt root=/dev/sda2"));
        assert!(kernel_forces_gpt("root=/dev/sda2 gpt quiet"));
        assert!(kernel_forces_gpt("quiet\tgpt\n"));
        assert!(kernel_forces_gpt("gpt=1"));
        assert!(!kernel_forces_gpt("root=PARTUUID=gpt quiet"));
        assert!(!kernel_forces_gpt("quiet -- gpt"));
        assert!(!kernel_forces_gpt("quiet \"--\" gpt"));
        assert!(kernel_forces_gpt("quiet --=1 gpt"));
    }

    #[test]
    fn a_gpt_word_inside_a_quoted_kernel_parameter_is_not_the_gpt_parameter() {
        assert!(!kernel_forces_gpt("dyndbg=\"format gpt +p\" quiet"));
        assert!(!kernel_forces_gpt("\"dyndbg=format gpt +p\" quiet"));
        assert!(kernel_forces_gpt("dyndbg=\"format gpt +p\" gpt"));
    }

    #[test]
    fn a_quoted_gpt_kernel_parameter_is_the_gpt_parameter() {
        assert!(kernel_forces_gpt("quiet \"gpt\""));
        assert!(kernel_forces_gpt("\"gpt=1\" quiet"));
    }

    #[test]
    fn an_unterminated_kernel_cmdline_quote_runs_to_the_end() {
        assert!(!kernel_forces_gpt("dyndbg=\"format gpt"));
        assert!(!kernel_forces_gpt("\"quiet gpt"));
        assert!(kernel_forces_gpt("\"gpt quiet"));
        assert!(!kernel_forces_gpt("quiet \""));
    }

    /// A Jetson provisioned to both media: the SD card and the NVMe carry the
    /// same GPT names, and the SD card sorts first, as in the field report.
    const SD: (&str, &[FakePart]) = (
        "mmcblk0",
        &[
            (
                "mmcblk0p1",
                1,
                "APP",
                "51000000-0000-4000-8000-000000000001",
            ),
            (
                "mmcblk0p2",
                2,
                "APP_b",
                "51000000-0000-4000-8000-000000000002",
            ),
        ],
    );
    const NVME: (&str, &[FakePart]) = (
        "nvme0n1",
        &[
            (
                "nvme0n1p1",
                1,
                "APP",
                "4e000000-0000-4000-8000-000000000001",
            ),
            (
                "nvme0n1p2",
                2,
                "APP_b",
                "4e000000-0000-4000-8000-000000000002",
            ),
        ],
    );

    /// An overlay or tmpfs root: an anonymous device (major 0) that has no
    /// dev/block entry.
    fn anon_dev() -> u64 {
        libc::makedev(0, 42)
    }

    /// First minors of the fake disks and dm devices. root/'s real device
    /// number must never name a fake, or a test would anchor to a fake
    /// partition by accident. A real block major can be anything (dm, zram and
    /// virtio-blk take dynamic ones from 254 down), so the fakes use the
    /// anonymous major 0 with minors far above the ones the kernel hands out to
    /// tmpfs and btrfs mounts.
    const FAKE_DISK_MINOR: u32 = 0x8_0000;
    const FAKE_DM_MINOR: u32 = 0xf_0000;

    /// A scratch system: `sys/` (class/block and dev/block), `dev/` (a file per
    /// partition plus udev's by-partlabel links) and `root/`, the directory
    /// standing in for `/`. Every disk and partition gets its own maj:min, as
    /// the kernel gives them, so a lookup that ignores the device number lands
    /// on the wrong device.
    struct FakeSys {
        _dir: TempDir,
        root: PathBuf,
        sys: PathBuf,
        dev: PathBuf,
        devs: HashMap<String, u64>,
        next_dm: u32,
    }

    impl FakeSys {
        fn new(disks: &[(&str, &[FakePart])]) -> Self {
            let dir = TempDir::new().unwrap();
            let root = dir.path().join("root");
            let sys = dir.path().join("sys");
            let dev = dir.path().join("dev");
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(sys.join("class/block")).unwrap();
            fs::create_dir_all(sys.join("dev/block")).unwrap();
            fs::create_dir_all(dev.join("disk/by-partlabel")).unwrap();
            populate_sysblock(&sys.join("class/block"), disks);
            let mut fake = FakeSys {
                _dir: dir,
                root,
                sys,
                dev,
                devs: HashMap::new(),
                next_dm: 0,
            };
            for (i, (disk, parts)) in disks.iter().enumerate() {
                let minor = FAKE_DISK_MINOR + 256 * i as u32;
                fake.add_dev(disk, libc::makedev(0, minor));
                for (name, num, partname, _) in *parts {
                    fake.add_dev(name, libc::makedev(0, minor + num));
                    fs::write(fake.dev.join(name), "").unwrap();
                    // udev keeps one link per label; the first disk listed wins.
                    let link = fake.dev.join("disk/by-partlabel").join(partname);
                    if !partname.is_empty() && fs::symlink_metadata(&link).is_err() {
                        std::os::unix::fs::symlink(format!("../../{name}"), link).unwrap();
                    }
                }
            }
            fake
        }

        fn sysblock(&self) -> PathBuf {
            self.sys.join("class/block")
        }

        fn add_dev(&mut self, name: &str, dev: u64) {
            std::os::unix::fs::symlink(
                self.sysblock().join(name),
                self.sys.join("dev/block").join(dev_maj_min(dev)),
            )
            .unwrap();
            self.devs.insert(name.to_string(), dev);
        }

        /// The device number of `name`, as `/` would report it if mounted
        /// from it.
        fn dev(&self, name: &str) -> u64 {
            self.devs[name]
        }

        /// A device-mapper device stacked on `slaves`, the way the kernel
        /// lists a dm device's backing devices under `slaves/`.
        fn add_dm(&mut self, slaves: &[&str]) -> u64 {
            let name = format!("dm-{}", self.next_dm);
            let dir = self.sysblock().join("devices/virtual").join(&name);
            fs::create_dir_all(dir.join("slaves")).unwrap();
            fs::write(
                dir.join("uevent"),
                format!("DEVNAME={name}\nDEVTYPE=disk\n"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&dir, self.sysblock().join(&name)).unwrap();
            for slave in slaves {
                std::os::unix::fs::symlink(
                    self.sysblock().join(slave),
                    dir.join("slaves").join(slave),
                )
                .unwrap();
            }
            let dev = libc::makedev(0, FAKE_DM_MINOR + self.next_dm);
            self.next_dm += 1;
            self.add_dev(&name, dev);
            dev
        }

        /// Make root/ (whose real device number is a tmpfs or disk one) look
        /// mounted from `part`, by pointing its dev/block entry there.
        fn boot_from(&self, part: &str) {
            let dev = fs::metadata(&self.root).unwrap().dev();
            let link = self.sys.join("dev/block").join(dev_maj_min(dev));
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(self.sysblock().join(part), link).unwrap();
        }

        /// Make reading `part`'s uevent fail (EISDIR), the way an I/O or
        /// permission error would.
        fn break_uevent(&self, part: &str) {
            self.break_attr(part, "uevent");
        }

        /// Make reading `part`'s sysfs attribute `attr` fail (EISDIR).
        fn break_attr(&self, part: &str, attr: &str) {
            let path = self.sysblock().join(part).join(attr);
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
        }

        fn host(&self) -> BlockHost<'_> {
            BlockHost {
                root: &self.root,
                sys: &self.sys,
                dev: &self.dev,
            }
        }
    }

    fn write_failure(r: Result<impl std::fmt::Debug, OsUpdateError>) -> String {
        match r {
            Err(OsUpdateError::ArtifactWriteFailed(m)) => m,
            other => panic!("expected ArtifactWriteFailed, got {other:?}"),
        }
    }

    #[test]
    fn the_booted_partition_and_its_disk_come_from_the_root_device_number() {
        let sys = FakeSys::new(&[SD, NVME]);
        for (part, disk) in [
            ("mmcblk0p1", "mmcblk0"),
            ("mmcblk0p2", "mmcblk0"),
            ("nvme0n1p1", "nvme0n1"),
            ("nvme0n1p2", "nvme0n1"),
        ] {
            assert_eq!(
                booted_partition(&sys.sys, sys.dev(part)),
                Ok(Some(BootedPartition {
                    part: part.to_string(),
                    disk: disk.to_string(),
                })),
                "root on {part}"
            );
        }
    }

    #[test]
    fn an_overlay_root_has_no_booted_partition() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(booted_partition(&sys.sys, anon_dev()), Ok(None));
    }

    #[test]
    fn a_whole_disk_root_has_no_booted_partition() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(booted_partition(&sys.sys, sys.dev("nvme0n1")), Ok(None));
    }

    #[test]
    fn a_dm_root_without_backing_devices_has_no_booted_partition() {
        let mut sys = FakeSys::new(&[NVME]);
        let dm = sys.add_dm(&[]);
        assert_eq!(booted_partition(&sys.sys, dm), Ok(None));
    }

    #[test]
    fn a_dm_root_anchors_to_its_single_backing_partition() {
        let mut sys = FakeSys::new(&[SD, NVME]);
        let dm = sys.add_dm(&["nvme0n1p1"]);
        assert_eq!(
            booted_partition(&sys.sys, dm),
            Ok(Some(BootedPartition {
                part: "nvme0n1p1".to_string(),
                disk: "nvme0n1".to_string(),
            }))
        );
    }

    #[test]
    fn a_stacked_dm_root_is_followed_to_the_partition_at_the_bottom() {
        let mut sys = FakeSys::new(&[SD, NVME]);
        sys.add_dm(&["mmcblk0p1"]); // dm-0, the verity layer
        let crypt = sys.add_dm(&["dm-0"]);
        assert_eq!(
            booted_partition(&sys.sys, crypt),
            Ok(Some(BootedPartition {
                part: "mmcblk0p1".to_string(),
                disk: "mmcblk0".to_string(),
            }))
        );
    }

    #[test]
    fn a_dm_root_over_several_devices_has_no_booted_partition() {
        // dm-verity with its hash tree on a partition of its own.
        let mut sys = FakeSys::new(&[SD, NVME]);
        let dm = sys.add_dm(&["nvme0n1p1", "nvme0n1p2"]);
        assert_eq!(booted_partition(&sys.sys, dm), Ok(None));
    }

    #[test]
    fn a_dm_cycle_stops_at_the_depth_limit() {
        // dm-0 and dm-1 each list the other as a slave.
        let mut sys = FakeSys::new(&[NVME]);
        sys.add_dm(&["dm-1"]);
        let dm = sys.add_dm(&["dm-0"]);
        assert_eq!(booted_partition(&sys.sys, dm), Ok(None));
        assert_eq!(
            resolve_label(&sys.sys, dm, "APP_b"),
            Ok(LabelTarget::ByPartlabel)
        );
    }

    #[test]
    fn a_dm_verity_root_resolves_slots_on_its_backing_disk() {
        let mut sys = FakeSys::new(&[SD, NVME]);
        let dm = sys.add_dm(&["nvme0n1p1"]);
        assert_eq!(
            resolve_label(&sys.sys, dm, "APP_b"),
            Ok(LabelTarget::OnBootedDisk("nvme0n1p2".to_string()))
        );
        assert_eq!(
            resolve_label(&sys.sys, dm, "APP"),
            Err(
                "refusing to write 'APP': /dev/nvme0n1p1 is the running root filesystem"
                    .to_string()
            )
        );
    }

    #[test]
    fn booted_from_nvme_with_the_sd_card_also_labelled_resolves_on_nvme() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b"),
            Ok(LabelTarget::OnBootedDisk("nvme0n1p2".to_string()))
        );
    }

    #[test]
    fn booted_from_the_sd_card_resolves_on_the_sd_card() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("mmcblk0p1"), "APP_b"),
            Ok(LabelTarget::OnBootedDisk("mmcblk0p2".to_string()))
        );
    }

    #[test]
    fn booted_from_sda_with_a_labelled_stick_resolves_on_sda() {
        let stick: (&str, &[FakePart]) = (
            "sdb",
            &[
                (
                    "sdb1",
                    1,
                    "rootfs-a",
                    "11111111-0000-4000-8000-000000000001",
                ),
                (
                    "sdb2",
                    2,
                    "rootfs-b",
                    "11111111-0000-4000-8000-000000000002",
                ),
            ],
        );
        let sda: (&str, &[FakePart]) = (
            "sda",
            &[
                ("sda1", 1, "rootfs-a", A_UUID),
                ("sda2", 2, "rootfs-b", B_UUID),
            ],
        );
        let sys = FakeSys::new(&[stick, sda]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("sda1"), "rootfs-b"),
            Ok(LabelTarget::OnBootedDisk("sda2".to_string()))
        );
    }

    const NVME_APP_B_TWICE: (&str, &[FakePart]) = (
        "nvme0n1",
        &[
            (
                "nvme0n1p1",
                1,
                "APP",
                "4e000000-0000-4000-8000-000000000001",
            ),
            (
                "nvme0n1p2",
                2,
                "APP_b",
                "4e000000-0000-4000-8000-000000000002",
            ),
            (
                "nvme0n1p3",
                3,
                "APP_b",
                "4e000000-0000-4000-8000-000000000003",
            ),
        ],
    );

    #[test]
    fn two_partitions_with_the_label_on_the_booted_disk_are_refused() {
        let sys = FakeSys::new(&[NVME_APP_B_TWICE]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b"),
            Err(
                "more than one partition on /dev/nvme0n1 is labeled 'APP_b' \
                 (nvme0n1p2, nvme0n1p3); refusing to pick one"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_label_only_on_another_disk_is_an_error_naming_that_disk() {
        let no_b: (&str, &[FakePart]) = (
            "nvme0n1",
            &[(
                "nvme0n1p1",
                1,
                "APP",
                "4e000000-0000-4000-8000-000000000001",
            )],
        );
        let sys = FakeSys::new(&[SD, no_b]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b"),
            Err(
                "no partition labeled 'APP_b' on /dev/nvme0n1, the booted disk; \
                 /dev/mmcblk0p2 on another disk carries it and is not written"
                    .to_string()
            )
        );
    }

    #[test]
    fn the_running_root_partition_is_never_a_write_target() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP"),
            Err(
                "refusing to write 'APP': /dev/nvme0n1p1 is the running root filesystem"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_unique_label_with_a_non_partition_root_falls_back_to_by_partlabel() {
        let sys = FakeSys::new(&[NVME]);
        assert_eq!(
            resolve_label(&sys.sys, anon_dev(), "APP_b"),
            Ok(LabelTarget::ByPartlabel)
        );
    }

    /// An i.MX eMMC with dm-verity roots: each slot's data and its hash tree
    /// live on partitions of their own, so `/` never reduces to one partition.
    const VERITY_MMC: (&str, &[FakePart]) = (
        "mmcblk2",
        &[
            (
                "mmcblk2p1",
                1,
                "rootfs-a",
                "66666666-0000-4000-8000-000000000001",
            ),
            (
                "mmcblk2p2",
                2,
                "rootfs-a-hash",
                "66666666-0000-4000-8000-000000000002",
            ),
            (
                "mmcblk2p3",
                3,
                "rootfs-b",
                "66666666-0000-4000-8000-000000000003",
            ),
            (
                "mmcblk2p4",
                4,
                "rootfs-b-hash",
                "66666666-0000-4000-8000-000000000004",
            ),
        ],
    );

    #[test]
    fn a_unique_label_with_an_unanchored_dm_root_falls_back_to_by_partlabel() {
        let mut sys = FakeSys::new(&[VERITY_MMC]);
        let dm = sys.add_dm(&["mmcblk2p1", "mmcblk2p2"]);
        assert_eq!(
            resolve_label(&sys.sys, dm, "rootfs-b"),
            Ok(LabelTarget::ByPartlabel)
        );
    }

    #[test]
    fn an_unanchored_dm_root_refuses_the_data_partition_it_runs_from() {
        let mut sys = FakeSys::new(&[VERITY_MMC]);
        let dm = sys.add_dm(&["mmcblk2p1", "mmcblk2p2"]);
        assert_eq!(
            resolve_label(&sys.sys, dm, "rootfs-a"),
            Err(
                "refusing to write 'rootfs-a': /dev/mmcblk2p1 backs the running root filesystem"
                    .to_string()
            )
        );
    }

    #[test]
    fn an_unanchored_dm_root_refuses_the_hash_partition_beneath_a_stacked_layer() {
        let mut sys = FakeSys::new(&[VERITY_MMC]);
        sys.add_dm(&["mmcblk2p1", "mmcblk2p2"]); // dm-0, the verity layer
        let crypt = sys.add_dm(&["dm-0"]);
        assert_eq!(
            resolve_label(&sys.sys, crypt, "rootfs-a-hash"),
            Err(
                "refusing to write 'rootfs-a-hash': /dev/mmcblk2p2 backs the running root \
                 filesystem"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_by_partlabel_link_no_partition_reports_is_refused() {
        // udev and sysfs disagree: the link exists, but no uevent carries the
        // name, so uniqueness cannot be checked.
        let sys = FakeSys::new(&[NVME]);
        std::os::unix::fs::symlink("../../nvme0n1p2", sys.dev.join("disk/by-partlabel/ghost"))
            .unwrap();
        let err = write_failure(resolve_partition_in(&sys.host(), "ghost"));
        assert_eq!(
            err,
            "no partition reports PARTNAME 'ghost' in sysfs; cannot verify it is unique"
        );
    }

    #[test]
    fn a_non_utf8_uevent_beside_the_partitions_does_not_stop_the_lookup() {
        // An MMC card's device/uevent carries MMC_NAME, raw bytes from the card.
        let sys = FakeSys::new(&[SD, NVME]);
        let device = sys.sysblock().join("mmcblk0/device");
        fs::create_dir(&device).unwrap();
        fs::write(device.join("uevent"), b"MMC_NAME=\xff\xfe\nMMC_TYPE=SD\n").unwrap();
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("mmcblk0p1"), "APP_b"),
            Ok(LabelTarget::OnBootedDisk("mmcblk0p2".to_string()))
        );
    }

    #[test]
    fn a_duplicated_label_with_a_non_partition_root_is_refused() {
        let sys = FakeSys::new(&[SD, NVME]);
        assert_eq!(
            resolve_label(&sys.sys, anon_dev(), "APP_b"),
            Err(
                "partition label 'APP_b' is carried by more than one partition \
                 (mmcblk0p2, nvme0n1p2) and / is not a partition, so the booted disk \
                 cannot be told apart; detach the other medium"
                    .to_string()
            )
        );
    }

    #[test]
    fn a_duplicated_label_with_an_unanchored_dm_root_is_refused() {
        let mut sys = FakeSys::new(&[SD, NVME]);
        let dm = sys.add_dm(&["nvme0n1p1", "mmcblk0p1"]);
        let err = resolve_label(&sys.sys, dm, "APP_b").unwrap_err();
        assert!(
            err.starts_with("partition label 'APP_b' is carried by more than one"),
            "{err}"
        );
    }

    #[test]
    fn a_single_disk_resolves_to_the_partition_by_partlabel_names() {
        // udev's by-partlabel/APP_b on this system is /dev/nvme0n1p2.
        let sys = FakeSys::new(&[NVME]);
        assert_eq!(
            resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b"),
            Ok(LabelTarget::OnBootedDisk("nvme0n1p2".to_string()))
        );
    }

    #[test]
    fn a_sysfs_read_error_on_the_booted_disk_is_an_error_not_a_missing_label() {
        let sys = FakeSys::new(&[SD, NVME]);
        sys.break_uevent("nvme0n1p2");
        let err = resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b").unwrap_err();
        assert!(err.starts_with("cannot read "), "{err}");
        assert!(err.contains("nvme0n1p2/uevent"), "{err}");
    }

    #[test]
    fn a_sysfs_read_error_never_passes_the_uniqueness_check() {
        // Only nvme0n1p2 reads cleanly; the SD card's copy must not vanish.
        let sys = FakeSys::new(&[SD, NVME]);
        sys.break_uevent("mmcblk0p2");
        let err = resolve_label(&sys.sys, anon_dev(), "APP_b").unwrap_err();
        assert!(err.starts_with("cannot read "), "{err}");
        assert!(err.contains("mmcblk0p2/uevent"), "{err}");
    }

    #[test]
    fn an_unreadable_partition_number_on_the_root_is_an_error_not_an_unanchored_root() {
        // Read as "not a partition", the root would fall back to by-partlabel.
        let sys = FakeSys::new(&[NVME]);
        sys.break_attr("nvme0n1p1", "partition");
        let err = resolve_label(&sys.sys, sys.dev("nvme0n1p1"), "APP_b").unwrap_err();
        assert!(err.starts_with("cannot read "), "{err}");
        assert!(err.contains("nvme0n1p1/partition"), "{err}");
    }

    #[test]
    fn an_unreadable_slaves_directory_is_an_error_not_an_unanchored_root() {
        let mut sys = FakeSys::new(&[NVME]);
        let dm = sys.add_dm(&["nvme0n1p1"]);
        let slaves = sys.sysblock().join("dm-0/slaves");
        fs::remove_dir_all(&slaves).unwrap();
        // ELOOP: neither NotFound nor NotADirectory.
        std::os::unix::fs::symlink("slaves", &slaves).unwrap();
        let err = resolve_label(&sys.sys, dm, "APP_b").unwrap_err();
        assert!(err.starts_with("cannot read "), "{err}");
        assert!(err.contains("dm-0/slaves"), "{err}");
    }

    // locate_target and resolve_partition against a whole fake host: root/'s
    // real device number, sysfs, and /dev with by-partlabel links.

    /// The bundle layout of a platform that lists its partitions (RPi, x86,
    /// qemu): `device` is the disk the manifest names.
    fn listed_layout(device: &str, names: &[(&str, f64)]) -> BundleLayout {
        BundleLayout {
            device: device.to_string(),
            block_size: Some(512),
            partitions: names
                .iter()
                .map(|(name, offset)| LayoutPartition {
                    name: Some(name.to_string()),
                    offset: Some(*offset),
                    offset_unit: Some("bytes".to_string()),
                    size: 8.0,
                    size_unit: "mebibytes".to_string(),
                    expand: None,
                })
                .collect(),
        }
    }

    /// Booted from a medium carrying none of the layout's GPT names, with a
    /// second disk that carries them.
    fn booted_off_layout() -> FakeSys {
        let rescue: (&str, &[FakePart]) = (
            "sda",
            &[("sda1", 1, "rescue", "33333333-0000-4000-8000-000000000001")],
        );
        let labelled: (&str, &[FakePart]) = (
            "sdb",
            &[("sdb1", 1, "boot", "44444444-0000-4000-8000-000000000001")],
        );
        let sys = FakeSys::new(&[rescue, labelled]);
        sys.boot_from("sda1");
        sys
    }

    #[test]
    fn a_layout_label_on_another_disk_keeps_the_offset_write_refused() {
        let sys = booted_off_layout();
        let layout = listed_layout("/dev/sdb", &[("boot", 1048576.0), ("rootfs-b", 9437184.0)]);
        let err = write_failure(locate_target_in(&sys.host(), "rootfs-b", Some(&layout)));
        assert!(
            err.starts_with(
                "Partition 'rootfs-b' has no PARTLABEL on this device but its neighbours do"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_target_label_only_on_another_disk_is_refused_not_written_by_offset() {
        let sys = booted_off_layout();
        let layout = listed_layout("/dev/sdb", &[("boot", 1048576.0)]);
        let err = write_failure(locate_target_in(&sys.host(), "boot", Some(&layout)));
        assert_eq!(
            err,
            "no partition labeled 'boot' on /dev/sda, the booted disk; /dev/sdb1 on another \
             disk carries it and is not written"
        );
    }

    #[test]
    fn a_sysfs_read_error_never_enables_the_offset_write() {
        let mmc: (&str, &[FakePart]) = (
            "mmcblk1",
            &[
                (
                    "mmcblk1p1",
                    1,
                    "boot",
                    "55555555-0000-4000-8000-000000000001",
                ),
                (
                    "mmcblk1p2",
                    2,
                    "rootfs-a",
                    "55555555-0000-4000-8000-000000000002",
                ),
                (
                    "mmcblk1p3",
                    3,
                    "rootfs-b",
                    "55555555-0000-4000-8000-000000000003",
                ),
            ],
        );
        let sys = FakeSys::new(&[mmc]);
        sys.boot_from("mmcblk1p2");
        for part in ["mmcblk1p1", "mmcblk1p2", "mmcblk1p3"] {
            sys.break_uevent(part);
        }
        let layout = listed_layout(
            "/dev/mmcblk1",
            &[("boot", 1048576.0), ("rootfs-b", 9437184.0)],
        );
        let err = write_failure(locate_target_in(&sys.host(), "rootfs-b", Some(&layout)));
        assert!(err.starts_with("cannot read "), "{err}");
    }

    #[test]
    fn an_unlabeled_partition_falls_back_to_the_layout_offset() {
        // An MBR disk: partitions with no GPT name and no by-partlabel links.
        let mbr: (&str, &[FakePart]) = ("mmcblk1", &[("mmcblk1p1", 1, "", "")]);
        let sys = FakeSys::new(&[mbr]);
        sys.boot_from("mmcblk1p1");
        let layout = listed_layout("/dev/mmcblk1", &[("rootfs-b", 4096.0)]);
        match locate_target_in(&sys.host(), "rootfs-b", Some(&layout)) {
            Ok(WriteTarget::Offset {
                device,
                byte_offset,
            }) => {
                assert_eq!(device, "/dev/mmcblk1");
                assert_eq!(byte_offset, 4096);
            }
            other => panic!("expected layout offset, got {other:?}"),
        }
    }

    #[test]
    fn an_unlabeled_partition_without_a_layout_is_not_found() {
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        let err = write_failure(locate_target_in(&sys.host(), "rootfs-b", None));
        assert_eq!(err, "Partition not found: /dev/disk/by-partlabel/rootfs-b");
    }

    #[test]
    fn a_present_label_with_an_anonymous_root_is_written_through_by_partlabel() {
        // root/ is never pointed at a fake device, so / reduces to no partition.
        let sys = FakeSys::new(&[NVME]);
        match locate_target_in(&sys.host(), "APP_b", None) {
            Ok(WriteTarget::Partition(p)) => {
                assert_eq!(p, fs::canonicalize(sys.dev.join("nvme0n1p2")).unwrap())
            }
            other => panic!("expected the by-partlabel partition, got {other:?}"),
        }
    }

    #[test]
    fn an_unstattable_root_is_an_error_not_an_unanchored_root() {
        let sys = FakeSys::new(&[NVME]);
        fs::remove_dir(&sys.root).unwrap();
        let err = write_failure(resolve_partition_in(&sys.host(), "APP_b"));
        assert_eq!(
            err,
            format!("cannot stat {} to find the booted disk", sys.root.display())
        );
    }

    #[test]
    fn resolve_partition_follows_the_booted_disk_not_by_partlabel() {
        // by-partlabel/APP_b points at the SD card, which sorts first.
        let sys = FakeSys::new(&[SD, NVME]);
        sys.boot_from("nvme0n1p1");
        assert_eq!(
            fs::canonicalize(sys.host().by_partlabel("APP_b")).unwrap(),
            fs::canonicalize(sys.dev.join("mmcblk0p2")).unwrap()
        );
        assert_eq!(
            resolve_partition_in(&sys.host(), "APP_b").unwrap(),
            sys.dev.join("nvme0n1p2")
        );
        match locate_target_in(&sys.host(), "APP_b", None) {
            Ok(WriteTarget::Partition(p)) => assert_eq!(p, sys.dev.join("nvme0n1p2")),
            other => panic!("expected the NVMe partition, got {other:?}"),
        }
    }

    #[test]
    fn resolve_partition_uses_by_partlabel_when_the_root_is_not_a_partition() {
        let sys = FakeSys::new(&[NVME]);
        assert_eq!(
            resolve_partition_in(&sys.host(), "APP_b").unwrap(),
            fs::canonicalize(sys.dev.join("nvme0n1p2")).unwrap()
        );
    }

    #[test]
    fn resolve_partition_requires_the_by_partlabel_link() {
        // sysfs already lists the partition but udev has not linked it yet:
        // the label counts as absent, exactly as before.
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        fs::remove_file(sys.dev.join("disk/by-partlabel/APP_b")).unwrap();
        let err = write_failure(resolve_partition_in(&sys.host(), "APP_b"));
        assert_eq!(err, "Partition not found: /dev/disk/by-partlabel/APP_b");
    }

    #[test]
    fn a_label_starting_with_a_slash_stays_under_by_partlabel() {
        // Joined, an absolute label would replace the path and find root/.
        let sys = FakeSys::new(&[NVME]);
        let label = sys.root.to_str().unwrap().to_string();
        assert!(label.starts_with('/'));
        assert!(label_absent_in(&sys.host(), &label));
    }

    #[test]
    fn an_unreadable_sysfs_directory_is_an_error() {
        let sys = FakeSys::new(&[NVME]);
        let missing = sys.sysblock().join("nvme9n9");
        let err = devices_where(&missing, "PARTNAME", |_| true).unwrap_err();
        assert!(
            err.starts_with(&format!("cannot read {}: ", missing.display())),
            "{err}"
        );
    }

    #[test]
    fn root_device_is_the_device_the_root_filesystem_lives_on() {
        // st_dev of a directory names its filesystem's device; st_rdev of a
        // directory is 0 and names nothing.
        let sys = FakeSys::new(&[NVME]);
        let dev = root_device(&sys.root).unwrap();
        assert_ne!(dev, 0);
        assert_eq!(dev, fs::metadata(sys.dev.join("nvme0n1p1")).unwrap().dev());
    }

    #[test]
    fn a_duplicated_slot_label_on_the_booted_esp_disk_is_refused() {
        let twice: (&str, &[FakePart]) = (
            "sda",
            &[
                ("sda1", 1, "boot-a", A_UUID),
                ("sda2", 2, "boot-b", B_UUID),
                ("sda3", 3, "boot-b", "22222222-0000-4000-8000-000000000003"),
            ],
        );
        let sys = fake_sysblock_uevents(&[twice]);
        assert_eq!(
            slot_partition_on_booted_disk(
                sys.path(),
                Path::new(NO_DEV),
                PRE_6_13,
                A_UUID,
                "boot-b"
            ),
            Err(
                "more than one partition on /dev/sda is labeled 'boot-b' (sda2, sda3); \
                 refusing to pick one"
                    .to_string()
            )
        );
    }

    // Pre-flight: every artifact's target is resolved before the marker or any
    // byte is written.

    fn append_entry<W: Write>(tar: &mut tar::Builder<W>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append(&header, data).unwrap();
    }

    /// An .aos (tar.zst) updating slot b while `echo a` reports slot a running.
    /// Each artifact: (name, slot b target, bytes).
    fn slot_b_aos(
        strategy: &str,
        layout: Option<&BundleLayout>,
        artifacts: &[(&str, &str, &[u8])],
    ) -> Vec<u8> {
        let entries: Vec<_> = artifacts
            .iter()
            .map(|(name, target, data)| {
                serde_json::json!({
                    "name": name,
                    "file": format!("images/{name}.img"),
                    "sha256": format!("{:x}", Sha256::digest(data)),
                    "slot_targets": { "b": { "partition": target } },
                })
            })
            .collect();
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "layout": layout,
            "update": {
                "strategy": strategy,
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": entries,
                "activate": [],
            },
        });
        let files: Vec<_> = artifacts
            .iter()
            .map(|(name, _, data)| (format!("images/{name}.img"), *data))
            .collect();
        let files: Vec<_> = files.iter().map(|(p, d)| (p.as_str(), *d)).collect();
        build_streaming_bundle(&bundle, &files)
    }

    /// A tar.zst .aos: `bundle.json` first, then each (archive path, bytes).
    fn build_streaming_bundle(bundle: &serde_json::Value, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tar = tar::Builder::new(zstd::stream::Encoder::new(&mut out, 3).unwrap());
        append_entry(
            &mut tar,
            "bundle.json",
            &serde_json::to_vec_pretty(bundle).unwrap(),
        );
        for (path, data) in files {
            append_entry(&mut tar, path, data);
        }
        tar.into_inner().unwrap().finish().unwrap();
        out
    }

    /// Apply `aos` through the staged and the streaming path in turn, each
    /// with a fresh base directory, and check that neither wrote `untouched`
    /// or left a pending marker. Returns both errors.
    fn refused_before_any_write(sys: &FakeSys, aos: &[u8], untouched: &Path) -> [String; 2] {
        let tmp = TempDir::new().unwrap();
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, aos).unwrap();
        let staged_base = tmp.path().join("staged");
        let staged = write_failure(apply_os_update_in(
            &sys.host(),
            &aos_path,
            &staged_base,
            false,
            None,
            &ApplyOptions::default(),
        ));
        let streamed_base = tmp.path().join("streamed");
        fs::create_dir(&streamed_base).unwrap();
        let streamed = write_failure(apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos),
            &streamed_base,
            false,
            None,
            &expectation_of(aos),
            &ApplyOptions::default(),
        ));
        for base in [&staged_base, &streamed_base] {
            assert!(
                !base.join(PENDING_UPDATE_FILENAME).exists(),
                "marker left in {}",
                base.display()
            );
        }
        // A refused update leaves no unpacked bundle behind on /var.
        assert!(
            !staged_base.join(OS_UPDATE_STAGING_DIR).exists(),
            "staging left in {}",
            staged_base.display()
        );
        assert_eq!(
            fs::read(untouched).unwrap(),
            b"",
            "{} was written",
            untouched.display()
        );
        [staged, streamed]
    }

    #[test]
    fn a_refused_later_artifact_leaves_the_slot_and_the_marker_untouched() {
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        let aos = slot_b_aos(
            "uboot-ab",
            None,
            &[("first", "APP_b", b"new os"), ("second", "APP", b"x")],
        );
        let refusal = "refusing to write 'APP': /dev/nvme0n1p1 is the running root filesystem";
        assert_eq!(
            refused_before_any_write(&sys, &aos, &sys.dev.join("nvme0n1p2")),
            [refusal, refusal]
        );
    }

    #[test]
    fn a_refused_file_target_is_refused_before_any_write() {
        // A `file:` target used to be checked only when it was written, so a
        // refusal there came after the earlier artifacts and the marker.
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        let aos = slot_b_aos(
            "uboot-ab",
            None,
            &[
                ("first", "APP_b", b"new os"),
                ("second", "file:APP:/x", b"x"),
            ],
        );
        let refusal = "refusing to write 'APP': /dev/nvme0n1p1 is the running root filesystem";
        assert_eq!(
            refused_before_any_write(&sys, &aos, &sys.dev.join("nvme0n1p2")),
            [refusal, refusal]
        );
    }

    #[test]
    fn a_file_target_on_the_booted_disk_still_resolves() {
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        match resolve_fs_file(&sys.host(), "file:APP_b:/EFI/x.efi") {
            Ok(Some(WriteTarget::FsFile { label, rel_path })) => {
                assert_eq!((label.as_str(), rel_path.as_str()), ("APP_b", "EFI/x.efi"));
            }
            other => panic!("expected an FsFile target, got {other:?}"),
        }
    }

    #[test]
    fn an_unresolvable_bls_boot_label_is_refused_before_the_boot_artifact_is_written() {
        // MBR: the boot artifact goes by offset, but the BLS patch that follows
        // needs a partition label and would fail after the write.
        let mbr: (&str, &[FakePart]) = ("mmcblk1", &[("mmcblk1p1", 1, "", "")]);
        let sys = FakeSys::new(&[mbr]);
        sys.boot_from("mmcblk1p1");
        let disk = sys.dev.join("mmcblk1");
        fs::write(&disk, "").unwrap();
        let layout = listed_layout(disk.to_str().unwrap(), &[("boot-b", 4096.0)]);
        let aos = slot_b_aos("sdboot-ab", Some(&layout), &[("boot", "boot-b", b"uki")]);
        let not_found = "Partition not found: /dev/disk/by-partlabel/boot-b";
        assert_eq!(
            refused_before_any_write(&sys, &aos, &disk),
            [not_found, not_found]
        );
    }

    // Whole-body authentication of a streamed bundle: the expectation comes
    // from the signed targets entry, and nothing that acts on the bundle's
    // contents (activation) may run before the body has been read to its end
    // and matched.

    /// The expectation a signed targets entry would carry for exactly `aos`.
    fn expectation_of(aos: &[u8]) -> StreamExpectation {
        StreamExpectation {
            sha256: format!("{:x}", Sha256::digest(aos)),
            length: aos.len() as u64,
            bundle_json_sha256: Some(first_entry_sha256(aos)),
        }
    }

    /// The sha256 of the first archive entry of `aos`, which is where the
    /// producer takes `bundle_json_sha256` from.
    fn first_entry_sha256(aos: &[u8]) -> String {
        let mut archive = tar::Archive::new(zstd::stream::Decoder::new(aos).unwrap());
        let mut first = archive.entries().unwrap().next().unwrap().unwrap();
        let mut bytes = Vec::new();
        first.read_to_end(&mut bytes).unwrap();
        format!("{:x}", Sha256::digest(&bytes))
    }

    /// A bundle with one artifact, "new os", written to slot b's `APP_b`, and
    /// the given activate actions. Slot a is reported running by `echo a`.
    fn streaming_slot_b_bundle(strategy: &str, activate: serde_json::Value) -> Vec<u8> {
        streaming_slot_b_bundle_with_rollback(strategy, activate, serde_json::json!([]))
    }

    /// `streaming_slot_b_bundle` with the given rollback actions.
    fn streaming_slot_b_bundle_with_rollback(
        strategy: &str,
        activate: serde_json::Value,
        rollback: serde_json::Value,
    ) -> Vec<u8> {
        let data: &[u8] = b"new os";
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": strategy,
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": format!("{:x}", Sha256::digest(data)),
                    "slot_targets": { "b": { "partition": "APP_b" } },
                }],
                "activate": activate,
                "rollback": rollback,
            },
        });
        build_streaming_bundle(&bundle, &[("images/first.img", data)])
    }

    fn plant(file: &Path) -> serde_json::Value {
        serde_json::json!([{ "type": "command", "command": ["touch", file] }])
    }

    fn stream_bundle(
        sys: &FakeSys,
        base: &Path,
        stream: &[u8],
        expected: &StreamExpectation,
    ) -> Result<bool, OsUpdateError> {
        apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(stream.to_vec()),
            base,
            false,
            None,
            expected,
            &ApplyOptions::default(),
        )
    }

    fn booted_slot_a() -> FakeSys {
        let sys = FakeSys::new(&[NVME]);
        sys.boot_from("nvme0n1p1");
        sys
    }

    #[test]
    fn streaming_digest_matching_bundle_applies() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));

        let applied = stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos)).unwrap();

        assert!(applied);
        assert_eq!(fs::read(sys.dev.join("nvme0n1p2")).unwrap(), b"new os");
        assert!(base.path().join(PENDING_UPDATE_FILENAME).exists());
    }

    #[test]
    fn streaming_digest_planted_command_runs_when_the_digest_matches() {
        // The control for the refusal tests below: the planted command does
        // run when the body is authentic, so its absence there is caused by
        // the refusal and by nothing else.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let aos = streaming_slot_b_bundle("uboot-ab", plant(&canary));

        assert!(stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos)).unwrap());

        assert!(canary.exists());
    }

    #[test]
    fn streaming_digest_a_byte_appended_is_refused_and_the_planted_command_does_not_run() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let aos = streaming_slot_b_bundle("uboot-ab", plant(&canary));
        let mut tampered = aos.clone();
        tampered.push(0);

        let err = stream_bundle(&sys, base.path(), &tampered, &expectation_of(&aos))
            .unwrap_err()
            .to_string();

        assert!(err.contains("length differs"), "{err}");
        assert!(
            err.contains(&aos.len().to_string()) && err.contains(&tampered.len().to_string()),
            "error names expected and actual length: {err}"
        );
        assert!(!canary.exists(), "the planted command ran");
        assert!(
            !base.path().join(PENDING_UPDATE_FILENAME).exists(),
            "marker left after a refused bundle"
        );
    }

    #[test]
    fn streaming_digest_a_wrong_digest_of_the_right_length_is_refused() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let aos = streaming_slot_b_bundle("uboot-ab", plant(&canary));
        let expected = StreamExpectation {
            sha256: "0".repeat(64),
            length: aos.len() as u64,
            bundle_json_sha256: Some(first_entry_sha256(&aos)),
        };

        let err = stream_bundle(&sys, base.path(), &aos, &expected)
            .unwrap_err()
            .to_string();

        assert!(err.contains("sha256 differs"), "{err}");
        assert!(err.contains(&expected.sha256), "{err}");
        assert!(!canary.exists(), "the planted command ran");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
    }

    /// Streams `aos` with one extra byte against the expectation of `aos`.
    /// `file:` targets are written into a scratch directory.
    fn stream_mismatch(sys: &FakeSys, base: &Path, aos: &[u8]) -> String {
        let mut tampered = aos.to_vec();
        tampered.push(0);
        with_fs_root(|_| {
            stream_bundle(sys, base, &tampered, &expectation_of(aos))
                .unwrap_err()
                .to_string()
        })
    }

    /// Streams a correct `aos` whose deferred boot entry cannot be written:
    /// `EFI` is a file, so its directory cannot be created. The write that
    /// activates a sorting loader fails after the marker was promoted.
    fn stream_boot_write_failure(sys: &FakeSys, base: &Path, aos: &[u8]) -> String {
        with_fs_root(|root| {
            fs::write(root.join("EFI"), b"not a directory").unwrap();
            stream_bundle(sys, base, aos, &expectation_of(aos))
                .unwrap_err()
                .to_string()
        })
    }

    /// Run `f` with every `file:` target written under a fresh directory,
    /// which `f` receives.
    fn with_fs_root<T>(f: impl FnOnce(&Path) -> T) -> T {
        let root = TempDir::new().unwrap();
        FS_FILE_ROOT.with(|r| *r.borrow_mut() = Some(root.path().to_path_buf()));
        let out = f(root.path());
        FS_FILE_ROOT.with(|r| *r.borrow_mut() = None);
        out
    }

    /// A slot-b bundle whose entries stream in the order given: (name, slot-b
    /// target, data, sha256 the bundle declares; `None` for the true one).
    fn ordered_bundle(
        strategy: &str,
        artifacts: &[(&str, &str, &[u8], Option<&str>)],
        rollback: serde_json::Value,
    ) -> Vec<u8> {
        let entries: Vec<_> = artifacts
            .iter()
            .map(|(name, target, data, sha)| {
                serde_json::json!({
                    "name": name,
                    "file": format!("images/{name}.img"),
                    "sha256": sha.map_or_else(|| format!("{:x}", Sha256::digest(data)), str::to_string),
                    "slot_targets": { "b": { "partition": target } },
                })
            })
            .collect();
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": strategy,
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": entries,
                "activate": [],
                "rollback": rollback,
            },
        });
        let files: Vec<_> = artifacts
            .iter()
            .map(|(name, _, data, _)| (format!("images/{name}.img"), *data))
            .collect();
        let files: Vec<_> = files.iter().map(|(p, d)| (p.as_str(), *d)).collect();
        build_streaming_bundle(&bundle, &files)
    }

    const BOOT_FILE: &str = "file:APP_b:/EFI/Linux/avocado-b.efi";

    /// One boot file written to slot b's boot filesystem: the write that
    /// activates a sorting loader.
    fn boot_file_bundle(strategy: &str, rollback: serde_json::Value) -> Vec<u8> {
        ordered_bundle(strategy, &[("boot", BOOT_FILE, b"uki", None)], rollback)
    }

    fn recorded_outcome(base: &Path) -> crate::outcome::OutcomeRecord {
        match crate::outcome::load(&crate::outcome::outcome_path(base)) {
            crate::outcome::Loaded::Present(r) => r,
            other => panic!("no outcome record: {other:?}"),
        }
    }

    fn mismatch_marker_phase(base: &Path) -> Phase {
        match load_pending_update_from(&base.join(PENDING_UPDATE_FILENAME)) {
            PendingLoad::Present(p) => p.phase,
            _ => panic!("marker missing"),
        }
    }

    #[test]
    fn stream_boot_write_failure_rolls_back_at_once_and_clears_the_marker() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let rolled = base.path().join("rolled");
        let aos = boot_file_bundle("sdboot-ab", plant(&rolled));

        let err = stream_boot_write_failure(&sys, base.path(), &aos);

        assert!(err.contains("rolled back"), "{err}");
        assert!(rolled.exists(), "the rollback action did not run");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
        let rec = recorded_outcome(base.path());
        assert_eq!(rec.outcome, crate::outcome::Outcome::RolledBack);
        let reason = rec.reason.unwrap();
        assert!(
            reason.starts_with("boot entry write failed after activation: "),
            "{reason}"
        );
    }

    #[test]
    fn stream_boot_write_failure_with_a_failed_rollback_rejects_the_marker() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let failing = serde_json::json!([{ "type": "command", "command": ["false"] }]);
        let aos = boot_file_bundle("sdboot-ab", failing);

        let err = stream_boot_write_failure(&sys, base.path(), &aos);

        assert!(err.contains("the next boot will roll back"), "{err}");
        assert_eq!(mismatch_marker_phase(base.path()), Phase::Rejected);
        let rec = recorded_outcome(base.path());
        assert_eq!(rec.outcome, crate::outcome::Outcome::RollbackFailed);
        let reason = rec.reason.unwrap();
        assert!(
            reason.starts_with("boot entry write failed after activation: "),
            "{reason}"
        );
        assert!(reason.contains("; rollback failed: "), "{reason}");
        let rejected = marker_reject_reason(base.path()).unwrap_or_default();
        assert!(
            rejected.starts_with("boot entry write failed after activation: "),
            "{rejected}"
        );
    }

    fn marker_reject_reason(base: &Path) -> Option<String> {
        match load_pending_update_from(&base.join(PENDING_UPDATE_FILENAME)) {
            PendingLoad::Present(p) => p.reject_reason,
            _ => panic!("marker missing"),
        }
    }

    #[test]
    fn a_marker_without_a_reject_reason_still_parses_and_one_with_it_round_trips() {
        let legacy: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        assert_eq!(legacy.reject_reason, None);
        let mut m = legacy;
        m.reject_reason = Some("why".to_string());
        let back: PendingUpdate =
            serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.reject_reason.as_deref(), Some("why"));
        let plain = serde_json::to_string(&PendingUpdate {
            reject_reason: None,
            ..back
        })
        .unwrap();
        assert!(!plain.contains("reject_reason"), "{plain}");
    }

    #[test]
    fn stream_boot_write_failure_without_rollback_actions_keeps_the_marker_rejected() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = boot_file_bundle("sdboot-ab", serde_json::json!([]));

        let err = stream_boot_write_failure(&sys, base.path(), &aos);

        assert!(err.contains("no rollback actions"), "{err}");
        assert_eq!(mismatch_marker_phase(base.path()), Phase::Rejected);
        assert_eq!(
            recorded_outcome(base.path()).outcome,
            crate::outcome::Outcome::FailedNoRollback
        );
    }

    #[test]
    fn stream_mismatch_with_a_boot_file_writes_no_entry_and_runs_no_rollback_whatever_the_strategy()
    {
        // The boot entry waits for the whole-body check under any strategy
        // name, so a refused stream activated nothing and has nothing to undo.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let rolled = base.path().join("rolled");
        let aos = boot_file_bundle("uboot-ab", plant(&rolled));
        let mut tampered = aos.clone();
        tampered.push(0);

        let (err, written) = with_fs_root(|root| {
            let err = stream_bundle(&sys, base.path(), &tampered, &expectation_of(&aos))
                .unwrap_err()
                .to_string();
            (err, root.join("EFI/Linux/avocado-b.efi").exists())
        });

        assert!(err.contains("length differs"), "{err}");
        assert!(!written, "the boot entry was written before the check");
        assert!(!rolled.exists(), "a rollback action ran");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
    }

    #[test]
    fn stream_mismatch_sdboot_with_only_raw_targets_drops_the_marker_and_runs_no_rollback() {
        // Nothing activated: the activate actions never ran and no boot file
        // was written, so there is nothing to undo and nothing to record.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let rolled = base.path().join("rolled");
        let aos =
            streaming_slot_b_bundle_with_rollback("sdboot-ab", plant(&canary), plant(&rolled));

        let err = stream_mismatch(&sys, base.path(), &aos);

        assert!(err.contains("length differs"), "{err}");
        assert!(!rolled.exists(), "a rollback action ran");
        assert!(!canary.exists(), "an activate action ran");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
        assert!(!crate::outcome::outcome_path(base.path()).exists());
    }

    #[test]
    fn stream_a_bad_artifact_after_a_spooled_boot_file_writes_no_entry_and_runs_no_rollback() {
        // A tampered stream: the boot file first (valid), then a rootfs whose
        // bytes do not match the signed hash. The boot entry was only spooled,
        // so the slot never became bootable and nothing is rolled back.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let rolled = base.path().join("rolled");
        let bad = "00".repeat(32);
        let aos = ordered_bundle(
            "uboot-ab",
            &[
                ("boot", BOOT_FILE, b"uki", None),
                ("root", "APP_b", b"new os", Some(&bad)),
            ],
            plant(&rolled),
        );

        let (err, written) = with_fs_root(|root| {
            let err = stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos))
                .unwrap_err()
                .to_string();
            (err, root.join("EFI/Linux/avocado-b.efi").exists())
        });

        assert!(!err.contains("rolled back"), "{err}");
        assert!(!written, "the boot entry was written");
        assert!(!rolled.exists(), "a rollback action ran");
        assert_eq!(mismatch_marker_phase(base.path()), Phase::Writing);
    }

    #[test]
    fn stream_a_failed_boot_file_write_rolls_back_because_the_marker_was_promoted_first() {
        // No scratch root: the boot-file write itself fails. The marker said
        // activated when the write began, so the in-process rollback runs.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let rolled = base.path().join("rolled");
        let aos = boot_file_bundle("uboot-ab", plant(&rolled));

        let (err, phases) = observing_the_marker_at_fs_writes(base.path(), || {
            stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos))
                .unwrap_err()
                .to_string()
        });

        assert_eq!(phases, vec![Some(Phase::Activated)], "{err}");
        assert!(rolled.exists(), "the rollback action did not run: {err}");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
        assert_eq!(
            recorded_outcome(base.path()).outcome,
            crate::outcome::Outcome::RolledBack
        );
    }

    /// Run `f` while every `file:` write records the phase of `base`'s marker
    /// as the write starts; returns `f`'s result and those phases.
    fn observing_the_marker_at_fs_writes<T>(
        base: &Path,
        f: impl FnOnce() -> T,
    ) -> (T, Vec<Option<Phase>>) {
        OBSERVED_MARKER.with(|m| *m.borrow_mut() = Some(base.join(PENDING_UPDATE_FILENAME)));
        PHASES_AT_FS_WRITE.with(|p| p.borrow_mut().clear());
        let out = f();
        OBSERVED_MARKER.with(|m| *m.borrow_mut() = None);
        let phases = PHASES_AT_FS_WRITE.with(|p| std::mem::take(&mut *p.borrow_mut()));
        (out, phases)
    }

    #[test]
    fn stream_boot_entry_is_written_while_the_marker_already_says_activated() {
        // A power cut right after the rename must leave a marker the next
        // boot rolls back from, never one it reads as an interrupted write.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = boot_file_bundle("uboot-ab", serde_json::json!([]));

        let (applied, phases) = observing_the_marker_at_fs_writes(base.path(), || {
            with_fs_root(|_| stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos)))
        });

        assert!(applied.unwrap());
        assert_eq!(phases, vec![Some(Phase::Activated)]);
    }

    #[test]
    fn staged_a_failed_boot_file_write_leaves_the_marker_activated() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos_path = tmp.path().join("update.aos");
        fs::write(
            &aos_path,
            boot_file_bundle("uboot-ab", serde_json::json!([])),
        )
        .unwrap();
        let base = tmp.path().join("base");

        let result = apply_os_update_in(
            &sys.host(),
            &aos_path,
            &base,
            false,
            None,
            &ApplyOptions::default(),
        );

        assert!(result.is_err(), "{result:?}");
        assert_eq!(mismatch_marker_phase(&base), Phase::Activated);
    }

    #[test]
    fn stream_boot_write_failure_rolled_back_with_a_marker_that_cannot_be_removed_keeps_it_rejected(
    ) {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let rolled = base.path().join("rolled");
        let aos = boot_file_bundle("uboot-ab", plant(&rolled));

        FAIL_MARKER_CLEAR.with(|f| f.set(true));
        let err = stream_boot_write_failure(&sys, base.path(), &aos);
        FAIL_MARKER_CLEAR.with(|f| f.set(false));

        assert!(rolled.exists());
        assert!(err.contains("could not be removed"), "{err}");
        assert_eq!(mismatch_marker_phase(base.path()), Phase::Rejected);
        assert_eq!(
            recorded_outcome(base.path()).outcome,
            crate::outcome::Outcome::RolledBack
        );
    }

    #[test]
    fn stream_mismatch_pointer_loader_removes_the_marker_and_runs_no_rollback() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let rolled = base.path().join("rolled");
        let aos = streaming_slot_b_bundle_with_rollback("uboot-ab", plant(&canary), plant(&rolled));

        let err = stream_mismatch(&sys, base.path(), &aos);

        assert!(err.contains("length differs"), "{err}");
        assert!(
            !err.contains("rolled back") && !err.contains("next boot"),
            "{err}"
        );
        assert!(
            !rolled.exists(),
            "a rollback action ran on a pointer loader"
        );
        assert!(!canary.exists(), "an activate action ran");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
    }

    /// A marker an earlier apply left in phase `activated`: the boot pointer
    /// may already name slot b.
    fn plant_activated_marker(base: &Path) {
        fs::create_dir_all(base).unwrap();
        fs::write(
            base.join(PENDING_UPDATE_FILENAME),
            r#"{"os_build_id":"earlier","verify":null,"rollback":null,"previous_slot":"a","new_slot":"b","format_version":2,"phase":"activated"}"#,
        )
        .unwrap();
    }

    fn marker_update_id(base: &Path) -> Option<String> {
        match load_pending_update_from(&base.join(PENDING_UPDATE_FILENAME)) {
            PendingLoad::Present(p) => p.update_id,
            _ => panic!("marker missing"),
        }
    }

    #[test]
    fn apply_writes_a_fresh_update_id_into_each_marker_on_both_paths() {
        let sys = booted_slot_a();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));
        let first = TempDir::new().unwrap();
        let second = TempDir::new().unwrap();
        assert!(stream_bundle(&sys, first.path(), &aos, &expectation_of(&aos)).unwrap());
        assert!(stream_bundle(&sys, second.path(), &aos, &expectation_of(&aos)).unwrap());
        let tmp = TempDir::new().unwrap();
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();
        let staged = tmp.path().join("staged");
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            &staged,
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();

        let ids = [first.path(), second.path(), staged.as_path()].map(marker_update_id);
        assert!(ids.iter().all(Option::is_some), "{ids:?}");
        assert!(
            ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2],
            "{ids:?}"
        );
    }

    #[test]
    fn a_second_apply_writes_a_new_update_id_on_both_paths() {
        // An apply after the first one's boot must not reuse its id, or the
        // first update's outcome would match the second.
        let sys = booted_slot_a();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));
        let tmp = TempDir::new().unwrap();
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();
        let staged = tmp.path().join("staged");
        let apply_staged = || {
            apply_os_update_in(
                &sys.host(),
                &aos_path,
                &staged,
                false,
                None,
                &ApplyOptions::default(),
            )
            .unwrap()
        };
        apply_staged();
        let first = marker_update_id(&staged);
        clear_pending_update_at(&staged.join(PENDING_UPDATE_FILENAME)).unwrap();
        apply_staged();
        assert_eq!(mismatch_marker_phase(&staged), Phase::Activated);
        assert!(
            first.is_some() && marker_update_id(&staged) != first,
            "{first:?}"
        );

        let streamed = tmp.path().join("streamed");
        fs::create_dir(&streamed).unwrap();
        assert!(stream_bundle(&sys, &streamed, &aos, &expectation_of(&aos)).unwrap());
        let first = marker_update_id(&streamed);
        clear_pending_update_at(&streamed.join(PENDING_UPDATE_FILENAME)).unwrap();
        assert!(stream_bundle(&sys, &streamed, &aos, &expectation_of(&aos)).unwrap());
        assert!(
            first.is_some() && marker_update_id(&streamed) != first,
            "{first:?}"
        );
    }

    /// A marker an older avocadoctl wrote: no phase, no id.
    fn plant_legacy_marker(base: &Path) {
        fs::create_dir_all(base).unwrap();
        fs::write(
            base.join(PENDING_UPDATE_FILENAME),
            r#"{"os_build_id":"earlier","verify":null,"rollback":null,"previous_slot":"a"}"#,
        )
        .unwrap();
    }

    #[test]
    fn streaming_digest_a_refused_sdboot_bundle_writes_no_boot_entry_and_drops_the_marker() {
        // On a sorting loader the boot entry write is the activation, so it
        // waits for the whole-body check. A refused bundle then wrote none,
        // and there is nothing for the next boot to roll back.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = slot_b_aos(
            "sdboot-ab",
            None,
            &[
                ("first", "APP_b", b"new os"),
                ("boot", "file:APP_b:/EFI/x.efi", b"uki"),
            ],
        );
        let mut tampered = aos.clone();
        tampered.push(0);

        let err = stream_bundle(&sys, base.path(), &tampered, &expectation_of(&aos))
            .unwrap_err()
            .to_string();

        // The boot entry write mounts APP_b, which the fake disk cannot do and
        // would report as "Partition not found": reaching it is the failure.
        assert!(
            err.contains("does not match the signed targets entry"),
            "{err}"
        );
        assert!(!err.contains("roll back"), "{err}");
        assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
        let leftovers: Vec<_> = fs::read_dir(os_update_spool_dir(base.path()).unwrap())
            .unwrap()
            .collect();
        assert!(leftovers.is_empty(), "spool files left: {leftovers:?}");
    }

    #[test]
    fn streaming_digest_a_matching_sdboot_bundle_writes_its_boot_entry_after_the_check() {
        // The control for the test above: the write is deferred, not dropped.
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = slot_b_aos(
            "sdboot-ab",
            None,
            &[
                ("first", "APP_b", b"new os"),
                ("boot", "file:APP_b:/EFI/x.efi", b"uki"),
            ],
        );

        let err = stream_bundle(&sys, base.path(), &aos, &expectation_of(&aos))
            .unwrap_err()
            .to_string();

        assert!(err.contains("Partition not found"), "{err}");
        assert!(base.path().join(PENDING_UPDATE_FILENAME).exists());
    }

    #[test]
    fn streaming_digest_bytes_after_the_compressed_frame_are_detected() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));
        let mut padded = aos.clone();
        padded.extend_from_slice(&[0u8; 1 << 20]);

        let err = stream_bundle(&sys, base.path(), &padded, &expectation_of(&aos))
            .unwrap_err()
            .to_string();

        // The source is capped one byte past the signed length, so an over-long
        // body is refused as soon as it is seen to be longer, not after reading
        // the whole padding.
        assert!(err.contains("length differs"), "{err}");
        assert!(err.contains(&(aos.len() + 1).to_string()), "{err}");
        assert!(!err.contains(&padded.len().to_string()), "{err}");
    }

    #[test]
    fn streaming_digest_an_endless_body_is_cut_off_at_the_signed_length() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));
        let count = std::rc::Rc::new(std::cell::Cell::new(0));
        let reader = CountingReader {
            inner: io::Cursor::new(aos.clone()).chain(io::repeat(0u8)),
            count: count.clone(),
        };

        let applied = apply_os_update_streaming_in(
            &sys.host(),
            reader,
            base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        );

        assert!(applied.is_err(), "{applied:?}");
        assert!(
            count.get() <= aos.len() + 1 + (1 << 16),
            "read {} bytes of an endless body (signed length {})",
            count.get(),
            aos.len()
        );
    }

    /// Counts the bytes taken from the inner reader.
    struct CountingReader<R> {
        inner: R,
        count: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.count.set(self.count.get() + n);
            Ok(n)
        }
    }

    #[test]
    fn streaming_digest_is_not_checked_when_the_running_os_already_satisfies_the_bundle() {
        // verify_os_release reads the host's own /etc/os-release, so the
        // bundle asks for the value that file already holds.
        let os_release = fs::read_to_string("/etc/os-release").unwrap();
        let (field, expected) = os_release
            .lines()
            .find_map(|l| l.split_once('=').map(|(k, _)| k))
            .and_then(|k| parse_os_release_field(&os_release, k).map(|v| (k, v)))
            .expect("/etc/os-release has a field");
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "verify": { "type": "os-release", "field": field, "expected": expected },
        });
        let aos = build_streaming_bundle(&bundle, &[]);
        let mut padded = aos.clone();
        padded.extend_from_slice(&[0u8; 1 << 20]);
        let count = std::rc::Rc::new(std::cell::Cell::new(0));
        let reader = CountingReader {
            inner: io::Cursor::new(padded.clone()),
            count: count.clone(),
        };
        let base = TempDir::new().unwrap();
        // A whole-stream expectation nothing can satisfy: the early return must
        // not look. The bundle.json digest is checked before the early return,
        // so it has to be the real one.
        let never = StreamExpectation {
            sha256: "0".repeat(64),
            length: aos.len() as u64,
            bundle_json_sha256: Some(first_entry_sha256(&aos)),
        };

        let applied = apply_os_update_streaming_in(
            &running_host(),
            reader,
            base.path(),
            false,
            None,
            &never,
            &ApplyOptions::default(),
        );

        assert!(matches!(applied, Ok(false)), "{applied:?}");
        assert!(
            count.get() < padded.len(),
            "read {} of {} bytes: the stream was drained",
            count.get(),
            padded.len()
        );
    }

    // The signed manifest carries the sha256 of the bundle's bundle.json. It
    // is checked on the bytes as read, ahead of everything that acts on them,
    // so a tampered bundle.json cannot run an action or write a partition even
    // though the whole-stream check only completes at the end of the body.

    /// Everything a refused bundle must not have done: written the slot b
    /// partition, run the planted activate command, or left a marker.
    fn assert_nothing_happened(sys: &FakeSys, base: &Path, canary: &Path) {
        assert_eq!(
            fs::read(sys.dev.join("nvme0n1p2")).unwrap(),
            b"",
            "a partition was written"
        );
        assert!(!canary.exists(), "the planted command ran");
        assert!(
            !base.join(PENDING_UPDATE_FILENAME).exists(),
            "a pending-update marker was left"
        );
    }

    #[test]
    fn bundle_json_digest_matching_bundle_proceeds() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let aos = streaming_slot_b_bundle("uboot-ab", plant(&canary));
        let expected = expectation_of(&aos);
        assert!(expected.bundle_json_sha256.is_some());

        assert!(stream_bundle(&sys, base.path(), &aos, &expected).unwrap());

        assert_eq!(fs::read(sys.dev.join("nvme0n1p2")).unwrap(), b"new os");
        assert!(canary.exists(), "the control: an authentic bundle runs");
    }

    #[test]
    fn bundle_json_digest_mismatch_is_refused_with_nothing_written() {
        for strategy in ["uboot-ab", "sdboot-ab"] {
            let sys = booted_slot_a();
            let base = TempDir::new().unwrap();
            let canary = base.path().join("canary");
            let aos = streaming_slot_b_bundle(strategy, plant(&canary));
            // The whole-stream check passes for these exact bytes, so only the
            // bundle.json digest stands between this bundle and its activate
            // action: the control above shows the same bytes run when it matches.
            let mut expected = expectation_of(&aos);
            let actual = first_entry_sha256(&aos);
            let wrong = "0".repeat(64);
            expected.bundle_json_sha256 = Some(wrong.clone());

            let err = stream_bundle(&sys, base.path(), &aos, &expected)
                .unwrap_err()
                .to_string();

            assert!(err.contains("bundle_json_sha256"), "{strategy}: {err}");
            assert!(err.contains(&wrong), "expected value: {err}");
            assert!(err.contains(&actual), "actual value: {err}");
            assert_nothing_happened(&sys, base.path(), &canary);
        }
    }

    #[test]
    fn bundle_json_digest_is_compared_without_regard_to_case() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let aos = streaming_slot_b_bundle("uboot-ab", serde_json::json!([]));
        let mut expected = expectation_of(&aos);
        expected.bundle_json_sha256 = expected.bundle_json_sha256.map(|d| d.to_uppercase());

        assert!(stream_bundle(&sys, base.path(), &aos, &expected).unwrap());
    }

    #[test]
    fn bundle_json_digest_is_checked_before_bundle_json_is_parsed() {
        // bundle.json that is not JSON at all: with a wrong digest the digest
        // is what is reported, with the right one the parse error is.
        let mut out = Vec::new();
        let mut tar = tar::Builder::new(zstd::stream::Encoder::new(&mut out, 3).unwrap());
        append_entry(&mut tar, "bundle.json", b"{ not json");
        tar.into_inner().unwrap().finish().unwrap();
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let mut expected = expectation_of(&out);

        let right = stream_bundle(&sys, base.path(), &out, &expected)
            .unwrap_err()
            .to_string();
        assert!(right.contains("Failed to parse bundle.json"), "{right}");

        expected.bundle_json_sha256 = Some("0".repeat(64));
        let wrong = stream_bundle(&sys, base.path(), &out, &expected)
            .unwrap_err()
            .to_string();
        assert!(wrong.contains("bundle_json_sha256"), "{wrong}");
        assert!(
            !wrong.contains("parse"),
            "parsed before the digest: {wrong}"
        );
    }

    #[test]
    fn bundle_json_digest_is_checked_before_targets_are_resolved() {
        // An artifact whose partition does not exist fails target resolution
        // with a partition error; a wrong digest must be reported first.
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": format!("{:x}", Sha256::digest(b"x")),
                    "slot_targets": { "b": { "partition": "NO_SUCH_b" } },
                }],
                "activate": [],
            },
        });
        let aos = build_streaming_bundle(&bundle, &[("images/first.img", b"x")]);
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let mut expected = expectation_of(&aos);

        let right = stream_bundle(&sys, base.path(), &aos, &expected)
            .unwrap_err()
            .to_string();
        assert!(right.contains("Partition not found"), "{right}");

        expected.bundle_json_sha256 = Some("0".repeat(64));
        let wrong = stream_bundle(&sys, base.path(), &aos, &expected)
            .unwrap_err()
            .to_string();
        assert!(wrong.contains("bundle_json_sha256"), "{wrong}");
        assert!(!wrong.contains("Partition not found"), "{wrong}");
    }

    #[test]
    fn bundle_json_digest_missing_is_refused_with_nothing_written() {
        let sys = booted_slot_a();
        let base = TempDir::new().unwrap();
        let canary = base.path().join("canary");
        let aos = streaming_slot_b_bundle("uboot-ab", plant(&canary));
        let mut expected = expectation_of(&aos);
        expected.bundle_json_sha256 = None;

        let err = stream_bundle(&sys, base.path(), &aos, &expected)
            .unwrap_err()
            .to_string();

        assert!(err.contains("stream_os_to_partition"), "{err}");
        assert!(err.contains("disable"), "{err}");
        assert!(
            err.contains("rebuild") && err.contains("avocado-cli"),
            "{err}"
        );
        assert_nothing_happened(&sys, base.path(), &canary);
    }

    const MARKER_BASE: &str =
        r#"{"os_build_id":"os-2","verify":null,"rollback":null,"previous_slot":"a"}"#;

    #[test]
    fn marker_phase_absent_fields_default_to_activated_v1() {
        let p: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        assert_eq!(p.phase, Phase::Activated);
        assert_eq!(p.format_version, 1);
        assert!(p.health.is_none());
        assert!(p.previous_runtime_id.is_none());
    }

    #[test]
    fn marker_phase_new_fields_roundtrip() {
        let mut p: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        p.phase = Phase::Trial;
        p.format_version = 2;
        p.previous_runtime_id = Some("rt-1".to_string());
        p.health = Some(HealthConfig {
            units: vec!["a.service".to_string()],
            commands: vec![vec!["true".to_string()]],
            network: HealthNetwork::DefaultRoute,
            settle_seconds: 7,
            deadline_seconds: 120,
        });
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""phase":"trial""#), "{json}");
        assert!(json.contains(r#""network":"default-route""#), "{json}");
        let back: PendingUpdate = serde_json::from_str(&json).unwrap();
        assert_eq!(back.phase, Phase::Trial);
        assert_eq!(back.format_version, 2);
        assert_eq!(back.previous_runtime_id.as_deref(), Some("rt-1"));
        assert_eq!(back.health, p.health);
    }

    #[test]
    fn marker_phase_unknown_extra_field_parses() {
        let json = format!(
            r#"{},"from_the_future":{{"x":1}}}}"#,
            MARKER_BASE.trim_end_matches('}')
        );
        assert!(
            serde_json::from_str::<PendingUpdate>(&json).is_ok(),
            "{json}"
        );
    }

    #[test]
    fn marker_phase_health_defaults_fill_in() {
        let json = MARKER_BASE.replacen(
            "\"previous_slot\"",
            r#""health":{"commands":[["true"]]},"previous_slot""#,
            1,
        );
        let p: PendingUpdate = serde_json::from_str(&json).unwrap();
        let h = p.health.unwrap();
        assert!(h.units.is_empty());
        assert_eq!(h.commands, vec![vec!["true".to_string()]]);
        assert_eq!(h.network, HealthNetwork::None);
        assert_eq!(h.settle_seconds, 10);
        assert_eq!(h.deadline_seconds, 300);
    }

    #[test]
    fn marker_phase_unknown_string_reads_as_unknown_and_activated() {
        let json = MARKER_BASE.replacen(
            "\"previous_slot\"",
            r#""phase":"future","previous_slot""#,
            1,
        );
        let p: PendingUpdate = serde_json::from_str(&json).unwrap();
        assert_eq!(p.phase, Phase::Unknown);
        assert_eq!(p.phase.effective(), Phase::Activated);
        assert_eq!(Phase::Trial.effective(), Phase::Trial);
    }

    #[test]
    fn marker_phase_load_tells_missing_from_unreadable() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("pending-update.json");
        assert!(matches!(
            load_pending_update_from(&path),
            PendingLoad::Missing
        ));

        fs::write(&path, MARKER_BASE).unwrap();
        assert!(matches!(
            load_pending_update_from(&path),
            PendingLoad::Present(_)
        ));
        assert!(read_pending_update_from(&path).is_some());

        for bad in ["not json at all", ""] {
            fs::write(&path, bad).unwrap();
            match load_pending_update_from(&path) {
                PendingLoad::Unreadable(reason) => {
                    assert!(reason.contains(path.to_str().unwrap()), "{reason}")
                }
                _ => panic!("{bad:?} must load as Unreadable"),
            }
            assert!(read_pending_update_from(&path).is_none());
        }
    }

    // Health gate declared by the bundle.

    fn golden_health_input() -> serde_json::Value {
        serde_json::json!({
            "units": ["avocadoctl.service"],
            "commands": [["/usr/bin/true"]],
            "network": "default-route",
        })
    }

    fn health_ok() -> HealthConfig {
        serde_json::from_value(golden_health_input()).unwrap()
    }

    fn update_json_with(extra: (&str, serde_json::Value)) -> String {
        let mut update = serde_json::json!({
            "strategy": "uboot-ab",
            "slot_detection": { "type": "command", "command": ["echo", "a"] },
            "artifacts": [],
            "activate": [],
        });
        update[extra.0] = extra.1;
        serde_json::json!({
            "format_version": 1,
            "platform": "p",
            "architecture": "x86_64",
            "os_build_id": "b",
            "update": update,
        })
        .to_string()
    }

    #[test]
    fn health_config_golden_object_parses_with_defaults() {
        let bundle: OsBundle =
            serde_json::from_str(&update_json_with(("health", golden_health_input()))).unwrap();
        let health = bundle.update.unwrap().health.unwrap();
        assert_eq!(health.units, vec!["avocadoctl.service".to_string()]);
        assert_eq!(health.commands, vec![vec!["/usr/bin/true".to_string()]]);
        assert_eq!(health.network, HealthNetwork::DefaultRoute);
        assert_eq!(health.settle_seconds, 10);
        assert_eq!(health.deadline_seconds, 300);
    }

    #[test]
    fn health_config_unknown_key_under_update_still_parses() {
        let bundle: OsBundle = serde_json::from_str(&update_json_with((
            "from_the_future",
            serde_json::json!({}),
        )))
        .unwrap();
        assert!(bundle.update.unwrap().health.is_none());
    }

    fn health_keys_err(json: &str) -> String {
        match check_health_keys(json) {
            Err(OsUpdateError::UpdateFailed(m)) => m,
            other => panic!("expected UpdateFailed, got {other:?}"),
        }
    }

    #[test]
    fn health_config_unknown_key_inside_health_refuses_the_bundle_and_names_it() {
        let mut health = golden_health_input();
        health["future_condition"] = serde_json::json!(true);

        let err = health_keys_err(&update_json_with(("health", health)));

        assert!(err.contains("future_condition"), "{err}");
        assert!(err.contains("update.health"), "{err}");
    }

    #[test]
    fn health_config_known_keys_and_no_health_pass_the_key_check() {
        let mut full = golden_health_input();
        full["settle_seconds"] = serde_json::json!(10);
        full["deadline_seconds"] = serde_json::json!(300);
        assert!(check_health_keys(&update_json_with(("health", full))).is_ok());
        assert!(check_health_keys(&update_json_with(("strategy", "uboot-ab".into()))).is_ok());
    }

    #[test]
    fn health_config_known_keys_are_exactly_the_struct_fields() {
        let mut fields: Vec<String> = serde_json::to_value(health_ok())
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        fields.sort();
        let mut known: Vec<String> = HEALTH_KEYS.iter().map(|k| k.to_string()).collect();
        known.sort();
        assert_eq!(fields, known);
    }

    #[test]
    fn health_config_unknown_key_in_a_marker_still_loads() {
        // The marker is read after the reboot by the new slot's avocadoctl,
        // which can be older than the one that wrote it.
        let marker = MARKER_BASE.replace(
            "}",
            r#","health":{"units":["a.service"],"future_condition":true}}"#,
        );
        let p: PendingUpdate = serde_json::from_str(&marker).unwrap();
        assert_eq!(p.health.unwrap().units, vec!["a.service".to_string()]);
    }

    fn health_err(h: &HealthConfig) -> String {
        match validate_health(h) {
            Err(OsUpdateError::UpdateFailed(m)) => m,
            other => panic!("expected UpdateFailed, got {other:?}"),
        }
    }

    #[test]
    fn health_config_deadline_bounds() {
        for bad in [29, 3601] {
            let mut h = health_ok();
            h.deadline_seconds = bad;
            h.settle_seconds = 10;
            assert!(health_err(&h).contains("deadline_seconds"), "{bad}");
        }
        for good in [30, 3600] {
            let mut h = health_ok();
            h.deadline_seconds = good;
            h.settle_seconds = 0;
            assert!(validate_health(&h).is_ok(), "{good}");
        }
    }

    #[test]
    fn health_config_settle_must_leave_30_seconds_before_the_deadline() {
        let mut h = health_ok();
        h.deadline_seconds = 300;
        h.settle_seconds = 271;
        let err = health_err(&h);
        assert!(
            err.contains("settle_seconds")
                && err.contains("deadline_seconds")
                && err.contains("30"),
            "{err}"
        );
        h.settle_seconds = 270;
        assert!(validate_health(&h).is_ok());
    }

    #[test]
    fn health_config_more_than_16_units_is_refused_naming_the_key() {
        let mut h = health_ok();
        h.units = vec!["a.service".to_string(); 16];
        assert!(validate_health(&h).is_ok());
        h.units.push("a.service".to_string());
        let err = health_err(&h);
        assert!(err.contains("units") && err.contains("16"), "{err}");
    }

    /// The unit-name table stone tests too: both validators apply one rule.
    const UNIT_NAMES_OK: &[&str] = &[
        "a.service",
        "getty@tty1.service",
        "getty@tty1",
        r"dev-disk-by\x2dlabel-data.device",
        "-.mount",
        "sys-fs:x_y.mount",
    ];
    const UNIT_NAMES_REFUSED: &[&str] = &[
        "",
        "getty@.service",
        "getty@.socket",
        "getty@",
        "a/b.service",
        "a b.service",
        "a\tb.service",
        "a+b.service",
        "x;y",
        "\u{e9}.service",
        "@tty1.service",
        "@",
    ];

    #[test]
    fn health_config_unit_name_longer_than_255_characters_is_refused_naming_it() {
        let longest = format!("{}.service", "a".repeat(255 - ".service".len()));
        let mut h = health_ok();
        h.units = vec![longest];
        assert!(validate_health(&h).is_ok());
        let too_long = format!("{}.service", "a".repeat(256 - ".service".len()));
        h.units = vec![too_long.clone()];
        let err = health_err(&h);
        assert!(err.contains("units[0]") && err.contains(&too_long), "{err}");
    }

    #[test]
    fn health_config_unit_name_table_matches_stone() {
        for ok in UNIT_NAMES_OK {
            let mut h = health_ok();
            h.units = vec![ok.to_string()];
            assert!(validate_health(&h).is_ok(), "{ok:?} refused");
        }
        for bad in UNIT_NAMES_REFUSED {
            let mut h = health_ok();
            h.units = vec!["fine.service".to_string(), bad.to_string()];
            let err = health_err(&h);
            assert!(err.contains("units[1]"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn health_config_needs_a_condition() {
        let h = HealthConfig {
            units: vec![],
            commands: vec![],
            network: HealthNetwork::None,
            settle_seconds: 10,
            deadline_seconds: 300,
        };
        assert!(health_err(&h).contains("no condition"));
    }

    #[test]
    fn health_config_names_the_bad_unit() {
        for bad in ["", "a b.service", "a/b.service"] {
            let mut h = health_ok();
            h.units = vec!["fine.service".to_string(), bad.to_string()];
            let err = health_err(&h);
            assert!(err.contains("units[1]"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn health_config_template_unit_without_an_instance_is_refused() {
        let mut h = health_ok();
        h.units = vec!["getty@.service".to_string()];
        let err = health_err(&h);
        assert!(
            err.contains("units[0]") && err.contains("instance"),
            "{err}"
        );
        h.units = vec!["getty@tty1.service".to_string()];
        assert!(validate_health(&h).is_ok());
    }

    #[test]
    fn health_config_more_than_16_commands_is_refused_naming_the_key() {
        let mut h = health_ok();
        h.commands = vec![vec!["/usr/bin/true".to_string()]; 16];
        assert!(validate_health(&h).is_ok());
        h.commands.push(vec!["/usr/bin/true".to_string()]);
        let err = health_err(&h);
        assert!(err.contains("commands") && err.contains("16"), "{err}");
    }

    #[test]
    fn health_config_accepts_a_systemd_escaped_unit_name() {
        let mut h = health_ok();
        h.units = vec![r"dev-disk-by\x2dlabel-data.device".to_string()];
        assert!(validate_health(&h).is_ok());
    }

    #[test]
    fn health_config_names_the_bad_command() {
        let mut h = health_ok();
        h.commands = vec![vec![]];
        assert!(health_err(&h).contains("commands[0]"));
        h.commands = vec![vec![String::new(), "x".to_string()]];
        assert!(health_err(&h).contains("commands[0]"));
        h.commands = vec![vec!["ok".to_string()], vec![]];
        assert!(health_err(&h).contains("commands[1]"));
    }

    fn health_bundle(health: serde_json::Value) -> Vec<u8> {
        let data: &[u8] = b"new os";
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": format!("{:x}", Sha256::digest(data)),
                    "slot_targets": { "b": { "partition": "APP_b" } },
                }],
                "activate": [],
                "health": health,
            },
        });
        build_streaming_bundle(&bundle, &[("images/first.img", data)])
    }

    /// Apply through both paths in turn, each with a fresh base directory.
    fn apply_both(sys: &FakeSys, aos: &[u8]) -> [(TempDir, Result<bool, OsUpdateError>); 2] {
        let tmp = TempDir::new().unwrap();
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, aos).unwrap();
        let staged_base = TempDir::new().unwrap();
        let staged = apply_os_update_in(
            &sys.host(),
            &aos_path,
            staged_base.path(),
            false,
            None,
            &ApplyOptions::default(),
        );
        let streamed_base = TempDir::new().unwrap();
        let streamed = apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos.to_vec()),
            streamed_base.path(),
            false,
            None,
            &expectation_of(aos),
            &ApplyOptions::default(),
        );
        [(staged_base, staged), (streamed_base, streamed)]
    }

    #[test]
    fn health_config_invalid_health_is_refused_before_any_write() {
        let sys = booted_slot_a();
        let mut bad = golden_health_input();
        bad["deadline_seconds"] = serde_json::json!(5);
        let aos = health_bundle(bad);
        for (base, result) in apply_both(&sys, &aos) {
            match result {
                Err(OsUpdateError::UpdateFailed(m)) => {
                    assert!(m.contains("deadline_seconds"), "{m}")
                }
                other => panic!("expected UpdateFailed, got {other:?}"),
            }
            assert!(!base.path().join(PENDING_UPDATE_FILENAME).exists());
        }
        assert_eq!(fs::read(sys.dev.join("nvme0n1p2")).unwrap(), b"");
    }

    #[test]
    fn health_config_valid_health_is_carried_in_the_marker_of_both_paths() {
        let sys = booted_slot_a();
        let aos = health_bundle(golden_health_input());
        for (base, result) in apply_both(&sys, &aos) {
            result.unwrap();
            let pending =
                read_pending_update_from(&base.path().join(PENDING_UPDATE_FILENAME)).unwrap();
            assert_eq!(pending.health, Some(health_ok()));
        }
    }

    // --- Apply guard: marker phases and the health-trial refusal ---

    /// A one-artifact bundle for slot b (`APP_b`) on a pointer loader whose
    /// activate actions are `activate`. `sha` overrides the artifact digest.
    fn guard_bundle(activate: serde_json::Value, sha: Option<&str>) -> Vec<u8> {
        let data: &[u8] = b"new os";
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": sha.map(str::to_string)
                        .unwrap_or_else(|| format!("{:x}", Sha256::digest(data))),
                    "slot_targets": { "b": { "partition": "APP_b" } },
                }],
                "activate": activate,
            },
        });
        build_streaming_bundle(&bundle, &[("images/first.img", data)])
    }

    /// An activate action that copies the marker aside, so a test sees the
    /// marker exactly as the first activate action does.
    fn copy_marker_to(base: &Path, copy: &Path) -> serde_json::Value {
        serde_json::json!([{
            "type": "command",
            "command": [
                "cp",
                base.join(PENDING_UPDATE_FILENAME).to_str().unwrap(),
                copy.to_str().unwrap(),
            ],
        }])
    }

    fn guard_err(r: Result<impl std::fmt::Debug, OsUpdateError>) -> String {
        match r {
            Err(e) => e.to_string(),
            Ok(v) => panic!("expected an error, got Ok({v:?})"),
        }
    }

    fn marker_phase(path: &Path) -> Phase {
        read_pending_update_from(path).unwrap().phase
    }

    /// Apply `make(base, copy)` through the staged and the streamed path, each
    /// with a fresh base directory; returns (base, copy, result) per path.
    fn apply_guarded(
        sys: &FakeSys,
        tmp: &TempDir,
        make: impl Fn(&Path, &Path) -> Vec<u8>,
    ) -> [(TempDir, PathBuf, Result<bool, OsUpdateError>); 2] {
        let staged_base = TempDir::new().unwrap();
        let staged_copy = tmp.path().join("staged-copy.json");
        let aos = make(staged_base.path(), &staged_copy);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();
        let staged = apply_os_update_in(
            &sys.host(),
            &aos_path,
            staged_base.path(),
            false,
            None,
            &ApplyOptions::default(),
        );

        let streamed_base = TempDir::new().unwrap();
        let streamed_copy = tmp.path().join("streamed-copy.json");
        let aos = make(streamed_base.path(), &streamed_copy);
        let streamed = apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos.clone()),
            streamed_base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        );
        [
            (staged_base, staged_copy, staged),
            (streamed_base, streamed_copy, streamed),
        ]
    }

    #[test]
    fn apply_guard_phase_only_a_file_write_activates_the_boot() {
        let fs_file = WriteTarget::FsFile {
            label: "ESP".into(),
            rel_path: "EFI/Linux/x.efi".into(),
        };
        assert!(activates_boot(&fs_file));
        for other in [
            WriteTarget::Partition(PathBuf::from("/dev/x")),
            WriteTarget::Offset {
                device: "/dev/x".into(),
                byte_offset: 0,
            },
            WriteTarget::EmmcBoot(PathBuf::from("/dev/mmcblk0boot0")),
            WriteTarget::NotOnThisMedium("no such disk".into()),
        ] {
            assert!(!activates_boot(&other), "{other:?}");
        }
    }

    #[test]
    fn apply_guard_phase_marker_is_activated_when_the_first_activate_action_runs() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        for (base, copy, result) in apply_guarded(&sys, &tmp, |base, copy| {
            guard_bundle(copy_marker_to(base, copy), None)
        }) {
            assert!(result.unwrap());
            assert_eq!(marker_phase(&copy), Phase::Activated);
            assert_eq!(
                marker_phase(&base.path().join(PENDING_UPDATE_FILENAME)),
                Phase::Activated
            );
        }
    }

    #[test]
    fn apply_guard_phase_marker_stays_writing_when_an_artifact_write_fails_first() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        for (base, copy, result) in apply_guarded(&sys, &tmp, |base, copy| {
            guard_bundle(copy_marker_to(base, copy), Some(&"0".repeat(64)))
        }) {
            assert!(result.is_err());
            assert!(!copy.exists(), "an activate action ran");
            assert_eq!(
                marker_phase(&base.path().join(PENDING_UPDATE_FILENAME)),
                Phase::Writing
            );
        }
    }

    #[test]
    fn apply_guard_phase_a_failed_marker_rewrite_fails_before_the_first_activate_action() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        FAIL_MARKER_PROMOTION.with(|f| f.set(true));
        let applied = apply_guarded(&sys, &tmp, |base, copy| {
            guard_bundle(copy_marker_to(base, copy), None)
        });
        FAIL_MARKER_PROMOTION.with(|f| f.set(false));
        for (base, copy, result) in applied {
            let err = guard_err(result);
            assert!(err.contains("marker"), "{err}");
            assert!(!copy.exists(), "an activate action ran");
            assert_eq!(
                marker_phase(&base.path().join(PENDING_UPDATE_FILENAME)),
                Phase::Writing
            );
        }
    }

    #[test]
    fn apply_guard_phase_the_marker_is_promoted_once_before_the_first_boot_write() {
        let base = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let sys = booted_slot_a();
        let aos_path = base.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();
        let work = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            work.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        write_pending_update_phase(work.path(), Phase::Writing);
        let marker = work.path().join(PENDING_UPDATE_FILENAME);

        let part = WriteTarget::Partition(PathBuf::from("/dev/x"));
        let file = WriteTarget::FsFile {
            label: "ESP".into(),
            rel_path: "x.efi".into(),
        };
        let mut promoted = false;
        promote_before_boot_write(work.path(), &part, &mut promoted).unwrap();
        assert!(!promoted);
        assert_eq!(marker_phase(&marker), Phase::Writing);
        promote_before_boot_write(work.path(), &file, &mut promoted).unwrap();
        assert!(promoted);
        assert_eq!(marker_phase(&marker), Phase::Activated);

        // Already promoted: a later file write rewrites nothing.
        write_pending_update_phase(work.path(), Phase::Writing);
        promote_before_boot_write(work.path(), &file, &mut promoted).unwrap();
        assert_eq!(marker_phase(&marker), Phase::Writing);
    }

    #[test]
    fn deferred_apply_records_the_running_boot_in_the_activated_marker() {
        let base = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let sys = booted_slot_a();
        let aos_path = base.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();
        let work = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            work.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        let marker = read_pending_update_from(&work.path().join(PENDING_UPDATE_FILENAME)).unwrap();
        assert_eq!(marker.phase, Phase::Activated);
        let boot = crate::outcome::current_boot_id();
        assert!(boot.is_some(), "no readable boot id on this machine");
        assert_eq!(marker.applied_boot_id, boot);
    }

    fn write_pending_update_phase(base: &Path, phase: Phase) {
        let path = base.join(PENDING_UPDATE_FILENAME);
        let mut pending = read_pending_update_from(&path).unwrap();
        pending.phase = phase;
        write_pending_update_at(&pending, &path).unwrap();
    }

    /// A reader that fails the test when read.
    struct PanicReader;

    impl Read for PanicReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("the stream was read during a health trial");
        }
    }

    #[test]
    fn apply_guard_trial_an_update_is_refused_while_the_marker_is_in_the_trial() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        enter_trial(base.path()).unwrap();
        let marker = base.path().join(PENDING_UPDATE_FILENAME);
        let before = fs::read(&marker).unwrap();
        assert_eq!(marker_phase(&marker), Phase::Trial);

        let staged = guard_err(apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        ));
        assert!(staged.contains("health trial"), "{staged}");
        assert!(!base.path().join(OS_UPDATE_STAGING_DIR).exists());

        let streamed = guard_err(apply_os_update_streaming_in(
            &sys.host(),
            PanicReader,
            base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        ));
        assert!(streamed.contains("health trial"), "{streamed}");

        assert_eq!(fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn a_refused_staged_update_leaves_another_updates_spool_alone() {
        // A streamed update spools boot artifacts into the same dir the staged
        // apply unpacks into. A staged apply refused before it ever staged
        // anything must not delete that spool.
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        enter_trial(base.path()).unwrap();
        let spool = os_update_spool_dir(base.path()).unwrap().join("uki.spool");
        fs::write(&spool, b"spooled").unwrap();

        let staged = guard_err(apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        ));
        assert!(staged.contains("health trial"), "{staged}");
        assert_eq!(fs::read(&spool).unwrap(), b"spooled");
    }

    #[test]
    fn apply_guard_rejected_an_update_is_refused_until_a_reboot_rolls_back() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        promote_marker_phase(base.path(), Phase::Rejected).unwrap();
        let marker = base.path().join(PENDING_UPDATE_FILENAME);
        let before = fs::read(&marker).unwrap();
        assert_eq!(marker_phase(&marker), Phase::Rejected);

        let staged = guard_err(apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        ));
        assert!(staged.contains("was rejected"), "{staged}");
        assert!(!base.path().join(OS_UPDATE_STAGING_DIR).exists());

        let streamed = guard_err(apply_os_update_streaming_in(
            &sys.host(),
            PanicReader,
            base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        ));
        assert!(streamed.contains("was rejected"), "{streamed}");

        assert_eq!(fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn apply_refuses_a_bundle_with_an_unknown_health_key_before_writing_anything() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let data: &[u8] = b"new os";
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": format!("{:x}", Sha256::digest(data)),
                    "slot_targets": { "b": { "partition": "APP_b" } },
                }],
                "activate": [],
                "health": { "units": ["a.service"], "future_condition": true },
            },
        });
        let aos = build_streaming_bundle(&bundle, &[("images/first.img", data)]);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let staged = tmp.path().join("staged");
        let err = guard_err(apply_os_update_in(
            &sys.host(),
            &aos_path,
            &staged,
            false,
            None,
            &ApplyOptions::default(),
        ));
        assert!(err.contains("future_condition"), "{err}");
        assert!(!staged.join(PENDING_UPDATE_FILENAME).exists());

        let streamed = tmp.path().join("streamed");
        let err = guard_err(apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos.clone()),
            &streamed,
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        ));
        assert!(err.contains("future_condition"), "{err}");
        assert!(!streamed.join(PENDING_UPDATE_FILENAME).exists());
    }

    #[test]
    fn apply_guard_activated_an_update_is_refused_until_the_reboot() {
        // The first apply's activate action already moved the boot target, so
        // the slot a second apply would call inactive can be the running one.
        // A phase-less marker from an older build reads as activated too.
        for plant in [plant_activated_marker, plant_legacy_marker] {
            let sys = booted_slot_a();
            let tmp = TempDir::new().unwrap();
            let aos = guard_bundle(serde_json::json!([]), None);
            let aos_path = tmp.path().join("update.aos");
            fs::write(&aos_path, &aos).unwrap();

            let base = tmp.path().join("base");
            plant(&base);
            let marker = base.join(PENDING_UPDATE_FILENAME);
            let before = fs::read(&marker).unwrap();

            let staged = guard_err(apply_os_update_in(
                &sys.host(),
                &aos_path,
                &base,
                false,
                None,
                &ApplyOptions::default(),
            ));
            assert!(staged.contains("reboot is pending"), "{staged}");
            assert!(!base.join(OS_UPDATE_STAGING_DIR).exists());
            assert!(matches!(
                ensure_no_pending_update(&base),
                Err(OsUpdateError::RebootPending { .. })
            ));

            let streamed = guard_err(apply_os_update_streaming_in(
                &sys.host(),
                PanicReader,
                &base,
                false,
                None,
                &expectation_of(&aos),
                &ApplyOptions::default(),
            ));
            assert!(streamed.contains("reboot is pending"), "{streamed}");

            assert_eq!(fs::read(&marker).unwrap(), before);
        }
    }

    #[test]
    fn apply_guard_trial_an_update_proceeds_once_the_marker_is_gone() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = TempDir::new().unwrap();
        apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default(),
        )
        .unwrap();
        enter_trial(base.path()).unwrap();
        clear_pending_update_at(&base.path().join(PENDING_UPDATE_FILENAME)).unwrap();

        assert!(apply_os_update_in(
            &sys.host(),
            &aos_path,
            base.path(),
            false,
            None,
            &ApplyOptions::default()
        )
        .unwrap());
        clear_pending_update_at(&base.path().join(PENDING_UPDATE_FILENAME)).unwrap();
        assert!(apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos.clone()),
            base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        )
        .unwrap());
    }

    #[test]
    fn apply_guard_trial_an_unreadable_marker_does_not_block_an_update() {
        let base = TempDir::new().unwrap();
        fs::write(base.path().join(PENDING_UPDATE_FILENAME), b"{ not json").unwrap();
        assert!(ensure_no_pending_update(base.path()).is_ok());
    }

    fn plant_runtime_trial_marker(base: &Path, runtime_id: &str) {
        plant_marker_json(
            base,
            &pending_marker(
                r#","phase":"trial","kind":"runtime""#,
                &format!(r#","runtime_id":"{runtime_id}""#),
            ),
        );
    }

    #[test]
    fn runtime_trial_os_both_apply_paths_are_refused_and_name_the_trial_runtime() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = tmp.path().join("base");
        plant_runtime_trial_marker(&base, "rt-trial");
        let marker = base.join(PENDING_UPDATE_FILENAME);
        let before = fs::read(&marker).unwrap();
        let want = "runtime rt-trial is in its health trial";

        let staged = guard_err(apply_os_update_in(
            &sys.host(),
            &aos_path,
            &base,
            false,
            None,
            &ApplyOptions::default(),
        ));
        assert!(staged.contains(want), "{staged}");
        assert!(!staged.contains("running OS"), "{staged}");
        assert!(!base.join(OS_UPDATE_STAGING_DIR).exists());

        let streamed = guard_err(apply_os_update_streaming_in(
            &sys.host(),
            PanicReader,
            &base,
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        ));
        assert!(streamed.contains(want), "{streamed}");
        assert!(!streamed.contains("running OS"), "{streamed}");

        assert_eq!(fs::read(&marker).unwrap(), before);
    }

    #[test]
    fn runtime_trial_os_an_os_apply_proceeds_once_the_marker_is_removed() {
        let sys = booted_slot_a();
        let tmp = TempDir::new().unwrap();
        let aos = guard_bundle(serde_json::json!([]), None);
        let aos_path = tmp.path().join("update.aos");
        fs::write(&aos_path, &aos).unwrap();

        let base = tmp.path().join("base");
        plant_runtime_trial_marker(&base, "rt-trial");
        assert!(ensure_no_pending_update(&base).is_err());
        clear_pending_update_at(&base.join(PENDING_UPDATE_FILENAME)).unwrap();

        assert!(apply_os_update_in(
            &sys.host(),
            &aos_path,
            &base,
            false,
            None,
            &ApplyOptions::default()
        )
        .unwrap());
    }

    fn plant_marker_json(base: &Path, json: &str) {
        fs::create_dir_all(base).unwrap();
        fs::write(base.join(PENDING_UPDATE_FILENAME), json).unwrap();
    }

    fn pending_marker(phase_field: &str, runtime_field: &str) -> String {
        format!(
            r#"{{"os_build_id":"earlier","verify":null,"rollback":null,"previous_slot":"a"{phase_field}{runtime_field}}}"#
        )
    }

    #[test]
    fn marker_kind_a_file_without_kind_reads_os() {
        let m: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        assert_eq!(m.kind, UpdateKind::Os);
        assert!(m.is_os_marker());
        assert!(!m.is_runtime_trial());
    }

    #[test]
    fn marker_kind_os_marker_writes_no_kind_key() {
        let m: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("\"kind\""), "{json}");
    }

    #[test]
    fn marker_kind_runtime_marker_round_trips_with_its_previous_runtime_id() {
        let mut m: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        m.kind = UpdateKind::Runtime;
        m.phase = Phase::Trial;
        m.runtime_id = Some("rt-new".to_string());
        m.previous_runtime_id = Some("rt-old".to_string());
        m.previous_slot = String::new();
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains("\"kind\":\"runtime\""), "{json}");
        let back: PendingUpdate = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind, UpdateKind::Runtime);
        assert_eq!(back.previous_runtime_id.as_deref(), Some("rt-old"));
        assert_eq!(back.runtime_id.as_deref(), Some("rt-new"));
        assert!(back.is_runtime_trial());
        assert!(!back.is_os_marker());
    }

    #[test]
    fn marker_kind_runtime_marker_outside_trial_is_not_a_runtime_trial() {
        let mut m: PendingUpdate = serde_json::from_str(MARKER_BASE).unwrap();
        m.kind = UpdateKind::Runtime;
        m.phase = Phase::Rejected;
        assert!(!m.is_runtime_trial());
        m.phase = Phase::Unknown;
        assert!(!m.is_runtime_trial());
    }

    #[test]
    fn pending_activated_marker_with_a_runtime_gives_that_id_and_the_typed_error() {
        let base = TempDir::new().unwrap();
        plant_marker_json(
            base.path(),
            &pending_marker(r#","phase":"activated""#, r#","runtime_id":"rt-9""#),
        );
        assert_eq!(
            pending_reboot_runtime(base.path()),
            Some("rt-9".to_string())
        );
        match ensure_no_pending_update(base.path()) {
            Err(OsUpdateError::RebootPending { runtime_id }) => {
                assert_eq!(runtime_id.as_deref(), Some("rt-9"))
            }
            other => panic!("expected RebootPending, got {other:?}"),
        }
    }

    #[test]
    fn pending_phaseless_marker_is_treated_as_activated() {
        let base = TempDir::new().unwrap();
        plant_marker_json(base.path(), &pending_marker("", r#","runtime_id":"rt-1""#));
        assert_eq!(
            pending_reboot_runtime(base.path()),
            Some("rt-1".to_string())
        );
        assert!(matches!(
            ensure_no_pending_update(base.path()),
            Err(OsUpdateError::RebootPending { runtime_id: Some(id) }) if id == "rt-1"
        ));
    }

    #[test]
    fn pending_activated_marker_without_a_runtime_is_refused_with_none() {
        let base = TempDir::new().unwrap();
        plant_marker_json(base.path(), &pending_marker(r#","phase":"activated""#, ""));
        assert_eq!(pending_reboot_runtime(base.path()), None);
        assert!(matches!(
            ensure_no_pending_update(base.path()),
            Err(OsUpdateError::RebootPending { runtime_id: None })
        ));
    }

    #[test]
    fn pending_trial_and_rejected_give_none_and_keep_their_messages() {
        for (phase, text) in [
            (
                "trial",
                "OS update failed: the running OS is in its health trial; wait for it to commit or roll back before applying another OS update",
            ),
            (
                "rejected",
                "OS update failed: the previous update was rejected and must be rolled back by a reboot before applying another OS update",
            ),
        ] {
            let base = TempDir::new().unwrap();
            plant_marker_json(
                base.path(),
                &pending_marker(
                    &format!(r#","phase":"{phase}""#),
                    r#","runtime_id":"rt-3""#,
                ),
            );
            assert_eq!(pending_reboot_runtime(base.path()), None, "{phase}");
            match ensure_no_pending_update(base.path()) {
                Err(e @ OsUpdateError::UpdateFailed(_)) => assert_eq!(e.to_string(), text),
                other => panic!("expected UpdateFailed for {phase}, got {other:?}"),
            }
        }
    }

    #[test]
    fn pending_absent_marker_gives_none() {
        let base = TempDir::new().unwrap();
        assert_eq!(pending_reboot_runtime(base.path()), None);
        assert!(ensure_no_pending_update(base.path()).is_ok());
    }

    #[test]
    fn pending_unreadable_marker_gives_none() {
        let base = TempDir::new().unwrap();
        plant_marker_json(base.path(), "{ not json");
        assert_eq!(pending_reboot_runtime(base.path()), None);
    }

    // --- Read-back of every written slot ---

    fn read_back_sha(data: &[u8]) -> String {
        format!("{:x}", Sha256::digest(data))
    }

    fn read_back_reset_hooks() {
        READ_BACK_FLIP.with(|f| f.set(false));
        READ_BACK_CALLS.with(|c| c.set(0));
    }

    fn read_back_calls() -> u32 {
        READ_BACK_CALLS.with(|c| c.get())
    }

    fn read_back_err(r: Result<(), OsUpdateError>) -> String {
        match r {
            Err(e) => e.to_string(),
            Ok(()) => panic!("expected a read-back error, got Ok"),
        }
    }

    #[test]
    fn read_back_passes_for_the_expected_bytes_at_the_offset() {
        let tmp = TempDir::new().unwrap();
        let dev = tmp.path().join("dev");
        let mut content = vec![0xAAu8; 100];
        content.extend_from_slice(b"payload");
        content.extend_from_slice(&[0xBBu8; 50]);
        fs::write(&dev, &content).unwrap();
        read_back_reset_hooks();
        verify_read_back(&dev, 100, 7, &read_back_sha(b"payload"), "boot").unwrap();
    }

    #[test]
    fn read_back_fails_naming_the_artifact_when_one_byte_differs() {
        let tmp = TempDir::new().unwrap();
        let dev = tmp.path().join("dev");
        fs::write(&dev, b"payXoad").unwrap();
        read_back_reset_hooks();
        let msg = read_back_err(verify_read_back(
            &dev,
            0,
            7,
            &read_back_sha(b"payload"),
            "rootfs-image",
        ));
        assert!(msg.contains("rootfs-image"), "{msg}");
        assert!(msg.contains("read-back"), "{msg}");
    }

    #[test]
    fn read_back_fails_when_the_file_is_shorter_than_len() {
        let tmp = TempDir::new().unwrap();
        let dev = tmp.path().join("dev");
        fs::write(&dev, b"pay").unwrap();
        read_back_reset_hooks();
        let msg = read_back_err(verify_read_back(
            &dev,
            0,
            7,
            &read_back_sha(b"payload"),
            "boot",
        ));
        assert!(msg.contains("read-back"), "{msg}");
        assert!(msg.contains("boot"), "{msg}");
    }

    #[test]
    fn read_back_flush_device_cache_on_a_regular_file_succeeds() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("regular");
        fs::write(&path, b"x").unwrap();
        let f = fs::File::open(&path).unwrap();
        flush_device_cache(&f).unwrap();
    }

    fn read_back_options(verify_written: bool) -> ApplyOptions {
        ApplyOptions { verify_written }
    }

    #[test]
    fn read_back_apply_options_default_verifies() {
        assert!(ApplyOptions::default().verify_written);
    }

    /// A destination file of `len` zero bytes, standing in for a partition.
    fn read_back_target(len: usize) -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let dev = tmp.path().join("dev");
        fs::write(&dev, vec![0u8; len]).unwrap();
        (tmp, dev)
    }

    const READ_BACK_DATA: &[u8] = b"new os image bytes";

    fn read_back_source(tmp: &TempDir) -> PathBuf {
        let src = tmp.path().join("src.img");
        fs::write(&src, READ_BACK_DATA).unwrap();
        src
    }

    #[test]
    fn read_back_staged_partition_write_passes_on_a_healthy_target() {
        let (tmp, dev) = read_back_target(64);
        let src = read_back_source(&tmp);
        read_back_reset_hooks();
        write_to_partition(
            &src,
            &dev,
            "rootfs",
            &read_back_sha(READ_BACK_DATA),
            &read_back_options(true),
        )
        .unwrap();
        assert_eq!(read_back_calls(), 1);
        assert_eq!(
            &fs::read(&dev).unwrap()[..READ_BACK_DATA.len()],
            READ_BACK_DATA
        );
    }

    #[test]
    fn read_back_staged_partition_write_rejects_a_flipped_byte() {
        let (tmp, dev) = read_back_target(64);
        let src = read_back_source(&tmp);
        read_back_reset_hooks();
        READ_BACK_FLIP.with(|f| f.set(true));
        let msg = read_back_err(write_to_partition(
            &src,
            &dev,
            "rootfs",
            &read_back_sha(READ_BACK_DATA),
            &read_back_options(true),
        ));
        assert!(msg.contains("read-back"), "{msg}");
        assert!(msg.contains("rootfs"), "{msg}");
    }

    #[test]
    fn read_back_staged_offset_write_passes_on_a_healthy_target() {
        let (tmp, dev) = read_back_target(256);
        let src = read_back_source(&tmp);
        read_back_reset_hooks();
        write_to_device_at_offset(
            &src,
            dev.to_str().unwrap(),
            100,
            "boot",
            &read_back_sha(READ_BACK_DATA),
            &read_back_options(true),
        )
        .unwrap();
        assert_eq!(read_back_calls(), 1);
        let written = fs::read(&dev).unwrap();
        assert_eq!(&written[100..100 + READ_BACK_DATA.len()], READ_BACK_DATA);
    }

    #[test]
    fn read_back_staged_offset_write_rejects_a_flipped_byte() {
        let (tmp, dev) = read_back_target(256);
        let src = read_back_source(&tmp);
        read_back_reset_hooks();
        READ_BACK_FLIP.with(|f| f.set(true));
        let msg = read_back_err(write_to_device_at_offset(
            &src,
            dev.to_str().unwrap(),
            100,
            "boot",
            &read_back_sha(READ_BACK_DATA),
            &read_back_options(true),
        ));
        assert!(msg.contains("read-back"), "{msg}");
        assert!(msg.contains("boot"), "{msg}");
    }

    #[test]
    fn read_back_streamed_partition_write_passes_on_a_healthy_target() {
        let (_tmp, dev) = read_back_target(64);
        read_back_reset_hooks();
        stream_to_partition(
            &mut io::Cursor::new(READ_BACK_DATA),
            &dev,
            &read_back_sha(READ_BACK_DATA),
            "rootfs",
            &read_back_options(true),
        )
        .unwrap();
        assert_eq!(read_back_calls(), 1);
    }

    #[test]
    fn read_back_streamed_partition_write_rejects_a_flipped_byte() {
        let (_tmp, dev) = read_back_target(64);
        read_back_reset_hooks();
        READ_BACK_FLIP.with(|f| f.set(true));
        let msg = read_back_err(stream_to_partition(
            &mut io::Cursor::new(READ_BACK_DATA),
            &dev,
            &read_back_sha(READ_BACK_DATA),
            "rootfs",
            &read_back_options(true),
        ));
        assert!(msg.contains("read-back"), "{msg}");
    }

    #[test]
    fn read_back_streamed_offset_write_passes_on_a_healthy_target() {
        let (_tmp, dev) = read_back_target(256);
        read_back_reset_hooks();
        stream_to_device_at_offset(
            &mut io::Cursor::new(READ_BACK_DATA),
            dev.to_str().unwrap(),
            100,
            &read_back_sha(READ_BACK_DATA),
            "boot",
            &read_back_options(true),
        )
        .unwrap();
        assert_eq!(read_back_calls(), 1);
    }

    #[test]
    fn read_back_streamed_offset_write_rejects_a_flipped_byte() {
        let (_tmp, dev) = read_back_target(256);
        read_back_reset_hooks();
        READ_BACK_FLIP.with(|f| f.set(true));
        let msg = read_back_err(stream_to_device_at_offset(
            &mut io::Cursor::new(READ_BACK_DATA),
            dev.to_str().unwrap(),
            100,
            &read_back_sha(READ_BACK_DATA),
            "boot",
            &read_back_options(true),
        ));
        assert!(msg.contains("read-back"), "{msg}");
    }

    #[test]
    fn read_back_is_skipped_for_every_writer_when_verify_written_is_false() {
        let (tmp, dev) = read_back_target(256);
        let src = read_back_source(&tmp);
        let sha = read_back_sha(READ_BACK_DATA);
        let off = read_back_options(false);
        let devpath = dev.to_str().unwrap();
        read_back_reset_hooks();
        READ_BACK_FLIP.with(|f| f.set(true));
        write_to_partition(&src, &dev, "a", &sha, &off).unwrap();
        write_to_device_at_offset(&src, devpath, 100, "b", &sha, &off).unwrap();
        stream_to_partition(&mut io::Cursor::new(READ_BACK_DATA), &dev, &sha, "c", &off).unwrap();
        stream_to_device_at_offset(
            &mut io::Cursor::new(READ_BACK_DATA),
            devpath,
            100,
            &sha,
            "d",
            &off,
        )
        .unwrap();
        assert_eq!(read_back_calls(), 0);
    }

    #[test]
    fn read_back_streamed_apply_reads_back_the_bytes_written_not_the_declared_size() {
        let sys = booted_slot_a();
        let data: &[u8] = b"new os";
        let bundle = serde_json::json!({
            "format_version": 1,
            "platform": "test-platform",
            "architecture": "x86_64",
            "os_build_id": "test-build-2",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [{
                    "name": "first",
                    "file": "images/first.img",
                    "sha256": read_back_sha(data),
                    "size": 3,
                    "slot_targets": { "b": { "partition": "APP_b" } },
                }],
                "activate": [],
            },
        });
        let aos = build_streaming_bundle(&bundle, &[("images/first.img", data)]);
        let base = TempDir::new().unwrap();
        read_back_reset_hooks();
        let applied = apply_os_update_streaming_in(
            &sys.host(),
            io::Cursor::new(aos.clone()),
            base.path(),
            false,
            None,
            &expectation_of(&aos),
            &ApplyOptions::default(),
        );
        assert!(applied.unwrap());
        assert_eq!(read_back_calls(), 1);
    }
}
