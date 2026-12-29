use crate::config::{Config, ExpiryMode, VersionMode};
use crate::manifest::{RuntimeManifest, IMAGES_DIR_NAME};
use crate::staging;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum UpdateError {
    #[error("No update authority configured. Build and provision a runtime with 'avocado build' to enable verified updates.")]
    NoTrustAnchor,

    #[error("Failed to fetch {0}: {1}")]
    FetchFailed(String, String),

    #[error("Signature verification failed for {0}: {1}")]
    SignatureVerification(String, String),

    #[error("Hash mismatch for target '{target}': expected {expected}, got {actual}")]
    HashMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error(
        "Length mismatch for target '{target}': expected {expected} bytes, got {actual} bytes"
    )]
    LengthMismatch {
        target: String,
        expected: u64,
        actual: u64,
    },

    #[error("Staging failed: {0}")]
    StagingFailed(String),

    #[error("Metadata error: {0}")]
    MetadataError(String),

    #[error("Another update is already in progress")]
    UpdateInProgress,

    /// An earlier OS update is applied and waits on a reboot; carries the
    /// runtime it will activate, when the marker names one.
    #[error("A reboot is pending to activate {}; reboot before applying another update", .0.as_deref().unwrap_or("an earlier update"))]
    RebootPending(Option<String>),

    /// The runtime is in the rejected store: an earlier update of it failed its
    /// health trial or an operator rejected it.
    #[error("{}", crate::rejected::refusal(.runtime, .reason))]
    RuntimeRejected { runtime: String, reason: String },
}

/// An OS-update failure as an `UpdateError`: a pending reboot keeps its typed
/// variant so callers can tell it from a staging failure, everything else
/// becomes text under `context`.
fn os_update_failure(context: &str, e: crate::os_update::OsUpdateError) -> UpdateError {
    match e {
        crate::os_update::OsUpdateError::RebootPending { runtime_id } => {
            UpdateError::RebootPending(runtime_id)
        }
        other => UpdateError::StagingFailed(format!("{context}: {other}")),
    }
}

/// What a `perform_update` call actually did.
///
/// Callers must treat these differently: only `Activated` and
/// `ActivatedOnTrial` warrant an extension refresh. Returning a bare bool made
/// `AlreadyCurrent` indistinguishable from `Activated`, so a wholly redundant
/// update still refreshed extensions — which tears down and re-merges every
/// sysext/confext, including the one the calling agent is running from.
#[derive(Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// An OS bundle was applied. Reboot to activate it; the runtime is staged
    /// and will be promoted after the OS build id is verified on next boot.
    RebootRequired,
    /// A new runtime was staged and activated. Refresh extensions.
    Activated,
    /// Like `Activated`, for a runtime now in its health trial. Refresh
    /// extensions, then finish the carried refresh, which starts the gate.
    ActivatedOnTrial(crate::runtime_trial::TrialRefresh),
    /// The requested runtime is already active and intact. Nothing changed, so
    /// callers must not refresh.
    AlreadyCurrent,
}

/// How strictly an update treats stale or rolled-back metadata.
pub struct UpdatePolicy {
    pub expiry: ExpiryMode,
    pub versions: VersionMode,
    /// Unix seconds. A plain fn pointer so tests inject a fixed clock.
    pub now: fn() -> u64,
    /// Read each OS partition back after writing it (`[avocado.update] verify_written`).
    pub verify_written: bool,
}

fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            expiry: ExpiryMode::Warn,
            versions: VersionMode::Warn,
            now: system_now,
            verify_written: true,
        }
    }
}

impl UpdatePolicy {
    pub fn from_config(config: &Config) -> Self {
        Self {
            expiry: config.expiry_mode(),
            versions: config.version_mode(),
            now: system_now,
            verify_written: config.verify_written(),
        }
    }

    fn apply_options(&self) -> crate::os_update::ApplyOptions {
        crate::os_update::ApplyOptions {
            verify_written: self.verify_written,
        }
    }
}

/// The OS apply options the configuration asks for.
pub fn apply_options(config: &Config) -> crate::os_update::ApplyOptions {
    UpdatePolicy::from_config(config).apply_options()
}

/// Report a policy finding that does not fail the update. Tests also collect
/// it, because stderr is not capturable from a unit test.
fn policy_warn(msg: &str) {
    eprintln!("  {msg}");
    #[cfg(test)]
    WARNINGS.with(|w| w.borrow_mut().push(msg.to_string()));
}

#[cfg(test)]
thread_local! {
    static WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Drain the warnings `policy_warn` recorded on this thread.
#[cfg(test)]
fn take_warnings() -> Vec<String> {
    WARNINGS.with(|w| std::mem::take(&mut *w.borrow_mut()))
}

/// Perform a TUF-based runtime update.
///
/// See [`UpdateOutcome`] for what the return value obliges the caller to do.
#[allow(clippy::too_many_arguments)]
pub fn perform_update(
    url: &str,
    base_dir: &Path,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    stream_os_to_partition: bool,
    verbose: bool,
    spot_check_bytes: u64,
    policy: &UpdatePolicy,
) -> Result<UpdateOutcome, UpdateError> {
    let url = url.trim_end_matches('/');

    // Serialise whole update passes. The agent can re-fire "update available"
    // (e.g. on reconnect) while a previous pass is still downloading; two passes
    // sharing one .part file interleave their bytes and both fail with a bogus
    // hash mismatch, and the loser's cleanup deletes the winner's staging dir.
    // The lock file lives beside the staging dir, never inside it, so cleanup
    // cannot unlink the inode we hold.
    let _lock = acquire_update_lock(base_dir)?;

    match crate::commands::ext::settle_abandoned_apply(base_dir) {
        Ok(false) => {}
        Ok(true) => {
            return Err(UpdateError::StagingFailed(
                crate::commands::ext::ABANDONED_APPLY_ROLLED_BACK.to_string(),
            ))
        }
        Err(e) => return Err(UpdateError::StagingFailed(e.to_string())),
    }

    let (outcome, accepted) = run_update(
        url,
        base_dir,
        auth_token,
        artifacts_url,
        stream_os_to_partition,
        verbose,
        spot_check_bytes,
        policy,
        &crate::runtime_trial::SystemHost,
    )?;

    // Record only after the whole update succeeded, and still under the lock so
    // two passes cannot interleave their writes. A store that cannot be written
    // costs the next pass its baseline, never this pass its success.
    let store = crate::trusted_versions::store_path(base_dir);
    // Keep the highest version seen per role: under `versions = warn` an older
    // repository is accepted, and recording its lower numbers would make the
    // next replay of it look current. `last_update_unix` is deliberately the
    // current clock, not a maximum, so one pass with a wrong clock heals on the
    // next update instead of switching the clock guard off for good.
    // Read quietly: an unreadable store was already reported when it was loaded.
    // A store from another root is no baseline, so a rotated root's versions
    // replace it rather than being held up by the old root's higher numbers.
    let prior = match crate::trusted_versions::load(&store) {
        crate::trusted_versions::Loaded::Present(v)
            if accepted
                .root_sha256
                .as_deref()
                .is_some_and(|hash| v.binds_to(hash)) =>
        {
            Some(v)
        }
        _ => None,
    };
    let highest =
        |new: Option<u64>, old: fn(&crate::trusted_versions::TrustedVersions) -> Option<u64>| {
            new.max(prior.as_ref().and_then(old))
        };
    let record = crate::trusted_versions::TrustedVersions {
        timestamp: highest(accepted.timestamp, |t| t.timestamp),
        snapshot: highest(accepted.snapshot, |t| t.snapshot),
        targets: highest(accepted.targets, |t| t.targets),
        last_update_unix: Some((policy.now)()),
        previous_root_sha256: None,
        root_sha256: accepted.root_sha256.clone(),
    };
    if let Err(e) = crate::trusted_versions::save(&store, &record) {
        policy_warn(&format!(
            "WARNING: could not record the accepted metadata versions in {}: {e}",
            store.display()
        ));
    }
    Ok(outcome)
}

/// Everything `perform_update` does while holding the update lock. Returns the
/// metadata versions the update accepted alongside the outcome.
#[allow(clippy::too_many_arguments)]
fn run_update(
    url: &str,
    base_dir: &Path,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    stream_os_to_partition: bool,
    verbose: bool,
    spot_check_bytes: u64,
    policy: &UpdatePolicy,
    host: &impl crate::runtime_trial::RuntimeTrialHost,
) -> Result<(UpdateOutcome, crate::trusted_versions::TrustedVersions), UpdateError> {
    // 1. Load the local trust anchor
    let root_path = base_dir.join("metadata").join("root.json");
    let root_content = read_trusted_root(&root_path).map_err(|_| UpdateError::NoTrustAnchor)?;
    let local_root = TrustedRoot::parse("local root.json", root_content)?;

    // One read of the store serves both the expiry clock guard and the
    // rollback check below. The clock guard reads root.json's mtime, so it is
    // built before the root walk below can rewrite the file.
    let mut stored = load_trusted_store(base_dir);
    let expiry = ExpiryCheck::new(
        policy,
        &root_path,
        stored.as_ref().and_then(|v| v.last_update_unix),
    );

    // TUF 5.3: move to any newer root the repository publishes before
    // trusting anything else from it. Expiry is judged on the root the walk
    // ends on, so an expired local root can still be replaced by a current one.
    let trusted_root = walk_root_chain(
        url,
        auth_token,
        base_dir,
        &root_path,
        local_root,
        &mut stored,
    );
    let root_sha256 = sha256_hex(trusted_root.raw.as_bytes());
    let root = &trusted_root.signed.signed;
    expiry.check(
        "root.json",
        root.expires.timestamp(),
        &root.expires.to_rfc3339(),
    )?;

    println!(
        "  Trust anchor: version {}, {} trusted key(s)",
        root.version,
        trusted_root.keys.usable_count()
    );
    for ignored in trusted_root.keys.ignored() {
        println!(
            "    ignoring key {} of type {}: {}",
            ignored.key_id.chars().take(16).collect::<String>(),
            ignored.keytype,
            ignored.reason
        );
    }

    // 2. Fetch and verify remote metadata (TUF order: timestamp -> snapshot -> targets)
    println!("  Fetching update metadata...");

    let timestamp_url = format!("{url}/metadata/timestamp.json");
    let timestamp_raw = fetch_url(&timestamp_url, auth_token)?;
    let timestamp: tough::schema::Signed<tough::schema::Timestamp> =
        parse_metadata("timestamp.json", &timestamp_raw)?;
    trusted_root.verify_role(
        "timestamp.json",
        &timestamp_raw,
        &timestamp.signatures,
        &tough::schema::RoleType::Timestamp,
    )?;

    expiry.check(
        "timestamp.json",
        timestamp.signed.expires.timestamp(),
        &timestamp.signed.expires.to_rfc3339(),
    )?;

    println!(
        "  Verified timestamp.json (version {})",
        timestamp.signed.version
    );

    let snapshot_url = format!("{url}/metadata/snapshot.json");
    let snapshot_raw = fetch_url(&snapshot_url, auth_token)?;
    verify_metafile_entry(
        "snapshot.json",
        snapshot_raw.as_bytes(),
        "timestamp.json",
        timestamp.signed.meta.get("snapshot.json"),
    )?;
    let snapshot: tough::schema::Signed<tough::schema::Snapshot> =
        parse_metadata("snapshot.json", &snapshot_raw)?;
    trusted_root.verify_role(
        "snapshot.json",
        &snapshot_raw,
        &snapshot.signatures,
        &tough::schema::RoleType::Snapshot,
    )?;

    expiry.check(
        "snapshot.json",
        snapshot.signed.expires.timestamp(),
        &snapshot.signed.expires.to_rfc3339(),
    )?;

    println!(
        "  Verified snapshot.json (version {})",
        snapshot.signed.version
    );

    let targets_url = format!("{url}/metadata/targets.json");
    let targets_raw = fetch_url(&targets_url, auth_token)?;
    verify_metafile_entry(
        "targets.json",
        targets_raw.as_bytes(),
        "snapshot.json",
        snapshot.signed.meta.get("targets.json"),
    )?;
    let (targets, delegation_keys) =
        parse_metadata_with_keys::<tough::schema::Targets>("targets.json", &targets_raw)?;
    trusted_root.verify_role(
        "targets.json",
        &targets_raw,
        &targets.signatures,
        &tough::schema::RoleType::Targets,
    )?;

    expiry.check(
        "targets.json",
        targets.signed.expires.timestamp(),
        &targets.signed.expires.to_rfc3339(),
    )?;

    let inline_count = targets.signed.targets.len();
    println!(
        "  Verified targets.json (version {}, {} inline target(s))",
        targets.signed.version, inline_count
    );
    if verbose {
        for name in targets.signed.targets.keys() {
            println!("    inline target: {}", name.raw());
        }
    }

    // Rollback and freeze protection: metadata older than what an earlier
    // update accepted is refused (or reported) before anything is downloaded.
    //
    // The versions only bind under the root they were recorded under: a
    // rotated root may sign a repository whose versions restart, so a store
    // from another root is no baseline. The root walk above moved the store
    // along with any rotation that kept the timestamp and snapshot keys. The
    // expiry clock guard above still reads it.
    let baseline = stored.as_ref().filter(|v| v.binds_to(&root_sha256));
    if stored.is_some() && baseline.is_none() {
        println!("  Trust anchor changed since the last update; metadata versions not compared");
    }
    check_trusted_versions(
        baseline,
        policy.versions,
        [
            ("timestamp.json", timestamp.signed.version.get()),
            ("snapshot.json", snapshot.signed.version.get()),
            ("targets.json", targets.signed.version.get()),
        ],
    )?;
    let accepted = crate::trusted_versions::TrustedVersions {
        timestamp: Some(timestamp.signed.version.get()),
        snapshot: Some(snapshot.signed.version.get()),
        targets: Some(targets.signed.version.get()),
        last_update_unix: None,
        previous_root_sha256: None,
        root_sha256: Some(root_sha256),
    };

    // 3a. Walk delegations if present — collect delegated targets
    let mut delegated_targets: Vec<(String, tough::schema::Target)> = Vec::new();

    if let Some(delegations) = &targets.signed.delegations {
        println!(
            "  Found {} delegation(s) in targets.json",
            delegations.roles.len()
        );
        for role in &delegations.roles {
            let role_path = format!("delegations/{}.json", role.name);
            let delegation_url = format!("{url}/metadata/{role_path}");
            println!("  Fetching delegation: {}", role.name);
            let delegation_raw = fetch_url(&delegation_url, auth_token)?;

            // Verify hash + length against snapshot meta entry
            verify_delegation_hash(&role_path, &delegation_raw, &snapshot)?;

            // Parse and verify signature against content key from targets.json delegations.keys
            let delegation: tough::schema::Signed<tough::schema::Targets> =
                parse_metadata(&role_path, &delegation_raw)?;
            verify_threshold(
                &role_path,
                &delegation_raw,
                &delegation.signatures,
                &delegation_keys,
                &role.keyids,
                role.threshold,
            )?;

            expiry.check(
                &role_path,
                delegation.signed.expires.timestamp(),
                &delegation.signed.expires.to_rfc3339(),
            )?;

            println!(
                "  Verified delegation {} ({} target(s))",
                role.name,
                delegation.signed.targets.len()
            );
            if verbose {
                for name in delegation.signed.targets.keys() {
                    println!("    delegated target: {}", name.raw());
                }
            }
            if delegation.signed.targets.is_empty() {
                println!("  WARNING: Delegation '{}' has no targets — extension images will not be downloaded!", role.name);
            }

            for (name, info) in &delegation.signed.targets {
                delegated_targets.push((name.raw().to_string(), info.clone()));
            }
        }
    } else {
        println!("  No delegations found in targets.json");
    }

    // 3b. Enumerate and download targets (inline + delegated)
    let inline_targets: Vec<(String, &tough::schema::Target)> = targets
        .signed
        .targets
        .iter()
        .map(|(k, v)| (k.raw().to_string(), v))
        .collect();

    let all_count = inline_targets.len() + delegated_targets.len();
    println!("  Processing {all_count} target(s)...");

    let staging_dir = base_dir.join(".update-staging");
    fs::create_dir_all(&staging_dir).map_err(|e| {
        UpdateError::StagingFailed(format!("Failed to create staging directory: {e}"))
    })?;

    let images_dir = base_dir.join(IMAGES_DIR_NAME);
    fs::create_dir_all(&images_dir).map_err(|e| {
        UpdateError::StagingFailed(format!("Failed to create images directory: {e}"))
    })?;

    // Build a set of image files already present on disk so we can skip
    // downloading targets that match a content-addressable image_id.
    let existing_images: std::collections::HashSet<String> = fs::read_dir(&images_dir)
        .ok()
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    // Download manifest.json first so we can check os_build_id before
    // downloading the (potentially large) OS bundle image.
    for (name_str, target_info) in &inline_targets {
        if name_str == "manifest.json" {
            download_target(
                url,
                name_str,
                target_info,
                &staging_dir,
                &existing_images,
                auth_token,
                artifacts_url,
                None,
                verbose,
            )?;
        }
    }
    for (name_str, target_info) in &delegated_targets {
        if name_str == "manifest.json" {
            download_target(
                url,
                name_str,
                target_info,
                &staging_dir,
                &existing_images,
                auth_token,
                artifacts_url,
                None,
                verbose,
            )?;
        }
    }

    // A runtime in the rejected store is refused as soon as its manifest is
    // known: before the OS-bundle decision, any image fetch or any marker
    // write. Only the staging directory made for the manifest is removed. A
    // damaged store loads as empty, so it never blocks an update. The active
    // runtime is not refused: re-sending it is the already-current no-op.
    if let Ok(content) = fs::read_to_string(staging_dir.join("manifest.json")) {
        if let Ok(manifest) = serde_json::from_str::<RuntimeManifest>(&content) {
            let active_id = RuntimeManifest::load_active(base_dir).map(|active| active.id);
            if let Some(entry) =
                crate::rejected::refusing_entry(base_dir, &manifest.id, active_id.as_deref())
            {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(UpdateError::RuntimeRejected {
                    runtime: manifest.id,
                    reason: entry.reason,
                });
            }
        }
    }

    // A reboot is already pending for an applied OS update. Re-applying that
    // runtime is a no-op the caller answers with a reboot; any other runtime
    // is refused whether or not it needs a new OS, since activating it now
    // would be overwritten by the pending runtime's promotion on next boot.
    // Runs after the signed metadata chain and before the OS-bundle decision
    // or any image fetch, and writes nothing (the marker stays as it is).
    // Only an `activated` marker counts: `pending_reboot_runtime` is `None` for
    // every other phase, which keeps their existing refusals.
    if let Ok(content) = fs::read_to_string(staging_dir.join("manifest.json")) {
        if let Ok(manifest) = serde_json::from_str::<RuntimeManifest>(&content) {
            if let Some(pending) = crate::os_update::pending_reboot(base_dir) {
                if pending.as_ref() == Some(&manifest.id) {
                    println!(
                        "  Runtime {} is already applied and waiting on a reboot, nothing to do.",
                        short_runtime_id(&manifest.id)
                    );
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Ok((UpdateOutcome::RebootRequired, accepted));
                }
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(UpdateError::RebootPending(pending));
            }
        }
    }
    // While a runtime is in its health trial, re-applying that runtime is a
    // no-op answered as such, unless the activation was cut short before its
    // gate started, and every other runtime (needing an OS change or
    // not) is refused. Same position and guarantees as the pending-reboot check
    // above: after the metadata chain, before any image fetch, nothing written.
    if let Ok(content) = fs::read_to_string(staging_dir.join("manifest.json")) {
        if let Ok(manifest) = serde_json::from_str::<RuntimeManifest>(&content) {
            if let Some(message) = crate::runtime_trial::refusal(base_dir) {
                let _ = fs::remove_dir_all(&staging_dir);
                let trial_runtime = match crate::os_update::load_pending_update_from(
                    &crate::os_update::pending_update_path_in(base_dir),
                ) {
                    crate::os_update::PendingLoad::Present(m) => m.runtime_id,
                    _ => None,
                };
                if trial_runtime.as_deref() == Some(manifest.id.as_str()) {
                    if let Some(refresh) =
                        crate::runtime_trial::resume(base_dir, &manifest.id, host)
                    {
                        println!(
                            "  Runtime {} is in its health trial, but its extension refresh did not finish; refreshing again.",
                            short_runtime_id(&manifest.id)
                        );
                        return Ok((UpdateOutcome::ActivatedOnTrial(refresh), accepted));
                    }
                    println!(
                        "  Runtime {} is in its health trial, nothing to do.",
                        short_runtime_id(&manifest.id)
                    );
                    return Ok((UpdateOutcome::AlreadyCurrent, accepted));
                }
                return Err(UpdateError::StagingFailed(message));
            }
        }
    }

    // Check if OS bundle download can be skipped by comparing os_build_id.
    // When streaming mode is enabled, the OS bundle is never downloaded to staging —
    // it will be streamed directly to partitions after runtime activation.
    let mut existing_images = existing_images;
    let mut os_bundle_skipped = false;
    let mut stream_expectation: Option<crate::os_update::StreamExpectation> = None;
    let mut unused_images = std::collections::HashSet::new();
    let manifest_path = staging_dir.join("manifest.json");
    if manifest_path.exists() {
        if let Ok(content) = fs::read_to_string(&manifest_path) {
            unused_images.extend(unread_os_images(&content));
            if let Ok(manifest) = serde_json::from_str::<RuntimeManifest>(&content) {
                if let Some(ref os_bundle) = manifest.os_bundle {
                    if let Some(why) = crate::os_update::direct_boot_os_mismatch(os_bundle) {
                        return Err(UpdateError::StagingFailed(why));
                    }
                    let bundle_filename = format!("{}.raw", os_bundle.image_id);
                    let satisfied = crate::os_update::os_bundle_satisfied(os_bundle, base_dir);

                    if stream_os_to_partition {
                        // In streaming mode, skip downloading the .aos — we'll stream it later
                        existing_images.insert(bundle_filename.clone());

                        // The streamed body is checked against the signed targets
                        // entry, so refuse here, before a byte of it is fetched, when
                        // there is none to check against. Not needed when the
                        // running OS already satisfies the bundle: nothing is streamed.
                        if !satisfied {
                            stream_expectation = Some(streamed_bundle_expectation(
                                &bundle_filename,
                                &os_bundle.sha256,
                                &content,
                                &inline_targets,
                                &delegated_targets,
                            )?);
                        }
                    }

                    // Rootfs and initramfs both already running: nothing to fetch.
                    if satisfied {
                        if crate::os_update::is_direct_boot_host() {
                            println!("    Direct boot: the host manages the OS, skipping OS bundle download");
                        } else {
                            println!(
                                "    OS already at target version (AVOCADO_OS_BUILD_ID={}), skipping OS bundle download",
                                os_bundle.os_build_id.as_deref().unwrap_or("unknown")
                            );
                        }
                        existing_images.insert(bundle_filename);
                        os_bundle_skipped = true;
                    }
                }
            }
        }
    }

    // When streaming mode is enabled, download extension .raw files directly to images/
    let direct_images = if stream_os_to_partition {
        Some(images_dir.as_path())
    } else {
        None
    };

    // Download remaining targets (skipping manifest.json which is already downloaded)
    for (name_str, target_info) in &inline_targets {
        if name_str == "manifest.json" {
            continue;
        }
        if unused_images.contains(name_str) {
            println!("    Not used on this device, skipping download: {name_str}");
            continue;
        }
        download_target(
            url,
            name_str,
            target_info,
            &staging_dir,
            &existing_images,
            auth_token,
            artifacts_url,
            direct_images,
            verbose,
        )?;
    }
    for (name_str, target_info) in &delegated_targets {
        if name_str == "manifest.json" {
            continue;
        }
        if unused_images.contains(name_str) {
            println!("    Not used on this device, skipping download: {name_str}");
            continue;
        }
        download_target(
            url,
            name_str,
            target_info,
            &staging_dir,
            &existing_images,
            auth_token,
            artifacts_url,
            direct_images,
            verbose,
        )?;
    }

    // 4. Parse the downloaded manifest and stage the update
    println!("  Staging runtime update...");

    let manifest_path = staging_dir.join("manifest.json");
    let manifest_content = fs::read_to_string(&manifest_path).map_err(|e| {
        UpdateError::StagingFailed(format!("No manifest.json in update targets: {e}"))
    })?;

    let new_manifest: RuntimeManifest = serde_json::from_str(&manifest_content)
        .map_err(|e| UpdateError::StagingFailed(format!("Invalid manifest.json: {e}")))?;

    // Refuse a format this build cannot honor here, before anything is
    // installed or activated. Discovering it at merge time would leave the new
    // runtime active with every extension unmerged.
    if !new_manifest.is_version_supported() {
        return Err(UpdateError::StagingFailed(format!(
            "runtime manifest version {} is newer than this avocadoctl supports (max {}). \
             Update avocadoctl.",
            new_manifest.manifest_version,
            crate::manifest::MAX_SUPPORTED_MANIFEST_VERSION
        )));
    }

    let short_id = &new_manifest.id[..8.min(new_manifest.id.len())];
    println!(
        "  New runtime: {} {} ({short_id})",
        new_manifest.runtime.name, new_manifest.runtime.version,
    );
    println!(
        "  Manifest lists {} extension(s):",
        new_manifest.extensions.len()
    );
    for ext in &new_manifest.extensions {
        let img = ext.image_id.as_deref().unwrap_or("none");
        println!("    {} {} (image: {})", ext.name, ext.version, img);
    }

    // Nothing to do if this runtime is already the active one and its images are
    // all present and hash-clean. Checked before anything is installed, the
    // manifest is rewritten, or the active symlink is touched.
    //
    // `validate_manifest_images` rather than a bare existence check on purpose: a
    // runtime can be active while an image is missing from the pool or corrupt
    // (hand-deleted, partial GC, truncated write). That still falls through to
    // normal staging, so this skips redundant work without skipping repair.
    if is_already_current(&new_manifest, base_dir) {
        println!("  Runtime already at target version ({short_id}), nothing to do.");
        let _ = fs::remove_dir_all(&staging_dir);
        return Ok((UpdateOutcome::AlreadyCurrent, accepted));
    }

    // An OS update during the health trial is refused here, before anything is
    // installed or a runtime directory is staged, not first inside the OS
    // apply: by then the failure cleanup below would already be in play. A
    // runtime declaring health needs the marker an OS trial holds, so it waits
    // for the OS trial too; one without health proceeds.
    if !os_requirement_satisfied(&new_manifest, base_dir) || new_manifest.health.is_some() {
        crate::os_update::ensure_no_pending_update(base_dir)
            .map_err(|e| os_update_failure("OS update failed", e))?;
    }

    staging::install_images_from_staging(
        &new_manifest,
        &staging_dir,
        base_dir,
        // A streamed bundle goes straight to the partitions, never to images/.
        os_bundle_skipped || stream_os_to_partition,
        verbose,
    )
    .map_err(|e| UpdateError::StagingFailed(e.to_string()))?;

    // Everything the manifest needs is now supposed to be in images/. Refuse
    // here, while the staging dir still holds the downloads, rather than
    // activating a runtime whose hash tree is about to be deleted with it.
    new_manifest
        .preflight(base_dir)
        .map_err(UpdateError::StagingFailed)?;
    new_manifest
        .check_health(&manifest_content)
        .map_err(UpdateError::StagingFailed)?;

    // A runtime directory that was already on disk may be the one a rollback
    // returns to; the failure cleanup below only removes what this apply made.
    let runtime_preexisted = base_dir.join("runtimes").join(&new_manifest.id).exists();
    staging::stage_manifest(&new_manifest, &manifest_content, base_dir, verbose)
        .map_err(|e| UpdateError::StagingFailed(e.to_string()))?;

    // Best-effort spot hash cache generation
    if let Ok(cache) = staging::generate_spot_hashes(&new_manifest, base_dir, spot_check_bytes) {
        let runtime_dir = base_dir.join("runtimes").join(&new_manifest.id);
        let _ = cache.save(&runtime_dir);
    }

    // From here on, any failure must clean up the staged runtime directory
    // so we don't leave untrusted/broken runtimes on disk.
    let result = finish_update(
        &new_manifest,
        deployment_id(&targets.signed),
        base_dir,
        url,
        auth_token,
        artifacts_url,
        stream_os_to_partition,
        stream_expectation.as_ref(),
        verbose,
        os_bundle_skipped,
        &policy.apply_options(),
        host,
    );

    if result.is_err() && !runtime_preexisted {
        let runtime_dir = base_dir.join("runtimes").join(&new_manifest.id);
        if runtime_dir.exists() {
            eprintln!(
                "  Cleaning up failed runtime: {}",
                &new_manifest.id[..8.min(new_manifest.id.len())]
            );
            let _ = fs::remove_dir_all(&runtime_dir);
        }
    }

    // Clean up staging directory
    let _ = fs::remove_dir_all(&staging_dir);

    let outcome = result?;
    println!("  Update staged successfully.");
    Ok((outcome, accepted))
}

/// Read the trusted-version store. A missing or unreadable store yields None:
/// damage to it must never block an update.
fn load_trusted_store(base_dir: &Path) -> Option<crate::trusted_versions::TrustedVersions> {
    use crate::trusted_versions::{load, store_path, Loaded};

    let path = store_path(base_dir);
    match load(&path) {
        Loaded::Missing => None,
        Loaded::Unreadable(reason) => {
            policy_warn(&format!(
                "WARNING: trusted version store {} is unreadable ({reason}); \
                 versions were not compared and the store will be rewritten",
                path.display()
            ));
            None
        }
        Loaded::Present(v) => Some(v),
    }
}

/// Applies the expiry mode to each metadata file's `expires`.
///
/// Only `timestamp.json` can refuse an update, and only under
/// `enforce-timestamp` with a clock that is not behind anything this device
/// recorded earlier; every other file and mode reports a warning at most.
struct ExpiryCheck {
    mode: ExpiryMode,
    now: i64,
    enforcing: bool,
}

impl ExpiryCheck {
    fn new(policy: &UpdatePolicy, root_path: &Path, last_update_unix: Option<u64>) -> Self {
        let now = (policy.now)();
        let mut enforcing = policy.expiry == ExpiryMode::EnforceTimestamp;
        if enforcing {
            // A clock that reads earlier than a time this device already saw
            // is wrong, so expiry cannot be judged against it. Skip enforcement
            // with a warning rather than decide on a clock known to be bad; the
            // cost is that an expired repository passes while the clock is wrong.
            let root_mtime = fs::metadata(root_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let newest = last_update_unix.max(root_mtime);
            if let Some(newest) = newest.filter(|n| now < *n) {
                policy_warn(&format!(
                    "WARNING: the system clock is behind the last recorded time \
                     ({now} < {newest}); metadata expiry was not checked"
                ));
                enforcing = false;
            }
        }
        Self {
            mode: policy.expiry,
            now: i64::try_from(now).unwrap_or(i64::MAX),
            enforcing,
        }
    }

    fn check(&self, file: &str, expires: i64, expires_text: &str) -> Result<(), UpdateError> {
        if self.mode == ExpiryMode::Off || expires > self.now {
            return Ok(());
        }
        if self.mode == ExpiryMode::EnforceTimestamp {
            if !self.enforcing {
                return Ok(());
            }
            if file == "timestamp.json" {
                return Err(UpdateError::MetadataError(format!(
                    "{file} expired at {expires_text}; refusing to update from stale metadata"
                )));
            }
        }
        policy_warn(&format!("WARNING: {file} expired at {expires_text}"));
        Ok(())
    }
}

/// Compare fetched role versions with the trusted-version store.
fn check_trusted_versions(
    stored: Option<&crate::trusted_versions::TrustedVersions>,
    mode: VersionMode,
    fetched: [(&str, u64); 3],
) -> Result<(), UpdateError> {
    let Some(stored) = stored else {
        return Ok(());
    };
    let trusted = [stored.timestamp, stored.snapshot, stored.targets];
    for ((file, version), trusted) in fetched.into_iter().zip(trusted) {
        let Some(trusted) = trusted else { continue };
        if version >= trusted {
            continue;
        }
        match mode {
            VersionMode::Enforce => {
                return Err(UpdateError::MetadataError(format!(
                    "{file} version {version} is older than the trusted version {trusted}; \
                     refusing a rollback"
                )));
            }
            VersionMode::Warn => policy_warn(&format!(
                "WARNING: {file} version {version} is older than the trusted version {trusted}"
            )),
        }
    }
    Ok(())
}

/// Take an exclusive advisory lock on `<base_dir>/.update.lock` for the lifetime
/// of the returned handle. Fails fast with `UpdateInProgress` rather than
/// blocking: the caller (usually the agent) already has its own retry cadence.
pub(crate) fn acquire_update_lock(base_dir: &Path) -> Result<File, UpdateError> {
    fs::create_dir_all(base_dir)
        .map_err(|e| UpdateError::StagingFailed(format!("Failed to create base dir: {e}")))?;
    let lock = File::create(base_dir.join(".update.lock"))
        .map_err(|e| UpdateError::StagingFailed(format!("Failed to open update lock: {e}")))?;
    match try_lock_for_this_build(&lock) {
        Ok(()) => Ok(lock),
        Err(std::fs::TryLockError::WouldBlock) => Err(UpdateError::UpdateInProgress),
        Err(std::fs::TryLockError::Error(e)) => Err(UpdateError::StagingFailed(format!(
            "Failed to lock update lock: {e}"
        ))),
    }
}

/// Whether an apply holds the update lock right now. A shared probe, so that two
/// callers asking at once do not see each other.
pub(crate) fn update_in_progress(base_dir: &Path) -> bool {
    File::open(base_dir.join(".update.lock"))
        .is_ok_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
}

#[cfg(not(test))]
fn try_lock_for_this_build(lock: &File) -> Result<(), std::fs::TryLockError> {
    lock.try_lock()
}

// devtool-debt: unit tests retry a held lock for up to 250 ms. A process
// forked by a concurrently running test keeps the lock's open file alive until
// it execs, so a lock dropped a moment ago can still read as held and fail a
// test that did nothing wrong. Ceiling: a lock that really is held for longer
// than the grace is refused as in a release build. Upgrade trigger: the tests
// that spawn commands stop sharing a process with the lock tests, or the lock
// moves to one that forked children do not inherit.
#[cfg(test)]
fn try_lock_for_this_build(lock: &File) -> Result<(), std::fs::TryLockError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    loop {
        match lock.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            other => return other,
        }
    }
}

/// True when nothing about `manifest` requires work: the runtime side is
/// already active and intact, and the running OS already satisfies the
/// manifest's os_bundle (if any).
fn is_already_current(manifest: &RuntimeManifest, base_dir: &Path) -> bool {
    is_runtime_current(manifest, base_dir) && os_requirement_satisfied(manifest, base_dir)
}

/// The active runtime matches `manifest` and every *extension* image it lists
/// is present and hash-clean.
///
/// The os_bundle image is deliberately not required here. It is absent on
/// purpose whenever the bundle download was skipped because the OS was already
/// at the target build — requiring it would make this check permanently false
/// for exactly those runtimes, re-staging and re-activating the same runtime on
/// every nudge, which is the refresh loop this whole change exists to stop.
/// Whether the OS side is satisfied is `os_requirement_satisfied`'s job, not a
/// question the bundle file's presence can answer.
fn is_runtime_current(manifest: &RuntimeManifest, base_dir: &Path) -> bool {
    let active_is_same = RuntimeManifest::load_active(base_dir)
        .map(|active| active.id == manifest.id)
        .unwrap_or(false);
    if !active_is_same {
        return false;
    }

    let mut runtime_only = manifest.clone();
    runtime_only.os_bundle = None;
    staging::validate_manifest_images(&runtime_only, base_dir).is_ok()
}

/// Whether the running OS already satisfies the manifest's os_bundle, using the
/// same os-release comparison `finish_update` uses to decide to skip applying
/// it. A manifest with no bundle imposes no requirement.
///
/// Unverifiable — no `os_build_id`, unreadable os-release — counts as NOT
/// satisfied, so the update falls through to `finish_update`, the path that
/// knows how to apply a bundle. That asymmetry matters after an OS rollback:
/// the active runtime id still matches, but the OS no longer does, and a
/// re-nudge must repair the OS rather than report nothing to do.
fn os_requirement_satisfied(manifest: &RuntimeManifest, base_dir: &Path) -> bool {
    let Some(ref os_bundle) = manifest.os_bundle else {
        return true;
    };
    crate::os_update::os_bundle_satisfied(os_bundle, base_dir)
}

/// The deployment the server signed into the top-level targets.json, reported
/// back with the outcome. Read from there and not from the entry of
/// `manifest.json`, which a delegated role may have signed. It decides nothing
/// on the device, so a missing or unusable value is ignored.
fn deployment_id(targets: &tough::schema::Targets) -> Option<&str> {
    targets
        ._extra
        .get("_deployment_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
}

/// Complete the update after the runtime has been staged.
/// Separated so the caller can clean up the runtime directory on failure.
#[allow(clippy::too_many_arguments)]
fn finish_update(
    new_manifest: &RuntimeManifest,
    deployment_id: Option<&str>,
    base_dir: &Path,
    url: &str,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    stream_os_to_partition: bool,
    stream_expectation: Option<&crate::os_update::StreamExpectation>,
    verbose: bool,
    _os_bundle_skipped: bool,
    apply_options: &crate::os_update::ApplyOptions,
    host: &impl crate::runtime_trial::RuntimeTrialHost,
) -> Result<UpdateOutcome, UpdateError> {
    let mut reboot_required = false;

    // Apply OS update if bundle is present and OS is not already at target version.
    // When an OS update is applied, the runtime stays pending (not active) — it will
    // be promoted to active on the next boot after the OS build ID is verified.
    if let Some(ref os_bundle) = new_manifest.os_bundle {
        let skip = crate::os_update::os_bundle_satisfied(os_bundle, base_dir);

        if skip && crate::os_update::is_direct_boot_host() {
            println!("  Direct boot: the host manages the OS, no OS update");
        } else if skip {
            println!(
                "  OS already up to date (AVOCADO_OS_BUILD_ID={})",
                os_bundle.os_build_id.as_deref().unwrap_or("unknown")
            );
        } else if stream_os_to_partition {
            // Fail closed: perform_update derives this before anything is fetched,
            // and streaming without it would apply an unauthenticated bundle.
            let expected = stream_expectation.ok_or_else(|| {
                UpdateError::StagingFailed(
                    "streaming the OS bundle needs its signed targets entry, and none was resolved"
                        .to_string(),
                )
            })?;
            let bundle_filename = format!("{}.raw", os_bundle.image_id);
            let target_url = if let Some(art_url) = artifacts_url {
                let art_url = art_url.trim_end_matches('/');
                format!("{art_url}/{bundle_filename}")
            } else {
                format!("{url}/targets/{bundle_filename}")
            };

            println!("  OS bundle detected. Streaming directly to partitions...");
            let mut body = fetch_url_response(&target_url, auth_token)?;
            let applied = crate::os_update::apply_os_update_streaming_with(
                body.as_reader(),
                base_dir,
                verbose,
                Some(os_bundle),
                expected,
                apply_options,
            )
            .map_err(|e| os_update_failure("Streaming OS update failed", e))?;
            if applied {
                reboot_required = true;
            }
        } else {
            let aos_path = base_dir
                .join(IMAGES_DIR_NAME)
                .join(format!("{}.raw", os_bundle.image_id));
            println!("  OS bundle detected. Applying OS update...");
            let applied = crate::os_update::apply_os_update_with(
                &aos_path,
                base_dir,
                verbose,
                Some(os_bundle),
                apply_options,
            )
            .map_err(|e| os_update_failure("OS update failed", e))?;
            if applied {
                reboot_required = true;
            }
        }

        if reboot_required {
            // Write runtime_id into the pending-update marker so the next boot
            // can promote this runtime to active after verifying the OS.
            crate::os_update::set_pending_runtime_id(&new_manifest.id, deployment_id, base_dir)
                .map_err(|e| {
                    UpdateError::StagingFailed(format!("Failed to set pending runtime: {e}"))
                })?;
        }
    }

    if reboot_required {
        // OS update applied — don't activate the runtime yet.
        // It will be promoted on next boot after OS verification.
        let short_id = &new_manifest.id[..8.min(new_manifest.id.len())];
        println!(
            "  Staged runtime: {} {} ({short_id}) — pending OS verification on next boot",
            new_manifest.runtime.name, new_manifest.runtime.version,
        );

        Ok(UpdateOutcome::RebootRequired)
    } else {
        // No OS update — activate the runtime immediately. A runtime that
        // declares health is activated under a trial: the marker goes down
        // before the active runtime switches, and the caller starts the gate
        // once it has refreshed the extensions.
        let previous_runtime_id = RuntimeManifest::load_active(base_dir)
            .map(|active| active.id)
            .filter(|id| *id != new_manifest.id);
        let began = crate::runtime_trial::begin(
            base_dir,
            new_manifest,
            previous_runtime_id.as_deref(),
            deployment_id,
            host,
        );
        if let Err(e) = staging::activate_runtime(&new_manifest.id, base_dir) {
            if matches!(began, crate::runtime_trial::Begin::Started(_)) {
                // The marker would name a trial no gate is ever started for.
                let _ = crate::os_update::clear_pending_update_at(
                    &crate::os_update::pending_update_path_in(base_dir),
                );
            }
            return Err(UpdateError::StagingFailed(e.to_string()));
        }
        let trial = began.activated(base_dir);

        let short_id = &new_manifest.id[..8.min(new_manifest.id.len())];
        println!(
            "  Activated runtime: {} {} ({short_id})",
            new_manifest.runtime.name, new_manifest.runtime.version,
        );

        Ok(match trial {
            Some(refresh) => UpdateOutcome::ActivatedOnTrial(refresh),
            None => UpdateOutcome::Activated,
        })
    }
}

/// The signed targets entry a streamed OS bundle is checked against: the entry
/// for `bundle_filename` among the inline and delegated targets (the lists
/// `download_target` iterates), whose sha256 must also agree with the one the
/// manifest records for the bundle.
fn streamed_bundle_expectation(
    bundle_filename: &str,
    manifest_sha256: &str,
    manifest_json: &str,
    inline_targets: &[(String, &tough::schema::Target)],
    delegated_targets: &[(String, tough::schema::Target)],
) -> Result<crate::os_update::StreamExpectation, UpdateError> {
    let entry = inline_targets
        .iter()
        .map(|(name, target)| (name, *target))
        .chain(
            delegated_targets
                .iter()
                .map(|(name, target)| (name, target)),
        )
        .find_map(|(name, target)| (name == bundle_filename).then_some(target))
        .ok_or_else(|| {
            UpdateError::StagingFailed(format!(
                "{bundle_filename} has no signed targets entry, so a streamed OS bundle \
                 cannot be verified; refusing to stream it"
            ))
        })?;
    let signed_sha256 = hex_encode(entry.hashes.sha256.as_ref());
    if !signed_sha256.eq_ignore_ascii_case(manifest_sha256) {
        return Err(UpdateError::StagingFailed(format!(
            "{bundle_filename}: the signed targets entry says sha256 {signed_sha256} but the \
             manifest says {manifest_sha256}; refusing to stream it"
        )));
    }
    // Refuse here, before any target is fetched: the streaming code refuses the
    // same case as a second line of defense, but only after every extension
    // image has been downloaded and the runtime staged.
    let bundle_json_sha256 =
        crate::manifest::os_bundle_json_sha256(manifest_json).ok_or_else(|| {
            UpdateError::StagingFailed(format!(
            "{bundle_filename}: the runtime manifest does not record bundle_json_sha256, so the \
             streamed bundle's bundle.json cannot be authenticated. Disable \
             stream_os_to_partition in [avocado.update], or rebuild the runtime with a current \
             avocado-cli"
        ))
        })?;
    Ok(crate::os_update::StreamExpectation {
        sha256: signed_sha256,
        length: entry.length,
        bundle_json_sha256: Some(bundle_json_sha256),
    })
}

/// Download a single target file, verifying hash and length.
/// Skips content-addressable image files that already exist on disk.
/// Large `.raw` files use resumable streaming downloads; small files use in-memory fetch.
///
/// When `direct_images_dir` is set, `.raw` extension images are downloaded directly
/// to the images directory (skipping the staging copy step).
#[allow(clippy::too_many_arguments)]
fn download_target(
    url: &str,
    name_str: &str,
    target_info: &tough::schema::Target,
    staging_dir: &Path,
    existing_images: &std::collections::HashSet<String>,
    auth_token: Option<&str>,
    artifacts_url: Option<&str>,
    direct_images_dir: Option<&Path>,
    verbose: bool,
) -> Result<(), UpdateError> {
    // Content-addressable skip: if this target is an image that already
    // exists locally, the UUIDv5 name guarantees identical content.
    if name_str != "manifest.json" && existing_images.contains(name_str) {
        println!("    Already on disk, skipping download: {name_str}");
        return Ok(());
    }

    // .raw image files are fetched from the artifacts URL (shared blob storage)
    // rather than the per-device TUF repo, but still verified against TUF hashes.
    let target_url = if name_str.ends_with(".raw") {
        if let Some(art_url) = artifacts_url {
            let art_url = art_url.trim_end_matches('/');
            format!("{art_url}/{name_str}")
        } else {
            format!("{url}/targets/{name_str}")
        }
    } else {
        format!("{url}/targets/{name_str}")
    };

    let expected_hex = hex_encode(target_info.hashes.sha256.as_ref());

    // When streaming mode is on, download .raw extension images directly to images/
    let dest_path = if name_str.ends_with(".raw") {
        if let Some(images_dir) = direct_images_dir {
            images_dir.join(name_str)
        } else {
            staging_dir.join(name_str)
        }
    } else {
        staging_dir.join(name_str)
    };

    // Use resumable streaming for .raw files (can be 100MB+)
    if name_str.ends_with(".raw") {
        download_target_streaming(
            &target_url,
            &dest_path,
            target_info.length,
            &expected_hex,
            auth_token,
            verbose,
        )?;
    } else {
        if verbose {
            println!("    Downloading {name_str}...");
        }
        let data = fetch_url_bytes(&target_url, auth_token)?;

        if data.len() as u64 != target_info.length {
            return Err(UpdateError::LengthMismatch {
                target: name_str.to_string(),
                expected: target_info.length,
                actual: data.len() as u64,
            });
        }

        let actual_hash = sha256_hex(&data);
        if actual_hash != expected_hex {
            return Err(UpdateError::HashMismatch {
                target: name_str.to_string(),
                expected: expected_hex,
                actual: actual_hash,
            });
        }

        fs::write(&dest_path, &data)
            .map_err(|e| UpdateError::StagingFailed(format!("Failed to write {name_str}: {e}")))?;
    }

    Ok(())
}

/// Resumable streaming download for large target files.
///
/// Downloads to a `.part` temp file, resuming from the last byte on interruption.
/// On completion, verifies SHA256 + length against TUF metadata and atomically
/// renames to the final path. Handles servers that don't support Range requests
/// by falling back to a full download.
fn download_target_streaming(
    url: &str,
    dest_path: &Path,
    expected_len: u64,
    expected_sha256: &str,
    auth_token: Option<&str>,
    verbose: bool,
) -> Result<(), UpdateError> {
    let name = dest_path.file_name().unwrap_or_default().to_string_lossy();

    // 1. Check if the final file already exists and is valid
    if dest_path.exists() {
        if let Ok(meta) = dest_path.metadata() {
            if meta.len() == expected_len {
                let actual = sha256_file(dest_path)?;
                if actual == expected_sha256 {
                    println!("    Already in staging, verified: {name}");
                    return Ok(());
                }
            }
        }
        // Wrong size or hash — remove and re-download
        let _ = fs::remove_file(dest_path);
    }

    // 2. Check for a partial download from a previous interrupted attempt
    let part_path = dest_path.with_extension("raw.part");
    let mut existing_len: u64 = 0;

    if part_path.exists() {
        if let Ok(meta) = part_path.metadata() {
            let len = meta.len();
            if len > expected_len {
                // Corrupted — larger than expected, start fresh
                let _ = fs::remove_file(&part_path);
            } else if len == expected_len {
                // Looks complete — verify hash
                let actual = sha256_file(&part_path)?;
                if actual == expected_sha256 {
                    fs::rename(&part_path, dest_path).map_err(|e| {
                        UpdateError::StagingFailed(format!("Failed to rename {name}: {e}"))
                    })?;
                    println!("    Completed partial verified: {name}");
                    return Ok(());
                }
                // Hash mismatch — start fresh
                let _ = fs::remove_file(&part_path);
            } else {
                existing_len = len;
            }
        }
    }

    // 3. Download (with Range header if resuming)
    if existing_len > 0 {
        println!(
            "    Resuming {name} from {} / {} bytes",
            existing_len, expected_len
        );
    } else if verbose {
        println!("    Downloading {name} ({expected_len} bytes)...");
    }

    let (mut file, _bytes_before) = fetch_streaming(url, &part_path, existing_len, auth_token)?;

    // 4. Stream response body to disk
    let mut buf = [0u8; 64 * 1024];
    let mut reader = file.1.as_reader();
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;
        if n == 0 {
            break;
        }
        file.0
            .write_all(&buf[..n])
            .map_err(|e| UpdateError::StagingFailed(format!("Write failed for {name}: {e}")))?;
    }
    file.0
        .sync_all()
        .map_err(|e| UpdateError::StagingFailed(format!("Sync failed for {name}: {e}")))?;

    // 5. Verify length of the file on disk, not our own byte counter. A short
    // body is a valid prefix: keep the .part so the next pass resumes it.
    // Anything longer than expected is corrupt and must not be resumed.
    let on_disk = part_path
        .metadata()
        .map_err(|e| UpdateError::StagingFailed(format!("Failed to stat {name}.part: {e}")))?
        .len();
    if on_disk != expected_len {
        if on_disk > expected_len {
            let _ = fs::remove_file(&part_path);
        }
        return Err(UpdateError::LengthMismatch {
            target: name.to_string(),
            expected: expected_len,
            actual: on_disk,
        });
    }

    // 6. Verify SHA256 of the complete file
    let actual_hash = sha256_file(&part_path)?;
    if actual_hash != expected_sha256 {
        let _ = fs::remove_file(&part_path);
        return Err(UpdateError::HashMismatch {
            target: name.to_string(),
            expected: expected_sha256.to_string(),
            actual: actual_hash,
        });
    }

    // 7. Atomic rename
    fs::rename(&part_path, dest_path)
        .map_err(|e| UpdateError::StagingFailed(format!("Failed to rename {name}: {e}")))?;

    println!("    Downloaded and verified: {name}");
    Ok(())
}

/// Issue an HTTP GET (optionally with Range header), returning the open file
/// handle and a body reader, plus the byte offset the body continues from.
///
/// The `.part` is only ever replaced once a full-file response is in hand:
/// `File::create` truncates it at that point and never before. A ranged request
/// that fails on transport, or with any status other than 416, leaves the file
/// untouched — it is still a valid prefix and the next pass resumes it. On a
/// multi-GB bundle over a flaky link that is the difference between converging
/// and starting over on every 503.
fn fetch_streaming(
    url: &str,
    part_path: &Path,
    existing_len: u64,
    auth_token: Option<&str>,
) -> Result<((File, ureq::Body), u64), UpdateError> {
    let make_request = |range_from: Option<u64>| {
        let mut req = agent().get(url);
        if let Some(token) = auth_token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(from) = range_from {
            req = req.header("Range", format!("bytes={from}-"));
        }
        req.call()
    };
    let fetch_failed = |e: ureq::Error| UpdateError::FetchFailed(url.to_string(), e.to_string());
    let create_part = || {
        File::create(part_path)
            .map_err(|e| UpdateError::StagingFailed(format!("Failed to create .part: {e}")))
    };

    if existing_len > 0 {
        match make_request(Some(existing_len)) {
            Ok(response) => {
                let status = response.status().as_u16();
                let resumed_at = response
                    .headers()
                    .get("Content-Range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(content_range_start);
                if status == 206 && resumed_at == Some(existing_len) {
                    // Server resumed exactly where we left off — append.
                    let file = OpenOptions::new()
                        .append(true)
                        .open(part_path)
                        .map_err(|e| {
                            UpdateError::StagingFailed(format!(
                                "Failed to open .part for append: {e}"
                            ))
                        })?;
                    return Ok(((file, response.into_body()), existing_len));
                }
                if status != 206 {
                    // 200: the server ignored Range and sent the whole file.
                    // That is the replacement; truncate and stream it.
                    return Ok(((create_part()?, response.into_body()), 0));
                }
                // 206 from the wrong offset: appending would corrupt the
                // prefix. Fall through to a fresh un-ranged request; the .part
                // is only truncated if that request succeeds.
            }
            // Our .part is past what the server has: the resume can never
            // work, so fall through to a fresh request the same way.
            Err(ureq::Error::StatusCode(416)) => {}
            // Transport error, 401, 429, 503, ...: nothing wrong with the
            // .part. Keep it and let the next pass resume.
            Err(e) => return Err(fetch_failed(e)),
        }
    }

    // Full download from scratch. Only now is the .part replaced.
    let response = make_request(None).map_err(fetch_failed)?;
    Ok(((create_part()?, response.into_body()), 0))
}

/// Target names of the manifest's top-level `rootfs`, `initramfs` and `kernel`
/// images. The build publishes them for metadata consumers, but the device
/// takes its OS only from `os_bundle`, so nothing here ever reads them: fetching
/// them cost every deploy the full OS size and the files were never kept.
fn unread_os_images(manifest_json: &str) -> Vec<String> {
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(manifest_json) else {
        return Vec::new();
    };
    ["rootfs", "initramfs", "kernel"]
        .iter()
        .filter_map(|role| {
            let entry = manifest.get(role)?;
            let id = entry.get("image_id")?.as_str()?;
            let ext = if entry.get("image_type").and_then(|t| t.as_str()) == Some("kab") {
                "kab"
            } else {
                "raw"
            };
            Some(format!("{id}.{ext}"))
        })
        .collect()
}

/// Start offset of a `Content-Range: bytes <start>-<end>/<total>` header.
/// Range units are case-insensitive (RFC 9110 §14.1).
fn content_range_start(value: &str) -> Option<u64> {
    let (unit, range) = value.trim().split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    range.trim().split('-').next()?.trim().parse().ok()
}

/// Compute SHA256 hash of a file by streaming, avoiding loading the full file into memory.
fn sha256_file(path: &Path) -> Result<String, UpdateError> {
    let mut file = File::open(path).map_err(|e| {
        UpdateError::StagingFailed(format!(
            "Failed to open {} for hashing: {e}",
            path.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            UpdateError::StagingFailed(format!(
                "Failed to read {} for hashing: {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Check fetched metadata bytes against the parent role's `Metafile` entry for
/// them. The entry must carry both a length and a sha256: an entry with only
/// one leaves the link unauthenticated.
fn verify_metafile_entry(
    name: &str,
    raw: &[u8],
    parent_name: &str,
    entry: Option<&tough::schema::Metafile>,
) -> Result<(), UpdateError> {
    let link_err = |detail: String| {
        UpdateError::MetadataError(format!(
            "{name} does not match its entry in {parent_name}: {detail}. \
             The repository may have changed while it was being fetched; retry the update"
        ))
    };
    let entry = entry.ok_or_else(|| link_err(format!("{parent_name} has no entry for {name}")))?;
    let expected_len = entry
        .length
        .ok_or_else(|| link_err(format!("the {parent_name} entry for {name} has no length")))?;
    let hashes = entry
        .hashes
        .as_ref()
        .ok_or_else(|| link_err(format!("the {parent_name} entry for {name} has no sha256")))?;

    let actual_len = raw.len() as u64;
    if actual_len != expected_len {
        return Err(link_err(format!(
            "expected length {expected_len}, got {actual_len}"
        )));
    }
    let expected_hash = hex_encode(hashes.sha256.as_ref());
    let actual_hash = sha256_hex(raw);
    if actual_hash != expected_hash {
        return Err(link_err(format!(
            "expected sha256 {expected_hash}, got {actual_hash}"
        )));
    }
    Ok(())
}

/// Verify a delegation file's hash and length against the snapshot metadata.
fn verify_delegation_hash(
    role_path: &str,
    raw_json: &str,
    snapshot: &tough::schema::Signed<tough::schema::Snapshot>,
) -> Result<(), UpdateError> {
    // The snapshot meta key uses the full path like "delegations/runtime-<uuid>.json"
    verify_metafile_entry(
        role_path,
        raw_json.as_bytes(),
        "snapshot.json",
        snapshot.signed.meta.get(role_path),
    )
}

/// A root this device trusts: its exact bytes (whose hash binds the
/// trusted-version store), the parsed metadata, and the keys it declares.
struct TrustedRoot {
    raw: String,
    signed: tough::schema::Signed<tough::schema::Root>,
    keys: crate::tuf_keys::KeyRing,
}

impl TrustedRoot {
    fn parse(name: &str, raw: String) -> Result<Self, UpdateError> {
        let (signed, keys) = crate::tuf_keys::parse_signed(&raw)
            .map_err(|e| UpdateError::MetadataError(format!("Failed to parse {name}: {e}")))?;
        Ok(Self { raw, signed, keys })
    }

    /// Check that `raw_json` carries a threshold of signatures from the keys
    /// this root authorizes for `role`.
    fn verify_role(
        &self,
        name: &str,
        raw_json: &str,
        signatures: &[tough::schema::Signature],
        role: &tough::schema::RoleType,
    ) -> Result<(), UpdateError> {
        let role_def = self.signed.signed.roles.get(role).ok_or_else(|| {
            UpdateError::MetadataError(format!("No role definition for {role:?} in root.json"))
        })?;
        verify_threshold(
            name,
            raw_json,
            signatures,
            &self.keys,
            &role_def.keyids,
            role_def.threshold,
        )
    }
}

/// Upper bound on root versions one update walks through, so a repository
/// cannot keep a device fetching roots forever.
const MAX_ROOT_ROTATIONS: u64 = 256;

/// Upper bound on one `N.root.json` body. A root with many large post-quantum
/// keys stays far below it.
const MAX_ROOT_BYTES: u64 = 1024 * 1024;

/// Walk the repository's root chain from `trusted` (TUF 5.3).
///
/// Fetches `metadata/<N+1>.root.json` until the repository has no next
/// version. Each new root must carry a threshold of root-role signatures from
/// the root before it and from itself, and must be exactly version N+1. Each
/// accepted root replaces `root_path` at once, so a later failure in this
/// update still leaves the device on the newest root it verified. Expiry of
/// the intermediate roots is not checked; the caller checks the one returned.
///
/// A next root that cannot be fetched or does not verify ends the walk with a
/// warning instead of failing the update: the device stays on the newest root
/// it verified, which is where every device stood before it walked roots at
/// all, and the rest of the update is still verified against that root. A
/// repository whose chain does not start from this device's root (a device
/// provisioned with its own root, then pointed at a repository that rotated a
/// different one) so keeps updating as it did before.
///
/// `stored` is the trusted-version store; see [`next_root`] for how it moves.
fn walk_root_chain(
    url: &str,
    auth_token: Option<&str>,
    base_dir: &Path,
    root_path: &Path,
    start: TrustedRoot,
    stored: &mut Option<crate::trusted_versions::TrustedVersions>,
) -> TrustedRoot {
    let mut trusted = start;
    let mut rotations = 0;
    loop {
        if rotations == MAX_ROOT_ROTATIONS {
            policy_warn(&format!(
                "WARNING: stopped after {MAX_ROOT_ROTATIONS} root rotations in one update"
            ));
            break;
        }
        match next_root(url, auth_token, base_dir, root_path, &trusted, stored) {
            Ok(Some(next)) => {
                println!(
                    "  Trust anchor rotated to version {}",
                    next.signed.signed.version
                );
                trusted = next;
                rotations += 1;
            }
            Ok(None) => break,
            Err(e) => {
                policy_warn(&format!(
                    "WARNING: staying on root version {}: {e}",
                    trusted.signed.signed.version
                ));
                break;
            }
        }
    }
    trusted
}

/// Fetch, verify and store the root after `trusted`. `None` when the
/// repository has no next version.
///
/// When the new root keeps the timestamp and snapshot roles' keys and
/// thresholds, the versions recorded under `trusted` still bind (TUF 5.3.11
/// only discards them when those keys rotate), so the store is moved to the
/// new root before the root itself is stored. A pass that fails after this
/// step therefore cannot leave a stored root the store does not bind to, which
/// would drop the rollback floor on the next pass.
fn next_root(
    url: &str,
    auth_token: Option<&str>,
    base_dir: &Path,
    root_path: &Path,
    trusted: &TrustedRoot,
    stored: &mut Option<crate::trusted_versions::TrustedVersions>,
) -> Result<Option<TrustedRoot>, UpdateError> {
    let next_version = trusted.signed.signed.version.get() + 1;
    let name = format!("{next_version}.root.json");
    let Some(raw) = fetch_url_if_present(
        &format!("{url}/metadata/{name}"),
        auth_token,
        MAX_ROOT_BYTES,
    )?
    else {
        return Ok(None);
    };
    let next = TrustedRoot::parse(&name, raw)?;
    let root_role = &tough::schema::RoleType::Root;
    trusted
        .verify_role(&name, &next.raw, &next.signed.signatures, root_role)
        .map_err(|e| signed_by(e, "the trusted root"))?;
    next.verify_role(&name, &next.raw, &next.signed.signatures, root_role)
        .map_err(|e| signed_by(e, "its own root keys"))?;
    let version = next.signed.signed.version.get();
    if version != next_version {
        return Err(UpdateError::MetadataError(format!(
            "{name} declares version {version}; refusing a root that is not version {next_version}"
        )));
    }
    rebind_store(base_dir, trusted, &next, stored)?;
    if let Err(e) = store_root(root_path, &trusted.raw, &next.raw) {
        // Restore the primary binding for older readers. If this fails,
        // the previous hash still protects this pass and the next one.
        if let Err(undo) = rebind_store(base_dir, &next, trusted, stored) {
            policy_warn(&format!("WARNING: {undo}"));
        }
        return Err(UpdateError::MetadataError(format!(
            "could not store root version {version} in {}: {e}",
            root_path.display()
        )));
    }
    Ok(Some(next))
}

/// Move the trusted-version store from `from` to `to` when `to` keeps the
/// timestamp and snapshot roles and the store is bound to `from`.
fn rebind_store(
    base_dir: &Path,
    from: &TrustedRoot,
    to: &TrustedRoot,
    stored: &mut Option<crate::trusted_versions::TrustedVersions>,
) -> Result<(), UpdateError> {
    let from_sha = sha256_hex(from.raw.as_bytes());
    let Some(store) = stored.as_mut().filter(|v| v.binds_to(&from_sha)) else {
        return Ok(());
    };
    let online = [
        tough::schema::RoleType::Timestamp,
        tough::schema::RoleType::Snapshot,
    ];
    let keeps_online_keys = online
        .iter()
        .all(|role| from.signed.signed.roles.get(role) == to.signed.signed.roles.get(role));
    if !keeps_online_keys {
        return Ok(());
    }
    let moved = crate::trusted_versions::TrustedVersions {
        previous_root_sha256: Some(from_sha),
        root_sha256: Some(sha256_hex(to.raw.as_bytes())),
        ..store.clone()
    };
    let path = crate::trusted_versions::store_path(base_dir);
    crate::trusted_versions::save(&path, &moved).map_err(|e| {
        UpdateError::MetadataError(format!(
            "could not move the trusted versions in {} to the new root: {e}",
            path.display()
        ))
    })?;
    *store = moved;
    Ok(())
}

/// File beside `root.json` that holds the trusted root's exact signed bytes
/// when `root.json` itself had keys stripped (see [`store_root`]).
const SIGNED_ROOT_FILE: &str = "root.signed.json";
const PREVIOUS_SIGNED_ROOT: &str = "root.signed.previous.json";

/// Read the trusted root from `root_path` (`metadata/root.json`), as the exact
/// bytes it was signed as.
///
/// Try the current signed copy, then the backup from an interrupted
/// rotation. Only use a copy that strips to the active `root.json`, since
/// provisioning can replace that file independently.
pub(crate) fn read_trusted_root(root_path: &Path) -> std::io::Result<String> {
    let root = fs::read_to_string(root_path)?;
    for name in [SIGNED_ROOT_FILE, PREVIOUS_SIGNED_ROOT] {
        let Ok(signed) = fs::read_to_string(root_path.with_file_name(name)) else {
            continue;
        };
        if crate::tuf_keys::strip_unusable_keys(&signed)
            .is_some_and(|stripped| same_json(&stripped, &root))
        {
            return Ok(signed);
        }
    }
    Ok(root)
}

fn same_json(a: &str, b: &str) -> bool {
    match (
        serde_json::from_str::<serde_json::Value>(a),
        serde_json::from_str::<serde_json::Value>(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Store a newly trusted root.
///
/// `root.json` must stay readable by an avocadoctl that predates keytype
/// agility, which a device can roll back to (A/B) while `/var` keeps the root
/// this build walked to. Such a build fails to parse a root holding any key it
/// does not know. So when `raw` has keys tough cannot represent, `root.json`
/// gets a copy with those keys left out, and the signed bytes go to
/// `root.signed.json`, written first so an interrupted store leaves a pair
/// [`read_trusted_root`] does not match and the previous root stays in force.
/// Otherwise `root.json` gets `raw` and any signed copy is removed.
///
/// The old `root.json`'s mtime is kept: the expiry clock guard reads it as a
/// time this device has already seen, and stamping it with a clock that may
/// be wrong would switch the guard off until real time caught up.
fn store_root(root_path: &Path, previous: &str, raw: &str) -> std::io::Result<()> {
    use crate::trusted_versions::{replace_file, sync_parent, write_atomic};

    let mtime = fs::metadata(root_path)?.modified()?;
    let signed_path = root_path.with_file_name(SIGNED_ROOT_FILE);
    let backup = root_path.with_file_name(PREVIOUS_SIGNED_ROOT);
    let stripped = crate::tuf_keys::strip_unusable_keys(raw);
    if stripped.is_some() {
        // Replacing the sidecar must leave the old signed bytes recoverable
        // until root.json is durable. Always back up the matched bytes, even
        // on a retry where the primary sidecar may already be stale.
        if crate::tuf_keys::strip_unusable_keys(previous).is_some() {
            write_atomic(&backup, previous.as_bytes())?;
        }
        write_atomic(&signed_path, raw.as_bytes())?;
    }
    replace_file(
        root_path,
        stripped.as_deref().unwrap_or(raw).as_bytes(),
        Some(mtime),
    )?;

    // The new root is visible. Never undo the store binding after this point.
    // If durability is uncertain, retain both copies for restart recovery.
    if let Err(e) = sync_parent(root_path) {
        policy_warn(&format!("WARNING: could not sync root directory: {e}"));
        return Ok(());
    }
    let cleanup = |path: &Path| {
        if let Err(e) = fs::remove_file(path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                policy_warn(&format!(
                    "WARNING: could not remove {}: {e}",
                    path.display()
                ));
            }
        }
    };
    if stripped.is_none() {
        cleanup(&signed_path);
    }
    cleanup(&backup);
    Ok(())
}

/// Name whose keys a failed root signature check was against.
fn signed_by(err: UpdateError, whose: &str) -> UpdateError {
    match err {
        UpdateError::SignatureVerification(name, msg) => {
            UpdateError::SignatureVerification(name, format!("{msg} from {whose}"))
        }
        other => other,
    }
}

/// Check that `raw_json`'s signed part carries signatures from at least
/// `threshold` distinct keys among `authorized_keyids`. Keys the device cannot
/// verify with are skipped; see [`crate::tuf_keys`].
fn verify_threshold<K: AsRef<[u8]>>(
    name: &str,
    raw_json: &str,
    signatures: &[tough::schema::Signature],
    keys: &crate::tuf_keys::KeyRing,
    authorized_keyids: &[K],
    threshold: std::num::NonZeroU64,
) -> Result<(), UpdateError> {
    let authorized: Vec<String> = authorized_keyids
        .iter()
        .map(|id| hex_encode(id.as_ref()))
        .collect();

    // Extract the raw "signed" portion from the JSON string for verification.
    // We must use the exact bytes from the original JSON to match the signature,
    // so we extract the substring rather than re-serializing.
    let canonical = extract_signed_canonical(raw_json)
        .map_err(|e| UpdateError::SignatureVerification(name.to_string(), e))?;

    keys.verify_threshold(
        canonical.as_bytes(),
        signatures,
        &authorized,
        threshold.get(),
    )
    .map_err(|e| UpdateError::SignatureVerification(name.to_string(), e))
}

/// Extract the canonical JSON string for the "signed" field from a TUF metadata envelope.
/// This re-serializes the parsed "signed" value to compact JSON (serde_json::to_string)
/// which produces deterministic output because serde_json uses BTreeMap for key ordering.
fn extract_signed_canonical(raw_json: &str) -> Result<String, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON: {e}"))?;

    let signed = parsed
        .get("signed")
        .ok_or_else(|| "Missing 'signed' field".to_string())?;

    serde_json::to_string(signed).map_err(|e| format!("Failed to serialize: {e}"))
}

/// The one HTTP agent every fetch (TUF metadata and targets) goes through,
/// built once per process.
fn agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            eprintln!("Warning: system CA store: {e}");
        }
        eprintln!(
            "TLS trust: {} bundled roots + {} from the system store",
            webpki_root_certs::TLS_SERVER_ROOT_CERTS.len(),
            native.certs.len()
        );
        build_agent(&native.certs)
    })
}

/// Trust the bundled Mozilla roots plus `system`, so an image can add a
/// private CA (ca-certificates, or `SSL_CERT_FILE` / `SSL_CERT_DIR`) without a
/// rebuild. A missing or broken system store costs nothing: the bundled roots
/// are always there, and ureq skips certificates it cannot parse.
fn build_agent<C: AsRef<[u8]>>(system: &[C]) -> ureq::Agent {
    build_agent_with_stall(system, STALL_LIMIT)
}

/// How long a fetch may go without progress before it is abandoned. A partial
/// image download stays on disk and resumes, so giving up costs little.
const STALL_LIMIT: Duration = Duration::from_secs(60);

/// The body limit for the OS bundle streamed to partitions. It leaves no
/// partial file, so giving up downloads the whole bundle again. A sender backs
/// off between retransmits, so a short outage can look like a much longer gap.
const STREAM_STALL_LIMIT: Duration = Duration::from_secs(300);

fn build_agent_with_stall<C: AsRef<[u8]>>(system: &[C], stall: Duration) -> ureq::Agent {
    // rustls on aws-lc-rs, named here rather than left to ureq, which would
    // otherwise pick ring: aws-lc-rs's default key exchange offers the hybrid
    // post-quantum group X25519MLKEM768 first and falls back to X25519 for
    // servers without ML-KEM; ring has no post-quantum group.
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(tls_crypto_provider()))
        .root_certs(ureq::tls::RootCerts::new_with_certs(&trust_roots(system)))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        // One connection per fetch, as before the agent was shared. ureq 3.2
        // never expires pooled connections (algesten/ureq#1172), so a socket
        // idle for hours behind a NAT would be reused and hang.
        .max_idle_connections(0)
        // ureq has no timeouts by default, so a dead link hangs the update and
        // holds its lock. The body limit restarts on every read, so it bounds a
        // stall and not the size of a download. The wait for the reply is bounded
        // through send_request: ureq 3.2 would also apply recv_response to the
        // whole body, which caps a large download on a slow link.
        .timeout_resolve(Some(stall))
        .timeout_connect(Some(stall))
        .timeout_send_request(Some(stall))
        .timeout_recv_body(Some(stall))
        .build()
        .new_agent()
}

fn trust_roots<C: AsRef<[u8]>>(system: &[C]) -> Vec<ureq::tls::Certificate<'static>> {
    let bundled = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .map(|c| c.as_ref());
    bundled
        .chain(system.iter().map(|c| c.as_ref()))
        .map(|der| ureq::tls::Certificate::from_der(der).to_owned())
        .collect()
}

fn fetch_url(url: &str, auth_token: Option<&str>) -> Result<String, UpdateError> {
    let req = agent().get(url);
    let response = match auth_token {
        Some(token) => req.header("Authorization", format!("Bearer {token}")),
        None => req,
    }
    .call()
    .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;

    let mut body = String::new();
    response
        .into_body()
        .as_reader()
        .read_to_string(&mut body)
        .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;

    Ok(body)
}

fn fetch_url_bytes(url: &str, auth_token: Option<&str>) -> Result<Vec<u8>, UpdateError> {
    let req = agent().get(url);
    let response = match auth_token {
        Some(token) => req.header("Authorization", format!("Bearer {token}")),
        None => req,
    }
    .call()
    .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;

    let mut body = Vec::new();
    response
        .into_body()
        .as_reader()
        .read_to_end(&mut body)
        .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;

    Ok(body)
}

/// The rustls crypto provider for update fetches.
fn tls_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Fetch a metadata file the repository may not have. `None` when the server
/// answers that it has no such file: 404 or 410, or 403 as an object store
/// answers for a missing key it will not list. Any other failure is an error,
/// and so is a body over `max_bytes`.
fn fetch_url_if_present(
    url: &str,
    auth_token: Option<&str>,
    max_bytes: u64,
) -> Result<Option<String>, UpdateError> {
    let req = agent().get(url);
    let response = match auth_token {
        Some(token) => req.header("Authorization", format!("Bearer {token}")),
        None => req,
    }
    .call();
    let response = match response {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(403 | 404 | 410)) => return Ok(None),
        Err(e) => return Err(UpdateError::FetchFailed(url.to_string(), e.to_string())),
    };
    response
        .into_body()
        .with_config()
        .limit(max_bytes)
        .read_to_string()
        .map(Some)
        .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))
}

/// Fetch a URL and return the response body for streaming.
fn fetch_url_response(url: &str, auth_token: Option<&str>) -> Result<ureq::Body, UpdateError> {
    open_stream(agent(), url, auth_token, STREAM_STALL_LIMIT)
}

fn open_stream(
    agent: &ureq::Agent,
    url: &str,
    auth_token: Option<&str>,
    stall: Duration,
) -> Result<ureq::Body, UpdateError> {
    let req = agent
        .get(url)
        .config()
        .timeout_recv_body(Some(stall))
        .build();
    let response = match auth_token {
        Some(token) => req.header("Authorization", format!("Bearer {token}")),
        None => req,
    }
    .call()
    .map_err(|e| UpdateError::FetchFailed(url.to_string(), e.to_string()))?;

    Ok(response.into_body())
}

fn parse_metadata<T: serde::de::DeserializeOwned>(
    name: &str,
    raw: &str,
) -> Result<tough::schema::Signed<T>, UpdateError> {
    parse_metadata_with_keys(name, raw).map(|(signed, _)| signed)
}

/// Parse a metadata file and the keys it declares, tolerating keytypes this
/// build does not know (see [`crate::tuf_keys::parse_signed`]).
fn parse_metadata_with_keys<T: serde::de::DeserializeOwned>(
    name: &str,
    raw: &str,
) -> Result<(tough::schema::Signed<T>, crate::tuf_keys::KeyRing), UpdateError> {
    crate::tuf_keys::parse_signed(raw)
        .map_err(|e| UpdateError::MetadataError(format!("Failed to parse {name}: {e}")))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// First eight characters of a runtime id, cut on a character boundary so a
/// hand-edited marker with a multibyte id cannot panic the slice.
fn short_runtime_id(id: &str) -> String {
    id.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ManifestExtension, RuntimeInfo};

    #[test]
    fn short_runtime_id_does_not_panic_on_a_multibyte_id() {
        assert_eq!(short_runtime_id("ééééééééé"), "éééééééé");
        assert_eq!(short_runtime_id("abc"), "abc");
        assert_eq!(short_runtime_id("0123456789"), "01234567");
    }

    fn already_current_manifest(id: &str) -> RuntimeManifest {
        RuntimeManifest {
            manifest_version: 1,
            id: id.to_string(),
            built_at: "2026-08-17T22:08:33Z".to_string(),
            runtime: RuntimeInfo {
                name: "dev".to_string(),
                version: id[..8.min(id.len())].to_string(),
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

    /// Lay out `base` so `manifest` is the active runtime, optionally with its
    /// image present in the pool.
    fn make_active(base: &Path, manifest: &RuntimeManifest, with_image: bool) {
        let runtime_dir = base.join("runtimes").join(&manifest.id);
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::write(
            runtime_dir.join("manifest.json"),
            serde_json::to_string_pretty(manifest).unwrap(),
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("runtimes/{}", manifest.id),
            base.join(crate::manifest::ACTIVE_LINK_NAME),
        )
        .unwrap();

        if with_image {
            let images = base.join(IMAGES_DIR_NAME);
            fs::create_dir_all(&images).unwrap();
            fs::write(
                images.join("a1b2c3d4-e5f6-5789-abcd-ef0123456789.raw"),
                b"image data",
            )
            .unwrap();
        }
    }

    #[test]
    fn already_current_when_active_id_matches_and_images_present() {
        let tmp = tempfile::TempDir::new().unwrap();
        let manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");
        make_active(tmp.path(), &manifest, true);

        assert!(is_already_current(&manifest, tmp.path()));
    }

    #[test]
    fn not_already_current_when_a_different_runtime_is_active() {
        let tmp = tempfile::TempDir::new().unwrap();
        let active = already_current_manifest("9215192f-0000-0000-0000-000000000000");
        make_active(tmp.path(), &active, true);

        let incoming = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");
        assert!(!is_already_current(&incoming, tmp.path()));
    }

    /// The repair path: active id matches, but an image is gone from the pool
    /// (hand-deleted, partial GC). Must fall through to normal staging rather
    /// than reporting nothing to do.
    #[test]
    fn not_already_current_when_an_image_is_missing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");
        make_active(tmp.path(), &manifest, false);

        assert!(!is_already_current(&manifest, tmp.path()));
    }

    /// A bundle whose download was skipped (OS already at target build) leaves
    /// no image in the pool on purpose. The runtime-side check must not read
    /// that absence as damage, or the no-op guard is permanently false for
    /// every runtime that ships an os_bundle.
    #[test]
    fn runtime_current_when_the_os_bundle_image_is_absent() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");
        manifest.os_bundle = Some(crate::manifest::OsBundleRef {
            image_id: "0s8undle-0000-0000-0000-000000000000".to_string(),
            sha256: "deadbeef".to_string(),
            os_build_id: Some("build-123".to_string()),
            initramfs_build_id: None,
        });
        make_active(tmp.path(), &manifest, true);

        assert!(is_runtime_current(&manifest, tmp.path()));
    }

    #[test]
    fn no_os_bundle_imposes_no_os_requirement() {
        let manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");
        assert!(os_requirement_satisfied(
            &manifest,
            std::path::Path::new("/nonexistent-avocado-base")
        ));
    }

    /// An unverifiable bundle (no build id, or an os-release that does not
    /// carry the field) must fall through to `finish_update` — after an OS
    /// rollback that fall-through is what re-applies the bundle instead of
    /// reporting nothing to do.
    #[test]
    fn os_requirement_not_satisfied_when_unverifiable() {
        let mut manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");

        manifest.os_bundle = Some(crate::manifest::OsBundleRef {
            image_id: "0s8undle-0000-0000-0000-000000000000".to_string(),
            sha256: "deadbeef".to_string(),
            os_build_id: None,
            initramfs_build_id: None,
        });
        assert!(!os_requirement_satisfied(
            &manifest,
            std::path::Path::new("/nonexistent-avocado-base")
        ));

        // The host running the test suite is not an Avocado OS at this build.
        manifest.os_bundle.as_mut().unwrap().os_build_id =
            Some("a-build-id-no-real-os-release-carries".to_string());
        assert!(!os_requirement_satisfied(
            &manifest,
            std::path::Path::new("/nonexistent-avocado-base")
        ));
    }

    #[test]
    fn not_already_current_when_nothing_is_active() {
        let tmp = tempfile::TempDir::new().unwrap();
        let manifest = already_current_manifest("d164f0d8-f9f3-4597-8413-42a6429fe17d");

        assert!(!is_already_current(&manifest, tmp.path()));
    }

    fn test_keypair() -> ed25519_compact::KeyPair {
        let seed_bytes = [42u8; 32];
        ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::from(seed_bytes))
    }

    fn content_keypair() -> ed25519_compact::KeyPair {
        let seed_bytes = [99u8; 32];
        ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::from(seed_bytes))
    }

    fn make_test_root_json() -> (String, ed25519_compact::KeyPair) {
        let kp = test_keypair();
        let pk_hex = hex_encode(kp.pk.as_ref());
        let key_id = {
            let canonical = format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#
            );
            sha256_hex(canonical.as_bytes())
        };

        let signed: serde_json::Value = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": "2027-02-18T00:00:00Z",
            "keys": {
                &key_id: {
                    "keytype": "ed25519",
                    "keyval": { "public": pk_hex },
                    "scheme": "ed25519"
                }
            },
            "roles": {
                "root": { "keyids": [&key_id], "threshold": 1 },
                "snapshot": { "keyids": [&key_id], "threshold": 1 },
                "targets": { "keyids": [&key_id], "threshold": 1 },
                "timestamp": { "keyids": [&key_id], "threshold": 1 }
            },
            "spec_version": "1.0.0",
            "version": 1
        });

        let canonical = serde_json::to_string(&signed).unwrap();
        let sig = kp.sk.sign(&canonical, None);
        let sig_hex = hex_encode(sig.as_ref());

        let root = serde_json::json!({
            "signatures": [{ "keyid": key_id, "sig": sig_hex }],
            "signed": signed
        });

        (serde_json::to_string_pretty(&root).unwrap(), kp)
    }

    /// Build a signed TUF metadata envelope.
    fn sign_json(payload: &serde_json::Value, kp: &ed25519_compact::KeyPair) -> (String, String) {
        let pk_hex = hex_encode(kp.pk.as_ref());
        let key_id = sha256_hex(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );
        let canonical = serde_json::to_string(payload).unwrap();
        let sig = kp.sk.sign(canonical.as_bytes(), None);
        let sig_hex = hex_encode(sig.as_ref());
        let envelope = serde_json::json!({
            "signatures": [{ "keyid": &key_id, "sig": sig_hex }],
            "signed": payload
        });
        (serde_json::to_string_pretty(&envelope).unwrap(), key_id)
    }

    #[test]
    fn test_trusted_root_keys() {
        let (root_json, _kp) = make_test_root_json();
        let root = TrustedRoot::parse("root.json", root_json).unwrap();
        assert_eq!(root.keys.usable_count(), 1);
        assert!(root.keys.ignored().is_empty());
    }

    #[test]
    fn test_sha256_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("test.bin");
        fs::write(&path, b"hello world").unwrap();

        let hash = sha256_file(&path).unwrap();
        // Known SHA256 of "hello world"
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn test_sha256_file_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("empty.bin");
        fs::write(&path, b"").unwrap();

        let hash = sha256_file(&path).unwrap();
        // Known SHA256 of empty string
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_download_target_streaming_skips_valid_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("test.raw");
        let data = b"test content for streaming";
        fs::write(&dest, data).unwrap();

        let hash = sha256_hex(data);
        let result = download_target_streaming(
            "http://localhost:1/nonexistent",
            &dest,
            data.len() as u64,
            &hash,
            None,
            false,
        );
        assert!(
            result.is_ok(),
            "Should skip download for valid existing file"
        );
    }

    #[test]
    fn test_download_target_streaming_rejects_wrong_size() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("bad.raw");
        // File has wrong size — should be removed
        fs::write(&dest, b"short").unwrap();

        let hash = sha256_hex(b"this is the expected content");
        // This will try to download from a nonexistent URL after removing the bad file
        let result = download_target_streaming(
            "http://127.0.0.1:1/nonexistent",
            &dest,
            28,
            &hash,
            None,
            false,
        );
        // Should fail because the URL is unreachable, but the bad file should be gone
        assert!(result.is_err());
        assert!(!dest.exists(), "Bad file should have been removed");
    }

    /// One-shot HTTP server: answers the first request with `status`, the given
    /// extra headers and `body`, then exits. Returns the URL to hit.
    fn serve_once(status: &'static str, headers: &'static str, body: Vec<u8>) -> String {
        serve_once_then(status, headers, body, || {})
    }

    #[test]
    fn the_unread_os_images_are_never_fetched() {
        let manifest = r#"{
            "manifest_version": 2,
            "rootfs": { "image_id": "dbd68a10", "image_type": "raw" },
            "initramfs": { "image_id": "4fafeec3" },
            "kernel": { "image_id": "20d357d8", "image_type": "kab" },
            "extensions": [{ "name": "app", "version": "1", "image_id": "8c65b2b9" }],
            "os_bundle": { "image_id": "8a73e347", "sha256": "00" }
        }"#;
        let unread = unread_os_images(manifest);
        assert_eq!(unread, ["dbd68a10.raw", "4fafeec3.raw", "20d357d8.kab"]);
        // Extensions and the OS bundle are still fetched as before.
        assert!(!unread
            .iter()
            .any(|n| n.starts_with("8c65b2b9") || n.starts_with("8a73e347")));
        assert!(unread_os_images(r#"{"manifest_version": 1}"#).is_empty());
    }

    /// Serves one HTTPS request on 127.0.0.1 with a `localhost` certificate
    /// signed by the throwaway CA in tests/fixtures/tls. Returns the URL.
    fn serve_tls_once() -> String {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::net::TcpListener;
        let chain = vec![CertificateDer::from_pem_slice(include_bytes!(
            "../tests/fixtures/tls/server.pem"
        ))
        .unwrap()];
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../tests/fixtures/tls/server.key"))
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "https://localhost:{}/t",
            listener.local_addr().unwrap().port()
        );
        std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut req = [0u8; 4096];
            // A client that rejects the certificate ends the handshake here.
            if tls.read(&mut req).is_ok() {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        url
    }

    /// Sends the response head, then `chunks` pieces of one byte each `gap`
    /// apart, then holds the socket open without sending the rest.
    fn serve_slow_body(length: usize, chunks: usize, gap: Duration) -> String {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/t.raw", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
            sock.write_all(head.as_bytes()).unwrap();
            for _ in 0..chunks {
                std::thread::sleep(gap);
                let _ = sock.write_all(b"x");
            }
            std::thread::sleep(Duration::from_secs(30));
        });
        url
    }

    /// Reads a whole body with a one second stall limit.
    fn read_with_one_second_stall_limit(url: &str) -> Result<String, ureq::Error> {
        let no_roots: &[rustls::pki_types::CertificateDer<'static>] = &[];
        build_agent_with_stall(no_roots, Duration::from_secs(1))
            .get(url)
            .call()?
            .into_body()
            .read_to_string()
    }

    #[test]
    fn a_download_that_stops_sending_is_abandoned() {
        let url = serve_slow_body(10, 2, Duration::from_millis(100));
        let started = std::time::Instant::now();

        let result = read_with_one_second_stall_limit(&url);

        assert!(result.is_err(), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_server_that_never_answers_is_abandoned() {
        use std::net::TcpListener;
        // Listening but never accepting: the connection opens, no reply comes.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/t.raw", listener.local_addr().unwrap());
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(read_with_one_second_stall_limit(&url).is_err()));

        let failed = result
            .recv_timeout(Duration::from_secs(5))
            .expect("still waiting for the reply after 5 s");

        assert!(failed);
    }

    #[test]
    fn a_slow_download_that_keeps_sending_outlives_the_stall_limit() {
        // Six bytes 400 ms apart: 2.4 s in all, no gap near the 1 s limit.
        let url = serve_slow_body(6, 6, Duration::from_millis(400));

        assert_eq!(read_with_one_second_stall_limit(&url).unwrap(), "xxxxxx");
    }

    #[test]
    fn a_streamed_download_outlives_the_stall_limit_of_a_resumable_one() {
        let url = serve_slow_body(2, 2, Duration::from_millis(1500));
        let no_roots: &[rustls::pki_types::CertificateDer<'static>] = &[];
        let agent = build_agent_with_stall(no_roots, Duration::from_secs(1));

        let mut body = String::new();
        open_stream(&agent, &url, None, Duration::from_secs(5))
            .unwrap()
            .as_reader()
            .read_to_string(&mut body)
            .unwrap();

        assert_eq!(body, "xx");
    }

    fn fetch_tls(
        system: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Result<String, ureq::Error> {
        let url = serve_tls_once();
        build_agent(system)
            .get(&url)
            .call()?
            .into_body()
            .read_to_string()
    }

    #[test]
    fn a_private_ca_from_the_system_store_is_trusted() {
        use rustls::pki_types::pem::PemObject;
        let ca = rustls::pki_types::CertificateDer::from_pem_slice(include_bytes!(
            "../tests/fixtures/tls/ca.pem"
        ))
        .unwrap();
        let junk = rustls::pki_types::CertificateDer::from(vec![0u8; 16]);

        // Without the CA the server is untrusted: the bundled roots alone
        // never vouch for a private CA.
        // ureq 3.2 surfaces the handshake failure as an io::Error wrapping
        // the rustls error.
        let e = fetch_tls(&[]).unwrap_err();
        let rejected = match &e {
            ureq::Error::Io(io) => io.get_ref().and_then(|r| r.downcast_ref::<rustls::Error>()),
            _ => None,
        };
        assert_eq!(
            rejected,
            Some(&rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer
            )),
            "{e:?}"
        );
        // The CA from the system store makes it trusted, and an unparsable
        // certificate next to it is skipped, not fatal.
        assert_eq!(fetch_tls(&[junk, ca]).unwrap(), "ok");
        // The bundled roots are always offered alongside the system store.
        let bundled = webpki_root_certs::TLS_SERVER_ROOT_CERTS.len();
        assert_eq!(trust_roots::<Vec<u8>>(&[]).len(), bundled);
        assert_eq!(trust_roots(&[vec![0u8; 16]]).len(), bundled + 1);
    }

    /// Like `serve_once`, but runs `on_request` after the request arrives and
    /// before the body is sent — a hook to act as a concurrent writer.
    fn serve_once_then(
        status: &'static str,
        headers: &'static str,
        body: Vec<u8>,
        on_request: impl FnOnce() + Send + 'static,
    ) -> String {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/t.raw", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req);
            on_request();
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(head.as_bytes()).unwrap();
            sock.write_all(&body).unwrap();
        });
        url
    }

    /// Serves `responses` to successive connections and records each request
    /// head, so a test can assert what was asked (e.g. a `Range` header).
    fn serve_requests(
        responses: Vec<(&'static str, &'static str, Vec<u8>)>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/t.raw", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for (status, headers, body) in responses {
                let (mut sock, _) = listener.accept().unwrap();
                let mut req = [0u8; 4096];
                let n = sock.read(&mut req).unwrap_or(0);
                record
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&req[..n]).into_owned());
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(head.as_bytes()).unwrap();
                sock.write_all(&body).unwrap();
            }
        });
        (url, seen)
    }

    /// A lock dropped a moment ago can still read as held while a process
    /// forked by another test shares the open file, so the test build waits
    /// briefly for it instead of failing a test that did nothing wrong.
    #[test]
    fn a_lock_released_while_a_caller_waits_is_taken_in_a_test_build() {
        let tmp = tempfile::TempDir::new().unwrap();
        let held = acquire_update_lock(tmp.path()).unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            drop(held);
        });

        assert!(acquire_update_lock(tmp.path()).is_ok());
        releaser.join().unwrap();
    }

    /// The guard must live for the whole pass, not just `acquire_update_lock`.
    /// Holds a real `perform_update` inside its first network fetch (well past
    /// the lock) and checks a second pass is refused while it is there.
    #[test]
    fn test_update_lock_held_for_the_whole_pass() {
        use std::net::TcpListener;
        use std::sync::mpsc;
        let tmp = tempfile::TempDir::new().unwrap();
        let (root_json, _) = make_test_root_json();
        fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        fs::write(tmp.path().join("metadata").join("root.json"), root_json).unwrap();

        // Accept the timestamp.json request, then hold the pass there until told
        // to let go; dropping the socket then fails the fetch and ends the pass.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (arrived_tx, arrived_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req);
            arrived_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });

        let base = tmp.path().to_path_buf();
        let first = std::thread::spawn(move || {
            perform_update(
                &url,
                &base,
                None,
                None,
                false,
                false,
                0,
                &UpdatePolicy::default(),
            )
        });
        arrived_rx.recv().unwrap();

        let second = perform_update(
            "http://127.0.0.1:1",
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        );
        assert!(
            matches!(second, Err(UpdateError::UpdateInProgress)),
            "a pass mid-flight must hold the lock: {second:?}"
        );

        release_tx.send(()).unwrap();
        let first = first.join().unwrap();
        assert!(
            matches!(first, Err(UpdateError::FetchFailed(..))),
            "{first:?}"
        );

        // Released with the pass: the next one gets past the lock to its fetch.
        let third = perform_update(
            "http://127.0.0.1:1",
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        );
        assert!(
            matches!(third, Err(UpdateError::FetchFailed(..))),
            "{third:?}"
        );
    }

    #[test]
    fn test_resume_length_check_uses_file_on_disk() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("t.raw");
        let part = tmp.path().join("t.raw.part");
        let full = b"0123456789abcdefghijklmnopqrstuvwxyz"; // 36 bytes
        fs::write(&part, &full[..10]).unwrap();
        // Correct offset and the correct 26 remaining bytes over our socket —
        // but a second writer appends to the .part while we download. The old
        // in-process counter saw 36 and passed; only the hash caught it.
        let racer = part.clone();
        let url = serve_once_then(
            "206 Partial Content",
            "Content-Range: bytes 10-35/36\r\n",
            full[10..].to_vec(),
            move || {
                OpenOptions::new()
                    .append(true)
                    .open(racer)
                    .unwrap()
                    .write_all(b"XXXX")
                    .unwrap();
            },
        );
        let result = download_target_streaming(&url, &dest, 36, &sha256_hex(full), None, false);
        match result {
            Err(UpdateError::LengthMismatch { actual, .. }) => assert_eq!(actual, 40),
            other => panic!("expected length mismatch from disk, got {other:?}"),
        }
        assert!(!part.exists(), "over-long .part must not be resumed");
    }

    #[test]
    fn test_short_body_keeps_part_for_resume() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("t.raw");
        let part = tmp.path().join("t.raw.part");
        let full = b"0123456789abcdefghijklmnopqrstuvwxyz";
        fs::write(&part, &full[..10]).unwrap();
        let url = serve_once(
            "206 Partial Content",
            "Content-Range: bytes 10-19/36\r\n",
            full[10..20].to_vec(),
        );
        let result = download_target_streaming(&url, &dest, 36, &sha256_hex(full), None, false);
        assert!(
            matches!(result, Err(UpdateError::LengthMismatch { .. })),
            "{result:?}"
        );
        assert_eq!(
            fs::read(&part).unwrap(),
            &full[..20],
            "valid prefix must survive"
        );
    }

    /// A 206 from the wrong offset is never appended: the pass re-requests
    /// the file un-ranged and replaces the .part only with that response.
    #[test]
    fn test_206_wrong_offset_restarts_unranged() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("t.raw");
        let part = tmp.path().join("t.raw.part");
        let full = b"0123456789abcdefghijklmnopqrstuvwxyz";
        fs::write(&part, &full[..10]).unwrap();
        let (url, seen) = serve_requests(vec![
            (
                "206 Partial Content",
                "Content-Range: bytes 0-35/36\r\n",
                full.to_vec(),
            ),
            ("200 OK", "", full.to_vec()),
        ]);
        download_target_streaming(&url, &dest, 36, &sha256_hex(full), None, false).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), full);
        assert!(!part.exists());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        let seen: Vec<String> = seen.iter().map(|r| r.to_ascii_lowercase()).collect();
        assert!(seen[0].contains("range: bytes=10-"), "{}", seen[0]);
        assert!(
            !seen[1].contains("range:"),
            "restart must be un-ranged: {}",
            seen[1]
        );
    }

    /// A ranged request that fails for reasons unrelated to the .part (503,
    /// 429, connection reset, ...) must leave the prefix for the next pass.
    #[test]
    fn test_failed_ranged_request_keeps_part() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dest = tmp.path().join("t.raw");
        let part = tmp.path().join("t.raw.part");
        let full = b"0123456789abcdefghijklmnopqrstuvwxyz";
        fs::write(&part, &full[..10]).unwrap();
        let url = serve_once("503 Service Unavailable", "", b"busy".to_vec());
        let result = download_target_streaming(&url, &dest, 36, &sha256_hex(full), None, false);
        assert!(
            matches!(result, Err(UpdateError::FetchFailed(..))),
            "{result:?}"
        );
        assert_eq!(
            fs::read(&part).unwrap(),
            &full[..10],
            "prefix must survive a 503"
        );
    }

    #[test]
    fn test_content_range_start() {
        assert_eq!(
            content_range_start("bytes 2318743016-2447994879/2447994880"),
            Some(2318743016)
        );
        assert_eq!(content_range_start("bytes 0-9/*"), Some(0));
        // RFC 9110 §14.1: range units are case-insensitive.
        assert_eq!(content_range_start("Bytes 10-35/36"), Some(10));
        assert_eq!(content_range_start("bytes */36"), None);
        assert_eq!(content_range_start("garbage"), None);
    }

    #[test]
    fn test_hex_encode() {
        let data = vec![0xab, 0xcd, 0xef, 0x01, 0x23];
        let hex = hex_encode(&data);
        assert_eq!(hex, "abcdef0123");
    }

    #[test]
    fn test_no_trust_anchor() {
        let tmp = tempfile::TempDir::new().unwrap();
        let result = perform_update(
            "http://localhost:9999",
            tmp.path(),
            None,
            None,
            false,
            false,
            4096,
            &UpdatePolicy::default(),
        );
        assert!(matches!(result, Err(UpdateError::NoTrustAnchor)));
    }

    #[test]
    fn test_verify_signatures_with_real_key() {
        let (root_json, kp) = make_test_root_json();

        let signed_root = TrustedRoot::parse("root.json", root_json).unwrap();

        let pk_hex = hex_encode(kp.pk.as_ref());
        let key_id = {
            let canonical = format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#
            );
            sha256_hex(canonical.as_bytes())
        };

        let signed_payload: serde_json::Value = serde_json::json!({
            "_type": "targets",
            "expires": "2027-02-18T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "version": 1
        });

        // Build the envelope first, then extract the canonical form the same way
        // verify_role does -- this avoids any key-ordering drift between
        // serde_json's Map implementation and re-serialization.
        let unsigned_envelope = serde_json::json!({
            "signatures": [],
            "signed": signed_payload
        });
        let unsigned_raw = serde_json::to_string(&unsigned_envelope).unwrap();
        let canonical = extract_signed_canonical(&unsigned_raw).unwrap();

        let sig = kp.sk.sign(canonical.as_bytes(), None);
        let sig_hex = hex_encode(sig.as_ref());

        let full_json = serde_json::json!({
            "signatures": [{ "keyid": key_id, "sig": sig_hex }],
            "signed": signed_payload
        });

        let raw = serde_json::to_string(&full_json).unwrap();
        let parsed: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&raw).unwrap();

        let result = signed_root.verify_role(
            "targets.json",
            &raw,
            &parsed.signatures,
            &tough::schema::RoleType::Targets,
        );

        assert!(
            result.is_ok(),
            "Signature verification should succeed: {result:?}"
        );
    }

    // ---- Delegation tests ----

    fn make_delegated_targets_json(
        runtime_uuid: &str,
        content_kp: &ed25519_compact::KeyPair,
        targets: &[(&str, &str, u64)], // (name, sha256_hex, size)
    ) -> String {
        let mut targets_map = serde_json::Map::new();
        for (name, hash, size) in targets {
            targets_map.insert(
                name.to_string(),
                serde_json::json!({
                    "hashes": { "sha256": hash },
                    "length": size
                }),
            );
        }
        let payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": targets_map,
            "version": 1,
            "_delegation_name": format!("runtime-{runtime_uuid}")
        });
        let (json, _) = sign_json(&payload, content_kp);
        json
    }

    fn make_targets_with_delegation(
        runtime_uuid: &str,
        content_kp: &ed25519_compact::KeyPair,
        signer_kp: &ed25519_compact::KeyPair,
    ) -> String {
        let content_pk_hex = hex_encode(content_kp.pk.as_ref());
        let content_key_id = sha256_hex(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{content_pk_hex}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );

        let payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "delegations": {
                "keys": {
                    &content_key_id: {
                        "keytype": "ed25519",
                        "keyval": { "public": content_pk_hex },
                        "scheme": "ed25519"
                    }
                },
                "roles": [
                    {
                        "name": format!("runtime-{runtime_uuid}"),
                        "keyids": [&content_key_id],
                        "threshold": 1,
                        "paths": ["manifest.json", "*.raw"],
                        "terminating": true
                    }
                ]
            },
            "version": 1
        });
        let (json, _) = sign_json(&payload, signer_kp);
        json
    }

    fn make_snapshot_with_delegation(
        targets_json: &str,
        delegation_json: &str,
        runtime_uuid: &str,
        signer_kp: &ed25519_compact::KeyPair,
    ) -> String {
        let targets_hash = sha256_hex(targets_json.as_bytes());
        let targets_len = targets_json.len() as u64;
        let del_hash = sha256_hex(delegation_json.as_bytes());
        let del_len = delegation_json.len() as u64;
        let del_path = format!("delegations/runtime-{runtime_uuid}.json");

        let payload = serde_json::json!({
            "_type": "snapshot",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "meta": {
                "targets.json": {
                    "hashes": { "sha256": targets_hash },
                    "length": targets_len,
                    "version": 1
                },
                del_path: {
                    "hashes": { "sha256": del_hash },
                    "length": del_len,
                    "version": 1
                }
            },
            "version": 1
        });
        let (json, _) = sign_json(&payload, signer_kp);
        json
    }

    // ---- Repository harness ----

    /// Serves `files` (keyed by request path without the leading slash) from a
    /// background thread that accepts connections in a loop. A path the map does
    /// not hold gets a 404. Returns the base URL and every requested path, in
    /// arrival order, each with its leading slash.
    fn serve_repo(
        files: std::collections::HashMap<String, Vec<u8>>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        serve_repo_with_status(files, std::collections::HashMap::new())
    }

    /// [`serve_repo`], answering each path in `statuses` with that status
    /// line and an empty body.
    fn serve_repo_with_status(
        files: std::collections::HashMap<String, Vec<u8>>,
        statuses: std::collections::HashMap<String, &'static str>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { continue };
                let mut req = [0u8; 4096];
                let n = sock.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]).into_owned();
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                record.lock().unwrap().push(path.clone());
                let key = path.trim_start_matches('/');
                let (status, body) = match (statuses.get(key), files.get(key)) {
                    (Some(status), _) => (*status, b"".as_slice()),
                    (None, Some(body)) => ("200 OK", body.as_slice()),
                    (None, None) => ("404 Not Found", b"not found".as_slice()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes());
                let _ = sock.write_all(body);
            }
        });
        (url, seen)
    }

    /// Signed `timestamp.json` whose `snapshot.json` entry carries the length,
    /// sha256 and version (read from the snapshot itself) of `snapshot_bytes`.
    fn make_timestamp_json(snapshot_bytes: &[u8], version: u64, expires: &str) -> String {
        let snapshot_version = serde_json::from_slice::<serde_json::Value>(snapshot_bytes).unwrap()
            ["signed"]["version"]
            .clone();
        let payload = serde_json::json!({
            "_type": "timestamp",
            "expires": expires,
            "spec_version": "1.0.0",
            "meta": {
                "snapshot.json": {
                    "hashes": { "sha256": sha256_hex(snapshot_bytes) },
                    "length": snapshot_bytes.len() as u64,
                    "version": snapshot_version
                }
            },
            "version": version
        });
        let (json, _) = sign_json(&payload, &test_keypair());
        json
    }

    /// Re-sign `json` with `version` and `expires` set on its signed payload.
    fn resign_role(json: &str, version: u64, expires: &str) -> String {
        let mut envelope: serde_json::Value = serde_json::from_str(json).unwrap();
        envelope["signed"]["version"] = version.into();
        envelope["signed"]["expires"] = expires.into();
        sign_json(&envelope["signed"], &test_keypair()).0
    }

    /// A complete, internally consistent TUF repository for one minimal runtime
    /// (no extensions, no OS bundle), as the path-to-bytes map `serve_repo`
    /// takes. Signed by `test_keypair`, the key `make_test_root_json` trusts.
    /// Mutators change one thing after the fact, so a test can break exactly one
    /// property of an otherwise valid repository.
    struct TestRepo {
        runtime_id: String,
        delegation_uuid: String,
        /// (version, expires) for timestamp, snapshot and targets.
        timestamp: (u64, String),
        snapshot: (u64, String),
        targets: (u64, String),
        /// Overrides the delegation file's `expires` when set.
        delegation_expires: Option<String>,
        /// Applied to the built files last, so the chain stays valid until a
        /// test deliberately breaks it.
        overrides: std::collections::HashMap<String, Vec<u8>>,
        /// An OS bundle the manifest asks for: (image id, sha256 the manifest
        /// records, signed targets entry as (sha256, length) when there is one).
        os_bundle: Option<RepoOsBundle>,
        /// The health section the manifest declares.
        health: Option<serde_json::Value>,
        /// The `_deployment_id` field of targets.json, when it has one.
        deployment_id: Option<serde_json::Value>,
    }

    struct RepoOsBundle {
        image_id: String,
        manifest_sha256: String,
        signed: Option<(String, u64)>,
    }

    impl TestRepo {
        fn new() -> Self {
            let role = || (1u64, "2030-01-01T00:00:00Z".to_string());
            Self {
                runtime_id: "2f0f6a1e-6e2a-4c0e-9b86-1d8a3c5e7a10".to_string(),
                delegation_uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
                timestamp: role(),
                snapshot: role(),
                targets: role(),
                delegation_expires: None,
                overrides: std::collections::HashMap::new(),
                os_bundle: None,
                health: None,
                deployment_id: None,
            }
        }

        /// Sign `id` into targets.json as the deployment id.
        fn with_deployment_id(mut self, id: impl Into<serde_json::Value>) -> Self {
            self.deployment_id = Some(id.into());
            self
        }

        /// Make the manifest declare a health section.
        fn with_health(mut self) -> Self {
            self.health = Some(serde_json::json!({ "units": ["app.service"] }));
            self
        }

        /// Make the manifest ask for an OS bundle this host is not running.
        fn with_os_bundle(
            mut self,
            image_id: &str,
            manifest_sha256: &str,
            signed: Option<(&str, u64)>,
        ) -> Self {
            self.os_bundle = Some(RepoOsBundle {
                image_id: image_id.to_string(),
                manifest_sha256: manifest_sha256.to_string(),
                signed: signed.map(|(sha, len)| (sha.to_string(), len)),
            });
            self
        }

        fn runtime_id(&self) -> &str {
            &self.runtime_id
        }

        fn delegation_uuid(&self) -> &str {
            &self.delegation_uuid
        }

        fn role_mut(&mut self, role: &str) -> &mut (u64, String) {
            match role {
                "timestamp" => &mut self.timestamp,
                "snapshot" => &mut self.snapshot,
                "targets" => &mut self.targets,
                other => panic!("unknown role {other}"),
            }
        }

        fn set_role_version(&mut self, role: &str, version: u64) {
            self.role_mut(role).0 = version;
        }

        fn set_role_expires(&mut self, role: &str, expires: &str) {
            self.role_mut(role).1 = expires.to_string();
        }

        fn set_delegation_expires(&mut self, expires: &str) {
            self.delegation_expires = Some(expires.to_string());
        }

        /// Replace the served bytes of `path` with `f` applied to the built ones.
        fn tamper(&mut self, path: &str, f: impl FnOnce(Vec<u8>) -> Vec<u8>) {
            let built = self.built_files();
            let current = self
                .overrides
                .remove(path)
                .unwrap_or_else(|| built[path].clone());
            self.overrides.insert(path.to_string(), f(current));
        }

        /// Serve `other`'s copy of `path` in place of this repository's.
        fn swap_with(&mut self, path: &str, other: &TestRepo) {
            self.overrides
                .insert(path.to_string(), other.files()[path].clone());
        }

        /// The repository as served: built files with the overrides applied.
        fn files(&self) -> std::collections::HashMap<String, Vec<u8>> {
            let mut files = self.built_files();
            files.extend(self.overrides.clone());
            files
        }

        fn built_files(&self) -> std::collections::HashMap<String, Vec<u8>> {
            let kp = test_keypair();
            let ckp = content_keypair();
            let uuid = self.delegation_uuid.as_str();

            let mut manifest = serde_json::json!({
                "manifest_version": 2,
                "id": self.runtime_id,
                "built_at": "2026-01-01T00:00:00Z",
                "runtime": { "name": "harness", "version": "1.0.0" },
                "extensions": []
            });
            if let Some(health) = &self.health {
                manifest["health"] = health.clone();
            }
            if let Some(bundle) = &self.os_bundle {
                manifest["os_bundle"] = serde_json::json!({
                    "image_id": bundle.image_id,
                    "sha256": bundle.manifest_sha256,
                    "bundle_json_sha256": "cd".repeat(32),
                    "os_build_id": "not-the-running-os",
                });
            }
            let manifest = serde_json::to_vec(&manifest).unwrap();

            let manifest_sha256 = sha256_hex(&manifest);
            let bundle_name = self
                .os_bundle
                .as_ref()
                .map(|bundle| format!("{}.raw", bundle.image_id));
            let mut delegated = vec![(
                "manifest.json",
                manifest_sha256.as_str(),
                manifest.len() as u64,
            )];
            if let (
                Some(name),
                Some(RepoOsBundle {
                    signed: Some((sha256, length)),
                    ..
                }),
            ) = (bundle_name.as_deref(), &self.os_bundle)
            {
                delegated.push((name, sha256.as_str(), *length));
            }
            let mut delegation = make_delegated_targets_json(uuid, &ckp, &delegated);
            if let Some(expires) = &self.delegation_expires {
                let mut envelope: serde_json::Value = serde_json::from_str(&delegation).unwrap();
                envelope["signed"]["expires"] = expires.as_str().into();
                delegation = sign_json(&envelope["signed"], &ckp).0;
            }
            let mut targets: serde_json::Value =
                serde_json::from_str(&make_targets_with_delegation(uuid, &ckp, &kp)).unwrap();
            if let Some(id) = &self.deployment_id {
                targets["signed"]["_deployment_id"] = id.clone();
            }
            let targets = resign_role(
                &serde_json::to_string(&targets).unwrap(),
                self.targets.0,
                &self.targets.1,
            );
            let mut snapshot: serde_json::Value = serde_json::from_str(
                &make_snapshot_with_delegation(&targets, &delegation, uuid, &kp),
            )
            .unwrap();
            snapshot["signed"]["meta"]["targets.json"]["version"] = self.targets.0.into();
            let snapshot = resign_role(
                &serde_json::to_string(&snapshot).unwrap(),
                self.snapshot.0,
                &self.snapshot.1,
            );
            let timestamp =
                make_timestamp_json(snapshot.as_bytes(), self.timestamp.0, &self.timestamp.1);

            std::collections::HashMap::from([
                (
                    "metadata/timestamp.json".to_string(),
                    timestamp.into_bytes(),
                ),
                ("metadata/snapshot.json".to_string(), snapshot.into_bytes()),
                ("metadata/targets.json".to_string(), targets.into_bytes()),
                (
                    format!("metadata/delegations/runtime-{uuid}.json"),
                    delegation.into_bytes(),
                ),
                ("targets/manifest.json".to_string(), manifest),
            ])
        }
    }

    // ---- Repository harness tests ----

    fn harness_base() -> tempfile::TempDir {
        let tmp = tempfile::TempDir::new().unwrap();
        let (root_json, _) = make_test_root_json();
        fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        fs::write(tmp.path().join("metadata").join("root.json"), root_json).unwrap();
        tmp
    }

    #[test]
    fn repo_harness_default_repo_updates_and_stages_the_runtime() {
        let repo = TestRepo::new();
        let (url, _seen) = serve_repo(repo.files());
        let tmp = harness_base();

        let outcome = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        );

        assert_eq!(outcome.unwrap(), UpdateOutcome::Activated);
        assert!(tmp.path().join("runtimes").join(repo.runtime_id()).is_dir());
        let active = RuntimeManifest::load_active(tmp.path()).unwrap();
        assert_eq!(active.id, repo.runtime_id());
    }

    #[test]
    fn repo_harness_missing_path_is_a_404_naming_the_path() {
        let mut files = TestRepo::new().files();
        files.remove("targets/manifest.json");
        let (url, seen) = serve_repo(files);
        let tmp = harness_base();

        let err = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        )
        .unwrap_err();

        match err {
            UpdateError::FetchFailed(failed_url, reason) => {
                assert!(
                    failed_url.ends_with("/targets/manifest.json"),
                    "{failed_url}"
                );
                assert!(reason.contains("404"), "{reason}");
            }
            other => panic!("expected FetchFailed, got {other:?}"),
        }
        assert_eq!(
            seen.lock().unwrap().last().map(String::as_str),
            Some("/targets/manifest.json")
        );
    }

    #[test]
    fn repo_harness_records_every_requested_path_in_order() {
        let repo = TestRepo::new();
        let (url, seen) = serve_repo(repo.files());
        let tmp = harness_base();

        perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        )
        .unwrap();

        assert_eq!(
            *seen.lock().unwrap(),
            [
                "/metadata/2.root.json".to_string(),
                "/metadata/timestamp.json".to_string(),
                "/metadata/snapshot.json".to_string(),
                "/metadata/targets.json".to_string(),
                format!(
                    "/metadata/delegations/runtime-{}.json",
                    repo.delegation_uuid()
                ),
                "/targets/manifest.json".to_string(),
            ]
        );
    }

    #[test]
    fn repo_harness_tamper_and_swap_change_only_the_named_file() {
        let pristine = TestRepo::new().files();
        let mut other = TestRepo::new();
        other.set_role_version("snapshot", 7);

        let mut repo = TestRepo::new();
        repo.tamper("metadata/targets.json", |mut b| {
            b.extend_from_slice(b" ");
            b
        });
        repo.swap_with("metadata/snapshot.json", &other);

        let files = repo.files();
        assert_eq!(
            files["metadata/timestamp.json"],
            pristine["metadata/timestamp.json"]
        );
        assert_ne!(
            files["metadata/targets.json"],
            pristine["metadata/targets.json"]
        );
        assert_eq!(files["metadata/targets.json"].last(), Some(&b' '));
        assert_eq!(
            files["metadata/snapshot.json"],
            other.files()["metadata/snapshot.json"]
        );
        assert_ne!(
            files["metadata/snapshot.json"],
            pristine["metadata/snapshot.json"]
        );
    }

    #[test]
    fn repo_harness_sets_each_roles_version_and_expires() {
        let mut repo = TestRepo::new();
        for (role, version, expires) in [
            ("timestamp", 11, "2031-01-01T00:00:00Z"),
            ("snapshot", 12, "2032-01-01T00:00:00Z"),
            ("targets", 13, "2033-01-01T00:00:00Z"),
        ] {
            repo.set_role_version(role, version);
            repo.set_role_expires(role, expires);
        }

        let files = repo.files();
        let signed = |p: &str| -> serde_json::Value {
            serde_json::from_slice::<serde_json::Value>(&files[p]).unwrap()["signed"].clone()
        };
        let ts = signed("metadata/timestamp.json");
        let sn = signed("metadata/snapshot.json");
        let tg = signed("metadata/targets.json");
        assert_eq!(ts["version"], 11);
        assert_eq!(ts["expires"], "2031-01-01T00:00:00Z");
        assert_eq!(sn["version"], 12);
        assert_eq!(sn["expires"], "2032-01-01T00:00:00Z");
        assert_eq!(tg["version"], 13);
        assert_eq!(tg["expires"], "2033-01-01T00:00:00Z");
        // The parent entries track the child versions.
        assert_eq!(ts["meta"]["snapshot.json"]["version"], 12);
        assert_eq!(sn["meta"]["targets.json"]["version"], 13);
        // And a repo with these versions still updates.
        let (url, _) = serve_repo(files);
        let tmp = harness_base();
        assert!(perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default()
        )
        .is_ok());
    }

    #[test]
    fn test_verify_delegation_hash_ok() {
        let kp = test_keypair();
        let ckp = content_keypair();
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let del_json = make_delegated_targets_json(uuid, &ckp, &[]);
        let targets_json = make_targets_with_delegation(uuid, &ckp, &kp);
        let snapshot_json = make_snapshot_with_delegation(&targets_json, &del_json, uuid, &kp);
        let snapshot: tough::schema::Signed<tough::schema::Snapshot> =
            serde_json::from_str(&snapshot_json).unwrap();

        let role_path = format!("delegations/runtime-{uuid}.json");
        assert!(verify_delegation_hash(&role_path, &del_json, &snapshot).is_ok());
    }

    #[test]
    fn test_verify_delegation_hash_mismatch() {
        let kp = test_keypair();
        let ckp = content_keypair();
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let del_json = make_delegated_targets_json(uuid, &ckp, &[]);
        let targets_json = make_targets_with_delegation(uuid, &ckp, &kp);
        let snapshot_json = make_snapshot_with_delegation(&targets_json, &del_json, uuid, &kp);
        let snapshot: tough::schema::Signed<tough::schema::Snapshot> =
            serde_json::from_str(&snapshot_json).unwrap();

        let role_path = format!("delegations/runtime-{uuid}.json");
        let tampered = del_json.replace("runtime", "TAMPERED");
        assert!(verify_delegation_hash(&role_path, &tampered, &snapshot).is_err());
    }

    // ---- Chain links: snapshot.json <- timestamp.json, targets.json <- snapshot.json ----

    /// Edit the `signed` payload of a served role and re-sign it.
    fn edit_signed(bytes: Vec<u8>, f: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut envelope: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        f(&mut envelope["signed"]);
        sign_json(&envelope["signed"], &test_keypair())
            .0
            .into_bytes()
    }

    fn chain_link_update(repo: &TestRepo) -> (Result<UpdateOutcome, UpdateError>, Vec<String>) {
        let (url, seen) = serve_repo(repo.files());
        let tmp = harness_base();
        let result = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        );
        let paths = seen.lock().unwrap().clone();
        (result, paths)
    }

    fn chain_link_message(result: Result<UpdateOutcome, UpdateError>) -> String {
        match result {
            Err(UpdateError::MetadataError(msg)) => msg,
            other => panic!("expected MetadataError, got {other:?}"),
        }
    }

    #[test]
    fn chain_link_linked_chain_is_accepted() {
        let (result, _) = chain_link_update(&TestRepo::new());
        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
    }

    #[test]
    fn chain_link_snapshot_from_another_release_is_refused() {
        let mut other = TestRepo::new();
        other.set_role_version("snapshot", 7);
        let mut repo = TestRepo::new();
        repo.swap_with("metadata/snapshot.json", &other);
        let want_actual = sha256_hex(&other.files()["metadata/snapshot.json"]);
        let want_expected = sha256_hex(&repo.built_files()["metadata/snapshot.json"]);

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(msg.contains(&want_expected), "{msg}");
        assert!(msg.contains(&want_actual), "{msg}");
        assert!(msg.contains("retry"), "{msg}");
        assert!(msg.contains("may have changed"), "{msg}");
        assert!(!paths.contains(&"/metadata/targets.json".to_string()));
    }

    #[test]
    fn chain_link_targets_from_another_repository_is_refused() {
        let mut other = TestRepo::new();
        other.set_role_version("targets", 9);
        let mut repo = TestRepo::new();
        repo.swap_with("metadata/targets.json", &other);
        let want_actual = sha256_hex(&other.files()["metadata/targets.json"]);
        let want_expected = sha256_hex(&repo.built_files()["metadata/targets.json"]);

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("targets.json"), "{msg}");
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains(&want_expected), "{msg}");
        assert!(msg.contains(&want_actual), "{msg}");
        assert!(msg.contains("retry"), "{msg}");
        assert!(msg.contains("may have changed"), "{msg}");
        assert!(!paths.iter().any(|p| p.contains("delegations/")));
        assert!(!paths.contains(&"/targets/manifest.json".to_string()));
    }

    #[test]
    fn chain_link_length_without_sha256_is_refused() {
        let mut repo = TestRepo::new();
        repo.tamper("metadata/timestamp.json", |b| {
            edit_signed(b, |s| {
                s["meta"]["snapshot.json"]
                    .as_object_mut()
                    .unwrap()
                    .remove("hashes");
            })
        });

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(msg.contains("sha256"), "{msg}");
        assert!(!paths.contains(&"/metadata/targets.json".to_string()));
    }

    #[test]
    fn chain_link_sha256_without_length_is_refused() {
        let mut repo = TestRepo::new();
        repo.tamper("metadata/timestamp.json", |b| {
            edit_signed(b, |s| {
                s["meta"]["snapshot.json"]
                    .as_object_mut()
                    .unwrap()
                    .remove("length");
            })
        });

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(msg.contains("length"), "{msg}");
        assert!(!paths.contains(&"/metadata/targets.json".to_string()));
    }

    #[test]
    fn chain_link_targets_entry_without_length_is_refused() {
        let mut repo = TestRepo::new();
        repo.tamper("metadata/snapshot.json", |b| {
            edit_signed(b, |s| {
                s["meta"]["targets.json"]
                    .as_object_mut()
                    .unwrap()
                    .remove("length");
            })
        });
        // Re-link the timestamp to the edited snapshot so only the targets link is broken.
        let snapshot = repo.files()["metadata/snapshot.json"].clone();
        repo.overrides.insert(
            "metadata/timestamp.json".to_string(),
            make_timestamp_json(&snapshot, 1, "2030-01-01T00:00:00Z").into_bytes(),
        );

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("targets.json"), "{msg}");
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains("length"), "{msg}");
        assert!(!paths.iter().any(|p| p.contains("delegations/")));
    }

    #[test]
    fn chain_link_missing_entry_is_refused() {
        let mut repo = TestRepo::new();
        repo.tamper("metadata/timestamp.json", |b| {
            edit_signed(b, |s| {
                s["meta"].as_object_mut().unwrap().remove("snapshot.json");
            })
        });

        let (result, paths) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains("snapshot.json"), "{msg}");
        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(!paths.contains(&"/metadata/targets.json".to_string()));
    }

    #[test]
    fn chain_link_length_mismatch_reports_expected_and_actual() {
        let mut repo = TestRepo::new();
        let real = repo.built_files()["metadata/snapshot.json"].len();
        repo.tamper("metadata/timestamp.json", |b| {
            edit_signed(b, |s| {
                s["meta"]["snapshot.json"]["length"] = (real as u64 + 5).into();
            })
        });

        let (result, _) = chain_link_update(&repo);

        let msg = chain_link_message(result);
        assert!(msg.contains(&(real + 5).to_string()), "{msg}");
        assert!(msg.contains(&real.to_string()), "{msg}");
        assert!(msg.contains("retry"), "{msg}");
        assert!(msg.contains("may have changed"), "{msg}");
    }

    #[test]
    fn test_verify_delegation_signatures_ok() {
        let ckp = content_keypair();
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let del_json =
            make_delegated_targets_json(uuid, &ckp, &[("manifest.json", &"aa".repeat(32), 10)]);

        let del: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&del_json).unwrap();

        // Build keys + keyids matching the content keypair
        let content_pk_hex = hex_encode(ckp.pk.as_ref());
        let content_key_id_hex = sha256_hex(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{content_pk_hex}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );

        // Parse from a full targets.json with delegation block to get proper tough types
        let kp = test_keypair();
        let targets_json = make_targets_with_delegation(uuid, &ckp, &kp);
        let (targets, delegation_keys) =
            crate::tuf_keys::parse_signed::<tough::schema::Targets>(&targets_json).unwrap();
        let delegations = targets.signed.delegations.unwrap();
        let role = &delegations.roles[0];

        let role_path = format!("delegations/runtime-{uuid}.json");
        let result = verify_threshold(
            &role_path,
            &del_json,
            &del.signatures,
            &delegation_keys,
            &role.keyids,
            role.threshold,
        );
        assert!(
            result.is_ok(),
            "Delegation signature verification should succeed: {result:?}"
        );
        let _ = content_key_id_hex;
    }

    #[test]
    fn test_verify_delegation_signatures_wrong_key() {
        let ckp = content_keypair();
        let wrong_kp = test_keypair(); // different key
        let uuid = "550e8400-e29b-41d4-a716-446655440000";

        // Sign with the content key, but declare a different key in delegation
        let del_json = make_delegated_targets_json(uuid, &wrong_kp, &[]);
        let del: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&del_json).unwrap();

        // targets.json delegates to ckp, but the file is signed by wrong_kp
        let targets_json = make_targets_with_delegation(uuid, &ckp, &ckp);
        let (targets, delegation_keys) =
            crate::tuf_keys::parse_signed::<tough::schema::Targets>(&targets_json).unwrap();
        let delegations = targets.signed.delegations.unwrap();
        let role = &delegations.roles[0];

        let role_path = format!("delegations/runtime-{uuid}.json");
        let result = verify_threshold(
            &role_path,
            &del_json,
            &del.signatures,
            &delegation_keys,
            &role.keyids,
            role.threshold,
        );
        assert!(result.is_err(), "Should fail with wrong signing key");
    }

    // ---- Distinct-key threshold tests ----

    fn tuf_key_id(kp: &ed25519_compact::KeyPair) -> (String, String) {
        let pk_hex = hex_encode(kp.pk.as_ref());
        let id = sha256_hex(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );
        (id, pk_hex)
    }

    /// Envelope over `payload` carrying one signature per entry of `signers`
    /// (a repeated keypair yields a repeated identical signature).
    fn envelope_signed_by(
        payload: &serde_json::Value,
        signers: &[&ed25519_compact::KeyPair],
    ) -> String {
        let unsigned =
            serde_json::to_string(&serde_json::json!({ "signatures": [], "signed": payload }))
                .unwrap();
        let canonical = extract_signed_canonical(&unsigned).unwrap();
        let sigs: Vec<serde_json::Value> = signers
            .iter()
            .map(|kp| {
                serde_json::json!({
                    "keyid": tuf_key_id(kp).0,
                    "sig": hex_encode(kp.sk.sign(canonical.as_bytes(), None).as_ref()),
                })
            })
            .collect();
        serde_json::to_string(&serde_json::json!({ "signatures": sigs, "signed": payload }))
            .unwrap()
    }

    fn targets_payload() -> serde_json::Value {
        serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "version": 1
        })
    }

    /// Run `verify_role` against a root authorizing keys A and B for
    /// every role with `threshold`, on a targets file signed by `signers`.
    fn top_level_verdict(
        threshold: u64,
        signers: &[&ed25519_compact::KeyPair],
    ) -> Result<(), UpdateError> {
        let a = test_keypair();
        let b = content_keypair();
        let (a_id, a_pk) = tuf_key_id(&a);
        let (b_id, b_pk) = tuf_key_id(&b);
        let role = serde_json::json!({ "keyids": [&a_id, &b_id], "threshold": threshold });
        let root_signed = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": "2030-01-01T00:00:00Z",
            "keys": {
                &a_id: { "keytype": "ed25519", "keyval": { "public": a_pk }, "scheme": "ed25519" },
                &b_id: { "keytype": "ed25519", "keyval": { "public": b_pk }, "scheme": "ed25519" }
            },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 1
        });
        let root_raw = envelope_signed_by(&root_signed, &[&a]);
        let root = TrustedRoot::parse("root.json", root_raw).unwrap();

        let raw = envelope_signed_by(&targets_payload(), signers);
        let parsed: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&raw).unwrap();
        root.verify_role(
            "targets.json",
            &raw,
            &parsed.signatures,
            &tough::schema::RoleType::Targets,
        )
    }

    /// Run `verify_threshold` against a parent targets file whose
    /// delegation role authorizes keys A and B with `threshold`.
    fn delegation_verdict(
        threshold: u64,
        signers: &[&ed25519_compact::KeyPair],
    ) -> Result<(), UpdateError> {
        let a = test_keypair();
        let b = content_keypair();
        let (a_id, a_pk) = tuf_key_id(&a);
        let (b_id, b_pk) = tuf_key_id(&b);
        let parent_payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "delegations": {
                "keys": {
                    &a_id: { "keytype": "ed25519", "keyval": { "public": a_pk }, "scheme": "ed25519" },
                    &b_id: { "keytype": "ed25519", "keyval": { "public": b_pk }, "scheme": "ed25519" }
                },
                "roles": [{
                    "name": "runtime-x",
                    "keyids": [&a_id, &b_id],
                    "threshold": threshold,
                    "paths": ["*.raw"],
                    "terminating": true
                }]
            },
            "version": 1
        });
        let (parent, delegation_keys) = crate::tuf_keys::parse_signed::<tough::schema::Targets>(
            &envelope_signed_by(&parent_payload, &[&a]),
        )
        .unwrap();
        let delegations = parent.signed.delegations.unwrap();
        let role = &delegations.roles[0];

        let raw = envelope_signed_by(&targets_payload(), signers);
        let del: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&raw).unwrap();
        verify_threshold(
            "delegations/runtime-x.json",
            &raw,
            &del.signatures,
            &delegation_keys,
            &role.keyids,
            role.threshold,
        )
    }

    fn insufficient_message(result: Result<(), UpdateError>) -> String {
        match result {
            Err(UpdateError::SignatureVerification(_, msg)) => msg,
            other => panic!("expected SignatureVerification error, got {other:?}"),
        }
    }

    #[test]
    fn distinct_key_duplicate_signature_does_not_meet_top_level_threshold() {
        let a = test_keypair();
        let msg = insufficient_message(top_level_verdict(2, &[&a, &a]));
        assert_eq!(msg, "Insufficient valid signatures: got 1, need 2");
    }

    #[test]
    fn distinct_key_two_keys_meet_top_level_threshold() {
        let a = test_keypair();
        let b = content_keypair();
        top_level_verdict(2, &[&a, &b]).unwrap();
    }

    #[test]
    fn distinct_key_single_key_meets_top_level_threshold_of_one() {
        let a = test_keypair();
        top_level_verdict(1, &[&a]).unwrap();
    }

    #[test]
    fn distinct_key_duplicate_signature_does_not_meet_delegation_threshold() {
        let a = test_keypair();
        let msg = insufficient_message(delegation_verdict(2, &[&a, &a]));
        assert_eq!(msg, "Insufficient valid signatures: got 1, need 2");
    }

    #[test]
    fn distinct_key_two_keys_meet_delegation_threshold() {
        let a = test_keypair();
        let b = content_keypair();
        delegation_verdict(2, &[&a, &b]).unwrap();
    }

    #[test]
    fn distinct_key_single_key_meets_delegation_threshold_of_one() {
        let a = test_keypair();
        delegation_verdict(1, &[&a]).unwrap();
    }

    // ---- One public key under two key IDs ----

    /// The same public key as two key objects: the plain one and one with an
    /// extra field. A key ID hashes the whole object, so each gets its own
    /// valid ID. Returns `(plain_id, plain_obj, alias_id, alias_obj)`.
    fn aliased_key(
        kp: &ed25519_compact::KeyPair,
    ) -> (String, serde_json::Value, String, serde_json::Value) {
        let (plain_id, pk_hex) = tuf_key_id(kp);
        let plain = serde_json::json!({
            "keytype": "ed25519", "keyval": { "public": &pk_hex }, "scheme": "ed25519"
        });
        let alias = serde_json::json!({
            "keyid_hash_algorithms": ["sha256", "sha512"],
            "keytype": "ed25519", "keyval": { "public": &pk_hex }, "scheme": "ed25519"
        });
        let alias_key: tough::schema::key::Key = serde_json::from_value(alias.clone()).unwrap();
        let alias_id = hex_encode(alias_key.key_id().unwrap().as_ref());
        assert_ne!(plain_id, alias_id);
        (plain_id, plain, alias_id, alias)
    }

    /// `raw` with its first signature repeated under `alias_id`.
    fn with_signature_under(raw: &str, alias_id: &str) -> String {
        let mut env: serde_json::Value = serde_json::from_str(raw).unwrap();
        let mut copy = env["signatures"][0].clone();
        copy["keyid"] = alias_id.into();
        env["signatures"].as_array_mut().unwrap().push(copy);
        serde_json::to_string(&env).unwrap()
    }

    #[test]
    fn aliased_key_signature_does_not_meet_top_level_threshold() {
        let a = test_keypair();
        let (a_id, a_obj, alias_id, alias_obj) = aliased_key(&a);
        let role = serde_json::json!({ "keyids": [&a_id, &alias_id], "threshold": 2 });
        let root_signed = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": "2030-01-01T00:00:00Z",
            "keys": { &a_id: a_obj, &alias_id: alias_obj },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 1
        });
        let root =
            TrustedRoot::parse("root.json", envelope_signed_by(&root_signed, &[&a])).unwrap();

        let raw = with_signature_under(&envelope_signed_by(&targets_payload(), &[&a]), &alias_id);
        let parsed: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&raw).unwrap();
        let msg = insufficient_message(root.verify_role(
            "targets.json",
            &raw,
            &parsed.signatures,
            &tough::schema::RoleType::Targets,
        ));
        assert_eq!(msg, "Insufficient valid signatures: got 1, need 2");
    }

    #[test]
    fn aliased_key_signature_does_not_meet_delegation_threshold() {
        let a = test_keypair();
        let (a_id, a_obj, alias_id, alias_obj) = aliased_key(&a);
        let parent_payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "delegations": {
                "keys": { &a_id: a_obj, &alias_id: alias_obj },
                "roles": [{
                    "name": "runtime-x",
                    "keyids": [&a_id, &alias_id],
                    "threshold": 2,
                    "paths": ["*.raw"],
                    "terminating": true
                }]
            },
            "version": 1
        });
        let (parent, delegation_keys) = crate::tuf_keys::parse_signed::<tough::schema::Targets>(
            &envelope_signed_by(&parent_payload, &[&a]),
        )
        .unwrap();
        let delegations = parent.signed.delegations.unwrap();
        let role = &delegations.roles[0];

        let raw = with_signature_under(&envelope_signed_by(&targets_payload(), &[&a]), &alias_id);
        let del: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&raw).unwrap();
        let msg = insufficient_message(verify_threshold(
            "delegations/runtime-x.json",
            &raw,
            &del.signatures,
            &delegation_keys,
            &role.keyids,
            role.threshold,
        ));
        assert_eq!(msg, "Insufficient valid signatures: got 1, need 2");
    }

    #[test]
    fn test_flat_targets_no_delegation() {
        // Without a delegations block, delegated_targets should be empty
        // and processing continues using inline targets only.
        let kp = test_keypair();
        let pk_hex = hex_encode(kp.pk.as_ref());
        let key_id = sha256_hex(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{pk_hex}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );

        // Build a flat targets.json without delegations
        let payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {
                "manifest.json": {
                    "hashes": { "sha256": "aa".repeat(32) },
                    "length": 10
                }
            },
            "version": 1
        });
        let canonical = serde_json::to_string(&payload).unwrap();
        let sig = kp.sk.sign(canonical.as_bytes(), None);
        let sig_hex = hex_encode(sig.as_ref());
        let targets_json = serde_json::to_string(&serde_json::json!({
            "signatures": [{ "keyid": key_id, "sig": sig_hex }],
            "signed": payload
        }))
        .unwrap();

        let targets: tough::schema::Signed<tough::schema::Targets> =
            serde_json::from_str(&targets_json).unwrap();

        // No delegations block → no delegation walking
        assert!(targets.signed.delegations.is_none());
        assert_eq!(targets.signed.targets.len(), 1);
    }

    // ---- Streamed OS bundle: the signed targets entry is its trust root ----

    const STREAM_IMAGE_ID: &str = "8a73e347-0000-5000-8000-000000000001";

    fn stream_update(repo: &TestRepo) -> (Result<UpdateOutcome, UpdateError>, Vec<String>) {
        let (url, seen) = serve_repo(repo.files());
        let tmp = harness_base();
        let result = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            true,
            false,
            0,
            &UpdatePolicy::default(),
        );
        let paths = seen.lock().unwrap().clone();
        (result, paths)
    }

    fn staging_failure(result: Result<UpdateOutcome, UpdateError>) -> String {
        match result {
            Err(UpdateError::StagingFailed(msg)) => msg,
            other => panic!("expected StagingFailed, got {other:?}"),
        }
    }

    fn bundle_was_requested(paths: &[String]) -> bool {
        paths.iter().any(|p| p.ends_with(".raw"))
    }

    #[test]
    fn streaming_digest_a_missing_targets_entry_is_refused_before_the_bundle_is_fetched() {
        let repo = TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &"ab".repeat(32), None);

        let (result, paths) = stream_update(&repo);

        let msg = staging_failure(result);
        assert!(msg.contains(&format!("{STREAM_IMAGE_ID}.raw")), "{msg}");
        assert!(msg.contains("no signed targets entry"), "{msg}");
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
    }

    #[test]
    fn streaming_digest_a_targets_entry_that_disagrees_with_the_manifest_is_refused() {
        let signed = "cd".repeat(32);
        let manifest = "ab".repeat(32);
        let repo = TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &manifest, Some((&signed, 10)));

        let (result, paths) = stream_update(&repo);

        let msg = staging_failure(result);
        assert!(msg.contains(&signed) && msg.contains(&manifest), "{msg}");
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
    }

    #[test]
    fn streaming_digest_a_consistent_targets_entry_lets_the_bundle_be_fetched() {
        // The control for the two refusals above: with a signed entry that
        // agrees with the manifest the update goes on to fetch the bundle, with
        // no copy of it in images/ (the harness serves none, so the fetch is
        // where it stops).
        let body = b"not a real bundle";
        let sha = sha256_hex(body);
        let repo =
            TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)));

        let (result, paths) = stream_update(&repo);

        assert!(
            matches!(result, Err(UpdateError::FetchFailed(..))),
            "{result:?}"
        );
        assert!(bundle_was_requested(&paths), "not fetched: {paths:?}");
    }

    const PENDING_UPDATE_ID: &str = "11111111-2222-4333-8444-555555555555";

    /// A base dir whose marker holds `runtime_id` in `phase`, with the bundle
    /// the harness manifest names already in images/.
    fn pending_base(body: &[u8], phase: &str, runtime_id: &str) -> tempfile::TempDir {
        let tmp = harness_base();
        fs::create_dir_all(tmp.path().join(IMAGES_DIR_NAME)).unwrap();
        fs::write(
            tmp.path()
                .join(IMAGES_DIR_NAME)
                .join(format!("{STREAM_IMAGE_ID}.raw")),
            body,
        )
        .unwrap();
        fs::write(
            tmp.path().join("pending-update.json"),
            format!(
                r#"{{"os_build_id":"running","verify":null,"rollback":null,"previous_slot":"a","phase":"{phase}","runtime_id":"{runtime_id}","update_id":"{PENDING_UPDATE_ID}"}}"#
            ),
        )
        .unwrap();
        tmp
    }

    fn os_bundle_repo(body: &[u8]) -> TestRepo {
        let sha = sha256_hex(body);
        TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)))
    }

    fn update_over(
        repo: &TestRepo,
        base: &Path,
        stream: bool,
    ) -> (Result<UpdateOutcome, UpdateError>, Vec<String>) {
        let (url, seen) = serve_repo(repo.files());
        let result = perform_update(
            &url,
            base,
            None,
            None,
            stream,
            false,
            0,
            &UpdatePolicy::default(),
        );
        let paths = seen.lock().unwrap().clone();
        (result, paths)
    }

    #[test]
    fn pending_reapply_of_the_pending_runtime_is_a_no_op_that_fetches_no_os_bundle() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = pending_base(body, "activated", repo.runtime_id());
        let marker = tmp.path().join("pending-update.json");
        let before = fs::read(&marker).unwrap();

        let (result, paths) = update_over(&repo, tmp.path(), true);

        assert_eq!(result.unwrap(), UpdateOutcome::RebootRequired);
        let after = fs::read(&marker).unwrap();
        assert_eq!(after, before, "marker rewritten");
        let marker_json: serde_json::Value = serde_json::from_slice(&after).unwrap();
        assert_eq!(marker_json["update_id"], PENDING_UPDATE_ID);
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
        assert!(!tmp.path().join("runtimes").join(repo.runtime_id()).exists());
    }

    #[test]
    fn pending_reapply_still_verifies_the_metadata_chain_first() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = pending_base(body, "activated", repo.runtime_id());
        let (_, paths) = update_over(&repo, tmp.path(), true);

        assert!(
            paths.iter().any(|p| p == "/metadata/timestamp.json")
                && paths.iter().any(|p| p == "/metadata/targets.json"),
            "metadata not fetched: {paths:?}"
        );
    }

    #[test]
    fn pending_marker_in_phase_writing_does_not_short_circuit_the_same_runtime() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = pending_base(body, "writing", repo.runtime_id());

        let (result, paths) = update_over(&repo, tmp.path(), true);

        // The apply goes on to fetch the bundle (the harness serves none).
        assert!(
            matches!(result, Err(UpdateError::FetchFailed(..))),
            "{result:?}"
        );
        assert!(bundle_was_requested(&paths), "not fetched: {paths:?}");
    }

    #[test]
    fn pending_another_runtime_needing_an_os_change_is_refused_before_any_fetch() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = pending_base(body, "activated", "another-runtime");
        let marker = tmp.path().join("pending-update.json");
        let before = fs::read(&marker).unwrap();

        let (result, paths) = update_over(&repo, tmp.path(), true);

        match result {
            Err(UpdateError::RebootPending(Some(id))) => assert_eq!(id, "another-runtime"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
        assert_eq!(fs::read(&marker).unwrap(), before, "marker rewritten");
    }

    #[test]
    fn pending_another_runtime_with_a_matching_os_is_refused_too() {
        // No os_bundle in the manifest: the OS requirement is satisfied, so
        // without the pending check this would activate on the spot.
        let repo = TestRepo::new();
        let tmp = pending_base(b"unused", "activated", "another-runtime");

        let (result, _) = update_over(&repo, tmp.path(), false);

        match result {
            Err(UpdateError::RebootPending(Some(id))) => assert_eq!(id, "another-runtime"),
            other => panic!("expected RebootPending, got {other:?}"),
        }
        assert!(
            RuntimeManifest::load_active(tmp.path()).is_none(),
            "runtime activated while a reboot is pending"
        );
    }

    #[test]
    fn pending_marker_with_no_runtime_id_refuses_an_extension_only_update() {
        let repo = TestRepo::new();
        let tmp = pending_base(b"unused", "activated", "unused");
        fs::write(
            tmp.path().join("pending-update.json"),
            r#"{"os_build_id":"running","verify":null,"rollback":null,"previous_slot":"a","phase":"activated"}"#,
        )
        .unwrap();

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert!(
            matches!(result, Err(UpdateError::RebootPending(None))),
            "{result:?}"
        );
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn pending_check_does_not_apply_to_a_marker_in_the_health_trial() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = pending_base(body, "trial", "another-runtime");

        let (result, _) = update_over(&repo, tmp.path(), true);

        assert!(
            staging_failure(result).contains("health trial"),
            "trial refusal replaced"
        );
    }

    /// A base dir whose marker is in the health trial, with the bundle the
    /// manifest names already in images/ so nothing short of the trial
    /// refusal stops the run before the OS apply.
    fn trial_base(body: &[u8]) -> tempfile::TempDir {
        let tmp = harness_base();
        fs::create_dir_all(tmp.path().join(IMAGES_DIR_NAME)).unwrap();
        fs::write(
            tmp.path()
                .join(IMAGES_DIR_NAME)
                .join(format!("{STREAM_IMAGE_ID}.raw")),
            body,
        )
        .unwrap();
        fs::write(
            tmp.path().join("pending-update.json"),
            r#"{"os_build_id":"running","verify":null,"rollback":null,"previous_slot":"a","phase":"trial"}"#,
        )
        .unwrap();
        tmp
    }

    fn update_during_trial(repo: &TestRepo, base: &Path) -> (String, Vec<String>) {
        let (url, seen) = serve_repo(repo.files());
        let result = perform_update(
            &url,
            base,
            None,
            None,
            true,
            false,
            0,
            &UpdatePolicy::default(),
        );
        let paths = seen.lock().unwrap().clone();
        (staging_failure(result), paths)
    }

    #[test]
    fn trial_refusal_keeps_a_runtime_directory_that_existed_before_the_apply() {
        let body = b"not a real bundle";
        let sha = sha256_hex(body);
        let repo =
            TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)));
        let tmp = trial_base(body);
        let runtime_dir = tmp.path().join("runtimes").join(repo.runtime_id());
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::write(runtime_dir.join("keep-me"), "previous runtime").unwrap();

        let (msg, paths) = update_during_trial(&repo, tmp.path());

        assert!(msg.contains("health trial"), "{msg}");
        assert!(runtime_dir.join("keep-me").exists(), "runtime dir removed");
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
    }

    #[test]
    fn a_failed_os_apply_keeps_a_runtime_directory_that_existed_before_it() {
        let body = b"not a real bundle";
        let sha = sha256_hex(body);
        let repo =
            TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)));
        let tmp = trial_base(body);
        fs::remove_file(tmp.path().join("pending-update.json")).unwrap();
        let runtime_dir = tmp.path().join("runtimes").join(repo.runtime_id());
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::write(runtime_dir.join("keep-me"), "previous runtime").unwrap();
        let (url, _seen) = serve_repo(repo.files());

        let result = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            true,
            false,
            0,
            &UpdatePolicy::default(),
        );

        // The harness serves no bundle, so the OS apply fails at the fetch.
        assert!(
            matches!(result, Err(UpdateError::FetchFailed(..))),
            "{result:?}"
        );
        assert!(runtime_dir.join("keep-me").exists(), "runtime dir removed");
    }

    #[test]
    fn trial_refusal_comes_before_the_runtime_directory_is_created() {
        let body = b"not a real bundle";
        let sha = sha256_hex(body);
        let repo =
            TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)));
        let tmp = trial_base(body);

        let (msg, _) = update_during_trial(&repo, tmp.path());

        assert!(msg.contains("health trial"), "{msg}");
        assert!(!tmp.path().join("runtimes").join(repo.runtime_id()).exists());
    }

    #[test]
    fn streaming_digest_expectation_is_the_signed_length_and_sha256() {
        let target: tough::schema::Target = serde_json::from_value(serde_json::json!({
            "length": 4242,
            "hashes": { "sha256": "AB".repeat(32).to_lowercase() },
        }))
        .unwrap();
        let inline: Vec<(String, &tough::schema::Target)> = Vec::new();
        let delegated = vec![("x.raw".to_string(), target)];

        // The manifest's copy of the digest may differ in case.
        let manifest = r#"{ "os_bundle": {
            "image_id": "x", "sha256": "ignored", "bundle_json_sha256": "cd12"
        } }"#;
        let expectation =
            streamed_bundle_expectation("x.raw", &"AB".repeat(32), manifest, &inline, &delegated)
                .unwrap();

        assert_eq!(
            expectation,
            crate::os_update::StreamExpectation {
                sha256: "ab".repeat(32),
                length: 4242,
                bundle_json_sha256: Some("cd12".to_string()),
            }
        );
    }

    #[test]
    fn bundle_json_digest_missing_value_is_refused_before_any_fetch() {
        let target: tough::schema::Target = serde_json::from_value(serde_json::json!({
            "length": 1,
            "hashes": { "sha256": "ab".repeat(32) },
        }))
        .unwrap();
        let inline: Vec<(String, &tough::schema::Target)> = Vec::new();
        let delegated = vec![("x.raw".to_string(), target)];
        let manifest = r#"{ "os_bundle": { "image_id": "x", "sha256": "ab" } }"#;

        let err =
            streamed_bundle_expectation("x.raw", &"ab".repeat(32), manifest, &inline, &delegated)
                .unwrap_err()
                .to_string();

        assert!(err.contains("bundle_json_sha256"), "{err}");
        assert!(err.contains("stream_os_to_partition"), "{err}");
        assert!(err.contains("current avocado-cli"), "{err}");
    }

    #[test]
    fn bundle_json_digest_expectation_carries_the_manifest_value() {
        let target: tough::schema::Target = serde_json::from_value(serde_json::json!({
            "length": 1,
            "hashes": { "sha256": "ab".repeat(32) },
        }))
        .unwrap();
        let inline: Vec<(String, &tough::schema::Target)> = Vec::new();
        let delegated = vec![("x.raw".to_string(), target)];
        let manifest = r#"{ "os_bundle": {
            "image_id": "x", "sha256": "ab", "bundle_json_sha256": "cd12"
        } }"#;

        let expectation =
            streamed_bundle_expectation("x.raw", &"ab".repeat(32), manifest, &inline, &delegated)
                .unwrap();

        assert_eq!(expectation.bundle_json_sha256, Some("cd12".to_string()));
    }

    // ---- Trusted-version policy ----

    fn policy_with(versions: VersionMode) -> UpdatePolicy {
        UpdatePolicy {
            versions,
            // A fixed clock inside the fixtures' validity, so the exact warning
            // lists asserted below do not start to include expiry warnings once
            // the real date passes the fixtures' expiry.
            now: clock_inside_validity,
            ..UpdatePolicy::default()
        }
    }

    fn policy_update(
        repo: &TestRepo,
        base: &Path,
        policy: &UpdatePolicy,
    ) -> Result<UpdateOutcome, UpdateError> {
        let (url, _seen) = serve_repo(repo.files());
        perform_update(&url, base, None, None, false, false, 0, policy)
    }

    fn seed_store(base: &Path, timestamp: u64, snapshot: u64, targets: u64) -> Vec<u8> {
        let tv = crate::trusted_versions::TrustedVersions {
            timestamp: Some(timestamp),
            snapshot: Some(snapshot),
            targets: Some(targets),
            last_update_unix: Some(1),
            previous_root_sha256: None,
            root_sha256: Some(sha256_hex(
                &fs::read(base.join("metadata").join("root.json")).unwrap(),
            )),
        };
        crate::trusted_versions::save(&crate::trusted_versions::store_path(base), &tv).unwrap();
        fs::read(crate::trusted_versions::store_path(base)).unwrap()
    }

    fn loaded_store(base: &Path) -> crate::trusted_versions::TrustedVersions {
        match crate::trusted_versions::load(&crate::trusted_versions::store_path(base)) {
            crate::trusted_versions::Loaded::Present(v) => v,
            other => panic!("expected a readable store, got {other:?}"),
        }
    }

    #[test]
    fn policy_versions_enforce_rejects_lower_timestamp_and_leaves_runtime_inactive() {
        let tmp = harness_base();
        seed_store(tmp.path(), 5, 1, 1);
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 3);

        let err = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce)).unwrap_err();

        match err {
            UpdateError::MetadataError(msg) => {
                assert!(msg.contains("timestamp.json"), "{msg}");
                assert!(msg.contains('3') && msg.contains('5'), "{msg}");
            }
            other => panic!("expected MetadataError, got {other:?}"),
        }
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn policy_versions_enforce_rejects_lower_snapshot_and_targets() {
        for role in ["snapshot", "targets"] {
            let tmp = harness_base();
            match role {
                "snapshot" => seed_store(tmp.path(), 1, 5, 1),
                _ => seed_store(tmp.path(), 1, 1, 5),
            };
            let mut repo = TestRepo::new();
            repo.set_role_version(role, 3);

            let err =
                policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce)).unwrap_err();

            match err {
                UpdateError::MetadataError(msg) => {
                    assert!(msg.contains(&format!("{role}.json")), "{msg}");
                }
                other => panic!("expected MetadataError, got {other:?}"),
            }
        }
    }

    #[test]
    fn policy_versions_warn_proceeds_and_names_file_and_both_versions() {
        let tmp = harness_base();
        seed_store(tmp.path(), 5, 1, 1);
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 3);
        let _ = take_warnings();

        let outcome = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Warn)).unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        assert_eq!(
            take_warnings(),
            ["WARNING: timestamp.json version 3 is older than the trusted version 5"]
        );
    }

    #[test]
    fn policy_versions_warn_keeps_the_highest_stored_version() {
        let tmp = harness_base();
        seed_store(tmp.path(), 5, 4, 6);
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 3);
        let _ = take_warnings();

        let outcome = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Warn)).unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        let stored = loaded_store(tmp.path());
        // No role's baseline may drop to the older numbers the repository carried.
        assert_eq!(stored.timestamp, Some(5));
        assert_eq!(stored.snapshot, Some(4));
        assert_eq!(stored.targets, Some(6));
        let _ = take_warnings();

        // A second pass of the same older repository still reports the rollback
        // under enforce, because the baseline was kept.
        let err = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce)).unwrap_err();
        match err {
            UpdateError::MetadataError(msg) => assert!(msg.contains("timestamp.json"), "{msg}"),
            other => panic!("expected MetadataError, got {other:?}"),
        }
    }

    #[test]
    fn policy_versions_equal_version_is_accepted_silently() {
        let tmp = harness_base();
        seed_store(tmp.path(), 1, 1, 1);
        let _ = take_warnings();

        let outcome = policy_update(
            &TestRepo::new(),
            tmp.path(),
            &policy_with(VersionMode::Enforce),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        assert!(take_warnings().is_empty());
    }

    #[test]
    fn policy_versions_a_rotated_root_starts_a_new_baseline_and_enforce_does_not_refuse() {
        let tmp = harness_base();
        seed_store(tmp.path(), 5, 1, 1);
        // The store was recorded under a different root.json.
        let mut recorded = loaded_store(tmp.path());
        recorded.root_sha256 = Some("0".repeat(64));
        crate::trusted_versions::save(&crate::trusted_versions::store_path(tmp.path()), &recorded)
            .unwrap();
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 3);
        let _ = take_warnings();

        let outcome = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce)).unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        assert!(take_warnings().is_empty());
        let stored = loaded_store(tmp.path());
        assert_eq!(stored.timestamp, Some(3));
        assert_eq!(
            stored.root_sha256,
            Some(sha256_hex(
                &fs::read(tmp.path().join("metadata").join("root.json")).unwrap()
            ))
        );
    }

    #[test]
    fn policy_versions_an_unchanged_root_keeps_enforcing() {
        let tmp = harness_base();
        seed_store(tmp.path(), 5, 1, 1);
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 3);

        let result = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce));

        assert!(
            matches!(&result, Err(UpdateError::MetadataError(m)) if m.contains("refusing a rollback")),
            "{result:?}"
        );
    }

    #[test]
    fn policy_versions_no_store_seeds_store_after_success() {
        let tmp = harness_base();
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 7);
        repo.set_role_version("snapshot", 8);
        repo.set_role_version("targets", 9);
        let _ = take_warnings();

        policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce)).unwrap();

        let stored = loaded_store(tmp.path());
        assert_eq!(
            (stored.timestamp, stored.snapshot, stored.targets),
            (Some(7), Some(8), Some(9))
        );
        assert!(stored.last_update_unix.is_some_and(|t| t > 0));
        assert!(take_warnings().is_empty());
    }

    #[test]
    fn policy_versions_already_current_outcome_still_records_versions() {
        let tmp = harness_base();
        let mut repo = TestRepo::new();
        policy_update(&repo, tmp.path(), &UpdatePolicy::default()).unwrap();
        repo.set_role_version("timestamp", 4);

        let outcome = policy_update(&repo, tmp.path(), &UpdatePolicy::default()).unwrap();

        assert_eq!(outcome, UpdateOutcome::AlreadyCurrent);
        assert_eq!(loaded_store(tmp.path()).timestamp, Some(4));
    }

    #[test]
    fn policy_versions_failed_update_leaves_store_byte_identical() {
        let tmp = harness_base();
        let before = seed_store(tmp.path(), 1, 1, 1);
        let mut repo = TestRepo::new();
        repo.set_role_version("timestamp", 9);
        repo.tamper("targets/manifest.json", |mut b| {
            b.push(b' ');
            b
        });

        let result = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce));

        // The failure must come from the tampered manifest, after the versions
        // passed: a refusal for any other reason would also leave the store alone.
        match result {
            Err(UpdateError::HashMismatch { .. }) | Err(UpdateError::LengthMismatch { .. }) => {}
            other => panic!("expected the tampered manifest to be refused, got {other:?}"),
        }
        let after = fs::read(crate::trusted_versions::store_path(tmp.path())).unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn policy_versions_rejected_rollback_leaves_store_byte_identical() {
        let tmp = harness_base();
        // Only the snapshot's baseline is above what the repository carries, so
        // the snapshot is the role that must be refused.
        let before = seed_store(tmp.path(), 1, 5, 1);
        let mut repo = TestRepo::new();
        repo.set_role_version("snapshot", 2);

        let result = policy_update(&repo, tmp.path(), &policy_with(VersionMode::Enforce));

        // Pin the cause: any other early refusal would also leave the store alone.
        match result {
            Err(UpdateError::MetadataError(msg)) => {
                assert!(msg.contains("snapshot.json"), "{msg}");
                assert!(msg.contains('2') && msg.contains('5'), "{msg}");
            }
            other => panic!("expected the rollback to be refused, got {other:?}"),
        }
        let after = fs::read(crate::trusted_versions::store_path(tmp.path())).unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn policy_versions_corrupt_store_proceeds_warns_and_is_rewritten_as_json() {
        let tmp = harness_base();
        let path = crate::trusted_versions::store_path(tmp.path());
        fs::write(&path, "not json at all").unwrap();
        let _ = take_warnings();

        let outcome = policy_update(
            &TestRepo::new(),
            tmp.path(),
            &policy_with(VersionMode::Enforce),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("trusted-versions.json"),
            "{warnings:?}"
        );
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["timestamp"], 1);
    }

    #[test]
    fn policy_versions_unwritable_store_dir_warns_and_update_still_succeeds() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = harness_base();
        let meta = tmp.path().join("metadata");
        fs::set_permissions(&meta, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(meta.join("probe"), b"").is_ok() {
            // Running as root: permissions do not bind, so the case cannot be built.
            fs::set_permissions(&meta, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let _ = take_warnings();

        let result = policy_update(
            &TestRepo::new(),
            tmp.path(),
            &policy_with(VersionMode::Enforce),
        );
        fs::set_permissions(&meta, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("trusted-versions.json"),
            "{warnings:?}"
        );
    }

    // ---- Expiry policy ----

    /// 2026-01-01T01:00:00Z, one hour after `EXPIRED`.
    fn clock_inside_validity() -> u64 {
        1_767_229_200
    }

    fn clock_at_epoch() -> u64 {
        0
    }

    /// 2001-09-09, before `ROOT_MTIME`.
    fn clock_before_root_mtime() -> u64 {
        1_000_000_000
    }

    const EXPIRED: &str = "2026-01-01T00:00:00Z";
    /// 2023-11-14: before `clock_inside_validity`, after `clock_before_root_mtime`.
    const ROOT_MTIME: u64 = 1_700_000_000;

    fn expiry_policy(mode: ExpiryMode, now: fn() -> u64) -> UpdatePolicy {
        UpdatePolicy {
            expiry: mode,
            now,
            ..UpdatePolicy::default()
        }
    }

    fn set_root_mtime(base: &Path, secs: u64) {
        File::options()
            .write(true)
            .open(base.join("metadata").join("root.json"))
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// A base whose local root.json was modified at a fixed, old time, so a
    /// test's clock does not depend on when the test runs.
    fn expiry_base() -> tempfile::TempDir {
        let tmp = harness_base();
        set_root_mtime(tmp.path(), ROOT_MTIME);
        tmp
    }

    fn expire_local_root(base: &Path) {
        let path = base.join("metadata").join("root.json");
        let mut root: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        root["signed"]["expires"] = EXPIRED.into();
        fs::write(&path, serde_json::to_string_pretty(&root).unwrap()).unwrap();
        set_root_mtime(base, ROOT_MTIME);
    }

    fn expire_file(repo: &mut TestRepo, base: &Path, file: &str) {
        match file {
            "timestamp.json" => repo.set_role_expires("timestamp", EXPIRED),
            "snapshot.json" => repo.set_role_expires("snapshot", EXPIRED),
            "targets.json" => repo.set_role_expires("targets", EXPIRED),
            "delegation" => repo.set_delegation_expires(EXPIRED),
            "root.json" => expire_local_root(base),
            other => panic!("unknown file {other}"),
        }
    }

    #[test]
    fn policy_expiry_enforce_timestamp_rejects_an_expired_timestamp() {
        let tmp = expiry_base();
        let mut repo = TestRepo::new();
        repo.set_role_expires("timestamp", EXPIRED);

        let err = policy_update(
            &repo,
            tmp.path(),
            &expiry_policy(ExpiryMode::EnforceTimestamp, clock_inside_validity),
        )
        .unwrap_err();

        match err {
            UpdateError::MetadataError(msg) => {
                assert!(msg.contains("timestamp.json"), "{msg}");
                assert!(msg.contains("2026-01-01T00:00:00"), "{msg}");
            }
            other => panic!("expected MetadataError, got {other:?}"),
        }
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn policy_expiry_warn_proceeds_and_names_the_expired_timestamp_and_its_time() {
        let tmp = expiry_base();
        let mut repo = TestRepo::new();
        repo.set_role_expires("timestamp", EXPIRED);
        let _ = take_warnings();

        let outcome = policy_update(
            &repo,
            tmp.path(),
            &expiry_policy(ExpiryMode::Warn, clock_inside_validity),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("timestamp.json"), "{warnings:?}");
        assert!(warnings[0].contains("2026-01-01T00:00:00"), "{warnings:?}");
    }

    #[test]
    fn policy_expiry_off_prints_nothing_for_any_expired_file() {
        let tmp = expiry_base();
        let mut repo = TestRepo::new();
        for file in [
            "timestamp.json",
            "snapshot.json",
            "targets.json",
            "delegation",
            "root.json",
        ] {
            expire_file(&mut repo, tmp.path(), file);
        }
        let _ = take_warnings();

        let outcome = policy_update(
            &repo,
            tmp.path(),
            &expiry_policy(ExpiryMode::Off, clock_inside_validity),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        assert!(take_warnings().is_empty());
    }

    #[test]
    fn policy_expiry_enforce_timestamp_only_warns_for_every_other_expired_file() {
        for (file, named) in [
            ("snapshot.json", "snapshot.json"),
            ("targets.json", "targets.json"),
            ("delegation", "delegations/"),
            ("root.json", "root.json"),
        ] {
            let tmp = expiry_base();
            let mut repo = TestRepo::new();
            expire_file(&mut repo, tmp.path(), file);
            let _ = take_warnings();

            let outcome = policy_update(
                &repo,
                tmp.path(),
                &expiry_policy(ExpiryMode::EnforceTimestamp, clock_inside_validity),
            )
            .unwrap_or_else(|e| panic!("{file} must not refuse the update: {e}"));

            assert_eq!(outcome, UpdateOutcome::Activated, "{file}");
            let warnings = take_warnings();
            assert_eq!(warnings.len(), 1, "{file}: {warnings:?}");
            assert!(warnings[0].contains(named), "{file}: {warnings:?}");
            assert!(
                warnings[0].contains("2026-01-01T00:00:00"),
                "{file}: {warnings:?}"
            );
        }
    }

    #[test]
    fn policy_expiry_enforce_timestamp_skips_the_check_when_the_clock_is_behind_the_store() {
        // Only the store may trigger the guard here: the root's mtime is older
        // than the clock, and the clock is earlier than the stored update time.
        fn clock_between_root_and_store() -> u64 {
            1_600_000_000
        }
        let tmp = harness_base();
        set_root_mtime(tmp.path(), 1_000);
        let tv = crate::trusted_versions::TrustedVersions {
            last_update_unix: Some(1_700_000_000),
            ..Default::default()
        };
        crate::trusted_versions::save(&crate::trusted_versions::store_path(tmp.path()), &tv)
            .unwrap();
        let mut repo = TestRepo::new();
        repo.set_role_expires("timestamp", EXPIRED);
        let _ = take_warnings();

        let outcome = policy_update(
            &repo,
            tmp.path(),
            &expiry_policy(ExpiryMode::EnforceTimestamp, clock_between_root_and_store),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("clock is behind"), "{warnings:?}");
        assert!(warnings[0].contains("not checked"), "{warnings:?}");
    }

    #[test]
    fn policy_expiry_enforce_timestamp_skips_the_check_when_the_clock_is_behind_the_root_mtime() {
        let tmp = expiry_base();
        let mut repo = TestRepo::new();
        repo.set_role_expires("timestamp", EXPIRED);
        let _ = take_warnings();

        let outcome = policy_update(
            &repo,
            tmp.path(),
            &expiry_policy(ExpiryMode::EnforceTimestamp, clock_before_root_mtime),
        )
        .unwrap();

        assert_eq!(outcome, UpdateOutcome::Activated);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("clock is behind"), "{warnings:?}");
    }

    #[test]
    fn policy_expiry_warn_and_off_never_print_the_clock_warning() {
        for mode in [ExpiryMode::Warn, ExpiryMode::Off] {
            let tmp = expiry_base();
            let _ = take_warnings();

            policy_update(
                &TestRepo::new(),
                tmp.path(),
                &expiry_policy(mode, clock_at_epoch),
            )
            .unwrap();

            assert!(take_warnings().is_empty(), "{mode:?}");
        }
    }

    // ---- Interop fixture: the real output of avocado-cli's publisher ----

    const INTEROP_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/update-interop");

    /// The fixture's generation time plus one day (see its README), inside the
    /// validity of every role. Read from the committed file, so regenerating
    /// the fixture moves the clock with it.
    fn interop_clock() -> u64 {
        fs::read_to_string(Path::new(INTEROP_DIR).join("clock.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// Eight days after `interop_clock`, past the timestamp's expiry.
    fn interop_clock_eight_days_later() -> u64 {
        interop_clock() + 8 * 86_400
    }

    fn collect_fixture(
        dir: &Path,
        prefix: &str,
        out: &mut std::collections::HashMap<String, Vec<u8>>,
    ) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let key = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if entry.file_type().unwrap().is_dir() {
                collect_fixture(&entry.path(), &key, out);
            } else {
                out.insert(key, fs::read(entry.path()).unwrap());
            }
        }
    }

    /// The fixture as served files: everything except the trust anchor and the
    /// README-documented clock and notes.
    fn interop_files() -> std::collections::HashMap<String, Vec<u8>> {
        let mut files = std::collections::HashMap::new();
        collect_fixture(Path::new(INTEROP_DIR), "", &mut files);
        for local in ["root.json", "clock.txt", "README.md"] {
            files.remove(local);
        }
        files
    }

    /// A base holding the fixture's root.json, with its mtime set far before
    /// the fixture clock so the clock-behind guard does not skip the expiry
    /// check.
    fn interop_base() -> tempfile::TempDir {
        let tmp = tempfile::TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("metadata")).unwrap();
        fs::copy(
            Path::new(INTEROP_DIR).join("root.json"),
            tmp.path().join("metadata").join("root.json"),
        )
        .unwrap();
        set_root_mtime(tmp.path(), ROOT_MTIME);
        tmp
    }

    fn interop_update(
        files: std::collections::HashMap<String, Vec<u8>>,
        base: &Path,
        policy: &UpdatePolicy,
    ) -> Result<UpdateOutcome, UpdateError> {
        let (url, _seen) = serve_repo(files);
        perform_update(&url, base, None, None, false, false, 0, policy)
    }

    fn interop_message(result: Result<UpdateOutcome, UpdateError>) -> String {
        match result {
            Err(UpdateError::MetadataError(msg)) => msg,
            other => panic!("expected MetadataError, got {other:?}"),
        }
    }

    #[test]
    fn interop_fixture_avocado_cli_output_is_accepted_and_activated() {
        let tmp = interop_base();

        let outcome = interop_update(
            interop_files(),
            tmp.path(),
            &UpdatePolicy {
                versions: VersionMode::Enforce,
                ..expiry_policy(ExpiryMode::EnforceTimestamp, interop_clock)
            },
        );

        assert_eq!(outcome.unwrap(), UpdateOutcome::Activated);
        let active = RuntimeManifest::load_active(tmp.path()).unwrap();
        assert_eq!(active.id, "2f0f6a1e-6e2a-4c0e-9b86-1d8a3c5e7a10");
        assert!(tmp.path().join("runtimes").join(&active.id).is_dir());
    }

    #[test]
    fn interop_fixture_one_changed_byte_of_targets_json_is_refused() {
        let tmp = interop_base();
        let mut files = interop_files();
        files
            .get_mut("metadata/targets.json")
            .unwrap()
            .extend_from_slice(b" ");

        let msg = interop_message(interop_update(
            files,
            tmp.path(),
            &expiry_policy(ExpiryMode::EnforceTimestamp, interop_clock),
        ));

        // The link check, not a signature or parse failure, must be what refuses it.
        assert!(
            msg.contains("targets.json does not match its entry in snapshot.json"),
            "{msg}"
        );
        assert!(msg.contains("retry"), "{msg}");
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn interop_fixture_is_refused_by_enforce_timestamp_eight_days_after_generation() {
        let tmp = interop_base();

        let msg = interop_message(interop_update(
            interop_files(),
            tmp.path(),
            &expiry_policy(ExpiryMode::EnforceTimestamp, interop_clock_eight_days_later),
        ));

        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    #[test]
    fn interop_fixture_is_refused_by_enforce_versions_against_a_higher_trusted_timestamp() {
        let tmp = interop_base();
        let fixture_timestamp = serde_json::from_slice::<serde_json::Value>(
            &interop_files()["metadata/timestamp.json"],
        )
        .unwrap()["signed"]["version"]
            .as_u64()
            .unwrap();
        seed_store(tmp.path(), fixture_timestamp + 1, 1, 1);

        let msg = interop_message(interop_update(
            interop_files(),
            tmp.path(),
            &UpdatePolicy {
                versions: VersionMode::Enforce,
                ..expiry_policy(ExpiryMode::Off, interop_clock)
            },
        ));

        assert!(msg.contains("timestamp.json"), "{msg}");
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
    }

    // ---- Write-integrity option ----

    #[test]
    fn apply_options_from_config_verifies_by_default() {
        assert!(apply_options(&Config::default()).verify_written);
    }

    #[test]
    fn apply_options_from_config_follows_verify_written_false() {
        let mut config = Config::default();
        config.avocado.update.verify_written = false;
        assert!(!apply_options(&config).verify_written);
    }

    /// Run an update whose OS bundle is not a real bundle, so the OS apply is
    /// reached and fails, with `verify_written` off. Returns what the apply
    /// was given.
    fn apply_options_reaching_the_os_apply(stream: bool) -> crate::os_update::ApplyOptions {
        let body = b"not a real bundle";
        let sha = sha256_hex(body);
        let repo =
            TestRepo::new().with_os_bundle(STREAM_IMAGE_ID, &sha, Some((&sha, body.len() as u64)));
        let mut files = repo.files();
        files.insert(format!("targets/{STREAM_IMAGE_ID}.raw"), body.to_vec());
        let (url, _seen) = serve_repo(files);
        let tmp = harness_base();
        let mut config = Config::default();
        config.avocado.update.verify_written = false;

        let result = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            stream,
            false,
            0,
            &UpdatePolicy::from_config(&config),
        );

        assert!(result.is_err(), "{result:?}");
        crate::os_update::last_apply_options().expect("the OS apply was not reached")
    }

    #[test]
    fn verify_written_false_reaches_the_staged_os_apply() {
        assert!(!apply_options_reaching_the_os_apply(false).verify_written);
    }

    #[test]
    fn verify_written_false_reaches_the_streamed_os_apply() {
        assert!(!apply_options_reaching_the_os_apply(true).verify_written);
    }

    #[test]
    fn apply_options_from_config_reaches_the_update_policy() {
        let mut config = Config::default();
        assert!(UpdatePolicy::from_config(&config).verify_written);
        config.avocado.update.verify_written = false;
        assert!(!UpdatePolicy::from_config(&config).verify_written);
    }

    // ---- Keytype agility ----

    /// A key entry of a type this build does not know, as a future hybrid
    /// signer might publish it, under an arbitrary key ID.
    fn unknown_keytype_entry() -> (String, serde_json::Value) {
        (
            "ab".repeat(32),
            serde_json::json!({
                "keytype": "ed25519+ml-dsa-65",
                "scheme": "ed25519+ml-dsa-65",
                "keyval": { "public": "00".repeat(1984) }
            }),
        )
    }

    /// A root whose every role authorizes the ed25519 test key and a key of an
    /// unknown type, with `threshold`.
    fn root_with_unknown_keytype(threshold: u64) -> String {
        let a = test_keypair();
        let (a_id, a_pk) = tuf_key_id(&a);
        let (u_id, u_obj) = unknown_keytype_entry();
        let role = serde_json::json!({ "keyids": [&a_id, &u_id], "threshold": threshold });
        let payload = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": "2030-01-01T00:00:00Z",
            "keys": {
                &a_id: { "keytype": "ed25519", "keyval": { "public": a_pk }, "scheme": "ed25519" },
                &u_id: u_obj
            },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 1
        });
        envelope_signed_by(&payload, &[&a])
    }

    /// `raw` with an extra signature, which nothing here can check, under the
    /// unknown-type key's ID.
    fn with_unknown_keytype_signature(raw: &str) -> String {
        let mut env: serde_json::Value = serde_json::from_str(raw).unwrap();
        env["signatures"].as_array_mut().unwrap().push(
            serde_json::json!({ "keyid": unknown_keytype_entry().0, "sig": "cd".repeat(64) }),
        );
        serde_json::to_string(&env).unwrap()
    }

    #[test]
    fn unknown_keytype_root_does_not_parse_as_plain_tough_metadata() {
        // What the verifier did before keys became data: one key of a new
        // type made the whole root unreadable.
        let raw = root_with_unknown_keytype(1);
        assert!(serde_json::from_str::<tough::schema::Signed<tough::schema::Root>>(&raw).is_err());
    }

    #[test]
    fn unknown_keytype_in_root_is_ignored_when_threshold_is_met() {
        let root = TrustedRoot::parse("root.json", root_with_unknown_keytype(1)).unwrap();
        assert_eq!(root.keys.usable_count(), 1);
        assert_eq!(
            root.keys.ignored(),
            &[crate::tuf_keys::IgnoredKey {
                key_id: unknown_keytype_entry().0,
                keytype: "ed25519+ml-dsa-65".to_string(),
                reason: "keytype not supported by this version",
            }]
        );

        let raw = with_unknown_keytype_signature(&envelope_signed_by(
            &targets_payload(),
            &[&test_keypair()],
        ));
        let parsed: tough::schema::Signed<tough::schema::Targets> =
            parse_metadata("t", &raw).unwrap();
        root.verify_role(
            "targets.json",
            &raw,
            &parsed.signatures,
            &tough::schema::RoleType::Targets,
        )
        .unwrap();
    }

    #[test]
    fn unknown_keytype_counts_nothing_toward_a_threshold() {
        let root = TrustedRoot::parse("root.json", root_with_unknown_keytype(2)).unwrap();
        let raw = with_unknown_keytype_signature(&envelope_signed_by(
            &targets_payload(),
            &[&test_keypair()],
        ));
        let parsed: tough::schema::Signed<tough::schema::Targets> =
            parse_metadata("t", &raw).unwrap();
        let msg = insufficient_message(root.verify_role(
            "targets.json",
            &raw,
            &parsed.signatures,
            &tough::schema::RoleType::Targets,
        ));
        assert_eq!(
            msg,
            "Insufficient valid signatures: got 1, need 2 \
             (1 authorized key(s) of a type this device cannot verify)"
        );
    }

    #[test]
    fn unknown_keytype_in_delegation_keys_is_ignored_when_threshold_is_met() {
        let a = test_keypair();
        let (a_id, a_pk) = tuf_key_id(&a);
        let (u_id, u_obj) = unknown_keytype_entry();
        let parent_payload = serde_json::json!({
            "_type": "targets",
            "expires": "2030-01-01T00:00:00Z",
            "spec_version": "1.0.0",
            "targets": {},
            "delegations": {
                "keys": {
                    &a_id: { "keytype": "ed25519", "keyval": { "public": a_pk }, "scheme": "ed25519" },
                    &u_id: u_obj
                },
                "roles": [{
                    "name": "runtime-x",
                    "keyids": [&a_id, &u_id],
                    "threshold": 1,
                    "paths": ["*.raw"],
                    "terminating": true
                }]
            },
            "version": 1
        });
        let (parent, delegation_keys) = parse_metadata_with_keys::<tough::schema::Targets>(
            "targets.json",
            &envelope_signed_by(&parent_payload, &[&a]),
        )
        .unwrap();
        assert_eq!(delegation_keys.ignored().len(), 1);
        let delegations = parent.signed.delegations.unwrap();
        let role = &delegations.roles[0];

        let raw = with_unknown_keytype_signature(&envelope_signed_by(&targets_payload(), &[&a]));
        let del: tough::schema::Signed<tough::schema::Targets> = parse_metadata("d", &raw).unwrap();
        verify_threshold(
            "delegations/runtime-x.json",
            &raw,
            &del.signatures,
            &delegation_keys,
            &role.keyids,
            role.threshold,
        )
        .unwrap();
    }

    #[test]
    fn unknown_keytype_in_the_local_root_still_updates() {
        let repo = TestRepo::new();
        let (url, _seen) = serve_repo(repo.files());
        let tmp = harness_base();
        fs::write(
            tmp.path().join("metadata").join("root.json"),
            root_with_unknown_keytype(1),
        )
        .unwrap();

        perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        )
        .unwrap();
    }

    // ---- Root rotation (TUF 5.3) ----

    fn seeded_keypair(seed: u8) -> ed25519_compact::KeyPair {
        ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::from([seed; 32]))
    }

    /// A root at `version` whose root role is `root_keys` with
    /// `root_threshold`, whose timestamp role is `timestamp_key`, and whose
    /// snapshot and targets roles stay on the harness key, signed by `signers`.
    fn rotated_root(
        version: u64,
        root_keys: &[&ed25519_compact::KeyPair],
        root_threshold: u64,
        timestamp_key: &ed25519_compact::KeyPair,
        expires: &str,
        signers: &[&ed25519_compact::KeyPair],
    ) -> String {
        let mut keys = serde_json::Map::new();
        let mut add = |kp: &ed25519_compact::KeyPair| {
            let (id, pk) = tuf_key_id(kp);
            keys.insert(
                id.clone(),
                serde_json::json!({ "keytype": "ed25519", "keyval": { "public": pk }, "scheme": "ed25519" }),
            );
            id
        };
        let root_ids: Vec<String> = root_keys.iter().map(|kp| add(kp)).collect();
        let harness_id = add(&test_keypair());
        let timestamp_id = add(timestamp_key);
        let payload = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": expires,
            "keys": keys,
            "roles": {
                "root": { "keyids": root_ids, "threshold": root_threshold },
                "snapshot": { "keyids": [&harness_id], "threshold": 1 },
                "targets": { "keyids": [&harness_id], "threshold": 1 },
                "timestamp": { "keyids": [timestamp_id], "threshold": 1 }
            },
            "spec_version": "1.0.0",
            "version": version
        });
        envelope_signed_by(&payload, signers)
    }

    const FUTURE: &str = "2030-01-01T00:00:00Z";

    /// Update from the harness repository with `roots` (version, bytes)
    /// published as `metadata/<version>.root.json`, starting from `local_root`
    /// (the harness root when `None`).
    fn update_with_roots(
        local_root: Option<&str>,
        roots: &[(u64, &str)],
        policy: &UpdatePolicy,
    ) -> (Result<UpdateOutcome, UpdateError>, tempfile::TempDir) {
        let mut files = TestRepo::new().files();
        for (version, raw) in roots {
            files.insert(
                format!("metadata/{version}.root.json"),
                raw.as_bytes().to_vec(),
            );
        }
        let (url, _seen) = serve_repo(files);
        let tmp = harness_base();
        if let Some(raw) = local_root {
            fs::write(tmp.path().join("metadata").join("root.json"), raw).unwrap();
        }
        let result = perform_update(&url, tmp.path(), None, None, false, false, 0, policy);
        (result, tmp)
    }

    fn local_root(tmp: &tempfile::TempDir) -> String {
        fs::read_to_string(tmp.path().join("metadata").join("root.json")).unwrap()
    }

    #[test]
    fn root_walk_follows_each_rotation_and_stores_the_newest_root() {
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let k3 = seeded_keypair(3);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1, &k2]);
        let v3 = rotated_root(3, &[&k3], 1, &k1, FUTURE, &[&k2, &k3]);

        let (result, tmp) =
            update_with_roots(None, &[(2, &v2), (3, &v3)], &UpdatePolicy::default());

        result.unwrap();
        assert_eq!(local_root(&tmp), v3);
        let store = crate::trusted_versions::store_path(tmp.path());
        let crate::trusted_versions::Loaded::Present(recorded) =
            crate::trusted_versions::load(&store)
        else {
            panic!("no trusted-version store written");
        };
        assert_eq!(recorded.root_sha256, Some(sha256_hex(v3.as_bytes())));
    }

    /// Assert the update went ahead on the root it started from, kept
    /// `expected_root` on disk, and warned with `warning`.
    fn assert_stayed_on_root(
        result: Result<UpdateOutcome, UpdateError>,
        tmp: &tempfile::TempDir,
        expected_root: &str,
        warning: &str,
    ) {
        result.unwrap();
        assert_eq!(local_root(tmp), expected_root);
        let warnings = take_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("staying on root version 1") && w.contains(warning)),
            "{warnings:?}"
        );
    }

    #[test]
    fn root_walk_skips_a_root_the_previous_root_did_not_sign() {
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &test_keypair(), FUTURE, &[&k2]);
        take_warnings();

        let (result, tmp) = update_with_roots(None, &[(2, &v2)], &UpdatePolicy::default());

        assert_stayed_on_root(
            result,
            &tmp,
            &make_test_root_json().0,
            "2.root.json: Insufficient valid signatures: got 0, need 1 from the trusted root",
        );
    }

    #[test]
    fn root_walk_skips_a_root_its_own_keys_did_not_sign() {
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1]);
        take_warnings();

        let (result, tmp) = update_with_roots(None, &[(2, &v2)], &UpdatePolicy::default());

        assert_stayed_on_root(
            result,
            &tmp,
            &make_test_root_json().0,
            "from its own root keys",
        );
    }

    #[test]
    fn root_walk_skips_a_root_that_skips_a_version() {
        let k1 = test_keypair();
        let v3_as_2 = rotated_root(3, &[&k1], 1, &k1, FUTURE, &[&k1]);
        take_warnings();

        let (result, tmp) = update_with_roots(None, &[(2, &v3_as_2)], &UpdatePolicy::default());

        assert_stayed_on_root(result, &tmp, &make_test_root_json().0, "not version 2");
    }

    #[test]
    fn root_walk_honours_a_root_threshold_above_one() {
        let a = seeded_keypair(10);
        let b = seeded_keypair(11);
        let ts = test_keypair();
        let local = rotated_root(1, &[&a, &b], 2, &ts, FUTURE, &[&a, &b]);
        let c = seeded_keypair(12);
        let only_a = rotated_root(2, &[&c], 1, &ts, FUTURE, &[&a, &c]);
        let a_and_b = rotated_root(2, &[&c], 1, &ts, FUTURE, &[&a, &b, &c]);
        take_warnings();

        let (refused, tmp) =
            update_with_roots(Some(&local), &[(2, &only_a)], &UpdatePolicy::default());
        assert_stayed_on_root(
            refused,
            &tmp,
            &local,
            "Insufficient valid signatures: got 1, need 2 from the trusted root",
        );

        let (accepted, tmp) =
            update_with_roots(Some(&local), &[(2, &a_and_b)], &UpdatePolicy::default());
        accepted.unwrap();
        assert_eq!(local_root(&tmp), a_and_b);
    }

    /// Serve the harness repository, answering `2.root.json` with `status`
    /// and an empty body.
    fn update_with_root_status(status: &'static str) -> Result<UpdateOutcome, UpdateError> {
        let (url, _seen) = serve_repo_with_status(
            TestRepo::new().files(),
            std::collections::HashMap::from([("metadata/2.root.json".to_string(), status)]),
        );
        let tmp = harness_base();
        let result = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        );
        assert_eq!(local_root(&tmp), make_test_root_json().0);
        result
    }

    #[test]
    fn root_walk_reads_403_and_410_as_no_newer_root() {
        // CloudFront in front of S3 answers 403 for a key that does not exist.
        for status in ["403 Forbidden", "410 Gone"] {
            take_warnings();
            update_with_root_status(status).unwrap();
            assert!(take_warnings().is_empty(), "{status}");
        }
    }

    #[test]
    fn root_walk_server_error_keeps_the_root_and_still_updates() {
        take_warnings();
        update_with_root_status("500 Internal Server Error").unwrap();
        let warnings = take_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("staying on root version 1") && w.contains("500")),
            "{warnings:?}"
        );
    }

    #[test]
    fn root_walk_keeps_root_json_mtime() {
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1, &k2]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/2.root.json".to_string(), v2.clone().into_bytes());
        let (url, _seen) = serve_repo(files);
        let tmp = harness_base();
        set_root_mtime(tmp.path(), 1_700_000_000);

        perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        )
        .unwrap();

        assert_eq!(local_root(&tmp), v2);
        let mtime = fs::metadata(tmp.path().join("metadata").join("root.json"))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(mtime, 1_700_000_000);
    }

    #[test]
    fn root_walk_that_keeps_timestamp_and_snapshot_keys_keeps_the_rollback_floor() {
        // The store says timestamp version 5 was accepted under root v1. The
        // repository serves version 1. Rotating only the root key must not
        // reset that floor.
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1, &k2]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/2.root.json".to_string(), v2.into_bytes());
        let (url, _seen) = serve_repo(files);
        let tmp = harness_base();
        crate::trusted_versions::save(
            &crate::trusted_versions::store_path(tmp.path()),
            &crate::trusted_versions::TrustedVersions {
                timestamp: Some(5),
                snapshot: Some(1),
                targets: Some(1),
                last_update_unix: None,
                previous_root_sha256: None,
                root_sha256: Some(sha256_hex(make_test_root_json().0.as_bytes())),
            },
        )
        .unwrap();

        let err = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &policy_with(VersionMode::Enforce),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("older than the trusted version 5"),
            "{err}"
        );
    }

    /// A trusted-version store bound to the harness root, holding
    /// timestamp version `timestamp`.
    fn store_under_harness_root(tmp: &tempfile::TempDir, timestamp: u64) {
        crate::trusted_versions::save(
            &crate::trusted_versions::store_path(tmp.path()),
            &crate::trusted_versions::TrustedVersions {
                timestamp: Some(timestamp),
                snapshot: Some(1),
                targets: Some(1),
                last_update_unix: None,
                previous_root_sha256: None,
                root_sha256: Some(sha256_hex(make_test_root_json().0.as_bytes())),
            },
        )
        .unwrap();
    }

    fn stored_versions(tmp: &tempfile::TempDir) -> crate::trusted_versions::TrustedVersions {
        match crate::trusted_versions::load(&crate::trusted_versions::store_path(tmp.path())) {
            crate::trusted_versions::Loaded::Present(v) => v,
            _ => panic!("no trusted-version store"),
        }
    }

    #[test]
    fn rotation_then_failure_keeps_the_rollback_floor_for_the_next_pass() {
        // Pass 1 rotates the root (keeping the timestamp and snapshot keys),
        // then fails on timestamp.json. Pass 2 starts from the stored root 2
        // and must still refuse the older timestamp.
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1, &k2]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/2.root.json".to_string(), v2.clone().into_bytes());
        let (failing_url, _seen) = serve_repo_with_status(
            files.clone(),
            std::collections::HashMap::from([(
                "metadata/timestamp.json".to_string(),
                "500 Internal Server Error",
            )]),
        );
        let tmp = harness_base();
        store_under_harness_root(&tmp, 5);
        let enforce = policy_with(VersionMode::Enforce);

        assert!(perform_update(
            &failing_url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &enforce
        )
        .is_err());
        assert_eq!(local_root(&tmp), v2);
        let moved = stored_versions(&tmp);
        assert_eq!(moved.root_sha256, Some(sha256_hex(v2.as_bytes())));
        assert_eq!(moved.timestamp, Some(5));

        let (url, _seen) = serve_repo(files);
        let err =
            perform_update(&url, tmp.path(), None, None, false, false, 0, &enforce).unwrap_err();
        assert!(
            err.to_string().contains("older than the trusted version 5"),
            "{err}"
        );
    }

    fn assert_replay_refused(tmp: &tempfile::TempDir) {
        let err = policy_update(
            &TestRepo::new(),
            tmp.path(),
            &policy_with(VersionMode::Enforce),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("older than the trusted version 5"),
            "{err}"
        );
    }

    #[test]
    fn cleanup_failure_after_root_rename_keeps_the_rollback_floor() {
        let tmp = harness_base();
        store_under_harness_root(&tmp, 5);
        let path = tmp.path().join("metadata/root.json");
        fs::create_dir(path.with_file_name(SIGNED_ROOT_FILE)).unwrap();
        let k = test_keypair();
        let v2 = rotated_root(2, &[&k], 1, &k, FUTURE, &[&k]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/2.root.json".into(), v2.clone().into_bytes());
        let (url, _seen) = serve_repo(files);
        let mut stored = load_trusted_store(tmp.path());
        let trusted = TrustedRoot::parse("root", local_root(&tmp)).unwrap();
        let result = next_root(&url, None, tmp.path(), &path, &trusted, &mut stored);
        assert_eq!(local_root(&tmp), v2);
        assert_replay_refused(&tmp);
        assert_eq!(result.unwrap().unwrap().raw, v2);
    }

    #[test]
    fn failed_second_stripped_root_keeps_the_signed_root_and_rollback_floor() {
        let v2 = root_with_new_keytype(2);
        let (result, tmp) = update_with_roots(None, &[(2, &v2)], &UpdatePolicy::default());
        result.unwrap();
        let mut store = stored_versions(&tmp);
        store.timestamp = Some(5);
        crate::trusted_versions::save(&crate::trusted_versions::store_path(tmp.path()), &store)
            .unwrap();
        let path = tmp.path().join("metadata/root.json");
        fs::create_dir(path.with_file_name("root.json.new")).unwrap();
        let mut files = TestRepo::new().files();
        files.insert(
            "metadata/3.root.json".into(),
            root_with_new_keytype(3).into_bytes(),
        );
        let (url, _seen) = serve_repo(files);
        let trusted = TrustedRoot::parse("root", v2.clone()).unwrap();
        assert!(next_root(&url, None, tmp.path(), &path, &trusted, &mut Some(store)).is_err());
        assert_replay_refused(&tmp);
        assert_eq!(read_trusted_root(&path).unwrap(), v2);
    }

    #[test]
    fn interruption_after_store_rebind_keeps_the_rollback_floor() {
        let tmp = harness_base();
        store_under_harness_root(&tmp, 5);
        let trusted = TrustedRoot::parse("root", local_root(&tmp)).unwrap();
        let next = TrustedRoot::parse("next", root_with_new_keytype(2)).unwrap();
        rebind_store(
            tmp.path(),
            &trusted,
            &next,
            &mut load_trusted_store(tmp.path()),
        )
        .unwrap();
        assert_replay_refused(&tmp);
    }

    #[test]
    fn failed_root_store_after_moving_the_store_keeps_the_rollback_floor() {
        // The store moves to root 2, then writing root 2 fails (a directory
        // sits where the temporary file goes). The walk stays on root 1, so
        // the store must too, and the replayed older timestamp is refused.
        let k1 = test_keypair();
        let k2 = seeded_keypair(2);
        let v2 = rotated_root(2, &[&k2], 1, &k1, FUTURE, &[&k1, &k2]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/2.root.json".to_string(), v2.clone().into_bytes());
        let (url, _seen) = serve_repo(files);
        let tmp = harness_base();
        store_under_harness_root(&tmp, 5);
        std::fs::create_dir(tmp.path().join("metadata").join("root.json.new")).unwrap();

        let err = perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &policy_with(VersionMode::Enforce),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("older than the trusted version 5"),
            "{err}"
        );
        assert_ne!(local_root(&tmp), v2);
        let stored = stored_versions(&tmp);
        assert_eq!(
            stored.root_sha256,
            Some(sha256_hex(make_test_root_json().0.as_bytes()))
        );
        assert_eq!(stored.timestamp, Some(5));
    }

    #[test]
    fn rotation_of_the_timestamp_key_does_not_move_the_store() {
        let k1 = test_keypair();
        let v2 = rotated_root(2, &[&k1], 1, &seeded_keypair(7), FUTURE, &[&k1]);
        let (result, tmp) = {
            let mut files = TestRepo::new().files();
            files.insert("metadata/2.root.json".to_string(), v2.clone().into_bytes());
            let (url, _seen) = serve_repo(files);
            let tmp = harness_base();
            store_under_harness_root(&tmp, 5);
            let result = perform_update(
                &url,
                tmp.path(),
                None,
                None,
                false,
                false,
                0,
                &UpdatePolicy::default(),
            );
            (result, tmp)
        };

        // The repository's timestamp is signed by the old key, so the update
        // fails, but root 2 is stored and the store stays on root 1.
        assert!(result.is_err());
        assert_eq!(local_root(&tmp), v2);
        assert_eq!(
            stored_versions(&tmp).root_sha256,
            Some(sha256_hex(make_test_root_json().0.as_bytes()))
        );
    }

    #[test]
    fn hybrid_root_with_an_ml_dsa_65_threshold_of_two_is_not_accepted_by_this_build() {
        // The planned hybrid root: one Ed25519 and one ML-DSA-65 key, threshold
        // 2 for every role, keytype and scheme as the signer writes them. This
        // build cannot verify ML-DSA, so it stays on root 1 and says why.
        let k1 = test_keypair();
        let (k1_id, k1_pk) = tuf_key_id(&k1);
        let mldsa_id = "ef".repeat(32);
        let role = serde_json::json!({ "keyids": [&k1_id, &mldsa_id], "threshold": 2 });
        let payload = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": FUTURE,
            "keys": {
                &k1_id: { "keytype": "ed25519", "keyval": { "public": k1_pk }, "scheme": "ed25519" },
                &mldsa_id: {
                    "keytype": "ml-dsa-65",
                    "keyval": { "public": "00".repeat(1952) },
                    "scheme": "ml-dsa-65"
                }
            },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 2
        });
        let mut envelope: serde_json::Value =
            serde_json::from_str(&envelope_signed_by(&payload, &[&k1])).unwrap();
        envelope["signatures"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "keyid": &mldsa_id, "sig": "ab".repeat(3309) }));
        let hybrid = serde_json::to_string(&envelope).unwrap();
        take_warnings();

        let (result, tmp) = update_with_roots(None, &[(2, &hybrid)], &UpdatePolicy::default());

        assert_stayed_on_root(
            result,
            &tmp,
            &make_test_root_json().0,
            "got 1, need 2 (1 authorized key(s) of a type this device cannot verify) \
             from its own root keys",
        );
    }

    /// Root `version` that every role signs with the harness key, plus an
    /// ML-DSA-65 key in the root role, threshold 1: what a signer may publish
    /// once it adds a new keytype beside Ed25519.
    fn root_with_new_keytype(version: u64) -> String {
        let k1 = test_keypair();
        let (k1_id, k1_pk) = tuf_key_id(&k1);
        let (m_id, _) = unknown_keytype_entry();
        let one = serde_json::json!({ "keyids": [&k1_id], "threshold": 1 });
        let payload = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": FUTURE,
            "keys": {
                &k1_id: { "keytype": "ed25519", "keyval": { "public": k1_pk }, "scheme": "ed25519" },
                &m_id: {
                    "keytype": "ml-dsa-65",
                    "keyval": { "public": "00".repeat(1952) },
                    "scheme": "ml-dsa-65"
                }
            },
            "roles": {
                "root": { "keyids": [&k1_id, &m_id], "threshold": 1 },
                "snapshot": one, "targets": one, "timestamp": one
            },
            "spec_version": "1.0.0",
            "version": version
        });
        envelope_signed_by(&payload, &[&k1])
    }

    #[test]
    fn walked_root_with_a_new_keytype_stays_readable_by_older_builds() {
        let v2 = root_with_new_keytype(2);
        let (result, tmp) = update_with_roots(None, &[(2, &v2)], &UpdatePolicy::default());
        result.unwrap();

        let metadata = tmp.path().join("metadata");
        // What an avocadoctl from before keytype agility does with root.json:
        // parse it with tough, and use its Ed25519 keys.
        let plain: tough::schema::Signed<tough::schema::Root> =
            serde_json::from_str(&local_root(&tmp)).unwrap();
        assert_eq!(plain.signed.version.get(), 2);
        assert_eq!(plain.signed.keys.len(), 1);
        // This build keeps the signed bytes and reads them back.
        assert_eq!(
            fs::read_to_string(metadata.join(SIGNED_ROOT_FILE)).unwrap(),
            v2
        );
        assert_eq!(read_trusted_root(&metadata.join("root.json")).unwrap(), v2);
        assert_eq!(
            stored_versions(&tmp).root_sha256,
            Some(sha256_hex(v2.as_bytes()))
        );

        // A further pass starts from the signed root 2 and walks on to a root
        // with only known keys, which replaces both files.
        let k1 = test_keypair();
        let v3 = rotated_root(3, &[&k1], 1, &k1, FUTURE, &[&k1]);
        let mut files = TestRepo::new().files();
        files.insert("metadata/3.root.json".to_string(), v3.clone().into_bytes());
        let (url, _seen) = serve_repo(files);
        perform_update(
            &url,
            tmp.path(),
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
        )
        .unwrap();
        assert_eq!(local_root(&tmp), v3);
        assert!(!metadata.join(SIGNED_ROOT_FILE).exists());
    }

    #[test]
    fn signed_root_copy_that_does_not_match_root_json_is_ignored() {
        // root.json was provisioned (or its store interrupted) after the copy
        // was written: root.json is the trust anchor.
        let tmp = harness_base();
        let metadata = tmp.path().join("metadata");
        fs::write(metadata.join(SIGNED_ROOT_FILE), root_with_new_keytype(2)).unwrap();
        assert_eq!(
            read_trusted_root(&metadata.join("root.json")).unwrap(),
            make_test_root_json().0
        );
    }

    #[test]
    fn key_with_a_wrong_id_is_ignored_with_its_reason() {
        let a = test_keypair();
        let (a_id, a_pk) = tuf_key_id(&a);
        let wrong_id = "cd".repeat(32);
        let role = serde_json::json!({ "keyids": [&a_id], "threshold": 1 });
        let payload = serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": FUTURE,
            "keys": {
                &a_id: { "keytype": "ed25519", "keyval": { "public": &a_pk }, "scheme": "ed25519" },
                &wrong_id: { "keytype": "ed25519", "keyval": { "public": &a_pk }, "scheme": "ed25519" }
            },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 1
        });
        let root = TrustedRoot::parse("root.json", envelope_signed_by(&payload, &[&a])).unwrap();
        assert_eq!(root.keys.usable_count(), 1);
        assert_eq!(root.keys.ignored()[0].key_id, wrong_id);
        assert_eq!(
            root.keys.ignored()[0].reason,
            "key ID does not match the key"
        );
    }

    #[test]
    fn update_fetches_do_not_reuse_connections() {
        // A pooled connection is never expired by ureq 3.2; reusing one that
        // NAT dropped hours ago would hang the next update.
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let Ok(mut sock) = sock else { continue };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || loop {
                    let mut req = [0u8; 4096];
                    match sock.read(&mut req) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            // Keep-alive response: the server would let the
                            // client reuse this connection.
                            let _ =
                                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        }
                    }
                });
            }
        });

        assert_eq!(fetch_url(&url, None).unwrap(), "ok");
        assert_eq!(fetch_url(&url, None).unwrap(), "ok");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn root_walk_applies_the_new_roots_role_keys_to_the_rest_of_the_update() {
        // Version 2 moves the timestamp role to a new key. The repository's
        // timestamp is still signed by the old one, so the update must fail
        // on it, and the verified root must stay stored.
        let k1 = test_keypair();
        let new_timestamp_key = seeded_keypair(7);
        let v2 = rotated_root(2, &[&k1], 1, &new_timestamp_key, FUTURE, &[&k1]);

        let (result, tmp) = update_with_roots(None, &[(2, &v2)], &UpdatePolicy::default());

        match result {
            Err(UpdateError::SignatureVerification(name, _)) => {
                assert_eq!(name, "timestamp.json");
            }
            other => panic!("expected a timestamp signature error, got {other:?}"),
        }
        assert_eq!(local_root(&tmp), v2);
    }

    #[test]
    fn root_walk_judges_expiry_on_the_root_it_ends_on() {
        let k1 = test_keypair();
        let expired_local = rotated_root(1, &[&k1], 1, &k1, "2020-01-01T00:00:00Z", &[&k1]);
        let current = rotated_root(2, &[&k1], 1, &k1, FUTURE, &[&k1]);
        take_warnings();

        let (result, _tmp) = update_with_roots(
            Some(&expired_local),
            &[(2, &current)],
            &UpdatePolicy::default(),
        );

        result.unwrap();
        let warnings = take_warnings();
        assert!(
            !warnings.iter().any(|w| w.contains("root.json expired")),
            "{warnings:?}"
        );

        // Without a newer root the expired one is still reported.
        let (result, _tmp) = update_with_roots(Some(&expired_local), &[], &UpdatePolicy::default());
        result.unwrap();
        assert!(
            take_warnings()
                .iter()
                .any(|w| w.contains("root.json expired")),
            "an expired root with no successor should warn"
        );
    }

    // ---- TLS ----

    #[test]
    fn tls_offers_the_hybrid_post_quantum_group_first() {
        let provider = tls_crypto_provider();
        let groups: Vec<_> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        // Classical X25519 stays available for servers without ML-KEM.
        assert!(groups.contains(&rustls::NamedGroup::X25519), "{groups:?}");
    }

    // ---- Rejected runtimes ----

    fn reject(base: &Path, runtime_id: &str, reason: &str) {
        crate::rejected::add(
            base,
            crate::rejected::RejectedEntry::new(runtime_id, reason, None),
        )
        .unwrap();
    }

    fn assert_nothing_written_for_rejected(base: &Path, runtime_id: &str) {
        assert!(!base.join(".update-staging").exists(), "staging dir left");
        assert!(!base.join("runtimes").join(runtime_id).exists());
        assert!(!base.join("pending-update.json").exists(), "marker written");
    }

    #[test]
    fn rejected_add_refuses_a_rejected_runtime_with_the_typed_error_and_no_download() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = harness_base();
        reject(tmp.path(), repo.runtime_id(), "camera check failed");

        let (result, paths) = update_over(&repo, tmp.path(), false);

        match result {
            Err(UpdateError::RuntimeRejected { runtime, reason }) => {
                assert_eq!(runtime, repo.runtime_id());
                assert_eq!(reason, "camera check failed");
            }
            other => panic!("expected RuntimeRejected, got {other:?}"),
        }
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
        assert_nothing_written_for_rejected(tmp.path(), repo.runtime_id());
    }

    #[test]
    fn rejected_add_refuses_in_streamed_mode_before_the_bundle_is_fetched() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = harness_base();
        reject(tmp.path(), repo.runtime_id(), "rolled back");

        let (result, paths) = update_over(&repo, tmp.path(), true);

        assert!(
            matches!(result, Err(UpdateError::RuntimeRejected { .. })),
            "{result:?}"
        );
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
        assert_nothing_written_for_rejected(tmp.path(), repo.runtime_id());
    }

    #[test]
    fn rejected_add_an_unrejected_runtime_proceeds_when_another_is_rejected() {
        let repo = TestRepo::new();
        let tmp = harness_base();
        reject(tmp.path(), "some-other-runtime", "rolled back");

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
        assert!(tmp.path().join("runtimes").join(repo.runtime_id()).is_dir());
    }

    #[test]
    fn rejected_add_resend_of_the_rejected_active_runtime_is_a_no_op() {
        let repo = TestRepo::new();
        let tmp = harness_base();
        let (first, _) = update_over(&repo, tmp.path(), false);
        assert_eq!(first.unwrap(), UpdateOutcome::Activated);
        reject(tmp.path(), repo.runtime_id(), "health check failed");

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert_eq!(result.unwrap(), UpdateOutcome::AlreadyCurrent);
    }

    #[test]
    fn rejected_add_a_rejected_runtime_is_refused_while_another_is_active() {
        let repo = TestRepo::new();
        let tmp = harness_base();
        let active = already_current_manifest("9215192f-0000-0000-0000-000000000000");
        make_active(tmp.path(), &active, true);
        reject(tmp.path(), repo.runtime_id(), "health check failed");

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert!(
            matches!(result, Err(UpdateError::RuntimeRejected { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn rejected_add_a_damaged_store_does_not_refuse_the_update() {
        let repo = TestRepo::new();
        let tmp = harness_base();
        fs::write(crate::rejected::rejected_path(tmp.path()), "{not json").unwrap();

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
    }

    #[test]
    fn rejected_add_the_error_names_the_runtime_and_the_reason() {
        let err = UpdateError::RuntimeRejected {
            runtime: "2f0f6a1e-6e2a".to_string(),
            reason: "camera check failed".to_string(),
        };

        let text = err.to_string();

        assert!(text.contains("2f0f6a1e-6e2a"), "{text}");
        assert!(text.contains("camera check failed"), "{text}");
        assert!(text.contains("unreject"), "{text}");
    }

    // ---- Runtime health trial on add ----

    use crate::runtime_trial::RuntimeTrialHost;

    /// A gate host that records what it saw when asked to start the gate:
    /// whether the marker was on disk and which runtime was active.
    struct TrialHost {
        base: std::path::PathBuf,
        gate: crate::boot_verify::GateState,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl TrialHost {
        fn new(base: &Path) -> Self {
            Self {
                base: base.to_path_buf(),
                gate: crate::boot_verify::GateState::Enabled,
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn snapshot(&self, what: &str) {
            let marker = self.base.join("pending-update.json").exists();
            let active = RuntimeManifest::load_active(&self.base).map(|m| m.id);
            self.calls
                .borrow_mut()
                .push(format!("{what} marker={marker} active={active:?}"));
        }
    }

    impl RuntimeTrialHost for TrialHost {
        fn gate_state(&self) -> crate::boot_verify::GateState {
            self.snapshot("gate_state");
            self.gate
        }

        fn gate_running(&self) -> bool {
            false
        }

        fn start_gate_unit(&self) -> Result<(), String> {
            self.snapshot("start");
            Ok(())
        }
    }

    fn add_with_host(
        repo: &TestRepo,
        base: &Path,
        host: &TrialHost,
    ) -> (Result<UpdateOutcome, UpdateError>, Vec<String>) {
        let (url, seen) = serve_repo(repo.files());
        let result = run_update(
            &url,
            base,
            None,
            None,
            false,
            false,
            0,
            &UpdatePolicy::default(),
            host,
        )
        .map(|(outcome, _)| outcome);
        let paths = seen.lock().unwrap().clone();
        (result, paths)
    }

    fn read_marker(base: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(base.join("pending-update.json")).unwrap()).unwrap()
    }

    /// A base dir whose marker is `kind` in `phase` for `runtime_id`.
    fn marker_base(kind: &str, phase: &str, runtime_id: &str) -> tempfile::TempDir {
        let tmp = harness_base();
        fs::write(
            tmp.path().join("pending-update.json"),
            format!(
                r#"{{"os_build_id":"running","verify":null,"rollback":null,"previous_slot":"a","phase":"{phase}","runtime_id":"{runtime_id}","kind":"{kind}","update_id":"{PENDING_UPDATE_ID}"}}"#
            ),
        )
        .unwrap();
        tmp
    }

    #[test]
    fn runtime_trial_add_with_health_marks_and_activates_and_leaves_the_gate_to_the_refresh() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        let old = "0ld-runtime";
        make_active(tmp.path(), &already_current_manifest(old), false);
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        let UpdateOutcome::ActivatedOnTrial(refresh) = result.unwrap() else {
            panic!("the activation did not report its trial");
        };
        let new = repo.runtime_id();
        let probe = format!("gate_state marker=false active=Some({old:?})");
        assert_eq!(*host.calls.borrow(), vec![probe.clone()]);
        refresh.finish(tmp.path(), Ok(()), &host);
        assert_eq!(
            *host.calls.borrow(),
            vec![probe, format!("start marker=true active=Some({new:?})")]
        );
        let marker = read_marker(tmp.path());
        assert_eq!(marker["kind"], "runtime");
        assert_eq!(marker["phase"], "trial");
        assert_eq!(marker["runtime_id"], new);
        assert_eq!(marker["previous_runtime_id"], old);
    }

    #[test]
    fn deployment_id_of_the_signed_targets_is_kept_in_the_trial_marker() {
        let repo = TestRepo::new().with_health().with_deployment_id("dep-1");
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        result.unwrap();
        assert_eq!(read_marker(tmp.path())["deployment_id"], "dep-1");
    }

    /// A bundle that applies on any host: it has no artifacts to write and no
    /// slot to activate.
    fn os_bundle_without_artifacts() -> Vec<u8> {
        let bundle = serde_json::json!({
            "format_version": 1, "platform": "test", "architecture": "x86_64",
            "os_build_id": "not-the-running-os",
            "update": {
                "strategy": "uboot-ab",
                "slot_detection": { "type": "command", "command": ["echo", "a"] },
                "artifacts": [], "activate": [],
            },
        });
        let json = serde_json::to_vec(&bundle).unwrap();
        let mut header = tar::Header::new_gnu();
        header.set_size(json.len() as u64);
        header.set_mode(0o644);
        let mut tar = tar::Builder::new(Vec::new());
        tar.append_data(&mut header, "bundle.json", json.as_slice())
            .unwrap();
        zstd::encode_all(tar.into_inner().unwrap().as_slice(), 3).unwrap()
    }

    #[test]
    fn deployment_id_of_an_os_update_is_kept_in_the_pending_marker() {
        let body = os_bundle_without_artifacts();
        let repo = os_bundle_repo(&body).with_deployment_id("dep-1");
        let tmp = harness_base();
        let images = tmp.path().join(IMAGES_DIR_NAME);
        fs::create_dir_all(&images).unwrap();
        fs::write(images.join(format!("{STREAM_IMAGE_ID}.raw")), &body).unwrap();

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert_eq!(result.unwrap(), UpdateOutcome::RebootRequired);
        let marker = read_marker(tmp.path());
        assert_eq!(marker["runtime_id"], repo.runtime_id());
        assert_eq!(marker["deployment_id"], "dep-1");
    }

    #[test]
    fn deployment_id_absent_or_not_a_usable_string_does_not_stop_the_update() {
        for id in [
            None,
            Some(serde_json::json!("")),
            Some(serde_json::json!(7)),
            Some(serde_json::Value::Null),
        ] {
            let mut repo = TestRepo::new().with_health();
            repo.deployment_id = id.clone();
            let tmp = harness_base();
            let host = TrialHost::new(tmp.path());

            let (result, _) = add_with_host(&repo, tmp.path(), &host);

            result.unwrap();
            let marker = read_marker(tmp.path());
            assert_eq!(marker["phase"], "trial", "{id:?}");
            assert!(marker.get("deployment_id").is_none(), "{id:?}: {marker}");
        }
    }

    #[test]
    fn deployment_id_changed_after_signing_refuses_the_update() {
        let mut repo = TestRepo::new().with_deployment_id("dep-1");
        repo.tamper("metadata/targets.json", |bytes| {
            String::from_utf8(bytes)
                .unwrap()
                .replace("dep-1", "dep-2")
                .into_bytes()
        });
        let tmp = harness_base();

        let (result, _) = update_over(&repo, tmp.path(), false);

        assert!(result.is_err(), "{result:?}");
        assert!(!tmp.path().join("active").exists());
    }

    /// A second deployment of the runtime already in its trial changes nothing:
    /// the trial still answers for the deployment that started it.
    #[test]
    fn deployment_id_of_an_open_trial_is_kept_when_another_deployment_sends_its_runtime() {
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());
        let first = TestRepo::new().with_health().with_deployment_id("dep-1");
        let (result, _) = add_with_host(&first, tmp.path(), &host);
        result.unwrap();
        let second = TestRepo::new().with_health().with_deployment_id("dep-2");

        let (result, _) = add_with_host(&second, tmp.path(), &host);

        result.unwrap();
        assert_eq!(read_marker(tmp.path())["deployment_id"], "dep-1");
    }

    #[test]
    fn deployment_id_is_in_the_record_of_an_activation_without_a_gate() {
        let repo = TestRepo::new().with_health().with_deployment_id("dep-1");
        let tmp = harness_base();
        let mut host = TrialHost::new(tmp.path());
        host.gate = crate::boot_verify::GateState::Unavailable;

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        result.unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(crate::outcome::outcome_path(tmp.path())).unwrap())
                .unwrap();
        assert_eq!(record["deployment_id"], "dep-1");
    }

    #[test]
    fn runtime_trial_add_marker_is_on_disk_before_the_active_runtime_switches() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        result.unwrap();
        let marker_at = fs::metadata(tmp.path().join("pending-update.json"))
            .unwrap()
            .modified()
            .unwrap();
        let switched_at = fs::symlink_metadata(tmp.path().join("active"))
            .unwrap()
            .modified()
            .unwrap();
        assert!(marker_at <= switched_at, "marker written after the switch");
    }

    #[test]
    fn runtime_trial_add_without_health_leaves_no_marker_and_starts_no_gate() {
        let repo = TestRepo::new();
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
        assert!(host.calls.borrow().is_empty(), "{:?}", host.calls);
        assert!(!tmp.path().join("pending-update.json").exists());
    }

    #[test]
    fn runtime_trial_add_with_an_unavailable_gate_activates_without_a_marker() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        let mut host = TrialHost::new(tmp.path());
        host.gate = crate::boot_verify::GateState::Unavailable;

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
        assert!(!tmp.path().join("pending-update.json").exists());
        assert_eq!(host.calls.borrow().len(), 1, "{:?}", host.calls);
    }

    #[test]
    fn runtime_trial_add_with_an_unavailable_gate_records_verified_after_the_activation() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        let mut host = TrialHost::new(tmp.path());
        host.gate = crate::boot_verify::GateState::Unavailable;

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        assert_eq!(result.unwrap(), UpdateOutcome::Activated);
        match crate::outcome::load(&crate::outcome::outcome_path(tmp.path())) {
            crate::outcome::Loaded::Present(rec) => {
                assert_eq!(rec.outcome, crate::outcome::Outcome::Verified);
                assert_eq!(rec.runtime_id.as_deref(), Some(repo.runtime_id()));
                assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
            }
            _ => panic!("no outcome recorded"),
        }
    }

    #[test]
    fn runtime_trial_add_failed_activation_with_an_unavailable_gate_records_nothing() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        fs::create_dir_all(tmp.path().join("active").join("in-the-way")).unwrap();
        let mut host = TrialHost::new(tmp.path());
        host.gate = crate::boot_verify::GateState::Unavailable;

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        assert!(
            matches!(result, Err(UpdateError::StagingFailed(_))),
            "{result:?}"
        );
        assert!(matches!(
            crate::outcome::load(&crate::outcome::outcome_path(tmp.path())),
            crate::outcome::Loaded::Missing
        ));
    }

    #[test]
    fn runtime_trial_add_resend_of_an_inactive_trial_runtime_starts_the_gate_and_fetches_nothing() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body).with_health();
        let tmp = marker_base("runtime", "trial", repo.runtime_id());
        let before = fs::read(tmp.path().join("pending-update.json")).unwrap();
        let host = TrialHost::new(tmp.path());

        let (result, paths) = add_with_host(&repo, tmp.path(), &host);

        assert_eq!(result.unwrap(), UpdateOutcome::AlreadyCurrent);
        assert_eq!(
            fs::read(tmp.path().join("pending-update.json")).unwrap(),
            before,
            "marker rewritten"
        );
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
        assert!(!tmp.path().join("runtimes").join(repo.runtime_id()).exists());
        // The switch never happened, so the gate closes the trial as interrupted.
        assert_eq!(*host.calls.borrow(), vec!["start marker=true active=None"]);
    }

    #[test]
    fn runtime_trial_add_resend_redoes_only_a_refresh_that_was_cut_short() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());
        let (first, _) = add_with_host(&repo, tmp.path(), &host);
        let first = first.unwrap();
        let before = fs::read(tmp.path().join("pending-update.json")).unwrap();

        let (during, _) = add_with_host(&repo, tmp.path(), &host);
        assert_eq!(during.unwrap(), UpdateOutcome::AlreadyCurrent);

        drop(first);
        let (after, _) = add_with_host(&repo, tmp.path(), &host);
        let after = after.unwrap();
        assert!(
            matches!(after, UpdateOutcome::ActivatedOnTrial(_)),
            "{after:?}"
        );
        assert_eq!(
            fs::read(tmp.path().join("pending-update.json")).unwrap(),
            before
        );
        assert!(host.calls.borrow().iter().all(|c| !c.starts_with("start")));
    }

    #[test]
    fn runtime_trial_add_with_an_unknown_health_key_is_refused_before_activation() {
        let mut repo = TestRepo::new().with_health();
        repo.health = Some(serde_json::json!({
            "units": ["app.service"], "future_condition": true
        }));
        let tmp = harness_base();
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        let message = staging_failure(result);
        assert!(message.contains("future_condition"), "{message}");
        assert!(RuntimeManifest::load_active(tmp.path()).is_none());
        assert!(!tmp.path().join("pending-update.json").exists());
        assert!(!tmp.path().join("runtimes").join(repo.runtime_id()).exists());
    }

    #[test]
    fn runtime_trial_add_another_runtime_is_refused_naming_the_trial_runtime() {
        for repo in [TestRepo::new(), TestRepo::new().with_health()] {
            let tmp = marker_base("runtime", "trial", "trial-runtime");
            let before = fs::read(tmp.path().join("pending-update.json")).unwrap();
            let host = TrialHost::new(tmp.path());

            let (result, _) = add_with_host(&repo, tmp.path(), &host);

            assert_eq!(
                staging_failure(result),
                crate::runtime_trial::refusal(tmp.path()).unwrap()
            );
            assert!(RuntimeManifest::load_active(tmp.path()).is_none());
            assert_eq!(
                fs::read(tmp.path().join("pending-update.json")).unwrap(),
                before
            );
            assert!(!tmp.path().join(".update-staging").exists(), "staging left");
        }
    }

    #[test]
    fn runtime_trial_add_another_runtime_needing_an_os_change_is_refused_before_any_fetch() {
        let body = b"not a real bundle";
        let repo = os_bundle_repo(body);
        let tmp = marker_base("runtime", "trial", "trial-runtime");
        let host = TrialHost::new(tmp.path());

        let (result, paths) = add_with_host(&repo, tmp.path(), &host);

        assert!(staging_failure(result).contains("trial-runtime"));
        assert!(!bundle_was_requested(&paths), "fetched: {paths:?}");
    }

    #[test]
    fn runtime_trial_add_with_health_is_refused_during_an_os_trial_in_each_phase() {
        for (phase, expected) in [("trial", "health trial"), ("rejected", "was rejected")] {
            let repo = TestRepo::new().with_health();
            let tmp = marker_base("os", phase, "os-pending-runtime");
            let before = fs::read(tmp.path().join("pending-update.json")).unwrap();
            let host = TrialHost::new(tmp.path());

            let (result, _) = add_with_host(&repo, tmp.path(), &host);

            let msg = staging_failure(result);
            assert!(msg.contains(expected), "{phase}: {msg}");
            assert!(RuntimeManifest::load_active(tmp.path()).is_none());
            assert_eq!(
                fs::read(tmp.path().join("pending-update.json")).unwrap(),
                before
            );
            assert!(host.calls.borrow().iter().all(|c| !c.starts_with("start")));
        }
    }

    #[test]
    fn runtime_trial_add_without_health_proceeds_during_an_os_trial() {
        for phase in ["trial", "rejected"] {
            let repo = TestRepo::new();
            let tmp = marker_base("os", phase, "os-pending-runtime");
            let host = TrialHost::new(tmp.path());

            let (result, _) = add_with_host(&repo, tmp.path(), &host);

            assert_eq!(result.unwrap(), UpdateOutcome::Activated, "{phase}");
            let active = RuntimeManifest::load_active(tmp.path()).unwrap();
            assert_eq!(active.id, repo.runtime_id());
        }
    }

    #[test]
    fn runtime_trial_add_a_failed_activation_removes_the_marker_it_wrote() {
        let repo = TestRepo::new().with_health();
        let tmp = harness_base();
        // A non-empty directory where the active link goes makes the switch fail.
        fs::create_dir_all(tmp.path().join("active").join("in-the-way")).unwrap();
        let host = TrialHost::new(tmp.path());

        let (result, _) = add_with_host(&repo, tmp.path(), &host);

        assert!(
            matches!(result, Err(UpdateError::StagingFailed(_))),
            "{result:?}"
        );
        assert!(!tmp.path().join("pending-update.json").exists());
        assert!(host.calls.borrow().iter().all(|c| !c.starts_with("start")));
    }
}
