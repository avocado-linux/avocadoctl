//! Health trial for a runtime update that needs no OS change.
//!
//! A runtime that declares `health` is activated under a runtime-kind marker
//! in phase `trial`; the health gate unit decides it. The host (systemd) sits
//! behind [`RuntimeTrialHost`] so the policy runs against a fake in tests.

use crate::boot_verify::{gate_unit_state, GateState};
use crate::manifest::{RuntimeManifest, RUNTIMES_DIR_NAME};
use crate::os_update::{
    load_pending_update_from, pending_update_path_in, write_pending_update_at, OsUpdateError,
    PendingLoad, PendingUpdate, Phase,
};
use crate::outcome::{self, Outcome, OutcomeRecord, UpdateKind};
use crate::service::error::AvocadoError;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};

const GATE_UNIT: &str = "avocado-update-health.service";
const GATE_UNAVAILABLE: &str = "gate unavailable";

/// Update ids of the trials whose extension refresh is running. The daemon is
/// the one process that activates runtimes on a device, so a crash empties it
/// and a retry can take the refresh over.
static REFRESHING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn refreshing() -> MutexGuard<'static, BTreeSet<String>> {
    REFRESHING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The extension refresh an open trial still waits for.
///
/// Until the refresh returns, the services of the replaced runtime keep
/// running, and a gate started now would judge those. The holder refreshes the
/// extensions and then calls [`TrialRefresh::finish`], whether the refresh
/// succeeded or not.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the gate starts only when the refresh is finished"]
pub struct TrialRefresh {
    update_id: String,
    /// The replaced runtime, when this takes over a refresh that was cut short.
    resumed_from: Option<String>,
}

impl TrialRefresh {
    /// `None` when the refresh of this trial is already running.
    fn claim(update_id: &str, resumed_from: Option<String>) -> Option<Self> {
        refreshing()
            .insert(update_id.to_string())
            .then(|| TrialRefresh {
                update_id: update_id.to_string(),
                resumed_from,
            })
    }

    /// The runtime to compare the refresh against: `active_before`, except on a
    /// resumed trial, where the trial runtime was already active and the marker
    /// names the runtime it replaced. With no replaced runtime at all it is the
    /// trial runtime without its extensions: a refresh starts services only
    /// when it has a runtime to compare with, and the gate needs them running.
    pub fn previous(
        &self,
        base: &Path,
        active_before: Option<RuntimeManifest>,
    ) -> Option<RuntimeManifest> {
        self.resumed_from
            .as_ref()
            .and_then(|id| RuntimeManifest::load_from(&base.join(RUNTIMES_DIR_NAME).join(id)))
            .or(active_before)
            .or_else(|| {
                let mut bare = RuntimeManifest::load_active(base)?;
                bare.extensions.clear();
                Some(bare)
            })
    }

    /// The refresh returned: keep its result in the marker, then start the
    /// gate. After a failed refresh the replaced runtime's services may still
    /// be the ones running, so the gate fails the trial on the kept error
    /// instead of judging them. When the result cannot be kept the gate is not
    /// started: the trial stays open for a retry or for the next boot, whose
    /// merge brings up the trial runtime.
    pub fn finish(
        self,
        base: &Path,
        refreshed: Result<(), &AvocadoError>,
        host: &impl RuntimeTrialHost,
    ) {
        let failure = refreshed
            .err()
            .map(|e| format!("extension refresh failed: {e}"));
        match self.keep_failure(base, failure) {
            Ok(()) => start_gate(host),
            Err(e) => eprintln!(
                "warning: could not keep the refresh result in the runtime trial marker: {e}; \
                 {GATE_UNIT} is not started"
            ),
        }
    }

    /// Make the marker of this trial carry `failure`. `None` drops the failure
    /// an earlier refresh of the same trial left.
    fn keep_failure(&self, base: &Path, failure: Option<String>) -> Result<(), OsUpdateError> {
        let path = pending_update_path_in(base);
        match load_pending_update_from(&path) {
            PendingLoad::Present(mut m)
                if m.is_runtime_trial()
                    && m.update_id.as_deref().unwrap_or_default() == self.update_id
                    && m.reject_reason != failure =>
            {
                m.reject_reason = failure;
                write_pending_update_at(&m, &path)
            }
            _ => Ok(()),
        }
    }
}

impl Drop for TrialRefresh {
    fn drop(&mut self) {
        refreshing().remove(&self.update_id);
    }
}

/// What `begin` decided for a runtime about to be activated.
#[derive(Debug, PartialEq, Eq)]
pub enum Begin {
    /// The manifest declares no health: activate as before, nothing written.
    Skipped,
    /// A runtime-kind marker in phase `trial` was written.
    Started(TrialRefresh),
    /// The gate unit cannot run: activate without a trial. Carries the
    /// `verified` record to write once the activation has succeeded, so a
    /// failed activation leaves no record for a runtime that never went live.
    GateUnavailable(Box<OutcomeRecord>),
}

impl Begin {
    /// Call only after the runtime is active: record an untried activation, or
    /// hand over the refresh the trial waits for.
    pub fn activated(self, base: &Path) -> Option<TrialRefresh> {
        match self {
            Begin::Skipped => None,
            Begin::Started(refresh) => Some(refresh),
            Begin::GateUnavailable(rec) => {
                outcome::record_best_effort(base, &rec);
                None
            }
        }
    }
}

pub trait RuntimeTrialHost {
    fn gate_state(&self) -> GateState;
    /// Whether a gate run is in progress.
    fn gate_running(&self) -> bool;
    /// Ask systemd to start the gate unit, without waiting for it to finish.
    fn start_gate_unit(&self) -> Result<(), String>;
}

/// Whether `systemctl show` reports the gate unit as neither running nor about
/// to run. An answer without a state does not count as idle.
fn gate_is_idle(shown: &str) -> bool {
    let value = |key: &str| shown.lines().find_map(|line| line.strip_prefix(key));
    // A start job still in the queue, as early in a boot, leaves the state
    // `inactive`.
    let queued = !matches!(value("Job="), None | Some("" | "0"));
    !queued && matches!(value("ActiveState="), Some("inactive" | "failed"))
}

#[derive(Clone, Copy)]
pub struct SystemHost;

impl RuntimeTrialHost for SystemHost {
    fn gate_state(&self) -> GateState {
        gate_unit_state()
    }

    fn gate_running(&self) -> bool {
        let shown = Command::new("systemctl")
            .args([
                "show",
                "--property=ActiveState",
                "--property=Job",
                GATE_UNIT,
            ])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
            .unwrap_or_default();
        !gate_is_idle(&shown)
    }

    fn start_gate_unit(&self) -> Result<(), String> {
        let status = Command::new("systemctl")
            .args(["start", "--no-block", GATE_UNIT])
            .status()
            .map_err(|e| format!("could not run systemctl: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("systemctl start {GATE_UNIT} exited with {status}"))
        }
    }
}

/// Decide how `manifest` is activated and, for a trial, write its marker.
///
/// Call before the active runtime changes. A marker that cannot be written is
/// treated like an unavailable gate: the runtime is activated untried and the
/// caller records `verified` with the same note once the activation succeeded
/// ([`Begin::activated`]), because activating it under a trial
/// nothing can decide would leave the update refused forever.
///
/// `deployment_id` names the deployment that sent `manifest`, if one did.
pub fn begin(
    base: &Path,
    manifest: &RuntimeManifest,
    previous_runtime_id: Option<&str>,
    deployment_id: Option<&str>,
    host: &impl RuntimeTrialHost,
) -> Begin {
    let Some(health) = &manifest.health else {
        return Begin::Skipped;
    };
    let unavailable_record = || {
        let mut rec = OutcomeRecord::new(Outcome::Verified).with_runtime(
            UpdateKind::Runtime,
            Some(manifest.id.clone()),
            previous_runtime_id.map(str::to_string),
        );
        rec.note = Some(GATE_UNAVAILABLE.to_string());
        // The device agent reports only a record that carries an update id.
        rec.update_id = Some(uuid::Uuid::new_v4().to_string());
        rec.deployment_id = deployment_id.map(str::to_string);
        Box::new(rec)
    };
    if host.gate_state() != GateState::Enabled {
        eprintln!(
            "warning: {GATE_UNIT} is not enabled; runtime {} is activated without a health trial",
            manifest.id
        );
        return Begin::GateUnavailable(unavailable_record());
    }
    let update_id = uuid::Uuid::new_v4().to_string();
    // Before the marker is on disk, so no retry finds the trial unclaimed.
    let refresh = TrialRefresh::claim(&update_id, None).expect("a new update id is unclaimed");
    let marker = PendingUpdate {
        os_build_id: manifest
            .os_bundle
            .as_ref()
            .and_then(|b| b.os_build_id.clone())
            .unwrap_or_default(),
        initramfs_build_id: None,
        verify: None,
        verify_initramfs: None,
        rollback: None,
        commit: None,
        previous_slot: String::new(),
        new_slot: None,
        layout: None,
        runtime_id: Some(manifest.id.clone()),
        format_version: 2,
        phase: Phase::Trial,
        health: Some(health.clone()),
        previous_runtime_id: previous_runtime_id.map(str::to_string),
        update_id: Some(update_id),
        deployment_id: deployment_id.map(str::to_string),
        reject_reason: None,
        promoted_runtime_id: None,
        applied_boot_id: None,
        reboot_deferred: false,
        kind: UpdateKind::Runtime,
    };
    if let Err(e) = write_pending_update_at(&marker, &pending_update_path_in(base)) {
        eprintln!(
            "warning: could not write the runtime trial marker for {}: {e}",
            manifest.id
        );
        return Begin::GateUnavailable(unavailable_record());
    }
    Begin::Started(refresh)
}

/// Answer a retry of `runtime_id` while its trial is open. `None` when there is
/// nothing to redo: another trial, a refresh still running, or a gate already
/// judging. Otherwise the activation was cut short before its gate started, and
/// the caller redoes the refresh: starting the gate alone could judge services
/// of the replaced runtime. When the trial runtime is not even active there is
/// nothing to refresh, and the gate is started here to close the trial.
pub fn resume(base: &Path, runtime_id: &str, host: &impl RuntimeTrialHost) -> Option<TrialRefresh> {
    let open_trial = || match load_pending_update_from(&pending_update_path_in(base)) {
        PendingLoad::Present(m)
            if m.is_runtime_trial() && m.runtime_id.as_deref() == Some(runtime_id) =>
        {
            Some(m)
        }
        _ => None,
    };
    let marker = open_trial()?;
    let refresh = TrialRefresh::claim(
        marker.update_id.as_deref().unwrap_or_default(),
        marker.previous_runtime_id,
    )?;
    if host.gate_running() {
        return None;
    }
    // The gate may have decided the trial between the first read and the claim.
    if open_trial()?.update_id != marker.update_id {
        return None;
    }
    let active = RuntimeManifest::load_active(base).map(|m| m.id);
    if active.as_deref() != Some(runtime_id) {
        start_gate(host);
        return None;
    }
    Some(refresh)
}

/// Ask the host to start the gate. A failed request is logged, never an error:
/// the marker is on disk, so the next boot's gate run still decides the trial.
fn start_gate(host: &impl RuntimeTrialHost) {
    if let Err(e) = host.start_gate_unit() {
        eprintln!("warning: could not start {GATE_UNIT}: {e}");
    }
}

/// The error every update path returns while a runtime is in its health trial.
pub fn refusal(base: &Path) -> Option<String> {
    match load_pending_update_from(&pending_update_path_in(base)) {
        PendingLoad::Present(m) if m.is_runtime_trial() => Some(format!(
            "runtime {} is in its health trial",
            m.runtime_id.as_deref().unwrap_or("unknown")
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{OsBundleRef, RuntimeInfo, RuntimeManifest};
    use crate::os_update::{
        load_pending_update_from, pending_update_path_in, HealthConfig, PendingLoad, Phase,
    };
    use crate::outcome::{self, Loaded, Outcome, UpdateKind};
    use std::cell::RefCell;
    use tempfile::TempDir;

    struct FakeHost {
        gate: GateState,
        running: bool,
        /// A gate run that ends, and clears its marker, just before the probe.
        ends_before_probe: Option<std::path::PathBuf>,
        start_error: Option<String>,
        starts: RefCell<u32>,
    }

    impl FakeHost {
        fn new(gate: GateState) -> Self {
            Self {
                gate,
                running: false,
                ends_before_probe: None,
                start_error: None,
                starts: RefCell::new(0),
            }
        }
    }

    impl RuntimeTrialHost for FakeHost {
        fn gate_state(&self) -> GateState {
            self.gate
        }
        fn gate_running(&self) -> bool {
            if let Some(marker) = &self.ends_before_probe {
                std::fs::remove_file(marker).unwrap();
            }
            self.running
        }
        fn start_gate_unit(&self) -> Result<(), String> {
            *self.starts.borrow_mut() += 1;
            match &self.start_error {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
    }

    fn health() -> HealthConfig {
        serde_json::from_str(r#"{ "units": ["app.service"] }"#).unwrap()
    }

    fn manifest(id: &str, with_health: bool) -> RuntimeManifest {
        RuntimeManifest {
            manifest_version: 1,
            id: id.to_string(),
            built_at: "2026-01-01T00:00:00Z".to_string(),
            runtime: RuntimeInfo {
                name: "rt".to_string(),
                version: "1".to_string(),
            },
            extensions: vec![],
            os_bundle: Some(OsBundleRef {
                image_id: "os".to_string(),
                sha256: "x".to_string(),
                os_build_id: Some("build-7".to_string()),
                initramfs_build_id: None,
            }),
            health: with_health.then(health),
        }
    }

    fn marker(base: &std::path::Path) -> PendingLoad {
        load_pending_update_from(&pending_update_path_in(base))
    }

    fn outcome_of(base: &std::path::Path) -> Loaded {
        outcome::load(&outcome::outcome_path(base))
    }

    #[test]
    fn runtime_trial_begin_without_health_is_skipped_and_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let result = begin(dir.path(), &manifest("r2", false), Some("r1"), None, &host);
        assert_eq!(result, Begin::Skipped);
        assert!(matches!(marker(dir.path()), PendingLoad::Missing));
        assert!(matches!(outcome_of(dir.path()), Loaded::Missing));
    }

    #[test]
    fn runtime_trial_begin_with_health_and_gate_writes_a_runtime_trial_marker() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let result = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        assert!(matches!(result, Begin::Started(_)), "{result:?}");
        let PendingLoad::Present(m) = marker(dir.path()) else {
            panic!("marker missing");
        };
        assert_eq!(m.kind, UpdateKind::Runtime);
        assert_eq!(m.phase, Phase::Trial);
        assert_eq!(m.runtime_id.as_deref(), Some("r2"));
        assert_eq!(m.previous_runtime_id.as_deref(), Some("r1"));
        assert_eq!(m.health, Some(health()));
        assert_eq!(m.os_build_id, "build-7");
        assert!(m.update_id.is_some());
        assert!(m.is_runtime_trial());
        assert!(matches!(outcome_of(dir.path()), Loaded::Missing));
    }

    #[test]
    fn runtime_trial_begin_gives_each_trial_a_new_update_id() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let id_of = |dir: &TempDir| match marker(dir.path()) {
            PendingLoad::Present(m) => m.update_id.unwrap(),
            _ => panic!("marker missing"),
        };
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        let first = id_of(&dir);
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        assert_ne!(first, id_of(&dir));
    }

    #[test]
    fn runtime_trial_begin_with_unavailable_gate_writes_nothing_until_activation_is_recorded() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Unavailable);
        let result = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        assert!(matches!(result, Begin::GateUnavailable(_)), "{result:?}");
        assert!(matches!(marker(dir.path()), PendingLoad::Missing));
        assert!(matches!(outcome_of(dir.path()), Loaded::Missing));
        assert_eq!(result.activated(dir.path()), None);
        let Loaded::Present(rec) = outcome_of(dir.path()) else {
            panic!("outcome missing");
        };
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.kind, Some(UpdateKind::Runtime));
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
        assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
        assert!(rec.update_id.is_some_and(|id| !id.is_empty()));
    }

    #[test]
    fn runtime_trial_begin_with_unavailable_gate_gives_each_record_a_new_update_id() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Unavailable);
        let id_of = || match begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host) {
            Begin::GateUnavailable(rec) => rec.update_id.unwrap(),
            other => panic!("{other:?}"),
        };
        assert_ne!(id_of(), id_of());
    }

    #[test]
    fn runtime_trial_begin_with_unwritable_marker_activates_untried() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("no-such-dir");
        let host = FakeHost::new(GateState::Enabled);
        let result = begin(&missing, &manifest("r2", true), Some("r1"), None, &host);
        assert!(matches!(result, Begin::GateUnavailable(_)), "{result:?}");
        assert!(matches!(marker(&missing), PendingLoad::Missing));
    }

    #[test]
    fn runtime_trial_begin_never_starts_the_gate_itself() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        assert_eq!(*host.starts.borrow(), 0);
    }

    /// `r2` active in its open trial over `r1`, and the refresh it waits for.
    fn open_trial(host: &FakeHost) -> (TempDir, TrialRefresh) {
        let dir = TempDir::new().unwrap();
        for id in ["r1", "r2"] {
            let rt = dir.path().join("runtimes").join(id);
            std::fs::create_dir_all(&rt).unwrap();
            let json = serde_json::to_string(&manifest(id, true)).unwrap();
            std::fs::write(rt.join("manifest.json"), json).unwrap();
        }
        let began = begin(dir.path(), &manifest("r2", true), Some("r1"), None, host);
        crate::staging::activate_runtime("r2", dir.path()).unwrap();
        let refresh = began.activated(dir.path()).expect("a trial was started");
        (dir, refresh)
    }

    #[test]
    fn runtime_trial_begin_finishing_the_refresh_requests_one_start() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, refresh) = open_trial(&host);
        assert_eq!(*host.starts.borrow(), 0);
        refresh.finish(dir.path(), Ok(()), &host);
        assert_eq!(*host.starts.borrow(), 1);
        assert_eq!(kept_failure(dir.path()), None);
    }

    fn kept_failure(base: &std::path::Path) -> Option<String> {
        match marker(base) {
            PendingLoad::Present(m) => m.reject_reason,
            _ => panic!("marker missing"),
        }
    }

    fn refresh_error() -> AvocadoError {
        AvocadoError::MergeFailed {
            reason: "no such hook".to_string(),
        }
    }

    #[test]
    fn runtime_trial_failed_refresh_is_kept_in_the_marker_until_a_retry_succeeds() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, refresh) = open_trial(&host);
        let error = refresh_error();

        refresh.finish(dir.path(), Err(&error), &host);

        assert_eq!(
            kept_failure(dir.path()),
            Some(format!("extension refresh failed: {error}"))
        );
        assert_eq!(*host.starts.borrow(), 1);

        // The gate never ran, and the retried refresh succeeds.
        let retried = resume(dir.path(), "r2", &host).expect("the trial is still open");
        retried.finish(dir.path(), Ok(()), &host);
        assert_eq!(kept_failure(dir.path()), None);
        assert_eq!(*host.starts.borrow(), 2);
    }

    #[test]
    fn runtime_trial_failed_refresh_that_cannot_be_kept_starts_no_gate() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, refresh) = open_trial(&host);
        // A directory where the new marker is staged makes the write fail.
        std::fs::create_dir(dir.path().join("pending-update.json.new")).unwrap();

        refresh.finish(dir.path(), Err(&refresh_error()), &host);

        assert_eq!(*host.starts.borrow(), 0);
        assert_eq!(kept_failure(dir.path()), None);
    }

    #[test]
    fn runtime_trial_failed_refresh_leaves_the_marker_of_another_trial_alone() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, refresh) = open_trial(&host);
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);

        refresh.finish(dir.path(), Err(&refresh_error()), &host);

        assert_eq!(kept_failure(dir.path()), None);
    }

    #[test]
    fn runtime_trial_begin_failed_start_request_does_not_panic_or_return_an_error() {
        let mut host = FakeHost::new(GateState::Enabled);
        host.start_error = Some("refused".to_string());
        let (dir, refresh) = open_trial(&host);
        refresh.finish(dir.path(), Ok(()), &host);
        assert_eq!(*host.starts.borrow(), 1);
    }

    #[test]
    fn runtime_trial_resume_is_refused_while_the_first_refresh_runs() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, _running) = open_trial(&host);
        assert_eq!(resume(dir.path(), "r2", &host), None);
        assert_eq!(*host.starts.borrow(), 0);
    }

    #[test]
    fn runtime_trial_resume_is_refused_while_the_gate_runs() {
        let mut host = FakeHost::new(GateState::Enabled);
        host.running = true;
        let (dir, refresh) = open_trial(&host);
        refresh.finish(dir.path(), Ok(()), &host);
        assert_eq!(resume(dir.path(), "r2", &host), None);
        assert_eq!(*host.starts.borrow(), 1);
    }

    #[test]
    fn runtime_trial_resume_takes_over_a_refresh_that_was_cut_short() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, cut_short) = open_trial(&host);
        drop(cut_short);

        let resumed = resume(dir.path(), "r2", &host).expect("the refresh is still owed");

        assert_eq!(*host.starts.borrow(), 0, "the gate waits for the refresh");
        let active = RuntimeManifest::load_active(dir.path());
        assert_eq!(active.as_ref().map(|m| m.id.as_str()), Some("r2"));
        let previous = resumed.previous(dir.path(), active);
        assert_eq!(previous.map(|m| m.id).as_deref(), Some("r1"));
    }

    #[test]
    fn runtime_trial_resume_does_nothing_when_the_trial_ended_meanwhile() {
        let mut host = FakeHost::new(GateState::Enabled);
        let (dir, cut_short) = open_trial(&host);
        drop(cut_short);
        host.ends_before_probe = Some(pending_update_path_in(dir.path()));
        assert_eq!(resume(dir.path(), "r2", &host), None);
        assert_eq!(*host.starts.borrow(), 0);
    }

    #[test]
    fn a_gate_with_a_queued_start_job_is_not_idle() {
        assert!(gate_is_idle("ActiveState=inactive\n"));
        assert!(gate_is_idle("Job=\nActiveState=inactive\n"));
        assert!(gate_is_idle("Job=0\nActiveState=failed\n"));
        assert!(!gate_is_idle("Job=412\nActiveState=inactive\n"));
        assert!(!gate_is_idle("ActiveState=active\n"));
        assert!(!gate_is_idle(""));
    }

    #[test]
    fn runtime_trial_resume_only_answers_for_the_trial_runtime() {
        let host = FakeHost::new(GateState::Enabled);
        let (dir, cut_short) = open_trial(&host);
        drop(cut_short);
        assert_eq!(resume(dir.path(), "r1", &host), None);
        assert_eq!(*host.starts.borrow(), 0);
    }

    #[test]
    fn runtime_trial_begin_refusal_names_the_trial_runtime() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        assert_eq!(
            refusal(dir.path()).as_deref(),
            Some("runtime r2 is in its health trial")
        );
    }

    #[test]
    fn runtime_trial_begin_refusal_is_none_without_a_marker() {
        let dir = TempDir::new().unwrap();
        assert_eq!(refusal(dir.path()), None);
    }

    #[test]
    fn runtime_trial_begin_refusal_is_none_for_an_os_marker() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let _ = begin(dir.path(), &manifest("r2", true), Some("r1"), None, &host);
        let path = pending_update_path_in(dir.path());
        let PendingLoad::Present(mut m) = load_pending_update_from(&path) else {
            panic!("marker missing");
        };
        m.kind = UpdateKind::Os;
        crate::os_update::write_pending_update_at(&m, &path).unwrap();
        assert_eq!(refusal(dir.path()), None);
    }
}
