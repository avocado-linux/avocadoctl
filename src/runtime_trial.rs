//! Health trial for a runtime update that needs no OS change.
//!
//! A runtime that declares `health` is activated under a runtime-kind marker
//! in phase `trial`; the health gate unit decides it. The host (systemd) sits
//! behind [`RuntimeTrialHost`] so the policy runs against a fake in tests.

use crate::boot_verify::{gate_unit_state, GateState};
use crate::manifest::RuntimeManifest;
use crate::os_update::{
    load_pending_update_from, pending_update_path_in, write_pending_update_at, PendingLoad,
    PendingUpdate, Phase,
};
use crate::outcome::{self, Outcome, OutcomeRecord, UpdateKind};
use std::path::Path;
use std::process::Command;

const GATE_UNIT: &str = "avocado-update-health.service";
const GATE_UNAVAILABLE: &str = "gate unavailable";

/// What `begin` decided for a runtime about to be activated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// The manifest declares no health: activate as before, nothing written.
    Skipped,
    /// A runtime-kind marker in phase `trial` was written.
    Started,
    /// The gate unit cannot run: activate without a trial. Carries the
    /// `verified` record to write once the activation has succeeded, so a
    /// failed activation leaves no record for a runtime that never went live.
    GateUnavailable(Box<OutcomeRecord>),
}

impl Begin {
    /// Record the untried activation. Call only after the runtime is active.
    pub fn record_after_activation(&self, base: &Path) {
        if let Begin::GateUnavailable(rec) = self {
            outcome::record_best_effort(base, rec);
        }
    }
}

pub trait RuntimeTrialHost {
    fn gate_state(&self) -> GateState;
    /// Ask systemd to start the gate unit, without waiting for it to finish.
    fn start_gate_unit(&self) -> Result<(), String>;
}

pub struct SystemHost;

impl RuntimeTrialHost for SystemHost {
    fn gate_state(&self) -> GateState {
        gate_unit_state()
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
/// ([`Begin::record_after_activation`]), because activating it under a trial
/// nothing can decide would leave the update refused forever.
pub fn begin(
    base: &Path,
    manifest: &RuntimeManifest,
    previous_runtime_id: Option<&str>,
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
        Box::new(rec)
    };
    if host.gate_state() != GateState::Enabled {
        eprintln!(
            "warning: {GATE_UNIT} is not enabled; runtime {} is activated without a health trial",
            manifest.id
        );
        return Begin::GateUnavailable(unavailable_record());
    }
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
        update_id: Some(uuid::Uuid::new_v4().to_string()),
        reject_reason: None,
        promoted_runtime_id: None,
        applied_boot_id: None,
        kind: UpdateKind::Runtime,
    };
    if let Err(e) = write_pending_update_at(&marker, &pending_update_path_in(base)) {
        eprintln!(
            "warning: could not write the runtime trial marker for {}: {e}",
            manifest.id
        );
        return Begin::GateUnavailable(unavailable_record());
    }
    Begin::Started
}

/// Ask the host to start the gate. A failed request is logged, never an error:
/// the marker is on disk, so the next boot's gate run still decides the trial.
pub fn start_gate(host: &impl RuntimeTrialHost) {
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
        start_error: Option<String>,
        starts: RefCell<u32>,
    }

    impl FakeHost {
        fn new(gate: GateState) -> Self {
            Self {
                gate,
                start_error: None,
                starts: RefCell::new(0),
            }
        }
    }

    impl RuntimeTrialHost for FakeHost {
        fn gate_state(&self) -> GateState {
            self.gate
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
        let result = begin(dir.path(), &manifest("r2", false), Some("r1"), &host);
        assert_eq!(result, Begin::Skipped);
        assert!(matches!(marker(dir.path()), PendingLoad::Missing));
        assert!(matches!(outcome_of(dir.path()), Loaded::Missing));
    }

    #[test]
    fn runtime_trial_begin_with_health_and_gate_writes_a_runtime_trial_marker() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        let result = begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        assert_eq!(result, Begin::Started);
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
        begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        let first = id_of(&dir);
        begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        assert_ne!(first, id_of(&dir));
    }

    #[test]
    fn runtime_trial_begin_with_unavailable_gate_writes_nothing_until_activation_is_recorded() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Unavailable);
        let result = begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        assert!(matches!(result, Begin::GateUnavailable(_)), "{result:?}");
        assert!(matches!(marker(dir.path()), PendingLoad::Missing));
        assert!(matches!(outcome_of(dir.path()), Loaded::Missing));
        result.record_after_activation(dir.path());
        let Loaded::Present(rec) = outcome_of(dir.path()) else {
            panic!("outcome missing");
        };
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.kind, Some(UpdateKind::Runtime));
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
        assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
    }

    #[test]
    fn runtime_trial_begin_with_unwritable_marker_activates_untried() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("no-such-dir");
        let host = FakeHost::new(GateState::Enabled);
        let result = begin(&missing, &manifest("r2", true), Some("r1"), &host);
        assert!(matches!(result, Begin::GateUnavailable(_)), "{result:?}");
        assert!(matches!(marker(&missing), PendingLoad::Missing));
    }

    #[test]
    fn runtime_trial_begin_never_starts_the_gate_itself() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        assert_eq!(*host.starts.borrow(), 0);
    }

    #[test]
    fn runtime_trial_begin_start_gate_requests_one_start() {
        let host = FakeHost::new(GateState::Enabled);
        start_gate(&host);
        assert_eq!(*host.starts.borrow(), 1);
    }

    #[test]
    fn runtime_trial_begin_failed_start_request_does_not_panic_or_return_an_error() {
        let mut host = FakeHost::new(GateState::Enabled);
        host.start_error = Some("refused".to_string());
        start_gate(&host);
        assert_eq!(*host.starts.borrow(), 1);
    }

    #[test]
    fn runtime_trial_begin_refusal_names_the_trial_runtime() {
        let dir = TempDir::new().unwrap();
        let host = FakeHost::new(GateState::Enabled);
        begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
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
        begin(dir.path(), &manifest("r2", true), Some("r1"), &host);
        let path = pending_update_path_in(dir.path());
        let PendingLoad::Present(mut m) = load_pending_update_from(&path) else {
            panic!("marker missing");
        };
        m.kind = UpdateKind::Os;
        crate::os_update::write_pending_update_at(&m, &path).unwrap();
        assert_eq!(refusal(dir.path()), None);
    }
}
