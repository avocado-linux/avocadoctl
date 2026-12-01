//! Boot-time decision for a pending OS update.
//!
//! `decide` is a pure function of the marker and the facts the caller
//! gathered, so the whole decision table is testable without a device.

use crate::commands::image_adaptor::SystemdError;
use crate::os_update::{PendingLoad, PendingUpdate, Phase};
use crate::outcome::{Outcome, OutcomeRecord};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAction {
    CommitAndClear { note: Option<&'static str> },
    EnterTrial,
    KeepTrial,
    Rollback,
    Interrupted,
    RejectedRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    Enabled,
    Unavailable,
}

const GATE_UNAVAILABLE: &str = "gate unavailable";
const NO_CONDITIONS: &str = "no conditions";

/// Map the exit status of `systemctl is-enabled --quiet`. `None` means the
/// command could not run.
pub fn gate_state_from_status(status: Option<i32>) -> GateState {
    match status {
        Some(0) => GateState::Enabled,
        _ => GateState::Unavailable,
    }
}

pub fn gate_unit_state() -> GateState {
    let status = Command::new("systemctl")
        .args(["is-enabled", "--quiet", "avocado-update-health.service"])
        .status()
        .ok()
        .and_then(|s| s.code());
    gate_state_from_status(status)
}

pub fn decide(
    marker: &PendingUpdate,
    identity_matches: bool,
    in_initrd: bool,
    gate: GateState,
) -> BootAction {
    let phase = marker.phase.effective();
    if phase == Phase::Rejected {
        return BootAction::RejectedRollback;
    }
    if !identity_matches {
        return if phase == Phase::Writing {
            BootAction::Interrupted
        } else {
            BootAction::Rollback
        };
    }
    // The gate unit only exists on the real root; the initrd always defers.
    let gate_open = in_initrd || gate == GateState::Enabled;
    let commit = |note| BootAction::CommitAndClear { note: Some(note) };
    match (phase, marker.health.is_some()) {
        (Phase::Trial, true) if gate_open => BootAction::KeepTrial,
        (Phase::Trial, true) => commit(GATE_UNAVAILABLE),
        (Phase::Trial, false) if in_initrd => BootAction::KeepTrial,
        (Phase::Trial, false) => commit(NO_CONDITIONS),
        (_, true) if gate_open => BootAction::EnterTrial,
        (_, true) => commit(GATE_UNAVAILABLE),
        (_, false) => BootAction::CommitAndClear { note: None },
    }
}

/// Everything `execute` does to the machine, behind a seam so the order of
/// effects can be asserted without a device.
pub(crate) trait BootHost {
    fn commit(&self, marker: &PendingUpdate) -> Result<(), String>;
    /// `Ok(true)` when the boot target moved, `Ok(false)` when the marker
    /// carries no rollback actions.
    fn rollback(&self, marker: &PendingUpdate) -> Result<bool, String>;
    fn promote_runtime(&self, marker: &PendingUpdate);
    fn enter_trial(&self, base_dir: &Path);
    fn record(&self, base_dir: &Path, record: OutcomeRecord);
    fn clear_marker(&self, base_dir: &Path);
    fn reboot(&self) -> Result<(), SystemdError>;
}

const STREAM_DIGEST_MISMATCH: &str = "stream digest mismatch";
const IDENTITY_MISMATCH: &str = "booted OS does not match the pending update";
const INTERRUPTED: &str = "update interrupted before it was activated";

fn record_for(marker: &PendingUpdate, outcome: Outcome) -> OutcomeRecord {
    let mut record = OutcomeRecord::new(outcome);
    record.os_build_id = Some(marker.os_build_id.clone());
    record.previous_slot = Some(marker.previous_slot.clone());
    record.new_slot = marker.new_slot.clone();
    record
}

/// Carry out `action`. Returns `Ok(true)` when a rollback moved the boot
/// target and the machine was sent to reboot, so the caller must not go on to
/// merge extensions on the failed slot.
///
/// In every terminal case the outcome is recorded before the marker is cleared
/// and before any reboot: a reboot may cut the process off, and a cleared
/// marker with no record leaves nothing that says what happened.
pub(crate) fn execute(
    action: BootAction,
    marker: &PendingUpdate,
    base_dir: &Path,
    host: &impl BootHost,
) -> Result<bool, SystemdError> {
    match action {
        BootAction::KeepTrial => Ok(false),
        BootAction::EnterTrial => {
            host.promote_runtime(marker);
            host.enter_trial(base_dir);
            Ok(false)
        }
        BootAction::CommitAndClear { note } => {
            let committed = host.commit(marker);
            host.promote_runtime(marker);
            let mut record = match &committed {
                Ok(()) => record_for(marker, Outcome::Verified),
                Err(e) => {
                    let mut r = record_for(marker, Outcome::CommitFailed);
                    r.reason = Some(e.clone());
                    r
                }
            };
            record.note = note.map(str::to_string);
            host.record(base_dir, record);
            host.clear_marker(base_dir);
            Ok(false)
        }
        BootAction::Interrupted => {
            let mut record = record_for(marker, Outcome::Interrupted);
            record.reason = Some(INTERRUPTED.to_string());
            host.record(base_dir, record);
            host.clear_marker(base_dir);
            Ok(false)
        }
        BootAction::Rollback => roll_back(marker, base_dir, host, IDENTITY_MISMATCH),
        BootAction::RejectedRollback => roll_back(marker, base_dir, host, STREAM_DIGEST_MISMATCH),
    }
}

fn roll_back(
    marker: &PendingUpdate,
    base_dir: &Path,
    host: &impl BootHost,
    reason: &str,
) -> Result<bool, SystemdError> {
    let (mut record, moved) = match host.rollback(marker) {
        Ok(true) => (record_for(marker, Outcome::RolledBack), true),
        Ok(false) => (record_for(marker, Outcome::FailedNoRollback), false),
        Err(e) => {
            let mut r = record_for(marker, Outcome::RollbackFailed);
            r.reason = Some(e);
            (r, false)
        }
    };
    if record.reason.is_none() {
        record.reason = Some(reason.to_string());
    }
    host.record(base_dir, record);
    host.clear_marker(base_dir);
    if moved {
        host.reboot()?;
    }
    Ok(moved)
}

/// What one boot pass found and did.
#[derive(Debug)]
pub(crate) enum BootPass {
    NoMarker,
    /// The marker exists but could not be read; nothing was changed. Carries
    /// the message, which names the file.
    Unreadable(String),
    Executed {
        moved: bool,
    },
}

/// Load-decide-execute for one boot pass. `identity_matches` and `gate` are
/// closures so neither runs for a missing or unreadable marker, and the caller
/// decides how the gate is probed (never by spawning `systemctl` in the initrd).
pub(crate) fn boot_pass(
    load: PendingLoad,
    base_dir: &Path,
    identity_matches: impl FnOnce() -> bool,
    gate: impl FnOnce() -> GateState,
    in_initrd: bool,
    host: &impl BootHost,
) -> Result<BootPass, SystemdError> {
    let marker = match load {
        PendingLoad::Missing => return Ok(BootPass::NoMarker),
        PendingLoad::Unreadable(msg) => return Ok(BootPass::Unreadable(msg)),
        PendingLoad::Present(m) => m,
    };
    let matches = identity_matches();
    // `decide` ignores the gate in the initrd, where the unit does not exist.
    let gate = if in_initrd {
        GateState::Enabled
    } else {
        gate()
    };
    let action = decide(&marker, matches, in_initrd, gate);
    let moved = execute(action, &marker, base_dir, host)?;
    Ok(BootPass::Executed { moved })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(phase: &str, health: bool) -> PendingUpdate {
        let health_json = if health {
            r#","health":{"units":["a.service"]}"#
        } else {
            ""
        };
        serde_json::from_str(&format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"{phase}"{health_json}}}"#
        ))
        .unwrap()
    }

    const ON: GateState = GateState::Enabled;
    const OFF: GateState = GateState::Unavailable;

    fn commit(note: Option<&'static str>) -> BootAction {
        BootAction::CommitAndClear { note }
    }

    #[test]
    fn boot_decision_rejected_rolls_back_whatever_the_inputs() {
        for health in [false, true] {
            for matches in [false, true] {
                for initrd in [false, true] {
                    for gate in [ON, OFF] {
                        assert_eq!(
                            decide(&marker("rejected", health), matches, initrd, gate),
                            BootAction::RejectedRollback
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn boot_decision_mismatch_in_writing_is_interrupted() {
        assert_eq!(
            decide(&marker("writing", false), false, false, ON),
            BootAction::Interrupted
        );
    }

    #[test]
    fn boot_decision_mismatch_elsewhere_rolls_back() {
        for phase in ["activated", "trial", "somethingnew"] {
            assert_eq!(
                decide(&marker(phase, true), false, true, ON),
                BootAction::Rollback,
                "{phase}"
            );
        }
    }

    #[test]
    fn boot_decision_match_without_health_commits_with_no_note() {
        for phase in ["writing", "activated", "somethingnew"] {
            assert_eq!(
                decide(&marker(phase, false), true, false, ON),
                commit(None),
                "{phase}"
            );
        }
    }

    #[test]
    fn boot_decision_match_with_health_in_initrd_enters_trial() {
        assert_eq!(
            decide(&marker("activated", true), true, true, OFF),
            BootAction::EnterTrial
        );
    }

    #[test]
    fn boot_decision_match_with_health_on_root_gate_enabled_enters_trial() {
        assert_eq!(
            decide(&marker("activated", true), true, false, ON),
            BootAction::EnterTrial
        );
    }

    #[test]
    fn boot_decision_match_with_health_on_root_gate_unavailable_commits() {
        assert_eq!(
            decide(&marker("activated", true), true, false, OFF),
            commit(Some("gate unavailable"))
        );
    }

    #[test]
    fn boot_decision_trial_in_initrd_keeps_trial() {
        assert_eq!(
            decide(&marker("trial", true), true, true, OFF),
            BootAction::KeepTrial
        );
    }

    #[test]
    fn boot_decision_trial_on_root_gate_enabled_keeps_trial() {
        assert_eq!(
            decide(&marker("trial", true), true, false, ON),
            BootAction::KeepTrial
        );
    }

    #[test]
    fn boot_decision_trial_on_root_gate_unavailable_commits() {
        assert_eq!(
            decide(&marker("trial", true), true, false, OFF),
            commit(Some("gate unavailable"))
        );
    }

    #[test]
    fn boot_decision_trial_without_health_in_initrd_keeps_trial() {
        assert_eq!(
            decide(&marker("trial", false), true, true, ON),
            BootAction::KeepTrial
        );
    }

    #[test]
    fn boot_decision_trial_without_health_on_root_commits_no_conditions() {
        assert_eq!(
            decide(&marker("trial", false), true, false, ON),
            commit(Some("no conditions"))
        );
    }

    #[test]
    fn gate_state_zero_is_enabled() {
        assert_eq!(gate_state_from_status(Some(0)), GateState::Enabled);
    }

    #[test]
    fn gate_state_nonzero_or_unrunnable_is_unavailable() {
        for s in [Some(1), Some(4), None] {
            assert_eq!(gate_state_from_status(s), GateState::Unavailable, "{s:?}");
        }
    }

    // --- boot_exec_*: carrying out the decision against a recording host ---

    use crate::outcome::{Outcome, OutcomeRecord};
    use std::cell::RefCell;
    use std::path::Path;

    #[derive(Default)]
    struct FakeHost {
        calls: RefCell<Vec<String>>,
        records: RefCell<Vec<OutcomeRecord>>,
        commit_error: Option<&'static str>,
        rollback: Option<Result<bool, &'static str>>,
        reboot_error: bool,
    }

    impl FakeHost {
        fn log(&self, what: &str) {
            self.calls.borrow_mut().push(what.to_string());
        }
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl BootHost for FakeHost {
        fn commit(&self, _marker: &PendingUpdate) -> Result<(), String> {
            self.log("commit");
            self.commit_error.map_or(Ok(()), |e| Err(e.to_string()))
        }
        fn rollback(&self, _marker: &PendingUpdate) -> Result<bool, String> {
            self.log("rollback");
            self.rollback.unwrap_or(Ok(true)).map_err(|e| e.to_string())
        }
        fn promote_runtime(&self, _marker: &PendingUpdate) {
            self.log("promote");
        }
        fn enter_trial(&self, _base_dir: &Path) {
            self.log("enter_trial");
        }
        fn record(&self, _base_dir: &Path, record: OutcomeRecord) {
            self.log("record");
            self.records.borrow_mut().push(record);
        }
        fn clear_marker(&self, _base_dir: &Path) {
            self.log("clear");
        }
        fn reboot(&self) -> Result<(), SystemdError> {
            self.log("reboot");
            if self.reboot_error {
                return Err(SystemdError::ConfigurationError {
                    message: "reboot failed".to_string(),
                });
            }
            Ok(())
        }
    }

    fn run(action: BootAction, host: &FakeHost) -> Result<bool, SystemdError> {
        execute(
            action,
            &marker("activated", false),
            Path::new("/base"),
            host,
        )
    }

    #[test]
    fn boot_exec_commit_runs_commit_promotion_record_then_clear() {
        let host = FakeHost::default();
        let moved = run(BootAction::CommitAndClear { note: None }, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["commit", "promote", "record", "clear"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.note, None);
        assert_eq!(rec.os_build_id.as_deref(), Some("b"));
        assert_eq!(rec.previous_slot.as_deref(), Some("a"));
    }

    #[test]
    fn boot_exec_commit_error_records_commit_failed_and_still_promotes_and_clears() {
        let host = FakeHost {
            commit_error: Some("efibootmgr exploded"),
            ..Default::default()
        };
        run(BootAction::CommitAndClear { note: None }, &host).unwrap();
        assert_eq!(host.calls(), ["commit", "promote", "record", "clear"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::CommitFailed);
        assert_eq!(rec.reason.as_deref(), Some("efibootmgr exploded"));
    }

    #[test]
    fn boot_exec_commit_note_lands_in_the_record() {
        let host = FakeHost::default();
        run(
            BootAction::CommitAndClear {
                note: Some("gate unavailable"),
            },
            &host,
        )
        .unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
    }

    #[test]
    fn boot_exec_enter_trial_promotes_then_rewrites_and_nothing_else() {
        let host = FakeHost::default();
        let moved = run(BootAction::EnterTrial, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["promote", "enter_trial"]);
    }

    #[test]
    fn boot_exec_keep_trial_calls_no_host_method() {
        let host = FakeHost::default();
        assert!(!run(BootAction::KeepTrial, &host).unwrap());
        assert!(host.calls().is_empty());
    }

    #[test]
    fn boot_exec_rollback_that_moved_records_before_clear_and_reboot() {
        let host = FakeHost::default();
        let moved = run(BootAction::Rollback, &host).unwrap();
        assert!(moved);
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
        assert_eq!(host.records.borrow()[0].outcome, Outcome::RolledBack);
    }

    #[test]
    fn boot_exec_rollback_without_actions_records_failed_no_rollback_and_no_reboot() {
        let host = FakeHost {
            rollback: Some(Ok(false)),
            ..Default::default()
        };
        let moved = run(BootAction::Rollback, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["rollback", "record", "clear"]);
        assert_eq!(host.records.borrow()[0].outcome, Outcome::FailedNoRollback);
    }

    #[test]
    fn boot_exec_rollback_error_records_rollback_failed_and_no_reboot() {
        let host = FakeHost {
            rollback: Some(Err("slot write failed")),
            ..Default::default()
        };
        let moved = run(BootAction::Rollback, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["rollback", "record", "clear"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RollbackFailed);
        assert_eq!(rec.reason.as_deref(), Some("slot write failed"));
    }

    #[test]
    fn boot_exec_reboot_failure_surfaces_after_the_record_and_clear() {
        let host = FakeHost {
            reboot_error: true,
            ..Default::default()
        };
        assert!(run(BootAction::Rollback, &host).is_err());
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn boot_exec_interrupted_records_clears_and_runs_nothing_else() {
        let host = FakeHost::default();
        let moved = run(BootAction::Interrupted, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["record", "clear"]);
        assert_eq!(host.records.borrow()[0].outcome, Outcome::Interrupted);
    }

    #[test]
    fn boot_exec_rejected_rolls_back_with_the_digest_reason_and_never_commits() {
        let host = FakeHost::default();
        let moved = run(BootAction::RejectedRollback, &host).unwrap();
        assert!(moved);
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RolledBack);
        assert_eq!(rec.reason.as_deref(), Some("stream digest mismatch"));
    }

    #[test]
    fn boot_exec_unreadable_marker_reports_the_file_and_calls_nothing() {
        let host = FakeHost::default();
        let load = PendingLoad::Unreadable("cannot parse pending-update marker /b/p.json".into());
        let pass = boot_pass(
            load,
            Path::new("/b"),
            || panic!("identity must not be computed"),
            || panic!("gate must not be probed"),
            true,
            &host,
        );
        match pass {
            Ok(BootPass::Unreadable(msg)) => assert!(msg.contains("/b/p.json")),
            _ => panic!("expected Unreadable"),
        }
        assert!(host.calls().is_empty());
    }

    #[test]
    fn boot_exec_missing_marker_calls_nothing() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Missing,
            Path::new("/b"),
            || panic!("identity must not be computed"),
            || panic!("gate must not be probed"),
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::NoMarker)));
        assert!(host.calls().is_empty());
    }

    #[test]
    fn boot_exec_pass_over_a_trial_marker_in_the_initrd_changes_nothing() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Present(marker("trial", true)),
            Path::new("/b"),
            || true,
            || panic!("the gate is not probed in the initrd"),
            true,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: false })));
        assert!(host.calls().is_empty());
    }

    #[test]
    fn boot_exec_pass_decides_from_identity_and_gate() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Present(marker("activated", true)),
            Path::new("/b"),
            || false,
            || GateState::Enabled,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: true })));
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }
}
