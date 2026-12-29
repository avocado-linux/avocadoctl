//! Boot-time decision for a pending OS update.
//!
//! `decide` is a pure function of the marker and the facts the caller
//! gathered, so the whole decision table is testable without a device.

use crate::commands::image_adaptor::SystemdError;
use crate::health_gate::{gate_record, recorded_decision};
use crate::os_update::{PendingLoad, PendingUpdate, Phase};
use crate::outcome::{
    rollback_failed_reason, Outcome, OutcomeRecord, COMMIT_FAILED_NOTE, NO_CONDITIONS,
    STREAM_DIGEST_MISMATCH,
};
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
    // A write that never finished activated nothing, whichever slot booted, so
    // there is no new slot to commit or to put on trial.
    if phase == Phase::Writing {
        return BootAction::Interrupted;
    }
    if !identity_matches {
        return BootAction::Rollback;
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
    /// The outcome last recorded, whichever update it belongs to.
    fn last_outcome(&self, base_dir: &Path) -> Option<OutcomeRecord>;
    fn enter_trial(&self, base_dir: &Path) -> Result<(), String>;
    fn record(&self, base_dir: &Path, record: OutcomeRecord);
    fn clear_marker(&self, base_dir: &Path) -> Result<(), String>;
    fn reboot(&self) -> Result<(), SystemdError>;
    fn warn(&self, message: &str);
}

const IDENTITY_MISMATCH: &str = "booted OS does not match the pending update";
const INTERRUPTED: &str = "update interrupted before it was activated";
/// An abandoned apply got further: it did activate its slot.
const ABANDONED: &str = "update activated its slot but did not complete";
/// Note on a commit made because the marker could not be moved into the trial.
const TRIAL_UNAVAILABLE: &str = "trial unavailable";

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
            if let Err(e) = host.enter_trial(base_dir) {
                // A marker left in neither the trial nor committed waits for
                // a gate that will never act on it, so commit as the
                // gate-unavailable path does. The runtime is already promoted.
                host.warn(&format!(
                    "could not enter the health trial ({e}); committing without the health gate"
                ));
                return commit_and_clear(marker, base_dir, host, Some(TRIAL_UNAVAILABLE), false);
            }
            Ok(false)
        }
        BootAction::CommitAndClear { note } => {
            if note == Some(GATE_UNAVAILABLE) {
                host.warn("health gate unavailable; committing without the health gate");
            }
            commit_and_clear(marker, base_dir, host, note, true)
        }
        BootAction::Interrupted => {
            let mut record = gate_record(marker, Outcome::Interrupted);
            record.reason = Some(INTERRUPTED.to_string());
            host.record(base_dir, record);
            let _ = host.clear_marker(base_dir);
            Ok(false)
        }
        BootAction::Rollback => roll_back(marker, base_dir, host, IDENTITY_MISMATCH, None),
        // The cause the refusing apply knew; a marker an older build rejected
        // carries none, and every one of those was a digest mismatch.
        BootAction::RejectedRollback => roll_back(
            marker,
            base_dir,
            host,
            marker
                .reject_reason
                .as_deref()
                .unwrap_or(STREAM_DIGEST_MISMATCH),
            None,
        ),
    }
}

/// Commit, promote the runtime when asked, record and clear. Nothing reboots
/// on the success path. A commit that fails fails the update: every loader
/// reverts an uncommitted slot on its own within a few boots, so promoting the
/// new runtime here would leave the old OS running the new runtime's
/// extensions later. Roll back now instead, with no promotion, and return
/// whether that moved the boot target and sent the machine to reboot.
fn commit_and_clear(
    marker: &PendingUpdate,
    base_dir: &Path,
    host: &impl BootHost,
    note: Option<&'static str>,
    promote: bool,
) -> Result<bool, SystemdError> {
    if let Err(e) = host.commit(marker) {
        return roll_back(
            marker,
            base_dir,
            host,
            &format!("commit failed: {e}"),
            Some(COMMIT_FAILED_NOTE),
        );
    }
    if promote {
        host.promote_runtime(marker);
    }
    let mut record = gate_record(marker, Outcome::Verified);
    record.note = note.map(str::to_string);
    host.record(base_dir, record);
    let _ = host.clear_marker(base_dir);
    Ok(false)
}

/// Roll back, record, clear, and reboot when the target moved. A marker that
/// cannot be removed stops the reboot for every action, a rejected marker on
/// the rejected slot included: the next boot would find it, roll back and
/// reboot again, so the device stays up on this slot and logs instead.
fn roll_back(
    marker: &PendingUpdate,
    base_dir: &Path,
    host: &impl BootHost,
    reason: &str,
    note: Option<&str>,
) -> Result<bool, SystemdError> {
    let (mut record, moved) = match host.rollback(marker) {
        Ok(true) => (gate_record(marker, Outcome::RolledBack), true),
        Ok(false) => (gate_record(marker, Outcome::FailedNoRollback), false),
        Err(e) => {
            let mut r = gate_record(marker, Outcome::RollbackFailed);
            r.reason = Some(rollback_failed_reason(reason, &e));
            (r, false)
        }
    };
    if record.reason.is_none() {
        record.reason = Some(reason.to_string());
    }
    record.note = note.map(str::to_string);
    host.record(base_dir, record);
    if let Err(e) = host.clear_marker(base_dir) {
        host.warn(&format!(
            "the pending-update marker could not be removed ({e}); not rebooting, because \
             every later boot would find it and roll back again. The device stays up on \
             this slot until the marker is removed"
        ));
        return Ok(false);
    }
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
    /// An `Activated` marker written by the running boot: left untouched. Names
    /// the update so the merge's log line says which one it left alone.
    Deferred {
        update_id: Option<String>,
        applied_boot_id: String,
    },
}

/// Whether `load` is an `Activated` marker written by the boot that is still
/// running, so a merge must not decide it. An unreadable boot id, a marker
/// without `applied_boot_id`, or a different boot is not deferred.
pub(crate) fn deferred_same_boot(load: &PendingLoad, current_boot_id: Option<&str>) -> bool {
    match (load, current_boot_id) {
        (PendingLoad::Present(m), Some(current)) => {
            m.phase.effective() == Phase::Activated && m.applied_boot_id.as_deref() == Some(current)
        }
        _ => false,
    }
}

/// Why a marker whose abandoned apply could not be rolled back is rejected; it
/// is how a later request in the same boot knows to try again.
const ABANDONED_ROLLBACK_FAILED: &str = "rolling back an unfinished update failed";

/// Whether `load` is what an apply that failed or died after activating leaves
/// in the running boot: it names no runtime, and it carries the rollback actions
/// that can undo it. Without them nothing can, so such a marker stays deferred
/// and keeps being reported. One whose rollback already failed counts too.
pub(crate) fn abandoned_apply(load: &PendingLoad, current_boot_id: Option<&str>) -> bool {
    let (PendingLoad::Present(m), Some(current)) = (load, current_boot_id) else {
        return false;
    };
    let undecided = match m.phase.effective() {
        Phase::Activated => true,
        Phase::Rejected => m
            .reject_reason
            .as_deref()
            .is_some_and(|r| r.starts_with(ABANDONED_ROLLBACK_FAILED)),
        _ => false,
    };
    undecided
        && m.is_os_marker()
        && m.applied_boot_id.as_deref() == Some(current)
        && m.runtime_id.is_none()
        && m.rollback
            .as_ref()
            .is_some_and(|actions| !actions.is_empty())
}

/// Why an abandoned apply is still waiting to be rolled back, when its rollback
/// failed: the boot loader may select a slot nothing has checked.
pub(crate) fn failed_abandoned_rollback(base_dir: &Path) -> Option<String> {
    let path = crate::os_update::pending_update_path_in(base_dir);
    let PendingLoad::Present(m) = crate::os_update::load_pending_update_from(&path) else {
        return None;
    };
    (m.phase == Phase::Rejected && m.is_os_marker() && m.runtime_id.is_none())
        .then_some(m.reject_reason)
        .flatten()
        .filter(|r| r.starts_with(ABANDONED_ROLLBACK_FAILED))
}

/// Undo an abandoned apply. The device still runs the previous slot, so nothing
/// reboots and the caller goes on. A rollback that fails leaves the selected
/// slot unknown: the marker is kept as rejected, so the next boot rolls back
/// instead of running a slot nothing checked.
pub(crate) fn roll_back_abandoned(
    marker: &PendingUpdate,
    base_dir: &Path,
    host: &impl BootHost,
) -> Result<(), String> {
    let (outcome, reason, failed) = match host.rollback(marker) {
        Ok(_) => (Outcome::RolledBack, ABANDONED.to_string(), None),
        Err(e) => {
            let failed = format!("{ABANDONED_ROLLBACK_FAILED}: {e}");
            (
                Outcome::RollbackFailed,
                rollback_failed_reason(ABANDONED, &e),
                Some(failed),
            )
        }
    };
    let mut record = gate_record(marker, outcome);
    record.reason = Some(reason);
    host.record(base_dir, record);
    let Some(failed) = failed else {
        return host.clear_marker(base_dir);
    };
    if let Err(e) = crate::os_update::rewrite_marker_phase(base_dir, Phase::Rejected, Some(&failed))
    {
        host.warn(&format!("could not mark the update rejected: {e}"));
    }
    Err(failed)
}

/// `boot_pass` for the merge path: a deferred marker is left alone.
pub(crate) fn merge_boot_pass(
    load: PendingLoad,
    base_dir: &Path,
    current_boot_id: Option<&str>,
    identity_matches: impl FnOnce() -> bool,
    gate: impl FnOnce() -> GateState,
    in_initrd: bool,
    host: &impl BootHost,
) -> Result<BootPass, SystemdError> {
    if let (true, PendingLoad::Present(m), Some(current)) = (
        deferred_same_boot(&load, current_boot_id),
        &load,
        current_boot_id,
    ) {
        return Ok(BootPass::Deferred {
            update_id: m.update_id.clone(),
            applied_boot_id: current.to_string(),
        });
    }
    boot_pass(load, base_dir, identity_matches, gate, in_initrd, host)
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
    // A runtime trial is decided by the gate run after the boot, never here:
    // no commit, rollback, rewrite or reboot, in the initrd or on the real root.
    if !marker.is_os_marker() {
        return Ok(BootPass::Executed { moved: false });
    }
    // A trial the gate already decided, whose marker removal did not finish
    // (power cut after the record): deciding it again would roll back a second
    // time and overwrite the gate's reason, so only the removal is retried.
    if marker.phase.effective() == Phase::Trial
        && recorded_decision(host.last_outcome(base_dir), &marker).is_some()
    {
        if let Err(e) = host.clear_marker(base_dir) {
            host.warn(&format!(
                "the update was already decided but its marker could not be removed ({e})"
            ));
        }
        return Ok(BootPass::Executed { moved: false });
    }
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
    use crate::outcome::UpdateKind;

    fn marker(phase: &str, health: bool) -> PendingUpdate {
        let health_json = if health {
            r#","health":{"units":["a.service"]}"#
        } else {
            ""
        };
        serde_json::from_str(&format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","update_id":"u-1","phase":"{phase}"{health_json}}}"#
        ))
        .unwrap()
    }

    const ON: GateState = GateState::Enabled;
    const OFF: GateState = GateState::Unavailable;

    fn commit(note: Option<&'static str>) -> BootAction {
        BootAction::CommitAndClear { note }
    }

    /// Everything that keeps a good pending update from being rolled back.
    #[test]
    fn only_an_unfinished_apply_of_the_running_boot_counts_as_abandoned() {
        const FAILED: &str = "rolling back an unfinished update failed: exit 1";
        let abandoned = |edit: &dyn Fn(&mut PendingUpdate), current: Option<&str>| {
            let mut m: PendingUpdate = serde_json::from_str(
                r#"{"os_build_id":"b","verify":null,"previous_slot":"a","phase":"activated",
                    "rollback":[{"type":"command","command":["true"]}],
                    "applied_boot_id":"boot-1"}"#,
            )
            .unwrap();
            edit(&mut m);
            abandoned_apply(&PendingLoad::Present(m), current)
        };
        let now = Some("boot-1");

        assert!(abandoned(&|_| {}, now));
        assert!(abandoned(
            &|m| {
                m.phase = Phase::Rejected;
                m.reject_reason = Some(FAILED.to_string());
            },
            now
        ));

        assert!(!abandoned(&|_| {}, Some("boot-2")), "another boot");
        assert!(!abandoned(&|_| {}, None), "no boot id to compare");
        assert!(!abandoned(&|m| m.applied_boot_id = None, now));
        assert!(!abandoned(&|m| m.applied_boot_id = None, None));
        assert!(!abandoned(&|m| m.rollback = None, now), "nothing to run");
        assert!(!abandoned(&|m| m.rollback = Some(Vec::new()), now));
        assert!(!abandoned(&|m| m.runtime_id = Some("rt".into()), now));
        assert!(!abandoned(&|m| m.kind = UpdateKind::Runtime, now));
        assert!(!abandoned(&|m| m.phase = Phase::Writing, now));
        assert!(!abandoned(&|m| m.phase = Phase::Trial, now));
        assert!(!abandoned(&|m| m.phase = Phase::Rejected, now), "no reason");
        assert!(!abandoned(
            &|m| {
                m.phase = Phase::Rejected;
                m.reject_reason = Some("stream digest mismatch".to_string());
            },
            now
        ));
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
    fn boot_decision_writing_is_interrupted_whatever_the_identity() {
        // A match means the interrupted write never switched the boot target,
        // so there is no slot to commit or to trial.
        for health in [false, true] {
            for matches in [false, true] {
                assert_eq!(
                    decide(&marker("writing", health), matches, false, ON),
                    BootAction::Interrupted,
                    "health={health} matches={matches}"
                );
            }
        }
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
        for phase in ["activated", "somethingnew"] {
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
        enter_trial_error: Option<&'static str>,
        clear_error: Option<&'static str>,
        warnings: RefCell<Vec<String>>,
        last_outcome: Option<OutcomeRecord>,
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
        fn enter_trial(&self, _base_dir: &Path) -> Result<(), String> {
            self.log("enter_trial");
            self.enter_trial_error
                .map_or(Ok(()), |e| Err(e.to_string()))
        }
        fn last_outcome(&self, _base_dir: &Path) -> Option<OutcomeRecord> {
            self.last_outcome.clone()
        }
        fn record(&self, _base_dir: &Path, record: OutcomeRecord) {
            self.log("record");
            self.records.borrow_mut().push(record);
        }
        fn clear_marker(&self, _base_dir: &Path) -> Result<(), String> {
            self.log("clear");
            self.clear_error.map_or(Ok(()), |e| Err(e.to_string()))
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
        fn warn(&self, message: &str) {
            self.warnings.borrow_mut().push(message.to_string());
        }
    }

    fn run(action: BootAction, host: &FakeHost) -> Result<bool, SystemdError> {
        execute_on(action, &marker("activated", false), host)
    }

    fn execute_on(
        action: BootAction,
        marker: &PendingUpdate,
        host: &FakeHost,
    ) -> Result<bool, SystemdError> {
        execute(action, marker, Path::new("/base"), host)
    }

    fn marker_with_ids(runtime: Option<&str>, previous: Option<&str>) -> PendingUpdate {
        let mut m = marker("activated", false);
        m.runtime_id = runtime.map(str::to_string);
        m.previous_runtime_id = previous.map(str::to_string);
        m
    }

    #[test]
    fn boot_record_mismatch_rollback_records_both_runtime_ids_and_kind_os() {
        let host = FakeHost::default();
        let m = marker_with_ids(Some("r2"), Some("r1"));
        let moved = execute_on(BootAction::Rollback, &m, &host).unwrap();
        assert!(moved);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RolledBack);
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
        assert_eq!(rec.previous_runtime_id.as_deref(), Some("r1"));
        assert_eq!(rec.kind, Some(crate::outcome::UpdateKind::Os));
    }

    #[test]
    fn boot_record_verified_commit_without_health_records_the_new_runtime_id() {
        let host = FakeHost::default();
        let m = marker_with_ids(Some("r2"), Some("r1"));
        execute_on(BootAction::CommitAndClear { note: None }, &m, &host).unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
        assert_eq!(rec.previous_runtime_id.as_deref(), Some("r1"));
    }

    #[test]
    fn boot_record_commit_failed_rollback_records_the_runtime_ids() {
        let host = FakeHost {
            commit_error: Some("efibootmgr exploded"),
            ..Default::default()
        };
        let m = marker_with_ids(Some("r2"), Some("r1"));
        execute_on(BootAction::CommitAndClear { note: None }, &m, &host).unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RolledBack);
        assert_eq!(rec.note.as_deref(), Some("commit failed"));
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
        assert_eq!(rec.previous_runtime_id.as_deref(), Some("r1"));
    }

    #[test]
    fn boot_record_marker_without_ids_still_records_with_none() {
        let host = FakeHost::default();
        let m = marker_with_ids(None, None);
        execute_on(BootAction::Rollback, &m, &host).unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RolledBack);
        assert_eq!(rec.runtime_id, None);
        assert_eq!(rec.previous_runtime_id, None);
        assert_eq!(rec.kind, Some(crate::outcome::UpdateKind::Os));
    }

    #[test]
    fn boot_record_falls_back_to_the_promoted_runtime_id() {
        let host = FakeHost::default();
        let mut m = marker_with_ids(None, Some("r1"));
        m.promoted_runtime_id = Some("r2".to_string());
        execute_on(BootAction::CommitAndClear { note: None }, &m, &host).unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.runtime_id.as_deref(), Some("r2"));
    }

    #[test]
    fn boot_record_only_the_host_reboots_after_a_moved_rollback() {
        let host = FakeHost::default();
        let m = marker_with_ids(Some("r2"), Some("r1"));
        execute_on(BootAction::Rollback, &m, &host).unwrap();
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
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
    fn boot_exec_commit_error_rolls_back_without_promoting_and_reboots() {
        let host = FakeHost {
            commit_error: Some("efibootmgr exploded"),
            ..Default::default()
        };
        let moved = run(BootAction::CommitAndClear { note: None }, &host).unwrap();
        assert!(moved);
        assert_eq!(
            host.calls(),
            ["commit", "rollback", "record", "clear", "reboot"]
        );
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RolledBack);
        assert_eq!(
            rec.reason.as_deref(),
            Some("commit failed: efibootmgr exploded")
        );
        assert_eq!(rec.note.as_deref(), Some("commit failed"));
    }

    #[test]
    fn boot_exec_commit_error_with_a_failed_rollback_records_rollback_failed_and_no_reboot() {
        let host = FakeHost {
            commit_error: Some("efibootmgr exploded"),
            rollback: Some(Err("slot write failed")),
            ..Default::default()
        };
        let moved = run(BootAction::CommitAndClear { note: None }, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["commit", "rollback", "record", "clear"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::RollbackFailed);
        assert_eq!(
            rec.reason.as_deref(),
            Some("commit failed: efibootmgr exploded; rollback failed: slot write failed")
        );
        assert_eq!(rec.note.as_deref(), Some("commit failed"));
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
        assert_eq!(
            rec.reason.as_deref(),
            Some("booted OS does not match the pending update; rollback failed: slot write failed")
        );
    }

    #[test]
    fn boot_exec_rollback_with_a_marker_that_cannot_be_cleared_records_and_does_not_reboot() {
        let host = FakeHost {
            clear_error: Some("read-only file system"),
            ..Default::default()
        };
        let moved = run(BootAction::Rollback, &host).unwrap();
        assert!(!moved);
        assert_eq!(host.calls(), ["rollback", "record", "clear"]);
        assert_eq!(host.records.borrow()[0].outcome, Outcome::RolledBack);
        assert!(host.warnings.borrow()[0].contains("not rebooting"));
    }

    #[test]
    fn boot_exec_enter_trial_failure_commits_once_with_the_trial_unavailable_note() {
        let host = FakeHost {
            enter_trial_error: Some("no space left on device"),
            ..Default::default()
        };
        assert!(!run(BootAction::EnterTrial, &host).unwrap());
        assert_eq!(
            host.calls(),
            ["promote", "enter_trial", "commit", "record", "clear"]
        );
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.note.as_deref(), Some("trial unavailable"));
        assert!(host.warnings.borrow()[0].contains("no space left on device"));
    }

    #[test]
    fn boot_exec_gate_unavailable_commit_logs_a_warning_and_a_plain_commit_does_not() {
        let host = FakeHost::default();
        run(commit(Some("gate unavailable")), &host).unwrap();
        assert_eq!(host.warnings.borrow().len(), 1);
        assert!(host.warnings.borrow()[0].contains("gate unavailable"));
        let plain = FakeHost::default();
        run(commit(None), &plain).unwrap();
        assert!(plain.warnings.borrow().is_empty());
    }

    #[test]
    fn boot_exec_rollback_error_reason_keeps_the_cause_and_the_error() {
        let host = FakeHost {
            rollback: Some(Err("slot write failed")),
            ..Default::default()
        };
        run(BootAction::Rollback, &host).unwrap();
        let reason = host.records.borrow()[0].reason.clone().unwrap();
        assert!(
            reason.contains(IDENTITY_MISMATCH) && reason.contains("slot write failed"),
            "{reason}"
        );
    }

    #[test]
    fn boot_exec_pass_on_the_real_root_with_the_gate_unavailable_commits_with_the_note() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Present(marker("activated", true)),
            Path::new("/b"),
            || true,
            || GateState::Unavailable,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: false })));
        assert_eq!(host.calls(), ["commit", "promote", "record", "clear"]);
        let rec = host.records.borrow()[0].clone();
        assert_eq!(rec.outcome, Outcome::Verified);
        assert_eq!(rec.note.as_deref(), Some("gate unavailable"));
    }

    #[test]
    fn boot_exec_pass_on_the_real_root_with_the_gate_enabled_enters_the_trial() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Present(marker("activated", true)),
            Path::new("/b"),
            || true,
            || GateState::Enabled,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: false })));
        assert_eq!(host.calls(), ["promote", "enter_trial"]);
        assert!(host.records.borrow().is_empty());
    }

    /// A trial marker whose own update the gate already decided.
    fn decided_trial(outcome: Outcome) -> (PendingUpdate, OutcomeRecord) {
        let mut m = marker("trial", true);
        m.update_id = Some("u-1".to_string());
        let mut rec = OutcomeRecord::for_marker(&m, outcome);
        rec.reason = Some("unit a.service is inactive".to_string());
        (m, rec)
    }

    #[test]
    fn boot_exec_pass_over_a_trial_the_gate_already_decided_only_removes_the_marker() {
        // The gate recorded rolled_back, then power was cut before it removed
        // the marker: this boot is on the previous slot and must neither roll
        // back again nor overwrite the gate's reason.
        for outcome in [Outcome::RolledBack, Outcome::Verified] {
            let (m, rec) = decided_trial(outcome);
            let host = FakeHost {
                last_outcome: Some(rec),
                ..Default::default()
            };
            let pass = boot_pass(
                PendingLoad::Present(m),
                Path::new("/b"),
                || false,
                || GateState::Enabled,
                false,
                &host,
            );
            assert!(matches!(pass, Ok(BootPass::Executed { moved: false })));
            assert_eq!(host.calls(), ["clear"], "{outcome:?}");
            assert!(host.records.borrow().is_empty());
        }
    }

    #[test]
    fn boot_exec_pass_over_a_trial_with_another_updates_outcome_still_decides() {
        let (m, mut rec) = decided_trial(Outcome::RolledBack);
        rec.update_id = Some("u-0".to_string());
        let host = FakeHost {
            last_outcome: Some(rec),
            ..Default::default()
        };
        let pass = boot_pass(
            PendingLoad::Present(m),
            Path::new("/b"),
            || false,
            || GateState::Enabled,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: true })));
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn boot_exec_pass_over_a_rejected_marker_ignores_a_recorded_outcome() {
        // The rollback of a rejected marker failed and was recorded with the
        // marker's id; the next boot exists to retry it.
        let mut m = marker("rejected", false);
        m.update_id = Some("u-1".to_string());
        let host = FakeHost {
            last_outcome: Some(OutcomeRecord::for_marker(&m, Outcome::RollbackFailed)),
            ..Default::default()
        };
        let pass = boot_pass(
            PendingLoad::Present(m),
            Path::new("/b"),
            || true,
            || GateState::Enabled,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: true })));
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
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

    /// One boot pass over a marker that can never be removed. For a rejected
    /// marker the identity check plays no part: the device may be on the
    /// rejected slot (the loader came back to it) or on the previous one.
    fn stuck_marker_pass(action: BootAction, phase: &str) -> FakeHost {
        let host = FakeHost {
            clear_error: Some("read-only file system"),
            ..Default::default()
        };
        execute_on(action, &marker(phase, false), &host).unwrap();
        host
    }

    #[test]
    fn boot_exec_rejected_rollback_with_a_marker_that_cannot_be_removed_stays_up_and_logs() {
        let host = stuck_marker_pass(BootAction::RejectedRollback, "rejected");
        assert_eq!(host.calls(), ["rollback", "record", "clear"]);
        let warning = host.warnings.borrow()[0].clone();
        assert!(
            warning.contains("could not be removed") && warning.contains("not rebooting"),
            "{warning}"
        );
    }

    #[test]
    fn boot_exec_rejected_marker_that_cannot_be_removed_never_reboots_across_ten_boots() {
        // Both passes of ten boots (initrd and real root), each seeing the
        // same stuck rejected marker and a rollback that reports it moved.
        let reboots: usize = (0..20)
            .map(|_| stuck_marker_pass(BootAction::RejectedRollback, "rejected"))
            .map(|host| host.calls().iter().filter(|c| *c == "reboot").count())
            .sum();
        assert_eq!(reboots, 0);
    }

    #[test]
    fn boot_exec_activated_mismatch_with_a_marker_that_cannot_be_removed_does_not_reboot() {
        let host = stuck_marker_pass(BootAction::Rollback, "activated");
        assert_eq!(host.calls(), ["rollback", "record", "clear"]);
    }

    #[test]
    fn boot_exec_rejected_rollback_with_a_removable_marker_still_reboots() {
        let host = FakeHost::default();
        execute_on(
            BootAction::RejectedRollback,
            &marker("rejected", false),
            &host,
        )
        .unwrap();
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn boot_exec_rejected_rollback_records_the_reason_the_marker_carries() {
        let host = FakeHost::default();
        let mut m = marker("rejected", false);
        m.reject_reason = Some("stream refused after an activating write: EIO".to_string());
        execute_on(BootAction::RejectedRollback, &m, &host).unwrap();
        let rec = host.records.borrow()[0].clone();
        assert_eq!(
            rec.reason.as_deref(),
            Some("stream refused after an activating write: EIO")
        );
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

    // --- runtime_trial_boot_*: the gate after the boot decides a runtime trial ---

    fn runtime_trial_marker() -> PendingUpdate {
        serde_json::from_str(
            r#"{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"","update_id":"u-1","phase":"trial","kind":"runtime","runtime_id":"r2","previous_runtime_id":"r1","health":{"units":["app.service"]}}"#,
        )
        .unwrap()
    }

    fn runtime_trial_boot(
        in_initrd: bool,
        identity: bool,
    ) -> (BootPass, FakeHost, Vec<u8>, Vec<u8>) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = crate::os_update::pending_update_path_in(dir.path());
        crate::os_update::write_pending_update_at(&runtime_trial_marker(), &path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let host = FakeHost::default();
        let pass = boot_pass(
            crate::os_update::load_pending_update_from(&path),
            dir.path(),
            || identity,
            || OFF,
            in_initrd,
            &host,
        )
        .unwrap();
        let after = std::fs::read(&path).unwrap();
        (pass, host, before, after)
    }

    #[test]
    fn runtime_trial_boot_initrd_pass_leaves_marker_and_requests_nothing() {
        for identity in [true, false] {
            let (pass, host, before, after) = runtime_trial_boot(true, identity);
            assert!(
                matches!(pass, BootPass::Executed { moved: false }),
                "{pass:?}"
            );
            assert_eq!(before, after);
            assert!(host.calls().is_empty(), "{:?}", host.calls());
            assert!(host.records.borrow().is_empty());
        }
    }

    #[test]
    fn runtime_trial_boot_real_root_pass_leaves_marker_and_requests_nothing() {
        for identity in [true, false] {
            let (pass, host, before, after) = runtime_trial_boot(false, identity);
            assert!(
                matches!(pass, BootPass::Executed { moved: false }),
                "{pass:?}"
            );
            assert_eq!(before, after);
            assert!(host.calls().is_empty(), "{:?}", host.calls());
            assert!(host.records.borrow().is_empty());
        }
    }

    #[test]
    fn runtime_trial_boot_os_marker_in_trial_still_commits_on_the_root_without_the_gate() {
        let host = FakeHost::default();
        let pass = boot_pass(
            PendingLoad::Present(marker("trial", true)),
            Path::new("/b"),
            || true,
            || OFF,
            false,
            &host,
        );
        assert!(matches!(pass, Ok(BootPass::Executed { moved: false })));
        assert_eq!(host.calls(), ["commit", "promote", "record", "clear"]);
    }

    // --- deferred_*: a merge in the boot that applied the update ---

    fn applied_marker(phase: &str, boot: Option<&str>) -> PendingUpdate {
        let mut m = marker(phase, false);
        m.applied_boot_id = boot.map(str::to_string);
        m
    }

    /// Writes `m` to a marker file, runs the merge-path boot pass on it as the
    /// boot `current`, and returns the pass, the host and the file's bytes
    /// before and after.
    fn merge_pass(
        m: &PendingUpdate,
        current: Option<&str>,
        identity_matches: bool,
    ) -> (BootPass, FakeHost, Vec<u8>, Vec<u8>) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = crate::os_update::pending_update_path_in(dir.path());
        crate::os_update::write_pending_update_at(m, &path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let host = FakeHost::default();
        let pass = merge_boot_pass(
            crate::os_update::load_pending_update_from(&path),
            dir.path(),
            current,
            || identity_matches,
            || ON,
            false,
            &host,
        )
        .unwrap();
        let after = std::fs::read(&path).unwrap();
        (pass, host, before, after)
    }

    #[test]
    fn deferred_same_boot_mismatching_identity_leaves_marker_and_slots_alone() {
        let m = applied_marker("activated", Some("boot-1"));
        let (pass, host, before, after) = merge_pass(&m, Some("boot-1"), false);
        assert!(matches!(pass, BootPass::Deferred { .. }), "{pass:?}");
        assert_eq!(before, after);
        assert!(host.calls().is_empty(), "{:?}", host.calls());
        assert!(host.records.borrow().is_empty());
    }

    #[test]
    fn deferred_same_boot_matching_identity_is_not_committed_or_entered_into_trial() {
        let m = applied_marker("activated", Some("boot-1"));
        let (pass, host, before, after) = merge_pass(&m, Some("boot-1"), true);
        assert!(matches!(pass, BootPass::Deferred { .. }), "{pass:?}");
        assert_eq!(before, after);
        assert!(host.calls().is_empty(), "{:?}", host.calls());
    }

    #[test]
    fn deferred_a_different_recorded_boot_rolls_back_as_before() {
        let m = applied_marker("activated", Some("boot-1"));
        let (pass, host, _, _) = merge_pass(&m, Some("boot-2"), false);
        assert!(
            matches!(pass, BootPass::Executed { moved: true }),
            "{pass:?}"
        );
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn deferred_a_different_recorded_boot_commits_as_before() {
        let m = applied_marker("activated", Some("boot-1"));
        let (pass, host, _, _) = merge_pass(&m, Some("boot-2"), true);
        assert!(
            matches!(pass, BootPass::Executed { moved: false }),
            "{pass:?}"
        );
        assert_eq!(host.calls(), ["commit", "promote", "record", "clear"]);
    }

    #[test]
    fn deferred_a_marker_without_the_field_is_decided_as_before() {
        let m = applied_marker("activated", None);
        let (pass, host, _, _) = merge_pass(&m, Some("boot-1"), false);
        assert!(
            matches!(pass, BootPass::Executed { moved: true }),
            "{pass:?}"
        );
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn deferred_an_unreadable_boot_id_is_decided_as_before() {
        let m = applied_marker("activated", Some("boot-1"));
        let (pass, host, _, _) = merge_pass(&m, None, false);
        assert!(
            matches!(pass, BootPass::Executed { moved: true }),
            "{pass:?}"
        );
        assert_eq!(host.calls(), ["rollback", "record", "clear", "reboot"]);
    }

    #[test]
    fn deferred_only_an_activated_marker_is_skipped() {
        for phase in ["writing", "trial", "rejected"] {
            let m = applied_marker(phase, Some("boot-1"));
            let (pass, _, _, _) = merge_pass(&m, Some("boot-1"), false);
            assert!(!matches!(pass, BootPass::Deferred { .. }), "{phase}");
        }
    }

    #[test]
    fn deferred_a_missing_marker_is_not_deferred() {
        assert!(!deferred_same_boot(&PendingLoad::Missing, Some("boot-1")));
    }
}
