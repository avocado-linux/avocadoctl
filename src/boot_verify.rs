//! Boot-time decision for a pending OS update.
//!
//! `decide` is a pure function of the marker and the facts the caller
//! gathered, so the whole decision table is testable without a device.

use crate::os_update::{PendingUpdate, Phase};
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
}
