//! Post-reboot health gate: evaluates the conditions an update declared.
//!
//! All conditions must hold at the same check. The host (systemd, process
//! spawning, routing table, clock) sits behind [`HealthHost`] so the policy
//! runs against a fake clock in tests.

use crate::os_update::{HealthConfig, HealthNetwork, PendingLoad, PendingUpdate, Phase};
use crate::outcome::{
    rollback_failed_reason, Outcome, OutcomeRecord, COMMIT_FAILED_NOTE, NO_CONDITIONS,
};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest the gate sleeps between two checks.
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Longest a health command may run before its process group is killed.
pub const COMMAND_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutcome {
    Success,
    /// Exited with this nonzero status (-1 when killed by a signal).
    Status(i32),
    TimedOut,
    SpawnFailed(String),
}

pub trait HealthHost {
    /// `systemctl is-active` state of the unit, given at most `limit`;
    /// `unknown` when unreadable or out of time.
    fn unit_state(&self, unit: &str, limit: Duration) -> String;
    fn run_command(&self, argv: &[String], limit: Duration) -> CommandOutcome;
    fn has_default_route(&self) -> bool;
    fn sleep(&self, duration: Duration);
    /// Monotonic time since the host was created.
    fn elapsed(&self) -> Duration;
}

/// One pass over every condition; the first one that does not hold is the reason.
/// Each unit probe and command gets the shorter of its own limit and the
/// budget left before `deadline_at`, and none starts once that budget is
/// spent, so a check never runs past the deadline.
fn check_once(
    config: &HealthConfig,
    host: &impl HealthHost,
    deadline_at: Duration,
) -> Result<(), CheckFailure> {
    for unit in &config.units {
        let left = deadline_at.saturating_sub(host.elapsed());
        if left.is_zero() {
            return Err(CheckFailure::BudgetSpent(format!(
                "deadline spent before unit {unit} was checked"
            )));
        }
        let state = host.unit_state(unit, COMMAND_LIMIT.min(left));
        if state != "active" {
            return Err(CheckFailure::Failed(format!("unit {unit} is {state}")));
        }
    }
    for argv in &config.commands {
        let shown = format!("`{}`", argv.join(" "));
        let left = deadline_at.saturating_sub(host.elapsed());
        if left.is_zero() {
            return Err(CheckFailure::BudgetSpent(format!(
                "deadline spent before command {shown} ran"
            )));
        }
        let limit = COMMAND_LIMIT.min(left);
        let failed = |reason: String| Err(CheckFailure::Failed(reason));
        match host.run_command(argv, limit) {
            CommandOutcome::Success => {}
            CommandOutcome::Status(code) => {
                return failed(format!("command {shown} exited with status {code}"));
            }
            CommandOutcome::TimedOut if limit < COMMAND_LIMIT => {
                return failed(format!(
                    "command {shown} timed out at the deadline after {}s",
                    limit.as_secs()
                ));
            }
            CommandOutcome::TimedOut => {
                return failed(format!(
                    "command {shown} timed out after {}s",
                    limit.as_secs()
                ));
            }
            CommandOutcome::SpawnFailed(err) => {
                return failed(format!("command {shown} could not start: {err}"));
            }
        }
    }
    if config.network == HealthNetwork::DefaultRoute && !host.has_default_route() {
        return Err(CheckFailure::Failed("no default route".to_string()));
    }
    Ok(())
}

/// Why a check did not pass.
enum CheckFailure {
    /// A condition did not hold.
    Failed(String),
    /// The deadline ran out before a unit probe or a command could start, so
    /// this check says nothing new about the conditions.
    BudgetSpent(String),
}

/// The settle delay and the deadline are both counted from the start of the
/// gate: sleep the settle delay once, then re-check until every condition
/// holds at the same check or `deadline_seconds` have passed since the start.
pub fn evaluate(config: &HealthConfig, host: &impl HealthHost) -> Verdict {
    let start = host.elapsed();
    let deadline = Duration::from_secs(u64::from(config.deadline_seconds));
    host.sleep(Duration::from_secs(u64::from(config.settle_seconds)));
    let mut last_failure: Option<String> = None;
    loop {
        let reason = match check_once(config, host, start + deadline) {
            Ok(()) => return Verdict::Pass,
            Err(CheckFailure::Failed(reason)) => reason,
            // Keep the condition that failed last rather than reporting that
            // time ran out before it could be checked again.
            Err(CheckFailure::BudgetSpent(reason)) => last_failure.take().unwrap_or(reason),
        };
        let left = deadline.saturating_sub(host.elapsed().saturating_sub(start));
        if left.is_zero() {
            return Verdict::Fail(reason);
        }
        last_failure = Some(reason);
        host.sleep(POLL_INTERVAL.min(left));
    }
}

const RTF_UP: u32 = 0x1;
/// Set on IPv4 unreachable and prohibit routes (the kernel reports those as UP
/// too) and on the IPv6 null-entry rows. An IPv4 blackhole route carries no
/// REJECT bit; it is told apart by its `*` in the `Iface` column, which the
/// kernel prints for a route with no output device.
const RTF_REJECT: u32 = 0x0200;

/// A route that forwards: UP set and REJECT clear.
fn usable_route(flags: &str) -> bool {
    u32::from_str_radix(flags, 16).is_ok_and(|f| f & RTF_UP != 0 && f & RTF_REJECT == 0)
}

/// `/proc/net/route`: a row with destination and mask both zero that is UP,
/// not a reject route and has an output device. The file lists only the main routing table, so a
/// default route kept in another policy table is not seen.
pub fn ipv4_default_route(table: &str) -> bool {
    table.lines().skip(1).any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 8
            && f[0] != "*"
            && f[1] == "00000000"
            && f[7] == "00000000"
            && usable_route(f[3])
    })
}

/// `/proc/net/ipv6_route`: a row with an all-zero destination and prefix
/// length 0 that is UP and not a reject route.
pub fn ipv6_default_route(table: &str) -> bool {
    table.lines().any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 9 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" && usable_route(f[8])
    })
}

pub struct SystemHealthHost {
    started: Instant,
}

impl SystemHealthHost {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for SystemHealthHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthHost for SystemHealthHost {
    fn unit_state(&self, unit: &str, limit: Duration) -> String {
        // Bounded like a command: a stuck manager must not hold the gate past
        // its deadline. Its own process group, so a timeout kills it whole.
        let mut child = match Command::new("systemctl")
            .args(["is-active", "--", unit])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
        {
            Ok(child) => child,
            Err(_) => return "unknown".to_string(),
        };
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < limit => {
                    std::thread::sleep(Duration::from_millis(25))
                }
                _ => {
                    kill_group(&mut child);
                    return "unknown".to_string();
                }
            }
        }
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = std::io::Read::read_to_string(&mut stdout, &mut out);
        }
        let state = out.trim();
        if state.is_empty() {
            "unknown".to_string()
        } else {
            state.to_string()
        }
    }

    fn run_command(&self, argv: &[String], limit: Duration) -> CommandOutcome {
        let Some((program, args)) = argv.split_first() else {
            return CommandOutcome::SpawnFailed("empty command".to_string());
        };
        // Own process group so a timeout kills the command's children too and
        // nothing it spawns shares the gate's group.
        let mut child = match Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => return CommandOutcome::SpawnFailed(err.to_string()),
        };
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return match status.code() {
                        Some(0) => CommandOutcome::Success,
                        Some(code) => CommandOutcome::Status(code),
                        None => CommandOutcome::Status(-1),
                    };
                }
                Ok(None) if started.elapsed() >= limit => {
                    kill_group(&mut child);
                    return CommandOutcome::TimedOut;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(err) => {
                    kill_group(&mut child);
                    return CommandOutcome::SpawnFailed(err.to_string());
                }
            }
        }
    }

    fn has_default_route(&self) -> bool {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        ipv4_default_route(&read("/proc/net/route"))
            || ipv6_default_route(&read("/proc/net/ipv6_route"))
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

/// How long the gate waits for a killed command to be reaped. A process stuck
/// in uninterruptible I/O is not reaped until the I/O returns, and the gate
/// must still reach a decision.
const REAP_LIMIT: Duration = Duration::from_secs(5);

/// Kill the child's own process group, never ours. The reap is bounded by
/// [`REAP_LIMIT`]; a child that outlives it is logged and left behind, and the
/// command still counts as failed.
fn kill_group(child: &mut std::process::Child) {
    let pid = child.id();
    if !signal_group_and_reap(child, libc::SIGKILL, REAP_LIMIT) {
        eprintln!(
            "warning: health command (pid {pid}) was killed but not reaped within {}s; \
             leaving it behind",
            REAP_LIMIT.as_secs()
        );
    }
}

/// Send `signal` to the child's own process group (the pgid is confirmed to
/// equal the child's pid first, so it is never ours), then wait at most
/// `bound` for the child to exit. True when it was reaped.
fn signal_group_and_reap(
    child: &mut std::process::Child,
    signal: libc::c_int,
    bound: Duration,
) -> bool {
    let pid = child.id() as libc::pid_t;
    // SAFETY: plain syscalls on a pid this process spawned and has not yet reaped.
    unsafe {
        if libc::getpgid(pid) == pid {
            libc::killpg(pid, signal);
        } else {
            libc::kill(pid, signal);
        }
    }
    reap_within(child, bound)
}

/// Wait for `child` to exit for at most `bound`. True when it was reaped.
fn reap_within(child: &mut std::process::Child, bound: Duration) -> bool {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Err(_) => return false,
            Ok(None) if started.elapsed() >= bound => return false,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

/// Everything the gate does to the machine beyond evaluating conditions,
/// behind a seam so the order of effects can be asserted without a device.
pub trait GateHost: HealthHost {
    fn in_initrd(&self) -> bool;
    fn load_marker(&self) -> PendingLoad;
    /// The last recorded outcome, if one is readable.
    fn last_outcome(&self) -> Option<OutcomeRecord>;
    /// The kernel's ID of the running boot, if readable.
    fn boot_id(&self) -> Option<String>;
    fn commit(&self, marker: &PendingUpdate) -> Result<(), String>;
    /// `Ok(true)` when the boot target moved, `Ok(false)` when the marker
    /// carries no rollback actions.
    fn rollback(&self, marker: &PendingUpdate) -> Result<bool, String>;
    /// Re-activate the runtime before a failed runtime trial and refresh the
    /// extensions. `Ok(true)` when it is active again, `Ok(false)` when it is
    /// not on disk (or the marker names none), so the trial runtime stays.
    fn rollback_runtime(&self, marker: &PendingUpdate) -> Result<bool, String>;
    /// The id of the runtime that is active now, if there is one.
    fn active_runtime_id(&self) -> Option<String>;
    fn record(&self, record: OutcomeRecord);
    fn clear_marker(&self) -> Result<(), String>;
    fn reboot(&self) -> Result<(), String>;
}

/// Why the gate did nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    /// Nothing to act on: the initrd, no marker, a marker outside the trial,
    /// or a trial already committed.
    Idle,
    /// The marker exists but cannot be read.
    Unreadable,
}

/// How a gate run ended. Every variant but `Nothing` and `Verified` carries
/// the line that explains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateExit {
    Nothing(Skipped, String),
    Verified,
    /// A runtime trial failed and the previous runtime is active again; no
    /// slot action ran and no reboot is requested.
    RuntimeRolledBack(String),
    /// A runtime trial marker names a runtime that is not the active one: the
    /// update was cut short. Recorded `interrupted`, marker cleared, health
    /// not evaluated.
    Interrupted(String),
    RolledBack(String),
    FailedNoRollback(String),
    RollbackFailed(String),
    /// The outcome was recorded and the marker cleared, but the reboot that
    /// leaves the rejected slot failed.
    RebootFailed(String),
    /// The outcome was recorded, but the marker could not be removed, so no
    /// reboot was attempted.
    MarkerNotCleared(String),
}

impl GateExit {
    pub fn exit_code(&self) -> i32 {
        match self {
            GateExit::Nothing(..)
            | GateExit::Verified
            | GateExit::RolledBack(_)
            | GateExit::Interrupted(_)
            | GateExit::RuntimeRolledBack(_) => 0,
            GateExit::FailedNoRollback(_)
            | GateExit::RollbackFailed(_)
            | GateExit::RebootFailed(_)
            | GateExit::MarkerNotCleared(_) => 1,
        }
    }

    /// The terminal decision, as one line for the unit's log.
    pub fn message(&self) -> String {
        match self {
            GateExit::Nothing(_, m) | GateExit::RebootFailed(m) | GateExit::MarkerNotCleared(m) => {
                m.clone()
            }
            GateExit::Verified => "verified: the update is committed".to_string(),
            GateExit::Interrupted(r) => format!("interrupted: {r}"),
            GateExit::RolledBack(r) => format!("rolled_back: {r}; rebooting"),
            GateExit::RuntimeRolledBack(r) => {
                format!("rolled_back: {r}; the previous runtime is active again")
            }
            GateExit::FailedNoRollback(r) => {
                format!("failed_no_rollback: {r}; no rollback actions, the slot keeps running")
            }
            GateExit::RollbackFailed(e) => format!("rollback_failed: {e}"),
        }
    }
}

/// The record of `outcome` for `marker`, carrying the runtime ids and kind the
/// marker holds. The runtime is the marker's own, or the one the boot pass
/// promoted; a marker without ids still records its outcome, with none.
pub(crate) fn gate_record(marker: &PendingUpdate, outcome: Outcome) -> OutcomeRecord {
    OutcomeRecord::for_marker(marker, outcome).with_runtime(
        marker.kind,
        marker
            .runtime_id
            .clone()
            .or_else(|| marker.promoted_runtime_id.clone()),
        marker.previous_runtime_id.clone(),
    )
}

/// Record, then clear the marker, then (only when the boot target moved)
/// reboot: a reboot may cut the process off, and a cleared marker with no
/// record leaves nothing that says what happened. A marker that cannot be
/// cleared stops the reboot, because the next boot would roll back again.
fn finish(
    host: &impl GateHost,
    record: OutcomeRecord,
    reboot: bool,
    decided: GateExit,
) -> GateExit {
    host.record(record);
    if let Err(e) = host.clear_marker() {
        let tail = if reboot { "; not rebooting" } else { "" };
        return GateExit::MarkerNotCleared(format!(
            "{}; the pending-update marker could not be removed: {e}{tail}",
            decided.message()
        ));
    }
    if reboot {
        if let Err(e) = host.reboot() {
            return GateExit::RebootFailed(format!(
                "{}; the reboot failed: {e}",
                decided.message()
            ));
        }
    }
    decided
}

/// The outcome already recorded for this marker's own update, if any: the
/// decision ran and only the marker removal failed (or the process stopped
/// before it). The record must carry this marker's `update_id`, so an outcome
/// of an earlier update of the same build and slot never matches, and a
/// marker without an id (an older avocadoctl wrote it) never matches either.
fn earlier_decision(host: &impl GateHost, marker: &PendingUpdate) -> Option<OutcomeRecord> {
    recorded_decision(host.last_outcome(), marker)
}

/// `last` when it is the outcome recorded for `marker`'s own update. The boot
/// pass asks the same question before it decides a `trial` marker again.
pub(crate) fn recorded_decision(
    last: Option<OutcomeRecord>,
    marker: &PendingUpdate,
) -> Option<OutcomeRecord> {
    let id = marker.update_id.as_deref()?;
    last.filter(|r| {
        r.update_id.as_deref() == Some(id)
            && r.os_build_id.as_deref() == Some(marker.os_build_id.as_str())
            && r.new_slot == marker.new_slot
    })
}

/// Finish a trial the gate already decided without deciding again: a
/// committed slot is never rolled back and a failed one is never committed.
/// Only the marker removal is retried, and the reboot only after a rollback
/// that moved the target in this same boot, which nothing has rebooted yet. A
/// runtime trial never reboots: its rollback only flipped the active link.
fn finish_decided(
    host: &impl GateHost,
    marker: &PendingUpdate,
    earlier: &OutcomeRecord,
) -> GateExit {
    let outcome = serde_json::to_value(earlier.outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let what = format!("update already decided ({outcome})");
    if let Err(e) = host.clear_marker() {
        return GateExit::MarkerNotCleared(format!(
            "{what}, but its pending-update marker could not be removed: {e}"
        ));
    }
    let reboot = marker.is_os_marker()
        && earlier.outcome == Outcome::RolledBack
        && earlier.boot_id.is_some()
        && earlier.boot_id == host.boot_id();
    if !reboot {
        return GateExit::Nothing(
            Skipped::Idle,
            format!("{what}; removed its leftover pending-update marker"),
        );
    }
    match host.reboot() {
        Ok(()) => GateExit::Nothing(
            Skipped::Idle,
            format!("{what}; removed its leftover pending-update marker; rebooting"),
        ),
        Err(e) => GateExit::RebootFailed(format!("{what}; the reboot failed: {e}")),
    }
}

const INTERRUPTED_TRIAL_REASON: &str = "the active runtime is not the trial runtime";

/// A power cut after the rollback flip but before its record, or between the
/// marker and the activation, leaves a runtime trial marker for a runtime that
/// is not the active one. Judging the active runtime's health would verify the
/// wrong runtime, so that case is recorded `interrupted` with no health check,
/// no rollback, no reboot and no rejection.
fn interrupted_runtime_trial(host: &impl GateHost, marker: &PendingUpdate) -> Option<GateExit> {
    if host.active_runtime_id().as_deref() == marker.runtime_id.as_deref() {
        return None;
    }
    let reason = INTERRUPTED_TRIAL_REASON.to_string();
    let mut record = gate_record(marker, Outcome::Interrupted);
    record.reason = Some(reason.clone());
    Some(finish(host, record, false, GateExit::Interrupted(reason)))
}

/// Settle a runtime trial: a pass records `verified`; a failure re-activates
/// the previous runtime. There is no slot to commit or roll back and no
/// reboot, and a runtime that cannot be restored stays active.
fn finish_runtime_trial(
    host: &impl GateHost,
    marker: &PendingUpdate,
    failure: Option<String>,
) -> GateExit {
    let Some(reason) = failure else {
        let mut record = gate_record(marker, Outcome::Verified);
        if marker.health.is_none() {
            record.note = Some(NO_CONDITIONS.to_string());
        }
        return finish(host, record, false, GateExit::Verified);
    };
    match host.rollback_runtime(marker) {
        Ok(true) => {
            let mut record = gate_record(marker, Outcome::RolledBack);
            record.reason = Some(reason.clone());
            finish(host, record, false, GateExit::RuntimeRolledBack(reason))
        }
        Ok(false) => {
            let mut record = gate_record(marker, Outcome::FailedNoRollback);
            record.reason = Some(reason.clone());
            finish(host, record, false, GateExit::FailedNoRollback(reason))
        }
        Err(e) => {
            let reason = rollback_failed_reason(&reason, &e);
            let mut record = gate_record(marker, Outcome::RollbackFailed);
            record.reason = Some(reason.clone());
            finish(host, record, false, GateExit::RollbackFailed(reason))
        }
    }
}

/// Decide and act on a marker left in a trial. Only a Trial marker outside
/// the initrd is touched; every other state is reported and left alone.
pub fn run_gate(host: &impl GateHost) -> GateExit {
    let idle = |m: &str| GateExit::Nothing(Skipped::Idle, m.to_string());
    if host.in_initrd() {
        return idle("in the initrd; the gate runs on the real root");
    }
    let marker = match host.load_marker() {
        PendingLoad::Missing => return idle("no update pending"),
        PendingLoad::Unreadable(msg) => return GateExit::Nothing(Skipped::Unreadable, msg),
        PendingLoad::Present(m) => m,
    };
    if marker.phase.effective() != Phase::Trial {
        return idle("update is not in a trial");
    }
    if let Some(earlier) = earlier_decision(host, &marker) {
        return finish_decided(host, &marker, &earlier);
    }
    if marker.is_runtime_trial() {
        if let Some(exit) = interrupted_runtime_trial(host, &marker) {
            return exit;
        }
    }
    let failure = match (&marker.reject_reason, &marker.health) {
        // The extension refresh failed, so the services running now may be
        // those of the replaced runtime: their health says nothing.
        (Some(reason), _) if marker.is_runtime_trial() => Some(reason.clone()),
        (_, None) => None,
        (_, Some(config)) => match evaluate(config, host) {
            Verdict::Pass => None,
            Verdict::Fail(reason) => Some(reason),
        },
    };
    if marker.is_runtime_trial() {
        return finish_runtime_trial(host, &marker, failure);
    }
    // A failed commit fails the update the same way a failed condition does:
    // every loader reverts an uncommitted slot within a few boots, and by then
    // the runtime promoted at `EnterTrial` would be left running on the old OS.
    // The note keeps the cause apart from a failed verification.
    let (reason, note) = match failure {
        Some(reason) => (reason, None),
        None => match host.commit(&marker) {
            Ok(()) => {
                let mut record = gate_record(&marker, Outcome::Verified);
                if marker.health.is_none() {
                    record.note = Some(NO_CONDITIONS.to_string());
                }
                return finish(host, record, false, GateExit::Verified);
            }
            Err(e) => (format!("commit failed: {e}"), Some(COMMIT_FAILED_NOTE)),
        },
    };
    let with_note = |mut record: OutcomeRecord| {
        record.note = note.map(str::to_string);
        record
    };
    match host.rollback(&marker) {
        Ok(true) => {
            let mut record = gate_record(&marker, Outcome::RolledBack);
            record.reason = Some(reason.clone());
            finish(host, with_note(record), true, GateExit::RolledBack(reason))
        }
        Ok(false) => {
            let mut record = gate_record(&marker, Outcome::FailedNoRollback);
            record.reason = Some(reason.clone());
            finish(
                host,
                with_note(record),
                false,
                GateExit::FailedNoRollback(reason),
            )
        }
        Err(e) => {
            let reason = rollback_failed_reason(&reason, &e);
            let mut record = gate_record(&marker, Outcome::RollbackFailed);
            record.reason = Some(reason.clone());
            finish(
                host,
                with_note(record),
                false,
                GateExit::RollbackFailed(reason),
            )
        }
    }
}
#[cfg(test)]
fn process_alive(pid: i32) -> bool {
    // A killed-but-unreaped process is a zombie; treat it as gone.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .trim_start()
            .starts_with('Z'),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_update::{HealthConfig, HealthNetwork};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::time::Duration;

    #[derive(Default)]
    struct Fake {
        now: Cell<Duration>,
        sleeps: RefCell<Vec<Duration>>,
        /// Per unit: the state returned on check N (last entry repeats).
        units: HashMap<String, Vec<&'static str>>,
        unit_calls: RefCell<HashMap<String, usize>>,
        command: Option<CommandOutcome>,
        /// How long each command runs before it returns `command`.
        command_takes: Duration,
        /// The time limit each command was given.
        limits: RefCell<Vec<Duration>>,
        /// The time limit each unit probe was given.
        unit_limits: RefCell<Vec<Duration>>,
        route: bool,
    }

    impl HealthHost for Fake {
        fn unit_state(&self, unit: &str, limit: Duration) -> String {
            self.unit_limits.borrow_mut().push(limit);
            *self
                .unit_calls
                .borrow_mut()
                .entry(unit.to_string())
                .or_insert(0) += 1;
            // The state depends on which check this is (sleeps so far, less the
            // settle delay), so a unit skipped by a short-circuit cannot drift.
            let check = self.sleeps.borrow().len().saturating_sub(1);
            let seq = &self.units[unit];
            seq[check.min(seq.len() - 1)].to_string()
        }
        fn run_command(&self, _argv: &[String], limit: Duration) -> CommandOutcome {
            self.limits.borrow_mut().push(limit);
            let outcome = self.command.clone().unwrap_or(CommandOutcome::Success);
            if outcome == CommandOutcome::TimedOut || self.command_takes > limit {
                self.now.set(self.now.get() + limit);
                return CommandOutcome::TimedOut;
            }
            self.now.set(self.now.get() + self.command_takes);
            outcome
        }
        fn has_default_route(&self) -> bool {
            self.route
        }
        fn sleep(&self, d: Duration) {
            self.sleeps.borrow_mut().push(d);
            self.now.set(self.now.get() + d);
        }
        fn elapsed(&self) -> Duration {
            self.now.get()
        }
    }

    fn config(units: &[&str], commands: &[&[&str]], network: HealthNetwork) -> HealthConfig {
        HealthConfig {
            units: units.iter().map(|s| s.to_string()).collect(),
            commands: commands
                .iter()
                .map(|c| c.iter().map(|s| s.to_string()).collect())
                .collect(),
            network,
            settle_seconds: 10,
            deadline_seconds: 60,
        }
    }

    fn unit_fake(units: &[(&str, &[&'static str])]) -> Fake {
        Fake {
            units: units
                .iter()
                .map(|(u, s)| (u.to_string(), s.to_vec()))
                .collect(),
            ..Fake::default()
        }
    }

    #[test]
    fn health_eval_sleeps_settle_once_before_first_check() {
        let host = unit_fake(&[("a.service", &["active"])]);
        let v = evaluate(&config(&["a.service"], &[], HealthNetwork::None), &host);
        assert_eq!(v, Verdict::Pass);
        assert_eq!(*host.sleeps.borrow(), vec![Duration::from_secs(10)]);
        assert_eq!(host.unit_calls.borrow()["a.service"], 1);
    }

    #[test]
    fn health_eval_unit_recovering_passes_before_deadline() {
        let host = unit_fake(&[("a.service", &["activating", "activating", "active"])]);
        let v = evaluate(&config(&["a.service"], &[], HealthNetwork::None), &host);
        assert_eq!(v, Verdict::Pass);
        assert_eq!(host.unit_calls.borrow()["a.service"], 3);
        assert!(host.elapsed() < Duration::from_secs(10 + 60));
    }

    #[test]
    fn health_eval_unit_never_active_fails_with_name_and_state() {
        let host = unit_fake(&[("a.service", &["activating"])]);
        let Verdict::Fail(reason) =
            evaluate(&config(&["a.service"], &[], HealthNetwork::None), &host)
        else {
            panic!("expected fail");
        };
        assert!(reason.contains("a.service"), "{reason}");
        assert!(reason.contains("activating"), "{reason}");
        assert!(host.elapsed() >= Duration::from_secs(60));
    }

    #[test]
    fn health_eval_deadline_counts_from_gate_start_so_settle_is_inside_it() {
        let host = unit_fake(&[("a.service", &["activating"])]);
        let _ = evaluate(&config(&["a.service"], &[], HealthNetwork::None), &host);
        assert_eq!(host.elapsed(), Duration::from_secs(60));
    }

    #[test]
    fn health_eval_slow_commands_never_run_past_the_deadline() {
        let host = Fake {
            command_takes: Duration::from_secs(29),
            ..Fake::default()
        };
        let cmds: &[&[&str]] = &[&["c1"], &["c2"], &["c3"], &["c4"], &["c5"]];
        let cfg = config(&[], cmds, HealthNetwork::DefaultRoute);
        assert!(matches!(evaluate(&cfg, &host), Verdict::Fail(_)));
        // The fake has no reap delay, so the promised bound is exact: the
        // deadline counted from the start, settle included.
        let deadline = Duration::from_secs(cfg.deadline_seconds as u64);
        assert!(host.elapsed() <= deadline, "{:?}", host.elapsed());
    }

    #[test]
    fn health_eval_command_limit_is_clamped_to_the_budget_left() {
        let host = Fake {
            command_takes: Duration::from_secs(29),
            ..Fake::default()
        };
        let cfg = config(&[], &[&["slow"]], HealthNetwork::DefaultRoute);
        let _ = evaluate(&cfg, &host);
        let limits = host.limits.borrow();
        assert!(limits.iter().any(|l| *l < COMMAND_LIMIT), "{limits:?}");
        assert!(
            host.elapsed() <= Duration::from_secs(60),
            "{:?}",
            host.elapsed()
        );
    }

    #[test]
    fn health_eval_no_command_starts_once_the_deadline_is_spent() {
        // c1 succeeds and uses up exactly the budget left after the settle
        // delay, so c2 meets a spent deadline and must not start at all.
        let host = Fake {
            command_takes: Duration::from_secs(30),
            ..Fake::default()
        };
        let mut cfg = config(&[], &[&["c1"], &["c2"]], HealthNetwork::None);
        cfg.deadline_seconds = 40;
        let Verdict::Fail(reason) = evaluate(&cfg, &host) else {
            panic!("expected fail");
        };
        let limits = host.limits.borrow();
        assert_eq!(*limits, vec![Duration::from_secs(30)], "{limits:?}");
        assert!(
            reason.contains("deadline spent before command `c2`"),
            "{reason}"
        );
    }

    /// One unit, one 25 s command and no route, so every check fails at the
    /// route after spending 25 s.
    fn unit_probe_run(deadline_seconds: u32) -> (Vec<Duration>, String) {
        let host = Fake {
            command_takes: Duration::from_secs(25),
            units: [("a.service".to_string(), vec!["active"])].into(),
            ..Fake::default()
        };
        let mut cfg = config(&["a.service"], &[&["c1"]], HealthNetwork::DefaultRoute);
        cfg.deadline_seconds = deadline_seconds;
        let Verdict::Fail(reason) = evaluate(&cfg, &host) else {
            panic!("expected fail");
        };
        let limits = host.unit_limits.borrow().clone();
        (limits, reason)
    }

    #[test]
    fn health_eval_unit_probe_is_cut_to_the_budget_left() {
        // Check 1 at 10 s, ends at 35 s; check 2 at 40 s has 5 s left.
        let (limits, _) = unit_probe_run(45);
        assert_eq!(limits, vec![COMMAND_LIMIT, Duration::from_secs(5)]);
    }

    #[test]
    fn health_eval_no_unit_probe_starts_once_the_deadline_is_spent() {
        // Check 2 lands exactly on the 40 s deadline: nothing is probed and the
        // last real failure is the reason.
        let (limits, reason) = unit_probe_run(40);
        assert_eq!(limits, vec![COMMAND_LIMIT]);
        assert!(reason.contains("no default route"), "{reason}");
    }

    #[test]
    fn health_eval_command_exit_status_fails_with_status_and_program() {
        let host = Fake {
            command: Some(CommandOutcome::Status(3)),
            ..Fake::default()
        };
        let Verdict::Fail(reason) = evaluate(
            &config(&[], &[&["/bin/check-it", "--x"]], HealthNetwork::None),
            &host,
        ) else {
            panic!("expected fail");
        };
        assert!(reason.contains("status 3"), "{reason}");
        assert!(reason.contains("/bin/check-it --x"), "{reason}");
    }

    #[test]
    fn health_eval_command_timeout_fails_within_deadline_plus_one_limit() {
        let host = Fake {
            command: Some(CommandOutcome::TimedOut),
            ..Fake::default()
        };
        let cfg = config(&[], &[&["slow"]], HealthNetwork::None);
        let Verdict::Fail(reason) = evaluate(&cfg, &host) else {
            panic!("expected fail");
        };
        assert!(reason.contains("timed out"), "{reason}");
        let deadline = Duration::from_secs(cfg.deadline_seconds as u64);
        assert!(host.elapsed() <= deadline + COMMAND_LIMIT);
    }

    #[test]
    fn health_eval_no_default_route_fails() {
        let host = Fake::default();
        let Verdict::Fail(reason) = evaluate(&config(&[], &[], HealthNetwork::DefaultRoute), &host)
        else {
            panic!("expected fail");
        };
        assert!(reason.contains("no default route"), "{reason}");
    }

    #[test]
    fn health_eval_default_route_present_passes() {
        let host = Fake {
            route: true,
            ..Fake::default()
        };
        assert_eq!(
            evaluate(&config(&[], &[], HealthNetwork::DefaultRoute), &host),
            Verdict::Pass
        );
    }

    #[test]
    fn health_eval_alternating_units_never_pass() {
        let host = unit_fake(&[
            ("a.service", &["active", "inactive"]),
            ("b.service", &["inactive", "active"]),
        ]);
        // Replace the repeat-last behavior with true alternation.
        let mut host = host;
        host.units
            .insert("a.service".into(), ["active", "inactive"].repeat(40));
        host.units
            .insert("b.service".into(), ["inactive", "active"].repeat(40));
        let v = evaluate(
            &config(&["a.service", "b.service"], &[], HealthNetwork::None),
            &host,
        );
        assert!(matches!(v, Verdict::Fail(_)), "{v:?}");
    }

    #[test]
    fn health_eval_poll_sleep_is_shorter_of_interval_and_time_left() {
        let host = unit_fake(&[("a.service", &["failed"])]);
        let mut cfg = config(&["a.service"], &[], HealthNetwork::None);
        cfg.deadline_seconds = 12;
        let _ = evaluate(&cfg, &host);
        let secs: Vec<u64> = host.sleeps.borrow().iter().map(|d| d.as_secs()).collect();
        // Settle 10 s of a 12 s deadline leaves 2 s for re-checks.
        assert_eq!(secs, vec![10, 2]);
    }

    #[test]
    fn health_eval_kills_the_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let host = SystemHealthHost::new();
        let argv = vec!["sh".to_string(), "-c".to_string(), script];
        let out = host.run_command(&argv, Duration::from_secs(1));
        assert_eq!(out, CommandOutcome::TimedOut);
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut gone = false;
        for _ in 0..40 {
            if !process_alive(pid) {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone, "background child {pid} outlived the command limit");
    }

    #[test]
    fn health_eval_reap_gives_up_after_its_bound_on_a_child_that_has_not_exited() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let started = Instant::now();
        assert!(!reap_within(&mut child, Duration::from_millis(100)));
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = child.kill();
        assert!(reap_within(&mut child, Duration::from_secs(5)));
    }

    #[test]
    fn health_eval_signalled_group_that_does_not_exit_is_given_up_within_the_bound() {
        // SIGCONT stands in for a SIGKILL the child cannot act on (a process in
        // uninterruptible I/O): the reap must still give up after its bound.
        let mut child = Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let reaped =
                signal_group_and_reap(&mut child, libc::SIGCONT, Duration::from_millis(100));
            let _ = tx.send(reaped);
            child
        });
        let reaped = rx.recv_timeout(Duration::from_secs(5));
        // SAFETY: killing the sleep this test spawned, in its own group.
        unsafe {
            libc::killpg(pid as libc::pid_t, libc::SIGKILL);
        }
        assert_eq!(
            reaped,
            Ok(false),
            "the reap did not give up within its bound"
        );
        let _ = waiter.join().unwrap().wait();
    }

    #[test]
    fn health_eval_real_command_status_and_success() {
        let host = SystemHealthHost::new();
        let sh = |s: &str| vec!["sh".to_string(), "-c".to_string(), s.to_string()];
        assert_eq!(
            host.run_command(&sh("exit 0"), Duration::from_secs(5)),
            CommandOutcome::Success
        );
        assert_eq!(
            host.run_command(&sh("exit 3"), Duration::from_secs(5)),
            CommandOutcome::Status(3)
        );
    }

    const V4_DEFAULT: &str =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    const V4_SPECIFIC: &str =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    const V4_DOWN: &str =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0102A8C0\t0002\t0\t0\t100\t00000000\t0\t0\t0\n";
    const V6_DEFAULT: &str = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n";
    const V6_LINKLOCAL: &str = "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n\
fe80000000000000a000000000000000 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo\n";

    #[test]
    fn default_route_v4_default_row_with_up_flag_is_present() {
        assert!(ipv4_default_route(V4_DEFAULT));
    }

    #[test]
    fn default_route_v4_only_specific_routes_is_absent() {
        assert!(!ipv4_default_route(V4_SPECIFIC));
    }

    #[test]
    fn default_route_v4_row_with_up_bit_clear_is_absent() {
        assert!(!ipv4_default_route(V4_DOWN));
    }

    #[test]
    fn default_route_v6_all_zero_destination_prefix_zero_is_present() {
        assert!(ipv6_default_route(V6_DEFAULT));
    }

    #[test]
    fn default_route_v6_only_link_local_is_absent() {
        assert!(!ipv6_default_route(V6_LINKLOCAL));
    }

    // `ip route add unreachable default`: the kernel sets RTF_REJECT and
    // still reports UP.
    const V4_REJECT: &str =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
*\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0\n";
    // `ip route add blackhole default`: UP only, but no output device, which
    // the kernel prints as `*`. Nothing forwards through it.
    const V4_BLACKHOLE: &str =
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
*\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";

    #[test]
    fn default_route_v4_blackhole_default_is_absent_and_a_real_default_beside_it_is_present() {
        assert!(!ipv4_default_route(V4_BLACKHOLE));
        let both = format!("{V4_BLACKHOLE}{}", V4_DEFAULT.split_once('\n').unwrap().1);
        assert!(ipv4_default_route(&both));
    }

    // Synthetic and defensive: the kernel prints IPv6 reject defaults with UP
    // clear (00200200, as V6_LO_NULL), but a row with UP and REJECT must not
    // count either.
    const V6_REJECT: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00200201 lo\n";
    const V6_DOWN: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000002 eth0\n";
    // The kernel's null-entry rows in /proc/net/ipv6_route: REJECT|NONEXTHOP,
    // UP clear.
    const V6_LO_NULL: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";

    #[test]
    fn default_route_v4_unreachable_default_is_absent() {
        assert!(!ipv4_default_route(V4_REJECT));
    }

    #[test]
    fn default_route_v6_reject_default_is_absent() {
        assert!(!ipv6_default_route(V6_REJECT));
    }

    #[test]
    fn default_route_v6_row_with_up_bit_clear_is_absent() {
        assert!(!ipv6_default_route(V6_DOWN));
    }

    #[test]
    fn default_route_v6_lo_null_rows_are_absent_and_a_good_default_beside_them_is_present() {
        assert!(!ipv6_default_route(V6_LO_NULL));
        assert!(ipv6_default_route(&format!("{V6_LO_NULL}{V6_DEFAULT}")));
    }

    // --- run_gate ---

    use crate::os_update::{PendingLoad, PendingUpdate};
    use crate::outcome::{Outcome, OutcomeRecord};

    struct GateFake {
        initrd: bool,
        load: RefCell<Option<PendingLoad>>,
        unit: &'static str,
        commit: Result<(), String>,
        rollback: Result<bool, String>,
        runtime_rollback: Result<bool, String>,
        calls: RefCell<Vec<&'static str>>,
        records: RefCell<Vec<OutcomeRecord>>,
        now: Cell<Duration>,
        reboot_error: Option<String>,
        clear_error: Option<String>,
        last: Option<OutcomeRecord>,
        active: Option<String>,
    }

    impl GateFake {
        fn new(load: PendingLoad) -> Self {
            Self {
                initrd: false,
                load: RefCell::new(Some(load)),
                unit: "active",
                commit: Ok(()),
                rollback: Ok(true),
                runtime_rollback: Ok(true),
                calls: RefCell::new(Vec::new()),
                records: RefCell::new(Vec::new()),
                now: Cell::new(Duration::ZERO),
                reboot_error: None,
                clear_error: None,
                last: None,
                active: Some("r2".to_string()),
            }
        }
        fn calls(&self) -> Vec<&'static str> {
            self.calls.borrow().clone()
        }
        fn record_of(&self) -> OutcomeRecord {
            let records = self.records.borrow();
            assert_eq!(records.len(), 1, "exactly one record expected");
            records[0].clone()
        }
    }

    impl HealthHost for GateFake {
        fn unit_state(&self, _unit: &str, _limit: Duration) -> String {
            self.unit.to_string()
        }
        fn run_command(&self, _argv: &[String], _limit: Duration) -> CommandOutcome {
            CommandOutcome::Success
        }
        fn has_default_route(&self) -> bool {
            true
        }
        fn sleep(&self, d: Duration) {
            self.now.set(self.now.get() + d);
        }
        fn elapsed(&self) -> Duration {
            self.now.get()
        }
    }

    impl GateHost for GateFake {
        fn in_initrd(&self) -> bool {
            self.calls.borrow_mut().push("in_initrd");
            self.initrd
        }
        fn load_marker(&self) -> PendingLoad {
            self.calls.borrow_mut().push("load_marker");
            self.load.borrow_mut().take().expect("marker loaded twice")
        }
        fn last_outcome(&self) -> Option<OutcomeRecord> {
            self.calls.borrow_mut().push("last_outcome");
            self.last.clone()
        }
        fn boot_id(&self) -> Option<String> {
            Some("boot-now".to_string())
        }
        fn commit(&self, _marker: &PendingUpdate) -> Result<(), String> {
            self.calls.borrow_mut().push("commit");
            self.commit.clone()
        }
        fn rollback(&self, _marker: &PendingUpdate) -> Result<bool, String> {
            self.calls.borrow_mut().push("rollback");
            self.rollback.clone()
        }
        fn rollback_runtime(&self, _marker: &PendingUpdate) -> Result<bool, String> {
            self.calls.borrow_mut().push("rollback_runtime");
            self.runtime_rollback.clone()
        }
        fn active_runtime_id(&self) -> Option<String> {
            self.active.clone()
        }
        fn record(&self, record: OutcomeRecord) {
            self.calls.borrow_mut().push("record");
            self.records.borrow_mut().push(record);
        }
        fn clear_marker(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("clear_marker");
            match &self.clear_error {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
        fn reboot(&self) -> Result<(), String> {
            self.calls.borrow_mut().push("reboot");
            match &self.reboot_error {
                Some(e) => Err(e.clone()),
                None => Ok(()),
            }
        }
    }

    fn marker(phase: &str, health: bool) -> PendingUpdate {
        let health_json = if health {
            r#","health":{"units":["a.service"],"settle_seconds":0,"deadline_seconds":30}"#
        } else {
            ""
        };
        serde_json::from_str(&format!(
            r#"{{"os_build_id":"build-7","verify":null,"rollback":null,"previous_slot":"a","new_slot":"b","update_id":"u-7","phase":"{phase}"{health_json}}}"#
        ))
        .unwrap()
    }

    fn present(phase: &str, health: bool) -> GateFake {
        GateFake::new(PendingLoad::Present(marker(phase, health)))
    }

    #[test]
    fn health_gate_in_initrd_calls_nothing_else() {
        let mut host = present("trial", true);
        host.initrd = true;
        assert!(matches!(run_gate(&host), GateExit::Nothing(..)));
        assert_eq!(host.calls(), vec!["in_initrd"]);
    }

    #[test]
    fn health_gate_no_marker_is_nothing_and_changes_nothing() {
        let host = GateFake::new(PendingLoad::Missing);
        let exit = run_gate(&host);
        assert_eq!(
            exit,
            GateExit::Nothing(Skipped::Idle, "no update pending".to_string())
        );
        assert_eq!(host.calls(), vec!["in_initrd", "load_marker"]);
    }

    #[test]
    fn health_gate_marker_outside_trial_is_nothing_and_changes_nothing() {
        for phase in ["writing", "activated", "rejected"] {
            let host = present(phase, true);
            assert!(matches!(run_gate(&host), GateExit::Nothing(..)), "{phase}");
            assert_eq!(host.calls(), vec!["in_initrd", "load_marker"], "{phase}");
        }
    }

    #[test]
    fn health_gate_unreadable_marker_names_the_file_and_changes_nothing() {
        let host = GateFake::new(PendingLoad::Unreadable(
            "cannot parse pending-update marker /x/pending-update.json: eof".to_string(),
        ));
        let GateExit::Nothing(Skipped::Unreadable, msg) = run_gate(&host) else {
            panic!("expected Nothing");
        };
        assert!(msg.contains("/x/pending-update.json"), "{msg}");
        assert_eq!(host.calls(), vec!["in_initrd", "load_marker"]);
    }

    #[test]
    fn health_gate_passing_trial_commits_records_verified_clears_no_reboot() {
        let host = present("trial", true);
        assert_eq!(run_gate(&host), GateExit::Verified);
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "commit",
                "record",
                "clear_marker"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::Verified);
        assert_eq!(r.note, None);
        assert_eq!(r.reason, None);
        assert_eq!(r.os_build_id.as_deref(), Some("build-7"));
        assert_eq!(r.previous_slot.as_deref(), Some("a"));
        assert_eq!(r.new_slot.as_deref(), Some("b"));
    }

    #[test]
    fn health_gate_trial_without_health_commits_with_no_conditions_note() {
        let host = present("trial", false);
        assert_eq!(run_gate(&host), GateExit::Verified);
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "commit",
                "record",
                "clear_marker"
            ]
        );
        assert_eq!(host.record_of().note.as_deref(), Some("no conditions"));
    }

    #[test]
    fn health_gate_commit_error_rolls_back_records_the_note_then_reboots() {
        let mut host = present("trial", true);
        host.commit = Err("efibootmgr broke".to_string());
        assert_eq!(
            run_gate(&host),
            GateExit::RolledBack("commit failed: efibootmgr broke".to_string())
        );
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "commit",
                "rollback",
                "record",
                "clear_marker",
                "reboot"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RolledBack);
        assert_eq!(r.reason.as_deref(), Some("commit failed: efibootmgr broke"));
        assert_eq!(r.note.as_deref(), Some("commit failed"));
    }

    #[test]
    fn health_gate_commit_error_without_rollback_actions_keeps_the_note_and_does_not_reboot() {
        let mut host = present("trial", true);
        host.commit = Err("efibootmgr broke".to_string());
        host.rollback = Ok(false);
        assert!(matches!(run_gate(&host), GateExit::FailedNoRollback(_)));
        assert!(!host.calls().contains(&"reboot"));
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::FailedNoRollback);
        assert_eq!(r.note.as_deref(), Some("commit failed"));
    }

    #[test]
    fn health_gate_commit_error_with_a_failed_rollback_keeps_the_note() {
        let mut host = present("trial", true);
        host.commit = Err("efibootmgr broke".to_string());
        host.rollback = Err("slot write failed".to_string());
        assert!(matches!(run_gate(&host), GateExit::RollbackFailed(_)));
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RollbackFailed);
        assert_eq!(r.note.as_deref(), Some("commit failed"));
    }

    #[test]
    fn health_gate_failed_condition_records_no_commit_note() {
        let mut host = present("trial", true);
        host.unit = "failed";
        run_gate(&host);
        assert_eq!(host.record_of().note, None);
    }

    #[test]
    fn health_gate_trial_without_health_commit_error_also_rolls_back() {
        let mut host = present("trial", false);
        host.commit = Err("efibootmgr broke".to_string());
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
        assert_eq!(host.record_of().note.as_deref(), Some("commit failed"));
    }

    #[test]
    fn health_gate_failing_condition_rolls_back_records_clears_then_reboots() {
        let mut host = present("trial", true);
        host.unit = "failed";
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "rollback",
                "record",
                "clear_marker",
                "reboot"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RolledBack);
        let reason = r.reason.unwrap();
        assert!(
            reason.contains("a.service") && reason.contains("failed"),
            "{reason}"
        );
    }

    #[test]
    fn health_gate_no_rollback_actions_records_failed_no_rollback_without_reboot() {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.rollback = Ok(false);
        assert!(matches!(run_gate(&host), GateExit::FailedNoRollback(_)));
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "rollback",
                "record",
                "clear_marker"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::FailedNoRollback);
        assert!(r.reason.unwrap().contains("a.service"));
    }

    #[test]
    fn health_gate_rollback_error_records_rollback_failed_without_reboot() {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.rollback = Err("slot write refused".to_string());
        assert!(matches!(run_gate(&host), GateExit::RollbackFailed(_)));
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "rollback",
                "record",
                "clear_marker"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RollbackFailed);
        assert_eq!(
            r.reason.as_deref(),
            Some("unit a.service is failed; rollback failed: slot write refused")
        );
    }

    #[test]
    fn health_gate_failed_reboot_after_a_moved_rollback_exits_1_with_the_outcome_recorded() {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.reboot_error = Some("systemctl reboot exited 1".to_string());
        let exit = run_gate(&host);
        assert_eq!(exit.exit_code(), 1, "{exit:?}");
        assert_eq!(host.calls().last(), Some(&"reboot"));
        assert_eq!(host.record_of().outcome, Outcome::RolledBack);
    }

    #[test]
    fn health_gate_rollback_error_reason_keeps_the_failing_condition_and_the_error() {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.rollback = Err("slot write refused".to_string());
        run_gate(&host);
        let reason = host.record_of().reason.unwrap();
        assert!(
            reason.contains("unit a.service is failed") && reason.contains("slot write refused"),
            "{reason}"
        );
    }

    #[test]
    fn health_gate_with_a_marker_that_cannot_be_cleared_after_rollback_exits_1_and_does_not_reboot()
    {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.clear_error = Some("read-only file system".to_string());
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::MarkerNotCleared(_)), "{exit:?}");
        assert_eq!(exit.exit_code(), 1);
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "rollback",
                "record",
                "clear_marker"
            ]
        );
        assert_eq!(host.record_of().outcome, Outcome::RolledBack);
    }

    #[test]
    fn health_gate_verified_with_a_marker_that_cannot_be_cleared_exits_1_naming_the_error() {
        let mut host = present("trial", true);
        host.clear_error = Some("read-only file system".to_string());
        let exit = run_gate(&host);
        assert_eq!(exit.exit_code(), 1);
        assert!(exit.message().contains("verified"), "{exit:?}");
        assert!(exit.message().contains("read-only file system"), "{exit:?}");
        assert_eq!(host.record_of().outcome, Outcome::Verified);
    }

    /// A record this marker's own update wrote earlier (same update_id).
    fn own_record(outcome: Outcome, boot_id: &str) -> OutcomeRecord {
        let mut r = OutcomeRecord::for_marker(&marker("trial", true), outcome);
        r.boot_id = Some(boot_id.to_string());
        r
    }

    #[test]
    fn health_gate_trial_already_recorded_verified_is_cleared_without_evaluating_or_rolling_back() {
        let mut host = present("trial", true);
        host.unit = "failed";
        host.last = Some(own_record(Outcome::Verified, "boot-now"));
        let exit = run_gate(&host);
        assert!(
            matches!(exit, GateExit::Nothing(Skipped::Idle, _)),
            "{exit:?}"
        );
        assert_eq!(
            host.calls(),
            vec!["in_initrd", "load_marker", "last_outcome", "clear_marker"]
        );
        assert!(host.records.borrow().is_empty());
    }

    #[test]
    fn health_gate_verified_record_of_another_build_does_not_skip_the_gate() {
        let mut host = present("trial", true);
        host.unit = "failed";
        let mut last = own_record(Outcome::Verified, "boot-now");
        last.os_build_id = Some("build-6".to_string());
        host.last = Some(last);
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
    }

    #[test]
    fn health_gate_stale_verified_record_of_an_earlier_update_of_the_same_build_and_slot_does_not_skip_the_gate(
    ) {
        // A reinstall of build-7 to slot b: the last record is the earlier
        // update's, with the same build and slot but another update_id.
        let mut host = present("trial", true);
        host.unit = "failed";
        let mut last = own_record(Outcome::Verified, "boot-earlier");
        last.update_id = Some("u-earlier".to_string());
        host.last = Some(last);
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
        assert!(host.calls().contains(&"rollback"));
    }

    #[test]
    fn health_gate_verified_record_without_an_update_id_does_not_skip_the_gate() {
        let mut host = present("trial", true);
        host.unit = "failed";
        let mut last = own_record(Outcome::Verified, "boot-now");
        last.update_id = None;
        host.last = Some(last);
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
    }

    #[test]
    fn health_gate_verified_record_of_the_same_update_on_another_slot_does_not_skip_the_gate() {
        let mut host = present("trial", true);
        host.unit = "failed";
        let mut last = own_record(Outcome::Verified, "boot-now");
        last.new_slot = Some("a".to_string());
        host.last = Some(last);
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
        assert!(host.calls().contains(&"rollback"));
    }

    #[test]
    fn health_gate_trial_already_rolled_back_this_boot_is_never_committed_and_reboots_after_the_clear(
    ) {
        // The gate rolled back, the clear failed, and the gate runs again in
        // the same boot with the conditions holding now.
        let mut host = present("trial", true);
        host.last = Some(own_record(Outcome::RolledBack, "boot-now"));
        let exit = run_gate(&host);
        assert!(
            matches!(exit, GateExit::Nothing(Skipped::Idle, _)),
            "{exit:?}"
        );
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "clear_marker",
                "reboot"
            ]
        );
        assert!(host.records.borrow().is_empty());
    }

    #[test]
    fn health_gate_trial_rolled_back_in_an_earlier_boot_is_cleared_without_another_reboot() {
        let mut host = present("trial", true);
        host.last = Some(own_record(Outcome::RolledBack, "boot-earlier"));
        run_gate(&host);
        assert_eq!(
            host.calls(),
            vec!["in_initrd", "load_marker", "last_outcome", "clear_marker"]
        );
    }

    #[test]
    fn health_gate_trial_already_decided_as_a_failure_is_only_cleared_never_rerun_or_committed() {
        for outcome in [
            Outcome::RollbackFailed,
            Outcome::FailedNoRollback,
            Outcome::CommitFailed,
        ] {
            let mut host = present("trial", true);
            host.last = Some(own_record(outcome, "boot-now"));
            run_gate(&host);
            assert_eq!(
                host.calls(),
                vec!["in_initrd", "load_marker", "last_outcome", "clear_marker"],
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn health_gate_already_decided_trial_whose_marker_still_cannot_be_cleared_exits_1() {
        let mut host = present("trial", true);
        host.last = Some(own_record(Outcome::RolledBack, "boot-now"));
        host.clear_error = Some("read-only file system".to_string());
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::MarkerNotCleared(_)), "{exit:?}");
        assert!(!host.calls().contains(&"reboot"));
        assert!(!host.calls().contains(&"commit"));
    }

    #[test]
    fn health_gate_failures_exit_1_and_idle_verified_or_rolled_back_exit_0() {
        let s = String::new;
        assert_eq!(GateExit::Nothing(Skipped::Idle, s()).exit_code(), 0);
        assert_eq!(GateExit::Nothing(Skipped::Unreadable, s()).exit_code(), 0);
        assert_eq!(GateExit::Verified.exit_code(), 0);
        assert_eq!(GateExit::RolledBack(s()).exit_code(), 0);
        assert_eq!(GateExit::FailedNoRollback(s()).exit_code(), 1);
        assert_eq!(GateExit::RollbackFailed(s()).exit_code(), 1);
        assert_eq!(GateExit::RebootFailed(s()).exit_code(), 1);
        assert_eq!(GateExit::MarkerNotCleared(s()).exit_code(), 1);
    }

    fn ids_marker(extra: &str) -> PendingUpdate {
        serde_json::from_str(&format!(
            r#"{{"os_build_id":"build-7","verify":null,"rollback":null,"previous_slot":"a","new_slot":"b","update_id":"u-7","phase":"trial"{extra}}}"#
        ))
        .unwrap()
    }

    fn gate_with(extra: &str) -> GateFake {
        GateFake::new(PendingLoad::Present(ids_marker(extra)))
    }

    const IDS: &str = r#","runtime_id":"r2","previous_runtime_id":"r1""#;

    #[test]
    fn gate_record_rollback_carries_both_runtime_ids_and_kind_os() {
        let host = gate_with(&format!(
            r#"{IDS},"health":{{"units":["a.service"],"settle_seconds":0,"deadline_seconds":30}}"#
        ));
        let mut host = host;
        host.unit = "failed";
        run_gate(&host);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RolledBack);
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
        assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Os));
    }

    #[test]
    fn gate_record_verified_carries_the_same_ids() {
        let host = gate_with(IDS);
        assert_eq!(run_gate(&host), GateExit::Verified);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::Verified);
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
        assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Os));
    }

    #[test]
    fn gate_record_uses_the_promoted_runtime_when_the_marker_has_no_runtime_id() {
        let host = gate_with(r#","promoted_runtime_id":"r2","previous_runtime_id":"r1""#);
        run_gate(&host);
        let r = host.record_of();
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
    }

    #[test]
    fn gate_record_marker_without_ids_still_records_the_outcome() {
        let host = gate_with("");
        assert_eq!(run_gate(&host), GateExit::Verified);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::Verified);
        assert_eq!(r.runtime_id, None);
        assert_eq!(r.previous_runtime_id, None);
        assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Os));
    }

    #[test]
    fn gate_record_commit_failed_rollback_carries_the_ids() {
        let mut host = gate_with(IDS);
        host.commit = Err("boom".to_string());
        run_gate(&host);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RolledBack);
        assert_eq!(r.note.as_deref(), Some("commit failed"));
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
    }

    #[test]
    fn gate_record_failed_rollback_and_no_rollback_carry_the_ids() {
        let mut host = gate_with(IDS);
        host.commit = Err("boom".to_string());
        host.rollback = Err("io".to_string());
        run_gate(&host);
        assert_eq!(host.record_of().runtime_id.as_deref(), Some("r2"));
        let mut host = gate_with(IDS);
        host.commit = Err("boom".to_string());
        host.rollback = Ok(false);
        run_gate(&host);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::FailedNoRollback);
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
    }

    const RUNTIME_HEALTH: &str =
        r#","health":{"units":["a.service"],"settle_seconds":0,"deadline_seconds":30}"#;

    fn runtime_gate(health: bool) -> GateFake {
        let extra = format!(
            r#","kind":"runtime","runtime_id":"r2","previous_runtime_id":"r1"{}"#,
            if health { RUNTIME_HEALTH } else { "" }
        );
        GateFake::new(PendingLoad::Present(ids_marker(&extra)))
    }

    fn runtime_record(outcome: Outcome, boot: &str) -> OutcomeRecord {
        let mut r = OutcomeRecord::new(outcome);
        r.os_build_id = Some("build-7".to_string());
        r.new_slot = Some("b".to_string());
        r.update_id = Some("u-7".to_string());
        r.boot_id = Some(boot.to_string());
        r
    }

    #[test]
    fn runtime_gate_pass_records_verified_clears_and_never_commits_or_reboots() {
        let host = runtime_gate(true);
        assert_eq!(run_gate(&host), GateExit::Verified);
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "record",
                "clear_marker"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::Verified);
        assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Runtime));
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
    }

    #[test]
    fn runtime_gate_active_runtime_is_not_the_trial_runtime_records_interrupted_without_judging_health(
    ) {
        for unit in ["active", "failed"] {
            let mut host = runtime_gate(true);
            host.unit = unit;
            host.active = Some("r1".to_string());
            let exit = run_gate(&host);
            assert!(matches!(exit, GateExit::Interrupted(_)), "{unit}: {exit:?}");
            assert_eq!(exit.exit_code(), 0);
            assert_eq!(
                host.calls(),
                vec![
                    "in_initrd",
                    "load_marker",
                    "last_outcome",
                    "record",
                    "clear_marker"
                ],
                "{unit}"
            );
            assert_eq!(host.now.get(), Duration::ZERO, "{unit}: health was polled");
            let r = host.record_of();
            assert_eq!(r.outcome, Outcome::Interrupted);
            assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Runtime));
            assert_eq!(r.runtime_id.as_deref(), Some("r2"));
            assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
            assert_eq!(
                r.reason.as_deref(),
                Some("the active runtime is not the trial runtime")
            );
        }
    }

    #[test]
    fn runtime_gate_no_active_runtime_is_also_interrupted() {
        let mut host = runtime_gate(true);
        host.active = None;
        assert!(matches!(run_gate(&host), GateExit::Interrupted(_)));
        assert_eq!(host.record_of().outcome, Outcome::Interrupted);
    }

    #[test]
    fn runtime_gate_fail_reactivates_previous_records_rolled_back_and_does_not_reboot() {
        let mut host = runtime_gate(true);
        host.unit = "failed";
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::RuntimeRolledBack(_)), "{exit:?}");
        assert_eq!(exit.exit_code(), 0);
        assert!(!exit.message().contains("rebooting"), "{}", exit.message());
        assert_eq!(
            host.calls(),
            vec![
                "in_initrd",
                "load_marker",
                "last_outcome",
                "rollback_runtime",
                "record",
                "clear_marker"
            ]
        );
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RolledBack);
        assert_eq!(r.kind, Some(crate::outcome::UpdateKind::Runtime));
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert_eq!(r.previous_runtime_id.as_deref(), Some("r1"));
        let reason = r.reason.unwrap();
        assert!(
            reason.contains("a.service") && reason.contains("failed"),
            "{reason}"
        );
    }

    #[test]
    fn runtime_gate_previous_runtime_gone_records_failed_no_rollback_and_keeps_the_trial() {
        let mut host = runtime_gate(true);
        host.unit = "failed";
        host.runtime_rollback = Ok(false);
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::FailedNoRollback(_)), "{exit:?}");
        assert_eq!(exit.exit_code(), 1);
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::FailedNoRollback);
        assert_eq!(r.runtime_id.as_deref(), Some("r2"));
        assert!(!host.calls().contains(&"reboot"));
    }

    #[test]
    fn runtime_gate_failed_refresh_rolls_back_without_judging_the_health() {
        for health in ["", RUNTIME_HEALTH] {
            let extra = format!(
                r#","kind":"runtime","runtime_id":"r2","previous_runtime_id":"r1","reject_reason":"refresh failed"{health}"#
            );
            let host = GateFake::new(PendingLoad::Present(ids_marker(&extra)));

            let exit = run_gate(&host);

            assert_eq!(exit, GateExit::RuntimeRolledBack("refresh failed".into()));
            assert_eq!(host.now.get(), Duration::ZERO, "health was polled");
            let r = host.record_of();
            assert_eq!(r.outcome, Outcome::RolledBack);
            assert_eq!(r.reason.as_deref(), Some("refresh failed"));
        }
    }

    #[test]
    fn runtime_gate_reactivation_error_records_rollback_failed_with_both_reasons() {
        let mut host = runtime_gate(true);
        host.unit = "failed";
        host.runtime_rollback = Err("link busy".to_string());
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::RollbackFailed(_)), "{exit:?}");
        let r = host.record_of();
        assert_eq!(r.outcome, Outcome::RollbackFailed);
        let reason = r.reason.unwrap();
        assert!(
            reason.contains("a.service") && reason.ends_with("; rollback failed: link busy"),
            "{reason}"
        );
        assert!(!host.calls().contains(&"reboot"));
    }

    #[test]
    fn runtime_gate_decided_trial_is_only_cleared_never_evaluated_or_rolled_back_again() {
        for outcome in [Outcome::Verified, Outcome::RolledBack] {
            let mut host = runtime_gate(true);
            host.unit = "failed";
            host.last = Some(runtime_record(outcome, "boot-now"));
            let exit = run_gate(&host);
            assert!(
                matches!(exit, GateExit::Nothing(Skipped::Idle, _)),
                "{exit:?}"
            );
            assert_eq!(
                host.calls(),
                vec!["in_initrd", "load_marker", "last_outcome", "clear_marker"],
                "{outcome:?}"
            );
            assert!(host.records.borrow().is_empty());
        }
    }

    #[test]
    fn runtime_gate_decided_trial_with_an_uncleared_marker_exits_1_and_never_reboots() {
        let mut host = runtime_gate(true);
        host.last = Some(runtime_record(Outcome::RolledBack, "boot-now"));
        host.clear_error = Some("busy".to_string());
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::MarkerNotCleared(_)), "{exit:?}");
        assert!(!host.calls().contains(&"reboot"));
    }

    #[test]
    fn runtime_gate_failed_trial_with_an_uncleared_marker_exits_1_naming_the_error() {
        let mut host = runtime_gate(true);
        host.unit = "failed";
        host.clear_error = Some("busy".to_string());
        let exit = run_gate(&host);
        assert!(matches!(exit, GateExit::MarkerNotCleared(_)), "{exit:?}");
        assert!(exit.message().contains("busy"), "{}", exit.message());
        assert!(!host.calls().contains(&"reboot"));
    }

    #[test]
    fn runtime_gate_os_marker_still_rolls_back_through_the_slot_action_and_reboots() {
        let mut host = present("trial", true);
        host.unit = "failed";
        assert!(matches!(run_gate(&host), GateExit::RolledBack(_)));
        let calls = host.calls();
        assert!(
            calls.contains(&"rollback") && calls.contains(&"reboot"),
            "{calls:?}"
        );
        assert!(!calls.contains(&"rollback_runtime"), "{calls:?}");
    }
}
