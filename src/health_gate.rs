//! Post-reboot health gate: evaluates the conditions an update declared.
//!
//! All conditions must hold at the same check. The host (systemd, process
//! spawning, routing table, clock) sits behind [`HealthHost`] so the policy
//! runs against a fake clock in tests.

use crate::os_update::{HealthConfig, HealthNetwork};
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
    /// `systemctl is-active` state of the unit; `unknown` when unreadable.
    fn unit_state(&self, unit: &str) -> String;
    fn run_command(&self, argv: &[String], limit: Duration) -> CommandOutcome;
    fn has_default_route(&self) -> bool;
    fn sleep(&self, duration: Duration);
    /// Monotonic time since the host was created.
    fn elapsed(&self) -> Duration;
}

/// One pass over every condition; the first one that does not hold is the reason.
fn check_once(config: &HealthConfig, host: &impl HealthHost) -> Result<(), String> {
    for unit in &config.units {
        let state = host.unit_state(unit);
        if state != "active" {
            return Err(format!("unit {unit} is {state}"));
        }
    }
    for argv in &config.commands {
        let program = argv
            .first()
            .map(String::as_str)
            .unwrap_or("<empty command>");
        match host.run_command(argv, COMMAND_LIMIT) {
            CommandOutcome::Success => {}
            CommandOutcome::Status(code) => {
                return Err(format!("command {program} exited with status {code}"));
            }
            CommandOutcome::TimedOut => {
                return Err(format!(
                    "command {program} timed out after {}s",
                    COMMAND_LIMIT.as_secs()
                ));
            }
            CommandOutcome::SpawnFailed(err) => {
                return Err(format!("command {program} could not start: {err}"));
            }
        }
    }
    if config.network == HealthNetwork::DefaultRoute && !host.has_default_route() {
        return Err("no default route".to_string());
    }
    Ok(())
}

/// Sleep the settle delay once, then re-check until every condition holds at
/// the same check or `deadline_seconds` have passed since the first check.
pub fn evaluate(config: &HealthConfig, host: &impl HealthHost) -> Verdict {
    host.sleep(Duration::from_secs(u64::from(config.settle_seconds)));
    let deadline = Duration::from_secs(u64::from(config.deadline_seconds));
    let start = host.elapsed();
    loop {
        let reason = match check_once(config, host) {
            Ok(()) => return Verdict::Pass,
            Err(reason) => reason,
        };
        let left = deadline.saturating_sub(host.elapsed().saturating_sub(start));
        if left.is_zero() {
            return Verdict::Fail(reason);
        }
        host.sleep(POLL_INTERVAL.min(left));
    }
}

const RTF_UP: u32 = 0x1;

/// `/proc/net/route`: a row with destination and mask both zero and UP set.
pub fn ipv4_default_route(table: &str) -> bool {
    table.lines().skip(1).any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 8
            && f[1] == "00000000"
            && f[7] == "00000000"
            && u32::from_str_radix(f[3], 16).is_ok_and(|flags| flags & RTF_UP != 0)
    })
}

/// `/proc/net/ipv6_route`: a row with an all-zero destination, prefix length
/// 0 and UP set (reject routes carry no UP bit).
pub fn ipv6_default_route(table: &str) -> bool {
    table.lines().any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 9
            && f[0].bytes().all(|b| b == b'0')
            && f[1] == "00"
            && u32::from_str_radix(f[8], 16).is_ok_and(|flags| flags & RTF_UP != 0)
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
    fn unit_state(&self, unit: &str) -> String {
        Command::new("systemctl")
            .args(["is-active", unit])
            .output()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|state| !state.is_empty())
            .unwrap_or_else(|| "unknown".to_string())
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

/// Kill the child's own process group, never ours: the pgid is confirmed to
/// equal the child's pid first.
fn kill_group(child: &mut std::process::Child) {
    let pid = child.id() as libc::pid_t;
    // SAFETY: plain syscalls on a pid this process spawned and has not yet reaped.
    unsafe {
        if libc::getpgid(pid) == pid {
            libc::killpg(pid, libc::SIGKILL);
        } else {
            let _ = child.kill();
        }
    }
    let _ = child.wait();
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
        route: bool,
    }

    impl HealthHost for Fake {
        fn unit_state(&self, unit: &str) -> String {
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
            let outcome = self.command.clone().unwrap_or(CommandOutcome::Success);
            if outcome == CommandOutcome::TimedOut {
                self.now.set(self.now.get() + limit);
            }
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
        assert!(host.elapsed() >= Duration::from_secs(10 + 60));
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
        assert!(reason.contains("/bin/check-it"), "{reason}");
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
        let settle = Duration::from_secs(cfg.settle_seconds as u64);
        let deadline = Duration::from_secs(cfg.deadline_seconds as u64);
        assert!(host.elapsed() <= settle + deadline + COMMAND_LIMIT);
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
        assert_eq!(secs, vec![10, 5, 5, 2]);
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
}
