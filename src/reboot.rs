use crate::commands::image_adaptor::SystemdError;
use crate::config::RebootPolicy;

/// What the post-rollback reboot needs from the machine. A seam so a failed
/// launch or a nonzero exit can be asserted without triggering a real reboot.
pub(crate) trait RebootHost {
    fn reboot(&self) -> std::io::Result<std::process::ExitStatus>;
}

pub(crate) struct SystemReboot;

impl RebootHost for SystemReboot {
    fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
        // Inherits stdio rather than capturing it: an operator watching the
        // console should see whatever `reboot` itself prints about why it
        // could not act.
        std::process::Command::new("reboot").status()
    }
}

/// Reboot into the slot the prior rollback just pointed the bootloader at.
///
/// The caller returns `Ok(())` right after this without merging any
/// extensions, so a launch failure or a nonzero exit discarded here would
/// report a clean merge while the failed image kept running and nothing was
/// actually merged. Both must fail the merge instead.
pub(crate) fn reboot_via(host: &impl RebootHost) -> Result<(), SystemdError> {
    let status = host.reboot().map_err(|e| SystemdError::CommandFailed {
        command: "reboot".to_string(),
        source: e,
    })?;
    if !status.success() {
        return Err(SystemdError::CommandExitedWithError {
            command: "reboot".to_string(),
            exit_code: status.code(),
            stderr: String::new(),
        });
    }
    Ok(())
}

/// The reboot input of one request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebootRequest {
    /// `true` reboots, `false` does not, absent follows the setting.
    pub reboot: Option<bool>,
    /// The caller asks the operator after the reply, so its `false` only holds
    /// the reboot back and is not a refusal to remember.
    pub prompt_follows: bool,
}

impl From<Option<bool>> for RebootRequest {
    fn from(reboot: Option<bool>) -> Self {
        Self {
            reboot,
            prompt_follows: false,
        }
    }
}

/// What `os apply` does once the new image is staged.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Decision {
    Reboot,
    Defer,
    Ask,
}

/// An explicit override wins; otherwise a terminal is asked and a
/// non-interactive run follows the configured policy.
pub(crate) fn decide(
    policy: RebootPolicy,
    override_reboot: Option<bool>,
    interactive: bool,
) -> Decision {
    match (override_reboot, interactive, policy) {
        (Some(true), _, _) => Decision::Reboot,
        (Some(false), _, _) => Decision::Defer,
        (None, true, _) => Decision::Ask,
        (None, false, RebootPolicy::Auto) => Decision::Reboot,
        (None, false, RebootPolicy::Manual) => Decision::Defer,
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum GateOutcome {
    RebootRequested,
    Deferred,
}

/// Apply the reboot decision after a successful OS apply. A failed reboot is
/// reported on stderr but never fails the apply: the image is already staged.
pub(crate) fn finish_os_apply(
    policy: RebootPolicy,
    override_reboot: Option<bool>,
    interactive: bool,
    ask: impl FnOnce() -> bool,
    host: &impl RebootHost,
) -> GateOutcome {
    let reboot = match decide(policy, override_reboot, interactive) {
        Decision::Reboot => true,
        Decision::Defer => false,
        Decision::Ask => ask(),
    };
    if !reboot {
        return GateOutcome::Deferred;
    }
    match host.reboot() {
        Ok(status) if status.success() => {}
        Ok(status) => eprintln!("reboot exited with {status}; reboot manually to boot the new OS"),
        Err(e) => eprintln!("could not launch reboot: {e}; reboot manually to boot the new OS"),
    }
    GateOutcome::RebootRequested
}

/// Only an explicit yes reboots; an empty line or anything else defers.
pub(crate) fn parse_answer(line: &str) -> bool {
    let answer = line.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands in for the `reboot` binary. `Ok(code)` reports the launch
    /// succeeded and the process exited with `code`; `Err(())` reports the
    /// launch itself failing (e.g. no `reboot` on PATH).
    struct FakeReboot(Result<i32, ()>);

    impl RebootHost for FakeReboot {
        fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
            match self.0 {
                Ok(code) => {
                    use std::os::unix::process::ExitStatusExt;
                    Ok(std::process::ExitStatus::from_raw(code << 8))
                }
                Err(()) => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "No such file or directory",
                )),
            }
        }
    }

    #[test]
    fn a_successful_reboot_is_not_an_error() {
        assert!(reboot_via(&FakeReboot(Ok(0))).is_ok());
    }

    #[test]
    fn a_reboot_that_fails_to_launch_is_a_merge_error() {
        let err = reboot_via(&FakeReboot(Err(()))).unwrap_err();
        assert!(matches!(err, SystemdError::CommandFailed { .. }), "{err}");
    }

    #[test]
    fn a_nonzero_reboot_exit_is_a_merge_error() {
        let err = reboot_via(&FakeReboot(Ok(42))).unwrap_err();
        match err {
            SystemdError::CommandExitedWithError { exit_code, .. } => {
                assert_eq!(exit_code, Some(42))
            }
            other => panic!("wrong variant: {other}"),
        }
    }

    /// Counts reboot calls so the gate's host usage can be asserted.
    struct CountingHost(std::cell::Cell<u32>);

    impl RebootHost for CountingHost {
        fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
            self.0.set(self.0.get() + 1);
            FakeReboot(Ok(0)).reboot()
        }
    }

    /// Runs the gate; returns (outcome, reboot calls, ask calls).
    fn gate(
        policy: RebootPolicy,
        over: Option<bool>,
        interactive: bool,
        answer: bool,
    ) -> (GateOutcome, u32, u32) {
        let host = CountingHost(std::cell::Cell::new(0));
        let asked = std::cell::Cell::new(0);
        let out = finish_os_apply(
            policy,
            over,
            interactive,
            || {
                asked.set(asked.get() + 1);
                answer
            },
            &host,
        );
        (out, host.0.get(), asked.get())
    }

    #[test]
    fn manual_without_override_never_reboots() {
        let (out, reboots, _) = gate(RebootPolicy::Manual, None, false, true);
        assert_eq!((out, reboots), (GateOutcome::Deferred, 0));
    }

    #[test]
    fn auto_without_override_reboots_once() {
        let (out, reboots, asked) = gate(RebootPolicy::Auto, None, false, false);
        assert_eq!((out, reboots, asked), (GateOutcome::RebootRequested, 1, 0));
    }

    #[test]
    fn override_false_never_asks_or_reboots() {
        let (out, reboots, asked) = gate(RebootPolicy::Auto, Some(false), true, true);
        assert_eq!((out, reboots, asked), (GateOutcome::Deferred, 0, 0));
    }

    #[test]
    fn override_true_never_asks_and_reboots() {
        let (out, reboots, asked) = gate(RebootPolicy::Manual, Some(true), true, false);
        assert_eq!((out, reboots, asked), (GateOutcome::RebootRequested, 1, 0));
    }

    #[test]
    fn interactive_asks_exactly_once() {
        let (out, reboots, asked) = gate(RebootPolicy::Manual, None, true, true);
        assert_eq!((out, reboots, asked), (GateOutcome::RebootRequested, 1, 1));
        let (out, reboots, asked) = gate(RebootPolicy::Auto, None, true, false);
        assert_eq!((out, reboots, asked), (GateOutcome::Deferred, 0, 1));
    }

    #[test]
    fn non_interactive_never_asks() {
        for policy in [RebootPolicy::Auto, RebootPolicy::Manual] {
            let (_, _, asked) = gate(policy, None, false, true);
            assert_eq!(asked, 0);
        }
    }

    #[test]
    fn a_failed_reboot_still_reports_requested() {
        struct Failing;
        impl RebootHost for Failing {
            fn reboot(&self) -> std::io::Result<std::process::ExitStatus> {
                FakeReboot(Err(())).reboot()
            }
        }
        let out = finish_os_apply(RebootPolicy::Auto, None, false, || false, &Failing);
        assert_eq!(out, GateOutcome::RebootRequested);
    }

    #[test]
    fn parse_answer_accepts_only_yes() {
        for yes in ["y", "Y", "yes", "YES", " y "] {
            assert!(parse_answer(yes), "{yes:?}");
        }
        for no in ["", "n", "maybe"] {
            assert!(!parse_answer(no), "{no:?}");
        }
    }
}
