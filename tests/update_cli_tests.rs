use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn get_binary_path() -> PathBuf {
    let mut path = std::env::current_dir().expect("Failed to get current directory");
    path.push("target");
    path.push("debug");
    path.push("avocadoctl");
    path
}

fn run_avocadoctl_with_env(args: &[&str], env_vars: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(get_binary_path());
    cmd.args(args);
    for (key, value) in env_vars {
        cmd.env(key, value);
    }
    cmd.output().expect("Failed to execute avocadoctl")
}

fn run_in(base: &Path, args: &[&str]) -> std::process::Output {
    let base = base.to_string_lossy();
    run_avocadoctl_with_env(
        args,
        &[
            ("AVOCADO_TEST_MODE", "1"),
            ("AVOCADO_BASE_DIR", base.as_ref()),
        ],
    )
}

fn marker_path(base: &Path) -> PathBuf {
    base.join("pending-update.json")
}

fn touch_action(path: &Path) -> Value {
    json!({"type": "command", "command": ["touch", path.to_string_lossy()]})
}

/// A Trial marker with a short deadline: the gate does not re-validate bounds.
fn write_marker(base: &Path, phase: &str, health: Value, commit: Value, rollback: Value) {
    let marker = json!({
        "os_build_id": "os-2",
        "verify": null,
        "rollback": rollback,
        "commit": commit,
        "previous_slot": "a",
        "new_slot": "b",
        "format_version": 2,
        "phase": phase,
        "health": health,
    });
    fs::write(marker_path(base), marker.to_string()).unwrap();
}

fn health(command: &str, deadline: u32) -> Value {
    json!({"commands": [[command]], "settle_seconds": 0, "deadline_seconds": deadline})
}

fn status_json(base: &Path) -> Value {
    let out = run_in(base, &["-o", "json", "update", "status"]);
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("status json")
}

#[test]
fn update_cli_health_check_no_marker_prints_no_update_pending() {
    let dir = TempDir::new().unwrap();
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no update pending"), "{stdout}");
}

#[test]
fn update_cli_health_check_activated_marker_left_unchanged() {
    let dir = TempDir::new().unwrap();
    write_marker(
        dir.path(),
        "activated",
        health("true", 1),
        json!(null),
        json!(null),
    );
    let before = fs::read(marker_path(dir.path())).unwrap();
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(fs::read(marker_path(dir.path())).unwrap(), before);
}

#[test]
fn update_cli_health_check_pass_commits_and_records_verified() {
    let dir = TempDir::new().unwrap();
    let committed = dir.path().join("committed");
    write_marker(
        dir.path(),
        "trial",
        health("true", 1),
        json!([touch_action(&committed)]),
        json!(null),
    );
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(committed.exists(), "commit action did not run");
    assert!(!marker_path(dir.path()).exists(), "marker not cleared");
    assert_eq!(status_json(dir.path())["outcome"], "verified");
}

#[test]
fn update_cli_health_check_fail_rolls_back_and_records_reason() {
    let dir = TempDir::new().unwrap();
    let rolled = dir.path().join("rolled-back");
    write_marker(
        dir.path(),
        "trial",
        health("false", 1),
        json!(null),
        json!([touch_action(&rolled)]),
    );
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(rolled.exists(), "rollback action did not run");
    assert!(!marker_path(dir.path()).exists(), "marker not cleared");
    let status = status_json(dir.path());
    assert_eq!(status["outcome"], "rolled_back");
    assert!(
        status["reason"].as_str().unwrap_or("").contains("false"),
        "{status}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("rolled_back"), "{stdout}");
}

#[test]
fn update_cli_health_check_fail_without_rollback_exits_1() {
    let dir = TempDir::new().unwrap();
    write_marker(
        dir.path(),
        "trial",
        health("false", 1),
        json!(null),
        json!(null),
    );
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!marker_path(dir.path()).exists(), "marker not cleared");
    assert_eq!(status_json(dir.path())["outcome"], "failed_no_rollback");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed_no_rollback"), "{stderr}");
}

#[test]
fn update_cli_health_check_corrupt_marker_exits_0_and_names_file_on_stderr() {
    let dir = TempDir::new().unwrap();
    fs::write(marker_path(dir.path()), "not json").unwrap();
    let out = run_in(dir.path(), &["update", "health-check"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("pending-update.json"), "{stderr}");
}

#[test]
fn update_cli_status_no_record_exits_0() {
    let dir = TempDir::new().unwrap();
    let out = run_in(dir.path(), &["update", "status"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no update outcome recorded"), "{stdout}");
}

#[test]
fn update_cli_status_corrupt_record_exits_nonzero_naming_file() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("last-update-outcome.json"), "not json").unwrap();
    let out = run_in(dir.path(), &["update", "status"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("last-update-outcome.json"), "{stderr}");
}

#[test]
fn update_cli_unit_execstart_parses() {
    let unit = fs::read_to_string("systemd/avocado-update-health.service").expect("unit file");
    let exec = unit
        .lines()
        .find_map(|l| l.trim().strip_prefix("ExecStart="))
        .expect("ExecStart line");
    let mut words = exec.split_whitespace();
    let binary = words.next().expect("binary path");
    assert!(binary.ends_with("avocadoctl"), "{binary}");
    let mut args: Vec<&str> = words.collect();
    assert!(!args.is_empty());
    args.push("--help");
    let out = run_avocadoctl_with_env(&args, &[]);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
}

/// A oneshot start job lasts the whole run, and multi-user.target waits on
/// every unit it wants, so the gate must not be one: a trial boot would not
/// reach the target, and a `units` entry ordered after it could not start.
#[test]
fn update_cli_unit_does_not_hold_the_boot_target() {
    let unit = fs::read_to_string("systemd/avocado-update-health.service").expect("unit file");
    let keys: Vec<&str> = unit
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert!(keys.contains(&"Type=exec"), "{unit}");
    assert!(keys.contains(&"RuntimeMaxSec=7800"), "{unit}");
    assert!(
        !keys.iter().any(|l| l.starts_with("TimeoutStartSec=")),
        "{unit}"
    );
}

fn runtime_manifest(id: &str, app_version: &str) -> Value {
    json!({
        "manifest_version": 1,
        "id": id,
        "built_at": "2026-01-01T00:00:00Z",
        "runtime": {"name": "dev", "version": "1"},
        "extensions": [{"name": "app", "version": app_version}],
    })
}

fn stage_runtime(base: &Path, id: &str, app_version: &str) {
    let dir = base.join("runtimes").join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("manifest.json"),
        runtime_manifest(id, app_version).to_string(),
    )
    .unwrap();
}

fn activate(base: &Path, id: &str) {
    std::os::unix::fs::symlink(format!("runtimes/{id}"), base.join("active")).unwrap();
}

fn active_target(base: &Path) -> PathBuf {
    fs::read_link(base.join("active")).unwrap()
}

/// Run `args` as on a device: no test mode, and no daemon behind the socket.
fn run_without_test_mode(base: &Path, args: &[&str]) -> std::process::Output {
    let socket = format!("unix:{}", base.join("no-daemon.sock").display());
    Command::new(get_binary_path())
        .args(["--socket", &socket])
        .args(args)
        .env_remove("AVOCADO_TEST_MODE")
        .env("AVOCADO_BASE_DIR", base)
        .output()
        .expect("Failed to execute avocadoctl")
}

#[test]
fn runtime_reject_and_unreject_work_outside_test_mode() {
    let dir = TempDir::new().unwrap();
    stage_runtime(dir.path(), "r1-aaaa", "1.0");
    stage_runtime(dir.path(), "r2-bbbb", "2.0");
    activate(dir.path(), "r1-aaaa");

    let out = run_without_test_mode(
        dir.path(),
        &["runtime", "reject", "r2-bbbb", "--reason", "camera failed"],
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let rejected = &status_json(dir.path())["rejected"];
    assert_eq!(rejected[0]["runtime_id"], "r2-bbbb", "{rejected}");
    assert_eq!(rejected[0]["reason"], "camera failed", "{rejected}");

    let out = run_without_test_mode(dir.path(), &["runtime", "unreject", "r2-bbbb"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let status = status_json(dir.path());
    assert!(status.get("rejected").is_none(), "{status}");
}

#[test]
fn runtime_reject_of_the_active_runtime_warns_without_verbose_output() {
    let dir = TempDir::new().unwrap();
    stage_runtime(dir.path(), "r1-aaaa", "1.0");
    activate(dir.path(), "r1-aaaa");

    let out = run_without_test_mode(dir.path(), &["runtime", "reject", "r1-aaaa"]);

    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is the active runtime"), "{stderr}");
}

#[test]
fn runtime_unreject_of_a_runtime_that_is_not_rejected_says_so() {
    let dir = TempDir::new().unwrap();

    let out = run_without_test_mode(dir.path(), &["runtime", "unreject", "r2-bbbb"]);

    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("r2-bbbb was not rejected"), "{stdout}");
}

/// A base with `r2` in its health trial over `r1`, both shipping another
/// version of the extension `app`, whose release file declares `app.service`.
struct TrialRig {
    dir: TempDir,
}

impl TrialRig {
    fn new(active: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let base = dir.path();
        stage_runtime(base, "r1", "1.0");
        stage_runtime(base, "r2", "2.0");
        activate(base, active);
        let marker = json!({
            "os_build_id": "os-1", "verify": null, "previous_slot": "",
            "format_version": 2, "kind": "runtime", "phase": "trial",
            "runtime_id": "r2", "previous_runtime_id": "r1", "update_id": "u-2",
            "deployment_id": "dep-1", "health": health("false", 1),
        });
        fs::write(marker_path(base), marker.to_string()).unwrap();

        let releases = base.join("merged/usr/lib/extension-release.d");
        fs::create_dir_all(&releases).unwrap();
        fs::create_dir_all(base.join("images")).unwrap();
        for version in ["1.0", "2.0"] {
            fs::write(base.join(format!("images/app-{version}.raw")), version).unwrap();
            fs::write(
                releases.join(format!("extension-release.app-{version}")),
                "AVOCADO_ENABLE_SERVICES=\"app.service\"\n",
            )
            .unwrap();
        }
        let bin = base.join("bin");
        fs::create_dir_all(&bin).unwrap();
        for tool in [
            "mock-systemctl",
            "mock-systemd-sysext",
            "mock-systemd-confext",
        ] {
            use std::os::unix::fs::PermissionsExt;
            let path = bin.join(tool);
            let script = format!(
                "#!/bin/sh\necho \"{tool} $*\" >> '{}'\necho '{{}}'\n",
                base.join("calls").display()
            );
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir_all(base.join("tmp")).unwrap();
        Self { dir }
    }

    fn base(&self) -> &Path {
        self.dir.path()
    }

    fn run_gate(&self) -> std::process::Output {
        let base = self.base();
        let fixtures = std::env::current_dir().unwrap().join("tests/fixtures");
        let path = format!(
            "{}:{}:{}",
            base.join("bin").display(),
            fixtures.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let text = |p: PathBuf| p.to_string_lossy().into_owned();
        run_avocadoctl_with_env(
            &["update", "health-check"],
            &[
                ("AVOCADO_TEST_MODE", "1"),
                ("AVOCADO_BASE_DIR", &text(base.to_path_buf())),
                ("AVOCADO_TEST_TMPDIR", &text(base.join("tmp"))),
                ("TMPDIR", &text(base.join("tmp"))),
                ("AVOCADO_MERGED_ROOT", &text(base.join("merged"))),
                ("PATH", &path),
            ],
        )
    }

    fn calls(&self) -> Vec<String> {
        fs::read_to_string(self.base().join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn runtime_trial_rollback_restarts_the_units_of_the_restored_runtime() {
    let rig = TrialRig::new("r2");

    let out = rig.run_gate();

    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(active_target(rig.base()), Path::new("runtimes/r1"));
    assert_eq!(status_json(rig.base())["outcome"], "rolled_back");
    let calls = rig.calls();
    let merge = calls
        .iter()
        .position(|c| c.starts_with("mock-systemd-sysext merge"))
        .unwrap_or_else(|| panic!("extensions were not merged again: {calls:?}, {out:?}"));
    let restart = calls
        .iter()
        .position(|c| c == "mock-systemctl restart app.service")
        .unwrap_or_else(|| panic!("the unit was not restarted: {calls:?}, {out:?}"));
    assert!(merge < restart, "{calls:?}");
    // The merge links the extensions here; a shared directory makes tests that
    // run in parallel fail each other.
    let link = rig.base().join("tmp/test_extensions/00-app-1.0");
    assert!(link.is_symlink(), "merged outside the rig");
}

#[test]
fn runtime_trial_whose_refresh_failed_is_rolled_back_even_when_its_health_passes() {
    let rig = TrialRig::new("r2");
    let mut marker: Value =
        serde_json::from_slice(&fs::read(marker_path(rig.base())).unwrap()).unwrap();
    marker["health"] = health("true", 1);
    marker["reject_reason"] = json!("extension refresh failed: no such hook");
    fs::write(marker_path(rig.base()), marker.to_string()).unwrap();

    let out = rig.run_gate();

    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let status = status_json(rig.base());
    assert_eq!(status["outcome"], "rolled_back", "{status}");
    assert_eq!(
        status["reason"], "extension refresh failed: no such hook",
        "{status}"
    );
    assert_eq!(status["rejected"][0]["runtime_id"], "r2", "{status}");
    assert_eq!(active_target(rig.base()), Path::new("runtimes/r1"));
}

#[test]
fn runtime_trial_outcome_carries_the_deployment_id_of_its_marker() {
    for (active, outcome) in [("r2", "rolled_back"), ("r1", "interrupted")] {
        let rig = TrialRig::new(active);

        let out = rig.run_gate();

        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let status = status_json(rig.base());
        assert_eq!(status["outcome"], outcome, "{status}");
        assert_eq!(status["deployment_id"], "dep-1", "{status}");
    }
}

#[test]
fn runtime_trial_of_a_runtime_that_is_not_active_is_interrupted_and_not_judged() {
    let rig = TrialRig::new("r1");

    let out = rig.run_gate();

    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let status = status_json(rig.base());
    assert_eq!(status["outcome"], "interrupted", "{status}");
    assert!(status.get("rejected").is_none(), "{status}");
    assert_eq!(active_target(rig.base()), Path::new("runtimes/r1"));
    assert!(!marker_path(rig.base()).exists(), "marker not cleared");
    assert!(rig.calls().is_empty(), "{:?}", rig.calls());
}
