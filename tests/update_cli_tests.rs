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
