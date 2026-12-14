use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

/// Helper function to get the path to the built binary
fn get_binary_path() -> PathBuf {
    let mut path = std::env::current_dir().expect("Failed to get current directory");
    path.push("target");
    path.push("debug");
    path.push("avocadoctl");
    path
}

/// Helper function to run avocadoctl with arguments and return output
fn run_avocadoctl(args: &[&str]) -> std::process::Output {
    Command::new(get_binary_path())
        .args(args)
        .output()
        .expect("Failed to execute avocadoctl")
}

/// Helper function to run avocadoctl with environment variables
fn run_avocadoctl_with_env(args: &[&str], env_vars: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(get_binary_path());
    cmd.args(args);

    for (key, value) in env_vars {
        cmd.env(key, value);
    }

    cmd.output().expect("Failed to execute avocadoctl")
}

/// Test that the binary exists and can be executed
#[test]
fn test_binary_exists() {
    let binary_path = get_binary_path();
    assert!(
        binary_path.exists(),
        "Binary should exist at {binary_path:?}"
    );
}

/// Test basic version command
#[test]
fn test_version_command() {
    let output = run_avocadoctl(&["--version"]);
    assert!(output.status.success(), "Version command should succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_NAME")),
        "Version output should contain package name"
    );
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "Version output should contain version number"
    );
}

/// Test help command
#[test]
fn test_help_command() {
    let output = run_avocadoctl(&["--help"]);
    assert!(output.status.success(), "Help command should succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_DESCRIPTION")),
        "Help should contain description"
    );
    assert!(stdout.contains("ext"), "Help should mention ext subcommand");
    assert!(
        stdout.contains("status"),
        "Help should mention status subcommand"
    );
    assert!(
        stdout.contains("-c, --config"),
        "Help should mention config flag"
    );
    assert!(
        stdout.contains("Sets a custom config file"),
        "Help should describe config flag"
    );
}

/// Test that default behavior shows helpful message
#[test]
fn test_default_behavior() {
    let output = run_avocadoctl(&[]);
    assert!(output.status.success(), "Default command should succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_NAME")),
        "Should show tool name"
    );
    assert!(
        stdout.contains(env!("CARGO_PKG_DESCRIPTION")),
        "Should show tool description"
    );
    assert!(stdout.contains("--help"), "Should mention help option");
}

/// Test invalid command
#[test]
fn test_invalid_command() {
    let output = run_avocadoctl(&["invalid-command"]);
    assert!(!output.status.success(), "Invalid command should fail");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error") || stderr.contains("unrecognized"),
        "Should show error for invalid command"
    );
}

/// Test status command
#[test]
fn test_status_command() {
    let output = run_avocadoctl(&["status", "--help"]);
    assert!(output.status.success(), "Status help should succeed");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Show overall system status including extensions"),
        "Should show status description"
    );
}

/// Test status command with mocks
#[test]
fn test_status_with_mocks() {
    // Setup mock environment
    let current_dir = std::env::current_dir().expect("Failed to get current directory");
    let fixtures_path = current_dir.join("tests/fixtures");

    // Add fixtures path to PATH so mock binaries can be found
    let original_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{}", fixtures_path.to_string_lossy(), original_path);

    let output = run_avocadoctl_with_env(
        &["status"],
        &[("AVOCADO_TEST_MODE", "1"), ("PATH", &new_path)],
    );

    assert!(output.status.success(), "Status should succeed with mocks");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Avocado Extension Status"),
        "Should show extension status header"
    );
    assert!(stdout.contains("Summary:"), "Should show status summary");
    assert!(
        stdout.contains("config-ext-1"),
        "Should show configuration extension in output"
    );
}

/// Test that cleanup works - this test ensures temp files don't persist
#[test]
fn test_cleanup_functionality() {
    let temp_dir = TempDir::new().expect("Failed to create temp directory");
    let test_file = temp_dir.path().join("test_file.tmp");

    // Create a test file
    fs::write(&test_file, "test content").expect("Failed to write test file");
    assert!(test_file.exists(), "Test file should exist");

    // TempDir should clean up automatically when dropped
    let temp_path = temp_dir.path().to_path_buf();
    drop(temp_dir);

    // Give the OS a moment to clean up
    std::thread::sleep(std::time::Duration::from_millis(10));

    // The directory should no longer exist
    assert!(!temp_path.exists(), "Temp directory should be cleaned up");
}

/// Test top-level command aliases
#[test]
fn test_top_level_aliases() {
    // Test help shows the aliases
    let help_output = run_avocadoctl(&["--help"]);
    assert!(help_output.status.success(), "Help should succeed");

    let stdout = String::from_utf8_lossy(&help_output.stdout);
    assert!(stdout.contains("merge"), "Should contain merge alias");
    assert!(stdout.contains("unmerge"), "Should contain unmerge alias");
    assert!(stdout.contains("refresh"), "Should contain refresh alias");
    assert!(
        stdout.contains("alias for 'ext merge'"),
        "Should indicate merge is an alias"
    );

    // Test merge help works
    let merge_help = run_avocadoctl(&["merge", "--help"]);
    assert!(merge_help.status.success(), "Merge help should succeed");

    // Test unmerge help works
    let unmerge_help = run_avocadoctl(&["unmerge", "--help"]);
    assert!(unmerge_help.status.success(), "Unmerge help should succeed");

    // Test refresh help works
    let refresh_help = run_avocadoctl(&["refresh", "--help"]);
    assert!(refresh_help.status.success(), "Refresh help should succeed");
}

/// Giving both reboot flags is a usage error and nothing is applied.
#[test]
fn test_runtime_add_reboot_and_no_reboot_conflict() {
    let temp_dir = TempDir::new().expect("temp dir");
    let base = temp_dir.path().to_str().unwrap();
    let output = run_avocadoctl_with_env(
        &[
            "runtime",
            "add",
            "--manifest",
            "/nonexistent/manifest.json",
            "--reboot",
            "--no-reboot",
        ],
        &[("AVOCADO_BASE_DIR", base)],
    );
    assert!(!output.status.success(), "both flags must fail");
    assert_eq!(output.status.code(), Some(2), "clap usage error exits 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "stderr: {stderr}");
    let entries = fs::read_dir(temp_dir.path()).unwrap().count();
    assert_eq!(entries, 0, "nothing may be written to the base dir");
}

// ── CLI reboot choice reaches the daemon ─────────────────────────────────────

/// A daemon with a staged runtime whose OS update is already applied (the
/// pending-update marker waits on a reboot), a configured reboot policy, and a
/// recording `reboot` first on PATH. The client runs without AVOCADO_TEST_MODE
/// so it takes the varlink path.
struct RebootDaemon {
    child: std::process::Child,
    socket_address: String,
    reboot_log: PathBuf,
    _dir: TempDir,
}

const PENDING_RUNTIME_ID: &str = "11111111-2222-3333-4444-555555555555";

impl RebootDaemon {
    fn start(policy: &str) -> Self {
        let dir = TempDir::new().expect("temp dir");
        let base = dir.path().join("base");
        let runtime_dir = base.join("runtimes").join(PENDING_RUNTIME_ID);
        fs::create_dir_all(&runtime_dir).expect("runtime dir");
        fs::write(
            runtime_dir.join("manifest.json"),
            format!(
                r#"{{"manifest_version":1,"id":"{PENDING_RUNTIME_ID}","built_at":"2026-01-01T00:00:00Z","runtime":{{"name":"rt","version":"1.0.0"}},"extensions":[]}}"#
            ),
        )
        .expect("manifest");
        fs::write(
            base.join("pending-update.json"),
            format!(
                r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","new_slot":"b","runtime_id":"{PENDING_RUNTIME_ID}","phase":"activated"}}"#
            ),
        )
        .expect("marker");
        let config = dir.path().join("avocadoctl.conf");
        fs::write(
            &config,
            format!("[avocado.update]\nreboot = \"{policy}\"\n"),
        )
        .expect("config");

        let socket = dir.path().join("avocadoctl.sock");
        let socket_address = format!("unix:{}", socket.display());
        let reboot_log = dir.path().join("reboot.log");
        let fixtures = std::env::current_dir().unwrap().join("tests/fixtures");
        let path = format!(
            "{}:{}",
            fixtures.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let child = Command::new(get_binary_path())
            .args(["-c", config.to_str().unwrap(), "serve", "--address"])
            .arg(&socket_address)
            .env("AVOCADO_TEST_MODE", "1")
            .env("AVOCADO_BASE_DIR", &base)
            .env("REBOOT_LOG", &reboot_log)
            .env("PATH", path)
            .spawn()
            .expect("spawn daemon");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !socket.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(socket.exists(), "daemon socket should appear");

        RebootDaemon {
            child,
            socket_address,
            reboot_log,
            _dir: dir,
        }
    }

    fn activate(&self, extra: &[&str]) -> std::process::Output {
        Command::new(get_binary_path())
            .args(["--socket", &self.socket_address])
            .args(["runtime", "activate", PENDING_RUNTIME_ID])
            .args(extra)
            .env_remove("AVOCADO_TEST_MODE")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run client")
    }

    fn reboot_calls(&self) -> usize {
        fs::read_to_string(&self.reboot_log)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for RebootDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn cli_reboot_no_reboot_under_auto_records_no_call_and_reports_pending() {
    let daemon = RebootDaemon::start("auto");
    let out = daemon.activate(&["--no-reboot"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(daemon.reboot_calls(), 0, "--no-reboot must record no call");
    assert!(
        stdout.to_lowercase().contains("reboot is pending"),
        "client must say a reboot is pending, got: {stdout}"
    );
    assert!(
        !stdout.contains("Runtime activated successfully"),
        "must not print a plain success, got: {stdout}"
    );
}

#[test]
fn cli_reboot_flag_under_manual_records_one_call() {
    let daemon = RebootDaemon::start("manual");
    let out = daemon.activate(&["--reboot"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(daemon.reboot_calls(), 1, "--reboot must record one call");
}

#[test]
fn cli_reboot_no_flag_off_a_terminal_follows_the_daemon_policy() {
    let daemon = RebootDaemon::start("manual");
    let out = daemon.activate(&[]);
    assert!(out.status.success());
    assert_eq!(daemon.reboot_calls(), 0, "manual defers without a flag");

    let daemon = RebootDaemon::start("auto");
    let out = daemon.activate(&[]);
    assert!(out.status.success());
    assert_eq!(daemon.reboot_calls(), 1, "auto reboots without a flag");
}

#[test]
fn cli_reboot_json_output_carries_reboot_required() {
    let daemon = RebootDaemon::start("manual");
    let out = daemon.activate(&["--output", "json"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Whole stdout, not its last line: a prose line before the document breaks `| jq`.
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).expect("stdout is one json");
    assert_eq!(
        v,
        serde_json::json!({"status": "ok", "rebootRequired": true})
    );
}

/// Run avocadoctl in test mode against an empty base and a configuration file
/// whose `reboot` value is not one of the allowed two.
fn run_with_bad_reboot_value(args: &[&str]) -> (std::process::Output, String) {
    let dir = TempDir::new().unwrap();
    let conf = dir.path().join("avocadoctl.conf");
    fs::write(&conf, "[avocado.update]\nreboot = \"later\"\n").unwrap();
    let base = dir.path().join("base");
    fs::create_dir_all(&base).unwrap();
    let conf_arg = conf.to_string_lossy().into_owned();
    let mut full = vec!["-c", conf_arg.as_str()];
    full.extend_from_slice(args);
    let out = run_avocadoctl_with_env(
        &full,
        &[
            ("AVOCADO_TEST_MODE", "1"),
            ("AVOCADO_BASE_DIR", base.to_string_lossy().as_ref()),
        ],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out, text)
}

#[test]
fn an_unknown_reboot_value_does_not_stop_the_health_check_from_running() {
    let (out, text) = run_with_bad_reboot_value(&["update", "health-check"]);

    assert!(!text.contains("Failed to load configuration"), "{text}");
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("no update pending"), "{text}");
}

#[test]
fn an_unknown_reboot_value_still_lets_runtime_add_reach_the_network_and_names_the_choices() {
    let (out, text) =
        run_with_bad_reboot_value(&["runtime", "add", "--url", "http://127.0.0.1:1/repo"]);

    assert!(!text.contains("Failed to load configuration"), "{text}");
    for needle in ["reboot", "auto", "manual", "later"] {
        assert!(text.contains(needle), "{needle} missing: {text}");
    }
    // The URL is printed before the policy is read, so it proves nothing. The
    // missing update authority is what the update itself reports, and only
    // after the policy decision, so it shows the apply ran instead of stopping.
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("No update authority configured"),
        "the update never ran: {text}"
    );
}

#[test]
fn an_unknown_reboot_value_defers_a_remote_activation_and_the_override_still_reboots() {
    let daemon = RebootDaemon::start("later");
    let out = daemon.activate(&[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        daemon.reboot_calls(),
        0,
        "an unusable value must not reboot"
    );
    assert!(
        stdout.to_lowercase().contains("reboot is pending"),
        "client must say a reboot is pending, got: {stdout}"
    );

    let out = daemon.activate(&["--reboot"]);
    assert!(out.status.success());
    assert_eq!(daemon.reboot_calls(), 1, "--reboot still reboots");
}
