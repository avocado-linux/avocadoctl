//! Integration tests that exercise the full varlink client → daemon → service path.
//!
//! Each test starts a real `avocadoctl serve` daemon on a temporary Unix socket,
//! then invokes CLI commands with `--socket` pointing at it.  This proves that:
//!   - The CLI routes requests through the daemon (not direct service calls)
//!   - The daemon serialises concurrent callers on the socket
//!   - Error messages are correct when the daemon is not running

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tempfile::TempDir;

// ── helpers ──────────────────────────────────────────────────────────────────

fn get_binary_path() -> PathBuf {
    let mut path = std::env::current_dir().expect("Failed to get current directory");
    path.push("target");
    path.push("debug");
    path.push("avocadoctl");
    path
}

fn fixtures_path() -> PathBuf {
    std::env::current_dir().expect("cwd").join("tests/fixtures")
}

/// A running `avocadoctl serve` process bound to a temp socket.
/// Killed automatically when dropped.
struct TestDaemon {
    child: Child,
    socket_path: PathBuf,
    /// Keep temp dir alive so the socket directory isn't removed while the daemon runs.
    _temp_dir: TempDir,
}

impl TestDaemon {
    /// Start a daemon with `AVOCADO_TEST_MODE=1` and the test fixtures on PATH.
    /// Blocks until the socket file appears (up to 5 s) or panics.
    fn start() -> Self {
        let temp_dir = TempDir::new().expect("temp dir");
        let socket_path = temp_dir.path().join("avocadoctl-test.sock");
        let socket_address = format!("unix:{}", socket_path.display());

        let original_path = std::env::var("PATH").unwrap_or_default();
        let test_path = format!("{}:{}", fixtures_path().display(), original_path);

        let child = Command::new(get_binary_path())
            .args(["serve", "--address", &socket_address])
            .env("AVOCADO_TEST_MODE", "1")
            .env("PATH", &test_path)
            .spawn()
            .expect("Failed to spawn daemon");

        // Wait for the socket to be created (up to 5 s)
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if socket_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            socket_path.exists(),
            "Daemon socket should appear within 5 s at {}",
            socket_path.display()
        );

        TestDaemon {
            child,
            socket_path,
            _temp_dir: temp_dir,
        }
    }

    fn socket_address(&self) -> String {
        format!("unix:{}", self.socket_path.display())
    }

    /// Run a CLI command routed through this daemon.
    fn run(&self, args: &[&str]) -> std::process::Output {
        let socket = self.socket_address();

        let mut all_args = vec!["--socket", socket.as_str()];
        all_args.extend_from_slice(args);

        // Do NOT set AVOCADO_TEST_MODE here: the client must use the varlink path.
        // The daemon (started above with AVOCADO_TEST_MODE=1) handles the actual
        // service calls with mock executables.
        Command::new(get_binary_path())
            .args(&all_args)
            .output()
            .expect("Failed to execute avocadoctl")
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// The daemon starts and the socket is reachable.
#[test]
fn test_daemon_starts_and_accepts_connections() {
    let daemon = TestDaemon::start();
    // If TestDaemon::start() returned, the socket exists and the daemon is running.
    assert!(daemon.socket_path.exists(), "socket should exist");
}

/// `ext list` routed through the daemon returns extension data (or "no extensions").
#[test]
fn test_ext_list_via_daemon() {
    let daemon = TestDaemon::start();
    let output = daemon.run(&["ext", "list"]);

    assert!(
        output.status.success(),
        "ext list via daemon should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Either shows extensions or a "No extensions found" message — both are valid.
    let valid = stdout.contains("Extension") || stdout.contains("No extensions found");
    assert!(
        valid,
        "ext list should produce a table or empty message; got: {stdout}"
    );
}

/// `ext list` with an extensions directory populates the table.
#[test]
fn test_ext_list_with_extensions_via_daemon() {
    let temp_dir = TempDir::new().expect("temp dir");
    let ext_dir = temp_dir.path().join("images");
    fs::create_dir_all(&ext_dir).expect("create ext dir");
    fs::create_dir(ext_dir.join("my-app")).expect("create extension dir");
    fs::create_dir(ext_dir.join("base-tools")).expect("create extension dir");

    let socket_path = temp_dir.path().join("avocadoctl.sock");
    let socket_address = format!("unix:{}", socket_path.display());
    let original_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{}", fixtures_path().display(), original_path);

    let mut child = Command::new(get_binary_path())
        .args(["serve", "--address", &socket_address])
        .env("AVOCADO_TEST_MODE", "1")
        .env("AVOCADO_EXTENSIONS_PATH", ext_dir.to_str().unwrap())
        .env("PATH", &test_path)
        .spawn()
        .expect("spawn daemon");

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(socket_path.exists(), "socket should appear");

    // Client must NOT have AVOCADO_TEST_MODE set so it routes through varlink.
    let output = Command::new(get_binary_path())
        .args(["--socket", &socket_address, "ext", "list"])
        .output()
        .expect("run cli");

    let _ = child.kill();
    let _ = child.wait();

    assert!(
        output.status.success(),
        "ext list should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("my-app"),
        "Should list my-app extension; got: {stdout}"
    );
    assert!(
        stdout.contains("base-tools"),
        "Should list base-tools extension; got: {stdout}"
    );
}

/// `ext merge` routed through the daemon calls the mock systemd-sysext.
#[test]
fn test_ext_merge_via_daemon() {
    let daemon = TestDaemon::start();
    let output = daemon.run(&["ext", "merge"]);

    // In AVOCADO_TEST_MODE, merge uses mock-systemd-sysext which succeeds.
    assert!(
        output.status.success(),
        "ext merge via daemon should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `ext status` routed through the daemon returns status data.
#[test]
fn test_ext_status_via_daemon() {
    let daemon = TestDaemon::start();
    let output = daemon.run(&["ext", "status"]);

    assert!(
        output.status.success(),
        "ext status via daemon should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Top-level `merge` alias is routed through the daemon.
#[test]
fn test_merge_alias_via_daemon() {
    let daemon = TestDaemon::start();
    let output = daemon.run(&["merge"]);

    assert!(
        output.status.success(),
        "merge alias via daemon should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// When no daemon is running, the CLI prints a helpful "Daemon Not Running" error.
#[test]
fn test_no_daemon_shows_helpful_error() {
    let temp_dir = TempDir::new().expect("temp dir");
    let nonexistent_socket = format!("unix:{}/nonexistent.sock", temp_dir.path().display());

    let output = Command::new(get_binary_path())
        .args(["--socket", &nonexistent_socket, "ext", "list"])
        .output()
        .expect("run cli");

    assert!(
        !output.status.success(),
        "Should fail when daemon is not running"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Daemon Not Running") || stderr.contains("Cannot connect"),
        "Should show daemon-not-running error; got: {stderr}"
    );
}

/// Two concurrent CLI invocations both succeed — the daemon serialises them.
#[test]
fn test_concurrent_requests_serialised_by_daemon() {
    let daemon = TestDaemon::start();
    let socket = daemon.socket_address();

    // Spawn two merge requests at the same time.
    // Clients must NOT set AVOCADO_TEST_MODE — they must route through varlink.
    let mut handles = Vec::new();
    for _ in 0..2 {
        let socket_clone = socket.clone();
        let bin = get_binary_path();
        handles.push(std::thread::spawn(move || {
            Command::new(bin)
                .args(["--socket", &socket_clone, "ext", "merge"])
                .output()
                .expect("run cli")
        }));
    }

    for handle in handles {
        let output = handle.join().expect("thread panicked");
        assert!(
            output.status.success(),
            "Concurrent merge should succeed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

// ── reboot policy: interface description and additive compatibility ───────────

/// The generated Runtimes binding, compiled into this test so reply types can be
/// serialized and parsed directly (the crate is binary-only, so it has no lib).
#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../src/varlink/org_avocado_Runtimes.rs"]
mod vl_rt;

/// Ask the running daemon for its `org.avocado.Runtimes` description over the
/// raw varlink wire protocol (NUL-terminated JSON), so the assertion is on what
/// the compiled binding serves rather than on the `.varlink` source file.
fn served_runtimes_description(daemon: &TestDaemon) -> String {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(&daemon.socket_path).expect("connect to daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let call = r#"{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"interface":"org.avocado.Runtimes"}}"#;
    stream.write_all(call.as_bytes()).expect("write call");
    stream.write_all(&[0]).expect("write terminator");

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).expect("read reply");
        if byte[0] == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    let reply: serde_json::Value = serde_json::from_slice(&buf).expect("reply is JSON");
    reply["parameters"]["description"]
        .as_str()
        .unwrap_or_else(|| panic!("no description in reply: {reply}"))
        .to_string()
}

/// The served interface description carries the reboot-policy members.
#[test]
fn test_served_interface_description_has_reboot_members() {
    let daemon = TestDaemon::start();
    let desc = served_runtimes_description(&daemon);

    // Each reply type is checked by its own text, not by a file-wide contains.
    let method_decl = |name: &str| -> String {
        let start = desc
            .find(&format!("method {name}("))
            .unwrap_or_else(|| panic!("method {name} missing from description"));
        let rest = &desc[start..];
        let end = rest.find("\n\n").unwrap_or(rest.len());
        rest[..end].to_string()
    };
    for method in ["AddFromUrl", "Activate"] {
        assert!(
            method_decl(method).contains("rebootRequired: ?bool"),
            "{method} reply must declare rebootRequired: ?bool"
        );
    }

    let type_start = desc.find("type Runtime (").expect("type Runtime");
    let type_end = desc[type_start..].find(')').expect("type Runtime end") + type_start;
    assert!(
        desc[type_start..type_end].contains("pendingReboot: ?bool"),
        "Runtime must declare pendingReboot: ?bool"
    );

    assert!(
        desc.contains("error RebootPending (runtime: string)"),
        "interface must declare the RebootPending error"
    );
}

/// A reply from a peer that predates the reboot members still parses, and one
/// built without them serializes without emitting them.
#[test]
fn test_replies_without_reboot_members_stay_compatible() {
    // Old-peer wire shape: no rebootRequired.
    let old_reply = r#"{"message":"done","done":true}"#;
    for parsed in [
        serde_json::from_str::<vl_rt::AddFromUrl_Reply>(old_reply)
            .map(|r| (r.message, r.done, r.rebootRequired)),
        serde_json::from_str::<vl_rt::Activate_Reply>(old_reply)
            .map(|r| (r.message, r.done, r.rebootRequired)),
    ] {
        let (message, done, reboot_required) = parsed.expect("old reply must parse");
        assert_eq!(message, "done");
        assert!(done);
        assert_eq!(reboot_required, None);
    }

    // Old-peer Runtime: no pendingReboot.
    let old_runtime = r#"{"id":"abc","manifestVersion":1,"builtAt":"2026-01-01T00:00:00Z","runtime":{"name":"r","version":"1"},"extensions":[],"active":true}"#;
    let runtime: vl_rt::Runtime = serde_json::from_str(old_runtime).expect("old Runtime parses");
    assert_eq!(runtime.pendingReboot, None);

    // A reply built without the new member serializes without it.
    let built = vl_rt::AddFromUrl_Reply {
        message: "ok".into(),
        done: true,
        runtime: None,
        rebootRequired: None,
    };
    let json = serde_json::to_value(&built).expect("serialize");
    assert!(
        json.get("rebootRequired").is_none(),
        "absent stays absent: {json}"
    );

    // And a set member round-trips, so the field is not silently dropped.
    let set = vl_rt::Activate_Reply {
        message: "ok".into(),
        done: true,
        runtime: None,
        rebootRequired: Some(true),
    };
    let back: vl_rt::Activate_Reply =
        serde_json::from_value(serde_json::to_value(&set).unwrap()).unwrap();
    assert_eq!(back.rebootRequired, Some(true));
}

/// The `reboot` override is an optional input of both apply methods.
#[test]
fn override_reboot_input_is_declared_optional_on_both_methods() {
    let daemon = TestDaemon::start();
    let desc = served_runtimes_description(&daemon);
    for method in ["AddFromUrl", "Activate"] {
        let start = desc
            .find(&format!("method {method}("))
            .unwrap_or_else(|| panic!("method {method} missing from description"));
        let rest = &desc[start..];
        let end = rest.find("->").expect("method has a reply");
        assert!(
            rest[..end].contains("reboot: ?bool"),
            "{method} input must declare reboot: ?bool, got: {}",
            &rest[..end]
        );
    }
}

/// A request without `reboot` (an older client) still parses, and the member is
/// carried when present.
#[test]
fn override_reboot_input_is_additive_on_the_wire() {
    let old_add = r#"{"url":"https://example.invalid/repo"}"#;
    let args: vl_rt::AddFromUrl_Args = serde_json::from_str(old_add).expect("old request parses");
    assert_eq!(args.reboot, None);
    let old_activate = r#"{"id":"abc"}"#;
    let args: vl_rt::Activate_Args =
        serde_json::from_str(old_activate).expect("old request parses");
    assert_eq!(args.reboot, None);

    let args: vl_rt::Activate_Args =
        serde_json::from_str(r#"{"id":"abc","reboot":false}"#).expect("new request parses");
    assert_eq!(args.reboot, Some(false));
    let json = serde_json::to_value(vl_rt::AddFromUrl_Args {
        url: "u".into(),
        authToken: None,
        artifactsUrl: None,
        reboot: None,
        promptFollows: None,
    })
    .unwrap();
    assert!(json.get("reboot").is_none(), "absent stays absent: {json}");
}

// ── runtime rejection: typed refusal error ────────────────────────────────────

/// The interface declares `RuntimeRejected` with both fields.
#[test]
fn rejected_interface_declares_runtime_rejected_error() {
    let src = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/varlink/org.avocado.Runtimes.varlink"),
    )
    .expect("read interface file");
    assert!(
        src.contains("error RuntimeRejected (runtime: string, reason: string)"),
        "interface must declare RuntimeRejected with runtime and reason"
    );
}

/// The compiled binding exposes the reply function for the error, and its
/// arguments carry both fields.
#[test]
fn rejected_interface_binding_has_reply_function() {
    fn reply<C: vl_rt::VarlinkCallError>(call: &mut C) -> varlink::Result<()> {
        call.reply_runtime_rejected("rt-1".to_string(), "bad hash".to_string())
    }
    let _ = reply::<varlink::Call<'static>>;
    let args = vl_rt::RuntimeRejected_Args {
        runtime: "rt-1".to_string(),
        reason: "bad hash".to_string(),
    };
    let json = serde_json::to_value(&args).unwrap();
    assert_eq!(json["runtime"], "rt-1");
    assert_eq!(json["reason"], "bad hash");
}
