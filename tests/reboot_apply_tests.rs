//! The reboot decision of a real OS apply: a `serve` daemon fetches a runtime
//! with a small OS bundle from a TUF repository on localhost, applies it, and a
//! recording `reboot` first on PATH shows whether the device would have rebooted.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use tempfile::TempDir;

const RUNTIME_ID: &str = "2f0f6a1e-6e2a-4c0e-9b86-1d8a3c5e7a10";
const OTHER_ID: &str = "9c1d2e3f-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
const BUNDLE_ID: &str = "7d3b1a90-2c4e-4f6a-8b0d-1e3f5a7c9d21";
const EXPIRES: &str = "2030-01-01T00:00:00Z";

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_avocadoctl"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

// ── Repository ──────────────────────────────────────────────────────────────

struct Signer {
    keys: ed25519_compact::KeyPair,
    public: String,
    id: String,
}

impl Signer {
    fn new() -> Self {
        let keys = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([7; 32]));
        let public = hex(keys.pk.as_ref());
        let id = sha256(
            format!(
                r#"{{"keytype":"ed25519","keyval":{{"public":"{public}"}},"scheme":"ed25519"}}"#
            )
            .as_bytes(),
        );
        Signer { keys, public, id }
    }

    fn sign(&self, signed: serde_json::Value) -> Vec<u8> {
        let canonical = serde_json::to_string(&signed).unwrap();
        let sig = hex(self.keys.sk.sign(canonical.as_bytes(), None).as_ref());
        serde_json::to_vec(&serde_json::json!({
            "signatures": [{ "keyid": self.id, "sig": sig }],
            "signed": signed,
        }))
        .unwrap()
    }

    fn root(&self) -> Vec<u8> {
        let role = serde_json::json!({ "keyids": [&self.id], "threshold": 1 });
        self.sign(serde_json::json!({
            "_type": "root",
            "consistent_snapshot": false,
            "expires": EXPIRES,
            "keys": { &self.id: {
                "keytype": "ed25519",
                "keyval": { "public": self.public },
                "scheme": "ed25519"
            } },
            "roles": { "root": role, "snapshot": role, "targets": role, "timestamp": role },
            "spec_version": "1.0.0",
            "version": 1
        }))
    }
}

fn file_meta(bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "hashes": { "sha256": sha256(bytes) },
        "length": bytes.len(),
        "version": 1
    })
}

/// An `.aos` with no artifacts, so nothing is written to a block device:
/// `activate` is the only step that touches the machine.
fn os_bundle(strategy: &str, activate: &str, rollback: Option<&str>) -> Vec<u8> {
    let bundle = serde_json::json!({
        "format_version": 1,
        "platform": "test",
        "architecture": "x86_64",
        "os_build_id": "not-the-running-os",
        "update": {
            "strategy": strategy,
            "slot_detection": { "type": "command", "command": ["echo", "a"] },
            "artifacts": [],
            "activate": [{ "type": "command", "command": ["sh", "-c", activate] }],
            "rollback": rollback.map(|script| serde_json::json!(
                [{ "type": "command", "command": ["sh", "-c", script] }]
            ))
        }
    })
    .to_string();
    let mut header = tar::Header::new_gnu();
    header.set_size(bundle.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    let mut archive = tar::Builder::new(Vec::new());
    archive
        .append_data(&mut header, "bundle.json", bundle.as_bytes())
        .unwrap();
    zstd::encode_all(archive.into_inner().unwrap().as_slice(), 0).unwrap()
}

fn manifest_json(id: &str, bundle: Option<&[u8]>) -> String {
    let mut manifest = serde_json::json!({
        "manifest_version": 2,
        "id": id,
        "built_at": "2026-01-01T00:00:00Z",
        "runtime": { "name": "dev", "version": "2.0.0" },
        "extensions": []
    });
    if let Some(bundle) = bundle {
        manifest["os_bundle"] = serde_json::json!({
            "image_id": BUNDLE_ID,
            "sha256": sha256(bundle),
            "os_build_id": "not-the-running-os",
        });
    }
    manifest.to_string()
}

fn repository(
    signer: &Signer,
    bundle: Vec<u8>,
    health: Option<serde_json::Value>,
) -> HashMap<String, Vec<u8>> {
    let mut manifest: serde_json::Value =
        serde_json::from_str(&manifest_json(RUNTIME_ID, Some(&bundle))).unwrap();
    if let Some(health) = health {
        manifest["health"] = health;
    }
    let manifest = manifest.to_string().into_bytes();
    let bundle_name = format!("{BUNDLE_ID}.raw");
    let target = |bytes: &[u8]| serde_json::json!({ "hashes": { "sha256": sha256(bytes) }, "length": bytes.len() });
    let targets = signer.sign(serde_json::json!({
        "_type": "targets",
        "expires": EXPIRES,
        "spec_version": "1.0.0",
        "targets": { "manifest.json": target(&manifest), &bundle_name: target(&bundle) },
        "version": 1
    }));
    let snapshot = signer.sign(serde_json::json!({
        "_type": "snapshot",
        "expires": EXPIRES,
        "spec_version": "1.0.0",
        "meta": { "targets.json": file_meta(&targets) },
        "version": 1
    }));
    let timestamp = signer.sign(serde_json::json!({
        "_type": "timestamp",
        "expires": EXPIRES,
        "spec_version": "1.0.0",
        "meta": { "snapshot.json": file_meta(&snapshot) },
        "version": 1
    }));
    HashMap::from([
        ("/metadata/timestamp.json".to_string(), timestamp),
        ("/metadata/snapshot.json".to_string(), snapshot),
        ("/metadata/targets.json".to_string(), targets),
        ("/targets/manifest.json".to_string(), manifest),
        (format!("/targets/{bundle_name}"), bundle),
    ])
}

fn serve(files: HashMap<String, Vec<u8>>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut request = [0u8; 4096];
            let n = sock.read(&mut request).unwrap_or(0);
            let head = String::from_utf8_lossy(&request[..n]).into_owned();
            let path = head.split_whitespace().nth(1).unwrap_or("");
            let (status, body) = match files.get(path) {
                Some(body) => ("200 OK", body.as_slice()),
                None => ("404 Not Found", b"".as_slice()),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes());
            let _ = sock.write_all(body);
        }
    });
    url
}

// ── Device ──────────────────────────────────────────────────────────────────

struct Device {
    daemon: Child,
    socket: String,
    base: PathBuf,
    config: PathBuf,
    reboot_log: PathBuf,
    url: String,
    _dir: TempDir,
}

fn config_text(policy: &str) -> String {
    format!("[avocado.update]\nreboot = \"{policy}\"\n")
}

impl Device {
    fn start(policy: &str) -> Self {
        Self::start_with(policy, None)
    }

    /// `during_apply` is a `reboot` value the bundle's activate action writes
    /// to the configuration file, i.e. while the OS apply is running.
    fn start_with(policy: &str, during_apply: Option<&str>) -> Self {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("avocadoctl.conf");
        fs::write(&config, config_text(policy)).unwrap();

        let signer = Signer::new();
        let activate = match during_apply {
            Some(value) => format!(
                "printf '[avocado.update]\\nreboot = \"{value}\"\\n' > '{}'",
                config.display()
            ),
            None => "true".to_string(),
        };
        Self::launch(dir, signer, os_bundle("uboot-ab", &activate, None))
    }

    /// [`Self::start`] under `auto`, with a runtime that declares `health`.
    fn with_health() -> Self {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("avocadoctl.conf");
        fs::write(&config, config_text("auto")).unwrap();
        let health = serde_json::json!({ "units": ["app.service"] });
        let bundle = os_bundle("uboot-ab", "true", None);
        Self::launch_with(dir, Signer::new(), bundle, Some(health))
    }

    /// A sorting-loader bundle whose first activation fails, leaving the marker
    /// activated with no runtime id. Its rollback touches `rolled-back`.
    fn with_failing_activation() -> Self {
        Self::failing_first_activation("true")
    }

    /// The same, with a rollback that runs `then` after the touch.
    fn failing_first_activation(then: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let config = dir.path().join("avocadoctl.conf");
        fs::write(&config, config_text("auto")).unwrap();
        let failed = dir.path().join("failed-once");
        let activate = format!(
            "test -e '{0}' || {{ touch '{0}'; exit 1; }}",
            failed.display()
        );
        let rollback = format!(
            "touch '{}' && {then}",
            dir.path().join("rolled-back").display()
        );
        let bundle = os_bundle("sdboot-ab", &activate, Some(&rollback));
        Self::launch(dir, Signer::new(), bundle)
    }

    fn launch(dir: TempDir, signer: Signer, bundle: Vec<u8>) -> Self {
        Self::launch_with(dir, signer, bundle, None)
    }

    fn launch_with(
        dir: TempDir,
        signer: Signer,
        bundle: Vec<u8>,
        health: Option<serde_json::Value>,
    ) -> Self {
        let base = dir.path().join("base");
        let config = dir.path().join("avocadoctl.conf");

        fs::create_dir_all(base.join("metadata")).unwrap();
        fs::write(base.join("metadata/root.json"), signer.root()).unwrap();
        let other = base.join("runtimes").join(OTHER_ID);
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("manifest.json"), manifest_json(OTHER_ID, None)).unwrap();

        fs::create_dir_all(base.join("images")).unwrap();
        fs::write(base.join(format!("images/{BUNDLE_ID}.raw")), &bundle).unwrap();
        let url = serve(repository(&signer, bundle, health));

        let socket_path = dir.path().join("avocadoctl.sock");
        let socket = format!("unix:{}", socket_path.display());
        let reboot_log = dir.path().join("reboot.log");
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let path = format!(
            "{}:{}",
            fixtures.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let daemon = Command::new(binary())
            .args(["-c", config.to_str().unwrap(), "serve", "--address"])
            .arg(&socket)
            .env("AVOCADO_TEST_MODE", "1")
            .env("AVOCADO_TEST_TMPDIR", dir.path())
            .env("AVOCADO_BASE_DIR", &base)
            .env("AVOCADO_EXTENSIONS_PATH", dir.path().join("extensions"))
            .env("REBOOT_LOG", &reboot_log)
            .env("PATH", path)
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn daemon");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !socket_path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(socket_path.exists(), "daemon socket should appear");

        Device {
            daemon,
            socket,
            base,
            config,
            reboot_log,
            url,
            _dir: dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.base.parent().unwrap().join(name)
    }

    /// A staged runtime that needs the OS bundle, so activating it applies it.
    fn stage_os_runtime(&self) {
        let dir = self.base.join("runtimes").join(RUNTIME_ID);
        fs::create_dir_all(&dir).unwrap();
        let bundle = fs::read(self.base.join(format!("images/{BUNDLE_ID}.raw"))).unwrap();
        fs::write(
            dir.join("manifest.json"),
            manifest_json(RUNTIME_ID, Some(&bundle)),
        )
        .unwrap();
    }

    /// One varlink call on the daemon socket, the way an agent makes it. With
    /// `more` the daemon takes its streaming path. Returns the last reply.
    fn varlink(&self, method: &str, parameters: serde_json::Value, more: bool) -> String {
        let mut socket =
            std::os::unix::net::UnixStream::connect(self.path("avocadoctl.sock")).unwrap();
        let call = serde_json::json!({
            "method": format!("org.avocado.Runtimes.{method}"),
            "parameters": parameters,
            "more": more,
        });
        socket.write_all(call.to_string().as_bytes()).unwrap();
        socket.write_all(&[0]).unwrap();
        let mut replies = std::io::BufReader::new(socket);
        loop {
            let mut reply = Vec::new();
            std::io::BufRead::read_until(&mut replies, 0, &mut reply).unwrap();
            assert_eq!(reply.pop(), Some(0), "connection closed early");
            let value: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            if value["continues"] != true {
                return value.to_string();
            }
        }
    }

    /// Runs the client with a terminal on stdin and stdout, typing `input` at
    /// the prompt. `reboot` on the client's PATH exits with `reboot_status`.
    fn client_on_a_terminal(
        &self,
        args: &[&str],
        input: &str,
        reboot_status: u8,
    ) -> (bool, String) {
        self.client_answering_late(args, input, reboot_status, || {})
    }

    /// [`Self::client_on_a_terminal`], running `at_prompt` once the prompt is
    /// up and before the answer is typed.
    fn client_answering_late(
        &self,
        args: &[&str],
        input: &str,
        reboot_status: u8,
        at_prompt: impl FnOnce(),
    ) -> (bool, String) {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::fs::PermissionsExt;
        let bin = self.path(&format!("client-bin-{reboot_status}"));
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            bin.join("reboot"),
            format!("#!/bin/sh\nexit {reboot_status}\n"),
        )
        .unwrap();
        fs::set_permissions(bin.join("reboot"), fs::Permissions::from_mode(0o755)).unwrap();
        let (mut master, mut slave) = (0, 0);
        // SAFETY: both out parameters are valid, the optional ones are null.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0, "openpty");
        // SAFETY: openpty returned two descriptors this function now owns.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        let mut master = fs::File::from(master);
        let mut command = Command::new(binary());
        command
            .args(["--socket", &self.socket])
            .args(args)
            .env_remove("AVOCADO_TEST_MODE")
            .env("AVOCADO_BASE_DIR", &self.base)
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave));
        let mut child = command.spawn().expect("run client");
        // The command holds the slave end; reading would not end while it does.
        drop(command);
        let mut output = Vec::new();
        let mut chunk = [0u8; 256];
        while !String::from_utf8_lossy(&output).contains("Reboot now?") {
            match master.read(&mut chunk) {
                Ok(n) if n > 0 => output.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        at_prompt();
        master.write_all(input.as_bytes()).unwrap();
        // Reading a terminal whose other end closed ends in an error.
        let _ = master.read_to_end(&mut output);
        let status = child.wait().unwrap();
        (
            status.success(),
            String::from_utf8_lossy(&output).into_owned(),
        )
    }

    fn client(&self, args: &[&str]) -> Output {
        Command::new(binary())
            .args(["--socket", &self.socket])
            .args(args)
            .env_remove("AVOCADO_TEST_MODE")
            .env("AVOCADO_BASE_DIR", &self.base)
            .stdin(Stdio::null())
            .output()
            .expect("run client")
    }

    fn add(&self, extra: &[&str]) -> String {
        let mut args = vec!["runtime", "add", "--url", self.url.as_str()];
        args.extend_from_slice(extra);
        succeeded(&self.client(&args))
    }

    fn marker(&self) -> Vec<u8> {
        fs::read(self.base.join("pending-update.json")).expect("pending-update marker")
    }

    fn reboot_calls(&self) -> usize {
        fs::read_to_string(&self.reboot_log)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

fn succeeded(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

fn says_pending(stdout: &str) -> bool {
    stdout.contains("A reboot is pending; reboot to activate the new OS.")
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[test]
fn an_os_update_under_auto_reboots_once_and_a_refresh_leaves_it_pending() {
    let device = Device::start("auto");

    let stdout = device.add(&[]);

    assert_eq!(device.reboot_calls(), 1, "{stdout}");
    let marker = device.marker();
    succeeded(&device.client(&["refresh"]));
    assert_eq!(
        device.marker(),
        marker,
        "refresh must not decide the update"
    );
    assert_eq!(device.reboot_calls(), 1);
}

#[test]
fn an_os_update_under_manual_stays_pending_across_a_refresh() {
    let device = Device::start("auto");
    // Written after the daemon loaded its configuration.
    fs::write(&device.config, config_text("manual")).unwrap();

    let stdout = device.add(&[]);

    assert!(says_pending(&stdout), "{stdout}");
    let marker = device.marker();
    succeeded(&device.client(&["refresh"]));
    assert_eq!(
        device.marker(),
        marker,
        "refresh must not decide the update"
    );
    assert_eq!(device.reboot_calls(), 0);

    let out = device.client(&["runtime", "activate", OTHER_ID]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains("Reboot pending (runtime:"), "{stderr}");
}

#[test]
fn no_reboot_defers_an_os_update_under_auto() {
    let device = Device::start("auto");

    let stdout = device.add(&["--no-reboot"]);

    assert!(says_pending(&stdout), "{stdout}");
    assert_eq!(device.reboot_calls(), 0);
}

#[test]
fn reboot_flag_reboots_an_os_update_under_manual() {
    let device = Device::start("manual");

    device.add(&["--reboot"]);

    assert_eq!(device.reboot_calls(), 1);
}

#[test]
fn manual_set_while_the_os_is_being_written_defers_the_reboot() {
    let device = Device::start_with("auto", Some("manual"));

    let stdout = device.add(&[]);

    assert_eq!(device.reboot_calls(), 0, "{stdout}");
    assert!(says_pending(&stdout), "{stdout}");
}

#[test]
fn manual_read_before_the_apply_defers_even_if_the_file_then_says_auto() {
    let device = Device::start_with("manual", Some("auto"));

    let stdout = device.add(&[]);

    assert_eq!(device.reboot_calls(), 0, "{stdout}");
}

#[test]
fn a_re_sent_update_keeps_the_no_reboot_choice_until_an_explicit_reboot() {
    let device = Device::start("auto");
    device.add(&["--no-reboot"]);

    // The same runtime offered again, with no reboot value: what an agent sends.
    let stdout = device.add(&[]);

    assert!(says_pending(&stdout), "{stdout}");
    assert_eq!(device.reboot_calls(), 0, "{stdout}");
    let stdout = succeeded(&device.client(&["runtime", "activate", RUNTIME_ID]));
    assert!(says_pending(&stdout), "{stdout}");
    assert_eq!(device.reboot_calls(), 0, "{stdout}");

    device.add(&["--reboot"]);
    assert_eq!(device.reboot_calls(), 1);
    device.add(&[]);
    assert_eq!(
        device.reboot_calls(),
        2,
        "--reboot ended the choice, so auto applies again"
    );
}

#[test]
fn a_pending_reboot_with_no_runtime_id_is_shown_and_refuses_another_runtime() {
    let device = Device::start("auto");
    // What an apply cut short after activating leaves behind.
    fs::write(
        device.base.join("pending-update.json"),
        r#"{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","new_slot":"b","phase":"activated"}"#,
    )
    .unwrap();

    let status = succeeded(&device.client(&["status"]));
    assert!(status.contains("Reboot pending: an OS update"), "{status}");

    let out = device.client(&["runtime", "activate", OTHER_ID]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains("Reboot pending"), "{stderr}");
    assert!(!device.base.join("active").exists(), "nothing was switched");
}

/// The answer is typed at the client's prompt; nothing may be remembered unless
/// it is a "no".
#[test]
fn a_no_at_the_prompt_is_remembered() {
    let device = Device::start("auto");

    let (ok, out) =
        device.client_on_a_terminal(&["runtime", "add", "--url", &device.url], "n\n", 0);

    assert!(ok, "{out}");
    assert!(out.contains("Reboot now?"), "{out}");
    let stdout = device.add(&[]);
    assert_eq!(device.reboot_calls(), 0, "{stdout}");
}

#[test]
fn a_prompt_that_gets_no_answer_is_not_remembered() {
    let device = Device::start("auto");

    // End of input, as a terminal that goes away gives.
    let (ok, out) =
        device.client_on_a_terminal(&["runtime", "add", "--url", &device.url], "\x04", 0);

    assert!(ok, "{out}");
    let stdout = device.add(&[]);
    assert_eq!(device.reboot_calls(), 1, "{stdout}");
}

#[test]
fn a_yes_whose_reboot_fails_is_an_error_and_is_not_remembered_as_a_no() {
    let device = Device::start("auto");

    let (ok, out) =
        device.client_on_a_terminal(&["runtime", "add", "--url", &device.url], "y\n", 1);

    assert!(!ok, "{out}");
    assert!(!out.contains("Rebooting to activate"), "{out}");
    let stdout = device.add(&[]);
    assert_eq!(device.reboot_calls(), 1, "{stdout}");
}

#[test]
fn a_failed_activation_is_rolled_back_by_a_refresh() {
    let device = Device::with_failing_activation();
    let out = device.client(&["runtime", "add", "--url", &device.url]);
    assert!(!out.status.success(), "{out:?}");
    let status = succeeded(&device.client(&["status"]));
    assert!(status.contains("Reboot pending: an OS update"), "{status}");

    succeeded(&device.client(&["refresh"]));

    // The daemon runs in test mode, where a rollback does not run `reboot`.
    assert!(device.path("rolled-back").exists());
    assert!(!device.base.join("pending-update.json").exists());
}

/// An agent only re-sends; nobody runs a refresh.
#[test]
fn a_re_send_after_a_failed_activation_rolls_back_and_goes_on() {
    let device = Device::with_failing_activation();
    let out = device.client(&["runtime", "add", "--url", &device.url]);
    assert!(!out.status.success(), "{out:?}");

    let stdout = device.add(&[]);

    assert!(device.path("rolled-back").exists(), "{stdout}");
    assert_eq!(device.reboot_calls(), 1, "{stdout}");
}

/// A slot may be selected that nothing has checked, so the marker must survive.
#[test]
fn a_failed_rollback_keeps_the_update_marked_rejected() {
    let device = Device::failing_first_activation("false");
    let out = device.client(&["runtime", "add", "--url", &device.url]);
    assert!(!out.status.success(), "{out:?}");

    for _ in 0..2 {
        succeeded(&device.client(&["refresh"]));
        let marker: serde_json::Value = serde_json::from_slice(&device.marker()).unwrap();
        assert_eq!(marker["phase"], "rejected");
    }
    let out = device.client(&["runtime", "add", "--url", &device.url]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr.contains("rolling back"), "{stderr}");
    let marker: serde_json::Value = serde_json::from_slice(&device.marker()).unwrap();
    assert_eq!(marker["phase"], "rejected");
    assert_eq!(device.reboot_calls(), 0);
}

#[test]
fn an_apply_still_running_is_neither_reported_nor_rolled_back() {
    let device = Device::with_failing_activation();
    let out = device.client(&["runtime", "add", "--url", &device.url]);
    assert!(!out.status.success(), "{out:?}");
    // Holding the update lock is what a running apply looks like from outside.
    let lock = fs::File::create(device.base.join(".update.lock")).unwrap();
    lock.try_lock().unwrap();

    let status = succeeded(&device.client(&["status"]));
    succeeded(&device.client(&["refresh"]));

    assert!(!status.contains("Reboot pending"), "{status}");
    assert!(!device.path("rolled-back").exists());
    assert_eq!(device.reboot_calls(), 0);
}

#[test]
fn manual_set_during_a_streamed_activation_defers_the_reboot() {
    let device = Device::start_with("auto", Some("manual"));
    device.stage_os_runtime();

    let stdout = succeeded(&device.client(&["runtime", "activate", RUNTIME_ID]));

    assert!(says_pending(&stdout), "{stdout}");
    assert_eq!(device.reboot_calls(), 0, "{stdout}");
}

#[test]
fn manual_set_during_a_batch_activation_defers_the_reboot() {
    let device = Device::start_with("auto", Some("manual"));
    device.stage_os_runtime();

    let reply = device.varlink("Activate", serde_json::json!({ "id": RUNTIME_ID }), false);

    assert!(reply.contains("\"rebootRequired\":true"), "{reply}");
    assert_eq!(device.reboot_calls(), 0, "{reply}");
}

#[test]
fn manual_set_during_a_batch_add_defers_the_reboot() {
    let device = Device::start_with("auto", Some("manual"));

    let reply = device.varlink(
        "AddFromUrl",
        serde_json::json!({ "url": device.url }),
        false,
    );

    assert!(reply.contains("\"rebootRequired\":true"), "{reply}");
    assert_eq!(device.reboot_calls(), 0, "{reply}");
}

#[test]
fn a_batch_re_send_keeps_the_declined_reboot() {
    let device = Device::start("auto");
    let url = device.url.clone();
    device.varlink(
        "AddFromUrl",
        serde_json::json!({ "url": url, "reboot": false }),
        false,
    );

    let reply = device.varlink("AddFromUrl", serde_json::json!({ "url": url }), false);

    assert!(reply.contains("\"rebootRequired\":true"), "{reply}");
    assert_eq!(device.reboot_calls(), 0, "{reply}");
}

#[test]
fn an_unnamed_pending_reboot_refuses_activating_the_active_runtime() {
    let device = Device::start("auto");
    std::os::unix::fs::symlink(
        device.base.join("runtimes").join(OTHER_ID),
        device.base.join("active"),
    )
    .unwrap();
    fs::write(
        device.base.join("pending-update.json"),
        r#"{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated"}"#,
    )
    .unwrap();

    for more in [false, true] {
        let reply = device.varlink("Activate", serde_json::json!({ "id": OTHER_ID }), more);
        assert!(reply.contains("RebootPending"), "more={more}: {reply}");
    }
}

/// The confext that says `manual` can be unmerged when the pending runtime is
/// activated again, which reads as `auto`.
#[test]
fn a_reboot_deferred_by_manual_stays_deferred_without_the_setting() {
    let device = Device::start("manual");
    device.add(&[]);
    fs::remove_file(&device.config).unwrap();

    let stdout = succeeded(&device.client(&["runtime", "activate", RUNTIME_ID]));

    assert!(says_pending(&stdout), "{stdout}");
    assert_eq!(device.reboot_calls(), 0, "{stdout}");
}

#[test]
fn the_direct_cli_refuses_the_active_runtime_while_another_is_pending() {
    let dir = TempDir::new().unwrap();
    let runtime = dir.path().join("runtimes").join(OTHER_ID);
    fs::create_dir_all(&runtime).unwrap();
    fs::write(runtime.join("manifest.json"), manifest_json(OTHER_ID, None)).unwrap();
    std::os::unix::fs::symlink(&runtime, dir.path().join("active")).unwrap();
    fs::write(
        dir.path().join("pending-update.json"),
        format!(
            r#"{{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated","runtime_id":"{RUNTIME_ID}"}}"#
        ),
    )
    .unwrap();

    let out = Command::new(binary())
        .args(["runtime", "activate", OTHER_ID])
        .env("AVOCADO_TEST_MODE", "1")
        .env("AVOCADO_BASE_DIR", dir.path())
        .output()
        .unwrap();

    assert!(!out.status.success(), "{out:?}");
}

/// A typo in the setting defers like `manual`, but only for the call that read
/// it: once the value is fixed, the pending runtime may reboot again.
#[test]
fn an_unusable_setting_is_not_remembered_as_a_deferral() {
    let device = Device::start("later");
    device.add(&[]);
    fs::write(&device.config, config_text("auto")).unwrap();

    let stdout = succeeded(&device.client(&["runtime", "activate", RUNTIME_ID]));

    assert_eq!(device.reboot_calls(), 1, "{stdout}");
}

fn hold_update_lock(base: &Path) -> fs::File {
    let lock = fs::File::create(base.join(".update.lock")).unwrap();
    lock.try_lock().unwrap();
    lock
}

#[test]
fn a_no_while_the_update_lock_is_briefly_busy_is_still_recorded() {
    let device = Device::start("auto");
    let base = device.base.clone();

    let (ok, out) =
        device.client_answering_late(&["runtime", "add", "--url", &device.url], "n\n", 0, || {
            let lock = hold_update_lock(&base);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(700));
                drop(lock);
            });
        });

    assert!(ok, "{out}");
    device.add(&[]);
    assert_eq!(device.reboot_calls(), 0, "{out}");
}

#[test]
fn a_no_that_cannot_be_recorded_is_an_error() {
    let device = Device::start("auto");
    let held = std::cell::RefCell::new(None);

    let (ok, out) =
        device.client_answering_late(&["runtime", "add", "--url", &device.url], "n\n", 0, || {
            *held.borrow_mut() = Some(hold_update_lock(&device.base))
        });

    assert!(!ok, "{out}");
    assert!(
        out.contains("Could not record the declined reboot"),
        "{out}"
    );
    assert!(out.contains("--no-reboot"), "{out}");
}

// ── A runtime that declares health ──────────────────────────────────────────

/// `avocado build` writes `health` into the OS bundle and the manifest, so
/// every OS update of such a runtime looks like this.
#[test]
fn a_no_is_kept_for_a_pending_runtime_that_declares_health() {
    let device = Device::with_health();

    let (ok, out) =
        device.client_on_a_terminal(&["runtime", "add", "--url", &device.url], "n\n", 0);

    assert!(ok, "{out}");
    device.add(&[]);
    assert_eq!(device.reboot_calls(), 0, "{out}");
    for more in [false, true] {
        let reply = device.varlink("Activate", serde_json::json!({ "id": RUNTIME_ID }), more);
        assert!(!reply.contains("\"error\""), "more={more}: {reply}");
    }
    assert_eq!(device.reboot_calls(), 0);
    succeeded(&device.client(&["runtime", "activate", RUNTIME_ID, "--reboot"]));
    assert_eq!(device.reboot_calls(), 1);
}

// ── A choice that cannot be written ─────────────────────────────────────────

/// What a full disk does to the next marker write: the temporary file cannot
/// be created.
fn break_marker_writes(base: &Path) {
    fs::create_dir(base.join("pending-update.json.new")).unwrap();
}

#[test]
fn a_no_at_the_prompt_that_cannot_be_written_is_an_error() {
    let device = Device::start("auto");

    let (ok, out) =
        device.client_answering_late(&["runtime", "add", "--url", &device.url], "n\n", 0, || {
            break_marker_writes(&device.base)
        });

    assert!(!ok, "{out}");
    assert!(
        out.contains("Could not record the declined reboot"),
        "{out}"
    );
}

#[test]
fn a_no_reboot_that_cannot_be_written_is_an_error() {
    let device = Device::start("auto");
    device.add(&["--reboot"]);
    break_marker_writes(&device.base);

    let out = device.client(&["runtime", "activate", RUNTIME_ID, "--no-reboot"]);

    assert!(!out.status.success(), "{out:?}");
    for more in [false, true] {
        let url = device.url.clone();
        let reply = device.varlink(
            "AddFromUrl",
            serde_json::json!({ "url": url, "reboot": false }),
            more,
        );
        assert!(reply.contains("\"error\""), "more={more}: {reply}");
    }
    assert_eq!(device.reboot_calls(), 1, "only the --reboot add");
}

#[test]
fn a_no_reboot_the_direct_cli_cannot_write_is_an_error() {
    let device = Device::start("auto");
    device.add(&["--no-reboot"]);
    device.add(&["--reboot"]);
    break_marker_writes(&device.base);

    let out = Command::new(binary())
        .args(["runtime", "activate", RUNTIME_ID, "--no-reboot"])
        .env("AVOCADO_TEST_MODE", "1")
        .env("AVOCADO_BASE_DIR", &device.base)
        .output()
        .unwrap();

    assert!(!out.status.success(), "{out:?}");
}

/// An explicit yes still reboots: a failed write only leaves an older no
/// behind, which holds back a later re-send.
#[test]
fn a_reboot_flag_still_reboots_when_the_marker_cannot_be_written() {
    let device = Device::start("auto");
    device.add(&["--no-reboot"]);
    break_marker_writes(&device.base);

    device.add(&["--reboot"]);

    assert_eq!(device.reboot_calls(), 1);
}

// ── What list and refresh show ──────────────────────────────────────────────

fn listed(device: &Device) -> Vec<serde_json::Value> {
    let out = succeeded(&device.client(&["--output", "json", "runtime", "list"]));
    serde_json::from_str(&out).unwrap()
}

#[test]
fn a_pending_reboot_with_no_runtime_id_is_shown_by_runtime_list() {
    let device = Device::start("auto");
    assert!(listed(&device)[0].get("rebootPending").is_none());
    fs::write(
        device.base.join("pending-update.json"),
        r#"{"os_build_id":"b","verify":null,"rollback":null,"previous_slot":"a","phase":"activated"}"#,
    )
    .unwrap();

    let table = succeeded(&device.client(&["runtime", "list"]));

    assert!(table.contains("Reboot pending: an OS update"), "{table}");
    assert_eq!(listed(&device)[0]["rebootPending"], true);
}

#[test]
fn a_failed_rollback_is_shown_to_the_caller() {
    let device = Device::failing_first_activation("false");
    let out = device.client(&["runtime", "add", "--url", &device.url]);
    assert!(!out.status.success(), "{out:?}");
    const FAILED: &str = "rolling back an unfinished update failed";

    let refreshed = succeeded(&device.client(&["refresh"]));
    let status = succeeded(&device.client(&["status"]));
    let table = succeeded(&device.client(&["runtime", "list"]));

    assert!(refreshed.contains(FAILED), "{refreshed}");
    assert!(status.contains(FAILED), "{status}");
    assert!(table.contains(FAILED), "{table}");
    let reason = listed(&device)[0]["rollbackFailed"].to_string();
    assert!(reason.contains(FAILED), "{reason}");
}
