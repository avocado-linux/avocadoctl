use crate::config::Config;
use crate::health_gate::{self, CommandOutcome, GateHost, HealthHost, SystemHealthHost};
use crate::manifest::RUNTIMES_DIR_NAME;
use crate::os_update::{self, PendingLoad, PendingUpdate};
use crate::outcome::{self, Loaded, OutcomeRecord};
use crate::output::OutputManager;
use crate::reboot::{reboot_via, SystemReboot};
use clap::{ArgMatches, Command};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn create_command() -> Command {
    Command::new("update")
        .about("Inspect OS update state")
        .subcommand(Command::new("status").about("Show the outcome of the last OS update"))
        .subcommand(
            Command::new("health-check").about(
                "Evaluate the health gate of an OS update in its trial and commit or roll back",
            ),
        )
}

/// The gate over the real machine: the marker lives under the configured base
/// directory, never the process-wide default, so the base is carried here.
struct SystemGateHost {
    health: SystemHealthHost,
    marker: PathBuf,
    base: PathBuf,
    config: Config,
}

impl SystemGateHost {
    fn new(base: &Path, config: &Config) -> Self {
        Self {
            health: SystemHealthHost::new(),
            marker: os_update::pending_update_path_in(base),
            base: base.to_path_buf(),
            config: config.clone(),
        }
    }
}

impl HealthHost for SystemGateHost {
    fn unit_state(&self, unit: &str, limit: Duration) -> String {
        self.health.unit_state(unit, limit)
    }
    fn run_command(&self, argv: &[String], limit: Duration) -> CommandOutcome {
        self.health.run_command(argv, limit)
    }
    fn has_default_route(&self) -> bool {
        self.health.has_default_route()
    }
    fn sleep(&self, duration: Duration) {
        self.health.sleep(duration)
    }
    fn elapsed(&self) -> Duration {
        self.health.elapsed()
    }
}

impl GateHost for SystemGateHost {
    fn in_initrd(&self) -> bool {
        Path::new("/etc/initrd-release").exists()
    }
    fn load_marker(&self) -> PendingLoad {
        os_update::load_pending_update_from(&self.marker)
    }
    fn last_outcome(&self) -> Option<OutcomeRecord> {
        match outcome::load(&outcome::outcome_path(&self.base)) {
            Loaded::Present(record) => Some(record),
            Loaded::Missing | Loaded::Unreadable(_) => None,
        }
    }
    fn boot_id(&self) -> Option<String> {
        outcome::current_boot_id()
    }
    fn commit(&self, marker: &PendingUpdate) -> Result<(), String> {
        os_update::commit_os_update(marker, true).map_err(|e| e.to_string())
    }
    fn rollback(&self, marker: &PendingUpdate) -> Result<bool, String> {
        let moved = os_update::run_rollback_actions(marker, true).map_err(|e| e.to_string())?;
        if moved {
            match os_update::restore_previous_runtime(marker, &self.base) {
                Ok(Some(id)) => println!("    Restored the previous runtime {id}"),
                Ok(None) => {}
                Err(e) => eprintln!("warning: {e}"),
            }
        }
        Ok(moved)
    }
    fn rollback_runtime(&self, marker: &PendingUpdate) -> Result<bool, String> {
        // Read before the switch: the refresh compares it with the restored
        // runtime to stop, restart and start the services that differ.
        let trial = crate::manifest::RuntimeManifest::load_active(&self.base);
        if !reactivate_previous_runtime(marker, &self.base)? {
            return Ok(false);
        }
        crate::service::ext::refresh_extensions_with_previous(&self.config, trial, true)
            .map_err(|e| format!("could not refresh extensions: {e}"))?;
        Ok(true)
    }
    fn active_runtime_id(&self) -> Option<String> {
        crate::manifest::RuntimeManifest::load_active(&self.base).map(|active| active.id)
    }
    fn record(&self, record: OutcomeRecord) {
        record_and_reject(&self.base, &record);
    }
    fn clear_marker(&self) -> Result<(), String> {
        os_update::clear_pending_update_at(&self.marker).map_err(|e| e.to_string())
    }
    fn reboot(&self) -> Result<(), String> {
        if std::env::var("AVOCADO_TEST_MODE").is_ok() {
            return Ok(());
        }
        reboot_via(&SystemReboot).map_err(|e| e.to_string())
    }
}

/// Point `active` back at the runtime a failed runtime trial replaced, through
/// the same atomic flip every activation uses. `Ok(false)` when the marker
/// names no previous runtime or its directory is gone: the trial runtime stays.
fn reactivate_previous_runtime(marker: &PendingUpdate, base: &Path) -> Result<bool, String> {
    let Some(id) = marker.previous_runtime_id.as_deref() else {
        return Ok(false);
    };
    if !base.join(RUNTIMES_DIR_NAME).join(id).is_dir() {
        return Ok(false);
    }
    crate::staging::activate_runtime(id, base)
        .map(|()| true)
        .map_err(|e| format!("could not re-activate runtime {id}: {e}"))
}

/// Write the outcome, then reject the runtime it concerns when the update
/// failed, so the runtime is in the store before any reboot is requested.
/// Neither write changes the decision: a failure of either is only logged, and
/// the second runs even when the first failed.
pub(crate) fn record_and_reject(base_dir: &Path, record: &OutcomeRecord) {
    outcome::record_best_effort(base_dir, record);
    crate::rejected::reject_for_outcome(base_dir, record);
}

/// Take a non-blocking exclusive lock on `<base_dir>/.health-gate.lock` for the
/// whole of a gate run. Two runs would each hold their own copy of the `trial`
/// marker, and the one that reaches its deadline later could roll back a slot
/// the other already committed. A file of its own, not `.update.lock`: garbage
/// collection takes that one, and the gate holds this one for up to an hour.
fn acquire_gate_lock(base_dir: &Path) -> Result<File, String> {
    fs::create_dir_all(base_dir).map_err(|e| format!("cannot create the base directory: {e}"))?;
    let lock = File::create(base_dir.join(".health-gate.lock"))
        .map_err(|e| format!("cannot open the health gate lock: {e}"))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(fs::TryLockError::WouldBlock) => Err("another health check is running".to_string()),
        Err(fs::TryLockError::Error(e)) => Err(format!("cannot lock the health gate: {e}")),
    }
}

/// The runtime on trial. The boot pass moves an OS trial's runtime to
/// `promoted_runtime_id`.
fn trial_runtime_id(marker: &PendingUpdate) -> Option<&str> {
    marker
        .runtime_id
        .as_deref()
        .or(marker.promoted_runtime_id.as_deref())
}

/// Render the recorded outcome of the last update. A missing record is not an
/// error; an unreadable one is.
pub fn render_status(base_dir: &Path, json: bool) -> Result<String, String> {
    let path = outcome::outcome_path(base_dir);
    let record = match outcome::load(&path) {
        Loaded::Missing => None,
        Loaded::Unreadable(e) => return Err(e),
        Loaded::Present(rec) => Some(rec),
    };
    // A marker in its trial shows beside the last outcome; an unreadable
    // marker is the gate's concern, not this command's.
    let trial =
        match os_update::load_pending_update_from(&os_update::pending_update_path_in(base_dir)) {
            PendingLoad::Present(m) if m.phase.effective() == os_update::Phase::Trial => Some(m),
            _ => None,
        };
    let rejected = crate::rejected::load(base_dir);

    if json {
        let mut value = match &record {
            Some(rec) => {
                serde_json::to_value(rec).map_err(|e| format!("cannot serialize outcome: {e}"))?
            }
            None => serde_json::json!({ "outcome": null }),
        };
        let obj = value.as_object_mut().expect("outcome is an object");
        if let Some(m) = &trial {
            let mut t = serde_json::Map::new();
            if let Some(id) = trial_runtime_id(m) {
                t.insert("runtime_id".into(), id.into());
            }
            if let Some(id) = &m.update_id {
                t.insert("update_id".into(), id.clone().into());
            }
            if let Some(id) = &m.deployment_id {
                t.insert("deployment_id".into(), id.clone().into());
            }
            t.insert(
                "kind".into(),
                serde_json::to_value(m.kind).map_err(|e| format!("cannot serialize kind: {e}"))?,
            );
            obj.insert("trial".into(), t.into());
        }
        if !rejected.is_empty() {
            obj.insert(
                "rejected".into(),
                serde_json::to_value(&rejected)
                    .map_err(|e| format!("cannot serialize rejected runtimes: {e}"))?,
            );
        }
        return Ok(value.to_string());
    }

    let mut out = String::new();
    match &record {
        None => out.push_str("no update outcome recorded"),
        Some(rec) => {
            let value =
                serde_json::to_value(rec).map_err(|e| format!("cannot serialize outcome: {e}"))?;
            let outcome = value["outcome"].as_str().unwrap_or("unknown").to_string();
            out.push_str(&format!("Outcome: {outcome}\n"));
            let mut line = |label: &str, v: &Option<String>| {
                if let Some(v) = v {
                    out.push_str(&format!("{label}: {v}\n"));
                }
            };
            line("Reason", &rec.reason);
            line("Note", &rec.note);
            line("Build ID", &rec.os_build_id);
            line("Runtime ID", &rec.runtime_id);
            line("Previous slot", &rec.previous_slot);
            line("New slot", &rec.new_slot);
            out.push_str(&format!("Recorded at (unix): {}", rec.recorded_at_unix));
        }
    }
    if let Some(m) = &trial {
        let kind = serde_json::to_value(m.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        out.push_str(&format!(
            "\nTrial: runtime {} (update {}, {kind})",
            trial_runtime_id(m).unwrap_or("unknown"),
            m.update_id.as_deref().unwrap_or("unknown"),
        ));
    }
    for entry in &rejected {
        out.push_str(&format!(
            "\nRejected: {} - {}",
            entry.runtime_id, entry.reason
        ));
    }
    Ok(out)
}

pub fn handle_command(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    match matches.subcommand() {
        Some(("status", _)) => {
            let base = config.get_avocado_base_dir();
            match render_status(Path::new(&base), output.is_json()) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        Some(("health-check", _)) => {
            let base = config.get_avocado_base_dir();
            let _gate_lock = match acquire_gate_lock(Path::new(&base)) {
                Ok(lock) => lock,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let exit = health_gate::run_gate(&SystemGateHost::new(Path::new(&base), config));
            // One line per run naming the decision: on stdout when the run
            // succeeded, on stderr for a failure or an unreadable marker.
            let to_stderr = exit.exit_code() != 0
                || matches!(
                    exit,
                    health_gate::GateExit::Nothing(health_gate::Skipped::Unreadable, _)
                );
            if to_stderr {
                eprintln!("{}", exit.message());
            } else {
                println!("{}", exit.message());
            }
            std::process::exit(exit.exit_code());
        }
        _ => {
            println!("Run 'avocadoctl update --help' for more information.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outcome::{outcome_path, save, Outcome, OutcomeRecord};
    use tempfile::TempDir;

    fn rolled_back_record() -> OutcomeRecord {
        let mut rec = OutcomeRecord::new_at(Outcome::RolledBack, 1_700_000_000, None);
        rec.reason = Some("unit foo.service not active".to_string());
        rec.os_build_id = Some("build-abc123".to_string());
        rec
    }

    fn record_for(outcome: Outcome, runtime_id: &str) -> OutcomeRecord {
        let mut rec = OutcomeRecord::new_at(outcome, 1_700_000_000, None);
        rec.reason = Some("unit foo.service not active".to_string());
        rec.runtime_id = Some(runtime_id.to_string());
        rec
    }

    #[test]
    fn reject_on_outcome_rolled_back_stores_the_runtime() {
        let dir = TempDir::new().unwrap();

        record_and_reject(dir.path(), &record_for(Outcome::RolledBack, "r2"));

        assert!(crate::rejected::is_rejected(dir.path(), "r2"));
        assert_eq!(crate::rejected::load(dir.path()).len(), 1);
        // The outcome itself is written too.
        assert!(outcome_path(dir.path()).exists());
    }

    #[test]
    fn reject_on_outcome_verified_stores_nothing() {
        let dir = TempDir::new().unwrap();

        record_and_reject(dir.path(), &record_for(Outcome::Verified, "r2"));

        assert!(crate::rejected::load(dir.path()).is_empty());
        assert!(!crate::rejected::rejected_path(dir.path()).exists());
    }

    #[test]
    fn reject_on_outcome_commit_failed_stores_nothing() {
        let dir = TempDir::new().unwrap();

        record_and_reject(dir.path(), &record_for(Outcome::CommitFailed, "r2"));

        assert!(crate::rejected::load(dir.path()).is_empty());
    }

    #[test]
    fn reject_on_outcome_unwritable_store_returns_normally() {
        let dir = TempDir::new().unwrap();
        // A directory where the store file belongs makes the rename fail.
        std::fs::create_dir(crate::rejected::rejected_path(dir.path())).unwrap();

        record_and_reject(dir.path(), &record_for(Outcome::RolledBack, "r2"));

        // The outcome is still recorded; the store write failure changed nothing.
        assert!(outcome_path(dir.path()).exists());
    }

    #[test]
    fn reject_on_outcome_still_rejects_when_the_outcome_write_fails() {
        let dir = TempDir::new().unwrap();
        // A directory where the outcome file belongs makes its save fail.
        std::fs::create_dir(outcome_path(dir.path())).unwrap();

        record_and_reject(dir.path(), &record_for(Outcome::RolledBack, "r2"));

        assert!(crate::rejected::is_rejected(dir.path(), "r2"));
    }

    #[test]
    fn gate_rollback_that_moved_restores_the_previous_runtime() {
        let dir = TempDir::new().unwrap();
        for id in ["r1", "r2"] {
            std::fs::create_dir_all(dir.path().join("runtimes").join(id)).unwrap();
        }
        std::os::unix::fs::symlink("runtimes/r2", dir.path().join("active")).unwrap();
        let marker: PendingUpdate = serde_json::from_str(
            r#"{"os_build_id":"b","verify":null,"previous_slot":"a","new_slot":"b",
                "rollback":[{"type":"command","command":["true"]}],
                "previous_runtime_id":"r1","promoted_runtime_id":"r2"}"#,
        )
        .unwrap();

        let moved = SystemGateHost::new(dir.path(), &Config::default()).rollback(&marker);

        assert_eq!(moved, Ok(true));
        assert_eq!(
            std::fs::read_link(dir.path().join("active")).unwrap(),
            Path::new("runtimes/r1")
        );
    }

    fn runtime_marker() -> PendingUpdate {
        serde_json::from_str(
            r#"{"os_build_id":"b","verify":null,"previous_slot":"","kind":"runtime",
                "phase":"trial","runtime_id":"r2","previous_runtime_id":"r1"}"#,
        )
        .unwrap()
    }

    #[test]
    fn reactivating_the_previous_runtime_points_active_back_at_it() {
        let dir = TempDir::new().unwrap();
        for id in ["r1", "r2"] {
            std::fs::create_dir_all(dir.path().join("runtimes").join(id)).unwrap();
        }
        std::os::unix::fs::symlink("runtimes/r2", dir.path().join("active")).unwrap();

        assert_eq!(
            reactivate_previous_runtime(&runtime_marker(), dir.path()),
            Ok(true)
        );
        assert_eq!(
            std::fs::read_link(dir.path().join("active")).unwrap(),
            Path::new("runtimes/r1")
        );
    }

    #[test]
    fn reactivating_when_the_previous_runtime_is_gone_keeps_the_trial_runtime_active() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("runtimes").join("r2")).unwrap();
        std::os::unix::fs::symlink("runtimes/r2", dir.path().join("active")).unwrap();

        assert_eq!(
            reactivate_previous_runtime(&runtime_marker(), dir.path()),
            Ok(false)
        );
        assert_eq!(
            std::fs::read_link(dir.path().join("active")).unwrap(),
            Path::new("runtimes/r2")
        );
    }

    #[test]
    fn reactivating_without_a_recorded_previous_runtime_changes_nothing() {
        let dir = TempDir::new().unwrap();
        let mut marker = runtime_marker();
        marker.previous_runtime_id = None;

        assert_eq!(reactivate_previous_runtime(&marker, dir.path()), Ok(false));
        assert!(!dir.path().join("active").exists());
    }

    #[test]
    fn a_second_gate_run_is_refused_while_one_holds_the_lock() {
        let dir = TempDir::new().unwrap();
        let first = acquire_gate_lock(dir.path()).unwrap();

        let err = acquire_gate_lock(dir.path()).unwrap_err();
        assert_eq!(err, "another health check is running");

        drop(first);
        assert!(acquire_gate_lock(dir.path()).is_ok());
    }

    #[test]
    fn the_gate_lock_does_not_block_garbage_collection() {
        // Collection takes `.update.lock`; the gate may hold its own lock for
        // up to an hour, so the two must be different files.
        let dir = TempDir::new().unwrap();
        let _gate = acquire_gate_lock(dir.path()).unwrap();

        assert!(crate::update::acquire_update_lock(dir.path()).is_ok());
    }

    #[test]
    fn update_status_text_shows_outcome_reason_build_and_time() {
        let dir = TempDir::new().unwrap();
        save(&outcome_path(dir.path()), &rolled_back_record()).unwrap();
        let text = render_status(dir.path(), false).unwrap();
        assert!(text.contains("rolled_back"), "{text}");
        assert!(text.contains("unit foo.service not active"), "{text}");
        assert!(text.contains("build-abc123"), "{text}");
        assert!(text.contains("1700000000"), "{text}");
    }

    #[test]
    fn update_status_json_is_one_object_with_outcome() {
        let dir = TempDir::new().unwrap();
        save(&outcome_path(dir.path()), &rolled_back_record()).unwrap();
        let out = render_status(dir.path(), true).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v.is_object());
        assert_eq!(v["outcome"], "rolled_back");
    }

    #[test]
    fn update_status_missing_record_is_ok_with_message() {
        let dir = TempDir::new().unwrap();
        let text = render_status(dir.path(), false).unwrap();
        assert!(text.contains("no update outcome recorded"), "{text}");
    }

    #[test]
    fn update_status_corrupt_record_is_err_naming_the_file() {
        let dir = TempDir::new().unwrap();
        std::fs::write(outcome_path(dir.path()), "not json").unwrap();
        let err = render_status(dir.path(), false).unwrap_err();
        assert!(err.contains("last-update-outcome.json"), "{err}");
    }

    fn write_marker(base: &Path, phase: &str) {
        std::fs::write(
            os_update::pending_update_path_in(base),
            format!(
                r#"{{"os_build_id":"b","verify":null,"previous_slot":"","kind":"runtime",
                    "phase":"{phase}","runtime_id":"r2","previous_runtime_id":"r1",
                    "update_id":"u-2"}}"#
            ),
        )
        .unwrap();
    }

    fn status_json(base: &Path) -> serde_json::Value {
        serde_json::from_str(&render_status(base, true).unwrap()).unwrap()
    }

    #[test]
    fn status_trial_shows_beside_an_older_verified_outcome() {
        let dir = TempDir::new().unwrap();
        let mut rec = record_for(Outcome::Verified, "r1");
        rec.update_id = Some("u-1".to_string());
        save(&outcome_path(dir.path()), &rec).unwrap();
        write_marker(dir.path(), "trial");

        let v = status_json(dir.path());

        assert_eq!(v["outcome"], "verified");
        assert_eq!(v["runtime_id"], "r1");
        assert_eq!(
            v["trial"],
            serde_json::json!({"runtime_id": "r2", "update_id": "u-2", "kind": "runtime"})
        );
    }

    #[test]
    fn status_trial_shows_the_deployment_id_of_the_marker() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            os_update::pending_update_path_in(dir.path()),
            r#"{"os_build_id":"b","verify":null,"previous_slot":"a","phase":"trial",
                "promoted_runtime_id":"r2","update_id":"u-2","deployment_id":"dep-1"}"#,
        )
        .unwrap();

        assert_eq!(
            status_json(dir.path())["trial"],
            serde_json::json!({
                "runtime_id": "r2", "update_id": "u-2", "deployment_id": "dep-1", "kind": "os"
            })
        );
    }

    #[test]
    fn status_trial_of_an_os_update_names_the_promoted_runtime() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            os_update::pending_update_path_in(dir.path()),
            r#"{"os_build_id":"b","verify":null,"previous_slot":"a","phase":"trial",
                "promoted_runtime_id":"r2","previous_runtime_id":"r1","update_id":"u-2"}"#,
        )
        .unwrap();

        assert_eq!(
            status_json(dir.path())["trial"],
            serde_json::json!({"runtime_id": "r2", "update_id": "u-2", "kind": "os"})
        );
        let text = render_status(dir.path(), false).unwrap();
        assert!(
            text.contains("Trial: runtime r2 (update u-2, os)"),
            "{text}"
        );
    }

    #[test]
    fn status_trial_with_no_record_keeps_outcome_null_and_adds_the_trial() {
        let dir = TempDir::new().unwrap();
        write_marker(dir.path(), "trial");

        let v = status_json(dir.path());

        assert!(v["outcome"].is_null());
        assert_eq!(v["trial"]["runtime_id"], "r2");
    }

    #[test]
    fn status_trial_absent_when_the_marker_is_not_in_trial() {
        let dir = TempDir::new().unwrap();
        save(&outcome_path(dir.path()), &rolled_back_record()).unwrap();
        write_marker(dir.path(), "activated");

        let v = status_json(dir.path());

        assert!(v.get("trial").is_none(), "{v}");
    }

    #[test]
    fn status_trial_no_marker_no_trial_key() {
        let dir = TempDir::new().unwrap();
        save(&outcome_path(dir.path()), &rolled_back_record()).unwrap();

        let v = status_json(dir.path());

        assert!(v.get("trial").is_none(), "{v}");
        assert!(v.get("rejected").is_none(), "{v}");
    }

    #[test]
    fn status_trial_rejected_entries_appear() {
        let dir = TempDir::new().unwrap();
        save(&outcome_path(dir.path()), &rolled_back_record()).unwrap();
        crate::rejected::add(
            dir.path(),
            crate::rejected::RejectedEntry::new("r2", "app.service not active", None),
        )
        .unwrap();

        let v = status_json(dir.path());

        let rejected = v["rejected"].as_array().unwrap();
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0]["runtime_id"], "r2");
        assert_eq!(rejected[0]["reason"], "app.service not active");
        assert!(rejected[0].get("update_id").is_none(), "{}", rejected[0]);
    }

    #[test]
    fn status_trial_rejected_alone_without_a_record_still_prints_outcome_null() {
        let dir = TempDir::new().unwrap();
        crate::rejected::add(
            dir.path(),
            crate::rejected::RejectedEntry::new("r2", "x", Some("u-9".to_string())),
        )
        .unwrap();

        let v = status_json(dir.path());

        assert!(v["outcome"].is_null());
        assert_eq!(v["rejected"][0]["update_id"], "u-9");
    }

    #[test]
    fn status_trial_unreadable_record_fails_naming_the_file_even_during_a_trial() {
        let dir = TempDir::new().unwrap();
        std::fs::write(outcome_path(dir.path()), "not json").unwrap();
        write_marker(dir.path(), "trial");

        let err = render_status(dir.path(), true).unwrap_err();

        assert!(err.contains("last-update-outcome.json"), "{err}");
    }

    #[test]
    fn status_trial_no_record_gives_exactly_outcome_null() {
        let dir = TempDir::new().unwrap();

        assert_eq!(
            render_status(dir.path(), true).unwrap(),
            r#"{"outcome":null}"#
        );
    }

    #[test]
    fn status_trial_text_prints_runtime_id_trial_and_rejections() {
        let dir = TempDir::new().unwrap();
        save(
            &outcome_path(dir.path()),
            &record_for(Outcome::Verified, "r1"),
        )
        .unwrap();
        write_marker(dir.path(), "trial");
        crate::rejected::add(
            dir.path(),
            crate::rejected::RejectedEntry::new("r7", "camera check failed", None),
        )
        .unwrap();

        let text = render_status(dir.path(), false).unwrap();

        assert!(text.contains("Runtime ID: r1"), "{text}");
        assert!(
            text.contains("Trial: runtime r2 (update u-2, runtime)"),
            "{text}"
        );
        assert!(
            text.contains("Rejected: r7 - camera check failed"),
            "{text}"
        );
    }
}
