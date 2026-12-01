use crate::config::Config;
use crate::outcome::{self, Loaded};
use crate::output::OutputManager;
use clap::{ArgMatches, Command};
use std::path::Path;

pub fn create_command() -> Command {
    Command::new("update")
        .about("Inspect OS update state")
        .subcommand(Command::new("status").about("Show the outcome of the last OS update"))
}

/// Render the recorded outcome of the last update. A missing record is not an
/// error; an unreadable one is.
pub fn render_status(base_dir: &Path, json: bool) -> Result<String, String> {
    let path = outcome::outcome_path(base_dir);
    match outcome::load(&path) {
        Loaded::Missing => {
            if json {
                Ok(serde_json::json!({ "outcome": null }).to_string())
            } else {
                Ok("no update outcome recorded".to_string())
            }
        }
        Loaded::Unreadable(e) => Err(e),
        Loaded::Present(rec) => {
            if json {
                return serde_json::to_string(&rec)
                    .map_err(|e| format!("cannot serialize outcome: {e}"));
            }
            let value =
                serde_json::to_value(&rec).map_err(|e| format!("cannot serialize outcome: {e}"))?;
            let outcome = value["outcome"].as_str().unwrap_or("unknown").to_string();
            let mut out = format!("Outcome: {outcome}\n");
            let mut line = |label: &str, v: &Option<String>| {
                if let Some(v) = v {
                    out.push_str(&format!("{label}: {v}\n"));
                }
            };
            line("Reason", &rec.reason);
            line("Note", &rec.note);
            line("Build ID", &rec.os_build_id);
            line("Previous slot", &rec.previous_slot);
            line("New slot", &rec.new_slot);
            out.push_str(&format!("Recorded at (unix): {}", rec.recorded_at_unix));
            Ok(out)
        }
    }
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
}
