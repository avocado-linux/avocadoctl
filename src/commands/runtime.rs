use crate::config::Config;
use crate::manifest::{RuntimeManifest, IMAGES_DIR_NAME};
use crate::outcome::{self, Outcome, OutcomeRecord, UpdateKind};
use crate::output::OutputManager;
use crate::update::UpdateOutcome;
use crate::{staging, update};
use clap::{Arg, ArgGroup, ArgMatches, Command};
use std::io::IsTerminal;
use std::path::Path;

pub fn create_command() -> Command {
    Command::new("runtime")
        .about("Manage runtimes")
        .subcommand(Command::new("list").about("List available runtimes"))
        .subcommand(
            Command::new("add")
                .about("Add a runtime from a TUF repository or local manifest")
                .arg(
                    Arg::new("url")
                        .long("url")
                        .help("URL of a TUF update repository"),
                )
                .arg(
                    Arg::new("manifest")
                        .long("manifest")
                        .help("Path to a local manifest.json file"),
                )
                .group(
                    ArgGroup::new("source")
                        .args(["url", "manifest"])
                        .required(true),
                )
                // The manifest branch sends no reboot choice, so a flag with it
                // would be silently ignored. Declared here, not in the shared
                // helpers: `activate` has no `manifest` argument.
                .arg(reboot_arg().conflicts_with("manifest"))
                .arg(no_reboot_arg().conflicts_with("manifest")),
        )
        .subcommand(
            Command::new("remove").about("Remove a staged runtime").arg(
                Arg::new("id")
                    .required(true)
                    .help("Runtime build ID (full or prefix)"),
            ),
        )
        .subcommand(
            Command::new("reject")
                .about("Refuse a runtime so a re-send of it is not applied")
                .arg(
                    Arg::new("id")
                        .required(true)
                        .help("Runtime build ID (full or prefix)"),
                )
                .arg(
                    Arg::new("reason")
                        .long("reason")
                        .help("Why the runtime is rejected (default: rejected by operator)"),
                ),
        )
        .subcommand(
            Command::new("unreject")
                .about("Clear the rejection of a runtime")
                .arg(
                    Arg::new("id")
                        .required(true)
                        .help("Runtime build ID (full or prefix)"),
                ),
        )
        .subcommand(
            Command::new("activate")
                .about("Activate a staged runtime")
                .arg(
                    Arg::new("id")
                        .required(true)
                        .help("Runtime build ID (full or prefix)"),
                )
                .arg(reboot_arg())
                .arg(no_reboot_arg()),
        )
        .subcommand(
            Command::new("inspect")
                .about("Inspect a runtime's details and extensions")
                .arg(
                    Arg::new("id").required(false).help(
                        "Runtime build ID (full or prefix). Omit to inspect the active runtime",
                    ),
                ),
        )
        .subcommand(Command::new("gc").about("Remove old runtimes and unreferenced images"))
        .subcommand(
            Command::new("metadata")
                .about("Manage runtime metadata key-value pairs")
                .subcommand(
                    Command::new("set")
                        .about("Set a metadata key-value pair")
                        .arg(
                            Arg::new("id")
                                .required(true)
                                .help("Runtime build ID (full or prefix)"),
                        )
                        .arg(Arg::new("key").required(true).help("Metadata key"))
                        .arg(Arg::new("value").required(true).help("Metadata value")),
                )
                .subcommand(
                    Command::new("get")
                        .about("Get a metadata value by key")
                        .arg(
                            Arg::new("id")
                                .required(true)
                                .help("Runtime build ID (full or prefix)"),
                        )
                        .arg(Arg::new("key").required(true).help("Metadata key")),
                )
                .subcommand(
                    Command::new("list")
                        .about("List all metadata for a runtime")
                        .arg(
                            Arg::new("id")
                                .required(true)
                                .help("Runtime build ID (full or prefix)"),
                        ),
                )
                .subcommand(
                    Command::new("delete")
                        .about("Delete a metadata key")
                        .arg(
                            Arg::new("id")
                                .required(true)
                                .help("Runtime build ID (full or prefix)"),
                        )
                        .arg(Arg::new("key").required(true).help("Metadata key")),
                ),
        )
}

fn reboot_arg() -> Arg {
    Arg::new("reboot")
        .long("reboot")
        .action(clap::ArgAction::SetTrue)
        .conflicts_with("no-reboot")
        .help("Reboot after an OS update without asking")
}

fn no_reboot_arg() -> Arg {
    Arg::new("no-reboot")
        .long("no-reboot")
        .action(clap::ArgAction::SetTrue)
        .help("Do not reboot after an OS update; reboot later")
}

/// `--reboot` is `Some(true)`, `--no-reboot` is `Some(false)`, neither is `None`.
pub(crate) fn reboot_override(matches: &ArgMatches) -> Option<bool> {
    if matches.get_flag("reboot") {
        Some(true)
    } else if matches.get_flag("no-reboot") {
        Some(false)
    } else {
        None
    }
}

/// The prompt is shown only when both standard streams are terminals and the
/// output is not JSON, whose stream the prompt text would corrupt.
pub(crate) fn reboot_interactive(stdin_tty: bool, stdout_tty: bool, json: bool) -> bool {
    stdin_tty && stdout_tty && !json
}

/// The `reboot` setting as the file holds it now. An unusable value is decided
/// as `manual` and reported, so the apply still goes ahead and cannot reboot.
fn decided_reboot_policy(
    config: &Config,
    output: &OutputManager,
    cmd: &str,
) -> (crate::service::runtime::Setting, Option<String>) {
    let (policy, error) = config.decision_reboot_policy();
    let warning = error.map(|e| crate::service::runtime::unusable_reboot_message(&e));
    if let Some(w) = &warning {
        output.error(cmd, w);
    }
    let manual_read = warning.is_none() && policy == crate::config::RebootPolicy::Manual;
    let setting = crate::service::runtime::Setting {
        policy,
        manual_read,
    };
    (setting, warning)
}

/// Decide and perform the reboot after a successful OS apply.
fn finish_os_apply(
    matches: &ArgMatches,
    config: &Config,
    before: (crate::service::runtime::Setting, Option<String>),
    output: &OutputManager,
    cmd: &str,
) {
    let interactive = reboot_interactive(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        output.is_json(),
    );
    let (setting, _warning) = crate::service::runtime::policy_for_gate(config, before);
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);
    let flag = reboot_override(matches);
    // At the prompt the operator is asked again; the answer is what is kept.
    let will_ask = client_will_ask(flag, interactive);
    let request = crate::reboot::RebootRequest {
        reboot: flag,
        prompt_follows: will_ask,
    };
    let decided = match crate::service::runtime::gate_override(base_path, setting, request) {
        Ok(decided) => decided,
        Err(e) => {
            output.error(cmd, &e);
            std::process::exit(1);
        }
    };
    let choice = if will_ask { None } else { decided };
    let mut lost_no = None;
    let outcome = crate::reboot::finish_os_apply(
        setting.policy,
        choice,
        interactive,
        || match ask_reboot_now() {
            Some(yes) => {
                if let Err(e) = crate::os_update::remember_reboot_choice(base_path, Some(yes)) {
                    lost_no = (!yes).then_some(e);
                }
                yes
            }
            None => false,
        },
        &crate::reboot::SystemReboot,
    );
    if let Some(e) = lost_no {
        output.error(cmd, &format!("Could not record the declined reboot: {e}"));
        std::process::exit(1);
    }
    if outcome == crate::reboot::GateOutcome::Deferred {
        output.step(
            cmd,
            "OS update applied. Reboot pending; reboot to activate the new OS.",
        );
    }
}

/// The answer to `Reboot now?`, `None` when the terminal gave none.
fn ask_reboot_now() -> Option<bool> {
    use std::io::Write;
    print!("Reboot now? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(crate::reboot::parse_answer(&line)),
    }
}

/// Whether the client will ask `Reboot now?` itself: no flag was given and both
/// streams are terminals.
pub(crate) fn client_will_ask(flag: Option<bool>, interactive: bool) -> bool {
    flag.is_none() && interactive
}

/// The `reboot` value a varlink client sends: a flag as given; with no flag on
/// a terminal, `false` so the daemon defers and the client can ask; otherwise
/// nothing, leaving the daemon's configured policy to decide.
pub(crate) fn client_reboot_value(flag: Option<bool>, interactive: bool) -> Option<bool> {
    if client_will_ask(flag, interactive) {
        Some(false)
    } else {
        flag
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum FollowUp {
    /// No OS update needing a reboot was applied.
    Nothing,
    /// A reboot is pending and the operator did not ask for one now.
    Pending,
    /// The operator answered no to the prompt.
    Declined,
    /// The operator answered yes to the prompt.
    Reboot,
}

/// What the client does after a reply. `answer` is read only when the client
/// deferred the reboot to ask and a reboot is required.
pub(crate) fn reboot_follow_up(
    reboot_required: bool,
    asked: bool,
    answer: impl FnOnce() -> Option<bool>,
) -> FollowUp {
    if !reboot_required {
        return FollowUp::Nothing;
    }
    match asked.then(answer).flatten() {
        Some(true) => FollowUp::Reboot,
        Some(false) => FollowUp::Declined,
        None => FollowUp::Pending,
    }
}

/// Report the end of a daemon-applied `runtime add --url` or `runtime activate`
/// and, on a terminal with no flag, ask before rebooting.
pub(crate) fn finish_client_apply(
    output: &OutputManager,
    operation: &str,
    plain_success: &str,
    reboot_required: bool,
    asked: bool,
    decline: impl FnOnce() -> Result<(), String>,
) {
    match reboot_follow_up(reboot_required, asked, ask_reboot_now) {
        FollowUp::Nothing => output.success(operation, plain_success),
        follow_up @ (FollowUp::Pending | FollowUp::Declined) => {
            if follow_up == FollowUp::Declined {
                if let Err(e) = decline() {
                    output.error(
                        operation,
                        &format!(
                            "Could not record the declined reboot: {e}. A re-send of this \
                             update may reboot the device; record the choice with \
                             'avocadoctl runtime activate <id> --no-reboot'."
                        ),
                    );
                    std::process::exit(1);
                }
            }
            output.success(
                operation,
                "OS update applied. A reboot is pending; reboot to activate the new OS.",
            );
        }
        FollowUp::Reboot => {
            if let Err(e) = crate::reboot::reboot_via(&crate::reboot::SystemReboot) {
                output.error(
                    operation,
                    &format!(
                        "OS update applied, but the reboot failed: {e}. \
                         Reboot to activate the new OS."
                    ),
                );
                std::process::exit(1);
            }
            output.success(
                operation,
                "OS update applied. Rebooting to activate the new OS.",
            );
        }
    }
    if output.is_json() {
        if reboot_required {
            println!("{{\"status\":\"ok\",\"rebootRequired\":true}}");
        } else {
            println!("{{\"status\":\"ok\"}}");
        }
    }
}

pub fn handle_command(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    match matches.subcommand() {
        Some(("list", _)) => {
            list_runtimes(config, output);
        }
        Some(("add", add_matches)) => {
            handle_add(add_matches, config, output);
        }
        Some(("remove", remove_matches)) => {
            handle_remove(remove_matches, config, output);
        }
        Some(("reject", reject_matches)) => {
            handle_reject(reject_matches, config, output);
        }
        Some(("unreject", unreject_matches)) => {
            handle_unreject(unreject_matches, config, output);
        }
        Some(("activate", activate_matches)) => {
            handle_activate(activate_matches, config, output);
        }
        Some(("inspect", inspect_matches)) => {
            handle_inspect(inspect_matches, config, output);
        }
        Some(("gc", _)) => {
            handle_gc(config, output);
        }
        Some(("metadata", meta_matches)) => {
            handle_metadata(meta_matches, config, output);
        }
        _ => {
            println!("Use 'runtime list' to see available runtimes.");
            println!("Run 'avocadoctl runtime --help' for more information.");
        }
    }
}

fn handle_add(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    if let Some(url) = matches.get_one::<String>("url") {
        println!();
        println!("  Adding runtime from {url}");
        println!();

        // Before anything is written; an unusable setting is reported and decided as manual.
        let policy = decided_reboot_policy(config, output, "Runtime Add");
        let auth_token = std::env::var("AVOCADO_TUF_AUTH_TOKEN").ok();
        match update::perform_update(
            url,
            base_path,
            auth_token.as_deref(),
            None,
            config.stream_os_to_partition(),
            output.is_verbose(),
            config.get_spot_check_bytes(),
            &update::UpdatePolicy::from_config(config),
        ) {
            Ok(UpdateOutcome::RebootRequired) => {
                println!();
                output.step("Runtime Add", "OS update applied.");
                finish_os_apply(matches, config, policy, output, "Runtime Add");
            }
            // Nothing changed, so don't refresh extensions.
            Ok(UpdateOutcome::AlreadyCurrent) => {
                println!();
                output.success("Runtime Add", "Runtime already at target version.");
            }
            Ok(UpdateOutcome::Activated) => {
                crate::commands::ext::refresh_extensions(config, output);
                println!();
                output.success("Runtime Add", "Runtime added successfully.");
            }
            Ok(UpdateOutcome::ActivatedOnTrial(trial)) => {
                if let Err(e) = crate::service::runtime::refresh_activated(
                    config,
                    RuntimeManifest::load_active(base_path),
                    Some(trial),
                    &crate::runtime_trial::SystemHost,
                ) {
                    output.error("Runtime Add", &format!("{e}"));
                    std::process::exit(1);
                }
                println!();
                output.success("Runtime Add", "Runtime added successfully.");
            }
            Err(e) => {
                println!();
                output.error("Runtime Add", &format!("{e}"));
                std::process::exit(1);
            }
        }
    } else if let Some(manifest_path) = matches.get_one::<String>("manifest") {
        println!();
        println!("  Adding runtime from manifest: {manifest_path}");
        println!();

        let manifest_content = match std::fs::read_to_string(manifest_path) {
            Ok(c) => c,
            Err(e) => {
                output.error("Runtime Add", &format!("Failed to read manifest: {e}"));
                std::process::exit(1);
            }
        };

        let manifest: RuntimeManifest = match serde_json::from_str(&manifest_content) {
            Ok(m) => m,
            Err(e) => {
                output.error("Runtime Add", &format!("Invalid manifest.json: {e}"));
                std::process::exit(1);
            }
        };

        if let Err(e) = staging::validate_manifest_images(&manifest, base_path) {
            output.error("Runtime Add", &format!("{e}"));
            std::process::exit(1);
        }

        if let Err(e) =
            staging::stage_manifest(&manifest, &manifest_content, base_path, output.is_verbose())
        {
            output.error("Runtime Add", &format!("{e}"));
            std::process::exit(1);
        }

        // Best-effort spot hash cache generation
        if let Ok(cache) =
            staging::generate_spot_hashes(&manifest, base_path, config.get_spot_check_bytes())
        {
            let runtime_dir = base_path.join("runtimes").join(&manifest.id);
            let _ = cache.save(&runtime_dir);
        }

        if let Err(e) = staging::activate_runtime(&manifest.id, base_path) {
            output.error("Runtime Add", &format!("{e}"));
            std::process::exit(1);
        }

        let short_id = &manifest.id[..8.min(manifest.id.len())];
        println!(
            "  Activated runtime: {} {} ({short_id})",
            manifest.runtime.name, manifest.runtime.version,
        );

        crate::commands::ext::refresh_extensions(config, output);
        println!();
        output.success("Runtime Add", "Runtime added successfully.");
    }
}

fn handle_remove(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id_prefix = matches.get_one::<String>("id").expect("id is required");
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let runtimes = RuntimeManifest::list_all(base_path);
    let (matched, _is_active) = match resolve_runtime_id(id_prefix, &runtimes, output) {
        Some(m) => m,
        None => return,
    };

    if let Err(e) = staging::remove_runtime(&matched.id, base_path) {
        output.error("Runtime Remove", &format!("{e}"));
        std::process::exit(1);
    }

    let short_id = &matched.id[..8.min(matched.id.len())];
    println!();
    output.success(
        "Runtime Remove",
        &format!(
            "Removed runtime: {} {} ({short_id})",
            matched.runtime.name, matched.runtime.version,
        ),
    );
}

fn handle_activate(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id_prefix = matches.get_one::<String>("id").expect("id is required");
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let runtimes = RuntimeManifest::list_all(base_path);
    let (matched, is_active) = match resolve_runtime_id(id_prefix, &runtimes, output) {
        Some(m) => m,
        None => return,
    };

    let short_id = &matched.id[..8.min(matched.id.len())];

    if is_active && crate::os_update::pending_reboot(base_path).is_none() {
        output.info(
            "Runtime Activate",
            &format!(
                "Runtime {} {} ({short_id}) is already active.",
                matched.runtime.name, matched.runtime.version,
            ),
        );
        return;
    }

    // Before the OS is written; an unusable setting is reported and decided as manual.
    let policy = decided_reboot_policy(config, output, "Runtime Activate");

    match crate::service::runtime::refuse_other_pending_reboot(base_path, &matched.id) {
        Err(e) => {
            output.error("Runtime Activate", &format!("{e}"));
            std::process::exit(1);
        }
        Ok(true) => {
            output.step(
                "Runtime Activate",
                "OS update already applied. A reboot is pending to activate this runtime.",
            );
            finish_os_apply(matches, config, policy, output, "Runtime Activate");
            return;
        }
        Ok(false) => {}
    }

    // Check if the target runtime requires a different OS
    if let Some(ref os_bundle) = matched.os_bundle {
        // Not gated on os_build_id: os_bundle_satisfied treats a bundle without
        // one as not satisfied, and skipping OS handling here entirely is how an
        // initramfs-only change activated without its bundle ever being applied.
        let expected_id = os_bundle.os_build_id.as_ref();
        let already_matches = expected_id.is_some_and(|expected| {
            crate::os_update::verify_os_release(&crate::os_update::VerifyConfig {
                verify_type: "os-release".to_string(),
                field: "AVOCADO_OS_BUILD_ID".to_string(),
                expected: expected.clone(),
            })
            .unwrap_or(false)
        });
        if !crate::os_update::os_bundle_satisfied(os_bundle, base_path) {
            // OS change required — apply update, mark pending, reboot
            let aos_path = base_path
                .join(IMAGES_DIR_NAME)
                .join(format!("{}.raw", os_bundle.image_id));

            if !aos_path.exists() {
                output.error(
                    "Runtime Activate",
                    &format!("OS bundle image not found: {}", aos_path.display()),
                );
                std::process::exit(1);
            }

            output.step(
                    "Runtime Activate",
                    &if already_matches {
                        format!(
                            "OS change required: initramfs differs from the active runtime's (target initramfs_build_id={})",
                            os_bundle.initramfs_build_id.as_deref().unwrap_or("-")
                        )
                    } else if let Some(expected_id) = expected_id {
                        format!(
                            "OS change required (target AVOCADO_OS_BUILD_ID={})",
                            expected_id
                        )
                    } else {
                        "OS change required: the bundle carries no AVOCADO_OS_BUILD_ID to verify the running rootfs against".to_string()
                    },
                );

            if let Err(e) = crate::os_update::apply_os_update_with(
                &aos_path,
                base_path,
                false,
                Some(os_bundle),
                &update::apply_options(config),
            ) {
                output.error("Runtime Activate", &format!("OS update failed: {e}"));
                std::process::exit(1);
            }

            if let Err(e) = crate::os_update::set_pending_runtime_id(&matched.id, None, base_path) {
                output.error(
                    "Runtime Activate",
                    &format!("Failed to set pending runtime: {e}"),
                );
                std::process::exit(1);
            }

            output.step("Runtime Activate", "OS update applied.");
            finish_os_apply(matches, config, policy, output, "Runtime Activate");
            return;
        }
    }

    // Pre-flight: verify target runtime's images before tearing down current extensions
    let runtime_dir = base_path.join("runtimes").join(&matched.id);
    if let Err(e) = staging::verify_runtime_integrity(
        matched,
        base_path,
        &runtime_dir,
        config.get_spot_check_bytes(),
        output.is_verbose(),
    ) {
        output.error("Runtime Activate", &format!("{e}"));
        std::process::exit(1);
    }

    // No OS change needed — activate immediately and refresh
    if let Err(e) = staging::activate_runtime(&matched.id, base_path) {
        output.error("Runtime Activate", &format!("{e}"));
        std::process::exit(1);
    }

    println!(
        "  Activated runtime: {} {} ({short_id})",
        matched.runtime.name, matched.runtime.version,
    );

    crate::commands::ext::refresh_extensions(config, output);
    println!();
    output.success(
        "Runtime Activate",
        &format!(
            "Switched to runtime: {} {} ({short_id})",
            matched.runtime.name, matched.runtime.version,
        ),
    );
}

fn handle_inspect(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let runtimes = RuntimeManifest::list_all(base_path);

    let (matched, is_active) = if let Some(id_prefix) = matches.get_one::<String>("id") {
        match resolve_runtime_id(id_prefix, &runtimes, output) {
            Some(m) => m,
            None => return,
        }
    } else {
        match runtimes.iter().find(|(_, active)| *active) {
            Some((m, _)) => (m, true),
            None => {
                output.error("Runtime Inspect", "No active runtime found.");
                std::process::exit(1);
            }
        }
    };

    if output.is_json() {
        match serde_json::to_string_pretty(matched) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                output.error("Runtime Inspect", &format!("Failed to serialize: {e}"));
                std::process::exit(1);
            }
        }
        return;
    }

    let short_id = if matched.id.len() >= 8 {
        &matched.id[..8]
    } else {
        &matched.id
    };

    let active_marker = if is_active { " (active)" } else { "" };

    println!();
    println!(
        "  Runtime: {} {} ({short_id}){active_marker}",
        matched.runtime.name, matched.runtime.version
    );
    println!("  Build ID: {}", matched.id);
    println!("  Built:    {}", matched.built_at);
    println!("  Manifest: v{}", matched.manifest_version);
    println!();

    if matched.extensions.is_empty() {
        println!("  No extensions.");
    } else {
        let name_width = matched
            .extensions
            .iter()
            .map(|e| e.name.len())
            .max()
            .unwrap_or(4)
            .max(4); // at least as wide as "NAME"

        println!(
            "  {:<nw$} {:<12} {:<10} SHA256",
            "NAME",
            "VERSION",
            "IMAGE ID",
            nw = name_width
        );

        for ext in &matched.extensions {
            let short_image_id = match &ext.image_id {
                Some(id) if id.len() >= 8 => &id[..8],
                Some(id) => id.as_str(),
                None => "-",
            };
            let short_sha = match &ext.sha256 {
                Some(h) if h.len() >= 12 => &h[..12],
                Some(h) => h.as_str(),
                None => "-",
            };
            println!(
                "  {:<nw$} {:<12} {:<10} {short_sha}",
                ext.name,
                ext.version,
                short_image_id,
                nw = name_width
            );
        }
    }

    println!();

    if let Some(ref os_bundle) = matched.os_bundle {
        println!("  OS Bundle:");
        println!("    Image ID:          {}", os_bundle.image_id);
        println!("    SHA256:            {}", os_bundle.sha256);
        if let Some(ref id) = os_bundle.os_build_id {
            println!("    OS Build ID:       {id}");
        }
        if let Some(ref id) = os_bundle.initramfs_build_id {
            println!("    Initramfs Build ID: {id}");
        }
        println!();
    }

    if output.is_verbose() {
        println!("  Full image IDs:");
        for ext in &matched.extensions {
            let id_display = ext.image_id.as_deref().unwrap_or("-");
            let sha_display = ext.sha256.as_deref().unwrap_or("-");
            println!(
                "    {} {}: {} sha256:{}",
                ext.name, ext.version, id_display, sha_display
            );
        }
        println!();
    }
}

/// Resolve a runtime ID prefix to a unique runtime from the list.
/// Returns the matched runtime manifest and its active status, or None on error.
fn resolve_runtime_id<'a>(
    id_prefix: &str,
    runtimes: &'a [(RuntimeManifest, bool)],
    output: &OutputManager,
) -> Option<(&'a RuntimeManifest, bool)> {
    let matches: Vec<&(RuntimeManifest, bool)> = runtimes
        .iter()
        .filter(|(m, _)| m.id.starts_with(id_prefix))
        .collect();

    match matches.len() {
        0 => {
            output.error(
                "Runtime",
                &format!("No runtime found with ID starting with '{id_prefix}'."),
            );
            std::process::exit(1);
        }
        1 => Some((&matches[0].0, matches[0].1)),
        _ => {
            let ids: Vec<String> = matches
                .iter()
                .map(|(m, active)| {
                    let marker = if *active { " (active)" } else { "" };
                    let sid = &m.id[..8.min(m.id.len())];
                    format!(
                        "  {} {} ({sid}){}",
                        m.runtime.name, m.runtime.version, marker
                    )
                })
                .collect();
            output.error(
                "Runtime",
                &format!(
                    "Ambiguous runtime ID '{id_prefix}', matches:\n{}",
                    ids.join("\n")
                ),
            );
            std::process::exit(1);
        }
    }
}

/// Reason recorded when the operator gives none.
const DEFAULT_REJECT_REASON: &str = "rejected by operator";
/// Longest reason kept, in characters.
const MAX_REJECT_REASON_CHARS: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum RejectError {
    #[error("another update is in progress; nothing was changed")]
    UpdateInProgress,
    #[error("no runtime found with ID starting with '{0}'")]
    NotFound(String),
    #[error("ambiguous runtime ID '{0}', matches: {}", .1.join(", "))]
    Ambiguous(String, Vec<String>),
    #[error("{0}")]
    Failed(String),
}

fn lock_error(e: update::UpdateError) -> RejectError {
    match e {
        update::UpdateError::UpdateInProgress => RejectError::UpdateInProgress,
        other => RejectError::Failed(other.to_string()),
    }
}

/// A runtime that `reject_runtime` added to the rejected record.
#[derive(Debug)]
pub(crate) struct RejectedRuntime {
    pub runtime_id: String,
    pub was_active: bool,
}

fn clean_reason(reason: Option<&str>) -> String {
    let reason = reason.map(str::trim).filter(|r| !r.is_empty());
    reason
        .unwrap_or(DEFAULT_REJECT_REASON)
        .chars()
        .take(MAX_REJECT_REASON_CHARS)
        .collect()
}

/// Reject the runtime named by `id_prefix` (a full id, or a prefix matching
/// exactly one runtime on disk) under the update lock, and record the outcome.
/// The active runtime is not touched.
pub(crate) fn reject_runtime(
    base_dir: &Path,
    id_prefix: &str,
    reason: Option<&str>,
) -> Result<RejectedRuntime, RejectError> {
    let _lock = update::acquire_update_lock(base_dir).map_err(lock_error)?;

    let runtimes = RuntimeManifest::list_all(base_dir);
    let (matched, was_active) = match runtimes.iter().find(|(m, _)| m.id == id_prefix) {
        Some((m, active)) => (m, *active),
        None => {
            let candidates: Vec<&(RuntimeManifest, bool)> = runtimes
                .iter()
                .filter(|(m, _)| m.id.starts_with(id_prefix))
                .collect();
            match candidates.as_slice() {
                [] => return Err(RejectError::NotFound(id_prefix.to_string())),
                [(m, active)] => (m, *active),
                many => {
                    return Err(RejectError::Ambiguous(
                        id_prefix.to_string(),
                        many.iter().map(|(m, _)| m.id.clone()).collect(),
                    ))
                }
            }
        }
    };

    let reason = clean_reason(reason);
    crate::rejected::add(
        base_dir,
        crate::rejected::RejectedEntry::new(&matched.id, &reason, None),
    )
    .map_err(|e| RejectError::Failed(format!("could not record the rejection: {e}")))?;

    let mut record = OutcomeRecord::new(Outcome::Rejected).with_runtime(
        UpdateKind::Runtime,
        Some(matched.id.clone()),
        None,
    );
    record.reason = Some(reason);
    // The device agent reports only a record that carries an update id. A new
    // one, so an open trial never takes this record for its own decision.
    record.update_id = Some(uuid::Uuid::new_v4().to_string());
    outcome::record_best_effort(base_dir, &record);

    Ok(RejectedRuntime {
        runtime_id: matched.id.clone(),
        was_active,
    })
}

/// Remove `id_prefix` (a full id, or a prefix matching one rejected runtime)
/// from the rejected record under the update lock. False when it was not
/// rejected.
pub(crate) fn unreject_runtime(base_dir: &Path, id_prefix: &str) -> Result<bool, RejectError> {
    let _lock = update::acquire_update_lock(base_dir).map_err(lock_error)?;

    let rejected = crate::rejected::load(base_dir);
    let ids: Vec<&str> = rejected.iter().map(|e| e.runtime_id.as_str()).collect();
    let target = if ids.contains(&id_prefix) {
        id_prefix
    } else {
        let candidates: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| id.starts_with(id_prefix))
            .collect();
        match candidates.as_slice() {
            [] => return Ok(false),
            [one] => *one,
            many => {
                return Err(RejectError::Ambiguous(
                    id_prefix.to_string(),
                    many.iter().map(|s| s.to_string()).collect(),
                ))
            }
        }
    };
    crate::rejected::remove(base_dir, target)
        .map_err(|e| RejectError::Failed(format!("could not update the rejected record: {e}")))
}

fn handle_reject(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");
    let reason = matches.get_one::<String>("reason").map(String::as_str);
    let base_dir = config.get_avocado_base_dir();
    match reject_runtime(Path::new(&base_dir), id, reason) {
        Ok(done) => {
            let short_id = &done.runtime_id[..8.min(done.runtime_id.len())];
            if done.was_active {
                eprintln!("warning: {short_id} is the active runtime and stays active.");
            }
            output.success("Runtime Reject", &format!("Rejected runtime {short_id}."));
        }
        Err(e) => {
            output.error("Runtime Reject", &e.to_string());
            std::process::exit(1);
        }
    }
}

fn handle_unreject(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");
    let base_dir = config.get_avocado_base_dir();
    match unreject_runtime(Path::new(&base_dir), id) {
        Ok(true) => output.success("Runtime Unreject", &format!("Cleared rejection of {id}.")),
        Ok(false) => output.status(&format!("{id} was not rejected.")),
        Err(e) => {
            output.error("Runtime Unreject", &e.to_string());
            std::process::exit(1);
        }
    }
}

fn handle_gc(config: &Config, output: &OutputManager) {
    match crate::service::runtime::garbage_collect(config) {
        Ok(result) => {
            if output.is_json() {
                let json = serde_json::json!({
                    "removed_runtimes": result.removed_runtimes,
                    "removed_images": result.removed_images,
                });
                println!("{}", serde_json::to_string_pretty(&json).unwrap());
                return;
            }
            if result.removed_runtimes.is_empty() && result.removed_images.is_empty() {
                output.info("Runtime GC", "Nothing to clean up.");
            } else {
                for id in &result.removed_runtimes {
                    let short_id = &id[..8.min(id.len())];
                    println!("  Removed runtime: {short_id}");
                }
                for img in &result.removed_images {
                    println!("  Removed image: {img}");
                }
                println!();
                output.success(
                    "Runtime GC",
                    &format!(
                        "Removed {} runtime(s), {} image(s)",
                        result.removed_runtimes.len(),
                        result.removed_images.len(),
                    ),
                );
            }
        }
        Err(e) => {
            output.error("Runtime GC", &format!("{e}"));
            std::process::exit(1);
        }
    }
}

fn handle_metadata(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    match matches.subcommand() {
        Some(("set", set_matches)) => handle_metadata_set(set_matches, config, output),
        Some(("get", get_matches)) => handle_metadata_get(get_matches, config, output),
        Some(("list", list_matches)) => handle_metadata_list(list_matches, config, output),
        Some(("delete", del_matches)) => handle_metadata_delete(del_matches, config, output),
        _ => {
            println!("Use 'avocadoctl runtime metadata --help' for available commands.");
        }
    }
}

fn handle_metadata_set(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");
    let key = matches.get_one::<String>("key").expect("key is required");
    let value = matches
        .get_one::<String>("value")
        .expect("value is required");

    match crate::service::runtime::metadata_set(id, key, value, config) {
        Ok(()) => {
            if output.is_json() {
                println!("{{\"status\":\"ok\"}}");
            } else {
                output.success("Metadata Set", &format!("Set '{key}' on runtime {id}"));
            }
        }
        Err(e) => {
            output.error("Metadata Set", &format!("{e}"));
            std::process::exit(1);
        }
    }
}

fn handle_metadata_get(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");
    let key = matches.get_one::<String>("key").expect("key is required");

    match crate::service::runtime::metadata_get(id, key, config) {
        Ok(value) => {
            if output.is_json() {
                println!("{}", serde_json::json!({"key": key, "value": value}));
            } else {
                println!("{value}");
            }
        }
        Err(e) => {
            output.error("Metadata Get", &format!("{e}"));
            std::process::exit(1);
        }
    }
}

fn handle_metadata_list(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");

    match crate::service::runtime::metadata_list(id, config) {
        Ok(entries) => {
            if output.is_json() {
                let json_entries: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|(k, v)| serde_json::json!({"key": k, "value": v}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&json_entries).unwrap());
            } else if entries.is_empty() {
                output.info("Metadata List", "No metadata set for this runtime.");
            } else {
                let key_width = entries
                    .iter()
                    .map(|(k, _)| k.len())
                    .max()
                    .unwrap_or(3)
                    .max(3);

                println!();
                println!("  {:<kw$} VALUE", "KEY", kw = key_width);
                for (k, v) in &entries {
                    println!("  {:<kw$} {v}", k, kw = key_width);
                }
                println!();
            }
        }
        Err(e) => {
            output.error("Metadata List", &format!("{e}"));
            std::process::exit(1);
        }
    }
}

fn handle_metadata_delete(matches: &ArgMatches, config: &Config, output: &OutputManager) {
    let id = matches.get_one::<String>("id").expect("id is required");
    let key = matches.get_one::<String>("key").expect("key is required");

    match crate::service::runtime::metadata_delete(id, key, config) {
        Ok(()) => {
            if output.is_json() {
                println!("{{\"status\":\"ok\"}}");
            } else {
                output.success(
                    "Metadata Delete",
                    &format!("Deleted '{key}' from runtime {id}"),
                );
            }
        }
        Err(e) => {
            output.error("Metadata Delete", &format!("{e}"));
            std::process::exit(1);
        }
    }
}

fn list_runtimes(config: &Config, output: &OutputManager) {
    let base_dir = config.get_avocado_base_dir();
    let base_path = Path::new(&base_dir);

    let runtimes = RuntimeManifest::list_all(base_path);

    if output.is_json() {
        let json_runtimes: Vec<serde_json::Value> = runtimes
            .iter()
            .map(|(m, is_active)| {
                serde_json::json!({
                    "id": m.id,
                    "name": m.runtime.name,
                    "version": m.runtime.version,
                    "built_at": m.built_at,
                    "active": is_active,
                    "manifest_version": m.manifest_version,
                    "extensions": m.extensions.len(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_runtimes).unwrap());
        return;
    }

    if runtimes.is_empty() {
        output.info(
            "Runtime List",
            "No runtimes found. Build and provision a runtime first.",
        );
        return;
    }

    println!();
    println!("  {:<32} {:<12} BUILT AT", "RUNTIME", "ACTIVE");

    for (manifest, is_active) in &runtimes {
        let short_id = &manifest.id[..8.min(manifest.id.len())];
        let runtime_label = format!(
            "{} {} ({short_id})",
            manifest.runtime.name, manifest.runtime.version
        );

        let built_at_display = manifest.built_at.replace('T', " ").replace('Z', "");
        let status = if *is_active { "* active" } else { "" };

        println!(
            "  {:<32} {:<12} {}",
            runtime_label, status, built_at_display
        );
    }

    println!();

    if output.is_verbose() {
        println!("  Full build IDs:");
        for (manifest, is_active) in &runtimes {
            let marker = if *is_active { " (active)" } else { "" };
            println!("    {} {}{marker}", manifest.id, manifest.runtime.name,);
        }
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ManifestExtension, RuntimeInfo};

    fn parse(args: &[&str]) -> Result<ArgMatches, clap::Error> {
        create_command().try_get_matches_from(args)
    }

    fn override_of(args: &[&str]) -> Option<bool> {
        let m = parse(args).unwrap();
        let (_, sub) = m.subcommand().unwrap();
        reboot_override(sub)
    }

    #[test]
    fn reboot_flags_prompt_only_on_two_terminals_without_json() {
        assert!(reboot_interactive(true, true, false));
        assert!(!reboot_interactive(true, true, true));
        assert!(!reboot_interactive(false, true, false));
        assert!(!reboot_interactive(true, false, false));
    }

    #[test]
    fn cli_reboot_value_sent_follows_flag_then_terminal() {
        // An explicit flag always wins, on a terminal or not.
        for interactive in [false, true] {
            assert_eq!(client_reboot_value(Some(true), interactive), Some(true));
            assert_eq!(client_reboot_value(Some(false), interactive), Some(false));
        }
        // No flag: a terminal defers so the client can ask; otherwise the
        // daemon's own policy decides.
        assert_eq!(client_reboot_value(None, true), Some(false));
        assert_eq!(client_reboot_value(None, false), None);
    }

    #[test]
    fn cli_reboot_asks_only_without_a_flag_on_a_terminal() {
        assert!(client_will_ask(None, true));
        assert!(!client_will_ask(None, false));
        assert!(!client_will_ask(Some(true), true));
        assert!(!client_will_ask(Some(false), true));
    }

    #[test]
    fn cli_reboot_follow_up_over_required_asked_answer() {
        use std::cell::Cell;
        // (required, asked, answer) -> (action, answer was read)
        let cases = [
            (false, false, false, FollowUp::Nothing, false),
            (false, true, true, FollowUp::Nothing, false),
            (true, false, true, FollowUp::Pending, false),
            (true, false, false, FollowUp::Pending, false),
            (true, true, true, FollowUp::Reboot, true),
            (true, true, false, FollowUp::Declined, true),
        ];
        for (required, asked, answer, want, want_read) in cases {
            let read = Cell::new(false);
            let got = reboot_follow_up(required, asked, || {
                read.set(true);
                Some(answer)
            });
            assert_eq!(
                got, want,
                "required={required} asked={asked} answer={answer}"
            );
            assert_eq!(read.get(), want_read, "required={required} asked={asked}");
        }
        assert_eq!(reboot_follow_up(true, true, || None), FollowUp::Pending);
    }

    #[test]
    fn reboot_flags_none_given_leaves_override_unset() {
        assert_eq!(override_of(&["runtime", "activate", "abc"]), None);
        assert_eq!(override_of(&["runtime", "add", "--url", "u"]), None);
    }

    #[test]
    fn reboot_flags_reboot_maps_to_some_true() {
        assert_eq!(
            override_of(&["runtime", "activate", "abc", "--reboot"]),
            Some(true)
        );
        assert_eq!(
            override_of(&["runtime", "add", "--url", "u", "--reboot"]),
            Some(true)
        );
    }

    #[test]
    fn reboot_flags_no_reboot_maps_to_some_false() {
        assert_eq!(
            override_of(&["runtime", "activate", "abc", "--no-reboot"]),
            Some(false)
        );
        assert_eq!(
            override_of(&["runtime", "add", "--url", "u", "--no-reboot"]),
            Some(false)
        );
    }

    #[test]
    fn reboot_flags_both_given_is_a_usage_error() {
        for args in [
            &["runtime", "activate", "abc", "--reboot", "--no-reboot"][..],
            &["runtime", "add", "--url", "u", "--reboot", "--no-reboot"][..],
        ] {
            let err = parse(args).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn reboot_flags_with_manifest_are_a_usage_error() {
        for flag in ["--reboot", "--no-reboot"] {
            let err = parse(&["runtime", "add", "--manifest", "x.json", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn manifest_without_reboot_flags_and_url_with_them_still_parse() {
        assert_eq!(
            override_of(&["runtime", "add", "--manifest", "x.json"]),
            None
        );
        assert_eq!(
            override_of(&["runtime", "add", "--url", "u", "--no-reboot"]),
            Some(false)
        );
    }

    fn make_runtime(id: &str, name: &str, version: &str, built_at: &str) -> RuntimeManifest {
        RuntimeManifest {
            manifest_version: 1,
            id: id.to_string(),
            built_at: built_at.to_string(),
            runtime: RuntimeInfo {
                name: name.to_string(),
                version: version.to_string(),
            },
            extensions: vec![ManifestExtension {
                name: "app".to_string(),
                version: "0.1.0".to_string(),
                image_id: Some("img-id".to_string()),
                image_type: None,
                sha256: None,
                root_hash: None,
                enabled: true,
            }],
            os_bundle: None,
            health: None,
        }
    }

    #[test]
    fn test_resolve_runtime_id_exact_match() {
        let runtimes = vec![
            (
                make_runtime("abcd1234-5678", "dev", "0.1.0", "2026-02-19T00:00:00Z"),
                true,
            ),
            (
                make_runtime("efgh5678-1234", "prod", "1.0.0", "2026-02-18T00:00:00Z"),
                false,
            ),
        ];
        let output = OutputManager::new(false, false);
        let result = resolve_runtime_id("abcd1234-5678", &runtimes, &output);
        assert!(result.is_some());
        let (m, active) = result.unwrap();
        assert_eq!(m.id, "abcd1234-5678");
        assert!(active);
    }

    #[test]
    fn test_resolve_runtime_id_prefix_match() {
        let runtimes = vec![
            (
                make_runtime("abcd1234-5678", "dev", "0.1.0", "2026-02-19T00:00:00Z"),
                false,
            ),
            (
                make_runtime("efgh5678-1234", "prod", "1.0.0", "2026-02-18T00:00:00Z"),
                true,
            ),
        ];
        let output = OutputManager::new(false, false);
        let result = resolve_runtime_id("abcd", &runtimes, &output);
        assert!(result.is_some());
        assert_eq!(result.unwrap().0.id, "abcd1234-5678");
    }

    fn install_runtime(base: &Path, id: &str) {
        let dir = base.join("runtimes").join(id);
        std::fs::create_dir_all(&dir).unwrap();
        let m = make_runtime(id, "dev", "0.1.0", "2026-02-19T00:00:00Z");
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
    }

    fn activate(base: &Path, id: &str) {
        std::os::unix::fs::symlink(format!("runtimes/{id}"), base.join("active")).unwrap();
    }

    fn last_outcome(base: &Path) -> Option<crate::outcome::OutcomeRecord> {
        match crate::outcome::load(&crate::outcome::outcome_path(base)) {
            crate::outcome::Loaded::Present(r) => Some(r),
            _ => None,
        }
    }

    #[test]
    fn runtime_reject_stores_the_runtime_and_records_the_outcome_with_the_reason() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r1-aaaa");
        install_runtime(tmp.path(), "r2-bbbb");
        activate(tmp.path(), "r1-aaaa");

        let done = reject_runtime(tmp.path(), "r2-bbbb", Some("camera check failed")).unwrap();

        assert_eq!(done.runtime_id, "r2-bbbb");
        let stored = crate::rejected::load(tmp.path());
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].runtime_id, "r2-bbbb");
        assert_eq!(stored[0].reason, "camera check failed");
        let rec = last_outcome(tmp.path()).expect("outcome recorded");
        assert_eq!(rec.outcome, crate::outcome::Outcome::Rejected);
        assert_eq!(rec.kind, Some(crate::outcome::UpdateKind::Runtime));
        assert_eq!(rec.runtime_id.as_deref(), Some("r2-bbbb"));
        assert_eq!(rec.reason.as_deref(), Some("camera check failed"));
        assert!(rec.update_id.is_some_and(|id| !id.is_empty()));
    }

    #[test]
    fn runtime_reject_gives_each_record_a_new_update_id() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        let reject = || {
            reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();
            last_outcome(tmp.path()).unwrap().update_id.unwrap()
        };

        assert_ne!(reject(), reject());
    }

    #[test]
    fn runtime_reject_without_a_reason_uses_the_default() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");

        reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();

        assert_eq!(
            crate::rejected::load(tmp.path())[0].reason,
            "rejected by operator"
        );
        assert_eq!(
            last_outcome(tmp.path()).unwrap().reason.as_deref(),
            Some("rejected by operator")
        );
    }

    #[test]
    fn runtime_reject_with_a_blank_reason_uses_the_default() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");

        reject_runtime(tmp.path(), "r2-bbbb", Some("   ")).unwrap();

        assert_eq!(
            crate::rejected::load(tmp.path())[0].reason,
            "rejected by operator"
        );
    }

    #[test]
    fn runtime_reject_cuts_a_long_reason_to_1024_characters() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        let long = "\u{e9}".repeat(1500);

        reject_runtime(tmp.path(), "r2-bbbb", Some(&long)).unwrap();

        let reason = crate::rejected::load(tmp.path())[0].reason.clone();
        assert_eq!(reason.chars().count(), 1024);
        assert_eq!(
            last_outcome(tmp.path())
                .unwrap()
                .reason
                .unwrap()
                .chars()
                .count(),
            1024
        );
    }

    #[test]
    fn runtime_reject_leaves_the_active_runtime_alone() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r1-aaaa");
        install_runtime(tmp.path(), "r2-bbbb");
        activate(tmp.path(), "r1-aaaa");

        let done = reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();

        assert!(!done.was_active);
        assert_eq!(
            std::fs::read_link(tmp.path().join("active")).unwrap(),
            Path::new("runtimes/r1-aaaa")
        );
    }

    #[test]
    fn runtime_reject_of_the_active_runtime_keeps_it_active_and_says_so() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        activate(tmp.path(), "r2-bbbb");

        let done = reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();

        assert!(done.was_active);
        assert!(crate::rejected::is_rejected(tmp.path(), "r2-bbbb"));
        assert_eq!(
            std::fs::read_link(tmp.path().join("active")).unwrap(),
            Path::new("runtimes/r2-bbbb")
        );
    }

    #[test]
    fn runtime_reject_accepts_a_prefix_matching_one_runtime() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r1-aaaa");
        install_runtime(tmp.path(), "r2-bbbb");

        let done = reject_runtime(tmp.path(), "r2", None).unwrap();

        assert_eq!(done.runtime_id, "r2-bbbb");
        assert!(crate::rejected::is_rejected(tmp.path(), "r2-bbbb"));
    }

    #[test]
    fn runtime_reject_with_an_ambiguous_prefix_names_both_and_rejects_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-aaaa");
        install_runtime(tmp.path(), "r2-bbbb");

        let err = reject_runtime(tmp.path(), "r2", None).unwrap_err();

        match err {
            RejectError::Ambiguous(_, mut ids) => {
                ids.sort();
                assert_eq!(ids, vec!["r2-aaaa".to_string(), "r2-bbbb".to_string()]);
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
        assert!(crate::rejected::load(tmp.path()).is_empty());
        assert!(last_outcome(tmp.path()).is_none());
    }

    #[test]
    fn runtime_reject_of_an_exact_id_that_prefixes_another_picks_the_exact_one() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2");
        install_runtime(tmp.path(), "r2-bbbb");

        let done = reject_runtime(tmp.path(), "r2", None).unwrap();

        assert_eq!(done.runtime_id, "r2");
    }

    #[test]
    fn runtime_reject_of_an_unknown_runtime_fails_and_writes_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r1-aaaa");

        let err = reject_runtime(tmp.path(), "zz", None).unwrap_err();

        assert!(matches!(err, RejectError::NotFound(_)));
        assert!(crate::rejected::load(tmp.path()).is_empty());
        assert!(last_outcome(tmp.path()).is_none());
    }

    #[test]
    fn runtime_reject_while_the_update_lock_is_held_writes_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        let err = reject_runtime(tmp.path(), "r2-bbbb", None).unwrap_err();

        assert!(matches!(err, RejectError::UpdateInProgress));
        assert!(crate::rejected::load(tmp.path()).is_empty());
        assert!(last_outcome(tmp.path()).is_none());
    }

    #[test]
    fn runtime_reject_unreject_removes_the_entry_and_records_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();
        let before = last_outcome(tmp.path());

        let was = unreject_runtime(tmp.path(), "r2-bbbb").unwrap();

        assert!(was);
        assert!(!crate::rejected::is_rejected(tmp.path(), "r2-bbbb"));
        assert_eq!(last_outcome(tmp.path()), before);
    }

    #[test]
    fn runtime_reject_unreject_of_a_runtime_that_was_not_rejected_is_not_an_error() {
        let tmp = tempfile::TempDir::new().unwrap();

        let was = unreject_runtime(tmp.path(), "r9").unwrap();

        assert!(!was);
    }

    #[test]
    fn runtime_reject_unreject_while_the_update_lock_is_held_changes_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        install_runtime(tmp.path(), "r2-bbbb");
        reject_runtime(tmp.path(), "r2-bbbb", None).unwrap();
        let _held = update::acquire_update_lock(tmp.path()).unwrap();

        let err = unreject_runtime(tmp.path(), "r2-bbbb").unwrap_err();

        assert!(matches!(err, RejectError::UpdateInProgress));
        assert!(crate::rejected::is_rejected(tmp.path(), "r2-bbbb"));
    }

    #[test]
    fn runtime_reject_subcommands_parse_with_and_without_a_reason() {
        let m = parse(&["runtime", "reject", "r2", "--reason", "bad"]).unwrap();
        let (name, sub) = m.subcommand().unwrap();
        assert_eq!(name, "reject");
        assert_eq!(sub.get_one::<String>("id").map(String::as_str), Some("r2"));
        assert_eq!(
            sub.get_one::<String>("reason").map(String::as_str),
            Some("bad")
        );
        let m = parse(&["runtime", "reject", "r2"]).unwrap();
        assert!(m
            .subcommand()
            .unwrap()
            .1
            .get_one::<String>("reason")
            .is_none());
        let m = parse(&["runtime", "unreject", "r2"]).unwrap();
        assert_eq!(m.subcommand().unwrap().0, "unreject");
    }
}
