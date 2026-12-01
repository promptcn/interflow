//! `interflow-cli upgrade gui` — the one-command macOS GUI-leg swap.
//!
//! Replacing `Interflow.app` from a DMG used to be a four-step manual
//! ritual whose last step (reopen the GUI) lived only in the operator's
//! memory: the swap kills the process that runs every node engine, the
//! persisted start intent waits in `prefs.db` for a process that never
//! comes back, and the fleet reads one leg short until someone runs
//! `pgrep` and reopens the app by hand. On Windows the installer's
//! finish page owns "launch after install"; this command is the macOS
//! counterpart, and it goes one step further than either — the exit code
//! is the acceptance:
//!
//! 0. **tree** — which deployment answers the gate: the root argument,
//!    else the current directory's tree, else the single tree under
//!    `~/interflow-deployments` (zero or multiple candidates are errors
//!    that name them — the resolution is part of the contract, and the
//!    plan says which tree it landed on).
//! 1. **identity** — mount the DMG read-only and read the build tag the
//!    bundled binary embeds ([`interflow_buildinfo::find_build_tags`],
//!    the same scanner the plan-stage content gate uses). The tag inside
//!    the image is the gate's expected build: the wait below cannot pass
//!    on a stale image or an ambiguous one.
//! 2. **before-picture** — one best-effort snapshot naming what the leg
//!    carries right now.
//! 3. **quit the old GUI** — an AppleScript `quit`, which the app's exit
//!    drain answers by taking every engine down gracefully with the
//!    start intent preserved (quitting is not a stop request). A process
//!    that refuses to die within the graceful window is hung: TERM, then
//!    KILL, with the escalation said out loud.
//! 4. **swap the `.app`** — `rm -rf` + `ditto` (signature and metadata
//!    faithful).
//! 5. **relaunch** — `open` (Launch Services, user context — the same
//!    "run after install" the NSIS finish page gives Windows). The
//!    relaunched GUI's start-intent restore brings the leg back by
//!    itself; nothing outside this command ever re-launches the app.
//! 6. **gate** — bounded wait until the leg is ONLINE carrying the
//!    image's build tag (the `status wait` core). Green prints the whole
//!    roster; red names the missing leg and exits non-zero — "remember
//!    to reopen the GUI" lives in the tool's exit code, not in a human.
//!
//! Every preflight failure lands BEFORE anything on the machine changes:
//! a bad DMG never costs the running GUI a single engine.

use crate::status;
use clap::Subcommand;
use interflow_cli::deployment;
use interflow_cli::outln;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The GUI's bundle identifier (src-tauri/tauri.conf.json) — how the
/// AppleScript quit addresses the app without depending on its display
/// name.
const GUI_BUNDLE_ID: &str = "com.interflow.app";

/// The GUI's executable name — the `pgrep`/`pkill` key. Re-states the
/// lib-side [`interflow_cli::deployment::GUI_EXECUTABLE`] (bundle identity
/// probes read the same name); a `tauri dev` instance matches too, which
/// is correct: whatever runs the old engines must step aside for the swap.
const GUI_BIN: &str = interflow_cli::deployment::GUI_EXECUTABLE;

/// How long the graceful quit gets before the escalation ladder starts
/// (the exit drain stops every engine and flushes state; generous on
/// purpose — a fleet-wide settle is worth more than a fast kill).
const GRACEFUL_QUIT_WINDOW: Duration = Duration::from_secs(30);

/// How long `open` gets to surface a process before the gate blames the
/// relaunch (separates "open failed" from "leg never came back").
const GUI_UP_WINDOW: Duration = Duration::from_secs(30);

#[derive(Subcommand)]
pub enum UpgradeCommand {
    /// Swap this Mac's GUI from a DMG: quit old GUI → replace `.app` →
    /// relaunch → bounded-wait the leg's re-registration with the image's
    /// build tag. macOS only (the Windows GUI upgrades through its NSIS
    /// installer's finish page).
    Gui {
        /// The deployment tree to run against (e.g.
        /// ~/interflow-deployments/<realm>): its `interflow.toml` names
        /// the hub and its `issuer/` speaks for the realm, both handed
        /// on as absolute paths. Optional — without it (and without
        /// --manifest/--issuer) the tree resolves from the current
        /// directory outward, then by the one tree whose manifest roster
        /// declares --agent, then from the single tree under
        /// ~/interflow-deployments; zero or multiple candidates are
        /// errors that name them, never a silent first pick.
        #[arg(value_name = "DEPLOYMENT_ROOT")]
        deployment_root: Option<PathBuf>,
        /// The DMG to install (tauri's exact staged name — `just dmg`
        /// produces it; `just upgrade-gui` resolves it).
        #[arg(long)]
        dmg: PathBuf,
        /// The leg this GUI runs — what the gate waits for (bare or
        /// `workspace/`-qualified name, same matching as `status wait`)
        /// and, when no tree is named, what pins the tree: the one
        /// discovered tree whose manifest roster declares this name
        /// resolves by that fact. Optional only so the refusal can list
        /// the tree's own legs.
        #[arg(long)]
        agent: Option<String>,
        /// Manifest describing the deployment (names the hub endpoint).
        /// Passing it — or --issuer — opts out of tree resolution: the
        /// pair is used exactly as given.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Issuer store directory (operator machine only).
        #[arg(long)]
        issuer: Option<PathBuf>,
        /// Where the `.app` bundle lives.
        #[arg(long, default_value = "/Applications")]
        app_dir: PathBuf,
        /// How long the registration gate waits before failing.
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
        /// Print the plan (image identity, current leg state, target
        /// paths) and exit without touching the machine.
        #[arg(long)]
        dry_run: bool,
    },
}

impl UpgradeCommand {
    pub async fn run(self) -> interflow_core::error::Result<()> {
        match self {
            Self::Gui {
                deployment_root,
                dmg,
                agent,
                manifest,
                issuer,
                app_dir,
                timeout_secs,
                dry_run,
            } => {
                if !cfg!(target_os = "macos") {
                    return Err(interflow_core::error::InterflowError::config(
                        "upgrade gui is macOS-only — the Windows GUI upgrades through its \
                         NSIS installer's finish page"
                            .to_owned(),
                    ));
                }
                run_gui(
                    deployment_root.as_deref(),
                    &dmg,
                    agent.as_deref(),
                    manifest.as_deref(),
                    issuer.as_deref(),
                    &app_dir,
                    timeout_secs,
                    dry_run,
                )
                .await
            }
        }
    }
}

/// One step's platform tool invocation, surfaced as a config error naming
/// the tool and its stderr when it fails.
fn run_tool(tool: &str, args: &[&str]) -> interflow_core::error::Result<std::process::Output> {
    let output = std::process::Command::new(tool)
        .args(args)
        .output()
        .map_err(|e| {
            interflow_core::error::InterflowError::config(format!("cannot run {tool}: {e}"))
        })?;
    if !output.status.success() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "{tool} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}

#[allow(clippy::too_many_arguments)] // the CLI's flat argument face, passed through one by one
async fn run_gui(
    deployment_root: Option<&Path>,
    dmg: &Path,
    agent: Option<&str>,
    manifest_arg: Option<&Path>,
    issuer_arg: Option<&Path>,
    app_dir: &Path,
    timeout_secs: u64,
    dry_run: bool,
) -> interflow_core::error::Result<()> {
    if !dmg.is_file() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "DMG not found: {} — build it with `just dmg` (or pass --dmg <path>)",
            dmg.display()
        )));
    }

    // --- 0. Tree: which deployment answers the gate. An explicit
    //       --manifest/--issuer pair is used exactly as given (the
    //       direct-CLI contract); otherwise the root argument or
    //       resolution decides, and the plan says which. ---
    if deployment_root.is_some() && (manifest_arg.is_some() || issuer_arg.is_some()) {
        return Err(interflow_core::error::InterflowError::config(
            "a deployment root and --manifest/--issuer both name the tree — pass one or \
             the other"
                .to_owned(),
        ));
    }
    let resolved = if manifest_arg.is_some() || issuer_arg.is_some() {
        None
    } else {
        Some(deployment::resolve_deployment_tree(deployment_root, agent)?)
    };
    let manifest = resolved.as_ref().map_or_else(
        || {
            manifest_arg
                .unwrap_or_else(|| Path::new(deployment::MANIFEST))
                .to_path_buf()
        },
        |tree| tree.manifest.clone(),
    );
    let issuer = resolved.as_ref().map_or_else(
        || {
            issuer_arg
                .unwrap_or_else(|| Path::new(deployment::ISSUER))
                .to_path_buf()
        },
        |tree| tree.issuer.clone(),
    );
    if !manifest.is_file() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "manifest not found: {} — name the deployment tree (`just upgrade-gui \
             <deployment-root> --agent <name>`) or pass --manifest <tree>/interflow.toml",
            manifest.display()
        )));
    }
    if !issuer.is_dir() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "issuer store not found: {} — the gate speaks with the operator tree's \
             issuer (pass the deployment root, or --issuer <tree>/issuer)",
            issuer.display()
        )));
    }
    let agent = agent.ok_or_else(|| agent_required_error(resolved.as_ref()))?;
    match &resolved {
        Some(tree) => {
            outln!(
                "tree: {} (resolved from {})",
                tree.root.display(),
                tree.source.as_str()
            );
            outln!(
                "  manifest {}, issuer {}",
                tree.manifest.display(),
                tree.issuer.display()
            );
        }
        None => outln!(
            "tree: manifest {} — issuer {} (as given)",
            manifest.display(),
            issuer.display()
        ),
    }

    // --- 1. Identity: the tag inside the image is the gate's target. ---
    let mounted = MountedDmg::attach(dmg)?;
    let identity = match mounted.read_identity() {
        Ok(identity) => identity,
        Err(e) => return Err(e), // MountedDmg detaches on drop
    };
    let app_name = identity.app_name.clone();
    let installed = app_dir.join(&app_name);
    outln!("image: {}", dmg.display());
    outln!(
        "  {app_name} carries build {} (this CLI is {})",
        identity.build_tag,
        interflow_buildinfo::BUILD_TAG
    );

    // --- 2. Before-picture (best effort: an unreachable hub now is a
    //       transient the gate will still catch after the swap). ---
    match status::fetch_fleet_snapshot(&manifest, &issuer).await {
        Ok((_, doc)) => {
            let verdict = status::leg_verdict(&doc, agent, &identity.build_tag);
            outln!("now: {}", verdict.render(agent, &identity.build_tag));
        }
        Err(e) => outln!("now: hub unreachable ({e}) — proceeding"),
    }

    outln!(
        "plan: quit old GUI → replace {} → open it → wait for {agent} online with {}",
        installed.display(),
        identity.build_tag
    );
    if dry_run {
        outln!("dry run: nothing touched");
        return Ok(());
    }

    // --- 3. Quit the old GUI: graceful first, hung escalation second. ---
    if gui_running()? {
        outln!("quitting old GUI (graceful — engines down, start intent preserved)");
        // Guarded by pgrep above: AppleScript would otherwise LAUNCH the
        // app just to tell it to quit.
        if run_tool(
            "osascript",
            &[
                "-e",
                &format!("tell application id \"{GUI_BUNDLE_ID}\" to quit"),
            ],
        )
        .is_err()
        {
            outln!("  AppleScript quit failed — trying by name");
            let _ = run_tool(
                "osascript",
                &["-e", &format!("tell application \"{app_name}\" to quit")],
            );
        }
        if !wait_until(GuiProcessState::Gone, GRACEFUL_QUIT_WINDOW) {
            outln!("  still running after {GRACEFUL_QUIT_WINDOW:?} — hung; sending TERM");
            let _ = run_tool("pkill", &["-x", GUI_BIN]);
            if !wait_until(GuiProcessState::Gone, GRACEFUL_QUIT_WINDOW) {
                outln!("  still running after TERM — sending KILL");
                // pkill exits non-zero when the process died between the
                // check and the signal — wait_until is the judge, not pkill.
                let _ = run_tool("pkill", &["-9", "-x", GUI_BIN]);
                if !wait_until(GuiProcessState::Gone, GRACEFUL_QUIT_WINDOW) {
                    return Err(interflow_core::error::InterflowError::config(
                        "old GUI refuses to die even after KILL — swap aborted before \
                         touching the bundle"
                            .to_owned(),
                    ));
                }
            }
        }
    } else {
        outln!("old GUI not running — nothing to quit");
    }

    // --- 4. Swap the bundle (same mount still attached). ---
    if installed.exists() {
        std::fs::remove_dir_all(&installed).map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "cannot remove old {}: {e}",
                installed.display()
            ))
        })?;
    }
    let staged_app = mounted.root.join(&app_name);
    run_tool(
        "ditto",
        &[
            staged_app.to_string_lossy().as_ref(),
            installed.to_string_lossy().as_ref(),
        ],
    )?;
    drop(mounted); // detach before the gate: no stray mounts
    outln!("replaced: {}", installed.display());

    // --- 5. Relaunch (Launch Services, user context). ---
    run_tool("open", &[installed.to_string_lossy().as_ref()])?;
    outln!("relaunched — start-intent restore brings the leg back by itself");

    // --- 6. Gate: process up, then the leg online with the image's tag. ---
    if !wait_until(GuiProcessState::Running, GUI_UP_WINDOW) {
        return Err(interflow_core::error::InterflowError::config(format!(
            "GUI did not come up within {GUI_UP_WINDOW:?} after `open` — check {}/{} \
             manually",
            app_dir.display(),
            app_name
        )));
    }
    outln!("GUI process is up; waiting for registration");
    status::run_wait(agent, &identity.build_tag, &manifest, &issuer, timeout_secs).await
}

/// The `--agent` refusal: plain when no tree resolved; when one did, its
/// own legs are the suggestion list — the leg this GUI runs is one of
/// them (the pack name minus its `agent-` kind prefix).
fn agent_required_error(
    tree: Option<&deployment::ResolvedTree>,
) -> interflow_core::error::InterflowError {
    let legs = tree
        .map(|t| deployment::agent_names(&t.root))
        .unwrap_or_default();
    if legs.is_empty() {
        interflow_core::error::InterflowError::config(
            "--agent is required — the leg this GUI runs (what the gate waits for)".to_owned(),
        )
    } else {
        interflow_core::error::InterflowError::config(format!(
            "--agent is required — legs in this tree: [{}]",
            legs.join(", ")
        ))
    }
}

/// Whether at least one GUI process is running right now.
fn gui_running() -> interflow_core::error::Result<bool> {
    Ok(std::process::Command::new("pgrep")
        .args(["-x", GUI_BIN])
        .stdout(std::process::Stdio::null()) // pgrep prints matched pids
        .status()
        .map_err(|e| {
            interflow_core::error::InterflowError::config(format!("cannot run pgrep: {e}"))
        })?
        .success())
}

/// Poll the GUI process until it reaches the wanted state or the deadline
/// passes (500ms cadence — deadline arithmetic bounds the wait).
fn wait_until(want: GuiProcessState, window: Duration) -> bool {
    let deadline = Instant::now() + window;
    loop {
        let running = std::process::Command::new("pgrep")
            .args(["-x", GUI_BIN])
            .stdout(std::process::Stdio::null()) // pgrep prints matched pids
            .status()
            .is_ok_and(|s| s.success());
        let reached = match want {
            GuiProcessState::Running => running,
            GuiProcessState::Gone => !running,
        };
        if reached {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[derive(Clone, Copy)]
enum GuiProcessState {
    Running,
    Gone,
}

/// A read-only DMG mount that always detaches (Drop) — the same hygiene
/// `scripts/dmg-cleanup.sh` exists to restore after tauri-bundler leaks.
struct MountedDmg {
    root: PathBuf,
}

impl MountedDmg {
    fn attach(dmg: &Path) -> interflow_core::error::Result<Self> {
        let root =
            std::env::temp_dir().join(format!("interflow-upgrade-{}.dmg", std::process::id()));
        std::fs::create_dir_all(&root).map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "cannot create mountpoint {}: {e}",
                root.display()
            ))
        })?;
        match run_tool(
            "hdiutil",
            &[
                "attach",
                "-readonly",
                "-nobrowse",
                "-mountpoint",
                root.to_string_lossy().as_ref(),
                dmg.to_string_lossy().as_ref(),
            ],
        ) {
            Ok(_) => Ok(Self { root }),
            Err(e) => {
                let _ = std::fs::remove_dir(&root);
                Err(e)
            }
        }
    }

    /// The image's identity: its single `.app` bundle and the single
    /// build tag that bundle's executable embeds. Anything ambiguous is a
    /// refusal — the gate cannot target a fuzzy identity.
    fn read_identity(&self) -> interflow_core::error::Result<ImageIdentity> {
        let mut apps: Vec<String> = std::fs::read_dir(&self.root)
            .map_err(|e| {
                interflow_core::error::InterflowError::config(format!(
                    "cannot read mount {}: {e}",
                    self.root.display()
                ))
            })?
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".app"))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        apps.sort();
        if apps.len() != 1 {
            return Err(interflow_core::error::InterflowError::config(format!(
                "DMG root must hold exactly one .app bundle — found [{}]",
                apps.join(", ")
            )));
        }
        let app_name = apps.remove(0);
        let app_root = self.root.join(&app_name);

        // The bundle's MAIN executable is the GUI binary — the same name
        // the process checks (pgrep/pkill) key on, so one const governs
        // both "what runs" and "what the gate reads". Helper executables
        // beside it (the bindings exporter ships in the bundle too) are
        // not the identity carrier.
        let macos_dir = app_root.join("Contents/MacOS");
        let bin = macos_dir.join(GUI_BIN);
        if !bin.is_file() {
            let mut present: Vec<String> = std::fs::read_dir(&macos_dir)
                .map(|entries| {
                    entries
                        .filter_map(std::result::Result::ok)
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            present.sort();
            return Err(interflow_core::error::InterflowError::config(format!(
                "bundle has no {GUI_BIN} executable in {} — found [{}]",
                macos_dir.display(),
                present.join(", ")
            )));
        }
        let bytes = std::fs::read(&bin).map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "cannot read {}: {e}",
                bin.display()
            ))
        })?;
        let mut tags = interflow_buildinfo::find_build_tags(&bytes);
        tags.sort();
        tags.dedup();
        if tags.len() != 1 {
            return Err(interflow_core::error::InterflowError::config(format!(
                "{GUI_BIN} must embed exactly one build tag — found [{}] (the \
                 registration gate needs an unambiguous target)",
                tags.join(", ")
            )));
        }
        Ok(ImageIdentity {
            app_name,
            build_tag: tags.remove(0),
        })
    }
}

impl Drop for MountedDmg {
    fn drop(&mut self) {
        let _ = run_tool("hdiutil", &["detach", self.root.to_string_lossy().as_ref()]);
        let _ = std::fs::remove_dir(&self.root);
    }
}

/// What the image says it is — the gate's expected build comes from here,
/// never from the running tree (the image is what gets installed).
struct ImageIdentity {
    app_name: String,
    build_tag: String,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The escalation ladder's windows are constants, not flags: they are
    /// hygiene (a hung app must not wedge the swap forever), not policy a
    /// caller should tune per run. This pins their shape so a future edit
    /// must justify itself against the drain's real cost.
    #[test]
    fn escalation_windows_are_bounded_constants() {
        assert_eq!(GRACEFUL_QUIT_WINDOW, Duration::from_secs(30));
        assert_eq!(GUI_UP_WINDOW, Duration::from_secs(30));
        assert_eq!(GUI_BUNDLE_ID, "com.interflow.app");
        assert_eq!(GUI_BIN, "interflow-gui");
    }

    /// A DMG-shaped placeholder: the preflights under test stop before
    /// anything mounts, so the bytes never matter.
    fn fake_dmg(dir: &Path) -> PathBuf {
        let dmg = dir.join("staged.dmg");
        std::fs::write(&dmg, b"placeholder: preflight failures never mount").unwrap();
        dmg
    }

    /// The explicit-paths preflight: a manifest/issuer that cannot exist
    /// is a judgment word naming the path and the fix, and it fires
    /// BEFORE the DMG is mounted — a bad tree never costs the running
    /// GUI a single engine (the module doc's promise, pinned for the
    /// navigation half).
    #[tokio::test]
    async fn missing_tree_paths_are_judgment_words_before_any_mount() {
        let dir = tempfile::tempdir().unwrap();
        let dmg = fake_dmg(dir.path());

        let err = run_gui(
            None,
            &dmg,
            Some("leg"),
            Some(&dir.path().join("nowhere/interflow.toml")),
            None,
            Path::new("/Applications"),
            120,
            true,
        )
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("manifest not found"), "{text}");
        assert!(text.contains("--manifest"), "{text}");

        // A real manifest file but a missing issuer store beside it.
        let manifest = dir.path().join("interflow.toml");
        std::fs::write(&manifest, "[realm]\n").unwrap();
        let err = run_gui(
            None,
            &dmg,
            Some("leg"),
            Some(&manifest),
            Some(&dir.path().join("nowhere/issuer")),
            Path::new("/Applications"),
            120,
            true,
        )
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("issuer store not found"), "{text}");
        assert!(text.contains("--issuer"), "{text}");
    }

    /// The root argument and an explicit --manifest/--issuer both name
    /// the tree — a conflict is refused, never silently resolved by
    /// dropping one of them.
    #[tokio::test]
    async fn root_argument_conflicts_with_explicit_paths() {
        let dir = tempfile::tempdir().unwrap();
        let dmg = fake_dmg(dir.path());
        let manifest = dir.path().join("interflow.toml");
        std::fs::write(&manifest, "[realm]\n").unwrap();

        let err = run_gui(
            Some(dir.path()),
            &dmg,
            Some("leg"),
            Some(&manifest),
            None,
            Path::new("/Applications"),
            120,
            true,
        )
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("both name the tree"), "{text}");
    }

    /// The --agent refusal carries the tree's own legs when a tree
    /// resolved (the leg this GUI runs is one of them) and stays plain
    /// when the caller manages the paths themselves.
    #[test]
    fn agent_refusal_lists_the_trees_legs() {
        let dir = tempfile::tempdir().unwrap();
        let tree = deployment::ResolvedTree {
            root: dir.path().to_path_buf(),
            manifest: dir.path().join(deployment::MANIFEST),
            issuer: dir.path().join(deployment::ISSUER),
            source: deployment::TreeSource::RootArgument,
        };
        std::fs::create_dir_all(dir.path().join("dist/packs/agent-lan-a")).unwrap();
        std::fs::write(
            dir.path().join("dist/packs/agent-lan-a/pack.toml"),
            "node = \"x\"\n",
        )
        .unwrap();

        let with_legs = agent_required_error(Some(&tree)).to_string();
        assert!(with_legs.contains("--agent is required"), "{with_legs}");
        assert!(with_legs.contains("[lan-a]"), "{with_legs}");

        let plain = agent_required_error(None).to_string();
        assert!(plain.contains("--agent is required"), "{plain}");
        assert!(!plain.contains("legs in this tree"), "{plain}");
    }
}
