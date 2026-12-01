//! Interflow GUI: Tauri 2.0 backend — the unified node manager (expose
//! agents, mesh agents, mesh hubs, and ingresses side by side, each from a
//! Credential Pack).
//!
//! Components:
//! - `contract` —— the IPC boundary DTOs + events; `src/bindings.ts` is
//!   generated from them (tauri-specta), the frontend never hand-writes types
//! - `tracing_capture` —— captures library-level tracing events into the GUI
//!   log panel, attributed per node via the `node` field
//! - `node` —— NodeManager: multi-node lifecycle, renewal beside every
//!   engine, bounded death-restart (framework-free domain logic)
//! - `commands` —— Tauri invoke API
//! - `tray` —— tray icon/menu + the window ↔ tray lifecycle: close and
//!   (on Windows) minimize hide to the tray; tray click/menu, relaunch and
//!   dock reopen all restore
//! - the run loop —— the single exit drain: every quit path (tray Quit,
//!   Cmd+Q, an AppleScript `quit` from `interflow-cli upgrade gui`) funnels
//!   through one `ExitRequested` arm (engines down, start intent preserved,
//!   state events flushed, then exit)

mod commands;
mod contract;
mod deploy;
mod deploy_prefs;
mod deployment;
mod fleet;
mod gui_prefs;
mod hub_watch;
mod i18n;
mod node;
mod prefs;
mod profile;
mod tracing_capture;
mod tray;

use contract::NodeStateEvent;
use interflow_renewal::PackWatchSnapshot;
use node::{NodeManager, NodeState};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Manager};

pub struct AppState {
    pub nodes: NodeManager,
    pub logs: tracing_capture::LogBuffer,
    /// The deployment's hub floor watcher, when one is running (see
    /// `hub_watch`). The slot is the COMPLETE set of live watchers: a
    /// watcher leaves it only through `Watcher::stop`'s confirmed
    /// abort+budgeted-join, and one that outlives the budget goes back
    /// in — so nothing renames a tree (forget) while an unaccounted
    /// cycle still holds files open inside it.
    pub hub_watch: Option<hub_watch::Watcher>,
    /// The machine's latest hub observation (see `hub_watch::HubFaceRecord`)
    /// — the fact `deployment_list` reads to name a trust-mismatched copy
    /// stranded without dialing anything itself. A dedicated slot so the
    /// watcher task never contends this lock.
    pub hub_face: hub_watch::HubFaceSlot,
}

pub type SharedState = Mutex<AppState>;

/// The tauri-specta command/event registry: the Rust side of the generated
/// `src/bindings.ts` contract.
fn specta_builder() -> tauri_specta::Builder<tauri::Wry> {
    tauri_specta::Builder::<tauri::Wry>::new()
        .commands(tauri_specta::collect_commands![
            commands::list_nodes,
            commands::inspect_pack,
            commands::add_node,
            commands::remove_node,
            commands::start_node,
            commands::stop_node,
            commands::stop_all_nodes,
            commands::update_node_prefs,
            commands::get_recent_logs,
            commands::clear_logs,
            commands::get_host_name,
            commands::get_version_info,
            commands::deploy_manifest_template,
            commands::deploy_mesh_template,
            commands::deploy_defaults,
            commands::deploy_read_text,
            commands::deploy_write_text,
            commands::deploy_create_manifest,
            commands::deploy_parse_manifest,
            commands::deploy_edit_manifest,
            commands::deploy_validate,
            commands::deploy_apply,
            commands::deploy_change_state,
            commands::deploy_hub_overview,
            commands::stream_pause_hub,
            commands::maintenance_hub,
            commands::stream_pause_local,
            commands::deploy_list_proposals,
            commands::deploy_approve_proposal,
            commands::deploy_reject_proposal,
            commands::mesh_submit_proposal,
            commands::deploy_list_packs,
            commands::deploy_seal_pack,
            commands::deploy_install_sealed,
            commands::deploy_update_node,
            commands::reconcile_node,
            commands::deploy_rotate,
            commands::deploy_revoke,
            commands::deploy_add_node,
            commands::deploy_generate_passphrase,
            commands::deploy_seal_to_downloads,
            commands::deploy_prefs_load,
            commands::deploy_prefs_save,
            commands::gui_prefs_load,
            commands::gui_prefs_save,
            commands::gui_startup_notices,
            commands::deployment_list,
            commands::deployment_current,
            commands::deployment_set_current,
            commands::deployment_forget,
            commands::fleet_overview,
            commands::deployment_publish,
            commands::hub_floor_watch_start,
            commands::hub_floor_watch_stop,
        ])
        .events(tauri_specta::collect_events![
            contract::NodeStateEvent,
            contract::PolicyPlaneEvent,
            contract::MeshPeersEvent,
            contract::MeshCrlEvent,
            contract::PackWatchEvent,
            contract::MeshBreakersEvent,
            contract::MeshProposalsEvent,
            contract::MeshListenersEvent,
            contract::HubFloorEvent,
            contract::LogEvent
        ])
}

/// Regenerates the TypeScript IPC contract (npm script `gen:bindings`).
pub fn export_bindings(path: &str) -> Result<(), String> {
    specta_builder()
        .export(specta_typescript::Typescript::default(), path)
        .map_err(|e| format!("failed to export bindings to {path}: {e}"))
}

/// Persists every panic to `panic.log` in the app's data dir, then chains
/// to the previous hook (stderr). Release builds abort without unwinding
/// and the bundled app has no stderr — the 2026-09-23 crash (a panic deep
/// under a Tauri sync command) left nothing on disk, and diagnosing it
/// required rerunning the binary from a terminal. The hook only formats
/// and appends once: no locks, no runtime re-entry.
fn install_panic_hook() {
    let Some(log_path) = panic_log_path() else {
        return; // no data dir resolvable (unusual) — keep default behavior
    };
    if let Some(parent) = log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map_or_else(
            || "unknown".into(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );
        let thread = std::thread::current();
        append_panic_record(
            &log_path,
            thread.name().unwrap_or("<unnamed>"),
            &location,
            info.payload_as_str()
                .unwrap_or("<non-string panic payload>"),
        );
        previous(info);
    }));
}

fn panic_log_path() -> Option<std::path::PathBuf> {
    dirs::data_local_dir().map(|d| d.join("interflow").join("panic.log"))
}

/// One line per panic — message + file:line + thread is what localizes the
/// fault in a single glance (the same payoff the 2026-09-23 terminal rerun
/// bought, minus the rerun).
fn append_panic_record(path: &std::path::Path, thread: &str, location: &str, payload: &str) {
    use std::io::Write;
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return;
    };
    let _ = writeln!(
        file,
        "{} thread '{thread}' panicked at {location}: {payload}",
        tracing_capture::rfc3339_now()
    );
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    install_panic_hook();

    let builder = specta_builder();

    #[cfg(debug_assertions)]
    export_bindings("../src/bindings.ts").expect("failed to export src/bindings.ts");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            // Second launch: restore + focus the existing main window
            tray::show_main_window(app);
        }))
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            builder.mount_events(app);

            let (log_tx, log_rx) = tokio::sync::mpsc::channel(256);
            tracing_capture::init(log_tx);

            // Same identity the engines log at startup — the GUI's own log
            // panel (and any excerpt of it) names the build it came from.
            tracing::info!(
                node = "gui",
                "interflow-gui starting (build {}): version {}",
                interflow_buildinfo::BUILD_TAG,
                env!("CARGO_PKG_VERSION")
            );

            // The node manager is GUI-framework-free domain logic; its UI
            // side effects (frontend event + tray refresh, profile
            // persistence) are injected here as sinks. The runtime handle
            // is injected too: it lets the (synchronous) manager spawn
            // engines from any thread — including Tauri's sync-command
            // pool, which has no ambient Tokio runtime
            let nodes_app = app.handle().clone();
            let policy_app = app.handle().clone();
            let peers_app = app.handle().clone();
            let proposals_app = app.handle().clone();
            let listeners_app = app.handle().clone();
            let crl_app = app.handle().clone();
            let breakers_app = app.handle().clone();
            let pack_app = app.handle().clone();
            let manager = NodeManager::new(
                tauri::async_runtime::handle().inner().clone(),
                move |id, state| emit_node_state(&nodes_app, id, state),
                move |entries| {
                    if let Err(e) = profile::save(&profile::Profile::new(entries.to_vec())) {
                        tracing::error!(node = "gui", "profile save failed: {e}");
                    }
                },
                move |id, plane| emit_policy_plane(&policy_app, id, plane),
                move |id, plane| emit_mesh_peers(&peers_app, id, plane),
                move |id, receipts| emit_mesh_proposals(&proposals_app, id, receipts),
                move |id, faces| emit_mesh_listeners(&listeners_app, id, faces),
                move |id, plane| emit_mesh_crl(&crl_app, id, plane),
                move |id, rows| emit_mesh_breakers(&breakers_app, id, rows),
                move |id, plane| emit_pack_watch(&pack_app, id, plane),
            );

            // Restore the persisted node set, then bring the desired set up
            // (Start intent survives GUI restarts). A corrupt profile is
            // logged and degraded to an empty list — the GUI must still
            // come up.
            match profile::load() {
                Ok(persisted) => manager.restore(persisted.nodes),
                Err(e) => tracing::error!(node = "gui", "profile load failed: {e}"),
            }

            app.manage(Mutex::new(AppState {
                nodes: manager.clone(),
                logs: tracing_capture::LogBuffer::new(),
                hub_watch: None,
                hub_face: std::sync::Arc::new(std::sync::Mutex::new(None)),
            }));

            tauri::async_runtime::spawn(async move {
                manager.start_desired();
            });

            // Log pump: tracing capture layer → ring buffer + frontend events
            {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tracing_capture::pump(app_handle, log_rx).await;
                });
            }

            tray::setup(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                // Window close = hide to tray; nodes keep running
                api.prevent_close();
                tray::hide_to_tray(window);
            }
            // Minimize = hide to tray (Windows only; macOS keeps the
            // standard Dock minimize). Tauri 2 has no first-class Minimized
            // event — the tao windowing layer doesn't emit one — so the
            // canonical detection is the minimize transition's Resized
            // event plus the authoritative is_minimized() (Win32 IsIconic).
            // When upstream grows a Minimized variant, this arm is the
            // single place to swap.
            #[cfg(target_os = "windows")]
            tauri::WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                tray::hide_to_tray(window);
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    // One lifecycle story on both platforms: the ExitRequested arm below is
    // the single drain owner for EVERY quit path — the tray Quit item just
    // requests the exit, and Cmd+Q / an AppleScript `quit` (how
    // `interflow-cli upgrade gui` asks the running app to step aside before
    // swapping the bundle) arrive here directly. The first request claims
    // the drain: engines down with start intent preserved, state events
    // flushed, then the process exits. A later request — the drain's own
    // `app.exit` — passes through and the process ends.
    //
    // macOS: clicking the dock icon while the window is tray-hidden
    // (close-to-menubar) reopens it — the dock is that platform's primary
    // restore path.
    app.run(|app, event| match event {
        // The claim is the arm's guard: a lost claim (the drain's own
        // `app.exit`, a second quit request) falls through to `_` and the
        // process exits — the same path the `if` inside the arm took.
        tauri::RunEvent::ExitRequested { api, .. } if EXIT_DRAIN.claim() => {
            api.prevent_exit();
            let app = app.clone();
            tauri::async_runtime::spawn(drain_and_exit(app));
        }
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { .. } => tray::show_main_window(app),
        _ => {}
    });
}

/// One-shot claim for the exit drain: the first exit request runs the
/// drain; every later one — the drain's own `app.exit`, a second quit
/// request — passes straight through (a re-drain would double-stop engines
/// and stall the exit). The process owns exactly one ([`EXIT_DRAIN`]);
/// tests own their own instances.
#[derive(Debug)]
struct ExitDrainClaim(AtomicBool);

impl ExitDrainClaim {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// First call wins.
    fn claim(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }
}

static EXIT_DRAIN: ExitDrainClaim = ExitDrainClaim::new();

/// The single exit drain: engines down with start intent preserved
/// (quitting the app is not a stop request — `shutdown_all` by design
/// leaves `desired_running` in the profile, so the next launch restores
/// the desired set), final state events flushed before the runtime dies
/// with the app (`settle` = drain barrier), then the process exits.
async fn drain_and_exit(app: AppHandle) {
    let manager = tray::manager(&app);
    manager.shutdown_all().await;
    manager.settle().await;
    app.exit(0);
}

/// Node state → frontend `node-state` event + tray refresh. Runs on the
/// NodeManager's event-consumer task, never holding the manager lock — the
/// tray may read the manager back (`snapshots()`), which it does here
/// (see `node::StateSink`; the lock-free guarantee is why the 2026-09-23
/// Start-hang class cannot recur on this path).
fn emit_node_state(app: &AppHandle, id: &str, state: &NodeState) {
    use tauri_specta::Event;
    let _ = NodeStateEvent {
        id: id.to_string(),
        state: state.clone().into(),
    }
    .emit(app);
    if let Some(tray) = app.tray_by_id("main") {
        tray::refresh(app, &tray);
    }
}

/// Policy telemetry → frontend `policy-plane` event. Same consumer-task
/// context as [`emit_node_state`]; no tray refresh — the tray shows no
/// policy face. The panel patches the node's `policy` field from these
/// pushes; `list_nodes` remains the on-demand/baseline read of the same
/// values.
fn emit_policy_plane(app: &AppHandle, id: &str, plane: &node::PolicyPlane) {
    use tauri_specta::Event;
    let _ = contract::PolicyPlaneEvent {
        id: id.to_string(),
        plane: plane.clone().into(),
    }
    .emit(app);
}

/// Peer telemetry → frontend `mesh-peers` event. Same consumer-task
/// context and push-not-poll contract as [`emit_policy_plane`]; the node
/// detail's Peers section patches the node's `peers` field from these.
fn emit_mesh_peers(app: &AppHandle, id: &str, plane: &node::PeersPlane) {
    use tauri_specta::Event;
    let _ = contract::MeshPeersEvent {
        id: id.to_string(),
        peers: plane.clone().into(),
    }
    .emit(app);
}

/// CRL-poll liveness → frontend `mesh-crl` event. Same consumer-task
/// context and push-not-poll contract as [`emit_mesh_peers`]; the node
/// detail's "CRL polling" panel patches the node's `crl` field from
/// these (the renewal loop's level, shipped by the ticking forwarder).
fn emit_mesh_crl(app: &AppHandle, id: &str, plane: &node::CrlPollPlane) {
    use tauri_specta::Event;
    let _ = contract::MeshCrlEvent {
        id: id.to_string(),
        crl: (*plane).into(),
    }
    .emit(app);
}

/// Egress-breaker open set → frontend `mesh-breakers` event. Same
/// consumer-task context and push-not-poll contract as
/// [`emit_mesh_peers`]; the node detail's "Egress breakers" panel
/// patches the node's `breakers` from these.
fn emit_mesh_breakers(app: &AppHandle, id: &str, rows: &[node::BreakerOpenFace]) {
    use tauri_specta::Event;
    let _ = contract::MeshBreakersEvent {
        id: id.to_string(),
        breakers: rows.iter().cloned().map(Into::into).collect(),
    }
    .emit(app);
}

/// Proposal receipts → frontend `mesh-proposals` event. Same consumer-task
/// context and push-not-poll contract as [`emit_mesh_peers`].
fn emit_mesh_proposals(
    app: &AppHandle,
    id: &str,
    receipts: &[interflow_core::tunnel::transport::ProposalReceipt],
) {
    use tauri_specta::Event;
    let _ = contract::MeshProposalsEvent {
        id: id.to_string(),
        proposals: receipts.iter().cloned().map(Into::into).collect(),
    }
    .emit(app);
}

/// Pack-watch level → frontend `pack-watch` event. Same consumer-task
/// context and push-not-poll contract; the node card's "pack changed on
/// disk" face patches its node's `pack` field from these.
fn emit_pack_watch(app: &AppHandle, id: &str, plane: &PackWatchSnapshot) {
    use tauri_specta::Event;
    let _ = contract::PackWatchEvent {
        id: id.to_string(),
        plane: (*plane).into(),
    }
    .emit(app);
}

/// Ingress-listener actual state → frontend `mesh-listeners` event. Same
/// consumer-task context and push-not-poll contract as
/// [`emit_mesh_peers`]; the node card's listener badge and the detail's
/// Health section patch the node's `listeners` field from these.
fn emit_mesh_listeners(app: &AppHandle, id: &str, faces: &[node::ListenerStatusFace]) {
    use tauri_specta::Event;
    let _ = contract::MeshListenersEvent {
        id: id.to_string(),
        listeners: faces.iter().cloned().map(Into::into).collect(),
    }
    .emit(app);
}

/// Test-only helpers shared across the crate's unit modules.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub mod test_util {
    /// Delegate to the shared helper (single definition; its docs carry
    /// the free-port TOCTOU doctrine — the released-immediately race and
    /// the re-roll recipe for ports that must be pre-known).
    pub fn free_port() -> u16 {
        interflow_testkit::net::free_port()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    /// Contract drift guard: the committed `src/bindings.ts` must be exactly
    /// what the current Rust contract generates. The 2026-09-18 incident
    /// (GUI sent `auth_token` after the mTLS migration) was this class of
    /// drift; this test turns it into a build failure instead of a
    /// runtime serde error.
    #[test]
    fn bindings_ts_is_fresh() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        super::export_bindings(path).unwrap();
        let generated = std::fs::read_to_string(path).unwrap();
        let committed =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../src/bindings.ts"))
                .unwrap_or_default();
        assert_eq!(
            generated, committed,
            "src/bindings.ts is stale — run `npm run gen:bindings` and commit the result"
        );
    }

    /// One append must yield one line carrying thread, location and payload
    /// — the three fields that localized the 2026-09-23 crash.
    #[test]
    fn panic_record_is_one_localizing_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panic.log");
        super::append_panic_record(
            &path,
            "main",
            "crates/mesh/src/agent/client.rs:200:13",
            "there is no reactor running",
        );
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains(
                "thread 'main' panicked at \
                              crates/mesh/src/agent/client.rs:200:13: \
                              there is no reactor running"
            ),
            "wrong panic record: {content}"
        );
        assert_eq!(content.lines().count(), 1, "one panic = one line");
    }

    /// The drain is strictly one-shot: the first claim wins and every later
    /// one (the drain's own `app.exit`, a second quit request) must pass
    /// through — a re-drain would double-stop engines and stall the exit.
    #[test]
    fn exit_drain_claim_is_one_shot() {
        let claim = super::ExitDrainClaim::new();
        assert!(claim.claim());
        assert!(!claim.claim());
        assert!(!claim.claim());
    }
}
