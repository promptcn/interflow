//! Tauri invoke commands: node list management + per-node lifecycle + state
//! and log queries.
//!
//! The IPC schema (argument/return/event types) lives in [`crate::contract`]
//! and is exported to `src/bindings.ts` via tauri-specta — `#[specta::specta]`
//! registers each command in that generated contract.
//!
//! Persistence is incremental: add/remove/prefs/start/stop mutate the
//! in-memory node set and persist through the manager's sink; there is no
//! whole-profile save command.

use crate::SharedState;
use crate::contract::{
    AddNodeParams, AddedNodeDto, ApplyReportDto, ChangeStateDto, ControlProposalDto,
    DeployContextDto, DeployDefaultsDto, DeployPackDto, DeployPrefsDto, DeploymentDto,
    DeploymentForgetDto, EditActionDto, EditedManifestDto, FleetDto, ForgetErrorDto,
    ForgetErrorKindDto, GuiPrefsDto, HubObservationDto, HubOverviewDto, ImportedPackDto,
    IssueNodeParams, LocalNodeRefDto, ManifestSummaryDto, ManifestTemplateParams,
    MeshTemplateParams, NodeInfo, NodePrefs, NodeUpdateFailureDto, PackInspection,
    ProposalSubmitOutcomeDto, PublishKindDto, PublishResultDto, SealedPackDto, StartupNoticeDto,
    StartupNoticeKindDto, StreamProposalRequestDto, UpdatedNodeDto, VersionInfo,
};
use crate::deploy;
use crate::i18n;
use crate::node::{self, NodeKind, NodeSpec};
use interflow_core::config::paths::expand_tilde;
use interflow_mesh::config::TransportKind;
use std::path::PathBuf;
use tauri::State;

/// Expands `~` only (the deploy fields are inputs, not existing paths).
fn expanded(field: &str) -> PathBuf {
    PathBuf::from(expand_tilde(field))
}

fn lock_error() -> String {
    "internal state lock poisoned".to_string()
}

fn manager(state: &State<'_, SharedState>) -> Result<node::NodeManager, String> {
    let guard = state.lock().map_err(|_| lock_error())?;
    Ok(guard.nodes.clone())
}

/// Expands a leading `~` (hand-typed paths are shell muscle memory; Browse
/// emits absolute paths) and verifies existence. The expanded value is what
/// gets used, while the error shows the user's original input. `s` carries
/// the caller's language so the error speaks it (tests pin English).
fn expanded_existing(field: &mut String, label: &str, s: &i18n::Strings) -> Result<(), String> {
    let expanded = expand_tilde(field);
    if !std::path::Path::new(&expanded).exists() {
        return Err(i18n::render(
            s.err_path_not_exists,
            &[("label", label), ("path", field)],
        ));
    }
    *field = expanded;
    Ok(())
}

/// Lists the managed nodes (name order). The assembly lives in
/// [`node_infos`] so tests can assert on exactly what the GUI command
/// layer produces (the 2026-10-07 stale-panel bug hid in the gap between
/// the domain query and this composition).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn list_nodes(state: State<'_, SharedState>) -> Result<Vec<NodeInfo>, String> {
    let manager = manager(&state)?;
    Ok(node_infos(&manager))
}

/// One full `NodeInfo` per managed node: the snapshot plus the credential,
/// policy, and peer health faces. This is the single composition the GUI's
/// node faces consume, on demand and (via `list_nodes`) as the baseline
/// behind the `policy-plane` / `mesh-peers` event streams.
pub fn node_infos(manager: &node::NodeManager) -> Vec<NodeInfo> {
    manager
        .snapshots()
        .into_iter()
        .map(|snapshot| {
            let id = snapshot.spec.id.clone();
            let mut info: NodeInfo = snapshot.into();
            info = with_installed_generation(manager, info);
            info.pack = manager.pack_plane(&id).map(Into::into);
            info.credential = manager.credential_health(&id).map(Into::into);
            info.policy = manager.policy_plane(&id).map(Into::into);
            info.peers = manager.peers_plane(&id).map(Into::into);
            info.crl = manager.crl_plane(&id).map(Into::into);
            info.breakers = manager
                .breakers_plane(&id)
                .map(|rows| rows.into_iter().map(Into::into).collect());
            info.proposals = manager
                .proposals_plane(&id)
                .map(|receipts| receipts.into_iter().map(Into::into).collect());
            info.listeners = manager
                .listeners_plane(&id)
                .map(|faces| faces.into_iter().map(Into::into).collect());
            info
        })
        .collect()
}

/// Completes a node's `generation` from the pack it is on: what its engine
/// booted on while that runs, else what is installed at its directory. The
/// snapshot carries only the booted stamp; the manager reads a stopped
/// node's install off disk (two small reads, no lock held over them).
fn with_installed_generation(manager: &node::NodeManager, mut info: NodeInfo) -> NodeInfo {
    if let Some(stamp) = manager.installed_stamp(&info.id) {
        info.generation = u32::try_from(stamp.generation).unwrap_or(u32::MAX);
    }
    info
}

/// Validates a pack directory through the shared funnel and reports what it
/// is — the add flow's preview. Nothing is persisted.
#[tauri::command]
#[specta::specta]
pub fn inspect_pack(mut pack_dir: String) -> Result<PackInspection, String> {
    let s = i18n::current();
    expanded_existing(&mut pack_dir, s.label_credential_pack_dir, s)?;
    node::inspect_pack(std::path::Path::new(&pack_dir)).map(PackInspection::from)
}

/// Adds a node from a pack directory (kind and name come from the pack).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub async fn add_node(
    state: State<'_, SharedState>,
    mut params: AddNodeParams,
) -> Result<NodeInfo, String> {
    let s = i18n::current();
    expanded_existing(&mut params.pack_dir, s.label_credential_pack_dir, s)?;
    let info = node::inspect_pack(std::path::Path::new(&params.pack_dir))?;
    let spec = NodeSpec {
        id: String::new(), // minted by the manager
        kind: info.kind,
        name: info.name,
        principal: Some(info.principal),
        pack_dir: std::path::PathBuf::from(&params.pack_dir),
        transport: params.transport.map(TransportKind::from),
        hub_quic_addr: params.hub_quic_addr.filter(|s| !s.trim().is_empty()),
        pack_services: info.services,
        pack_mesh: info.mesh,
        pack_listen: info.listen,
        pack_transport: info.transport,
        // Fresh node: every service starts on its pack default.
        service_addresses: Default::default(),
    };
    let id = manager(&state)?.add(spec)?;
    let created = manager(&state)?
        .snapshots()
        .into_iter()
        .find(|s| s.spec.id == id)
        .expect("just inserted");
    let info: NodeInfo = created.into();
    Ok(with_installed_generation(&manager(&state)?, info))
}

/// Removes a node (must be stopped).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn remove_node(state: State<'_, SharedState>, id: String) -> Result<(), String> {
    manager(&state)?.remove(&id)
}

/// Starts one node (user action).
///
/// Stays synchronous on purpose: the pack-loading `prepare` is file IO that
/// belongs on Tauri's sync-command pool, and the engine spawns go through
/// the runtime handle the manager holds — safe from threads without an
/// ambient Tokio runtime
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn start_node(state: State<'_, SharedState>, id: String) -> Result<(), String> {
    manager(&state)?.start(&id)
}

/// Stops one node (user action; clears the start intent).
#[tauri::command]
#[specta::specta]
pub async fn stop_node(state: State<'_, SharedState>, id: String) -> Result<(), String> {
    manager(&state)?.stop(&id).await
}

/// Stops every running node (app quit path).
#[tauri::command]
#[specta::specta]
pub async fn stop_all_nodes(state: State<'_, SharedState>) -> Result<(), String> {
    manager(&state)?.stop_all().await;
    Ok(())
}

/// Updates an agent node's runtime preferences. Service addresses apply
/// live on a running expose agent (the egress table re-derives; no
/// restart); transport and the hub QUIC address stay stopped-only — the
/// dial face must re-connect.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub fn update_node_prefs(
    state: State<'_, SharedState>,
    id: String,
    prefs: NodePrefs,
) -> Result<(), String> {
    let manager = manager(&state)?;
    let kind = manager
        .snapshots()
        .into_iter()
        .find(|s| s.spec.id == id)
        .map(|s| s.spec.kind)
        .ok_or_else(|| i18n::current().err_unknown_node.to_string())?;
    if !matches!(kind, NodeKind::ExposeAgent | NodeKind::MeshAgent) {
        return Err(i18n::current().err_agent_prefs_only.to_string());
    }
    manager.set_prefs(
        &id,
        prefs.transport.map(TransportKind::from),
        prefs.hub_quic_addr.filter(|s| !s.trim().is_empty()),
        &prefs
            .service_addresses
            .iter()
            .map(|p| crate::profile::ServiceAddressPref {
                id: p.id.clone(),
                address: p.address.clone(),
            })
            .collect::<Vec<_>>(),
    )
}

#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn get_recent_logs(
    state: State<'_, SharedState>,
) -> Result<Vec<crate::tracing_capture::LogLine>, String> {
    let guard = state.lock().map_err(|_| lock_error())?;
    Ok(guard.logs.snapshot())
}

/// Clears the backend ring buffer too, not just the frontend view — the
/// buffer is replayed on webview reload/reconnect, so a view-only clear
/// would resurrect the cleared lines.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn clear_logs(state: State<'_, SharedState>) -> Result<(), String> {
    let guard = state.lock().map_err(|_| lock_error())?;
    guard.logs.clear();
    Ok(())
}

/// This machine's hostname — the GUI is machine-scoped, and the window
/// header/tray anchor on it (nodes are identities, not machines; a machine
/// can run any number of them).
#[tauri::command]
#[specta::specta]
pub fn get_host_name() -> Result<String, String> {
    gethostname::gethostname().into_string().map_err(|e| {
        i18n::render(
            i18n::current().err_hostname,
            &[("err", &e.to_string_lossy())],
        )
    })
}

/// This build's identity (machine header): crate version + the compile-time
/// build tag the engine binaries also log at startup.
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape
pub fn get_version_info() -> Result<VersionInfo, String> {
    Ok(VersionInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        build_tag: interflow_buildinfo::BUILD_TAG.to_string(),
        dirty: interflow_buildinfo::DIRTY,
    })
}

// -------------------------------------------------------------------------
// Deploy (operator) surface — the GUI twin of the `interflow-cli` plan/rotate/
// revoke/pack commands, sharing the exact same library code paths.
// -------------------------------------------------------------------------

/// Renders the starter manifest template (the builder form's output).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)] // Tauri command shape
pub fn deploy_manifest_template(params: ManifestTemplateParams) -> Result<String, String> {
    Ok(interflow_cli::plan::setup_template(
        &params.realm,
        &params.control_endpoint,
        &params.registrar_endpoint,
        &params.host,
        &params.agent,
        &params.service,
        &params.service_address,
    ))
}

/// Reads the manifest (or any text file the deploy pane edits) with its
/// freshness token — the digest Saving hands back for the changed-on-disk
/// check. A missing file is named in the user's language — the
/// read-failure class the Overview must be able to tell apart from a TOML
/// syntax error.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub fn deploy_read_text(path: String) -> Result<crate::contract::DeployTextDto, String> {
    let path = expanded(&path);
    let document = interflow_cli::manifest_edit::read_manifest(&path).map_err(|e| {
        let s = i18n::current();
        if let interflow_core::error::InterflowError::Io(source) = &e
            && source.kind() == std::io::ErrorKind::NotFound
        {
            return i18n::render(s.err_not_found, &[("path", &path.display().to_string())]);
        }
        i18n::render(
            s.err_read,
            &[
                ("path", &path.display().to_string()),
                ("err", &e.to_string()),
            ],
        )
    })?;
    Ok(crate::contract::DeployTextDto {
        text: document.text,
        digest: document.digest,
    })
}

/// Saves the deploy pane's manifest text back to its path — the editor's
/// single write path, now with the changed-on-disk guard: `expected_digest`
/// is the freshness token from the read; a mismatch is NOT an error string
/// but a `Conflict` outcome carrying the current disk document (the
/// editor offers reload-or-keep; last-writer-wins clobbering is gone).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub fn deploy_write_text(
    path: String,
    text: String,
    expected_digest: Option<String>,
) -> Result<crate::contract::SaveManifestOutcomeDto, String> {
    let path = expanded(&path);
    let write =
        interflow_cli::manifest_edit::save_manifest(&path, &text, expected_digest.as_deref());
    let Err(e) = write else {
        return Ok(crate::contract::SaveManifestOutcomeDto::Saved {
            digest: interflow_util::sha256_hex(text.as_bytes()),
        });
    };
    if matches!(e, interflow_core::error::InterflowError::Conflict { .. }) {
        // Hand back what the disk holds now — the reload choice is one
        // round trip. A read failure here degrades to the plain error.
        return match interflow_cli::manifest_edit::read_manifest(&path) {
            Ok(current) => Ok(crate::contract::SaveManifestOutcomeDto::Conflict {
                text: current.text,
                digest: current.digest,
            }),
            Err(read_err) => {
                let s = i18n::current();
                Err(i18n::render(
                    s.err_read,
                    &[
                        ("path", &path.display().to_string()),
                        ("err", &read_err.to_string()),
                    ],
                ))
            }
        };
    }
    let s = i18n::current();
    Err(i18n::render(
        s.err_write,
        &[
            ("path", &path.display().to_string()),
            ("err", &e.to_string()),
        ],
    ))
}

/// The deployments root backing the deploy pane's placeholders and the
/// create-deployment dialog's starting folder: **one deployment = one
/// folder**, named by realm, under `~/interflow-deployments/`. Inside,
/// the names are fixed — `interflow.toml` / `issuer/` / `dist/` — which is
/// exactly the CLI's CWD-relative default set, so a `cd` into the folder
/// makes every CLI flag optional and the GUI's triple collapses to one
/// root. The root sits in the home directory (visible, operator-browsable,
/// never touched by the Documents-folder cloud sync); key material stays
/// protected by permissions (0600), not by hiding.
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape — every command returns Result
pub fn deploy_defaults() -> Result<DeployDefaultsDto, String> {
    Ok(DeployDefaultsDto {
        root: dirs::home_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("interflow-deployments")
            .display()
            .to_string(),
    })
}

/// Creates a new manifest at `path` from generated template text — the
/// write half of the create-deployment flow. Mirrors `interflow-cli
/// setup`: an existing file is refused outright (Save-in-the-editor stays
/// the only path that may overwrite, with its `.bak` discipline); missing
/// parent directories are created because template text always targets a
/// fresh deployment folder.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub fn deploy_create_manifest(path: String, text: String) -> Result<(), String> {
    let path = expanded(&path);
    let s = i18n::current();
    if path.exists() {
        return Err(i18n::render(
            s.err_manifest_exists,
            &[("path", &path.display().to_string())],
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            i18n::render(
                s.err_write,
                &[
                    ("path", &parent.display().to_string()),
                    ("err", &e.to_string()),
                ],
            )
        })?;
    }
    interflow_util::atomic_write(
        &path,
        text.as_bytes(),
        interflow_util::WriteMode::PreserveOr(0o644),
    )
    .map_err(|e| {
        i18n::render(
            s.err_write,
            &[
                ("path", &path.display().to_string()),
                ("err", &e.to_string()),
            ],
        )
    })
}

/// Parses manifest text into the Form view's read model — shape-level, so
/// an under-construction document (a fresh mesh skeleton) still renders,
/// with its validation issues attached. A parse failure carries the source
/// chain (TOML position) for the TOML view to point at.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)] // Tauri command shape
pub fn deploy_parse_manifest(text: String) -> Result<ManifestSummaryDto, String> {
    match interflow_cli::manifest_edit::summarize(&text) {
        Ok(summary) => Ok(summary.into()),
        Err(e) => Err(interflow_cli::manifest_edit::error_chain(&e)),
    }
}

/// Applies one structured manifest edit — pure: `text → validated text`,
/// comments and layout preserved (the document model's one funnel). The
/// editor keeps owning the file write; this never touches the disk.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub fn deploy_edit_manifest(
    text: String,
    action: EditActionDto,
) -> Result<EditedManifestDto, String> {
    let action = interflow_cli::manifest_edit::ManifestEdit::from(action);
    let edited = interflow_cli::manifest_edit::apply_edit(&text, &action)
        .map_err(|e| interflow_cli::manifest_edit::error_chain(&e))?;
    let summary = interflow_cli::manifest_edit::summarize(&edited)
        .map_err(|e| interflow_cli::manifest_edit::error_chain(&e))?;
    Ok(EditedManifestDto {
        text: edited,
        summary: summary.into(),
    })
}

/// Renders the site-to-site (mesh) starter skeleton (the builder form's
/// second template).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)] // Tauri command shape
pub fn deploy_mesh_template(params: MeshTemplateParams) -> Result<String, String> {
    Ok(interflow_cli::plan::setup_mesh_template(
        &params.realm,
        &params.hub_name,
        &params.hub_endpoint,
    ))
}

/// Validates a manifest; returns the human-readable report lines.
#[tauri::command]
#[specta::specta]
pub async fn deploy_validate(manifest: String) -> Result<Vec<String>, String> {
    let path = expanded(&manifest);
    tauri::async_runtime::spawn_blocking(move || {
        interflow_cli::plan::validate(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Issues identities + packs from the manifest (the deploy page's Apply).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_apply(
    manifest: String,
    issuer: String,
    out: String,
) -> Result<ApplyReportDto, String> {
    let (manifest, issuer, out) = (expanded(&manifest), expanded(&issuer), expanded(&out));
    interflow_cli::plan::apply(
        &manifest,
        &issuer,
        &out,
        false,
        &interflow_cli::plan::BackupInitOptions::default(),
        false,
    )
    .await
    .map(ApplyReportDto::from)
    .map_err(|e| e.to_string())
}

/// The bookkeeping-level "would apply do anything" pre-check — the Deploy
/// overview's "unapplied changes" badge and next-steps face. No minting,
/// no hub dial (apply re-runs the full watermark-aware funnel); the dist
/// tree and the deny list are local reads, so the answer covers the stale
/// trees and local watermark divergences the funnel would act on.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_change_state(
    manifest: String,
    issuer: String,
    out: String,
) -> Result<ChangeStateDto, String> {
    let (manifest, issuer, out) = (expanded(&manifest), expanded(&issuer), expanded(&out));
    interflow_cli::plan::change_state(&manifest, &issuer, &out)
        .await
        .map(ChangeStateDto::from)
        .map_err(|e| e.to_string())
}

/// The running hub's operator overview (watermarks + fleet presence and
/// pull convergence) — the Apply-result card and the fleet table's online
/// column. The dial's VERDICT rides out whole (the same
/// [`HubObservationDto`] vocabulary as `fleet_overview`): an absent
/// picture carries its cause instead of a bare `None`; local failures
/// (manifest unreadable) surface as the caller's hint text.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_hub_overview(
    manifest: String,
    issuer: String,
) -> Result<HubObservationDto, String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    hub_observation_dto(interflow_cli::plan::hub_overview(&manifest, &issuer).await)
}

/// Stream pause/resume, hub path (for streams whose source node runs
/// elsewhere): queues the op under a minted control credential. The
/// face converges within one watch interval; the caller refreshes as
/// usual. `None` = the manifest names no hub endpoint.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn stream_pause_hub(
    manifest: String,
    issuer: String,
    agent: String,
    name: String,
    pause: bool,
) -> Result<bool, String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    interflow_cli::streams::queue_stream_op(&manifest, &issuer, &agent, &name, pause)
        .await
        .map(|queued| queued.is_some_and(|q| q.pending))
        .map_err(|e| e.to_string())
}

/// Node maintenance on/off, hub path (control credential).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn maintenance_hub(
    manifest: String,
    issuer: String,
    agent: String,
    on: bool,
) -> Result<bool, String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    interflow_cli::streams::hub_maintenance(&manifest, &issuer, &agent, on)
        .await
        .map(|note| note.is_some())
        .map_err(|e| e.to_string())
}

/// Stream pause/resume on a LOCAL node (in-process; no hub dependency —
/// the node reports the change upstream itself). Idempotent.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub fn stream_pause_local(
    state: State<'_, SharedState>,
    node_id: String,
    name: String,
    pause: bool,
) -> Result<bool, String> {
    let manager = manager(&state)?;
    manager.stream_pause_resume(&node_id, &name, pause)
}

/// The hub's stream-proposal queue (the operator's approve/reject face).
/// `None` = the manifest names no hub endpoint.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_list_proposals(
    manifest: String,
    issuer: String,
) -> Result<Option<Vec<ControlProposalDto>>, String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    interflow_cli::plan::list_proposals(&manifest, &issuer)
        .await
        .map(|list| list.map(|l| l.into_iter().map(Into::into).collect()))
        .map_err(|e| e.to_string())
}

/// Approve one stream proposal: edit the manifest (the single source of
/// truth) → apply (mint + publish, no-op gate protects a double-approve)
/// → record the decision at the hub. Returns the apply report (the
/// Overview's result card renders it like a manual apply).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_approve_proposal(
    manifest: String,
    issuer: String,
    out: String,
    id: String,
) -> Result<ApplyReportDto, String> {
    let (manifest, issuer, out) = (expanded(&manifest), expanded(&issuer), expanded(&out));
    interflow_cli::plan::approve_proposal(&manifest, &issuer, &out, &id, false)
        .await
        .map(ApplyReportDto::from)
        .map_err(|e| e.to_string())
}

/// Reject one stream proposal with a reason (the requester's GUI shows it
/// as the receipt).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn deploy_reject_proposal(
    manifest: String,
    issuer: String,
    id: String,
    reason: String,
) -> Result<(), String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    interflow_cli::plan::reject_proposal(&manifest, &issuer, &id, &reason)
        .await
        .map_err(|e| e.to_string())
}

/// Submits one self-service stream proposal through a running mesh
/// agent's session (the requester's face; the answer is the hub funnel's
/// verdict).
#[tauri::command]
#[specta::specta]
pub async fn mesh_submit_proposal(
    state: State<'_, SharedState>,
    node_id: String,
    request: StreamProposalRequestDto,
) -> Result<ProposalSubmitOutcomeDto, String> {
    let manager = manager(&state)?;
    let wire = interflow_core::tunnel::transport::StreamProposalRequest::from(request);
    manager
        .submit_stream_proposal(&node_id, &wire)
        .await
        .map(Into::into)
}

/// Lists the packs of a dist tree (the page's pack cards), enriched with
/// the local node matching each pack's identity — the "update local node"
/// hook (P1-2).
#[tauri::command]
#[specta::specta]
pub async fn deploy_list_packs(
    state: State<'_, SharedState>,
    out_root: String,
) -> Result<Vec<DeployPackDto>, String> {
    let root = expanded(&out_root);
    let packs = tauri::async_runtime::spawn_blocking(move || deploy::list_packs(&root))
        .await
        .map_err(|e| e.to_string())??;
    // The local side: which pack each managed node is on, read from the
    // pack itself (booted stamp while running, the install on disk
    // otherwise) — never a cache that an out-of-band change could stale.
    let local: Vec<(String, String, String, u32, String)> = manager(&state)?
        .local_stamps()
        .into_iter()
        .filter_map(|(principal, id, name, stamp)| {
            let stamp = stamp?;
            Some((
                principal,
                id,
                name,
                u32::try_from(stamp.generation).unwrap_or(u32::MAX),
                stamp.digest,
            ))
        })
        .collect();
    Ok(packs
        .into_iter()
        .map(|pack| {
            let local_node = local
                .iter()
                .find_map(|(principal, id, name, generation, digest)| {
                    (principal == &pack.principal).then(|| LocalNodeRefDto {
                        id: id.clone(),
                        name: name.clone(),
                        generation: *generation,
                        digest: digest.clone(),
                    })
                });
            DeployPackDto {
                local_node,
                ..DeployPackDto::from(pack)
            }
        })
        .collect())
}

/// Seals a pack directory into a distributable `.iflowpack`.
#[tauri::command]
#[specta::specta]
pub async fn deploy_seal_pack(
    pack_dir: String,
    out_file: String,
    passphrase: String,
) -> Result<(), String> {
    let (pack_dir, out_file) = (expanded(&pack_dir), expanded(&out_file));
    tauri::async_runtime::spawn_blocking(move || {
        deploy::seal_pack(&pack_dir, &out_file, &passphrase)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Installs a sealed `.iflowpack` into the GUI-managed packs root — the
/// import half of "drag a pack in, add as node".
#[tauri::command]
#[specta::specta]
pub async fn deploy_install_sealed(
    sealed: String,
    passphrase: String,
) -> Result<ImportedPackDto, String> {
    let sealed = expanded(&sealed);
    tauri::async_runtime::spawn_blocking(move || {
        let imported = deploy::install_sealed(&sealed, &passphrase)?;
        Ok(ImportedPackDto {
            pack_dir: imported.pack_dir.display().to_string(),
            inspection: PackInspection::from(imported.info),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Updates a local node's pack in place from a dist-tree pack directory
/// (P1-2: the GUI side of `node install`): stop → identity-checked swap
/// (state carried, `.previous` kept) → restore the start intent.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub async fn deploy_update_node(
    state: State<'_, SharedState>,
    node_id: String,
    mut source_dir: String,
) -> Result<UpdatedNodeDto, String> {
    let s = i18n::current();
    expanded_existing(&mut source_dir, s.label_source_pack_dir, s)?;
    let report = manager(&state)?
        .update_pack(&node_id, std::path::Path::new(&source_dir))
        .await?;
    let node = updated_node(&state, &node_id)?;
    Ok(UpdatedNodeDto {
        node,
        generation_from: u32::try_from(report.generation_from).unwrap_or(u32::MAX),
        generation_to: u32::try_from(report.generation_to).unwrap_or(u32::MAX),
        restarted: report.restarted,
    })
}

/// The node an update/reconcile command returns: its snapshot with the
/// installed generation and the pack plane merged (what `list_nodes` would
/// show for it).
fn updated_node(state: &State<'_, SharedState>, node_id: &str) -> Result<NodeInfo, String> {
    let manager = manager(state)?;
    let node = manager
        .snapshots()
        .into_iter()
        .find(|s| s.spec.id == node_id)
        .ok_or_else(|| i18n::current().err_node_vanished.to_string())?;
    let mut info: NodeInfo = node.into();
    info = with_installed_generation(&manager, info);
    info.pack = manager.pack_plane(node_id).map(Into::into);
    Ok(info)
}

/// Makes a running node adopt the pack now at its directory — the action
/// behind the card's "pack changed on disk" face. Validated first (it must
/// still be this node's pack, and not an older generation); then a stop and
/// a start onto the new content. Idempotent.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub async fn reconcile_node(
    state: State<'_, SharedState>,
    node_id: String,
) -> Result<UpdatedNodeDto, String> {
    let report = manager(&state)?.reconcile(&node_id).await?;
    let node = updated_node(&state, &node_id)?;
    Ok(UpdatedNodeDto {
        node,
        generation_from: u32::try_from(report.generation_from).unwrap_or(u32::MAX),
        generation_to: u32::try_from(report.generation_to).unwrap_or(u32::MAX),
        restarted: report.restarted,
    })
}

/// Rotates one node's credential (issues the next generation).
#[tauri::command]
#[specta::specta]
pub async fn deploy_rotate(
    manifest: String,
    issuer: String,
    node: String,
    pack: Option<String>,
) -> Result<Vec<String>, String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    let pack = pack.map(|p| expanded(&p));
    tauri::async_runtime::spawn_blocking(move || {
        interflow_cli::plan::rotate(&manifest, &issuer, &node, pack.as_deref(), None, false)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Revokes a pack (deny list + CRL). The node-owned renewal ledger is
/// deliberately OUTSIDE the GUI's revocation domain: killing a running
/// node's runtime credential is a CLI operator action
/// (`revoke --include-active-credentials`), never a one-click button.
#[tauri::command]
#[specta::specta]
pub async fn deploy_revoke(
    issuer: String,
    pack: String,
    reason: String,
) -> Result<Vec<String>, String> {
    let (issuer, pack) = (expanded(&issuer), expanded(&pack));
    interflow_cli::plan::revoke(&issuer, &pack, &reason, None, false)
        .await
        .map_err(|e| e.to_string())
}

/// Appends a node to the manifest — the issue wizard's core step, the GUI
/// twin of `interflow-cli node add`. Structured and non-destructive (comments
/// and layout stay); the edited manifest must pass the full validation
/// funnel before anything is written.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub async fn deploy_add_node(params: IssueNodeParams) -> Result<AddedNodeDto, String> {
    let manifest = expanded(&params.manifest);
    let spec = issue_spec(&params);
    tauri::async_runtime::spawn_blocking(move || {
        interflow_cli::plan::add_node(&manifest, &spec)
            .map(|outcome| AddedNodeDto {
                manifest_text: outcome.manifest_text,
                pack_dir_name: outcome.pack_dir_name,
            })
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Converts the wizard's parameters into the shared `node add` spec. The
/// role split is enforced here, not just suggested by the form: an expose
/// agent never carries mesh rows and vice versa (one pack, one role — a
/// stray row from a mid-form kind switch is dropped, not signed).
fn issue_spec(params: &IssueNodeParams) -> interflow_cli::plan::AddNodeSpec {
    use crate::contract::IssueNodeKindDto;
    use interflow_cli::plan::{
        AddMeshEgressSpec, AddMeshIngressSpec, AddNodeKind, AddNodeSpec, AddServiceSpec,
    };
    let udp = |protocol: crate::contract::MeshProtocolDto| {
        matches!(protocol, crate::contract::MeshProtocolDto::Udp)
    };
    let services = || {
        params
            .services
            .iter()
            .map(|s| AddServiceSpec {
                id: s.id.clone(),
                address: s.address.clone(),
            })
            .collect::<Vec<_>>()
    };
    let mesh_ingress = || {
        params
            .mesh_ingress
            .iter()
            .map(|r| AddMeshIngressSpec {
                name: r.name.clone(),
                listen: r.listen.clone(),
                udp: udp(r.protocol),
                target_agent: r.target_agent.clone(),
                remote_addr: r.remote_addr.clone(),
                idle_timeout_secs: None,
            })
            .collect::<Vec<_>>()
    };
    let mesh_egress = || {
        params
            .mesh_egress
            .iter()
            .map(|r| AddMeshEgressSpec {
                name: r.name.clone(),
                udp: udp(r.protocol),
                target_addr: r.target.clone().filter(|s| !s.trim().is_empty()),
                target_cidr: r.target_cidr.clone().filter(|s| !s.trim().is_empty()),
            })
            .collect::<Vec<_>>()
    };
    let (kind, services, mesh_ingress, mesh_egress) = match params.kind {
        IssueNodeKindDto::AgentExpose => (AddNodeKind::Agent, services(), Vec::new(), Vec::new()),
        IssueNodeKindDto::AgentMesh => (
            AddNodeKind::Agent,
            Vec::new(),
            mesh_ingress(),
            mesh_egress(),
        ),
        IssueNodeKindDto::Hub => (AddNodeKind::Hub, Vec::new(), Vec::new(), Vec::new()),
        IssueNodeKindDto::Ingress => (AddNodeKind::Ingress, Vec::new(), Vec::new(), Vec::new()),
    };
    AddNodeSpec {
        kind,
        node: params.node.clone(),
        workspace: params.workspace.clone().filter(|s| !s.trim().is_empty()),
        services,
        mesh_ingress,
        mesh_egress,
        ingress_workspaces: params.ingress_workspaces.clone(),
        hub_endpoint: params.hub_endpoint.clone().filter(|s| !s.trim().is_empty()),
    }
}

/// Generates a 144-bit sealing passphrase — the same source the CLI's
/// `pack seal --generate-passphrase` uses, so both surfaces seal with the
/// same entropy.
#[tauri::command]
#[specta::specta]
pub fn deploy_generate_passphrase() -> Result<String, String> {
    interflow_identity::pack::sealed::generate_passphrase().map_err(|e| e.to_string())
}

/// Seals a pack straight into the user's Downloads directory — the issue
/// wizard's one-click export. Collisions get a numeric suffix (a re-issue
/// never clobbers a file that may not have been transferred yet).
#[tauri::command]
#[specta::specta]
pub async fn deploy_seal_to_downloads(
    pack_dir: String,
    passphrase: String,
) -> Result<SealedPackDto, String> {
    let pack_dir = expanded(&pack_dir);
    let downloads =
        dirs::download_dir().ok_or_else(|| i18n::current().err_downloads_dir.to_string())?;
    let name = pack_dir
        .file_name()
        .map_or_else(|| "pack".to_owned(), |n| n.to_string_lossy().into_owned());
    let mut target = downloads.join(format!("{name}.iflowpack"));
    let mut counter = 2u32;
    while target.exists() {
        target = downloads.join(format!("{name}-{counter}.iflowpack"));
        counter += 1;
    }
    let out_file = target.display().to_string();
    let pack_for_task = pack_dir.clone();
    let out_for_task = target.clone();
    let pass_for_task = passphrase.clone();
    tauri::async_runtime::spawn_blocking(move || {
        deploy::seal_pack(&pack_for_task, &out_for_task, &pass_for_task)
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(SealedPackDto {
        path: out_file,
        passphrase,
    })
}

/// Loads the remembered deployment contexts (most recent first).
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape (load never fails)
pub fn deploy_prefs_load() -> Result<DeployPrefsDto, String> {
    let prefs = crate::deploy_prefs::load();
    Ok(DeployPrefsDto {
        recent: prefs
            .recent
            .into_iter()
            .map(|c| DeployContextDto {
                manifest: c.manifest,
                issuer: c.issuer,
                out: c.out,
            })
            .collect(),
    })
}

/// Persists the remembered deployment contexts (full-list replacement —
/// the frontend owns dedupe/promotion).
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be deserialized by value
pub fn deploy_prefs_save(recent: Vec<DeployContextDto>) -> Result<(), String> {
    crate::deploy_prefs::save(&crate::deploy_prefs::DeployPrefs {
        recent: recent
            .into_iter()
            .map(|c| crate::deploy_prefs::DeployContext {
                manifest: c.manifest,
                issuer: c.issuer,
                out: c.out,
            })
            .collect(),
    })
}

/// Loads the GUI-wide preferences (interface language) — the frontend
/// awaits this before first paint, so the window never flashes the wrong
/// language.
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape (load never fails)
pub fn gui_prefs_load() -> Result<GuiPrefsDto, String> {
    let prefs = crate::gui_prefs::load();
    Ok(GuiPrefsDto {
        language: prefs.language.into(),
        current_deployment: prefs.current_deployment,
    })
}

/// Persists the GUI-wide preferences (language + the current deployment)
/// and rebuilds the tray in place — one switch flips every surface (window,
/// tray, command errors) at once.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters are deserialized by value
pub fn gui_prefs_save(app: tauri::AppHandle, prefs: GuiPrefsDto) -> Result<(), String> {
    crate::gui_prefs::save(&crate::gui_prefs::GuiPrefs {
        language: prefs.language.into(),
        current_deployment: prefs.current_deployment,
    })?;
    if let Some(tray) = app.tray_by_id("main") {
        crate::tray::refresh(&app, &tray);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Deployment-as-root-object commands (2026-10-10 IA): discovery, current
// selection, the composed fleet read model, and the one-click publish.
// ---------------------------------------------------------------------------

/// Lists the deployments under `~/interflow-deployments` (name-sorted). A
/// missing root is an empty list — the first-run onboarding entry, not an
/// error.
///
/// Each row carries its machine role. The disk-floor reading comes from
/// discovery itself; the observation face sits ABOVE it: when the machine's
/// recorded hub verdict (the watcher's last cycle, the fleet's last pull)
/// against THIS folder says trust-mismatch, the row is stranded no matter
/// what it carries on disk — reading the record costs no dial, so hub
/// latency still cannot hold the local view hostage.
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps, clippy::needless_pass_by_value)] // Tauri command shape
pub fn deployment_list(state: State<'_, SharedState>) -> Result<Vec<DeploymentDto>, String> {
    Ok(deployment_rows(
        &state,
        &crate::deployment::deployments_root(),
    ))
}

/// The list's composed reading (the command minus the Tauri parameter
/// shapes, so tests drive it with a plain state and an explicit root):
/// disk-floor roles from discovery, observation-stranded override on top.
fn deployment_rows(state: &SharedState, at: &std::path::Path) -> Vec<DeploymentDto> {
    let stranded_by_observation = state
        .lock()
        .ok()
        .map(|guard| guard.hub_face.clone())
        .and_then(|slot| slot.lock().ok().map(|face| face.clone()))
        .flatten()
        .filter(|face| face.kind == crate::hub_watch::HubFaceKind::TrustMismatch);
    crate::deployment::discover(at)
        .into_iter()
        .map(|mut deployment| {
            if let Some(face) = stranded_by_observation.as_ref()
                && face.deployment_root == deployment.root.display().to_string()
            {
                deployment.role = interflow_cli::deployment::DeploymentRole::Stranded;
            }
            deployment
        })
        .map(Into::into)
        .collect()
}

/// The deployment the app opens into (persisted in `gui.toml`); `None` on
/// first run or when the remembered folder vanished. The path is returned
/// UNVALIDATED-but-existing — the caller decides how to present a stale
/// pick (re-onboard, not an error dialog).
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape
pub fn deployment_current() -> Result<Option<DeploymentDto>, String> {
    let root = crate::gui_prefs::load().current_deployment;
    Ok(root
        .as_deref()
        .and_then(|r| crate::deployment::DeploymentDir::probe(std::path::Path::new(r)))
        .map(Into::into))
}

/// Startup notices — the retirements this build NARRATES instead of
/// silently absorbing: preferences it cannot read (a different GUI
/// generation wrote them) and a remembered deployment that no longer opens
/// as one. The shell shows each once; the dismissal key (`id`, tied to the
/// format epoch) makes each era notify exactly once.
#[tauri::command]
#[specta::specta]
#[allow(clippy::unnecessary_wraps)] // Tauri command shape
pub fn gui_startup_notices() -> Result<Vec<StartupNoticeDto>, String> {
    Ok(startup_notices(
        &crate::gui_prefs::load_status(),
        &crate::deployment::deployments_root(),
    ))
}

/// The notices' pure half (the command minus the machine's own stores, so
/// tests bring a prefs view and a tempdir root): preference eras and the
/// remembered deployment, then the retired copies this machine is
/// holding — every `.retired-*` archive under the deployments root is a
/// forget this machine did, narrated once and dismissed by the ARCHIVE'S
/// OWN NAME (the event, never a format epoch: a future retirement is a
/// new name and re-notifies). Moving the folder back is the regret path,
/// and the notice's source disappears with it — disk truth, no side-car
/// store.
fn startup_notices(
    prefs: &interflow_core::error::Result<crate::gui_prefs::GuiPrefs>,
    deployments_root: &std::path::Path,
) -> Vec<StartupNoticeDto> {
    let epoch = interflow_contract::FORMAT_VERSION;
    let mut notices = Vec::new();
    match prefs {
        Ok(prefs) => {
            if let Some(root) = &prefs.current_deployment
                && crate::deployment::DeploymentDir::probe(std::path::Path::new(root)).is_none()
            {
                notices.push(StartupNoticeDto {
                    id: format!("deployment-gone@{epoch}"),
                    kind: StartupNoticeKindDto::DeploymentGone,
                    detail: None,
                });
            }
        }
        Err(_) => notices.push(StartupNoticeDto {
            id: format!("prefs-retired@{epoch}"),
            kind: StartupNoticeKindDto::PrefsRetired,
            detail: None,
        }),
    }
    if let Ok(entries) = std::fs::read_dir(deployments_root) {
        for entry in entries.filter_map(std::result::Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(deployment) =
                interflow_cli::deployment::retired_deployment_name(&name).map(str::to_owned)
            {
                notices.push(StartupNoticeDto {
                    id: name,
                    kind: StartupNoticeKindDto::DeploymentRetired,
                    detail: Some(deployment),
                });
            }
        }
    }
    notices
}

/// The Open door's refusal for retired archives: the folder still carries
/// its manifest, so the SHAPE alone would pass for a deployment — only
/// the name can keep the door honest. Regret is moving the folder back to
/// its original name, and back is the only way in.
fn retired_open_error(root: &std::path::Path) -> Option<String> {
    let archived = root.file_name().is_some_and(|n| {
        n.to_string_lossy()
            .starts_with(interflow_cli::deployment::ARCHIVE_PREFIX)
    });
    archived.then(|| {
        let s = i18n::current();
        i18n::render(
            s.err_retired_archive,
            &[("path", &root.display().to_string())],
        )
    })
}

/// Opens (and persists) the current deployment. The folder must be a
/// deployment (an `interflow.toml`); the error names the path in the
/// user's language.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub fn deployment_set_current(
    app: tauri::AppHandle,
    root: String,
) -> Result<DeploymentDto, String> {
    let root = expanded(&root);
    if let Some(err) = retired_open_error(&root) {
        return Err(err);
    }
    let deployment = crate::deployment::DeploymentDir::probe(&root).ok_or_else(|| {
        let s = i18n::current();
        i18n::render(
            s.err_not_deployment,
            &[("path", &root.display().to_string())],
        )
    })?;
    let mut prefs = crate::gui_prefs::load();
    prefs.current_deployment = Some(root.display().to_string());
    crate::gui_prefs::save(&prefs)?;
    if let Some(tray) = app.tray_by_id("main") {
        crate::tray::refresh(&app, &tray);
    }
    Ok(deployment.into())
}

/// Forgets this machine's copy of one deployment — the open/import
/// inverse the list never had: the folder is ARCHIVED (never deleted) as
/// `.retired-<name>-<timestamp>` beside itself by the shared core
/// (`interflow-cli deployment forget` drives the same function), so
/// regret is moving it back. When the copy is the OPEN scope, the close
/// is part of the same action — the tree's watcher stopped with its
/// in-flight cycle joined (the rename needs a handle-free tree on
/// Windows), remembered current cleared, tray refreshed. Failures are
/// TYPED verdicts carrying their prescriptions ([`ForgetErrorDto`]: a
/// locked tree names retry and the manual `.retired-` rename), never a
/// bare io error. Sealed imports, managed packs and running nodes are
/// untouched by construction (the core moves one folder).
/// ((internal design notes) §3a;
/// (internal design notes))
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub async fn deployment_forget(
    app: tauri::AppHandle,
    state: State<'_, SharedState>,
    root: String,
    allow_operator: bool,
) -> Result<DeploymentForgetDto, ForgetErrorDto> {
    let dto = forget_deployment(&state, &expanded(&root), allow_operator).await?;
    if let Some(tray) = app.tray_by_id("main") {
        crate::tray::refresh(&app, &tray);
    }
    Ok(dto)
}

/// The forget against the machine's own prefs (the load/save belong to
/// the running app; tests bring their own view through [`forget_in_world`]
/// and touch no real db).
async fn forget_deployment(
    state: &SharedState,
    root: &std::path::Path,
    allow_operator: bool,
) -> Result<DeploymentForgetDto, ForgetErrorDto> {
    let mut prefs = crate::gui_prefs::load();
    let (dto, prefs_dirty) = forget_in_world(state, root, allow_operator, &mut prefs).await?;
    if prefs_dirty {
        crate::gui_prefs::save(&prefs).map_err(other_error)?;
    }
    Ok(dto)
}

/// The forget's whole machine-local effect minus the tray refresh and the
/// prefs store (a Wry face and a config-dir db tests cannot hold): probe →
/// operator guard (the user's language) → the tree's watcher stopped with
/// its in-flight cycle JOINED (a Windows rename needs a handle-free tree;
/// an unquiesced watcher goes back into its slot with an honest error) →
/// the shared core's archive rename → the open scope's close riding the
/// same action. A rename failure leaves the remembered current standing
/// (the folder still probes as a deployment); only the watcher is
/// stopped, and a retry re-enters without one. The second return says
/// whether the prefs view changed (the caller persists it).
async fn forget_in_world(
    state: &SharedState,
    root: &std::path::Path,
    allow_operator: bool,
    prefs: &mut crate::gui_prefs::GuiPrefs,
) -> Result<(DeploymentForgetDto, bool), ForgetErrorDto> {
    let refused = |message: String| ForgetErrorDto {
        kind: ForgetErrorKindDto::Refused,
        message,
        retryable: false,
    };
    crate::deployment::DeploymentDir::probe(root)
        .ok_or_else(|| refused(tree_guard_error(root, |s| s.err_not_deployment)))?;
    // The operator guard, GUI-side and in the user's language: the dialog
    // flow passes the flag only after the escalated confirm. The core
    // enforces the same refusal for the CLI face — the explicit flag is
    // the only way through on either side.
    if !allow_operator
        && interflow_cli::deployment::role_of(root)
            == Some(interflow_cli::deployment::DeploymentRole::Operator)
    {
        return Err(refused(tree_guard_error(root, |s| s.err_operator_original)));
    }

    // The Windows-honest order: the tree's watcher — when the slot holds
    // one for THIS tree — is stopped and its in-flight cycle joined
    // BEFORE the rename. A mid-cycle watcher has the manifest and issuer
    // material open inside the tree, and Windows refuses to rename a
    // directory while any handle inside it exists; POSIX does not care,
    // which is exactly how the race lived green on macOS for a day. A
    // watcher observing another tree is left running untouched.
    let watcher = {
        let mut guard = state.lock().map_err(|_| other_error(lock_error()))?;
        match guard.hub_watch.take() {
            Some(w) if w.observes(root) => Some(w),
            untouched => {
                guard.hub_watch = untouched;
                None
            }
        }
    };
    if let Some(watcher) = watcher
        && let Err(watcher) = watcher.stop(crate::hub_watch::QUIESCE_BUDGET).await
    {
        // Restore-on-timeout: the slot stays the complete set of live
        // watchers, and the retry re-enters through the same stop.
        restore_watcher(state, watcher);
        return Err(ForgetErrorDto {
            kind: ForgetErrorKindDto::WatchQuiesce,
            message: watch_quiesce_error(),
            retryable: true,
        });
    }

    let report = interflow_cli::deployment::forget(&interflow_cli::deployment::DeploymentForget {
        path: root.to_path_buf(),
        allow_operator,
    })
    .map_err(|e| match &e {
        interflow_core::error::InterflowError::Held { source, .. } => {
            // The verdict-prescription pair, in the user's language; the
            // io chain stays English inside it (the diagnostic).
            let s = i18n::current();
            let err = source
                .as_ref()
                .map_or_else(|| e.to_string(), std::string::ToString::to_string);
            ForgetErrorDto {
                kind: ForgetErrorKindDto::TreeLocked,
                message: format!(
                    "{}\n\n{}",
                    i18n::render(
                        s.err_forget_tree_locked,
                        &[("path", &root.display().to_string()), ("err", &err)],
                    ),
                    s.err_forget_tree_locked_rx,
                ),
                retryable: true,
            }
        }
        e => ForgetErrorDto {
            kind: ForgetErrorKindDto::Other,
            message: e.to_string(),
            retryable: false,
        },
    })?;

    // Was this the open scope? The close rides the forget: no intermediate
    // state (the folder is already archived). A persistence failure in the
    // caller self-heals — the remembered path no longer probes as a
    // deployment, which is exactly what the deployment-gone startup notice
    // narrates.
    let mut was_current = false;
    if prefs.current_deployment.as_deref() == Some(root.display().to_string().as_str()) {
        was_current = true;
        prefs.current_deployment = None;
    }
    Ok((
        DeploymentForgetDto {
            name: report.name,
            archived_to: report.archived_to.display().to_string(),
            was_current,
        },
        was_current,
    ))
}

/// A guard refusal's localized message (probe / operator), parameterized
/// by the template — the refusal is not retryable, so the message IS the
/// whole error.
fn tree_guard_error(
    root: &std::path::Path,
    template: fn(&crate::i18n::Strings) -> &'static str,
) -> String {
    let s = i18n::current();
    i18n::render(template(s), &[("path", &root.display().to_string())])
}

/// The localized "did not quiet down" verdict for a watcher that outlived
/// its stop budget — the same honest sentence wherever a stop happens
/// (forget, watch-start's pre-empt, watch-stop): nothing was moved, the
/// watcher is back in its slot, try again.
fn watch_quiesce_error() -> String {
    let s = i18n::current();
    i18n::render(
        s.err_watch_quiesce,
        &[(
            "secs",
            &crate::hub_watch::QUIESCE_BUDGET.as_secs().to_string(),
        )],
    )
}

/// Puts an unquiesced watcher back into its slot — best-effort by
/// necessity: a poisoned lock means a panic already happened, and the
/// aborted task keeps dying on its own either way.
fn restore_watcher(state: &SharedState, watcher: crate::hub_watch::Watcher) {
    if let Ok(mut guard) = state.lock() {
        guard.hub_watch = Some(watcher);
    }
}

/// Lifts a plain error string into the forget's typed face (not
/// retryable — the caller already said all it can).
const fn other_error(message: String) -> ForgetErrorDto {
    ForgetErrorDto {
        kind: ForgetErrorKindDto::Other,
        message,
        retryable: false,
    }
}

/// The deployment-scoped composed read model — ONE round trip backing the
/// 总览/流/服务 views: declared state + change classification + (when
/// `include_hub`) the hub's fleet face + every local join. The hub dial is
/// opt-in so hub latency can never hold the local view hostage.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters must be injected by value
pub async fn fleet_overview(
    state: State<'_, SharedState>,
    manifest: String,
    issuer: String,
    out: String,
    include_hub: bool,
) -> Result<FleetDto, String> {
    let (manifest, issuer, out) = (expanded(&manifest), expanded(&issuer), expanded(&out));
    // The face record is the machine's memory of this dial — same slot the
    // watcher writes each cycle. Grabbed before any await, written after
    // the dial resolves; `deployment_list` reads it to name a
    // trust-mismatched copy stranded without dialing anything itself.
    let face_slot = state.lock().map_err(|_| lock_error())?.hub_face.clone();
    let deployment_root = manifest
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    // The dial's cause rides out — never `.ok()`-swallowed into a bare
    // None: the fleet banner's whole vocabulary depends on telling
    // never-configured / trust-mismatch / unreachable apart (2026-11-13).
    let hub = if include_hub {
        let outcome = interflow_cli::plan::hub_overview(&manifest, &issuer).await;
        if let Ok(observed) = &outcome {
            crate::hub_watch::record_face(
                &face_slot,
                &deployment_root,
                crate::hub_watch::HubFaceKind::of(observed),
            );
        }
        hub_observation_dto(outcome)?
    } else {
        HubObservationDto::NotRequested
    };

    // Local faces + bookkeeping classification (change_state never dials —
    // its fork closure answers the hub watermarks with None).
    let text =
        std::fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let summary = interflow_cli::manifest_edit::summarize(&text)
        .map_err(|e| interflow_cli::manifest_edit::error_chain(&e))?;
    let change_state = interflow_cli::plan::change_state(&manifest, &issuer, &out)
        .await
        .map_err(|e| e.to_string())?;

    let nodes = node_infos(&manager(&state)?);
    Ok(crate::fleet::compose(
        summary.into(),
        change_state.into(),
        hub,
        nodes,
    ))
}

/// The hub dial's verdict → the contract's vocabulary: every dial answer
/// maps cause-verbatim to its [`HubObservationDto`] variant; only local
/// failures (manifest unreadable) stay errors.
fn hub_observation_dto<T: Into<HubOverviewDto>>(
    outcome: interflow_core::error::Result<interflow_cli::plan::HubDialOutcome<T>>,
) -> Result<HubObservationDto, String> {
    use interflow_cli::plan::HubDialOutcome;
    match outcome {
        Ok(HubDialOutcome::NoEndpoint) => Ok(HubObservationDto::NotDeclared),
        Ok(HubDialOutcome::NeverConfigured) => Ok(HubObservationDto::NeverConfigured),
        Ok(HubDialOutcome::MaterialUnusable(_)) => Ok(HubObservationDto::MaterialUnusable),
        Ok(HubDialOutcome::TrustMismatch(_)) => Ok(HubObservationDto::TrustMismatch),
        Ok(HubDialOutcome::Unreachable(_)) => Ok(HubObservationDto::Unreachable),
        Ok(HubDialOutcome::Reached { value, .. }) => Ok(HubObservationDto::Reached {
            overview: value.into(),
        }),
        Err(e) => Err(e.to_string()),
    }
}

/// Starts the deployment's hub floor watcher — the background task that
/// holds one blocking watch on the hub's floor version and emits
/// `hub-floor` on every advance (the fleet read model's invalidation
/// signal; see `hub_watch`). Pre-empts any previous watcher THROUGH the
/// stop contract (abort + budgeted join, restore on timeout), so a
/// deployment switch never leaves the old hub's task running — and never
/// leaves an unaccounted cycle holding files open in a tree a later
/// forget might rename.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub async fn hub_floor_watch_start(
    state: State<'_, SharedState>,
    manifest: String,
    issuer: String,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let (manifest, issuer) = (expanded(&manifest), expanded(&issuer));
    let deployment_root = manifest
        .parent()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let previous = state.lock().map_err(|_| lock_error())?.hub_watch.take();
    if let Some(previous) = previous {
        // The Err arm carries the watcher back — restore it and refuse
        // the start (see forget's stop for the invariant); a retry
        // pre-empts what is left of the old task.
        if let Err(previous) = previous.stop(crate::hub_watch::QUIESCE_BUDGET).await {
            restore_watcher(&state, previous);
            return Err(watch_quiesce_error());
        }
    }
    let mut guard = state.lock().map_err(|_| lock_error())?;
    let face = guard.hub_face.clone();
    guard.hub_watch = Some(crate::hub_watch::Watcher::spawn(
        app,
        manifest,
        issuer,
        face,
        deployment_root,
    ));
    Ok(())
}

/// Stops the hub floor watcher (deployment close) through the stop
/// contract — abort + budgeted join, restore on timeout. Idempotent.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub async fn hub_floor_watch_stop(state: State<'_, SharedState>) -> Result<(), String> {
    let previous = state.lock().map_err(|_| lock_error())?.hub_watch.take();
    if let Some(previous) = previous
        && let Err(previous) = previous.stop(crate::hub_watch::QUIESCE_BUDGET).await
    {
        restore_watcher(&state, previous);
        return Err(watch_quiesce_error());
    }
    Ok(())
}

/// The 发布 button's single backend entry: save (when the editor hands
/// over text) → apply (the watermark-aware funnel; the policy-only fast
/// path when only rules/services/routes moved) → converge the local fleet
/// (policy-only: every local node hot-applies within a watcher period;
/// full render: every STALE local pack is swapped in place and running
/// nodes restart per their captured intent). Returns the classification
/// the status bar states plainly: what went hot, what restarted, what
/// needs a manual re-run.
#[tauri::command]
#[specta::specta]
#[allow(clippy::needless_pass_by_value)] // Tauri command parameters arrive by value
pub async fn deployment_publish(
    state: State<'_, SharedState>,
    manifest_text: Option<String>,
    manifest: String,
    issuer: String,
    out: String,
) -> Result<PublishResultDto, String> {
    let (manifest, issuer, out) = (expanded(&manifest), expanded(&issuer), expanded(&out));
    // 1. Auto-save escape hatch: the GUI's publish flow pre-saves through
    //    the changed-on-disk guard (deploy_write_text) and reaches this
    //    with no text; the parameter stays for callers that hand a document
    //    over wholesale, and saves unconditionally on their behalf.
    if let Some(text) = &manifest_text {
        interflow_cli::manifest_edit::save_manifest(&manifest, text, None)
            .map_err(|e| interflow_cli::manifest_edit::error_chain(&e))?;
    }

    // 2. The pre-apply classification (never minted, never dialed) decides
    //    the orchestration shape — the same fork the apply below executes.
    let kind = interflow_cli::plan::change_state(&manifest, &issuer, &out)
        .await
        .map_err(|e| e.to_string())?;

    // 3. Apply.
    let report = interflow_cli::plan::apply(
        &manifest,
        &issuer,
        &out,
        false,
        &interflow_cli::plan::BackupInitOptions::default(),
        false,
    )
    .await
    .map_err(|e| e.to_string())?;

    // 4. Converge the local fleet. The scope is the deployment the manifest
    //    belongs to — every managed node whose pack renders into this dist
    //    tree.
    let manager = manager(&state)?;
    let deployment = crate::deployment::DeploymentDir::containing(&manifest);
    let mut hot_nodes = Vec::new();
    let mut updated_nodes = Vec::new();
    let mut failed_updates = Vec::new();
    let mut owned: Vec<crate::contract::NodeInfo> = Vec::new();
    for info in node_infos(&manager) {
        let in_scope = deployment.as_ref().is_some_and(|d| {
            info.deployment
                .as_ref()
                .is_some_and(|n| n.root == d.root.display().to_string())
        });
        if in_scope {
            owned.push(info);
        }
    }

    match kind {
        interflow_cli::plan::ChangeState::PolicyEditsPending
        | interflow_cli::plan::ChangeState::WatermarksDiverged => {
            // Hot: nothing to touch — the watcher plane converges each node
            // within its own period (the re-publish rides the same lane).
            for info in &owned {
                hot_nodes.push(info.name.clone());
            }
        }
        interflow_cli::plan::ChangeState::NeverApplied
        | interflow_cli::plan::ChangeState::IdentityEditsPending
        | interflow_cli::plan::ChangeState::PackTreeStale => {
            // Packs were (re)rendered: swap every STALE local pack in place;
            // `update_pack` stops, swaps, and restores the start intent.
            let dist_packs = tauri::async_runtime::spawn_blocking({
                let out = out.clone();
                move || crate::deploy::list_packs(&out)
            })
            .await
            .map_err(|e| e.to_string())??;
            for info in owned {
                // Several dist packs can share an identity once rotate's
                // `-genN` staging directories accumulate beside the base
                // pack; converging on the FIRST match could pick a stale
                // staging and (pre-gate) silently downgrade the node. Take
                // the newest generation for the identity — convergence
                // moves forward only, like every install surface.
                let dist = dist_packs
                    .iter()
                    .filter(|pack| pack.principal == info.principal.clone().unwrap_or_default())
                    .max_by_key(|pack| pack.generation);
                let Some(dist) = dist else {
                    continue;
                };
                let node = manager
                    .snapshots()
                    .into_iter()
                    .find(|snap| snap.spec.id == info.id);
                // The node must still exist (a concurrent remove).
                if node.is_none() {
                    continue;
                }
                let on = manager.installed_stamp(&info.id).is_some_and(|stamp| {
                    stamp.generation == dist.generation && stamp.digest == dist.digest
                });
                if on {
                    // Already current (an earlier update landed): converged
                    // untouched.
                    hot_nodes.push(info.name.clone());
                    continue;
                }
                match manager.update_pack(&info.id, &dist.path).await {
                    Ok(_) => updated_nodes.push(info.name.clone()),
                    Err(e) => failed_updates.push(NodeUpdateFailureDto {
                        node: info.name.clone(),
                        error: e,
                    }),
                }
            }
        }
        interflow_cli::plan::ChangeState::Applied { .. } => {
            // The idempotent gate said no-op — nothing to converge.
        }
    }

    Ok(PublishResultDto {
        kind: match kind {
            interflow_cli::plan::ChangeState::PolicyEditsPending
            | interflow_cli::plan::ChangeState::WatermarksDiverged => PublishKindDto::PolicyOnly,
            interflow_cli::plan::ChangeState::Applied { .. } => PublishKindDto::NoOp,
            interflow_cli::plan::ChangeState::NeverApplied
            | interflow_cli::plan::ChangeState::IdentityEditsPending
            | interflow_cli::plan::ChangeState::PackTreeStale => PublishKindDto::FullRender,
        },
        apply: report.into(),
        hot_nodes,
        updated_nodes,
        failed_updates,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::expanded_existing;
    use crate::i18n;

    /// A hand-typed `~/…` path that does not exist must fail with the
    /// user's original input in the message (the 2026-09-18 papercut:
    /// `~` reached `Path::exists` as a literal). Pinned in English — the
    /// language is an argument, not the machine's gui.toml.
    #[test]
    fn expanded_existing_reports_missing_tilde_path_with_original_input() {
        let mut field = "~/interflow-packs/missing-pack".to_string();
        let err = expanded_existing(&mut field, i18n::EN.label_credential_pack_dir, &i18n::EN)
            .expect_err("missing pack must fail");
        assert!(
            err.contains("Credential Pack directory does not exist")
                && err.contains("~/interflow-packs/missing-pack"),
            "wrong message: {err}"
        );
    }

    /// A real directory passes; an already-absolute input stays
    /// byte-identical (normalization must not rewrite what Browse picked).
    #[test]
    fn expanded_existing_accepts_real_directory_unchanged() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut field = dir.path().display().to_string();
        expanded_existing(&mut field, i18n::EN.label_credential_pack_dir, &i18n::EN)
            .expect("existing directory passes");
        assert_eq!(field, dir.path().display().to_string());
    }

    /// The deployments default is the one-deployment-one-folder root: an
    /// absolute home-based path ending in `interflow-deployments` — the
    /// convention the CLI's CWD-relative defaults (`interflow.toml` /
    /// `issuer` / `dist`) already encode, and never a cloud-synced
    /// documents folder.
    #[test]
    fn defaults_root_is_absolute_home_based_folder() {
        let dto = super::deploy_defaults().expect("defaults never fail");
        let root = std::path::Path::new(&dto.root);
        assert!(root.is_absolute(), "not absolute: {}", dto.root);
        assert_eq!(
            root.file_name().and_then(|s| s.to_str()),
            Some("interflow-deployments"),
            "wrong root name: {}",
            dto.root
        );
    }

    /// Creation writes missing parent directories and lands the text; a
    /// second create at the same path is refused (the CLI setup semantic —
    /// overwriting is the editor Save path's job, with its `.bak`).
    #[test]
    fn create_manifest_creates_parents_then_refuses_existing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir
            .path()
            .join("nested")
            .join("deploy")
            .join("interflow.toml");
        let text = "# starter skeleton\n";
        super::deploy_create_manifest(path.display().to_string(), text.to_string())
            .expect("fresh path creates");
        assert_eq!(
            std::fs::read_to_string(&path).expect("created file reads back"),
            text
        );
        let err = super::deploy_create_manifest(path.display().to_string(), text.to_string())
            .expect_err("existing manifest must be refused");
        assert!(
            err.contains("interflow.toml"),
            "refusal names the path: {err}"
        );
    }

    /// A missing file is the read-failure class, not a syntax error: the
    /// message names the path in the UI language and never leaks the raw
    /// io errno string (English on every OS). Asserted locale-independently
    /// because `i18n::current()` reads this machine's gui.toml.
    #[test]
    fn read_text_names_missing_file_without_errno_noise() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("absent.toml");
        let err = super::deploy_read_text(missing.display().to_string())
            .expect_err("missing file must fail");
        assert!(err.contains("absent.toml"), "names the path: {err}");
        assert!(
            !err.contains("os error"),
            "no raw errno in the UI message: {err}"
        );
    }

    /// The wizard's kind split maps onto the CLI core correctly: both agent
    /// roles → one Agent kind (services vs mesh rules is one-pack-one-role,
    /// enforced downstream), and blank optionals are filtered to None so
    /// the core's defaults apply.
    #[test]
    fn issue_spec_splits_roles_and_filters_blanks() {
        use crate::contract::{
            IssueMeshEgressDto, IssueMeshIngressDto, IssueNodeKindDto, IssueNodeParams,
            IssueServiceSpecDto, MeshProtocolDto,
        };
        let expose = IssueNodeParams {
            kind: IssueNodeKindDto::AgentExpose,
            node: "desktop2".into(),
            manifest: "~/interflow.toml".into(),
            workspace: Some("  ".into()),
            services: vec![IssueServiceSpecDto {
                id: "asr".into(),
                address: "127.0.0.1:8080".into(),
            }],
            mesh_ingress: vec![IssueMeshIngressDto {
                name: "stale".into(),
                listen: "127.0.0.1:1".into(),
                protocol: MeshProtocolDto::Tcp,
                target_agent: "x".into(),
                remote_addr: "127.0.0.1:1".into(),
            }],
            mesh_egress: vec![],
            ingress_workspaces: vec![],
            hub_endpoint: Some(String::new()),
        };
        let spec = super::issue_spec(&expose);
        assert!(matches!(spec.kind, interflow_cli::plan::AddNodeKind::Agent));
        assert_eq!(spec.workspace, None, "blank workspace → core default");
        assert_eq!(spec.hub_endpoint, None);
        assert_eq!(spec.services.len(), 1);
        // A stray mesh row (e.g. left over from a mid-form kind switch)
        // must be dropped here — never signed into a mixed-role pack.
        assert!(
            spec.mesh_ingress.is_empty() && spec.mesh_egress.is_empty(),
            "the expose role carries no mesh rows"
        );

        let mesh = IssueNodeParams {
            kind: IssueNodeKindDto::AgentMesh,
            node: "home-win".into(),
            manifest: "~/interflow.toml".into(),
            workspace: Some("main".into()),
            services: vec![],
            mesh_ingress: vec![IssueMeshIngressDto {
                name: "ollama".into(),
                listen: "127.0.0.1:11434".into(),
                protocol: MeshProtocolDto::Udp,
                target_agent: "peer".into(),
                remote_addr: "127.0.0.1:11434".into(),
            }],
            mesh_egress: vec![IssueMeshEgressDto {
                name: "loop".into(),
                protocol: MeshProtocolDto::Tcp,
                target: None,
                target_cidr: Some("127.0.0.0/8".into()),
            }],
            ingress_workspaces: vec![],
            hub_endpoint: None,
        };
        let spec = super::issue_spec(&mesh);
        assert!(spec.services.is_empty());
        assert!(spec.mesh_ingress[0].udp, "Udp maps to the udp flag");
        assert_eq!(
            spec.mesh_egress[0].target_cidr.as_deref(),
            Some("127.0.0.0/8")
        );
        assert_eq!(spec.mesh_egress[0].target_addr, None);
        assert_eq!(spec.workspace.as_deref(), Some("main"));
    }

    // ---- deployment forget / roles / notices (2026-11-14 backlog) -------
    //
    // Command-level full-chain tests against the pure halves (explicit
    // roots and prefs views — the home-anchored store and the config-dir
    // db belong to the running app) with a REAL SharedState: the watcher
    // slot, the prefs view mutation and the rename all happen through the
    // production code paths.

    /// A real AppState with a quiet node manager — the forget/list paths
    /// touch the hub watcher slot and the log buffer, never the nodes.
    fn shared_state() -> crate::SharedState {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        // The manager needs the handle but stays quiet in these tests; the
        // runtime itself is leaked, not dropped — the forget tests are
        // async, and dropping a runtime from an async context panics. The
        // test process is short-lived; the idle threads die with it.
        let handle = rt.handle().clone();
        std::mem::forget(rt);
        let manager = crate::node::NodeManager::new(
            handle,
            |_, _| (),
            |_| (),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| (),
            |_, _| (),
        );
        std::sync::Mutex::new(crate::AppState {
            nodes: manager,
            logs: crate::tracing_capture::LogBuffer::new(),
            hub_watch: None,
            hub_face: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    fn seed_deployment(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("dist/packs/agent-desktop")).unwrap();
        std::fs::write(root.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        std::fs::write(
            root.join("dist/packs/agent-desktop/pack.toml"),
            "node = \"desktop\"\n",
        )
        .unwrap();
    }

    /// The full chain: the forgotten copy IS the open scope — the tree's
    /// watcher stopped and joined, archive rename, remembered current
    /// cleared, all in one action; the list that follows is empty and the
    /// startup notice narrates where the copy went.
    #[tokio::test]
    async fn forget_closes_the_open_scope_in_one_action() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let root = deployments.join("home-win");
        seed_deployment(&root);

        let mut prefs = crate::gui_prefs::GuiPrefs {
            current_deployment: Some(root.display().to_string()),
            ..Default::default()
        };
        let state = shared_state();
        // The watcher stand-in keeps the trust-mismatch loop's SHAPE: a
        // cycle that opens files inside the tree (the manifest read the
        // real cycle does), then sleeps — the exact holder home-win's
        // rename lost to. Forget must stop AND join it before renaming;
        // on POSIX the join is unobservable, but reaching the rename at
        // all means stop() returned Ok within budget.
        let tree = root.clone();
        let handle = tauri::async_runtime::spawn(async move {
            loop {
                let _ = std::fs::read_to_string(tree.join("interflow.toml"));
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });
        state.lock().unwrap().hub_watch = Some(crate::hub_watch::Watcher {
            deployment_root: root.display().to_string(),
            handle,
        });

        let (dto, prefs_dirty) = super::forget_in_world(&state, &root, false, &mut prefs)
            .await
            .expect("forget succeeds");
        assert!(dto.was_current, "the open scope closed with the copy");
        assert!(prefs_dirty, "the prefs view says it changed");
        assert_eq!(dto.name, "home-win");
        assert!(
            dto.archived_to.starts_with(
                deployments
                    .join(".retired-home-win-")
                    .display()
                    .to_string()
                    .as_str()
            ),
            "archived beside itself: {}",
            dto.archived_to
        );
        assert!(!root.exists());
        assert_eq!(
            prefs.current_deployment, None,
            "the remembered current is gone"
        );
        assert!(
            state.lock().unwrap().hub_watch.is_none(),
            "the watcher left its slot only by the confirmed stop"
        );
        assert!(
            super::deployment_rows(&state, &deployments).is_empty(),
            "the list no longer sees it"
        );
        let notices =
            super::startup_notices(&Ok(crate::gui_prefs::GuiPrefs::default()), &deployments);
        let retired = notices
            .iter()
            .find(|n| n.kind == crate::contract::StartupNoticeKindDto::DeploymentRetired)
            .expect("the retirement is narrated");
        assert_eq!(retired.detail.as_deref(), Some("home-win"));
        assert!(
            retired.id.starts_with(".retired-home-win-"),
            "dismissal keys on the archive's own name: {}",
            retired.id
        );
    }

    /// A watcher whose cycle outlives the quiesce budget (the stand-in
    /// never yields, so the abort cannot land mid-sleep) is honestly
    /// refused: nothing moves, the prefs stay, and the watcher goes BACK
    /// into its slot — the slot stays the complete set of live watchers,
    /// and a retry re-enters through the same stop. (Eats the full 5s
    /// budget by construction — the deadline IS the behavior under test.)
    #[tokio::test]
    async fn forget_reports_and_restores_when_the_watch_never_quiets() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let root = deployments.join("home-win");
        seed_deployment(&root);
        let mut prefs = crate::gui_prefs::GuiPrefs {
            current_deployment: Some(root.display().to_string()),
            ..Default::default()
        };
        let state = shared_state();
        // The start signal closes the abort-before-first-poll race: a task
        // aborted before it ever runs cancels instantly (and `stop` rightly
        // returns Ok — nothing was ever opened). The signal fires from
        // INSIDE the first poll, right before the non-yielding section, so
        // by the time forget runs, the abort genuinely cannot land.
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tauri::async_runtime::spawn(async move {
            let _ = started_tx.send(());
            // A future that never reaches an await: abort can only land
            // at one, so the task survives the whole budget.
            std::thread::sleep(std::time::Duration::from_secs(15));
        });
        started_rx
            .await
            .expect("the stand-in entered its non-yielding section");
        state.lock().unwrap().hub_watch = Some(crate::hub_watch::Watcher {
            deployment_root: root.display().to_string(),
            handle,
        });

        let err = super::forget_in_world(&state, &root, false, &mut prefs)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            crate::contract::ForgetErrorKindDto::WatchQuiesce,
            "{err:?}"
        );
        assert!(err.retryable, "the retry prescription applies");
        assert!(err.message.contains("quiet down"), "{}", err.message);
        assert!(root.exists(), "nothing was moved");
        assert_eq!(
            prefs.current_deployment.as_deref(),
            Some(root.display().to_string().as_str()),
            "the prefs view is untouched"
        );
        assert!(
            state.lock().unwrap().hub_watch.is_some(),
            "the unquiesced watcher went back into its slot"
        );
    }

    /// The live repro as a permanent regression, on the platform where it
    /// lives: a share-none handle inside the tree (the AV/sync shape)
    /// drives the rename through its retry ladder and out as the
    /// TreeLocked verdict — typed kind, retryable, cause + both
    /// prescriptions in the user's language, and never a bare "IO error".
    #[cfg(windows)]
    #[tokio::test]
    async fn forget_verdicts_a_locked_tree_with_prescriptions() {
        use std::os::windows::fs::OpenOptionsExt;
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("interflow-deployments/home-win");
        seed_deployment(&root);
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(root.join("interflow.toml"))
            .unwrap();

        let state = shared_state();
        let mut prefs = crate::gui_prefs::GuiPrefs::default();
        let err = super::forget_in_world(&state, &root, false, &mut prefs)
            .await
            .unwrap_err();
        assert_eq!(
            err.kind,
            crate::contract::ForgetErrorKindDto::TreeLocked,
            "{err:?}"
        );
        assert!(err.retryable, "retry is one of the two prescriptions");
        assert!(err.message.contains("held open"), "{}", err.message);
        assert!(
            err.message.contains(".retired-"),
            "the manual escape hatch is prescribed: {}",
            err.message
        );
        assert!(
            !err.message.starts_with("IO error"),
            "the bare io error must not survive: {}",
            err.message
        );
        assert!(root.exists(), "nothing moved while the tree was held");
    }

    /// The POSIX counterpart of the same scene: an open handle inside the
    /// tree does NOT block a directory rename — the platform difference
    /// that kept this race green on macOS, pinned as a documented fact
    /// next to its Windows face.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn forget_archives_despite_an_open_handle_on_posix() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("interflow-deployments/home-win");
        seed_deployment(&root);
        let _open = std::fs::File::open(root.join("interflow.toml")).unwrap();

        let state = shared_state();
        let mut prefs = crate::gui_prefs::GuiPrefs::default();
        let (dto, _) = super::forget_in_world(&state, &root, false, &mut prefs)
            .await
            .expect("an open handle never blocks a POSIX rename");
        assert!(!root.exists());
        assert!(!dto.was_current);
    }

    /// The guard speaks the user's language and moves nothing: an operator
    /// tree without the explicit flag is refused (typed Refused, NOT
    /// retryable — the Retry button must not lie on a guard); with the
    /// flag the same call succeeds.
    #[tokio::test]
    async fn forget_guard_refuses_operator_trees_in_the_users_language() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("interflow-deployments/promptcn");
        seed_deployment(&root);
        std::fs::create_dir_all(root.join("issuer")).unwrap();
        let cfg = interflow_identity::backup::BackupConfig {
            version: 2,
            recipient: "ifseal1-pk-test".to_owned(),
            backup_dir: root.join("issuer-backups"),
            retention: interflow_identity::backup::DEFAULT_RETENTION,
            initialized_at: "2026-11-14T00:00:00Z".to_owned(),
        };
        std::fs::write(
            root.join("issuer/backup.json"),
            serde_json::to_string(&cfg).unwrap(),
        )
        .unwrap();

        let state = shared_state();
        let mut prefs = crate::gui_prefs::GuiPrefs::default();
        let refused = super::forget_in_world(&state, &root, false, &mut prefs)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, crate::contract::ForgetErrorKindDto::Refused);
        assert!(!refused.retryable, "a guard refusal is not retryable");
        assert!(
            refused.message.contains("source original"),
            "localized guard: {}",
            refused.message
        );
        assert!(root.exists(), "nothing moved on refusal");

        super::forget_in_world(&state, &root, true, &mut prefs)
            .await
            .expect("the flag really forgets it");
        assert!(!root.exists());
    }

    /// The observation override (§3b): a recorded trust-mismatch strands
    /// the copy it was observed against — the OTHER folders keep their
    /// disk-floor roles, and the override costs no dial.
    #[test]
    fn list_strands_the_recorded_trust_mismatch() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let poisoned = deployments.join("home-win");
        let healthy = deployments.join("laptop");
        seed_deployment(&poisoned);
        seed_deployment(&healthy);

        let state = shared_state();
        *state.lock().unwrap().hub_face.lock().unwrap() = Some(crate::hub_watch::HubFaceRecord {
            deployment_root: poisoned.display().to_string(),
            kind: crate::hub_watch::HubFaceKind::TrustMismatch,
            at: std::time::Instant::now(),
        });

        let rows = super::deployment_rows(&state, &deployments);
        let by_name = |name: &str| {
            rows.iter()
                .find(|r| r.name == name)
                .unwrap_or_else(|| panic!("{name} missing from {rows:?}"))
        };
        assert_eq!(
            by_name("home-win").role,
            crate::contract::DeploymentRoleDto::Stranded,
            "the observed copy is named stranded"
        );
        assert_eq!(
            by_name("laptop").role,
            crate::contract::DeploymentRoleDto::Participant,
            "the unobserved copy keeps its disk-floor role"
        );
    }

    /// The Open door refuses retired archives by NAME (the manifest inside
    /// would pass the shape check) — and only ours: a foreign dot-folder
    /// is simply not a deployment.
    #[test]
    fn opening_a_retired_archive_is_refused_by_name() {
        let err = super::retired_open_error(std::path::Path::new(
            "/home/o/interflow-deployments/.retired-home-win-2026-11-14T153000",
        ))
        .expect("the archive is refused");
        assert!(err.contains("retired archive"), "{err}");
        assert!(
            super::retired_open_error(std::path::Path::new(
                "/home/o/interflow-deployments/home-win"
            ))
            .is_none()
        );
    }
}
