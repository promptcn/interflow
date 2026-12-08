//! `setup`, `plan validate`, `plan apply`, `rotate`, `revoke` — shared by
//! the `interflow-cli` binary and the GUI's deploy page.
//!
//! Every operation returns its human-readable output lines instead of
//! printing: the CLI prints them, the GUI streams them into the deploy pane.

/// The line sink the operations below write to (CLI prints them, the GUI
/// streams them).
macro_rules! pushln {
    ($lines:expr, $($arg:tt)*) => {
        $lines.push(format!($($arg)*))
    };
}

use crate::render;
use interflow_identity::issuance::IssuerStore;
use interflow_identity::issuance::StoreBinding;
use interflow_identity::issuance::{AppliedKind, AppliedState};
use interflow_identity::manifest::{Manifest, PublicTlsMode};
use interflow_identity::pack::publish::{self, BackupPolicy, Ownership};
use interflow_identity::pack::render::{
    AgentCredentialPack, HubCredentialPack, IngressCredentialPack,
};
use interflow_identity::pack::{IssuedPack, PackKind};
use interflow_identity::policy::{PolicyBundle, PolicyGenerations, RuntimePolicy};
use interflow_identity::revocation::{RevocationEntry, RevocationList, build_crl};
use interflow_identity::{
    PackStamp, PackTreeStale, pack_digest_of, pack_generation_of, probe_pack_format,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

mod derived;
pub mod narration;
pub mod stage;

/// Writes a PEM private key with owner-only permissions (the ephemeral
/// publish credential).
fn write_private_key_file(path: &Path, pem: &str) -> interflow_core::error::Result<()> {
    std::fs::write(path, pem).map_err(interflow_core::error::InterflowError::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .map_err(interflow_core::error::InterflowError::Io)?
            .permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(interflow_core::error::InterflowError::Io)?;
    }
    Ok(())
}

/// The identity/trust/dial face digest (mesh rules, services, routes
/// emptied — the strip rule lives in `interflow_identity::applied_digest`).
/// `plan apply` verifies it against the applied state: unchanged face +
/// moved policy content = the policy-only fast path (no re-render, no
/// re-sign). A recorded digest that disagrees is settled against the
/// declaration snapshot — never trusted or condemned on its own — see
/// [`verify_baseline`].
fn identity_face_digest(manifest: &Manifest) -> interflow_core::error::Result<String> {
    interflow_identity::identity_face_digest(manifest).map_err(crate::runtime::pack_error)
}

/// sha256 of the manifest's policy at `generation` (canonical bytes) — the
/// applied state's `policy_digest`, and what the gate compares the live
/// declaration's policy against (built at the SAME generation, so only
/// content differences surface).
fn policy_digest_at(manifest: &Manifest, generation: u64) -> interflow_core::error::Result<String> {
    Ok(format!(
        "sha256:{}",
        interflow_util::sha256_hex(
            &RuntimePolicy::from_manifest(manifest, generation)
                .to_bytes()
                .map_err(crate::runtime::pack_error)?
        )
    ))
}

/// The first hub's endpoint — the control-plane dial target for the policy
/// floor query and the publish (empty when the manifest declares no hub;
/// every control-plane call degrades to local watermarks / manual
/// distribution).
pub(crate) fn manifest_hub_endpoint(manifest: &Manifest) -> String {
    if let Some(hub) = manifest.mesh.hub.values().next() {
        return hub.endpoint.clone();
    }
    // Expose-only deployment: the ingress's control endpoint carries the
    // same policy face (serving to agents, publication to the operator —
    // the 2026-10-10 wiring). Loopback by default: unreachable from
    // another machine degrades to guided manual distribution, same as a
    // mesh hub behind an unreachable address.
    manifest
        .ingress
        .values()
        .next()
        .map(|ingress| ingress.control_listen.clone())
        .unwrap_or_default()
}

/// The policy-only fast path: the identity face is verified unchanged,
/// only policy content moved. Signs the next policy generation, writes the
/// bundle for manual distribution, and publishes to the mesh hub when it
/// is reachable (the hub cascades to online agents; offline agents catch
/// up on reconnect). No pack is re-rendered and no identity is re-signed —
/// the whole point of the policy-identity separation. The derived tree
/// (units, nginx fragments, `install.sh`) is not identity material and is
/// converged by the caller before this runs, on every fork alike.
///
/// The recorded baseline is the live declaration's face digest (not
/// `prev`'s digest carried forward): the gate proved the face unchanged,
/// so the freshly computed digest describes the same face and a stale
/// cache heals here as a matter of course.
async fn apply_policy_only(
    issuer: &IssuerStore,
    manifest: &Manifest,
    manifest_text: &str,
    prev: &AppliedState,
    out_root: &Path,
    pre_queried_hub: Option<interflow_mesh::hub::policy::PolicyFloorQuery>,
    lines: &mut Vec<String>,
) -> interflow_core::error::Result<u64> {
    let bundle_dir = out_root.join("policy");
    let endpoint = manifest_hub_endpoint(manifest);
    // Mint above every observable watermark: local bookkeeping, the dist
    // artifacts, and — queried BEFORE signing — the running hub's floors
    // (the realm document's and every workspace's). The 409-retry below
    // stays as the race backstop. `pre_queried_hub` reuses the gate's dial.
    let (floor, hub) = policy_mint_floor(
        issuer,
        out_root,
        &endpoint,
        &manifest.realm.id,
        pre_queried_hub,
        lines,
    )
    .await;
    let mut generation = floor + 1;
    let (artifacts, legacy_artifacts) = artifact_policy_digests(out_root);
    let signer = issuer.policy_signer().map_err(crate::runtime::pack_error)?;

    let mut published = false;
    let mut recorded = generation;
    for attempt in 0..2 {
        let generations = scoped_policy_generations(
            manifest,
            &artifacts,
            legacy_artifacts,
            hub.as_ref(),
            generation,
        )?;
        recorded = generations.realm;
        let policies = PolicyBundle::signed(manifest, &generations, &signer)
            .map_err(crate::runtime::pack_error)?;
        policies
            .realm
            .save_at(&bundle_dir)
            .map_err(crate::runtime::pack_error)?;
        for (workspace, slice) in &policies.slices {
            slice
                .save_at(&bundle_dir.join("workspaces").join(workspace))
                .map_err(crate::runtime::pack_error)?;
        }
        pushln!(
            lines,
            "{}",
            narration::policy_only_signed(generations.realm)
        );

        // Slices first, the realm document last: a crash in between leaves
        // the hub admitting *less* than the policy allows, never more.
        let mut conflict = None;
        let mut stop = false;
        for (workspace, slice) in &policies.slices {
            let scope_generation = generations.generation_for(workspace);
            if !scope_needs_publish(&artifacts, hub.as_ref(), workspace, scope_generation) {
                continue;
            }
            let (bytes, signature) = slice
                .policy
                .signed(&signer)
                .map_err(crate::runtime::pack_error)?;
            match publish_with_ephemeral_credential(
                issuer,
                &manifest.realm.id,
                &endpoint,
                &bytes,
                &signature,
                workspace,
                lines,
            )
            .await
            {
                PublishResult::Published(_) => {}
                PublishResult::Conflict(hub_floor) => {
                    conflict = Some(hub_floor);
                    break;
                }
                PublishResult::Unreachable | PublishResult::Rejected => {
                    stop = true;
                    break;
                }
            }
        }
        if let Some(hub_floor) = conflict {
            if attempt == 0 {
                pushln!(
                    lines,
                    "  hub floor is generation {hub_floor} (advanced since the pre-flight query) \
                     — re-signing at {} and retrying",
                    hub_floor + 1
                );
                generation = hub_floor + 1;
                continue;
            }
            break;
        }
        if stop {
            break;
        }
        if !scope_needs_publish(&artifacts, hub.as_ref(), "", generations.realm) {
            // Every artifact (the realm document included) already matches
            // what the hub serves — the re-publish was a no-op.
            published = true;
            break;
        }
        let (bytes, signature) = policies
            .realm
            .policy
            .signed(&signer)
            .map_err(crate::runtime::pack_error)?;
        match publish_with_ephemeral_credential(
            issuer,
            &manifest.realm.id,
            &endpoint,
            &bytes,
            &signature,
            "",
            lines,
        )
        .await
        {
            PublishResult::Published(accepted) => {
                recorded = accepted;
                published = true;
                break;
            }
            PublishResult::Conflict(hub_floor) if attempt == 0 => {
                generation = hub_floor + 1;
            }
            PublishResult::Conflict(_) | PublishResult::Unreachable | PublishResult::Rejected => {
                break;
            }
        }
    }
    if !published {
        pushln!(lines, "{}", narration::manual_distribution(&bundle_dir));
    }

    issuer
        .record_applied(
            &AppliedState {
                stripped_manifest_digest: identity_face_digest(manifest)?,
                policy_generation: recorded,
                policy_digest: policy_digest_at(manifest, recorded)?,
                packs: prev.packs.clone(),
            },
            Some(manifest_text),
            AppliedKind::PolicyOnly,
        )
        .map_err(crate::runtime::pack_error)?;
    Ok(recorded)
}

/// The per-scope generations for the next signed bundle. A scope whose
/// content matches the highest-generation artifact and whose hub floor does
/// not lead it keeps its artifact generation — an edit in workspace A never
/// re-signs workspace B's slice. Whenever any slice mints a new generation,
/// the realm document is minted too, preserving "the recorded generation is
/// the global maximum" (the realm document carries every workspace's rows,
/// so a content change normally moves it anyway).
fn scoped_policy_generations(
    manifest: &Manifest,
    artifacts: &BTreeMap<String, (u64, String)>,
    legacy_artifacts: bool,
    hub: Option<&interflow_mesh::hub::policy::PolicyFloorQuery>,
    minted: u64,
) -> interflow_core::error::Result<PolicyGenerations> {
    // A pre-epoch document cannot be attributed to a scope, so every scope
    // mints above the global floor — the epoch-4 transition, once.
    if legacy_artifacts {
        return Ok(PolicyGenerations {
            realm: minted,
            workspaces: manifest
                .workspace
                .keys()
                .map(|workspace| (workspace.clone(), minted))
                .collect(),
        });
    }
    let realm_digest = RuntimePolicy::from_manifest(manifest, 0)
        .content_digest()
        .map_err(crate::runtime::pack_error)?;
    let mut any_slice_new = false;
    let mut workspaces = BTreeMap::new();
    for workspace in manifest.workspace.keys() {
        let live = RuntimePolicy::from_manifest_slice(manifest, workspace, 0)
            .content_digest()
            .map_err(crate::runtime::pack_error)?;
        let artifact = artifacts.get(workspace);
        let content_changed = artifact.is_none_or(|(_, digest)| digest != &live);
        let hub_floor = hub
            .and_then(|hub| hub.workspaces.get(workspace))
            .map_or(0, |floor| floor.floor);
        let floored = artifact.is_none_or(|(generation, _)| hub_floor > *generation);
        let generation = if content_changed || floored {
            any_slice_new = true;
            minted
        } else {
            artifact.map_or(minted, |(generation, _)| *generation)
        };
        workspaces.insert(workspace.clone(), generation);
    }
    let realm_artifact = artifacts.get("");
    let realm_content_changed = realm_artifact.is_none_or(|(_, digest)| digest != &realm_digest);
    let realm_hub_floor = hub.map_or(0, |hub| hub.floor);
    let realm_floored = realm_artifact.is_none_or(|(generation, _)| realm_hub_floor > *generation);
    let realm = if realm_content_changed || realm_floored || any_slice_new {
        minted
    } else {
        realm_artifact.map_or(minted, |(generation, _)| *generation)
    };
    Ok(PolicyGenerations { realm, workspaces })
}

/// Whether one scope must be republished: its bytes/generation are new, or
/// the hub is serving something else for it.
fn scope_needs_publish(
    artifacts: &BTreeMap<String, (u64, String)>,
    hub: Option<&interflow_mesh::hub::policy::PolicyFloorQuery>,
    scope: &str,
    generation: u64,
) -> bool {
    if artifacts.get(scope).map(|(artifact, _)| *artifact) != Some(generation) {
        return true;
    }
    hub_scope_serving(hub, scope).is_some_and(|serving| serving != generation)
}

fn hub_scope_serving(
    hub: Option<&interflow_mesh::hub::policy::PolicyFloorQuery>,
    scope: &str,
) -> Option<u64> {
    let hub = hub?;
    if scope.is_empty() {
        hub.serving
    } else {
        hub.workspaces.get(scope).and_then(|floor| floor.serving)
    }
}

/// How one publication attempt landed.
enum PublishResult {
    /// The hub accepted; it now serves this generation.
    Published(u64),
    /// Rejected as a rollback; carries the hub's current floor.
    Conflict(u64),
    /// The hub refused the bundle outright (bad signature, wrong principal
    /// class, …) — distinct from unreachable: retrying the same bytes
    /// cannot succeed. The refusal's reason is narrated into `lines` where
    /// the wire outcome is mapped; the apply loops only need the stop
    /// signal.
    Rejected,
    /// The hub could not be reached (degrade to manual distribution).
    Unreachable,
}

/// A short-lived control credential (realm-anchored hub member principal)
/// materialized into a private temp dir — one minting serves the whole
/// apply round (the hub floor query and the publish), the Drop cleans up.
pub(crate) struct ControlCredential {
    dir: std::path::PathBuf,
    ca: std::path::PathBuf,
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
}

impl ControlCredential {
    pub(crate) fn mint(issuer: &IssuerStore, realm: &str) -> interflow_core::error::Result<Self> {
        let ttl = interflow_identity::issuance::LeafTtl::new(time::Duration::hours(1));
        let material = issuer
            .issue_hub_member_with_ttl(realm, "plan-apply", ttl)
            .map_err(crate::runtime::pack_error)?;
        let dir = std::env::temp_dir().join(format!(
            "interflow-policy-publish-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let (ca, cert, key) = (
            dir.join("ca.crt"),
            dir.join("client.crt"),
            dir.join("client.key"),
        );
        std::fs::write(
            &ca,
            issuer
                .realm_issuer()
                .map_err(crate::runtime::pack_error)?
                .cert_pem(),
        )
        .map_err(interflow_core::error::InterflowError::Io)?;
        std::fs::write(&cert, &material.chain_pem)
            .map_err(interflow_core::error::InterflowError::Io)?;
        write_private_key_file(&key, &material.key_pem)?;
        Ok(Self { dir, ca, cert, key })
    }

    /// Runs one control-plane call with this credential's material — a
    /// plain await on the caller's runtime. The 2026-11-13 rebuild removed
    /// the dedicated thread + private current-thread runtime this method
    /// used to spin up per call: that runtime's Drop joins its blocking
    /// threads indefinitely, so one wedged post-sleep resolver tenant
    /// wedged the worker forever, and the caller's unbounded join consumed
    /// one GUI thread per click
    ///. Every
    /// caller now sits on a long-lived multi-thread runtime (CLI async
    /// main, GUI tauri async runtime) where the mesh layer's own dial
    /// budgets are the wall that holds.
    pub(crate) async fn call<T, F, Fut>(
        &self,
        endpoint: &str,
        f: F,
    ) -> interflow_core::error::Result<T>
    where
        F: FnOnce(String, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) -> Fut,
        Fut: std::future::Future<Output = interflow_core::error::Result<T>>,
    {
        let moved = (
            endpoint.to_owned(),
            self.ca.clone(),
            self.cert.clone(),
            self.key.clone(),
        );
        f(moved.0, moved.1, moved.2, moved.3).await
    }
}

impl Drop for ControlCredential {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Queries the running hub's policy watermarks — the anti-rollback floor
/// (including absorbed remote-node watermarks) AND the generation it
/// actually serves (the no-op gate's split detector). `None` = unreachable
/// (the caller degrades to local watermarks only).
async fn hub_watermarks_with_ephemeral_credential(
    issuer: &IssuerStore,
    realm: &str,
    endpoint: &str,
) -> Option<interflow_mesh::hub::policy::PolicyFloorQuery> {
    if endpoint.is_empty() {
        return None;
    }
    let cred = ControlCredential::mint(issuer, realm).ok()?;
    // Entry/completion seam, same discipline as `with_hub_control_credential`.
    use tracing::Instrument as _;
    let span = tracing::debug_span!("hub_control_call", op = "floor-query", endpoint);
    let started = std::time::Instant::now();
    let call = cred
        .call(endpoint, |ep, ca, cert, key| async move {
            interflow_mesh::hub::policy::query_policy_floor(&ep, &ca, &cert, &key).await
        })
        .instrument(span)
        .await;
    tracing::debug!(
        op = "floor-query",
        endpoint,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "hub control call finished"
    );
    match call {
        Ok(watermarks) => Some(watermarks),
        Err(e) => {
            tracing::debug!("hub policy watermark query failed: {e}");
            None
        }
    }
}

/// Publishes with a freshly minted control credential; maps the wire
/// outcome onto [`PublishResult`] and narrates into `lines`.
async fn publish_with_ephemeral_credential(
    issuer: &IssuerStore,
    realm: &str,
    endpoint: &str,
    bytes: &[u8],
    signature: &[u8],
    workspace: &str,
    lines: &mut Vec<String>,
) -> PublishResult {
    if endpoint.is_empty() {
        return PublishResult::Unreachable;
    }
    // Entry/completion seam, same discipline as `with_hub_control_credential`.
    use tracing::Instrument as _;
    let span = tracing::debug_span!("hub_control_call", op = "policy-publish", endpoint);
    let started = std::time::Instant::now();
    let outcome = async {
        let cred = ControlCredential::mint(issuer, realm)?;
        let payload = bytes.to_vec();
        let proof = signature.to_vec();
        let workspace = workspace.to_owned();
        cred.call(endpoint, move |ep, ca, cert, key| {
            let bytes = payload;
            let signature = proof;
            async move {
                interflow_mesh::hub::policy::publish_policy_scoped(
                    &ep, &ca, &cert, &key, &bytes, &signature, &workspace,
                )
                .await
            }
        })
        .await
    }
    .instrument(span)
    .await;
    tracing::debug!(
        op = "policy-publish",
        endpoint,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "hub control call finished"
    );
    match outcome {
        Ok(interflow_mesh::hub::policy::PublishOutcome::Published { generation }) => {
            pushln!(
                lines,
                "{}",
                narration::published_to_hub(endpoint, generation)
            );
            PublishResult::Published(generation)
        }
        Ok(interflow_mesh::hub::policy::PublishOutcome::RollbackConflict {
            current_generation,
        }) => PublishResult::Conflict(current_generation),
        Ok(interflow_mesh::hub::policy::PublishOutcome::Rejected { status, detail }) => {
            pushln!(
                lines,
                "  hub {endpoint} REFUSED the bundle (HTTP {status}: {detail}) — check the \
                 hub's trust anchor / control principal; falling back to manual distribution"
            );
            PublishResult::Rejected
        }
        Err(e) => {
            pushln!(
                lines,
                "  hub {endpoint} unreachable ({e}) — falling back to manual distribution"
            );
            PublishResult::Unreachable
        }
    }
}

/// Reads the issuer store's current CRL files (`<issuer>/<stem>.crl.pem`,
/// the naming `revoke` writes) — the material the CRL push lane
/// distributes. Empty when no revocation was ever recorded.
fn issuer_crl_material(issuer_dir: &Path) -> std::collections::BTreeMap<String, String> {
    let mut crls = std::collections::BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(issuer_dir) else {
        return crls;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(stem) = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(".crl.pem"))
        else {
            continue;
        };
        if let Ok(pem) = std::fs::read_to_string(entry.path()) {
            crls.insert(stem.to_owned(), pem);
        }
    }
    crls
}

/// Pushes the issuer's current CRLs to the hub's `PUT /crls` — the
/// revocation lane's emergency leg. The hub hot-swaps its verification
/// plane onto the pushed set: revoked credentials are rejected on new
/// connections within seconds (no restart) and any live session holding
/// one is evicted. Best-effort with honest narration, exactly like the
/// policy publish.
async fn publish_crls_with_ephemeral_credential(
    issuer: &IssuerStore,
    realm: &str,
    endpoint: &str,
    crls: &std::collections::BTreeMap<String, String>,
    lines: &mut Vec<String>,
) {
    use interflow_mesh::hub::crl::PublishCrlsOutcome;
    if endpoint.is_empty() {
        pushln!(
            lines,
            "  this manifest names no hub endpoint — CRL push skipped; the hub picks the \
             revocation up at its next pack install"
        );
        return;
    }
    // Entry/completion seam, same discipline as `with_hub_control_credential`.
    use tracing::Instrument as _;
    let span = tracing::debug_span!("hub_control_call", op = "crl-publish", endpoint);
    let started = std::time::Instant::now();
    let outcome = async {
        let cred = ControlCredential::mint(issuer, realm)?;
        let payload = crls.clone();
        cred.call(endpoint, move |ep, ca, cert, key| {
            let crls = payload;
            async move {
                interflow_mesh::hub::crl::publish_crls(&ep, &ca, &cert, &key, &crls).await
            }
        })
        .await
    }
    .instrument(span)
    .await;
    tracing::debug!(
        op = "crl-publish",
        endpoint,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "hub control call finished"
    );
    let numbers = |map: &std::collections::BTreeMap<String, u64>| {
        map.iter()
            .map(|(stem, n)| format!("{stem}→{n}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    match outcome {
        Ok(PublishCrlsOutcome::Applied {
            numbers: map,
            evicted,
        }) => {
            pushln!(
                lines,
                "  pushed CRLs to hub {endpoint} ({}) — the hub rejects the revoked \
                 credentials on new connections now, no restart",
                numbers(&map)
            );
            if !evicted.is_empty() {
                pushln!(
                    lines,
                    "  evicted live session(s) holding revoked credentials: {}",
                    evicted.join(", ")
                );
            }
        }
        Ok(PublishCrlsOutcome::RollbackConflict { current }) => {
            pushln!(
                lines,
                "  hub {endpoint} REFUSED the CRLs as a rollback (its counters: {}) — the \
                 issuer store sits BEHIND the hub; investigate before re-recording",
                numbers(&current)
            );
        }
        Ok(PublishCrlsOutcome::Rejected {
            status: 404,
            detail,
        }) => {
            pushln!(
                lines,
                "  hub {endpoint} has no CRL face (HTTP 404: {detail}) — an older hub \
                 build; enforce via node install + restart, and upgrade the hub to close \
                 the gap"
            );
        }
        Ok(PublishCrlsOutcome::Rejected { status, detail }) => {
            pushln!(
                lines,
                "  hub {endpoint} REFUSED the CRLs (HTTP {status}: {detail}) — check the \
                 hub's trust anchor / control principal"
            );
        }
        Err(e) => {
            pushln!(
                lines,
                "  hub {endpoint} unreachable ({e}) — the revocation is NOT enforced at \
                 the hub yet; re-run revoke with --manifest (or plan apply) once reachable"
            );
        }
    }
}

/// The `generation` field of one policy.toml, tolerant of anything else in
/// the file (a probe, not a parse — corrupt/missing artifacts simply do not
/// contribute to the floor).
#[derive(serde::Deserialize)]
struct GenerationProbe {
    generation: u64,
}

fn policy_toml_generation(path: &std::path::Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    toml::from_str::<GenerationProbe>(&text)
        .ok()
        .map(|probe| probe.generation)
}

/// The highest policy generation observable in the dist tree — the mint
/// floor's local half. Every artifact is something this operator lineage
/// has already signed and distributed, so minting below any of them
/// manufactures a rollback (2026-10-06 generation-reset fix):
///
/// - `policy/policy.toml` — the last signed update bundle;
/// - `packs/*/policy/policy.toml` — the packs' embedded snapshots;
/// - `packs/*/state/policy/policy.toml` — the node-local channel mirrors,
///   the surviving watermark of record when the issuer store's own
///   bookkeeping has been reset underneath a live fleet.
fn dist_policy_floor(out_root: &Path) -> u64 {
    let mut floor =
        policy_toml_generation(&out_root.join("policy").join("policy.toml")).unwrap_or(0);
    floor = floor.max(workspace_dir_floor(
        &out_root.join("policy").join("workspaces"),
    ));
    let packs = out_root.join("packs");
    if let Ok(entries) = std::fs::read_dir(&packs) {
        for entry in entries.flatten() {
            let pack_dir = entry.path();
            floor = floor
                .max(
                    policy_toml_generation(&pack_dir.join("policy").join("policy.toml"))
                        .unwrap_or(0),
                )
                .max(
                    policy_toml_generation(
                        &pack_dir.join("state").join("policy").join("policy.toml"),
                    )
                    .unwrap_or(0),
                )
                .max(workspace_dir_floor(
                    &pack_dir.join("policy").join("workspaces"),
                ))
                .max(workspace_dir_floor(
                    &pack_dir.join("state").join("policy").join("workspaces"),
                ));
        }
    }
    floor
}

/// The highest generation among `<root>/<workspace>/policy.toml` documents
/// (a slice mirror directory).
fn workspace_dir_floor(root: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| policy_toml_generation(&entry.path().join("policy.toml")).unwrap_or(0))
        .max()
        .unwrap_or(0)
}

/// The next generation for one node's pack: above the base AND every
/// staging sibling of the same node (a rotate staging at generation N is a
/// node state the new base must supersede). Per pack, not realm-wide —
/// pack generations are independent lineages.
fn next_pack_generation(packs_root: &Path, kind: &str, node: &str) -> u64 {
    let base = interflow_identity::pack_generation_of(&packs_root.join(format!("{kind}-{node}")))
        .unwrap_or(0);
    let prefix = format!("{kind}-{node}-gen");
    let mut floor = base;
    if let Ok(entries) = std::fs::read_dir(packs_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(suffix) = name.strip_prefix(&prefix) else {
                continue;
            };
            if let Ok(generation) = suffix.parse::<u64>() {
                floor = floor.max(generation);
            }
        }
    }
    floor + 1
}

/// Every signed policy document currently on disk, keyed by its scope
/// (`""` = the realm document), as `(generation, content_digest)`. Only
/// epoch-4 documents parse; older artifacts are simply absent, which makes
/// their scope look changed — exactly what the epoch-4 re-render wants.
fn artifact_policy_digests(out_root: &Path) -> (BTreeMap<String, (u64, String)>, bool) {
    let mut map = BTreeMap::new();
    let mut legacy = false;
    record_policy_doc(
        &out_root.join("policy").join("policy.toml"),
        &mut map,
        &mut legacy,
    );
    record_workspace_docs(
        &out_root.join("policy").join("workspaces"),
        &mut map,
        &mut legacy,
    );
    let packs = out_root.join("packs");
    if let Ok(entries) = std::fs::read_dir(&packs) {
        for entry in entries.flatten() {
            let pack_dir = entry.path();
            record_policy_doc(
                &pack_dir.join("policy").join("policy.toml"),
                &mut map,
                &mut legacy,
            );
            record_policy_doc(
                &pack_dir.join("state").join("policy").join("policy.toml"),
                &mut map,
                &mut legacy,
            );
            record_workspace_docs(
                &pack_dir.join("policy").join("workspaces"),
                &mut map,
                &mut legacy,
            );
            record_workspace_docs(
                &pack_dir.join("state").join("policy").join("workspaces"),
                &mut map,
                &mut legacy,
            );
        }
    }
    (map, legacy)
}

fn record_policy_doc(path: &Path, map: &mut BTreeMap<String, (u64, String)>, legacy: &mut bool) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let Ok(policy) = RuntimePolicy::parse(&bytes) else {
        // A pre-epoch document carries a generation this operator lineage
        // already distributed but cannot be attributed to a slice scope.
        // Treat it as a realm-wide floor that forces every scope to mint
        // above it (the epoch-4 transition path).
        if policy_toml_generation(path).is_some() {
            *legacy = true;
        }
        return;
    };
    let Ok(digest) = policy.content_digest() else {
        return;
    };
    let entry = map
        .entry(policy.workspace)
        .or_insert_with(|| (0, digest.clone()));
    if policy.generation >= entry.0 {
        *entry = (policy.generation, digest);
    }
}

fn record_workspace_docs(
    root: &Path,
    map: &mut BTreeMap<String, (u64, String)>,
    legacy: &mut bool,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        record_policy_doc(&entry.path().join("policy.toml"), map, legacy);
    }
}

/// The floor the next minted generation must clear: the maximum of every
/// observable watermark — the issuer store's bookkeeping, the dist tree's
/// signed artifacts, and (when reachable) the running hub's anti-rollback
/// floor. `pre_queried_hub` lets a caller that already dialed the hub this
/// round (the no-op gate) reuse its answer instead of dialing again.
/// Returns `(floor, hub_watermarks)`; the hub half is `None` when the hub
/// was unreachable (the caller narrates, minting proceeds on local
/// watermarks — a publish 409 remains the race backstop).
async fn policy_mint_floor(
    issuer: &IssuerStore,
    out_root: &Path,
    endpoint: &str,
    realm: &str,
    pre_queried_hub: Option<interflow_mesh::hub::policy::PolicyFloorQuery>,
    lines: &mut Vec<String>,
) -> (u64, Option<interflow_mesh::hub::policy::PolicyFloorQuery>) {
    let bookkeeping = issuer
        .applied_state()
        .map_err(crate::runtime::pack_error)
        .ok()
        .flatten()
        .map_or(0, |state| state.policy_generation);
    let dist_floor = dist_policy_floor(out_root);
    let hub = match pre_queried_hub {
        Some(pre) => Some(pre),
        None => hub_watermarks_with_ephemeral_credential(issuer, realm, endpoint).await,
    };
    let hub_workspace_floor = hub.as_ref().map_or(0, |w| {
        w.workspaces
            .values()
            .map(|workspace| workspace.floor)
            .max()
            .unwrap_or(0)
    });
    let floor = bookkeeping
        .max(dist_floor)
        .max(hub.as_ref().map_or(0, |w| w.floor))
        .max(hub_workspace_floor);
    if floor > 0 {
        pushln!(
            lines,
            "  policy generation continues above the highest observed watermark {floor} \
             (issuer bookkeeping {bookkeeping}, dist artifacts {dist_floor}, hub floor {}, \
             hub workspace floor {hub_workspace_floor}, hub serving {})",
            hub.as_ref()
                .map_or_else(|| "unreachable".to_string(), |w| w.floor.to_string()),
            hub.as_ref().map_or_else(
                || "unreachable".to_string(),
                |w| w
                    .serving
                    .map_or_else(|| "not reported".to_string(), |s| s.to_string())
            )
        );
    }
    (floor, hub)
}

/// The no-op gate's full watermark picture — every dimension a digest match
/// must be cross-checked against before "nothing to do" is true.
///
/// A struct on purpose (the 2026-10-07 blind spot came from a bare
/// parameter list that grew to three of four dimensions: three equal
/// numbers masked the fourth — the hub's actual serving generation):
/// adding a dimension without comparing it is now a structural decision,
/// not a discipline matter.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyWatermarks {
    /// The issuer store's bookkeeping generation.
    bookkeeping: u64,
    /// The highest policy generation in the dist tree's signed artifacts.
    dist: u64,
    /// The running hub's answer, when reachable: its anti-rollback floor
    /// (including absorbed remote-node watermarks) and the generation it
    /// actually serves (`serving` may be `None` on an older hub).
    hub: Option<interflow_mesh::hub::policy::PolicyFloorQuery>,
}

/// Why a digest match is NOT a no-op — every divergence shape has a name
/// and its own narration (the re-publish line names what it reconciles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Divergence {
    /// Dist artifacts sit above the bookkeeping: a split the ledger can no
    /// longer see — a node state mirror is the surviving watermark of
    /// record.
    DistAboveBookkeeping { dist: u64, bookkeeping: u64 },
    /// The hub floor moved past the bookkeeping: another operator
    /// published from a different machine.
    HubFloorAhead { floor: u64, bookkeeping: u64 },
    /// The hub floor fell behind the bookkeeping: a hub reinstalled from
    /// an older pack, before any agent re-reported its watermark.
    HubFloorBehind { floor: u64, bookkeeping: u64 },
    /// The hub is SERVING below the bookkeeping while its floor agrees —
    /// the lineage-loss shape (reinstall + watermark absorption: the
    /// absorbed floor masks the lost serving lineage). Three equal numbers
    /// used to hide this fourth one.
    HubServingBehind { serving: u64, bookkeeping: u64 },
}

impl Divergence {
    fn narrate(&self) -> String {
        match *self {
            Self::DistAboveBookkeeping { dist, bookkeeping } => format!(
                "dist artifacts {dist} sit above the issuer bookkeeping {bookkeeping} (a node \
                 state mirror is the surviving watermark of record)"
            ),
            Self::HubFloorAhead { floor, bookkeeping } => format!(
                "hub floor {floor} is ahead of the issuer bookkeeping {bookkeeping} (another \
                 operator published from a different machine)"
            ),
            Self::HubFloorBehind { floor, bookkeeping } => format!(
                "hub floor {floor} is behind the issuer bookkeeping {bookkeeping} (a hub \
                 reinstalled from an older pack)"
            ),
            Self::HubServingBehind {
                serving,
                bookkeeping,
            } => format!(
                "hub is SERVING generation {serving} while the bookkeeping sits at \
                 {bookkeeping} (serving lineage lost — a reinstalled hub whose floor absorbed \
                 the fleet's watermarks)"
            ),
        }
    }
}

/// The gate's verdict on one watermark picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateVerdict {
    /// Every observable watermark agrees with the bookkeeping — the digest
    /// match is a genuine no-op.
    NoOp,
    /// A divergence needs a re-publish above the watermarks to reconcile
    /// (minting at max(watermarks)+1 lands above every dimension,
    /// including `serving` — publication converges the split).
    Republish(Divergence),
}

fn policy_no_op_verdict(w: &PolicyWatermarks) -> GateVerdict {
    if w.dist > w.bookkeeping {
        return GateVerdict::Republish(Divergence::DistAboveBookkeeping {
            dist: w.dist,
            bookkeeping: w.bookkeeping,
        });
    }
    // An unreachable hub contributes no signal; dist artifacts merely
    // trailing the bookkeeping (the manual-distribution mirror behind a
    // live hub) leave the fleet correctly served, so neither opens the
    // gate.
    let Some(hub) = w.hub.as_ref() else {
        return GateVerdict::NoOp;
    };
    if hub.floor > w.bookkeeping {
        return GateVerdict::Republish(Divergence::HubFloorAhead {
            floor: hub.floor,
            bookkeeping: w.bookkeeping,
        });
    }
    if hub.floor < w.bookkeeping {
        return GateVerdict::Republish(Divergence::HubFloorBehind {
            floor: hub.floor,
            bookkeeping: w.bookkeeping,
        });
    }
    // A workspace's absorbed watermark can lead the realm document's
    // lineage (an agent reported a generation above what this hub holds);
    // the next mint must clear it too.
    let workspace_floor = hub
        .workspaces
        .values()
        .map(|workspace| workspace.floor)
        .max()
        .unwrap_or(0);
    if workspace_floor > w.bookkeeping {
        return GateVerdict::Republish(Divergence::HubFloorAhead {
            floor: workspace_floor,
            bookkeeping: w.bookkeeping,
        });
    }
    // The floor agrees — now the dimension the floor used to mask: what
    // the hub actually serves. `None` (an older hub that cannot report
    // serving) contributes no signal.
    if let Some(serving) = hub.serving
        && serving < w.bookkeeping
    {
        return GateVerdict::Republish(Divergence::HubServingBehind {
            serving,
            bookkeeping: w.bookkeeping,
        });
    }
    GateVerdict::NoOp
}

/// The pack directories THIS manifest would render, sorted — the shared
/// enumeration of the gate's tree probes (format freshness, trust
/// freshness).
/// Every pack the manifest declares, keyed `"<kind>/<node>"`.
fn declared_packs(manifest: &Manifest) -> BTreeMap<PackId, (PackKind, String)> {
    let mut packs = BTreeMap::new();
    for node in manifest.mesh.hub.keys() {
        packs.insert(format!("hub/{node}"), (PackKind::Hub, node.clone()));
    }
    for node in manifest.ingress.keys() {
        packs.insert(format!("ingress/{node}"), (PackKind::Ingress, node.clone()));
    }
    for node in manifest.agent.keys() {
        packs.insert(format!("agent/{node}"), (PackKind::Agent, node.clone()));
    }
    packs
}

fn expected_pack_dirs(manifest: &Manifest) -> Vec<String> {
    let mut expected: Vec<String> = Vec::new();
    for node in manifest.mesh.hub.keys() {
        expected.push(format!("hub-{node}"));
    }
    for node in manifest.ingress.keys() {
        expected.push(format!("ingress-{node}"));
    }
    for node in manifest.agent.keys() {
        expected.push(format!("agent-{node}"));
    }
    expected.sort();
    expected
}

/// The apply gate's pack-tree probe: walks the pack directories THIS
/// manifest would render and reports the first one that is not in the
/// current pack format. "Already applied" is a claim about the observable
/// output tree — a pack the strict loader would refuse (a retired vintage,
/// a damaged pack.toml, a wiped dist) means the tree is not applied,
/// whatever the bookkeeping remembers, so the manifest "unchanged" branch
/// must not short-circuit. Packs of nodes no longer in the manifest are
/// deliberately not probed: apply does not render them, and their vintage
/// must not block a legitimate no-op.
fn stale_packs_in_tree(out_root: &Path, manifest: &Manifest) -> Vec<(String, PackTreeStale)> {
    expected_pack_dirs(manifest)
        .into_iter()
        .filter_map(|dir| {
            probe_pack_format(&out_root.join("packs").join(&dir)).map(|reason| (dir, reason))
        })
        .collect()
}

/// Why the gate's trust-freshness probe called a pack's embedded
/// revocation snapshot stale.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TrustSnapshotStale {
    /// The pack carries no `trust/crls/<stem>.crl.pem` for an issuer the
    /// deny list holds entries under.
    MissingCrl { issuer: String },
    /// The embedded CRL parses but does not revoke a serial the deny list
    /// attributes to its issuer — a revoke moved after this pack rendered.
    SerialNotEmbedded { issuer: String, serial: String },
    /// The embedded CRL failed to read or parse — a damaged snapshot
    /// re-renders (self-heal) rather than failing the gate.
    UnreadableCrl { issuer: String, detail: String },
}

impl TrustSnapshotStale {
    fn narrate(&self) -> String {
        match self {
            Self::MissingCrl { issuer } => {
                format!("no embedded CRL for {issuer} while the deny list holds entries")
            }
            Self::SerialNotEmbedded { issuer, serial } => format!(
                "issuer {issuer} revoked serial {serial} after this pack rendered — the \
                 snapshot predates the revoke"
            ),
            Self::UnreadableCrl { issuer, detail } => {
                format!("the embedded CRL for {issuer} is unreadable ({detail})")
            }
        }
    }
}

/// The apply gate's trust-freshness probe: the issuer's deny list vs the
/// CRL snapshot each rendered pack embeds. "Already applied" is also a
/// claim about the TRUST face — a revoke that moved the deny list after
/// the packs were rendered leaves every node still admitting the revoked
/// credential, whatever the policy bookkeeping remembers, so the
/// manifest-unchanged branch must not short-circuit.
///
/// The comparison is semantic (does each pack's embedded CRL revoke every
/// deny-list serial of its issuer), never bytewise: an embedded CRL is
/// re-signed with fresh timestamps at every render, so equal bytes are
/// impossible even in perfect sync. Registrar-tier deployments read their
/// CRL from the live `state/crls` lane instead and are not probed.
fn stale_trust_snapshot_in_tree(
    issuer_dir: &Path,
    out_root: &Path,
    manifest: &Manifest,
) -> interflow_core::error::Result<Vec<(String, TrustSnapshotStale)>> {
    use interflow_identity::revocation::crl_revokes_serial;
    if manifest.identity.mode != interflow_identity::manifest::IdentityMode::Offline {
        return Ok(Vec::new());
    }
    let list = RevocationList::load(issuer_dir).map_err(crate::runtime::pack_error)?;
    if list.entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_issuer: std::collections::BTreeMap<String, Vec<&RevocationEntry>> =
        std::collections::BTreeMap::new();
    for entry in &list.entries {
        by_issuer
            .entry(entry.issuer.clone())
            .or_default()
            .push(entry);
    }
    let mut findings = Vec::new();
    for dir in expected_pack_dirs(manifest) {
        // A pack embeds CRLs only for the issuers it trusts: control plus
        // its workspace anchors. A revoke in a workspace this pack does not
        // trust is not this pack's staleness.
        let Some(trust) = pack_trust_workspaces(manifest, &dir) else {
            continue;
        };
        let pack = out_root.join("packs").join(&dir);
        for (issuer_name, entries) in &by_issuer {
            if !issuer_in_trust_scope(issuer_name, &trust) {
                continue;
            }
            let crl_path = pack
                .join("trust")
                .join("crls")
                .join(format!("{}.crl.pem", issuer_name.replace('/', "-")));
            let Ok(text) = std::fs::read_to_string(&crl_path) else {
                findings.push((
                    dir.clone(),
                    TrustSnapshotStale::MissingCrl {
                        issuer: issuer_name.clone(),
                    },
                ));
                continue;
            };
            for entry in entries {
                match crl_revokes_serial(&text, &entry.serial) {
                    Ok(Some(true)) => {}
                    Ok(_) => {
                        findings.push((
                            dir.clone(),
                            TrustSnapshotStale::SerialNotEmbedded {
                                issuer: issuer_name.clone(),
                                serial: entry.serial.clone(),
                            },
                        ));
                        break;
                    }
                    Err(e) => {
                        findings.push((
                            dir.clone(),
                            TrustSnapshotStale::UnreadableCrl {
                                issuer: issuer_name.clone(),
                                detail: e.to_string(),
                            },
                        ));
                        break;
                    }
                }
            }
        }
    }
    Ok(findings)
}

/// The workspace issuers one pack's trust bundle anchors.
fn pack_trust_workspaces(manifest: &Manifest, dir: &str) -> Option<Vec<String>> {
    let (kind, node) = dir.split_once('-')?;
    match kind {
        "hub" => Some(manifest.mesh_served_workspaces()),
        "ingress" => manifest
            .ingress
            .get(node)
            .map(|ingress| ingress.workspaces.clone()),
        "agent" => manifest
            .agent_pack_shape(node)
            .map(|shape| shape.trust_workspaces),
        _ => None,
    }
}

/// Whether a deny-list issuer belongs to the pack's trust scope.
fn issuer_in_trust_scope(issuer_name: &str, trust_workspaces: &[String]) -> bool {
    if issuer_name == "control" {
        return true;
    }
    issuer_name
        .strip_prefix("workspace/")
        .is_some_and(|workspace| trust_workspaces.iter().any(|trusted| trusted == workspace))
}

/// Why the gate's pack-shape probe called a pack stale against the
/// declaration: what the pack BAKED is something a policy bundle cannot
/// deliver later, so a pack that baked the old shape keeps serving it
/// whatever the policy says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PackShapeStale {
    /// The pack's `node.toml` carries — or lacks — a `[mesh]` section the
    /// declaration's role disagrees with: the node runs the wrong engine
    /// (`baked_mesh` is the role the pack carries).
    Role { baked_mesh: bool },
    /// The pack's trust bundle anchors a set of workspace issuers other
    /// than the declaration's: a peer the signed rules authorize but the
    /// node cannot verify (`missing`), or an anchor nothing peers with any
    /// more (`extra`).
    TrustScope {
        missing: Vec<String>,
        extra: Vec<String>,
    },
}

impl PackShapeStale {
    fn narrate(&self) -> String {
        match self {
            Self::Role { baked_mesh } => format!(
                "node.toml bakes the {} role but the declaration gives it {}",
                if *baked_mesh { "mesh" } else { "expose" },
                if *baked_mesh {
                    "no mesh rules"
                } else {
                    "mesh rules"
                }
            ),
            Self::TrustScope { missing, extra } => {
                let mut parts = Vec::new();
                if !missing.is_empty() {
                    parts.push(format!(
                        "its trust bundle lacks the workspace issuer(s) the declared rules \
                         peer with ({})",
                        missing.join(", ")
                    ));
                }
                if !extra.is_empty() {
                    parts.push(format!(
                        "and anchors issuers no declared rule peers with ({})",
                        extra.join(", ")
                    ));
                }
                parts.join(" ")
            }
        }
    }
}

/// The workspace issuers one rendered pack's trust bundle anchors: the
/// `workspace/<name>` entries of `trust/bundle.toml`. `None` when the
/// bundle is absent or does not parse — damage the format probe or
/// `node install`'s strict load names, not a shape finding.
fn baked_trust_workspaces(pack: &Path) -> Option<std::collections::BTreeSet<String>> {
    let text = std::fs::read_to_string(pack.join("trust").join("bundle.toml")).ok()?;
    let metadata: interflow_identity::TrustBundleMetadata = toml::from_str(&text).ok()?;
    Some(
        metadata
            .issuers
            .keys()
            .filter_map(|name| name.strip_prefix("workspace/").map(str::to_owned))
            .collect(),
    )
}

/// The apply gate's pack-shape probe: for every pack THIS manifest renders,
/// is what it baked — an agent's role, each pack's trusted workspaces —
/// still what the declaration gives it? "Already applied" is a claim about
/// the observable output tree, and a pack that baked a role or a trust
/// scope the declaration has left behind serves the old shape whatever the
/// bookkeeping remembers (the shape rides the identity-face digest since
/// this probe's batch; a tree damaged before that heals here).
///
/// Format and trust(CRL) staleness are probed first — a pack the strict
/// loader refuses has no shape to compare.
fn stale_pack_shape_in_tree(out_root: &Path, manifest: &Manifest) -> Vec<(String, PackShapeStale)> {
    use std::collections::BTreeSet;

    // (directory, the role the declaration gives an AGENT pack — `None`
    // for kinds without a role face — , the workspaces it must anchor).
    let mut expected: Vec<(String, Option<bool>, BTreeSet<String>)> = Vec::new();
    for (node, cfg) in &manifest.ingress {
        expected.push((
            format!("ingress-{node}"),
            None,
            cfg.workspaces.iter().cloned().collect(),
        ));
    }
    let served: BTreeSet<String> = manifest.mesh_served_workspaces().into_iter().collect();
    for node in manifest.mesh.hub.keys() {
        expected.push((format!("hub-{node}"), None, served.clone()));
    }
    for node in manifest.agent.keys() {
        if let Some(shape) = manifest.agent_pack_shape(node) {
            expected.push((
                format!("agent-{node}"),
                Some(shape.mesh_role),
                shape.trust_workspaces.into_iter().collect(),
            ));
        }
    }
    expected.sort();

    expected
        .into_iter()
        .filter_map(|(dir, declared_mesh, declared_trust)| {
            let pack = out_root.join("packs").join(&dir);
            if !pack.join("pack.toml").is_file() {
                // The format probe names a missing pack; nothing here to read.
                return None;
            }
            if let Some(declared_mesh) = declared_mesh
                && let Ok(text) = std::fs::read_to_string(pack.join("node.toml"))
                && let Ok(config) = toml::from_str::<interflow_identity::pack::NodeConfig>(&text)
                && config.mesh.is_some() != declared_mesh
            {
                return Some((
                    dir,
                    PackShapeStale::Role {
                        baked_mesh: config.mesh.is_some(),
                    },
                ));
            }
            let baked = baked_trust_workspaces(&pack)?;
            let missing: Vec<String> = declared_trust.difference(&baked).cloned().collect();
            let extra: Vec<String> = baked.difference(&declared_trust).cloned().collect();
            (!missing.is_empty() || !extra.is_empty())
                .then_some((dir, PackShapeStale::TrustScope { missing, extra }))
        })
        .collect()
}

/// Why the rendered pack tree is not "applied" in any useful sense — the
/// freshness probes' findings under one name, so the fork decision
/// ([`classify_fork`]) and both faces' narration consume ONE value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeStale {
    /// A pack is not in the current pack format (retired vintage, damaged
    /// or missing pack.toml, a wiped dist).
    Format { dir: String, reason: PackTreeStale },
    /// A pack's embedded CRL snapshot predates the issuer's deny list.
    Trust {
        dir: String,
        reason: TrustSnapshotStale,
    },
    /// A pack baked a role or a trust scope the declaration no longer
    /// gives it.
    Shape { dir: String, reason: PackShapeStale },
    /// The pack's embedded CA material or policy key no longer matches the
    /// issuer store — the manifest text cannot show this, so the digest
    /// alone would miss it.
    TrustMaterial { dir: String, detail: String },
}

impl TreeStale {
    /// The `"<kind>/<node>"` identity of the stale pack.
    fn pack_id(&self) -> PackId {
        let dir = match self {
            Self::Format { dir, .. }
            | Self::Trust { dir, .. }
            | Self::Shape { dir, .. }
            | Self::TrustMaterial { dir, .. } => dir,
        };
        dir.split_once('-')
            .map_or_else(|| dir.clone(), |(kind, node)| format!("{kind}/{node}"))
    }

    /// The finding, as both faces embed it verbatim: `plan diff` inside its
    /// prediction, `plan apply` inside the ✔ line that acts on it. One
    /// string, two tenses around it — the facts cannot disagree.
    fn fact(&self) -> String {
        match self {
            Self::Format { dir, reason } => {
                format!("packs/{dir} is stale — {}", reason.narrate())
            }
            Self::Trust { dir, reason } => {
                format!(
                    "packs/{dir} carries a stale trust snapshot — {}",
                    reason.narrate()
                )
            }
            Self::Shape { dir, reason } => {
                format!("packs/{dir} is stale — {}", reason.narrate())
            }
            Self::TrustMaterial { dir, detail } => {
                format!("packs/{dir} carries stale trust material — {detail}")
            }
        }
    }
}

/// The gate's pack-tree freshness probe — format first (a pack the strict
/// loader refuses has no trust face to inspect), then trust, then the
/// baked shape. Pure reads of the dist tree and the issuer's deny list:
/// the read face runs it at zero cost, which is the whole point — a probe
/// only the write face runs is a prediction the read face cannot make
/// The apply gate's trust-material probe: the CA certificates and policy
/// verification key a pack baked versus what the issuer store holds NOW.
///
/// The manifest text cannot show a CA replacement, so the per-pack face
/// digest alone would keep a pack that anchors a retired CA. Material
/// mismatches re-render that pack; policy-key rotation re-renders every
/// pack (the verifier rides every trust bundle).
fn stale_trust_material_in_tree(
    issuer_dir: &Path,
    out_root: &Path,
    manifest: &Manifest,
) -> interflow_core::error::Result<Vec<(String, String)>> {
    let store = IssuerStore::open(issuer_dir);
    let Ok(realm) = store.realm_issuer() else {
        // An unconfigured/empty store is the read faces' "never configured"
        // verdict, not a stale tree.
        return Ok(Vec::new());
    };
    let expected_control = realm.cert_pem().to_owned();
    let policy_key = hex::encode(
        store
            .policy_verifier()
            .map_err(crate::runtime::pack_error)?
            .as_bytes(),
    );
    let mut findings = Vec::new();
    for dir in expected_pack_dirs(manifest) {
        let pack = out_root.join("packs").join(&dir);
        if !pack.join("pack.toml").is_file() {
            continue;
        }
        let Some(trust) = pack_trust_workspaces(manifest, &dir) else {
            continue;
        };
        match std::fs::read_to_string(pack.join("trust").join("control.crt")) {
            Ok(text) if text == expected_control => {}
            Ok(_) => {
                findings.push((
                    dir,
                    "trust/control.crt no longer matches the realm issuer".to_owned(),
                ));
                continue;
            }
            Err(_) => {
                findings.push((dir, "trust/control.crt is missing or unreadable".to_owned()));
                continue;
            }
        }
        let mut mismatch = None;
        for workspace in &trust {
            let expected = match store.workspace_issuer(workspace) {
                Ok(issuer) => issuer.cert_pem().to_owned(),
                Err(e) => {
                    mismatch = Some(format!("workspace {workspace}: {e}"));
                    break;
                }
            };
            let path = pack
                .join("trust")
                .join(format!("workspace-{workspace}.crt"));
            match std::fs::read_to_string(&path) {
                Ok(text) if text == expected => {}
                Ok(_) => {
                    mismatch = Some(format!(
                        "trust/workspace-{workspace}.crt no longer matches the workspace issuer"
                    ));
                    break;
                }
                Err(_) => {
                    mismatch = Some(format!(
                        "trust/workspace-{workspace}.crt is missing or unreadable"
                    ));
                    break;
                }
            }
        }
        if let Some(detail) = mismatch {
            findings.push((dir, detail));
            continue;
        }
        let metadata = std::fs::read_to_string(pack.join("trust").join("bundle.toml"))
            .ok()
            .and_then(|text| toml::from_str::<interflow_identity::TrustBundleMetadata>(&text).ok());
        match metadata {
            Some(metadata) if metadata.policy_key == policy_key => {}
            Some(_) => findings.push((
                dir,
                "trust/bundle.toml carries a different policy key".to_owned(),
            )),
            None => findings.push((dir, "trust/bundle.toml is missing or unreadable".to_owned())),
        }
    }
    Ok(findings)
}

fn probe_pack_tree(
    issuer_dir: &Path,
    out_root: &Path,
    manifest: &Manifest,
) -> interflow_core::error::Result<Vec<TreeStale>> {
    let mut findings = Vec::new();
    findings.extend(
        stale_packs_in_tree(out_root, manifest)
            .into_iter()
            .map(|(dir, reason)| TreeStale::Format { dir, reason }),
    );
    findings.extend(
        stale_trust_snapshot_in_tree(issuer_dir, out_root, manifest)?
            .into_iter()
            .map(|(dir, reason)| TreeStale::Trust { dir, reason }),
    );
    findings.extend(
        stale_trust_material_in_tree(issuer_dir, out_root, manifest)?
            .into_iter()
            .map(|(dir, detail)| TreeStale::TrustMaterial { dir, detail }),
    );
    findings.extend(
        stale_pack_shape_in_tree(out_root, manifest)
            .into_iter()
            .map(|(dir, reason)| TreeStale::Shape { dir, reason }),
    );
    Ok(findings)
}

/// Enforces the issuer store's trust-root isolation contract at every entry
/// point that mints material (`plan apply`, `plan rotate`; the GUI deploy
/// page rides the same functions):
///
/// - unbound store → bind it (first use, or a store older than bindings);
/// - different realm → hard error, no override: a realm is an identity, a
///   rename is a new one — there is no legitimate reuse to allow;
/// - same realm, different manifest file → hard error unless
///   `allow_shared`: one issuer across manifests merges their blast radii,
///   exactly what the contract exists to prevent. The override is for the
///   one legitimate case — the same deployment after a move/rename — and
///   rebinds;
/// - same realm, same file → silent refresh (normal edits and rotations
///   never trip anything).
///
fn enforce_store_binding(
    issuer_dir: &Path,
    manifest: &Manifest,
    manifest_path: &Path,
    allow_shared: bool,
    lines: &mut Vec<String>,
) -> interflow_core::error::Result<()> {
    let issuer = IssuerStore::open(issuer_dir);
    let next =
        StoreBinding::capture(manifest, manifest_path).map_err(crate::runtime::pack_error)?;
    match issuer.binding().map_err(crate::runtime::pack_error)? {
        None => {
            issuer
                .record_binding(&next)
                .map_err(crate::runtime::pack_error)?;
            let store_id = issuer.store_uuid().map_err(crate::runtime::pack_error)?;
            pushln!(
                lines,
                "  issuer store {} bound to realm {} (manifest {})",
                store_id,
                next.realm,
                next.manifest_path
            );
        }
        Some(current) => {
            if current.realm != next.realm {
                return Err(interflow_core::error::InterflowError::config(format!(
                    "issuer store {} is bound to realm {:?} — one issuer store signs exactly \
                     one realm. Give realm {:?} its own --issuer directory (a second scenario \
                     always gets both: its own realm id and its own store)",
                    issuer_dir.display(),
                    current.realm,
                    next.realm
                )));
            }
            if current.manifest_path != next.manifest_path && !allow_shared {
                return Err(interflow_core::error::InterflowError::config(format!(
                    "issuer store {} is already bound to the manifest {} (realm {:?}, bound \
                     {}) — sharing one issuer store across manifests merges their trust roots, \
                     so a leaked pack's blast radius spans both deployments. A separate \
                     scenario needs its own realm id and --issuer directory; if this is the \
                     same deployment after a move or rename, re-run with \
                     --issuer-allow-shared to rebind",
                    issuer_dir.display(),
                    current.manifest_path,
                    current.realm,
                    current.bound_at
                )));
            }
            if current.manifest_path != next.manifest_path {
                pushln!(
                    lines,
                    "  re-bound issuer store to {} (--issuer-allow-shared)",
                    next.manifest_path
                );
            }
            // Same lineage, or an explicit rebind: refresh digest + stamp.
            issuer
                .record_binding(&next)
                .map_err(crate::runtime::pack_error)?;
        }
    }
    Ok(())
}

/// Renders the starter manifest template (the `setup` parameters).
pub fn setup_template(
    realm: &str,
    control_endpoint: &str,
    registrar_endpoint: &str,
    host: &str,
    agent: &str,
    service: &str,
    service_address: &str,
) -> String {
    let service_ref = format!("default/{agent}/{service}");
    format!(
        r#"# Interflow deployment manifest — the single source of truth.
# Edit, then run: interflow-cli plan apply
[realm]
id = "{realm}"
control_endpoint = "{control_endpoint}"

[public_tls]
mode = "acme"          # acme | frontend-proxy | manual

[identity]
leaf_ttl = "24h"       # 1h–24h (registrar tier; the offline tier takes 7d–365d)
# mode = "offline"     # single-operator alternative: long-lived leaves, no
#                       # registrar, manual rotate/revoke — remove [registrar]

[registrar]
endpoint = "{registrar_endpoint}"

[ingress.edge]
workspaces = ["default"]
# listen = "0.0.0.0:443"
# control_listen = "127.0.0.1:16666"
# quic_listen = "0.0.0.0:16666"  # optional QUIC (UDP) face for the control endpoint

[workspace.default]

[agent.{agent}]
workspace = "default"

[[agent.{agent}.services]]
id = "{service}"
address = "{service_address}"

[[route]]
host = "{host}"
service = "{service_ref}"
"#
    )
}

/// Renders the site-to-site (mesh) starter skeleton: realm + offline
/// identity + one hub.
///
/// Deliberately no placeholder agent — `validate` requires at least one,
/// and the first `node add` is what brings the manifest over that line, so
/// the skeleton carries zero fake values. The blueprint is the real
/// promptcn mesh deployment manifest (live copy at
/// `~/interflow-deployments/promptcn-mesh/interflow.toml`).
pub fn setup_mesh_template(realm: &str, hub_name: &str, hub_endpoint: &str) -> String {
    format!(
        r#"# Interflow site-to-site mesh manifest — the single source of truth.
# Add agents (see below), then run: interflow-cli plan apply
[realm]
id = "{realm}"

# Offline tier: no registrar, long-lived leaves, manual rotate/revoke —
# the usual choice for unattended site machines. The registrar tier
# (automatic renewal) is described in (internal design notes).
[identity]
mode = "offline"
leaf_ttl = "90d"

# The public relay LAN agents dial. `endpoint` is the dial address agents
# use and the SAN source of the hub's server credential — a hostname that
# resolves directly to this machine (not one hidden behind a proxy).
[mesh.hub.{hub_name}]
listen = "0.0.0.0:6666"
# quic_listen = "0.0.0.0:6666"  # optional QUIC (UDP) face; same port number
#                                # as listen, different stack. Agents opt in
#                                # per node: transport = "quic" under [agent.*]
endpoint = "{hub_endpoint}"

[workspace.main]

# The manifest needs at least one agent before `plan apply` — add yours:
#   service side:  interflow-cli node add agent/<name> --mesh-egress <rule>:127.0.0.1:8080
#   connect side:  interflow-cli node add agent/<name> --mesh-ingress <rule>:127.0.0.1:8080:127.0.0.1:8080@<peer>
"#
    )
}

// ---------------------------------------------------------------------------
// Structured manifest appends (`node add`; shared with the GUI issue wizard)
// ---------------------------------------------------------------------------
//
// The types and the pure transform live in [`crate::manifest_edit`] beside
// the form editor's ops (one document model, one write discipline);
// re-exported here because `plan` is the operator-facing umbrella both the
// CLI binary and the GUI commands already speak.
pub use crate::manifest_edit::{
    AddMeshEgressSpec, AddMeshIngressSpec, AddNodeKind, AddNodeOutcome, AddNodeSpec, AddServiceSpec,
};

/// Appends one node to the manifest — non-destructively and fail-closed.
///
/// The pure core in [`manifest_edit::add_node_in_text`] carries the full
/// validation funnel; toml_edit keeps every comment and the operator's
/// layout; a silent `.bak` is one-generation insurance.
pub fn add_node(
    manifest_path: &Path,
    spec: &AddNodeSpec,
) -> interflow_core::error::Result<AddNodeOutcome> {
    crate::manifest_edit::add_node(manifest_path, spec)
}

pub fn validate(manifest_path: &Path) -> interflow_core::error::Result<Vec<String>> {
    let mut lines = Vec::new();
    let manifest = Manifest::load(manifest_path).map_err(crate::runtime::pack_error)?;
    let services = manifest.service_index();
    pushln!(
        lines,
        "✔ manifest {} is valid: realm {}, {} workspace(s), {} agent(s), {} service(s), \
         {} route(s), {} ingress(es), {} mesh hub(s), {} mesh stream(s)",
        manifest_path.display(),
        manifest.realm.id,
        manifest.workspace.len(),
        manifest.agent.len(),
        services.len(),
        manifest.route.len(),
        manifest.ingress.len(),
        manifest.mesh.hub.len(),
        manifest
            .agent
            .values()
            .map(|a| a.mesh_ingress.len())
            .sum::<usize>(),
    );
    for route in &manifest.route {
        // Behind a front proxy, the line carries the ceiling the next
        // `plan apply` renders for this host — the declared one, else the
        // renderer default — so what an operator reads here is what lands in
        // the vhost. Under another public-TLS mode nothing carries a
        // ceiling, so none is claimed.
        if manifest.public_tls.mode == PublicTlsMode::FrontendProxy {
            let (ceiling, origin) = match route.max_body_size {
                Some(declared) => (declared.to_string(), ""),
                None => (render::DEFAULT_MAX_BODY_SIZE.to_string(), ", default"),
            };
            pushln!(
                lines,
                "  route {} → {} (max_body_size {ceiling}{origin})",
                route.host,
                route.service
            );
        } else {
            pushln!(lines, "  route {} → {}", route.host, route.service);
        }
    }
    for (agent, cfg) in &manifest.agent {
        for rule in &cfg.mesh_ingress {
            pushln!(
                lines,
                "  mesh    {agent}/{} → {} at {}",
                rule.name,
                rule.target_agent,
                rule.remote_addr
            );
        }
        for rule in &cfg.mesh_egress {
            pushln!(
                lines,
                "  mesh    {agent}/{} serves {} ({})",
                rule.name,
                rule.authorization(),
                match rule.protocol {
                    interflow_identity::manifest::MeshProtocol::Tcp => "tcp",
                    interflow_identity::manifest::MeshProtocol::Udp => "udp",
                }
            );
        }
    }
    match manifest.public_tls.mode {
        PublicTlsMode::Acme => pushln!(lines, "  public TLS: ACME (automatic)"),
        PublicTlsMode::FrontendProxy => {
            pushln!(lines, "  public TLS: frontend proxy (config rendered)");
        }
        PublicTlsMode::Manual => pushln!(lines, "  public TLS: manual (expert)"),
    }
    Ok(lines)
}

/// What one `apply` landed on.
///
/// The human-readable report lines (what the CLI prints verbatim) plus the
/// structured outcome the GUI's Deploy face renders directly (the
/// minted/current generation behind its Apply-result card; every Ok path
/// lands on exactly one).
#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub lines: Vec<String>,
    /// The policy generation this apply minted — or, on a no-op, the live
    /// generation it confirmed.
    pub generation: u64,
    /// The nginx fragments the front proxy serves changed in dist, and
    /// nothing delivers them but the operator: a structured fact for the
    /// GUI's publish card, never a line of narration to parse.
    pub front_proxy_handoff: bool,
}

/// The bookkeeping-level pre-check behind the GUI's "unapplied changes"
/// face.
///
/// Compare the manifest against the issuer store's applied state and the
/// locally observable output tree, WITHOUT minting or dialing anything
/// (apply re-runs the full watermark-aware funnel; this answers only "would
/// apply do anything, and which kind"). Every variant is one fork of
/// [`classify_fork`] — the SAME decision apply executes — so the pre-check
/// cannot promise a fork the gate would not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeState {
    /// No applied state in this issuer store — the first apply performs a
    /// full render.
    NeverApplied,
    /// The manifest matches the applied state exactly (`generation` is the
    /// live bookkeeping generation).
    Applied { generation: u64 },
    /// Only the policy face moved (mesh rules, services, routes, idle
    /// budgets) — the next apply takes the policy-only fast path; every
    /// node kind hot-applies within a watcher period.
    PolicyEditsPending,
    /// The identity/trust/dial face changed — the next apply re-renders
    /// every pack.
    IdentityEditsPending,
    /// The declaration is unchanged but the rendered pack tree is not
    /// "applied": a pack in a retired format, an embedded CRL snapshot
    /// that predates the issuer's deny list, or a baked role / trust scope
    /// the declaration no longer gives the node. The next apply re-renders
    /// every pack and publishes above the watermarks (a new generation) —
    /// whatever else is pending rides that render.
    PackTreeStale,
    /// The declaration is unchanged but the dist tree's signed artifacts
    /// sit above the issuer bookkeeping (a node state mirror is the
    /// surviving watermark of record). The next apply re-publishes the same
    /// policy above the watermarks to reconcile — no pack re-renders.
    WatermarksDiverged,
}

/// A pack's directory identity: `"<kind>/<node>"`.
type PackId = String;
/// The packs a fork must re-render.
type PackIds = BTreeSet<PackId>;

/// What the recorded baseline says about the live declaration, once
/// verified — the one judgment both [`change_state`] (the pre-check) and
/// [`apply`] (the gate) act on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BaselineVerdict {
    /// The identity/trust/dial face is unchanged. `cache_stale` is `true`
    /// when the recorded digest disagreed and the snapshot had to settle
    /// it: the next write refreshes the digest in place — nothing renders
    /// or publishes for that alone.
    FaceUnchanged {
        cache_stale: bool,
        policy_moved: bool,
    },
    /// The identity/trust/dial face changed — settled against the snapshot,
    /// never on the digest's disagreement alone. Carries exactly the packs
    /// whose face moved; only those re-render.
    FaceChanged { affected: PackIds },
}

/// Verifies the recorded baseline against the live declaration.
///
/// The recorded digest is a cache of the applied declaration snapshot; the
/// snapshot is the truth. Hence: a digest that agrees settles the face
/// question outright; one that disagrees is checked against the snapshot —
/// both texts under the same rule, so the answer is exact whatever produced
/// the recorded digest (a serialized-representation drift heals as a cache
/// refresh, a real edit reads as one). A digest that disagrees while no
/// snapshot exists cannot be settled at all: every record writes its
/// snapshot, so that store's bookkeeping is damaged — fail closed and say
/// so.
///
/// `face_now` is the digest of `manifest` (the caller has it anyway — it
/// is what gets recorded).
fn verify_baseline(
    prev: &AppliedState,
    snapshot: Option<&str>,
    manifest: &Manifest,
    face_now: &str,
) -> interflow_core::error::Result<BaselineVerdict> {
    let policy_moved = || {
        Ok::<_, interflow_core::error::InterflowError>(
            policy_digest_at(manifest, prev.policy_generation)? != prev.policy_digest,
        )
    };
    // 1. The cache agrees: the face is unchanged, the cache is fresh.
    if prev.stripped_manifest_digest == face_now {
        return Ok(BaselineVerdict::FaceUnchanged {
            cache_stale: false,
            policy_moved: policy_moved()?,
        });
    }
    // 2. The cache disagrees: the snapshot settles it, exactly.
    let Some(text) = snapshot else {
        return Err(interflow_core::error::InterflowError::config(
            "the recorded baseline digest disagrees with the declaration and the store \
             carries no declaration snapshot to settle it — the bookkeeping is damaged; \
             re-run apply with --force-rerender to record a fresh baseline",
        ));
    };
    let applied = Manifest::parse(text).map_err(|e| {
        interflow_core::error::InterflowError::config(
            "the applied declaration snapshot in the issuer store does not parse — the \
             bookkeeping is damaged; re-run apply with --force-rerender to record a fresh \
             baseline",
        )
        .with_source(e)
    })?;
    let live =
        interflow_identity::pack_face_digests(manifest).map_err(crate::runtime::pack_error)?;
    let recorded =
        interflow_identity::pack_face_digests(&applied).map_err(crate::runtime::pack_error)?;
    if live == recorded {
        return Ok(BaselineVerdict::FaceUnchanged {
            cache_stale: true,
            policy_moved: policy_moved()?,
        });
    }
    let mut affected = PackIds::new();
    for (pack, digest) in &live {
        if recorded.get(pack) != Some(digest) {
            affected.insert(pack.clone());
        }
    }
    for pack in recorded.keys() {
        if !live.contains_key(pack) {
            affected.insert(pack.clone());
        }
    }
    Ok(BaselineVerdict::FaceChanged { affected })
}

/// Why the next apply walks the full-render fork — each reason carries the
/// material its narration needs, so both faces say the same thing about it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FullRenderReason {
    /// No applied state in the issuer store.
    FirstRender,
    /// The identity/trust/dial face changed (settled against the snapshot).
    /// Only these packs re-render.
    IdentityEdit { affected: PackIds },
    /// The rendered tree is not applied (see [`TreeStale`]); `facts` is the
    /// operator-facing finding per stale pack, `affected` the packs to
    /// re-render.
    StaleTree {
        affected: PackIds,
        facts: Vec<String>,
    },
}

/// The fork the next `plan apply` takes — the ONE decision both faces
/// consume: `plan diff`/[`change_state`] narrate and classify it, [`apply`]
/// executes it. Until this type existed the write face decided inline and
/// the read face re-derived the decision by hand, which is exactly how the
/// read face came to promise "no render and no publish" for a tree the
/// write face would re-render and publish.
///
/// The non-render forks carry the applied baseline they were derived from:
/// the evidence the write face records against, by construction present
/// wherever it is needed.
#[derive(Debug)]
enum ApplyFork<'a> {
    /// Every pack re-renders; the policy generation mints above every
    /// watermark and publishes.
    FullRender(FullRenderReason),
    /// Policy content moved under an unchanged face: sign and publish the
    /// next generation, re-render no pack. (The derived tree — units,
    /// nginx fragments, `install.sh` — is not identity material and
    /// converges on every fork, this one included.)
    PolicyOnly {
        prev: &'a AppliedState,
        cache_stale: bool,
    },
    /// Every observable watermark agrees with the bookkeeping: nothing to
    /// mint. `cache_stale` = a bookkeeping-only refresh of the baseline
    /// digest is pending.
    NoOp {
        prev: &'a AppliedState,
        cache_stale: bool,
        watermarks: PolicyWatermarks,
    },
    /// The face is unchanged but a watermark diverged: re-publish the same
    /// policy above the watermarks to reconcile.
    Republish {
        prev: &'a AppliedState,
        cache_stale: bool,
        watermarks: PolicyWatermarks,
        divergence: Divergence,
    },
}

impl ApplyFork<'_> {
    /// The pre-check classification of this fork — the single mapping the
    /// GUI badge and the CLI headline share.
    const fn change_state(&self) -> ChangeState {
        match self {
            Self::FullRender(FullRenderReason::FirstRender) => ChangeState::NeverApplied,
            Self::FullRender(FullRenderReason::IdentityEdit { .. }) => {
                ChangeState::IdentityEditsPending
            }
            Self::FullRender(FullRenderReason::StaleTree { .. }) => ChangeState::PackTreeStale,
            Self::PolicyOnly { .. } => ChangeState::PolicyEditsPending,
            Self::NoOp { prev, .. } => ChangeState::Applied {
                generation: prev.policy_generation,
            },
            Self::Republish { .. } => ChangeState::WatermarksDiverged,
        }
    }
}

/// Everything the fork decision reads — gathered by the caller (the read
/// face loads it from paths, apply has it in hand), so the decision itself
/// touches nothing the two faces could supply differently.
struct ForkInputs<'a> {
    issuer_dir: &'a Path,
    out_root: &'a Path,
    manifest: &'a Manifest,
    /// The derived tree the declaration renders
    /// ([`render::derived_set`]) — what the derived-tree probe holds
    /// dist against.
    derived: &'a [render::DerivedFile],
    /// The applied baseline and its declaration snapshot; `None` = never
    /// applied.
    baseline: Option<(&'a AppliedState, Option<&'a str>)>,
    /// The current-rule digest of `manifest`.
    face_now: &'a str,
}

/// Everything the gate read for one declaration against one applied state
/// — the fork plus the readings both faces narrate beside it. Returned as
/// one value so neither face can act on evidence the other did not see.
#[derive(Debug)]
struct Gate<'a> {
    fork: ApplyFork<'a>,
    verdict: Option<BaselineVerdict>,
    /// How the derived tree in dist stands against the current render.
    derived: derived::DerivedDiff,
}

/// Decides the fork the next `plan apply` takes. The order IS the gate:
///
/// 1. no baseline → first render;
/// 2. [`verify_baseline`]: a changed face → full render (a digest
///    disagreement the snapshot cannot settle is a damaged store — a loud
///    error, not a fork);
/// 3. an unchanged face is still not "applied" if the pack tree is stale
///    ([`probe_pack_tree`]) → full render, whatever else is pending;
/// 4. moved policy content → the policy-only fast path;
/// 5. the watermark gate ([`policy_no_op_verdict`]) over the bookkeeping,
///    the dist tree and — `hub_watermarks`, queried lazily right here, only
///    when this step is reached — the running hub: agreement is the no-op,
///    a divergence the re-publish.
///
/// Beside the fork, on every path, the gate reads the derived tree
/// ([`derived::probe`]). The reading moves no fork — the derived tree is
/// cheap, carries no identity and converges on all of them — but both
/// faces need it: the read face to promise the front-proxy handoff, the
/// write face to act on it.
///
/// `hub_watermarks` is the one input the faces supply differently: apply
/// dials the hub, the read face returns `None` (no dial; the hub's own
/// watermarks are re-queried at apply time, which `plan diff` says in as
/// many words). Everything else is the same read for both.
async fn classify_fork<'a>(
    inputs: &ForkInputs<'a>,
    hub_watermarks: impl AsyncFnOnce() -> Option<interflow_mesh::hub::policy::PolicyFloorQuery>,
) -> interflow_core::error::Result<Gate<'a>> {
    let derived = derived::probe(inputs.out_root, inputs.derived);
    let Some((prev, snapshot)) = inputs.baseline else {
        return Ok(Gate {
            fork: ApplyFork::FullRender(FullRenderReason::FirstRender),
            verdict: None,
            derived,
        });
    };
    let verdict = verify_baseline(prev, snapshot, inputs.manifest, inputs.face_now)?;
    let verdict_for_gate = verdict.clone();
    let stale = probe_pack_tree(inputs.issuer_dir, inputs.out_root, inputs.manifest)?;
    let stale_packs: PackIds = stale.iter().map(TreeStale::pack_id).collect();
    let stale_facts: Vec<String> = stale.iter().map(TreeStale::fact).collect();
    let fork = match verdict {
        BaselineVerdict::FaceChanged { mut affected } => {
            // A stale pack must re-render whatever moved its face; the
            // identity set alone would leave a damaged/unformatted pack
            // untouched.
            affected.extend(stale_packs);
            ApplyFork::FullRender(FullRenderReason::IdentityEdit { affected })
        }
        BaselineVerdict::FaceUnchanged {
            cache_stale,
            policy_moved,
        } => {
            if !stale.is_empty() {
                ApplyFork::FullRender(FullRenderReason::StaleTree {
                    affected: stale_packs,
                    facts: stale_facts,
                })
            } else if policy_moved {
                ApplyFork::PolicyOnly { prev, cache_stale }
            } else {
                let watermarks = PolicyWatermarks {
                    bookkeeping: prev.policy_generation,
                    dist: dist_policy_floor(inputs.out_root),
                    hub: hub_watermarks().await,
                };
                match policy_no_op_verdict(&watermarks) {
                    GateVerdict::NoOp => ApplyFork::NoOp {
                        prev,
                        cache_stale,
                        watermarks,
                    },
                    GateVerdict::Republish(divergence) => ApplyFork::Republish {
                        prev,
                        cache_stale,
                        watermarks,
                        divergence,
                    },
                }
            }
        }
    };
    Ok(Gate {
        fork,
        verdict: Some(verdict_for_gate),
        derived,
    })
}

/// The read face's loaded inputs — one manifest, one issuer store's applied
/// baseline — owned so the fork can borrow them.
struct ReadFace {
    manifest: Manifest,
    /// The manifest file's exact bytes as read (the vintage digest's
    /// input — read once, shared by every consumer on this face).
    manifest_text: String,
    /// The derived tree the declaration renders.
    derived: Vec<render::DerivedFile>,
    prev: Option<AppliedState>,
    snapshot: Option<String>,
    face_now: String,
}

impl ReadFace {
    /// Pure reads: no store is materialized, no file renamed (a legacy JSON
    /// pair stays a legacy JSON pair until the first write).
    fn load(manifest_path: &Path, issuer_dir: &Path) -> interflow_core::error::Result<Self> {
        let manifest_text = std::fs::read_to_string(manifest_path)?;
        let manifest = Manifest::parse(&manifest_text).map_err(crate::runtime::pack_error)?;
        let derived = render::derived_set(
            &manifest,
            &interflow_util::sha256_hex(manifest_text.as_bytes()),
        )?;
        let issuer = IssuerStore::open(issuer_dir);
        let prev = issuer.applied_state().map_err(crate::runtime::pack_error)?;
        let snapshot = if prev.is_some() {
            issuer
                .applied_manifest_text()
                .map_err(crate::runtime::pack_error)?
        } else {
            None
        };
        let face_now = identity_face_digest(&manifest)?;
        Ok(Self {
            manifest,
            manifest_text,
            derived,
            prev,
            snapshot,
            face_now,
        })
    }

    /// The sha256 of the manifest file's exact bytes — the digest the
    /// rendered artifacts' vintage lines carry. One read feeds the parsed
    /// struct and this digest; the two cannot diverge mid-command.
    fn manifest_sha256(&self) -> String {
        interflow_util::sha256_hex(self.manifest_text.as_bytes())
    }

    fn inputs<'a>(&'a self, issuer_dir: &'a Path, out_root: &'a Path) -> ForkInputs<'a> {
        ForkInputs {
            issuer_dir,
            out_root,
            manifest: &self.manifest,
            derived: &self.derived,
            baseline: self
                .prev
                .as_ref()
                .map(|prev| (prev, self.snapshot.as_deref())),
            face_now: &self.face_now,
        }
    }
}

/// Computes [`ChangeState`] for one manifest against one issuer store and
/// one output tree — the fork [`apply`] would take, read-only (no mint, no
/// hub dial; the dist tree and the deny list are local reads).
pub async fn change_state(
    manifest_path: &Path,
    issuer_dir: &Path,
    out_root: &Path,
) -> interflow_core::error::Result<ChangeState> {
    let face = ReadFace::load(manifest_path, issuer_dir)?;
    let gate = classify_fork(&face.inputs(issuer_dir, out_root), || async { None }).await?;
    Ok(gate.fork.change_state())
}

/// The drift view — `plan diff`, the declaration-vs-applied review face
/// (the same shape `kubectl diff` answers for submitted-vs-live).
///
/// The fork headlines ([`classify_fork`] — the decision apply executes,
/// narrated in the future tense from the same evidence); the body is a
/// line diff of the declaration against the exact text the last apply
/// snapshotted, so what the next `plan apply` would change reads line by
/// line before anything is minted. Every promise-bearing phrase comes from
/// [`narration`]: the preview-honorability contract test parses the same
/// constants.
pub async fn diff(
    manifest_path: &Path,
    issuer_dir: &Path,
    out_root: &Path,
) -> interflow_core::error::Result<Vec<String>> {
    let mut lines = Vec::new();
    let face = ReadFace::load(manifest_path, issuer_dir)?;
    let gate = classify_fork(&face.inputs(issuer_dir, out_root), || async { None }).await?;
    let Gate {
        fork,
        verdict,
        derived,
    } = gate;
    let policy_moved = matches!(
        verdict,
        Some(BaselineVerdict::FaceUnchanged {
            policy_moved: true,
            ..
        })
    );
    match &fork {
        ApplyFork::FullRender(FullRenderReason::FirstRender) => {
            pushln!(lines, "{}", narration::never_applied());
            if derived.front_proxy_handoff() {
                pushln!(lines, "{}", narration::front_proxy_handoff_preview());
            }
            return Ok(lines);
        }
        ApplyFork::FullRender(FullRenderReason::IdentityEdit { affected }) => {
            pushln!(lines, "{}", narration::identity_edits_pending(affected));
        }
        ApplyFork::FullRender(FullRenderReason::StaleTree { affected, facts }) => {
            pushln!(
                lines,
                "{}",
                narration::pack_tree_stale_preview(facts, affected)
            );
            if policy_moved {
                pushln!(lines, "{}", narration::fast_path_superseded());
            }
        }
        ApplyFork::PolicyOnly { cache_stale, .. } => {
            pushln!(lines, "{}", narration::policy_edits_pending());
            if *cache_stale {
                pushln!(lines, "{}", narration::baseline_cache_refresh_preview());
            }
        }
        ApplyFork::NoOp {
            prev, cache_stale, ..
        } => {
            pushln!(
                lines,
                "{}",
                narration::applied_matches(prev.policy_generation)
            );
            if *cache_stale {
                pushln!(lines, "{}", narration::baseline_cache_refresh_preview());
            }
            if !manifest_hub_endpoint(&face.manifest).is_empty() {
                pushln!(lines, "{}", narration::hub_watermarks_caveat());
            }
        }
        ApplyFork::Republish {
            prev,
            cache_stale,
            watermarks,
            divergence,
        } => {
            pushln!(
                lines,
                "{}",
                narration::watermarks_diverged_preview(
                    prev.policy_generation,
                    watermarks.dist,
                    divergence
                )
            );
            if *cache_stale {
                pushln!(lines, "{}", narration::baseline_cache_refresh_preview());
            }
        }
    }
    // The front-proxy handoff is a step of every fork that moves the served
    // fragment set — promised here, on the same reading apply acts on.
    if derived.front_proxy_handoff() {
        pushln!(lines, "{}", narration::front_proxy_handoff_preview());
    }
    let Some(applied_text) = face.snapshot.as_deref() else {
        pushln!(
            lines,
            "no declaration snapshot exists for the applied state — the bookkeeping is \
             damaged; apply with --force-rerender to record a fresh baseline"
        );
        return Ok(lines);
    };
    let current = std::fs::read_to_string(manifest_path)
        .map_err(interflow_core::error::InterflowError::Io)?;
    let text_diff = similar::TextDiff::from_lines(applied_text, &current);
    let mut buf = Vec::new();
    {
        let mut unified = text_diff.unified_diff();
        unified.context_radius(3).header("applied", "declaration");
        unified.to_writer(&mut buf)?;
    }
    let body: Vec<String> = String::from_utf8_lossy(&buf)
        .lines()
        .map(str::to_owned)
        .collect();
    if body.is_empty() {
        pushln!(lines, "no textual drift against the applied declaration");
    } else {
        lines.extend(body);
    }
    Ok(lines)
}

/// The read-only material requirement shared by every hub-dial verb that
/// is not itself a bootstrap: the store must PRESENT a loadable realm
/// issuer, or the verb fails naming the remedy — it never mints one (the
/// mint belongs to `plan apply`/`rotate`; 2026-11-13
/// gui-hub-observation-dead-trust-anchor backlog).
pub(crate) fn require_realm_material(
    issuer: &IssuerStore,
    issuer_dir: &Path,
) -> interflow_core::error::Result<()> {
    match issuer.try_realm_issuer() {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(interflow_core::error::InterflowError::config(format!(
            "no issuer material under {} — this machine cannot mint a control credential; \
             run `plan apply` (operator machine) or import a node pack (agent machine); \
             nothing was minted",
            issuer_dir.display()
        ))),
        // Present but unusable: the identity error's own words lead (the
        // `pack_error` umbrella would bury the cause — see
        // `with_hub_control_credential`'s MaterialUnusable arm).
        Err(e) => Err(interflow_core::error::InterflowError::config(format!(
            "issuer material under {} is present but unusable — {e}",
            issuer_dir.display()
        ))
        .with_source(e)),
    }
}

/// Lists the hub's stream-proposal queue (the operator's approve/reject
/// face) with a minted control credential. `None` = the manifest names no
/// hub endpoint.
pub async fn list_proposals(
    manifest_path: &Path,
    issuer_dir: &Path,
) -> interflow_core::error::Result<Option<Vec<interflow_mesh::hub::proposals::ControlProposal>>> {
    let manifest = Manifest::load(manifest_path).map_err(crate::runtime::pack_error)?;
    let endpoint = manifest_hub_endpoint(&manifest);
    if endpoint.is_empty() {
        return Ok(None);
    }
    let issuer = IssuerStore::open(issuer_dir);
    require_realm_material(&issuer, issuer_dir)?;
    let cred = ControlCredential::mint(&issuer, &manifest.realm.id)?;
    let list = cred
        .call(&endpoint, |ep, ca, cert, key| async move {
            interflow_mesh::hub::proposals::list_proposals(&ep, &ca, &cert, &key).await
        })
        .await?;
    Ok(Some(list))
}

/// Records the operator's rejection at the hub (the requester's GUI shows
/// the reason as its receipt).
pub async fn reject_proposal(
    manifest_path: &Path,
    issuer_dir: &Path,
    id: &str,
    reason: &str,
) -> interflow_core::error::Result<()> {
    let manifest = Manifest::load(manifest_path).map_err(crate::runtime::pack_error)?;
    let endpoint = manifest_hub_endpoint(&manifest);
    if endpoint.is_empty() {
        return Err(interflow_core::error::InterflowError::config(
            "the manifest names no hub endpoint — nowhere to record the rejection".to_string(),
        ));
    }
    let issuer = IssuerStore::open(issuer_dir);
    require_realm_material(&issuer, issuer_dir)?;
    let cred = ControlCredential::mint(&issuer, &manifest.realm.id)?;
    let id = id.to_owned();
    let reason = reason.to_owned();
    cred.call(&endpoint, move |ep, ca, cert, key| async move {
        interflow_mesh::hub::proposals::reject_proposal(&ep, &ca, &cert, &key, &id, &reason).await
    })
    .await?;
    Ok(())
}

/// The APPROVE orchestration — one function the GUI Deploy face and the
/// CLI `proposals approve` both drive.
///
/// kube-CSR shape: the decision is the operator's; the manifest stays the
/// single source of truth:
///
/// 1. fetch the proposal (its rule + requester) from the hub's queue;
/// 2. apply the SAME pure edit the form editor applies
///    (`UpsertMeshIngress` on the requester's agent section — skipped
///    when an identical rule is already in place, e.g. a re-approve
///    after a crashed notify);
/// 3. refuse if the edit introduces new issues (the funnel's phrasing);
/// 4. save (`.bak` + atomic) — the one write path;
/// 5. `apply` — the ordinary mint + publish, whose watermark-aware no-op
///    gate makes a double-approve harmless;
/// 6. record the decision at the hub (carrying the minted generation).
pub async fn approve_proposal(
    manifest_path: &Path,
    issuer_dir: &Path,
    out_root: &Path,
    id: &str,
    allow_shared: bool,
) -> interflow_core::error::Result<ApplyReport> {
    let manifest_before = Manifest::load(manifest_path).map_err(crate::runtime::pack_error)?;
    let endpoint = manifest_hub_endpoint(&manifest_before);
    if endpoint.is_empty() {
        return Err(interflow_core::error::InterflowError::config(
            "the manifest names no hub endpoint — nowhere to read the proposal from".to_string(),
        ));
    }
    let issuer = IssuerStore::open(issuer_dir);
    require_realm_material(&issuer, issuer_dir)?;

    // 1. The proposal (and its decision state).
    let id = id.to_owned();
    let proposal = {
        let cred = ControlCredential::mint(&issuer, &manifest_before.realm.id)?;
        let list = cred
            .call(&endpoint, move |ep, ca, cert, key| async move {
                interflow_mesh::hub::proposals::list_proposals(&ep, &ca, &cert, &key).await
            })
            .await?;
        list.into_iter().find(|p| p.id == id).ok_or_else(|| {
            interflow_core::error::InterflowError::config(format!(
                "proposal {id} does not exist (expired or already cleared)"
            ))
        })?
    };
    if proposal.status != interflow_mesh::hub::proposals::StoredStatus::Pending {
        return Err(interflow_core::error::InterflowError::config(format!(
            "proposal {id} is already decided: {:?}",
            proposal.status
        )));
    }
    let requester_agent = proposal
        .requester
        .rsplit('/')
        .next()
        .unwrap_or(&proposal.requester)
        .to_owned();

    // 2. The same pure edit the form editor applies. The freshness token
    // captured here rides to the save — an editor saving over this file
    // mid-approval surfaces as a conflict, not a clobber.
    let document = crate::manifest_edit::read_manifest(manifest_path)?;
    let text = document.text;
    let issues_before = crate::manifest_edit::summarize(&text)
        .map(|s| s.issues)
        .unwrap_or_default();
    let rule = &proposal.rule;
    let protocol = match rule.protocol {
        interflow_core::tunnel::transport::StreamProtoWire::Tcp => {
            interflow_identity::manifest::MeshProtocol::Tcp
        }
        interflow_core::tunnel::transport::StreamProtoWire::Udp => {
            interflow_identity::manifest::MeshProtocol::Udp
        }
    };
    let already_live = manifest_before
        .agent
        .get(&requester_agent)
        .is_some_and(|cfg| {
            cfg.mesh_ingress.iter().any(|r| {
                r.name == rule.name
                    && r.listen == rule.listen
                    && r.protocol == protocol
                    && r.target_agent == rule.target_agent
                    && r.remote_addr == rule.remote_addr
                    && r.idle_timeout_secs == rule.idle_timeout_secs
            })
        });
    let next_text = if already_live {
        text
    } else {
        crate::manifest_edit::apply_edit(
            &text,
            &crate::manifest_edit::ManifestEdit::UpsertMeshIngress(
                crate::manifest_edit::MeshIngressEdit {
                    agent: requester_agent,
                    name: rule.name.clone(),
                    listen: rule.listen.clone(),
                    protocol,
                    target_agent: rule.target_agent.clone(),
                    remote_addr: rule.remote_addr.clone(),
                    idle_timeout_secs: rule.idle_timeout_secs,
                },
            ),
        )?
    };

    // 3. No new issues may ride the approval.
    let issues_after = crate::manifest_edit::summarize(&next_text)
        .map(|s| s.issues)
        .unwrap_or_default();
    let new_issues: Vec<String> = issues_after
        .iter()
        .filter(|i| !issues_before.contains(i))
        .cloned()
        .collect();
    if !new_issues.is_empty() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "approving proposal {id} would leave the manifest invalid: {}",
            new_issues.join("; ")
        )));
    }

    // 4. The one write path, then 5. the ordinary apply (default backup
    // init: an already-configured store passes through silently).
    if !already_live {
        crate::manifest_edit::save_manifest(manifest_path, &next_text, Some(&document.digest))?;
    }
    let report = apply(
        manifest_path,
        issuer_dir,
        out_root,
        allow_shared,
        &BackupInitOptions::default(),
        false,
    )
    .await?;

    // 6. Record the decision (idempotent at the hub; a failed notify
    // leaves the proposal pending — re-approving re-runs a no-op apply).
    let cred = ControlCredential::mint(&issuer, &manifest_before.realm.id)?;
    cred.call(&endpoint, move |ep, ca, cert, key| async move {
        interflow_mesh::hub::proposals::approve_proposal(
            &ep,
            &ca,
            &cert,
            &key,
            &id,
            report.generation,
        )
        .await
    })
    .await?;
    Ok(report)
}

/// Queries the running hub's operator overview (watermarks + the fleet's
/// presence/pull convergence) with a freshly minted control credential.
///
/// The GUI Deploy face's Apply-result/convergence card and the fleet
/// table's online column render from this. The outcome carries its cause:
/// [`HubDialOutcome::NoEndpoint`] = the manifest names no hub endpoint
/// (nothing to ask).
pub async fn hub_overview(
    manifest_path: &Path,
    issuer_dir: &Path,
) -> interflow_core::error::Result<HubDialOutcome<interflow_mesh::hub::policy::HubOverview>> {
    with_hub_control_credential(
        manifest_path,
        issuer_dir,
        "hub-overview",
        |ep, ca, cert, key| async move {
            interflow_mesh::hub::policy::query_hub_overview(&ep, &ca, &cert, &key).await
        },
    )
    .await
}

/// One blocking-watch cycle of the hub's floor version clock with a
/// freshly minted control credential.
///
/// The GUI's hub floor watcher drives this (its loop owns the
/// backoff/reconnect cadence; this is one cycle: dial, hold up to
/// `wait_secs`, answer with the current version). The outcome carries its
/// cause: [`HubDialOutcome::NoEndpoint`] = the manifest names no hub
/// endpoint (nothing to watch).
pub async fn hub_floor_watch_cycle(
    manifest_path: &Path,
    issuer_dir: &Path,
    since: u64,
    wait_secs: u64,
) -> interflow_core::error::Result<HubDialOutcome<u64>> {
    with_hub_control_credential(
        manifest_path,
        issuer_dir,
        "floor-watch",
        move |ep, ca, cert, key| async move {
            interflow_mesh::hub::policy::watch_floor_version(
                &ep, &ca, &cert, &key, since, wait_secs,
            )
            .await
        },
    )
    .await
}

/// Why an operator hub dial answered the way it did.
///
/// Every cause its own word, every word its own operator action (the
/// 2026-11-13 gui-hub-observation-dead-trust-anchor backlog: one cause
/// must not say many things, many causes must not say one thing). The
/// failure variants carry the underlying error so each face (GUI banner,
/// doctor narrative, watcher log) can narrate without guessing.
#[derive(Debug)]
pub enum HubDialOutcome<T> {
    /// The manifest names no hub endpoint — nothing to ask, not degraded.
    NoEndpoint,
    /// This machine holds no issuer material (agent-only machines import
    /// a node pack instead). NOTHING was minted or written — a read path
    /// never bootstraps a realm.
    NeverConfigured,
    /// Material is present but incomplete or unloadable — a distinct
    /// cause from both never-configured and mismatch (the remedy is
    /// restore/re-import, not import-from-scratch).
    MaterialUnusable(interflow_core::error::InterflowError),
    /// Trust failed: this machine's anchor does not verify the hub, or the
    /// hub declined this machine's credential (typed at the dial's origin
    /// as `InterflowError::TrustMismatch`).
    TrustMismatch(interflow_core::error::InterflowError),
    /// The dial could not get an answer from the hub (network, hub down,
    /// non-trust TLS failure).
    Unreachable(interflow_core::error::InterflowError),
    /// One answered query. The endpoint rides along so persisted
    /// artifacts (the steady-state snapshot among them) record WHERE the
    /// picture was captured.
    Reached { endpoint: String, value: T },
}

/// The shared plumbing behind every CLI operator query against a running
/// hub.
///
/// Load the manifest, mint a throwaway control credential from the issuer
/// store, run one query as a plain await on the caller's runtime. The dial
/// never mints realm material: a store with no issuer material answers
/// [`HubDialOutcome::NeverConfigured`] having written zero bytes — the
/// read path must never bootstrap a realm (2026-11-13: `ensure_realm`
/// here minted a fresh random CA that verified no existing hub, and the
/// observation face spent nine days calling the result "unreachable"
/// while the hub was healthy). `Err` is reserved for local failures
/// (manifest unreadable, credential mint); the dial itself answers with a
/// cause.
pub async fn with_hub_control_credential<T, F, Fut>(
    manifest_path: &Path,
    issuer_dir: &Path,
    op: &'static str,
    query: F,
) -> interflow_core::error::Result<HubDialOutcome<T>>
where
    F: FnOnce(String, PathBuf, PathBuf, PathBuf) -> Fut,
    Fut: std::future::Future<Output = interflow_core::error::Result<T>>,
{
    let manifest = Manifest::load(manifest_path).map_err(crate::runtime::pack_error)?;
    let endpoint = manifest_hub_endpoint(&manifest);
    if endpoint.is_empty() {
        return Ok(HubDialOutcome::NoEndpoint);
    }
    let issuer = IssuerStore::open(issuer_dir);
    match issuer.try_realm_issuer() {
        // Never configured: say so — minting a fresh CA here would forge a
        // trust anchor no existing hub will ever verify.
        Ok(None) => return Ok(HubDialOutcome::NeverConfigured),
        // Present but broken: its own cause, distinct from never-configured
        // and from mismatch. The identity error's own words lead the
        // message (e.g. "incomplete realm issuer pair under …") —
        // laundering it through `pack_error` would bury the cause under
        // "credential pack error", exactly the lie this enum exists to
        // end. The source chain rides along untouched.
        Err(e) => {
            return Ok(HubDialOutcome::MaterialUnusable(
                interflow_core::error::InterflowError::config(format!(
                    "issuer material under {} is present but unusable — {e}",
                    issuer_dir.display()
                ))
                .with_source(e),
            ));
        }
        Ok(Some(_)) => {}
    }
    let cred = ControlCredential::mint(&issuer, &manifest.realm.id)?;
    // Stateless recurrence naming: an entry line without its completion
    // line IS the in-flight marker — on disk, surviving the process (the
    // 2026-11-13 rebuild's replacement for the in-flight registry idea).
    // `Instrument` (not `.entered()`): an EnteredSpan is !Send, and these
    // futures ride Send async-command runtimes.
    use tracing::Instrument as _;
    let span = tracing::debug_span!("hub_control_call", op, endpoint = %endpoint);
    let started = std::time::Instant::now();
    let call = cred.call(&endpoint, query).instrument(span).await;
    // Logged on every outcome — a completion line must never be missing
    // for a call that returned; only a genuinely wedged one stays
    // entry-without-completion.
    tracing::debug!(
        op,
        endpoint = %endpoint,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "hub control call finished"
    );
    let out = match call {
        Ok(out) => out,
        // The cause was typed at the dial's origin (`control_plane_dial`);
        // this arm only carries it.
        Err(e) => {
            return Ok(
                if matches!(
                    e,
                    interflow_core::error::InterflowError::TrustMismatch { .. }
                ) {
                    HubDialOutcome::TrustMismatch(e)
                } else {
                    HubDialOutcome::Unreachable(e)
                },
            );
        }
    };
    Ok(HubDialOutcome::Reached {
        endpoint,
        value: out,
    })
}

/// How `plan apply` initializes the issuer-store backup on first touch of
/// an unconfigured store (`--no-issuer-backup` skips everything).
#[derive(Debug, Clone, Default)]
pub struct BackupInitOptions {
    /// Leave the store unbacked (CI, throwaway stores) — `doctor issuer`
    /// keeps flagging it.
    pub skip: bool,
    /// Encrypt to this age recipient (`age1...`) instead of generating a
    /// new offline identity — for operators who pre-generate their key.
    pub recipient: Option<String>,
    /// Directory versioned backups land in (default: `<issuer>-backups`).
    pub backup_dir: Option<PathBuf>,
    /// Also write the one-time generated identity to this path (e.g. a
    /// mounted USB stick) instead of only printing it.
    pub identity_out: Option<PathBuf>,
}

/// One-time backup setup for a store that has none. Already-configured
/// stores pass through silently — this runs on every apply, costs one
/// `backup.json` read, and only acts the first time (or the first time
/// after an operator opted out).
fn ensure_backup_configured(
    issuer_dir: &Path,
    opts: &BackupInitOptions,
    lines: &mut Vec<String>,
) -> interflow_core::error::Result<()> {
    use interflow_identity::backup as store_backup;
    if opts.skip {
        return Ok(());
    }
    if store_backup::config(issuer_dir)
        .map_err(crate::runtime::pack_error)?
        .is_some()
    {
        return Ok(());
    }
    let backup_dir = opts
        .backup_dir
        .clone()
        .unwrap_or_else(|| store_backup::default_backup_dir(issuer_dir));
    // The returned config carries the canonicalized backup dir — the one
    // absolute location every later run from any CWD will use; that is
    // what gets announced, not the input path.
    let (cfg, generated) = if let Some(recipient) = &opts.recipient {
        let cfg = store_backup::configure(
            issuer_dir,
            recipient,
            &backup_dir,
            store_backup::DEFAULT_RETENTION,
        )
        .map_err(crate::runtime::pack_error)?;
        (cfg, None)
    } else {
        let identity = store_backup::generate_identity().map_err(crate::runtime::pack_error)?;
        let cfg = store_backup::configure(
            issuer_dir,
            &identity.recipient,
            &backup_dir,
            store_backup::DEFAULT_RETENTION,
        )
        .map_err(crate::runtime::pack_error)?;
        (cfg, Some(identity))
    };
    pushln!(
        lines,
        "{} — every change now checkpoints an encrypted, versioned copy to {}",
        narration::action::BACKUP_CONFIGURED,
        cfg.backup_dir.display()
    );
    if let Some(identity) = generated {
        pushln!(
            lines,
            "  ┌─ ONE-TIME RECOVERY IDENTITY — store it OFFLINE (password manager / printed) ─┐"
        );
        pushln!(lines, "  │ {}", identity.secret);
        pushln!(
            lines,
            "  │ It is the ONLY key that can restore backups. It is never stored on this"
        );
        pushln!(
            lines,
            "  │ machine; losing it makes every backup permanently unreadable."
        );
        pushln!(
            lines,
            "  └──────────────────────────────────────────────────────────────────────────┘"
        );
        if let Some(out) = &opts.identity_out {
            interflow_util::atomic_write(
                out,
                format!("{}\n", identity.secret).as_bytes(),
                interflow_util::WriteMode::Set(0o600),
            )?;
            pushln!(
                lines,
                "  recovery identity also written to {} (0600) — move that medium offline",
                out.display()
            );
        }
    }
    Ok(())
}

pub async fn apply(
    manifest_path: &Path,
    issuer_dir: &Path,
    out_root: &Path,
    allow_shared: bool,
    backup: &BackupInitOptions,
    force_rerender: bool,
) -> interflow_core::error::Result<ApplyReport> {
    let mut lines = Vec::new();
    // One read feeds both the parsed struct and the declaration snapshot
    // recorded with the applied state — the two cannot diverge mid-apply.
    let manifest_text = std::fs::read_to_string(manifest_path)
        .map_err(interflow_core::error::InterflowError::from)?;
    let manifest = Manifest::parse(&manifest_text).map_err(crate::runtime::pack_error)?;
    enforce_store_binding(
        issuer_dir,
        &manifest,
        manifest_path,
        allow_shared,
        &mut lines,
    )?;
    // The issuer store is the deployment's entire signing capability — set
    // up its automatic backup BEFORE creating any material, so the very
    // first CA is captured by the very first checkpoint.
    ensure_backup_configured(issuer_dir, backup, &mut lines)?;
    let issuer = IssuerStore::open(issuer_dir);
    issuer.ensure_realm().map_err(crate::runtime::pack_error)?;
    issuer
        .ensure_policy_key()
        .map_err(crate::runtime::pack_error)?;
    for workspace in manifest.workspace.keys() {
        issuer
            .ensure_workspace(workspace)
            .map_err(crate::runtime::pack_error)?;
    }

    // The policy-only fast path: the identity/trust/dial face is verified
    // unchanged and only policy content moved → sign the next policy
    // generation and publish; no pack is re-rendered, no identity is
    // re-signed, no endpoint is touched.
    // The gate below is ONE decision ([`classify_fork`]) — the same
    // function `plan diff` narrates from, so the preview and the gate
    // cannot disagree about which fork apply takes.
    let face_now = identity_face_digest(&manifest)?;
    // The control-plane dial target — the gate's hub query and every
    // publish below share it.
    let endpoint = manifest_hub_endpoint(&manifest);

    // The derived tree converges FIRST, on every path — through the gate or
    // past it, minting or not. It carries no identity and nothing
    // hot-reloads it, so no fork has a reason to skip it; and a derived
    // write that fails must fail before anything is minted, never after.
    // The vintage digest is the manifest's exact bytes — the same read the
    // parsed struct came from.
    let derived_files = render::derived_set(
        &manifest,
        &interflow_util::sha256_hex(manifest_text.as_bytes()),
    )?;
    let (fork, verdict, derived);
    // The applied baseline outlives `fork`: the fork borrows it.
    let baseline: Option<(Option<AppliedState>, Option<String>)>;
    if force_rerender {
        // The operator's explicit exit from the gate — not a fork the gate
        // decided, which is why the read face has no equivalent: diff never
        // bypasses anything. The derived tree has no gate to bypass.
        pushln!(lines, "{}", narration::force_rerender_notice());
        fork = None;
        verdict = None;
        derived = derived::probe(out_root, &derived_files);
    } else {
        // Read the baseline only when the gate runs: --force-rerender must
        // succeed past a damaged baseline (it is the documented recovery).
        baseline = Some((
            issuer.applied_state().map_err(crate::runtime::pack_error)?,
            issuer
                .applied_manifest_text()
                .map_err(crate::runtime::pack_error)?,
        ));
        let inputs = ForkInputs {
            issuer_dir,
            out_root,
            manifest: &manifest,
            derived: &derived_files,
            baseline: baseline
                .as_ref()
                .and_then(|(prev, snapshot)| prev.as_ref().map(|prev| (prev, snapshot.as_deref()))),
            face_now: &face_now,
        };
        // The hub dial is the gate's own, queried only when the decision
        // reaches the watermark step (the same laziness the inline gate
        // had: a policy-only or full render never dials for the gate).
        let gate = classify_fork(&inputs, || {
            hub_watermarks_with_ephemeral_credential(&issuer, &manifest.realm.id, &endpoint)
        })
        .await?;
        fork = Some(gate.fork);
        verdict = gate.verdict;
        derived = gate.derived;
    }
    derived::converge(out_root, &derived_files, &derived)?;
    // The reading the gate took BEFORE the convergence is the one both
    // faces report: it says what the front proxy is missing, which is what
    // the tree looked like before this apply healed dist.
    let front_proxy_handoff = derived.front_proxy_handoff();
    // Every fork leaves through one exit: the front-proxy handoff — the one
    // step no lane delivers — is appended once, here, whatever was minted.
    let finish =
        |lines: Vec<String>, generation: u64| -> interflow_core::error::Result<ApplyReport> {
            let mut lines = lines;
            if front_proxy_handoff {
                for line in narration::front_proxy_handoff_action(
                    out_root,
                    derived.nginx_first_render(),
                    &derived.nginx_superseded(),
                    manifest.ingress.keys().next().map(String::as_str),
                ) {
                    lines.push(line);
                }
            }
            Ok(ApplyReport {
                lines,
                generation,
                front_proxy_handoff,
            })
        };

    let policy_moved = matches!(
        verdict,
        Some(BaselineVerdict::FaceUnchanged {
            policy_moved: true,
            ..
        })
    );
    // The forks that render no pack each land on their generation here;
    // `None` is the full render, which runs below. `render_scope` narrows
    // that render to the packs whose face moved (or whose tree is stale);
    // `None` means every declared pack.
    let mut render_scope: Option<PackIds> = None;
    let landed = match fork {
        None => None,
        Some(ApplyFork::FullRender(reason)) => {
            match reason {
                // A stale tree outranks everything else the unchanged-face
                // branch might have done (the policy-only fast path would
                // leave it stale forever); the render below fixes the tree
                // and carries whatever else is pending.
                FullRenderReason::StaleTree { affected, facts } => {
                    pushln!(
                        lines,
                        "{}",
                        narration::pack_tree_stale_action(&facts, &affected)
                    );
                    if policy_moved {
                        pushln!(lines, "{}", narration::fast_path_superseded());
                    }
                    render_scope = Some(affected);
                }
                // First render renders everything; an identity edit only
                // the packs whose face moved.
                FullRenderReason::IdentityEdit { affected } => {
                    render_scope = Some(affected);
                }
                FullRenderReason::FirstRender => {}
            }
            None
        }
        Some(ApplyFork::PolicyOnly { prev, cache_stale }) => {
            // Every path below records the digest freshly computed from
            // the declaration: the policy-only record does so by
            // construction.
            if cache_stale {
                pushln!(lines, "{}", narration::baseline_cache_refresh_action());
            }
            Some(
                apply_policy_only(
                    &issuer,
                    &manifest,
                    &manifest_text,
                    prev,
                    out_root,
                    None,
                    &mut lines,
                )
                .await?,
            )
        }
        Some(ApplyFork::NoOp {
            prev,
            cache_stale,
            watermarks,
        }) => {
            // Watermark-aware no-op gate (2026-10-06 fix): a digest
            // match alone no longer proves "applied" — the bookkeeping
            // may sit below a split it cannot see (node state mirrors,
            // a reinstalled hub, another operator's higher publish).
            // Only when EVERY observable watermark — including, since
            // the 2026-10-07 fix, what the hub actually SERVES —
            // agrees with the bookkeeping is this a true no-op.
            if cache_stale {
                // Bookkeeping only: same generation, same policy, same
                // packs — the digest cache refreshed from the
                // declaration the snapshot already proved unchanged.
                pushln!(lines, "{}", narration::baseline_cache_refresh_action());
                issuer
                    .record_applied(
                        &AppliedState {
                            stripped_manifest_digest: face_now.clone(),
                            policy_generation: prev.policy_generation,
                            policy_digest: prev.policy_digest.clone(),
                            packs: prev.packs.clone(),
                        },
                        Some(&manifest_text),
                        AppliedKind::BaselineRestamp,
                    )
                    .map_err(crate::runtime::pack_error)?;
            }
            pushln!(
                lines,
                "{}",
                narration::already_applied(
                    prev.policy_generation,
                    cache_stale,
                    front_proxy_handoff
                )
            );
            if !endpoint.is_empty() && watermarks.hub.is_none() {
                pushln!(
                    lines,
                    "  hub {endpoint} unreachable — its serving generation was not \
                     verified; re-run apply once the hub is reachable"
                );
            } else if watermarks.hub.is_some_and(|hub| hub.serving.is_none()) {
                pushln!(
                    lines,
                    "  hub {endpoint} did not report its serving generation (an older hub \
                     build) — serving was not verified; upgrade the hub to close the gap"
                );
            }
            Some(prev.policy_generation)
        }
        Some(ApplyFork::Republish {
            prev,
            cache_stale,
            watermarks,
            divergence,
        }) => {
            if cache_stale {
                pushln!(lines, "{}", narration::baseline_cache_refresh_action());
            }
            pushln!(
                lines,
                "{}",
                narration::watermarks_diverged_action(&watermarks, &divergence)
            );
            Some(
                apply_policy_only(
                    &issuer,
                    &manifest,
                    &manifest_text,
                    prev,
                    out_root,
                    watermarks.hub,
                    &mut lines,
                )
                .await?,
            )
        }
    };
    if let Some(generation) = landed {
        return finish(lines, generation);
    }

    // Generation continuity (2026-10-06 fix): the identity face changed, so
    // every pack re-renders — but the policy generation RIDES ON, minted
    // above every observable watermark (issuer bookkeeping, the dist tree's
    // signed artifacts — including the node state mirrors — and the running
    // hub's floor). The former hard reset to 1 froze every online agent
    // holding a higher watermark: anti-rollback refused all subsequent
    // policies, silently.
    let (floor, hub) = policy_mint_floor(
        &issuer,
        out_root,
        &endpoint,
        &manifest.realm.id,
        None,
        &mut lines,
    )
    .await;
    let mut render_generation = floor + 1;
    let mut recorded_policy_generation = render_generation;
    let mut published = false;
    let mut rendered_packs = Vec::new();
    // The dist tree is a reproducible build artifact: every base pack is
    // published atomically (a GUI leg may run straight from it), with no
    // `.previous` left beside the bases — rollback is a re-render. The
    // offline tier's revocation snapshot is folded in while staged.
    let offline = manifest.identity.mode == interflow_identity::manifest::IdentityMode::Offline;
    let embed_snapshot = |dir: &Path, horizon: u64| {
        embed_revocation_snapshot(&issuer, issuer_dir, &manifest, dir, horizon)
    };
    let embed_snapshot: Option<SnapshotEmbed<'_>> = offline.then_some(&embed_snapshot);
    let signer = issuer.policy_signer().map_err(crate::runtime::pack_error)?;
    for attempt in 0..2 {
        // An identity edit only re-renders pack-material generations.
        // Policy documents keep their scope's lineage, so an unchanged
        // workspace slice is not re-signed just because a pack was.
        let (artifacts, legacy_artifacts) = artifact_policy_digests(out_root);
        let mut generations = scoped_policy_generations(
            &manifest,
            &artifacts,
            legacy_artifacts,
            hub.as_ref(),
            render_generation,
        )?;
        // A full render always continues the realm document's lineage (the
        // pre-slice contract: an identity apply mints above every
        // watermark). Workspace slices keep their own generations, so an
        // unchanged tenant is not re-signed just because a pack was.
        generations.realm = render_generation;
        recorded_policy_generation = generations.realm;
        let policies = PolicyBundle::signed(&manifest, &generations, &signer)
            .map_err(crate::runtime::pack_error)?;
        rendered_packs.clear();
        // Only the packs whose identity face moved (or whose tree is stale)
        // re-render. Each pack's generation is its OWN lineage: the on-disk
        // pack.toml + 1, so an untouched pack keeps its material generation.
        let targets: Vec<(PackId, PackKind, String)> = declared_packs(&manifest)
            .into_iter()
            .filter(|(pack, _)| {
                render_scope
                    .as_ref()
                    .is_none_or(|scope| scope.contains(pack))
            })
            .map(|(_, (kind, node))| (format!("{}/{}", kind.as_str(), node), kind, node))
            .collect();
        for (_, kind, node) in &targets {
            let out = out_root
                .join("packs")
                .join(format!("{}-{node}", kind.as_str()));
            let pack_generation =
                next_pack_generation(&out_root.join("packs"), kind.as_str(), node);
            let pack = match kind {
                PackKind::Hub => {
                    publish_pack(&out, BackupPolicy::Discard, embed_snapshot, |staged| {
                        HubCredentialPack::render_with_policies(
                            &issuer,
                            &manifest,
                            node,
                            pack_generation,
                            &policies,
                            staged,
                        )
                        .map_err(crate::runtime::pack_error)
                    })?
                }
                PackKind::Ingress => {
                    publish_pack(&out, BackupPolicy::Discard, embed_snapshot, |staged| {
                        IngressCredentialPack::render_with_policies(
                            &issuer,
                            &manifest,
                            node,
                            pack_generation,
                            &policies,
                            staged,
                        )
                        .map_err(crate::runtime::pack_error)
                    })?
                }
                PackKind::Agent => {
                    publish_pack(&out, BackupPolicy::Discard, embed_snapshot, |staged| {
                        AgentCredentialPack::render_with_policies(
                            &issuer,
                            &manifest,
                            node,
                            pack_generation,
                            &policies,
                            staged,
                        )
                        .map_err(crate::runtime::pack_error)
                    })?
                }
            };
            rendered_packs.push(pack);
        }

        // Mirror the same documents into dist/policy: the manual
        // distribution channel must never trail what the packs embed.
        let bundle_dir = out_root.join("policy");
        policies
            .realm
            .save_at(&bundle_dir)
            .map_err(crate::runtime::pack_error)?;
        for (workspace, slice) in &policies.slices {
            slice
                .save_at(&bundle_dir.join("workspaces").join(workspace))
                .map_err(crate::runtime::pack_error)?;
        }

        // Publish: the identity change's policy face reaches every online
        // agent within one watch interval (≤10s); the pack swap that
        // follows carries only the identity face. One distribution rhythm,
        // both faces. Unchanged scopes are skipped.
        let mut conflict = None;
        let mut stop = false;
        for (workspace, slice) in &policies.slices {
            let scope_generation = generations.generation_for(workspace);
            if !scope_needs_publish(&artifacts, hub.as_ref(), workspace, scope_generation) {
                continue;
            }
            let (bytes, signature) = slice
                .policy
                .signed(&signer)
                .map_err(crate::runtime::pack_error)?;
            match publish_with_ephemeral_credential(
                &issuer,
                &manifest.realm.id,
                &endpoint,
                &bytes,
                &signature,
                workspace,
                &mut lines,
            )
            .await
            {
                PublishResult::Published(_) => {}
                PublishResult::Conflict(hub_floor) => {
                    conflict = Some(hub_floor);
                    break;
                }
                PublishResult::Unreachable | PublishResult::Rejected => {
                    stop = true;
                    break;
                }
            }
        }
        if let Some(hub_floor) = conflict {
            if attempt == 0 {
                pushln!(
                    lines,
                    "  hub floor is generation {hub_floor} (advanced since the pre-flight query) \
                     — re-rendering packs at {} and retrying",
                    hub_floor + 1
                );
                render_generation = hub_floor + 1;
                continue;
            }
            break;
        }
        if stop {
            break;
        }
        if !scope_needs_publish(&artifacts, hub.as_ref(), "", generations.realm) {
            published = true;
            break;
        }
        let (policy_bytes, policy_signature) = policies
            .realm
            .policy
            .signed(&signer)
            .map_err(crate::runtime::pack_error)?;
        match publish_with_ephemeral_credential(
            &issuer,
            &manifest.realm.id,
            &endpoint,
            &policy_bytes,
            &policy_signature,
            "",
            &mut lines,
        )
        .await
        {
            PublishResult::Published(accepted) => {
                recorded_policy_generation = accepted;
                published = true;
                break;
            }
            PublishResult::Conflict(hub_floor) if attempt == 0 => {
                pushln!(
                    lines,
                    "  hub floor is generation {hub_floor} (advanced since the pre-flight query) \
                     — re-rendering packs at {} and retrying",
                    hub_floor + 1
                );
                render_generation = hub_floor + 1;
            }
            // Second conflict, an outright refusal, or an unreachable hub:
            // narrated by the publish helper; the packs + dist/policy mirror
            // stand for manual distribution.
            PublishResult::Conflict(_) | PublishResult::Rejected | PublishResult::Unreachable => {
                break;
            }
        }
    }
    if !published {
        pushln!(
            lines,
            "{}",
            narration::manual_distribution(&out_root.join("policy"))
        );
    }
    // Close the staging windows this render supersedes: the bases now sit at
    // `render_generation`, minted above every staging watermark (the floor
    // scans them), so every surviving `-genN` directory of the rendered
    // nodes is strictly older than its base — the same janitor rotate runs
    // at its close. Until 0.11.x apply re-rendered the bases and forgot the
    // staging family entirely, which is exactly how consumed shells
    // accumulated beside advanced bases.
    let packs_root = out_root.join("packs");
    for pack in &rendered_packs {
        sweep_superseded_staging(
            &mut lines,
            &packs_root,
            pack.metadata.kind.as_str(),
            &pack.metadata.node,
            pack.metadata.generation,
        );
    }
    // Offline tier: fold the issuer store's current deny list into every
    // rendered pack as a CRL snapshot (trust/crls/) — the same contract
    // rotate applies, so "offline packs carry their embedded revocation
    // snapshot" holds from generation 1 (the CRL source is statically the
    // embedded snapshot; a pack without it would fail loud as a render
    // defect at every consumer). Freshness horizon = the new leaves' own
    // lifetime.
    if offline {
        pushln!(lines, "{}", narration::embedded_revocation_snapshot());
        // Deliver the same deny list to the running hub over the control
        // plane — the offline tier has no pull lane of its own, so the
        // render pushes: the hub hot-swaps onto the fresh CRLs without a
        // node install + restart (idempotent by crl_number).
        publish_crls_with_ephemeral_credential(
            &issuer,
            &manifest.realm.id,
            &endpoint,
            &issuer_crl_material(issuer_dir),
            &mut lines,
        )
        .await;
    }
    if manifest.public_tls.mode == PublicTlsMode::Acme {
        for host in manifest.route.iter().map(|r| r.host.as_str()) {
            pushln!(
                lines,
                "note: public TLS mode is ACME for {host}: point DNS at the ingress and \
                 ensure ports 80/443 are reachable; if a front proxy occupies them, switch \
                 [public_tls].mode to \"frontend-proxy\""
            );
        }
    }

    // Record the applied state — the diff base for the next apply's
    // policy-only fast path (packs carry the render-time policy snapshot;
    // a later policy-only update rides its own generation track, continued
    // from THIS generation — the counter never resets).
    // The map is bookkeeping for the whole rendered tree, not just this
    // render's subset: keep unrendered packs' entries and drop the nodes
    // the declaration retired.
    let mut packs = issuer
        .applied_state()
        .map_err(crate::runtime::pack_error)?
        .map_or_else(BTreeMap::new, |state| state.packs);
    for pack in &rendered_packs {
        if let Some(digest) = PackStamp::digest_of(&pack.dir) {
            packs.insert(pack.metadata.node.clone(), digest);
        }
    }
    let declared_nodes: BTreeSet<&str> = manifest
        .mesh
        .hub
        .keys()
        .chain(manifest.ingress.keys())
        .chain(manifest.agent.keys())
        .map(String::as_str)
        .collect();
    packs.retain(|node, _| declared_nodes.contains(node.as_str()));
    issuer
        .record_applied(
            &AppliedState {
                stripped_manifest_digest: face_now,
                policy_generation: recorded_policy_generation,
                policy_digest: policy_digest_at(&manifest, recorded_policy_generation)?,
                packs,
            },
            Some(&manifest_text),
            AppliedKind::FullRender,
        )
        .map_err(crate::runtime::pack_error)?;

    pushln!(lines, "{}", narration::applied(manifest_path, out_root));
    pushln!(
        lines,
        "  issuer store: {} (keep secret — never distribute)",
        issuer_dir.display()
    );
    for node in manifest.mesh.hub.keys() {
        pushln!(
            lines,
            "  hub      {node}: {}",
            out_root.join("packs").join(format!("hub-{node}")).display()
        );
    }
    for node in manifest.ingress.keys() {
        pushln!(
            lines,
            "  ingress  {node}: {}",
            out_root
                .join("packs")
                .join(format!("ingress-{node}"))
                .display()
        );
    }
    for node in manifest.agent.keys() {
        pushln!(
            lines,
            "  agent    {node}: {}",
            out_root
                .join("packs")
                .join(format!("agent-{node}"))
                .display()
        );
    }
    if !manifest.mesh.hub.is_empty() || !manifest.ingress.is_empty() {
        pushln!(lines, "deploy, per server:");
        pushln!(
            lines,
            "  1. interflow-cli plan stage --host <kind>/<node>   # minimal verified tree: bin/ + pack + tar"
        );
        pushln!(
            lines,
            "     (one machine, several nodes: add --with <kind>/<node> per extra node — one tree, one install)"
        );
        pushln!(
            lines,
            "  2. scp stage/<kind>-<node>.tar (+ .sha256) to the server, sha256sum -c, untar"
        );
        pushln!(
            lines,
            "  3. bash install.sh --verify-staging && sudo bash install.sh   # user, dirs, bin/ (no units)"
        );
        pushln!(
            lines,
            "  4. per node:  sudo interflow-cli node install --pack packs/<kind>-<node>   # pack + unit + enable"
        );
        pushln!(
            lines,
            "  or encrypt:  interflow-cli pack seal --pack packs/<kind>-<node> --generate-passphrase"
        );
        if render::has_registrar(&manifest) {
            pushln!(
                lines,
                "  registrar host: follow the bootstrap in systemd/interflow-registrar.service"
            );
        }
    }
    // The version-skew verdict: the remote half of this migration is the
    // "deploy, per server" block above (bin/ ships with the pack); the
    // LOCAL half — GUI legs running packs straight from this dist tree —
    // had no narration at all until the 2026-11-16 incident.
    if let Some(verdict) = local_engine_skew_verdict() {
        pushln!(lines, "{verdict}");
    }
    if render::has_registrar(&manifest) {
        pushln!(
            lines,
            "registrar server: copy the issuer store to {}/registrar/issuer,",
            render::DEFAULT_INSTALL_ROOT
        );
        pushln!(
            lines,
            "  then run the certificate command recorded in systemd/interflow-registrar.service"
        );
    }
    // (The front-proxy handoff is not printed here: every fork leaves
    // through `finish`, which appends it once.)
    finish(lines, recorded_policy_generation)
}

pub fn rotate(
    manifest_path: &Path,
    issuer_dir: &Path,
    node: &str,
    current_pack: Option<&Path>,
    out: Option<&Path>,
    allow_shared: bool,
) -> interflow_core::error::Result<Vec<String>> {
    let mut lines = Vec::new();
    // One read feeds both the parsed struct and the declaration snapshot
    // recorded with the refreshed applied state.
    let manifest_text = std::fs::read_to_string(manifest_path)
        .map_err(interflow_core::error::InterflowError::from)?;
    let manifest = Manifest::parse(&manifest_text).map_err(crate::runtime::pack_error)?;
    enforce_store_binding(
        issuer_dir,
        &manifest,
        manifest_path,
        allow_shared,
        &mut lines,
    )?;
    let issuer = IssuerStore::open(issuer_dir);
    issuer.ensure_realm().map_err(crate::runtime::pack_error)?;
    issuer
        .ensure_policy_key()
        .map_err(crate::runtime::pack_error)?;
    for workspace in manifest.workspace.keys() {
        issuer
            .ensure_workspace(workspace)
            .map_err(crate::runtime::pack_error)?;
    }
    let (kind, name) = node.split_once('/').ok_or_else(|| {
        interflow_core::error::InterflowError::config(
            "node must be `ingress/<name>`, `agent/<name>` or `hub/<name>`",
        )
    })?;
    // The generation number is self-describing in pack.toml and valid across
    // format vintages — and rotate REPLACES the pack, it does not consume
    // it, so the strict loader's usability gate has no business here. A
    // retired-vintage pack stays rotatable.
    let next_generation = match current_pack {
        Some(path) => pack_generation_of(path).map_err(crate::runtime::pack_error)? + 1,
        None => 1,
    };
    let out_dir: PathBuf = out.map_or_else(
        || {
            let base = current_pack.map_or_else(
                || PathBuf::from("dist/packs"),
                |p| p.parent().unwrap_or_else(|| Path::new(".")).to_path_buf(),
            );
            base.join(format!("{kind}-{name}-gen{next_generation}"))
        },
        ToOwned::to_owned,
    );
    // An explicit `--out` onto a pack that already exists replaces it in
    // place — the shape that rewrites a RUNNING node's directory. The
    // publish primitive makes that atomic and keeps the previous install
    // as `<out>.previous`; the narration below then names the step that
    // makes the new generation take effect (a restart) instead of the
    // generic "distribute" step. A directory that exists but is not a pack
    // is never replaced wholesale.
    let in_place = out.is_some() && out_dir.join("pack.toml").is_file();
    if out.is_some() && out_dir.exists() && !in_place {
        return Err(interflow_core::error::InterflowError::config(format!(
            "{} already exists and is not a pack directory — refusing to replace it",
            out_dir.display()
        )));
    }
    // Offline tier: fold the issuer store's current deny list into the new
    // pack as a CRL snapshot (trust/crls/) — revocation travels with the
    // pack, no distribution service needed. Freshness horizon = the new
    // leaf's own lifetime. It is folded in while staged, so the pack that
    // goes live is complete.
    let offline = manifest.identity.mode == interflow_identity::manifest::IdentityMode::Offline;
    let embed_snapshot = |dir: &Path, horizon: u64| {
        embed_revocation_snapshot(&issuer, issuer_dir, &manifest, dir, horizon)
    };
    let embed_snapshot: Option<SnapshotEmbed<'_>> = offline.then_some(&embed_snapshot);
    // Policy documents keep their own scope lineages across a rotate: the
    // pack's identity generation advances, the policy generation does not
    // (bumping it would put the rotated node's watermark above what the hub
    // serves — the 2026-10-06 lineage-freeze class).
    let current_policy_dir = current_pack.map(|pack| pack.join("policy"));
    let current_flat_generation = current_policy_dir
        .as_deref()
        .and_then(|dir| policy_toml_generation(&dir.join("policy.toml")))
        .unwrap_or(1);
    let mut generations = PolicyGenerations {
        realm: current_flat_generation,
        workspaces: BTreeMap::new(),
    };
    for workspace in manifest.workspace.keys() {
        let generation = current_policy_dir
            .as_deref()
            .and_then(|dir| {
                policy_toml_generation(&dir.join("workspaces").join(workspace).join("policy.toml"))
            })
            .unwrap_or(current_flat_generation);
        generations.workspaces.insert(workspace.clone(), generation);
    }
    if kind == "agent"
        && let Some(agent) = manifest.agent.get(name)
    {
        // An agent pack's flat document IS its workspace slice.
        generations
            .workspaces
            .insert(agent.workspace.clone(), current_flat_generation);
    }
    let policies = PolicyBundle::signed(
        &manifest,
        &generations,
        &issuer.policy_signer().map_err(crate::runtime::pack_error)?,
    )
    .map_err(crate::runtime::pack_error)?;
    let pack = publish_pack(
        &out_dir,
        if in_place {
            BackupPolicy::Keep
        } else {
            BackupPolicy::Discard
        },
        embed_snapshot,
        |staged| match kind {
            "ingress" => IngressCredentialPack::render_with_policies(
                &issuer,
                &manifest,
                name,
                next_generation,
                &policies,
                staged,
            )
            .map_err(crate::runtime::pack_error),
            "hub" => HubCredentialPack::render_with_policies(
                &issuer,
                &manifest,
                name,
                next_generation,
                &policies,
                staged,
            )
            .map_err(crate::runtime::pack_error),
            "agent" => AgentCredentialPack::render_with_policies(
                &issuer,
                &manifest,
                name,
                next_generation,
                &policies,
                staged,
            )
            .map_err(crate::runtime::pack_error),
            other => Err(interflow_core::error::InterflowError::config(format!(
                "unknown node kind {other:?} (expected ingress, agent or hub)"
            ))),
        },
    )?;
    if offline {
        pushln!(
            lines,
            "  embedded revocation snapshot in trust/crls/ (covers every issuer)"
        );
    }
    // Rotate advances one pack's identity generation only. The policy
    // bookkeeping rides along untouched: policy documents keep their scope
    // lineages, and rotate embeds the current ones. The face digest also
    // rides along — rotate re-renders one node, it does not verify the
    // declaration's face against the baseline (that is apply's job).
    if let Some(applied) = issuer.applied_state().map_err(crate::runtime::pack_error)? {
        issuer
            .record_applied(&applied, Some(&manifest_text), AppliedKind::Rotate)
            .map_err(crate::runtime::pack_error)?;
    }
    pushln!(
        lines,
        "✔ rotated {node} → generation {} at {}",
        next_generation,
        out_dir.display()
    );
    let replaced_self = current_pack.is_some_and(|old| same_directory(old, &out_dir));
    if in_place {
        pushln!(
            lines,
            "  in place: the previous install is kept at {}",
            publish::previous_path(&out_dir).display()
        );
    }
    // The old pack is a different directory only when the render did not
    // replace it; the "stays valid" line would be false in place.
    if let Some(old) = current_pack.filter(|_| !replaced_self) {
        pushln!(
            lines,
            "  rollback: the old pack at {} stays valid until its own expiry",
            old.display()
        );
    }
    // 方案C: the closing janitorial sweep — this render supersedes every
    // earlier staging window of the node.
    if let Some(base) = out_dir.parent() {
        sweep_superseded_staging(&mut lines, base, kind, name, next_generation);
    }
    if in_place {
        pushln!(
            lines,
            "  next: restart the node running this directory onto generation \
             {next_generation}, then:"
        );
    } else {
        pushln!(
            lines,
            "  next: distribute the new pack, restart the node, then:"
        );
    }
    pushln!(
        lines,
        "    interflow-cli identity inspect --pack {}",
        out_dir.display()
    );
    pushln!(
        lines,
        "    interflow-cli doctor {} --pack {}",
        kind,
        out_dir.display()
    );
    // Same verdict as apply's: rotate rewrites a consumed pack too, and
    // the local-GUI ordering hazard is identical.
    if let Some(verdict) = local_engine_skew_verdict() {
        pushln!(lines, "{verdict}");
    }
    let _ = pack;
    Ok(lines)
}

/// The version-skew verdict for any render that rewrote consumed packs:
/// when this machine's installed GUI engine predates this CLI's build,
/// its legs (running packs straight from the dist tree) will meet a
/// node.toml their older engine refuses on Start — the migration's
/// ordering hazard, narrated at the moment it is created instead of one
/// failed Start at a time. Evidence is deterministic (the installed
/// bundle's embedded tag, exactly-one or silent); remote legs need no
/// verdict — the per-server deploy steps ship the engine with the pack.
fn local_engine_skew_verdict() -> Option<String> {
    let gui_tag = crate::deployment::installed_gui_build_tag()?;
    interflow_buildinfo::tag_lags(&gui_tag, interflow_buildinfo::BUILD_TAG)
        .filter(|lags| *lags)
        .map(|_| narration::local_gui_engine_skew(&gui_tag))
}

/// Folds the offline tier's revocation snapshot into a staged pack (see
/// `embed_revocation_snapshot`): the post-render step [`publish_pack`] runs
/// before the tree goes live.
type SnapshotEmbed<'a> =
    &'a (dyn Fn(&Path, u64) -> interflow_core::error::Result<()> + Send + Sync);

/// One pack's trip through the publish primitive — the only way this
/// module puts a pack on disk. Everything happens in staging: the render,
/// then (offline tier) the revocation snapshot folded into `SHA256SUMS`,
/// so the tree that goes live is complete and loadable at every instant.
/// Before this, both `plan apply` and `rotate --out` rendered straight into
/// the target file by file: for the whole write window the directory failed
/// every loader's digest check (a running node's lifecycle tick landing
/// there failed closed), a render that died midway left a live pack mixed
/// old and new, and files a re-render no longer issued survived — a removed
/// workspace's ingress credential stayed on disk, blessed into the new
/// manifest. A staged tree is built from scratch, so a stale file cannot
/// survive, and an invalid render never reaches the target at all.
fn publish_pack(
    target: &Path,
    backup: BackupPolicy,
    embed_snapshot: Option<SnapshotEmbed<'_>>,
    render: impl FnOnce(&Path) -> interflow_core::error::Result<IssuedPack>,
) -> interflow_core::error::Result<IssuedPack> {
    let staging = publish::stage(target).map_err(crate::runtime::pack_error)?;
    let mut issued = render(staging.path())?;
    if let Some(embed) = embed_snapshot {
        embed(staging.path(), issued.metadata.leaf_ttl_secs)?;
    }
    // The operator machine renders as itself and the dist tree serves
    // whoever reads it — the caller keeps the tree. Ownership becomes the
    // service user's only at `node install` time on the server.
    publish::publish(staging, target, backup, Ownership::Caller)
        .map_err(crate::runtime::pack_error)?;
    target.clone_into(&mut issued.dir);
    Ok(issued)
}

/// Whether two paths name the same directory (symlinks and relative
/// spellings resolved; an unresolvable path compares by its own bytes).
fn same_directory(a: &Path, b: &Path) -> bool {
    let resolve = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    resolve(a) == resolve(b)
}

/// The staging-window janitor shared by rotate and the full-render apply:
/// staging directories of generations BELOW `floor_generation` for this node
/// are superseded — remove them so the dist tree (and the GUI Packs view)
/// does not accumulate consumed shells. Strictly scoped: the directory name
/// must be exactly this node's staging name at a lower generation, AND the
/// directory's own pack must agree on node + generation (the lenient probe)
/// — base packs, other nodes' directories (including look-alike names) and
/// unreadable candidates are never touched. Best-effort by design: callers
/// invoke it only after their own success; a failed removal is a warning
/// line, never a failure.
fn sweep_superseded_staging(
    lines: &mut Vec<String>,
    packs_root: &Path,
    kind: &str,
    name: &str,
    floor_generation: u64,
) {
    let staging_prefix = format!("{kind}-{name}-gen");
    let mut cleaned = Vec::new();
    let mut warnings = Vec::new();
    if let Ok(entries) = std::fs::read_dir(packs_root) {
        for entry in entries.flatten() {
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = dir_name.strip_prefix(&staging_prefix) else {
                continue;
            };
            let Ok(staging_gen) = suffix.parse::<u64>() else {
                continue;
            };
            if staging_gen >= floor_generation {
                continue;
            }
            let agrees = interflow_identity::pack_node_and_generation_of(&entry.path())
                .is_ok_and(|(node, generation)| node == name && generation == staging_gen);
            if !agrees {
                continue;
            }
            match std::fs::remove_dir_all(entry.path()) {
                Ok(()) => cleaned.push(dir_name),
                Err(e) => warnings.push(format!("{dir_name}: {e}")),
            }
        }
    }
    for dir_name in cleaned {
        pushln!(
            lines,
            "  cleaned staging: {dir_name} (superseded by generation {floor_generation})"
        );
    }
    for warning in warnings {
        pushln!(
            lines,
            "  warning: could not clean superseded staging {warning}"
        );
    }
}

/// The workspaces one rendered pack's trust bundle anchors, derived from
/// the staged pack's own `pack.toml` (the embed closure runs after the
/// render wrote it).
fn rendered_pack_trust(manifest: &Manifest, pack_dir: &Path) -> Vec<String> {
    interflow_identity::pack_kind_node_realm_of(pack_dir)
        .ok()
        .and_then(|(kind, node, _)| {
            pack_trust_workspaces(manifest, &format!("{}-{node}", kind.as_str()))
        })
        .unwrap_or_default()
}

/// Builds a CRL per relevant issuer from the deny list and writes them into
/// `<pack>/trust/crls/`, then re-folds `SHA256SUMS` so the snapshot is
/// tamper-evident alongside the rest of the pack.
fn embed_revocation_snapshot(
    issuer: &IssuerStore,
    issuer_dir: &Path,
    manifest: &Manifest,
    out_dir: &Path,
    horizon_secs: u64,
) -> interflow_core::error::Result<()> {
    use interflow_identity::revocation::build_crl_with_horizon;
    use std::collections::BTreeSet;

    let list = RevocationList::load(issuer_dir).map_err(crate::runtime::pack_error)?;
    let mut by_issuer: BTreeMap<String, Vec<RevocationEntry>> = BTreeMap::new();
    for entry in &list.entries {
        by_issuer
            .entry(entry.issuer.clone())
            .or_default()
            .push(entry.clone());
    }
    // Embed CRLs only for the issuers THIS pack trusts (control + its
    // workspace anchors + the deny-list issuers inside that set): a revoke
    // in a workspace the pack does not trust must not change its bytes.
    let trust_workspaces = rendered_pack_trust(manifest, out_dir);
    let mut issuers: BTreeSet<String> = BTreeSet::from(["control".to_owned()]);
    issuers.extend(
        trust_workspaces
            .iter()
            .map(|workspace| format!("workspace/{workspace}")),
    );
    issuers.extend(
        by_issuer
            .keys()
            .filter(|issuer_name| issuer_in_trust_scope(issuer_name, &trust_workspaces))
            .cloned(),
    );
    let dir = out_dir.join("trust").join("crls");
    std::fs::create_dir_all(&dir)?;
    let horizon = time::Duration::seconds(i64::try_from(horizon_secs).unwrap_or(i64::MAX));
    for issuer_name in issuers {
        let loaded = match issuer_name.as_str() {
            "control" => issuer.realm_issuer().map_err(crate::runtime::pack_error)?,
            ws => issuer
                .workspace_issuer(ws.trim_start_matches("workspace/"))
                .map_err(crate::runtime::pack_error)?,
        };
        let entries = by_issuer.get(&issuer_name).cloned().unwrap_or_default();
        let crl = build_crl_with_horizon(&loaded, &entries, list.next_crl_number, horizon)
            .map_err(crate::runtime::pack_error)?;
        let path = dir.join(format!("{}.crl.pem", issuer_name.replace('/', "-")));
        std::fs::write(&path, crl)?;
    }
    interflow_identity::pack::render::write_digests(out_dir).map_err(crate::runtime::pack_error)?;
    Ok(())
}

pub async fn revoke(
    issuer_dir: &Path,
    pack_dir: &Path,
    reason: &str,
    manifest_path: Option<&Path>,
    include_active_credentials: bool,
) -> interflow_core::error::Result<Vec<String>> {
    let mut lines = Vec::new();
    // The revocation lane reads the certificates directly instead of
    // CredentialPack::load: everything the deny list needs (serial, issuer
    // attribution) lives in the certs themselves, and revoking is the one
    // operation that must work exactly when a pack is NOT usable — a
    // retired format vintage, a damaged pack.toml, a leaked legacy copy on
    // a compromised node. The usability gate never blocks the emergency
    // lane.
    //
    // Two revocation domains, owned by different things:
    // - `identity/*.crt` is the PACK's own bootstrap material — revoking a
    //   pack always denies it.
    // - `state/credentials` is the NODE's renewal ledger: it follows the
    //   node across pack generations (an update carries it over verbatim),
    //   so the same pointer can equally belong to a live node or to a
    //   retired archive. Following it implicitly evicted live nodes when
    //   operators revoked superseded archives (the 2026-10-13 incident);
    //   the domain is now explicit — `--include-active-credentials` is the
    //   operator's statement that the node's runtime credential itself
    //   must die.
    let mut revoked_identities = interflow_identity::scan_revocation_identities(pack_dir)
        .map_err(crate::runtime::pack_error)?;
    let active_credentials = interflow_identity::scan_active_credentials(pack_dir);
    if include_active_credentials {
        revoked_identities.extend(active_credentials.iter().cloned());
    } else if !active_credentials.is_empty() {
        let mut skipped = Vec::new();
        for credential in &active_credentials {
            skipped.push(
                interflow_identity::revocation::cert_serial_hex(&credential.cert_pem)
                    .map_err(crate::runtime::pack_error)?,
            );
        }
        pushln!(
            lines,
            "⚠ state/credentials serials {skipped:?} NOT revoked — the renewal ledger follows \
             the NODE, not pack generations (a running node still authenticates with it, \
             whichever pack directory points at it); revoking it evicts that live node. Pass \
             --include-active-credentials if killing the node's runtime credential is the \
             intent."
        );
    }
    if revoked_identities.is_empty() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "{} carries no revocable identities (no identity/*.crt found) — refusing to record \
             an empty revocation",
            pack_dir.display()
        )));
    }
    let pack_digest = pack_digest_of(pack_dir);
    let issuer = IssuerStore::open(issuer_dir);
    let mut list = RevocationList::load(issuer_dir).map_err(crate::runtime::pack_error)?;
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| {
            interflow_core::error::InterflowError::config("revocation timestamp failed")
                .with_source(e)
        })?;
    // Record every credential serial carried by the pack.
    let mut by_issuer: BTreeMap<String, Vec<RevocationEntry>> = BTreeMap::new();
    for identity in &revoked_identities {
        let serial = interflow_identity::revocation::cert_serial_hex(&identity.cert_pem)
            .map_err(crate::runtime::pack_error)?;
        let issuer_name = match &identity.principal.workspace {
            Some(ws) => format!("workspace/{ws}"),
            None => "control".to_owned(),
        };
        let record = RevocationEntry {
            serial,
            issuer: issuer_name.clone(),
            reason: reason.to_owned(),
            revoked_at: now.clone(),
            pack_digest: pack_digest.clone(),
        };
        by_issuer
            .entry(issuer_name)
            .or_default()
            .push(record.clone());
        list.record(record);
    }
    list.save(issuer_dir).map_err(crate::runtime::pack_error)?;
    // Regenerate CRLs per affected issuer.
    for (issuer_name, entries) in &by_issuer {
        let loaded = match issuer_name.as_str() {
            "control" => issuer.realm_issuer().map_err(crate::runtime::pack_error)?,
            ws => issuer
                .workspace_issuer(ws.trim_start_matches("workspace/"))
                .map_err(crate::runtime::pack_error)?,
        };
        let crl = build_crl(&loaded, entries, list.next_crl_number)
            .map_err(crate::runtime::pack_error)?;
        let path = issuer_dir.join(format!("{}.crl.pem", issuer_name.replace('/', "-")));
        std::fs::write(&path, crl)?;
        let serials: Vec<&str> = entries.iter().map(|e| e.serial.as_str()).collect();
        pushln!(
            lines,
            "✔ revoked {serials:?} by {issuer_name}; CRL → {}",
            path.display()
        );
    }
    // The deny list is security state too (a lost deny list resurrects
    // revoked credentials) — checkpoint the store now that it changed.
    issuer.checkpoint().map_err(crate::runtime::pack_error)?;
    // The emergency leg: deliver the fresh CRLs to the hub's control plane
    // (`PUT /crls`). The hub hot-swaps its verification plane onto them —
    // the revoked credentials are rejected on new connections within
    // seconds, no restart, and any live session holding one is evicted.
    // This is the whole point of revoking: the door locks when the
    // command returns, not after a re-render + node install + restart
    // chain the operator had to know about.
    match manifest_path {
        Some(path) => {
            // Best-effort: the revocation itself already succeeded — a
            // manifest that will not parse must not fail the command,
            // only forfeit the push (narrated).
            match std::fs::read_to_string(path)
                .map_err(interflow_core::error::InterflowError::Io)
                .and_then(|text| Manifest::parse(&text).map_err(crate::runtime::pack_error))
            {
                Ok(manifest) => {
                    let endpoint = manifest_hub_endpoint(&manifest);
                    publish_crls_with_ephemeral_credential(
                        &issuer,
                        &manifest.realm.id,
                        &endpoint,
                        &issuer_crl_material(issuer_dir),
                        &mut lines,
                    )
                    .await;
                }
                Err(e) => {
                    pushln!(
                        lines,
                        "  --manifest {} could not be read ({e}) — CRL push skipped; the                          revocation stands, deliver it via `plan apply` or a re-run with a                          valid manifest",
                        path.display()
                    );
                }
            }
        }
        None => {
            pushln!(
                lines,
                "  no --manifest given — the CRL push to the hub was skipped; re-run with \
                 --manifest <interflow.toml> for seconds-level enforcement (no hub restart), \
                 or deliver via `plan apply` below"
            );
        }
    }
    pushln!(
        lines,
        "next: `interflow-cli plan apply` re-renders every pack so offline legs pick up the \
         updated trust/crls/ (the gate senses the moved deny list by itself) — swap the pack \
         on each offline leg to finish; verify with `interflow-cli doctor link --issuer \
         <dir> --pack <dir>`"
    );
    Ok(lines)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use interflow_identity::manifest::Manifest;

    const EXPOSE_MANIFEST: &str = r#"# operator comment — must survive a structured append
[realm]
id = "test"
control_endpoint = "relay.example.com:443"

[identity]
mode = "offline"
leaf_ttl = "90d"

[ingress.edge]
workspaces = ["default"]

[workspace.default]

[agent.existing]
workspace = "default"

[[agent.existing.services]]
id = "svc"
address = "127.0.0.1:8080"

[[route]]
host = "app.example.com"
service = "default/existing/svc"
"#;

    fn write_manifest(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join("interflow.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn expose_spec(node: &str) -> AddNodeSpec {
        AddNodeSpec {
            kind: AddNodeKind::Agent,
            node: node.into(),
            workspace: None,
            services: vec![AddServiceSpec {
                id: "asr".into(),
                address: "127.0.0.1:8090".into(),
            }],
            mesh_ingress: vec![],
            mesh_egress: vec![],
            ingress_workspaces: vec![],
            hub_endpoint: None,
        }
    }

    /// An expose agent append lands as a parseable node, inherits the sole
    /// workspace, and leaves the operator's comments untouched.
    #[test]
    fn add_expose_agent_appends_and_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(dir.path(), EXPOSE_MANIFEST);
        let outcome = add_node(&path, &expose_spec("desktop2")).unwrap();
        let rewritten = std::fs::read_to_string(&path).unwrap();
        assert!(
            rewritten.contains("# operator comment — must survive a structured append"),
            "comments must survive: {rewritten}"
        );
        assert!(rewritten.contains("[agent.desktop2]"), "{rewritten}");
        let manifest = Manifest::parse(&rewritten).unwrap();
        let agent = manifest.agent.get("desktop2").unwrap();
        assert_eq!(agent.workspace, "default", "sole workspace inherited");
        assert_eq!(agent.services.len(), 1);
        assert_eq!(outcome.pack_dir_name, "agent-desktop2");
        assert_eq!(outcome.manifest_text, rewritten);
    }

    /// The mesh skeleton carries zero placeholder agents, so it is not
    /// applicable on its own — the first egress append is what makes it a
    /// valid manifest.
    #[test]
    fn mesh_skeleton_goes_valid_on_first_add() {
        let dir = tempfile::tempdir().unwrap();
        let skeleton = setup_mesh_template("test-mesh", "central", "mesh.example.com:6666");
        assert!(
            Manifest::parse(&skeleton).is_err(),
            "no agent yet — skeleton must not pretend to be deployable"
        );
        let path = write_manifest(dir.path(), &skeleton);
        let spec = AddNodeSpec {
            kind: AddNodeKind::Agent,
            node: "home-win".into(),
            workspace: None,
            services: vec![],
            mesh_ingress: vec![],
            mesh_egress: vec![AddMeshEgressSpec {
                name: "loopback-services".into(),
                udp: false,
                target_addr: None,
                target_cidr: Some("127.0.0.0/8".into()),
            }],
            ingress_workspaces: vec![],
            hub_endpoint: None,
        };
        add_node(&path, &spec).unwrap();
        let rewritten = std::fs::read_to_string(&path).unwrap();
        let manifest = Manifest::parse(&rewritten).unwrap();
        let agent = manifest.agent.get("home-win").unwrap();
        assert_eq!(agent.workspace, "main", "sole workspace of the skeleton");
        assert_eq!(
            manifest.mesh.hub["central"].endpoint, "mesh.example.com:6666",
            "the skeleton's hub is untouched"
        );
    }

    /// Mesh ingress rules render with udp only when asked (tcp is the
    /// serde default and stays omitted). The serve-side peer must exist
    /// first — validate resolves `target_agent` against declared agents.
    #[test]
    fn add_mesh_ingress_agent_renders_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(
            dir.path(),
            &setup_mesh_template("test-mesh", "central", "mesh.example.com:6666"),
        );
        // Serve side first (the ingress rules below dial it): tcp is the
        // default, udp gets its own paired authorization — validate checks
        // ingress↔egress pairing by protocol AND address.
        add_node(
            &path,
            &AddNodeSpec {
                kind: AddNodeKind::Agent,
                node: "home-win".into(),
                workspace: None,
                services: vec![],
                mesh_ingress: vec![],
                mesh_egress: vec![
                    AddMeshEgressSpec {
                        name: "loopback-services".into(),
                        udp: false,
                        target_addr: None,
                        target_cidr: Some("127.0.0.0/8".into()),
                    },
                    AddMeshEgressSpec {
                        name: "loopback-udp".into(),
                        udp: true,
                        target_addr: None,
                        target_cidr: Some("127.0.0.0/8".into()),
                    },
                ],
                ingress_workspaces: vec![],
                hub_endpoint: None,
            },
        )
        .unwrap();
        let tcp = add_node(
            &path,
            &AddNodeSpec {
                kind: AddNodeKind::Agent,
                node: "leo".into(),
                workspace: None,
                services: vec![],
                mesh_ingress: vec![
                    AddMeshIngressSpec {
                        name: "ollama".into(),
                        listen: "127.0.0.1:11434".into(),
                        udp: false,
                        target_agent: "home-win".into(),
                        remote_addr: "127.0.0.1:11434".into(),
                        idle_timeout_secs: None,
                    },
                    AddMeshIngressSpec {
                        name: "dns".into(),
                        listen: "127.0.0.1:5353".into(),
                        udp: true,
                        target_agent: "home-win".into(),
                        remote_addr: "127.0.0.1:53".into(),
                        idle_timeout_secs: None,
                    },
                ],
                mesh_egress: vec![],
                ingress_workspaces: vec![],
                hub_endpoint: None,
            },
        )
        .unwrap();
        let rewritten = std::fs::read_to_string(&path).unwrap();
        assert_ne!(tcp.pack_dir_name, "");
        let manifest = Manifest::parse(&rewritten).unwrap();
        let rules = &manifest.agent["leo"].mesh_ingress;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].name, "ollama");
        assert!(
            !rewritten.contains("protocol = \"tcp\""),
            "tcp stays implicit"
        );
        assert!(rewritten.contains("protocol = \"udp\""));
    }

    /// An ingress append lands with its workspaces (validate demands each
    /// served workspace already has a services agent — "extra" would be
    /// refused, so the fixture serves the populated default workspace).
    #[test]
    fn add_ingress_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(dir.path(), EXPOSE_MANIFEST);
        add_node(
            &path,
            &AddNodeSpec {
                kind: AddNodeKind::Ingress,
                node: "edge2".into(),
                workspace: None,
                services: vec![],
                mesh_ingress: vec![],
                mesh_egress: vec![],
                ingress_workspaces: vec!["default".into()],
                hub_endpoint: None,
            },
        )
        .unwrap();
        let manifest = Manifest::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(manifest.ingress["edge2"].workspaces, vec!["default"]);
    }

    /// A hub appends to a mesh manifest that has none yet — v1 allows
    /// exactly one hub per realm, and it must serve at least one mesh
    /// agent, so the fixture declares the serve side first.
    #[test]
    fn add_hub_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(
            dir.path(),
            r#"[realm]
id = "test-mesh"

[identity]
mode = "offline"
leaf_ttl = "90d"

[workspace.main]

[agent.home-win]
workspace = "main"

[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#,
        );
        add_node(
            &path,
            &AddNodeSpec {
                kind: AddNodeKind::Hub,
                node: "central".into(),
                workspace: None,
                services: vec![],
                mesh_ingress: vec![],
                mesh_egress: vec![],
                ingress_workspaces: vec![],
                hub_endpoint: Some("mesh.example.com:6666".into()),
            },
        )
        .unwrap();
        let manifest = Manifest::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            manifest.mesh.hub["central"].endpoint,
            "mesh.example.com:6666"
        );
        assert_eq!(
            manifest.mesh.hub["central"].listen, "0.0.0.0:6666",
            "default"
        );
    }

    /// A node name taken by any of the three tables is refused with the
    /// manifest byte-identical.
    #[test]
    fn duplicate_node_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(dir.path(), EXPOSE_MANIFEST);
        let before = std::fs::read(&path).unwrap();
        let err = add_node(&path, &expose_spec("existing")).unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    /// An append the validator rejects (egress CIDR inside the SSRF
    /// blocklist) writes nothing and leaves no backup behind.
    #[test]
    fn invalid_append_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_manifest(
            dir.path(),
            &setup_mesh_template("test-mesh", "central", "mesh.example.com:6666"),
        );
        let before = std::fs::read(&path).unwrap();
        let spec = AddNodeSpec {
            kind: AddNodeKind::Agent,
            node: "evil".into(),
            workspace: None,
            services: vec![],
            mesh_ingress: vec![],
            mesh_egress: vec![AddMeshEgressSpec {
                name: "link-local".into(),
                udp: false,
                target_addr: None,
                target_cidr: Some("169.254.0.0/16".into()),
            }],
            ingress_workspaces: vec![],
            hub_endpoint: None,
        };
        let err = add_node(&path, &spec).unwrap_err();
        // The rejection text rides the source chain (pack_error wraps the
        // manifest error), so walk it instead of matching the top layer.
        let mut chain = err.to_string();
        let mut source: &dyn std::error::Error = &err;
        while let Some(next) = source.source() {
            chain.push_str(&next.to_string());
            source = next;
        }
        assert!(
            chain.contains("SSRF blocklist"),
            "validator must reject the blocklist CIDR: {chain}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "file untouched");
        let mut backup = path.as_os_str().to_os_string();
        backup.push(".bak");
        assert!(
            !PathBuf::from(backup).exists(),
            "no backup when nothing was written"
        );
    }

    /// The no-op gate's watermark verdict, shape by shape. The gate itself
    /// (which sources feed these numbers) is covered end-to-end by
    /// `policy_apply_diff.rs` / `policy_apply_hub_reinstall.rs`; this pins
    /// the decision table — including the 2026-10-07 serving dimension the
    /// three-number form used to mask.
    #[test]
    fn no_op_gate_verdict_covers_every_watermark_shape() {
        use interflow_mesh::hub::policy::PolicyFloorQuery;
        let agree = |bookkeeping, dist, hub| {
            matches!(
                policy_no_op_verdict(&PolicyWatermarks {
                    bookkeeping,
                    dist,
                    hub
                }),
                GateVerdict::NoOp
            )
        };
        // Everything agrees with the bookkeeping — the one true no-op.
        assert!(agree(
            2,
            2,
            Some(PolicyFloorQuery {
                floor: 2,
                serving: Some(2),
                workspaces: BTreeMap::new()
            })
        ));
        // Hub unreachable is no signal, not a divergence.
        assert!(agree(2, 2, None));
        // An older hub that cannot report its serving generation: no
        // serving signal, no divergence from it.
        assert!(agree(
            2,
            2,
            Some(PolicyFloorQuery {
                floor: 2,
                serving: None,
                workspaces: BTreeMap::new()
            })
        ));
        // Dist artifacts trailing the bookkeeping (manual-distribution
        // mirror behind a live hub) leave the fleet correctly served.
        assert!(agree(
            2,
            1,
            Some(PolicyFloorQuery {
                floor: 2,
                serving: Some(2),
                workspaces: BTreeMap::new()
            })
        ));
        // The 2026-10-06 field shape: a node state mirror above the
        // bookkeeping (hub reinstalled below it).
        assert!(!agree(
            2,
            5,
            Some(PolicyFloorQuery {
                floor: 1,
                serving: Some(1),
                workspaces: BTreeMap::new()
            })
        ));
        // A hub reinstalled from an older pack: floor below the bookkeeping.
        assert!(!agree(
            2,
            2,
            Some(PolicyFloorQuery {
                floor: 1,
                serving: Some(1),
                workspaces: BTreeMap::new()
            })
        ));
        // Another operator published from a different machine: floor above
        // the bookkeeping.
        assert!(!agree(
            2,
            2,
            Some(PolicyFloorQuery {
                floor: 3,
                serving: Some(3),
                workspaces: BTreeMap::new()
            })
        ));
        // A split the hub cannot see still opens the gate via dist.
        assert!(!agree(2, 5, None));

        // The 2026-10-07 blind-spot shape: floor absorbed the fleet's
        // watermarks (== bookkeeping) while the hub still serves the
        // reinstalled pack's embedded generation — three equal numbers
        // masking the fourth. The gate must open.
        let verdict = policy_no_op_verdict(&PolicyWatermarks {
            bookkeeping: 2,
            dist: 2,
            hub: Some(PolicyFloorQuery {
                floor: 2,
                serving: Some(1),
                workspaces: BTreeMap::new(),
            }),
        });
        assert!(matches!(
            &verdict,
            GateVerdict::Republish(Divergence::HubServingBehind {
                serving: 1,
                bookkeeping: 2
            })
        ));
        // And its narration names the shape (the operator line must be
        // self-explaining).
        let GateVerdict::Republish(divergence) = verdict else {
            unreachable!("checked above")
        };
        assert!(divergence.narrate().contains("SERVING generation 1"));
        // Serving at the bookkeeping (or above, which the floor arm already
        // catches) keeps the gate shut.
        assert!(agree(
            2,
            2,
            Some(PolicyFloorQuery {
                floor: 2,
                serving: Some(2),
                workspaces: BTreeMap::new()
            })
        ));
    }
}

/// [`change_state`] + [`ApplyReport`] — the GUI Deploy overview's
/// bookkeeping face, machine-locked end to end against a real issuer
/// store: never-applied → applied(gen 1) → a stream edit reads
/// policy-pending → apply lands gen 2 → an identity edit reads
/// identity-pending. The hub endpoint points at a closed loopback port
/// (fast, deterministic refusal → the manual-drop distribution path).
#[tokio::test]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
async fn change_state_and_apply_report_track_the_bookkeeping() {
    fn mesh_text(remote_port: u16, realm: &str) -> String {
        format!(
            r#"
[realm]
id = "{realm}"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:16666"
endpoint = "127.0.0.1:1"
[workspace.main]
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:24001"
target_agent = "home-win"
remote_addr = "127.0.0.1:{remote_port}"
[agent.home-win]
workspace = "main"
[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
        )
    }
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    let issuer = dir.path().join("issuer");
    let out = dir.path().join("dist");

    std::fs::write(&manifest, mesh_text(11434, "cs-test")).unwrap();
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::NeverApplied
    ));

    let report = apply(
        &manifest,
        &issuer,
        &out,
        false,
        &BackupInitOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(report.generation, 1, "first apply mints generation 1");
    assert!(
        report.lines.iter().any(|l| l.contains("✔ applied")),
        "{:?}",
        report.lines
    );
    match change_state(&manifest, &issuer, &out).await.unwrap() {
        ChangeState::Applied { generation } => assert_eq!(generation, 1),
        other => panic!("expected Applied(1), got {other:?}"),
    }
    // The drift view agrees with the bookkeeping: applied, no drift.
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        drift
            .iter()
            .any(|l| l.contains("matches the applied state")),
        "{drift:?}"
    );
    assert!(
        drift.iter().any(|l| l.contains("no textual drift")),
        "{drift:?}"
    );

    // A stream-face edit (the remote port moved): policy-pending.
    std::fs::write(&manifest, mesh_text(11435, "cs-test")).unwrap();
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::PolicyEditsPending
    ));
    // The drift view headlines the classification and shows the line move.
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        drift
            .iter()
            .any(|l| l.contains("policy-face edits pending")),
        "{drift:?}"
    );
    assert!(
        drift.iter().any(|l| l.contains("--- applied"))
            && drift.iter().any(|l| l.contains("+++ declaration")),
        "{drift:?}"
    );
    assert!(
        drift
            .iter()
            .any(|l| l.contains("-remote_addr = \"127.0.0.1:11434\"")),
        "{drift:?}"
    );
    assert!(
        drift
            .iter()
            .any(|l| l.contains("+remote_addr = \"127.0.0.1:11435\"")),
        "{drift:?}"
    );
    let report = apply(
        &manifest,
        &issuer,
        &out,
        false,
        &BackupInitOptions::default(),
        false,
    )
    .await
    .unwrap();
    assert_eq!(report.generation, 2, "policy-only apply mints gen 2");
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 2 }
    ));

    // An identity-face edit (the realm id moved): identity-pending.
    std::fs::write(&manifest, mesh_text(11435, "cs-test-2")).unwrap();
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::IdentityEditsPending
    ));
}

/// Renders the declaration at `manifest` into `out` once — a real apply, a
/// real pack tree — and then strips the issuer store back to the bare
/// directory the hand-crafted baselines below are written into. The read
/// face classifies against the OUTPUT TREE too (a missing or retired pack
/// is a stale tree the gate would re-render), so a baseline fixture without
/// a tree would honestly classify as [`ChangeState::PackTreeStale`].
#[cfg(test)]
#[allow(clippy::unwrap_used)]
async fn render_tree_then_forget_the_bookkeeping(manifest: &Path, issuer: &Path, out: &Path) {
    apply(
        manifest,
        issuer,
        out,
        false,
        &BackupInitOptions::default(),
        false,
    )
    .await
    .unwrap();
    for file in ["store.db", "store.db-wal", "store.db-shm"] {
        let path = issuer.join(file);
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }
    }
}

/// A mesh declaration plus one service-only agent — material the current
/// strip rule empties and the v1 rule kept, so the two rules disagree on
/// it (a mesh-only declaration would make them coincide and hide the
/// vintage; one agent cannot carry both roles, so the service rides its
/// own node). `remote_port` moves the mesh rule face (invisible to every
/// rule); `service_port` moves the service (invisible to the current rule,
/// visible to v1); `realm` moves the identity face (visible to every rule).
#[cfg(test)]
fn vintage_fixture(realm: &str, remote_port: u16, service_port: u16) -> String {
    format!(
        r#"
[realm]
id = "{realm}"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:16666"
endpoint = "127.0.0.1:1"
[workspace.main]
[agent.svc-host]
workspace = "main"
[[agent.svc-host.services]]
id = "asr"
address = "127.0.0.1:{service_port}"
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:24001"
target_agent = "home-win"
remote_addr = "127.0.0.1:{remote_port}"
[agent.home-win]
workspace = "main"
[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    )
}

/// [`verify_baseline`] — the judgment `plan diff` and `plan apply` share.
/// The digest is a cache; the snapshot is the truth: agreement settles the
/// face outright, a disagreement is settled against the snapshot (exact —
/// the same rule over both texts, whatever produced the recorded digest),
/// and a disagreement nothing can settle is a damaged store, refused
/// loudly.
#[test]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
fn verify_baseline_settles_digest_disagreements_against_the_snapshot() {
    use BaselineVerdict::{FaceChanged, FaceUnchanged};

    let base_text = vintage_fixture("cache", 11434, 8080);
    let base = Manifest::parse(&base_text).unwrap();
    let mesh_edit = Manifest::parse(&vintage_fixture("cache", 11435, 8080)).unwrap();
    let service_edit = Manifest::parse(&vintage_fixture("cache", 11434, 8081)).unwrap();
    let realm_edit = Manifest::parse(&vintage_fixture("cache-2", 11434, 8080)).unwrap();
    let recorded = |digest: &str| AppliedState {
        stripped_manifest_digest: digest.to_owned(),
        policy_generation: 3,
        policy_digest: policy_digest_at(&base, 3).unwrap(),
        packs: BTreeMap::new(),
    };
    let verify = |prev: &AppliedState, snapshot: Option<&str>, manifest: &Manifest| {
        verify_baseline(
            prev,
            snapshot,
            manifest,
            &identity_face_digest(manifest).unwrap(),
        )
    };

    // 1. The cache agrees: the face is unchanged and the cache is fresh —
    //    whatever else the declaration does is policy material or nothing.
    let fresh = recorded(&identity_face_digest(&base).unwrap());
    assert_eq!(
        verify(&fresh, Some(&base_text), &base).unwrap(),
        FaceUnchanged {
            cache_stale: false,
            policy_moved: false
        }
    );
    assert_eq!(
        verify(&fresh, Some(&base_text), &mesh_edit).unwrap(),
        FaceUnchanged {
            cache_stale: false,
            policy_moved: true
        },
        "a mesh-rule edit is policy material"
    );
    assert_eq!(
        verify(&fresh, Some(&base_text), &service_edit).unwrap(),
        FaceUnchanged {
            cache_stale: false,
            policy_moved: true
        },
        "a service edit is policy material"
    );

    // 2. The cache disagrees (a stale cache, however it got that way); the
    //    snapshot settles every edit exactly: zero drift or a policy-only
    //    edit proves the face unchanged (the cache heals on the next
    //    write), an identity edit reads as one.
    let stale = recorded("sha256:a-stale-cache");
    assert_eq!(
        verify(&stale, Some(&base_text), &base).unwrap(),
        FaceUnchanged {
            cache_stale: true,
            policy_moved: false
        },
        "zero drift: only the cache is stale"
    );
    assert_eq!(
        verify(&stale, Some(&base_text), &service_edit).unwrap(),
        FaceUnchanged {
            cache_stale: true,
            policy_moved: true
        }
    );
    assert_eq!(
        verify(&stale, Some(&base_text), &realm_edit).unwrap(),
        FaceChanged {
            affected: BTreeSet::from([
                "agent/home-win".to_owned(),
                "agent/leo-mesh".to_owned(),
                "agent/svc-host".to_owned(),
                "hub/promptcn".to_owned(),
            ]),
        },
        "an identity edit is settled against the snapshot, never the stale cache"
    );

    // 3. A disagreement nothing can settle: every record writes its
    //    snapshot, so a digest without one is damaged bookkeeping — a loud
    //    error, not a verdict.
    let err = verify(&stale, None, &base).unwrap_err();
    assert!(
        err.to_string().contains("no declaration snapshot"),
        "wrong error: {err}"
    );

    // 4. A damaged snapshot is a loud error, never a verdict.
    let err = verify(&stale, Some("not = [toml"), &base).unwrap_err();
    assert!(
        err.to_string().contains("does not parse"),
        "wrong error: {err}"
    );
}

/// [`change_state`] / [`diff`] through the issuer store, over the baseline
/// states a real store presents: a stale cache the snapshot proves
/// unchanged (applied, with the refresh announced), the policy and
/// identity edits on it, and a fresh cache (nothing to refresh).
#[tokio::test]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
async fn change_state_and_diff_narrate_the_baseline_cache_states() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    let issuer = dir.path().join("issuer");
    let out = dir.path().join("dist");
    std::fs::create_dir_all(&issuer).unwrap();
    let base_text = vintage_fixture("narrate", 11434, 8080);
    std::fs::write(&manifest, &base_text).unwrap();
    // A real tree under every baseline below (the field's shape).
    render_tree_then_forget_the_bookkeeping(&manifest, &issuer, &out).await;
    let base = Manifest::parse(&base_text).unwrap();
    let recorded = |digest: &str| AppliedState {
        stripped_manifest_digest: digest.to_owned(),
        policy_generation: 3,
        policy_digest: policy_digest_at(&base, 3).unwrap(),
        packs: BTreeMap::new(),
    };
    let has = |lines: &[String], needle: &str| lines.iter().any(|l| l.contains(needle));

    // A stale cache, zero drift: applied, refresh announced.
    let store = IssuerStore::open(&issuer);
    store
        .record_applied(
            &recorded("sha256:stale-cache"),
            Some(&base_text),
            AppliedKind::FullRender,
        )
        .unwrap();
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 3 }
    ));
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "matches the applied state (policy generation 3)")
            && has(&drift, "stale cache of the unchanged declaration")
            && has(&drift, "refreshes the baseline digest in the bookkeeping"),
        "{drift:?}"
    );

    // A policy-face edit on the stale cache: still policy-only; the
    // refresh rides the fast path's own record (no lane ceremony).
    std::fs::write(&manifest, vintage_fixture("narrate", 11434, 8081)).unwrap();
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::PolicyEditsPending
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "policy-face edits pending")
            && has(&drift, "-address = \"127.0.0.1:8080\"")
            && has(&drift, "+address = \"127.0.0.1:8081\""),
        "{drift:?}"
    );

    // An identity edit on the stale cache: the snapshot settles it as one.
    std::fs::write(&manifest, vintage_fixture("narrate-2", 11434, 8080)).unwrap();
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::IdentityEditsPending
    );

    // A fresh cache: unchanged behavior, nothing to refresh.
    std::fs::write(&manifest, &base_text).unwrap();
    store
        .record_applied(
            &recorded(&identity_face_digest(&base).unwrap()),
            Some(&base_text),
            AppliedKind::FullRender,
        )
        .unwrap();
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 3 }
    ));
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "matches the applied state") && has(&drift, "no textual drift"),
        "{drift:?}"
    );
    assert!(!has(&drift, "refreshes the baseline digest"), "{drift:?}");
}

/// The read face runs the SAME fork decision as apply — including the two
/// tree probes and the local watermark gate that used to live only on the
/// apply path, where diff could promise "no render and no publish" for a
/// tree the gate would re-render and publish
/// Corpus: trust-stale × (zero drift, policy edits), format-stale × (zero
/// drift, policy edits), watermark divergence, and the converged no-op's
/// hub caveat. The same-source assertion extracts the probe's fact from
/// diff's line and requires apply's ✔ line to embed it verbatim.
#[tokio::test]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
async fn diff_names_the_stale_tree_and_the_watermark_fork_apply_takes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    let issuer = dir.path().join("issuer");
    let out = dir.path().join("dist");
    let has = |lines: &[String], needle: &str| lines.iter().any(|l| l.contains(needle));
    let write = |text: &str| std::fs::write(&manifest, text).unwrap();
    let run_apply = || async {
        apply(
            &manifest,
            &issuer,
            &out,
            false,
            &BackupInitOptions::default(),
            false,
        )
        .await
        .unwrap()
    };
    // The fact diff printed, extracted from its stale-tree line — apply's
    // ✔ line must embed exactly this.
    let stale_fact = |drift: &[String]| -> String {
        drift
            .iter()
            .find(|l| l.starts_with("pack tree is stale"))
            .unwrap()
            .strip_prefix("pack tree is stale — ")
            .unwrap()
            .split_once(" — the next")
            .unwrap()
            .0
            .to_owned()
    };

    write(&vintage_fixture("stale-forks", 11434, 8080));
    assert_eq!(run_apply().await.generation, 1);

    // Trust staleness, zero drift: a revoke moved the deny list past the
    // tree's embedded snapshots. (The probe walks the pack dirs in order —
    // agent-home-win is the first to report.)
    let pack = out.join("packs/agent-home-win");
    revoke(&issuer, &pack, "superseded", None, false)
        .await
        .unwrap();
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::PackTreeStale
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "carries a stale trust snapshot") && has(&drift, "workspace/main"),
        "{drift:?}"
    );
    assert!(
        has(&drift, "re-renders the affected packs"),
        "the mint-and-publish is part of the prediction: {drift:?}"
    );
    assert!(
        !has(&drift, "with no render and no publish"),
        "a stale tree prediction cannot promise a no-op: {drift:?}"
    );
    let applied = run_apply().await;
    let fact = stale_fact(&drift);
    assert!(
        has(&applied.lines, &fact),
        "apply's ✔ line embeds diff's fact verbatim: {fact} not in {:?}",
        applied.lines
    );
    assert!(
        has(
            &applied.lines,
            "re-rendering the affected packs and publishing above the watermarks"
        ),
        "{:?}",
        applied.lines
    );
    assert_eq!(
        applied.generation, 2,
        "the re-render mints above the watermark"
    );
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 2 }
    ));

    // Trust staleness, policy edits pending: the full render carries them;
    // the fast path is not taken and diff says so.
    revoke(&issuer, &pack, "superseded", None, false)
        .await
        .unwrap();
    write(&vintage_fixture("stale-forks", 11435, 8080));
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::PackTreeStale
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "the policy-only fast path does not apply"),
        "the superseded fast path is named: {drift:?}"
    );
    let applied = run_apply().await;
    assert!(
        has(&applied.lines, &stale_fact(&drift)),
        "{:?}",
        applied.lines
    );
    assert!(has(
        &applied.lines,
        "the policy-only fast path does not apply"
    ));
    assert!(
        !has(&applied.lines, "policy-only change"),
        "{:?}",
        applied.lines
    );

    // Format staleness: a retired pack.toml vintage, zero drift. Dropping a
    // REQUIRED constant field (`identity_mode`) reproduces the
    // unparseable shape — the optional scalars no longer produce it by
    // design (absence is legal since the pack-config evolution contract
    // of 2026-11-16).
    let pack_toml = out.join("packs/agent-leo-mesh/pack.toml");
    let text = std::fs::read_to_string(&pack_toml).unwrap();
    let legacy = text
        .lines()
        .filter(|line| !line.starts_with("identity_mode"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&pack_toml, format!("{legacy}\n")).unwrap();
    assert!(interflow_identity::CredentialPack::load(&out.join("packs/agent-leo-mesh")).is_err());
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::PackTreeStale
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(
            &drift,
            "is stale — pack.toml does not parse as the current pack format"
        ),
        "{drift:?}"
    );
    let applied = run_apply().await;
    assert!(
        has(&applied.lines, &stale_fact(&drift)),
        "{:?}",
        applied.lines
    );
    assert!(
        interflow_identity::CredentialPack::load(&out.join("packs/agent-leo-mesh")).is_ok(),
        "the re-render restored the current format"
    );
    let generation = applied.generation;

    // Watermark divergence under zero drift: a node state mirror above the
    // bookkeeping — the fork re-publishes the same policy above it.
    let mirror = out.join("packs/agent-home-win/state/policy");
    std::fs::create_dir_all(&mirror).unwrap();
    std::fs::write(
        mirror.join("policy.toml"),
        format!("generation = {}\n", generation + 5),
    )
    .unwrap();
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::WatermarksDiverged
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "the watermarks diverge from the issuer bookkeeping")
            && has(&drift, "sit above the issuer bookkeeping")
            && has(&drift, "re-publishes above the watermarks"),
        "{drift:?}"
    );
    assert!(
        !has(&drift, "nothing to apply"),
        "a diverged watermark is not a no-op: {drift:?}"
    );
    let applied = run_apply().await;
    assert!(
        has(
            &applied.lines,
            "re-publishing above the watermarks to reconcile"
        ),
        "{:?}",
        applied.lines
    );
    assert!(
        has(&applied.lines, "policy-only change"),
        "the re-publish rides the policy-only path: {:?}",
        applied.lines
    );
    assert_eq!(
        applied.generation,
        generation + 6,
        "minted above the dist floor, not merely the bookkeeping"
    );

    // Converged: the no-op again, with its hub caveat stated where it
    // applies (the hub's own watermarks are live state, read at apply).
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "matches the applied state") && has(&drift, "re-queried at apply time"),
        "{drift:?}"
    );
}

/// The NoOp fork's bookkeeping-only refresh: a recorded digest the
/// snapshot proves stale heals in one apply — nothing mints, nothing
/// renders, nothing publishes — and the next apply is a plain no-op. An
/// identity edit on a stale cache still reads as one (the snapshot settles
/// it) and re-renders with the generation continued.
#[tokio::test]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
async fn apply_refreshes_a_stale_baseline_cache_without_rendering() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    let issuer = dir.path().join("issuer");
    let out = dir.path().join("dist");
    let base_text = vintage_fixture("refresh", 11434, 8080);
    std::fs::write(&manifest, &base_text).unwrap();
    let has = |lines: &[String], needle: &str| lines.iter().any(|l| l.contains(needle));
    let run_apply = || async {
        apply(
            &manifest,
            &issuer,
            &out,
            false,
            &BackupInitOptions::default(),
            false,
        )
        .await
        .unwrap()
    };
    // Rewrites the recorded digest into a stale cache while the record
    // keeps the live declaration as its snapshot — a digest that
    // disagrees with a snapshot that is still the truth.
    let age_the_cache = |stale: &str| {
        let store = IssuerStore::open(&issuer);
        let mut applied = store.applied_state().unwrap().expect("a state is recorded");
        applied.stripped_manifest_digest = stale.to_owned();
        let packs = applied.packs.clone();
        store
            .record_applied(&applied, Some(&base_text), AppliedKind::FullRender)
            .unwrap();
        packs
    };

    let first = run_apply().await;
    assert_eq!(first.generation, 1);
    assert!(has(&first.lines, "✔ applied"), "{:?}", first.lines);
    let base = Manifest::parse(&base_text).unwrap();
    let packs = age_the_cache("sha256:a-stale-cache");
    assert!(!packs.is_empty(), "the full render recorded its packs");

    // Zero drift on the stale cache: applied, refresh pending.
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 1 }
    ));
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "stale cache of the unchanged declaration")
            && has(&drift, "refreshes the baseline digest in the bookkeeping"),
        "{drift:?}"
    );

    let refresh = run_apply().await;
    assert_eq!(refresh.generation, 1, "nothing minted");
    assert!(
        has(&refresh.lines, "stale cache of the unchanged declaration")
            && has(&refresh.lines, narration::action::RESTAMPED),
        "{:?}",
        refresh.lines
    );
    assert!(
        !has(&refresh.lines, "✔ applied") && !has(&refresh.lines, "policy-only change"),
        "a refresh renders and publishes nothing: {:?}",
        refresh.lines
    );
    let store = IssuerStore::open(&issuer);
    let state = store.applied_state().unwrap().unwrap();
    assert_eq!(
        state.stripped_manifest_digest,
        identity_face_digest(&base).unwrap()
    );
    assert_eq!(state.policy_generation, 1);
    assert_eq!(state.packs, packs, "the pack bookkeeping rides along");
    assert_eq!(
        store.applied_manifest_text().unwrap().as_deref(),
        Some(base_text.as_str())
    );
    let drift = diff(&manifest, &issuer, &out).await.unwrap();
    assert!(
        has(&drift, "matches the applied state (policy generation 1)")
            && has(&drift, "no textual drift")
            && !has(&drift, "refreshes the baseline digest"),
        "{drift:?}"
    );
    // The cache is fresh again: a second apply is a plain no-op.
    let again = run_apply().await;
    assert!(
        has(&again.lines, "nothing to do") && !has(&again.lines, "refreshed"),
        "{:?}",
        again.lines
    );

    // An identity edit on a stale cache: the snapshot settles it as one —
    // a full render, generation continued. The hub's listen address is the
    // edit: an identity-face move that keeps the realm (one store still
    // signs one realm).
    age_the_cache("sha256:another-stale-cache");
    let edited = vintage_fixture("refresh", 11434, 8080).replace(
        "listen = \"127.0.0.1:16666\"",
        "listen = \"127.0.0.1:16677\"",
    );
    std::fs::write(&manifest, &edited).unwrap();
    assert_eq!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::IdentityEditsPending
    );
    let rerender = run_apply().await;
    assert_eq!(
        rerender.generation, 2,
        "the full render continues the generation"
    );
    assert!(has(&rerender.lines, "✔ applied"), "{:?}", rerender.lines);
    let state = IssuerStore::open(&issuer).applied_state().unwrap().unwrap();
    assert_eq!(state.policy_generation, 2);
    assert_eq!(
        state.stripped_manifest_digest,
        identity_face_digest(&Manifest::parse(&edited).unwrap()).unwrap()
    );
    assert!(matches!(
        change_state(&manifest, &issuer, &out).await.unwrap(),
        ChangeState::Applied { generation: 2 }
    ));
}
