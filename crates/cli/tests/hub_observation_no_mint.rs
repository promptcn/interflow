//! e2e: the observation dial's cause vocabulary and the read path's
//! no-mint structural lock
//! The observation dial (`hub_overview`) must
//! answer with a CAUSE — never-configured / material-unusable /
//! trust-mismatch / unreachable — and must never bootstrap realm material:
//! the 2026-11-13 lesson was a read path silently minting a fresh random
//! CA (an anchor no existing hub would ever verify) and then reporting the
//! guaranteed failure as "hub unreachable" for nine days.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use common::run;

use interflow_cli::plan::{HubDialOutcome, hub_overview};
use interflow_core::security::AuditSink;
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::issuance::IssuerStore;
use interflow_identity::pack::CredentialPack;
use interflow_mesh::hub::HubServer;
use interflow_mesh::pack::build_hub_config;
use interflow_testkit::net::free_port;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The structural lock's eyes: one (path, len, mtime) triple per file,
/// recursively. Any file the read path creates, grows, or rewrites — a
/// minted CA, a backup checkpoint, anything — shows up as a diff.
fn tree_snapshot(root: &Path) -> Vec<(PathBuf, u64, Option<SystemTime>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, u64, Option<SystemTime>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                walk(&path, out);
            } else {
                out.push((path, meta.len(), meta.modified().ok()));
            }
        }
    }
    let mut out = Vec::new();
    if root.is_dir() {
        walk(root, &mut out);
    }
    out
}

/// A manifest naming a hub endpoint (the observation dial's target).
/// Loads as-is — the no-hub cases never apply, they only read.
fn hub_manifest_text(hub_port: u16) -> String {
    format!(
        r#"
[realm]
id = "obs-no-mint"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.central]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
quic_listen = "0.0.0.0:{hub_port}"
[workspace.main]
[agent.probe]
workspace = "main"
[[agent.probe.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    )
}

/// The full site manifest (applyable, bootable) — the same shape
/// `doctor_link_snapshot` boots.
fn site_manifest_text(hub_port: u16) -> String {
    format!(
        r#"
[realm]
id = "obs-live-hub"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
quic_listen = "0.0.0.0:{hub_port}"
[workspace.main]
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:11450"
target_agent = "home-win"
remote_addr = "127.0.0.1:11450"
[agent.home-win]
workspace = "main"
[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    )
}

/// An expose-only deployment (no mesh hub — the ingress's control
/// endpoint carries the policy face): the dial targets the ingress and
/// the cause vocabulary is the SAME (never-configured here, zero bytes).
#[tokio::test]
async fn expose_only_manifest_dials_the_ingress_with_the_same_causes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    std::fs::write(
        &manifest,
        r#"
[realm]
id = "obs-expose-only"
control_endpoint = "127.0.0.1:16666"
[identity]
mode = "offline"
[ingress.edge]
workspaces = ["main"]
listen = "0.0.0.0:8443"
control_listen = "127.0.0.1:16666"
[workspace.main]
[agent.probe]
workspace = "main"
[[agent.probe.services]]
id = "web"
address = "127.0.0.1:3000"
[[route]]
host = "app.internal"
service = "main/probe/web"
"#,
    )
    .unwrap();
    let issuer = dir.path().join("issuer");
    std::fs::create_dir_all(&issuer).unwrap();
    match hub_overview(&manifest, &issuer).await.unwrap() {
        HubDialOutcome::NeverConfigured => {}
        other => panic!(
            "an expose-only manifest must dial the ingress and answer the cause here, got {other:?}"
        ),
    }
    assert!(
        tree_snapshot(&issuer).is_empty(),
        "no mint on the expose-only dial either"
    );
}

/// The pure-agent machine: a manifest naming a hub, an EMPTY issuer dir.
/// The dial must answer never-configured having written ZERO bytes —
/// minting a fresh CA here forged the dead trust anchor.
#[tokio::test]
async fn empty_issuer_answers_never_configured_writing_zero_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    std::fs::write(&manifest, hub_manifest_text(free_port())).unwrap();
    let issuer = dir.path().join("issuer");
    std::fs::create_dir_all(&issuer).unwrap();
    let before = tree_snapshot(&issuer);
    match hub_overview(&manifest, &issuer).await.unwrap() {
        HubDialOutcome::NeverConfigured => {}
        other => panic!("an empty issuer dir must answer NeverConfigured, got {other:?}"),
    }
    let after = tree_snapshot(&issuer);
    assert_eq!(
        before, after,
        "the observation dial must leave the issuer store byte-identical"
    );
    assert!(after.is_empty(), "an empty store must stay EMPTY — no mint");
}

/// Half a pair (cert without key): its own cause — material present but
/// unusable — distinct from both never-configured and mismatch. And still
/// no healing write.
#[tokio::test]
async fn half_pair_answers_material_unusable_without_healing() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    std::fs::write(&manifest, hub_manifest_text(free_port())).unwrap();
    let issuer = dir.path().join("issuer");
    std::fs::create_dir_all(&issuer).unwrap();
    std::fs::write(issuer.join("realm-issuer.crt"), "not really a cert").unwrap();
    let before = tree_snapshot(&issuer);
    match hub_overview(&manifest, &issuer).await.unwrap() {
        HubDialOutcome::MaterialUnusable(err) => assert!(
            err.to_string().contains("incomplete realm issuer pair"),
            "the cause must name the broken pair: {err}"
        ),
        other => panic!("a half pair must answer MaterialUnusable, got {other:?}"),
    }
    assert_eq!(
        before,
        tree_snapshot(&issuer),
        "nothing may be created, completed, or healed on a read"
    );
}

/// Material present, hub endpoint dead: unreachable — and the issuer
/// store still untouched (the credential is a throwaway temp dir, not a
/// store write).
#[tokio::test]
async fn dead_endpoint_answers_unreachable_without_store_writes() {
    let dir = tempfile::tempdir().unwrap();
    // Bind :0, read the port, drop the listener — a deterministic dead
    // port (the same discipline as testkit's free_port, with the race
    // window shrunk to the microseconds before our dial).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let manifest = dir.path().join("interflow.toml");
    std::fs::write(&manifest, hub_manifest_text(dead_port)).unwrap();
    let issuer = dir.path().join("issuer");
    std::fs::create_dir_all(&issuer).unwrap();
    // Test SETUP may mint — the read path under test may not.
    IssuerStore::open(&issuer).ensure_realm().unwrap();
    let before = tree_snapshot(&issuer);
    match hub_overview(&manifest, &issuer).await.unwrap() {
        HubDialOutcome::Unreachable(_) => {}
        other => panic!("a dead endpoint must answer Unreachable, got {other:?}"),
    }
    assert_eq!(
        before,
        tree_snapshot(&issuer),
        "even a failed dial must not touch the issuer store"
    );
}

/// CLI-path site assembly with port re-roll (the same recipe as
/// `doctor_link_snapshot`): apply (the LEGITIMATE mint — the store is born
/// from an explicit write flow), boot the hub from the rendered pack.
async fn boot_site(
    base: &Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let mut last_err = String::new();
    for attempt in 0..10 {
        let dir = base.join(format!("site-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let manifest = dir.join("interflow.toml");
        std::fs::write(&manifest, site_manifest_text(hub_port)).unwrap();
        let manifest_arg = manifest.display().to_string();
        let issuer_arg = dir.join("issuer").display().to_string();

        let apply = run(&[
            "plan",
            "apply",
            "--manifest",
            &manifest_arg,
            "--issuer",
            &issuer_arg,
            "--out",
            &dir.join("dist").display().to_string(),
        ]);
        assert!(apply.success, "apply: {}", apply.stderr);

        let hub_dir = dir.join("dist/packs/hub-promptcn");
        let hub_pack = CredentialPack::load_runtime(&hub_dir).unwrap();
        let hub_active = ActiveCredentialSet::load_or_bootstrap(&hub_pack).unwrap();
        let hub_config = build_hub_config(&hub_pack, &hub_active, &hub_dir).unwrap();
        let audit = AuditSink::spawn(&hub_config.audit);
        let hub = HubServer::new(hub_config, audit).unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let hub_task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                let _ = hub.run_until_signalled(shutdown, ready_tx).await;
            }
        });
        match tokio::time::timeout(Duration::from_secs(2), ready_rx).await {
            Ok(Ok(_ready)) => return (manifest, dir.join("issuer"), shutdown, hub_task),
            Ok(Err(_)) => {
                last_err = String::from(
                    "hub task ended before readiness (port lost to a concurrent binder?)",
                );
            }
            Err(_) => {
                shutdown.cancel();
                let _ = hub_task.await;
                last_err = String::from("hub not ready within 2s");
            }
        }
    }
    panic!("site never came up: {last_err}");
}

/// The live-hub pair: a healthy dial answers Reached WITHOUT touching the
/// issuer store (the success path's zero-write lock — this also pins that
/// no backup checkpoint sneaks in), and a mismatched anchor (a freshly
/// minted, unrelated CA — exactly home-win's shape) answers
/// TrustMismatch, not "unreachable".
#[tokio::test(flavor = "multi_thread")]
async fn live_hub_reached_writes_nothing_and_mismatch_names_itself() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let (manifest, issuer, shutdown, hub_task) = boot_site(base.path()).await;

    // Healthy dial: Reached, store untouched.
    let before = tree_snapshot(&issuer);
    match hub_overview(&manifest, &issuer).await.unwrap() {
        HubDialOutcome::Reached { .. } => {}
        other => panic!("a healthy site must answer Reached, got {other:?}"),
    }
    assert_eq!(
        before,
        tree_snapshot(&issuer),
        "a successful observation dial must leave the issuer store byte-identical"
    );

    // home-win's shape: a legitimately minted but UNRELATED anchor — the
    // dial must name the trust failure, not the network.
    let mismatch_dir = base.path().join("mismatched-issuer");
    std::fs::create_dir_all(&mismatch_dir).unwrap();
    IssuerStore::open(&mismatch_dir).ensure_realm().unwrap();
    let before = tree_snapshot(&mismatch_dir);
    match hub_overview(&manifest, &mismatch_dir).await.unwrap() {
        HubDialOutcome::TrustMismatch(err) => assert!(
            err.to_string().contains("trust mismatch"),
            "the carried error must speak the cause: {err}"
        ),
        other => panic!("a mismatched anchor must answer TrustMismatch, got {other:?}"),
    }
    assert_eq!(
        before,
        tree_snapshot(&mismatch_dir),
        "a trust failure must not touch the store either"
    );

    shutdown.cancel();
    let _ = hub_task.await;
}
