//! e2e: the pack-config evolution contract
//!
//! The incident, both halves: `metrics_listen` joined node.toml without a
//! serde default, so a NEW engine refused an OLD pack ("missing field",
//! the ECS half — 17 minutes of crash-loop) while an OLD engine refused
//! the NEW pack ("unknown field", the Mac-GUI half — Start refused on both
//! legs). The contract fix makes optional scalars absence-tolerant; these
//! legs pin the product rail end to end by rendering today's pack, then
//! stripping it to the exact shape an older fleet's pack takes, and
//! proving the current engine starts from it:
//!
//! 1. hub leg (the ECS half, reversed): real `plan apply`, strip
//!    `metrics_listen` from node.toml and the off-form optional keys from
//!    pack.toml, re-sum the digests, boot the hub from the stripped pack —
//!    metrics default OFF, ready signal reached.
//! 2. agent leg (the Mac-GUI half, reversed): the same tree's agent pack
//!    loads through `load_runtime` — the exact call a GUI Start makes.
//!
//! The GENERAL lock (every off-form optional key strippable, required
//! fields golden-set by census) lives in interflow-identity's unit tests;
//! this file is the incident's shape on the real rail.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use common::run;

use interflow_core::security::AuditSink;
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::pack::CredentialPack;
use interflow_identity::pack::render::write_digests;
use interflow_mesh::hub::HubServer;
use interflow_mesh::pack::build_hub_config;
use interflow_testkit::net::free_port;
use std::path::Path;
use std::time::Duration;

/// The site manifest, with the exporter opted in — so stripping
/// `metrics_listen` removes a REAL value, not a phantom.
fn site_manifest_text(hub_port: u16, metrics_port: u16) -> String {
    format!(
        r#"
[realm]
id = "pack-optional"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
quic_listen = "0.0.0.0:{hub_port}"
metrics_listen = "127.0.0.1:{metrics_port}"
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

/// Removes every top-level `key = …` line (exact key match — no prefix
/// collisions), asserting exactly the expected count went.
fn strip_top_level_key(path: &Path, key: &str, expect: usize) {
    let text = std::fs::read_to_string(path).unwrap();
    let stripped: Vec<&str> = text
        .lines()
        .filter(|line| line.split_once(" = ").map(|(k, _)| k) != Some(key))
        .collect();
    assert_eq!(
        text.lines().count() - stripped.len(),
        expect,
        "{key}: exactly {expect} line(s) to strip from {}",
        path.display()
    );
    std::fs::write(path, format!("{}\n", stripped.join("\n"))).unwrap();
}

/// Applies the site into `dir/dist` with the real CLI binary.
fn apply_site(dir: &Path, hub_port: u16, metrics_port: u16) {
    let manifest = dir.join("interflow.toml");
    std::fs::write(&manifest, site_manifest_text(hub_port, metrics_port)).unwrap();
    let out = run(&[
        "plan",
        "apply",
        "--manifest",
        &manifest.display().to_string(),
        "--issuer",
        &dir.join("issuer").display().to_string(),
        "--out",
        &dir.join("dist").display().to_string(),
    ]);
    assert!(out.success, "apply: {}", out.stderr);
}

/// The hub boots from a pack stripped to the incident's old shape — the
/// ECS half reversed: the field is absent, the engine defaults it off,
/// nothing crash-loops.
#[tokio::test]
async fn hub_boots_from_pack_stripped_to_the_incident_shape() {
    let base = tempfile::tempdir().unwrap();
    let mut last_err = String::new();
    for attempt in 0..5 {
        let dir = base.path().join(format!("site-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let metrics_port = free_port();
        apply_site(&dir, hub_port, metrics_port);

        // The old-pack shape: node.toml minus the field the incident added;
        // pack.toml minus its off-form optional keys (both render "" in
        // this offline, non-workspace-scoped hub pack).
        let hub_dir = dir.join("dist/packs/hub-promptcn");
        strip_top_level_key(&hub_dir.join("node.toml"), "metrics_listen", 1);
        strip_top_level_key(&hub_dir.join("pack.toml"), "workspace", 1);
        strip_top_level_key(&hub_dir.join("pack.toml"), "registrar_endpoint", 1);
        // The stripped files are digest-covered; a hand-edit without a
        // re-sum is exactly the tamper the loader refuses — re-sum the
        // legitimate way (the renderer's own function).
        write_digests(&hub_dir).unwrap();

        let pack = CredentialPack::load_runtime(&hub_dir).unwrap();
        assert_eq!(
            pack.node_config.metrics_listen, None,
            "absent key → knob off, not an error"
        );
        let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
        let config = build_hub_config(&pack, &active, &hub_dir).unwrap();
        assert!(
            !config.metrics.enabled,
            "the default for an absent metrics_listen is OFF"
        );

        let audit = AuditSink::spawn(&config.audit);
        let hub = match HubServer::new(config, audit) {
            Ok(hub) => hub,
            Err(e) => {
                last_err = e.to_string();
                continue; // port race — re-roll
            }
        };
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let hub_task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                let _ = hub.run_until_signalled(shutdown, ready_tx).await;
            }
        });
        match tokio::time::timeout(Duration::from_secs(2), ready_rx).await {
            Ok(Ok(_ready)) => {
                shutdown.cancel();
                let _ = hub_task.await;
                return;
            }
            Ok(Err(_)) => panic!("hub task ended before ready (attempt {attempt})"),
            Err(_) => {
                shutdown.cancel();
                let _ = hub_task.await;
                last_err = "ready signal timed out".to_owned();
            }
        }
    }
    panic!("hub never reached ready from the stripped pack: {last_err}");
}

/// The agent pack stripped the same way loads through `load_runtime` —
/// the exact call a GUI Start makes (the Mac half, reversed: Start
/// succeeds on the old shape).
#[test]
fn agent_pack_stripped_to_the_incident_shape_loads() {
    let dir = tempfile::tempdir().unwrap();
    apply_site(dir.path(), free_port(), free_port());

    let agent_dir = dir.path().join("dist/packs/agent-leo-mesh");
    strip_top_level_key(&agent_dir.join("node.toml"), "metrics_listen", 1);
    // `workspace = "main"` is real data and stays untouched; only the
    // off-form `registrar_endpoint = ""` (this offline manifest has no
    // registrar) stands for the pack.toml face here.
    strip_top_level_key(&agent_dir.join("pack.toml"), "registrar_endpoint", 1);
    write_digests(&agent_dir).unwrap();

    let pack = CredentialPack::load_runtime(&agent_dir).unwrap();
    assert_eq!(pack.node_config.metrics_listen, None);
}
