//! e2e: the hub's TLS handshake failure observation face
//! The warn-once noise gate promised a compensation observation surface
//! that never existed — the counter went to a recorder nobody read, and a
//! live failure loop was judged "retired" from journal silence alone for
//! 19 hours. These legs pin the two faces the fix lands:
//!
//! 1. `status snapshot` (the REAL operator path, real CLI binary) renders
//!    the failure ledger's rows: absent before any failure, present and
//!    counting under a mismatched-anchor dial barrage, frozen when the
//!    barrage stops — one command separates "silenced" from "retired".
//! 2. The manifest's `metrics_listen` opt-in carries the Prometheus
//!    exporter through the full product rail (manifest → plan apply →
//!    node.toml → engine config → bound exporter), and the served counter
//!    agrees with the ledger's per-event total.
//!
//! Topology note (asserted, not dodged): on localhost the snapshot fetch
//! itself is a successful handshake from the same IP the barrage dialed,
//! so every CLI-read capture self-marks the row recovered — recovery as a
//! VISIBLE transition is exactly the semantics under test, and the
//! cumulative `total` is unaffected.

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
use std::time::Duration;

/// The site manifest; `metrics` is the exporter's opt-in knob (`None`
/// leaves `metrics_listen` out of the manifest — the default-off form).
fn site_manifest_text(hub_port: u16, metrics_port: Option<u16>) -> String {
    let metrics = metrics_port
        .map(|p| format!("metrics_listen = \"127.0.0.1:{p}\"\n"))
        .unwrap_or_default();
    format!(
        r#"
[realm]
id = "hsf-face"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
quic_listen = "0.0.0.0:{hub_port}"
{metrics}[workspace.main]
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

/// CLI-path site assembly with port re-roll (the doctrine-compliant
/// recipe — see `doctor_link_snapshot.rs`): fresh attempt subdir per try
/// (first-apply semantics preserved), `plan apply` against the real
/// binary, then the hub booted from the rendered pack exactly like a
/// fresh install. Returns the live hub's port, the attempt dir, the
/// manifest/issuer args, and the shutdown pair.
async fn boot_site(
    base: &Path,
    metrics_port: Option<u16>,
) -> (
    u16,
    PathBuf,
    String,
    String,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let mut last_err = String::new();
    for attempt in 0..10 {
        let dir = base.join(format!("site-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let manifest = dir.join("interflow.toml");
        std::fs::write(&manifest, site_manifest_text(hub_port, metrics_port)).unwrap();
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
            Ok(Ok(_ready)) => {
                return (hub_port, dir, manifest_arg, issuer_arg, shutdown, hub_task);
            }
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
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    panic!("site never came up: {last_err}");
}

/// One capture through the REAL operator path: `status snapshot` via the
/// CLI binary, parsed from the persisted envelope. The fetch itself is a
/// successful localhost handshake — the self-mark quirk documented in the
/// module header.
fn capture(dir: &Path, manifest_arg: &str, issuer_arg: &str, label: &str) -> serde_json::Value {
    let snap_path = dir.join(format!("snap-{label}.json"));
    let snap = run(&[
        "status",
        "snapshot",
        "--manifest",
        manifest_arg,
        "--issuer",
        issuer_arg,
        "--out",
        &snap_path.display().to_string(),
    ]);
    assert!(snap.success, "snapshot {label}: {}", snap.stderr);
    serde_json::from_str(&std::fs::read_to_string(&snap_path).unwrap()).unwrap()
}

/// One home-win-shaped dial: a legitimately minted but unrelated anchor
/// (the exact shape that retried every ~20s for nine days). Each call is
/// one TLS handshake attempt, so the failure counts are exact.
async fn mismatch_dial(manifest: &Path, mismatch_dir: &Path) {
    match hub_overview(manifest, mismatch_dir).await.unwrap() {
        HubDialOutcome::TrustMismatch(_) => {}
        other => panic!("a mismatched anchor must answer TrustMismatch, got {other:?}"),
    }
}

fn failure_rows(capture: &serde_json::Value) -> &serde_json::Value {
    &capture["snapshot"]["hub"]["handshake_failures"]
}

/// The row's counting identity — the fields a freeze/growth verdict
/// reads. Deliberately excludes `recovered_unix`: every CLI read is
/// itself a successful localhost handshake, so that instant legitimately
/// advances with each capture; it is the transition's timestamp, not a
/// growth signal.
fn row_counters(row: &serde_json::Value) -> (i64, i64, i64, String) {
    (
        row["first_seen_unix"].as_i64().unwrap(),
        row["suppressed"].as_i64().unwrap(),
        row["total"].as_i64().unwrap(),
        row["cause"].as_str().unwrap().to_owned(),
    )
}

/// The face the operator reads: silence must be explainable from ONE
/// command. The mismatched-anchor barrage dials the live hub, the
/// snapshot's `handshake_failures` answers with the peer's row — absent
/// before, counting during, frozen after. Recovery is visible as a marked
/// row, never as evidence vanishing.
#[tokio::test(flavor = "multi_thread")]
async fn status_snapshot_distinguishes_silenced_from_retired() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let (_hub_port, dir, manifest_arg, issuer_arg, shutdown, hub_task) =
        boot_site(base.path(), None).await;
    let manifest = PathBuf::from(&manifest_arg);

    // Never failed: the key is absent entirely (skip-when-empty — an old
    // hub's missing key and a healthy hub's empty set read the same).
    let before = capture(&dir, &manifest_arg, &issuer_arg, "0");
    assert!(
        failure_rows(&before).is_null(),
        "a hub with no handshake failure omits the face: {before:?}"
    );

    // The home-win injection: an unrelated, legitimately minted CA dialing
    // the hub. Three dials, three ledger events.
    let mismatch_dir = base.path().join("mismatched-issuer");
    std::fs::create_dir_all(&mismatch_dir).unwrap();
    IssuerStore::open(&mismatch_dir).ensure_realm().unwrap();
    for _ in 0..3 {
        mismatch_dial(&manifest, &mismatch_dir).await;
    }
    let during = capture(&dir, &manifest_arg, &issuer_arg, "1");
    let rows = failure_rows(&during)
        .as_array()
        .expect("the barrage must leave a row");
    assert_eq!(rows.len(), 1, "one row per peer: {during:?}");
    let row = &rows[0];
    assert_eq!(row["peer"], "127.0.0.1", "{row:?}");
    assert_eq!(
        row["total"], 3,
        "every dial counted, warn-once or not: {row:?}"
    );
    assert_eq!(row["suppressed"], 2, "repeats the WARN silenced: {row:?}");
    assert!(
        row["cause"].as_str().is_some_and(|c| !c.is_empty()),
        "the cause token rides the row: {row:?}"
    );
    assert!(
        row["first_seen_unix"].as_i64().is_some_and(|t| t > 0),
        "{row:?}"
    );
    assert!(
        row["recovered_unix"].as_i64().is_some(),
        "the fetch's own successful handshake marks recovery — localhost \
         self-mark, the transition itself under test: {row:?}"
    );

    // The two episodes are told apart below by a second-granularity
    // `first_seen_unix` (the row is unix seconds), so the post-recovery
    // dials must happen in a LATER second than the first episode's first
    // failure — on a fast, uncontended run the barrage, the recovery and
    // the next dials all land inside one wall-clock second, and the ledger
    // legitimately reads as one episode (the 0.13.0 export's parity died on
    // exactly that). Wait out the rest of the first episode's second
    // instead of hoping; at most one second.
    let first_episode_second =
        during["snapshot"]["hub"]["handshake_failures"][0]["first_seen_unix"]
            .as_i64()
            .unwrap();
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .expect("unix seconds fit in i64");
    if now <= first_episode_second {
        let rest = u64::try_from(first_episode_second + 1 - now).expect("a positive remainder");
        tokio::time::sleep(Duration::from_secs(rest)).await;
    }

    // Two more dials: the cumulative total grows monotonically (the
    // across-capture "still failing" verdict), and the post-recovery
    // episode restarted its counters (suppressed 0→1 within it).
    for _ in 0..2 {
        mismatch_dial(&manifest, &mismatch_dir).await;
    }
    let grown = capture(&dir, &manifest_arg, &issuer_arg, "2");
    let row = &failure_rows(&grown).as_array().unwrap()[0];
    assert_eq!(row["total"], 5, "the barrage keeps counting: {row:?}");
    assert_eq!(
        row["suppressed"], 1,
        "the fresh episode's second dial: {row:?}"
    );
    assert!(
        row["first_seen_unix"].as_i64().unwrap()
            > during["snapshot"]["hub"]["handshake_failures"][0]["first_seen_unix"]
                .as_i64()
                .unwrap(),
        "a post-recovery failure opens a new episode: {row:?}"
    );

    // The barrage stops: the next capture's counters are FROZEN — "no
    // longer growing" is the retired-loop reading, answered without
    // restarting anything.
    let frozen = capture(&dir, &manifest_arg, &issuer_arg, "3");
    let frozen_row = &failure_rows(&frozen).as_array().unwrap()[0];
    assert_eq!(
        row_counters(frozen_row),
        row_counters(row),
        "a stopped barrage freezes the row — the retired verdict from one command"
    );

    shutdown.cancel();
    let _ = hub_task.await;
}

/// The exporter rail on the operator's terms: `metrics_listen` in the
/// manifest, `plan apply` rendering it into node.toml, the booted hub
/// binding the exporter, and the served counter agreeing with the
/// ledger's per-event total (口径一致). The exact counter read assumes
/// the repo's test runner (nextest, one process per test — the recorder
/// is process-global, so a same-process neighbor's dials would pollute
/// it; the same assumption the e2e stall test's own `init_metrics` call
/// already rides).
#[tokio::test(flavor = "multi_thread")]
async fn metrics_listen_rail_serves_the_counter_on_the_manifests_terms() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let metrics_port = free_port();
    let (_hub_port, dir, manifest_arg, issuer_arg, shutdown, hub_task) =
        boot_site(base.path(), Some(metrics_port)).await;
    let manifest = PathBuf::from(&manifest_arg);

    // The rendered pack carried the knob into the engine config (the
    // manifest → node.toml half of the rail, already unit-locked upstream;
    // this is the boot half — the exporter answers).
    let node_toml = std::fs::read_to_string(dir.join("dist/packs/hub-promptcn/node.toml")).unwrap();
    assert!(
        node_toml.contains(&format!("metrics_listen = \"127.0.0.1:{metrics_port}\"")),
        "the rail's first half is the rendered pack: {node_toml}"
    );

    // Four mismatch dials, then scrape: the counter counted every failure
    // the journal's warn-once discipline silenced.
    let mismatch_dir = base.path().join("mismatched-issuer");
    std::fs::create_dir_all(&mismatch_dir).unwrap();
    IssuerStore::open(&mismatch_dir).ensure_realm().unwrap();
    for _ in 0..4 {
        mismatch_dial(&manifest, &mismatch_dir).await;
    }
    let body = reqwest::get(format!("http://127.0.0.1:{metrics_port}/metrics"))
        .await
        .expect("the exporter answers on the manifest's address")
        .text()
        .await
        .unwrap();
    // The exporter renders this build's counters without a `_total`
    // suffix; the TYPE comment line starts with '#', so the exact-name
    // strip below can only match the value line.
    let counter = body
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("interflow_hub_tls_handshake_failures")?;
            rest.trim().parse::<u64>().ok()
        })
        .unwrap_or_else(|| panic!("the counter line is served: {body}"));
    assert_eq!(counter, 4, "every silenced failure is counted: {body}");

    // 口径一致: the ledger face and the counter count the same events.
    let snap = capture(&dir, &manifest_arg, &issuer_arg, "m");
    let row = &failure_rows(&snap).as_array().unwrap()[0];
    assert_eq!(row["total"], 4, "the ledger and the counter agree: {row:?}");

    shutdown.cancel();
    let _ = hub_task.await;
}
