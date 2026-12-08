//! e2e: the audit ledger as it crosses INSTALL boundaries — the semantics
//! the carry exists for, which no test walked before
//! The prior coverage stopped at "the files exist after the swap" (and,
//! after the ownership fix, "they exist as the right owner"); this walks
//! the whole claim: records written by one process before an upgrade,
//! the carry across the swap, the next process's startup seal, and the
//! CLI's `audit verify` replaying the WHOLE family as sound.
//!
//! Chain semantics under test (the module header in
//! `crates/core/src/security/audit.rs` is the written contract): a
//! process's ledger is one hash chain keyed by its process-unique
//! `source_id`; across installs the ledger is SEGMENTED — each process
//! lifetime is its own chain, `verify` replays them all. The carried
//! active file is sealed into a `.gz` segment at the next process's
//! startup, never appended to by two processes at once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use common::{RunOutcome, bin};

use interflow_core::security::audit::AuditEvent;
use interflow_core::security::{AuditKind, AuditSink};
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::pack::CredentialPack;
use interflow_mesh::hub::HubServer;
use interflow_mesh::pack::build_hub_config;
use interflow_testkit::net::free_port;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One in-process hub lifetime against the INSTALLED tree — the same
/// assembly a system unit performs (`build_hub_config` from the installed
/// pack, the audit path inside it). Writes `records` audit events through
/// the LIVE sink (flushed), drains the writer. `Err(())` = the hub never
/// reached readiness (the signed port lost to a concurrent binder — the
/// caller's re-roll signature).
async fn run_hub_once(pack_dir: &Path, records: usize) -> Result<(), ()> {
    let pack = CredentialPack::load_runtime(pack_dir).unwrap();
    let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
    let config = build_hub_config(&pack, &active, pack_dir).unwrap();
    let audit_path = PathBuf::from(config.audit.path.as_deref().unwrap());
    let audit = AuditSink::spawn(&config.audit);
    assert!(audit.is_enabled(), "a pack-driven hub audits into its tree");
    let hub = HubServer::new(config, audit.clone()).unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let hub_task = tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            let _ = hub.run_until_signalled(shutdown, ready_tx).await;
        }
    });
    if let Ok(Ok(_hub_ready)) = tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
    } else {
        shutdown.cancel();
        let _ = hub_task.await;
        return Err(());
    }
    for _ in 0..records {
        audit.record(AuditKind::ConfigReloaded, None, None);
    }
    audit.flush().await;
    shutdown.cancel();
    let _ = hub_task.await;
    // The writer drains on the last handle drop; give it a beat.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        audit_path.is_file(),
        "the ledger exists at {}",
        audit_path.display()
    );
    Ok(())
}

fn run(args: &[&str]) -> RunOutcome {
    let output = std::process::Command::new(bin())
        .args(args)
        .output()
        .expect("spawn interflow");
    RunOutcome {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run_ok(args: &[&str]) -> RunOutcome {
    let out = run(args);
    assert!(
        out.success,
        "interflow {args:?} failed:\nstdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
    out
}

#[allow(clippy::case_sensitive_file_extension_comparisons)] // product-controlled names
fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            n.starts_with("audit-") && (n.ends_with(".jsonl") || n.ends_with(".jsonl.gz"))
        })
        .collect();
    found.sort();
    found
}

fn first_record(path: &Path) -> AuditEvent {
    let text = std::fs::read_to_string(path).unwrap();
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap();
    serde_json::from_str(line).unwrap()
}

fn active_lines(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count()
}

/// The full claim: an installed node's audit ledger survives an upgrade
/// (the whole family — active file AND sealed segments, byte-identical),
/// the next process seals what it inherited instead of appending beside
/// it, the fresh chain starts at sequence 1 under a new `source_id`, and
/// the CLI's `audit verify` replays the entire ledger as sound — two
/// install generations and three process lifetimes in one verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_audit_ledger_replays_across_installs_as_segmented_chains() {
    let base = tempfile::tempdir().unwrap();
    // Port re-roll doctrine: a signed-port boot lost to the ephemeral
    // allocator retries with fresh ports (same recipe as
    // doctor_link_snapshot.rs's boot_cli_site).
    for attempt in 0..5 {
        let dir = base.path().join(format!("site-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let manifest = dir.join("interflow.toml");
        std::fs::write(
            &manifest,
            format!(
                r#"
[realm]
id = "promptcn-mesh"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
[workspace.main]
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:11450"
target_agent = "leo-mesh"
remote_addr = "127.0.0.1:11450"
[[agent.leo-mesh.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
            ),
        )
        .unwrap();
        let issuer = dir.join("issuer").display().to_string();
        let dist = dir.join("dist").display().to_string();
        let manifest_arg = manifest.display().to_string();
        let apply = run(&[
            "plan",
            "apply",
            "--manifest",
            &manifest_arg,
            "--issuer",
            &issuer,
            "--out",
            &dist,
        ]);
        assert!(apply.success, "apply: {}", apply.stderr);

        let pack_dir = dir.join("dist/packs/hub-promptcn");
        assert!(
            pack_dir.join("pack.toml").is_file(),
            "apply produced no hub pack at {}",
            pack_dir.display()
        );
        let site = Site {
            root: dir.join("srv"),
            pack: pack_dir,
        };
        if attempt_site(site).await {
            return;
        }
        // The hub's bind failed (port lost to a concurrent binder): the
        // attempt_site assertions panicked on readiness; retry fresh.
        eprintln!("port {hub_port} lost before readiness — re-rolling");
    }
    panic!("site never came up");
}

struct Site {
    root: PathBuf,
    pack: PathBuf,
}

/// One attempt; `false` = the port was lost before the first boot (caller
/// re-rolls). All later steps run on FIXED paths — an install tree does
/// not move.
async fn attempt_site(site: Site) -> bool {
    let root = site.root.display().to_string();
    let pack = site.pack.display().to_string();
    let target = site.root.join("realms/promptcn-mesh/packs/hub-promptcn");

    // First install, then process lifetime A: two records.
    run_ok(&["node", "install", "--pack", &pack, "--root", &root]);
    run_hub_once(&target, 2)
        .await
        .expect("the port held through install A");

    // Process lifetime B over the SAME install: the startup seal turns
    // A's active ledger into a segment, B writes its own two records.
    run_hub_once(&target, 2)
        .await
        .expect("the port held through lifetime B");
    let segment_b = segments(&target);
    assert_eq!(
        segment_b.len(),
        1,
        "the second process sealed the first's ledger: {segment_b:?}"
    );
    let active_after_b = std::fs::read(target.join("audit.jsonl")).unwrap();
    let segment_bytes_b: Vec<Vec<u8>> = segment_b
        .iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect();

    // THE UPGRADE: same pack, second install. The whole family — active
    // and sealed segments — travels into the new install byte-identical.
    run_ok(&["node", "install", "--pack", &pack, "--root", &root]);
    assert_eq!(
        std::fs::read(target.join("audit.jsonl")).unwrap(),
        active_after_b,
        "the active ledger carries across the swap byte-identical"
    );
    let carried_segments = segments(&target);
    assert_eq!(
        carried_segments.len(),
        segment_b.len(),
        "the sealed segment family carries across the swap"
    );
    for (carried, bytes) in carried_segments.iter().zip(&segment_bytes_b) {
        assert_eq!(
            &std::fs::read(carried).unwrap(),
            bytes,
            "segment {} carries byte-identical",
            carried.display()
        );
    }

    // Process lifetime C over the NEW install: what it inherited is
    // sealed (never appended beside), and the fresh chain starts at
    // sequence 1 with a zero previous_hash — its own chain, new
    // source_id, exactly the segmented-chains contract.
    run_hub_once(&target, 2)
        .await
        .expect("the port held through lifetime C");
    assert_eq!(
        segments(&target).len(),
        2,
        "the inherited active ledger was sealed at startup — two segments now \
         (lifetime A, lifetime B), plus C's fresh active file"
    );
    let first = first_record(&target.join("audit.jsonl"));
    assert_eq!(
        first.sequence, 1,
        "a new process's chain starts at sequence 1"
    );
    assert_eq!(
        first.previous_hash,
        "0".repeat(64),
        "a new chain's head links to nothing — chains are per process lifetime"
    );
    assert_eq!(active_lines(&target.join("audit.jsonl")), 2);

    // THE REPLAY: the CLI verifies the whole family across generations
    // and lifetimes — the acceptance the carry exists for.
    let verify = run_ok(&["audit", "verify", &target.display().to_string()]);
    assert!(
        verify.stdout.contains("audit ledger verified"),
        "{}",
        verify.stdout
    );
    assert!(
        verify.stdout.contains("chain(s)"),
        "the verdict names the chain count: {}",
        verify.stdout
    );
    true
}
