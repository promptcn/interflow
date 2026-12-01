//! e2e: `doctor link --upgrade-check` against a REAL hub — the green path
//! and the three red paths the verdict-only unit tests never walked
//! The hub boots in-process from a `plan apply`-rendered pack (the same
//! harness as doctor_link_snapshot.rs); a real agent registers over QUIC
//! (the manifest opts into `quic_listen`, so the abrupt-drop eviction is
//! the connection-closed shape production showed on 2026-11-29); the CLI
//! binary drives the full acceptance with `--probe-offsets` compressed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use common::RunOutcome;

use interflow_core::security::AuditSink;
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::pack::CredentialPack;
use interflow_mesh::agent::AgentClient;
use interflow_mesh::hub::HubServer;
use interflow_mesh::pack::{build_agent_config, build_hub_config};
use interflow_testkit::net::free_port;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn run(args: &[&str]) -> RunOutcome {
    let output = std::process::Command::new(common::bin())
        .args(args)
        .output()
        .expect("spawn interflow");
    RunOutcome {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn manifest_text(hub_port: u16) -> String {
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
quic_listen = "0.0.0.0:{hub_port}"
[workspace.main]
[agent.leo-mesh]
workspace = "main"
transport = "quic"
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

/// One CLI-path site: `plan apply` (real binary) → in-process hub booted
/// from the rendered pack — with the audit sink the caller chooses (a
/// live sink for the green path, [`AuditSink::disabled`] for the audit
/// red path; the pack says enabled either way, the SINK is the runtime
/// truth the snapshot reports).
struct Site {
    #[allow(dead_code)]
    dir: PathBuf,
    manifest: String,
    issuer: String,
    agent_pack: PathBuf,
    hub_state: std::sync::Arc<interflow_mesh::hub::state::HubState>,
    shutdown: tokio_util::sync::CancellationToken,
}

async fn boot_site(base: &Path, audit: AuditSink) -> Site {
    for attempt in 0..5 {
        let dir = base.join(format!("site-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let manifest = dir.join("interflow.toml");
        std::fs::write(&manifest, manifest_text(hub_port)).unwrap();
        let issuer = dir.join("issuer").display().to_string();
        let apply = run(&[
            "plan",
            "apply",
            "--manifest",
            &manifest.display().to_string(),
            "--issuer",
            &issuer,
            "--out",
            &dir.join("dist").display().to_string(),
        ]);
        assert!(apply.success, "apply: {}", apply.stderr);
        let hub_pack_dir = dir.join("dist/packs/hub-promptcn");
        let Ok(hub_pack) = CredentialPack::load_runtime(&hub_pack_dir) else {
            continue;
        };
        let hub_active = ActiveCredentialSet::load_or_bootstrap(&hub_pack).unwrap();
        let config = build_hub_config(&hub_pack, &hub_active, &hub_pack_dir).unwrap();
        let hub = HubServer::new(config, audit.clone()).unwrap();
        let state = hub.state_handle();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let hub_task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                let _ = hub.run_until_signalled(shutdown, ready_tx).await;
            }
        });
        if tokio::time::timeout(Duration::from_secs(3), ready_rx)
            .await
            .is_ok_and(|ready| ready.is_ok())
        {
            let agent_pack = dir.join("dist/packs/agent-leo-mesh");
            return Site {
                dir,
                manifest: manifest.display().to_string(),
                issuer,
                agent_pack,
                hub_state: state,
                shutdown,
            };
        }
        shutdown.cancel();
        let _ = hub_task.await;
    }
    panic!("site never came up");
}

impl Site {
    /// A real agent registered over QUIC, waited to Connected.
    async fn agent(&self) -> interflow_mesh::agent::AgentHandle {
        self.agent_at(&self.agent_pack).await
    }

    /// The same for any rendered agent pack of this site (the second leg
    /// of a mixed-fleet fixture).
    async fn agent_at(&self, pack_dir: &Path) -> interflow_mesh::agent::AgentHandle {
        let pack = CredentialPack::load_runtime(pack_dir).unwrap();
        let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
        let config = build_agent_config(&pack, &active, pack_dir).unwrap();
        let handle = AgentClient::new(config).unwrap().start();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if matches!(
                handle.state(),
                interflow_mesh::agent::AgentState::Connected { .. }
            ) {
                return handle;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("agent never registered (state: {:?})", handle.state());
    }

    /// Patches the registered leg's self-declared build — the
    /// stale-binary leg of a mixed fleet, injected into the REAL hub
    /// state (the registration metadata the verdict reads).
    async fn stale_leg_build(&self, build: &str) {
        let agents = self.hub_state.agents.read().await;
        let mut session = agents.get("main/leo-mesh").expect("the leg").write().await;
        session.build = Some(build.to_owned());
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// A one-shot 200 responder for `--probe-url` (the data-plane probe is a
/// plain HTTP GET by contract; the URL is operator-supplied).
async fn http_200() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_secs(1), sock.read(&mut buf)).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                .await;
        }
    });
    port
}

/// The green path end to end: a healthy hub (audit writing, one leg on
/// the same build as the CLI) answers the six checks, the probe triple
/// (compressed cadence) crosses, and both snapshots persist.
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_check_green_path_on_a_live_hub() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("green");
    let pack_dir_holder = dir.join("hub-pack");
    std::fs::create_dir_all(&pack_dir_holder).unwrap();
    // The sink needs the pack's audit path; boot_site wires it below.
    let site = boot_site_with_audit(&dir).await;
    let _agent = site.agent().await;
    let probe_port = http_200().await;
    let out = dir.join("snaps");

    let result = run(&[
        "doctor",
        "link",
        "--upgrade-check",
        "--manifest",
        &site.manifest,
        "--issuer",
        &site.issuer,
        "--probe-url",
        &format!("http://127.0.0.1:{probe_port}/version"),
        "--probe-offsets",
        "0,0,0",
        "--snapshot-out",
        &out.display().to_string(),
    ]);
    // The build-string check answers the TREE's state: a clean checkout
    // shares one string and the verdict is ✔; a dirty dev tree answers
    // DIRTY (named, amber) and the verdict is ✘ — both are the acceptance
    // working. The other checks are environment-independent and must be
    // green either way.
    if result.stdout.contains("DIRTY build string") {
        assert!(
            !result.success && result.stdout.contains("Verdict: ✘"),
            "a dirty tree fails the acceptance, named:\n{}",
            result.stdout
        );
        assert!(
            result.stdout.contains("-dirty"),
            "the amber string is named: {}",
            result.stdout
        );
    } else {
        assert!(
            result.success,
            "green path must pass:\nstdout: {}\nstderr: {}",
            result.stdout, result.stderr
        );
        assert!(result.stdout.contains("Verdict: ✔"), "{}", result.stdout);
        assert!(
            result.stdout.contains("share one build string"),
            "check 1 green: {}",
            result.stdout
        );
    }
    assert!(
        result.stdout.contains("steady window"),
        "check 2 green: {}",
        result.stdout
    );
    assert!(
        result.stdout.contains("data-plane triple"),
        "check 5 green: {}",
        result.stdout
    );
    assert!(
        result.stdout.contains("audit"),
        "check 6 green: {}",
        result.stdout
    );
    assert!(
        out.join("upgrade-before.json").is_file() && out.join("upgrade-after.json").is_file(),
        "both snapshots persisted"
    );
}

/// boot_site with a LIVE audit sink at the pack's audit path.
async fn boot_site_with_audit(base: &Path) -> Site {
    // The audit path is derived inside build_hub_config from the pack
    // dir — pre-create a sink config from the applied pack by peeking.
    // Simplest honest route: boot a throwaway site, read the config, then
    // hand the SAME sink to the real boot below would double-spawn; so:
    // build the sink from the hub pack's audit config directly.
    for attempt in 0..5 {
        let dir = base.join(format!("attempt-{attempt}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hub_port = free_port();
        let manifest = dir.join("interflow.toml");
        std::fs::write(&manifest, manifest_text(hub_port)).unwrap();
        let issuer = dir.join("issuer").display().to_string();
        let apply = run(&[
            "plan",
            "apply",
            "--manifest",
            &manifest.display().to_string(),
            "--issuer",
            &issuer,
            "--out",
            &dir.join("dist").display().to_string(),
        ]);
        assert!(apply.success, "apply: {}", apply.stderr);
        let hub_pack_dir = dir.join("dist/packs/hub-promptcn");
        let Ok(hub_pack) = CredentialPack::load_runtime(&hub_pack_dir) else {
            continue;
        };
        let hub_active = ActiveCredentialSet::load_or_bootstrap(&hub_pack).unwrap();
        let config = build_hub_config(&hub_pack, &hub_active, &hub_pack_dir).unwrap();
        let audit = AuditSink::spawn(&config.audit);
        let hub = HubServer::new(config, audit).unwrap();
        let state = hub.state_handle();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let hub_task = tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                let _ = hub.run_until_signalled(shutdown, ready_tx).await;
            }
        });
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), ready_rx).await {
            let agent_pack = dir.join("dist/packs/agent-leo-mesh");
            return Site {
                dir,
                manifest: manifest.display().to_string(),
                issuer,
                agent_pack,
                hub_state: state,
                shutdown,
            };
        }
        shutdown.cancel();
        let _ = hub_task.await;
    }
    panic!("site never came up");
}

/// Red ① — the mixed fleet: one leg's registration declares a stale
/// build string; check 1 fails the acceptance with the strings named.
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_check_red_mixed_build_strings() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("mixed");
    let site = boot_site_with_audit(&dir).await;
    let _leo = site.agent().await;
    let _home = site
        .agent_at(&site.dir.join("dist/packs/agent-home-win"))
        .await;
    // One leg still on the current string, one leg declaring the stale
    // one: the fleet is MIXED.
    site.stale_leg_build("1999-12-31_deadbee").await;

    let result = run(&[
        "doctor",
        "link",
        "--upgrade-check",
        "--manifest",
        &site.manifest,
        "--issuer",
        &site.issuer,
    ]);
    assert!(
        !result.success,
        "a mixed fleet fails the acceptance:
{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("MIXED build strings"),
        "{}",
        result.stdout
    );
    assert!(
        result.stdout.contains("1999-12-31_deadbee"),
        "the stale string is named: {}",
        result.stdout
    );
    assert!(result.stdout.contains("Verdict: ✘"), "{}", result.stdout);
}

/// Red ② — the eviction inside the acceptance window: the agent DIES
/// between the command's two snapshots, the eviction lands, and the
/// steady-window check fails naming the count (the 2026-11-29 shape: a
/// timed-out leg evicted mid-window).
///
/// The death must be a real one: an in-process `drop` of the handle only
/// DETACHES (the agent keeps running), and a graceful shutdown leaves the
/// QUIC connection to its own idle timeout — neither severs the socket.
/// Production's immediate eviction came from process exit (the OS closes
/// the socket). The miniature of that here: the agent runs on a dedicated
/// runtime whose hard drop cancels everything and closes the connection.
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_check_red_eviction_lands_in_the_window() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("evict");
    let site = boot_site_with_audit(&dir).await;

    // The agent on a dedicated runtime; `kill` ends it like a process
    // death (sockets closed, no goodbye).
    let kill = Arc::new(tokio_util::sync::CancellationToken::new());
    let registered = kill.clone();
    let agent_pack = site.agent_pack.clone();
    let (registered_tx, registered_rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let pack = CredentialPack::load_runtime(&agent_pack).unwrap();
            let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
            let config = build_agent_config(&pack, &active, &agent_pack).unwrap();
            let handle = AgentClient::new(config).unwrap().start();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while tokio::time::Instant::now() < deadline {
                if matches!(
                    handle.state(),
                    interflow_mesh::agent::AgentState::Connected { .. }
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let _ = registered_tx.send(());
            // Park until the kill; the runtime drop does the severing.
            registered.cancelled().await;
        });
        // Hard drop: the agent's tasks are cancelled mid-flight, its QUIC
        // connection closes without a graceful goodbye.
        drop(rt);
    });
    tokio::time::timeout(Duration::from_secs(15), registered_rx)
        .await
        .expect("the agent registered")
        .unwrap();

    // The probe URL spaces the snapshots: without it the offsets never
    // sleep (the triple is the only waiter), and snapshot B would ride
    // A's heels.
    let probe_port = http_200().await;
    let child = std::process::Command::new(common::bin())
        .args([
            "doctor",
            "link",
            "--upgrade-check",
            "--manifest",
            &site.manifest,
            "--issuer",
            &site.issuer,
            "--probe-url",
            &format!("http://127.0.0.1:{probe_port}/version"),
            "--probe-offsets",
            "0,45,60",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Snapshot A has been taken by now (the fetch is immediate). Kill
    // the agent at 1.2s; the eviction lands when the hub notices the
    // severed connection — the QUIC idle timeout, ~30s empirically —
    // comfortably inside the 60s window snapshot B closes.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    kill.cancel();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
        if site
            .hub_state
            .evicted_total
            .load(std::sync::atomic::Ordering::Acquire)
            == 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        site.hub_state
            .evicted_total
            .load(std::sync::atomic::Ordering::Acquire),
        1,
        "the severed leg was evicted within the idle window"
    );

    let output = tokio::task::spawn_blocking(|| child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("evictions landed between the captures"),
        "check 2 fails on a mid-window eviction: {stdout}"
    );
    assert!(stdout.contains("Verdict: ✘"), "{stdout}");
    let _ = thread.join();
}

/// Red ③ — the dead audit chain: the hub runs with a disabled sink (the
/// pack says enabled; the RUNTIME truth is what the snapshot reports) —
/// check 6 fails the acceptance, the 2026-11-29 lesson's own shape.
#[tokio::test(flavor = "multi_thread")]
async fn upgrade_check_red_audit_disabled() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = tempfile::tempdir().unwrap();
    let dir = base.path().join("audit");
    let site = boot_site(&dir, AuditSink::disabled()).await;
    let _agent = site.agent().await;

    let result = run(&[
        "doctor",
        "link",
        "--upgrade-check",
        "--manifest",
        &site.manifest,
        "--issuer",
        &site.issuer,
    ]);
    // Glyph-assertive on the verdict line itself: a ✘-shaped check is
    // what fails the acceptance (a dirty tree may fail it for other
    // reasons too — the glyph is this test's own ground truth).
    let audit_line = result
        .stdout
        .lines()
        .find(|l| l.contains("hub audit DISABLED"))
        .unwrap_or_else(|| panic!("the dead chain is named: {}", result.stdout));
    assert!(
        audit_line.starts_with('✘'),
        "the dead audit chain fails its check: {audit_line}"
    );
    assert!(result.stdout.contains("Verdict: ✘"), "{}", result.stdout);
    assert!(!result.success, "the acceptance exits non-zero");
}
