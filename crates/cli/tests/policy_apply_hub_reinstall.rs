//! The no-op gate vs a reinstalled hub (2026-10-06 fix, the field's other
//! half): the issuer bookkeeping sits at gen 2 while a hub booted from a
//! gen-1 pack reports floor 1 — an UNCHANGED manifest must re-publish
//! above the watermarks instead of "nothing to do". The hub runs in-process
//! (bootstrapped from the rendered pack, exactly like a fresh install from
//! stale artifacts); `plan apply` runs as the real CLI binary against it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
use common::{RunOutcome, bin};

use interflow_core::security::AuditSink;
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::pack::CredentialPack;
use interflow_mesh::hub::HubServer;
use interflow_mesh::pack::build_hub_config;
use interflow_testkit::net::free_port;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// A mesh manifest whose hub endpoint is a REAL port (the in-process hub
/// listens there); the extra rule toggles the policy-only change.
fn manifest_text(hub_port: u16, extra_rule: bool) -> String {
    let second = if extra_rule {
        "\n[[agent.leo-mesh.mesh_ingress]]\nname = \"tts\"\nlisten = \
         \"127.0.0.1:11550\"\ntarget_agent = \"home-win\"\nremote_addr = \
         \"127.0.0.1:11550\"\n"
            .to_owned()
    } else {
        String::new()
    };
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
target_agent = "home-win"
remote_addr = "127.0.0.1:11450"{second}
[agent.home-win]
workspace = "main"
[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    )
}

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir").keep();
        Self { dir }
    }

    fn write_manifest(&self, text: &str) -> String {
        let path = self.dir.join("interflow.toml");
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    }

    fn apply(&self, manifest: &str) -> RunOutcome {
        let output = Command::new(bin())
            .args([
                "plan",
                "apply",
                "--manifest",
                manifest,
                "--issuer",
                self.dir.join("issuer").to_str().unwrap(),
                "--out",
                self.dir.join("dist").to_str().unwrap(),
            ])
            .output()
            .expect("spawn interflow");
        RunOutcome {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// Site assembly with port re-roll (the doctrine-compliant recipe for
/// manifest-signed ports — see `interflow_testkit::net`): each attempt
/// runs the whole two-apply flow against a FRESH Env (per-attempt
/// tempdir — the gen-1/gen-2 bookkeeping semantics must not be polluted
/// by retries), then boots the hub from the gen-1 pack. A boot lost to
/// the ephemeral allocator (the hub task ends before readiness — the
/// signed port went to a concurrent `:0` binder) re-runs the flow with
/// fresh ports instead of failing the run.
///
/// Two applies with the hub DOWN: bookkeeping and dist reach gen 2; the
/// hub pack stays at its first render (gen 1) — policy-only changes
/// never re-render packs. The "reinstall": a hub booted from the gen-1
/// pack, floor seeded at the embedded generation 1, below the issuer
/// bookkeeping's 2.
async fn boot_site_after_two_applies() -> (
    u16,
    Env,
    String,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let mut last_err = String::new();
    for _ in 0..10 {
        let hub_port = free_port();
        let env = Env::new();

        let v1 = env.write_manifest(&manifest_text(hub_port, false));
        let first = env.apply(&v1);
        assert!(first.success, "first apply: {}", first.stderr);
        let v2 = env.write_manifest(&manifest_text(hub_port, true));
        let second = env.apply(&v2);
        assert!(second.success, "policy-only apply: {}", second.stderr);

        let hub_dir = env.dir.join("dist/packs/hub-promptcn");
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
            Ok(Ok(_ready)) => return (hub_port, env, v2, shutdown, hub_task),
            Ok(Err(_)) => {
                // The bind-failure signature: the hub task ended before
                // readiness (the signed port lost to a concurrent binder).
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

/// Bookkeeping gen 2 + a hub reinstalled from the gen-1 pack (floor 1) +
/// an UNCHANGED manifest → the watermark-aware gate re-publishes the same
/// generation 2 instead of "nothing to do" (which would leave every gen-2
/// node frozen above the hub's lineage, the inverted-watermark WARN with no
/// CLI able to act on it). Re-publishing the recorded generation is enough:
/// the artifacts already carry it, and agents that hold it see no churn.
///
/// Multi-thread runtime: the test blocks on the CLI subprocess while the
/// in-process hub must keep serving the CLI's control-plane dials — a
/// current-thread runtime would starve the hub task for the whole block.
#[tokio::test(flavor = "multi_thread")]
async fn hub_reinstall_below_bookkeeping_republishes_unchanged_manifest() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (hub_port, env, v2, shutdown, hub_task) = boot_site_after_two_applies().await;

    // The UNCHANGED manifest: digest match, but the hub floor (1) has
    // fallen behind the bookkeeping (2) → re-publishing the same
    // generation 2 repairs the hub's lineage without re-signing anything
    // (the artifacts already carry it).
    let third = env.apply(&v2);
    shutdown.cancel();
    let _ = hub_task.await;
    assert!(third.success, "reconcile apply: {}", third.stderr);
    assert!(
        !third.stdout.contains("nothing to do"),
        "a hub floor below the bookkeeping must not be a no-op\nstdout: {}\nstderr: {}",
        third.stdout,
        third.stderr
    );
    assert!(
        third
            .stdout
            .contains("the watermarks diverge from the issuer bookkeeping"),
        "the gate must narrate the split: {}",
        third.stdout
    );
    assert!(
        third.stdout.contains(&format!(
            "published to hub 127.0.0.1:{hub_port} → generation 2"
        )),
        "the reconcile must re-publish generation 2 to the reinstalled hub: {}",
        third.stdout
    );
    assert!(
        std::fs::read_to_string(env.dir.join("dist/policy/policy.toml"))
            .unwrap()
            .contains("generation = 2"),
        "the reconcile re-publishes the recorded generation"
    );
}

/// The 2026-10-07 blind-spot shape, end to end: the reinstalled hub's floor
/// gets ABSORBED by an agent holding gen 2 (its `x-policy-seen=2` pull) while
/// the hub still SERVES its embedded generation 1. Since format epoch 4 the
/// absorption lands in the agent's workspace scope, so the REALM floor stays
/// behind the bookkeeping — the gate must still open and re-publish the
/// recorded generation 2 instead of calling it a no-op.
#[tokio::test(flavor = "multi_thread")]
async fn hub_floor_absorbed_but_serving_behind_still_republishes() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (hub_port, env, v2, shutdown, hub_task) = boot_site_after_two_applies().await;

    // The absorption (the exact 4b33307 mechanism): a mesh agent built from
    // the rendered gen-1 agent pack registers and pulls with seen=2 — the
    // hub answers 304 at serving generation 1 and absorbs the reported
    // watermark into its floor (now 2 == the bookkeeping, masking the
    // serving split from every floor-only consumer).
    {
        use interflow_core::tunnel::{
            AgentTunnel, DEFAULT_REQUEST_ESTABLISH_TIMEOUT, H2Liveness, PolicyPull, SessionTasks,
        };
        let agent_dir = env.dir.join("dist/packs/agent-leo-mesh");
        let agent_pack = CredentialPack::load_runtime(&agent_dir).unwrap();
        let agent_active = ActiveCredentialSet::load_or_bootstrap(&agent_pack).unwrap();
        let config =
            interflow_mesh::pack::build_agent_config(&agent_pack, &agent_active, &agent_dir)
                .unwrap();
        let client = interflow_mesh::agent::AgentClient::new(config).unwrap();
        let conn = client.connect_and_register().await.unwrap();
        let token = tokio_util::sync::CancellationToken::new();
        let tasks = SessionTasks::new(token.clone());
        let tunnel = AgentTunnel::from_sender(
            conn.negotiated.circuit_token,
            &conn.hub_url,
            conn.send_request,
            &tasks,
            H2Liveness {
                incoming_streams_budget: 0,
                poll_watchdog: conn.negotiated.poll_watchdog(),
                establish_timeout: DEFAULT_REQUEST_ESTABLISH_TIMEOUT,
                task_stall_timeout: conn.negotiated.task_stall_timeout(),
            },
        )
        .unwrap();
        let pull = tunnel.pull_policy(2).await.unwrap();
        assert!(
            matches!(pull, PolicyPull::UpToDate { hub_generation: 1 }),
            "the reinstalled hub must serve its embedded generation 1 ({pull:?})"
        );
        // Release the session (poll/upload loops and the registration).
        token.cancel();
        tunnel.shutdown().await;
    }

    // The UNCHANGED manifest: floor now AGREES with the bookkeeping (2 ==
    // 2, absorbed) — only the serving dimension (hub serves 1 < 2) exposes
    // the split. The gate must open and re-publish the same generation 2.
    let third = env.apply(&v2);
    shutdown.cancel();
    let _ = hub_task.await;
    assert!(third.success, "reconcile apply: {}", third.stderr);
    assert!(
        !third.stdout.contains("nothing to do"),
        "an absorbed floor must not mask a serving split\nstdout: {}\nstderr: {}",
        third.stdout,
        third.stderr
    );
    // Since format epoch 4 the agent's absorbed watermark lands in its
    // WORKSPACE scope, leaving the realm document's floor behind — still a
    // divergence the gate must open on (the serving-behind branch itself is
    // locked by `no_op_gate_verdict_covers_every_watermark_shape`).
    assert!(
        third
            .stdout
            .contains("hub floor 1 is behind the issuer bookkeeping 2"),
        "the gate must name the realm-floor divergence: {}",
        third.stdout
    );
    assert!(
        third.stdout.contains(&format!(
            "published to hub 127.0.0.1:{hub_port} → generation 2"
        )),
        "the reconcile must re-publish generation 2 to the reinstalled hub: {}",
        third.stdout
    );
    assert!(
        std::fs::read_to_string(env.dir.join("dist/policy/policy.toml"))
            .unwrap()
            .contains("generation = 2"),
        "the reconcile re-publishes the recorded generation"
    );
}
