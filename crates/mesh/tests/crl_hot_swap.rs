//! The CRL hot-distribution acceptance: `PUT /crls` swaps the running
//! hub's verification plane onto the pushed set — a revoked credential is
//! rejected at the NEXT mTLS handshake (no restart, no listener rebuild),
//! and a live session holding one is evicted by the serial sweep.
//! Plus the endpoint's floor discipline: idempotent equal numbers,
//! rejected rollbacks.
//!
//! Dual-state by the 433bc12 doctrine
//! the revoked leg under test dials on the scenario's transport. The
//! QUIC state additionally pins that the eviction SEVERS the relay
//! connection — an evicted QUIC registration must not keep a
//! transport-alive connection (and with it, its route leases) for the
//! connection's remaining lifetime; the h2 state pins the same
//! cannot-resurrect contract through the poll/implicit-re-register gate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use interflow_core::security::AuditSink;
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::issuance::{IssuerStore, LeafTtl};
use interflow_identity::manifest::Manifest;
use interflow_identity::pack::CredentialPack;
use interflow_identity::pack::render::{AgentCredentialPack, HubCredentialPack};
use interflow_identity::revocation::{RevocationEntry, RevocationList, build_crl, cert_serial_hex};
use interflow_mesh::agent::AgentClient;
use interflow_mesh::config::TransportKind;
use interflow_mesh::hub::HubServer;
use interflow_mesh::hub::crl::{PublishCrlsOutcome, publish_crls};
use interflow_mesh::pack::{build_agent_config, build_hub_config};
use interflow_testkit::net::{ephemeral_tcp_listener, free_port};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

async fn wait_connected(agent: &interflow_mesh::agent::AgentHandle) {
    let mut state = agent.subscribe_state();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let now = state.borrow().clone();
        if matches!(now, interflow_mesh::agent::AgentState::Connected { .. }) {
            return;
        }
        if matches!(now, interflow_mesh::agent::AgentState::Failed { .. }) {
            panic!("agent failed: {now:?}");
        }
        let changed = tokio::time::timeout_at(deadline, state.changed());
        match changed.await {
            Ok(Ok(())) => {}
            _ => panic!("agent never connected (last state {now:?})"),
        }
    }
}

/// Mints the operator's control credential to temp files (the CLI's
/// `ControlCredential` in miniature) — the principal class `PUT /crls`
/// accepts.
fn control_credential(issuer: &IssuerStore, realm: &str) -> (PathBuf, PathBuf, PathBuf) {
    let ttl = LeafTtl::new(time::Duration::hours(1));
    let material = issuer
        .issue_hub_member_with_ttl(realm, "crl-test", ttl)
        .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "interflow-crl-hot-swap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (ca, cert, key) = (
        dir.join("ca.pem"),
        dir.join("cert.pem"),
        dir.join("key.pem"),
    );
    std::fs::write(&ca, issuer.realm_issuer().unwrap().cert_pem()).unwrap();
    std::fs::write(&cert, &material.chain_pem).unwrap();
    std::fs::write(&key, &material.key_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600));
    }
    (ca, cert, key)
}

/// One raw mTLS dial with a pack's active leaf: `Ok` = handshake completed
/// (peer cert read back), `Err(reason)` = the hub rejected the
/// credentials at the handshake itself. Blocking (a dedicated thread via
/// `spawn_blocking` — the current-thread test runtime also hosts the hub).
fn mtls_handshake_dial_sync(hub_port: u16, pack_dir: &Path) -> Result<(), String> {
    let pack = CredentialPack::load_runtime(pack_dir).unwrap();
    let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
    let entry = active.entries.values().next().unwrap();
    let ca_pem = pack
        .trust
        .issuers
        .values()
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    let dir = tempfile::tempdir().unwrap();
    let (ca, crt, key) = (
        dir.path().join("ca.pem"),
        dir.path().join("c.crt"),
        dir.path().join("c.key"),
    );
    std::fs::write(&ca, &ca_pem).unwrap();
    std::fs::write(&crt, &entry.cert_pem).unwrap();
    std::fs::write(&key, &entry.key_pem).unwrap();
    let config = interflow_core::tls::client::build_client_config(
        None,
        Some(&ca.display().to_string()),
        Some(&crt.display().to_string()),
        Some(&key.display().to_string()),
        &["h2"],
    )
    .map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_owned())
        .map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
        .map_err(|e| e.to_string())?;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{hub_port}").parse().unwrap();
    let mut sock = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
    while conn.is_handshaking() {
        if conn.wants_write() && conn.write_tls(&mut sock).is_err() {
            return Err("handshake write failed".to_owned());
        }
        if conn.wants_read() && conn.read_tls(&mut sock).is_err() {
            return Err("handshake read failed — the peer closed on us".to_owned());
        }
        if let Err(e) = conn.process_new_packets() {
            return Err(e.to_string());
        }
    }
    // Flush the final flight (TLS 1.3: the client's Finished carries its
    // certificate — without this the server never sees the credentials and
    // every dial would vacuously "succeed").
    if conn.wants_write() && conn.write_tls(&mut sock).is_err() {
        return Err("final flight write failed".to_owned());
    }
    // TLS 1.3: the client completes its half of the handshake before the
    // server has verified the client certificate — the verdict arrives as
    // a post-handshake alert (or an immediate close). Read once with a
    // short timeout: an idle open connection is a pass; an alert or an
    // immediate EOF is the rejection.
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 512];
    match std::io::Read::read(&mut sock, &mut buf) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(format!("post-handshake read failed: {e}")),
        Ok(0) => Err("the peer closed the connection right after the handshake".to_owned()),
        Ok(n) => match conn.read_tls(&mut &buf[..n]).map_err(|e| e.to_string()) {
            Ok(_) => conn
                .process_new_packets()
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        },
    }
}

async fn mtls_handshake_dial(hub_port: u16, pack_dir: &Path) -> Result<(), String> {
    let pack_dir = pack_dir.to_path_buf();
    tokio::task::spawn_blocking(move || mtls_handshake_dial_sync(hub_port, &pack_dir))
        .await
        .map_err(|e| e.to_string())?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crl_push_hot_swaps_rejects_and_evicts_without_restart_h2() {
    crl_hot_swap_scenario(TransportKind::H2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crl_push_hot_swaps_rejects_and_evicts_without_restart_quic() {
    crl_hot_swap_scenario(TransportKind::Quic).await;
}

async fn crl_hot_swap_scenario(transport: TransportKind) {
    interflow_testkit::logging::init_test_logging();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // The far-end service behind lan-b. Doctrine form: bind `:0`, read
    // the ACTUAL port — it feeds the manifest after the listener exists,
    // so there is no free-port window to race.
    let (echo, echo_port) = ephemeral_tcp_listener().await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let issuer = IssuerStore::open(dir.path().join("issuer"));
    issuer.ensure_realm().unwrap();
    issuer.ensure_workspace("main").unwrap();
    issuer.ensure_policy_key().unwrap();

    // Site assembly with port re-roll (the doctrine-compliant recipe for
    // manifest-signed ports — see interflow_testkit::net): the pack model
    // signs ports before any listener exists, so the hub's bind races the
    // ephemeral allocator; a lost race kills the boot (the task ends
    // before readiness) and the site re-draws, re-signs, and re-renders
    // (fixed filenames — the same dirs overwrite cleanly) instead of
    // failing the run.
    let mut last_err = String::new();
    let mut booted = None;
    for _ in 0..10 {
        let hub_port = free_port();
        let listen_port = free_port();
        let manifest = Manifest::parse(&format!(
            r#"
[realm]
id = "test"
[registrar]
endpoint = "https://registrar.example.com"
[mesh.hub.central]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
quic_listen = "0.0.0.0:{hub_port}"
[workspace.main]
[agent.lan-a]
workspace = "main"
[[agent.lan-a.mesh_ingress]]
name = "svc"
listen = "127.0.0.1:{listen_port}"
target_agent = "lan-b"
remote_addr = "127.0.0.1:{echo_port}"
[agent.lan-b]
workspace = "main"
[[agent.lan-b.mesh_egress]]
name = "svc"
target_addr = "127.0.0.1:{echo_port}"
"#
        ))
        .unwrap();

        let hub_dir = dir.path().join("packs/hub-central");
        HubCredentialPack::render(&issuer, &manifest, "central", 1, &hub_dir).unwrap();
        let pack_dir_a = dir.path().join("packs/agent-lan-a");
        AgentCredentialPack::render(&issuer, &manifest, "lan-a", 1, &pack_dir_a).unwrap();
        let pack_dir_b = dir.path().join("packs/agent-lan-b");
        AgentCredentialPack::render(&issuer, &manifest, "lan-b", 1, &pack_dir_b).unwrap();

        let hub_pack = CredentialPack::load_runtime(&hub_dir).unwrap();
        let hub_active = ActiveCredentialSet::load_or_bootstrap(&hub_pack).unwrap();
        let hub_config = build_hub_config(&hub_pack, &hub_active, &hub_dir).unwrap();
        let audit = AuditSink::spawn(&hub_config.audit);
        let hub = HubServer::new(hub_config, audit).unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let hub_task = tokio::spawn(hub.run_until_signalled(shutdown.clone(), ready_tx));
        match tokio::time::timeout(Duration::from_secs(2), ready_rx).await {
            Ok(Ok(_ready)) => {
                booted = Some((
                    hub_port,
                    listen_port,
                    pack_dir_a,
                    pack_dir_b,
                    shutdown,
                    hub_task,
                ));
                break;
            }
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
    let (hub_port, listen_port, pack_dir_a, pack_dir_b, shutdown, hub_task) =
        booted.unwrap_or_else(|| panic!("site never came up: {last_err}"));

    // lan-a — the leg whose leaf gets revoked — is the transport under
    // test; lan-b stays on h2 in both states (the fleet-narrowing
    // witness below).
    let start = |pack_dir: PathBuf, transport: TransportKind| {
        let pack = CredentialPack::load_runtime(&pack_dir).unwrap();
        let active = ActiveCredentialSet::load_or_bootstrap(&pack).unwrap();
        let mut config = build_agent_config(&pack, &active, &pack_dir).unwrap();
        config.agent.transport = transport;
        if matches!(transport, TransportKind::Quic) {
            config.agent.hub_quic_addr = Some(format!("127.0.0.1:{hub_port}"));
        }
        AgentClient::new(config).unwrap().start()
    };
    let agent_b = start(pack_dir_b.clone(), TransportKind::H2);
    wait_connected(&agent_b).await;
    let agent_a = start(pack_dir_a.clone(), transport);
    wait_connected(&agent_a).await;

    // A live roundtrip establishes lan-a's session (the eviction target).
    // The ingress listener binds on the agent side — on QUIC it can land
    // just after the Connected state, so the probe retries until it is
    // up (a refused dial here is startup racing, not the contract).
    let echoed = tokio::time::timeout(Duration::from_secs(30), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok(mut client) = tokio::net::TcpStream::connect(("127.0.0.1", listen_port)).await
            else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            client.write_all(b"before-revoke").await.unwrap();
            let mut echoed = vec![0u8; b"before-revoke".len()];
            client.read_exact(&mut echoed).await.unwrap();
            break echoed;
        }
    })
    .await
    .unwrap();
    assert_eq!(echoed, b"before-revoke");

    // The revocation the operator records: lan-a's active serials on the
    // deny list, CRLs built for every issuer the hub's tenants cover (the
    // all-or-nothing handshake rule wants a CRL per tenant).
    let active_a =
        ActiveCredentialSet::load_or_bootstrap(&CredentialPack::load_runtime(&pack_dir_a).unwrap())
            .unwrap();
    let mut list = RevocationList::default();
    for entry in active_a.entries.values() {
        list.record(RevocationEntry {
            serial: cert_serial_hex(&entry.cert_pem).unwrap(),
            issuer: "workspace/main".to_owned(),
            reason: "key-compromise".to_owned(),
            revoked_at: "2026-10-13T00:00:00Z".to_owned(),
            pack_digest: None,
        });
    }
    let pushed_number = list.next_crl_number;
    let ws_crl = build_crl(
        &issuer.workspace_issuer("main").unwrap(),
        &list.entries,
        pushed_number,
    )
    .unwrap();
    let control_crl = build_crl(&issuer.realm_issuer().unwrap(), &[], 1).unwrap();
    let crls = BTreeMap::from([
        ("workspace-main".to_owned(), ws_crl),
        ("control".to_owned(), control_crl),
    ]);

    // Before the push: lan-a's leaf handshakes fine (the baseline the
    // whole fix exists to move).
    mtls_handshake_dial(hub_port, &pack_dir_a)
        .await
        .expect("baseline: the live leaf handshakes before the revoke");

    let (ca, cert, key) = control_credential(&issuer, "test");
    let endpoint = format!("127.0.0.1:{hub_port}");

    // THE push: applied, the counters land, and the live revoked session
    // is evicted by name.
    let outcome = publish_crls(&endpoint, &ca, &cert, &key, &crls)
        .await
        .unwrap();
    match outcome {
        PublishCrlsOutcome::Applied { numbers, evicted } => {
            assert_eq!(
                numbers.get("workspace-main"),
                Some(&pushed_number),
                "the pushed counter is in force: {numbers:?}"
            );
            assert_eq!(
                evicted,
                vec!["main/lan-a".to_owned()],
                "the live revoked session is swept"
            );
        }
        other => panic!("first push must apply: {other:?}"),
    }

    // The eviction must hold on BOTH faces:
    //
    // - hub side (both transports): the revoked leg's registry row is gone
    //   and STAYS gone — every resurrection path (the re-poll's implicit
    //   re-registration, a fresh dial) meets a revocation gate, while the
    //   untouched leg's row stands.
    // - agent side (QUIC): the eviction SEVERS the relay connection — an
    //   evicted QUIC registration keeping its transport connection alive
    //   would keep its route leases usable for the connection's remaining
    //   lifetime (the 2026-10-21 case file). The h2 leg is exempt from
    //   this half: its h2 connection surviving eviction is harmless (its
    //   data plane requires the registry row), and its agent-side state
    //   face is a separate observation, not this contract.
    {
        let snapshot = || async {
            interflow_mesh::hub::snapshot::query_fleet_snapshot(
                &format!("127.0.0.1:{hub_port}"),
                &ca,
                &cert,
                &key,
            )
            .await
            .unwrap()
        };
        let online = |doc: &interflow_mesh::hub::snapshot::FleetSnapshotDoc, agent: &str| {
            doc.agents
                .iter()
                .find(|r| r.agent == agent)
                .is_some_and(|r| r.online)
        };
        let doc = snapshot().await;
        assert!(
            !online(&doc, "main/lan-a"),
            "the revoked leg must read offline (its remembrance row may stand, \
             its registration must not): {:?}",
            doc.agents
                .iter()
                .map(|r| r.agent.clone())
                .collect::<Vec<_>>()
        );
        assert!(
            online(&doc, "main/lan-b"),
            "the untouched leg stands online"
        );
        // And it stays offline — the resurrection paths keep meeting gates.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let doc = snapshot().await;
        assert!(
            !online(&doc, "main/lan-a"),
            "the revoked leg resurrected its registration"
        );

        if matches!(transport, TransportKind::Quic) {
            let mut state = agent_a.subscribe_state();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                if !matches!(
                    *state.borrow(),
                    interflow_mesh::agent::AgentState::Connected { .. }
                ) {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the revoked QUIC leg must leave Connected after the sweep \
                     (last state {:?}) — the eviction severed the registry row \
                     but not the leg",
                    state.borrow()
                );
                let _ = tokio::time::timeout(Duration::from_millis(200), state.changed()).await;
            }
            // And it STAYS off: its re-dials keep meeting the gates.
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(
                !matches!(
                    *state.borrow(),
                    interflow_mesh::agent::AgentState::Connected { .. }
                ),
                "the revoked QUIC leg resurrected itself (state {:?})",
                state.borrow()
            );
        }
        // Fleet narrowing: the untouched h2 leg keeps working throughout.
        assert!(
            matches!(
                *agent_b.subscribe_state().borrow(),
                interflow_mesh::agent::AgentState::Connected { .. }
            ),
            "the untouched leg must stay connected"
        );
    }

    // The revoked leaf is rejected at the handshake itself — no restart,
    // no listener rebuild (the swapped acceptor carries the CRLs).
    let dial = mtls_handshake_dial(hub_port, &pack_dir_a).await;
    assert!(
        dial.is_err(),
        "the revoked leaf must fail the handshake after the push — it completed instead"
    );

    // An untouched leaf still handshakes: the swap narrowed exactly to the
    // revoked serial, not to the whole fleet.
    mtls_handshake_dial(hub_port, &pack_dir_b)
        .await
        .expect("the untouched leaf still handshakes");

    // Idempotent: the same numbers apply again (no-op) — a retry after a
    // partially failed push heals instead of conflicting.
    let outcome = publish_crls(&endpoint, &ca, &cert, &key, &crls)
        .await
        .unwrap();
    match outcome {
        PublishCrlsOutcome::Applied { numbers, evicted } => {
            assert_eq!(numbers.get("workspace-main"), Some(&pushed_number));
            assert!(evicted.is_empty(), "no session left to evict: {evicted:?}");
        }
        other => panic!("equal-number push must be idempotent: {other:?}"),
    }

    // Rollback discipline: a CRL below the floor is refused with the
    // current counters.
    let stale = BTreeMap::from([(
        "workspace-main".to_owned(),
        build_crl(&issuer.workspace_issuer("main").unwrap(), &list.entries, 1).unwrap(),
    )]);
    let outcome = publish_crls(&endpoint, &ca, &cert, &key, &stale)
        .await
        .unwrap();
    match outcome {
        PublishCrlsOutcome::RollbackConflict { current } => {
            assert_eq!(
                current.get("workspace-main"),
                Some(&pushed_number),
                "the conflict carries the floor: {current:?}"
            );
        }
        other => panic!("a below-floor push must conflict: {other:?}"),
    }

    let _ = agent_a.shutdown_graceful().await;
    let _ = agent_b.shutdown_graceful().await;
    shutdown.cancel();
    let _ = hub_task.await;
}
