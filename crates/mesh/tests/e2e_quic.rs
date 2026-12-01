//! E2E: QUIC transport (validation of backlog §7 T4/T5/T12 over the quic
//! transport).
//!
//! - T4 transport matrix: {h2, quic} x {TCP traffic, UDP traffic}
//! - Cross-transport interop: h2 ingress <-> quic egress (hub dual-stack
//!   translation)
//! - T5 mTLS matrix: a valid client certificate passes; a wrong certificate
//!   (CN mismatch) is rejected
//! - T12 disconnect self-healing: QUIC connection drops → eviction → recovery
//!   after re-registration
//! - Stale-watcher guard (2026-10-11): a death signal armed for a superseded
//!   registration must not evict its re-registered successor — compressed
//!   graceful-close shape and the real kill-without-close-frame shape (hub
//!   30s idle timeout), both against a same-identity replace-in-place
//!   re-registration
//! - Regressions (backlog §1.7 regression-coverage audit, 2026-09-14): the
//!   QUIC Close-frame `_close_` sentinel (both paths — synchronous rejection
//!   and teardown back-fill, a59e0a7 — previously covered only by the soak
//!   guard), and hub silent-death detection (the literal e478c4d shape,
//!   previously accepted only on the graceful-shutdown path)
//!
//! Certificates: generated uniformly by the testkit (self-signed CA + a
//! server certificate with SAN(127.0.0.1/localhost) + client certificates
//! with CN = agent id).

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]
use interflow_core::protocol::StreamProto;
use interflow_mesh::config::{
    AgentTlsConfig, AuthConfig, EgressRule, EgressTarget, IngressRule, TenantConfig,
};
use interflow_testkit::{
    agent_config, agent_quic_config, echo_server, hub_quic_config, spawn_agent, spawn_hub,
    spawn_udp_echo, tcp_egress_rule, tcp_ingress_rule, udp_echo_round_trip, udp_egress_rule,
    udp_ingress_rule,
};
use std::net::SocketAddr;
use std::time::Duration;

fn certs() -> &'static interflow_testkit::certs::TestCerts {
    static C: std::sync::OnceLock<interflow_testkit::certs::TestCerts> = std::sync::OnceLock::new();
    C.get_or_init(|| interflow_testkit::certs::TestCerts::generate("e2e", "agent"))
}

// ---------------------------------------------------------------------------
// T4: transport matrix
// ---------------------------------------------------------------------------

/// TCP echo round trip over quic x quic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_tcp_round_trip() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,interflow_core=debug,interflow_mesh=debug,interflow_expose=debug")
        .try_init();
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];
    let _egress = spawn_agent(egress_cfg);

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    // The bound-address report only proves the ingress is ready; the egress's QUIC
    // registration (including the TLS handshake) may still lag — absorb the
    // readiness latency on both sides with a probing retry
    let payload = b"quic-tcp-roundtrip-payload";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("TCP echo over QUIC transport");
    assert_eq!(resp, payload);
}

/// UDP echo round trip over quic x quic (UDP carried over a QUIC stream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_udp_round_trip() {
    let (echo_addr, _echo) = spawn_udp_echo().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![udp_egress_rule("echo", echo_addr)];
    let _egress = spawn_agent(egress_cfg);

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![udp_ingress_rule(
        "to-egress",
        "127.0.0.1:0".parse().unwrap(),
        "egress",
        Some(echo_addr),
    )];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");
    let payload = b"quic-udp-roundtrip-datagram";
    let resp = udp_echo_round_trip(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("UDP echo over QUIC transport");
    assert_eq!(resp, payload);
}

/// Cross-transport interop: h2 (TLS) ingress <-> quic egress.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_transport_h2_ingress_quic_egress() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,interflow_core=debug,interflow_mesh=debug,interflow_expose=debug")
        .try_init();
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // quic egress
    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];
    let _egress = spawn_agent(egress_cfg);

    // h2 ingress (TLS over TCP, certificates from the same CA)
    let mut ingress_cfg = agent_config("ingress", hub_port, certs());
    ingress_cfg.agent.hub_url = format!("https://localhost:{hub_port}");
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    let payload = b"cross-transport-payload";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("h2 ingress -> quic egress tunnel");
    assert_eq!(resp, payload);
}

/// DATAGRAM fast path: a size matrix (small packets over QUIC DATAGRAM, over-
/// budget ones falling back to stream carriage).
///
/// The hub defaults to `quic.datagram_enabled = true`; after OpenAck, a quic
/// agent's UDP session sends small packets via `send_datagram` (budget 1023
/// whole frames); under mixed carriage on both sides, the datagram boundary is
/// still preserved by the frame payload_len, byte for byte identical.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_udp_datagram_mixed_sizes() {
    let (echo_addr, _echo) = spawn_udp_echo().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![udp_egress_rule("echo", echo_addr)];
    let _egress = spawn_agent(egress_cfg);

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![udp_ingress_rule(
        "to-egress",
        "127.0.0.1:0".parse().unwrap(),
        "egress",
        Some(echo_addr),
    )];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    // Within budget (< 1023 whole frame) goes via DATAGRAM; over budget falls
    // back to stream carriage — the two paths mixed
    for size in [64usize, 512, 900, 1500, 4096, 65000] {
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let resp = udp_echo_round_trip(ingress_addr, &payload, Duration::from_secs(15))
            .await
            .unwrap_or_else(|e| panic!("size {size}: {e}"));
        assert_eq!(resp.len(), size, "size {size}: no truncation");
        assert_eq!(
            resp, payload,
            "size {size}: byte-for-byte identical (mixed carriage)"
        );
    }
}

// ---------------------------------------------------------------------------
// T5: mTLS matrix
// ---------------------------------------------------------------------------

/// Under mTLS, a client certificate with a matching CN registers successfully
/// and sends/receives normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_mtls_valid_client_cert() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info,interflow_core=debug,interflow_mesh=debug,interflow_expose=debug")
        .try_init();
    let (echo_addr, _echo) = echo_server().await;
    let mut hub_cfg = hub_quic_config(0, certs(), Vec::new());
    hub_cfg.auth = AuthConfig {
        rate_limit_per_minute: 0,
        identity_rate_limit_per_minute: 0,
        max_tracked_clients: interflow_core::security::MAX_TRACKED_CLIENTS,
        tenants: vec![TenantConfig {
            name: interflow_testkit::TEST_TENANT.to_string(),
            ca_path: certs().ca_path().display().to_string(),
            crl_path: Some(certs().crl_path().display().to_string()),
            trusted_gateway: false,
        }],
    };
    let _hub = spawn_hub(hub_cfg).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // quic egress (client certificate with CN = quic-egress)
    let (client_cert, client_key) = certs().named_client_cert("quic-egress");
    let mut egress_cfg = agent_quic_config("quic-egress", hub_port, certs());
    egress_cfg.agent.id = "quic-egress".to_string();
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];
    egress_cfg.tls = Some(AgentTlsConfig {
        enabled: true,
        ca_path: Some(certs().ca_path().display().to_string()),
        client_cert_path: Some(client_cert.display().to_string()),
        client_key_path: Some(client_key.display().to_string()),
        hub_cert_fingerprint: None,
    });
    let _egress = spawn_agent(egress_cfg);

    // quic ingress (a client certificate with CN=ingress issued by the same
    // CA)
    let (ingress_cert, ingress_key) = certs().named_client_cert("ingress");
    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "quic-egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    ingress_cfg.tls = Some(AgentTlsConfig {
        enabled: true,
        ca_path: Some(certs().ca_path().display().to_string()),
        client_cert_path: Some(ingress_cert.display().to_string()),
        client_key_path: Some(ingress_key.display().to_string()),
        hub_cert_fingerprint: None,
    });
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    let payload = b"mtls-quic-payload";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("mTLS + QUIC round trip");
    assert_eq!(resp, payload);
}

/// Under mTLS, a client certificate with a mismatched CN never reaches the
/// hub. Since the 2026-09-18 identity pre-validation (design §3.2) the
/// mismatch fails at `AgentClient` construction — a local config error
/// instead of a rejected registration — so the wrong pair cannot even
/// start. The hub-side CN check remains as the backstop for clients that
/// bypass mesh's own agent stack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_mtls_cn_mismatch_rejected() {
    let mut hub_cfg = hub_quic_config(0, certs(), vec![]);
    hub_cfg.auth = AuthConfig {
        rate_limit_per_minute: 0,
        identity_rate_limit_per_minute: 0,
        max_tracked_clients: interflow_core::security::MAX_TRACKED_CLIENTS,
        tenants: vec![TenantConfig {
            name: interflow_testkit::TEST_TENANT.to_string(),
            ca_path: certs().ca_path().display().to_string(),
            crl_path: Some(certs().crl_path().display().to_string()),
            trusted_gateway: false,
        }],
    };
    let _hub = spawn_hub(hub_cfg).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // Certificate with CN = quic-egress, but the agent id claims ingress →
    // must be rejected at construction, hub or no hub
    let (client_cert, client_key) = certs().named_client_cert("quic-egress");
    let mut cfg = agent_quic_config("ingress", hub_port, certs());
    cfg.tls = Some(AgentTlsConfig {
        enabled: true,
        ca_path: Some(certs().ca_path().display().to_string()),
        client_cert_path: Some(client_cert.display().to_string()),
        client_key_path: Some(client_key.display().to_string()),
        hub_cert_fingerprint: None,
    });

    let err = interflow_mesh::agent::AgentClient::new(cfg)
        .map(|_| ())
        .expect_err("CN mismatch must fail construction, not registration");
    assert!(
        err.to_string()
            .contains("agent ID must equal the certificate CN (quic-egress)"),
        "wrong message: {err}"
    );
}

// ---------------------------------------------------------------------------
// T12: disconnect eviction and recovery
// ---------------------------------------------------------------------------

/// After a QUIC egress is gracefully shut down (connection drops → watcher
// evicts), re-registration restores forwarding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_disconnect_evicts_and_recovers() {
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];

    let handle1 = {
        let client = interflow_mesh::agent::AgentClient::new(egress_cfg.clone()).expect("build");
        client.start()
    };
    // Wait for QUIC registration (no listening port to probe — allow enough
    // time for the handshake)
    tokio::time::sleep(Duration::from_secs(3)).await;

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    let payload = b"before-disconnect";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("initial round trip");
    assert_eq!(resp, payload);

    // Shut down the egress → QUIC connection drops → watcher evicts (clears
    // the registry + orphan streams)
    let _ = handle1.shutdown_graceful().await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    // After eviction: ingress stream establishment fails fast (no reply /
    // connection refused)
    let denied = tcp_echo_retry(ingress_addr, b"while-down", Duration::from_millis(2000)).await;
    assert!(
        denied.is_err(),
        "must fail fast after the egress is evicted"
    );

    // Restart the egress → recovery
    let handle2 = {
        let client = interflow_mesh::agent::AgentClient::new(egress_cfg).expect("build");
        client.start()
    };
    let payload2 = b"after-recovery";
    let resp2 = tcp_echo_retry(ingress_addr, payload2, Duration::from_secs(15))
        .await
        .expect("recovery round trip");
    assert_eq!(resp2, payload2);
    let _ = handle2;
}

// ---------------------------------------------------------------------------
// Stale-watcher guard (2026-10-11 stale-watcher incident): a death signal
// armed against one registration must not evict its successor
// ---------------------------------------------------------------------------

/// A connection-lost watcher armed for registration A must be voided when a
/// same-identity re-registration B has taken the registry entry over in
/// place (replace-in-place reuses the very session Arc — only the circuit
/// rotation distinguishes the successor).
///
/// Before the fix the watcher's `Arc::ptr_eq` guard could not see the
/// takeover and severed the live successor: registry entry removed, streams
/// swept, data plane black-holed while the agent stayed green (the home-win
/// incident shape). Compressed timeline: a graceful close of the superseded
/// connection wakes the watcher within seconds instead of the production 30s
/// idle timeout — the guard decision is identical either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_stale_watcher_voids_eviction_after_reregister() {
    use interflow_testkit::metrics_harness::{counter_value, init_tracing, wait_counter_at_least};

    init_tracing();
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];

    // A: the first registration (its connection will be superseded)
    let handle_a = {
        let client = interflow_mesh::agent::AgentClient::new(egress_cfg.clone()).expect("build A");
        client.start()
    };
    wait_counter_at_least(
        "interflow_quic_agents_registered",
        1,
        Duration::from_secs(15),
    )
    .await;

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    let _ingress = spawn_agent(ingress_cfg);
    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    let payload = b"pre-takeover";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("round trip through registration A");
    assert_eq!(resp, payload);

    // B: same identity → replace-in-place takeover (the registry Arc is
    // reused, the circuit rotates). The counter reaches 3 only with B: A +
    // the ingress agent + B.
    let handle_b = {
        let client = interflow_mesh::agent::AgentClient::new(egress_cfg).expect("build B");
        client.start()
    };
    wait_counter_at_least(
        "interflow_quic_agents_registered",
        3,
        Duration::from_secs(15),
    )
    .await;

    // A's connection closes; its watcher wakes armed with A's circuit
    let _ = handle_a.shutdown_graceful().await;

    // The eviction must be VOIDED (circuit rotated), not honored: positive
    // proof the watcher fired and was discarded, negative proof nothing was
    // evicted.
    wait_counter_at_least(
        "interflow_hub_agent_eviction_voided{reason=\"quic_connection_closed\"}",
        1,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(
        counter_value("interflow_hub_agent_evicted{reason=\"quic_connection_closed\"}"),
        0,
        "the stale watcher evicted the re-registered session"
    );

    // The successor session's data plane keeps working (the incident's
    // symptom was exactly this round trip black-holing while the agent-side
    // health stayed green)
    let payload = b"post-void";
    let resp = tcp_echo_retry(ingress_addr, payload, Duration::from_secs(15))
        .await
        .expect("round trip through registration B after the stale watcher was voided");
    assert_eq!(resp, payload);
    let _ = handle_b;
}

/// Real-shape variant of the stale-watcher guard: the superseded connection
/// dies WITHOUT a close frame (production: process kill during an upgrade),
/// so the hub's watcher only wakes at the 30s quinn idle timeout — by then
/// the same-identity successor has long taken over. The re-registered
/// session must survive across the eviction moment (≥60s window from
/// re-registration) with zero `quic_connection_closed` evictions.
///
/// Runtime ~65s BY DESIGN: the idle/keepalive timers are compressible via
/// `[transport.quic]` (see testkit's `quic_transport_compressed` — the
/// lifecycle matrix's row-4 case does exactly that), but this anchor
/// deliberately keeps production timers: its point is to cross the REAL
/// 30s idle moment, the exact production shape of the incident. Do not
/// compress this one; compress a sibling instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_reregistered_session_survives_stale_watcher_idle_timeout() {
    use interflow_testkit::impair::{ImpairConfig, UdpImpairProxy};
    use interflow_testkit::metrics_harness::{counter_value, init_tracing, wait_counter_at_least};

    init_tracing();
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // A behind a pass-through impairment proxy (zero latency, zero loss —
    // until it is shut down, cutting the path without a close frame)
    let hub_udp: SocketAddr = format!("127.0.0.1:{hub_port}").parse().unwrap();
    let proxy = UdpImpairProxy::spawn(
        hub_udp,
        ImpairConfig {
            one_way_delay: Duration::ZERO,
            ..ImpairConfig::default()
        },
    )
    .await
    .expect("impair proxy");

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![EgressRule {
        name: "echo".to_string(),
        target: EgressTarget::Addr(echo_addr),
        target_protocol: StreamProto::Tcp,
        udp_idle_timeout_secs: None,
    }];
    let mut cfg_a = egress_cfg.clone();
    cfg_a.agent.hub_quic_addr = Some(proxy.local_addr().to_string());
    let _handle_a = {
        let client = interflow_mesh::agent::AgentClient::new(cfg_a).expect("build A");
        client.start()
    };
    wait_counter_at_least(
        "interflow_quic_agents_registered",
        1,
        Duration::from_secs(15),
    )
    .await;

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![IngressRule {
        name: "to-egress".to_string(),
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        listen_protocol: StreamProto::Tcp,
        target_agent: "egress".to_string(),
        remote_addr: Some(echo_addr.to_string()),
        idle_timeout_secs: None,
        udp_per_ip_pps: 0,
        udp_per_ip_bytes_per_sec: 0,
        udp_egress_bytes_per_sec: 0,
    }];
    let _ingress = spawn_agent(ingress_cfg);
    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    // B: same identity, direct connection → replace-in-place takeover (the
    // counter reaches 3 only with B: A + the ingress agent + B)
    let _handle_b = {
        let client = interflow_mesh::agent::AgentClient::new(egress_cfg).expect("build B");
        client.start()
    };
    wait_counter_at_least(
        "interflow_quic_agents_registered",
        3,
        Duration::from_secs(15),
    )
    .await;

    // Cut A's path: no CONNECTION_CLOSE reaches the hub, so A's watcher
    // wakes only at the hub's 30s idle timeout — long after B took over
    proxy.shutdown().await;
    let blackhole_at = tokio::time::Instant::now();

    // Round trips across the eviction moment (t=0, 15, 30, 45, 60s): the
    // watcher fires around t=30s and must be voided each time it ever fires
    for attempt in 0.. {
        let payload = format!("survival-{attempt}").into_bytes();
        let resp = tcp_echo_retry(ingress_addr, &payload, Duration::from_secs(15))
            .await
            .expect("round trip must keep working across the stale watcher's wake-up");
        assert_eq!(resp, payload);
        assert_eq!(
            counter_value("interflow_hub_agent_evicted{reason=\"quic_connection_closed\"}"),
            0,
            "the stale watcher evicted the re-registered session"
        );
        if blackhole_at.elapsed() >= Duration::from_secs(60) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }

    // The watcher DID fire (at the 30s idle timeout) and was voided —
    // positive proof, not just the absence of an eviction
    wait_counter_at_least(
        "interflow_hub_agent_eviction_voided{reason=\"quic_connection_closed\"}",
        1,
        Duration::from_secs(20),
    )
    .await;
}

// ---------------------------------------------------------------------------
// Regressions (backlog §1.7 regression-coverage audit, 2026-09-14): Close
// sentinel + silent-death detection
// ---------------------------------------------------------------------------

/// Assert the client connection is torn down by the tunnel side (EOF / error)
/// within `budget`, rather than silently hanging.
///
/// "Must fail before the fix" anchor: when the Close frame's `_close_`
/// sentinel is lost (mislabeled with an agent name), the source agent's
/// dispatch drops it as a late request-direction frame, and the client
/// connection hangs until the idle timeout (on the order of 300s) — the
/// silent-hang shape fixed by a59e0a7.
async fn assert_conn_torn_down(sock: &mut tokio::net::TcpStream, budget: Duration, what: &str) {
    use tokio::io::AsyncReadExt;

    let mut buf = [0u8; 64];
    match tokio::time::timeout(budget, sock.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return, // EOF / connection error = torn down
        Ok(Ok(n)) => panic!("{what}: unexpectedly received {n} reply bytes before teardown"),
        Err(_) => panic!(
            "{what}: connection not torn down within {budget:?} (silent hang — the lost-Close-sentinel shape)"
        ),
    }
}

/// Regression (a59e0a7 synchronous-rejection path, reproduced live in the soak
/// on 2026-09-13): the Close frame on the QUIC synchronous-failure path must
/// use the `_close_` sentinel — when the target is unregistered, a Close
/// written back by `write_close_frame` that mislabels the source (e.g. "hub")
/// gets dropped by the source agent's dispatch as a late request-direction
/// frame, and the client connection silently hangs until the idle timeout.
/// This case must fail before the fix; the h2 twin assertion lives in
/// e2e_stream_limits.rs, and the QUIC side was previously covered only by the
/// soak guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_open_to_unregistered_target_closes_client_connection() {
    let _hub = spawn_hub(hub_quic_config(0, certs(), vec![])).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // The ingress's target points at an agent that never registers — the Open
    // must go down the hub's synchronous-rejection path
    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![tcp_ingress_rule(
        "to-missing",
        "127.0.0.1:0".parse().unwrap(),
        "missing",
        None,
    )];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-missing", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    let mut sock = tokio::net::TcpStream::connect(ingress_addr)
        .await
        .expect("connect ingress");
    {
        use tokio::io::AsyncWriteExt;
        // Trigger stream establishment; if the Open was already sent at
        // accept time and already rejected, a write failure is the teardown
        // evidence
        let _ = sock.write_all(b"trigger-open").await;
    }
    assert_conn_torn_down(
        &mut sock,
        Duration::from_secs(5),
        "an Open rejected for an unregistered target must tear down the client connection",
    )
    .await;
}

/// Regression (a59e0a7 teardown back-fill path): the Close + FIN back-filled
/// by `relay_stream_writer` when the hub evicts orphan streams must likewise
/// use the `_close_` sentinel — after the target agent disconnects (connection
/// watcher evicts → orphan streams cleared → relay channel dropped), the
/// source-side client connection should be torn down promptly rather than
/// hang. This case must fail before the fix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_target_agent_disconnect_tears_down_source_client_connections() {
    let (echo_addr, _echo) = echo_server().await;
    let _hub = spawn_hub(hub_quic_config(0, certs(), Vec::new())).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    let mut egress_cfg = agent_quic_config("egress", hub_port, certs());
    egress_cfg.egress = vec![tcp_egress_rule("echo", echo_addr)];
    let egress = spawn_agent(egress_cfg);

    let mut ingress_cfg = agent_quic_config("ingress", hub_port, certs());
    ingress_cfg.ingress = vec![tcp_ingress_rule(
        "to-egress",
        "127.0.0.1:0".parse().unwrap(),
        "egress",
        Some(echo_addr),
    )];
    let _ingress = spawn_agent(ingress_cfg);

    let ingress_addr = _ingress
        .wait_ingress_addr("to-egress", Duration::from_secs(15))
        .await
        .expect("ingress listener bound");

    // Establish one long-lived stream (successful echo round trip = the
    // stream is up); retries absorb the egress registration latency, and the
    // successful connection is kept for the assertions below
    let payload = b"before-target-death";
    let mut sock = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let attempt = async {
                let mut s = TcpStream::connect(ingress_addr).await?;
                s.write_all(payload).await?;
                let mut buf = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut buf)).await??;
                Ok::<_, std::io::Error>(s)
            };
            match attempt.await {
                Ok(s) => break s,
                Err(e) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "initial echo round trip failed: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    };

    // Kill the target agent: QUIC connection drops → hub watcher evicts and
    // clears orphan streams → the source-side relay write task back-fills
    // `_close_` + FIN → the client connection is torn down
    let _ = egress.shutdown_graceful().await;
    assert_conn_torn_down(
        &mut sock,
        Duration::from_secs(10),
        "the source-side client connection must be torn down after the target agent disconnects",
    )
    .await;
}

/// Regression (the literal e478c4d shape): when the hub dies **silently** (no
/// CONNECTION_CLOSE delivered), an idle QUIC agent must not linger in
/// Connected. The existing acceptance (e2e_hub_shutdown.rs) covers only the
/// graceful-shutdown path; this case uses a UDP black hole to produce a silent
/// death, covering the quinn idle timeout (30s) + keepalive (10s) wiring and
/// the independent `closed()` observer.
/// Before the fix (the read loop exiting silently with no observer to end the
/// session), it stayed Connected forever — this case must fail. Runtime
/// ~35-45s BY DESIGN: production timers kept for the same reason as the
/// stale-watcher real-shape anchor above (the compressed variants live in
/// the lifecycle matrix).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_hub_silent_death_idle_agent_leaves_connected() {
    use interflow_mesh::agent::AgentState;
    use interflow_testkit::impair::{ImpairConfig, UdpImpairProxy};
    use interflow_testkit::wait_agent_connected;

    let _hub = spawn_hub(hub_quic_config(0, certs(), vec![])).await;
    let hub_port = _hub.local_addr().expect("hub bound").port();

    // Pass-through impairment proxy: all of the agent's QUIC traffic reaches
    // the hub through it (zero latency, zero loss)
    let hub_udp: SocketAddr = format!("127.0.0.1:{hub_port}").parse().unwrap();
    let proxy = UdpImpairProxy::spawn(
        hub_udp,
        ImpairConfig {
            one_way_delay: Duration::ZERO,
            ..ImpairConfig::default()
        },
    )
    .await
    .expect("impair proxy");

    let mut cfg = agent_quic_config("idle-agent", hub_port, certs());
    cfg.agent.hub_quic_addr = Some(proxy.local_addr().to_string());
    let agent = spawn_agent(cfg);

    assert!(
        wait_agent_connected(&agent, Duration::from_secs(15)).await,
        "the agent must complete registration through the proxy"
    );

    // Black hole: the proxy stops forwarding, so no CONNECTION_CLOSE reaches
    // the hub side — the agent can only detect death via its local idle
    // timeout
    proxy.shutdown().await;

    // Death-detection chain: 30s without inbound packets → quinn idle timeout
    // → closed() observer → session ends → the supervisor leaves Connected.
    // Budget = idle 30s + headroom.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        let state = agent.state();
        if !matches!(state, AgentState::Connected { .. }) {
            // Any state leaving Connected is the death signal; the proxy is
            // dead, so subsequent reconnect attempts necessarily fail and
            // staying in a Reconnecting/Connecting loop is expected
            assert!(
                !matches!(state, AgentState::Stopped | AgentState::Failed { .. }),
                "silent death should trigger reconnection, not termination (actual state: {state:?})"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent still lingering in Connected 45s after the black hole (idle timeout / closed() observer broken)"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// TCP echo with retries (absorbs registration/session-establishment
/// latency).
async fn tcp_echo_retry(
    addr: SocketAddr,
    payload: &[u8],
    overall: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + overall;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "tcp echo retry exhausted",
            ));
        }
        match tokio::time::timeout(
            remaining.min(Duration::from_secs(2)),
            interflow_testkit::echo_round_trip(addr, payload),
        )
        .await
        {
            Ok(Ok(resp)) => return Ok(resp),
            Ok(Err(e)) => {
                // Transient errors like connection refused: back off and
                // retry
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = e;
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}
