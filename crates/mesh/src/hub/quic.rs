//! QUIC transport plane: hub-side listening, registration, heartbeat, and
//! stream relay (backlog §6.2, option 2).
//!
//! Coexists with the h2 plane (dual-stack) and **interoperates across
//! transports**:
//! - quic agent → quic agent: the hub relays between the two connections
//!   (frame-aware pump);
//! - quic agent → h2 agent: the relay read pump converts frames into
//!   `TunnelData` and pushes them into the poll channel;
//! - h2 agent → quic agent: `handle_open`/`handle_data` write into the relay
//!   stream via `ActiveStream::target` (relay-facing)
//!   (see [`crate::hub::routing`] and [`open_relay_stream`]).
//!
//! Connection lifecycle:
//! - Control stream (first bidirectional stream): Hello (payload = the JSON
//!   `{caps, agent_id}`, the intended semantic id; identity is the mTLS
//!   client certificate, CN must equal the declared name) → HelloAck (the
//!   same JSON capability declaration the h2 register response body
//!   carries); Ping/Pong heartbeat runs on the control stream (reusing
//!   `AgentSession::last_pong` and the eviction primitive);
//! - Connection-lost watcher: deregister + sweep orphan streams.
//!
//! Traffic Open frames carry only a route token. The Open frame forwarded to
//! the target carries only the source circuit token; semantic source/target
//! names stay in the control-plane route lease and inner handshake.

// QUIC async tasks hold a 64KiB read buffer, so the future size naturally
// exceeds pedantic thresholds; the frame-decode loop's Pending/UnknownType
// branches and let-else rewrites follow protocol-handling conventions.
#![allow(
    clippy::large_futures,
    clippy::needless_continue,
    clippy::match_same_arms,
    clippy::manual_let_else
)]
use crate::hub::state::{
    AgentSession, HubState, QuicAgentConn, SessionWitness, StreamFace, TunnelData,
};
use bytes::{Bytes, BytesMut};
use interflow_core::error::{InterflowError, Result};
use interflow_core::fault::FaultPoint;
use interflow_core::protocol::frame as wire;
use interflow_core::protocol::{
    CircuitToken, CloseReason, FLAG_E2E, FLAG_HUB_ORIGIN, FLAG_RESPONSE, FrameOrigin, FrameType,
    RouteToken, StreamId, StreamProto,
};
use interflow_core::security::AuditKind;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{RwLock, mpsc};
use tracing::{debug, error, info, warn};

use interflow_core::tunnel::negotiation::{
    HeartbeatAd, RegisterResponse, decode_hello_payload, decode_policy_pull_request,
    decode_route_request_payload, encode_error_payload, encode_policy_pull_response,
    encode_route_ack_payload,
};
use interflow_core::tunnel::transport::{PolicyFetch, PolicyPull};
use tokio_rustls::rustls::pki_types::CertificateDer;

/// Relay channel capacity (same as the poll channel).
const RELAY_CHANNEL_CAP: usize = 256;
/// Whole-frame budget for the DATAGRAM fast path (same as the agent side,
/// see core::tunnel::quic).
const DATAGRAM_FRAME_BUDGET: usize = interflow_core::tunnel::quic::DATAGRAM_FRAME_BUDGET;

/// Takes the agent's quinn connection (for the writer fast path).
async fn conn_for_datagram(hub: &HubState, agent_id: &str) -> Option<quinn::Connection> {
    let agents = hub.agents.read().await;
    let state = agents.get(agent_id)?;
    let qc = state.read().await.quic.clone();
    qc.filter(|qc| qc.datagram_cap.load(std::sync::atomic::Ordering::Relaxed))
        .map(|qc| qc.conn.clone())
}

/// Whether the hub enables the DATAGRAM fast path.
fn quinn_caps_enabled(hub: &HubState) -> bool {
    // Startup-set atomic (§3.7): the per-Open config RwLock read is gone.
    hub.limits
        .datagram_enabled
        .load(std::sync::atomic::Ordering::Relaxed)
}

/// Read chunk size for traffic streams.
const READ_CHUNK: usize = 64 * 1024;

/// Starts the QUIC listener. Returns an error when enabled but TLS
/// certificates are missing (QUIC mandates TLS).
pub(crate) async fn spawn_quic_listener(
    hub: std::sync::Arc<HubState>,
) -> Result<Option<std::net::SocketAddr>> {
    let (quic_cfg, tcp_listen) = {
        let cfg = hub.config.read().await;
        (cfg.transport.quic.clone(), cfg.server.listen_addr)
    };
    if !quic_cfg.enabled {
        return Ok(None);
    }

    let Some(tls) = hub.config.read().await.tls.clone() else {
        return Err(InterflowError::config(
            "[transport.quic] enabled = true requires certificates from [tls] (QUIC mandates TLS)"
                .to_string(),
        ));
    };

    // mTLS on the QUIC plane: the merged tenant roots enforce client
    // certificates at the handshake; tenant derivation runs post-handshake
    // against the shared TLS plane (hot-reloadable, same generation as the
    // h2 acceptor). The QUIC listener itself is bound once at startup
    // (reload of the rustls config remains restart-required, per the
    // reload contract).
    //
    // QUIC mandates TLS 1.3: config validation rejects a [tls] min_version
    // of 1.2 whenever [transport.quic] is enabled (one [tls] section serves
    // both faces), so the V1_3 floor below is a defense-in-depth invariant
    // rather than a silent clamp — an unreachable branch by the time a
    // config reaches here.
    let plane = hub
        .tls_plane
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut server_tls = interflow_core::tls::build_rustls_server_config_with_roots(
        &tls.cert_path,
        &tls.key_path,
        Some(&plane.verifier.merged_roots()),
        interflow_core::tls::TlsMinVersion::V1_3,
    )?;
    server_tls.alpn_protocols = vec![interflow_core::tunnel::quic::QUIC_ALPN.as_bytes().to_vec()];

    let listen_addr = quic_cfg.listen_addr.unwrap_or(tcp_listen);

    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
        quic_cfg.max_idle_timeout_ms,
    ))));
    transport.keep_alive_interval(Some(Duration::from_millis(u64::from(
        quic_cfg.keepalive_interval_ms,
    ))));
    if let Ok(v) = quinn::VarInt::from_u64(quic_cfg.max_concurrent_bidi_streams) {
        transport.max_concurrent_bidi_streams(v);
    }
    if quic_cfg.datagram_enabled {
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);
    }
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls))
        .map_err(|e| {
            InterflowError::config("invalid QUIC server TLS configuration".to_string())
                .with_source(e)
        })?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    server_config.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_config, listen_addr)?;
    let bound = endpoint.local_addr()?;
    // An explicit `Some(:0)` QUIC port (kernel-assigned) materializes here:
    // write the concrete endpoint back, mirroring the TCP address write-back,
    // so config readers and the readiness signal see the real address.
    if listen_addr.port() == 0 && quic_cfg.listen_addr.is_some() {
        hub.config.write().await.transport.quic.listen_addr = Some(bound);
    }
    info!("Hub QUIC listener started: {bound} (ALPN: interflow)");

    let tasks = hub.tasks.clone();
    let shutdown = hub.shutdown.clone();
    tasks.clone().spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    // CONNECTION_CLOSE is delivered to all connections
                    // (application error code 0 = NO_ERROR); agent-side
                    // sessions end, in-flight streams close out; accept then
                    // returns None.
                    endpoint.close(quinn::VarInt::from_u32(0), b"hub shutting down");
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let hub = hub.clone();
                    tasks.spawn(async move {
                        match incoming.await {
                            Ok(conn) => handle_connection(hub, conn).await,
                            Err(e) => {
                                debug!("QUIC handshake failed: {e}");
                                metrics::counter!("interflow_quic_handshake_failures").increment(1);
                            }
                        }
                    });
                }
            }
        }
    });
    Ok(Some(bound))
}

/// One QUIC connection: control-stream registration + traffic-stream accept
/// loop + disconnect watcher.
async fn handle_connection(hub: std::sync::Arc<HubState>, conn: quinn::Connection) {
    let peer = conn.remote_address().to_string();

    // First bidirectional stream = control stream
    let (control_tx, control_rx) = match conn.accept_bi().await {
        Ok(pair) => pair,
        Err(e) => {
            debug!("QUIC connection closed before control stream established: {e}");
            return;
        }
    };

    let quic_conn = Arc::new(QuicAgentConn {
        conn: conn.clone(),
        control: tokio::sync::Mutex::new(control_tx),
        datagram_cap: std::sync::atomic::AtomicBool::new(false),
    });

    let Some((agent_id, state_arc)) =
        register_quic_agent(&hub, &conn, control_rx, &quic_conn, &peer).await
    else {
        // Registration failed (authentication/validation): the connection
        // has already been closed
        return;
    };

    // DATAGRAM receive loop: datagram frames from the agent → table lookup
    // → dispatch to the peer
    if quic_conn
        .datagram_cap
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        let conn2 = conn.clone();
        let agent_id2 = agent_id.clone();
        let hub_relay = hub.clone();
        hub.tasks.spawn(async move {
            datagram_relay_loop(hub_relay, conn2, agent_id2).await;
        });
    }

    // Connection-lost watcher: removal + orphan stream sweep. The witness is
    // armed here, before the spawn — it speaks for THIS registration only; a
    // same-identity re-registration (replace-in-place) rotates the circuit
    // and voids it at the funnel.
    {
        let agent_id2 = agent_id.clone();
        let witness = SessionWitness {
            session: state_arc.clone(),
            circuit: state_arc.read().await.circuit,
        };
        let conn_watcher = conn.clone();
        let hub_watcher = hub.clone();
        let watcher_tasks = hub_watcher.tasks.clone();
        watcher_tasks.spawn(async move {
            let reason = conn_watcher.closed().await;
            info!(
                "QUIC agent connection lost (circuit={}): {reason}",
                witness.circuit
            );
            crate::hub::heartbeat::remove_agent_if_current(
                &hub_watcher,
                &agent_id2,
                witness.clone(),
                "quic_connection_closed",
            )
            .await;
            hub_watcher
                .route_leases
                .write()
                .await
                .retain(|_, (lease_circuit, _, _)| *lease_circuit != witness.circuit);
        });
    }

    // Transport-stats sampler (twin of the egress-side sampler in core
    // tunnel/quic.rs): the CC forensics anchor for the 2026-09-16 quic
    // egress-stall case file — cumulative counters, diff adjacent samples.
    // Emitted under its own target so soak/forensics can enable it with
    // `transport_stats=debug` without opening the crate-wide debug face.
    {
        let conn_stats = conn.clone();
        hub.tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = conn_stats.closed() => break,
                    _ = tick.tick() => {}
                }
                let p = &conn_stats.stats().path;
                debug!(
                    target: interflow_core::telemetry::TARGET_TRANSPORT_STATS,
                    cwnd = p.cwnd,
                    rtt_us = p.rtt.as_micros(),
                    sent_packets = p.sent_packets,
                    lost_packets = p.lost_packets,
                    congestion_events = p.congestion_events,
                    black_holes = p.black_holes_detected,
                    "QUIC transport stats"
                );
            }
        });
    }

    // Traffic stream loop
    loop {
        let (tx, rx) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let hub_stream = hub.clone();
        let source_agent = agent_id.clone();
        let source_state = state_arc.clone();
        let peer = conn.remote_address().to_string();
        hub.tasks.spawn(async move {
            if let Err(e) =
                handle_quic_stream(hub_stream, source_agent, source_state, peer, tx, rx).await
            {
                debug!("QUIC stream handling finished: {e}");
            }
        });
    }
}

/// Continuously decodes all complete frames from the buffer (skipping
/// unknown types; on invalid input, clears and stops).
fn drain_frames(buf: &mut BytesMut) -> Vec<wire::DecodedFrame> {
    let mut out = Vec::new();
    loop {
        match wire::decode_frame(buf) {
            wire::DecodeOutcome::Ok(f) => out.push(f),
            wire::DecodeOutcome::Pending | wire::DecodeOutcome::Error => break,
            wire::DecodeOutcome::UnknownType { .. } => continue,
        }
    }
    out
}

/// Reads the stream until one frame decodes (`Ok(None)` = EOF;
/// `Err` = protocol violation).
///
/// The **first-frame position is fail-closed**: an unknown frame type is a
/// protocol violation, not a skippable frame — the first frame defines the
/// stream's purpose (Hello on the control stream, a request type or Open on
/// a request bi-stream), so there is nothing meaningful to skip past.
/// (Mid-stream skipping for resynchronization remains the codec-level
/// policy in `drain_frames`.)
async fn read_first_frame(
    rx: &mut quinn::RecvStream,
    buf: &mut BytesMut,
) -> Result<Option<wire::DecodedFrame>> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = rx
            .read(&mut chunk)
            .await
            .map_err(|e| InterflowError::connection("control stream read failed").with_source(e))?
            .unwrap_or(0);
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        match wire::decode_frame(buf) {
            wire::DecodeOutcome::Ok(f) => return Ok(Some(f)),
            wire::DecodeOutcome::Pending => continue,
            wire::DecodeOutcome::Error => {
                return Err(InterflowError::protocol(
                    "invalid QUIC frame format".to_string(),
                ));
            }
            wire::DecodeOutcome::UnknownType { .. } => {
                return Err(InterflowError::protocol(
                    "unknown frame type at the first-frame position".to_string(),
                ));
            }
        }
    }
}

/// Control-stream registration: read Hello → authenticate → register
/// through the shared registration core (`HubState::register_agent`, the
/// same gates and side-effect list as the h2 arms) → HelloAck.
async fn register_quic_agent(
    hub: &HubState,
    conn: &quinn::Connection,
    mut control_rx: quinn::RecvStream,
    quic_conn: &Arc<QuicAgentConn>,
    peer: &str,
) -> Option<(String, Arc<RwLock<AgentSession>>)> {
    let mut buf = BytesMut::with_capacity(256);
    // Bounded wait for the agent's Hello: an established connection that
    // never speaks must not pin a registration task until the QUIC idle
    // timeout catches it. The budget mirrors the agent's own registration
    // bound (the shared establish default).
    let hello = if let Ok(r) = tokio::time::timeout(
        interflow_core::tunnel::DEFAULT_REQUEST_ESTABLISH_TIMEOUT,
        read_first_frame(&mut control_rx, &mut buf),
    )
    .await
    {
        r.ok().flatten()
    } else {
        warn!("QUIC registration stalled: no Hello within the establish deadline ({peer})");
        None
    }?;

    if !matches!(hello.frame_type, FrameType::Hello) {
        warn!("QUIC first frame is not Hello ({peer})");
        return None;
    }
    // The intended semantic id rides the Hello payload (the header
    // circuit field is the zero marker on Hello); the optional build tag
    // rides alongside (absent = an older agent, recorded as unknown).
    let Ok((hello_caps, agent_id, agent_build)) = decode_hello_payload(&hello.payload) else {
        warn!("QUIC Hello payload malformed ({peer})");
        return None;
    };

    // Authentication: the QUIC handshake's client certificate. Identity =
    // (tenant from the chain's anchoring root, agent from the leaf CN); the
    // Hello's semantic identity must equal the CN. The tenant is derived against
    // the shared TLS plane (hot-reloadable generation).
    let agent_datagram_cap =
        quinn_caps_enabled(hub) && (hello_caps & interflow_core::tunnel::quic::CAP_DATAGRAM != 0);
    let identity: Option<crate::hub::state::PeerIdentity> = 'auth: {
        let plane = hub
            .tls_plane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let chain = conn
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .map(|boxed| *boxed);
        let Some(chain) = chain else {
            warn!("QUIC registration rejected: no client certificate ({peer})");
            metrics::counter!("interflow_hub_auth_failures", "reason" => "quic_no_cert")
                .increment(1);
            hub.audit.record(
                AuditKind::AgentRegisterDenied {
                    reason: "quic_no_cert".to_string(),
                },
                None,
                Some(peer.to_string()),
            );
            send_error_and_close(conn, "client certificate required").await;
            break 'auth None;
        };
        let Some(tenant) = plane.verifier.derive(&chain) else {
            warn!("QUIC registration rejected: chain claimed by no tenant ({peer})");
            metrics::counter!("interflow_hub_auth_failures", "reason" => "tenant_unclaimed")
                .increment(1);
            hub.audit.record(
                AuditKind::AgentRegisterDenied {
                    reason: "tenant_unclaimed".to_string(),
                },
                None,
                Some(peer.to_string()),
            );
            send_error_and_close(conn, "tenant unclaimed").await;
            break 'auth None;
        };
        let cn = interflow_core::tls::extract_cn_from_chain(&chain);
        let Some(cn) = cn.filter(|cn| cn == &agent_id) else {
            warn!("QUIC registration rejected: mTLS CN does not match Hello identity ({peer})");
            metrics::counter!("interflow_hub_auth_failures", "reason" => "quic_mtls_cn")
                .increment(1);
            hub.audit.record(
                AuditKind::AgentRegisterDenied {
                    reason: "quic_mtls_cn".to_string(),
                },
                None,
                Some(peer.to_string()),
            );
            send_error_and_close(conn, "cn mismatch").await;
            break 'auth None;
        };
        let _ = cn;
        // The leaf facts ride the derivation (§3.3: one DER parse, not
        // three follow-up re-parses).
        break 'auth Some(crate::hub::state::PeerIdentity {
            tenant: tenant.tenant,
            agent: agent_id.clone(),
            trusted_gateway: tenant.trusted_gateway,
            leaf_validity_unix: tenant.leaf_validity_unix,
            leaf_serial_hex: tenant.leaf_serial_hex,
        });
    };
    let identity = identity?;
    let circuit = match CircuitToken::random() {
        Ok(circuit) => circuit,
        Err(e) => {
            warn!("QUIC registration stalled: circuit mint failed ({e}) ({peer})");
            send_error_and_close(conn, "internal error").await;
            return None;
        }
    };
    // The registration core: gates (control-principal, revocation),
    // session install, and every registration implication — the same
    // side-effect list the h2 arms ride.
    let registered = match hub
        .register_agent(
            &identity,
            circuit,
            agent_build.clone(),
            Some(quic_conn.clone()),
            peer,
        )
        .await
    {
        Ok(registered) => registered,
        Err(crate::hub::registration::RegistrationRefusal::ControlPrincipal) => {
            send_error_and_close(conn, "control-plane principals cannot register as agents").await;
            return None;
        }
        Err(crate::hub::registration::RegistrationRefusal::CredentialRevoked { serial }) => {
            warn!("QUIC registration denied: credential revoked (serial {serial}) ({peer})");
            send_error_and_close(conn, "credential revoked — rotate the node and re-register")
                .await;
            return None;
        }
    };
    let agent_key = registered.key;
    let state_arc = registered.session;
    quic_conn
        .datagram_cap
        .store(agent_datagram_cap, std::sync::atomic::Ordering::Relaxed);
    metrics::counter!("interflow_quic_agents_registered").increment(1);

    // HelloAck payload: the capability declaration as the same JSON the h2
    // register response body carries (the caps word flattened in as a
    // top-level key; heartbeat cadence for the agent-side stall
    // derivation). QUIC Pongs ride the control stream, so there is nothing
    // transport-specific to declare.
    let hub_caps = if quinn_caps_enabled(hub) {
        interflow_core::tunnel::quic::CAP_DATAGRAM
    } else {
        0
    };
    let capability = {
        let cfg = hub.config.read().await;
        RegisterResponse {
            circuit_token: circuit,
            heartbeat: cfg
                .heartbeat
                .enabled
                .then_some(HeartbeatAd::from(&cfg.heartbeat)),
            // The registration-observed agent egress IP — the same field,
            // same bare-IP form as the h2 register response body (the QUIC
            // source port is per-connection random and carries no signal).
            egress_ip: Some(conn.remote_address().ip().to_string()),
        }
    };
    // The registration landed; the handshake's answer must land too. On an
    // ack encode/send failure the row must not outlive the failed
    // handshake: no watcher and no heartbeat would ever cover it (both
    // spawn only after this point), and `online()` reads the row's QUIC
    // handle as presence — a stale-green registration forever. Fail
    // closed: evict + close (the audit trail reads registered →
    // evicted(quic_hello_ack_failed), the honest sequence).
    let Ok(payload) = capability.encode_ack_payload(hub_caps) else {
        abort_failed_quic_ack(hub, &agent_key, &state_arc, circuit, conn).await;
        return None;
    };
    let mut ack = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
    wire::encode_frame(
        FrameType::HelloAck,
        FLAG_HUB_ORIGIN,
        StreamId::ZERO,
        CircuitToken::ZERO,
        &payload,
        &mut ack,
    );
    {
        let mut control = quic_conn.control.lock().await;
        if control.write_all(&ack).await.is_err() {
            abort_failed_quic_ack(hub, &agent_key, &state_arc, circuit, conn).await;
            return None;
        }
    }

    // Heartbeat (control-stream Ping + last_pong death decision; reuses the
    // heartbeat configuration and the eviction primitive)
    spawn_quic_heartbeat(
        std::sync::Arc::new(hub.clone()),
        agent_key.clone(),
        state_arc.clone(),
        quic_conn.clone(),
    );

    // Control stream read loop (Pong → last_pong)
    let state_for_pong = state_arc.clone();
    let pong_tasks = hub.tasks.clone();
    pong_tasks.spawn(async move {
        let mut buf = BytesMut::with_capacity(256);
        let mut chunk = [0u8; 1024];
        loop {
            let n = match control_rx.read(&mut chunk).await {
                Ok(Some(n)) => n,
                Ok(None) | Err(_) => break,
            };
            buf.extend_from_slice(&chunk[..n]);
            for f in drain_frames(&mut buf) {
                if matches!(f.frame_type, FrameType::Pong) {
                    let mut st = state_for_pong.write().await;
                    st.last_pong = std::time::Instant::now();
                } else {
                    // The control stream's post-Hello contract is Pong-only
                    // (the h2 upload path kills the session on the same
                    // violation). Fail-closed: stop feeding the ledger so
                    // the heartbeat's last_pong staleness evicts the peer —
                    // same mirror of upload.rs, no silent tolerance.
                    warn!(
                        "QUIC control stream protocol violation: non-Pong frame \
                         type={:?} — stopping the Pong feed (heartbeat eviction follows)",
                        f.frame_type
                    );
                    metrics::counter!("interflow_hub_auth_failures", "reason" => "quic_ctrl_non_pong")
                        .increment(1);
                    return;
                }
            }
        }
    });

    let session_build = state_arc.read().await.build.clone();
    // Effective-parameter forensics (the 2026-10-09 case file §4's ask): the
    // idle timeout is min-negotiated across endpoints, so pin what this hub
    // actually armed — the next incident's timeline reconciliation starts
    // from logged facts, not guesses about deployed configs.
    let (idle_timeout_ms, keepalive_interval_ms, heartbeat_interval_secs) = {
        let cfg = hub.config.read().await;
        (
            cfg.transport.quic.max_idle_timeout_ms,
            cfg.transport.quic.keepalive_interval_ms,
            cfg.heartbeat.enabled.then_some(cfg.heartbeat.interval_secs),
        )
    };
    info!(
        idle_timeout_ms,
        keepalive_interval_ms,
        heartbeat_interval_secs = ?heartbeat_interval_secs,
        "QUIC agent registered: circuit={circuit} ({peer}) (build {})",
        session_build.as_deref().unwrap_or("unknown")
    );
    Some((agent_key, state_arc))
}

/// The registration landed but the handshake's answer did not: evict the
/// just-installed row (no watcher and no heartbeat will ever cover it —
/// both spawn only after a successful ack) and close the connection, so
/// the agent rebuilds instead of trusting a registration it never learned
/// the circuit of.
async fn abort_failed_quic_ack(
    hub: &HubState,
    agent_key: &str,
    session: &Arc<RwLock<AgentSession>>,
    circuit: CircuitToken,
    conn: &quinn::Connection,
) {
    warn!("QUIC HelloAck failed — evicting the just-installed row (circuit={circuit})");
    crate::hub::heartbeat::remove_agent_if_current(
        hub,
        agent_key,
        crate::hub::state::SessionWitness {
            session: session.clone(),
            circuit,
        },
        "quic_hello_ack_failed",
    )
    .await;
    conn.close(0_u32.into(), b"hub evicted: quic_hello_ack_failed");
}

/// Authentication failure: best-effort send of an Error frame (the JSON
/// rejection payload — code + human-oriented text), then close the
/// connection.
async fn send_error_and_close(conn: &quinn::Connection, msg: &str) {
    let Ok((mut tx, rx)) = conn.open_bi().await else {
        conn.close(0_u32.into(), b"auth failed");
        return;
    };
    if let Ok(payload) =
        encode_error_payload(interflow_contract::error_code::REGISTER_REJECTED, msg)
    {
        let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::Error,
            FLAG_HUB_ORIGIN,
            StreamId::ZERO,
            CircuitToken::ZERO,
            &payload,
            &mut buf,
        );
        if tx.write_all(&buf).await.is_ok() {
            let _ = tx.finish();
        }
    }
    drop(rx);
    conn.close(0_u32.into(), b"auth failed");
}

/// QUIC heartbeat: send a Ping every interval seconds (control stream);
/// evict once last_pong exceeds the threshold.
///
/// Shares `AgentSession::last_pong` and the eviction primitive with the h2
/// heartbeat.
fn spawn_quic_heartbeat(
    hub: std::sync::Arc<HubState>,
    agent_id: String,
    state: Arc<RwLock<AgentSession>>,
    conn: Arc<QuicAgentConn>,
) {
    let tasks = hub.tasks.clone();
    tasks.spawn(async move {
        let agent_state = state;
        let death_watch = conn.conn.closed();
        tokio::pin!(death_watch);
        loop {
            // One cadence snapshot per tick, shared with the h2 loop (see
            // `heartbeat::cadence_snapshot`).
            let cadence = {
                let cfg = hub.config.read().await;
                crate::hub::heartbeat::cadence_snapshot(&cfg)
            };
            let Some(cadence) = cadence else {
                // Polling interval while heartbeats are disabled (waiting
                // for a hot reload); exit immediately when the connection
                // dies (releases the Connection reference promptly —
                // otherwise the quinn driver and the UDP socket have to wait
                // for the next polling cycle)
                tokio::select! {
                    () = tokio::time::sleep(
                        interflow_core::config::params::liveness::HEARTBEAT_DISABLED_POLL,
                    ) => continue,
                    _ = &mut death_watch => return,
                }
            };
            tokio::select! {
                () = tokio::time::sleep(crate::hub::heartbeat::tick_sleep(Some(cadence))) => {}
                _ = &mut death_watch => return,
            }

            let ping_source = agent_state.read().await.circuit;
            let mut ping = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
            wire::encode_frame(
                FrameType::Ping,
                FLAG_HUB_ORIGIN,
                StreamId::ZERO,
                CircuitToken::ZERO,
                b"",
                &mut ping,
            );
            {
                let mut control = conn.control.lock().await;
                if control.write_all(&ping).await.is_err() {
                    // Connection is gone; the disconnect watcher handles
                    // eviction
                    return;
                }
            }

            // The eviction dead line — the shared derivation with the h2
            // heartbeat loop.
            let deadline = cadence.dead_line();
            let dead = {
                let st = agent_state.read().await;
                crate::hub::heartbeat::pong_expired(&st, &cadence)
            };
            if dead {
                warn!("QUIC agent circuit={ping_source} heartbeat lost (>{deadline:?}), evicting");
                // Armed from this tick's read — the witness names the exact
                // registration the Pong outage was observed on.
                crate::hub::heartbeat::remove_agent_if_current(
                    &hub,
                    &agent_id,
                    SessionWitness {
                        session: agent_state.clone(),
                        circuit: ping_source,
                    },
                    "quic_heartbeat_timeout",
                )
                .await;
                // Best-effort eviction notice (the 2026-10-09 one-way-blackhole
                // fix's fast path): in the Pong-loss shape the quinn
                // connection is typically still transport-alive, and the
                // reverse direction is exactly the one that still delivers —
                // a CONNECTION_CLOSE there tells the agent to rebuild now
                // instead of waiting for its own demanding probe (the
                // guarantee, which bounds detection regardless). Under a
                // blackhole the frame simply never arrives; the close is then
                // a no-op on an already-dying connection.
                conn.conn
                    .close(0_u32.into(), b"hub evicted: quic_heartbeat_timeout");
                return;
            }
        }
    });
}

/// Relay stream writer task: encodes `TunnelData` and writes it out; when
/// the channel closes (ActiveStream removed) it **writes the outstanding
/// Close frame + FIN**, so the peer's read loop exits cleanly and triggers
/// its cleanup path.
async fn relay_stream_writer(
    mut tx: quinn::SendStream,
    mut rx: mpsc::Receiver<TunnelData>,
    stream_id: StreamId,
    close_reason: CloseReason,
    datagram_conn: Option<quinn::Connection>,
) {
    while let Some(df) = rx.recv().await {
        let circuit = match df.origin {
            FrameOrigin::Agent(c) => c,
            FrameOrigin::Response | FrameOrigin::Hub => CircuitToken::ZERO,
        };
        let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + df.data.len());
        if wire::encode_frame(
            df.stream_type,
            df.flags,
            df.stream_id,
            circuit,
            &df.data,
            &mut buf,
        )
        .is_none()
        {
            error!("QUIC relay frame encode failed: stream_id={}", df.stream_id);
            break;
        }
        // DATAGRAM fast path: eligibility (UDP stream + peer capability) was
        // decided by the caller and is folded into `datagram_conn` — small
        // Data frames go unreliable/unordered with no HOL blocking on loss;
        // on send failure fall back to stream carriage.
        if let Some(conn) = &datagram_conn
            && matches!(df.stream_type, FrameType::Data)
            && buf.len() <= DATAGRAM_FRAME_BUDGET
            && conn.send_datagram(buf.clone().freeze()).is_ok()
        {
            continue;
        }
        if tx.write_all(&buf).await.is_err() {
            debug!(
                "QUIC relay write failed (peer connection closed): stream_id={}",
                df.stream_id
            );
            break;
        }
    }
    // Outstanding Close + FIN (double Close is idempotent: the agent side's
    // first Close triggers cleanup); the hub-origin rationale lives on
    // [`write_close_frame`].
    write_close_frame(tx, stream_id, close_reason).await;
}

/// Opens a relay stream to a quic target agent and writes the Open frame;
/// starts the writer task and the target-side read pump.
///
/// Returns the dispatch channel (`TunnelData` is encoded and written to the
/// stream). The target-side read pump feeds return-path frames back to the
/// source via [`deliver_dataframe`] (a quic source goes via the Relay plane,
/// h2 via poll).
pub(crate) async fn open_relay_stream(
    hub: &HubState,
    target_conn: &QuicAgentConn,
    stream_id: StreamId,
    source_circuit: CircuitToken,
    target_circuit: CircuitToken,
    proto: StreamProto,
    e2e: bool,
) -> Option<mpsc::Sender<TunnelData>> {
    let (tx, rx) = mpsc::channel::<TunnelData>(RELAY_CHANNEL_CAP);
    let (mut send, recv) = target_conn.conn.open_bi().await.ok()?;
    let target_datagram = target_conn
        .datagram_cap
        .load(std::sync::atomic::Ordering::Relaxed);
    let udp = matches!(proto, StreamProto::Udp);

    // The requester's circuit rides the header field, the payload is
    // empty (the former payload hex + `"hub"` source are gone). The e2e
    // declaration rides the flags so the target knows the stream wants the
    // inner TLS layer.
    let mut open = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
    wire::encode_frame(
        FrameType::Open,
        proto.as_flag() | (u8::from(e2e) * FLAG_E2E),
        stream_id,
        source_circuit,
        b"",
        &mut open,
    )?;
    if send.write_all(&open).await.is_err() {
        return None;
    }

    // egress-side OpenAck: target capability + UDP stream (equally
    // applicable to an h2 source — the fast path concerns only the
    // hub↔target hop)
    if target_datagram && udp {
        let mut ack = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        wire::encode_frame(
            FrameType::OpenAck,
            FLAG_HUB_ORIGIN,
            stream_id,
            CircuitToken::ZERO,
            b"",
            &mut ack,
        );
        if send.write_all(&ack).await.is_err() {
            return None;
        }
    }

    tokio::spawn(relay_stream_writer(
        send,
        rx,
        stream_id,
        CloseReason::CloseFrame,
        // DATAGRAM eligibility folded in: UDP stream + peer capability.
        (target_datagram && udp).then(|| target_conn.conn.clone()),
    ));

    // Target-side read pump (return direction; the Open frame was written
    // directly by this function, no residue). Tracked + shutdown-responsive
    // — it holds a full HubState clone, so the audit ledger claim must not
    // outlive the drain through it (invariant note at the tracker
    // construction in server.rs).
    hub.tasks.spawn(relay_reader(
        std::sync::Arc::new(hub.clone()),
        recv,
        BytesMut::new(),
        stream_id,
        target_circuit,
        true,
    ));

    Some(tx)
}

/// Unified dispatch: go through the relay stream when a sink exists,
/// otherwise through the poll channel (with timeout discipline). The
/// poll fallback resolves from the flat data-plane projection (one std
/// read lock — the registry's two-level hop is control-plane business).
pub(crate) async fn deliver_dataframe(
    hub: &HubState,
    sink: Option<&mpsc::Sender<TunnelData>>,
    recipient: &str,
    df: TunnelData,
    timeout_secs: u64,
) -> std::result::Result<(), RelayDeliveryError> {
    let timeout = Duration::from_secs(timeout_secs.max(1));
    if let Some(sink) = sink {
        return match tokio::time::timeout(timeout, sink.send(df)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(RelayDeliveryError::ChannelClosed),
            Err(_) => Err(RelayDeliveryError::Timeout),
        };
    }
    let Some(tx) = hub.lookup_tx(recipient) else {
        return Err(RelayDeliveryError::AgentMissing);
    };
    match tokio::time::timeout(timeout, tx.send(df)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(RelayDeliveryError::ChannelClosed),
        Err(_) => Err(RelayDeliveryError::Timeout),
    }
}

/// Dispatch failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayDeliveryError {
    AgentMissing,
    ChannelClosed,
    Timeout,
}

/// Connection-level DATAGRAM receive loop: decode frames → look up the
/// ActiveStream → dispatch to the peer.
///
/// Datagrams carry only Data frames (Open/Close go over streams, where
/// reliable ordering is a hard prerequisite for session establishment);
/// unknown streams (late/reordered) are dropped and counted — the OpenAck
/// handshake guarantees they cannot occur on the normal path.
async fn datagram_relay_loop(
    hub: std::sync::Arc<HubState>,
    conn: quinn::Connection,
    agent_id: String,
) {
    let timeout_secs = hub
        .limits
        .channel_send_timeout_secs
        .load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let datagram = match conn.read_datagram().await {
            Ok(d) => d,
            Err(_) => break, // connection closed
        };
        let mut buf = BytesMut::from(&datagram[..]);
        // One datagram holds exactly one frame (the sender encodes whole
        // frames)
        let frame = if let wire::DecodeOutcome::Ok(f) = wire::decode_frame(&mut buf) {
            f
        } else {
            metrics::counter!("interflow_quic_datagram_dropped").increment(1);
            continue;
        };
        if !matches!(frame.frame_type, FrameType::Data) {
            continue; // control frames are not allowed on datagrams
        }
        // Direction awareness: is the sender the stream's source
        // (request direction → target) or the target (response direction →
        // source)? Anti-forgery: it must match one of the stream's ends
        // (raw 16-byte circuit compare).
        let route: Option<(
            std::sync::Arc<str>,
            mpsc::Sender<TunnelData>,
            FrameOrigin,
            u8,
        )> = hub.active_streams.with(&frame.stream_id, |st| {
            let st = st?;
            if frame.circuit == st.source_circuit {
                Some((
                    std::sync::Arc::clone(&st.target_agent),
                    st.target.sender().clone(),
                    FrameOrigin::Agent(frame.circuit),
                    0u8,
                ))
            } else if frame.circuit == st.target_circuit {
                Some((
                    std::sync::Arc::clone(&st.source_agent),
                    st.source.sender().clone(),
                    FrameOrigin::Response,
                    FLAG_RESPONSE,
                ))
            } else {
                None
            }
        });
        let Some((recipient, sink, origin, flags)) = route else {
            // Unknown stream (late/reordered datagram) or circuit mismatch
            // (forgery): drop and count.
            metrics::counter!("interflow_quic_datagram_dropped").increment(1);
            continue;
        };
        if recipient.is_empty() {
            continue;
        }
        let df = TunnelData {
            stream_id: frame.stream_id,
            origin,
            stream_type: FrameType::Data,
            flags,
            data: frame.payload,
        };
        let stream_id = df.stream_id;
        if deliver_dataframe(&hub, Some(&sink), &recipient, df, timeout_secs)
            .await
            .is_err()
        {
            // Dispatch failure reclaims the stream (same discipline as the
            // stream path). Direction semantics: the sender is the target
            // (response-direction data) → notify the source end with
            // response FIFO semantics; otherwise request direction →
            // guaranteed delivery via the control channel.
            let sender_is_target = hub.active_streams.with(&stream_id, |st| {
                st.is_some_and(|st| *st.target_agent == agent_id)
            });
            teardown_stream(&hub, stream_id, sender_is_target, CloseReason::CloseFrame).await;
        }
        metrics::counter!("interflow_quic_datagrams_relayed").increment(1);
    }
}

/// Removes an active stream: drop the table entry + release the source
/// agent's slot + gauge + **notify the poll-plane peer**.
///
/// Termination contract (2026-09-14 in-session orphan-stream root fix):
/// removing the entry must produce a termination signal on the **peer's
/// dispatch plane** — on the Relay plane (QUIC peer) it is conveyed by the
/// entry drop closing the senders and the relay writer task writing the
/// outstanding Close+FIN; on the Poll plane (h2 peer) an explicit
/// hub-origin Close notification must be delivered, otherwise the peer's
/// forwarder waits forever for a Close and the backend fd lingers for the
/// whole session.
///
/// `response_dir = true` means the dead end is the target side (egress):
/// the peer is the source agent, notified with response-direction semantics
/// (data-channel FIFO first; queued response tail bytes are still
/// deliverable); `false` means the dead end is the source side: the peer is
/// the target agent, notified via the control channel with guaranteed
/// delivery (the source end is dead; releasing the peer's fd takes
/// priority).
pub(crate) async fn teardown_stream(
    hub: &HubState,
    stream_id: StreamId,
    response_dir: bool,
    reason: CloseReason,
) {
    let removed = hub.active_streams.remove(&stream_id);
    if let Some(stream) = removed {
        metrics::gauge!("interflow_hub_streams_active").decrement(1.0);
        {
            // The count lock is confined to an independent scope: never
            // hold a std Mutex guard across an await
            let mut map = hub
                .stream_counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = map.get_mut(&*stream.source_agent) {
                *entry = entry.saturating_sub(1);
                if *entry == 0 {
                    map.remove(&*stream.source_agent);
                }
            }
        }
        // Poll-plane peer notification (the relay plane is informed by the
        // entry drop above)
        let (peer, face) = if response_dir {
            (stream.source_agent.clone(), &stream.source)
        } else {
            (stream.target_agent.clone(), &stream.target)
        };
        if !peer.is_empty() && !face.is_relay() {
            if response_dir {
                let _ = crate::hub::control::deliver_response_close(
                    &hub.agents,
                    &peer,
                    stream_id,
                    reason,
                )
                .await;
            } else {
                let _ = crate::hub::control::deliver_close_via_control(
                    &hub.agents,
                    &peer,
                    stream_id,
                    reason,
                )
                .await;
            }
        }
    }
}

/// Handles one traffic stream from a quic agent (the first frame must be
/// Open, or one of the request-response control types).
async fn handle_quic_stream(
    hub: std::sync::Arc<HubState>,
    source_agent: String,
    source_state: Arc<RwLock<AgentSession>>,
    peer: String,
    mut tx: quinn::SendStream,
    rx: quinn::RecvStream,
) -> Result<()> {
    let hub = hub.clone();
    let mut rx = rx;
    let mut buf = BytesMut::with_capacity(512);

    let opened = match read_first_frame(&mut rx, &mut buf).await {
        Ok(Some(opened)) => opened,
        Ok(None) => return Ok(()), // EOF before the first frame: drop silently
        Err(e) => {
            // Protocol violation at the first-frame position: answer on this
            // very stream so the requester fails immediately — never a
            // silent drop that decays into a client-side timeout.
            write_error_frame(tx, e.to_string().as_str()).await;
            return Err(e);
        }
    };
    if matches!(opened.frame_type, FrameType::LivenessPing) {
        // The QUIC face of the demanding liveness roundtrip (`GET /ping` on
        // h2): the agent's out-of-tree probe asks a question that must be
        // answered on this very stream — the 2026-10-09 one-way-blackhole
        // fix's answer arm. The correlation id rides the frame's stream_id
        // like every other request on this carriage; the LivenessPong
        // echoes it (the agent's control_roundtrip validates the echo).
        // Deliberately the cheapest arm on the face: no registry read, no
        // JSON, one fixed-size frame.
        if interflow_core::fault::stall(FaultPoint::HubQuicSwallowLivenessProbe) {
            // Fault injection (test-only): drop the stream without answering —
            // the exact "session object alive, answers never arrive" form.
            let _ = tx.finish();
            return Ok(());
        }
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        wire::encode_frame(
            FrameType::LivenessPong,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &[],
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC liveness pong write failed".to_string()).with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::PolicyPullRequest) {
        // The QUIC face of the policy watcher's conditional pull — same
        // carriage as the route lease (per-request bi-stream, correlation
        // id in the frame's stream_id, answer on the same stream). The
        // requester is the connection's registered agent (control
        // principals cannot register, so the data-plane-only identity
        // contract holds by construction); the arbitration — conditional
        // answer, audit ledger, metrics, inversion detection — is the SAME
        // shared code path the h2 `GET /policy` face goes through.
        let seen = decode_policy_pull_request(&opened.payload)
            .map_err(|_| InterflowError::protocol("invalid QUIC policy pull payload"))?;
        // The registry key is the qualified `tenant/agent`; a malformed key
        // must never fall back to the realm-wide document.
        let pull = match crate::hub::state::PeerIdentity::split_qualified(&source_agent) {
            Some((tenant, _)) => match crate::hub::policy::serve_policy_conditional(
                &hub,
                tenant,
                &source_agent,
                &peer,
                seen,
            ) {
                crate::hub::policy::PolicyServe::NoFace => PolicyPull::NoPolicyFace,
                crate::hub::policy::PolicyServe::UpToDate { serving_generation } => {
                    PolicyPull::UpToDate {
                        hub_generation: serving_generation,
                    }
                }
                crate::hub::policy::PolicyServe::Update {
                    body,
                    signature,
                    serving_generation,
                } => PolicyPull::Update(PolicyFetch {
                    body,
                    signature,
                    generation: serving_generation,
                }),
            },
            None => PolicyPull::NoPolicyFace,
        };
        let payload = encode_policy_pull_response(&pull).map_err(|e| {
            InterflowError::protocol("QUIC PolicyPullResponse encode failed").with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::PolicyPullResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC policy pull response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::PeerListRequest) {
        // The QUIC face of `GET /agents` — same carriage as the policy
        // pull (per-request bi-stream, correlation id in the frame's
        // stream_id, answer on the same stream), same shared listing body
        // (`crate::hub::handlers::agent_list`), so both faces serve the
        // same JSON shape by construction. The requester is the
        // connection's registered agent; its qualified key carries the
        // tenant, so the listing stays tenant-scoped exactly like the h2
        // face.
        let tenant = crate::hub::state::PeerIdentity::split_qualified(&source_agent)
            .map(|(t, _)| t.to_owned())
            .unwrap_or_default();
        let list = crate::hub::handlers::agent_list(&hub, &tenant).await;
        let payload = serde_json::to_vec(&list).map_err(|e| {
            InterflowError::protocol("QUIC PeerListResponse encode failed").with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::PeerListResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC peer list response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::ProposalSubmitRequest) {
        // The QUIC face of the proposal submission: the session IS the
        // registered agent (its qualified key is the requester), the
        // payload the JSON request, the answer the JSON outcome.
        let request: interflow_core::tunnel::transport::StreamProposalRequest =
            match serde_json::from_slice(&opened.payload) {
                Ok(request) => request,
                Err(e) => {
                    warn!("QUIC proposal submit payload malformed: {e}");
                    let _ = tx.finish();
                    return Ok(());
                }
            };
        let outcome = crate::hub::proposals::submit_via_state(&hub, &source_agent, &request);
        let payload = serde_json::to_vec(&outcome).map_err(|e| {
            InterflowError::protocol("QUIC ProposalSubmitResponse encode failed").with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::ProposalSubmitResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC proposal response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::ProposalMineRequest) {
        let receipts = crate::hub::proposals::mine_via_state(&hub, &source_agent);
        let payload = serde_json::to_vec(&receipts).map_err(|e| {
            InterflowError::protocol("QUIC ProposalMineResponse encode failed").with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::ProposalMineResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC proposals-mine response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::StreamIntentRequest) {
        // The QUIC face of the stream-intent exchange: the session IS the
        // registered agent (its qualified key is the reporter — the face
        // and the operator's mailbox land under that identity only, never
        // under anything the payload names). The payload is the JSON
        // report of the node's paused streams; the answer is the pending
        // ops, same shapes the h2 `POST /streams/intent` face serves.
        let report: interflow_core::tunnel::transport::StreamIntentReport =
            match serde_json::from_slice(&opened.payload) {
                Ok(report) => report,
                Err(e) => {
                    warn!("QUIC stream-intent report malformed: {e}");
                    let _ = tx.finish();
                    return Ok(());
                }
            };
        let ops = crate::hub::stream_intents::exchange_via_state(&hub, &source_agent, &report);
        let payload = serde_json::to_vec(&ops).map_err(|e| {
            InterflowError::protocol("QUIC StreamIntentResponse encode failed".to_string())
                .with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::StreamIntentResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC stream-intent response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::TargetRecoveredRequest) {
        // The QUIC face of the out-of-band recovery notice: the session IS
        // the registered agent (the notice acts under that identity only);
        // the payload is the JSON notice, the answer the ack — same shapes
        // the h2 `POST /breakers/recovered` face serves. On an old hub this
        // arm simply never fires (unknown frame type, no MUST_UNDERSTAND —
        // skipped), which is the additive-wire contract working as intended.
        let notice: interflow_core::tunnel::transport::TargetRecoveredNotice =
            match serde_json::from_slice(&opened.payload) {
                Ok(notice) => notice,
                Err(e) => {
                    warn!("QUIC target-recovery notice malformed: {e}");
                    let _ = tx.finish();
                    return Ok(());
                }
            };
        let ack =
            crate::hub::target_recovery::deliver(&hub.target_recovery, &source_agent, &notice);
        let payload = serde_json::to_vec(&ack).map_err(|e| {
            InterflowError::protocol("QUIC TargetRecoveredResponse encode failed".to_string())
                .with_source(e)
        })?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::TargetRecoveredResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC target-recovery response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::CrlLivenessRequest) {
        // The QUIC face of the CRL-poll liveness report: the session IS
        // the registered agent (the report lands under that identity
        // only); the payload is the JSON level, the answer an empty ack —
        // same standing the h2 `POST /crls/liveness` face serves. On an
        // old hub this arm simply never fires (unknown frame type, no
        // MUST_UNDERSTAND — skipped): one dropped sample, the level
        // re-arrives with the next report.
        let report: interflow_core::tunnel::transport::CrlLivenessReport =
            match serde_json::from_slice(&opened.payload) {
                Ok(report) => report,
                Err(e) => {
                    warn!("QUIC CRL-liveness report malformed: {e}");
                    let _ = tx.finish();
                    return Ok(());
                }
            };
        crate::hub::crl_liveness::record_via_state(&hub, &source_agent, &report);
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        wire::encode_frame(
            FrameType::CrlLivenessResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &[],
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC CRL-liveness response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::NodeStatusRequest) {
        // The QUIC face of the node-status report: the session IS the
        // registered agent (the report lands under that identity only);
        // the payload is the JSON level, the answer an empty ack — same
        // standing the h2 `POST /node/status` face serves. On an old hub
        // this arm never fires (unknown frame type, skipped): one
        // dropped sample, the levels re-arrive with the next report.
        let report: interflow_core::tunnel::transport::NodeStatusReport =
            match serde_json::from_slice(&opened.payload) {
                Ok(report) => report,
                Err(e) => {
                    warn!("QUIC node-status report malformed: {e}");
                    let _ = tx.finish();
                    return Ok(());
                }
            };
        crate::hub::node_status::record_via_state(&hub, &source_agent, &report);
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        wire::encode_frame(
            FrameType::NodeStatusResponse,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &[],
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC node-status response write failed".to_string())
                .with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if matches!(opened.frame_type, FrameType::RouteRequest) {
        // The requester is identified by the connection (the RouteRequest
        // carries the correlation id + zero circuit; the codec enforces it).
        let circuit = source_state.read().await.circuit;
        let target = decode_route_request_payload(&opened.payload)
            .map_err(|_| InterflowError::protocol("invalid QUIC route request payload"))?;
        // RouteAck payload: the in-band route receipt (denied = no token).
        let route =
            match crate::hub::routing::issue_route(&hub, &source_agent, circuit, &target).await {
                Ok(route) => Some(route),
                Err(reason) => {
                    warn!("QUIC route lease denied: reason={reason}");
                    None
                }
            };
        let payload = encode_route_ack_payload(route)
            .map_err(|e| InterflowError::protocol("QUIC RouteAck encode failed").with_source(e))?;
        let mut out = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(
            FrameType::RouteAck,
            FLAG_HUB_ORIGIN,
            opened.stream_id,
            CircuitToken::ZERO,
            &payload,
            &mut out,
        );
        tx.write_all(&out).await.map_err(|e| {
            InterflowError::connection("QUIC route ack write failed".to_string()).with_source(e)
        })?;
        let _ = tx.finish();
        return Ok(());
    }
    if !matches!(opened.frame_type, FrameType::Open) {
        // A known type with no handler on this carriage (or a request the
        // codec accepted but this position forbids): answer with an Error
        // frame on the same stream — the requester learns the refusal
        // immediately instead of timing out.
        write_error_frame(tx, "QUIC stream first frame must be Open").await;
        return Err(InterflowError::protocol(
            "QUIC stream first frame must be Open".to_string(),
        ));
    }
    // Anti-forgery: the frame's circuit must equal this QUIC connection's
    // registration circuit (raw compare).
    let source_circuit = source_state.read().await.circuit;
    if opened.circuit != source_circuit {
        warn!("QUIC forgery check: stream source circuit mismatch");
        return Ok(());
    }

    let stream_id = opened.stream_id;
    let route = (opened.payload.len() == 16)
        .then(|| RouteToken::from_bytes(opened.payload[..16].try_into().expect("16B")))
        .filter(|t| !t.is_zero());
    let Some(route) = route else {
        write_close_frame(tx, stream_id, CloseReason::NoTarget).await;
        return Ok(());
    };
    let target_agent = {
        let session = source_state.read().await;
        if session.circuit != source_circuit {
            return Ok(());
        }
        drop(session);
        hub.route_leases
            .read()
            .await
            .get(&route)
            .filter(|(_, source, _)| source == &source_agent)
            .map(|(_, _, target)| target.clone())
            .unwrap_or_default()
    };
    if target_agent.is_empty() {
        write_close_frame(tx, stream_id, CloseReason::NoTarget).await;
        return Ok(());
    }
    let proto = StreamProto::from_frame_flags(opened.flags);
    let e2e = opened.flags & interflow_core::protocol::FLAG_E2E != 0;

    // Shared stream-admission gate (tenant policy + stream caps): a bare
    // target resolves into the source's own tenant, a `tenant/agent` form is
    // cross-tenant and needs gateway status or an explicit ACL exception.
    // The QUIC plane reports no peer address to audit — explicit `None`.
    match crate::hub::routing::admit_stream(
        &hub,
        stream_id,
        &source_circuit,
        &source_agent,
        &target_agent,
        None,
    )
    .await
    {
        crate::hub::routing::StreamAdmission::Admitted => {}
        verdict => {
            debug!("stream admission denied (QUIC): stream_id={stream_id}, verdict={verdict:?}");
            let reason = match verdict {
                crate::hub::routing::StreamAdmission::TenantDenied => CloseReason::SecurityDenied,
                crate::hub::routing::StreamAdmission::GlobalStreamLimit
                | crate::hub::routing::StreamAdmission::PerAgentStreamLimit => {
                    CloseReason::LocalLimit
                }
                crate::hub::routing::StreamAdmission::Admitted => unreachable!(),
            };
            write_close_frame(tx, stream_id, reason).await;
            return Ok(());
        }
    }

    // Target resolution: quic → relay stream; h2 → Open notification via
    // poll; nonexistent → roll back
    let target_state = {
        let agents = hub.agents.read().await;
        agents.get(&target_agent).cloned()
    };
    let Some(target_state) = target_state else {
        crate::hub::state::release_stream_slot(&hub.stream_counts, &source_agent);
        write_close_frame(tx, stream_id, CloseReason::NoTarget).await;
        return Ok(());
    };

    let (target_sink, target_circuit) = {
        let st = target_state.read().await;
        let target_circuit = st.circuit;
        if let Some(qc) = st.quic.clone() {
            drop(st);
            (
                open_relay_stream(
                    &hub,
                    &qc,
                    stream_id,
                    source_circuit,
                    target_circuit,
                    proto,
                    e2e,
                )
                .await,
                target_circuit,
            )
        } else {
            // h2 target: Open notification goes via the poll channel
            // requester circuit in the header, empty payload)
            let open_df = TunnelData {
                stream_id,
                origin: FrameOrigin::Agent(source_circuit),
                stream_type: FrameType::Open,
                flags: proto.as_flag() | (u8::from(e2e) * FLAG_E2E),
                data: Bytes::new(),
            };
            match deliver_dataframe(&hub, None, &target_agent, open_df, 1).await {
                Ok(()) => (None, target_circuit), // goes via lookup_tx / poll
                Err(e) => {
                    warn!("QUIC Open notification failed: {e:?}");
                    crate::hub::state::release_stream_slot(&hub.stream_counts, &source_agent);
                    write_close_frame(tx, stream_id, CloseReason::NoTarget).await;
                    return Ok(());
                }
            }
        }
    };

    // DATAGRAM fast-path eligibility: UDP stream + capability on both the
    // source and (if quic) target sides + hub toggle
    let target_datagram_cap = target_state
        .read()
        .await
        .quic
        .as_ref()
        .is_some_and(|qc| qc.datagram_cap.load(std::sync::atomic::Ordering::Relaxed));
    let source_datagram_cap = quinn_caps_enabled(&hub);
    let datagram_ok = matches!(proto, StreamProto::Udp) && target_datagram_cap;

    // Source writer task (return-path frames → this stream of the source
    // agent); the ingress-side connection enables the writer fast path
    let (source_tx, source_rx) = mpsc::channel::<TunnelData>(RELAY_CHANNEL_CAP);
    tokio::spawn(relay_stream_writer(
        tx,
        source_rx,
        stream_id,
        CloseReason::CloseFrame,
        if datagram_ok && source_datagram_cap {
            conn_for_datagram(&hub, &source_agent).await
        } else {
            None
        },
    ));
    let source_face = StreamFace::Relay(source_tx);

    // Insert the ActiveStream (both planes carry their delivery sender)
    hub.active_streams.insert(
        stream_id,
        crate::hub::ActiveStream {
            source_agent: std::sync::Arc::from(source_agent.as_str()),
            target_agent: std::sync::Arc::from(target_agent.as_str()),
            source_circuit,
            target_circuit,
            proto,
            target: target_sink.map_or_else(
                || StreamFace::Poll(hub.poll_sender(&target_agent)),
                StreamFace::Relay,
            ),
            source: source_face,
            datagram_ok,
        },
    );

    // OpenAck: only after the source (ingress) receives it does it switch
    // to DATAGRAM (eliminates the first-packet reordering/loss race)
    if datagram_ok && source_datagram_cap {
        let ack = TunnelData {
            stream_id,
            origin: FrameOrigin::Hub,
            stream_type: FrameType::OpenAck,
            flags: FLAG_HUB_ORIGIN,
            data: Bytes::new(),
        };
        let sink = hub
            .active_streams
            .with(&stream_id, |st| st.map(|st| st.source.sender().clone()));
        if let Some(sink) = sink {
            let _ = sink.send(ack).await;
        }
    }
    metrics::gauge!("interflow_hub_streams_active").increment(1.0);
    metrics::counter!("interflow_hub_streams_total", "direction" => "request").increment(1);
    hub.audit.record(
        AuditKind::StreamOpened {
            stream_id: stream_id.to_string(),
            source_circuit: source_circuit.to_hex(),
            route: route.to_hex(),
        },
        Some(source_circuit.to_hex()),
        None,
    );

    // Source read pump (request direction; buf carries residual bytes that
    // arrived after the Open frame in the same packet)
    tracing::trace!(
        "handle_quic_stream: entering relay_reader stream={stream_id} leftover={}",
        buf.len()
    );
    relay_reader(hub, rx, buf, stream_id, source_circuit, false).await;
    Ok(())
}

/// Frame-aware read pump: reads frames from one side of a stream and, by
/// direction, dispatches them to the peer via an ActiveStream table lookup.
///
/// Routing by table lookup (rather than capturing the sink in a closure)
/// makes dispatch semantics fully identical across the two transport planes,
/// and it automatically follows a new sink after the target re-registers or
/// the relay is rebuilt. `response_dir = true` means the target-side stream
/// is being read.
///
/// Subsequent frames arriving in the same packet as the first frame
/// (`initial_buf` residue) must be drained **before the read loop** — short
/// sessions (Open and Data in one packet, then nothing) would leave residual
/// frames postponed indefinitely if they were only processed on the next
/// read.
async fn relay_reader(
    hub: std::sync::Arc<HubState>,
    mut rx: quinn::RecvStream,
    initial_buf: BytesMut,
    stream_id: StreamId,
    circuit: CircuitToken,
    response_dir: bool,
) {
    let mut buf = initial_buf;
    let mut chunk = vec![0u8; READ_CHUNK];

    // Drain the initial residue first (this may directly terminate the
    // stream, e.g. if the residue already contains a Close)
    if process_frames(&hub, &mut buf, stream_id, circuit, response_dir).await {
        return;
    }

    loop {
        let n = match tokio::select! {
            // The hub is draining: the connection (and this stream with it)
            // is being reset by the listener's endpoint.close — exit now
            // instead of racing the reset, and skip teardown_stream (there
            // is no peer left to notify, and the registry dies with the
            // run). quinn's RecvStream::read is cancel-safe.
            () = hub.shutdown.cancelled() => return,
            r = rx.read(&mut chunk) => r,
        } {
            Ok(Some(n)) => n,
            Ok(None) | Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if process_frames(&hub, &mut buf, stream_id, circuit, response_dir).await {
            return;
        }
    }
    // EOF: peer half-closed (Close already handled or an abnormal stream
    // cut) — close out as a close (termination contract: the poll-plane peer
    // is notified by teardown_stream, with direction following this read
    // pump's directional semantics)
    teardown_stream(&hub, stream_id, response_dir, CloseReason::CloseFrame).await;
}

/// Decodes and dispatches all complete frames in `buf`; returns true when
/// this stream has terminated (Close received / dispatch failure triggered
/// teardown).
async fn process_frames(
    hub: &HubState,
    buf: &mut BytesMut,
    stream_id: StreamId,
    circuit: CircuitToken,
    response_dir: bool,
) -> bool {
    let timeout_secs = hub
        .limits
        .channel_send_timeout_secs
        .load(std::sync::atomic::Ordering::Relaxed);

    for frame in drain_frames(buf) {
        // Look up the table for direction info (target/source agent ids,
        // sink, and stream protocol). Data frame flags are filled in from
        // the protocol recorded in the ActiveStream (same semantics as h2
        // handle_data — egress relies on frame flags for stateless UDP
        // stream identification; the Data frames sent by ingress do not
        // carry the proto bit themselves).
        let route = hub.active_streams.with(&stream_id, |s| {
            s.map(|s| {
                if response_dir {
                    (
                        std::sync::Arc::clone(&s.source_agent),
                        s.source.sender().clone(),
                    )
                } else {
                    (
                        std::sync::Arc::clone(&s.target_agent),
                        s.target.sender().clone(),
                    )
                }
            })
        });
        let Some((recipient, sink)) = route else {
            // Steady-state signal (a torn-down stream keeps receiving frames
            // until the peer learns of the close) belongs to the counter;
            // the per-frame line is trace-only.
            metrics::counter!("interflow_hub_frames_dropped", "reason" => "no_route").increment(1);
            tracing::trace!("QUIC relay frame has no route: stream_id={stream_id}, dropping");
            continue;
        };

        if matches!(frame.frame_type, FrameType::Close) {
            if frame.circuit != circuit {
                warn!("QUIC relay Close circuit mismatch: stream_id={stream_id}");
                continue;
            }
            // Termination: the poll peer's Close notification is
            // guaranteed delivery by teardown_stream per directional
            // semantics (the old path silently lost it when the data
            // channel was full, leaving the peer's fd lingering for the
            // whole session); the quic peer is informed by the entry drop
            // triggering the writer task to write the outstanding Close +
            // FIN. The Close payload carries the egress close reason code
            // and is forwarded to the poll peer.
            let reason = CloseReason::from_payload(&frame.payload);
            teardown_stream(hub, stream_id, response_dir, reason).await;
            return true;
        }
        if frame.circuit != circuit {
            warn!("QUIC relay frame circuit mismatch: stream_id={stream_id}");
            continue;
        }

        let df = TunnelData {
            stream_id,
            origin: if response_dir {
                FrameOrigin::Response
            } else {
                FrameOrigin::Agent(circuit)
            },
            stream_type: frame.frame_type,
            flags: if response_dir { FLAG_RESPONSE } else { 0 },
            data: frame.payload,
        };
        if recipient.is_empty() {
            continue;
        }
        if let Err(e) = deliver_dataframe(hub, Some(&sink), &recipient, df, timeout_secs).await {
            warn!("QUIC relay dispatch failed: stream_id={stream_id}: {e:?}");
            // Termination contract: poll-plane peer notification (direction
            // follows this read pump's semantics: the peer of a
            // response_dir pump is the source agent, using response-FIFO
            // priority; the peer of a request-direction pump is the target
            // agent, with guaranteed delivery via the control channel)
            teardown_stream(hub, stream_id, response_dir, CloseReason::CloseFrame).await;
            return true;
        }
        metrics::counter!("interflow_hub_frames_rx", "type" => "data").increment(1);
    }
    false
}

/// Writes a hub-origin Error frame (`PROTOCOL_VIOLATION` + text) to a
/// quinn SendStream and FINs it — the refusal answer for a request the hub
/// cannot or will not serve on this carriage. Converts what would
/// otherwise be a silent stream drop (and a client-side timeout) into an
/// immediate, attributable failure.
async fn write_error_frame(mut tx: quinn::SendStream, msg: &str) {
    if let Ok(payload) =
        encode_error_payload(interflow_contract::error_code::PROTOCOL_VIOLATION, msg)
    {
        let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        if wire::encode_frame(
            FrameType::Error,
            FLAG_HUB_ORIGIN,
            StreamId::ZERO,
            CircuitToken::ZERO,
            &payload,
            &mut buf,
        )
        .is_some()
        {
            let _ = tx.write_all(&buf).await;
        }
    }
    let _ = tx.finish();
}

/// Writes a hub-origin Close frame to a quinn::SendStream and FINs it
/// (rollback path notifying the source side; synchronous failure paths such
/// as target missing / ACL denial / limit denial). The flags make the
/// origin unmistakable — the wire contract itself enforces the "must not
/// look like an agent frame" property the former sentinel era needed a
/// convention for.
async fn write_close_frame(mut tx: quinn::SendStream, stream_id: StreamId, reason: CloseReason) {
    let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + 1);
    if wire::encode_frame(
        FrameType::Close,
        FLAG_HUB_ORIGIN,
        stream_id,
        CircuitToken::ZERO,
        &[reason.as_code()],
        &mut buf,
    )
    .is_some()
    {
        let _ = tx.write_all(&buf).await;
    }
    let _ = tx.finish();
}
