//! Accept loop: PROXY negotiation → mTLS handshake → tenant identity
//! derivation → dispatch to hyper HTTP/2 services.
//!
//! Per-connection pipeline (RFC (internal design notes) §5):
//! 1. PROXY protocol v2 negotiation under the fail-closed trust matrix —
//!    the effective client IP restored here keys rate limiting, connection
//!    caps and audit (never identity or ACL decisions)
//! 2. per-client rate limit + connection-cap check on the effective IP
//! 3. mTLS handshake (client certificates required — the acceptor is built
//!    from the merged tenant roots)
//! 4. tenant derivation: which tenant's root anchors the presented chain
//!    (post-handshake re-verification per tenant), agent id from the leaf CN
//! 5. hyper h2 service; every request then binds to the derived
//!    [`PeerIdentity`]

use crate::hub::service::HubService;
use crate::hub::state::{HubState, PeerIdentity};
use hyper::server::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use interflow_core::error::Result;
use interflow_core::security::AuditKind;
use interflow_core::security::proxy_protocol::{PrefixedStream, ProxyError, ProxyOutcome};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// PROXY-preamble read budget: the same slow-loris discipline as the edge's
/// host-peek phase.
const PROXY_BUDGET: Duration = Duration::from_secs(10);

/// Cap on the handshake failure ledger's keyed state: past this many
/// distinct client IPs the ledger sheds rows — pathological fan-out loses
/// per-IP dedup for one round rather than growing unbounded (the
/// 2026-11-01 keyed-state lesson).
const TLS_FAILURE_LEDGER_CAP: usize = 4096;

/// A short, stable cause token for one TLS handshake failure — the
/// ledger's episode key. The rustls variant (e.g. `DecryptError`,
/// `InvalidCertificate(BadSignature)`) when there is one, else the io
/// kind: distinct causes stay distinct, repeated identical failures
/// collapse, and the full error text still rides the log line itself.
fn handshake_failure_key(e: &std::io::Error) -> String {
    let mut cursor = e.get_ref().map(|payload| payload as &dyn std::error::Error);
    while let Some(err) = cursor {
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return format!("{r:?}");
        }
        cursor = err.source();
    }
    format!("io/{:?}", e.kind())
}

/// One peer's TLS handshake failure ledger row: the warn-once gate's
/// keyed state, upgraded into an observation face.
///
/// Recovery is a VISIBLE transition, never evidence destruction: a
/// successful handshake marks `recovered_unix` and keeps the counters, so
/// "retired" and "silenced" stay distinguishable from one capture (the
/// 2026-11-16 lesson — a face that forgets on success re-creates the
/// blind spot the gate opened). Episode fields (`cause`,
/// `first_seen_unix`, `suppressed`) reset when the cause changes or a
/// recovered peer fails again; `total` is the peer's cumulative failure
/// count and only resets when the row leaves the ledger (cap pressure).
/// The snapshot renders each row verbatim
/// (`hub::snapshot::HandshakeFailureRow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsHandshakeFailureEntry {
    /// The current episode's cause token.
    pub cause: String,
    /// Unix seconds of this episode's first failure (the WARNed one).
    pub first_seen_unix: i64,
    /// Unix seconds of the most recent failure — a single capture judges
    /// liveness from this plus `recovered_unix`, no journal context
    /// needed.
    pub last_failure_unix: i64,
    /// Repeats silenced to debug within this episode.
    pub suppressed: u64,
    /// Failures from this peer, cumulative across episodes.
    pub total: u64,
    /// `Some(unix)` = this peer has succeeded since the last failure;
    /// the next failure opens a fresh episode and warns again.
    pub recovered_unix: Option<i64>,
}

impl TlsHandshakeFailureEntry {
    /// A new episode's opening row (the WARNed failure itself).
    fn new_episode(cause: &str, now_unix: i64) -> Self {
        Self {
            cause: cause.to_owned(),
            first_seen_unix: now_unix,
            last_failure_unix: now_unix,
            suppressed: 0,
            total: 1,
            recovered_unix: None,
        }
    }
}

/// The warn-once decision against the ledger's remembered state, with the
/// observation counters kept current: warn (and open an episode) on the
/// first failure of each distinct cause per IP — including the first
/// failure after a recovery — and repeat the debug line otherwise.
/// Returns whether this occurrence WARNS.
fn record_handshake_failure(
    ledger: &mut std::collections::HashMap<std::net::IpAddr, TlsHandshakeFailureEntry>,
    ip: std::net::IpAddr,
    cause: &str,
    now_unix: i64,
) -> bool {
    shed_ledger_rows(ledger);
    match ledger.get_mut(&ip) {
        // Same cause, still failing: the warn-once silence holds, the
        // observation face keeps counting.
        Some(entry) if entry.cause == cause && entry.recovered_unix.is_none() => {
            entry.suppressed += 1;
            entry.total += 1;
            entry.last_failure_unix = now_unix;
            false
        }
        // New peer, new cause, or a recovered peer failing again: a fresh
        // episode warns (the 2026-10-07 lesson — a channel failing forever
        // must not look like silence when the failure's shape changes).
        _ => {
            let total = ledger.get(&ip).map_or(0, |row| row.total);
            let mut entry = TlsHandshakeFailureEntry::new_episode(cause, now_unix);
            entry.total += total;
            ledger.insert(ip, entry);
            true
        }
    }
}

/// Marks a peer's row recovered: evidence kept, the gate re-armed (the
/// next failure warns fresh). A no-op for peers with no row — a peer that
/// never failed has nothing to recover.
fn mark_handshake_recovered(
    ledger: &mut std::collections::HashMap<std::net::IpAddr, TlsHandshakeFailureEntry>,
    ip: std::net::IpAddr,
    now_unix: i64,
) {
    if let Some(entry) = ledger.get_mut(&ip) {
        entry.recovered_unix = Some(now_unix);
    }
}

/// The cap's two-tier shed, applied on write: rows whose episode already
/// concluded (`recovered_unix` set) leave first — an active failure must
/// not be pushed off the face by dead evidence under churn. Only when
/// every row is still failing does the ledger reset wholesale (the
/// 2026-11-01 keyed-state lesson; the journal gets quieter or equal on
/// this path, never noisier — active rows keep their dedup either way).
fn shed_ledger_rows(
    ledger: &mut std::collections::HashMap<std::net::IpAddr, TlsHandshakeFailureEntry>,
) {
    if ledger.len() < TLS_FAILURE_LEDGER_CAP {
        return;
    }
    let before = ledger.len();
    ledger.retain(|_, entry| entry.recovered_unix.is_none());
    if ledger.len() >= TLS_FAILURE_LEDGER_CAP {
        ledger.clear();
    }
    debug_assert!(ledger.len() < before || ledger.is_empty());
}

/// Handles a new TCP connection: PROXY negotiation → resource gating on the
/// effective IP → mTLS handshake → tenant identity derivation → h2 service.
///
/// The mTLS-derived identity (tenant from the chain's anchoring root, agent
/// from the leaf CN) is preset as `connection_identity`; the later
/// `x-agent-id` in `/register` must equal the CN, otherwise the existing
/// `Identity mismatch` path rejects it. A chain no tenant claims (only
/// reachable in a hot-reload window) is rejected fail-closed.
pub(crate) async fn handle_connection(
    state: std::sync::Arc<HubState>,
    stream: TcpStream,
    addr: SocketAddr,
) -> Result<()> {
    // 1. PROXY protocol negotiation (budgeted). The policy is
    // startup-fixed config, derived once at assembly (§3.8) — the accept
    // path reuses the Arc instead of rebuilding per connection.
    let policy = Arc::clone(&state.proxy_policy);
    let mut raw = stream;
    let (effective_ip, replay) =
        match tokio::time::timeout(PROXY_BUDGET, policy.read(&mut raw, addr.ip())).await {
            Ok(Ok(ProxyOutcome::Proxied { effective })) => (effective, Vec::new()),
            Ok(Ok(ProxyOutcome::Direct { read_back })) => (addr.ip(), read_back),
            Ok(Err(e)) => {
                metrics::counter!("interflow_hub_proxy_protocol_rejected").increment(1);
                let reason = match &e {
                    ProxyError::UntrustedSignature => "untrusted_proxy_signature",
                    ProxyError::RequiredMissing => "proxy_header_required",
                    ProxyError::Malformed(_) => "malformed_proxy_header",
                    ProxyError::Io(_) => "proxy_read_error",
                };
                warn!("PROXY protocol negotiation rejected ({reason}): peer={addr}");
                state.audit.record(
                    AuditKind::StreamDenied {
                        stream_id: String::new(),
                        source_circuit: String::new(),
                        source_ip: None,
                        reason: reason.to_string(),
                    },
                    None,
                    Some(addr.to_string()),
                );
                return Ok(());
            }
            Err(_) => {
                metrics::counter!("interflow_hub_proxy_protocol_timeout").increment(1);
                debug!("PROXY preamble read timed out (peer={addr})");
                return Ok(());
            }
        };

    // 2. Resource gating on the effective IP (per-client new-conn rate +
    // concurrency caps; behind nginx these key on the real client, not 127.0.0.1).
    if let Some(limiter) = &state.rate_limiter
        && !limiter.check(effective_ip)
    {
        metrics::counter!("interflow_hub_conn_rate_limited").increment(1);
        state.audit.record(
            AuditKind::StreamDenied {
                stream_id: String::new(),
                source_circuit: String::new(),
                source_ip: None,
                reason: "rate_limited".into(),
            },
            None,
            Some(addr.to_string()),
        );
        debug!("connection denied (rate limited): effective={effective_ip} peer={addr}");
        return Ok(());
    }
    let Some(guard) = state.conn_tracker.try_acquire(effective_ip) else {
        metrics::counter!("interflow_hub_conn_rejected").increment(1);
        state.audit.record(
            AuditKind::ConnLimitExceeded {
                peer_ip: effective_ip.to_string(),
                scope: "conn_limit".into(),
            },
            None,
            Some(addr.to_string()),
        );
        debug!("connection denied (connection limit): effective={effective_ip} peer={addr}");
        return Ok(());
    };

    // 3. mTLS handshake via the plane snapshot (acceptor + verifier from the
    // same configuration generation).
    let plane = state
        .tls_plane
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let stream = PrefixedStream::new(raw, replay);
    let tls_stream = match plane.acceptor.accept(stream).await {
        Ok(s) => s,
        Err(e) => {
            // The metric stays per-failure; the log warns ONCE per distinct
            // cause per IP (a mis-anchored observer that retries every
            // 20s forever must not drown the journal — home-win logged
            // 34,655 identical DecryptError lines in nine days). The
            // ledger keeps counting every failure for the snapshot face —
            // silence must stay explainable (2026-11-16).
            let cause = handshake_failure_key(&e);
            let warn_now = {
                let mut ledger = state
                    .tls_handshake_failures
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                record_handshake_failure(
                    &mut ledger,
                    effective_ip,
                    &cause,
                    interflow_identity::expiry::now_unix(),
                )
            };
            if warn_now {
                warn!("TLS handshake failed (peer={addr}): {e}");
            } else {
                debug!("TLS handshake failed again (peer={addr}, {cause}): {e}");
            }
            metrics::counter!("interflow_hub_tls_handshake_failures").increment(1);
            return Ok(());
        }
    };
    // Recovery is a visible transition: the row keeps its evidence and
    // the gate re-arms — the next failure from this IP warns fresh.
    mark_handshake_recovered(
        &mut state
            .tls_handshake_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        effective_ip,
        interflow_identity::expiry::now_unix(),
    );

    serve_established(state, tls_stream, addr, effective_ip).await?;
    drop(guard);
    Ok(())
}

/// Steps 4-5 of the accept pipeline on a connection whose mTLS handshake
/// already completed: tenant identity derivation, then the h2 service.
///
/// Shared by the TCP accept loop (which owns PROXY negotiation, gating and
/// the handshake) and dispatched connections whose handshake a fronting
/// listener completed with this plane's configuration — same identity and
/// admission semantics either way.
pub(crate) async fn serve_established<S>(
    state: std::sync::Arc<HubState>,
    tls_stream: tokio_rustls::server::TlsStream<S>,
    addr: SocketAddr,
    effective_ip: std::net::IpAddr,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let _ = &state;
    // 4. Tenant identity derivation: which tenant's root anchors the chain.
    let connection_identity: Arc<RwLock<Option<PeerIdentity>>> = Arc::new(RwLock::new(None));
    let connection_circuit: Arc<RwLock<Option<interflow_core::protocol::CircuitToken>>> =
        Arc::new(RwLock::new(None));
    {
        let (_, server_conn) = tls_stream.get_ref();
        let Some(certs) = server_conn.peer_certificates() else {
            // The acceptor requires client certs; reaching here means the
            // acceptor was misassembled — fail closed.
            error!("no client certificate presented despite mTLS acceptor (peer={addr})");
            metrics::counter!("interflow_hub_auth_failures", "reason" => "no_client_cert")
                .increment(1);
            return Ok(());
        };
        // Per-connection plane snapshot (same generation discipline as the
        // accept loop; dispatched connections read the live plane too).
        let verifier = state
            .tls_plane
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let derived = verifier.verifier.derive(certs);
        let Some(tenant_ident) = derived else {
            warn!(
                "client chain claimed by no tenant (hot-reload window?) — rejecting (peer={addr})"
            );
            metrics::counter!("interflow_hub_auth_failures", "reason" => "tenant_unclaimed")
                .increment(1);
            state.audit.record(
                AuditKind::AgentRegisterDenied {
                    reason: "tenant_unclaimed".into(),
                },
                None,
                Some(addr.to_string()),
            );
            return Ok(());
        };
        // The leaf facts (CN / validity / serial) ride the derivation —
        // one DER parse instead of three follow-up re-parses (§3.3).
        if let Some(cn) = tenant_ident.leaf_cn {
            debug!(
                "mTLS identity derived and bound to this connection (gateway={})",
                tenant_ident.trusted_gateway
            );
            *connection_identity.write().await = Some(PeerIdentity {
                tenant: tenant_ident.tenant,
                agent: cn,
                trusted_gateway: tenant_ident.trusted_gateway,
                leaf_validity_unix: tenant_ident.leaf_validity_unix,
                leaf_serial_hex: tenant_ident.leaf_serial_hex,
            });
        } else {
            warn!("client certificate carries no CN — rejecting (peer={addr})");
            metrics::counter!("interflow_hub_auth_failures", "reason" => "cert_no_cn").increment(1);
            return Ok(());
        }
    }

    // Per-connection snapshot of the transport tuning (hot-reload friendly:
    // a SIGHUP applies to connections accepted afterwards).
    let h2_transport = state.config.read().await.transport.h2.clone();
    let shutdown = state.shutdown.clone();
    let cleanup_state = state.clone();
    let cleanup_circuit = connection_circuit.clone();

    let conn = h2_builder(&h2_transport).serve_connection(
        TokioIo::new(tls_stream),
        HubService::new(state, effective_ip, connection_identity, connection_circuit),
    );
    serve_h2(conn, shutdown, addr, true).await;
    let finished_circuit = *cleanup_circuit.read().await;
    if let Some(circuit) = finished_circuit {
        cleanup_state
            .route_leases
            .write()
            .await
            .retain(|_, (lease_circuit, _, _)| *lease_circuit != circuit);
    }
    Ok(())
}

/// Common parameters for serving an h2 connection (shared by the TLS/plain
/// branches). The keepalive pair comes from `[transport.h2]` — the same
/// shape and defaults the agent side uses.
fn h2_builder(transport: &crate::config::H2TransportConfig) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .keep_alive_interval(transport.keepalive_interval())
        .keep_alive_timeout(transport.keepalive_timeout())
        .initial_stream_window_size(
            interflow_core::config::params::transport::DEFAULT_H2_STREAM_WINDOW,
        )
        .initial_connection_window_size(
            interflow_core::config::params::transport::DEFAULT_H2_CONNECTION_WINDOW,
        );
    builder
}

/// Graceful close-out grace for a single connection after shutdown: the upper
/// bound for waiting on existing streams (e.g. an agent's long poll) to end
/// naturally after GOAWAY; on timeout the connection is dropped (TCP closed,
/// treated as a disconnect by the peer).
const CONN_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Drives one served h2 connection; the shutdown signal triggers a graceful
/// GOAWAY close-out.
async fn serve_h2<I>(
    conn: http2::Connection<I, HubService, TokioExecutor>,
    shutdown: CancellationToken,
    addr: SocketAddr,
    tls: bool,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let label = if tls {
        "h2 connection ended"
    } else {
        "plain connection ended"
    };
    tokio::pin!(conn);
    tokio::select! {
        res = &mut conn => {
            if let Err(e) = res {
                error!("{label} (peer={addr}): {e}");
            }
        }
        () = shutdown.cancelled() => {
            debug!("Shutdown: GOAWAY (peer={addr})");
            conn.as_mut().graceful_shutdown();
            match tokio::time::timeout(CONN_SHUTDOWN_GRACE, conn.as_mut()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!("{label} (shutdown drain) (peer={addr}): {e}"),
                Err(_) => debug!("Shutdown grace exhausted, forcibly closing connection (peer={addr})"),
            }
        }
    }
    info!("{label} (peer={addr})");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tls_failure_ledger_tests {
    use super::*;
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, a))
    }

    fn recovered_entry(cause: &str) -> TlsHandshakeFailureEntry {
        TlsHandshakeFailureEntry {
            cause: cause.to_owned(),
            first_seen_unix: 100,
            last_failure_unix: 150,
            suppressed: 3,
            total: 4,
            recovered_unix: Some(200),
        }
    }

    #[test]
    fn failure_keys_are_stable_and_cause_shaped() {
        let decrypt = std::io::Error::new(ErrorKind::InvalidData, rustls::Error::DecryptError);
        assert_eq!(handshake_failure_key(&decrypt), "DecryptError");
        let bad_sig = std::io::Error::new(
            ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature),
        );
        assert_eq!(
            handshake_failure_key(&bad_sig),
            "InvalidCertificate(BadSignature)"
        );
        // Bare io (peer reset before TLS): keyed by kind, still a token.
        assert_eq!(
            handshake_failure_key(&std::io::Error::new(ErrorKind::ConnectionReset, "reset")),
            "io/ConnectionReset"
        );
    }

    #[test]
    fn ledger_warns_first_per_cause_per_ip_and_debugs_repeats() {
        let mut ledger = std::collections::HashMap::new();
        // First failure of a cause: warn, episode opens.
        assert!(record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            100
        ));
        // Same IP, same cause, forever: debug — and the face keeps counting.
        assert!(!record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            110
        ));
        assert!(!record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            120
        ));
        let row = &ledger[&ip(1)];
        assert_eq!(
            (row.suppressed, row.total, row.last_failure_unix),
            (2, 3, 120)
        );
        assert_eq!(
            row.first_seen_unix, 100,
            "the episode's birth instant is stable"
        );
        assert_eq!(row.recovered_unix, None);
        // The cause CHANGES (or another IP arrives): warn again — the
        // 2026-10-07 lesson, a channel failing forever must not look like
        // silence when the failure's shape changes.
        assert!(record_handshake_failure(
            &mut ledger,
            ip(1),
            "io/ConnectionReset",
            130
        ));
        let row = &ledger[&ip(1)];
        assert_eq!(
            (row.cause.as_str(), row.suppressed, row.total),
            ("io/ConnectionReset", 0, 4)
        );
        assert_eq!(
            row.first_seen_unix, 130,
            "a new cause opens a fresh episode"
        );
        assert!(record_handshake_failure(
            &mut ledger,
            ip(2),
            "DecryptError",
            140
        ));
        assert_eq!(ledger.len(), 2);
    }

    #[test]
    fn recovery_is_a_visible_transition_not_evidence_destruction() {
        let mut ledger = std::collections::HashMap::new();
        assert!(record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            100
        ));
        assert!(!record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            110
        ));
        // A peer that never failed has nothing to recover — a no-op.
        mark_handshake_recovered(&mut ledger, ip(2), 120);
        assert!(!ledger.contains_key(&ip(2)));
        // Recovery keeps the evidence and re-arms the gate.
        mark_handshake_recovered(&mut ledger, ip(1), 120);
        let row = &ledger[&ip(1)];
        assert_eq!(row.recovered_unix, Some(120));
        assert_eq!(
            (row.suppressed, row.total),
            (1, 2),
            "counters survive recovery"
        );
        // The next failure warns fresh (≡ the pre-2026-11-16 remove
        // semantics) and opens a new episode — but the cumulative total
        // carries the peer's whole history.
        assert!(record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            130
        ));
        let row = &ledger[&ip(1)];
        assert_eq!(
            (
                row.suppressed,
                row.total,
                row.first_seen_unix,
                row.recovered_unix
            ),
            (0, 3, 130, None)
        );
    }

    #[test]
    fn ledger_sheds_recovered_rows_before_resetting_wholesale() {
        let mut ledger = std::collections::HashMap::new();
        for a in 1_u8..=10 {
            assert!(record_handshake_failure(
                &mut ledger,
                ip(a),
                "DecryptError",
                100
            ));
        }
        assert_eq!(ledger.len(), 10);
        // Pathological fan-out past the cap must not grow unbounded (the
        // 2026-11-01 keyed-state lesson) — fill to the cap from disjoint
        // ranges (u32 arithmetic — no octet truncation to reason about),
        // marking every other row recovered along the way.
        let mut filler = u32::from_be_bytes([198, 51, 100, 0]);
        while ledger.len() < TLS_FAILURE_LEDGER_CAP {
            filler += 1;
            let key = IpAddr::V4(Ipv4Addr::from(filler));
            let mut row = TlsHandshakeFailureEntry::new_episode("filler", 100);
            row.recovered_unix = Some(150);
            ledger.insert(key, row);
        }
        ledger.insert(ip(10), recovered_entry("DecryptError"));
        // At the cap with recovered rows present: the recovered evidence
        // leaves first — the ACTIVE failure rows keep their dedup and
        // their place on the face.
        assert!(!record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            200
        ));
        assert!(
            ledger.contains_key(&ip(1)),
            "an active row survives a churn shed"
        );
        assert!(
            ledger.values().all(|row| row.recovered_unix.is_none()),
            "the shed removed exactly the concluded rows"
        );

        // Every row active: the wholesale reset is the last resort — the
        // next failure warns fresh (one round of dedup lost, the bounded
        // promise kept).
        while ledger.len() < TLS_FAILURE_LEDGER_CAP {
            filler += 1;
            ledger.insert(
                IpAddr::V4(Ipv4Addr::from(filler)),
                TlsHandshakeFailureEntry::new_episode("filler", 100),
            );
        }
        assert!(record_handshake_failure(
            &mut ledger,
            ip(1),
            "DecryptError",
            300
        ));
        assert_eq!(
            ledger.len(),
            1,
            "past the cap with no dead weight the ledger resets wholesale"
        );
        assert_eq!(
            ledger[&ip(1)].total,
            1,
            "a wholesale reset clears the history it held"
        );
    }
}
