//! `HubServer` — slim orchestrator.
//!
//! Only responsible for: assembling configuration, starting TLS, assembling
//! shared state, and the accept loop.
//! All concrete logic lives in submodules:
//! - Authentication and routing: [`crate::hub::service`]
//! - `/register`: [`crate::hub::registration`]
//! - `/stream`: [`crate::hub::routing`]
//! - `/poll`: [`crate::hub::poll`]
//! - `/agents`: [`crate::hub::handlers`]
//! - TLS: [`interflow_core::tls`]
//! - accept: [`crate::hub::accept`]
//! - Auth rate limiting: [`interflow_core::security::rate_limit`]

use crate::config::HubConfig;
use crate::hub::SharedHubConfig;
use crate::hub::state::HubState;
use crate::hub::state::SharedTlsPlane;
use interflow_core::error::{InterflowError, Result};
use interflow_core::security::{
    AuditKind, AuditSink, AuthRateLimiter, ConnTracker, RateLimitScope,
};
use interflow_core::tls::{TenantTrustRoot, TlsPlane};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing::{info, warn};

/// Shutdown drain deadline: upper bound for waiting on connection tasks to
/// close out; on timeout, return forcibly.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds the runtime TLS plane from the config's tenant trust table:
/// loads each tenant CA, builds the merged-root acceptor and the
/// per-tenant derivation set.
///
/// The CRL choice goes through [`crate::hub::crl::choose_tenant_crls`] —
/// the live push lane (`<pack>/state/crls`) outranks the static snapshot
/// when its counter is not below it — and the HANDSHAKE acceptor carries
/// the CRLs whenever every tenant has one (revocation rejected at the
/// handshake itself, the merged-root unknown-status-deny rule permitting).
pub(crate) fn build_runtime_tls_plane(cfg: &HubConfig) -> Result<TlsPlane> {
    let Some(tls) = &cfg.tls else {
        return Err(InterflowError::config(
            "mTLS requires [tls] to be configured (client certificates are verified at the TLS handshake)",
        ));
    };
    let choices = crate::hub::crl::choose_tenant_crls(cfg);
    let mut roots = Vec::with_capacity(cfg.auth.tenants.len());
    let mut chosen_ders = Vec::new();
    for (tenant, choice) in cfg.auth.tenants.iter().zip(&choices) {
        let pem = std::fs::read(&tenant.ca_path).map_err(|e| {
            InterflowError::config(format!(
                "tenant '{}' CA read failed ({})",
                tenant.name, tenant.ca_path
            ))
            .with_source(e)
        })?;
        let mut crls = Vec::new();
        if let Some(crl_pem) = &choice.pem {
            let der = interflow_core::tls::load_crl_from_pem(crl_pem)?;
            chosen_ders.push(der.clone());
            crls.push(der);
        }
        roots.push(TenantTrustRoot::from_pem_with_crls(
            &tenant.name,
            tenant.trusted_gateway,
            &pem,
            &crls,
        )?);
    }
    // All-or-nothing: an acceptor CRL set missing one tenant would deny
    // that tenant's chains as "revocation status unknown".
    let acceptor_crls = if cfg.auth.tenants.len() == chosen_ders.len() {
        chosen_ders
    } else {
        Vec::new()
    };
    interflow_core::tls::build_tls_plane_with_acceptor_crls(
        &tls.cert_path,
        &tls.key_path,
        &roots,
        &acceptor_crls,
        tls.min_version,
    )
}

/// Hub server orchestrator.
pub struct HubServer {
    state: Arc<HubState>,
}

/// The actually-bound hub listener addresses.
///
/// Delivered by [`HubServer::run_until_signalled`]'s readiness signal; `:0`
/// faces materialize here instead of racing a pick-then-bind window. `quic`
/// is `None` when QUIC is disabled, and equals `tcp` in derived dual-stack
/// mode (one shared port).
#[derive(Debug, Clone, Copy)]
pub struct HubReady {
    /// The TCP listener's bound address.
    pub tcp: std::net::SocketAddr,
    /// The QUIC listener's bound address (an explicit `Some(:0)`
    /// `transport.quic.listen_addr` materializes here; written back into
    /// the shared config the same way the TCP address is).
    pub quic: Option<std::net::SocketAddr>,
}

impl HubServer {
    /// Assembles a hub server around an injected audit sink. The mTLS TLS
    /// plane (acceptor + tenant derivation set) is initialized here;
    /// failures return an error immediately rather than being deferred to
    /// accept.
    ///
    /// The sink is a parameter, not a `config.audit` spawn: one process
    /// keeps one ledger (the embedded edge shares its edge sink here), and
    /// a second writer on one path corrupts both chains — see the
    /// single-writer invariant on `interflow_core::security::audit`.
    /// `config.audit` remains pure configuration data, consumed by
    /// composition roots that own the spawn decision (`pack::run_hub`,
    /// `HubHandle::spawn`).
    pub fn new(config: HubConfig, audit: AuditSink) -> Result<Self> {
        // mTLS-only: the TLS plane is built from the tenant trust table.
        // Validation guarantees non-empty tenants + [tls] present; the
        // builder re-checks (the embedded edge constructs configs
        // programmatically, bypassing the pack validator).
        let plane = build_runtime_tls_plane(&config)?;
        Self::with_tls_plane(config, plane, audit)
    }

    /// [`Self::new`] with a prebuilt TLS plane — the embedded edge's entry
    /// point: it mixes in-memory trust roots (tenant CAs from the CLI plus
    /// the stable gateway principal) that have no ca_path files. The audit
    /// sink is likewise the caller's (for the edge, the very sink its
    /// connection denials go to — one process, one ledger).
    pub fn with_tls_plane(config: HubConfig, plane: TlsPlane, audit: AuditSink) -> Result<Self> {
        // The optional Prometheus exporter, wired ONCE at the assembly
        // chokepoint every hub form shares (daemon, GUI, in-process tests).
        // Default off (the manifest's `metrics_listen` opt-in); failures
        // only log inside `init_metrics`, never abort — a metrics face
        // must not take the hub down with it. Re-assembly in one process
        // (boot re-rolls) fails the second install gracefully: the first
        // exporter keeps serving the process-global recorder.
        if config.metrics.enabled {
            let _ = interflow_core::telemetry::init_metrics(
                config.metrics.listen_addr,
                &config.metrics.path,
            );
        }
        let limits = crate::hub::state::HubLimits::from_config(&config);
        let conn_tracker = Arc::new(ConnTracker::new(
            config.security.max_connections_per_ip,
            config.security.max_connections_total,
        ));
        // The connection-level gate stays IP-keyed (handshake-flood
        // duty); the request-level gate below keys by mTLS identity.
        let rate_limiter = AuthRateLimiter::with_max_tracked_clients(
            RateLimitScope::Hub,
            config.auth.rate_limit_per_minute,
            config.auth.max_tracked_clients,
        )
        .map(Arc::new);
        if let Some(limiter) = &rate_limiter {
            info!(
                "Auth rate limiting enabled: {} requests/min/client, tracking at most {} clients",
                config.auth.rate_limit_per_minute,
                limiter.max_tracked_clients()
            );
        }
        let identity_rate_limiter = interflow_core::security::IdentityRateLimiter::new(
            config.auth.identity_rate_limit_per_minute,
        )
        .map(Arc::new);
        if let Some(limiter) = &identity_rate_limiter {
            info!(
                "Identity rate limiting enabled: {} requests/min/identity (Retry-After {}s)",
                limiter.quota(),
                limiter.retry_after_secs()
            );
        }
        let tls_plane: SharedTlsPlane = Arc::new(std::sync::RwLock::new(Arc::new(plane)));
        info!(
            "mTLS enabled: {} tenant trust root(s), client certs required, identity = (tenant, CN)",
            config.auth.tenants.len()
        );
        // The policy publication channel: a bad key fails assembly (never a
        // silently-dead control face).
        let policy_channel = match (
            config.policy.verifier_key_hex.clone(),
            config.policy.state_policy_dir.clone(),
        ) {
            (Some(key_hex), Some(dir)) => {
                let embedded_dir = config
                    .policy
                    .embedded_policy_dir
                    .clone()
                    .unwrap_or_else(|| dir.clone());
                // Fail-loud validity probe: hex decodes and names a real
                // verifying key, or assembly fails.
                interflow_identity::policy::RuntimePolicy::verifying_key_from_hex(&key_hex)
                    .map_err(|e| {
                        InterflowError::config("policy verifying key is malformed".to_string())
                            .with_source(e)
                    })?;
                let channel = Arc::new(crate::hub::state::PolicyChannel {
                    verifier_key_hex: key_hex,
                    realm_dir: dir.clone(),
                    realm_embedded_dir: embedded_dir.clone(),
                    slice_dir: dir.join("workspaces"),
                    slice_embedded_dir: embedded_dir.join("workspaces"),
                    floors: std::sync::Mutex::new(std::collections::BTreeMap::from([(
                        String::new(),
                        config.policy.generation,
                    )])),
                    cached: std::sync::RwLock::new(std::collections::BTreeMap::new()),
                });
                // Persisted and embedded slices are serving facts: raise
                // their floors so a later publication can never roll a
                // tenant back below what this hub already holds.
                crate::hub::policy::seed_policy_floors(&channel);
                Some(channel)
            }
            _ => None,
        };
        // The CRL publication channel (`PUT /crls`): present exactly on
        // pack-built hubs — the live lane persists under the pack's state
        // dir and the counter floor seeds from the CRLs the plane would
        // load (live lane AND embedded snapshot both count, so a push can
        // never sneak below the render baseline).
        let crl_channel = config.policy.pack_dir.as_deref().map(|pack_dir| {
            let mut floors: std::collections::BTreeMap<String, u64> =
                std::collections::BTreeMap::new();
            let mut current: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            for choice in crate::hub::crl::choose_tenant_crls(&config) {
                if let Some(number) = choice.number {
                    floors
                        .entry(choice.stem.clone())
                        .and_modify(|e| *e = (*e).max(number))
                        .or_insert(number);
                }
                if let Some(pem) = choice.pem {
                    current.insert(choice.stem, pem);
                }
            }
            let channel = crate::hub::crl::CrlChannel {
                dir: pack_dir.join("state").join("crls"),
                floors: std::sync::Mutex::new(floors),
                current: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                revoked: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                last_reload_unix: std::sync::atomic::AtomicU64::new(0),
            };
            channel.swap_current(current);
            Arc::new(channel)
        });
        // The proposal queue rides the policy channel's presence (its
        // funnel validates against the serving policy) and its state dir
        // (`<pack>/state/proposals.json`, beside `state/policy`).
        //
        // A corrupt queue file is neither fatal nor silent: the data plane
        // keeps serving (a 72h-TTL approval queue must not take every
        // tenant's connectivity down), the corrupt file is quarantined
        // beside the queue, one audit event records exactly what was lost,
        // and the face restarts empty — requesters resubmit. Only when the
        // quarantine move itself fails does the face stay down: persisting
        // over the corrupt file would destroy the evidence.
        let proposals = match policy_channel.as_ref() {
            None => None,
            Some(channel) => {
                let path = channel
                    .realm_dir
                    .parent()
                    .map(|state_dir| state_dir.join("proposals.json"));
                match crate::hub::proposals::ProposalStore::load(path.clone()) {
                    Ok(store) => Some(store),
                    Err(e) => {
                        let path_text = path
                            .as_ref()
                            .map_or_else(|| "-".to_owned(), |p| p.display().to_string());
                        let quarantined_as = path
                            .as_deref()
                            .and_then(crate::hub::proposals::quarantine_corrupt_queue);
                        warn!(
                            "proposal queue at {path_text} failed to load: {e}; quarantined as {}",
                            quarantined_as.as_ref().map_or_else(
                                || "NOTHING (move failed; proposals face stays down)".to_owned(),
                                |p| p.display().to_string()
                            )
                        );
                        audit.record(
                            AuditKind::ProposalQueueQuarantined {
                                path: path_text,
                                quarantined_as: quarantined_as
                                    .as_ref()
                                    .map(|p| p.display().to_string()),
                                error: e.to_string(),
                            },
                            None,
                            None,
                        );
                        if quarantined_as.is_some() {
                            // The corrupt file is out of the way — an empty
                            // queue with a live persistence path.
                            crate::hub::proposals::ProposalStore::load(path).ok()
                        } else {
                            None
                        }
                    }
                }
            }
        };
        let proposals = proposals.map(Arc::new);
        // The maintenance ledger rides the same state dir as the proposal
        // queue (`<pack>/state/`); `None` on non-pack hubs (in-memory only).
        let state_dir = policy_channel
            .as_ref()
            .and_then(|channel| channel.realm_dir.parent())
            .map(std::path::PathBuf::from);
        // The floor version clock: one counter shared by every ledger that
        // feeds the floor read model (`GET /policy/floor/version` holds on
        // it — see `hub::floor_clock`).
        let floor_clock = crate::hub::floor_clock::FloorClock::new();
        // Startup-fixed config faces derive ONCE here (§3.8): the
        // per-connection accept path reuses the compiled policy.
        let proxy_policy = Arc::new(interflow_core::security::ProxyProtocolPolicy::from_config(
            &config.server.proxy_protocol,
        )?);
        let config: SharedHubConfig = Arc::new(RwLock::new(config));
        let state = Arc::new(HubState {
            agents: Arc::new(RwLock::new(HashMap::new())),
            route_leases: Arc::new(RwLock::new(HashMap::new())),
            config,
            active_streams: Arc::new(crate::hub::state::ShardedStreams::new()),
            data_tx: Arc::new(std::sync::RwLock::new(HashMap::new())),
            tls_plane,
            limits,
            rate_limiter,
            identity_rate_limiter,
            stream_counts: Arc::new(std::sync::Mutex::new(HashMap::new())),
            audit,
            policy_channel,
            crl_channel,
            policy_pull_ledger: Arc::new(std::sync::Mutex::new(HashMap::new())),
            policy_watermarks: Arc::new(crate::hub::policy_watermarks::PolicyWatermarks::new(
                floor_clock.clone(),
            )),
            crl_liveness: Arc::new(crate::hub::crl_liveness::CrlLiveness::new(
                floor_clock.clone(),
            )),
            watchdog: Arc::new(crate::hub::watchdog::WatchdogRegistry::new(
                floor_clock.clone(),
            )),
            node_status: Arc::new(crate::hub::node_status::NodeStatus::new(
                floor_clock.clone(),
            )),
            credential_watermarks: Arc::new(
                crate::hub::credential_watermarks::CredentialWatermarks::new(floor_clock.clone()),
            ),
            evicted_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            started_unix: interflow_identity::expiry::now_unix(),
            proposals,
            stale_watermark_ledger: Arc::new(std::sync::Mutex::new(HashMap::new())),
            expiry_ledger: Arc::new(std::sync::Mutex::new(HashMap::new())),
            stream_intents: Arc::new(crate::hub::stream_intents::StreamIntents::new(
                floor_clock.clone(),
            )),
            maintenance: crate::hub::maintenance::MaintenanceLedger::load(
                state_dir.as_deref(),
                floor_clock.clone(),
            ),
            floor_clock,
            target_recovery: Arc::new(std::sync::RwLock::new(None)),
            route_breaker_face: std::sync::Arc::new(std::sync::RwLock::new(None)),
            proxy_policy,
            conn_tracker,
            tls_handshake_failures: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            tasks: tokio_util::task::TaskTracker::new(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });

        Ok(Self { state })
    }

    /// Runs until the server dies (error or task end) — the embedding entry
    /// point (e.g. the expose edge), where hub death is a whole-process
    /// failure and no graceful shutdown exists. Equivalent to
    /// [`Self::run_until`] with a token that never fires.
    pub async fn run(self) -> Result<()> {
        self.run_until(tokio_util::sync::CancellationToken::new())
            .await
    }

    /// Runs until `shutdown` fires or an error occurs; completes a graceful
    /// drain before returning.
    ///
    /// Drain order: stop TCP accept → close the QUIC endpoint (CONNECTION_CLOSE
    /// delivered to all agents) → GOAWAY on h2 connections → wait for the task
    /// group to close out (deadline [`DRAIN_TIMEOUT`]; on timeout return
    /// forcibly, connections still open are closed by process exit / runtime
    /// drop) → flush the audit log.
    pub async fn run_until(self, shutdown: tokio_util::sync::CancellationToken) -> Result<()> {
        self.run_until_inner(shutdown, None).await
    }

    /// A handle for fronting listeners that dispatch already-handshaken
    /// connections into this hub (the ingress's public-port SNI
    /// multiplexing). Cheap to clone; shares the hub's state and lifecycle.
    pub fn dispatch_handle(&self) -> HubDispatchHandle {
        HubDispatchHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// The shared state aggregate (registry, config, TLS plane, the
    /// publication channels) — for embedders wiring reload hooks: the Arc
    /// fields a run future's rebuilt state carries are the same Arcs, so
    /// a hook captured before the run acts on the live hub.
    pub fn state_handle(&self) -> std::sync::Arc<HubState> {
        Arc::clone(&self.state)
    }

    /// [`Self::run_until`] with an external readiness signal: `ready` fires
    /// with the actually-bound listener address once the TCP listener is
    /// bound and the QUIC listener is up, just before the accept loop starts.
    /// Callers that need "accepting by the time this returns" (embedding,
    /// test harnesses) get an exact signal instead of probing the port — and
    /// a `:0` (kernel-assigned) listen address materializes here, which lets
    /// parallel tests own ports without any pick-then-bind race window.
    pub async fn run_until_signalled(
        self,
        shutdown: tokio_util::sync::CancellationToken,
        ready: tokio::sync::oneshot::Sender<HubReady>,
    ) -> Result<()> {
        self.run_until_inner(shutdown, Some(ready)).await
    }

    async fn run_until_inner(
        self,
        shutdown: tokio_util::sync::CancellationToken,
        ready: Option<tokio::sync::oneshot::Sender<HubReady>>,
    ) -> Result<()> {
        let (listen_addr, node) = {
            let config = self.state.config.read().await;
            (
                config.server.listen_addr,
                config
                    .server
                    .node_name
                    .clone()
                    .unwrap_or_else(|| "hub".to_string()),
            )
        };
        let listener = TcpListener::bind(&listen_addr).await?;
        let bound_addr = listener.local_addr()?;
        // A `:0` listen address (kernel-assigned port) materializes here:
        // write the concrete endpoint back so the QUIC dual-stack listener
        // (which shares the port) and later config readers see the real
        // address, not the placeholder.
        if listen_addr.port() == 0 {
            self.state.config.write().await.server.listen_addr = bound_addr;
        }
        info!(node = %node, "Hub server listening on: {listen_addr}");

        // Background task group: QUIC listener / per-connection tasks
        // all attach to the tracker; drain waits for all of them.
        //
        // INVARIANT — every background task that holds an `Arc<HubState>`
        // (directly or through a `HubService` clone) MUST spawn through
        // this tracker and exit on `shutdown` being cancelled: the audit
        // sink's ledger claim releases only when the LAST HubState handle
        // drops, so any detached holder keeps the path claimed after
        // shutdown_graceful returns and the next in-process spawn panics
        // (GUI rotate/update of a live, session-serving hub — backlog
        // 2026-10-14-hub-inprocess-respawn-trips-audit-claim). Tasks that
        // hold no engine state (e.g. relay_stream_writer, which owns only
        // quinn streams) may stay detached — they die with the connection.
        let tasks = tokio_util::task::TaskTracker::new();
        // Adopt this run's shutdown token + task group into the shared state:
        // connection tasks, the QUIC listener, and the drain all select on
        // the SAME token (the constructor's placeholder is per-run replaced).
        let state = Arc::new(HubState {
            tasks: tasks.clone(),
            shutdown: shutdown.clone(),
            ..(*self.state).clone()
        });

        // Global heartbeat supervision loop: a single managed task serves all
        // agents (liveness checks + Ping dispatch), eliminating per-agent
        // stray heartbeat tasks (2026-09-13 root fix for data-plane stalls,
        // mechanism B).
        crate::hub::heartbeat::spawn_heartbeat_supervisor(
            state.clone(),
            &state.tasks,
            state.shutdown.clone(),
        );

        // The policy-face recency sweeper: turns a leg's fresh→silent
        // crossing into a floor-clock bump so the push contract carries the
        // ABSENCE of pulls (a dead watcher writes nothing — this sweeper is
        // the only structural path for that transition to reach floor
        // watchers). Same managed-task discipline as the heartbeat above.
        crate::hub::policy_watermarks::spawn_policy_watermark_sweeper(
            state.clone(),
            &state.tasks,
            state.shutdown.clone(),
        );

        // The CRL-liveness recency sweeper: same shape, one face over — a
        // frozen renewal level (a hung poll loop whose reporter keeps
        // shipping the same confirmation instant) crosses the silent
        // threshold HERE and only here, because the hung side itself
        // writes nothing that changes.
        crate::hub::crl_liveness::spawn_crl_liveness_sweeper(
            state.clone(),
            &state.tasks,
            state.shutdown.clone(),
        );

        // The resident-task watchdog's silence sweeper: same shape, one
        // face over — a wedged task (registered at spawn, ticks frozen)
        // crosses its own interval-multiple threshold HERE, because the
        // wedged task itself writes nothing that changes.
        crate::hub::watchdog::spawn_watchdog_sweeper(
            state.clone(),
            &state.tasks,
            state.shutdown.clone(),
        );

        // The signed-policy ACL hot-swap watcher: intrinsic to a pack-built
        // hub (the config's policy plane names the pack) — every runner of
        // this future (the binary, the GUI handle, each e2e) gets it by
        // construction; no embedder wiring exists to forget
        let policy_pack_dir = state.config.read().await.policy.pack_dir.clone();
        if let Some(pack_dir) = policy_pack_dir {
            crate::pack::spawn_hub_policy_reload(
                &pack_dir,
                Arc::clone(&state.config),
                Arc::clone(&state.watchdog),
                &state.shutdown,
                &state.tasks,
            );
        }

        // QUIC dual-stack listener (when enabled; failures propagate
        // immediately — configuration errors must not silently degrade)
        let quic_addr = crate::hub::quic::spawn_quic_listener(state.clone()).await?;

        // Both listeners are up (TCP bound above, QUIC spawned just before):
        // anyone waiting on the readiness signal may connect now. A dropped
        // receiver just means nobody is waiting.
        if let Some(ready) = ready {
            let _ = ready.send(HubReady {
                tcp: bound_addr,
                quic: quic_addr,
            });
        }

        loop {
            let (stream, addr) = tokio::select! {
                () = shutdown.cancelled() => break,
                res = listener.accept() => res?,
            };
            // TCP_NODELAY: disable Nagle to reduce small-packet latency
            // (significant for HTTP/2 multiplexing). Per-IP rate limiting
            // and connection caps run inside the connection task, after the
            // PROXY-protocol negotiation keys them on the real client IP.
            let _ = stream.set_nodelay(true);
            let conn_state = state.clone();
            state.tasks.spawn(async move {
                if let Err(e) =
                    crate::hub::accept::handle_connection(conn_state, stream, addr).await
                {
                    tracing::error!("Connection handling failed: {}", e);
                }
            });
        }

        // ---- Graceful drain ----
        info!(
            node = %node,
            "Hub shutting down: no longer accepting connections, draining (limit {DRAIN_TIMEOUT:?})"
        );
        tasks.close();
        if tokio::time::timeout(DRAIN_TIMEOUT, tasks.wait())
            .await
            .is_err()
        {
            warn!(
                node = %node,
                "Hub drain timed out ({} connections not closed out), returning forcibly",
                state.conn_tracker.total()
            );
        }
        state.audit.flush().await;
        info!(node = %node, "Hub has shut down");
        Ok(())
    }
}

/// Serves connections a fronting listener already handshook with the hub
/// plane's own configuration.
///
/// The ingress's public 443 dispatches control-plane SNIs here.
/// Admission (rate limit, connection caps)
/// was already held by the dispatching listener; identity, tenant derivation
/// and the h2 service are exactly the TCP accept loop's.
#[derive(Clone)]
pub struct HubDispatchHandle {
    state: Arc<HubState>,
}

impl HubDispatchHandle {
    /// Serves one dispatched mTLS connection until it closes.
    pub async fn serve_tls<S>(
        &self,
        stream: tokio_rustls::server::TlsStream<S>,
        peer: std::net::SocketAddr,
    ) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        crate::hub::accept::serve_established(Arc::clone(&self.state), stream, peer, peer.ip())
            .await
    }
}
