use crate::agent::control::ControlServer;
use crate::agent::egress::EgressHandler;
use crate::agent::handle::{AgentHandle, AgentState, EventSink, backoff_duration};
use crate::agent::ingress::IngressHandler;
use crate::agent::ingress_addrs::IngressAddrs;
use crate::agent::ingress_listeners::IngressListeners;
use crate::agent::rules::RuleStore;
use crate::config::{AgentConfig, TransportKind};
use http::Uri;
use http_body_util::BodyExt;
use hyper::Request;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use interflow_core::error::{InterflowError, Result};
use interflow_core::fault::FaultPoint;
use interflow_core::tls::client::build_client_config;
use interflow_core::tls::extract_cn_from_pem_file;
use interflow_core::tunnel::negotiation::RegisterResponse;
use interflow_core::tunnel::quic::QuicEndpointParams;
use interflow_core::tunnel::session_tasks::{
    SessionExitGuard, SessionTasks, TaskExit, TaskExitReason,
};
use interflow_core::tunnel::transport::{SteadyStateLiveness, unix_millis_now};
use interflow_core::tunnel::{
    AgentTunnel, DEFAULT_REQUEST_ESTABLISH_TIMEOUT, H2Liveness, H2RequestBody, SessionSlot,
    empty_request_body,
};
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Duration, sleep};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

// The session wind-down trio is single-sourced in core
// `config::params::ShutdownBudget` (bounded by construction: wind-down may
// never wait on a wedged task forever); the local aliases keep the call
// sites reading naturally.
use interflow_core::config::params::ShutdownBudget;
use interflow_core::config::params::transport::{
    DEFAULT_H2_CONNECTION_WINDOW, DEFAULT_H2_STREAM_WINDOW,
};
const SESSION_SHUTDOWN_TIMEOUT: Duration = ShutdownBudget::DEFAULT.session_shutdown;

/// Bounded close-out grace for all child tasks (forwarders/pumps/listeners/
/// control) during session teardown.
///
/// After token cancellation child tasks should exit within milliseconds; the
/// grace only absorbs in-flight I/O wind-down (e.g. a final bounded frame
/// write). Exceeding it indicates a structural defect (a task ignoring the
/// token), counted + a loud warning.
const SESSION_DRAIN_GRACE: Duration = ShutdownBudget::DEFAULT.session_drain_grace;

/// Final bounded join grace for session child-task handles after the drain
/// grace has already warned: a task that still has not exited here is
/// ignoring the cancellation token — abort instead of waiting forever, so
/// `run_session` always returns and the supervisor always reaches its next
/// reconnect iteration (mechanism A of
/// (internal design notes)).
const HANDLER_JOIN_GRACE: Duration = ShutdownBudget::DEFAULT.handler_join;

/// The agent client.
#[derive(Clone)]
pub struct AgentClient {
    config: AgentConfig,
    /// Cross-session rule truth: control-API adds/removes flow through this;
    /// after a tunnel reconnect the handlers take rules from here rather
    /// than the startup snapshot. A signed-policy reload replaces the whole
    /// table (origin `Policy`) — the signed policy is the durable truth,
    /// runtime additions live exactly as long as the process.
    rule_store: Arc<RuleStore>,
    /// Live egress allowlist (watch): every session's egress handler
    /// subscribes, so a policy reload widens/narrows the offer on the next
    /// Open without a session rebuild.
    security_tx: tokio::sync::watch::Sender<crate::config::SecurityConfig>,
    /// Senders into the CURRENT session's rule command channels (always
    /// created, not only when the control API is enabled — they carry the
    /// Add/Remove/List surface). Re-installed by every session rebuild;
    /// `None` between sessions (rule changes then only update the store,
    /// and the next session's handlers reconcile from it — the store's
    /// change notification, not a message, drives convergence).
    session_commands: Arc<tokio::sync::RwLock<Option<SessionRuleSenders>>>,
    /// Egress flood-line runtime (agent-scoped): concurrency counters and
    /// rate buckets are shared across sessions and not reset on session
    /// rebuild — residual flows from the previous session keep consuming
    /// quota, so the limit never goes blind.
    egress_runtime: Arc<crate::agent::egress::EgressRuntime>,
    /// Mandatory inner-TLS runtime (agent-scoped, startup-only assembly).
    e2e_runtime: Arc<crate::agent::e2e::E2eRuntime>,
    /// Turns on once a session has bound every configured ingress listener
    /// (the agent's local-serving face — the readiness `node install` and
    /// `Type=notify` units gate on). Carried on the client so every session
    /// rebuild can fire it idempotently.
    ingress_ready: tokio::sync::watch::Sender<bool>,
    /// Actually-bound ingress listener addresses, shared across sessions so
    /// a `:0` listen port pins across session rebuilds and stays observable
    /// from the [`AgentHandle`](crate::agent::AgentHandle).
    ingress_addrs: std::sync::Arc<IngressAddrs>,
    /// Ingress listener health face (actually-bound addresses + bind
    /// errors), shared across sessions and observable from the
    /// [`AgentHandle`](crate::agent::AgentHandle) — the actual-state
    /// counterpart of the rule store, so "the listener is gone" is a
    /// queryable state, not archaeology.
    ingress_listeners: std::sync::Arc<IngressListeners>,
    /// Stream pause-intent truth (planned unavailability), shared across
    /// sessions and observable from the
    /// [`AgentHandle`](crate::agent::AgentHandle). Loaded at construction —
    /// BEFORE any session's first reconcile — so a restarted agent never
    /// re-grabs a port the operator paused (that quiet re-grab was the
    /// whole reason the intent must persist).
    paused_streams: std::sync::Arc<crate::agent::paused_streams::PausedStreams>,
    /// The renewal loop's CRL-poll liveness face, when this node runs one
    /// beside the engine (the assembly's choice — the pack/CLI/GUI paths
    /// hand the SAME `Arc` to the scheduler spawn, so the face reads the
    /// loop that actually polls). `None` = no reporter: in-memory test
    /// assemblies and offline-identity nodes (nothing polls, so nothing
    /// reports — a hub-side silent reading must always mean a hung
    /// poller, never "offline by design").
    renewal_face: Option<std::sync::Arc<interflow_renewal::CrlPollFace>>,
    /// The engine's per-rule byte-activity ledger (the fossil face's
    /// node-side half): armed by the ingress handlers, touched by the
    /// pumps beside their idle-deadline resets, shipped by the
    /// engine-intrinsic node-status reporter.
    stream_activity: std::sync::Arc<crate::agent::stream_activity::StreamActivity>,
    /// The engine's connection-quality windows (reconnect instants +
    /// liveness RTT samples) — the connection-quality face's node-side
    /// half, shipped on the same report.
    connection_rings: std::sync::Arc<crate::agent::connection_quality::ConnectionRings>,
    /// Hub-plane TLS client configs, keyed by (pin, CA, cert, key, ALPN):
    /// the TLS file paths are startup-fixed, so every reconnect reuses the
    /// assembled `Arc` instead of re-reading the PEMs and the system trust
    /// store. The first build runs on the blocking pool (native-certs
    /// loading touches disk). Bounded by the distinct ALPN × TLS-shape
    /// combinations the config can produce (in practice ≤ 2).
    hub_client_configs: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<String, Arc<rustls::ClientConfig>>>,
    >,
}

/// The current session's rule command channels (ingress listeners + egress
/// snapshot reconciliation). Held for the session's lifetime — dropping
/// them at teardown closes the channel, the handler loop's exit signal.
/// The fields are never READ: with the control API enabled the
/// ControlServer holds its own clones, and with it disabled this struct is
/// the only thing keeping the channels open.
#[expect(dead_code)] // kept alive for Drop timing, not read
#[derive(Clone)]
struct SessionRuleSenders {
    ingress: mpsc::Sender<crate::agent::control::IngressCommand>,
    egress: mpsc::Sender<crate::agent::control::EgressCommand>,
}

/// How one session ended (the supervisor decides reconnect or exit from this).
enum SessionOutcome {
    /// User-initiated shutdown; the supervisor should exit the loop.
    Shutdown,
    /// The session ended unexpectedly; it should reconnect.
    Ended(String),
}

/// One established hub session (h2): the product of connection + registration
/// completing.
pub struct HubConnection {
    /// This agent's id (from config; registration has confirmed it).
    pub agent_id: String,
    /// The hub URL.
    pub hub_url: String,
    /// h2 request sender (used to construct [`AgentTunnel`]).
    pub send_request: SendRequest<H2RequestBody>,
    /// Connection keep-alive task handle (its exit means the h2 connection
    /// is dead).
    pub conn_handle: tokio::task::JoinHandle<()>,
    /// The hub's capability declaration (the source for deriving the poll
    /// watchdog + task-stall cadence).
    pub negotiated: RegisterResponse,
}

impl HubConnection {
    /// h2 session liveness parameters derived from negotiation (without the
    /// agent-side config override); the [`AgentClient::start`] path layers
    /// the `poll_idle_timeout_secs` config override on top of it.
    fn h2_liveness(&self) -> H2Liveness {
        H2Liveness {
            incoming_streams_budget: 0, // caller-layered (config max_incoming_streams)
            poll_watchdog: self.negotiated.poll_watchdog(),
            establish_timeout: DEFAULT_REQUEST_ESTABLISH_TIMEOUT,
            // Never tolerate a wedged critical task longer than the hub's
            // own aging window (no extra margin: a local task's heartbeat
            // has none of the network jitter the poll watchdog's margin
            // covers).
            task_stall_timeout: self.negotiated.task_stall_timeout(),
        }
    }
}

impl AgentClient {
    /// Build from the engine configuration (rules held in memory across
    /// reconnects; control-API additions live exactly as long as the
    /// process — the durable source is the signed pack policy).
    ///
    /// Every production entry (mesh pack bootstrap, expose CLI, GUI, expose
    /// edge) passes through here, so the identity pre-validation below
    /// cannot be bypassed.
    pub fn new(config: AgentConfig) -> Result<Self> {
        Self::with_renewal_face(config, None)
    }

    /// [`AgentClient::new`] with the renewal loop's CRL-poll liveness face
    /// attached: the assembly creates the face once, hands it to BOTH this
    /// constructor (whose start spawns the reporter task) and the renewal
    /// scheduler spawn — one `Arc`, one truth. `None` keeps the reporter
    /// off entirely (the default every non-pack caller already has).
    pub fn with_renewal_face(
        config: AgentConfig,
        face: Option<std::sync::Arc<interflow_renewal::CrlPollFace>>,
    ) -> Result<Self> {
        Self::validate_identity_binding(&config)?;
        let rule_store = RuleStore::from_config(&config);
        let egress_runtime = Arc::new(crate::agent::egress::EgressRuntime::from_config(&config));
        // E2e (inner TLS) material: startup-only assembly — a bad anchor
        // set fails the agent here instead of per-stream at runtime.
        let e2e_runtime = crate::agent::e2e::E2eRuntime::from_config(&config)?;
        // Pause-intent truth: restored from the pack's `state/` channel
        // (when there is one) at construction, before any listener exists.
        let paused_streams = crate::agent::paused_streams::PausedStreams::load(
            config
                .policy
                .as_ref()
                .map(|plane| plane.pack_dir.join("state"))
                .as_deref(),
            config.agent.effective_log_name(),
        );
        Ok(Self {
            security_tx: tokio::sync::watch::channel(config.security.clone()).0,
            session_commands: Arc::new(tokio::sync::RwLock::new(None)),
            config,
            rule_store,
            egress_runtime,
            e2e_runtime,
            ingress_ready: tokio::sync::watch::channel(false).0,
            ingress_addrs: std::sync::Arc::new(IngressAddrs::new()),
            ingress_listeners: std::sync::Arc::new(IngressListeners::new()),
            stream_activity: std::sync::Arc::new(
                crate::agent::stream_activity::StreamActivity::new(),
            ),
            hub_client_configs: std::sync::Arc::default(),
            connection_rings: std::sync::Arc::new(
                crate::agent::connection_quality::ConnectionRings::new(),
            ),
            paused_streams,
            renewal_face: face,
        })
    }

    /// Applies a verified signed-policy reload atomically: the live egress
    /// allowlist and the cross-session rule store move to the new face.
    /// The handlers reconcile from the store level-triggered (its change
    /// notification wakes them; a periodic tick retries and heals), so
    /// there is no snapshot to push and no best-effort send whose loss
    /// could silently split desired from actual state. Established
    /// streams are never torn down; a narrower allowlist rejects new flows
    /// and lets old ones drain.
    ///
    /// The caller has already verified the policy's signature and
    /// generation; this method only moves the derived rules in.
    pub async fn apply_policy(
        &self,
        ingress: Vec<crate::config::IngressRule>,
        egress: Vec<crate::config::EgressRule>,
        allowed_targets: Vec<String>,
    ) {
        // Allowlist first: narrowing takes effect on the very next Open.
        self.security_tx.send_modify(|security| {
            security.allowed_targets = allowed_targets;
        });
        self.rule_store.replace_ingress(ingress).await;
        self.rule_store.replace_egress(egress).await;
        metrics::counter!("interflow_agent_config_reload_total").increment(1);
    }

    /// Startup pre-validation of the identity binding (design
    /// `multi-tenant-mtls-only` §3.2): `agent.id` must equal the client
    /// certificate's CN — exactly what the hub enforces at registration
    /// (403 Identity mismatch), on every stream bind, and in the QUIC
    /// hello. Failing it here turns "everything looks right but the hub
    /// rejects me" into an immediate local error, before any supervisor
    /// task or TLS handshake exists.
    ///
    /// Only runs when a client certificate is configured: certificate-less
    /// constructions (plain-http dev/test setups) keep their meaning —
    /// *requiring* the certificate is the config loader's policy, not the
    /// client's.
    fn validate_identity_binding(config: &AgentConfig) -> Result<()> {
        let Some(cert_path) = config
            .tls
            .as_ref()
            .filter(|tls| tls.enabled)
            .and_then(|tls| tls.client_cert_path.as_deref())
        else {
            return Ok(());
        };
        let cn = extract_cn_from_pem_file(cert_path)?.ok_or_else(|| {
            InterflowError::config(format!("client certificate has no CN: {cert_path}"))
        })?;
        if cn != config.agent.id {
            return Err(InterflowError::config(format!(
                "agent ID must equal the certificate CN ({cn})"
            )));
        }
        Ok(())
    }

    /// Start the agent supervisor, returning the handle immediately.
    ///
    /// State is broadcast via `watch`, process events stream out via mpsc;
    /// stop with [`AgentHandle::shutdown_graceful`] (cooperative, waits for
    /// all child tasks to exit).
    ///
    /// # Panics
    ///
    /// Must be called from within a Tokio runtime context (it spawns the
    /// supervisor); like `tokio::spawn`, it panics otherwise. Callers on
    /// threads without an ambient runtime must enter one first (e.g.
    /// `Handle::enter`).
    pub fn start(self) -> AgentHandle {
        let shutdown = CancellationToken::new();
        let tracker = TaskTracker::new();
        let slot = SessionSlot::new();
        let (state_tx, state_rx) = tokio::sync::watch::channel(AgentState::Connecting);
        let (event_tx, event_rx) = mpsc::channel(64);
        let established = Arc::new(AtomicU64::new(0));

        // The intrinsic policy plane: config-derived, not embedder wiring —
        // a pack-built config runs the signed-policy watcher, an in-memory
        // one runs none, and no surface can forget the spawn
        // Extracted before `self` moves into the supervisor.
        let policy_plane = self.config.policy.clone();
        let policy_service_addresses = self.config.service_addresses.clone();
        let policy_transport = self.config.agent.transport;
        let policy_log_name = self.config.agent.effective_log_name().to_string();
        let policy_client = self.clone();
        let policy_state_rx = state_rx.clone();
        let policy_shutdown = shutdown.clone();
        let policy_tracker = tracker.clone();
        let peer_agent_id = self.config.agent.id.clone();
        let peer_log_name = self.config.agent.effective_log_name().to_string();
        let peer_state_rx = state_rx.clone();
        let peer_shutdown = shutdown.clone();
        let peer_tracker = tracker.clone();

        // The intrinsic stream-intent plane: like the peer plane, it needs
        // no pack — every mesh agent reports its pause set and applies
        // operator ops (no embedder wiring to forget).
        let intent_log_name = self.config.agent.effective_log_name().to_string();
        let intent_state_rx = state_rx.clone();
        let intent_shutdown = shutdown.clone();
        let intent_tracker = tracker.clone();
        let intent_paused = std::sync::Arc::clone(&self.paused_streams);
        crate::agent::intent_watch::spawn(
            intent_log_name,
            slot.tunnel(),
            intent_state_rx,
            intent_paused,
            &intent_shutdown,
            &intent_tracker,
        );

        // The engine-intrinsic node-status reporter: every mesh agent
        // ships its stream-activity levels (the fossil face) — like the
        // intent plane, no embedder wiring exists to forget.
        crate::agent::node_status_report::spawn(
            self.config.agent.effective_log_name().to_string(),
            slot.tunnel(),
            state_rx.clone(),
            std::sync::Arc::clone(&self.stream_activity),
            std::sync::Arc::clone(&self.connection_rings),
            &shutdown,
            &tracker,
        );

        // The CRL-poll liveness reporter: spawned only when the assembly
        // attached a renewal face (a node that runs the poll loop beside
        // the engine). Same tracker/token discipline; reads the face's
        // atomics at send time, so its own health only affects sampling,
        // never the level.
        if let Some(renewal_face) = self.renewal_face.clone() {
            crate::agent::crl_liveness_report::spawn(
                self.config.agent.effective_log_name().to_string(),
                slot.tunnel(),
                state_rx.clone(),
                renewal_face,
                &shutdown,
                &tracker,
            );
        }

        // The intrinsic breaker-recovery prober (2026-10-18 active
        // recovery): every mesh agent with a breaker table gets it — the
        // task is inert without one (disabled breaker or disabled prober ⇒
        // no spawn), and no embedder wiring exists to forget. Same
        // tracker/token discipline as the planes above; ends with
        // `shutdown_graceful`.
        if self.config.egress_recovery_probe_enabled {
            crate::agent::breaker_probe::spawn(
                self.config.agent.effective_log_name().to_string(),
                &self.egress_runtime,
                slot.tunnel(),
                std::sync::Arc::clone(&self.rule_store),
                crate::agent::breaker_probe::ProbePolicy {
                    loopback_interval: std::time::Duration::from_secs(
                        self.config.egress_recovery_probe_loopback_interval_secs,
                    ),
                    remote_interval: std::time::Duration::from_secs(
                        self.config.egress_recovery_probe_remote_interval_secs,
                    ),
                    connect_timeout: std::time::Duration::from_secs(
                        self.config.egress_recovery_probe_connect_timeout_secs,
                    ),
                },
                &shutdown,
                &tracker,
            );
        }
        // The handle's pause face (command + read) — extracted before
        // `self` moves into the supervisor, like the faces above.
        let handle_paused = std::sync::Arc::clone(&self.paused_streams);
        let handle_renewal_face = self.renewal_face.clone();
        // The breaker open-set face (present exactly when the egress
        // breaker table exists) — extracted before `self` moves into the
        // supervisor, like the faces above.
        let handle_breaker_state = self.egress_runtime.breaker_face().cloned();

        let sink = EventSink {
            state_tx,
            event_tx,
            established: Arc::clone(&established),
            connection_rings: std::sync::Arc::clone(&self.connection_rings),
        };

        let ingress_ready_rx = self.ingress_ready.subscribe();
        let ingress_addrs = std::sync::Arc::clone(&self.ingress_addrs);
        let ingress_listeners = std::sync::Arc::clone(&self.ingress_listeners);
        let join = {
            let shutdown = shutdown.clone();
            let tracker = tracker.clone();
            let slot_for_supervisor = slot.clone();
            tokio::spawn(async move {
                self.supervise(sink, shutdown, tracker, slot_for_supervisor)
                    .await
            })
        };

        let policy_state = policy_plane.map(|plane| {
            crate::agent::policy_watch::spawn(
                plane.pack_dir,
                policy_client,
                slot.tunnel(),
                policy_state_rx,
                &policy_shutdown,
                &policy_tracker,
                policy_transport,
                policy_log_name,
                policy_service_addresses,
            )
        });

        // The intrinsic peer plane: the hub agents control plane needs no
        // pack, so every mesh agent gets the watcher — same tunnel slot,
        // same lifecycle, no embedder wiring to forget (the 2026-10-07
        // lesson applied from day one). Inputs extracted before `self`
        // moves into the supervisor, like the policy plane above.
        let (peer_state, proposal_state) = crate::agent::peer_watch::spawn(
            peer_agent_id,
            peer_log_name,
            slot.tunnel(),
            peer_state_rx,
            &peer_shutdown,
            &peer_tracker,
        );

        AgentHandle::new(
            state_rx,
            event_rx,
            shutdown,
            tracker,
            slot,
            join,
            established,
            ingress_ready_rx,
            ingress_addrs,
            ingress_listeners,
            handle_paused,
            policy_state,
            peer_state,
            proposal_state,
            handle_renewal_face,
            handle_breaker_state,
        )
    }

    /// Supervisor: state machine + reconnect loop (exponential backoff +
    /// jitter, capped at 30s). Backoff counts *consecutive* failures: a
    /// session that was established resets the counter, so only a
    /// never-connecting stretch ramps toward the cap.
    async fn supervise(
        self,
        sink: EventSink,
        shutdown: CancellationToken,
        tracker: TaskTracker,
        slot: SessionSlot,
    ) -> Result<()> {
        // Node name for log attribution: embedders hosting several agents in
        // one process (the GUI) key captured events on this field. Defaults
        // to the agent id (the pack's node name); embedders may override
        // with a per-slot unique `log_name`.
        let node = self.config.agent.effective_log_name().to_string();
        info!(node = %node, "Agent starting (auto-reconnect mode)");
        let mut attempt: u32 = 0;
        let mut failed = false;

        loop {
            sink.set_state(AgentState::Connecting);
            // Per-iteration visibility: with only the in-establishment
            // "Connecting to hub" log, a supervisor wedged between
            // iterations would leave zero log traces (the exact silence of
            // the 2026-09-16 edge incident).
            info!(node = %node, "Agent connecting (attempt {})", attempt.saturating_add(1));
            // Fault injection: panic in the supervisor's own frame — the
            // outermost in-process layer; recovery is the embedder's job.
            interflow_core::fault::trigger(FaultPoint::AgentSuperviseLoopTick);
            // Panic containment at the supervision boundary: each session
            // attempt runs as a child on the agent-level tracker and is
            // awaited through its JoinHandle — a panic anywhere inside
            // becomes a JoinError here and takes the ordinary retry path,
            // instead of un winding into this loop and killing the
            // supervisor (the 2026-09-16 gap A shape). The await sits behind
            // a select with the OUT-OF-TREE silence probe (P2: no unbounded
            // bare await — a wedged session tree would otherwise park this
            // loop forever, the 2026-10-07 zero-attribution zombie); on a
            // probe verdict the attempt token is cancelled and the handle is
            // STILL awaited to completion so the unified wind-down inside
            // run_session (cancel → withdraw → tunnel shutdown → bounded
            // tracker close-out) is never skipped by dropping the future.
            let attempt_token = shutdown.child_token();
            let death_note = Arc::new(AttemptDeathNote::default());
            let mut attempt_session = {
                let this = self.clone();
                let sink = sink.clone();
                let user_token = shutdown.clone();
                let token = attempt_token.clone();
                let attempt_note = Arc::clone(&death_note);
                let slot = slot.clone();
                tracker.spawn(async move {
                    this.run_session(&sink, &token, &user_token, &attempt_note, &slot)
                        .await
                })
            };
            enum Waited {
                Done(std::result::Result<Result<SessionOutcome>, InterflowError>),
                ProbeFired,
            }
            let waited = tokio::select! {
                r = &mut attempt_session => Waited::Done(r.map_err(InterflowError::JoinError)),
                () = out_of_tree_liveness_probe(
                    slot.clone(),
                    attempt_token.clone(),
                    Arc::clone(&death_note),
                    ProbeParams::from(&self.config.liveness_probe),
                    node.clone(),
                    Arc::clone(&self.connection_rings),
                ) => Waited::ProbeFired,
            };
            // Both arms yield `Result<Result<SessionOutcome>, InterflowError>`
            // (join-result of a future that itself returns Result); flatten.
            let outcome = match waited {
                Waited::Done(r) => r,
                Waited::ProbeFired => {
                    // The probe already recorded its attribution note and
                    // cancelled the attempt token; the cancel cascades into
                    // run_session's ended-by attribution and unified
                    // wind-down, so this join completes with the Ended
                    // outcome (bounded by the wind-down's own budgets).
                    attempt_session.await.map_err(InterflowError::JoinError)
                }
            }
            .flatten();

            let (reason, established) = match outcome {
                Ok(SessionOutcome::Shutdown) => break,
                Ok(SessionOutcome::Ended(reason)) => {
                    warn!(node = %node, "Agent session ended ({reason}), reconnecting...");
                    (reason, true)
                }
                Err(e) => {
                    // Retrying configuration-class errors is pointless
                    // (unopenable CA / invalid URL, etc.); fail and exit
                    // directly.
                    if e.is_fatal() {
                        error!(
                            node = %node,
                            "Agent configuration error, will not retry: {}",
                            interflow_util::format_chain(&e)
                        );
                        sink.set_state(AgentState::Failed {
                            error: interflow_util::format_chain(&e),
                        });
                        failed = true;
                        break;
                    }
                    let reason = interflow_util::format_chain(&e);
                    error!(node = %node, "Agent error: {reason}, retrying after backoff...");
                    (reason, false)
                }
            };

            // Consecutive-failure semantics (the contract documented on
            // `backoff_duration`): `Ended` implies the session was fully
            // established — establish failures return `Err` — so the retry
            // that follows is the first after a healthy session, not another
            // consecutive failure. A hub that keeps killing sessions right
            // after registration therefore stays at the 1-2s floor (fast
            // recovery is what the data-plane-stall rebuild loop wants); hub
            // abuse is bounded by its own rate/conn limiters. Only a stretch
            // where connection never succeeds ramps toward the 30s cap.
            attempt = if established { 1 } else { attempt + 1 };
            let backoff = backoff_duration(attempt);
            sink.set_state(AgentState::Reconnecting {
                reason,
                backoff_secs: backoff.as_secs(),
            });
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = sleep(backoff) => {}
            }
        }

        tracker.close();
        tracker.wait().await;
        if !failed {
            sink.set_state(AgentState::Stopped);
        }
        Ok(())
    }

    /// Establish one session; returns how it ended. All child tasks hang off
    /// the session-level tracker + session token for cooperative
    /// cancellation; the teardown sequence closes out boundedly (see the
    /// wind-down notes below).
    ///
    /// Token hierarchy (three levels): `user_token` (the agent-level user
    /// intent) → `attempt_token` (one supervisor iteration; the out-of-tree
    /// silence probe cancels THIS level) → the session token (derived below;
    /// in-tree sensors cancel this level). `death_note` carries the probe's
    /// verdict across the tree boundary for first-class attribution.
    async fn run_session(
        &self,
        sink: &EventSink,
        attempt_token: &CancellationToken,
        user_token: &CancellationToken,
        death_note: &AttemptDeathNote,
        slot: &SessionSlot,
    ) -> Result<SessionOutcome> {
        // Log attribution (see supervise): defaults to the agent id (the
        // pack's node name); overridable per-slot via `log_name`.
        let node = self.config.agent.effective_log_name().to_string();
        // Session-level token: when the session ends (disconnect, probe
        // verdict, or user shutdown alike — the first two cascade through
        // the attempt token), cancels all child tasks of this session.
        let session_token = attempt_token.child_token();

        // Panic containment, last-resort layer: ANY exit from this frame —
        // including a panic unwind (dropping a child token does NOT cancel
        // it; only `cancel()` does) — tears the session's children down.
        // SessionTasks enforces the per-task contract on top of this.
        let _exit_guard = SessionExitGuard::new(session_token.clone());

        // The session task supervisor: critical-task death contract + stall
        // heartbeats + the bounded wind-down tracker.
        let tasks = SessionTasks::new(session_token.clone());
        let mut task_exits = tasks.exits().await;

        // Connect + register (branch by transport: h2 = HTTP/2 + /register;
        // quic = control-stream Hello). Both transports yield the same
        // parts — the tunnel facade carries the control-plane face for
        // both (policy pull, agents list), so no transport-specific
        // request sender is threaded out anymore.
        //
        // The stop arm watches the PARENT token, not the session token:
        // session construction spawns the transport loops (poll/upload
        // tasks) before establish_tunnel returns, so a critical task can
        // already have panicked and cancelled the session token while this
        // select is still racing the establish arm — that is an internal
        // death (rebuild), not a user stop. Attribution happens after the
        // arm commits: the end-select below sees the cancelled session
        // token (with the critical-task exit report already queued) and
        // classifies Ended. Watching session_token here instead mapped
        // that death to Shutdown, and the supervisor exited without
        // reconnecting (observed as a ~1%-of-runs flake in the
        // self-heal panic e2e, load-sensitive: 2026-09-30).
        let (agent_id, tunnel, mut connection_handle, negotiated) = tokio::select! {
            r = self.establish_tunnel(&tasks) => r?.into_parts(),
            () = user_token.cancelled() => return Ok(SessionOutcome::Shutdown),
        };

        // Fault injection: panic in run_session's own frame right after
        // registration — session children (transport loops) are already
        // spawned at this point; the supervisor must survive this and the
        // leaked children must be cancelled (drop-guard) before the retry.
        interflow_core::fault::trigger(FaultPoint::AgentSessionAfterRegister);

        // Publish this session's transport into the embedder-facing slot
        // BEFORE broadcasting Connected: consumers must never observe a
        // connected agent whose facade sends fail (the reverse ordering —
        // withdraw on wind-down — is enforced below).
        slot.install(tunnel.backend()).await;

        sink.set_state(AgentState::Connected {
            agent_id: agent_id.clone(),
            hub_receipt: Some(crate::agent::handle::HubReceipt {
                egress_ip: negotiated.egress_ip.clone(),
                registered_at_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
            }),
        });
        sink.emit(crate::agent::handle::AgentEvent::SessionEstablished {
            agent_id: agent_id.clone(),
        });

        // Session-level task tracker: all child tasks of this session
        // (control/handler/forwarder/pump/listeners) hang off it and close
        // out boundedly in the teardown sequence — the task-side carrier of
        // the invariant "no stream task may outlive the session lifecycle".
        // Owned by SessionTasks (shared with the critical-task wrappers).
        let session_tracker = tasks.tracker().clone();

        // Rule command channels exist for EVERY session — the control API
        // (when enabled) and the signed-policy reload path both ride them.
        let (ingress_tx, ingress_rx) = mpsc::channel(32);
        let (egress_tx, egress_rx) = mpsc::channel(32);
        *self.session_commands.write().await = Some(SessionRuleSenders {
            ingress: ingress_tx.clone(),
            egress: egress_tx.clone(),
        });

        // Start Control Server (the `/agents` proxy rides the session
        // tunnel — works for both transports).
        let mut control_handle = if self.config.control.enabled {
            let control_addr = self.config.control.listen_addr;
            let ingress_tx_clone = Some(ingress_tx.clone());
            let egress_tx_clone = Some(egress_tx.clone());
            let control_tunnel = tunnel.clone();
            let auth_token = self.config.control.auth_token.clone();
            let token = session_token.clone();
            let control_node = node.clone();

            Some(session_tracker.spawn(async move {
                tokio::select! {
                    () = token.cancelled() => {}
                    r = async {
                        let server = ControlServer::new(
                            control_addr,
                            control_node.clone(),
                            ingress_tx_clone,
                            egress_tx_clone,
                            control_tunnel,
                            auth_token,
                        );
                        if let Err(e) = server.run().await {
                            error!(node = %control_node, "Control Server Error: {}", e);
                        }
                    } => r,
                }
            }))
        } else {
            None
        };

        // Start ingress + egress mode
        let rule_store = self.rule_store.clone();
        let security_config = self.security_tx.subscribe();
        let egress_policy = crate::agent::egress::EgressPolicy::from(&self.config);
        let egress_runtime = Arc::clone(&self.egress_runtime);
        let e2e_runtime = Arc::clone(&self.e2e_runtime);
        let handler_token = session_token.clone();
        let handler_tracker = session_tracker.clone();
        let teardown_tunnel = tunnel.clone();
        let handler_node = node.clone();
        let handler_ingress_ready = self.ingress_ready.clone();
        let handler_ingress_addrs = std::sync::Arc::clone(&self.ingress_addrs);
        let handler_ingress_listeners = std::sync::Arc::clone(&self.ingress_listeners);
        let handler_paused = std::sync::Arc::clone(&self.paused_streams);
        let handler_activity = std::sync::Arc::clone(&self.stream_activity);
        let mut handler_task = session_tracker.spawn(async move {
            info!(node = %handler_node, "Starting agent services (ingress & egress)");

            // Prepare for Egress: take the incoming-stream event channel for
            // the request direction (once per tunnel)
            let Some(incoming) = tunnel.take_incoming_streams().await else {
                return Err(InterflowError::connection(
                    "egress incoming-stream channel already taken".to_string(),
                ));
            };

            // Create Ingress Handler
            let ingress = IngressHandler::new_with_tunnel(
                agent_id.clone(),
                handler_node.clone(),
                tunnel.clone(),
                rule_store.clone(),
                handler_token.clone(),
                handler_tracker.clone(),
                Some(ingress_rx),
                handler_ingress_addrs,
                handler_ingress_listeners,
                handler_paused,
                handler_activity,
                Arc::clone(&e2e_runtime),
                handler_ingress_ready,
            );

            // Create Egress Handler (sends response-direction frames via the
            // tunnel; never touches the h2 sender again)
            let egress = EgressHandler::new(
                agent_id,
                rule_store,
                Some(egress_rx),
                incoming,
                crate::agent::egress::EgressSession {
                    tunnel,
                    node: handler_node,
                    security: security_config,
                    policy: egress_policy,
                    runtime: egress_runtime,
                    session: handler_token.clone(),
                    tracker: handler_tracker,
                    e2e: e2e_runtime,
                },
            );

            // Run both concurrently; session cancellation counts as a normal
            // end (reconnect/shutdown paths)
            let handlers =
                async { tokio::try_join!(ingress.run(), egress.run()).map(|((), ())| ()) };
            tokio::select! {
                () = handler_token.cancelled() => Ok(()),
                r = handlers => r,
            }
        });

        // The Handler branch's result must be taken inside the branch body
        // (the result travels with the branch marker): select only picks a
        // branch once its future returns Ready — a Handler win means the
        // handle has already been polled to completion; awaiting the same
        // handle again outside the branch is a second poll, which tokio
        // panics on ("JoinHandle polled after completion",
        // (internal design notes)).
        let ended_by = tokio::select! {
            biased;
            // Critical-task exit reports come first so the ending gets its
            // true attribution (the wrapper also cancels the token — the
            // next arm — but the report carries the task name and reason).
            exit = task_exits.recv() => match exit {
                Some(exit) => SessionEnd::CriticalTask(exit),
                None => SessionEnd::Watchdog,
            },
            // The session token has many cancellation sources: the user
            // shutdown and the out-of-tree silence probe (both cascading
            // through the attempt token), the poll receive-side watchdog,
            // or the SessionExitGuard — see cancellation_attribution for
            // the precedence.
            () = session_token.cancelled() => {
                cancellation_attribution(death_note, user_token)
            }
            // h2 session: the hyper connection future ending = disconnect.
            // QUIC: the closed-watcher (a critical task) plays this role —
            // its exit lands in the CriticalTask arm above and the watcher
            // handle here resolves with it.
            _ = &mut connection_handle => SessionEnd::Disconnected,
            r = &mut handler_task => SessionEnd::Handler(r),
        };

        // Session wind-down (the enforcement point of "no stream task may
        // outlive the session lifecycle"):
        // 1. cancel the session token (forwarders/pumps/listeners exit in
        //    place, backend fds released);
        // 2. the tunnel termination contract (clear both dispatch tables +
        //    seal the upstream channel; QUIC also closes the connection/
        //    endpoint) — a fallback for any residual consumer not holding
        //    the token;
        // 3. bounded close-out of the session-level tracker: teardown only
        //    counts as complete when all child tasks exit within the grace.
        session_token.cancel();
        // Withdraw the embedder facade first: from this point new sends fail
        // fast ("session re-establishing") instead of riding a transport
        // that is about to be torn down. The bounded termination contract
        // below still runs on the concrete per-session tunnel.
        slot.withdraw();
        // Drop this session's rule command senders so a policy reload during
        // the reconnect gap only updates the store + security watch (the
        // next session seeds from them).
        *self.session_commands.write().await = None;
        if tokio::time::timeout(SESSION_SHUTDOWN_TIMEOUT, teardown_tunnel.shutdown())
            .await
            .is_err()
        {
            warn!(
                node = %node,
                "tunnel termination contract timed out ({:?}), continuing teardown",
                SESSION_SHUTDOWN_TIMEOUT
            );
        }
        connection_handle.abort();
        if let Some(mut control_handle) = control_handle.take() {
            join_or_abort(&mut control_handle, HANDLER_JOIN_GRACE, "control", &node).await;
        }
        // Bounded close-out of every session child (critical wrappers,
        // stall monitors, handlers, listeners, forwarders). Reaching the
        // grace means some child ignored the token — a structural defect
        // that must be loudly counted and warned about rather than silently
        // leaked (lesson from the fd-leak incident, 2026-09-14).
        tasks.close_and_wait(SESSION_DRAIN_GRACE).await;

        match ended_by {
            // When Shutdown/Disconnected wins, the handler handle was never
            // polled to Ready (a branch polled to Ready necessarily wins on
            // the spot); the post-cancel await is a legal first wait — wait
            // for the handler to exit, preventing leaks. The join is
            // bounded: a handler ignoring the token is aborted rather than
            // allowed to park run_session (and with it the supervisor's
            // reconnect loop) forever.
            SessionEnd::Shutdown => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                Ok(SessionOutcome::Shutdown)
            }
            SessionEnd::Disconnected => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                error!(node = %node, "Hub connection lost");
                Ok(SessionOutcome::Ended("Hub connection lost".into()))
            }
            SessionEnd::Watchdog => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                warn!(
                    node = %node,
                    "internal death signal (watchdog / exit guard) cancelled the session, rebuilding"
                );
                Ok(SessionOutcome::Ended(
                    "poll data-plane stall (watchdog)".into(),
                ))
            }
            SessionEnd::SteadyStateSilence {
                silent_ms,
                budget_ms,
            } => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                metrics::counter!("interflow_agent_steady_state_silence_total").increment(1);
                warn!(
                    node = %node,
                    silent_ms,
                    budget_ms,
                    "steady-state transport silence — no inbound frame within the out-of-tree \
                     budget, rebuilding session (in-tree sensors blind: wedged/dead session \
                     task tree)"
                );
                Ok(SessionOutcome::Ended(format!(
                    "steady-state transport silence ({silent_ms}ms without inbound frames, \
                     budget {budget_ms}ms)"
                )))
            }
            SessionEnd::ProbeUnanswered { strikes, silent_ms } => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                metrics::counter!("interflow_agent_probe_unanswered_total").increment(1);
                warn!(
                    node = %node,
                    strikes,
                    silent_ms,
                    "hub stopped answering demanding liveness roundtrips — the path cannot carry \
                     our questions back while the session object stayed alive, rebuilding \
                     session (the 2026-10-09 one-way-blackhole form)"
                );
                Ok(SessionOutcome::Ended(format!(
                    "liveness roundtrips unanswered ×{strikes} (path dead, session object alive)"
                )))
            }
            SessionEnd::CriticalTask(exit) => {
                join_or_abort(&mut handler_task, HANDLER_JOIN_GRACE, "handler", &node).await;
                warn!(
                    node = %node,
                    "session-critical task '{}' exited ({:?}), rebuilding session",
                    exit.task, exit.reason
                );
                Ok(SessionOutcome::Ended(format!(
                    "critical task '{}' exited ({})",
                    exit.task,
                    match exit.reason {
                        TaskExitReason::Returned => "returned",
                        TaskExitReason::Panicked => "panicked",
                        TaskExitReason::Aborted => "aborted",
                    }
                )))
            }
            SessionEnd::Handler(handler_res) => match handler_res {
                Ok(Ok(())) => Ok(SessionOutcome::Ended("session ended normally".into())),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(InterflowError::JoinError(e)),
            },
        }
    }

    /// Establish the tunnel per the configured transport.
    async fn establish_tunnel(&self, tasks: &SessionTasks) -> Result<EstablishedSession> {
        match self.config.agent.transport {
            TransportKind::H2 => {
                let conn = self.connect_and_register().await?;
                // Session liveness = negotiation result + agent config
                // override:
                // - `poll_idle_timeout_secs = 0`: explicitly disable the
                //   watchdog (e.g. old deployments where the hub heartbeat is
                //   disabled and no adaptive disable was negotiated);
                // - `Some(n)`: fixed value; `None`: derive automatically from
                //   the hub-advertised cadence.
                let mut liveness = conn.h2_liveness();
                // Dispatch event-channel budget: derived from the local
                // stream limit so a whole-table creation burst passes in one
                // go (core `incoming_channel_cap`).
                liveness.incoming_streams_budget = self.config.max_incoming_streams;
                match self.config.agent.poll_idle_timeout_secs {
                    Some(0) => liveness.poll_watchdog = Duration::ZERO,
                    Some(secs) => liveness.poll_watchdog = Duration::from_secs(secs),
                    None => {}
                }
                // Request send-establishment bound: same layering contract
                // (Some(0) keeps the negotiated default; Some(n) pins).
                if let Some(secs) = self.config.agent.request_establish_timeout_secs
                    && secs > 0
                {
                    liveness.establish_timeout = Duration::from_secs(secs);
                }
                // Critical-task stall timeout: same layering contract
                // (Some(0) disables; Some(n) pins; None keeps the negotiated
                // derivation — never tolerate a wedged task longer than the
                // hub's own aging window).
                match self.config.agent.task_stall_timeout_secs {
                    Some(0) => liveness.task_stall_timeout = Duration::ZERO,
                    Some(secs) => liveness.task_stall_timeout = Duration::from_secs(secs),
                    None => {}
                }
                let negotiated = conn.negotiated.clone();
                let tunnel = AgentTunnel::from_sender(
                    negotiated.circuit_token,
                    &conn.hub_url,
                    conn.send_request.clone(),
                    tasks,
                    liveness,
                )?;
                Ok(EstablishedSession::H2 {
                    agent_id: conn.agent_id,
                    tunnel,
                    conn_handle: conn.conn_handle,
                    negotiated,
                })
            }
            TransportKind::Quic => {
                let (tunnel, closed_watcher, negotiated) = self.connect_quic(tasks).await?;
                Ok(EstablishedSession::Quic {
                    agent_id: self.config.agent.id.clone(),
                    tunnel,
                    closed_watcher,
                    negotiated,
                })
            }
        }
    }

    /// QUIC connect (with an overall timeout, aligned with the h2 path's
    /// connect_timeout semantics).
    /// Returns the tunnel, a connection-death watcher (session-level
    /// disconnect detection, aligned with the h2 connection future), and the
    /// hub's registration declaration (surfaced to the embedder as the
    /// hub-confirmed receipt).
    async fn connect_quic(
        &self,
        tasks: &SessionTasks,
    ) -> Result<(AgentTunnel, tokio::task::JoinHandle<()>, RegisterResponse)> {
        let timeout = Duration::from_secs(self.config.agent.connect_timeout_secs);
        match tokio::time::timeout(timeout, self.connect_quic_inner(tasks)).await {
            Ok(r) => r.map_err(quic_establish_error),
            Err(_) => Err(quic_establish_error(InterflowError::connection(format!(
                "QUIC connect/register timeout (>{timeout:?}): hub={:?}",
                self.config.agent.hub_quic_addr
            )))),
        }
    }

    async fn connect_quic_inner(
        &self,
        tasks: &SessionTasks,
    ) -> Result<(AgentTunnel, tokio::task::JoinHandle<()>, RegisterResponse)> {
        let quic_addr = self.config.agent.hub_quic_addr.as_deref().ok_or_else(|| {
            InterflowError::config(
                "[agent] transport = \"quic\" requires hub_quic_addr (host:port)".to_string(),
            )
        })?;
        let server_name = quic_server_name(quic_addr)?;
        let server_addr = if let Ok(sa) = quic_addr.parse::<std::net::SocketAddr>() {
            sa
        } else {
            // host:port form: resolve the hostname (take the first address)
            tokio::net::lookup_host(quic_addr)
                .await
                .map_err(|e| {
                    InterflowError::connection(format!(
                        "failed to resolve hub_quic_addr {quic_addr}"
                    ))
                    .with_source(e)
                })?
                .next()
                .ok_or_else(|| {
                    InterflowError::connection(format!(
                        "hub_quic_addr has no resolvable address: {quic_addr}"
                    ))
                })?
        };
        info!(node = %self.config.agent.effective_log_name(), "Connecting to hub (QUIC): {server_addr} (SNI: {server_name})");

        // TLS client config (isomorphic with the h2 path: CA / cert-pin /
        // mTLS client certificate)
        let tls_config = self.build_quic_tls_config().await?;

        // Critical-task stall timeout: `None` derives from the hub-advertised
        // heartbeat cadence (the HelloAck capability suffix; disabled
        // heartbeat falls back to the fixed value inside the negotiation
        // module); `Some(0)` disables; `Some(n)` pins.
        let stall_override = self
            .config
            .agent
            .task_stall_timeout_secs
            .map(Duration::from_secs);

        // Registration-exchange bound: same send→response-establishment
        // semantics as the h2 path (None keeps the shared default).
        let establish_timeout = match self.config.agent.request_establish_timeout_secs {
            Some(secs) if secs > 0 => Duration::from_secs(secs),
            _ => interflow_core::tunnel::DEFAULT_REQUEST_ESTABLISH_TIMEOUT,
        };

        let session_params = interflow_core::tunnel::quic::QuicSessionParams {
            stall_override,
            establish_timeout,
            transport: QuicEndpointParams::from(&self.config.transport.quic),
            incoming_streams_budget: self.config.max_incoming_streams,
        };
        let tunnel = std::sync::Arc::new(
            interflow_core::tunnel::quic::QuicTunnel::connect(
                self.config.agent.id.clone(),
                server_addr,
                &server_name,
                tls_config,
                tasks.clone(),
                session_params,
            )
            .await?,
        );

        // Session-level disconnect detection: quinn connection closed (hub
        // death / network drop / idle timeout) -> the session ends and
        // reconnects. Without this watcher, an idle agent would zombie in
        // Connected when the hub dies (the read loop exits silently without
        // ending the session). Critical under the death contract — before
        // the 2026-09-16 hardening its panic left QUIC with no client-side
        // disconnect sensor at all.
        let watcher_tunnel = tunnel.clone();
        // One budget per session: the watcher uses the transport's effective
        // (negotiated or pinned) stall timeout.
        let task_stall_timeout = tunnel.stall_timeout();
        let stall = if task_stall_timeout.is_zero() {
            None
        } else {
            Some(task_stall_timeout)
        };
        let beat_every = interflow_core::tunnel::session_tasks::beat_interval(task_stall_timeout);
        let closed_watcher =
            tasks.spawn_critical("quic-closed-watcher", stall, move |beat| async move {
                // Fault injection: panic at watcher start (QUIC's
                // only client-side disconnect sensor dies silently).
                interflow_core::fault::trigger(FaultPoint::QuicClosedWatcher);
                beat.during(beat_every, watcher_tunnel.closed()).await;
            });

        let negotiated = tunnel.negotiated().clone();
        Ok((
            AgentTunnel::from_transport(tunnel),
            closed_watcher,
            negotiated,
        ))
    }

    /// The hub-plane client config for the given TLS shape (cached — see
    /// [`Self::hub_client_configs`]). The first build for a shape pays the
    /// PEM/system-store reads on the blocking pool; every reconnect is an
    /// `Arc` clone.
    async fn hub_client_config(
        &self,
        pin_hex: Option<&str>,
        ca_path: Option<&str>,
        client_cert_path: Option<&str>,
        client_key_path: Option<&str>,
        alpn: &'static str,
    ) -> Result<Arc<rustls::ClientConfig>> {
        let key =
            format!("{pin_hex:?}|{ca_path:?}|{client_cert_path:?}|{client_key_path:?}|{alpn}");
        {
            let cache = self
                .hub_client_configs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(Arc::clone(hit));
            }
        }
        let pin = pin_hex.map(str::to_owned);
        let ca = ca_path.map(str::to_owned);
        let cert = client_cert_path.map(str::to_owned);
        let key_path = client_key_path.map(str::to_owned);
        let config = tokio::task::spawn_blocking(move || {
            build_client_config(
                pin.as_deref(),
                ca.as_deref(),
                cert.as_deref(),
                key_path.as_deref(),
                &[alpn],
            )
        })
        .await
        .map_err(|e| {
            InterflowError::config("hub TLS config assembly task".to_string()).with_source(e)
        })??;
        let config = Arc::new(config);
        let mut cache = self
            .hub_client_configs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A concurrent first-build for the same shape may have landed while
        // this one was building: keep the winner, hand out the cached Arc.
        let shared = cache
            .entry(key)
            .or_insert_with(|| Arc::clone(&config))
            .clone();
        Ok(shared)
    }

    /// Build the rustls ClientConfig for QUIC (ALPN `interflow`).
    async fn build_quic_tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        let Some(tls) = &self.config.tls else {
            // Fail fast at config assembly: QUIC has no plaintext mode, and
            // without [tls] there is no trust basis to verify the hub with.
            return Err(InterflowError::config(
                "QUIC requires [tls] (connections are not allowed without a [tls] section)"
                    .to_string(),
            ));
        };
        self.hub_client_config(
            tls.hub_cert_fingerprint.as_deref(),
            tls.ca_path.as_deref(),
            tls.client_cert_path.as_deref(),
            tls.client_key_path.as_deref(),
            interflow_core::tunnel::quic::QUIC_ALPN,
        )
        .await
    }

    /// Connect to the hub and register the agent, returning the session
    /// artifact [`HubConnection`].
    ///
    /// After taking `send_request`, the caller can:
    /// - construct its own [`AgentTunnel`] to run custom ingress/egress (e.g.
    ///   the ingress engine)
    /// - or continue down the standard ingress+egress path of
    ///   [`AgentClient::start`]
    ///
    /// No automatic reconnect; failures are the caller's to handle.
    pub async fn connect_and_register(&self) -> Result<HubConnection> {
        let timeout = Duration::from_secs(self.config.agent.connect_timeout_secs);
        match tokio::time::timeout(timeout, self.connect_and_register_inner()).await {
            Ok(r) => r,
            // After sleep/wake, DNS/TLS can hang forever without erroring;
            // without this timeout the supervisor would stay stuck in
            // Connecting forever (a fake "started" state in the GUI). The
            // timeout is a retryable error.
            Err(_) => Err(InterflowError::connection(format!(
                "connect/register timeout (>{timeout:?}): hub={}",
                self.config.agent.hub_url
            ))),
        }
    }

    async fn connect_and_register_inner(&self) -> Result<HubConnection> {
        let hub_url = &self.config.agent.hub_url;
        let uri: Uri = hub_url
            .parse()
            .map_err(|e| InterflowError::config("invalid hub URL".to_string()).with_source(e))?;

        let host = uri
            .host()
            .ok_or_else(|| InterflowError::config("hub URL is missing a host".to_string()))?;

        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });

        let addr = format!("{host}:{port}");
        let node = self.config.agent.effective_log_name().to_string();
        info!(node = %node, "Connecting to hub: {}", addr);

        // Prepare the connection builder
        let mut http_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        http_builder.timer(TokioTimer::new());
        // HTTP/2 PING keepalive from `[transport.h2]` (defaults 5s/10s — a
        // disconnect is noticed within ~15s worst case, e.g. a half-open TCP
        // connection after WiFi loss, triggering a supervisor reconnect).
        // The hub side reads the same section: both ends of a link probe on
        // the same schedule by construction.
        http_builder.keep_alive_interval(self.config.transport.h2.keepalive_interval());
        http_builder.keep_alive_timeout(self.config.transport.h2.keepalive_timeout());
        // Flow-control windows symmetric with the hub: the default 64KiB
        // stream window turns single-stream throughput for streaming upload /
        // poll into a window bottleneck (introduced with the 2026-09-12
        // upload-streaming work)
        http_builder.initial_stream_window_size(DEFAULT_H2_STREAM_WINDOW);
        http_builder.initial_connection_window_size(DEFAULT_H2_CONNECTION_WINDOW);

        // Establish the connection per config (TLS or TCP). The loading
        // layer has already normalized: Some means enabled.
        let (mut send_request, connection_handle) = if let Some(tls_config) = &self.config.tls {
            info!(node = %self.config.agent.effective_log_name(), "Connecting with TLS");
            // cert pinning: when hub_cert_fingerprint is configured, use the
            // pinned verifier in place of CA validation
            if let Some(pin_hex) = &tls_config.hub_cert_fingerprint {
                info!(
                    node = %self.config.agent.effective_log_name(),
                    "cert pinning enabled (bypasses system CAs, trusts only hub certificates with matching fingerprint)"
                );
                self.connect_tls_pinned(
                    http_builder,
                    &addr,
                    host,
                    pin_hex,
                    tls_config.client_cert_path.as_deref(),
                    tls_config.client_key_path.as_deref(),
                    node.clone(),
                )
                .await?
            } else {
                // Client TLS assembly (shared with the QUIC and pinned
                // paths): CA roots + optional mTLS client certificate.
                let config = self
                    .hub_client_config(
                        None,
                        tls_config.ca_path.as_deref(),
                        tls_config.client_cert_path.as_deref(),
                        tls_config.client_key_path.as_deref(),
                        "h2",
                    )
                    .await?;
                let connector = TlsConnector::from(config);
                let addrs = Self::resolve_hub_addrs(&addr).await?;
                let stream = TcpStream::connect(&addrs[..]).await?;

                let domain = ServerName::try_from(host)
                    .map_err(|e| {
                        InterflowError::config(format!("invalid domain {host}")).with_source(e)
                    })?
                    .to_owned();

                let tls_stream = connector.connect(domain, stream).await.map_err(|e| {
                    InterflowError::connection("TLS handshake failed".to_string()).with_source(e)
                })?;

                let (send_request, connection) =
                    http_builder.handshake(TokioIo::new(tls_stream)).await?;

                let node = node.clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        error!(node = %node, "Hub connection error (TLS): {}", e);
                    }
                });
                (send_request, handle)
            }
        } else {
            // No TLS config; check whether the scheme is HTTPS
            if uri.scheme_str() == Some("https") {
                return Err(InterflowError::config(
                    "URL is HTTPS but TLS is not configured".to_string(),
                ));
            }
            Self::connect_tcp(&addr, http_builder, node).await?
        };

        // Register the agent + read the capability declaration
        let negotiated = self.register(&mut send_request).await?;

        Ok(HubConnection {
            agent_id: self.config.agent.id.clone(),
            hub_url: self.config.agent.hub_url.clone(),
            send_request,
            conn_handle: connection_handle,
            negotiated,
        })
    }

    /// Resolves a `host:port` hub address explicitly — the hub dialing
    /// discipline (`hub::policy::control_plane_dial`): hostname strings
    /// resolve via `lookup_host`, never a direct
    /// `TcpStream::connect((host, port))`. Semantics are identical (both
    /// resolve on tokio's blocking pool); the explicit form keeps the
    /// resolve step visible as one named, `connect_timeout_secs`-bounded
    /// step instead of hiding it inside the connect.
    async fn resolve_hub_addrs(addr: &str) -> Result<Vec<std::net::SocketAddr>> {
        let addrs: Vec<_> = tokio::net::lookup_host(addr)
            .await
            .map_err(|e| {
                InterflowError::connection(format!("hub address {addr:?} resolution failed"))
                    .with_source(e)
            })?
            .collect();
        if addrs.is_empty() {
            return Err(InterflowError::connection(format!(
                "hub address {addr:?} resolved to no addresses"
            )));
        }
        Ok(addrs)
    }

    async fn connect_tcp(
        addr: &str,
        builder: hyper::client::conn::http2::Builder<TokioExecutor>,
        node: String,
    ) -> Result<(SendRequest<H2RequestBody>, tokio::task::JoinHandle<()>)> {
        let addrs = Self::resolve_hub_addrs(addr).await?;
        let stream = TcpStream::connect(&addrs[..]).await?;
        let (send_request, connection) = builder.handshake(TokioIo::new(stream)).await?;

        let handle = tokio::spawn(async move {
            if let Err(e) = connection.await {
                error!(node = %node, "Hub connection error (TCP): {}", e);
            }
        });

        Ok((send_request, handle))
    }

    /// Establish a TLS connection with cert pinning (bypasses system CAs;
    /// trusts only hub certificates whose SHA256 fingerprint matches).
    async fn connect_tls_pinned(
        &self,
        builder: hyper::client::conn::http2::Builder<TokioExecutor>,
        addr: &str,
        host: &str,
        pin_hex: &str,
        client_cert_path: Option<&str>,
        client_key_path: Option<&str>,
        node: String,
    ) -> Result<(SendRequest<H2RequestBody>, tokio::task::JoinHandle<()>)> {
        let config = self
            .hub_client_config(Some(pin_hex), None, client_cert_path, client_key_path, "h2")
            .await?;
        let connector = TlsConnector::from(config);
        let addrs = Self::resolve_hub_addrs(addr).await?;
        let stream = TcpStream::connect(&addrs[..]).await?;
        let domain = ServerName::try_from(host)
            .map_err(|e| InterflowError::config(format!("invalid domain {host}")).with_source(e))?
            .to_owned();
        let tls_stream = connector.connect(domain, stream).await.map_err(|e| {
            InterflowError::connection("TLS handshake failed (pin verification)".to_string())
                .with_source(e)
        })?;
        let (send_request, connection) = builder.handshake(TokioIo::new(tls_stream)).await?;
        let handle = tokio::spawn(async move {
            if let Err(e) = connection.await {
                error!(node = %node, "Hub connection error (TLS+pin): {}", e);
            }
        });
        Ok((send_request, handle))
    }
}

/// A fully established hub session, per transport — the transport shape is
/// encoded in the type rather than implicitly expressed via `Option` tuple
/// fields (aligned with [`crate::hub::state::StreamFace`]).
enum EstablishedSession {
    /// h2: tunnel facade + the connection future's handle.
    H2 {
        agent_id: String,
        tunnel: AgentTunnel,
        conn_handle: tokio::task::JoinHandle<()>,
        negotiated: RegisterResponse,
    },
    /// QUIC: tunnel facade + the connection-death watcher.
    Quic {
        agent_id: String,
        tunnel: AgentTunnel,
        closed_watcher: tokio::task::JoinHandle<()>,
        negotiated: RegisterResponse,
    },
}

impl EstablishedSession {
    fn into_parts(
        self,
    ) -> (
        String,
        AgentTunnel,
        tokio::task::JoinHandle<()>,
        RegisterResponse,
    ) {
        match self {
            Self::H2 {
                agent_id,
                tunnel,
                conn_handle,
                negotiated,
            } => (agent_id, tunnel, conn_handle, negotiated),
            Self::Quic {
                agent_id,
                tunnel,
                closed_watcher,
                negotiated,
            } => (agent_id, tunnel, closed_watcher, negotiated),
        }
    }
}

/// Branch markers for the main select.
///
/// [`SessionEnd::Handler`] carries the handler task's result: select only
/// picks a branch once its future returns Ready; a Handler win means the
/// handle has already been polled to completion, so the result can only be
/// taken inside the branch body — awaiting that handle again outside the
/// branch is a second poll, which tokio panics on
enum SessionEnd {
    Shutdown,
    Disconnected,
    /// The session token was cancelled from inside the session while the
    /// user-level shutdown was not: the poll receive-side watchdog, a
    /// critical-task wrapper, or the exit guard. Semantically equivalent to
    /// Disconnected's reconnect behavior.
    Watchdog,
    /// The out-of-tree silence probe cancelled the attempt: the session
    /// backend's task-independent receive-liveness ledger went longer than
    /// its budget without any inbound byte — every in-tree sensor shares
    /// fate with the session task tree, so this verdict can only come from
    /// outside it (the 2026-10-07 zero-attribution session-death form).
    SteadyStateSilence {
        silent_ms: u64,
        budget_ms: u64,
    },
    /// The out-of-tree demanding probe cancelled the attempt: N consecutive
    /// answer-required liveness roundtrips went unanswered within their hard
    /// deadlines — the path cannot carry our questions back while the
    /// session object (and possibly its quinn connection) stayed alive (the
    /// 2026-10-09 one-way-blackhole form: hub evicted, transport fed by the
    /// still-working reverse direction, agent silent for 9 minutes).
    ProbeUnanswered {
        strikes: u32,
        silent_ms: u64,
    },
    /// A session-critical task exited (returned / panicked / aborted) — the
    /// death contract's attributed form; see [`SessionTasks`].
    CriticalTask(TaskExit),
    Handler(std::result::Result<Result<()>, tokio::task::JoinError>),
}

/// Attempt-scoped death note — the out-of-tree probe's attribution channel.
///
/// The probe runs OUTSIDE the session task tree, so it cannot reach the
/// in-tree exit channel ([`SessionTasks::exits`]); instead it records its
/// verdict here BEFORE cancelling the attempt token, and the session's
/// ended-by attribution consumes it when the (cascaded) session-token
/// cancellation arm fires. Plain atomics, no tasks involved: readable
/// regardless of any task's fate.
#[derive(Default)]
struct AttemptDeathNote {
    /// 0 = no verdict, 1 = silence, 2 = unanswered demands (see
    /// [`DeathCause`]); the take-once discriminator.
    kind: AtomicU8,
    silent_ms: AtomicU64,
    /// The silence-tier budget (kind 1); unused by kind 2.
    budget_ms: AtomicU64,
    /// The demanding-tier strike count (kind 2); unused by kind 1.
    strikes: AtomicU32,
}

/// The out-of-tree probe's recorded verdict, in the shape the session's
/// attribution consumes.
#[derive(Debug, PartialEq, Eq)]
enum DeathCause {
    /// The receive ledger went silent beyond its budget (the passive tier).
    Silence { silent_ms: u64, budget_ms: u64 },
    /// Consecutive demanding roundtrips went unanswered (the demanding
    /// tier — the 2026-10-09 one-way-blackhole form).
    Unanswered { strikes: u32, silent_ms: u64 },
}

impl AttemptDeathNote {
    fn record_silence(&self, silent_ms: u64, budget_ms: u64) {
        self.silent_ms.store(silent_ms, Ordering::Relaxed);
        self.budget_ms.store(budget_ms, Ordering::Relaxed);
        self.kind.store(1, Ordering::Release);
    }

    fn record_unanswered(&self, strikes: u32, silent_ms: u64) {
        self.silent_ms.store(silent_ms, Ordering::Relaxed);
        self.strikes.store(strikes, Ordering::Relaxed);
        self.kind.store(2, Ordering::Release);
    }

    /// Takes (and clears) the recorded verdict, if any.
    fn take(&self) -> Option<DeathCause> {
        match self.kind.swap(0, Ordering::AcqRel) {
            1 => Some(DeathCause::Silence {
                silent_ms: self.silent_ms.load(Ordering::Relaxed),
                budget_ms: self.budget_ms.load(Ordering::Relaxed),
            }),
            2 => Some(DeathCause::Unanswered {
                strikes: self.strikes.load(Ordering::Relaxed),
                silent_ms: self.silent_ms.load(Ordering::Relaxed),
            }),
            _ => None,
        }
    }
}

/// Attribution for a session-token cancellation (the ended-by cancelled
/// arm), in precedence order:
///
/// 1. the out-of-tree probe's death note (it records BEFORE cancelling —
///    first-class attribution, never the generic watchdog wording);
/// 2. the user-level token — a genuine user stop, which must take the
///    Stopped path (mistaking an internal death for Shutdown would leave
///    the agent zombied in Stopped);
/// 3. anything else — an in-tree internal death signal (poll watchdog,
///    critical-task wrapper, exit guard): reconnect path.
fn cancellation_attribution(
    death_note: &AttemptDeathNote,
    user_token: &CancellationToken,
) -> SessionEnd {
    match death_note.take() {
        Some(DeathCause::Silence {
            silent_ms,
            budget_ms,
        }) => SessionEnd::SteadyStateSilence {
            silent_ms,
            budget_ms,
        },
        Some(DeathCause::Unanswered { strikes, silent_ms }) => {
            SessionEnd::ProbeUnanswered { strikes, silent_ms }
        }
        None if user_token.is_cancelled() => SessionEnd::Shutdown,
        None => SessionEnd::Watchdog,
    }
}

/// Tuning of the out-of-tree liveness probe. Production runs the
/// `[liveness_probe]` defaults (`LivenessProbeConfig` — 15s tick / 30s
/// demand cadence / 15s deadline / 3 strikes); tests compress the same
/// knobs at assembly time so detection-latency assertions derive from the
/// timers the test itself configures.
#[derive(Debug, Clone, Copy)]
struct ProbeParams {
    /// Passive-tier tick: aligned with the default heartbeat interval, so a
    /// healthy connection's receive ledger advances between consecutive
    /// checks and the worst-case detection latency is `budget + one tick`.
    tick: Duration,
    /// Demanding-tier cadence: one answer-required roundtrip on this
    /// monotonic (tokio) clock, ALWAYS ON — deliberately not gated on the
    /// silence ledger. The 2026-10-09 case file left an unexplained residual
    /// (the 90s-budget passive tier should have fired at ~16:52 and did not
    /// for 9 minutes; candidate explanations all involve the ledger or the
    /// wall clock), so the demanding tier trusts neither: it asks on its own
    /// cadence and believes only its own roundtrips' outcomes.
    demand_every: Duration,
    /// Hard deadline for one demanding roundtrip — independent of quinn's
    /// timers and of the backend's internal roundtrip deadline (the
    /// transport-independent belt over the backend's braces).
    demand_deadline: Duration,
    /// Consecutive unanswered demands before the verdict. Worst-case
    /// detection ≈ `demand_every + strikes × (tick + demand_deadline)` ≈
    /// 105–135s at production values — the same order as the h2 poll
    /// watchdog (105s) and above the in-tree 75s stall line, keeping the
    /// out-of-tree probe a pure backstop rather than a racing sensor.
    demand_strikes: u32,
}

/// The configured probe tuning: `[liveness_probe]` seconds → durations.
/// The production defaults live in [`crate::config::LivenessProbeConfig`];
/// this is the single wiring point between the config face and the probe.
impl From<&crate::config::LivenessProbeConfig> for ProbeParams {
    fn from(cfg: &crate::config::LivenessProbeConfig) -> Self {
        Self {
            tick: Duration::from_secs(cfg.tick_secs),
            demand_every: Duration::from_secs(cfg.demand_every_secs),
            demand_deadline: Duration::from_secs(cfg.demand_deadline_secs),
            demand_strikes: cfg.demand_strikes,
        }
    }
}

/// One out-of-tree silence check: pure arithmetic over the transport
/// backend's ledger (task-independent by construction, see
/// [`SteadyStateLiveness`]).
#[derive(Debug, PartialEq, Eq)]
enum SteadyStateVerdict {
    /// Ledger fresh within budget (or unreadable-but-present) — keep watching.
    Observe,
    /// No inbound byte for longer than the budget: the connection (or the
    /// task tree that should be receiving) is dead.
    Dead { silent_ms: u64 },
}

fn steady_state_silence_verdict(
    now_unix_ms: u64,
    liveness: &SteadyStateLiveness,
) -> SteadyStateVerdict {
    let budget_ms = duration_to_ms(liveness.silence_budget);
    let silent_ms = now_unix_ms.saturating_sub(liveness.last_rx_unix_millis);
    if silent_ms > budget_ms {
        SteadyStateVerdict::Dead { silent_ms }
    } else {
        SteadyStateVerdict::Observe
    }
}

/// Milliseconds as `u64`, saturating at `u64::MAX` (a duration that large
/// is indistinguishable from "forever" to every consumer here).
fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The out-of-tree liveness probe — the last line of death detection (P1:
/// the monitor must not share fate with the monitored).
///
/// Every in-tree sensor (critical tasks, stall monitors, connection
/// watchers, the h2 poll watchdog) is a member of the session's own task
/// tree; when the tree wedges as a whole they all go blind together, and a
/// supervisor merely awaiting the session sees nothing — the zero-
/// attribution zombie of 2026-10-07. This probe instead runs in the
/// supervisor's frame on two independent tiers:
///
/// - **Passive** (2026-10-07): reads the current backend's task-independent
///   receive ledger through the [`SessionSlot`] on a fixed tick; a wedged
///   tree shows up as a frozen ledger.
/// - **Demanding** (2026-10-09): periodically asks the hub a question that
///   MUST be answered ([`AgentTunnel::liveness_roundtrip`]) on its own
///   monotonic cadence — always on, never gated on the ledger. A one-way
///   blackhole leaves every passive and transport-layer sensor content
///   (quinn's idle timer resets only on *received* packets; its keep-alive
///   is send-only), and the incident's unexplained residual suggests even
///   the ledger cannot be trusted to freeze; only our own roundtrip's
///   outcome is believed. Strikes accumulate on unanswered demands and
///   reset on nothing but an answered one.
///
/// `None` liveness (empty slot: establishment/backoff phases, or a backend
/// without a death-decidable silence form) parks both tiers — those phases
/// are bounded by their own timeouts. On a dead verdict (either tier):
/// record the attribution note, cancel the attempt token (which cascades
/// into the session's unified wind-down inside `run_session`), and return
/// so the supervisor can await the session future to completion.
async fn out_of_tree_liveness_probe(
    slot: SessionSlot,
    attempt_token: CancellationToken,
    note: std::sync::Arc<AttemptDeathNote>,
    params: ProbeParams,
    log_name: String,
    connection: std::sync::Arc<crate::agent::connection_quality::ConnectionRings>,
) {
    let mut tick = tokio::time::interval(params.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_demand_at = tokio::time::Instant::now();
    // The liveness ping's rate-limit pause (see `agent::backoff`).
    let mut liveness_retry_paused_until: Option<tokio::time::Instant> = None;
    let mut strikes: u32 = 0;
    loop {
        tick.tick().await;
        let Some(liveness) = slot.steady_state_liveness() else {
            continue;
        };
        let now_unix_ms = unix_millis_now();
        if let SteadyStateVerdict::Dead { silent_ms } =
            steady_state_silence_verdict(now_unix_ms, &liveness)
        {
            note.record_silence(silent_ms, duration_to_ms(liveness.silence_budget));
            attempt_token.cancel();
            return;
        }
        // Demanding tier: one answer-required roundtrip per cadence. The
        // deadline is enforced HERE (tokio monotonic clock) — a backend
        // hang, a wedged write path, or a blackholed path all surface as
        // the same strike.
        let now = tokio::time::Instant::now();
        if now.duration_since(last_demand_at) < params.demand_every {
            continue;
        }
        last_demand_at = now;
        // A rate-limited ping spaces itself by the hub's Retry-After
        // instead of the demand cadence — and does NOT burn a strike:
        // the hub answered (with a limit), the path did not go silent.
        if let Some(until) = liveness_retry_paused_until
            && now < until
        {
            continue;
        }
        let started = tokio::time::Instant::now();
        let demand =
            tokio::time::timeout(params.demand_deadline, slot.tunnel().liveness_roundtrip()).await;
        // The RTT window's sample: the elapsed of an answer, a timeout
        // mark otherwise — the existing observation point, no new probe.
        connection.note_rtt(
            if demand.is_ok() && demand.as_ref().unwrap().is_ok() {
                Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
            } else {
                None
            },
            now_unix_ms,
        );
        // `Err` (the probe-level deadline elapsed) and `Ok(Err(_))` (the
        // backend's own refusal/error) are the same verdict to the strike
        // counter — both mean "no answer arrived in time".
        let unanswered = match demand {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(InterflowError::connection(
                "probe deadline elapsed".to_string(),
            )),
        };
        match unanswered {
            None => {
                strikes = 0;
                liveness_retry_paused_until = None;
            }
            Some(e) => {
                if crate::agent::backoff::is_rate_rejection(&e) {
                    let backoff = crate::agent::backoff::retry_after_from_error(&e, 60);
                    liveness_retry_paused_until = Some(tokio::time::Instant::now() + backoff);
                    tracing::warn!(
                        node = %log_name,
                        backoff_secs = backoff.as_secs(),
                        "liveness ping rate limited — spacing by the hub's Retry-After (no strike)"
                    );
                    continue;
                }
                strikes = strikes.saturating_add(1);
                // Investigation instrumentation for the 2026-10-09
                // "unexplained residual": a strike while the receive ledger
                // still reads fresh is exactly the anomaly's signature —
                // the ledger claims inbound traffic while no answer ever
                // arrives. One cause is DOCUMENTED and fixed (the shared
                // loopback rate bucket 429ing control reports — see
                // (internal design notes);
                // those now space themselves and strike nothing); whether
                // they explain every residual is what the post-fix
                // observation window answers. Surfaced at warn level so the
                // next occurrence is attributable from logs alone.
                let silent_ms = now_unix_ms.saturating_sub(liveness.last_rx_unix_millis);
                let budget_ms = duration_to_ms(liveness.silence_budget);
                if silent_ms < budget_ms {
                    tracing::warn!(
                        node = %log_name,
                        strikes,
                        silent_ms,
                        budget_ms,
                        error = %interflow_util::format_chain(&e),
                        "demanding liveness unanswered while the receive ledger stays fresh \
                         — the 2026-10-09 unexplained-residual signature (one cause fixed \
                         2026-11-29; see (internal design notes))"
                    );
                } else {
                    debug!(
                        node = %log_name,
                        strikes,
                        silent_ms,
                        error = %interflow_util::format_chain(&e),
                        "demanding liveness roundtrip unanswered"
                    );
                }
                if strikes >= params.demand_strikes {
                    let silent_ms = now_unix_ms.saturating_sub(liveness.last_rx_unix_millis);
                    note.record_unanswered(strikes, silent_ms);
                    attempt_token.cancel();
                    return;
                }
            }
        }
    }
}

/// Bounded final join for a session child-task handle.
///
/// By the time this runs, the session token has been cancelled and the drain
/// grace has already elapsed (with a loud warning) — a task that still has
/// not exited is ignoring the token, a structural defect. Abort it instead
/// of waiting forever: `run_session` must always return so the supervisor
/// reaches its next reconnect iteration; an unbounded join here is exactly
/// how a wedged wind-down turns into a never-reconnecting agent
async fn join_or_abort<T>(
    handle: &mut tokio::task::JoinHandle<T>,
    grace: Duration,
    task: &'static str,
    node: &str,
) {
    if tokio::time::timeout(grace, &mut *handle).await.is_err() {
        metrics::counter!("interflow_agent_session_join_timeout_total", "task" => task)
            .increment(1);
        error!(
            node = %node,
            "{task} task did not exit within {grace:?} of session cancellation — \
             aborting (structural defect: the task ignores the cancellation token)"
        );
        handle.abort();
        // Reap the aborted task so the JoinHandle completes (and the tracker
        // close-out stays truthful).
        let _ = handle.await;
    }
}

impl AgentClient {
    async fn register(
        &self,
        send_request: &mut SendRequest<H2RequestBody>,
    ) -> Result<RegisterResponse> {
        let builder = Request::builder()
            .method("POST")
            .uri("/register")
            .header("x-agent-id", &self.config.agent.id)
            // The running build tag: the hub keeps a fleet view of which
            // binary each node runs (an absent header = an older agent,
            // recorded as unknown — never a registration failure).
            .header("x-agent-build", interflow_buildinfo::BUILD_TAG);

        let register_req = builder.body(empty_request_body()).unwrap();

        let response = send_request.send_request(register_req).await?;
        if response.status() != 200 {
            return Err(InterflowError::registration(format!(
                "registration failed: {}",
                response.status()
            )));
        }
        // Capability negotiation: the declaration must parse (hub and agent
        // deploy as a versioned pair; a body read/parse failure is a
        // protocol violation — registration fails and the supervisor's
        // retry cycle handles it).
        let body = response.into_body();
        let collected = BodyExt::collect(body).await?;
        let negotiated = RegisterResponse::parse(&collected.to_bytes())?;
        // The cross-machine correlation key: this session's circuit in
        // its short form, shared with the hub's audit/journal lines.
        crate::agent::correlation::set_circuit(&negotiated.circuit_token);
        info!(
            node = %self.config.agent.effective_log_name(),
            "Agent registered: {} (hub heartbeat: {:?})",
            self.config.agent.id, negotiated.heartbeat
        );
        Ok(negotiated)
    }
}

/// Appends the h2 escape-hatch hint to a QUIC establish failure.
///
/// There is deliberately no automatic transport fallback
/// on a UDP-blocked
/// network the only remedy is the user switching to h2, so the error must
/// point at that switch instead of leaving a bare timeout. Fatal (config)
/// errors pass through untouched — the supervisor's no-retry decision reads
/// the top-level variant, and wrapping a Config error inside a Connection
/// error would downgrade it to retried forever.
fn quic_establish_error(e: InterflowError) -> InterflowError {
    const HINT: &str = " - if this network blocks UDP egress, switch to the h2 transport \
         (expose client: --transport h2; mesh agent config: transport = \"h2\")";
    if e.is_fatal() {
        return e;
    }
    InterflowError::connection(format!("{e}; {HINT}")).with_source(e)
}

/// Derives the QUIC SNI from a hub address: a bare IP for SocketAddr
/// inputs, otherwise the authority host via the shared parser (bracket- and
/// port-stripped — the old manual trim could strip repeated brackets and
/// mangle portless inputs). Unparseable addresses are config errors.
fn quic_server_name(quic_addr: &str) -> Result<String> {
    if let Ok(sa) = quic_addr.parse::<std::net::SocketAddr>() {
        return Ok(sa.ip().to_string());
    }
    interflow_util::parse_authority(quic_addr)
        .map(|parsed| parsed.host)
        .map_err(|e| InterflowError::config(format!("hub_quic_addr {quic_addr:?}")).with_source(e))
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// The bounded-join contract (mechanism A hardening,
    /// (internal design notes)): a task
    /// that never exits is aborted within the grace — never awaited forever.
    #[tokio::test]
    async fn join_or_abort_aborts_a_task_that_never_exits() {
        let mut handle = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let started = std::time::Instant::now();
        join_or_abort(&mut handle, Duration::from_millis(100), "test", "test-node").await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "join_or_abort must be bounded, took {:?}",
            started.elapsed()
        );
        assert!(handle.is_finished(), "the stuck task must be aborted");
    }

    /// A well-behaved task passes through untouched (completes, no abort).
    #[tokio::test]
    async fn join_or_abort_passes_through_a_well_behaved_task() {
        let mut handle = tokio::spawn(async { 7_u32 });
        join_or_abort(&mut handle, Duration::from_secs(5), "test", "test-node").await;
        assert!(handle.is_finished());
    }

    /// No-fallback policy: every retryable QUIC establish failure must point
    /// the user at the h2 escape hatch, without losing the original context.
    #[test]
    fn quic_establish_error_appends_h2_hint_to_retryable_failures() {
        let e = quic_establish_error(InterflowError::connection(
            "QUIC connect/register timeout (>15s): hub=\"hub:16666\"".to_string(),
        ));
        let msg = e.to_string();
        assert!(
            msg.contains("--transport h2"),
            "h2 escape hatch missing: {msg}"
        );
        assert!(
            msg.contains("hub:16666"),
            "original context lost behind the hint: {msg}"
        );
    }

    /// Config errors keep their fatal (no-retry) semantics: no hint, no
    /// downgrade into a retryable Connection error.
    #[test]
    fn quic_establish_error_leaves_fatal_config_errors_untouched() {
        let e = quic_establish_error(InterflowError::config(
            "transport = \"quic\" requires hub_quic_addr".to_string(),
        ));
        assert!(
            !e.to_string().contains("--transport h2"),
            "fatal errors carry no fallback hint: {e}"
        );
        assert!(e.is_fatal(), "wrapping must not downgrade a config error");
    }

    /// SNI derivation (the host:port split the QUIC dial path feeds into
    /// rustls server_name): bare IPs for SocketAddr inputs, bracket- and
    /// port-stripped hosts otherwise — the shared authority parser replaces
    /// the old manual trim here.
    #[test]
    fn quic_server_name_handles_authority_forms() {
        assert_eq!(
            quic_server_name("hub.example.com:16666").unwrap(),
            "hub.example.com"
        );
        // Exactly one bracket pair stripped (the old trim_start_matches
        // would strip repeated brackets)
        assert_eq!(
            quic_server_name("[2001:db8::1]:16666").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(quic_server_name("[::1]").unwrap(), "::1");
        // SocketAddr fast path: SNI is the bare IP string
        assert_eq!(quic_server_name("127.0.0.1:16666").unwrap(), "127.0.0.1");
        assert_eq!(
            quic_server_name("[2001:db8::2]:16666").unwrap(),
            "2001:db8::2"
        );

        // Unparseable addresses fail closed as config errors
        assert!(quic_server_name("::1").is_err());
        assert!(quic_server_name("").is_err());
        assert!(quic_server_name("host").is_ok()); // portless host is legal for SNI
    }

    /// The identity binding pre-validation (design §3.2): an agent id that
    /// differs from the certificate CN — the macOS-autocapitalized
    /// `Expose-lan-agent` shape from the 2026-09-18 GUI papercuts — must fail
    /// at construction with the certificate's actual CN in the message,
    /// not at the hub with a 403 after a full TLS handshake.
    #[test]
    fn construction_rejects_agent_id_that_differs_from_cert_cn() {
        let certs = interflow_testkit::certs::TestCerts::generate("cn-bind", "expose-lan-agent");
        let (cert, key) = certs.client_paths();
        let config = AgentConfig {
            agent: crate::config::AgentInfo {
                id: "Expose-lan-agent".to_string(),
                hub_url: "https://127.0.0.1:16666".to_string(),
                ..crate::config::AgentInfo::default()
            },
            tls: Some(crate::config::AgentTlsConfig {
                enabled: true,
                ca_path: Some(certs.ca_path().display().to_string()),
                client_cert_path: Some(cert.display().to_string()),
                client_key_path: Some(key.display().to_string()),
                hub_cert_fingerprint: None,
            }),
            ..AgentConfig::default()
        };

        let err = AgentClient::new(config)
            .map(|_| ())
            .expect_err("CN mismatch must fail construction, not registration");
        let msg = err.to_string();
        assert!(
            msg.contains("agent ID must equal the certificate CN (expose-lan-agent)"),
            "wrong message: {msg}"
        );
        assert!(err.is_fatal(), "a wrong agent id is a config error");
    }

    /// The matching pair (id == CN) and the certificate-less constructions
    /// Certificate-less construction is rejected at the local assembly gate.
    #[test]
    fn construction_accepts_matching_cn_and_rejects_certificate_less_configs() {
        let certs = interflow_testkit::certs::TestCerts::generate("cn-bind-ok", "agent-a");
        let (cert, key) = certs.named_client_cert("agent-a");
        let tls = |cert: std::path::PathBuf, key: std::path::PathBuf| {
            Some(crate::config::AgentTlsConfig {
                enabled: true,
                ca_path: Some(certs.ca_path().display().to_string()),
                client_cert_path: Some(cert.display().to_string()),
                client_key_path: Some(key.display().to_string()),
                hub_cert_fingerprint: None,
            })
        };
        let config = AgentConfig {
            agent: crate::config::AgentInfo {
                id: "agent-a".to_string(),
                hub_url: "https://127.0.0.1:16666".to_string(),
                ..crate::config::AgentInfo::default()
            },
            tls: tls(cert, key),
            ..AgentConfig::default()
        };
        assert!(AgentClient::new(config).is_ok());

        let plain = AgentConfig {
            tls: None,
            ..AgentConfig {
                agent: crate::config::AgentInfo {
                    id: "agent-a".to_string(),
                    hub_url: "https://127.0.0.1:16666".to_string(),
                    ..crate::config::AgentInfo::default()
                },
                ..AgentConfig::default()
            }
        };
        assert!(AgentClient::new(plain).is_err());
    }

    // ---- out-of-tree silence probe (the 2026-10-07 zero-attribution fix) ----

    use interflow_core::tunnel::{IncomingStream, TunnelData};

    fn liveness(last_rx: u64, budget_ms: u64) -> SteadyStateLiveness {
        SteadyStateLiveness {
            last_rx_unix_millis: last_rx,
            silence_budget: Duration::from_millis(budget_ms),
        }
    }

    /// The verdict table: fresh within budget → Observe; exactly at the
    /// budget → still Observe (strictly-greater semantics — the budget is a
    /// floor, not a tripwire); over the budget → Dead with the silent
    /// duration; a ledger ahead of "now" (clock skew) saturates to Observe.
    #[test]
    fn silence_verdict_table() {
        let now = 1_000_000;
        assert_eq!(
            steady_state_silence_verdict(now, &liveness(now, 90_000)),
            SteadyStateVerdict::Observe,
            "a fresh ledger is alive"
        );
        assert_eq!(
            steady_state_silence_verdict(now, &liveness(now - 90_000, 90_000)),
            SteadyStateVerdict::Observe,
            "exactly at the budget is not yet dead"
        );
        let over = now - 90_001;
        assert_eq!(
            steady_state_silence_verdict(now, &liveness(over, 90_000)),
            SteadyStateVerdict::Dead { silent_ms: 90_001 },
            "one millisecond over the budget is dead"
        );
        assert_eq!(
            steady_state_silence_verdict(now, &liveness(now + 5_000, 90_000)),
            SteadyStateVerdict::Observe,
            "a ledger ahead of now (clock skew) must not trip the probe"
        );
    }

    /// Death-note semantics: take() returns the recorded verdict exactly
    /// once (second take is empty) — the attribution is consumed by the
    /// session that acted on it. Both verdict kinds round-trip.
    #[test]
    fn death_note_is_take_once() {
        let note = AttemptDeathNote::default();
        assert_eq!(note.take(), None, "fresh note is empty");
        note.record_silence(123_456, 90_000);
        assert_eq!(
            note.take(),
            Some(DeathCause::Silence {
                silent_ms: 123_456,
                budget_ms: 90_000
            })
        );
        assert_eq!(note.take(), None, "the note is consumed exactly once");
        note.record_unanswered(3, 456_789);
        assert_eq!(
            note.take(),
            Some(DeathCause::Unanswered {
                strikes: 3,
                silent_ms: 456_789
            })
        );
        assert_eq!(note.take(), None);
    }

    /// Cancellation-attribution precedence: probe note first (either kind),
    /// then user shutdown, then in-tree internal death.
    #[test]
    fn cancellation_attribution_precedence() {
        let note = AttemptDeathNote::default();
        let user = CancellationToken::new();
        assert!(matches!(
            cancellation_attribution(&note, &user),
            SessionEnd::Watchdog
        ));
        user.cancel();
        assert!(matches!(
            cancellation_attribution(&note, &user),
            SessionEnd::Shutdown
        ));
        note.record_silence(1, 2);
        assert!(matches!(
            cancellation_attribution(&note, &user),
            SessionEnd::SteadyStateSilence {
                silent_ms: 1,
                budget_ms: 2
            }
        ));
        note.record_unanswered(3, 4);
        assert!(matches!(
            cancellation_attribution(&note, &user),
            SessionEnd::ProbeUnanswered {
                strikes: 3,
                silent_ms: 4
            }
        ));
    }

    /// One scripted demanding-roundtrip outcome for [`ProbeBackend`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ProbeAnswer {
        /// The hub answered: the roundtrip resolves `Ok`.
        Ok,
        /// The roundtrip resolves `Err` (connection-class refusal).
        Err,
        /// The roundtrip never resolves (the blackholed/wedged shape — only
        /// the probe-level deadline can end it).
        Hang,
    }

    /// A transport backend whose behavior the probe tests script directly:
    /// the ledger face (passive tier) plus a per-demand answer plan
    /// (demanding tier) consumed front-to-back and repeating the last
    /// entry. Every data-plane method is unreachable in these tests.
    struct ProbeBackend {
        liveness: Option<SteadyStateLiveness>,
        answers: std::sync::Mutex<VecDeque<ProbeAnswer>>,
    }

    #[async_trait::async_trait]
    impl interflow_core::tunnel::TunnelTransport for ProbeBackend {
        async fn send_open_with(
            &self,
            _: interflow_core::protocol::StreamId,
            _: &str,
            _: interflow_core::protocol::StreamProto,
            _: bool,
        ) -> Result<()> {
            unreachable!("data-plane methods are not exercised by the probe test")
        }
        async fn send_data(
            &self,
            _: interflow_core::protocol::StreamId,
            _: bytes::Bytes,
        ) -> Result<()> {
            unreachable!()
        }
        async fn send_data_response(
            &self,
            _: interflow_core::protocol::StreamId,
            _: bytes::Bytes,
        ) -> Result<()> {
            unreachable!()
        }
        async fn send_close(&self, _: interflow_core::protocol::StreamId) -> Result<()> {
            unreachable!()
        }
        async fn send_close_response(
            &self,
            _: interflow_core::protocol::StreamId,
            _: interflow_core::protocol::CloseReason,
        ) -> Result<()> {
            unreachable!()
        }
        async fn register_stream(
            &self,
            _: interflow_core::protocol::StreamId,
        ) -> mpsc::Receiver<TunnelData> {
            unreachable!()
        }
        async fn unregister_stream(&self, _: interflow_core::protocol::StreamId) {}
        async fn take_incoming_streams(&self) -> Option<mpsc::Receiver<IncomingStream>> {
            unreachable!()
        }
        async fn unregister_incoming_stream(&self, _: interflow_core::protocol::StreamId) {}
        async fn shutdown(&self) {}
        async fn liveness_roundtrip(&self) -> Result<()> {
            let answer = {
                let mut plan = self.answers.lock().expect("probe plan lock poisoned");
                match plan.pop_front() {
                    Some(a) if !plan.is_empty() => a,
                    Some(last) => {
                        plan.push_back(last);
                        last
                    }
                    None => ProbeAnswer::Ok,
                }
            };
            match answer {
                ProbeAnswer::Ok => Ok(()),
                ProbeAnswer::Err => Err(InterflowError::connection(
                    "scripted probe refusal".to_string(),
                )),
                ProbeAnswer::Hang => std::future::pending().await,
            }
        }
        fn steady_state_liveness(&self) -> Option<SteadyStateLiveness> {
            self.liveness
        }
    }

    /// Millisecond-scale probe params for the unit cascade.
    fn fast_probe() -> ProbeParams {
        ProbeParams {
            tick: Duration::from_millis(10),
            demand_every: Duration::from_millis(10),
            demand_deadline: Duration::from_millis(30),
            demand_strikes: 3,
        }
    }

    /// The passive-tier cascade, end to end at the unit level: a frozen
    /// ledger behind the slot → the probe records the note, cancels the
    /// attempt token, and returns — entirely without any session task's
    /// help. (The backend's scripted answers are irrelevant here: the
    /// silence verdict fires before any demand cadence elapses.)
    #[tokio::test]
    async fn probe_cancels_the_attempt_token_on_a_frozen_ledger() {
        let slot = SessionSlot::new();
        let attempt_token = CancellationToken::new();
        let note = Arc::new(AttemptDeathNote::default());
        slot.install(Arc::new(ProbeBackend {
            liveness: Some(liveness(unix_millis_now() - 60_000, 30_000)),
            answers: std::sync::Mutex::new(VecDeque::from(vec![ProbeAnswer::Ok])),
        }))
        .await;

        out_of_tree_liveness_probe(
            slot.clone(),
            attempt_token.clone(),
            Arc::clone(&note),
            fast_probe(),
            "test-node".to_string(),
            std::sync::Arc::new(crate::agent::connection_quality::ConnectionRings::new()),
        )
        .await;

        assert!(attempt_token.is_cancelled());
        match note.take() {
            Some(DeathCause::Silence {
                silent_ms,
                budget_ms,
            }) => {
                // The wall clock advances during the test — range, not exact.
                assert!(silent_ms >= 60_000, "silent {silent_ms}ms");
                assert_eq!(budget_ms, 30_000);
            }
            other => panic!("expected the silence attribution, got {other:?}"),
        }
    }

    /// The demanding tier's decisive case (the 2026-10-09 incident shape,
    /// modeled): the ledger stays FRESH — exactly the unexplained residual
    /// that blinded the passive tier for 9 minutes — while every demanding
    /// roundtrip never resolves (the blackholed/wedged shape: only the
    /// probe-level deadline can end it). Three consecutive strikes → the
    /// probe cancels with the `Unanswered` attribution, without any help
    /// from the silence budget. A silence-gated demanding tier would never
    /// fire here.
    #[tokio::test(start_paused = true)]
    async fn demanding_probe_kills_a_fresh_ledger_session_when_answers_never_arrive() {
        let slot = SessionSlot::new();
        let attempt_token = CancellationToken::new();
        let note = Arc::new(AttemptDeathNote::default());
        slot.install(Arc::new(ProbeBackend {
            // Fresh forever (the wall clock is real; the budget is huge):
            // the passive tier can never fire in this test.
            liveness: Some(liveness(unix_millis_now(), 3_600_000)),
            answers: std::sync::Mutex::new(VecDeque::from(vec![ProbeAnswer::Hang])),
        }))
        .await;

        let probe = tokio::spawn(out_of_tree_liveness_probe(
            slot.clone(),
            attempt_token.clone(),
            Arc::clone(&note),
            fast_probe(),
            "test-node".to_string(),
            std::sync::Arc::new(crate::agent::connection_quality::ConnectionRings::new()),
        ));
        // Paused clock auto-advances through the ticks, demands and their
        // deadlines; three strikes ≈ 3×(10+30)ms of virtual time.
        let verdict = tokio::time::timeout(Duration::from_secs(5), probe).await;
        assert!(
            verdict.is_ok(),
            "the demanding tier must reach its verdict (3 unanswered roundtrips)"
        );

        assert!(attempt_token.is_cancelled());
        match note.take() {
            // The ledger was installed at test start: the diagnostic
            // silence is wall-clock jitter, only its smallness matters.
            Some(DeathCause::Unanswered { strikes, silent_ms }) => {
                assert_eq!(strikes, 3);
                assert!(silent_ms < 5_000, "silent {silent_ms}ms");
            }
            other => panic!("expected the unanswered-demand attribution, got {other:?}"),
        }
    }

    /// Strike reset semantics: strikes reset on NOTHING but an answered
    /// roundtrip. A repeating plan of Err,Err,Ok never reaches three
    /// consecutive strikes, so the probe must not cancel no matter how
    /// many demands elapse — proof that a flapping-but-alive path (answers
    /// interspersed) is not torn down.
    #[tokio::test(start_paused = true)]
    async fn demanding_probe_resets_strikes_on_an_answered_roundtrip() {
        let slot = SessionSlot::new();
        let attempt_token = CancellationToken::new();
        let note = Arc::new(AttemptDeathNote::default());
        slot.install(Arc::new(ProbeBackend {
            liveness: Some(liveness(unix_millis_now(), 3_600_000)),
            answers: std::sync::Mutex::new(VecDeque::from(vec![
                ProbeAnswer::Err,
                ProbeAnswer::Err,
                ProbeAnswer::Ok,
            ])),
        }))
        .await;

        let probe = tokio::spawn(out_of_tree_liveness_probe(
            slot,
            attempt_token.clone(),
            Arc::clone(&note),
            fast_probe(),
            "test-node".to_string(),
            std::sync::Arc::new(crate::agent::connection_quality::ConnectionRings::new()),
        ));
        // Give the loop far more virtual time than three strike cycles.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            !attempt_token.is_cancelled(),
            "interspersed answers must keep the session alive"
        );
        assert_eq!(note.take(), None);
        probe.abort();
    }

    /// An empty slot (establishment/backoff) and a no-signal backend park
    /// BOTH tiers of the probe: no cancellation, no verdict, and no demands
    /// fired against a backend that opted out of decidability.
    #[tokio::test]
    async fn probe_stays_out_of_the_way_without_a_dead_decidable_signal() {
        // Empty slot
        let slot = SessionSlot::new();
        let token = CancellationToken::new();
        let note = Arc::new(AttemptDeathNote::default());
        let probe = tokio::spawn(out_of_tree_liveness_probe(
            slot.clone(),
            token.clone(),
            Arc::clone(&note),
            fast_probe(),
            "test-node".to_string(),
            std::sync::Arc::new(crate::agent::connection_quality::ConnectionRings::new()),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!token.is_cancelled(), "empty slot must not trip the probe");
        assert_eq!(note.take(), None);

        // Backend without a death-decidable silence form (None liveness)
        slot.install(Arc::new(ProbeBackend {
            liveness: None,
            answers: std::sync::Mutex::new(VecDeque::from(vec![ProbeAnswer::Err])),
        }))
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !token.is_cancelled(),
            "a None-liveness backend must not trip the probe"
        );
        assert_eq!(note.take(), None);
        probe.abort();
    }
}
