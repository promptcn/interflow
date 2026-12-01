//! Agent lifecycle management: unified eviction primitive, global heartbeat
//! supervision loop.
//!
//! Background (2026-09-11 permanent 502 incident + 2026-09-13 7.5-hour
//! data-plane stall): the old implementation spawned a stray heartbeat task
//! per agent (ownerless JoinHandle, zero logs on the happy path); once such a
//! task vanished nobody knew — `last_pong` stayed frozen at registration time
//! with nobody declaring death, and the hub fell silent for 7.5 hours
//! (mechanism B).
//! Now replaced with a **single global
//! supervision loop** hosted by the task group of
//! [`crate::hub::server::HubServer`], with an outer self-healing wrapper
//! guaranteeing that its death is always logged, counted, and restarted.
//!
//! Data-plane semantics of the heartbeat (root fix, 2026-09-13): Ping is
//! dispatched via `/poll` (the hub→agent data plane), and Pong travels back
//! as an uplink frame on `/stream/up` (the agent→hub data plane, see the
//! Pong branch in [`crate::hub::upload`]) — one heartbeat cycle proves both
//! data paths; a stall in either direction surfaces as loss-of-contact
//! eviction within `interval*(max_missed+1)`.
//!
//! This module remains the convergence point of the four death signals (data
//! send timeout / poll disconnect grace timeout / heartbeat loss / QUIC
//! disconnect); all of them complete cleanup through the single mutation
//! funnel [`remove_agent_if_current`], each carrying the credential of the
//! registration it was armed against ([`SessionWitness`]: the session Arc +
//! its circuit at arming time). There is no other path that removes a
//! registry entry — a new death-signal source must enter through this
//! funnel, and its entry event gets a lifecycle-matrix e2e row
//! 1. credential check (compare-before-mutate over the armed epoch, see
//!    [`interflow_contract::generation`]): void the removal unless the
//!    registry entry is still the same Arc AND still carries that circuit —
//!    covering BOTH re-registration shapes: a new-Arc takeover (h2 implicit
//!    re-register) fails the `Arc::ptr_eq` check, and a replace-in-place
//!    re-register (h2 `/register` and QUIC registration alike) reuses the
//!    very Arc but rotates the circuit (2026-10-11 stale-watcher incident:
//!    the old check could not see the second shape and severed the live
//!    successor);
//! 2. advance the generation + clear rx — residual poll streams end via the
//!    generation self-check; closing the channel unblocks every blocked
//!    `send().await` immediately;
//! 3. sweep orphan streams + reset the per-agent count.
//!
//! An evicted agent's next `/poll` implicitly re-registers it (see
//! [`crate::hub::poll`]); the agent side self-heals with zero cooperation.

use crate::hub::service::HubService;
use crate::hub::state::{AgentSession, HubState, SessionWitness, TunnelData};
use bytes::Bytes;
use interflow_contract::generation::{GenerationalHandle, Verdict};
use interflow_core::protocol::{CircuitToken, FLAG_HUB_ORIGIN, FrameOrigin, StreamId};
use interflow_core::security::AuditKind;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, trace, warn};

// Poll interval while heartbeats are disabled and the summary-log period
// are single-sourced in core `config::params::liveness`
// (`HEARTBEAT_DISABLED_POLL` / `HEARTBEAT_SUMMARY_PERIOD`).
use interflow_core::config::params::liveness::{HEARTBEAT_DISABLED_POLL, HeartbeatCadence};

/// Restart delay after the supervision loop exits abnormally.
const HEARTBEAT_SUPERVISOR_RESTART_DELAY: Duration = Duration::from_secs(1);

/// One heartbeat cadence snapshot. The single-lock invariant: the interval
/// decides the sleep and the cadence decides the dead line — a torn read
/// between two lock acquisitions could pair values from different reloads.
/// Shared verbatim by the h2 supervision loop and the per-connection QUIC
/// heartbeat.
pub(crate) fn cadence_snapshot(config: &crate::config::HubConfig) -> Option<HeartbeatCadence> {
    config
        .heartbeat
        .enabled
        .then(|| HeartbeatCadence::from(&config.heartbeat))
}

/// The effective sleep before the next heartbeat tick: the cadence interval
/// when enabled, the disabled-poll period while waiting for a hot reload.
pub(crate) const fn tick_sleep(cadence: Option<HeartbeatCadence>) -> Duration {
    match cadence {
        Some(c) => Duration::from_secs(c.interval_secs),
        None => HEARTBEAT_DISABLED_POLL,
    }
}

/// Death decision over a session's last Pong — the canonical dead-line
/// derivation (single source with the agent-side watchdog/stall derivations
/// in core params).
pub(crate) fn pong_expired(session: &AgentSession, cadence: &HeartbeatCadence) -> bool {
    session.last_pong.elapsed() > cadence.dead_line()
}

/// Removes an agent registration **iff the armed credential still speaks
/// for it** — the single mutation funnel for every death signal (send
/// timeout / poll grace timeout / heartbeat loss / QUIC disconnect /
/// connection-lost watcher).
///
/// The compare-before-mutate check runs through the generational-handle
/// contract ([`interflow_contract::generation`]): pointer identity alone
/// cannot guard this registry, because a replace-in-place re-registration
/// reuses the very `Arc` while rotating the circuit. The removal is voided —
/// leaving the live session untouched — when either re-registration shape
/// has taken over in the meantime; the residual-channel cleanup of a
/// superseded Arc still happens (its poll streams end via the generation
/// self-check). Attribution (log lines, `evicted` / `eviction_voided`
/// metrics, audit) is settled entirely inside this funnel, so no caller
/// re-reads shared state to explain what happened.
pub(crate) async fn remove_agent_if_current(
    h: &HubState,
    agent_id: &str,
    witness: SessionWitness,
    reason: &'static str,
) {
    // Credential check BEFORE any mutation (lock order matches
    // `register_quic_agent`: registry write → session read). Terminating or
    // removing before this check would hit the LIVE successor session in the
    // replace-in-place shape — the exact mechanism of the 2026-10-11
    // stale-watcher incident.
    let armed = GenerationalHandle::armed_at(agent_id, witness.circuit);
    enum Internal {
        Evict,
        /// Same Arc, circuit rotated: a re-registration took over in place.
        VoidedByRotation(CircuitToken),
        /// Entry replaced by a new Arc or already gone.
        VoidedByTakeover,
    }
    let outcome = {
        let mut agents = h.agents.write().await;
        match agents.get(agent_id) {
            Some(cur) if Arc::ptr_eq(cur, &witness.session) => {
                let current = cur.read().await.circuit;
                match armed.equal_epoch(&current) {
                    Verdict::Current => {
                        agents.remove(agent_id);
                        // The data-plane projection moves with the registry
                        // row (same critical section): post-eviction
                        // resolutions miss → NoTarget fast-fail.
                        h.remove_data_tx(agent_id);
                        // The row leaves the floor (presence → gone; a
                        // watermark-only row may remain via the pull
                        // ledger, now offline).
                        h.floor_clock.bump();
                        metrics::gauge!("interflow_hub_agents_registered")
                            .set(crate::hub::state::count_as_f64(agents.len()));
                        Internal::Evict
                    }
                    Verdict::Superseded(current) => Internal::VoidedByRotation(current),
                }
            }
            _ => Internal::VoidedByTakeover,
        }
    };
    match outcome {
        Internal::Evict => {
            // 1. Sever the session entry (see [`AgentSession::terminate`]) —
            //    the h2 pipes and, on a QUIC registration, the relay
            //    connection itself.
            witness.session.write().await.terminate(reason);

            // 2. Sweep orphan streams + notify peers + reset the per-agent
            //    count (reuses the register sweep).
            HubService::sweep_agent_streams(
                &h.agents,
                &h.active_streams,
                &h.stream_counts,
                agent_id,
            )
            .await;

            // A revoked circuit never comes back — every registration arm
            // refuses it at the core's gate — so its route leases die with
            // the eviction instead of the connection's eventual death (the
            // close above races the watcher's own by-circuit clear; belt
            // and braces). Other eviction reasons KEEP the leases: the
            // same circuit may implicitly re-register (h2) and the agent's
            // session-scoped route cache expects them.
            if reason == "credential_revoked" {
                h.route_leases
                    .write()
                    .await
                    .retain(|_, (lease_circuit, _, _)| *lease_circuit != witness.circuit);
            }

            // Planned unavailability: a node declared under maintenance
            // is EXPECTED to be down. The
            // registry cleanup is identical (the offline fact stands) but
            // the accounting is not an accident: no eviction metric, no
            // `evicted_total` move, its own audit kind — the
            // voided-eviction discipline applied to planned absence. A
            // credential revocation is a security event and outranks the
            // ops window (never exempted).
            let under_maintenance =
                h.maintenance.is_under(agent_id) && reason != "credential_revoked";
            if under_maintenance {
                metrics::counter!("interflow_hub_agent_maintenance_departed", "reason" => reason)
                    .increment(1);
                h.audit.record(
                    AuditKind::MaintenanceDeparture {
                        agent: agent_id.to_string(),
                        reason: reason.to_string(),
                    },
                    Some(witness.circuit.to_hex()),
                    None,
                );
                info!(
                    "agent circuit={} departed under declared maintenance (reason={reason}), \
                     orphan streams cleaned, eviction accounting exempted",
                    witness.circuit
                );
                return;
            }

            // Planned unavailability, second shape: the HUB itself is
            // shutting down. The shutdown token is cancelled before the
            // graceful drain closes the QUIC endpoint, so the connection
            // losses of every connected agent flow back through this
            // funnel as `quic_connection_closed` while the hub is already
            // on its way out — the agent did nothing wrong, and treating
            // that as an eviction put two misleading WARNs in the journal
            // on every hub restart (each one listed as NEW by the default
            // `doctor journal` run). Same treatment as maintenance: INFO,
            // its own metric and audit kind, no eviction accounting. A
            // credential revocation is a security event and outranks the
            // shutdown window (never exempted).
            let on_shutdown = h.shutdown.is_cancelled() && reason != "credential_revoked";
            if on_shutdown {
                metrics::counter!("interflow_hub_agent_shutdown_departed", "reason" => reason)
                    .increment(1);
                h.audit.record(
                    AuditKind::ShutdownDeparture {
                        agent: agent_id.to_string(),
                        reason: reason.to_string(),
                    },
                    Some(witness.circuit.to_hex()),
                    None,
                );
                info!(
                    "agent circuit={} departed on hub shutdown (reason={reason}), \
                     orphan streams cleaned, eviction accounting exempted",
                    witness.circuit
                );
                return;
            }
            metrics::counter!("interflow_hub_agent_evicted", "reason" => reason).increment(1);
            // The domain-counter twin of the metric above: the steady-state
            // face (`GET /snapshot`) reports it without a Prometheus scrape,
            // so "the acceptance window had zero evictions" is a product
            // query, not a dashboard one.
            h.evicted_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            h.audit.record(
                AuditKind::AgentEvicted {
                    circuit: witness.circuit.to_hex(),
                    agent: agent_id.to_string(),
                    reason: reason.to_string(),
                },
                Some(witness.circuit.to_hex()),
                None,
            );
            warn!(
                "agent circuit={} evicted (reason={reason}), orphan streams cleaned",
                witness.circuit
            );
        }
        Internal::VoidedByRotation(current) => {
            // The successor session lives on this very Arc: no terminate, no
            // sweep. Both circuits are logged so the journal pairs the
            // connection that actually died (the witness, also named by the
            // connection-lost log line) with the registration that survived —
            // the attribution split the 2026-10-11 case file asked for.
            metrics::counter!("interflow_hub_agent_eviction_voided", "reason" => reason)
                .increment(1);
            info!(
                "agent eviction voided (circuit={} superseded by re-registration \
                 circuit={current}): reason={reason}",
                witness.circuit
            );
        }
        Internal::VoidedByTakeover => {
            // The captured Arc is no longer the registry entry: severing it
            // only cleans up the dead registration's residual channels (its
            // poll streams end via the generation self-check; its QUIC
            // connection — superseded, never the current entry's — closes
            // with the same reason).
            witness.session.write().await.terminate(reason);
            metrics::counter!("interflow_hub_agent_eviction_voided", "reason" => reason)
                .increment(1);
            debug!(
                "agent eviction voided (entry already taken over by re-registration \
                 circuit={}): reason={reason}",
                witness.circuit
            );
        }
    }
}

/// Managed entry point of the heartbeat supervision loop: when the loop body
/// exits abnormally (including a panic), log it, count it, and restart.
///
/// The single lifeline of the hub's only heartbeat task — without this layer,
/// defects of the "heartbeat task silently vanishes" kind (2026-09-13,
/// mechanism B) would have no structural point of exposure. Normal exit
/// happens only on shutdown.
pub fn spawn_heartbeat_supervisor(
    h: std::sync::Arc<HubState>,
    tasks: &TaskTracker,
    shutdown: CancellationToken,
) {
    tasks.spawn(async move {
        // The watchdog row registers at SPAWN (not at the first tick, up
        // to one interval later): every registration bump completes
        // before the hub answers its first request, so a version read
        // after readiness attributes cleanly. The per-pass tick below
        // re-anchors the cadence if a config reload moves it.
        let initial_interval = {
            let cfg = h.config.read().await;
            tick_sleep(cadence_snapshot(&cfg)).as_secs().max(1)
        };
        h.watchdog.register(
            "heartbeat",
            initial_interval,
            u64::try_from(interflow_identity::expiry::now_unix()).unwrap_or(0),
        );
        loop {
            let inner = tokio::spawn(run_heartbeat_supervisor(h.clone(), shutdown.clone()));
            match inner.await {
                // Normal return = shutdown fired (the supervision loop only
                // exits on shutdown)
                Ok(()) => break,
                Err(e) => {
                    metrics::counter!("interflow_hub_heartbeat_supervisor_restarts").increment(1);
                    error!(
                        "heartbeat supervisor loop exited abnormally ({e}), restarting after {HEARTBEAT_SUPERVISOR_RESTART_DELAY:?}"
                    );
                    tokio::select! {
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(HEARTBEAT_SUPERVISOR_RESTART_DELAY) => {}
                    }
                }
            }
        }
    });
}

/// Global heartbeat loop: every tick iterates over all h2 agents, checks
/// liveness and dispatches Pings.
///
/// - Death is decided by `last_pong` (refresh points: registration / an
///   uplink Pong frame on `/stream/up`);
/// - QUIC sessions are skipped (control-stream Ping + quinn idle timeout
///   already cover them);
/// - Ping enqueue failure (poll channel full = direct evidence the poll
///   consumer has stalled) does not immediately declare death: once the
///   channel stays full for `max_missed` consecutive ticks, warn once
///   (episode style); the Pong outage itself ages out via `last_pong` and
///   goes through the normal eviction path.
async fn run_heartbeat_supervisor(h: std::sync::Arc<HubState>, shutdown: CancellationToken) {
    let mut tick: u64 = 0;
    // Per-agent consecutive-full counts (episode-style alerting; forgotten
    // once the agent disappears)
    let mut full_streaks: HashMap<String, u32> = HashMap::new();
    loop {
        // One config snapshot per tick (see [`cadence_snapshot`]).
        let cadence = {
            let cfg = h.config.read().await;
            cadence_snapshot(&cfg)
        };
        let sleep_for = tick_sleep(cadence);
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(sleep_for) => {}
        }
        // The watchdog row: the cadence anchor follows the config snapshot
        // (a reload that moves the interval re-anchors the silence
        // judgment on the next pass).
        h.watchdog.tick("heartbeat", sleep_for.as_secs().max(1), {
            u64::try_from(interflow_identity::expiry::now_unix()).unwrap_or(0)
        });
        let Some(cadence) = cadence else { continue };
        let deadline = cadence.dead_line();
        let summary_every = cadence.summary_ticks();
        tick += 1;

        // Process one by one after snapshotting: evict needs the registry
        // write lock, which cannot be held while holding the read lock
        let snapshot: Vec<(String, Arc<tokio::sync::RwLock<AgentSession>>)> = {
            let agents = h.agents.read().await;
            agents
                .iter()
                .map(|(id, st)| (id.clone(), st.clone()))
                .collect()
        };
        let mut pings = 0u64;
        let mut full = 0u64;
        let mut evicted = 0u64;
        let now_unix = interflow_identity::expiry::now_unix();
        // Proposal-TTL sweep rides the same tick: expiry is a transition
        // (one audit event per lapsed proposal), not a per-proposal timer.
        if let Some(proposals) = h.proposals.clone() {
            proposals.sweep_expired(&h, now_unix.max(0).cast_unsigned());
        }
        for (agent_id, state) in &snapshot {
            let (alive, tx, is_quic, circuit, leaf_validity) = {
                let st = state.read().await;
                (
                    !pong_expired(&st, &cadence),
                    st.tx.clone(),
                    st.quic.is_some(),
                    st.circuit,
                    st.leaf_validity_unix,
                )
            };
            // Credential-expiry phasing — both planes, ahead of the h2-only
            // heartbeat path below. Symmetric state-transfer accounting (see
            // [`crate::hub::state::SharedExpiryLedger`]): a phase crossing
            // logs + audits once; an agent sitting in a phase is silence.
            if let Some(t) = crate::hub::state::expiry_transition(
                &h.expiry_ledger,
                agent_id,
                leaf_validity,
                now_unix,
            ) {
                // A transition implies the validity window was Some (the
                // check returns None otherwise).
                let (not_before, not_after) =
                    leaf_validity.expect("a transition implies the validity window was Some");
                h.audit.record(
                    AuditKind::CredentialExpiry {
                        agent: t.agent.clone(),
                        phase: t.health.phase.as_str().to_string(),
                        remaining_secs: t.health.remaining_secs,
                        not_after_unix: not_after,
                    },
                    Some(t.agent.clone()),
                    None,
                );
                let remaining =
                    interflow_identity::expiry::format_remaining(t.health.remaining_secs);
                match t.health.phase {
                    interflow_identity::expiry::LeafPhase::Critical => {
                        warn!(
                            agent = %t.agent,
                            remaining = %remaining,
                            not_after_unix = not_after,
                            "credential_expiry: less than 10% of the agent's leaf lifetime \
                             remains (or expired) — the node will stop serving at expiry; \
                             rotate before then"
                        );
                    }
                    interflow_identity::expiry::LeafPhase::Warn => {
                        info!(
                            agent = %t.agent,
                            remaining = %remaining,
                            not_after_unix = not_after,
                            "credential_expiry: less than 20% of the agent's leaf lifetime \
                             remains — rotate with `interflow-cli rotate`"
                        );
                    }
                    interflow_identity::expiry::LeafPhase::Healthy => {
                        info!(
                            agent = %t.agent,
                            not_before_unix = not_before,
                            "credential_expiry: back to healthy (rotation landed, hub-side \
                             evidence)"
                        );
                    }
                }
            }
            if is_quic {
                continue;
            }
            if !alive {
                warn!(
                    "agent circuit={circuit} heartbeat lost (no Pong for >{deadline:?}), evicting"
                );
                full_streaks.remove(agent_id);
                remove_agent_if_current(
                    &h,
                    agent_id,
                    SessionWitness {
                        session: state.clone(),
                        circuit,
                    },
                    "heartbeat_missed",
                )
                .await;
                evicted += 1;
                continue;
            }
            let ping = TunnelData {
                stream_id: StreamId::ZERO,
                origin: FrameOrigin::Hub,
                stream_type: interflow_core::protocol::FrameType::Ping,
                flags: FLAG_HUB_ORIGIN,
                data: Bytes::new(),
            };
            match tx.try_send(ping) {
                Ok(()) => {
                    pings += 1;
                    metrics::counter!("interflow_hub_heartbeat_pings_sent").increment(1);
                    full_streaks.remove(agent_id);
                    trace!("agent circuit={circuit} heartbeat Ping enqueued");
                }
                Err(e) => {
                    full += 1;
                    metrics::counter!("interflow_hub_heartbeat_ping_enqueue_full").increment(1);
                    let streak = full_streaks.entry(agent_id.clone()).or_insert(0);
                    *streak += 1;
                    // Warn once when first reaching max_missed; sustained
                    // fullness is closed out by last_pong aging
                    if *streak == cadence.max_missed.max(1) {
                        warn!(
                            "agent circuit={circuit} heartbeat Ping failed to enqueue {streak} times in a row\
                             (poll channel full, consumer most likely stalled)"
                        );
                    }
                    trace!("agent circuit={circuit} heartbeat Ping enqueue failed: {e}");
                }
            }
        }
        if !full_streaks.is_empty() {
            full_streaks.retain(|id, _| snapshot.iter().any(|(sid, _)| sid == id));
        }
        if tick.is_multiple_of(u64::from(summary_every)) {
            info!(
                "heartbeat supervisor: agents={} ping={pings} full={full} evicted={evicted} (tick #{tick})",
                snapshot.len()
            );
        }
    }
}
