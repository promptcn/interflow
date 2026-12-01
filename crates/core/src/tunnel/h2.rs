//! HTTP/2 tunnel backend: `POST /stream/up` (uplink, streaming) + `GET /poll` (downlink, streaming).
//!
//! Wire semantics (2026-09-12 uplink streaming — the mirror of `/poll`):
//! - The uplink is one long-lived `POST /stream/up` whose request body is
//!   written frame by frame with the existing frame codec
//!   ([`crate::protocol::frame`]). The previous "one full HTTP exchange per
//!   frame" shape pinned single-stream throughput at 1/RTT (measured
//!   ~172µs/frame for a 64B datagram on loopback).
//! - Direction semantics live at the frame layer's flags: response-direction
//!   frames carry `FLAG_RESPONSE` (with the zero circuit marker); request
//!   direction carries the random circuit token negotiated at registration.
//! - The Open frame carries stream-creation metadata: `FLAG_UDP` is set per
//!   protocol, and the payload is a route token.
//! - Upload response body ending = death signal: the agent immediately
//!   rebuilds the upload (implicit re-registration on the hub side heals it,
//!   fully symmetric with a `/poll` disconnect); the h2 connection itself
//!   dying → session-level reconnect (existing path).
//! - Downlink unchanged: a frame stream over the long `/poll` response; hub
//!   heartbeat Pings are intercepted and answered at the decode layer.
//!
//! Error signaling: frame-level rejection (ACL / stream quota / target not
//! registered) no longer has a per-frame HTTP status — the hub sends a
//! hub-origin Close frame over `/poll` (the stream id in the header, the u8
//! reason code in the payload), and the pump side reuses the existing Close
//! stream-teardown path. `send_open` returning Ok only means the frame
//! entered the uplink channel.

use crate::error::{InterflowError, Result};
use crate::protocol::{
    CircuitToken, CloseReason, FrameOrigin, FrameType, RouteToken, StreamId, StreamProto,
    frame as wire,
};
use crate::tunnel::agent::H2Liveness;
use crate::tunnel::chunking::ChunkHygiene;
use crate::tunnel::session_tasks::{Beat, SessionTasks, beat_interval};
use crate::tunnel::transport::{
    DeliverOutcome, SteadyStateLiveness, TunnelData, TunnelDispatch, TunnelTransport,
    unix_millis_now,
};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper::client::conn::http2::SendRequest;
use hyper::{Request, StatusCode};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use tokio::sync::{Mutex, mpsc};
use tokio::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// The h2 request body type.
///
/// The request body of the streaming uplink POST shares this type parameter
/// (`SendRequest<H2RequestBody>`) with empty-body requests such as `/poll`
/// and `/register`.
pub type H2RequestBody = BoxBody<Bytes, InterflowError>;

/// Capacity (in frames) of the uplink frame channel. Mirrors the `/poll`
/// downlink channel capacity; when full, `send().await` applies backpressure
/// to the pump and ultimately to the TCP/UDP source.
const UPLOAD_CHANNEL_CAP: usize = 256;

/// Builds an empty request body (shared by bodyless requests such as `/poll` and `/register`).
pub fn empty_request_body() -> H2RequestBody {
    http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// One upstream frame as two segments: the fixed 41-byte header and the
/// payload `Bytes` (which stays zero-copy from the tunnel data path).
///
/// One channel element per frame keeps frame boundaries atomic across
/// concurrent senders — the reason the old per-send tokio Mutex existed is
/// gone; the slot lock (std, never held across an await) only hands out
/// the current sender while the upload loop rebuilds.
type UpChunk = (Bytes, Bytes);

/// The HTTP/2 tunnel backend.
pub(crate) struct H2Tunnel {
    circuit: CircuitToken,
    /// Session-termination token (a same-node clone passed in at construction): `shutdown()` cancels it,
    /// stopping the upload/poll background tasks.
    token: CancellationToken,
    dispatch: Arc<TunnelDispatch>,
    /// The uplink frame writer end. Replaced wholesale by the upload task each
    /// time it rebuilds the stream; during an upload death gap the channel is
    /// already closed, so `send` errors → the pump tears the stream down (TCP
    /// semantics, no silent frame drops).
    up_tx: Arc<StdMutex<mpsc::Sender<UpChunk>>>,
    /// Shared h2 request sender used for route-lease control requests.
    sender: Arc<Mutex<SendRequest<H2RequestBody>>>,
    /// Semantic target → opaque route token, valid for this h2 session only.
    routes: StdMutex<HashMap<String, RouteToken>>,
    /// Unix millis of the last inbound frame on the poll stream — the
    /// task-independent receive-liveness ledger
    /// ([`SteadyStateLiveness`]). Frozen (not cleared) when the poll task
    /// dies or wedges: a frozen ledger is itself the death signal the
    /// out-of-tree probe reads.
    last_rx: Arc<AtomicU64>,
    /// The negotiated poll receive-side watchdog (a task-independent copy —
    /// the out-of-tree silence budget is derived from it, see
    /// [`H2Tunnel::steady_state_liveness`]).
    poll_watchdog: Duration,
}

/// How one h2 poll round ended. Cancellation is modeled as its own outcome
/// instead of being folded into the failure shape: a user Stop observed
/// mid-drain is neither success nor failure, and feeding it into the retry
/// accounting produced an orphan "retrying connection in 200ms…" log line
/// for a backoff the very next await cancelled (the 2026-09-18 GUI
/// papercut).
enum PollOutcome {
    /// The stream was consumed to its end: the connection lived, retry
    /// pacing resets.
    Drained,
    /// The round failed before or during consumption: count it, log, back
    /// off.
    Failed,
    /// Shutdown was observed inside the drain: exit without bookkeeping.
    Cancelled,
}

/// The `Retry-After` a rejection carried, as an error-text suffix — the
/// report loops parse it back to space their retries (a 429 with a
/// server-derived interval; absent on old hubs, whose fixed `60` the
/// suffix then simply reports).
fn retry_after_suffix(headers: &http::HeaderMap) -> String {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map_or_else(String::new, |v| format!(" (Retry-After: {v}s)"))
}

impl H2Tunnel {
    /// Resolves (and caches) one semantic target into a session-scoped route
    /// token via the h2 control endpoint.
    async fn resolve_route(&self, target_agent: &str) -> Result<RouteToken> {
        let cached = self
            .routes
            .lock()
            .map_err(|_| InterflowError::protocol("route cache poisoned"))?
            .get(target_agent)
            .copied();
        if let Some(route) = cached {
            return Ok(route);
        }
        if target_agent.len() > 256 {
            return Err(InterflowError::protocol("route target is too long"));
        }
        let body = http_body_util::Full::new(Bytes::copy_from_slice(target_agent.as_bytes()))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/route")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build route request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("route lease timed out"))??;
        if response.status() != StatusCode::OK {
            return Err(InterflowError::connection(format!(
                "route lease rejected: {}",
                response.status()
            )));
        }
        let body = response.into_body().collect().await?;
        let parsed = crate::tunnel::negotiation::RouteResponse::parse(&body.to_bytes())?;
        self.routes
            .lock()
            .map_err(|_| InterflowError::protocol("route cache poisoned"))?
            .insert(target_agent.to_owned(), parsed.route_token);
        Ok(parsed.route_token)
    }

    /// Pulls the hub's current signed policy bundle (`GET /policy`) over
    /// this session's control plane — the policy watcher's zero-touch
    /// distribution channel, as a conditional request: `seen` is the
    /// generation the caller already holds, sent as `x-policy-seen`; a hub
    /// serving at or below it answers `304`, whose `x-policy-generation`
    /// header names the serving generation (kept for watermark-inversion
    /// detection; **required** — a 304 without it is a protocol violation,
    /// not a zero) — decoding as
    /// [`PolicyPull::UpToDate`](crate::tunnel::transport::PolicyPull). A
    /// `404` means the hub carries no policy face —
    /// [`PolicyPull::NoPolicyFace`](crate::tunnel::transport::PolicyPull).
    /// The caller verifies any served bytes against its own trust anchor.
    pub async fn pull_policy_h2(&self, seen: u64) -> Result<crate::tunnel::transport::PolicyPull> {
        let request = Request::builder()
            .method("GET")
            .uri("/policy")
            .header("x-circuit-token", self.circuit.to_hex())
            .header("x-policy-seen", seen.to_string())
            .body(empty_request_body())
            .map_err(|e| {
                InterflowError::connection("failed to build policy request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("policy pull timed out"))??;
        if response.status() == StatusCode::NOT_FOUND {
            // 404 = this hub carries no policy face — an explicit state with
            // no generation to report, never a zero-generation "up to date".
            return Ok(crate::tunnel::transport::PolicyPull::NoPolicyFace);
        }
        if response.status() == StatusCode::NOT_MODIFIED {
            // 304 = nothing newer than the caller's watermark. The serving
            // generation header is mandatory: paired builds always send it,
            // so its absence is a protocol violation (fail-closed), not a
            // "zero" to be conflated with a real generation.
            let hub_generation = response
                .headers()
                .get("x-policy-generation")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    InterflowError::protocol("policy pull 304 lacks the x-policy-generation header")
                })?;
            return Ok(crate::tunnel::transport::PolicyPull::UpToDate { hub_generation });
        }
        if response.status() != StatusCode::OK {
            return Err(InterflowError::connection(format!(
                "policy pull rejected: {}",
                response.status()
            )));
        }
        let headers = response.headers();
        let generation = headers
            .get("x-policy-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| {
                InterflowError::protocol("policy pull response lacks a generation".to_string())
            })?;
        let signature = headers
            .get("x-policy-signature")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                InterflowError::protocol("policy pull response lacks a signature".to_string())
            })?;
        let signature = hex::decode(signature.trim()).map_err(|e| {
            InterflowError::protocol("policy signature is not hex".to_string()).with_source(e)
        })?;
        let body = response.into_body().collect().await?;
        Ok(crate::tunnel::transport::PolicyPull::Update(
            crate::tunnel::PolicyFetch {
                body: body.to_bytes(),
                signature,
                generation,
            },
        ))
    }

    /// Fetches the tenant's registered agents (`GET /agents`) over this
    /// session's control plane — the h2 face of the peer-observability
    /// read. Rides the session connection with the circuit header, exactly
    /// like [`Self::pull_policy_h2`]; the body is the same JSON array the
    /// operator's curl sees, decoded into the transport-uniform
    /// [`PeerInfo`](crate::tunnel::transport::PeerInfo) shape.
    pub async fn list_agents_h2(&self) -> Result<Vec<crate::tunnel::transport::PeerInfo>> {
        let request = Request::builder()
            .method("GET")
            .uri("/agents")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(empty_request_body())
            .map_err(|e| {
                InterflowError::connection("failed to build agents request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("agents list timed out"))??;
        if response.status() != StatusCode::OK {
            return Err(InterflowError::connection(format!(
                "agents list rejected: {}",
                response.status()
            )));
        }
        let body = response.into_body().collect().await?;
        serde_json::from_slice(&body.to_bytes()).map_err(|e| {
            InterflowError::protocol("agents list payload is not the peer shape".to_string())
                .with_source(e)
        })
    }

    /// The h2 face of the demanding liveness roundtrip (`GET /ping`): an
    /// empty body-only answer whose arrival within the internal deadline is
    /// the only proof the path carries our questions back. Rides the session
    /// connection with the circuit header, like [`Self::list_agents_h2`].
    pub async fn liveness_roundtrip_h2(&self) -> Result<()> {
        let request = Request::builder()
            .method("GET")
            .uri("/ping")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(empty_request_body())
            .map_err(|e| {
                InterflowError::connection("failed to build liveness ping request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("liveness ping timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let suffix = retry_after_suffix(response.headers());
            return Err(InterflowError::connection(format!(
                "liveness ping rejected: {status}{suffix}"
            )));
        }
        Ok(())
    }

    /// Submits one self-service stream proposal (`POST /proposals`) over
    /// this session's control plane — the h2 face of the kube-CSR-shaped
    /// proposal flow. Rides the session connection with the circuit
    /// header, like the route lease; the body is the JSON request, the
    /// answer the JSON outcome.
    pub async fn submit_proposal_h2(
        &self,
        request: &crate::tunnel::transport::StreamProposalRequest,
    ) -> Result<crate::tunnel::transport::ProposalSubmitOutcome> {
        let payload = serde_json::to_vec(request).map_err(|e| {
            InterflowError::protocol("proposal request encode failed".to_string()).with_source(e)
        })?;
        let body = http_body_util::Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/proposals")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build proposal request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("proposal submission timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let text = response
                .into_body()
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(InterflowError::connection(format!(
                "proposal submission rejected: {status} — {text}"
            )));
        }
        let body = response.into_body().collect().await?;
        serde_json::from_slice(&body.to_bytes()).map_err(|e| {
            InterflowError::protocol("proposal outcome payload is malformed".to_string())
                .with_source(e)
        })
    }

    /// Fetches this node's own proposals (`GET /proposals/mine`) — the
    /// receipts face on the h2 side.
    pub async fn my_proposals_h2(&self) -> Result<Vec<crate::tunnel::transport::ProposalReceipt>> {
        let request = Request::builder()
            .method("GET")
            .uri("/proposals/mine")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(empty_request_body())
            .map_err(|e| {
                InterflowError::connection("failed to build proposals-mine request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("proposals-mine timed out"))??;
        if response.status() != StatusCode::OK {
            return Err(InterflowError::connection(format!(
                "proposals-mine rejected: {}",
                response.status()
            )));
        }
        let body = response.into_body().collect().await?;
        serde_json::from_slice(&body.to_bytes()).map_err(|e| {
            InterflowError::protocol("proposal receipts payload is malformed".to_string())
                .with_source(e)
        })
    }

    /// One stream-intent exchange (`POST /streams/intent`) over this
    /// session's control plane — the h2 face of the intent watcher's
    /// convergence loop. Rides the session connection with the circuit
    /// header, like the proposals ops; the body is the JSON report of
    /// this node's paused stream names, the answer the pending ops.
    pub async fn exchange_stream_intents_h2(
        &self,
        report: &crate::tunnel::transport::StreamIntentReport,
    ) -> Result<crate::tunnel::transport::StreamIntentOps> {
        let payload = serde_json::to_vec(report).map_err(|e| {
            InterflowError::protocol("stream-intent report encode failed".to_string())
                .with_source(e)
        })?;
        let body = http_body_util::Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/streams/intent")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build stream-intent request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("stream-intent exchange timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let retry_after = retry_after_suffix(response.headers());
            let text = response
                .into_body()
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(InterflowError::connection(format!(
                "stream-intent exchange rejected: {status} — {text}{retry_after}"
            )));
        }
        let body = response.into_body().collect().await?;
        serde_json::from_slice(&body.to_bytes()).map_err(|e| {
            InterflowError::protocol("stream-intent ops payload is malformed".to_string())
                .with_source(e)
        })
    }

    /// One out-of-band target-recovery notice (`POST /breakers/recovered`)
    /// over this session's control plane — the h2 face of the recovery
    /// prober's push. Same carriage as the intent exchange (session
    /// connection + circuit header); an old hub answers 404, which the
    /// caller treats as "notice dropped, harmless" (the receiver's
    /// cooldown-based recovery remains the fallback).
    pub async fn report_target_recovered_h2(
        &self,
        notice: &crate::tunnel::transport::TargetRecoveredNotice,
    ) -> Result<crate::tunnel::transport::TargetRecoveredAck> {
        let payload = serde_json::to_vec(notice).map_err(|e| {
            InterflowError::protocol("target-recovery notice encode failed".to_string())
                .with_source(e)
        })?;
        let body = http_body_util::Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/breakers/recovered")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build target-recovery request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("target-recovery notice timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let text = response
                .into_body()
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(InterflowError::connection(format!(
                "target-recovery notice rejected: {status} — {text}"
            )));
        }
        let body = response.into_body().collect().await?;
        serde_json::from_slice(&body.to_bytes()).map_err(|e| {
            InterflowError::protocol("target-recovery ack payload is malformed".to_string())
                .with_source(e)
        })
    }

    /// One CRL-poll liveness report (`POST /crls/liveness`) over this
    /// session's control plane — the h2 face of the renewal reporter's
    /// push. Same carriage as the intent exchange (session connection +
    /// circuit header); the body is this node's current liveness level,
    /// the answer a bare 204-style ack (an empty 200 body). An old hub
    /// answers 404, which the reporter treats as one dropped sample —
    /// the level re-arrives with the next report.
    pub async fn report_crl_liveness_h2(
        &self,
        report: &crate::tunnel::transport::CrlLivenessReport,
    ) -> Result<()> {
        let payload = serde_json::to_vec(report).map_err(|e| {
            InterflowError::protocol("CRL-liveness report encode failed".to_string()).with_source(e)
        })?;
        let body = http_body_util::Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/crls/liveness")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build CRL-liveness request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("CRL-liveness report timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let text = response
                .into_body()
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(InterflowError::connection(format!(
                "CRL-liveness report rejected: {status} — {text}"
            )));
        }
        // The ack carries no payload — landing IS the confirmation.
        let _body = response.into_body().collect().await?;
        Ok(())
    }

    /// One node-status report (`POST /node/status`) over this session's
    /// control plane — the h2 face of the node-status reporter's push
    /// (same carriage and ack discipline as the CRL-liveness report; an
    /// old hub's 404 is one dropped sample, the levels re-arrive).
    pub async fn report_node_status_h2(
        &self,
        report: &crate::tunnel::transport::NodeStatusReport,
    ) -> Result<()> {
        let payload = serde_json::to_vec(report).map_err(|e| {
            InterflowError::protocol("node-status report encode failed".to_string()).with_source(e)
        })?;
        let body = http_body_util::Full::new(Bytes::from(payload))
            .map_err(|never| match never {})
            .boxed();
        let request = Request::builder()
            .method("POST")
            .uri("/node/status")
            .header("x-circuit-token", self.circuit.to_hex())
            .body(body)
            .map_err(|e| {
                InterflowError::connection("failed to build node-status request".to_string())
                    .with_source(e)
            })?;
        let future = {
            let mut sender = self.sender.lock().await;
            sender.ready().await?;
            sender.send_request(request)
        };
        let response = tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .map_err(|_| InterflowError::connection("node-status report timed out"))??;
        if response.status() != StatusCode::OK {
            let status = response.status();
            let retry_after = retry_after_suffix(response.headers());
            let text = response
                .into_body()
                .collect()
                .await
                .map(|b| String::from_utf8_lossy(&b.to_bytes()).to_string())
                .unwrap_or_default();
            return Err(InterflowError::connection(format!(
                "node-status report rejected: {status} — {text}{retry_after}"
            )));
        }
        // The ack carries no payload — landing IS the confirmation.
        let _body = response.into_body().collect().await?;
        Ok(())
    }

    /// Creates the tunnel backend from an established HTTP/2 connection.
    ///
    /// Registration is done by the caller (`AgentClient`); this method only
    /// takes over the connection and starts the two background tasks: the
    /// uplink stream and the downlink poll. When `shutdown` is cancelled the
    /// tasks exit and release the connection (otherwise the connection stays
    /// open, and after the same agent_id restarts, the old tasks would contend
    /// with the new instance for hub-side resources).
    ///
    /// `liveness` (see [`H2Liveness`]) decides the data-plane heartbeat
    /// shape: the poll receive-side watchdog, the Pong return path, and the
    /// critical-task stall timeout. `tasks` owns the session token (the
    /// cascade target of the death contract) and the task tracker.
    pub fn new(
        circuit: CircuitToken,
        hub_url: &str,
        sender: SendRequest<H2RequestBody>,
        tasks: &SessionTasks,
        liveness: H2Liveness,
    ) -> Self {
        let tasks = tasks.clone();
        let shutdown = tasks.token().clone();
        let sender = Arc::new(Mutex::new(sender));
        let dispatch = Arc::new(TunnelDispatch::new());
        // Pre-build the first-round frame channel: sends that happen before the
        // upload is established buffer there (instead of erroring) and flow out
        // as soon as the first request is up — eliminating the race in the
        // "tunnel constructed → upload ready" window.
        let (first_up_tx, first_up_rx) = mpsc::channel(UPLOAD_CHANNEL_CAP);
        let up_tx = Arc::new(StdMutex::new(first_up_tx));

        // Critical under the death contract: the task exiting for ANY reason
        // (return, panic, abort) ends the session for rebuild. Before the
        // 2026-09-16 hardening these were fire-and-forget spawns — an upload
        // or poll task death went entirely unobserved.
        let upload_sender = sender.clone();
        let upload_circuit = circuit;
        let upload_hub_url = hub_url.to_string();
        let upload_up_tx = up_tx.clone();
        let upload_shutdown = shutdown.clone();
        tasks.spawn_critical(
            "h2-upload",
            Some(liveness.task_stall_timeout),
            move |beat| {
                Self::run_upload_loop(
                    upload_sender,
                    upload_circuit,
                    upload_hub_url,
                    upload_up_tx,
                    upload_shutdown,
                    Some(first_up_rx),
                    liveness.establish_timeout,
                    liveness.task_stall_timeout,
                    beat,
                )
            },
        );

        let dispatch_for_poll = dispatch.clone();
        let circuit_for_poll = circuit;
        let hub_url_for_poll = hub_url.to_string();
        let up_tx_for_poll = up_tx.clone();
        let token_for_poll = shutdown.clone();
        let poll_tasks = tasks.clone();
        let sender_for_tunnel = sender.clone();
        // Receive-liveness ledger: construction follows a completed
        // registration exchange, so "now" is the honest initial freshness.
        let last_rx = Arc::new(AtomicU64::new(unix_millis_now()));
        let poll_last_rx = last_rx.clone();

        tasks.spawn_critical("h2-poll", Some(liveness.task_stall_timeout), move |beat| {
            async move {
                Self::run_poll_loop(
                    sender_for_tunnel,
                    circuit_for_poll,
                    hub_url_for_poll,
                    &dispatch_for_poll,
                    token_for_poll,
                    up_tx_for_poll,
                    liveness,
                    poll_last_rx,
                    poll_tasks,
                    liveness.task_stall_timeout,
                    beat,
                )
                .await;
                // Internal-cause cleanup (the second half of the termination
                // contract): poll exiting = this tunnel will receive no more
                // inbound frames = every consumer in the dispatch tables is
                // already dead-waiting — clear the tables in place to release
                // them (forwarders/pumps get None from recv() and exit, backend
                // fds released), without depending on the consumer remembering to
                // call shutdown(). Coexists idempotently with explicit shutdown().
                Self::release_all_streams(&dispatch_for_poll);
                debug!("data receive task finished");
            }
        });

        Self {
            circuit,
            token: shutdown,
            dispatch,
            up_tx,
            sender,
            routes: StdMutex::new(HashMap::new()),
            last_rx,
            poll_watchdog: liveness.poll_watchdog,
        }
    }

    /// Body of the termination contract: clears both dispatch tables with counts (idempotent).
    ///
    /// Shared by [`Self::shutdown`] (external cause: the consumer's teardown
    /// sequence) and poll-loop exit (internal cause: connection death /
    /// watchdog).
    fn release_all_streams(dispatch: &TunnelDispatch) {
        let req = dispatch.close_all_request_streams();
        let resp = dispatch.close_all_response_streams();
        if req + resp > 0 {
            metrics::counter!("interflow_agent_session_teardown_streams_killed_total")
                .increment(u64::try_from(req + resp).unwrap_or(u64::MAX));
            info!(
                "h2 tunnel teardown: released {req} request-direction / {resp} response-direction stranded streams \
                 (channel closed -> consumers exit in place)"
            );
        }
    }

    /// Writes one complete frame into the uplink channel (control-frame path: Open/Close etc., no large payload).
    async fn send_frame(
        &self,
        frame_type: FrameType,
        flags: u8,
        stream_id: StreamId,
        circuit: CircuitToken,
        payload: &[u8],
    ) -> Result<()> {
        let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN + payload.len());
        wire::encode_frame(frame_type, flags, stream_id, circuit, payload, &mut buf).ok_or_else(
            || {
                InterflowError::stream(
                    "frame encoding failed (flags/type-field contract violation)".to_string(),
                )
            },
        )?;
        self.send_up_bytes(buf.freeze()).await
    }

    /// Data-frame path: header and payload go in as ONE channel element —
    /// the payload `Bytes` reaches the h2 DATA frame zero-copy (the same
    /// shape as the hub-side `RxStream` downlink) and the frame boundary is
    /// atomic by construction (no interleave across concurrent senders).
    async fn send_data_frame(&self, stream_id: StreamId, flags: u8, data: Bytes) -> Result<()> {
        let circuit = if flags & crate::protocol::FLAG_RESPONSE != 0 {
            CircuitToken::ZERO
        } else {
            self.circuit
        };
        let mut header = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        wire::encode_frame_header(
            FrameType::Data,
            flags,
            stream_id,
            circuit,
            data.len(),
            &mut header,
        )
        .ok_or_else(|| {
            InterflowError::stream(
                "frame encoding failed (flags/type-field contract violation)".to_string(),
            )
        })?;
        self.send_up((header.freeze(), data)).await
    }

    /// One enqueue per frame: fetch the CURRENT sender under the std slot
    /// lock (never held across an await — the upload loop may be swapping a
    /// rebuilt channel), then await the bounded send outside it.
    async fn send_up(&self, chunk: UpChunk) -> Result<()> {
        let tx = self
            .up_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        tx.send(chunk).await.map_err(Self::up_closed)
    }

    async fn send_up_bytes(&self, bytes: Bytes) -> Result<()> {
        self.send_up((bytes, Bytes::new())).await
    }

    fn up_closed(_: mpsc::error::SendError<UpChunk>) -> InterflowError {
        InterflowError::connection(
            "upload stream unavailable (rebuilding or disconnected)".to_string(),
        )
    }

    /// The uplink long loop (mirror of `run_poll_loop`).
    ///
    /// Each round: obtain a frame channel (the first round reuses the
    /// pre-built channel from construction, later rounds create a new one and
    /// swap it in) → send the streaming `POST /stream/up` → await 200
    /// (non-2xx backs off and retries; 409 = an active upload already exists
    /// for this identity) → hang on the response body waiting for the death
    /// signal. When the response body ends (hub removal / preemption /
    /// disconnect), rebuild immediately — the hub-side `/stream/up` implicit
    /// re-registration covers the removal case, fully symmetric with `/poll`.
    ///
    /// Runs under the session death contract: exiting for any reason (this
    /// loop's own `break`s were already session-ending events) ends the
    /// session. `beat` + `stall_timeout` implement the stall heartbeat —
    /// every long wait below beats through [`Beat::during`], so a wedged
    /// (never-progressing) loop is caught even though its channel stays
    /// open and sends keep buffering as fake successes.
    #[allow(clippy::too_many_arguments)]
    async fn run_upload_loop(
        sender: Arc<Mutex<SendRequest<H2RequestBody>>>,
        circuit: CircuitToken,
        hub_url: String,
        up_tx_slot: Arc<StdMutex<mpsc::Sender<UpChunk>>>,
        shutdown: CancellationToken,
        mut first_rx: Option<mpsc::Receiver<UpChunk>>,
        establish_timeout: Duration,
        stall_timeout: Duration,
        beat: Beat,
    ) {
        const BASE_INTERVAL: Duration = Duration::from_millis(100);
        const MAX_INTERVAL: Duration = Duration::from_secs(5);
        let beat_every = beat_interval(stall_timeout);
        let mut consecutive_failures = 0u32;

        loop {
            beat.beat();
            // The first round reuses the channel pre-built at construction
            // (its tx is already in the slot; sends earlier than the 200
            // buffer there); every later round creates a new channel and
            // swaps it in only after success — on the failure path the tx is
            // dropped, the channel seals, and senders fail fast instead of
            // falling into a black hole.
            let (pending_tx, rx) = if let Some(rx) = first_rx.take() {
                (None, rx)
            } else {
                let (tx, rx) = mpsc::channel(UPLOAD_CHANNEL_CAP);
                (Some(tx), rx)
            };
            let body = StreamBody::new(ChunkHygiene::new(upload_body_stream(rx))).boxed();

            let builder = Request::builder()
                .method("POST")
                .uri(format!("{hub_url}/stream/up"))
                .header("x-circuit-token", circuit.to_hex());
            let req = match builder.body(body) {
                Ok(r) => r,
                Err(e) => {
                    error!("failed to build upload request: {e}");
                    break;
                }
            };

            // Build the request + send future within the same scope; the lock is released as soon as the future is extracted
            let resp_result = {
                let mut sender_locked = sender.lock().await;
                let ready = tokio::select! {
                    () = shutdown.cancelled() => break,
                    r = sender_locked.ready() => r,
                };
                if let Err(e) = ready {
                    error!("hub connection lost (upload): {e}");
                    break;
                }
                sender_locked.send_request(req)
            };

            // Send-establishment bound (the upload-side mirror of the poll
            // receive watchdog): the future raced only against shutdown
            // before, so a request that never resolves (hyper SendRequest
            // hang edge states after connection death included) parked this
            // loop forever. Healthy hubs answer headers immediately, so
            // exceeding the bound is a dead request path — cancel the
            // session token and let the supervisor rebuild.
            let resp = tokio::select! {
                () = shutdown.cancelled() => break,
                r = beat.during(beat_every, tokio::time::timeout(establish_timeout, resp_result)) => {
                    let Ok(resp) = r else {
                        metrics::counter!("interflow_agent_tunnel_establish_timeout_total", "stream" => "upload").increment(1);
                        warn!(
                            "upload stream request not answered within {establish_timeout:?} \
                             (no response headers), treating as connection death, rebuilding session"
                        );
                        shutdown.cancel();
                        break;
                    };
                    resp
                }
            };
            let resp = match resp {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    warn!("upload stream request rejected: {}", r.status());
                    consecutive_failures += 1;
                    Self::upload_backoff(
                        &shutdown,
                        BASE_INTERVAL,
                        MAX_INTERVAL,
                        consecutive_failures,
                        &beat,
                        beat_every,
                    )
                    .await;
                    continue;
                }
                Err(e) => {
                    error!("upload stream send failed: {e}");
                    consecutive_failures += 1;
                    Self::upload_backoff(
                        &shutdown,
                        BASE_INTERVAL,
                        MAX_INTERVAL,
                        consecutive_failures,
                        &beat,
                        beat_every,
                    )
                    .await;
                    continue;
                }
            };

            // 200: swap in this round's channel; the pump's send path recovers
            if let Some(tx) = pending_tx {
                *up_tx_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = tx;
            }
            if consecutive_failures > 0 {
                info!("upload stream rebuilt");
            }
            consecutive_failures = 0;

            // Fault injection: panic right after a round establishes (the
            // upload-task death scenario) or wedge in place (the stall
            // scenario — the channel was just swapped in, so uplink sends
            // buffer as fake successes; only a stall heartbeat catches it).
            crate::fault::trigger(crate::fault::FaultPoint::H2UploadLoopAfterEstablish);
            if crate::fault::stall(crate::fault::FaultPoint::H2UploadLoopStall) {
                std::future::pending::<()>().await;
            }

            // Response body ending = upload death signal (under normal
            // conditions this body never yields data frames; it only carries
            // the "alive" semantics; the hub ending it declares this upload
            // terminated)
            let mut body = resp.into_body();
            loop {
                let frame_res = tokio::select! {
                    () = shutdown.cancelled() => break,
                    f = beat.during(beat_every, body.frame()) => f,
                };
                match frame_res {
                    None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
            if shutdown.is_cancelled() {
                break;
            }
            // Seal the channel immediately: sends in the death gap fail fast
            // (the pump tears the stream down, TCP semantics); recovery comes
            // when the next round establishes a new channel
            {
                let (dead_tx, dead_rx) = mpsc::channel(1);
                drop(dead_rx);
                *up_tx_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = dead_tx;
            }
            info!("upload stream ended, rebuilding immediately");
        }
        debug!("upload task finished");
    }

    /// Uplink retry backoff (failure count is incremented by the caller; mirrors the poll loop's backoff discipline).
    /// Beats throughout — a backoff sleep is progress, not a stall.
    async fn upload_backoff(
        shutdown: &CancellationToken,
        base: Duration,
        max: Duration,
        consecutive_failures: u32,
        beat: &Beat,
        beat_every: Duration,
    ) {
        // Cancellation is not a retry: a Stop observed before the backoff
        // would log an orphan "retrying upload stream…" line for a sleep the
        // select then immediately abandons (the poll-loop mirror of this is
        // `PollOutcome::Cancelled`). The caller's next await observes the
        // token and exits.
        if shutdown.is_cancelled() {
            return;
        }
        let backoff_ms = compute_backoff_ms(base, consecutive_failures);
        let interval = max.min(Duration::from_millis(backoff_ms));
        warn!("retrying upload stream in {interval:?}...");
        tokio::select! {
            () = shutdown.cancelled() => {},
            () = beat.during(beat_every, tokio::time::sleep(interval)) => {}
        }
    }

    /// Starts the background polling task to receive data
    #[allow(clippy::too_many_arguments)]
    async fn run_poll_loop(
        sender: Arc<Mutex<SendRequest<H2RequestBody>>>,
        circuit: CircuitToken,
        hub_url: String,
        dispatch: &TunnelDispatch,
        shutdown: CancellationToken,
        up_tx: Arc<StdMutex<mpsc::Sender<UpChunk>>>,
        liveness: H2Liveness,
        last_rx: Arc<AtomicU64>,
        tasks: SessionTasks,
        stall_timeout: Duration,
        beat: Beat,
    ) {
        const BASE_INTERVAL: Duration = Duration::from_millis(100);
        const MAX_INTERVAL: Duration = Duration::from_secs(5);
        let beat_every = beat_interval(stall_timeout);
        let mut consecutive_failures = 0;
        let mut buffer = BytesMut::with_capacity(8192);

        loop {
            beat.beat();
            // Build the request + send future within the same scope; the sender lock is released as soon as the send future is extracted.
            let resp_result = {
                let mut sender_locked = sender.lock().await;
                let ready = tokio::select! {
                    () = shutdown.cancelled() => break,
                    r = sender_locked.ready() => r,
                };
                if let Err(e) = ready {
                    error!("hub connection lost: {}", e);
                    break;
                }
                match Self::build_poll_request(circuit, &hub_url) {
                    Ok(req) => Ok(sender_locked.send_request(req)),
                    Err(e) => {
                        error!("failed to prepare request: {}", e);
                        Err(())
                    }
                }
            };

            let outcome = match resp_result {
                Ok(fut) => {
                    // Send-establishment bound: same rationale as the upload
                    // loop's — the receive-side watchdog only starts once
                    // headers arrive, so a poll request that never resolves
                    // is invisible to it. Exceeding the bound cancels the
                    // session token (supervisor rebuild / direct-dialer
                    // fail-fast).
                    let resp = tokio::select! {
                        () = shutdown.cancelled() => break,
                        r = beat.during(beat_every, tokio::time::timeout(liveness.establish_timeout, fut)) => {
                            let Ok(resp) = r else {
                                metrics::counter!("interflow_agent_tunnel_establish_timeout_total", "stream" => "poll").increment(1);
                                warn!(
                                    "poll stream request not answered within {:?} \
                                     (no response headers), treating as connection death, rebuilding session",
                                    liveness.establish_timeout
                                );
                                shutdown.cancel();
                                break;
                            };
                            resp
                        }
                    };
                    Self::drain_poll_response(
                        resp,
                        &circuit,
                        &mut buffer,
                        dispatch,
                        &up_tx,
                        liveness,
                        &last_rx,
                        &shutdown,
                        &tasks,
                        &beat,
                        beat_every,
                    )
                    .await
                }
                // Request construction failed: treat as one failure and continue the backoff loop
                Err(()) => PollOutcome::Failed,
            };

            match outcome {
                PollOutcome::Cancelled => break,
                PollOutcome::Drained => consecutive_failures = 0,
                PollOutcome::Failed => consecutive_failures += 1,
            }

            let backoff_ms = compute_backoff_ms(BASE_INTERVAL, consecutive_failures);
            let current_interval = MAX_INTERVAL.min(Duration::from_millis(backoff_ms));
            if consecutive_failures > 0 {
                info!("retrying connection in {:?}...", current_interval);
            }
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = beat.during(beat_every, tokio::time::sleep(current_interval)) => {}
            }
        }
    }

    /// Builds the `/poll` request (without the sender; the caller sends it).
    fn build_poll_request(circuit: CircuitToken, hub_url: &str) -> Result<Request<H2RequestBody>> {
        let builder = Request::builder()
            .method("GET")
            .uri(format!("{hub_url}/poll"))
            .header("x-circuit-token", circuit.to_hex());
        builder.body(empty_request_body()).map_err(|e| {
            InterflowError::connection("failed to build request".to_string()).with_source(e)
        })
    }

    /// Handles the `/poll` response: the outcome classifies how the round
    /// ended for the caller's retry accounting (see [`PollOutcome`]).
    ///
    /// Hub heartbeat Ping frames are intercepted and answered here (in a
    /// separate task, not blocking the read loop) instead of entering business
    /// dispatch — every tunnel consumer (mesh agent, expose edge)
    /// automatically gains heartbeat-answering capability.
    ///
    /// Data-plane liveness (root-cured on 2026-09-13):
    /// - **Pong rides the uplink stream**: the answer itself
    ///   proves the agent→hub data path;
    /// - **Poll receive-side watchdog**: a successful write on the hub side ≠
    ///   receipt by the peer (kernel/proxy buffers absorb writes); a stall in
    ///   the hub→agent direction can only be detected at the receiving end —
    ///   receiving no frames at all (including Pings) for a consecutive
    ///   `liveness.poll_watchdog` cancels the session and rebuilds it.
    #[allow(clippy::too_many_arguments)]
    async fn drain_poll_response(
        resp_result: hyper::Result<hyper::Response<hyper::body::Incoming>>,
        circuit: &CircuitToken,
        buffer: &mut BytesMut,
        dispatch: &TunnelDispatch,
        up_tx: &Arc<StdMutex<mpsc::Sender<UpChunk>>>,
        liveness: H2Liveness,
        last_rx: &Arc<AtomicU64>,
        shutdown: &CancellationToken,
        tasks: &SessionTasks,
        beat: &Beat,
        beat_every: Duration,
    ) -> PollOutcome {
        let resp = match resp_result {
            Ok(r) => r,
            Err(e) => {
                error!("failed to send poll request: {}", e);
                return PollOutcome::Failed;
            }
        };
        if resp.status() != StatusCode::OK {
            tracing::warn!("poll request rejected: {}", resp.status());
            return PollOutcome::Failed;
        }
        info!("connected to hub streaming endpoint");
        // Fault injection: panic right after the poll stream connects (the
        // poll-task death scenario — with it dies the in-task receive
        // watchdog).
        crate::fault::trigger(crate::fault::FaultPoint::H2PollLoopAfterConnect);
        let mut body = resp.into_body();
        loop {
            // The watchdog resets only on "any frame": heartbeat Pings
            // guarantee a healthy poll stream has at least one frame per
            // interval; long total silence can only be a stall.
            let frame_res = if liveness.poll_watchdog.is_zero() {
                tokio::select! {
                    () = shutdown.cancelled() => return PollOutcome::Cancelled,
                    f = beat.during(beat_every, body.frame()) => f,
                }
            } else {
                tokio::select! {
                    () = shutdown.cancelled() => return PollOutcome::Cancelled,
                    r = beat.during(beat_every, tokio::time::timeout(liveness.poll_watchdog, body.frame())) => {
                        let Ok(f) = r else {
                            warn!(
                                "poll stream {:?} received no frames (including heartbeat Ping), \
                                 data-plane stall detected, rebuilding session",
                                liveness.poll_watchdog
                            );
                            // Same-node clone of the session token: cancelling
                            // it terminates the whole session; the supervisor
                            // follows the existing backoff reconnect path
                            shutdown.cancel();
                            return PollOutcome::Failed;
                        };
                        f
                    }
                }
            };
            let Some(frame_res) = frame_res else { break };
            match frame_res {
                Ok(frame) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    last_rx.store(unix_millis_now(), Ordering::Relaxed);
                    buffer.extend_from_slice(&data);
                    // §2.4 head-of-line fix: batch-decode, then deliver
                    // non-blockingly. A full (backpressured) stream parks
                    // its frames — per-stream order preserved, its Close
                    // notifications included — while every OTHER stream in
                    // the batch keeps flowing; the parked set resolves at
                    // the end of the batch under the timed discipline. The
                    // old serial `dispatch().await` let one stalled
                    // consumer's channel block the whole poll loop for up
                    // to `DISPATCH_SEND_TIMEOUT` per frame.
                    let mut batch = Vec::new();
                    while let Some(tunnel_data) = TunnelDispatch::decode_tunnel_data(buffer) {
                        batch.push(tunnel_data);
                    }
                    let mut parked: Vec<TunnelData> = Vec::new();
                    let mut parked_ids = std::collections::HashSet::new();
                    for tunnel_data in batch {
                        if tunnel_data.stream_type == FrameType::Ping {
                            Self::spawn_pong(tasks, circuit, up_tx);
                            continue;
                        }
                        // Open builds stream state through the async
                        // request-stream machinery (its own bounded
                        // queues) — handled inline, never parked.
                        let opens_stream =
                            !matches!(tunnel_data.origin, FrameOrigin::Response | FrameOrigin::Hub)
                                && matches!(tunnel_data.stream_type, FrameType::Open);
                        if opens_stream {
                            dispatch.dispatch(tunnel_data).await;
                            continue;
                        }
                        if parked_ids.contains(&tunnel_data.stream_id) {
                            // Per-stream FIFO: once this stream parks, its
                            // whole batch tail parks behind it (a Close on
                            // the same channel must not overtake parked
                            // Data).
                            parked.push(tunnel_data);
                            continue;
                        }
                        if let DeliverOutcome::Parked(td) = dispatch.try_deliver(tunnel_data) {
                            parked_ids.insert(td.stream_id);
                            parked.push(td);
                        }
                    }
                    for tunnel_data in parked {
                        dispatch.deliver_parked(tunnel_data).await;
                    }
                }
                Err(e) => {
                    error!("failed to read stream data: {}", e);
                    break;
                }
            }
        }
        info!("hub stream disconnected, preparing to reconnect");
        buffer.clear();
        PollOutcome::Drained
    }

    /// Answers a hub heartbeat Ping with a Pong frame over the uplink data
    /// stream (proving the agent→hub data path). Runs as a separate task: a
    /// blocking `send` on a full uplink channel must not stall the poll read
    /// loop — a full channel is itself an uplink outage, and the hub will
    /// age the session out via `last_pong`, which is semantically correct.
    fn spawn_pong(
        tasks: &SessionTasks,
        circuit: &CircuitToken,
        up_tx: &Arc<StdMutex<mpsc::Sender<UpChunk>>>,
    ) {
        let circuit = *circuit;
        let up_tx = up_tx.clone();
        tasks.spawn_auxiliary(async move {
            let mut buf = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
            if wire::encode_frame(FrameType::Pong, 0, StreamId::ZERO, circuit, &[], &mut buf)
                .is_none()
            {
                return;
            }
            let sent = {
                let tx = up_tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                tx.send((buf.freeze(), Bytes::new())).await.is_ok()
            };
            if !sent {
                debug!("upstream Pong send failed (upload rebuilding)");
            }
        });
    }
}

/// `mpsc::Receiver<Bytes>` → hyper body stream adapter.
///
/// Each channel element is one frame as `(header, payload)`; the two
/// segments are yielded as two adjacent DATA chunks (payload `Bytes`
/// zero-copy). The caller wraps this in [`ChunkHygiene`], which may coalesce
/// adjacent chunks into one larger DATA frame — harmless: the hub-side
/// reader accumulates body bytes and decodes frames incrementally, so DATA
/// frame boundaries carry no semantics.
fn upload_body_stream(
    mut rx: mpsc::Receiver<UpChunk>,
) -> impl futures::Stream<Item = std::result::Result<Frame<Bytes>, InterflowError>> {
    let mut pending_payload: Option<Bytes> = None;
    futures::stream::poll_fn(
        move |cx: &mut Context<'_>| -> Poll<Option<std::result::Result<Frame<Bytes>, InterflowError>>> {
            if let Some(payload) = pending_payload.take() {
                return Poll::Ready(Some(Ok(Frame::data(payload))));
            }
            rx.poll_recv(cx).map(|item| {
                item.map(|(header, payload)| {
                    if !payload.is_empty() {
                        pending_payload = Some(payload);
                    }
                    Ok(Frame::data(header))
                })
            })
        },
    )
}

#[async_trait]
impl TunnelTransport for H2Tunnel {
    async fn pull_policy(&self, seen: u64) -> Result<crate::tunnel::transport::PolicyPull> {
        self.pull_policy_h2(seen).await
    }

    async fn list_agents(&self) -> Result<Vec<crate::tunnel::transport::PeerInfo>> {
        self.list_agents_h2().await
    }

    async fn submit_stream_proposal(
        &self,
        request: &crate::tunnel::transport::StreamProposalRequest,
    ) -> Result<crate::tunnel::transport::ProposalSubmitOutcome> {
        self.submit_proposal_h2(request).await
    }

    async fn my_proposals(&self) -> Result<Vec<crate::tunnel::transport::ProposalReceipt>> {
        self.my_proposals_h2().await
    }

    async fn exchange_stream_intents(
        &self,
        report: &crate::tunnel::transport::StreamIntentReport,
    ) -> Result<crate::tunnel::transport::StreamIntentOps> {
        self.exchange_stream_intents_h2(report).await
    }

    async fn report_target_recovered(
        &self,
        notice: &crate::tunnel::transport::TargetRecoveredNotice,
    ) -> Result<crate::tunnel::transport::TargetRecoveredAck> {
        self.report_target_recovered_h2(notice).await
    }

    async fn report_crl_liveness(
        &self,
        report: &crate::tunnel::transport::CrlLivenessReport,
    ) -> Result<()> {
        self.report_crl_liveness_h2(report).await
    }

    async fn report_node_status(
        &self,
        report: &crate::tunnel::transport::NodeStatusReport,
    ) -> Result<()> {
        self.report_node_status_h2(report).await
    }

    async fn liveness_roundtrip(&self) -> Result<()> {
        self.liveness_roundtrip_h2().await
    }

    async fn send_open_with(
        &self,
        stream_id: StreamId,
        target_agent: &str,
        proto: StreamProto,
        e2e: bool,
    ) -> Result<()> {
        let route = self.resolve_route(target_agent).await?;
        let flags = proto.as_flag() | (u8::from(e2e) * crate::protocol::FLAG_E2E);
        // The Open payload is the raw 16-byte route token (the former hex
        // spelling is gone).
        self.send_frame(
            FrameType::Open,
            flags,
            stream_id,
            self.circuit,
            &route.to_bytes(),
        )
        .await
    }

    async fn send_data(&self, stream_id: StreamId, data: Bytes) -> Result<()> {
        self.send_data_frame(stream_id, 0, data).await
    }

    async fn send_data_response(&self, stream_id: StreamId, data: Bytes) -> Result<()> {
        self.send_data_frame(stream_id, crate::protocol::FLAG_RESPONSE, data)
            .await
    }

    async fn send_close(&self, stream_id: StreamId) -> Result<()> {
        self.send_frame(
            FrameType::Close,
            0,
            stream_id,
            self.circuit,
            &[CloseReason::CloseFrame.as_code()],
        )
        .await
    }

    async fn send_close_response(&self, stream_id: StreamId, reason: CloseReason) -> Result<()> {
        self.send_frame(
            FrameType::Close,
            crate::protocol::FLAG_RESPONSE,
            stream_id,
            CircuitToken::ZERO,
            &[reason.as_code()],
        )
        .await
    }

    async fn register_stream(
        &self,
        stream_id: StreamId,
    ) -> tokio::sync::mpsc::Receiver<TunnelData> {
        self.dispatch.register_stream(stream_id)
    }

    async fn unregister_stream(&self, stream_id: StreamId) {
        self.dispatch.unregister_stream(stream_id);
    }

    async fn take_incoming_streams(
        &self,
    ) -> Option<tokio::sync::mpsc::Receiver<crate::tunnel::transport::IncomingStream>> {
        self.dispatch.take_incoming_streams()
    }

    async fn unregister_incoming_stream(&self, stream_id: StreamId) {
        self.dispatch.unregister_incoming_stream(stream_id);
    }

    /// Termination contract (external-cause channel): called explicitly by the consumer's teardown sequence.
    ///
    /// Cancel the session token (stopping poll/upload) → clear both dispatch
    /// tables (leftover consumers exit in place, backend fds released) →
    /// seal the uplink channel (read tasks stuck in `send_data_response`
    /// fail fast instead of hanging). Idempotent; coexists with the
    /// internal-cause table cleanup on poll exit.
    async fn shutdown(&self) {
        self.token.cancel();
        Self::release_all_streams(&self.dispatch);
        // Seal the uplink channel: sends in the death gap fail fast (same
        // sealing semantics as the upload rebuild gap), preventing the
        // close-out path from hanging on a send to a full channel.
        {
            let (dead_tx, dead_rx) = mpsc::channel(1);
            drop(dead_rx);
            *self
                .up_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = dead_tx;
        }
    }

    /// With heartbeat enabled, twice the in-tree poll watchdog: a living
    /// task tree reacts at `poll_watchdog` first, and the out-of-tree probe
    /// only fires when the tree itself is blind (wedged/dead poll task —
    /// whose signature is exactly a frozen `last_rx` ledger). With heartbeat
    /// disabled (`poll_watchdog == 0`) the poll stream is legitimately
    /// silent and h2's policy pulls ride a separate TLS connection, so
    /// silence proves nothing — no signal.
    fn steady_state_liveness(&self) -> Option<SteadyStateLiveness> {
        if self.poll_watchdog.is_zero() {
            return None;
        }
        Some(SteadyStateLiveness {
            last_rx_unix_millis: self.last_rx.load(Ordering::Relaxed),
            silence_budget: self.poll_watchdog.saturating_mul(2),
        })
    }
}

/// Exponential backoff: BASE * 2^failures, failures clamped at 6 (i.e. at most 64×). Returns milliseconds.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
fn compute_backoff_ms(base: Duration, failures: u32) -> u64 {
    base.as_millis() as u64 * 2_u64.pow(failures.min(6))
}
