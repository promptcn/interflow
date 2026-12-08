//! `HubService` — hyper `Service` implementation: rate limiting, mTLS
//! identity gating, request routing.
//!
//! Every HTTP/2 request first goes through [`Service::call`]:
//! 1. per-client token-bucket rate limiting ([`AuthRateLimiter`], keyed on
//!    the PROXY-protocol effective IP — one client is one IPv4 address or
//!    one IPv6 /64); over the limit returns 429
//! 2. mTLS identity gate: the connection must carry a derived
//!    [`PeerIdentity`] (tenant from the chain's anchoring root, agent from
//!    the leaf CN); registration binds the CN while data-plane handlers bind
//!    the connection-scoped opaque circuit
//! 3. dispatch to the concrete handler (registration / route lease / poll /
//!    streaming upload)
//!
//! There is no bearer-token authentication: client certificates are the only
//! credential (RFC (internal design notes)).

use crate::hub::state::{HubResponseBody, HubState, PeerIdentity};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::Service;
use hyper::{Method, Request, Response, StatusCode};
use interflow_core::error::InterflowError;
use interflow_core::protocol::CircuitToken;
use interflow_core::security::AuditKind;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::RwLock;

/// Per-connection hub service object. Each HTTP/2 connection corresponds to
/// one `HubService` instance.
///
/// `Clone` exists so `/stream/up` reader tasks can hold the same routing /
/// audit handles (all fields are `Arc` / `Copy`, so cloning is cheap).
#[derive(Clone)]
pub struct HubService {
    /// Long-lived shared hub state (registry/stream tables, limits, audit).
    pub(crate) state: Arc<HubState>,
    /// Effective client IP (the PROXY-protocol address when fronted by a
    /// trusted proxy, else the TCP peer). Rate limiting, connection caps and
    /// audit key on this — never identity or ACL decisions.
    pub(crate) effective_ip: IpAddr,
    /// mTLS identity bound to this connection: preset at handshake (tenant
    /// from the chain's anchoring CA, agent from the leaf CN). `None` only
    /// if the acceptor was misassembled — every request then fails closed.
    pub(crate) connection_identity: Arc<RwLock<Option<PeerIdentity>>>,
    /// The opaque circuit negotiated by this TLS connection's registration.
    /// It is deliberately not derivable from `connection_identity`.
    pub(crate) connection_circuit: Arc<RwLock<Option<CircuitToken>>>,
}

impl HubService {
    /// Builds the per-connection service object from the accept context
    /// (connection identity is bound per connection).
    pub(crate) const fn new(
        state: Arc<crate::hub::state::HubState>,
        effective_ip: IpAddr,
        connection_identity: Arc<RwLock<Option<PeerIdentity>>>,
        connection_circuit: Arc<RwLock<Option<CircuitToken>>>,
    ) -> Self {
        Self {
            state,
            effective_ip,
            connection_identity,
            connection_circuit,
        }
    }

    /// The registry key of this connection's identity (`"{tenant}/{agent}"`).
    /// Callers must have passed the identity gate in [`Service::call`] first.
    pub(crate) async fn qualified_id(&self) -> String {
        self.connection_identity
            .read()
            .await
            .as_ref()
            .map_or_else(String::new, PeerIdentity::qualified)
    }

    /// Takes the audited peer as a string: the effective client IP (the
    /// PROXY-protocol address when fronted by a trusted proxy), so audit
    /// records carry the real client — fronted legs would otherwise all
    /// log 127.0.0.1. The raw TCP address stays available in accept-path
    /// log lines; identity never reads either (mTLS only).
    pub(crate) fn peer_str(&self) -> String {
        self.effective_ip.to_string()
    }

    /// The connection's derived identity, if any (fail-closed gate).
    pub(crate) async fn identity(&self) -> Option<PeerIdentity> {
        self.connection_identity.read().await.clone()
    }

    /// The opaque circuit bound to this h2 TLS connection, if registered.
    pub(crate) async fn circuit(&self) -> Option<CircuitToken> {
        *self.connection_circuit.read().await
    }
}

/// Boxes a body as a hub response body.
///
/// The error type of `Full<Bytes>` is `Infallible`; `match never {}` is
/// eliminated at compile time, so no fake error branch is needed.
pub(crate) fn boxed_full(body: impl Into<Bytes>) -> HubResponseBody {
    Full::new(body.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Builds a fixed status code + static text response.
pub(crate) fn text_response(status: StatusCode, body: &'static str) -> Response<HubResponseBody> {
    Response::builder()
        .status(status)
        .body(boxed_full(body))
        .expect("static response builder is infallible")
}

/// Builds a JSON response (`application/json`).
pub(crate) fn json_response(status: StatusCode, json: String) -> Response<HubResponseBody> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(boxed_full(json))
        .expect("json response builder is infallible")
}

/// Builds a 429 Too Many Requests response. `retry_after_secs` derives
/// from the gating limiter's quota (one refill interval) — a made-up 60
/// told clients to idle 10-30× longer than any token actually needed.
fn too_many_requests(retry_after_secs: u64) -> Response<HubResponseBody> {
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header("Retry-After", retry_after_secs.to_string())
        .body(boxed_full("Too Many Requests"))
        .expect("429 builder is infallible")
}

impl Service<Request<Incoming>> for HubService {
    type Response = Response<HubResponseBody>;
    type Error = InterflowError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        // All fields are Arc / Copy: a single clone transfers every handle
        let svc = self.clone();
        let peer_str = self.peer_str();

        Box::pin(async move {
            let path = req.uri().path().to_string();

            // mTLS identity first: the request-level rate gate keys on it
            // (past the handshake every caller is an authenticated
            // principal — the loopback-shared-IP bucket mis-shaped the
            // edge's own self-dials for five months; 2026-11-29).
            let identity = svc.identity().await;

            // Request-level rate limiting, identity-keyed. The
            // connection-level gate (accept path) stays IP-keyed for the
            // handshake-flood duty.
            if let Some(limiter) = &svc.state.identity_rate_limiter {
                let key = identity.as_ref().map_or_else(
                    || format!("ip:{}", svc.effective_ip),
                    PeerIdentity::qualified,
                );
                if !limiter.check(&key) {
                    metrics::counter!("interflow_hub_auth_failures", "reason" => "rate_limited")
                        .increment(1);
                    // The hub-side visibility the 429 clusters never had:
                    // WHICH key, WHICH path — the log line that settles
                    // "which bucket" on the next observation window.
                    tracing::warn!(
                        key = %key,
                        path = %path,
                        retry_after_secs = limiter.retry_after_secs(),
                        "control-plane request rate limited (identity-keyed)"
                    );
                    svc.state.audit.record(
                        AuditKind::AgentRegisterDenied {
                            reason: "rate_limited".into(),
                        },
                        None,
                        Some(peer_str.clone()),
                    );
                    return Ok(too_many_requests(limiter.retry_after_secs()));
                }
            }

            // mTLS identity gate: a connection without a derived identity is
            // a fail-closed reject (only reachable if the acceptor was
            // misassembled — the handshake normally requires client certs).
            if identity.is_none() {
                metrics::counter!("interflow_hub_auth_failures", "reason" => "no_client_cert")
                    .increment(1);
                svc.state.audit.record(
                    AuditKind::AgentRegisterDenied {
                        reason: "no_client_cert".into(),
                    },
                    None,
                    Some(peer_str.clone()),
                );
                return Ok(text_response(
                    StatusCode::UNAUTHORIZED,
                    "Client certificate required",
                ));
            }

            match (req.method(), path.as_str()) {
                (&Method::POST, "/register") => {
                    let agent_id = agent_id_of(&req)?.to_string();
                    let build = agent_build_of(&req);
                    svc.handle_register(agent_id, build).await
                }
                (&Method::POST, "/route") => svc.handle_route(req).await,
                (&Method::POST, "/stream/up") => svc.handle_stream_up(req).await,
                (&Method::GET, "/poll") => svc.handle_poll(req).await,
                (&Method::GET, "/ping") => svc.handle_ping().await,
                (&Method::GET, "/agents") => svc.handle_list_agents().await,
                (&Method::PUT, "/policy") => svc.handle_policy_publish(req).await,
                (&Method::PUT, path) if path.starts_with("/policy/workspaces/") => {
                    let workspace = path.trim_start_matches("/policy/workspaces/");
                    svc.handle_policy_slice_publish(req, workspace).await
                }
                (&Method::PUT, "/crls") => svc.handle_crl_publish(req).await,
                (&Method::GET, "/policy") => svc.handle_policy_pull(req).await,
                (&Method::GET, "/policy/floor") => svc.handle_policy_floor().await,
                (&Method::GET, "/policy/floor/version") => {
                    svc.handle_policy_floor_version(req).await
                }
                (&Method::GET, "/snapshot") => svc.handle_fleet_snapshot().await,
                (&Method::GET, "/audit/biography") => svc.handle_audit_biography(req).await,
                (&Method::POST, "/streams/intent") => svc.handle_stream_intent_exchange(req).await,
                (&Method::POST, "/breakers/recovered") => svc.handle_target_recovered(req).await,
                (&Method::POST, "/crls/liveness") => svc.handle_crl_liveness(req).await,
                (&Method::POST, "/node/status") => svc.handle_node_status(req).await,
                (&Method::POST, "/proposals") => svc.handle_proposal_submit(req).await,
                (&Method::GET, "/proposals/mine") => svc.handle_proposals_mine().await,
                (&Method::GET, "/proposals") => svc.handle_proposals_list().await,
                (&Method::POST, path) if path.starts_with("/streams/") => {
                    // `/streams/{agent}/pause|resume` — the operator's
                    // stream-intent verbs (control-principal gated inside).
                    let rest = path.trim_start_matches("/streams/");
                    match (rest.rsplit_once('/'), rest.ends_with("/pause")) {
                        (Some((agent, "pause")), true) => {
                            svc.handle_stream_op(req, agent, true).await
                        }
                        (Some((agent, "resume")), false) => {
                            svc.handle_stream_op(req, agent, false).await
                        }
                        _ => Ok(text_response(StatusCode::NOT_FOUND, "Not Found")),
                    }
                }
                (&Method::POST, path) if path.starts_with("/maintenance/") => {
                    // `/maintenance/{agent}/on|off` — the node-level
                    // maintenance declaration verbs (control-principal
                    // gated inside).
                    let rest = path.trim_start_matches("/maintenance/");
                    match (rest.rsplit_once('/'), rest.ends_with("/on")) {
                        (Some((agent, "on")), true) => svc.handle_maintenance(agent, true).await,
                        (Some((agent, "off")), false) => svc.handle_maintenance(agent, false).await,
                        _ => Ok(text_response(StatusCode::NOT_FOUND, "Not Found")),
                    }
                }
                (&Method::POST, path) if path.starts_with("/proposals/") => {
                    // `/proposals/{id}/approve|reject` — the operator's
                    // decision endpoints (control-principal gated inside).
                    let rest = path.trim_start_matches("/proposals/");
                    match (rest.rsplit_once('/'), rest.ends_with("/approve")) {
                        (Some((id, "approve")), true) => svc.handle_proposal_approve(req, id).await,
                        (Some((id, "reject")), false) => svc.handle_proposal_reject(req, id).await,
                        _ => Ok(text_response(StatusCode::NOT_FOUND, "Not Found")),
                    }
                }
                _ => Ok(text_response(StatusCode::NOT_FOUND, "Not Found")),
            }
        })
    }
}

/// Extracts the registration-only semantic `x-agent-id` header. Data-plane
/// endpoints use the opaque circuit header instead.
pub(crate) fn agent_id_of(req: &Request<Incoming>) -> interflow_core::error::Result<&str> {
    req.headers()
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| InterflowError::protocol("missing agent-id".to_string()))
}

/// Extracts the optional `x-agent-build` self-declaration (the running
/// binary's build tag). Absent on older agents — unknown, never a failure;
/// over-long values degrade the same way rather than allocating unbounded.
pub(crate) fn agent_build_of(req: &Request<Incoming>) -> Option<String> {
    req.headers()
        .get("x-agent-build")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .filter(|v| v.len() <= interflow_core::tunnel::negotiation::HELLO_BUILD_MAX)
        .map(str::to_owned)
}

/// Extracts the opaque h2 data-plane circuit header. Unlike registration's
/// semantic `x-agent-id`, this value is never a tenant/agent name.
pub(crate) fn circuit_token_of(
    req: &Request<Incoming>,
) -> interflow_core::error::Result<CircuitToken> {
    let value = req
        .headers()
        .get("x-circuit-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| InterflowError::protocol("missing circuit token"))?;
    CircuitToken::from_hex(value).map_err(|_| InterflowError::protocol("invalid circuit token"))
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_docs_in_private_items
)]
mod tests {}
