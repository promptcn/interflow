//! Hub shared state types.
//!
//! These types are shared across handler modules:
//! - [`TunnelData`] (from `interflow-core`) is the minimal data unit passed
//!   around inside the hub (one-to-one with wire protocol frames)
//! - [`AgentSession`] is the runtime state of a single registered agent
//! - [`ActiveStream`] is the metadata of one opened end-to-end TCP stream

use bytes::{Bytes, BytesMut};
use interflow_contract::generation::GenerationalHandle;
use interflow_core::error::InterflowError;
use interflow_core::protocol::{CircuitToken, RouteToken, StreamId, StreamProto};
use interflow_core::security::{AuditSink, AuthRateLimiter, ConnTracker};
pub use interflow_core::tunnel::TunnelData;
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::HubConfig;
use http_body_util::combinators::BoxBody;
use hyper::body::Frame;
use interflow_core::protocol::frame as wire;
use interflow_core::tls::TlsPlane;

/// Hub HTTP response body type alias.
pub type HubResponseBody = BoxBody<Bytes, InterflowError>;

/// Alias for `Arc<RwLock<HubConfig>>`, supporting hot reload.
pub type SharedHubConfig = Arc<RwLock<HubConfig>>;

/// The TLS plane (mTLS acceptor + tenant derivation set), swapped atomically
/// on reload so a connection's handshake and its tenant derivation always
/// come from the same configuration generation.
///
/// `std::sync::RwLock`: the read side only clones an `Arc` (never awaits);
/// the write side is the SIGHUP reload task.
pub type SharedTlsPlane = Arc<std::sync::RwLock<Arc<TlsPlane>>>;

/// Registry type: qualified agent key `"{tenant}/{agent_id}"` ->
/// `Arc<RwLock<AgentSession>>`. The qualified key is unambiguous because
/// neither tenant names nor agent ids may contain `/`.
pub type SharedAgents = Arc<RwLock<HashMap<String, Arc<RwLock<AgentSession>>>>>;

/// The registry key form `"{tenant}/{agent}"`.
///
/// The single source of the qualified-id format: everything that builds or
/// asserts a registry key goes through this fn (never by hand), so a format
/// change surfaces as a compile-time event at one definition site, not as
/// scattered red tests.
pub fn qualified_agent_id(tenant: &str, agent: &str) -> String {
    format!("{tenant}/{agent}")
}

/// The mTLS-derived identity of one connection: tenant ownership comes from
/// the certificate chain's anchoring root (never claimable), the agent id is
/// the leaf CN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Owning tenant name.
    pub tenant: Arc<str>,
    /// Agent id (the client certificate CN).
    pub agent: String,
    /// Whether the owning tenant is a trusted gateway (may open streams
    /// across tenant boundaries).
    pub trusted_gateway: bool,
    /// The connection certificate's validity window as unix seconds
    /// `(not_before, not_after)`. The hub reads it (never judges it —
    /// webpki already rejected expired certificates at the handshake) to
    /// phase the agent's credential expiry; `None` only if the leaf
    /// failed to parse, in which case expiry phasing simply has no input.
    pub leaf_validity_unix: Option<(i64, i64)>,
    /// The connection certificate's serial in canonical hex — the
    /// revocation-sweep input (the CRL hot-swap compares it against the
    /// pushed CRLs and evicts a live session holding a revoked leaf).
    /// `None` only if the leaf failed to parse.
    pub leaf_serial_hex: Option<String>,
}

impl PeerIdentity {
    /// The registry key form `"{tenant}/{agent}"`.
    pub fn qualified(&self) -> String {
        qualified_agent_id(&self.tenant, &self.agent)
    }

    /// The connection certificate's `notAfter` (unix seconds), when the
    /// leaf parsed.
    pub fn leaf_not_after_unix(&self) -> Option<i64> {
        self.leaf_validity_unix.map(|(_, not_after)| not_after)
    }

    /// Splits a qualified key `"{tenant}/{agent}"` back into its parts.
    /// `None` for malformed keys.
    pub(crate) fn split_qualified(key: &str) -> Option<(&str, &str)> {
        let (tenant, agent) = key.split_once('/')?;
        (!tenant.is_empty() && !agent.is_empty()).then_some((tenant, agent))
    }
}

/// Shared table of `agent_id -> active stream count`.
///
/// Used for `max_streams_per_agent` limiting. The `std::sync::Mutex` is held
/// only briefly during check-and-increment (nanosecond scale), never across
/// an await — avoiding a tokio Mutex serializing the hot path.
pub type SharedStreamCounts = Arc<std::sync::Mutex<HashMap<String, usize>>>;

/// Active stream table: sharded by `StreamId` hash.
///
/// 2026-11-04 audit §2.2: the old single global `tokio::RwLock` serialized
/// every concurrent Data-frame forward behind every Open/Close write;
/// shards confine a write to its own lane. The shard locks are `std` —
/// every critical section is clone-out-only, never held across an await
/// (the discipline the audit verified across the data plane).
pub type SharedActiveStreams = Arc<ShardedStreams>;

/// Shard count: fixed (power of two keeps the mask cheap); sized against
/// hub-scale stream counts, not core counts — contention falls off with
/// more shards, and 16 keeps per-shard maps dense enough for cheap
/// iteration in the sweep paths.
const STREAM_SHARDS: usize = 16;

/// The sharded active-stream table itself.
pub struct ShardedStreams {
    shards: [std::sync::RwLock<HashMap<StreamId, ActiveStream>>; STREAM_SHARDS],
}

impl ShardedStreams {
    /// An empty table.
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| std::sync::RwLock::new(HashMap::new())),
        }
    }

    fn shard(&self, id: &StreamId) -> &std::sync::RwLock<HashMap<StreamId, ActiveStream>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        id.hash(&mut hasher);
        let idx = hasher.finish() % STREAM_SHARDS as u64;
        &self.shards[usize::try_from(idx).unwrap_or(0)]
    }

    /// Inserts (replaces) one entry under its shard's write lock.
    pub fn insert(&self, id: StreamId, stream: ActiveStream) {
        self.shard(&id)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, stream);
    }

    /// Removes one entry under its shard's write lock.
    pub fn remove(&self, id: &StreamId) -> Option<ActiveStream> {
        self.shard(id)
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id)
    }

    /// Read-side access: runs `f` under the shard's read lock (sync only —
    /// clone out what the caller needs, never hold the guard across an
    /// await). `None` = no such stream.
    pub fn with<R>(&self, id: &StreamId, f: impl FnOnce(Option<&ActiveStream>) -> R) -> R {
        let guard = self
            .shard(id)
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(guard.get(id))
    }

    /// Total entry count across shards (the global stream cap's input).
    pub fn total(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    /// Per-shard `retain` (the sweep paths): `f` returns false to remove.
    /// Applies under each shard's write lock, one shard at a time.
    pub fn retain(&self, mut f: impl FnMut(&StreamId, &ActiveStream) -> bool) {
        for shard in &self.shards {
            shard
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|id, s| f(id, s));
        }
    }
}

impl Default for ShardedStreams {
    fn default() -> Self {
        Self::new()
    }
}

/// Route token → `(source semantic agent, qualified semantic target)`.
/// Tokens are removed when their source semantic agent registers a new
/// circuit; target reconnection intentionally leaves them valid.
pub type SharedRouteLeases = Arc<RwLock<HashMap<RouteToken, (CircuitToken, String, String)>>>;

/// Hot-reloadable runtime limits (a lock-free hot-path atomic collection,
/// one struct threaded through the whole hub).
///
/// `HubServer` assembles the initial values from configuration;
/// `HubService` / `AcceptContext` hold clones; the SIGHUP reload task
/// writes new values. Eliminates the pattern of "the same set of atomics
/// passed around one by one as separate parameters across
/// server/service/accept/reload".
#[derive(Clone)]
pub struct HubLimits {
    /// Maximum concurrent active streams per agent.
    pub max_streams_per_agent: Arc<AtomicUsize>,
    /// Maximum concurrent active streams globally.
    pub max_streams_total: Arc<AtomicUsize>,
    /// Maximum wait in seconds when writing a Data frame into an agent channel.
    pub channel_send_timeout_secs: Arc<AtomicU64>,
    /// Grace period in seconds that an entry survives after a poll disconnect.
    pub poll_grace_secs: Arc<AtomicU64>,
    /// QUIC DATAGRAM fast-path toggle (startup-set, like the rest of the
    /// collection: the transport face assembles once — a change is a
    /// restart, same as the QUIC listener itself). Read on every Open;
    /// the config RwLock stays OFF the per-Open path (§3.7).
    pub datagram_enabled: Arc<std::sync::atomic::AtomicBool>,
}

impl HubLimits {
    /// Initializes the current values of each limit from the hub
    /// configuration.
    pub fn from_config(cfg: &HubConfig) -> Self {
        Self {
            max_streams_per_agent: Arc::new(AtomicUsize::new(cfg.security.max_streams_per_agent)),
            max_streams_total: Arc::new(AtomicUsize::new(cfg.security.max_streams_total)),
            channel_send_timeout_secs: Arc::new(AtomicU64::new(
                cfg.security.channel_send_timeout_secs,
            )),
            poll_grace_secs: Arc::new(AtomicU64::new(cfg.security.poll_grace_secs)),
            datagram_enabled: Arc::new(std::sync::atomic::AtomicBool::new(
                cfg.transport.quic.datagram_enabled,
            )),
        }
    }
}

/// Capacity (in frames) of the per-agent hub→agent channel — the poll
/// downlink, the QUIC relay, and channel rebuilds all use it. When full,
/// senders wait in a bounded fashion, propagating backpressure upstream.
pub(crate) const HUB_CHANNEL_CAP: usize = 256;

/// Tries to acquire a stream slot for `agent`. Returns true on success;
/// returns false without incrementing when over `max`. `max = 0` means
/// unlimited. The lock is held only briefly (check-and-increment,
/// nanosecond scale), never across an await. Shared by the h2 plane
/// (`frame_open`) and the QUIC relay.
pub(crate) fn try_acquire_stream_slot(
    counts: &SharedStreamCounts,
    agent: &str,
    max: usize,
) -> bool {
    if max == 0 {
        return true;
    }
    let mut map = counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = map.entry(agent.to_string()).or_insert(0);
    if *entry >= max {
        false
    } else {
        *entry += 1;
        true
    }
}

/// Releases one stream slot for `agent` (the counterpart of
/// [`try_acquire_stream_slot`]). Removes the key when the count reaches
/// zero to prevent unbounded HashMap growth.
pub(crate) fn release_stream_slot(counts: &SharedStreamCounts, agent: &str) {
    let mut map = counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = map.get_mut(agent) {
        *entry = entry.saturating_sub(1);
        if *entry == 0 {
            map.remove(agent);
        }
    }
}

/// Reserved tenant name for the realm issuer's control principals (the
/// policy publication face).
///
/// The TLS plane anchors the realm root under this name; data-plane
/// endpoints reject it, `PUT /policy` requires it.
pub const CONTROL_TENANT: &str = "control";

/// Qualified agent -> the latest policy generation whose **serving** has
/// already been recorded in the audit ledger for that agent.
///
/// `policy_pulled` is a state-transition event (a generation reaching an
/// agent), not a heartbeat: steady-state pulls (the watcher ticks where
/// nothing changed — 304s) are authentication activity, not ledger
/// material. The table dedupes the remaining repeats the conditional
/// request cannot: a 200 re-serve of the same generation (e.g. the agent's
/// apply failed and it pulls again) is one arrival per generation, not one
/// per delivery.
///
/// In-memory by design: the authoritative "which generation does this
/// agent hold" state lives agent-side (`x-policy-seen`) — after a hub
/// restart every online agent answers 304 against its current generation,
/// so no catch-up bookkeeping is owed. Entries are bounded by the set of
/// agents that ever registered in this process (a few dozen bytes each).
///
/// This table is the AUDIT material only. The fleet faces read their level
/// material (watermark + last-pull instant, recorded on every completed
/// pull) from `hub::policy_watermarks` — an edge ledger feeding a level
/// face is the family defect this batch retired
pub type SharedPolicyPullLedger = Arc<std::sync::Mutex<HashMap<String, u64>>>;

/// Check-and-set for one `policy_pulled` ledger entry: returns `true`
/// (and advances the table) only when this agent has not already been
/// recorded at `generation`; `false` when the serving is a repeat. The
/// `std::sync::Mutex` is held only for the compare-and-swap (nanosecond
/// scale), never across an await.
pub(crate) fn should_record_policy_pull(
    ledger: &SharedPolicyPullLedger,
    agent: &str,
    generation: u64,
) -> bool {
    let mut map = ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.get(agent).is_some_and(|&g| g == generation) {
        false
    } else {
        map.insert(agent.to_owned(), generation);
        true
    }
}

/// Qualified agent -> the credential-expiry phase already recorded for
/// that agent (`credential_expiry` audit events).
///
/// The SAME state-transfer accounting discipline as
/// [`SharedPolicyPullLedger`]: an agent's leaf crossing a phase boundary
/// (healthy → warn → critical, or back to healthy after a rotation) is
/// one event per crossing; an agent sitting in a phase is not news, no
/// matter how many heartbeat ticks observe it. In-memory: after a hub
/// restart the first observation of a non-healthy agent re-fires once
/// (a fresh process attesting to what it sees — bounded, not noise).
pub type SharedExpiryLedger =
    Arc<std::sync::Mutex<HashMap<String, interflow_identity::expiry::LeafPhase>>>;

/// Qualified agent -> the hub-serving generation whose **inverted pull**
/// has already been logged.
///
/// An inverted pull = the agent's reported watermark above what this hub
/// serves — the lineage-deadlock signature: every future policy below that
/// watermark is dead on arrival at that node. The SAME state-transfer
/// accounting discipline as
/// [`SharedPolicyPullLedger`]: an inverted pull is news once per
/// (agent, serving generation) — a crossing, not a heartbeat. The agent
/// keeps 304-ing every watch tick while the inversion persists and those
/// repeats are not news (the
/// `interflow_hub_policy_stale_watermark_total` counter keeps full
/// granularity). In-memory for the same reasons as the pull ledger: after a
/// hub restart the first inverted pull re-fires once (a fresh process
/// attesting to what it sees — bounded, not noise), and entries are bounded
/// by the registered-agent set.
pub type SharedStaleWatermarkLedger = Arc<std::sync::Mutex<HashMap<String, u64>>>;

/// Check-and-set for one stale-watermark ledger entry: returns `true` (and
/// advances the table) only when this agent's inversion against
/// `generation` has not been logged yet; `false` when it is a repeat of the
/// already-reported crossing. Same lock discipline as
/// [`should_record_policy_pull`] (held only for the CAS, never across an
/// await).
pub(crate) fn should_report_stale_watermark(
    ledger: &SharedStaleWatermarkLedger,
    agent: &str,
    generation: u64,
) -> bool {
    let mut map = ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if map.get(agent).is_some_and(|&g| g == generation) {
        false
    } else {
        map.insert(agent.to_owned(), generation);
        true
    }
}

/// One observed phase crossing (the heartbeat tick's expiry check output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpiryTransition {
    /// The qualified agent whose leaf crossed a phase boundary.
    pub agent: String,
    /// The phase before the crossing (an unobserved agent starts at
    /// `Healthy`: a first sighting already inside `warn` counts as a
    /// crossing — the hub has never attested otherwise).
    pub from: interflow_identity::expiry::LeafPhase,
    /// The leaf health at the crossing.
    pub health: interflow_identity::expiry::LeafHealth,
}

/// Check-and-advance one agent's recorded expiry phase: returns the
/// crossing when the observed phase differs from the recorded one (or the
/// agent was never recorded), `None` while it is unchanged. `None` is
/// also returned when the certificate window is unknown (leaf failed to
/// parse — no input, no attestation, ledger untouched).
pub(crate) fn expiry_transition(
    ledger: &SharedExpiryLedger,
    agent: &str,
    leaf_validity_unix: Option<(i64, i64)>,
    now_unix: i64,
) -> Option<ExpiryTransition> {
    let (not_before, not_after) = leaf_validity_unix?;
    let health =
        interflow_identity::expiry::leaf_phase_from_validity(not_before, not_after, now_unix);
    let mut map = ledger
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let from = map
        .get(agent)
        .copied()
        .unwrap_or(interflow_identity::expiry::LeafPhase::Healthy);
    if from == health.phase {
        return None;
    }
    map.insert(agent.to_owned(), health.phase);
    Some(ExpiryTransition {
        agent: agent.to_owned(),
        from,
        health,
    })
}

/// A verified policy bundle cached for serving.
///
/// Carries the fingerprint of the channel directory it was loaded from
/// (mtime+len of both files — [`crate::pack::policy_channel_fingerprint`])
/// plus the verified bytes. An atomic publish changes the fingerprint, so
/// a stale cache can never serve: fingerprint hit ⇒ the verified bytes are
/// exactly what is on disk. Turns the steady-state pull path (one request
/// per agent per watch interval) into two `stat` calls instead of a file
/// read + ed25519 verification.
/// One policy channel face's fingerprint (mtime+len of both files).
pub type PolicyFaceFingerprint = Option<(std::time::SystemTime, u64, std::time::SystemTime, u64)>;

/// BOTH faces' fingerprints (published dir, embedded snapshot) — the
/// serve-cache key.
pub type PolicyFacesFingerprint = (PolicyFaceFingerprint, PolicyFaceFingerprint);

pub struct CachedPolicy {
    /// The channel directory the bytes were loaded from (`dir` or
    /// `embedded_dir`).
    pub dir: std::path::PathBuf,
    /// BOTH faces' fingerprints at load time — the published dir
    /// (`state/policy`) AND the embedded snapshot. Keying the cache on the
    /// pair is what lets a publish invalidate an entry that was loaded
    /// from the embedded fallback: a watcher that pulled before the first
    /// publish caches the embedded bytes, and without the second face in
    /// the key that entry would hit forever (the embedded dir never
    /// changes on publish).
    pub fingerprint: PolicyFacesFingerprint,
    /// The canonical policy TOML bytes.
    pub body: Bytes,
    /// The detached signature.
    pub signature: Vec<u8>,
    /// The serving generation.
    pub generation: u64,
}

/// Runtime face of the signed-policy publication channel.
///
/// What `PUT /policy` verifies against, where accepted updates persist
/// (the reload watcher polls the same files), the anti-rollback floors
/// (one per scope — `""` is the realm-wide document, a workspace name is
/// its slice), and the per-scope serve cache that keeps steady-state pulls
/// off the disk.
pub struct PolicyChannel {
    /// The trust bundle's policy verifying key (hex).
    pub verifier_key_hex: String,
    /// Realm-document persistence dir (`<pack>/state/policy`).
    pub realm_dir: std::path::PathBuf,
    /// Realm-document embedded snapshot (`<pack>/policy`).
    pub realm_embedded_dir: std::path::PathBuf,
    /// Workspace-slice persistence root (`<pack>/state/policy/workspaces`).
    pub slice_dir: std::path::PathBuf,
    /// Workspace-slice embedded snapshot root
    /// (`<pack>/policy/workspaces`).
    pub slice_embedded_dir: std::path::PathBuf,
    /// Highest generation this hub has accepted per scope. `""` is the
    /// realm document. A tenant's high watermark never freezes another
    /// tenant's lineage.
    pub floors: std::sync::Mutex<BTreeMap<String, u64>>,
    /// Verified bundle cache, one entry per scope, keyed by that scope's
    /// fingerprint pair (see [`CachedPolicy`]). `std::sync::RwLock`: both
    /// sides only clone/copy under the lock, never await.
    pub cached: std::sync::RwLock<BTreeMap<String, CachedPolicy>>,
}

impl PolicyChannel {
    /// The anti-rollback floor for one scope (`""` = realm document).
    pub fn floor(&self, scope: &str) -> u64 {
        self.floors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(scope)
            .copied()
            .unwrap_or(0)
    }

    /// Raises one scope's floor; `true` when it actually advanced (the
    /// caller bumps the floor version clock).
    pub fn raise_floor(&self, scope: &str, value: u64) -> bool {
        let mut floors = self
            .floors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = floors.entry(scope.to_owned()).or_insert(0);
        if *entry < value {
            *entry = value;
            true
        } else {
            false
        }
    }

    /// Every workspace scope this hub knows about (floors or serve cache),
    /// sorted. `""` (the realm document) is reported at the top level.
    pub fn scopes(&self) -> Vec<String> {
        let mut scopes: std::collections::BTreeSet<String> = self
            .floors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .filter(|scope| !scope.is_empty())
            .cloned()
            .collect();
        scopes.extend(
            self.cached
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .filter(|scope| !scope.is_empty())
                .cloned(),
        );
        scopes.into_iter().collect()
    }
}

/// Long-lived shared hub state.
///
/// One aggregate carried verbatim by the h2 plane, the QUIC plane, and the
/// background supervision tasks (heartbeat / eviction / poll-grace).
/// Previously split across four overlapping structs whose only differences
/// were which subset of this table they happened to reference.
#[derive(Clone)]
pub struct HubState {
    /// Table of registered agents.
    pub agents: SharedAgents,
    /// Control-plane route leases. Keys and values split semantic identity from
    /// the opaque data plane, but this table is memory-only and never logged.
    pub route_leases: SharedRouteLeases,
    /// Hub configuration (hot-reloadable).
    pub config: SharedHubConfig,
    /// Active stream table.
    pub active_streams: SharedActiveStreams,
    /// The data-plane sender projection of the registry (agent → its
    /// session's CURRENT data channel): maintained exactly at the two
    /// registry mutation points (register install / removal-funnel
    /// eviction), both under the agents write lock — the flat table lets
    /// the data plane resolve a poll delivery with ONE lock instead of the
    /// registry's two-level hop (2026-11-04 audit §2.2).
    pub data_tx: Arc<std::sync::RwLock<HashMap<String, mpsc::Sender<TunnelData>>>>,
    /// TLS plane (mTLS acceptor + tenant derivation).
    pub tls_plane: SharedTlsPlane,
    /// Hot-reloadable runtime limits.
    pub limits: HubLimits,
    /// Authentication rate limiter (None means disabled). CONNECTION
    /// level, IP-keyed: the handshake-flood duty.
    pub rate_limiter: Option<Arc<AuthRateLimiter>>,
    /// The REQUEST-level limiter, identity-keyed (None means disabled):
    /// past mTLS every caller is an authenticated principal, and keying
    /// by identity gives each its own bucket — the loopback-shared-bucket
    /// 429 fix (2026-11-29).
    pub identity_rate_limiter: Option<Arc<interflow_core::security::IdentityRateLimiter>>,
    /// Active stream count per source agent (for `max_streams_per_agent`).
    pub stream_counts: SharedStreamCounts,
    /// Audit log sink (no-op in disabled mode).
    pub audit: AuditSink,
    /// The signed-policy publication channel (`PUT /policy`): verifier +
    /// persistence dir + the anti-rollback floor. `None` on non-pack hubs.
    pub policy_channel: Option<Arc<PolicyChannel>>,
    /// The CRL publication channel (`PUT /crls`): persistence dir + the
    /// per-issuer counter floor. `None` on non-pack hubs (the endpoint
    /// 404s, the plane has no live CRL lane).
    pub crl_channel: Option<Arc<crate::hub::crl::CrlChannel>>,
    /// Audit dedup table for policy servings (see
    /// [`SharedPolicyPullLedger`]) — the EDGE ledger; the fleet faces read
    /// their level material from [`Self::policy_watermarks`].
    pub policy_pull_ledger: SharedPolicyPullLedger,
    /// The level-triggered policy-pull watermark face: every completed
    /// pull (UpToDate or not) records `fetch_max(seen) +
    /// last_pull_unix`, and the recency sweeper turns a crossing into a
    /// floor-visible transition. This is the material behind the
    /// floor/snapshot agents rows — see `hub::policy_watermarks`.
    pub policy_watermarks: std::sync::Arc<crate::hub::policy_watermarks::PolicyWatermarks>,
    /// The level-triggered CRL-poll liveness face: every agent's renewal
    /// reporter lands its level here (`POST /crls/liveness` on h2, the
    /// `CrlLivenessRequest` frame on QUIC), the self slot carries THIS
    /// process's own renewal loop, and the recency sweeper turns a frozen
    /// level into a floor-visible silent transition — the only structural
    /// path a silently-hung poll loop reaches the push contract. See
    /// `hub::crl_liveness`.
    pub crl_liveness: std::sync::Arc<crate::hub::crl_liveness::CrlLiveness>,
    /// The resident-task armed-assertion face: every long-lived hub task
    /// registers its row at spawn and touches it each loop pass; the
    /// silence sweeper turns a quiet row (quieter than its own interval's
    /// [`crate::hub::watchdog::WATCHER_SILENT_FACTOR`] multiple) into a
    /// floor-visible transition. A task that wedges without erroring is
    /// readable here first, before secondary symptoms accumulate. See
    /// `hub::watchdog`.
    pub watchdog: std::sync::Arc<crate::hub::watchdog::WatchdogRegistry>,
    /// The node-status face: every agent's latest engine-level report
    /// (per-stream byte activity — the fossil face's material), landing
    /// over `POST /node/status` / the NodeStatus frame pair. See
    /// `hub::node_status`.
    pub node_status: std::sync::Arc<crate::hub::node_status::NodeStatus>,
    /// The credential watermarks: each agent's last-seen leaf validity
    /// window (parsed from the mTLS chain at registration, retained
    /// across eviction) — the credential-expiry fleet face's material.
    /// See `hub::credential_watermarks`.
    pub credential_watermarks:
        std::sync::Arc<crate::hub::credential_watermarks::CredentialWatermarks>,
    /// Cumulative count of agent evictions that actually landed (the
    /// `Internal::Evict` branch of the removal funnel — voided removals do
    /// not count). A domain counter, not a metrics-registry readback: the
    /// steady-state face (`GET /snapshot`) reports it without depending on
    /// the Prometheus face being enabled, and an upgrade-acceptance window
    /// is exactly "this number did not move".
    pub evicted_total: Arc<AtomicU64>,
    /// Unix seconds of this process's start — the snapshot's restart
    /// evidence. The lifetime-scoped counters (`evicted_total`, CRL
    /// failures) reset with the process; a diff that sees them DECREASE
    /// reads this field to say "counter reset by hub restart" instead of
    /// misreading the reset as a steady window.
    pub started_unix: i64,
    /// The stream-proposal queue (the kube-CSR-shaped self-service face);
    /// `None` when the hub carries no policy channel — proposals need a
    /// serving policy to validate against.
    pub proposals: Option<Arc<crate::hub::proposals::ProposalStore>>,
    /// Per-agent inverted-watermark logging state (see
    /// [`SharedStaleWatermarkLedger`]) — the lineage-deadlock detection
    /// face of policy pulls.
    pub stale_watermark_ledger: SharedStaleWatermarkLedger,
    /// Per-agent credential-expiry phase already recorded (see
    /// [`SharedExpiryLedger`]) — the symmetric-transfer accounting state
    /// for `credential_expiry` events.
    pub expiry_ledger: SharedExpiryLedger,
    /// The stream-intent face: the operator's pause/resume mailbox and
    /// every agent's reported paused set (planned unavailability,
    /// stream-level). In-memory by design — see `hub::stream_intents`.
    pub stream_intents: Arc<crate::hub::stream_intents::StreamIntents>,
    /// The node-level maintenance declarations (planned unavailability,
    /// node-level): persisted in the hub's state channel, lifted by the
    /// operator or automatically when the node rejoins. See
    /// `hub::maintenance`.
    pub maintenance: Arc<crate::hub::maintenance::MaintenanceLedger>,
    /// The floor version clock (`GET /policy/floor/version`'s change
    /// signal): bumped by every mutation funnel that feeds the floor read
    /// model — the ledgers above hold clones. See `hub::floor_clock`.
    pub floor_clock: crate::hub::floor_clock::FloorClock,
    /// The edge's target-recovery sink (2026-10-18 active recovery):
    /// present exactly on hubs fused with a public edge listener, which
    /// reverse-maps an agent's out-of-band recovery notice onto its
    /// route-breaker entries; `None` on plain mesh hubs (the notice is
    /// acknowledged and dropped). See `hub::target_recovery`.
    pub target_recovery: crate::hub::target_recovery::SharedTargetRecoverySink,
    /// The edge's route-breaker open-set face (2026-10-19): present
    /// exactly on hubs fused with a public edge listener — the snapshot
    /// hub row and the floor payload read the currently-OPEN route
    /// hosts; `None` on plain mesh hubs. See
    /// `hub::target_recovery` for the registration pattern this
    /// mirrors.
    pub route_breaker_face: std::sync::Arc<crate::hub::state::SharedRouteBreakerFace>,
    /// The PROXY-protocol trust policy, derived once at assembly (§3.8):
    /// `server.proxy_protocol` is startup-fixed config (the live reload
    /// channel only swaps `config.acl`), so the per-connection accept path
    /// reuses this Arc instead of rebuilding the policy per TCP connection.
    pub proxy_policy: Arc<interflow_core::security::ProxyProtocolPolicy>,
    /// Connection tracker (per-client + global caps).
    pub conn_tracker: Arc<ConnTracker>,
    /// TLS handshake failure ledger (`hub::accept`): per effective IP, the
    /// warn-once gate's keyed state upgraded into the observation face —
    /// each row carries the current episode's cause, first/last failure
    /// instants, the suppressed repeat count and the peer's cumulative
    /// total, and RECOVERY IS A VISIBLE TRANSITION (the row is marked, its
    /// evidence kept; the next failure warns fresh). The snapshot renders
    /// it as `handshake_failures` so journal silence stays explainable —
    /// "retired" vs "silenced" reads from one capture (2026-11-16: the
    /// counter-only promise went to a dead recorder and a live loop was
    /// judged retired for 19 hours). Without the warn-once half one
    /// mis-anchored observer logs one WARN every ~20s forever (home-win,
    /// 2026-11-13: 34,655 DecryptError lines in nine days, zero signal).
    /// Bounded by construction: keyed by client IP, sheds concluded rows
    /// first, wholesale reset as the last resort.
    pub tls_handshake_failures: Arc<
        std::sync::Mutex<
            std::collections::HashMap<
                std::net::IpAddr,
                crate::hub::accept::TlsHandshakeFailureEntry,
            >,
        >,
    >,
    /// Background task group: connection-level tasks attach here so the
    /// shutdown drain waits for all of them to close out.
    pub tasks: TaskTracker,
    /// Shutdown signal: once triggered, connections enter graceful
    /// GOAWAY/CONNECTION_CLOSE close-out.
    pub shutdown: CancellationToken,
}

// The data frame type reuses `interflow_core::tunnel::TunnelData`
// (isomorphic with the agent side, eliminating a twin definition); the
// direction/origin semantics live in the frame flags (`FLAG_RESPONSE`,
// `FLAG_HUB_ORIGIN`) and are derived into `FrameOrigin` on the core
// `TunnelData`.

/// The shared route-breaker face slot: `None` on every hub without an
/// edge listener (the read faces then report no open set — unknown,
/// never guessed).
pub type SharedRouteBreakerFace =
    std::sync::RwLock<Option<std::sync::Arc<crate::agent::target_breaker::BreakerWatchState>>>;

impl HubState {
    /// Resolves the agent's CURRENT data-plane sender from the flat
    /// projection (one std read lock; `None` = not registered).
    pub fn data_tx(&self, agent_id: &str) -> Option<mpsc::Sender<TunnelData>> {
        self.data_tx
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(agent_id)
            .cloned()
    }

    /// Installs/replaces the agent's data-plane sender. Call sites: the
    /// registry's session install (new row or replace-in-place) — always
    /// under the agents write lock, so the projection and the registry
    /// move together.
    pub(crate) fn install_data_tx(&self, agent_id: &str, tx: mpsc::Sender<TunnelData>) {
        self.data_tx
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(agent_id.to_owned(), tx);
    }

    /// Drops the agent's data-plane sender (registry-row removal — the
    /// removal funnel's eviction arm).
    pub(crate) fn remove_data_tx(&self, agent_id: &str) {
        self.data_tx
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(agent_id);
    }

    /// Registers the edge's route-breaker open-set face (composition-time,
    /// once — the expose edge's `run_until` is the only caller) and spawns
    /// the floor-clock bridge: an open-set change bumps the version clock,
    /// so floor watchers re-read the moment a route trips or recovers.
    /// The bump stays hub-side (the `floor_clock` discipline: ledgers
    /// bump, handlers never do).
    pub fn register_route_breaker_face(
        &self,
        face: std::sync::Arc<crate::agent::target_breaker::BreakerWatchState>,
    ) {
        *self
            .route_breaker_face
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(std::sync::Arc::clone(&face));
        let clock = self.floor_clock.clone();
        let shutdown = self.shutdown.clone();
        self.tasks.spawn(async move {
            let mut rx = face.subscribe();
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    // `changed()` fires on every publish (the face is
                    // itself change-guarded — a quiet table never wakes
                    // this loop). The registered slot keeps the face's
                    // sender alive for the hub's whole life, so shutdown
                    // — not channel closure — is this task's other exit.
                    changed = rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        clock.bump();
                    }
                }
            }
        });
    }

    /// Registers the edge's target-recovery sink (composition-time, once —
    /// the expose edge's `run_until` is the only caller; a plain mesh hub
    /// never registers, and its recovery notices take the acknowledged
    /// no-op arm). See `hub::target_recovery`.
    pub fn register_target_recovery_sink(
        &self,
        sink: Arc<dyn crate::hub::target_recovery::TargetRecoverySink>,
    ) {
        *self
            .target_recovery
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sink);
    }
}

/// Shared state of a single agent.
///
/// The outer `HashMap` indexes into this `Arc` by `agent_id`; the inner
/// `RwLock` guards the mutable fields (`rx` take/return, channel rebuilds).
/// The hot path (Data frame forwarding) only clones an `mpsc::Sender` under
/// the inner read lock and releases it immediately; the actual
/// `tx.send().await` executes outside all locks.
pub struct AgentSession {
    /// Opaque data-plane identity for the current registration. Rotates when
    /// another TLS connection replaces this semantic agent registration.
    pub circuit: CircuitToken,
    /// Sender — hub → agent /poll write end (**data plane**: Data / Ping;
    /// when full the sender waits in a bounded fashion, propagating
    /// backpressure upstream).
    pub tx: mpsc::Sender<TunnelData>,
    /// Control-plane sender — Open / Close lifecycle notifications
    /// (unbounded: delivery while online; a full data channel never drops a
    /// close notification, see [`crate::hub::control`]).
    pub ctrl_tx: mpsc::UnboundedSender<TunnelData>,
    /// Control-plane backlog count (sentinel diagnostics): +1 on the send
    /// side ([`crate::hub::control`]), -1 per frame taken by the poll pump
    /// ([`RxStream`]). Reset to zero with the new channel on session
    /// replacement.
    pub ctrl_backlog: Arc<AtomicUsize>,
    /// `Some` means idle, available for the next `/poll` to take; `None`
    /// means currently held by some poll connection.
    pub rx: Option<mpsc::Receiver<TunnelData>>,
    /// Control-plane receiver (same lifetime as `rx`: poll take/return and
    /// generation semantics are fully synchronized).
    pub ctrl_rx: Option<mpsc::UnboundedReceiver<TunnelData>>,
    /// Channel generation: +1 on every channel replacement (register
    /// rebuilding in place / poll detecting closure and rebuilding /
    /// eviction). The poll connection records the generation when taking rx;
    /// on return ([`RxStream`] Drop), a generation mismatch means the stale
    /// receiver is discarded, preventing an old connection from overwriting
    /// a stale receiver onto the new channel.
    pub generation: u64,
    /// Time of the last heartbeat Pong received (reset to now on
    /// registration / re-registration).
    pub last_pong: Instant,
    /// Wake handle of the suspended poll body.
    ///
    /// [`RxStream::poll_next`] registers its waker here before returning
    /// Pending (its mpsc waker only reacts to channel events); after
    /// advancing the generation, eviction/channel rebuilds call
    /// [`AgentSession::wake_poll`] to wake it actively so poll_next
    /// re-runs the generation self-check and ends the response — otherwise
    /// evict cannot reach the rx privately owned by RxStream, and a
    /// residual poll response would hang forever.
    ///
    /// The `Arc` wrapper lets RxStream clone it at construction so
    /// poll_next (a synchronous context) can register without going
    /// through a tokio RwLock, avoiding a "registration failed + wake
    /// lost" race with evict's write lock.
    pub poll_waker: Arc<std::sync::Mutex<Option<Waker>>>,
    /// Upload stream (`POST /stream/up`) lease: `Some` = an active upload
    /// reader task exists.
    ///
    /// Dual to poll's rx single-consumer semantics:
    /// - when an active upload exists in the same generation, a new upload
    ///   gets 409;
    /// - register preemption / [`crate::hub::heartbeat::remove_agent_if_current`]
    ///   eviction cancels the lease; the reader task exits → the 200
    ///   response body ends → the agent perceives the death signal and
    ///   rebuilds;
    /// - when the reader itself exits (disconnect / protocol error) it
    ///   returns the lease (only if it is still its own, judged via
    ///   ptr_eq).
    pub up_lease: Option<Arc<tokio_util::sync::CancellationToken>>,
    /// QUIC connection handle: `Some` means this agent registered over QUIC
    /// (traffic streams go through the relay rather than /poll). Set back
    /// to `None` when an h2 re-registration replaces the channel in place.
    pub quic: Option<Arc<QuicAgentConn>>,
    /// The registering binary's self-declared build tag (`None` = an older
    /// agent or an implicit re-registration — unknown, not wrong). The
    /// fleet-version face: stale nodes become a table lookup instead of
    /// per-host log forensics. The register sites overwrite it (like
    /// `leaf_validity_unix`, `install_channels` keeps the previous value).
    pub build: Option<String>,
    /// The registration certificate's validity window `(not_before,
    /// not_after)` in unix seconds — the hub-side input to credential
    /// expiry phasing (see [`SharedExpiryLedger`]). Refreshed at every
    /// registration (a reconnected agent presents its current leaf;
    /// `install_channels` keeps the previous value, the register sites
    /// overwrite it).
    pub leaf_validity_unix: Option<(i64, i64)>,
    /// The registration certificate's `(serial hex, issuer stem)` — the
    /// revocation-sweep input (the CRL hot-swap evicts a live session
    /// whose leaf the pushed CRLs revoke). Same refresh semantics as
    /// [`Self::leaf_validity_unix`]: register sites overwrite,
    /// `install_channels` keeps the previous value.
    pub leaf_serial: Option<(String, String)>,
    /// When the last `/poll` body ended (the RxStream returned or discarded
    /// its receiver). The h2 half of [`AgentSession::online`]: a live agent
    /// re-polls within the reconnect backoff (topping out at 5s), so a
    /// recently-ended poll must not read as offline — this timestamp exists
    /// to cover exactly that sub-second window. Refreshed at registration
    /// alongside `last_pong` (the first poll follows immediately).
    pub last_poll_end: Instant,
}

/// How long after a poll body ends the session still counts as online
/// (the h2 half of [`AgentSession::online`]).
///
/// A healthy agent's poll reconnect backoff tops out at 5s, and this grace
/// is deliberately not above it: without it, the sub-second reconnect
/// window would flicker "offline" in the peer face; with it larger than the
/// backoff, a dead agent's offline transition would lag. Kept strictly
/// below the peer watch cadence (10s) so death detection still converges
/// within one watch cycle.
pub const POLL_RECONNECT_GRACE: Duration = Duration::from_secs(5);

impl AgentSession {
    /// The `GET /agents` online reading — `registered ≠ reachable`, so
    /// presence in the registry alone is not enough:
    ///
    /// - QUIC sessions: the relay connection handle is presence (`Some` =
    ///   online; the connection-lost watcher removes the registration on
    ///   death, so a stale handle cannot linger).
    /// - h2 sessions: the poll body holding `rx` (`rx == None`) is online;
    ///   right after a poll body ends — including the ordinary reconnect
    ///   window — [`POLL_RECONNECT_GRACE`] keeps the reading online until
    ///   the agent re-polls or the grace lapses.
    ///
    /// Pong freshness is deliberately **not** consulted: QUIC agents skip
    /// the h2 heartbeat entirely (`ping=0` in an all-QUIC fleet), so a
    /// pong-based rule would read every QUIC peer as offline — the
    /// mirror-image of the 2026-10-07 stale-green-card bug.
    pub fn online(&self) -> bool {
        if self.quic.is_some() {
            return true;
        }
        self.rx.is_none() || self.last_poll_end.elapsed() < POLL_RECONNECT_GRACE
    }
}

impl AgentSession {
    /// Creates a fresh session with new channels (generation 0). `quic`
    /// carries the relay connection when registration arrives over QUIC;
    /// `leaf_validity_unix` carries the registration certificate's
    /// validity window (None when the leaf did not parse — expiry phasing
    /// then simply has no input for this session); `leaf_serial` carries
    /// the certificate's `(serial, issuer stem)` for the revocation sweep
    /// (None when the leaf did not parse — the sweep then skips this
    /// session, leaving it to the swapped plane's dial-time rejection).
    pub fn new(
        circuit: CircuitToken,
        quic: Option<Arc<QuicAgentConn>>,
        leaf_validity_unix: Option<(i64, i64)>,
        leaf_serial: Option<(String, String)>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(HUB_CHANNEL_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        Self {
            circuit,
            tx,
            ctrl_tx,
            ctrl_backlog: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            rx: Some(rx),
            ctrl_rx: Some(ctrl_rx),
            generation: 0,
            last_pong: Instant::now(),
            poll_waker: Arc::new(std::sync::Mutex::new(None)),
            up_lease: None,
            quic,
            build: None,
            leaf_validity_unix,
            leaf_serial,
            last_poll_end: Instant::now(),
        }
    }

    /// Installs fresh channels into an existing entry — the
    /// replace-in-place re-registration protocol (h2 and QUIC registration
    /// preemption alike): advances the generation, refreshes liveness,
    /// wakes the suspended poll body, invalidates the upload lease, and
    /// overwrites the QUIC handle (`None` when an h2 registration
    /// preempts a QUIC session; the old relay closes itself out via its
    /// connection-lost watcher).
    ///
    /// Replacing in place (rather than overwriting the whole Arc) is
    /// required: the old poll connection's RxStream holds the old Arc, and
    /// Drop identifies a stale rx via the generation comparison — replacing
    /// the whole Arc would make the comparison always hit the old Arc.
    pub fn install_channels(&mut self, circuit: CircuitToken, quic: Option<Arc<QuicAgentConn>>) {
        let (tx, rx) = mpsc::channel(HUB_CHANNEL_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        self.circuit = circuit;
        self.tx = tx;
        self.ctrl_tx = ctrl_tx;
        self.rx = Some(rx);
        self.ctrl_rx = Some(ctrl_rx);
        self.ctrl_backlog = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        self.generation += 1;
        self.last_pong = Instant::now();
        self.last_poll_end = Instant::now();
        self.quic = quic;
        self.wake_poll();
        if let Some(lease) = self.up_lease.take() {
            lease.cancel();
        }
    }

    /// Severs the session — eviction step one, on both transports.
    ///
    /// The h2 half: an RxStream still hanging on some poll connection ends
    /// its response via the generation self-check; dropping rx closes the
    /// data channel so every sender blocked in `send().await` unblocks
    /// immediately; dropping ctrl_rx closes the control channel (subsequent
    /// lifecycle notifications fail immediately instead of queueing for a
    /// consumer that no longer exists); the upload lease cancellation ends
    /// the upload reader's response so the agent rebuilds.
    ///
    /// The QUIC half: the relay connection is CLOSED (`reason` rides the
    /// CONNECTION_CLOSE so the agent's journal names why). An evicted
    /// registration must not keep a transport-alive connection: its stream
    /// handlers still carry this session's circuit, and its route leases
    /// (no TTL) would stay usable for the connection's remaining lifetime
    /// — the 2026-10-21 revocation residual-access case. The close also
    /// fires the connection-lost watcher, which clears the circuit's
    /// leases and ends the per-connection tasks.
    pub fn terminate(&mut self, reason: &str) {
        self.rx = None;
        self.ctrl_rx = None;
        self.generation += 1;
        self.wake_poll();
        if let Some(lease) = self.up_lease.take() {
            lease.cancel();
        }
        if let Some(quic) = self.quic.take() {
            quic.conn
                .close(0_u32.into(), format!("hub evicted: {reason}").as_bytes());
        }
    }

    /// Wakes the suspended poll body (urging it to self-check and end after
    /// a generation advance). Synchronous, non-blocking.
    pub fn wake_poll(&self) {
        if let Ok(mut guard) = self.poll_waker.lock()
            && let Some(waker) = guard.take()
        {
            waker.wake();
        }
    }
}

/// The armed credential of one death signal: the registration entry it was
/// armed against (the session Arc captured at arming time) and that
/// registration's circuit at that moment.
///
/// Construct this **where the signal is armed** — watcher spawn, poll
/// channel take, heartbeat tick — never where it fires: the gap in between
/// is exactly where a re-registration can rotate the entry in place (same
/// Arc, new circuit), which pointer identity alone cannot see
/// The credential is checked by the single removal funnel
/// [`crate::hub::heartbeat::remove_agent_if_current`]; a new death-signal
/// source must go through that funnel (and past the lifecycle-matrix row
/// for its entry event) rather than mutating the registry directly.
#[derive(Clone)]
pub(crate) struct SessionWitness {
    /// The registry entry captured when the signal was armed.
    pub(crate) session: Arc<RwLock<AgentSession>>,
    /// The entry's circuit at arming time — the epoch half of the credential.
    pub(crate) circuit: CircuitToken,
}

/// Dispatch plane of one end of a stream.
///
/// The transport shape is encoded in the type rather than implicitly
/// expressed via `Option`. Both planes carry their delivery sender —
/// captured once at Open (2026-11-04 audit §2.2), so a Data frame's route
/// resolution is ONE shard read with no agent-table hop.
#[derive(Debug, Clone)]
pub enum StreamFace {
    /// h2 agent: frames go to the agent's session data channel (consumed by
    /// its `/poll` body). The sender is the session's channel at Open time;
    /// an in-place re-registration drops the old receiver, so a stale
    /// sender presents as `Closed` and the relay core re-resolves once
    /// from [`HubState::data_tx`] (the flat projection of the registry).
    Poll(mpsc::Sender<TunnelData>),
    /// QUIC agent: frames are written to this agent's relay stream writer
    /// task.
    Relay(mpsc::Sender<TunnelData>),
}

impl StreamFace {
    /// This end's delivery sender (both planes carry one).
    pub const fn sender(&self) -> &mpsc::Sender<TunnelData> {
        match self {
            Self::Poll(tx) | Self::Relay(tx) => tx,
        }
    }

    /// Whether this is a QUIC relay plane.
    pub const fn is_relay(&self) -> bool {
        matches!(self, Self::Relay(_))
    }
}

/// Metadata of one active end-to-end stream.
#[derive(Debug, Clone)]
pub struct ActiveStream {
    /// Initiating agent (`"{tenant}/{agent}"`, shared cheaply on the
    /// per-frame route extraction).
    pub source_agent: Arc<str>,
    /// Target agent (`"{tenant}/{agent}"`).
    pub target_agent: Arc<str>,
    /// Initiating agent's opaque data-plane identity.
    pub source_circuit: CircuitToken,
    /// Target agent's opaque data-plane identity.
    pub target_circuit: CircuitToken,
    /// Stream-carried protocol (recorded at Open); Data frames pass the
    /// corresponding flags through so egress can identify it statelessly.
    pub proto: StreamProto,
    /// Target-end dispatch plane (h2 → /poll; QUIC → relay stream writer
    /// task).
    pub target: StreamFace,
    /// Source-end dispatch plane (return-path frames: h2 → /poll; QUIC →
    /// written back to its bidirectional stream).
    pub source: StreamFace,
    /// Whether the DATAGRAM fast path is in effect for this stream (UDP
    /// stream + QUIC capability on both ends + hub toggle).
    pub datagram_ok: bool,
}

/// QUIC agent connection handle (attached to [`AgentSession`]; `None` for
/// h2-registered agents).
///
/// - `conn`: opens relay streams to this agent (the h2 source → quic target
///   interop path).
/// - `control`: control stream write handle (tokio Mutex: Ping frames are
///   low-frequency, take exclusive write directly).
pub struct QuicAgentConn {
    /// quinn connection.
    pub conn: quinn::Connection,
    /// Control stream sender (Ping).
    pub control: tokio::sync::Mutex<quinn::SendStream>,
    /// Whether this agent negotiated DATAGRAM capability (Hello/HelloAck
    /// caps).
    pub datagram_cap: std::sync::atomic::AtomicBool,
}

/// Adapts an `mpsc::Receiver<TunnelData>` into a `futures::Stream` for a
/// hyper body.
///
/// **Zero-copy path**: each `TunnelData` is split into two `Frame::data`
/// yields:
/// 1. header (magic + ver + type + flags + sid + sa + payload_len)
/// 2. payload (the original `Bytes`, moved rather than copied)
///
/// The HTTP/2 body accumulates in order into a BytesMut at the agent end;
/// the decoder is unaware. This eliminates the per-frame payload memcpy on
/// the hub→agent path.
pub struct RxStream {
    rx: Option<mpsc::Receiver<TunnelData>>,
    ctrl_rx: Option<mpsc::UnboundedReceiver<TunnelData>>,
    /// Control-plane backlog count sharing the session's origin
    /// (decremented by one per frame taken).
    ctrl_backlog: Option<Arc<AtomicUsize>>,
    pending_payload: Option<Bytes>,
    state: Option<Arc<RwLock<AgentSession>>>,
    /// The channel-generation credential armed when this poll took the
    /// channels (key = agent id, epoch = generation at take time): every
    /// "does this poll still own the session's channels" check — receiver
    /// return, grace recheck, poll_next staleness — goes through the
    /// generational-handle contract.
    armed: GenerationalHandle<String, u64>,
    /// Wake slot sharing the origin of `AgentSession::poll_waker` (cloned
    /// at construction; accessed synchronously in poll_next).
    poll_waker: Option<Arc<std::sync::Mutex<Option<Waker>>>>,
    /// Shared hub state needed by the poll-grace task.
    hub: Arc<HubState>,
    /// The session's circuit when this poll took the channels — the grace
    /// task's eviction witness (see [`crate::hub::heartbeat::remove_agent_if_current`]).
    circuit: CircuitToken,
}

impl RxStream {
    /// Builds the poll response body stream: returns rx when the connection
    /// drops, and evicts the agent if nobody re-`/poll`s within the grace
    /// period (see [`crate::hub::heartbeat::remove_agent_if_current`]).
    #[allow(clippy::too_many_arguments)] // channel/state handles are passed explicitly one by one; the semantics cannot be merged
    pub const fn new(
        rx: mpsc::Receiver<TunnelData>,
        ctrl_rx: mpsc::UnboundedReceiver<TunnelData>,
        ctrl_backlog: Arc<AtomicUsize>,
        state: Arc<RwLock<AgentSession>>,
        generation: u64,
        poll_waker: Arc<std::sync::Mutex<Option<Waker>>>,
        hub: Arc<HubState>,
        agent_id: String,
        circuit: CircuitToken,
    ) -> Self {
        Self {
            rx: Some(rx),
            ctrl_rx: Some(ctrl_rx),
            ctrl_backlog: Some(ctrl_backlog),
            pending_payload: None,
            state: Some(state),
            armed: GenerationalHandle::armed_at(agent_id, generation),
            poll_waker: Some(poll_waker),
            hub,
            circuit,
        }
    }
}

/// Converts a usize count to the f64 of a gauge (narrowed through u32 to
/// avoid cast_precision_loss; agent/stream counts are far below u32::MAX in
/// practice).
pub(crate) fn count_as_f64(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

impl Drop for RxStream {
    /// When the poll connection drops, return rx to `AgentSession` so the
    /// same agent's next /poll reuses it immediately instead of being stuck
    /// on 409 waiting for the keepalive timeout. On a generation mismatch
    /// (the channel was replaced by register/rebuild) or when rx is already
    /// occupied, the stale receiver is discarded.
    ///
    /// After returning it, a grace timer starts: if nobody takes rx within
    /// the grace period, the agent is dead (a healthy agent's poll
    /// reconnect backoff tops out at 5s) — evict the registry entry +
    /// orphan streams so subsequent requests take the fast-fail "agent does
    /// not exist" path instead of a black hole. A hub shutdown cancels the
    /// wait (the registry dies with the run — no eviction, no post-drain
    /// audit write).
    fn drop(&mut self) {
        let rx = self.rx.take();
        let ctrl_rx = self.ctrl_rx.take();
        if rx.is_none() && ctrl_rx.is_none() {
            return;
        }
        let Some(state) = self.state.take() else {
            return;
        };
        let hub = self.hub.clone();
        let armed = self.armed.clone();
        let witness = self.circuit;
        let tracker = hub.tasks.clone();
        // Drop may happen during runtime shutdown (tests / process exit);
        // if try_current fails, discard and degrade to the keepalive-timeout
        // fallback. try_current doubles as the TaskTracker::spawn context
        // guard: the grace task must be tracked (it holds an Arc<HubState>,
        // so the audit ledger claim outlives the drain otherwise) — see the
        // invariant note at the tracker construction in server.rs.
        if tokio::runtime::Handle::try_current().is_ok() {
            tracker.spawn(async move {
                {
                    let mut st = state.write().await;
                    // The poll body ended — the h2 liveness clock for
                    // [`AgentSession::online`] starts here regardless of
                    // whether this receiver is returned or discarded (a
                    // generation mismatch means a newer channel is already
                    // serving, which carries its own timestamp).
                    st.last_poll_end = Instant::now();
                    if armed.equal_epoch(&st.generation).is_current() && st.rx.is_none() {
                        if let Some(rx) = rx {
                            st.rx = Some(rx);
                        }
                        if let Some(ctrl_rx) = ctrl_rx {
                            st.ctrl_rx = Some(ctrl_rx);
                        }
                        tracing::debug!(
                            "poll connection dropped, rx/ctrl_rx returned (generation={})",
                            armed.epoch
                        );
                    }
                }
                let grace = std::time::Duration::from_secs(
                    hub.limits.poll_grace_secs.load(AtomicOrdering::Relaxed),
                );
                tokio::select! {
                    () = tokio::time::sleep(grace) => {}
                    // The hub is draining: the registry (and this session
                    // with it) dies with the run, so the grace timer is
                    // moot. Exit without evicting — a post-shutdown
                    // AgentEvicted write would land after the drain's
                    // audit flush and hold the sink's ledger claim open.
                    () = hub.shutdown.cancelled() => return,
                }
                // Re-check: same Arc + same generation + rx still never
                // taken → confirmed dead. Any failure of these conditions
                // (re-registration / rebuild / a fresh poll) means the
                // agent is still active.
                let still_idle = {
                    let st = state.read().await;
                    armed.equal_epoch(&st.generation).is_current() && st.rx.is_some()
                };
                if still_idle {
                    crate::hub::heartbeat::remove_agent_if_current(
                        &hub,
                        &armed.key,
                        SessionWitness {
                            session: state,
                            circuit: witness,
                        },
                        "poll_grace_expired",
                    )
                    .await;
                }
            });
        }
    }
}

impl futures::Stream for RxStream {
    type Item = std::result::Result<Frame<Bytes>, InterflowError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // Flush the payload left over from the previous frame first
        if let Some(payload) = self.pending_payload.take() {
            return Poll::Ready(Some(Ok(Frame::data(payload))));
        }

        // Generation self-check: when the channel has been rebuilt/evicted
        // (generation advanced), end this response stream proactively.
        // This lets residual poll connections after evict/re-registration
        // close out cleanly; the agent re-/polls immediately after its drain
        // returns (implicitly re-registering if necessary) instead of
        // hanging on a zombie poll. try_read is non-blocking; on lock
        // contention, skip this round and check again on the next frame.
        let stale = match self.state.as_ref() {
            Some(state) => match state.try_read() {
                Ok(st) => !self.armed.equal_epoch(&st.generation).is_current(),
                Err(_) => false,
            },
            None => false,
        };
        if stale {
            self.rx = None;
            self.ctrl_rx = None;
            return Poll::Ready(None);
        }

        // Control plane takes priority: lifecycle notifications (Open /
        // Close) must not be delayed by data-plane backlog. The ordering
        // contract is in the `hub::control` module docs — a stream's Open
        // precedes its Close (same-channel FIFO); a Close may overtake
        // request-direction tail data queued in the data channel; a
        // response-direction Close already preserved FIFO through the data
        // channel on the hub side before falling back to this channel.
        if let Some(ctrl_rx) = self.ctrl_rx.as_mut() {
            match ctrl_rx.poll_recv(cx) {
                Poll::Ready(Some(df)) => {
                    if let Some(backlog) = &self.ctrl_backlog {
                        backlog.fetch_sub(1, AtomicOrdering::Relaxed);
                    }
                    return self.begin_frame(df);
                }
                // Control channel closed = the session's channel was
                // replaced/evicted (generation self-check is above); end
                // this response body, and the agent re-/polls.
                Poll::Ready(None) => {
                    self.rx = None;
                    self.ctrl_rx = None;
                    return Poll::Ready(None);
                }
                Poll::Pending => {}
            }
        }

        let Some(rx) = self.rx.as_mut() else {
            return Poll::Ready(None);
        };
        match rx.poll_recv(cx) {
            Poll::Ready(Some(df)) => self.begin_frame(df),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                // Register the waker before returning Pending: the mpsc
                // waker only reacts to channel events; eviction/generation
                // advances (which send no frame) must go through
                // wake_poll to wake actively and trigger the generation
                // self-check.
                if let Some(slot) = &self.poll_waker
                    && let Ok(mut guard) = slot.lock()
                {
                    *guard = Some(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

impl RxStream {
    /// First of the two `Frame::data` yields for one `TunnelData` (the
    /// header); the payload waits for the next poll (Bytes moved rather
    /// than copied).
    fn begin_frame(
        &mut self,
        df: TunnelData,
    ) -> Poll<Option<Result<Frame<Bytes>, InterflowError>>> {
        use interflow_core::protocol::FrameOrigin;
        // The circuit field is derived from the origin: agent frames carry
        // the opaque circuit, response/hub frames the zero marker (the
        // header has no string source field anymore).
        let circuit = match df.origin {
            FrameOrigin::Agent(c) => c,
            FrameOrigin::Response | FrameOrigin::Hub => {
                interflow_core::protocol::CircuitToken::ZERO
            }
        };
        let mut header = BytesMut::with_capacity(wire::FRAME_HEADER_LEN);
        if wire::encode_frame_header(
            df.stream_type,
            df.flags,
            df.stream_id,
            circuit,
            df.data.len(),
            &mut header,
        )
        .is_none()
        {
            tracing::error!(
                "Frame encode failed (contract violation): stream_id={}",
                df.stream_id
            );
            return Poll::Ready(Some(Ok(Frame::data(Bytes::new()))));
        }
        self.pending_payload = Some(df.data);
        Poll::Ready(Some(Ok(Frame::data(header.freeze()))))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The `/agents` online reading across both transport forms. The
    /// contract: registered ≠ reachable — presence in the registry is not
    /// enough; the QUIC relay handle is, and on h2 so is a poll body in
    /// place or a recently ended one (the reconnect window must not
    /// flicker offline; 2026-10-08 peer-observability backlog).
    #[test]
    fn online_semantics_covers_both_transports() {
        let circuit = CircuitToken::random().unwrap();

        // h2 form: fresh registration is inside the reconnect grace (the
        // first poll follows immediately) — online.
        let mut s = AgentSession::new(circuit, None, None, None);
        assert!(s.online(), "a fresh registration is online by the grace");

        // A poll body in place: online by connection presence.
        let rx = s.rx.take().unwrap();
        assert!(s.online(), "a poll body holding rx is online");

        // The poll body just ended (rx returned): still online — the
        // healthy agent's reconnect backoff tops out at 5s, well inside
        // the grace; this is the anti-flicker window.
        s.rx = Some(rx);
        s.last_poll_end = Instant::now();
        assert!(
            s.online(),
            "within the reconnect grace an idle rx stays online"
        );

        // Beyond the grace with rx still idle: nobody re-polled — offline.
        s.last_poll_end = Instant::now()
            .checked_sub(POLL_RECONNECT_GRACE + Duration::from_secs(1))
            .expect("test host has been up longer than the grace");
        assert!(!s.online(), "past the grace with rx idle is offline");
    }

    #[test]
    fn policy_pull_ledger_dedups_by_agent_and_generation() {
        let ledger: SharedPolicyPullLedger = Arc::new(std::sync::Mutex::new(HashMap::new()));
        // First sighting of a generation at an agent: a state transition.
        assert!(should_record_policy_pull(&ledger, "main/lan-a", 2));
        // Same agent, same generation (a re-serve after a failed apply): a
        // repeat, not a transition.
        assert!(!should_record_policy_pull(&ledger, "main/lan-a", 2));
        // A newer generation reaching the same agent: a transition again.
        assert!(should_record_policy_pull(&ledger, "main/lan-a", 3));
        // Agents are independent — lan-b reaching a generation lan-a already
        // holds is still a transition for lan-b.
        assert!(should_record_policy_pull(&ledger, "main/lan-b", 2));
        assert!(!should_record_policy_pull(&ledger, "main/lan-b", 2));
    }

    #[test]
    fn expiry_ledger_fires_once_per_phase_crossing() {
        use interflow_identity::expiry::LeafPhase;
        let ledger: SharedExpiryLedger = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let ttl = 90 * 86_400;
        let now = 80 * 86_400; // 10d left → warn (11%)
        // First sighting inside warn: a crossing from the implicit
        // healthy baseline (the hub has never attested otherwise).
        let t = expiry_transition(&ledger, "main/lan-a", Some((0, ttl)), now).unwrap();
        assert_eq!(t.from, LeafPhase::Healthy);
        assert_eq!(t.health.phase, LeafPhase::Warn);
        // Every subsequent tick in the same phase: silence.
        assert!(expiry_transition(&ledger, "main/lan-a", Some((0, ttl)), now).is_none());
        assert!(expiry_transition(&ledger, "main/lan-a", Some((0, ttl)), now + 3600).is_none());
        // Crossing into critical: exactly one event.
        let later = 82 * 86_400; // 8d left → critical
        let t = expiry_transition(&ledger, "main/lan-a", Some((0, ttl)), later).unwrap();
        assert_eq!(
            (t.from, t.health.phase),
            (LeafPhase::Warn, LeafPhase::Critical)
        );
        assert!(expiry_transition(&ledger, "main/lan-a", Some((0, ttl)), later + 60).is_none());
        // Rotation: a fresh leaf lands back in healthy — a symmetric
        // crossing (the hub-side "problem solved" attestation).
        let rotated_not_after = later + ttl;
        let t = expiry_transition(
            &ledger,
            "main/lan-a",
            Some((later, rotated_not_after)),
            later,
        )
        .unwrap();
        assert_eq!(
            (t.from, t.health.phase),
            (LeafPhase::Critical, LeafPhase::Healthy)
        );
        // And it can degrade again after recovery.
        let t = expiry_transition(
            &ledger,
            "main/lan-a",
            Some((later, rotated_not_after)),
            rotated_not_after - 5 * 86_400,
        )
        .unwrap();
        assert_eq!(t.health.phase, LeafPhase::Critical);
        // No validity window (unparseable leaf): no input, no attestation,
        // ledger untouched.
        assert!(expiry_transition(&ledger, "main/lan-x", None, now).is_none());
        // Agents are independent.
        assert!(expiry_transition(&ledger, "main/lan-b", Some((0, ttl)), now).is_some());
    }
}
