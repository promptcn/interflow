//! Audit log: a structured JSONL writer, separated from ordinary logs for
//! easy SIEM ingestion.
//!
//! Event kinds are listed in [`AuditKind`]; write policy: line-buffered
//! append, a single writer task, and multiple producers delivering via
//! mpsc, with periodic `fsync` (and a mandatory one at every seal/flush)
//! so a crash costs at most the tail of the current fsync window, never
//! the whole file. Failures only warn and never block the main path.
//!
//! # Single-writer invariant
//!
//! One ledger path carries one writer. In-process this is enforced at
//! [`AuditSink::spawn`]: a path claimed by a live sink cannot be spawned
//! again — clone the sink instead (clones share the writer and the
//! chain). A violation panics at the spawn site because an in-process
//! double writer is a wiring bug whose runtime failure mode is silent:
//! two startup seals race, two chains interleave into one file, and the
//! ledger stops replaying. Across processes the claim rides a sidecar
//! lock file beside the active ledger ([`sidecar_lock_path`]) — never
//! the ledger itself, whose whole-file lock is enforced against readers
//! on Windows: a second service unit pointed at the same `audit.jsonl`
//! (an ops misconfiguration) fails the sidecar claim, logs at ERROR,
//! and runs disabled — integrity over availability, a corrupted ledger
//! is worse than a missing one.
//!
//! # Ledger lifecycle (rotation)
//!
//! The active file `audit.jsonl` grows until [`AuditRotation::max_bytes`],
//! then it is sealed: flush + `fsync` + rename to
//! `audit-<UTC compact timestamp>-<zero-padded first sequence>.jsonl`
//! (optionally gzip-compressed to `.jsonl.gz` in the background), a fresh
//! active file opens, and segments beyond `keep` / `retention_days` are
//! deleted. Sealing is append-only bookkeeping — record contents are
//! never touched — and the in-memory hash chain keeps advancing across
//! segments, so the first record of a new segment chains onto the last
//! record of the previous one. On startup an existing non-empty active
//! file (a previous process's chain — the chain state is per-process,
//! see [`AuditSink::spawn`]) is sealed first: one active file always
//! carries exactly one chain. Archival integrity is "every retained
//! segment full-chain verifiable"; deleting segments beyond retention
//! truncates a chain's head, and the remaining segments stay internally
//! verifiable (each record carries its predecessor's hash). Replays and
//! offline verification go through [`verify_audit_files`] (the
//! `interflow-cli audit verify` product face).
//!
//! # Across installs: segmented chains
//!
//! `node install` carries the whole ledger family — the active file and
//! every sealed segment — across the swap (the publish primitive's
//! lineage carry). What crosses is SEGMENTED, not one chain: every
//! process lifetime runs its own chain under its process-unique
//! `source_id`, starting at sequence 1 with a zero `previous_hash`, and
//! the next process's startup seal fences its inherited active file into
//! a segment before writing. `verify_audit_files` accepts a `source_id`
//! change only as a fresh chain, so the whole family — install
//! generations and process lifetimes alike — replays as sound. Two
//! lifetimes sealing within the same second compute the same segment
//! name (both chains start at sequence 1), so [`unique_segment_name`]
//! disambiguates with an `r2`/`r3`… retry suffix — without it the second
//! rename buried the first's segment and one lifetime's records were
//! silently gone. The end-to-end contract is walked by
//! `crates/cli/tests/node_install_audit_chain.rs`.

use crate::config::{AuditConfig, AuditRotation};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::SystemTime;
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tracing::{error, warn};

/// Audit event kinds.
///
/// `Serialize` writes records; `Deserialize` exists for
/// [`verify_audit_files`] / `interflow-cli audit verify` (replaying a ledger
/// is part of the ledger's contract).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditKind {
    /// Agent registered successfully.
    AgentRegistered {
        /// The opaque connection circuit.
        circuit: String,
        /// The registering agent's qualified id (the biography face).
        agent: String,
        /// The registering binary's build tag (the agent's self-declared
        /// `<commit-date>_<git-short-hash>[-dirty]`). `None`/absent = an
        /// older agent or an implicit re-registration — the fleet view
        /// records unknown rather than guessing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<String>,
    },
    /// Agent registration denied (wrong token, identity mismatch, etc.).
    AgentRegisterDenied {
        /// The denial reason.
        reason: String,
    },
    /// Agent evicted (poll grace expiry / heartbeat loss / data send timeout).
    AgentEvicted {
        /// The opaque connection circuit.
        circuit: String,
        /// The evicted agent's qualified id (the biography face).
        agent: String,
        /// The eviction reason (`send_timeout` / `poll_grace_expired` / `heartbeat_missed`).
        reason: String,
    },
    /// A stream was opened.
    StreamOpened {
        /// The opaque stream id.
        stream_id: String,
        /// The source circuit.
        source_circuit: String,
        /// The opaque route lease.
        route: String,
    },
    /// A stream was denied (ACL / anti-spoofing).
    StreamDenied {
        /// The opaque stream id.
        stream_id: String,
        /// The source circuit.
        source_circuit: String,
        /// Optional source IP. Only agent-side edge audits carry it; hub
        /// stream audits never couple a circuit to a network address.
        #[serde(rename = "source", default, skip_serializing_if = "Option::is_none")]
        source_ip: Option<String>,
        /// The denial reason.
        reason: String,
    },
    /// A stream was closed (normal completion or abnormal disconnect).
    StreamClosed {
        /// The opaque stream id.
        stream_id: String,
        /// The source circuit.
        source_circuit: String,
    },
    /// Connection denied (per-client or global limit exceeded).
    ConnLimitExceeded {
        /// The peer IP.
        peer_ip: String,
        /// The limit category that fired: `per_ip` or `total`.
        scope: String,
    },
    /// Dynamic rule added (control API).
    RuleAdded {
        /// The rule category (ingress / egress).
        rule_kind: String,
        /// The rule name.
        name: String,
    },
    /// Dynamic rule removed.
    RuleRemoved {
        /// The rule category (ingress / egress).
        rule_kind: String,
        /// The rule name.
        name: String,
    },
    /// Config hot-reload succeeded.
    ConfigReloaded,
    /// Config hot-reload failed.
    ConfigReloadFailed {
        /// The error description.
        error: String,
    },
    /// A signed policy update was published through the control plane
    /// (accepted + persisted; the reload watcher applies it).
    PolicyPublished {
        /// The policy generation that was published.
        generation: u64,
        /// The workspace whose slice was published; empty for the
        /// realm-wide document. Additive: records written before format
        /// epoch 4 carry no key and read as the realm-wide document.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        workspace: String,
    },
    /// A signed policy update was rejected at publication (bad signature /
    /// rollback / malformed).
    PolicyPublishDenied {
        /// The rejection category.
        reason: String,
    },
    /// A CRL update was pushed through the control plane and applied (the
    /// verification plane hot-swapped onto it; revoked online legs evicted
    /// as named by `evicted`).
    CrlPublished {
        /// The applied issuers' CRL counters (`stem → crl_number`).
        applied: std::collections::BTreeMap<String, u64>,
        /// Qualified ids of live agent sessions evicted for holding a
        /// credential the pushed CRLs revoke.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evicted: Vec<String>,
    },
    /// A CRL push was rejected at publication (malformed PEM, rollback
    /// below the counter floor, wrong principal class, unwritable stem).
    CrlPublishDenied {
        /// The rejection category.
        reason: String,
    },
    /// An agent pulled the current signed policy bytes.
    PolicyPulled {
        /// The policy generation served.
        generation: u64,
        /// The pulling agent's qualified id.
        agent: String,
    },
    /// An agent's connection certificate crossed a credential-expiry
    /// phase boundary (`healthy` → `warn` → `critical`, or back to
    /// `healthy` after a rotation). State-transition accounting: one event
    /// per crossing, never per observation tick.
    CredentialExpiry {
        /// The agent whose leaf crossed a phase boundary (qualified id).
        agent: String,
        /// The phase now in effect: `warn` (<20% of the leaf lifetime
        /// remains), `critical` (<10%, or expired), or `healthy` (back —
        /// the hub-side evidence that a rotation landed).
        phase: String,
        /// Remaining seconds of the leaf (negative once expired).
        remaining_secs: i64,
        /// The leaf's `notAfter` (unix seconds).
        not_after_unix: i64,
    },
    /// A node's self-service stream proposal entered the hub's queue
    /// (kube-CSR shape: nodes may only propose; minting stays with the
    /// issuer). The proposal face's lifecycle is four events — submitted,
    /// approved, rejected, expired — each once per proposal.
    ProposalSubmitted {
        /// The proposal's id (stable across its lifetime).
        id: String,
        /// The requesting agent's qualified id (derived from its mTLS
        /// chain, never from the request body).
        requester: String,
        /// The stream's target agent (plain agent id).
        target_agent: String,
        /// The remote address the stream asks the target to dial.
        remote_addr: String,
    },
    /// A stream proposal was refused at the door (validator funnel, queue
    /// caps, or a no-policy-face hub) — never entered the queue.
    ProposalSubmitDenied {
        /// The requesting agent's qualified id.
        requester: String,
        /// The readable refusal reason (the same text the requester's GUI
        /// shows).
        reason: String,
    },
    /// An operator approved a stream proposal — the manifest update and
    /// generation mint happen on the issuer machine; this records the
    /// decision landing back at the hub (carrying the minted generation).
    ProposalApproved {
        id: String,
        /// The policy generation the approval minted.
        generation: u64,
    },
    /// An operator rejected a stream proposal (with a reason the
    /// requester's GUI shows as the receipt).
    ProposalRejected {
        id: String,
        /// The operator's reason.
        reason: String,
    },
    /// A pending proposal aged past its TTL and was dropped.
    ProposalExpired {
        id: String,
        /// The requesting agent's qualified id.
        requester: String,
    },
    /// The persisted proposal queue could not be loaded at hub start
    /// (unreadable or not valid JSON). The corrupt file is quarantined
    /// beside the queue and the face restarts empty — the loss is explicit
    /// (this event, one per start), never a silently missing proposals
    /// face; requesters resubmit.
    ProposalQueueQuarantined {
        /// The queue file that failed to load.
        path: String,
        /// The quarantine name the corrupt file was moved to. `None` when
        /// the move itself failed — then the face stays down until an
        /// operator intervenes (persisting over the corrupt file would
        /// destroy the evidence).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quarantined_as: Option<String>,
        /// Why the load failed.
        error: String,
    },
    /// An operator paused one stream (planned unavailability: the node
    /// stops the listener and releases the port; the hub exempts the
    /// stream from unexpected-death signals). Recorded when the op is
    /// queued for the agent, not when the agent applies it (the agent's
    /// own audit line covers application).
    StreamPauseQueued {
        /// The agent whose stream is paused (qualified id).
        agent: String,
        /// The stream (ingress rule) name.
        stream: String,
    },
    /// An operator resumed one paused stream (the only unpause).
    StreamResumeQueued {
        /// The agent whose stream is resumed (qualified id).
        agent: String,
        /// The stream (ingress rule) name.
        stream: String,
    },
    /// An operator declared node-level maintenance (expected-type planned
    /// unavailability: the whole leg's absence is not an accident — no
    /// eviction accounting, probe windows exempt; auto-clears when the
    /// node rejoins).
    MaintenanceDeclared {
        /// The agent (qualified id) declared under maintenance.
        agent: String,
    },
    /// A maintenance declaration was lifted — by the operator
    /// (`maintenance off`) or automatically by the node rejoining (the
    /// expected condition came true; zero-operation recovery).
    MaintenanceLifted {
        /// The agent (qualified id) leaving maintenance.
        agent: String,
        /// How it was lifted: `operator` or `node_rejoined`.
        via: String,
    },
    /// An agent's registry removal landed under a maintenance declaration:
    /// the session teardown still happened (the offline fact stands), but
    /// the eviction accounting was exempted (no `evicted_total`, no
    /// eviction metric — the voided-eviction discipline applied to planned
    /// unavailability).
    MaintenanceDeparture {
        /// The agent (qualified id) whose session ended under maintenance.
        agent: String,
        /// The removal reason the funnel saw (poll grace, connection
        /// closed, heartbeat, send timeout).
        reason: String,
    },
    /// An agent's connection ended because the HUB itself was shutting
    /// down (the graceful-drain window closes the QUIC endpoint under the
    /// connected agents): planned unavailability from the hub's side —
    /// the agent did nothing wrong. Session teardown still happened (the
    /// offline fact stands), but the eviction accounting was exempted
    /// (INFO line, no `evicted_total`, no eviction metric; a credential
    /// revocation is never exempted and keeps `AgentEvicted`).
    ShutdownDeparture {
        /// The agent (qualified id) whose session ended on hub shutdown.
        agent: String,
        /// The removal reason the funnel saw (`quic_connection_closed`
        /// from the endpoint close, or a drain-window timeout shape).
        reason: String,
    },
}

/// One audit record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Stable identifier for this audit source.
    pub source_id: String,
    /// Per-source monotonic sequence.
    pub sequence: u64,
    /// ISO 8601 UTC timestamp.
    pub ts: String,
    /// The event kind and details.
    #[serde(flatten)]
    pub kind: AuditKind,
    /// The initiating identity (authenticated agent_id); may be empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The peer TCP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Hex-encoded SHA-256 of the previous record.
    pub previous_hash: String,
    /// Hex-encoded SHA-256(prev_hash || canonical event bytes).
    pub record_hash: String,
}

#[derive(Debug, Default)]
struct AuditChainState {
    sequence: u64,
    previous_hash: [u8; 32],
}

/// Background audit sink. Clone-friendly (Arc inside).
///
/// Clones share one writer task, one hash chain, and one source identity —
/// a second handle on a ledger is a `clone`, never a second
/// [`AuditSink::spawn`] (see the single-writer invariant on the module
/// docs).
#[derive(Clone)]
pub struct AuditSink {
    tx: Option<Arc<mpsc::Sender<AuditMsg>>>,
    source_id: String,
    chain: Arc<Mutex<AuditChainState>>,
    /// The ledger-path claim (absent on disabled sinks). Held through an
    /// `Arc` so it lives exactly as long as the last sink handle — the
    /// path is reusable the moment its final handle drops.
    _claim: Option<Arc<ClaimGuard>>,
    /// The sidecar lock file's fd — the cross-process single-writer claim
    /// (see `sidecar_lock_path`), under an `Arc` so sink clones share one
    /// fd: it closes with the LAST handle, releasing the lock at exactly
    /// the claim's end of life. Held, never read.
    _sidecar_lock: Option<Arc<std::fs::File>>,
}

/// Live ledger-path claims: the process-wide "one path, one writer"
/// registry. Values record the first spawn site so a violation can name
/// both writers.
static CLAIMED_LEDGER_PATHS: OnceLock<
    Mutex<HashMap<PathBuf, &'static std::panic::Location<'static>>>,
> = OnceLock::new();

/// Releases the ledger-path claim when the last sink handle drops.
struct ClaimGuard {
    key: PathBuf,
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        if let Some(registry) = CLAIMED_LEDGER_PATHS.get() {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.key);
        }
    }
}

/// The cross-process single-writer claim rides a sidecar lock file beside
/// the active ledger — never the ledger itself: a whole-file exclusive
/// lock is advisory on unix but ENFORCED against readers on Windows
/// (`LockFileEx`), so locking the ledger would make the active file
/// unreadable to every other handle (doctor, verify, the GUI) for the
/// writer's whole lifetime. The sidecar is opened read+append — a bare
/// append handle maps to `FILE_APPEND_DATA` without `GENERIC_READ` on
/// Windows, which the lock call refuses with "Access is denied" — and
/// matches no pattern `discover_audit_files` scans for.
fn sidecar_lock_path(active: &Path) -> PathBuf {
    let mut suffixed = active.as_os_str().to_os_string();
    suffixed.push(".lock");
    PathBuf::from(suffixed)
}

/// The sidecar-claim failure line, typed by errno. A blanket "held by
/// another writer" here once misread an EACCES — a root-owned ledger after
/// `sudo node install` — as a second writer, sending the operator looking
/// for a process that did not exist
/// `WouldBlock` is the only kind that means another writer holds the lock.
fn sidecar_claim_failure(sidecar: &Path, e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!(
            "{} is not writable by this process ({e}) — the ledger or its \
             directory belongs to another user; check the install tree's \
             ownership",
            sidecar.display()
        ),
        std::io::ErrorKind::WouldBlock => format!(
            "{} is held by another writer ({e}) — a second process on the \
             same ledger",
            sidecar.display()
        ),
        _ => format!("{} cannot be claimed ({e})", sidecar.display()),
    }
}

/// Anchors a ledger path so textually different spellings of one file
/// collide in the claim registry. The file may not exist yet (first
/// writer); anchor on the canonical parent then.
fn normalize_ledger_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    match (
        path.parent().and_then(|p| std::fs::canonicalize(p).ok()),
        path.file_name(),
    ) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

/// Claims `path` in the process-wide registry, failing loudly on a live
/// duplicate spawn.
// The workspace denies panics in production code; this is a deliberate
// exception (the same standing as fault.rs): a duplicate writer is a
// startup wiring bug whose runtime failure mode is silent ledger
// corruption — two interleaved chains, no replay — so the process must
// abort before it serves anything, with both spawn sites named.
#[allow(clippy::panic)]
fn claim_ledger_path(
    path: &Path,
    called_at: &'static std::panic::Location<'static>,
) -> Arc<ClaimGuard> {
    let key = normalize_ledger_path(path);
    let registry = CLAIMED_LEDGER_PATHS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut registry = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(first) = registry.get(&key) {
        panic!(
            "duplicate audit sink for {} (already spawned at {first}, again at {called_at}); \
             clone the existing AuditSink instead — two writers interleave chains and the \
             ledger stops replaying",
            key.display()
        );
    }
    registry.insert(key.clone(), called_at);
    Arc::new(ClaimGuard { key })
}

/// Writer channel message: an audit event, or a flush receipt request (FIFO guarantees events before the receipt are on disk).
enum AuditMsg {
    Event(Box<AuditEvent>),
    Flush(tokio::sync::oneshot::Sender<()>),
}

impl AuditSink {
    /// Constructs a disabled sink (no-op). Corresponds to `[audit] enabled = false`.
    pub fn disabled() -> Self {
        // disabled() cannot generate a process-specific source ID in const fn;
        // it never emits, so fixed values are safe.
        Self {
            tx: None,
            source_id: String::new(),
            chain: Arc::new(Mutex::new(AuditChainState::default())),
            _claim: None,
            _sidecar_lock: None,
        }
    }

    /// Whether this sink writes: `false` on every disabled construction —
    /// `[audit] enabled = false`, a missing path, or a failed ledger claim
    /// (ownership, a second writer). The status faces surface this so an
    /// acceptance verdict cannot stay green beside a dead audit chain
    /// (the 2026-11-29 lesson: `upgrade-check` said ✔ while the hub's
    /// audit was disabled).
    pub const fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    /// Spawns the audit writer background task and returns a sink for delivering events.
    ///
    /// - Creates the file if absent; appends if present.
    /// - The writer task runs independently; file write failures only warn
    ///   and do not abort.
    ///
    /// One path, one writer: a path claimed by a still-live sink cannot be
    /// spawned again — clone this sink instead. Violations panic (see the
    /// module's single-writer invariant).
    ///
    /// # Panics
    ///
    /// When `config.enabled` and a path is set, must be called from within a
    /// Tokio runtime context (it spawns the writer task); it panics
    /// otherwise. Also panics on a duplicate live spawn for the same path.
    #[track_caller]
    pub fn spawn(config: &AuditConfig) -> Self {
        if !config.enabled {
            return Self::disabled();
        }
        let Some(path) = config.path.clone() else {
            warn!("[audit] enabled = true but path is missing, audit disabled");
            return Self::disabled();
        };

        let claim = claim_ledger_path(Path::new(&path), std::panic::Location::caller());

        // The cross-process half of the claim: the sidecar lock file
        // (see `sidecar_lock_path`). A second PROCESS on the same ledger —
        // two service units sharing a pack dir, an ops misconfiguration —
        // fails here, logs at ERROR, and runs disabled: a corrupted
        // ledger is worse than a missing one. The fd rides the sink (it
        // closes with the last handle, releasing the lock); a failure
        // here returns with `claim` dropping, so the registry entry the
        // claim inserted is released again — no leak.
        let active = Path::new(&path);
        let sidecar = sidecar_lock_path(active);
        let sidecar_lock = match std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&sidecar)
            .and_then(|f| f.try_lock_exclusive().map(|()| f))
        {
            Ok(f) => Some(Arc::new(f)),
            Err(e) => {
                error!(
                    "[audit] {}; refusing to interleave chains — audit disabled \
                     for this process",
                    sidecar_claim_failure(&sidecar, &e)
                );
                return Self::disabled();
            }
        };

        let (tx, mut rx) = mpsc::channel::<AuditMsg>(256);
        let tx = Arc::new(tx);
        let source_id = source_id();
        let rotation = config.rotation.clone();
        let path = PathBuf::from(path);

        tokio::spawn(async move {
            writer_task(&path, &rotation, &mut rx).await;
        });

        Self {
            tx: Some(tx),
            source_id,
            chain: Arc::new(Mutex::new(AuditChainState::default())),
            _claim: Some(claim),
            _sidecar_lock: sidecar_lock,
        }
    }

    /// Delivers an event (best-effort: dropped with a log line if the channel is full).
    pub fn record(&self, kind: AuditKind, actor: Option<String>, peer: Option<String>) {
        let Some(tx) = &self.tx else { return };
        let mut state = self
            .chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rollback = (state.sequence, state.previous_hash);
        let event = seal_event(
            &mut state,
            &self.source_id,
            now_iso8601(),
            kind,
            actor,
            peer,
        );
        if let Err(mpsc::error::TrySendError::Full(_)) =
            tx.try_send(AuditMsg::Event(Box::new(event)))
        {
            // The record never crossed the channel, so restore the sequence and
            // chain head rather than publishing an unobservable gap.
            state.sequence = rollback.0;
            state.previous_hash = rollback.1;
            metrics::counter!("interflow_hub_audit_dropped").increment(1);
        }
        // Dropping when the writer has exited (Closed) is expected behavior
    }

    /// Waits until all previously delivered events are on disk (shutdown drain).
    ///
    /// Channel FIFO: when the writer reaches the Flush message, all earlier
    /// events have been written; confirmed via the oneshot receipt. Returns
    /// immediately if the writer has exited.
    pub async fn flush(&self) {
        let Some(tx) = &self.tx else { return };
        let (otx, orx) = tokio::sync::oneshot::channel();
        if tx.send(AuditMsg::Flush(otx)).await.is_ok() {
            let _ = orx.await;
        }
    }
}

fn seal_event(
    state: &mut AuditChainState,
    source_id: &str,
    ts: String,
    kind: AuditKind,
    actor: Option<String>,
    peer: Option<String>,
) -> AuditEvent {
    state.sequence = state.sequence.saturating_add(1);
    let mut event = AuditEvent {
        source_id: source_id.to_owned(),
        sequence: state.sequence,
        ts,
        kind,
        actor,
        peer,
        previous_hash: hex::encode(state.previous_hash),
        record_hash: String::new(),
    };
    let canonical = serde_json::to_vec(&event).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(state.previous_hash);
    hasher.update(canonical);
    let hash: [u8; 32] = hasher.finalize().into();
    event.record_hash = hex::encode(hash);
    state.previous_hash = hash;
    event
}

fn source_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hex::encode(hasher.finalize())
}

/// fsync cadence: sync at most this many records (or this long) behind.
/// A crash costs at most the tail of the current window — never the whole
/// file — at a cost the (post-dedup) audit event rate cannot feel.
const SYNC_EVERY_RECORDS: usize = 128;
const SYNC_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// The writer's mutable file state (everything rotation touches).
struct WriterFile {
    file: tokio::fs::File,
    /// Bytes written into the current active file (rotation threshold).
    written: u64,
    /// Sequence of the first record written into the current active file
    /// (segment naming); 0 while the file is still empty.
    first_sequence: u64,
    /// Records and time since the last `sync_all`.
    since_sync: usize,
    last_sync: std::time::Instant,
}

/// A sealed segment awaiting compression (kept by stem so pruning can
/// exclude segments still being compressed).
struct PendingCompress {
    stem: String,
    handle: tokio::task::JoinHandle<()>,
}

async fn writer_task(path: &Path, rotation: &AuditRotation, rx: &mut mpsc::Receiver<AuditMsg>) {
    // Startup pre-rotation: a non-empty active file is a previous
    // process's chain (the chain state is per-process). Seal it before
    // writing so one active file carries exactly one chain — otherwise
    // the restarted source's sequence-1 records interleave with the old
    // tail and neither chain replays.
    let mut compressing: Vec<PendingCompress> = Vec::new();
    if tokio::fs::metadata(path).await.is_ok_and(|m| m.len() > 0)
        && let Err(e) = seal_startup(path, rotation, &mut compressing).await
    {
        // Sealing is best-effort: failing to archive must not disable
        // auditing. The old chain's tail stays in place (appending a new
        // chain after it degrades replay of that one file only).
        warn!("failed to seal existing audit file {}: {e}", path.display());
    }
    let Some(mut out) = open_active(path).await else {
        // Disabled writer (lock refused / open failed): keep answering
        // flush receipts so a concurrent drain — e.g. shutdown's
        // `flush().await` — returns instead of wedging on a writer that
        // will never write. Events are discarded, matching the
        // writer-exited behavior of `try_send` on a closed channel.
        while let Some(msg) = rx.recv().await {
            if let AuditMsg::Flush(otx) = msg {
                let _ = otx.send(());
            }
        }
        return;
    };
    while let Some(msg) = rx.recv().await {
        let (sequence, json) = match msg {
            AuditMsg::Flush(otx) => {
                // Drain point: everything before this message is written
                // and line-flushed already; take the receipt only after a
                // real fsync, so "flushed" means durable, not just handed
                // to the OS.
                let _ = out.file.sync_all().await;
                out.since_sync = 0;
                out.last_sync = std::time::Instant::now();
                let _ = otx.send(());
                continue;
            }
            AuditMsg::Event(event) => {
                let sequence = event.sequence;
                match serde_json::to_string(&event) {
                    Ok(json) => (sequence, json),
                    Err(e) => {
                        warn!("audit serialization failed: {e}");
                        continue;
                    }
                }
            }
        };
        if out.first_sequence == 0 {
            // First record of this active file — it names the future
            // segment.
            out.first_sequence = sequence;
        }
        if let Err(e) = out.file.write_all(json.as_bytes()).await {
            warn!("audit write failed: {e}");
            continue;
        }
        if let Err(e) = out.file.write_all(b"\n").await {
            warn!("audit newline write failed: {e}");
            continue;
        }
        // line-buffered: flush once per line. Could switch to periodic flush
        // for batch-heavy workloads.
        let _ = out.file.flush().await;
        out.written += json.len() as u64 + 1;
        out.since_sync += 1;
        if out.since_sync >= SYNC_EVERY_RECORDS || out.last_sync.elapsed() >= SYNC_EVERY {
            let _ = out.file.sync_all().await;
            out.since_sync = 0;
            out.last_sync = std::time::Instant::now();
        }
        if rotation.max_bytes > 0 && out.written >= rotation.max_bytes {
            // Seal: durable-close the active file, rename it to its
            // segment name, open a fresh active file — in that order (the
            // fresh open must come after the rename, or its handle would
            // point at the renamed-away inode). A crash between the rename
            // and the reopen costs nothing: the sealed segment is already
            // durable and the next start re-creates the active file.
            let sealed_first = out.first_sequence;
            let WriterFile { file: old, .. } = out;
            let _ = old.sync_all().await;
            drop(old); // rename with an open handle fails on Windows
            let dir = path.parent().unwrap_or_else(|| Path::new("."));
            let name = unique_segment_name(dir, SystemTime::now(), sealed_first).await;
            if let Err(e) = tokio::fs::rename(path, path.with_file_name(&name)).await {
                warn!("failed to seal audit segment {name}: {e}");
                // The old file stays under the active name; the reopened
                // file below is the same file (append continues).
            }
            out = match open_active(path).await {
                Some(w) => w,
                None => return,
            };
            prune_and_compress(path, rotation, &mut compressing).await;
        }
    }
    let _ = out.file.sync_all().await;
}

/// Opens (creates) the active audit file. The cross-process
/// single-writer claim lives in the sidecar lock taken at spawn
/// (see `sidecar_lock_path`), NOT on this file: a whole-file exclusive
/// lock is enforced against readers on Windows, and the active ledger
/// must stay readable (doctor, verify, the GUI) while the writer lives.
/// `None` (with a warn) when the filesystem refuses the open — audit
/// then runs disabled.
async fn open_active(path: &Path) -> Option<WriterFile> {
    let file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
    {
        Ok(file) => file,
        Err(e) => {
            warn!(
                "failed to open audit file {}: {e}; audit disabled",
                path.display()
            );
            return None;
        }
    };
    Some(WriterFile {
        file,
        written: 0,
        first_sequence: 0,
        since_sync: 0,
        last_sync: std::time::Instant::now(),
    })
}

/// Seals the active file found at startup: read its first line (to name
/// the segment after the sequence it starts at), rename it away.
async fn seal_startup(
    path: &Path,
    rotation: &AuditRotation,
    compressing: &mut Vec<PendingCompress>,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut file = OpenOptions::new().read(true).open(path).await?;
    let mut buf = vec![0u8; 4096];
    // One line is enough to name the segment.
    let n = file.read(&mut buf).await?;
    let head = String::from_utf8_lossy(&buf[..n]);
    drop(file); // rename with an open handle fails on Windows
    let first_sequence = head
        .lines()
        .next()
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .and_then(|v| v.get("sequence").and_then(serde_json::Value::as_u64))
        .unwrap_or(1);
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = unique_segment_name(dir, SystemTime::now(), first_sequence).await;
    tokio::fs::rename(path, path.with_file_name(&name)).await?;
    prune_and_compress(path, rotation, compressing).await;
    Ok(())
}

/// Retention/pruning pass + background compression of the newest bare
/// segment. Runs on the writer's serial path, so segment state needs no
/// further locking; only the gzip itself is offloaded (blocking pool).
async fn prune_and_compress(
    path: &Path,
    rotation: &AuditRotation,
    compressing: &mut Vec<PendingCompress>,
) {
    // Reap finished compression tasks (their segments are now .gz and
    // fully prunable).
    compressing.retain(|p| !p.handle.is_finished());
    let inflight: Vec<String> = compressing.iter().map(|p| p.stem.clone()).collect();

    let Some(dir) = path.parent() else { return };
    let mut segments = match list_segments(dir).await {
        Ok(s) => s,
        Err(e) => {
            warn!("audit segment listing failed: {e}");
            return;
        }
    };
    // Newest-first by stem (stems sort by timestamp+sequence).
    segments.sort();
    segments.reverse();

    for (i, stem) in segments.iter().enumerate() {
        let beyond_keep = rotation.keep > 0 && i >= rotation.keep;
        let expired =
            rotation.retention_days > 0 && segment_age_expired(stem, rotation.retention_days);
        if !beyond_keep && !expired {
            continue;
        }
        // A segment still being compressed is not prunable this round —
        // deleting the source of an in-flight gzip would corrupt the
        // archive. The next rotation re-evaluates it.
        if inflight.contains(stem) {
            continue;
        }
        for ext in [".jsonl", ".jsonl.gz"] {
            let p = dir.join(format!("{stem}{ext}"));
            if tokio::fs::remove_file(&p).await.is_ok() {
                tracing::debug!("audit segment pruned: {}", p.display());
            }
        }
    }

    if !rotation.compress {
        return;
    }
    // Compress the newest still-bare segment (older ones were compressed
    // when they were the newest; a failed or still-running one is picked
    // up again next round via the inflight guard).
    let mut target: Option<(String, std::path::PathBuf)> = None;
    for stem in &segments {
        if inflight.contains(stem) {
            continue;
        }
        let bare = dir.join(format!("{stem}.jsonl"));
        if tokio::fs::metadata(&bare).await.is_ok() {
            target = Some((stem.clone(), bare));
            break;
        }
    }
    let Some((stem, bare)) = target else {
        return;
    };
    let gz = dir.join(format!("{stem}.jsonl.gz"));
    let handle = tokio::task::spawn_blocking(move || {
        if let Err(e) = gzip_file(&bare, &gz) {
            warn!("audit segment compression failed (kept uncompressed): {e}");
            return;
        }
        if let Err(e) = std::fs::remove_file(&bare) {
            warn!("audit segment compression cleanup failed: {e}");
        }
    });
    compressing.push(PendingCompress { stem, handle });
}

/// gzip one file into another (std fs; runs on the blocking pool).
fn gzip_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::{Read, Write};
    let mut input = std::fs::File::open(src)?;
    let output = std::fs::File::create(dst)?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        encoder.write_all(&buf[..n])?;
    }
    let output = encoder.finish()?;
    output.sync_all()
}

/// Segment stems (`audit-<ts>-<seq>`, no extension) present in `dir`,
/// the active file excluded.
async fn list_segments(dir: &Path) -> std::io::Result<Vec<String>> {
    use std::collections::BTreeSet;
    let mut dir = tokio::fs::read_dir(dir).await?;
    let mut stems = BTreeSet::new();
    while let Some(entry) = dir.next_entry().await? {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        for ext in [".jsonl", ".jsonl.gz"] {
            if let Some(stem) = name.strip_suffix(ext)
                && stem.starts_with("audit-")
            {
                stems.insert(stem.to_owned());
            }
        }
    }
    Ok(stems.into_iter().collect())
}

/// `true` when the segment's embedded timestamp is older than
/// `retention_days` (the name's timestamp is the authoritative seal time).
fn segment_age_expired(stem: &str, retention_days: u64) -> bool {
    let Some(ts) = stem.split('-').nth(1) else {
        return false;
    };
    let parse = |s: &str| {
        time::PrimitiveDateTime::parse(
            s,
            &time::macros::format_description!("[year][month][day]T[hour][minute][second]Z"),
        )
        .ok()
        .map(time::PrimitiveDateTime::assume_utc)
    };
    match parse(ts) {
        Some(then) => {
            time::OffsetDateTime::now_utc() - then
                > time::Duration::days(retention_days.cast_signed())
        }
        None => false,
    }
}

/// `audit-<compact UTC>-<zero-padded sequence>.jsonl` — sorts by
/// timestamp, then by first sequence within the same second.
fn segment_name(when: SystemTime, first_sequence: u64) -> String {
    let t = time::OffsetDateTime::from(when).to_offset(time::UtcOffset::UTC);
    const FORMAT: &[time::format_description::FormatItem<'static>] =
        time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    let ts = t
        .format(FORMAT)
        .expect("ISO-8601 formatting of a UTC timestamp cannot fail");
    format!("audit-{ts}-{first_sequence:016}.jsonl")
}

/// [`segment_name`], collision-aware: every process's chain starts at
/// sequence 1, so two lifetimes sealing within the same second compute
/// the SAME name and the second rename would bury the first's segment —
/// one process lifetime's records, silently gone (the shape the
/// cross-install replay test walked into on its first run). A collision
/// appends `r2`, `r3`, … to the stem: retention still reads the
/// timestamp (its parser takes the second dash-separated token) and the
/// sort keeps the original before its retries.
async fn unique_segment_name(dir: &Path, when: SystemTime, first_sequence: u64) -> String {
    let base = segment_name(when, first_sequence);
    let stem = base.strip_suffix(".jsonl").unwrap_or(&base).to_owned();
    let mut candidate = stem.clone();
    let mut retry = 1u32;
    loop {
        let bare_path = dir.join(format!("{candidate}.jsonl"));
        let gz_path = dir.join(format!("{candidate}.jsonl.gz"));
        if tokio::fs::metadata(&bare_path).await.is_err()
            && tokio::fs::metadata(&gz_path).await.is_err()
        {
            return format!("{candidate}.jsonl");
        }
        retry += 1;
        candidate = format!("{stem}r{retry}");
    }
}

fn now_iso8601() -> String {
    // Format convention: 2026-07-10T08:46:12Z — whole seconds, always UTC.
    // The sealed `ts` field of audit records is locked to this shape by tests.
    format_iso8601(time::OffsetDateTime::now_utc())
}

// ---------------------------------------------------------------------------
// Ledger verification (replay) — `interflow-cli audit verify`
// ---------------------------------------------------------------------------

/// What a successful verification of a ledger (or ledger excerpt) found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyReport {
    /// Records examined.
    pub records: usize,
    /// Files (segments + active) examined.
    pub segments: usize,
    /// Distinct chains (per-process ledgers; one per writer lifetime).
    pub chains: usize,
    /// Whether the FIRST record of the input was not a chain start
    /// (sequence 1, zero previous hash) — normal when retention already
    /// pruned the oldest segments of a long-running chain.
    pub truncated_start: bool,
}

/// Where and why a chain broke.
#[derive(Debug, Clone)]
pub struct AuditVerifyError {
    /// The file containing the offending record.
    pub file: PathBuf,
    /// 1-based line number within that file.
    pub line: usize,
    /// Human-readable break description.
    pub reason: String,
}

impl std::fmt::Display for AuditVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.file.display(), self.line, self.reason)
    }
}

impl std::error::Error for AuditVerifyError {}

/// The all-zero previous hash — the first record of every chain.
const ZERO_HASH_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Verifies a sequence of audit files (segments in chain order, the
/// active file last — [`discover_audit_files`] produces exactly that).
///
/// Every record's `record_hash` is recomputed, sequences advance by one
/// within a chain, `previous_hash` links each record to its predecessor,
/// and a source change is only accepted as a fresh chain (sequence 1,
/// zero previous hash).
/// One parsed audit record for read paths (the biography face): the
/// envelope minus chain material — verification stays `verify`'s job.
#[derive(Debug, Clone)]
pub struct AuditRecord {
    /// ISO 8601 UTC timestamp (the ordering key).
    pub ts: String,
    /// Per-source monotonic sequence.
    pub sequence: u64,
    /// The initiating identity, when recorded.
    pub actor: Option<String>,
    /// The event kind and details.
    pub kind: AuditKind,
}

/// Reads and parses every record from `paths`, in file/line order.
///
/// `paths` are the current + rotated audit files, plain or gz. Malformed
/// lines are skipped — a READ face degrades per record, never fails
/// wholesale; chain integrity is [`verify_audit_files`]'s contract, not
/// this one's.
pub fn read_audit_records(paths: &[PathBuf]) -> Vec<AuditRecord> {
    use std::io::BufRead as _;
    let mut records = Vec::new();
    for path in paths {
        let is_gz = path.extension().is_some_and(|e| e == "gz");
        let Ok(file) = std::fs::File::open(path) else {
            continue;
        };
        let reader: Box<dyn std::io::BufRead> = if is_gz {
            Box::new(std::io::BufReader::new(flate2::read::GzDecoder::new(file)))
        } else {
            Box::new(std::io::BufReader::new(file))
        };
        for line in reader.lines().map_while(Result::ok) {
            if let Ok(event) = serde_json::from_str::<AuditEvent>(&line) {
                records.push(AuditRecord {
                    ts: event.ts,
                    sequence: event.sequence,
                    actor: event.actor,
                    kind: event.kind,
                });
            }
        }
    }
    records
}

/// The audit files under `dir` (`audit.jsonl` plus rotations), ordered
/// oldest-first with the live file last (rotation names embed UTC
/// timestamps; the live file sorts last by construction).
// Rotation names are minted by `segment_name` in this module, lowercase by
// construction — matching them case-sensitively is the contract.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
pub fn audit_file_paths(dir: &std::path::Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(String, std::path::PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let live = name == "audit.jsonl";
            let rotated = name.starts_with("audit-")
                && (name.ends_with(".jsonl") || name.ends_with(".jsonl.gz"));
            (live || rotated).then(|| {
                let key = if live {
                    format!("~{name}")
                } else {
                    name.clone()
                };
                (key, entry.path())
            })
        })
        .collect();
    files.sort();
    files.into_iter().map(|(_, path)| path).collect()
}

/// Whether one record belongs to the named agent.
///
/// The kinds that carry a qualified-id field match it directly; the
/// circuit-keyed kinds (registered/evicted/streams) match the agent's
/// CURRENT circuit when the caller resolved one — a re-registered agent's
/// own events stay linked to it through the present circuit.
pub fn record_mentions_agent(kind: &AuditKind, agent: &str, current_circuit: Option<&str>) -> bool {
    let circuit_match =
        |circuit: &String| current_circuit.is_some_and(|current| circuit == current);
    match kind {
        AuditKind::AgentRegistered {
            circuit,
            agent: named,
            ..
        }
        | AuditKind::AgentEvicted {
            circuit,
            agent: named,
            ..
        } => named == agent || circuit_match(circuit),
        AuditKind::StreamOpened { source_circuit, .. }
        | AuditKind::StreamClosed { source_circuit, .. }
        | AuditKind::StreamDenied { source_circuit, .. } => circuit_match(source_circuit),
        AuditKind::PolicyPulled { agent: a, .. }
        | AuditKind::CredentialExpiry { agent: a, .. }
        | AuditKind::StreamPauseQueued { agent: a, .. }
        | AuditKind::StreamResumeQueued { agent: a, .. }
        | AuditKind::MaintenanceDeclared { agent: a }
        | AuditKind::MaintenanceLifted { agent: a, .. }
        | AuditKind::MaintenanceDeparture { agent: a, .. } => a == agent,
        AuditKind::ProposalSubmitted { requester, .. }
        | AuditKind::ProposalSubmitDenied { requester, .. }
        | AuditKind::ProposalExpired { requester, .. } => requester == agent,
        _ => false,
    }
}

pub fn verify_audit_files(paths: &[PathBuf]) -> Result<AuditVerifyReport, AuditVerifyError> {
    use std::io::BufRead as _;
    let mut report = AuditVerifyReport {
        records: 0,
        segments: 0,
        chains: 0,
        truncated_start: false,
    };
    // The (chain head) the previous record established.
    let mut prev: Option<(String, u64, String)> = None;
    for path in paths {
        let is_gz = path.extension().is_some_and(|e| e == "gz");
        let reader: Box<dyn std::io::BufRead> = if is_gz {
            let file = std::fs::File::open(path).map_err(|e| AuditVerifyError {
                file: path.clone(),
                line: 0,
                reason: format!("cannot open: {e}"),
            })?;
            Box::new(std::io::BufReader::new(flate2::read::GzDecoder::new(file)))
        } else {
            let file = std::fs::File::open(path).map_err(|e| AuditVerifyError {
                file: path.clone(),
                line: 0,
                reason: format!("cannot open: {e}"),
            })?;
            Box::new(std::io::BufReader::new(file))
        };
        report.segments += 1;
        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| AuditVerifyError {
                file: path.clone(),
                line: idx + 1,
                reason: format!("read error: {e}"),
            })?;
            if line.trim().is_empty() {
                continue;
            }
            let lineno = idx + 1;
            let mut event: AuditEvent =
                serde_json::from_str(&line).map_err(|e| AuditVerifyError {
                    file: path.clone(),
                    line: lineno,
                    reason: format!("record is not valid audit JSON: {e}"),
                })?;
            // Recompute the record hash exactly the way it was sealed:
            // SHA-256(previous-hash bytes || canonical JSON with an empty
            // record_hash). serde's struct field order is declaration
            // order, so the canonical bytes are reproducible.
            let claimed = std::mem::take(&mut event.record_hash);
            let previous_bytes = hex::decode(&event.previous_hash).unwrap_or_default();
            event.record_hash = String::new();
            let canonical = serde_json::to_vec(&event).unwrap_or_default();
            let mut hasher = Sha256::new();
            hasher.update(&previous_bytes);
            hasher.update(&canonical);
            let digest: [u8; 32] = hasher.finalize().into();
            let recomputed = hex::encode(digest);
            if recomputed != claimed {
                return Err(AuditVerifyError {
                    file: path.clone(),
                    line: lineno,
                    reason: format!(
                        "record_hash mismatch: record claims {claimed}, recomputed {recomputed}"
                    ),
                });
            }
            match &prev {
                None => {
                    report.chains += 1;
                    report.truncated_start =
                        !(event.sequence == 1 && event.previous_hash == ZERO_HASH_HEX);
                }
                Some((source, sequence, record_hash)) => {
                    if event.source_id == *source {
                        if event.sequence != sequence + 1 {
                            return Err(AuditVerifyError {
                                file: path.clone(),
                                line: lineno,
                                reason: format!(
                                    "sequence break: expected {}, found {}",
                                    sequence + 1,
                                    event.sequence
                                ),
                            });
                        }
                        if &event.previous_hash != record_hash {
                            return Err(AuditVerifyError {
                                file: path.clone(),
                                line: lineno,
                                reason: "hash-chain break: previous_hash does not match the \
                                     preceding record's record_hash"
                                    .to_string(),
                            });
                        }
                    } else {
                        // A new writer lifetime: only acceptable as a
                        // fresh chain.
                        if event.sequence != 1 || event.previous_hash != ZERO_HASH_HEX {
                            return Err(AuditVerifyError {
                                file: path.clone(),
                                line: lineno,
                                reason: format!(
                                    "source change to {} without a fresh chain start \
                                     (sequence 1, zero previous hash)",
                                    event.source_id
                                ),
                            });
                        }
                        report.chains += 1;
                    }
                }
            }
            prev = Some((event.source_id.clone(), event.sequence, claimed));
            report.records += 1;
        }
    }
    Ok(report)
}

/// Discovers a ledger's files under `dir` in chain order.
///
/// Sealed segments sort by name (timestamp + sequence), the active
/// `audit.jsonl` comes last. Missing files are simply absent from the
/// result; an empty result means "no ledger here".
pub fn discover_audit_files(dir: &Path) -> Vec<PathBuf> {
    let mut segments = list_segments_blocking(dir);
    segments.sort();
    let mut files: Vec<PathBuf> = segments
        .into_iter()
        .map(|stem| {
            // Prefer the compressed form when both somehow exist.
            let gz = dir.join(format!("{stem}.jsonl.gz"));
            if gz.exists() {
                gz
            } else {
                dir.join(format!("{stem}.jsonl"))
            }
        })
        .collect();
    let active = dir.join("audit.jsonl");
    if active.exists() {
        files.push(active);
    }
    files
}

/// Synchronous sibling of the writer's segment listing (verification is
/// an offline, one-shot tool).
fn list_segments_blocking(dir: &Path) -> Vec<String> {
    use std::collections::BTreeSet;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut stems = BTreeSet::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        for ext in [".jsonl", ".jsonl.gz"] {
            if let Some(stem) = name.strip_suffix(ext)
                && stem.starts_with("audit-")
            {
                stems.insert(stem.to_owned());
            }
        }
    }
    stems.into_iter().collect()
}

/// Formats an instant as `YYYY-MM-DDTHH:MM:SSZ` (no fractional seconds).
fn format_iso8601(t: time::OffsetDateTime) -> String {
    const FORMAT: &[time::format_description::FormatItem<'static>] =
        time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    // Fails only for years outside 0..=9999, which cannot occur for wall-clock
    // UTC timestamps.
    t.format(FORMAT)
        .expect("ISO-8601 formatting of a UTC timestamp cannot fail")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod biography_tests {
    use super::*;

    #[test]
    fn mentions_resolves_by_name_field_and_circuit_fallback() {
        // The named field is authoritative.
        let named = AuditKind::AgentRegistered {
            circuit: "aa".repeat(16),
            agent: "ws/node".to_owned(),
            build: None,
        };
        assert!(record_mentions_agent(&named, "ws/node", None));
        assert!(!record_mentions_agent(&named, "ws/other", None));
        // A re-registered agent's own events also link through the CURRENT
        // circuit (the name matches even when the circuit is stale).
        let re_registered = AuditKind::AgentEvicted {
            circuit: "bb".repeat(16),
            agent: "ws/node".to_owned(),
            reason: "poll_grace_expired".to_owned(),
        };
        assert!(record_mentions_agent(
            &re_registered,
            "ws/node",
            Some(&"cc".repeat(16))
        ));
        assert!(!record_mentions_agent(
            &re_registered,
            "ws/other",
            Some(&"cc".repeat(16))
        ));
        // The qualified-id kinds match directly.
        let pause = AuditKind::StreamPauseQueued {
            agent: "ws/node".to_owned(),
            stream: "svc".to_owned(),
        };
        assert!(record_mentions_agent(&pause, "ws/node", None));
        // Unrelated kinds never leak in.
        let published = AuditKind::PolicyPublished {
            generation: 5,
            workspace: String::new(),
        };
        assert!(!record_mentions_agent(&published, "ws/node", None));
    }

    #[test]
    fn read_skips_junk_lines_per_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        // One real record (hand-shaped envelope — the kind's serde form
        // is the contract), then junk: the reader degrades per record.
        let record = r#"{"source_id":"hub","sequence":1,"ts":"2026-10-20T00:00:00Z","kind":"maintenance_declared","agent":"ws/node","previous_hash":"0","record_hash":"1"}"#;
        std::fs::write(&path, format!("not json\n{record}\n")).unwrap();
        let records = read_audit_records(std::slice::from_ref(&path));
        assert_eq!(records.len(), 1, "junk skipped, the record parsed");
        assert!(matches!(
            records[0].kind,
            AuditKind::MaintenanceDeclared { .. }
        ));
        // Discovery: the live file (and only it) under the dir.
        let files = audit_file_paths(dir.path());
        assert_eq!(files, vec![path]);
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_docs_in_private_items
)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_format_known_instants() {
        let fmt =
            |secs: i64| format_iso8601(time::OffsetDateTime::from_unix_timestamp(secs).unwrap());
        // 1970-01-01 00:00:00 UTC
        assert_eq!(fmt(0), "1970-01-01T00:00:00Z");
        // 2026-01-01 00:00:00 UTC — the audit-chain test anchor
        assert_eq!(fmt(1_767_225_600), "2026-01-01T00:00:00Z");
        // 2024-01-01 00:00:00 UTC
        assert_eq!(fmt(1_704_067_200), "2024-01-01T00:00:00Z");
        // Leap-day boundaries: 2024-02-29 23:59:59 / 2024-03-01 00:00:00 UTC
        assert_eq!(fmt(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(fmt(1_709_251_200), "2024-03-01T00:00:00Z");
    }

    /// The failure line names the actual cause: EACCES points at ownership
    /// (the 2026-11-29 misread), only WouldBlock names a second writer.
    #[test]
    fn sidecar_claim_failure_names_the_actual_cause() {
        let sidecar = Path::new("/pack/audit.jsonl.lock");
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let text = sidecar_claim_failure(sidecar, &denied);
        assert!(text.contains("another user"), "{text}");
        assert!(!text.contains("another writer"), "{text}");

        let blocked = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        let text = sidecar_claim_failure(sidecar, &blocked);
        assert!(text.contains("another writer"), "{text}");
        assert!(!text.contains("another user"), "{text}");

        let other = std::io::Error::other("injected");
        let text = sidecar_claim_failure(sidecar, &other);
        assert!(text.contains("cannot be claimed"), "{text}");
    }

    #[test]
    fn disabled_sink_swallows_events() {
        let sink = AuditSink::disabled();
        sink.record(
            AuditKind::AgentRegistered {
                circuit: "12078a05e14f4e2c99b1679be1df7c30".into(),
                agent: "ws/node".to_owned(),
                build: Some("2026-10-07_2f3633f".into()),
            },
            None,
            None,
        );
        // no panic = pass
    }

    #[test]
    fn sealed_records_form_a_chain() {
        let mut state = AuditChainState::default();
        let a = seal_event(
            &mut state,
            "source",
            "2026-01-01T00:00:00Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        let b = seal_event(
            &mut state,
            "source",
            "2026-01-01T00:00:01Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        assert_eq!(a.sequence, 1);
        assert_eq!(b.sequence, 2);
        assert_eq!(b.previous_hash, a.record_hash);
        assert_ne!(a.record_hash, b.record_hash);
    }

    #[test]
    fn stream_audit_records_contain_no_semantic_identities() {
        let mut state = AuditChainState::default();
        let event = seal_event(
            &mut state,
            "hub",
            "2026-01-01T00:00:00Z".into(),
            AuditKind::StreamOpened {
                stream_id: "12078a05e14f4e2c99b1679be1dfc30".into(),
                source_circuit: "22078a05e14f4e2c99b1679be1dfc30".into(),
                route: "32078a05e14f4e2c99b1679be1dfc30".into(),
            },
            Some("42078a05e14f4e2c99b1679be1dfc30".into()),
            None,
        );
        let json = serde_json::to_string(&event).unwrap();
        assert!(json.contains("source_circuit"));
        for semantic in ["tenant-secret", "workspace-secret", "agent-secret"] {
            assert!(!json.contains(semantic), "audit leaked {semantic}: {json}");
        }
    }

    // -----------------------------------------------------------------
    // Rotation / retention / verification
    // -----------------------------------------------------------------

    fn test_config(dir: &std::path::Path, rotation: AuditRotation) -> AuditConfig {
        AuditConfig {
            enabled: true,
            path: Some(dir.join("audit.jsonl").display().to_string()),
            rotation,
        }
    }

    async fn write_events(sink: &AuditSink, n: usize) {
        for _ in 0..n {
            sink.record(AuditKind::ConfigReloaded, None, None);
        }
        sink.flush().await;
    }

    #[tokio::test]
    async fn rotates_at_threshold_and_chains_across_segments() {
        let dir = tempfile::tempdir().unwrap();
        let rotation = AuditRotation {
            // One record is ~400 bytes; two per segment.
            max_bytes: 600,
            keep: 10,
            retention_days: 0,
            compress: false,
        };
        let sink = AuditSink::spawn(&test_config(dir.path(), rotation));
        write_events(&sink, 6).await;
        let files = discover_audit_files(dir.path());
        let segments = files
            .iter()
            .filter(|f| f.file_name().unwrap() != "audit.jsonl")
            .count();
        assert!(segments >= 2, "expected rotation, files: {files:?}");
        // The full ledger — across segments + active — replays as one
        // unbroken chain: sequences advance, hashes link across segment
        // boundaries.
        let report = verify_audit_files(&files).unwrap();
        assert_eq!(report.records, 6);
        assert_eq!(report.chains, 1);
        assert!(!report.truncated_start);
    }

    #[tokio::test]
    async fn keep_prunes_old_segments() {
        let dir = tempfile::tempdir().unwrap();
        let rotation = AuditRotation {
            max_bytes: 600,
            keep: 2,
            retention_days: 0,
            compress: false,
        };
        let sink = AuditSink::spawn(&test_config(dir.path(), rotation));
        write_events(&sink, 10).await;
        let files = discover_audit_files(dir.path());
        let segments = files
            .iter()
            .filter(|f| f.file_name().unwrap() != "audit.jsonl")
            .count();
        assert!(
            segments <= 2,
            "keep=2 must cap sealed segments at 2 (found {segments})"
        );
        // Whatever survived still verifies (the chain head was pruned;
        // the remainder is internally consistent).
        let report = verify_audit_files(&files).unwrap();
        assert_eq!(report.chains, 1);
    }

    #[tokio::test]
    async fn retention_prunes_expired_segment_names() {
        let dir = tempfile::tempdir().unwrap();
        // A segment sealed long before any retention window.
        let ancient = dir
            .path()
            .join("audit-20200101T000000Z-0000000000000001.jsonl");
        std::fs::write(&ancient, "{}\n").unwrap();
        let rotation = AuditRotation {
            max_bytes: 600,
            keep: 10,
            retention_days: 365,
            compress: false,
        };
        let sink = AuditSink::spawn(&test_config(dir.path(), rotation));
        // Startup seals the (just-written) active file first, then events
        // rotate; every prune pass must drop the 2020 segment by name.
        write_events(&sink, 4).await;
        assert!(
            !ancient.exists(),
            "retention_days=365 must prune a 2020-dated segment"
        );
    }

    #[tokio::test]
    async fn compresses_rotated_segments_and_verifies_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let rotation = AuditRotation {
            max_bytes: 600,
            keep: 10,
            retention_days: 0,
            compress: true,
        };
        let sink = AuditSink::spawn(&test_config(dir.path(), rotation));
        write_events(&sink, 6).await;
        // Compression runs on the blocking pool; wait for the newest
        // sealed segment to become .gz.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let bare = std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(std::result::Result::ok)
                .any(|e| {
                    e.file_name().to_string_lossy().starts_with("audit-")
                        && e.file_name().to_string_lossy().ends_with(".jsonl")
                });
            let gz = std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(std::result::Result::ok)
                .any(|e| e.file_name().to_string_lossy().ends_with(".jsonl.gz"));
            if (!bare && gz) || std::time::Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let files = discover_audit_files(dir.path());
        assert!(
            files
                .iter()
                .any(|f| f.extension().is_some_and(|e| e == "gz")),
            "sealed segments must be gzip-compressed: {files:?}"
        );
        // The gzipped ledger replays transparently.
        let report = verify_audit_files(&files).unwrap();
        assert_eq!(report.records, 6);
        assert_eq!(report.chains, 1);
    }

    #[tokio::test]
    async fn startup_seals_existing_active_file() {
        let dir = tempfile::tempdir().unwrap();
        // A previous process's ledger: one legitimate record (its own
        // chain, sequence 1, zero previous hash).
        let mut old_state = AuditChainState::default();
        let old = seal_event(
            &mut old_state,
            "old-process",
            "2026-01-01T00:00:00Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        std::fs::write(
            dir.path().join("audit.jsonl"),
            serde_json::to_string(&old).unwrap() + "\n",
        )
        .unwrap();
        let rotation = AuditRotation {
            max_bytes: 64 * 1024 * 1024,
            keep: 10,
            retention_days: 0,
            compress: false,
        };
        let sink = AuditSink::spawn(&test_config(dir.path(), rotation));
        write_events(&sink, 2).await;
        // The old content became a segment; the fresh active file carries
        // exactly the new chain (2 records), not an interleave.
        let files = discover_audit_files(dir.path());
        let report = verify_audit_files(&files).unwrap();
        assert_eq!(report.records, 3, "2 fresh records + the sealed old one");
        assert_eq!(report.chains, 2, "the old process's chain + the new one");
        let active = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        let new_chain_lines = active.lines().count();
        assert_eq!(new_chain_lines, 2, "active file holds only the new chain");
    }

    // -----------------------------------------------------------------
    // Single-writer invariant (2026-10-09 backlog: the fused ingress
    // process once ran two sinks on one path and interleaved two chains)
    // -----------------------------------------------------------------

    #[tokio::test]
    #[should_panic(expected = "duplicate audit sink")]
    async fn duplicate_spawn_on_a_live_path_panics() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), AuditRotation::default());
        let _first = AuditSink::spawn(&cfg);
        // A second independent writer on the same path is a wiring bug;
        // it must abort the process, not corrupt the ledger at runtime.
        let _second = AuditSink::spawn(&cfg);
    }

    #[tokio::test]
    async fn path_is_reclaimable_after_the_last_handle_drops() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path(), AuditRotation::default());
        let first = AuditSink::spawn(&cfg);
        write_events(&first, 2).await;
        // The claim dies with the last handle, not with the writer task's
        // async wind-down — a same-path restart inside one process (the
        // test pre-seeding pattern) must not false-positive.
        drop(first);
        let second = AuditSink::spawn(&cfg);
        write_events(&second, 2).await;
        let report = verify_audit_files(&discover_audit_files(dir.path())).unwrap();
        assert_eq!(report.records, 4);
        assert_eq!(report.chains, 2, "two sequential writer lifetimes");
    }

    #[tokio::test]
    async fn clones_share_one_writer_and_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::spawn(&test_config(dir.path(), AuditRotation::default()));
        // The embedded-edge contract: edge denials and hub events are two
        // handles on one ledger — clone shares the writer, the sequence
        // space, and the chain.
        let other_side = sink.clone();
        write_events(&sink, 3).await;
        write_events(&other_side, 3).await;
        let report = verify_audit_files(&discover_audit_files(dir.path())).unwrap();
        assert_eq!(report.records, 6);
        assert_eq!(report.chains, 1, "one continuous chain across both handles");
    }

    #[tokio::test]
    async fn foreign_lock_disables_writer_rather_than_interleaving() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        // A foreign writer holds the ledger's cross-process claim: the
        // sidecar lock file (read+append — a bare append handle can't
        // carry the whole-file claim on Windows; see sidecar_lock_path).
        let foreign = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(sidecar_lock_path(&path))
            .unwrap();
        foreign.try_lock_exclusive().unwrap();
        let sink = AuditSink::spawn(&test_config(dir.path(), AuditRotation::default()));
        // flush returning (rather than wedging) also proves the writer
        // reached its decision: the disabled path answers receipts.
        write_events(&sink, 3).await;
        assert_eq!(
            std::fs::metadata(&path).map_or(0, |m| m.len()),
            0,
            "a locked ledger must gain no bytes from the second writer"
        );
        drop(foreign);
    }

    #[test]
    fn verify_reports_a_broken_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut state = AuditChainState::default();
        let events: Vec<_> = (0..3)
            .map(|i| {
                seal_event(
                    &mut state,
                    "src",
                    format!("2026-01-01T00:00:0{i}Z"),
                    AuditKind::ConfigReloaded,
                    None,
                    None,
                )
            })
            .collect();
        let mut lines: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();
        // Tamper with the middle record's timestamp without resealing.
        let tampered = lines[1].replace("00:00:01", "00:00:09");
        assert_ne!(tampered, lines[1]);
        lines[1] = tampered;
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        let err = verify_audit_files(std::slice::from_ref(&path)).unwrap_err();
        assert_eq!(err.file, path);
        assert_eq!(err.line, 2, "the tampered record is line 2: {err}");
        assert!(err.reason.contains("record_hash mismatch"), "{err}");
    }

    #[test]
    fn verify_flags_sequence_gap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut state = AuditChainState::default();
        let a = seal_event(
            &mut state,
            "src",
            "2026-01-01T00:00:00Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        let _b = seal_event(
            &mut state,
            "src",
            "2026-01-01T00:00:01Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        let c = seal_event(
            &mut state,
            "src",
            "2026-01-01T00:00:02Z".into(),
            AuditKind::ConfigReloaded,
            None,
            None,
        );
        // Write a and c, dropping b's line: the replayed ledger has a
        // sequence hole (and c chains onto the missing record).
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&a).unwrap(),
                serde_json::to_string(&c).unwrap()
            ),
        )
        .unwrap();
        let err = verify_audit_files(&[path]).unwrap_err();
        assert!(
            err.reason.contains("sequence break") || err.reason.contains("hash-chain break"),
            "{err}"
        );
    }
}
