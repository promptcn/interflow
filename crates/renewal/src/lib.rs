//! Unattended short-lived credential renewal.
//!
//! Node-runtime lifecycle, shared by every pack-driven binary (the expose
//! `interflow-cli` binary and the site-to-site `interflow-mesh` binary): workspace
//! members and realm-scoped hub principals renew themselves through
//! `/v1/renew`; control-endpoint identities renew through the authorized
//! `/v1/renew-control` path. The scheduler runs beside the engine and turns
//! renewal and CRL updates into a graceful process exit so the supervisor
//! restarts onto the new material — no TLS session outlives the credential
//! that created it.
//!
//! The same loop is the node's one observer of its own pack directory.
//! TLS consumption is startup-only, so the pack an engine RUNS is fixed at
//! boot while the directory is a shared, writable thing — `rotate --out`,
//! `plan apply`, `node install` and the GUI's update all replace it. The
//! loop takes the boot pack as its input, probes the directory every pass,
//! and publishes the relation on a [`PackWatchFace`]: while the directory
//! has moved on, the loop keeps serving the boot pack (the registrar, trust
//! anchors and leaf TTL the engine actually runs with) instead of silently
//! adopting a pack the engine is not running, and a restart is what adopts
//! the new content. See [`PackWatchFace`] and
//! (internal design notes).

use interflow_core::error::{InterflowError, Result};
use interflow_identity::credentials::ActiveCredentialSet;
use interflow_identity::issuance::generate_csr;
use interflow_identity::pack::{CredentialPack, IdentityEntry};
use interflow_identity::{PackRelation, PackStamp, PolicyOrigin};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
struct IssuedResponse {
    principal: String,
    cert_pem: String,
    chain_pem: String,
    expires: String,
    serial: String,
    renewal_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RenewalReport {
    pub pack_dir: PathBuf,
    pub renewed: Vec<String>,
}

/// The lifecycle loop's one pacing fact: how long a pass may sleep.
///
/// Online, the sleep is capped here so the CRL pull lane keeps its
/// freshness while renewal backs off. Offline — nothing renews, nothing is
/// fetched — the same tick paces the expiry check and the pack watch. The
/// offline tier used to look once an hour, which was the only observer of
/// an offline node's pack directory: a pack replaced under a running node
/// went unnoticed for up to an hour, and an expired credential was refused
/// up to an hour late. One tick for both tiers; a pass is two small reads
/// and a ledger read, so the cost is nothing.
pub const LIFECYCLE_TICK: Duration = Duration::from_secs(60);

/// The CRL poll cadence the scheduler enforces even while renewal is
/// backing off (the loop's sleep cap) — the pacing fact the liveness
/// face's silent threshold derives from.
pub const CRL_POLL: Duration = LIFECYCLE_TICK;

/// How long a pass waits before its one re-probe of a missing directory.
///
/// The publish primitive replaces a directory with two renames; between
/// them the path does not exist for microseconds. A pass that lands in that
/// window re-probes once after this pause before calling the directory
/// damaged — a writer that does not stop the node first (`rotate --out` on
/// a running install) must not be able to take the node down by timing.
pub const PROBE_RETRY: Duration = Duration::from_millis(250);

/// Why the lifecycle loop asked the process to exit cleanly so the
/// supervisor restarts it.
///
/// `Err` stays for failures. The clean exit used to be an untyped `Ok(())`
/// read as "credentials renewed" by every caller — including the GUI,
/// which reported a CRL-only restart as a renewal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartReason {
    /// Renewal issued new leaf material; a restart pins the engine to it.
    CredentialsRenewed,
    /// The pull lane observed new CRL material and this node cannot hot
    /// swap its verification plane.
    CrlUpdated,
}

/// How long without a successful CRL poll a node's liveness face reads
/// "silent".
///
/// The single source for the hub-side recency sweeper, the CLI doctor,
/// and the GUI fleet face (mirroring
/// `interflow_mesh::agent::policy_watch::POLICY_SILENT_AFTER_SECS`: three
/// missed polls plus one sweep interval of slack. 1–2 missed polls are
/// ordinary transient fetch failures, not the silent class).
pub const CRL_SILENT_AFTER_SECS: u64 = CRL_POLL.as_secs() * 3 + 20;

/// The renewal loop's CRL-poll liveness face — the level material behind
/// the fleet faces' `crl_last_success_unix` + `crl_failures_total`
///
/// Before this face the loop's `last_crl_success` was a loop-local
/// variable feeding only the 1h fail-closed bound: between CRL changes a
/// silently-hung poll loop (the task wedges without erroring — the bound
/// is checked BY the loop, so it never fires) was invisible on every read
/// face, indistinguishable from a long legitimate quiet period. The
/// correct material is the level itself: the confirmation instant of the
/// last successful poll — a no-change `Ok(false)` IS a success ("polled,
/// nothing moved") — refreshed on every poll and published here as plain
/// atomics for whoever assembled the scheduler to report or display.
///
/// Unix wall seconds, not the loop's monotonic clock: the value crosses
/// process boundaries (agent → hub → operator), where only wall time is
/// comparable. The 1h staleness bound below stays monotonic on purpose —
/// it must not see wall-clock jumps; this face must.
#[derive(Debug)]
pub struct CrlPollFace {
    last_success_unix: std::sync::atomic::AtomicU64,
    failures_total: std::sync::atomic::AtomicU64,
    backoff_failures: std::sync::atomic::AtomicU32,
}

/// The read-side snapshot of [`CrlPollFace`] — value plus confirmation
/// instant, the level-face shape the read-face family standardizes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrlPollSnapshot {
    /// Unix seconds of the last successful CRL poll (no-change included).
    pub last_success_unix: u64,
    /// Cumulative failed polls since process start. Monotonic within a
    /// process; a restart resets it — this is the node's current level,
    /// not an audit ledger.
    pub failures_total: u64,
    /// Consecutive failed renewal attempts at this moment (the backoff
    /// ladder's current stage, 0 = none) — the connection-quality
    /// face's `backoff stage N/5` level.
    pub backoff_failures: u32,
}

impl CrlPollFace {
    /// A fresh face asserts one optimistically-fresh poll (mirroring the
    /// loop's `last_crl_success = clock.monotonic()` init): the first real
    /// poll lands within one [`CRL_POLL`], well inside the silent
    /// threshold, so a starting node never reads as silent before it had
    /// a chance to poll.
    #[must_use]
    pub fn new() -> Self {
        Self::new_at(unix_now())
    }

    /// [`Self::new`] anchored at a chosen instant — the test seam (and the
    /// shape an assembler would use to seed from persisted state, should
    /// that ever become worth its IO).
    #[must_use]
    pub const fn new_at(last_success_unix: u64) -> Self {
        Self {
            last_success_unix: std::sync::atomic::AtomicU64::new(last_success_unix),
            failures_total: std::sync::atomic::AtomicU64::new(0),
            backoff_failures: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// The current level.
    #[must_use]
    pub fn snapshot(&self) -> CrlPollSnapshot {
        CrlPollSnapshot {
            last_success_unix: self
                .last_success_unix
                .load(std::sync::atomic::Ordering::Relaxed),
            failures_total: self
                .failures_total
                .load(std::sync::atomic::Ordering::Relaxed),
            backoff_failures: self
                .backoff_failures
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// One successful poll (change and no-change alike) — the confirmation
    /// instant advances. The failure counter deliberately does not reset:
    /// recovery after failures is exactly the history the counter should
    /// keep showing; the fresh↔silent class transition is the hub-side
    /// sweeper's to detect, not this side's to erase. `fetch_max` keeps a
    /// wall-clock jump back from regressing the face.
    pub fn note_success(&self, unix: u64) {
        self.last_success_unix
            .fetch_max(unix, std::sync::atomic::Ordering::Relaxed);
    }

    /// One failed poll.
    pub fn note_failure(&self) {
        self.failures_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The renewal backoff ladder's current stage (consecutive failed
    /// attempts; 0 = none). Written by the scheduler at each failure and
    /// reset by its process-ending success — the face mirrors the loop's
    /// own `failures` variable, the level doctrine.
    pub fn note_backoff(&self, failures: u32) {
        self.backoff_failures
            .store(failures, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Default for CrlPollFace {
    fn default() -> Self {
        Self::new()
    }
}

/// The lifecycle loop's pack-watch face: the content this node STARTED on
/// against the content on disk at its directory, published every pass.
///
/// A node's TLS consumption is startup-only, so the pack an engine runs is
/// fixed at boot while its directory is a shared, writable thing. Until
/// this face the loop re-read that directory every pass and silently
/// adopted whatever it found — the registrar, the trust anchors, the leaf
/// TTL of a pack the engine was not running — and nothing anywhere said the
/// node had fallen behind its own disk
///
/// The face is the fact, not a decision: whoever supervises the node
/// decides what a moved-on directory means (the GUI offers the restart;
/// a systemd unit's journal carries the transition line). Same shape as
/// [`CrlPollFace`]: plain atomics, shared by `Arc`, no runtime dependency —
/// consumers poll a snapshot and keep their own change guard.
#[derive(Debug)]
pub struct PackWatchFace {
    boot_generation: std::sync::atomic::AtomicU64,
    on_disk_generation: std::sync::atomic::AtomicU64,
    relation: std::sync::atomic::AtomicU8,
    changed_at_unix: std::sync::atomic::AtomicU64,
}

/// The read-side snapshot of [`PackWatchFace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackWatchSnapshot {
    /// The generation this node booted on.
    pub boot_generation: u64,
    /// The generation on disk at the last pass. `0` = the directory did not
    /// read as a pack (the loop fails closed on that; the face keeps the
    /// last good reading only until the process exits).
    pub on_disk_generation: u64,
    /// How the on-disk content relates to the boot pack. `Same` is the
    /// steady state; anything else means a restart adopts new content.
    pub relation: PackRelation,
    /// Unix seconds of the moment the relation last moved. `0` = it never
    /// did in this process.
    pub changed_at_unix: u64,
}

const RELATION_SAME: u8 = 0;
const RELATION_ADVANCED: u8 = 1;
const RELATION_REWRITTEN: u8 = 2;
const RELATION_ROLLED_BACK: u8 = 3;

impl PackWatchFace {
    /// A face for a node that started on `boot_generation`, before its
    /// first pass: the directory is assumed to be what it started on.
    #[must_use]
    pub const fn new(boot_generation: u64) -> Self {
        Self {
            boot_generation: std::sync::atomic::AtomicU64::new(boot_generation),
            on_disk_generation: std::sync::atomic::AtomicU64::new(boot_generation),
            relation: std::sync::atomic::AtomicU8::new(RELATION_SAME),
            changed_at_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The current level.
    #[must_use]
    pub fn snapshot(&self) -> PackWatchSnapshot {
        let relation = match self.relation.load(std::sync::atomic::Ordering::Relaxed) {
            RELATION_ADVANCED => PackRelation::Advanced,
            RELATION_REWRITTEN => PackRelation::Rewritten,
            RELATION_ROLLED_BACK => PackRelation::RolledBack,
            _ => PackRelation::Same,
        };
        PackWatchSnapshot {
            boot_generation: self
                .boot_generation
                .load(std::sync::atomic::Ordering::Relaxed),
            on_disk_generation: self
                .on_disk_generation
                .load(std::sync::atomic::Ordering::Relaxed),
            relation,
            changed_at_unix: self
                .changed_at_unix
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// One pass's reading of the directory. The instant is refreshed only
    /// when the relation moves, so `changed_at_unix` stays the moment of
    /// the change across the passes that follow it.
    pub fn note_on_disk(&self, generation: u64, relation: PackRelation, unix: u64) {
        self.on_disk_generation
            .store(generation, std::sync::atomic::Ordering::Relaxed);
        let code = match relation {
            PackRelation::Same => RELATION_SAME,
            PackRelation::Advanced => RELATION_ADVANCED,
            PackRelation::Rewritten => RELATION_REWRITTEN,
            PackRelation::RolledBack => RELATION_ROLLED_BACK,
        };
        if self
            .relation
            .swap(code, std::sync::atomic::Ordering::Relaxed)
            != code
        {
            self.changed_at_unix
                .store(unix, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Wall-clock unix seconds off a [`Clock`] (pre-epoch reads as 0, which
/// every consumer treats as "long ago").
fn unix_secs(clock: &dyn Clock) -> u64 {
    u64::try_from(clock.now_utc().unix_timestamp()).unwrap_or(0)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Pack load/validation failures are configuration-class (unrecoverable at
/// boot); keep the identity error as the source-chain root.
pub fn pack_error(e: interflow_identity::Error) -> InterflowError {
    InterflowError::config("credential pack error").with_source(e)
}

fn config_error(context: impl Into<String>) -> InterflowError {
    InterflowError::config(context)
}

fn map_identity<T>(result: interflow_identity::Result<T>) -> Result<T> {
    result.map_err(pack_error)
}

fn map_request(e: reqwest::Error) -> InterflowError {
    InterflowError::connection("registrar request failed").with_source(e)
}

fn tls_identity(cert_pem: &str, key_pem: &str) -> Result<reqwest::Identity> {
    let pem = format!("{cert_pem}{key_pem}");
    reqwest::Identity::from_pem(pem.as_bytes())
        .map_err(|e| config_error(format!("registrar client identity: {e}")))
}

fn client(_endpoint: &str, ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<reqwest::Client> {
    let certificate = reqwest::Certificate::from_pem(ca_pem.as_bytes())
        .map_err(|e| config_error(format!("registrar trust anchor: {e}")))?;
    // The registrar is an identity-plane endpoint pinned by the pack's own
    // trust store; its mTLS traffic must dial directly. reqwest otherwise
    // honors ambient http(s)_proxy, which silently reroutes renewal through
    // a proxy that cannot reach the (usually loopback) registrar and kills
    // every renewal with a fast opaque connection error.
    reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(certificate)
        .identity(tls_identity(cert_pem, key_pem)?)
        .build()
        .map_err(|e| config_error(format!("registrar HTTPS client: {e}")))
}

async fn post_json<T: serde::de::DeserializeOwned>(
    endpoint: &str,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    path: &str,
    body: &(impl serde::Serialize + Sync),
) -> Result<T> {
    let response = client(endpoint, ca_pem, cert_pem, key_pem)?
        .post(format!("{endpoint}{path}"))
        .json(body)
        .send()
        .await
        .map_err(map_request)?;
    let status = response.status();
    if !status.is_success() {
        let text = response.text().await.unwrap_or_default();
        return Err(InterflowError::connection(format!(
            "registrar {path} returned {status}: {text}"
        )));
    }
    response.json().await.map_err(map_request)
}

fn registrar_endpoint(pack: &CredentialPack) -> Result<String> {
    pack.metadata.registrar_endpoint.clone().ok_or_else(|| {
        config_error("identity.mode = \"offline\" — this pack has no registrar; credentials do                       not renew, rotate them instead")
    })
}

fn control_ca(pack: &CredentialPack) -> Result<String> {
    pack.trust
        .issuers
        .get("control")
        .cloned()
        .ok_or_else(|| config_error("pack carries no control issuer"))
}

async fn refresh_crls(pack: &CredentialPack) -> Result<bool> {
    let endpoint = registrar_endpoint(pack)?;
    let ca = control_ca(pack)?;
    let certificate = reqwest::Certificate::from_pem(ca.as_bytes())
        .map_err(|e| config_error(format!("registrar trust anchor: {e}")))?;
    let response: BTreeMap<String, String> = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(certificate)
        .build()
        .map_err(|e| config_error(format!("registrar HTTPS client: {e}")))?
        .get(format!("{endpoint}/v1/crls"))
        .send()
        .await
        .map_err(map_request)?
        .error_for_status()
        .map_err(map_request)?
        .json()
        .await
        .map_err(map_request)?;
    let dir = pack.dir.join("state").join("crls");
    std::fs::create_dir_all(&dir)?;
    let mut changed = false;
    for issuer_name in pack.trust.issuers.keys() {
        let Some((_, pem)) = response.iter().find(|(key, _)| {
            key.strip_prefix(issuer_name.as_str())
                .is_some_and(|suffix| suffix.starts_with('-'))
        }) else {
            continue;
        };
        let path = dir.join(format!("{}.crl.pem", issuer_name.replace('/', "-")));
        // Change detection keys on the RFC 5280 `crl_number`, not the
        // bytes: the registrar re-signs the CRL on every request (fresh
        // `this_update`), so byte equality would report "changed" on every
        // poll and agents would gracefully exit onto a supervisor restart
        // once a minute. The registrar pins the number until the deny list
        // moves — "a repeat is no change" (server.rs `crls`).
        let new_number = interflow_identity::revocation::crl_number(pem).map_err(pack_error)?;
        let old_number = std::fs::read_to_string(&path)
            .ok()
            .and_then(|old| interflow_identity::revocation::crl_number(&old).ok());
        if old_number.as_ref() != Some(&new_number) {
            // CRLs are public data: preserve existing bits, 0644 for new files
            interflow_util::atomic_write(
                &path,
                pem.as_bytes(),
                interflow_util::WriteMode::PreserveOr(0o644),
            )?;
            changed = true;
        }
    }
    Ok(changed)
}

fn control_hostname(pack: &CredentialPack) -> Result<String> {
    control_endpoint_hostname(pack.metadata.control_endpoint.trim())
}

/// Fail closed: a CSR whose hostname SAN is derived from a garbled endpoint
/// would renew a certificate that cannot validate.
fn control_endpoint_hostname(endpoint: &str) -> Result<String> {
    interflow_util::parse_endpoint(endpoint)
        .map(|parsed| parsed.host)
        .map_err(|e| config_error(format!("control endpoint {endpoint:?}: {e}")))
}

fn expected_entries(pack: &CredentialPack) -> Vec<(String, IdentityEntry)> {
    let mut out = Vec::new();
    for (bucket, buckets) in &pack.identities {
        for (workspace, entry) in buckets {
            let stem = interflow_identity::credentials::identity_stem(bucket, workspace);
            out.push((stem, entry.clone()));
        }
    }
    out
}

async fn renew_workspace_one(
    pack: &CredentialPack,
    active: &mut ActiveCredentialSet,
    stem: &str,
    expected: &IdentityEntry,
) -> Result<bool> {
    let (cert_path, key_path) = map_identity(active.material_paths(stem))?;
    let cert_pem = std::fs::read_to_string(cert_path)?;
    let key_pem = std::fs::read_to_string(key_path)?;
    let csr = map_identity(generate_csr(&expected.principal, &[], false))?;
    let response: IssuedResponse = post_json(
        &registrar_endpoint(pack)?,
        &control_ca(pack)?,
        &cert_pem,
        &key_pem,
        "/v1/renew",
        &serde_json::json!({ "csr_pem": csr.csr_pem }),
    )
    .await?;
    if response.principal != expected.principal.to_string() {
        return Err(config_error(
            "registrar returned a credential for the wrong principal",
        ));
    }
    let _ = (&response.cert_pem, &response.expires);
    let renewal_id = response
        .renewal_id
        .clone()
        .ok_or_else(|| config_error("registrar renewal response lacks renewal_id"))?;
    map_identity(active.renew(stem, expected, &response.chain_pem, &csr.key_pem, pack))?;
    let (new_cert_path, new_key_path) = map_identity(active.material_paths(stem))?;
    let new_cert = std::fs::read_to_string(new_cert_path)?;
    let new_key = std::fs::read_to_string(new_key_path)?;
    let _: serde_json::Value = post_json(
        &registrar_endpoint(pack)?,
        &control_ca(pack)?,
        &new_cert,
        &new_key,
        "/v1/confirm",
        &serde_json::json!({ "renewal_id": renewal_id }),
    )
    .await?;
    Ok(true)
}

async fn renew_control_one(
    pack: &CredentialPack,
    active: &mut ActiveCredentialSet,
    authorizer_stem: &str,
    stem: &str,
    expected: &IdentityEntry,
) -> Result<()> {
    let (auth_cert_path, auth_key_path) = map_identity(active.material_paths(authorizer_stem))?;
    let auth_cert = std::fs::read_to_string(auth_cert_path)?;
    let auth_key = std::fs::read_to_string(auth_key_path)?;
    let old = active
        .entries
        .get(stem)
        .ok_or_else(|| config_error("control active credential is missing"))?;
    let csr = map_identity(generate_csr(
        &expected.principal,
        &[control_hostname(pack)?],
        true,
    ))?;
    let response: IssuedResponse = post_json(
        &registrar_endpoint(pack)?,
        &control_ca(pack)?,
        &auth_cert,
        &auth_key,
        "/v1/renew-control",
        &serde_json::json!({
            "csr_pem": csr.csr_pem,
            "old_serial": old.serial,
        }),
    )
    .await?;
    if response.principal != expected.principal.to_string() {
        return Err(config_error(
            "registrar returned a control credential for the wrong principal",
        ));
    }
    let _ = (&response.cert_pem, &response.expires);
    let renewal_id = response
        .renewal_id
        .clone()
        .ok_or_else(|| config_error("control renewal response lacks renewal_id"))?;
    map_identity(active.renew(stem, expected, &response.chain_pem, &csr.key_pem, pack))?;
    let _: serde_json::Value = post_json(
        &registrar_endpoint(pack)?,
        &control_ca(pack)?,
        &auth_cert,
        &auth_key,
        "/v1/confirm-control",
        &serde_json::json!({
            "renewal_id": renewal_id,
            "new_serial": response.serial,
        }),
    )
    .await?;
    Ok(())
}

/// Renews every credential of the pack at `pack_dir` now (the `identity
/// renew` one-shot; the scheduler calls the pack-taking [`renew_all_at`]
/// with the pack its pass serves).
pub async fn renew_all(pack_dir: &Path, force: bool) -> Result<RenewalReport> {
    let pack = CredentialPack::load_runtime(pack_dir).map_err(pack_error)?;
    renew_all_at(&pack, force, SystemClock.now_utc()).await
}

/// Renews against `pack` — the pack the caller serves, never a fresh read
/// of the directory. The scheduler passes the boot pack while the on-disk
/// pack has moved on, so a renewal is validated by the registrar and the
/// trust anchors the engine actually runs with.
async fn renew_all_at(
    pack: &CredentialPack,
    force: bool,
    now: time::OffsetDateTime,
) -> Result<RenewalReport> {
    let pack_dir = pack.dir.clone();
    if pack.metadata.identity_mode == interflow_identity::manifest::IdentityMode::Offline {
        return Err(config_error(
            "identity.mode = \"offline\" — credentials do not renew; `interflow-cli rotate` issues \
             the next generation",
        ));
    }
    let mut active = ActiveCredentialSet::load_or_bootstrap(pack).map_err(pack_error)?;
    let entries = expected_entries(pack);
    let ttl = Duration::from_secs(pack.metadata.leaf_ttl_secs);
    let earliest = active.earliest_expiry().map_err(pack_error)?;
    let remaining = (earliest - now).whole_seconds().max(0);
    let remaining_u64 = u64::try_from(remaining).unwrap_or_default();
    if !force && Duration::from_secs(remaining_u64) > ttl / 2 {
        return Ok(RenewalReport {
            pack_dir: pack_dir.clone(),
            renewed: Vec::new(),
        });
    }

    let mut renewed = Vec::new();
    for (stem, expected) in entries.clone() {
        if expected.principal.kind == interflow_identity::PrincipalKind::Control {
            continue;
        }
        // Workspace members and the realm-scoped hub principal both renew
        // themselves through /v1/renew (the registrar picks the issuer).
        if renew_workspace_one(pack, &mut active, &stem, &expected).await? {
            renewed.push(expected.principal.to_string());
        }
    }
    // Control-endpoint identities (expose ingress nodes and mesh hubs) renew
    // through the authorized path: an ingress principal or the hub client
    // principal of the same node vouches for the request.
    if pack.metadata.kind == interflow_identity::pack::PackKind::Ingress
        || pack.metadata.kind == interflow_identity::pack::PackKind::Hub
    {
        let authorizer_stem = entries
            .iter()
            .find(|(_, entry)| {
                matches!(
                    entry.principal.kind,
                    interflow_identity::PrincipalKind::Ingress
                        | interflow_identity::PrincipalKind::Hub
                )
            })
            .map(|(stem, _)| stem.clone())
            .ok_or_else(|| {
                config_error("pack has no client principal to authorize control renewal")
            })?;
        for (stem, expected) in entries.clone() {
            if expected.principal.kind == interflow_identity::PrincipalKind::Control {
                renew_control_one(pack, &mut active, &authorizer_stem, &stem, &expected).await?;
                renewed.push(expected.principal.to_string());
            }
        }
    }
    Ok(RenewalReport {
        pack_dir: pack_dir.clone(),
        renewed,
    })
}

/// The lifecycle loop for a single-node process (the binaries' default):
/// attribution is the pack's node name, the default CRL-change behavior
/// (exit onto the supervisor restart), no watchdog notice.
///
/// `boot` is the pack the engine started on — the very value the assembler
/// loaded to build it, so the loop and the engine can never disagree about
/// what is running. `face` is the CRL-poll liveness face ([`CrlPollFace`])
/// and `pack_face` the pack-watch face ([`PackWatchFace`]); neither is
/// `Option` — a scheduler whose loop cannot be observed is exactly the
/// blind spot the faces exist to close.
pub async fn renewal_scheduler(
    boot: Arc<CredentialPack>,
    pack_face: Arc<PackWatchFace>,
    face: Arc<CrlPollFace>,
) -> Result<RestartReason> {
    renewal_scheduler_with_log_name(boot, None, pack_face, face).await
}

/// The CRL-change hook: invoked (and awaited) instead of the default
/// process exit when the pull lane observes new CRL material.
///
/// The hub's run wiring passes the TLS-plane hot swap here (revocation
/// takes effect without a restart); agents and edges keep the default —
/// their TLS consumption is startup-only, so a material change still
/// means "gracefully exit and let the supervisor restart onto it".
pub type CrlChangeHook = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

/// Per-pass progress notice for the renewal loop.
///
/// The hub-process watchdog's touch callback
/// (`interflow_mesh::hub::watchdog`): the loop owns its own liveness
/// level — an external poller would only re-report a frozen face,
/// transport not truth — so the assembler that wants a watchdog row
/// hands the touch in here. `None` on embedders without a watchdog
/// (agents, edges, tests); the notice is then simply absent.
pub type TickWatch = std::sync::Arc<dyn Fn() + Send + Sync>;

/// Time source for the renewal scheduler: the wall clock drives the
/// threshold/warning/expiry math, the monotonic clock drives the CRL
/// freshness bound, and `sleep` paces the poll loop.
///
/// Production runs on [`SystemClock`]; tests inject a fake (the testkit
/// clock) so threshold crossings, backoff ladders, and staleness bounds play
/// out deterministically instead of by wall time.
pub trait Clock: Send + Sync {
    /// Wall-clock now (UTC).
    fn now_utc(&self) -> time::OffsetDateTime;
    /// Monotonic now, as a duration since this clock's own epoch. Only
    /// differences are meaningful (the freshness bound must not see
    /// wall-clock jumps).
    fn monotonic(&self) -> std::time::Duration;
    /// Sleeps for `duration`.
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// The production [`Clock`]: real wall/monotonic time, real tokio sleeps.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    fn monotonic(&self) -> std::time::Duration {
        // Instant has no synthetic constructor, so the epoch is the first
        // call; every later reading is a positive offset from it.
        static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        (*EPOCH.get_or_init(std::time::Instant::now)).elapsed()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// [`renewal_scheduler`] with an embedder-supplied log attribution name
/// and a CRL-change handler (see [`CrlChangeHook`]).
pub async fn renewal_scheduler_with_crl_reload(
    boot: Arc<CredentialPack>,
    log_name: Option<String>,
    on_crl_change: Option<CrlChangeHook>,
    pack_face: Arc<PackWatchFace>,
    face: Arc<CrlPollFace>,
) -> Result<RestartReason> {
    renewal_scheduler_with_clock(
        boot,
        log_name,
        on_crl_change,
        Arc::new(SystemClock),
        pack_face,
        face,
        None,
    )
    .await
}

/// [`renewal_scheduler_with_crl_reload`] plus a per-pass progress notice
/// (see [`TickWatch`]).
///
/// The hub-process assembly's entry: it registers a watchdog row beside
/// the engine and needs the loop to attest its own passes.
pub async fn renewal_scheduler_with_watch(
    boot: Arc<CredentialPack>,
    log_name: Option<String>,
    on_crl_change: Option<CrlChangeHook>,
    pack_face: Arc<PackWatchFace>,
    face: Arc<CrlPollFace>,
    watch: Option<TickWatch>,
) -> Result<RestartReason> {
    renewal_scheduler_with_clock(
        boot,
        log_name,
        on_crl_change,
        Arc::new(SystemClock),
        pack_face,
        face,
        watch,
    )
    .await
}

/// The scheduler core over an injected [`Clock`] — the seam the scheduler
/// tests drive (threshold crossings, backoff ladder, staleness bound, and
/// the pack watch) without waiting on wall time.
#[allow(clippy::too_many_arguments)] // one hook and one face per concern, passed explicitly (the family's shape)
pub async fn renewal_scheduler_with_clock(
    boot: Arc<CredentialPack>,
    log_name: Option<String>,
    on_crl_change: Option<CrlChangeHook>,
    clock: Arc<dyn Clock>,
    pack_face: Arc<PackWatchFace>,
    face: Arc<CrlPollFace>,
    watch: Option<TickWatch>,
) -> Result<RestartReason> {
    // Offline deployments (pack metadata decides — GUI/CLI wiring stays
    // identical): no registrar to renew against and no freshness bound to
    // enforce; watch expiry and remind the operator instead.
    if boot.metadata.identity_mode == interflow_identity::manifest::IdentityMode::Offline {
        return offline_watch(Arc::clone(&boot), log_name, clock, pack_face, watch).await;
    }
    const BACKOFF: [Duration; 5] = [
        Duration::from_secs(60),
        Duration::from_mins(2),
        Duration::from_mins(4),
        Duration::from_mins(8),
        Duration::from_mins(15),
    ];
    const CRL_STALENESS_BOUND: Duration = Duration::from_hours(1);
    let mut failures = 0usize;
    // When set (after a failed renewal attempt), the earliest wall-clock
    // moment the next attempt may happen — the backoff ladder. `None` means
    // only the 50% threshold gates renewal.
    let mut next_renewal_at: Option<time::OffsetDateTime> = None;
    let mut last_crl_success = clock.monotonic();
    let boot_stamp = boot.stamp();
    // Node name for log attribution (see the fn docs above).
    let node = log_name.as_deref().unwrap_or(boot.metadata.node.as_str());
    // Edge-triggered announcements: a standing condition is state on a
    // face, logged on its transition and never again per pass.
    let mut announced: Option<PackStamp> = None;
    let mut serving_origin: Option<PolicyOrigin> = None;
    let mut on_disk_origin: Option<PolicyOrigin> = None;
    let mut serving_ignored_os: Vec<String> = Vec::new();
    loop {
        // Each pass attests progress to the watchdog FIRST (if the
        // assembler attached one): everything below — the pack load, the
        // poll, the renewal attempt — is the pass whose wedge this notice
        // exists to expose.
        if let Some(watch) = &watch {
            watch();
        }
        // Which pack this pass serves, and what the directory holds now.
        let serving = serving_pack(
            &boot,
            &boot_stamp,
            node,
            &pack_face,
            clock.as_ref(),
            &mut announced,
            &mut on_disk_origin,
        )
        .await?;
        let pack = serving.pack(&boot);
        note_policy_origin(node, &mut serving_origin, &pack.policy_origin);
        note_ignored_os_metadata(node, &mut serving_ignored_os, &pack.ignored_os_metadata);
        let active = serving.active_set(&boot)?;
        let expiry = active.earliest_expiry().map_err(pack_error)?;
        let ttl = Duration::from_secs(pack.metadata.leaf_ttl_secs);
        let half_ttl = i64::try_from(ttl.as_secs() / 2).unwrap_or(i64::MAX);
        let threshold = expiry - time::Duration::seconds(half_ttl);
        let warning_ttl = i64::try_from(ttl.as_secs() / 10).unwrap_or(i64::MAX);
        let warning = expiry - time::Duration::seconds(warning_ttl);
        let now = clock.now_utc();
        if now >= expiry {
            return Err(InterflowError::connection(
                "active credential expired — refusing to continue without renewal",
            ));
        }

        match refresh_crls(pack).await {
            Ok(true) => {
                if let Some(hook) = &on_crl_change {
                    // The hot path: the material change is applied in
                    // place (the hub's plane swap); the poll loop carries
                    // on watching the next interval.
                    hook().await;
                    last_crl_success = clock.monotonic();
                    face.note_success(unix_secs(clock.as_ref()));
                    continue;
                }
                tracing::info!(
                    node,
                    "crl_updated: restarting credential verification plane"
                );
                return Ok(RestartReason::CrlUpdated);
            }
            Ok(false) => {
                last_crl_success = clock.monotonic();
                face.note_success(unix_secs(clock.as_ref()));
            }
            Err(e) => {
                tracing::warn!(node, "crl_stale: {e}");
                face.note_failure();
                if clock.monotonic().saturating_sub(last_crl_success) >= CRL_STALENESS_BOUND {
                    return Err(InterflowError::connection(
                        "CRL freshness bound exceeded — refusing unrevocable credentials",
                    ));
                }
            }
        }

        // Renewal opens at the 50% line; after failures the backoff ladder
        // defers the next *attempt* past it. The sleep is still capped at
        // CRL_POLL so freshness keeps being enforced (pull lane + staleness
        // bound) while renewal is backing off — the ladder spaces attempts,
        // it never spaces CRL polls.
        let renewal_opens_at = next_renewal_at
            .filter(|at| *at > threshold)
            .unwrap_or(threshold);
        if now < renewal_opens_at {
            let until_renewal = Duration::from_secs(
                u64::try_from((renewal_opens_at - now).whole_seconds().max(0)).unwrap_or_default(),
            );
            clock.sleep(until_renewal.min(CRL_POLL)).await;
            continue;
        }
        if now >= warning {
            tracing::warn!(node, "credential_expiry_warning: less than 10% TTL remains");
        }
        match renew_all_at(pack, false, now).await {
            Ok(report) => {
                tracing::info!(
                    node,
                    renewed = ?report.renewed,
                    "rotation_succeeded: generation_active=true"
                );
                // Returning lets the foreground process perform its graceful
                // shutdown path; the installed unit restarts it with the newly
                // selected generation. Existing TLS sessions are therefore not
                // allowed to outlive the credential that created them.
                return Ok(RestartReason::CredentialsRenewed);
            }
            Err(e) => {
                failures += 1;
                tracing::error!(node, "rotation_failed: {e}");
                face.note_backoff(u32::try_from(failures).unwrap_or(u32::MAX));
                let backoff = BACKOFF[(failures - 1).min(BACKOFF.len() - 1)];
                next_renewal_at =
                    Some(now + time::Duration::try_from(backoff).unwrap_or(time::Duration::MAX));
            }
        }
    }
}

/// [`renewal_scheduler_with_crl_reload`] with the default CRL-change
/// behavior (exit onto the supervisor restart).
///
/// The GUI hosts several nodes in one process and keys captured lines on
/// the `node` field, so same-name nodes in different realms/workspaces need
/// distinct values; `None` = the pack's node name (the CLI/binary default).
pub async fn renewal_scheduler_with_log_name(
    boot: Arc<CredentialPack>,
    log_name: Option<String>,
    pack_face: Arc<PackWatchFace>,
    face: Arc<CrlPollFace>,
) -> Result<RestartReason> {
    renewal_scheduler_with_crl_reload(boot, log_name, None, pack_face, face).await
}

/// The pack one pass of the lifecycle loop serves, and why.
enum Serving {
    /// The directory still holds the boot pack: the reloaded, re-verified
    /// tree. The per-pass full load is the integrity tripwire it always
    /// was — a file tampered with under an unchanged manifest fails the
    /// pass closed.
    Steady(Box<CredentialPack>),
    /// The directory moved on to new content for the same node: this pass
    /// serves the boot pack, in memory — exactly what the engine runs.
    Drifted,
}

impl Serving {
    const fn pack<'a>(&'a self, boot: &'a CredentialPack) -> &'a CredentialPack {
        match self {
            Self::Steady(pack) => pack,
            Self::Drifted => boot,
        }
    }

    /// The credential ledger the pass works on.
    fn active_set(&self, boot: &CredentialPack) -> Result<ActiveCredentialSet> {
        match self {
            // Steady: the ledger self-heals (a revoked sequence is shed and
            // re-bootstrapped) — bootstrap IS the recovery path.
            Self::Steady(pack) => ActiveCredentialSet::load_or_bootstrap(pack).map_err(pack_error),
            // Drifted: strictly the existing ledger. Nothing may conjure
            // credential material out of a pack that lives only in memory
            // while the install on disk has moved on; a ledger that is
            // gone or revoked ends the loop, and the restart sorts the
            // install out.
            Self::Drifted => ActiveCredentialSet::load_existing(boot)
                .map_err(|e| {
                    InterflowError::config(format!(
                        "the pack on disk moved on from generation {} and the live credential \
                         ledger cannot be read against the pack this node started on — a \
                         restart adopts the new install",
                        boot.metadata.generation
                    ))
                    .with_source(e)
                })?
                .ok_or_else(|| {
                    InterflowError::config(format!(
                        "the pack on disk moved on from generation {} and the live credential \
                         ledger is gone — a restart adopts the new install",
                        boot.metadata.generation
                    ))
                }),
        }
    }
}

/// One pass's reading of the node's pack directory, against the pack the
/// node started on.
///
/// - Same content → [`Serving::Steady`]: the full reload every pass always
///   did.
/// - Moved on → [`Serving::Drifted`], but only once the new tree loads
///   clean AND is the same member of the mesh (kind, realm, workspace,
///   node). The move is published on the face and announced once per
///   distinct content; adoption is a restart, never this loop's decision.
/// - Unreadable, or another node's pack in this directory → `Err`: the
///   install is damaged or foreign, and the loop fails closed exactly as
///   an unreadable pack always did — now with the on-disk condition named.
async fn serving_pack(
    boot: &CredentialPack,
    boot_stamp: &PackStamp,
    node: &str,
    pack_face: &PackWatchFace,
    clock: &dyn Clock,
    announced: &mut Option<PackStamp>,
    on_disk_origin: &mut Option<PolicyOrigin>,
) -> Result<Serving> {
    let dir = &boot.dir;
    let mut probe = PackStamp::probe(dir);
    if probe.is_none() {
        // The publish primitive's two renames leave the path absent for
        // microseconds; a writer that does not stop the node first must
        // not be able to take it down by timing. One re-probe, then it is
        // damage.
        clock.sleep(PROBE_RETRY).await;
        probe = PackStamp::probe(dir);
    }
    let Some(on_disk) = probe else {
        return Err(damaged_install(
            boot,
            CredentialPack::load_runtime(dir).err(),
        ));
    };
    if on_disk == *boot_stamp {
        return CredentialPack::load_runtime(dir)
            .map(|pack| Serving::Steady(Box::new(pack)))
            .map_err(pack_error);
    }
    // The directory moved on. The verified load names both the content
    // (a torn probe can straddle a swap) and whether this is still the
    // same node.
    let current = CredentialPack::load_runtime(dir).map_err(|e| damaged_install(boot, Some(e)))?;
    if !boot.same_identity(&current) {
        let membership = |p: &CredentialPack| {
            format!(
                "{}/{}/{} {}",
                p.metadata.realm,
                p.metadata.workspace.as_deref().unwrap_or("-"),
                p.metadata.kind.as_str(),
                p.metadata.node
            )
        };
        return Err(InterflowError::config(format!(
            "the pack at {} is now {} (generation {}) — this node started as {}; refusing to \
             run beside another node's install",
            dir.display(),
            membership(&current),
            current.metadata.generation,
            membership(boot)
        )));
    }
    let on_disk = current.stamp();
    let relation = boot_stamp.relation(&on_disk);
    note_policy_origin(node, on_disk_origin, &current.policy_origin);
    if announced.as_ref() != Some(&on_disk) {
        tracing::warn!(
            node,
            "pack_changed: the pack on disk is {} (generation {}; this node started on \
             generation {}) — a restart adopts it; until then this node keeps the pack it \
             started with",
            relation.narrate(),
            on_disk.generation,
            boot_stamp.generation
        );
        *announced = Some(on_disk.clone());
    }
    pack_face.note_on_disk(on_disk.generation, relation, unix_secs(clock));
    Ok(Serving::Drifted)
}

/// The install is no longer a readable pack: the loop's fail-closed exit,
/// naming what the node started on and what the loader saw.
fn damaged_install(
    boot: &CredentialPack,
    source: Option<impl Into<interflow_core::error::BoxError>>,
) -> InterflowError {
    let err = InterflowError::config(format!(
        "the pack at {} no longer reads as this node's install (it started on generation {}) — \
         refusing to continue",
        boot.dir.display(),
        boot.metadata.generation
    ));
    match source {
        Some(source) => err.with_source(source),
        None => err,
    }
}

/// A standing condition is state: it is logged on its transition and never
/// again per pass. The loader reports a rejected `state/policy` bundle as
/// data ([`PolicyOrigin`]); this loop is the one every running node has,
/// so it owns the announcement — attributed to the node, once per
/// distinct verdict. Before this the loader logged on every load, and each
/// periodic reader re-announced one stale bundle forever (every 60 s here,
/// every 5 min in the GUI's health refresh).
fn note_policy_origin(node: &str, last: &mut Option<PolicyOrigin>, origin: &PolicyOrigin) {
    if last.as_ref() == Some(origin) {
        return;
    }
    if let PolicyOrigin::Rejected { reason } = origin {
        tracing::warn!(
            node,
            "policy_update_rejected: a bundle in state/policy was rejected — the embedded \
             snapshot keeps serving: {reason}"
        );
    }
    *last = Some(origin.clone());
}

/// The OS-metadata twin of [`note_policy_origin`]: the loader reports what
/// it exempted as data, this loop announces it once per distinct set. The
/// alternative faces were both wrong — failing closed turned a Finder
/// browse of `dist/packs` into a node death within one tick
/// (2026-11-29), and logging per load would re-announce one standing
/// `.DS_Store` every 60 s.
fn note_ignored_os_metadata(node: &str, last: &mut Vec<String>, ignored: &[String]) {
    if last.as_slice() == ignored {
        return;
    }
    tracing::warn!(
        node,
        "os_metadata_ignored: {} — the file browser left it there; it is not part of the \
         pack and does not affect it",
        ignored.join(", ")
    );
    *last = ignored.to_vec();
}

/// The offline twin of the renewal scheduler: nothing renews, nothing is
/// fetched. Credentials live until their own expiry (fail-closed there,
/// exactly like the registrar tier); the operator rotates before that.
/// Same pack watch on the same [`LIFECYCLE_TICK`]: an offline node is the
/// one an operator rotates by hand, and its directory was the least
/// observed.
async fn offline_watch(
    boot: Arc<CredentialPack>,
    log_name: Option<String>,
    clock: Arc<dyn Clock>,
    pack_face: Arc<PackWatchFace>,
    watch: Option<TickWatch>,
) -> Result<RestartReason> {
    let boot_stamp = boot.stamp();
    let node = log_name.as_deref().unwrap_or(boot.metadata.node.as_str());
    let mut warned = false;
    let mut announced: Option<PackStamp> = None;
    let mut serving_origin: Option<PolicyOrigin> = None;
    let mut on_disk_origin: Option<PolicyOrigin> = None;
    let mut serving_ignored_os: Vec<String> = Vec::new();
    loop {
        // Same first-thing attestation as the registrar loop above.
        if let Some(watch) = &watch {
            watch();
        }
        let serving = serving_pack(
            &boot,
            &boot_stamp,
            node,
            &pack_face,
            clock.as_ref(),
            &mut announced,
            &mut on_disk_origin,
        )
        .await?;
        let pack = serving.pack(&boot);
        note_policy_origin(node, &mut serving_origin, &pack.policy_origin);
        note_ignored_os_metadata(node, &mut serving_ignored_os, &pack.ignored_os_metadata);
        let active = serving.active_set(&boot)?;
        let expiry = active.earliest_expiry().map_err(pack_error)?;
        let now = clock.now_utc();
        if now >= expiry {
            return Err(InterflowError::connection(
                "active credential expired — offline credentials do not renew; rotate with \
                 `interflow-cli rotate`",
            ));
        }
        // The phase math is the workspace-wide single source (identity's
        // expiry module): warn once when less than WARN_RATIO (20%) of the
        // leaf lifetime remains. (This also fixes the pre-2026-09-25
        // mismatch where the trigger fired at 80% remaining while the
        // message claimed 20%.)
        let health = interflow_identity::expiry::leaf_phase_from_ttl(
            expiry.unix_timestamp(),
            pack.metadata.leaf_ttl_secs,
            now.unix_timestamp(),
        );
        if !warned && health.phase != interflow_identity::expiry::LeafPhase::Healthy {
            warned = true;
            tracing::warn!(
                node,
                remaining = %interflow_identity::expiry::format_remaining(health.remaining_secs),
                "credential_expiry_warning: less than 20% of the leaf lifetime remains — \
                 rotate with `interflow-cli rotate` before {}",
                expiry
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default()
            );
        }
        clock.sleep(LIFECYCLE_TICK).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn control_hostname_extraction_is_ipv6_safe_and_fail_closed() {
        let host = |endpoint: &str| control_endpoint_hostname(endpoint).unwrap();
        assert_eq!(host("https://relay.example.com:16666"), "relay.example.com");
        assert_eq!(host("relay.example.com"), "relay.example.com");
        assert_eq!(host("127.0.0.1:16666"), "127.0.0.1");
        assert_eq!(host("[2001:db8::1]:16666"), "2001:db8::1");

        for bad in ["", "https://", "ftp://x", "host:99999", "例え.jp"] {
            assert!(
                control_endpoint_hostname(bad).is_err(),
                "{bad:?} must fail closed"
            );
        }
    }
}
