//! `interflow-cli status` — the fleet's steady-state picture: capture it,
//! persist it, diff it
//!
//! Every upgrade's acceptance used to be a hand-run ritual — per-leg ssh +
//! journal grep for build strings, serving lineage, evictions. The
//! capture/diff pair here turns that ritual into two files and one
//! command:
//!
//! - `status snapshot` fetches the hub's `GET /snapshot` document and
//!   persists it (an envelope: the wire document + the capturing CLI's
//!   own build + the hub endpoint — the upgrade log's machine-readable
//!   attachment);
//! - `status diff <old> <new>` renders what moved between two captures:
//!   per-leg build changes, generation continuity and lineage origin,
//!   presence/transport moves, re-registrations (circuit rotation, not
//!   offline blips), evictions.
//!
//! `doctor link --upgrade-check` renders its verdicts from the same
//! comparison core ([`compare`]).

use clap::Subcommand;
use interflow_cli::outln;
use interflow_mesh::hub::snapshot::{
    FLEET_SNAPSHOT_SCHEMA_VERSION, FleetSnapshotDoc, ServingSource, SnapshotTransport,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum StatusCommand {
    /// Capture the fleet's steady state from the running hub and persist
    /// it (upgrade acceptance starts with a picture from BEFORE).
    Snapshot {
        /// Manifest describing the deployment (names the hub endpoint).
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        /// Issuer store directory (operator machine only).
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// Write the snapshot here (pretty JSON); omit to print it to
        /// stdout instead.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Render what moved between two captured snapshots — the upgrade
    /// acceptance reading (build changes, generation continuity, presence,
    /// re-registrations, evictions).
    Diff {
        /// The earlier snapshot file (`status snapshot --out …`).
        old: PathBuf,
        /// The later snapshot file.
        new: PathBuf,
        /// Emit the structured diff as JSON instead of the human reading.
        #[arg(long)]
        json: bool,
    },
    /// Bounded-wait one leg's steady state: poll the hub until the named
    /// agent is online carrying the expected build string — the immediate
    /// upgrade gate, usable for any leg (`node install` on a server, the
    /// GUI swap on a Mac). The exit code is the verdict: a leg that never
    /// comes back is named, not silenced.
    Wait {
        /// Agent to wait for — bare name (`lan-a`) or qualified
        /// (`main/lan-a`); matched exactly or by `/`-suffix. When no
        /// --manifest/--issuer is passed, the same name pins the tree the
        /// wait speaks for (the one tree whose manifest roster declares
        /// it).
        #[arg(long)]
        agent: String,
        /// The build string the leg must be online with (what the
        /// replacement binary embeds, `<date>_<hash>[-dirty]`).
        #[arg(long)]
        build: String,
        /// Manifest describing the deployment (names the hub endpoint).
        /// Passing it — or --issuer — opts out of tree resolution: the
        /// pair is used exactly as given, the missing one CWD-relative
        /// (the same contract as `upgrade gui`).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Issuer store directory (operator machine only).
        #[arg(long)]
        issuer: Option<PathBuf>,
        /// Give up after this many seconds.
        #[arg(long, default_value_t = 120)]
        timeout_secs: u64,
    },
}

/// The persisted capture: the wire document plus the local context of the
/// machine that took it. `cli_build` is one of the fleet's build surfaces
/// in its own right — a snapshot taken ON a leg machine records that leg's
/// running binary alongside the hub-side picture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    /// The captured document (schema-versioned wire contract).
    pub snapshot: FleetSnapshotDoc,
    /// The capturing CLI's own build tag (`<semver> (<date>_<hash>…)`).
    pub cli_build: String,
    /// The hub endpoint the document was captured from.
    pub hub_endpoint: String,
}

impl StatusCommand {
    pub async fn run(self) -> interflow_core::error::Result<()> {
        match self {
            Self::Snapshot {
                manifest,
                issuer,
                out,
            } => run_snapshot(&manifest, &issuer, out.as_deref()).await,
            Self::Diff { old, new, json } => run_diff(&old, &new, json),
            Self::Wait {
                agent,
                build,
                manifest,
                issuer,
                timeout_secs,
            } => {
                // The same tree-resolution contract as `upgrade gui`:
                // passing either path opts out and the pair is used as
                // given; otherwise the named agent (or the working
                // directory) resolves the tree the wait speaks for.
                let (manifest, issuer) = match (manifest, issuer) {
                    (None, None) => {
                        let tree =
                            interflow_cli::deployment::resolve_deployment_tree(None, Some(&agent))?;
                        (tree.manifest, tree.issuer)
                    }
                    (manifest, issuer) => (
                        manifest
                            .unwrap_or_else(|| PathBuf::from(interflow_cli::deployment::MANIFEST)),
                        issuer.unwrap_or_else(|| PathBuf::from(interflow_cli::deployment::ISSUER)),
                    ),
                };
                run_wait(&agent, &build, &manifest, &issuer, timeout_secs).await
            }
        }
    }
}

/// Dial the hub through the manifest's control credential and fetch one
/// fleet snapshot — the shared fetch behind `status snapshot` and
/// `status wait` (and the upgrade gate's before-picture).
pub async fn fetch_fleet_snapshot(
    manifest: &Path,
    issuer: &Path,
) -> interflow_core::error::Result<(String, FleetSnapshotDoc)> {
    match interflow_cli::plan::with_hub_control_credential(
        manifest,
        issuer,
        "fleet-snapshot",
        |ep, ca, cert, key| async move {
            interflow_mesh::hub::snapshot::query_fleet_snapshot(&ep, &ca, &cert, &key).await
        },
    )
    .await?
    {
        interflow_cli::plan::HubDialOutcome::Reached { endpoint, value } => Ok((endpoint, value)),
        interflow_cli::plan::HubDialOutcome::NoEndpoint => {
            Err(interflow_core::error::InterflowError::config(format!(
                "manifest {} names no hub endpoint — nothing to capture",
                manifest.display()
            )))
        }
        interflow_cli::plan::HubDialOutcome::NeverConfigured => {
            Err(interflow_core::error::InterflowError::config(format!(
                "no issuer material under {} — nothing was minted; run `plan apply` \
                 (operator machine) or import a node pack (agent machine)",
                issuer.display()
            )))
        }
        interflow_cli::plan::HubDialOutcome::MaterialUnusable(e)
        | interflow_cli::plan::HubDialOutcome::TrustMismatch(e)
        | interflow_cli::plan::HubDialOutcome::Unreachable(e) => Err(e),
    }
}

async fn run_snapshot(
    manifest: &Path,
    issuer: &Path,
    out: Option<&Path>,
) -> interflow_core::error::Result<()> {
    let (endpoint, doc) = fetch_fleet_snapshot(manifest, issuer).await?;
    let file = SnapshotFile {
        cli_build: interflow_buildinfo::VERSION_WITH_TAG.to_owned(),
        hub_endpoint: endpoint,
        snapshot: doc,
    };
    let json = serde_json::to_string_pretty(&file).map_err(|e| {
        interflow_core::error::InterflowError::protocol("snapshot serialization".to_string())
            .with_source(e)
    })?;
    match out {
        Some(path) => {
            std::fs::write(path, format!("{json}\n"))?;
            outln!("✔ snapshot written: {}", path.display());
            outln!(
                "  snapshot schema {} · hub format epoch {} · {} leg(s)",
                file.snapshot.snapshot_schema,
                file.snapshot.format_version,
                file.snapshot.agents.len()
            );
        }
        None => println!("{json}"),
    }
    Ok(())
}

fn run_diff(old: &Path, new: &Path, json: bool) -> interflow_core::error::Result<()> {
    let old = load_snapshot_file(old)?;
    let new = load_snapshot_file(new)?;
    let diff = compare(&old.snapshot, &new.snapshot);
    if json {
        let text = serde_json::to_string_pretty(&diff).map_err(|e| {
            interflow_core::error::InterflowError::protocol("diff serialization".to_string())
                .with_source(e)
        })?;
        println!("{text}");
    } else {
        print!("{}", render_diff_text(&diff));
    }
    Ok(())
}

/// Loads a persisted capture — the one reader `status diff` and
/// `doctor link --upgrade-check --baseline` share.
///
/// The file is an observation record on the operator's machine, so its
/// compatibility is the snapshot's own schema counter, not the pack format
/// epoch: a capture taken before an epoch upgrade still reads (older
/// schemas normalize through serde defaults). A file written by a newer
/// snapshot schema than this CLI understands is refused by name rather than
/// misread.
pub fn load_snapshot_file(path: &Path) -> interflow_core::error::Result<SnapshotFile> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        interflow_core::error::InterflowError::config(format!(
            "read snapshot {}: {}",
            path.display(),
            e
        ))
    })?;
    let file: SnapshotFile = serde_json::from_str(&text).map_err(|e| {
        interflow_core::error::InterflowError::config(format!(
            "parse snapshot {} as a status-snapshot file: {e} — capture it with \
             `interflow-cli status snapshot`",
            path.display()
        ))
    })?;
    if !file.snapshot.schema_is_readable() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "snapshot {} carries snapshot schema {} — newer than this CLI's {}; \
             upgrade the CLI or capture it with a matching binary",
            path.display(),
            file.snapshot.snapshot_schema,
            FLEET_SNAPSHOT_SCHEMA_VERSION
        )));
    }
    Ok(file)
}

// ---------------------------------------------------------------------------
// The wait gate — `status wait` and `upgrade gui` share this core (the
// upgrade command composes the same bounded leg gate as its final step).
// ---------------------------------------------------------------------------

/// Poll cadence for `status wait` (each attempt is one mTLS round trip to
/// the hub's snapshot endpoint; the deadline arithmetic, not the cadence,
/// bounds the wait).
const WAIT_POLL_SECS: u64 = 3;

/// One poll's reading of the waited leg. Pure over the snapshot document
/// so the gate's semantics are testable without a hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegVerdict {
    /// Online carrying the expected build — the gate passes.
    Matched,
    /// No such agent in the roster.
    Absent,
    /// Present but offline (with its last-registered build, if any).
    Offline { build: Option<String> },
    /// Online but registered with a different build.
    WrongBuild { seen: Option<String> },
    /// The bare name matches several workspaces' agents — pass the
    /// qualified `workspace/agent` id instead.
    Ambiguous { candidates: Vec<String> },
}

/// Match an agent by bare or qualified name and read its gate state
/// against the expected build — the fleet-roster face of the one naming
/// rule the whole product reads ([`interflow_identity::roster::agent_id_matches`]:
/// exact qualified, or bare by `/`-suffix). More than one match is a
/// name-collision verdict, not a silent first-match.
pub fn leg_verdict(doc: &FleetSnapshotDoc, agent: &str, expected_build: &str) -> LegVerdict {
    let matches = doc
        .agents
        .iter()
        .filter(|a| interflow_identity::roster::agent_id_matches(&a.agent, agent))
        .collect::<Vec<_>>();
    let Some(leg) = matches.first().copied() else {
        return LegVerdict::Absent;
    };
    if matches.len() > 1 {
        return LegVerdict::Ambiguous {
            candidates: matches.iter().map(|a| a.agent.clone()).collect(),
        };
    }
    match (&leg.build, leg.online) {
        (Some(b), true) if b == expected_build => LegVerdict::Matched,
        (build, false) => LegVerdict::Offline {
            build: build.clone(),
        },
        (build, true) => LegVerdict::WrongBuild {
            seen: build.clone(),
        },
    }
}

impl LegVerdict {
    /// The one-line reading for wait progress and the timeout failure.
    pub fn render(&self, agent: &str, expected_build: &str) -> String {
        match self {
            Self::Matched => format!("{agent} online carrying {expected_build}"),
            Self::Absent => format!("{agent} absent from the roster"),
            Self::Offline { build } => format!(
                "{agent} offline (last registered build {})",
                build.as_deref().unwrap_or("unknown")
            ),
            Self::WrongBuild { seen } => format!(
                "{agent} online but carrying {} (expected {expected_build})",
                seen.as_deref().unwrap_or("unknown")
            ),
            Self::Ambiguous { candidates } => format!(
                "bare name {agent} matches several agents ({}) — pass the qualified \
                 workspace/agent id",
                candidates.join(", ")
            ),
        }
    }
}

/// The whole roster, one line per leg — the post-gate reading (presence +
/// build per leg answers the fleet-level acceptance questions directly).
pub fn render_roster(doc: &FleetSnapshotDoc) -> String {
    let mut out = String::new();
    for leg in &doc.agents {
        let _ = writeln!(
            out,
            "  {} · {} · build {}",
            leg.agent,
            if leg.online { "online" } else { "offline" },
            leg.build.as_deref().unwrap_or("unknown"),
        );
    }
    out
}

/// `status wait`: poll until the named leg is online with the expected
/// build, then print the roster; on timeout fail naming the leg, the
/// expected build and the last reading (the exit code is the verdict —
/// "remember to reopen the GUI" lives here, not in the operator).
pub async fn run_wait(
    agent: &str,
    build: &str,
    manifest: &Path,
    issuer: &Path,
    timeout_secs: u64,
) -> interflow_core::error::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let mut last_verdict: Option<LegVerdict> = None;
    let mut last_error: Option<String> = None;
    loop {
        match fetch_fleet_snapshot(manifest, issuer).await {
            Ok((_, doc)) => {
                let verdict = leg_verdict(&doc, agent, build);
                if last_verdict.as_ref() != Some(&verdict) {
                    outln!("waiting: {}", verdict.render(agent, build));
                    last_verdict = Some(verdict.clone());
                }
                if verdict == LegVerdict::Matched {
                    outln!("✔ {} is online carrying {}", agent, build);
                    outln!("roster:");
                    print!("{}", render_roster(&doc));
                    return Ok(());
                }
            }
            Err(e) => {
                // A hub briefly unreachable mid-wait (its own upgrade
                // restart) is a transient, not a verdict — keep polling
                // and carry the error into the timeout message.
                let text = format!("{e}");
                if last_error.as_deref() != Some(text.as_str()) {
                    outln!("waiting: hub unreachable ({text})");
                    last_error = Some(text);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            let reading = match (&last_verdict, &last_error) {
                (Some(v), _) => v.render(agent, build),
                (None, Some(e)) => format!("no snapshot ever succeeded (hub unreachable: {e})"),
                (None, None) => "no reading".to_owned(),
            };
            return Err(interflow_core::error::InterflowError::config(format!(
                "upgrade gate failed: {agent} did not register with build {build} within \
                 {timeout_secs}s — last reading: {reading}"
            )));
        }
        tokio::time::sleep(std::time::Duration::from_secs(WAIT_POLL_SECS)).await;
    }
}

// ---------------------------------------------------------------------------
// The comparison core — pure facts, shared with `doctor link
// --upgrade-check` (which layers verdicts on top).
// ---------------------------------------------------------------------------

/// How one leg's presence changed between the captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceChange {
    /// In both, online throughout.
    Online,
    /// In both, offline throughout.
    Offline,
    /// Was online, reads offline now.
    WentOffline,
    /// Was offline, reads online now.
    CameOnline,
    /// Only in the new capture (joined the fleet / first registration).
    Joined,
    /// Only in the old capture (evicted without re-registering).
    Departed,
}

/// One leg's row in a [`SnapshotDiff`]: only the MOVES are populated —
/// unchanged fields stay `None`/false so a diff reads at a glance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDiff {
    /// Qualified agent id.
    pub agent: String,
    /// Presence move between the captures.
    pub presence: PresenceChange,
    /// Build-string change (`None` = unchanged or unknown on both sides).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_change: Option<BuildChange>,
    /// The leg's build string in the NEWER capture (`None` = not present
    /// there, or an older agent that does not declare) — the summary's
    /// same-string reading works off this, not off the changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_now: Option<String>,
    /// Transport move (`None` = unchanged).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_change: Option<TransportChange>,
    /// The circuit token rotated while the leg stayed — the
    /// re-registration signature (NOT an offline blip: a leg that dropped
    /// and returned as a new circuit is fleet churn the acceptance must
    /// name, per the §10.8 re-registration case).
    pub circuit_rotated: bool,
    /// Pulled-watermark move (`None` = unchanged).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_change: Option<SeenChange>,
    /// Streams that became paused / unpaused between the captures
    /// (planned unavailability moves — first-class diff facts, never
    /// silence). Empty = no move.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paused_streams_now: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resumed_streams_now: Vec<String>,
    /// The maintenance declaration moved (declared or lifted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maintenance_change: Option<MaintenanceChange>,
    /// Whether the leg reads under maintenance in the NEWER capture.
    pub maintenance_now: bool,
    /// Whether the leg reads online in the newer capture.
    pub online_now: bool,
}

/// A maintenance-declaration move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceChange {
    /// Declared between the captures.
    Declared,
    /// Lifted between the captures (operator or the node rejoining).
    Lifted,
}

/// A build-string move; either side may be `None` (an older agent that
/// does not declare, or a leg that lost its live session row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildChange {
    /// The old capture's build string.
    pub from: Option<String>,
    /// The new capture's build string.
    pub to: Option<String>,
}

/// A transport move (an h2 leg that re-registered over QUIC, or back).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportChange {
    /// The old capture's transport.
    pub from: SnapshotTransport,
    /// The new capture's transport.
    pub to: SnapshotTransport,
}

/// A pulled-watermark move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenChange {
    /// The old capture's watermark (None = never pulled at that time).
    pub from: Option<u64>,
    /// The new capture's watermark.
    pub to: Option<u64>,
}

/// The hub half of a [`SnapshotDiff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubDiff {
    /// Serving generation in the old capture (`None` = the hub could not
    /// report it then).
    pub serving_from: Option<u64>,
    /// Serving generation in the new capture.
    pub serving_to: Option<u64>,
    /// Lineage origin in the old capture.
    pub source_from: Option<ServingSource>,
    /// Lineage origin in the new capture.
    pub source_to: Option<ServingSource>,
    /// Anti-rollback floor in the old capture.
    pub floor_from: u64,
    /// Anti-rollback floor in the new capture.
    pub floor_to: u64,
    /// Cumulative evictions in the old capture.
    pub evicted_from: u64,
    /// Cumulative evictions in the new capture.
    pub evicted_to: u64,
    /// Whether the hub's audit sink was writing in the old capture
    /// (`None` = an older hub that does not report the face).
    #[serde(default)]
    pub audit_from: Option<bool>,
    /// Whether the hub's audit sink was writing in the new capture.
    #[serde(default)]
    pub audit_to: Option<bool>,
    /// The newer capture's hub process start instant (`None` = an older
    /// hub that does not report it). A start LATER than the older
    /// capture's `captured_at_unix` means the process behind the two
    /// pictures is not the same one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_process_started: Option<i64>,
    /// Whether the hub restarted between the captures — the direct
    /// process-start evidence, or (on older hubs) a lifetime-scoped
    /// counter moving backwards.
    #[serde(default)]
    pub hub_restarted: bool,
    /// Whether `evicted_total` moved backwards — for a counter documented
    /// monotonic for the process's lifetime, this is the restart
    /// signature, never a decrease.
    #[serde(default)]
    pub counter_reset: bool,
}

impl HubDiff {
    /// Whether the serving generation moved backwards or the hub lost its
    /// lineage between the captures — the acceptance's generation
    /// continuity question.
    pub const fn gen_regression(&self) -> bool {
        match (self.serving_from, self.serving_to) {
            (Some(from), Some(to)) => to < from,
            // Losing the report entirely (a hub that went from serving to
            // nothing) is a regression in everything but the number.
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// Whether the lineage origin flipped to the pack's embedded snapshot.
    pub const fn lineage_lost(&self) -> bool {
        matches!(
            (self.source_from, self.source_to),
            (
                Some(ServingSource::StateLineage),
                Some(ServingSource::PackSnapshot)
            )
        )
    }

    /// Evictions that landed between the captures (the steady-window
    /// acceptance: zero).
    pub const fn evicted_delta(&self) -> u64 {
        self.evicted_to.saturating_sub(self.evicted_from)
    }
}

/// The full comparison of two captures — pure facts, no verdicts (those
/// live with the doctor face; `status diff` renders these as text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    /// The hub's own moves.
    pub hub: HubDiff,
    /// Every leg in either capture, sorted by qualified id.
    pub agents: Vec<AgentDiff>,
}

impl SnapshotDiff {
    /// The distinct build strings among ONLINE legs in the newer capture,
    /// sorted. Acceptance wants exactly one entry — every leg on the same
    /// string.
    pub fn online_builds(&self) -> Vec<String> {
        let mut builds: Vec<String> = self
            .agents
            .iter()
            .filter(|a| a.online_now)
            .filter_map(|a| a.build_now.clone())
            .collect();
        builds.sort();
        builds.dedup();
        builds
    }

    /// Online-leg counts (before, after).
    pub fn online_leg_counts(&self) -> (usize, usize) {
        let before = self
            .agents
            .iter()
            .filter(|a| {
                matches!(
                    a.presence,
                    PresenceChange::Online | PresenceChange::WentOffline
                )
            })
            .count();
        let after = self.agents.iter().filter(|a| a.online_now).count();
        (before, after)
    }
}

/// Compares two captures into pure facts. Deterministic: rows sorted by
/// qualified agent id.
pub fn compare(old: &FleetSnapshotDoc, new: &FleetSnapshotDoc) -> SnapshotDiff {
    let hub = HubDiff {
        serving_from: old.hub.serving_generation,
        serving_to: new.hub.serving_generation,
        source_from: old.hub.serving_source,
        source_to: new.hub.serving_source,
        floor_from: old.hub.floor_generation,
        floor_to: new.hub.floor_generation,
        evicted_from: old.hub.evicted_total,
        evicted_to: new.hub.evicted_total,
        audit_from: old.hub.audit_enabled,
        audit_to: new.hub.audit_enabled,
        hub_process_started: new.hub.process_started_unix,
        hub_restarted: new
            .hub
            .process_started_unix
            .is_some_and(|started| started > old.hub.captured_at_unix)
            || new.hub.evicted_total < old.hub.evicted_total,
        counter_reset: new.hub.evicted_total < old.hub.evicted_total,
    };
    let mut agents: Vec<AgentDiff> = Vec::new();
    for row_old in &old.agents {
        match new.agents.iter().find(|a| a.agent == row_old.agent) {
            Some(row_new) => {
                let presence = match (row_old.online, row_new.online) {
                    (true, true) => PresenceChange::Online,
                    (false, false) => PresenceChange::Offline,
                    (true, false) => PresenceChange::WentOffline,
                    (false, true) => PresenceChange::CameOnline,
                };
                agents.push(AgentDiff {
                    agent: row_old.agent.clone(),
                    presence,
                    build_change: (row_old.build != row_new.build).then(|| BuildChange {
                        from: row_old.build.clone(),
                        to: row_new.build.clone(),
                    }),
                    build_now: row_new.build.clone(),
                    transport_change: (row_old.transport != row_new.transport).then(|| {
                        TransportChange {
                            from: row_old.transport.unwrap_or(SnapshotTransport::H2),
                            to: row_new.transport.unwrap_or(SnapshotTransport::H2),
                        }
                    }),
                    circuit_rotated: row_old.circuit.is_some()
                        && row_new.circuit.is_some()
                        && row_old.circuit != row_new.circuit,
                    seen_change: (row_old.seen_generation != row_new.seen_generation).then_some(
                        SeenChange {
                            from: row_old.seen_generation,
                            to: row_new.seen_generation,
                        },
                    ),
                    paused_streams_now: row_new
                        .paused_streams
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|name| {
                            !row_old
                                .paused_streams
                                .as_ref()
                                .is_some_and(|old| old.iter().any(|n| n == name))
                        })
                        .collect(),
                    resumed_streams_now: row_old
                        .paused_streams
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|name| {
                            !row_new
                                .paused_streams
                                .as_ref()
                                .is_some_and(|new| new.iter().any(|n| n == name))
                        })
                        .collect(),
                    maintenance_change: match (
                        row_old.maintenance.unwrap_or(false),
                        row_new.maintenance.unwrap_or(false),
                    ) {
                        (false, true) => Some(MaintenanceChange::Declared),
                        (true, false) => Some(MaintenanceChange::Lifted),
                        _ => None,
                    },
                    maintenance_now: row_new.maintenance.unwrap_or(false),
                    online_now: row_new.online,
                });
            }
            None => agents.push(AgentDiff {
                agent: row_old.agent.clone(),
                presence: PresenceChange::Departed,
                build_change: None,
                build_now: None,
                transport_change: None,
                circuit_rotated: false,
                seen_change: None,
                paused_streams_now: Vec::new(),
                resumed_streams_now: Vec::new(),
                maintenance_change: None,
                maintenance_now: false,
                online_now: false,
            }),
        }
    }
    for row_new in &new.agents {
        if !old.agents.iter().any(|a| a.agent == row_new.agent) {
            agents.push(AgentDiff {
                agent: row_new.agent.clone(),
                presence: PresenceChange::Joined,
                build_change: None,
                build_now: row_new.build.clone(),
                transport_change: None,
                circuit_rotated: false,
                seen_change: None,
                paused_streams_now: Vec::new(),
                resumed_streams_now: Vec::new(),
                maintenance_change: None,
                maintenance_now: row_new.maintenance.unwrap_or(false),
                online_now: row_new.online,
            });
        }
    }
    agents.sort_by(|a, b| a.agent.cmp(&b.agent));
    SnapshotDiff { hub, agents }
}

// ---------------------------------------------------------------------------
// The human reading.
// ---------------------------------------------------------------------------

const fn transport_str(transport: SnapshotTransport) -> &'static str {
    match transport {
        SnapshotTransport::Quic => "quic",
        SnapshotTransport::H2 => "h2",
    }
}

const fn source_str(source: ServingSource) -> &'static str {
    match source {
        ServingSource::StateLineage => "state lineage",
        ServingSource::PackSnapshot => "pack snapshot",
    }
}

/// The upgrade-acceptance reading of a [`SnapshotDiff`]: generation
/// continuity (with the lineage-loss warning AND its direction caveat —
/// the warning targets the low-generation deadlock shape; a hub serving
/// ABOVE the old lineage re-converges), per-leg moves, evictions, and the
/// same-build-string summary.
pub fn render_diff_text(diff: &SnapshotDiff) -> String {
    let mut out = String::new();
    let hub = &diff.hub;
    let from = hub
        .serving_from
        .map_or_else(|| "unreported".to_owned(), |g| g.to_string());
    let to = hub
        .serving_to
        .map_or_else(|| "unreported".to_owned(), |g| g.to_string());
    use std::fmt::Write as _;
    let _ = writeln!(out, "hub:");
    let _ = writeln!(out, "  serving gen {from} → {to}");
    if hub.lineage_lost() {
        let forward = matches!((hub.serving_from, hub.serving_to), (Some(a), Some(b)) if b >= a);
        let caveat = if forward {
            " — forward move: re-publishing above the old lineage re-converges, the \
             warning targets a LOW-generation deadlock"
        } else {
            " — check whether state/ was expected to survive the upgrade"
        };
        let _ = writeln!(
            out,
            "  ⚠ lineage origin state lineage → pack snapshot{caveat}"
        );
    } else if let Some(source) = hub.source_to {
        let _ = writeln!(out, "  lineage origin: {} (held)", source_str(source));
    }
    if hub.gen_regression() {
        let _ = writeln!(out, "  ⚠ serving generation moved BACKWARDS");
    }
    if hub.hub_restarted {
        let evidence = hub.hub_process_started.map_or_else(
            || "a lifetime counter moved backwards".to_owned(),
            |started| format!("the process behind the newer capture started at {started}"),
        );
        let _ = writeln!(out, "  ⚠ hub restarted between the captures ({evidence})");
    }
    let _ = writeln!(out, "  floor {} → {}", hub.floor_from, hub.floor_to);
    let delta = hub.evicted_delta();
    match delta {
        0 if hub.counter_reset => {
            let _ = writeln!(
                out,
                "  evictions {} → {} (counter reset by hub restart — the newer picture is \
                 a younger process, not a steady window)",
                hub.evicted_from, hub.evicted_to
            );
        }
        0 => {
            let _ = writeln!(
                out,
                "  evictions {} → {} (steady window)",
                hub.evicted_from, hub.evicted_to
            );
        }
        n => {
            let _ = writeln!(
                out,
                "  ⚠ evictions {} → {} (+{n} landed between the captures — find the \
                 eviction reason in the hub journal: journalctl -u <hub> | grep evicted)",
                hub.evicted_from, hub.evicted_to
            );
        }
    }

    let _ = writeln!(out, "legs:");
    for leg in &diff.agents {
        let marker = match leg.presence {
            PresenceChange::Online | PresenceChange::Offline => " ",
            PresenceChange::WentOffline => "↓",
            PresenceChange::CameOnline => "↑",
            PresenceChange::Joined => "+",
            PresenceChange::Departed => "-",
        };
        let mut line = format!("{marker} {}", leg.agent);
        // (std::fmt::Write is imported at fn top; reuse it for the appends.)
        if let Some(build) = &leg.build_change {
            let from = build.from.as_deref().unwrap_or("unknown");
            let to = build.to.as_deref().unwrap_or("unknown");
            let _ = write!(line, ": build {from} → {to}");
            if to.contains("-dirty") {
                line.push_str(" ⚠ DIRTY build — an amber string voids the leg for acceptance");
            }
        }
        if let Some(transport) = &leg.transport_change {
            let _ = write!(
                line,
                "; transport {} → {}",
                transport_str(transport.from),
                transport_str(transport.to)
            );
        }
        if leg.circuit_rotated {
            line.push_str("; re-registered (circuit rotated — fleet churn, not an offline blip)");
        }
        match leg.presence {
            PresenceChange::WentOffline => line.push_str(": went OFFLINE"),
            PresenceChange::CameOnline => line.push_str(": back ONLINE"),
            PresenceChange::Joined => line.push_str(": joined the fleet"),
            PresenceChange::Departed => line.push_str(": departed (no live registration)"),
            _ => {}
        }
        let _ = writeln!(out, "{line}");
        // Planned-unavailability moves are first-class facts (yellow), so
        // a diff never mistakes a declared pause for an anomaly — nor
        // stays silent about one landing.
        if !leg.paused_streams_now.is_empty() {
            let _ = writeln!(
                out,
                "  ⚠ streams paused (planned): {}",
                leg.paused_streams_now.join(", ")
            );
        }
        if !leg.resumed_streams_now.is_empty() {
            let _ = writeln!(
                out,
                "  ⚠ streams resumed: {}",
                leg.resumed_streams_now.join(", ")
            );
        }
        match leg.maintenance_change {
            Some(MaintenanceChange::Declared) => {
                let _ = writeln!(
                    out,
                    "  ⚠ maintenance declared — the leg's absence is expected, not an accident"
                );
            }
            Some(MaintenanceChange::Lifted) => {
                let _ = writeln!(
                    out,
                    "  ⚠ maintenance lifted (operator or the node rejoining)"
                );
            }
            None => {}
        }
    }

    let (before, after) = diff.online_leg_counts();
    let builds = diff.online_builds();
    let builds_text = if builds.is_empty() {
        "none reported".to_owned()
    } else {
        builds.join(", ")
    };
    let dirty = builds.iter().filter(|b| b.contains("-dirty")).count();
    let uniform = if builds.len() <= 1 {
        "uniform"
    } else {
        "⚠ MIXED build strings"
    };
    let dirty_text = if dirty == 0 {
        "zero dirty".to_owned()
    } else {
        format!("⚠ {dirty} dirty string(s)")
    };
    let _ = writeln!(
        out,
        "summary: online {before} → {after} · builds [{builds_text}] ({uniform}, {dirty_text})"
    );
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn doc(
        generation: u64,
        agents: Vec<interflow_mesh::hub::snapshot::FleetSnapshotAgent>,
    ) -> FleetSnapshotDoc {
        FleetSnapshotDoc {
            format_version: 1,
            snapshot_schema: FLEET_SNAPSHOT_SCHEMA_VERSION,
            hub: interflow_mesh::hub::snapshot::FleetSnapshotHub {
                crl_last_success_unix: None,
                crl_failures_total: None,
                crl_last_reload_unix: None,
                route_breakers_open: vec![],
                watchers: vec![],
                proposals_pending: None,
                streams_in_flight_total: None,
                stream_limits: None,
                node: Some("promptcn".into()),
                serving_generation: Some(generation),
                serving_source: Some(ServingSource::StateLineage),
                floor_generation: generation,
                evicted_total: 0,
                crl_numbers: std::collections::BTreeMap::new(),
                handshake_failures: vec![],
                audit_enabled: Some(true),
                process_started_unix: None,
                captured_at_unix: 0,
            },
            agents,
        }
    }

    fn leg(
        agent: &str,
        online: bool,
        build: Option<&str>,
        circuit: &str,
    ) -> interflow_mesh::hub::snapshot::FleetSnapshotAgent {
        interflow_mesh::hub::snapshot::FleetSnapshotAgent {
            crl_last_success_unix: None,
            crl_failures_total: None,
            pending_ops: None,
            streams_in_flight: None,
            streams: vec![],
            leaf_not_before_unix: None,
            leaf_not_after_unix: None,
            credential_mode: None,
            credential_last_seen_unix: None,
            connection: None,
            renewal_backoff_failures: None,
            renewal_backoff_max_today: None,
            agent: agent.to_owned(),
            online,
            seen_generation: Some(15),
            last_pull_unix: None,
            build: build.map(str::to_owned),
            transport: Some(SnapshotTransport::Quic),
            circuit: Some(circuit.repeat(16)),
            paused_streams: None,
            maintenance: None,
        }
    }

    /// The §10.8 acceptance reading, end to end: build upgrades per leg,
    /// generation continuity, a re-registration named as circuit rotation
    /// (not an offline blip), a departed leg, eviction movement, and the
    /// same-build summary.
    #[test]
    fn upgrade_diff_full_reading() {
        let old = doc(
            15,
            vec![
                leg("main/lan-a", true, Some("2026-10-11_b9aab4a"), "aa"),
                leg("main/lan-b", true, Some("2026-10-11_b9aab4a"), "bb"),
                leg("main/lan-gone", false, Some("2026-10-10_0000000"), "cc"),
            ],
        );
        let mut new = doc(
            15,
            vec![
                leg("main/lan-a", true, Some("2026-10-12_bf11cd8"), "aa"),
                // lan-b re-registered: new circuit, same identity.
                leg("main/lan-b", true, Some("2026-10-12_bf11cd8"), "dd"),
                leg("main/lan-new", true, Some("2026-10-12_bf11cd8"), "ee"),
            ],
        );
        new.hub.evicted_total = 2;

        let diff = compare(&old, &new);
        assert!(!diff.hub.gen_regression(), "15 → 15 is continuity");
        assert_eq!(diff.hub.evicted_delta(), 2);
        assert!(!diff.hub.lineage_lost());

        let by = |agent: &str| diff.agents.iter().find(|a| a.agent == agent).unwrap();
        assert_eq!(by("main/lan-a").presence, PresenceChange::Online);
        assert_eq!(
            by("main/lan-a")
                .build_change
                .as_ref()
                .unwrap()
                .to
                .as_deref(),
            Some("2026-10-12_bf11cd8")
        );
        let lan_b = by("main/lan-b");
        assert!(
            lan_b.circuit_rotated,
            "a new circuit on the same leg is churn"
        );
        assert_eq!(by("main/lan-gone").presence, PresenceChange::Departed);
        assert_eq!(by("main/lan-new").presence, PresenceChange::Joined);

        let text = render_diff_text(&diff);
        assert!(text.contains("15 → 15"), "generation continuity: {text}");
        assert!(
            text.contains("+2 landed"),
            "eviction movement named: {text}"
        );
        assert!(text.contains("re-registered (circuit rotated"), "{text}");
        assert!(text.contains("main/lan-new: joined"), "{text}");
        assert!(text.contains("main/lan-gone: departed"), "{text}");
    }

    /// A restart between the captures is a NAMED fact, never a misread
    /// "steady window": `evicted_total` is monotonic for the hub process's
    /// lifetime, so `1 → 0` means the newer picture is a younger process
    /// (2026-11-29: the upgrade's own hub restart reset the counter and
    /// the diff read as a decrease). Direct process-start evidence names
    /// the restart even when no counter moved.
    #[test]
    fn a_hub_restart_between_captures_is_named_not_misread() {
        // The incident shape: baseline evicted 1, hub restarted, final 0.
        let mut old = doc(15, vec![]);
        old.hub.evicted_total = 1;
        old.hub.captured_at_unix = 1_760_000_000;
        let mut new = doc(15, vec![]);
        new.hub.evicted_total = 0;
        new.hub.process_started_unix = Some(1_760_000_060);
        new.hub.captured_at_unix = 1_760_000_120;

        let diff = compare(&old, &new);
        assert!(diff.hub.counter_reset, "1 → 0 on a monotonic counter");
        assert!(diff.hub.hub_restarted);
        assert_eq!(diff.hub.hub_process_started, Some(1_760_000_060));
        let text = render_diff_text(&diff);
        assert!(
            text.contains("counter reset by hub restart"),
            "the reset is named: {text}"
        );
        assert!(
            text.contains("hub restarted between the captures"),
            "the restart is its own line: {text}"
        );
        assert!(
            !text.contains("(steady window)"),
            "a reset is not a steady window: {text}"
        );

        // Direct evidence without a counter move: same counts, but the
        // process behind the newer capture started after the older one.
        let mut new2 = doc(15, vec![]);
        new2.hub.evicted_total = 1;
        new2.hub.process_started_unix = Some(1_760_000_060);
        new2.hub.captured_at_unix = 1_760_000_120;
        let diff2 = compare(&old, &new2);
        assert!(!diff2.hub.counter_reset);
        assert!(
            diff2.hub.hub_restarted,
            "process-start evidence alone names the restart"
        );
        let text2 = render_diff_text(&diff2);
        assert!(
            text2.contains("hub restarted between the captures"),
            "{text2}"
        );
        assert!(
            text2.contains("(steady window)"),
            "same-process counts over a restart are still steady: {text2}"
        );

        // No restart, no reset: the plain steady window wording stands.
        let mut new3 = doc(15, vec![]);
        new3.hub.evicted_total = 1;
        new3.hub.process_started_unix = Some(1_759_000_000);
        new3.hub.captured_at_unix = 1_760_000_120;
        let diff3 = compare(&old, &new3);
        assert!(!diff3.hub.counter_reset && !diff3.hub.hub_restarted);
        assert!(render_diff_text(&diff3).contains("(steady window)"));
    }

    /// The lineage-loss warning fires on the origin flip, and the §10.7
    /// direction caveat distinguishes a forward move from the deadlock
    /// shape.
    #[test]
    fn lineage_loss_direction_caveat() {
        let mut old = doc(12, vec![]);
        old.hub.serving_source = Some(ServingSource::StateLineage);
        // The deadlock shape: serving BELOW the old lineage.
        let mut low = doc(10, vec![]);
        low.hub.serving_source = Some(ServingSource::PackSnapshot);
        let low_diff = compare(&old, &low);
        assert!(low_diff.hub.lineage_lost() && low_diff.hub.gen_regression());
        let low_text = render_diff_text(&low_diff);
        assert!(
            low_text.contains("state/ was expected to survive"),
            "{low_text}"
        );

        // The forward move: pack snapshot ABOVE the old lineage.
        let mut high = doc(14, vec![]);
        high.hub.serving_source = Some(ServingSource::PackSnapshot);
        let high_diff = compare(&old, &high);
        assert!(high_diff.hub.lineage_lost() && !high_diff.hub.gen_regression());
        let high_text = render_diff_text(&high_diff);
        assert!(high_text.contains("forward move"), "{high_text}");
    }

    /// Snapshot files round-trip through the envelope (the wire document
    /// stays pristine inside it).
    #[test]
    fn snapshot_file_round_trip() {
        let file = SnapshotFile {
            cli_build: "0.9.0 (2026-10-13_abcdef1)".to_owned(),
            hub_endpoint: "mesh.example.com:6666".to_owned(),
            snapshot: doc(15, vec![leg("main/lan-a", true, None, "aa")]),
        };
        let json = serde_json::to_string(&file).unwrap();
        let back: SnapshotFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, file);
    }

    /// The wait gate's verdict core: exact and bare-name matching, the
    /// four readings, and the bare-name collision verdict (a collision is
    /// named, never a silent first match).
    #[test]
    fn leg_verdict_readings() {
        let d = doc(
            15,
            vec![
                leg("main/lan-a", true, Some("2026-10-12_bf11cd8"), "aa"),
                leg("main/lan-b", false, Some("2026-10-11_b9aab4a"), "bb"),
                leg("main/lan-c", true, None, "cc"),
                leg("other/lan-a", true, Some("2026-10-12_bf11cd8"), "dd"),
            ],
        );
        assert_eq!(
            leg_verdict(&d, "main/lan-a", "2026-10-12_bf11cd8"),
            LegVerdict::Matched
        );
        assert_eq!(
            leg_verdict(&d, "lan-b", "2026-10-12_bf11cd8"),
            LegVerdict::Offline {
                build: Some("2026-10-11_b9aab4a".to_owned())
            }
        );
        assert_eq!(
            leg_verdict(&d, "lan-c", "2026-10-12_bf11cd8"),
            LegVerdict::WrongBuild { seen: None }
        );
        assert_eq!(
            leg_verdict(&d, "lan-gone", "2026-10-12_bf11cd8"),
            LegVerdict::Absent
        );
        assert_eq!(
            leg_verdict(&d, "lan-a", "2026-10-12_bf11cd8"),
            LegVerdict::Ambiguous {
                candidates: vec!["main/lan-a".to_owned(), "other/lan-a".to_owned()]
            }
        );
    }

    /// A capture written before the snapshot schema counter existed (and
    /// under an older pack epoch) still loads and diffs: the observation
    /// record's compatibility is its own schema, not the pack epoch.
    #[test]
    fn legacy_snapshot_file_loads_across_epochs() {
        let d = doc(
            15,
            vec![leg("main/lan-a", true, Some("2026-12-01_abc1234"), "aa")],
        );
        let mut value = serde_json::to_value(SnapshotFile {
            snapshot: d,
            cli_build: "0.13.0 (2026-12-01_971381d)".to_owned(),
            hub_endpoint: "https://hub.test:7443".to_owned(),
        })
        .unwrap();
        let snapshot = value["snapshot"].as_object_mut().unwrap();
        snapshot.remove("snapshot_schema");
        snapshot["format_version"] = serde_json::json!(3);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        std::fs::write(&path, value.to_string()).unwrap();

        let file = load_snapshot_file(&path).unwrap();
        assert_eq!(file.snapshot.snapshot_schema, 0);
        let diff = compare(&file.snapshot, &file.snapshot);
        assert_eq!(diff.agents.len(), 1, "the diff core consumes it normally");
    }

    /// A file written by a newer snapshot schema is refused by name — never
    /// guessed at.
    #[test]
    fn newer_snapshot_schema_is_refused_by_name() {
        let mut value = serde_json::to_value(SnapshotFile {
            snapshot: doc(15, vec![]),
            cli_build: "x".to_owned(),
            hub_endpoint: "y".to_owned(),
        })
        .unwrap();
        value["snapshot"]["snapshot_schema"] = serde_json::json!(FLEET_SNAPSHOT_SCHEMA_VERSION + 1);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("future.json");
        std::fs::write(&path, value.to_string()).unwrap();

        let err = load_snapshot_file(&path).unwrap_err().to_string();
        assert!(err.contains("snapshot schema"), "{err}");
        assert!(err.contains("newer than this CLI"), "{err}");
    }
}
