//! The hub floor watcher — the deployment-scoped background task that
//! keeps the GUI's fleet read model honest about EXTERNAL writers
//!
//! The composed fleet (`fleet_overview`) is a pull over the hub's
//! `/policy/floor`; the hub carries no push channel of its own, so a
//! pause issued from a terminal, a maintenance declaration, or another
//! operator's publish would land in a view that never re-reads. The
//! watcher closes that gap within the push-not-poll contract: it holds
//! one blocking watch on the hub's floor VERSION (`GET
//! /policy/floor/version?since=N&wait_secs=S` — the invalidation signal,
//! not the payload), and on every advance emits [`contract::HubFloorEvent`]
//! — the frontend's deployment scope answers with one re-pull.
//!
//! Lifecycle: started when a deployment opens (and on the mount-restore
//! of a remembered one), stopped on close; a new start pre-empts the
//! previous task. Every stop — close, pre-empt, and the forget that
//! archives the tree — goes through [`Watcher::stop`]: abort + a BOUNDED
//! join for the in-flight cycle, because a watcher mid-cycle holds files
//! OPEN inside its deployment tree, and Windows refuses to rename a
//! directory while any handle inside it exists. A watcher leaves its
//! AppState slot only by a confirmed stop; one that outlives the budget
//! goes BACK into the slot with an honest error, so no zombie task can
//! exist outside it
//! Reachability: a failed cycle (hub down, dial error,
//! version skew against an older hub) backs off 3s → 30s and retries —
//! a hub that comes back answers the next cycle with a diverged version
//! (its in-memory clock resets on restart), so catch-up is one cycle,
//! never a missed change. A manifest that names no hub endpoint parks
//! the loop at the backoff cap (the manifest may gain one); so does a
//! machine with no issuer material (agent-only — importing a node pack
//! self-heals the next cycle, and the parked cycle costs one directory
//! probe, never a dial). Dial failures warn once per distinct cause and
//! repeat at debug — the never-mint observation contract itself lives in
//! `plan.rs` (2026-11-13 trust-anchor backlog).

use std::sync::{Arc, Mutex};
use tauri::AppHandle;

/// The hold each watch cycle asks the hub for (the server clamps at 30s;
/// the cycle's overall budget is this + dial margin, see
/// `watch_floor_version`).
const WATCH_WAIT_SECS: u64 = 25;
/// Reconnect backoff after a failed cycle; doubles to the cap, resets on
/// the first success.
const BACKOFF_START: std::time::Duration = std::time::Duration::from_secs(3);
const BACKOFF_CAP: std::time::Duration = std::time::Duration::from_secs(30);
/// The budget every [`Watcher::stop`] joins an in-flight cycle under.
/// Abort lands at the cycle's next await point, so seconds suffice for
/// the honest case; the budget exists to report the exceptional one
/// ("did not quiet down") instead of hard-waiting on it.
pub const QUIESCE_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

// ---------------------------------------------------------------------------
// The hub face record — the machine's memory of its latest observation
// ---------------------------------------------------------------------------

/// What the open scope's dial LAST said, distilled to its verdict. Every
/// dial (the watcher's cycle, `fleet_overview`'s pull) overwrites this;
/// commands that need the fact without dialing read it — `deployment_list`
/// turns a recorded trust-mismatch into the stranded role, so the poison
/// copy home-win carried becomes NAMABLE in the list the switcher renders
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubFaceKind {
    NotDeclared,
    NeverConfigured,
    MaterialUnusable,
    TrustMismatch,
    Unreachable,
    Reached,
}

impl HubFaceKind {
    /// The distillation of one dial outcome — same vocabulary as the
    /// observation DTO, minus the payloads.
    pub const fn of<T>(outcome: &interflow_cli::plan::HubDialOutcome<T>) -> Self {
        use interflow_cli::plan::HubDialOutcome;
        match outcome {
            HubDialOutcome::NoEndpoint => Self::NotDeclared,
            HubDialOutcome::NeverConfigured => Self::NeverConfigured,
            HubDialOutcome::MaterialUnusable(_) => Self::MaterialUnusable,
            HubDialOutcome::TrustMismatch(_) => Self::TrustMismatch,
            HubDialOutcome::Unreachable(_) => Self::Unreachable,
            HubDialOutcome::Reached { .. } => Self::Reached,
        }
    }
}

/// One recorded observation: which deployment it was made against (the
/// probe's root spelling), the verdict, and when.
#[derive(Debug, Clone)]
pub struct HubFaceRecord {
    pub deployment_root: String,
    pub kind: HubFaceKind,
    pub at: std::time::Instant,
}

/// The shared slot the record lives in. A dedicated `Arc<Mutex<..>>`, NOT
/// an AppState field grab: the watcher task holds this across long awaits
/// and must never contend the app-wide lock the node manager rides.
pub type HubFaceSlot = Arc<Mutex<Option<HubFaceRecord>>>;

/// Records one observation; a poisoned lock (a panic mid-write) leaves the
/// previous record standing — the honest stale fact, never a wedged GUI.
pub fn record_face(slot: &HubFaceSlot, deployment_root: &str, kind: HubFaceKind) {
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(HubFaceRecord {
            deployment_root: deployment_root.to_owned(),
            kind,
            at: std::time::Instant::now(),
        });
    }
}

/// The loop's advance decision, split out so tests pin the contract:
/// the watcher's `since` moves to the answer and emits exactly when the
/// two diverge (equality = the hold ran out unchanged; ANY divergence —
/// ahead or behind — is a change, which is what makes a hub restart
/// self-healing instead of wedging the watcher at a stale `since`).
const fn advance(since: u64, answer: u64) -> (u64, bool) {
    if answer == since {
        (since, false)
    } else {
        (answer, true)
    }
}

/// Emits one advance to the frontend (see [`contract::HubFloorEvent`]).
fn emit_hub_floor(app: &AppHandle, version: u64) {
    use tauri_specta::Event;
    let _ = crate::contract::HubFloorEvent {
        version: u32::try_from(version).unwrap_or(u32::MAX),
    }
    .emit(app);
}

/// The watcher's owned lifecycle handle: the task plus the tree it
/// opens files in. The tree is the reason this is a type and not a bare
/// [`tauri::async_runtime::JoinHandle`] — a stop that must precede a
/// rename of the tree (forget) finds its watcher BY that tree, and the
/// bounded join in [`Watcher::stop`] is the only Windows-honest way to
/// know the tree's files are closed.
pub struct Watcher {
    /// The deployment root whose manifest/issuer every cycle opens (the
    /// spelling `deployment_set_current` persisted — component-wise
    /// comparison against a probe of the same pipeline matches it).
    pub(crate) deployment_root: String,
    pub(crate) handle: tauri::async_runtime::JoinHandle<()>,
}

impl Watcher {
    /// Spawns the watcher task for one deployment's (manifest, issuer)
    /// pair. Seeding `since = 0` makes the FIRST cycle answer immediately
    /// (0 diverges from any live clock) — opening a deployment buys one
    /// fresh floor read right away, which also surfaces whatever changed
    /// while the app was closed. Stopping is [`Watcher::stop`] — abort
    /// plus a bounded join, never a fire-and-forget abort.
    ///
    /// Every resolved cycle also records its verdict into the hub face slot
    /// (see [`HubFaceRecord`]) — the watcher is the machine's most frequent
    /// observer, so the record it leaves behind is the fact
    /// `deployment_list` reads to name a trust-mismatched copy stranded
    /// without dialing anything itself.
    pub fn spawn(
        app: AppHandle,
        manifest: std::path::PathBuf,
        issuer: std::path::PathBuf,
        face: HubFaceSlot,
        deployment_root: String,
    ) -> Self {
        Self {
            handle: spawn_watcher(app, manifest, issuer, face, deployment_root.clone()),
            deployment_root,
        }
    }

    /// Whether this watcher's cycles open files inside `root` — the
    /// forget's match: only a watcher observing the tree being archived
    /// must quiet before its rename.
    pub fn observes(&self, root: &std::path::Path) -> bool {
        std::path::Path::new(&self.deployment_root) == root
    }

    /// Aborts the task and joins it under `budget`. `Ok(())` = the task
    /// is dead and its files are closed (it finished, or the abort landed
    /// at the in-flight cycle's next await point). `Err(self)` = the
    /// cycle outlived the budget — the caller puts the watcher BACK into
    /// its slot and reports honestly; the task keeps dying, and the next
    /// stop joins what is left of it.
    pub async fn stop(self, budget: std::time::Duration) -> Result<(), Self> {
        let Self {
            deployment_root,
            mut handle,
        } = self;
        handle.abort();
        // A borrowed await: on Elapsed the handle is still ours to hand
        // back to the caller's slot — the restore-on-timeout contract
        // needs the handle to survive the timeout that failed it.
        if tokio::time::timeout(budget, &mut handle).await.is_ok() {
            Ok(())
        } else {
            Err(Self {
                deployment_root,
                handle,
            })
        }
    }
}

/// The task body [`Watcher::spawn`] runs (see its doc for the cycle
/// semantics); private because the lifecycle face is the `Watcher` type.
fn spawn_watcher(
    app: AppHandle,
    manifest: std::path::PathBuf,
    issuer: std::path::PathBuf,
    face: HubFaceSlot,
    deployment_root: String,
) -> tauri::async_runtime::JoinHandle<()> {
    tauri::async_runtime::spawn(async move {
        let mut since = 0_u64;
        let mut backoff = BACKOFF_START;
        // Warn-once per distinct dial cause (the policy watcher's
        // discipline): the first failure of a cause warns, a CAUSE CHANGE
        // warns again, repeats stay at debug, success resets. A mis-anchored
        // machine retried every 30s must not log like a metronome — but a
        // new failure shape must never look like silence (2026-10-07
        // lesson; 2026-11-13 trust-anchor backlog).
        let mut warned_cause: Option<String> = None;
        loop {
            // One cycle as a plain await on this runtime: the CLI plumbing
            // mints a throwaway control credential per cycle (1h TTL, so
            // nothing outlives its credential) and the hold runs as a
            // native future — the mesh layer's own `wait_secs + 10s`
            // budget bounds it (the 2026-11-13 rebuild removed the
            // dedicated-thread bridge; see plan.rs). The dial never mints
            // realm material (the no-mint contract; see plan.rs).
            let cycle = interflow_cli::plan::hub_floor_watch_cycle(
                &manifest,
                &issuer,
                since,
                WATCH_WAIT_SECS,
            )
            .await;
            // A resolved cycle is a verdict (even the parked shapes); only
            // a LOCAL failure (manifest unreadable) leaves the previous
            // record standing.
            if let Ok(outcome) = &cycle {
                record_face(&face, &deployment_root, HubFaceKind::of(outcome));
            }
            match cycle {
                Ok(interflow_cli::plan::HubDialOutcome::Reached { value, .. }) => {
                    let (next, changed) = advance(since, value);
                    if changed {
                        tracing::debug!(node = "gui", "hub floor advanced {since} → {value}");
                        emit_hub_floor(&app, value);
                        since = next;
                    }
                    backoff = BACKOFF_START;
                    warned_cause = None;
                }
                Ok(
                    interflow_cli::plan::HubDialOutcome::NoEndpoint
                    | interflow_cli::plan::HubDialOutcome::NeverConfigured,
                ) => {
                    // No endpoint to watch, or no issuer material on this
                    // machine (agent-only — the observation banner says so;
                    // importing a node pack self-heals this within one cap
                    // period). Park at the cap: never-configured cycles cost
                    // one directory probe, not a dial — the hub journal
                    // hears nothing.
                    tokio::time::sleep(BACKOFF_CAP).await;
                }
                Ok(
                    outcome @ (interflow_cli::plan::HubDialOutcome::MaterialUnusable(_)
                    | interflow_cli::plan::HubDialOutcome::TrustMismatch(_)
                    | interflow_cli::plan::HubDialOutcome::Unreachable(_)),
                ) => {
                    let (cause, error) = match outcome {
                        interflow_cli::plan::HubDialOutcome::MaterialUnusable(e) => {
                            ("material-unusable", e)
                        }
                        interflow_cli::plan::HubDialOutcome::TrustMismatch(e) => {
                            ("trust-mismatch", e)
                        }
                        interflow_cli::plan::HubDialOutcome::Unreachable(e) => ("unreachable", e),
                        _ => unreachable!("the outer arm guarantees a failure variant"),
                    };
                    if warned_cause.as_deref().is_none_or(|w| w != cause) {
                        tracing::warn!(
                            node = "gui",
                            "hub floor watch dial failed ({cause}): {error} — retrying with \
                             backoff (repeats stay at debug)"
                        );
                        warned_cause = Some(cause.to_owned());
                    } else {
                        tracing::debug!(
                            node = "gui",
                            "hub floor watch dial failed again ({cause}): {error}"
                        );
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_CAP);
                }
                Err(e) => {
                    tracing::debug!(node = "gui", "hub floor watch cycle failed: {e}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(BACKOFF_CAP);
                }
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn advance_moves_and_emits_exactly_on_divergence() {
        // Unchanged hold: nothing to say.
        assert_eq!(advance(7, 7), (7, false));
        // Ahead: the ordinary advance.
        assert_eq!(advance(7, 9), (9, true));
        // Behind (a hub restart reset its clock): still a change — the
        // watcher must re-read, not wedge.
        assert_eq!(advance(7, 2), (2, true));
        // The seed: 0 against any live clock is an immediate advance.
        assert_eq!(advance(0, 0), (0, false));
        assert_eq!(advance(0, 1), (1, true));
    }
}
