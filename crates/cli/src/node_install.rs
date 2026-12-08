//! `interflow-cli node install` — install (or upgrade) a node pack onto this
//! server.
//!
//! The pack is self-describing: its kind, node name and mesh role derive the
//! systemd unit (via [`crate::render`]), so a server never needs the
//! manifest. This command is the *only* writer and enabler of node units —
//! `install.sh` deliberately installs none (the pack landing is what binds
//! a node to a machine). Idempotent by design:
//!
//! - first run  — creates the layout, installs the pack, enables + starts
//!   the unit (systemd's `Type=notify` start job blocks until the engine
//!   itself signals `READY=1`, or fails after `TimeoutStartSec`);
//! - re-run     — stops the unit, swaps in the new pack through the publish
//!   primitive (previous install moves to `<kind>-<node>.previous`),
//!   starts it again, same readiness contract; installing moves FORWARD
//!   only — a lower generation is refused unless `--allow-downgrade` names
//!   the rollback explicitly;
//! - user/group creation never duplicates (same guard as `install.sh`).
//!
//! There is deliberately no readiness probing here: the engines state their
//! own readiness (`sd_notify`), so install learns it from systemd's start
//! job instead of manufacturing TCP connections against the just-started
//! listeners (which used to surface as misleading `TLS handshake failed`
//! warnings in the node's own logs).
//!
//! System paths (the default root `/srv/interflow` + `/etc/systemd/system`)
//! require root; `--root <dir>` selects a self-contained layout for tests
//! and containers, skipping user/systemctl management entirely.

use crate::render;
use interflow_identity::pack::CredentialPack;
use interflow_identity::pack::PackKind;
use interflow_identity::pack::publish::{self, BackupPolicy, Ownership};
use std::path::{Path, PathBuf};

/// The unit-management boundary install and retire run against.
///
/// Production resolves [`RealSystemctl`]; tests inject a recording fake to
/// assert the ORDER contracts the report face cannot see: an active unit
/// is stopped BEFORE the pack is swapped and started AFTER it, a failed
/// publish brings the stopped unit back before reporting, and the
/// ownership lookup happens before anything is stopped at all (a lookup
/// failure leaves the machine exactly as it was).
pub trait ServiceControl {
    /// Whether this host manages units for this layout. Production: the
    /// system layout on a systemd box (`systemctl --version` answers).
    /// An injected fake answers for itself, so a `--root` layout can
    /// walk the full service path in tests.
    fn manages(&self, system_layout: bool) -> bool;
    /// Whether the unit is currently active (the stop-precondition).
    fn is_active(&self, unit: &str) -> bool;
    fn stop(&self, unit: &str) -> interflow_core::error::Result<()>;
    fn start(&self, unit: &str) -> interflow_core::error::Result<()>;
    fn restart(&self, unit: &str) -> interflow_core::error::Result<()>;
    fn daemon_reload(&self) -> interflow_core::error::Result<()>;
    fn enable_now(&self, unit: &str) -> interflow_core::error::Result<()>;
    fn disable_now(&self, unit: &str) -> interflow_core::error::Result<()>;
    /// Resolves the service user the published tree belongs to:
    /// `id -u`/`id -g` on the system layout, [`Ownership::Caller`]
    /// otherwise. Runs BEFORE anything is stopped or swapped — a lookup
    /// failure must leave the machine untouched.
    fn resolve_owner(
        &self,
        system_layout: bool,
        user: &str,
    ) -> interflow_core::error::Result<Ownership>;
}

/// The production [`ServiceControl`]: real `systemctl` invocations.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemctl;

impl ServiceControl for RealSystemctl {
    fn manages(&self, system_layout: bool) -> bool {
        system_layout && systemctl_available()
    }

    fn is_active(&self, unit: &str) -> bool {
        systemctl(&["is-active", "--quiet", unit]).is_ok()
    }

    fn stop(&self, unit: &str) -> interflow_core::error::Result<()> {
        systemctl(&["stop", unit])
    }

    fn start(&self, unit: &str) -> interflow_core::error::Result<()> {
        systemctl(&["start", unit])
    }

    fn restart(&self, unit: &str) -> interflow_core::error::Result<()> {
        systemctl(&["restart", unit])
    }

    fn daemon_reload(&self) -> interflow_core::error::Result<()> {
        systemctl(&["daemon-reload"])
    }

    fn enable_now(&self, unit: &str) -> interflow_core::error::Result<()> {
        systemctl(&["enable", "--now", unit])
    }

    fn disable_now(&self, unit: &str) -> interflow_core::error::Result<()> {
        systemctl(&["disable", "--now", unit])
    }

    fn resolve_owner(
        &self,
        system_layout: bool,
        user: &str,
    ) -> interflow_core::error::Result<Ownership> {
        if system_layout {
            service_owner(user)
        } else {
            Ok(Ownership::Caller)
        }
    }
}

/// Options for [`install`].
pub struct NodeInstall {
    /// Pack source: a rendered pack directory or a sealed `.iflowpack`.
    pub pack: PathBuf,
    /// Install root (default `/srv/interflow`; tests override).
    pub root: PathBuf,
    /// Service user the unit runs as.
    pub user: String,
    /// Passphrase for sealed sources (env `INTERFLOW_PACK_PASSPHRASE`).
    pub passphrase: Option<String>,
    /// Restart OTHER units found still running a replaced engine binary
    /// (the cross-unit disk-swap detection). The DEFAULT since
    /// 2026-11-29: a unit on a swapped disk has no reason to keep
    /// running the old bytes — every A1 finding since the detection's
    /// first deployment was acted on, none was deliberately kept.
    /// `--no-restart-units` is the explicit opt-out.
    pub restart_stale_units: bool,
    /// Allow installing a pack whose generation is LOWER than the target's
    /// current install — the deliberate, typed rollback path.
    pub allow_downgrade: bool,
}

/// The engine's own boot narration, read back from the unit journal.
///
/// The install's closing output carries the same-batch machine evidence
/// (`build=`/`watermark=`) the operator used to grep for: the
/// watcher-armed line trails `Type=notify` ready by up to one watch
/// interval (10 s default), so an immediate manual grep missed it every
/// time (mesh 档 §10.24 lesson ⑤).
#[derive(Debug, Default, Clone)]
pub struct EngineBootFace {
    /// `serving policy gen N (from …)` — logged before ready returns.
    pub serving_line: Option<String>,
    /// `… watcher armed … build=… watermark=…` — the first tick, up to
    /// [`ENGINE_BOOT_WAIT`] after start.
    pub watcher_line: Option<String>,
}

/// How long install waits for the watcher's first tick before settling
/// for the "check later" hint (the watch interval is 10 s; 15 is the
/// comfortable margin).
const ENGINE_BOOT_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// Reads the unit journal since `since_unix` and extracts the two boot
/// narration lines. Polls until the watcher line lands or the deadline
/// passes; a journal that cannot be read at all (no journalctl, no
/// journald — containers, tests) degrades immediately to empty. A wait
/// that times out is a hint on the report, never an install failure: the
/// readiness contract is systemd's, this is narration.
fn await_engine_boot_lines(unit: &str, since_unix: i64) -> EngineBootFace {
    let mut face = EngineBootFace::default();
    let deadline = std::time::Instant::now() + ENGINE_BOOT_WAIT;
    loop {
        // No readable journal on this box: the narration face is
        // simply absent — nothing to wait for.
        if !for_each_journal_line_since(unit, since_unix, |line| {
            classify_boot_line(line.trim(), &mut face);
        }) {
            return face;
        }
        if face.watcher_line.is_some() || std::time::Instant::now() >= deadline {
            return face;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// One journal line's contribution to the boot face. The markers are the
/// engines' own vocabulary (`serving policy gen N (from …)` before ready;
/// `… watcher armed … build=…` on the first tick — hub, agent and edge
/// all use it), so the restatement needs no per-engine knowledge.
fn classify_boot_line(line: &str, face: &mut EngineBootFace) {
    if face.serving_line.is_none() && line.contains("serving policy gen") {
        face.serving_line = Some(line.to_owned());
    }
    if face.watcher_line.is_none() && line.contains("watcher armed") && line.contains("build=") {
        face.watcher_line = Some(line.to_owned());
    }
}

/// `journalctl -u <unit> -o cat --since @<unix>` streamed into `sink`
/// line by line. `false` means journalctl itself cannot answer — no
/// journalctl, no journald (containers, tests). Streaming through the
/// shared source keeps the never-hold-the-journal invariant here too
fn for_each_journal_line_since(unit: &str, since_unix: i64, mut sink: impl FnMut(&str)) -> bool {
    use std::io::BufRead as _;
    let since = u64::try_from(since_unix).unwrap_or(0);
    let Ok(mut stream) = crate::journal_source::JournalStream::spawn(
        &[unit.to_owned()],
        crate::journal_source::JournalFormat::Cat,
        Some(since),
    ) else {
        return false;
    };
    let mut guarded = crate::journal_source::GuardedReader::new(
        stream.stdout(),
        crate::journal_source::DEFAULT_MAX_JOURNAL_BYTES,
    );
    let mut line = String::new();
    loop {
        line.clear();
        // A guard trip or IO failure only truncates narration — the
        // readiness contract is systemd's, this is color.
        match guarded.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => sink(line.trim_end_matches(['\n', '\r'])),
        }
    }
    stream.finish().is_ok()
}

/// What one install run did — printed by the CLI, asserted by tests.
pub struct InstallReport {
    pub kind: PackKind,
    pub node: String,
    pub installed_to: PathBuf,
    /// An existing install was replaced (upgrade).
    pub upgraded: bool,
    pub unit_path: PathBuf,
    /// The unit was started/restarted through systemd this run (with
    /// `Type=notify`, a successful start already implies READY=1).
    pub service_started: bool,
    /// The engine's boot narration face ([`EngineBootFace`]) — present on
    /// managed system layouts, empty elsewhere.
    pub boot: EngineBootFace,
    /// Engine processes found still running a replaced binary AFTER this
    /// install's own unit was restarted (the 换盘不换进程 cross-unit
    /// detection; system layout on Linux, empty elsewhere). This own unit
    /// is never on this list — it was just restarted onto the current disk.
    pub stale_processes: Vec<crate::stale_exec::StaleFinding>,
    /// Units this run restarted via [`NodeInstall::restart_stale_units`].
    pub restarted_units: Vec<String>,
    /// Host-level leftovers this install's closing sweep named (units or
    /// packs no installed set and no signed roster accounts for). Read-only
    /// findings — retirement is [`retire`]'s explicit job, never a side
    /// effect of installing.
    pub host_findings: Vec<crate::host_reconcile::ReconcileFinding>,
}

impl NodeInstall {
    fn system_target(&self) -> bool {
        self.root == Path::new(render::DEFAULT_INSTALL_ROOT)
    }
}

/// Installs the pack described by `opts` onto this machine.
pub fn install(opts: &NodeInstall) -> interflow_core::error::Result<InstallReport> {
    install_with(opts, &RealSystemctl)
}

/// [`install`] against an injected [`ServiceControl`] — the test seam for
/// the order contracts (see the trait docs).
pub fn install_with(
    opts: &NodeInstall,
    svc: &dyn ServiceControl,
) -> interflow_core::error::Result<InstallReport> {
    let system_target = opts.system_target();
    let install_started_unix = interflow_identity::expiry::now_unix();
    if system_target && !running_as_root() {
        return Err(interflow_core::error::InterflowError::config(
            "installing into system paths requires root — re-run with sudo, or pass \
             --root <dir> for a self-contained (non-systemd) layout",
        ));
    }
    // Stage under a realm-neutral dir first: the pack's own metadata names
    // its realm, which selects the final `realms/<realm>/packs` root.
    let staging_root = opts.root.join("realms").join(".staging");
    std::fs::create_dir_all(&staging_root)?;
    let staging = publish::stage_in(&staging_root).map_err(crate::runtime::pack_error)?;
    // The publish primitive's final swap is a validated rename on the same
    // filesystem, and the staged copy also tells us who we are installing
    // (kind/node derive the unit and the target name).
    let pack = stage_pack(&opts.pack, staging.path(), opts.passphrase.as_deref())?;
    let kind = pack.metadata.kind;
    let node = pack.metadata.node.clone();
    let realm = pack.metadata.realm.clone();
    let source_generation = pack.metadata.generation;
    let mesh_role = kind == PackKind::Hub || pack.node_config.mesh.is_some();
    drop(pack);
    let packs_root = opts.root.join("realms").join(&realm).join("packs");
    std::fs::create_dir_all(&packs_root)?;

    if system_target {
        ensure_system_user(&opts.user)?;
        // The unit's ExecStart binary must exist before anything is swapped
        // in: a missing engine otherwise surfaces only as a `Type=notify`
        // start timeout whose journal never names the real cause. Non-system
        // layouts (tests, containers) run no units, so the check is
        // system-only.
        ensure_engine_binary_in(Path::new(render::ENGINE_BIN_DIR), kind, mesh_role)?;
    }

    // An upgrade carries the node-local lineage over (the publish primitive
    // copies `state/` and the audit ledger from the current install); a
    // fresh install has nothing to carry.
    let target = packs_root.join(format!("{}-{node}", kind.as_str()));
    let upgraded = target.exists();
    // Installing moves forward only: a strict downgrade would put older —
    // possibly revoked — material back on this server, and the policy
    // anti-rollback would only reject it at the NEXT start, after the swap
    // had already rolled `.previous`. Refuse it before anything is
    // swapped; `--allow-downgrade` is the deliberate, typed rollback path.
    // An unreadable current install is a repair case, not a downgrade —
    // the tolerant probe cannot read a generation and the install
    // proceeds (same recovery-first stance as the GUI's update path).
    if upgraded
        && !opts.allow_downgrade
        && let Ok(current) = interflow_identity::pack_generation_of(&target)
        && source_generation < current
    {
        return Err(interflow_core::error::InterflowError::config(format!(
            "downgrade refused: the pack is generation {source_generation} but {} runs \
             generation {current}; deliberate rollbacks pass --allow-downgrade (the policy \
             anti-rollback may still refuse the older material at start)",
            target.display()
        )));
    }

    // Ownership settles inside the publish primitive, after the lineage
    // carry: the carried `state/` and audit ledger are copied by this
    // process (root under sudo), and a chown placed before the carry —
    // where this used to sit — left exactly those files root-owned on the
    // live tree.
    // As a typed argument of publish, the system layout can no longer
    // express an install that never answers who owns the tree. Resolved
    // before anything is stopped or swapped, so a lookup failure leaves
    // the machine exactly as it was.
    let ownership = svc.resolve_owner(system_target, &opts.user)?;

    // The unit is pack-derived, so it is known before the swap. An active
    // unit is stopped FIRST: its inputs are replaced while nothing reads or
    // writes them — a running engine races the lineage copy otherwise —
    // and started again onto the new install. One interruption, the same
    // as the restart it replaces.
    let unit_name = render::unit_file_name(&realm, kind, &node);
    let service_managed = svc.manages(system_target);
    let was_active = service_managed && svc.is_active(&unit_name);
    if was_active {
        svc.stop(&unit_name)?;
    }
    let installed = match publish::publish(staging, &target, BackupPolicy::Keep, ownership) {
        Ok(installed) => installed,
        Err(e) => {
            // Nothing was swapped in — the previous install is intact.
            // Bring the stopped unit back before reporting.
            if was_active {
                let _ = svc.start(&unit_name);
            }
            return Err(interflow_core::error::InterflowError::config(format!(
                "the pack could not be installed over {} — the previous install is \
                 untouched",
                target.display()
            ))
            .with_source(e));
        }
    };

    // Unit: the same pure function `plan apply` rendered on the operator
    // machine — the pack re-derives it, so dist and server cannot drift.
    let unit_dir = if system_target {
        PathBuf::from("/etc/systemd/system")
    } else {
        opts.root.join("systemd")
    };
    std::fs::create_dir_all(&unit_dir)?;
    let unit_path = unit_dir.join(&unit_name);
    std::fs::write(
        &unit_path,
        render::node_unit(
            &opts.root.display().to_string(),
            &realm,
            kind,
            &node,
            mesh_role,
        ),
    )?;

    // Service management: only for the real system layout on a systemd box.
    // `Type=notify`: start / enable --now block until the engine signals
    // READY=1 (listeners bound) or TimeoutStartSec — readiness is the
    // service's own statement, surfaced here as systemctl's exit status.
    let service_started = service_managed;
    if service_started {
        svc.daemon_reload()?;
        let started = if was_active {
            svc.start(&unit_name)
        } else {
            svc.enable_now(&unit_name)
        };
        if let Err(e) = started {
            return Err(interflow_core::error::InterflowError::config(format!(
                "{e} — inspect: journalctl -u {unit_name} -n 50"
            )));
        }
    }
    drop(installed);

    // The engine's own boot narration, read back from the unit journal:
    // with `Type=notify` the serving-policy line is already there, the
    // watcher's first tick trails ready by up to one interval — install
    // waits for it once so the `build=` evidence is part of THIS output
    // (the operator's immediate grep used to miss it every time).
    let boot = if service_started {
        await_engine_boot_lines(&unit_name, install_started_unix)
    } else {
        EngineBootFace::default()
    };

    // Cross-unit disk-swap detection (the §10.8 shape): this command
    // restarted only its OWN unit, but the machine's other product units
    // may still run binaries replaced underneath them — the edge unit
    // execs `interflow-cli` while mesh units exec `interflow-mesh`, so a
    // `interflow-cli` swap never restarts the edge by itself. Scan AFTER
    // the own-unit restart (structural no-false-positive: a process just
    // restarted onto the current disk cannot be stale). Non-system
    // layouts run no units — nothing to scan.
    let (stale_processes, restarted_units) = if system_target {
        let findings =
            crate::stale_exec::detect_stale_engine_processes(Path::new(render::ENGINE_BIN_DIR));
        let restarted_units = if opts.restart_stale_units && !findings.is_empty() {
            let mut targets: Vec<String> = findings
                .iter()
                .filter_map(|f| f.restart_target().map(str::to_owned))
                .collect();
            targets.sort();
            targets.dedup();
            for unit in &targets {
                svc.restart(unit)?;
            }
            targets
        } else {
            Vec::new()
        };
        (findings, restarted_units)
    } else {
        (Vec::new(), Vec::new())
    };

    // The closing host sweep: name this machine's other interflow units and
    // packs that no installed set — and no signed roster (format epoch 3) —
    // accounts for. A rename or retirement whose cleanup lived only in the
    // runbook leaves a unit that races for ports at the NEXT boot; the
    // findings name it now, while the operator is looking.
    let unit_scan_dir = if system_target {
        PathBuf::from("/etc/systemd/system")
    } else {
        opts.root.join("systemd")
    };
    let host_findings = crate::host_reconcile::scan(&unit_scan_dir, &opts.root.join("realms"));

    Ok(InstallReport {
        kind,
        node,
        installed_to: target,
        upgraded,
        unit_path,
        service_started,
        boot,
        stale_processes,
        restarted_units,
        host_findings,
    })
}

/// Options for [`retire`].
pub struct NodeRetire {
    /// The INSTALLED pack directory to retire (e.g. `packs/hub-promptcn`
    /// under the install root).
    pub pack: PathBuf,
    /// Install root the pack lives under (default `/srv/interflow`).
    pub root: PathBuf,
}

/// What one retire run did — printed by the CLI, asserted by tests.
pub struct RetireReport {
    pub kind: PackKind,
    pub node: String,
    /// The unit was stopped and its enablement removed through systemd.
    pub unit_disabled: bool,
    /// The unit file was removed (and systemd reloaded on system layouts).
    pub unit_removed: bool,
    /// The pack directory's archive location — retired packs are archived,
    /// never deleted (rollback and audit material).
    pub archived_to: PathBuf,
}

/// Retires one installed node: disable --now its unit, remove the unit
/// file, archive the pack as `<name>.retired-<date>`.
///
/// The explicit inverse of [`install`] — retirement used to be three manual
/// steps the runbook had to remind the operator about, and a missed one
/// armed a port race for the next boot. The archive keeps one step short of
/// deletion: destructive irreversibility stays with `rm`, where it has
/// always been.
pub fn retire(opts: &NodeRetire) -> interflow_core::error::Result<RetireReport> {
    retire_with(opts, &RealSystemctl)
}

/// [`retire`] against an injected [`ServiceControl`] — the test seam.
pub fn retire_with(
    opts: &NodeRetire,
    svc: &dyn ServiceControl,
) -> interflow_core::error::Result<RetireReport> {
    let system_target = opts.root == Path::new(render::DEFAULT_INSTALL_ROOT);
    if system_target && !running_as_root() {
        return Err(interflow_core::error::InterflowError::config(
            "retiring from system paths requires root — re-run with sudo, or pass \
             --root <dir> for the self-contained layout",
        ));
    }
    let (kind, node, realm) =
        interflow_identity::pack_kind_node_realm_of(&opts.pack).map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "{} does not read as an installed pack — retire names an installed \
                 <kind>-<node> directory under the packs root",
                opts.pack.display()
            ))
            .with_source(e)
        })?;
    let unit_name = render::unit_file_name(&realm, kind, &node);
    let unit_path = if system_target {
        PathBuf::from("/etc/systemd/system").join(&unit_name)
    } else {
        opts.root.join("systemd").join(&unit_name)
    };

    // Stop the service and drop its enablement BEFORE anything else moves:
    // the boot race is the failure this command exists to close.
    let unit_disabled = svc.manages(system_target) && unit_path.exists();
    if unit_disabled {
        svc.disable_now(&unit_name)?;
    }
    let unit_removed = unit_path.exists();
    if unit_removed {
        std::fs::remove_file(&unit_path)?;
    }
    if unit_removed && svc.manages(system_target) {
        svc.daemon_reload()?;
    }

    // Archive, never delete: `<name>.retired-<YYYY-MM-DD>` beside the pack.
    // A same-day archive already present means a re-run with the same pack
    // — refuse rather than overwrite history.
    let now = interflow_identity::timestamp::rfc3339_now().unwrap_or_else(|_| "unknown".to_owned());
    let date = now[..now.len().min(10)].to_owned();
    let dir_name = opts
        .pack
        .file_name()
        .map_or_else(|| "pack".to_owned(), |n| n.to_string_lossy().into_owned());
    let archived_to = opts
        .pack
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{dir_name}.retired-{date}"));
    if archived_to.exists() {
        return Err(interflow_core::error::InterflowError::config(format!(
            "{} already exists — remove it before retiring the same node again today",
            archived_to.display()
        )));
    }
    std::fs::rename(&opts.pack, &archived_to)?;

    Ok(RetireReport {
        kind,
        node,
        unit_disabled,
        unit_removed,
        archived_to,
    })
}

/// One-shot update of a known install in place (the GUI's
/// update-local-node action).
///
/// `source` is copied (or unpacked) into a staging directory beside
/// `target`, then handed to the publish primitive: validated in staging,
/// the current install's lineage carried, the previous install kept as
/// `<target>.previous`. Returns the pack as installed at `target`.
pub fn swap_pack_into(
    source: &Path,
    target: &Path,
    passphrase: Option<&str>,
) -> interflow_core::error::Result<CredentialPack> {
    let staging = publish::stage(target).map_err(crate::runtime::pack_error)?;
    stage_pack(source, staging.path(), passphrase)?;
    publish::publish(staging, target, BackupPolicy::Keep, Ownership::Caller)
        .map_err(crate::runtime::pack_error)
}

fn stage_pack(
    source: &Path,
    staged: &Path,
    passphrase: Option<&str>,
) -> interflow_core::error::Result<CredentialPack> {
    if source.extension().is_some_and(|e| e == "iflowpack") {
        let pass = passphrase.ok_or_else(|| {
            interflow_core::error::InterflowError::config(
                "sealed pack: set INTERFLOW_PACK_PASSPHRASE or pass --passphrase",
            )
        })?;
        interflow_identity::pack::sealed::install(source, staged, pass)
            .map_err(crate::runtime::pack_error)
    } else if source.is_dir() {
        copy_dir_recursive(source, staged)?;
        CredentialPack::load_runtime(staged).map_err(crate::runtime::pack_error)
    } else {
        Err(interflow_core::error::InterflowError::config(format!(
            "pack source {} is neither a pack directory nor a .iflowpack",
            source.display()
        )))
    }
}

/// Wildcard listen hosts become loopback addresses (doctor dials from this
/// machine when diagnosing a node's listeners).
pub fn probe_address(listen: &str) -> String {
    listen
        .replace("0.0.0.0:", "127.0.0.1:")
        .replace("[::]:", "[::1]:")
}

fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

/// Confirms the engine binary this node's unit will exec is present and
/// executable. `bin_dir` is injectable so tests can stage a fake layout;
/// production callers pass [`render::ENGINE_BIN_DIR`].
fn ensure_engine_binary_in(
    bin_dir: &Path,
    kind: PackKind,
    mesh_role: bool,
) -> interflow_core::error::Result<()> {
    let name = render::node_engine_binary(kind, mesh_role);
    let path = bin_dir.join(name);
    let missing = || {
        interflow_core::error::InterflowError::config(format!(
            "engine binary {} is missing, but this node's systemd unit execs it — copy the \
             deployment's dist tree to this server and re-run install.sh so dist/bin/{name} \
             lands in {}",
            path.display(),
            bin_dir.display(),
        ))
    };
    let meta = std::fs::metadata(&path).map_err(|_| missing())?;
    if !meta.is_file() {
        return Err(missing());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(interflow_core::error::InterflowError::config(format!(
                "engine binary {} is present but not executable — a manual copy skipped \
                 install.sh's permissions; re-run install.sh or chmod +x it",
                path.display()
            )));
        }
    }
    Ok(())
}

fn systemctl_available() -> bool {
    std::process::Command::new("systemctl")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn systemctl(args: &[&str]) -> interflow_core::error::Result<()> {
    let output = std::process::Command::new("systemctl")
        .args(args)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(interflow_core::error::InterflowError::config(format!(
            "systemctl {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        )))
    }
}

fn ensure_system_user(user: &str) -> interflow_core::error::Result<()> {
    // Groups and users mirror install.sh: system group + system user, never
    // duplicated on re-runs.
    let group_exists = std::process::Command::new("getent")
        .arg("group")
        .arg(user)
        .output()
        .is_ok_and(|o| o.status.success());
    if !group_exists {
        run_checked(
            std::process::Command::new("groupadd").args(["--system", user]),
            "groupadd",
        )?;
    }
    let user_exists = std::process::Command::new("id")
        .arg(user)
        .output()
        .is_ok_and(|o| o.status.success());
    if !user_exists {
        run_checked(
            std::process::Command::new("useradd")
                .args(["--system", "--gid", user])
                .args(["--home-dir", render::DEFAULT_INSTALL_ROOT])
                .args(["--shell", "/usr/sbin/nologin"])
                .arg(user),
            "useradd",
        )?;
    }
    Ok(())
}

fn run_checked(
    command: &mut std::process::Command,
    name: &str,
) -> interflow_core::error::Result<()> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(interflow_core::error::InterflowError::config(format!(
            "{name} failed with {status}"
        )))
    }
}

/// Resolves the service user the published tree belongs to (system layout
/// only): the name→numbers half of the ownership settle, so the publish
/// primitive stays free of system-user knowledge. The user exists by here
/// — `ensure_system_user` ran above.
#[cfg(unix)]
fn service_owner(user: &str) -> interflow_core::error::Result<Ownership> {
    let lookup = |flag: &str| -> interflow_core::error::Result<u32> {
        let out = std::process::Command::new("id")
            .args([flag, user])
            .output()?;
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|e| {
                interflow_core::error::InterflowError::config(format!(
                    "id {flag} {user} lookup failed"
                ))
                .with_source(e)
            })
    };
    Ok(Ownership::Service {
        uid: lookup("-u")?,
        gid: lookup("-g")?,
    })
}

/// Off unix there is no ownership to transfer (the service-install face is
/// Linux-shaped; see the Windows platform inventory), so the system layout
/// publishes as the caller. The fallible shape is the unix contract
/// callers compile against.
#[cfg(not(unix))]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
fn service_owner(_user: &str) -> interflow_core::error::Result<Ownership> {
    Ok(Ownership::Caller)
}

/// The one recursive copy in the product — `plan stage` copies packs with
/// it too, so every pack copy in the tree takes the same path (the 2026-11
/// staging incident was a hand-rolled `cp` missing `-R`).
pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path) -> interflow_core::error::Result<()> {
    interflow_util::copy_dir_recursive(src, dst).map_err(interflow_core::error::InterflowError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_listens_probe_over_loopback() {
        assert_eq!(probe_address("0.0.0.0:8443"), "127.0.0.1:8443");
        assert_eq!(probe_address("127.0.0.1:16666"), "127.0.0.1:16666");
    }

    /// The boot-narration classifier reads the engines' own vocabulary —
    /// hub, agent, and edge shapes all land, decoys don't. Lines arrive
    /// as `journalctl -o cat` emits them: message only, no journal prefix.
    #[test]
    fn boot_line_classification_matches_every_engine_shape() {
        let mut face = EngineBootFace::default();
        classify_boot_line("serving policy gen 3 (from pack snapshot)", &mut face);
        assert_eq!(
            face.serving_line.as_deref(),
            Some("serving policy gen 3 (from pack snapshot)")
        );

        classify_boot_line("noise line before the tick", &mut face);
        // First watcher line wins; a later one does not replace it.
        classify_boot_line(
            "hub policy watcher armed (cross-workspace admission hot-swap) \
             build=2026-11-29_573cc57 watermark=3 interval_secs=10",
            &mut face,
        );
        classify_boot_line(
            "hub policy watcher armed (cross-workspace admission hot-swap) \
             build=LATER watermark=4 interval_secs=10",
            &mut face,
        );
        assert_eq!(
            face.watcher_line.as_deref(),
            Some(
                "hub policy watcher armed (cross-workspace admission hot-swap) \
                 build=2026-11-29_573cc57 watermark=3 interval_secs=10"
                    .trim()
            )
        );

        // The agent/edge shapes classify the same way.
        let mut agent = EngineBootFace::default();
        classify_boot_line(
            "policy watcher armed (node-local channel + hub control-plane \
             pull) build=2026-11-29_573cc57 watermark=7",
            &mut agent,
        );
        assert!(agent.watcher_line.is_some(), "the agent shape lands");

        // A `watcher armed` without `build=` (other armed tasks) is not
        // the machine-check evidence.
        let mut decoy = EngineBootFace::default();
        classify_boot_line("peer watcher armed (hub agents control plane)", &mut decoy);
        assert!(decoy.watcher_line.is_none());
    }

    /// The acceptance case from the deployment review: a missing engine
    /// binary must fail with the binary's full path named, before any unit
    /// is written — not as an opaque `Type=notify` start timeout later.
    #[test]
    fn missing_engine_binary_is_named_in_the_error() {
        let dir = tempfile::tempdir().unwrap();
        // A hub node needs interflow-mesh; the layout has nothing.
        let err =
            ensure_engine_binary_in(dir.path(), PackKind::Hub, true).expect_err("must refuse");
        let msg = err.to_string();
        let expected = dir.path().join("interflow-mesh");
        assert!(
            msg.contains(expected.to_str().unwrap()),
            "the binary's full path must lead the error: {msg}"
        );
        assert!(
            msg.contains("install.sh"),
            "the remedy must be named: {msg}"
        );

        // Present but not executable is its own failure.
        let bin = dir.path().join("interflow-mesh");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let err =
            ensure_engine_binary_in(dir.path(), PackKind::Hub, true).expect_err("must refuse");
        assert!(
            err.to_string().contains("not executable"),
            "{}",
            err.to_string()
        );

        // Executable passes; plain ingress nodes want `interflow-cli`, not
        // `interflow-mesh`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        ensure_engine_binary_in(dir.path(), PackKind::Hub, true).unwrap();
        let err = ensure_engine_binary_in(dir.path(), PackKind::Ingress, false)
            .expect_err("ingress needs `interflow-cli`");
        let msg = err.to_string();
        assert!(
            msg.contains(dir.path().join("interflow-cli").to_str().unwrap()),
            "{msg}"
        );
        assert!(!msg.contains("interflow-mesh"), "{msg}");
    }
}
