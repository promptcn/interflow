//! Integration tests for `interflow-cli node install` (P0-1): the real binary
//! against a temp deployment — first install, idempotent upgrade, sealed
//! `.iflowpack` input, non-root refusal, missing pack.

mod common;
use common::{RunOutcome, bin};

use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str], env: &[(&str, &str)]) -> RunOutcome {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn interflow");
    RunOutcome {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn run_ok(args: &[&str], env: &[(&str, &str)]) -> RunOutcome {
    let out = run(args, env);
    assert!(
        out.success,
        "interflow {args:?} failed:\nstdout: {}\nstderr: {}",
        out.stdout, out.stderr,
    );
    out
}

const MANIFEST: &str = r#"
[realm]
id = "promptcn"
control_endpoint = "127.0.0.1:26666"
[public_tls]
mode = "frontend-proxy"
[identity]
leaf_ttl = "24h"
[registrar]
endpoint = "https://registrar.invalid"
[ingress.edge]
workspaces = ["default"]
listen = "127.0.0.1:18443"
control_listen = "127.0.0.1:26666"
[workspace.default]
[agent.desktop]
workspace = "default"
[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:18080"
[[route]]
host = "asr.example.com"
service = "default/desktop/asr"
"#;

/// A temp deployment with `plan apply` already run: issuer + dist packs.
struct Deployment {
    dir: PathBuf,
}

impl Deployment {
    fn apply() -> Self {
        Self::apply_manifest(MANIFEST)
    }

    fn apply_manifest(manifest: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir").keep();
        std::fs::write(dir.join("interflow.toml"), manifest).unwrap();
        let manifest = dir.join("interflow.toml").display().to_string();
        let issuer = dir.join("issuer").display().to_string();
        let out = dir.join("dist").display().to_string();
        run_ok(
            &[
                "plan",
                "apply",
                "--manifest",
                &manifest,
                "--issuer",
                &issuer,
                "--out",
                &out,
            ],
            &[],
        );
        Self { dir }
    }

    /// Re-applies an edited manifest over the SAME issuer/out — the real
    /// rename flow: generations rise above the watermark and the previous
    /// render's packs stay behind on disk (the host-side leftovers this
    /// batch's reconciliation names).
    fn reapply_manifest(&self, manifest: &str) {
        std::fs::write(self.dir.join("interflow.toml"), manifest).unwrap();
        let manifest = self.dir.join("interflow.toml").display().to_string();
        let issuer = self.dir.join("issuer").display().to_string();
        let out = self.dir.join("dist").display().to_string();
        run_ok(
            &[
                "plan",
                "apply",
                "--manifest",
                &manifest,
                "--issuer",
                &issuer,
                "--out",
                &out,
            ],
            &[],
        );
    }

    fn pack(&self, name: &str) -> String {
        self.dir.join("dist/packs").join(name).display().to_string()
    }
}

fn unit_bytes(root: &Path) -> String {
    std::fs::read_to_string(root.join("systemd/interflow-promptcn.ingress-edge.service"))
        .expect("unit written")
}

#[test]
fn first_install_lays_out_pack_and_unit() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    let out = run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--root",
            &root,
        ],
        &[],
    );
    assert!(
        out.stdout.contains("✔ installed ingress node edge"),
        "{}",
        out.stdout
    );

    let installed = srv.path().join("realms/promptcn/packs/ingress-edge");
    assert!(
        installed.join("pack.toml").exists(),
        "pack lands in the stable path"
    );
    // The unit is the same pure function plan apply rendered — bound to this
    // root's server-side pack path.
    let expected = interflow_cli::render::node_unit(
        &root,
        "promptcn",
        interflow_identity::pack::PackKind::Ingress,
        "edge",
        false,
    );
    assert_eq!(unit_bytes(srv.path()), expected);
    // Keys stay private through the copy.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for entry in std::fs::read_dir(installed.join("identity")).expect("identity dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "key") {
                let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{} must be 0600", path.display());
            }
        }
    }
}

/// The A1 restart default and its typed opt-out both parse and run: the
/// default needs no flag, and `--no-restart-units` is the explicit
/// exception (the restart itself only fires on the system layout with
/// real stale findings — the production face).
#[test]
fn the_a1_restart_default_and_its_opt_out_both_parse() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--root",
            &root,
        ],
        &[],
    );
    let srv2 = tempfile::tempdir().expect("tempdir");
    let root2 = srv2.path().display().to_string();
    run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--root",
            &root2,
            "--no-restart-units",
        ],
        &[],
    );
    // The pre-default flag still parses (command-history compatibility).
    let srv3 = tempfile::tempdir().expect("tempdir");
    let root3 = srv3.path().display().to_string();
    run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--root",
            &root3,
            "--restart-units",
        ],
        &[],
    );
}

#[test]
fn re_run_upgrades_and_keeps_previous() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    let pack = deploy.pack("ingress-edge");
    run_ok(&["node", "install", "--pack", &pack, "--root", &root], &[]);
    // What the running node accepted into its local channel.
    std::fs::create_dir_all(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge/state/policy"),
    )
    .unwrap();
    std::fs::write(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge/state/policy/live.policy"),
        b"accepted",
    )
    .unwrap();
    // A fresh apply issues new material; installing it upgrades in place.
    let manifest = deploy.dir.join("interflow.toml").display().to_string();
    let issuer = deploy.dir.join("issuer").display().to_string();
    let out = deploy.dir.join("dist").display().to_string();
    run_ok(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ],
        &[],
    );
    let result = run_ok(&["node", "install", "--pack", &pack, "--root", &root], &[]);
    assert!(result.stdout.contains("upgraded"), "{}", result.stdout);
    assert!(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge/pack.toml")
            .exists()
    );
    assert!(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge.previous/pack.toml")
            .exists(),
        "the previous install is kept as .previous"
    );
    assert_eq!(
        std::fs::read(
            srv.path()
                .join("realms/promptcn/packs/ingress-edge/state/policy/live.policy")
        )
        .unwrap(),
        b"accepted",
        "the node-local lineage survives the re-run"
    );
    let staging: Vec<String> = std::fs::read_dir(srv.path().join("realms/.staging"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".staging-"))
        .collect();
    assert!(
        staging.is_empty(),
        "no staging directory survives: {staging:?}"
    );
}

/// The disk-swap detection's wiring: `--restart-units` parses and rides
/// the install flow, and a NON-system layout (no units, unprivileged
/// tests) never surfaces the stale-disk warning — the scan is the system
/// layout's cross-unit concern. The detection logic itself is unit-tested
/// over a fake /proc tree in stale_exec.rs.
#[test]
fn restart_units_flag_parses_and_non_system_layouts_never_warn_stale() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    let out = run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--root",
            &root,
            "--restart-units",
        ],
        &[],
    );
    assert!(
        !out.stdout.contains("OLD disk"),
        "non-system layouts run no units — no stale reading: {}",
        out.stdout
    );
}

#[test]
fn sealed_iflowpack_installs() {
    let deploy = Deployment::apply();
    let sealed = deploy.dir.join("edge.iflowpack");
    let sealed_str = sealed.display().to_string();
    run_ok(
        &[
            "pack",
            "seal",
            "--pack",
            &deploy.pack("ingress-edge"),
            "--out",
            &sealed_str,
        ],
        &[("INTERFLOW_PACK_PASSPHRASE", "correct horse battery staple")],
    );
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    run_ok(
        &["node", "install", "--pack", &sealed_str, "--root", &root],
        &[("INTERFLOW_PACK_PASSPHRASE", "correct horse battery staple")],
    );
    assert!(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge/pack.toml")
            .exists()
    );
}

#[test]
fn system_root_refuses_non_root() {
    let deploy = Deployment::apply();
    // No --root: system layout, tests run unprivileged → refuse with a hint.
    let out = run(
        &["node", "install", "--pack", &deploy.pack("ingress-edge")],
        &[],
    );
    assert!(!out.success, "must refuse: stdout={}", out.stdout);
    assert!(
        out.stderr.contains("root"),
        "must explain the root requirement: {}",
        out.stderr
    );
}

#[test]
fn missing_pack_fails_cleanly() {
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    let out = run(
        &[
            "node",
            "install",
            "--pack",
            "/nonexistent/pack",
            "--root",
            &root,
        ],
        &[],
    );
    assert!(!out.success);
    assert!(
        out.stderr.contains("neither a pack directory nor") || out.stderr.contains("No such"),
        "clear error for a missing source: {}",
        out.stderr
    );
}

/// `swap_pack_into` — the GUI update-in-place primitive: state/ survives
/// the swap, the previous install is kept as `<target>.previous`, and the
/// returned pack loads from the final location.
#[test]
fn swap_pack_into_preserves_state_and_keeps_previous() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let target = srv.path().join("my-node");
    let source = PathBuf::from(deploy.pack("ingress-edge"));

    // First swap creates the target.
    let pack = interflow_cli::node_install::swap_pack_into(&source, &target, None)
        .expect("first swap installs");
    assert!(target.join("pack.toml").exists());

    // Node-local state appears under the target (what a running node
    // writes: credentials, ACME, CRLs).
    let creds = target.join("state/credentials");
    std::fs::create_dir_all(&creds).unwrap();
    std::fs::write(creds.join("active.pem"), b"node-local material").unwrap();

    // A fresh apply issues a new generation; swapping it in must carry the
    // state over and keep the previous pack as a sibling `.previous`.
    let manifest = deploy.dir.join("interflow.toml").display().to_string();
    let issuer = deploy.dir.join("issuer").display().to_string();
    let out = deploy.dir.join("dist").display().to_string();
    run_ok(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ],
        &[],
    );
    let upgraded =
        interflow_cli::node_install::swap_pack_into(&source, &target, None).expect("upgrade swap");
    assert!(
        upgraded.metadata.generation >= pack.metadata.generation,
        "a fresh apply never rolls the generation back"
    );
    assert_eq!(
        std::fs::read(target.join("state/credentials/active.pem")).unwrap(),
        b"node-local material",
        "node-local state must survive the swap"
    );
    assert!(
        srv.path().join("my-node.previous/pack.toml").exists(),
        "the previous install is kept as .previous"
    );
    assert!(
        no_staging_left(target.parent().unwrap()),
        "no staging directory survives a publish"
    );
}

/// No `.staging-*` sibling under `dir` (the publish primitive stages beside
/// its target and removes the staging tree on every path).
fn no_staging_left(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        // No staging root at all = nothing left behind.
        return true;
    };
    entries
        .flatten()
        .all(|entry| !entry.file_name().to_string_lossy().starts_with(".staging-"))
}

/// The upgrade contract (the 2026-10-07 serving-lineage reset fix): an
/// update carries the node-local lineage — the accepted-policy serving
/// lineage among it — across the swap instead of burying it in
/// `.previous`, and the audit ledger travels with it. The hub came back
/// serving the embedded gen 1 when this was dropped.
#[test]
fn an_upgrade_carries_the_serving_lineage_and_the_audit_ledger() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let target = srv.path().join("ingress-edge");
    let source = PathBuf::from(deploy.pack("ingress-edge"));

    // An existing install whose accepted lineage sits at a later
    // generation, plus what a running node writes beside it.
    interflow_cli::node_install::swap_pack_into(&source, &target, None).expect("first install");
    std::fs::create_dir_all(target.join("state/policy")).unwrap();
    std::fs::write(target.join("state/policy/policy.toml"), "generation = 8\n").unwrap();
    std::fs::write(target.join("audit.jsonl"), b"{\"event\":\"served\"}\n").unwrap();

    // A fresh apply issues new material; swapping it in is an upgrade.
    let manifest = deploy.dir.join("interflow.toml").display().to_string();
    let issuer = deploy.dir.join("issuer").display().to_string();
    let out = deploy.dir.join("dist").display().to_string();
    run_ok(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ],
        &[],
    );
    interflow_cli::node_install::swap_pack_into(&source, &target, None).expect("upgrade swap");

    assert_eq!(
        std::fs::read(target.join("state/policy/policy.toml")).unwrap(),
        b"generation = 8\n".as_slice(),
        "the accepted serving lineage must survive the upgrade (this is the \
         regression: it used to land in .previous and the hub came back at \
         the embedded gen 1)"
    );
    assert_eq!(
        std::fs::read(target.join("audit.jsonl")).unwrap(),
        b"{\"event\":\"served\"}\n".as_slice(),
        "the audit ledger belongs to the node, not to the pack generation"
    );
    let previous = srv.path().join("ingress-edge.previous");
    assert!(
        previous.join("pack.toml").exists(),
        "the previous install is kept for rollback"
    );
    assert!(
        previous.join("state/policy/policy.toml").exists(),
        "the pre-upgrade lineage stays reachable in .previous as well"
    );
    assert!(
        no_staging_left(&srv.path().join("realms/.staging")),
        "staging is cleaned up"
    );
}

/// The recording [`interflow_cli::node_install::ServiceControl`]: the
/// order contracts made visible. Every call appends its name (unit
/// included); `active` is the programmed running state the probe sees;
/// `owner_fails` / `stop_fails` inject the two failure points the
/// contracts demand.
struct RecordingSystemctl {
    calls: std::cell::RefCell<Vec<String>>,
    active: bool,
    owner_fails: bool,
    stop_fails: bool,
}

impl RecordingSystemctl {
    const fn quiet() -> Self {
        Self {
            calls: std::cell::RefCell::new(Vec::new()),
            active: false,
            owner_fails: false,
            stop_fails: false,
        }
    }

    fn running() -> Self {
        Self {
            active: true,
            ..Self::quiet()
        }
    }

    fn record(&self, call: String) {
        self.calls.borrow_mut().push(call);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }
}

impl interflow_cli::node_install::ServiceControl for RecordingSystemctl {
    fn manages(&self, _system_layout: bool) -> bool {
        true // the injected seam: a --root layout walks the service path
    }

    fn is_active(&self, unit: &str) -> bool {
        self.record(format!("is-active {unit}"));
        self.active
    }

    fn stop(&self, unit: &str) -> interflow_core::error::Result<()> {
        self.record(format!("stop {unit}"));
        if self.stop_fails {
            Err(interflow_core::error::InterflowError::config(
                "systemctl stop failed (injected)",
            ))
        } else {
            Ok(())
        }
    }

    fn start(&self, unit: &str) -> interflow_core::error::Result<()> {
        self.record(format!("start {unit}"));
        Ok(())
    }

    fn restart(&self, unit: &str) -> interflow_core::error::Result<()> {
        self.record(format!("restart {unit}"));
        Ok(())
    }

    fn daemon_reload(&self) -> interflow_core::error::Result<()> {
        self.record("daemon-reload".to_owned());
        Ok(())
    }

    fn enable_now(&self, unit: &str) -> interflow_core::error::Result<()> {
        self.record(format!("enable --now {unit}"));
        Ok(())
    }

    fn disable_now(&self, unit: &str) -> interflow_core::error::Result<()> {
        self.record(format!("disable --now {unit}"));
        Ok(())
    }

    fn resolve_owner(
        &self,
        _system_layout: bool,
        _user: &str,
    ) -> interflow_core::error::Result<interflow_identity::pack::publish::Ownership> {
        if self.owner_fails {
            Err(interflow_core::error::InterflowError::config(
                "id -u interflow lookup failed (injected)",
            ))
        } else {
            Ok(interflow_identity::pack::publish::Ownership::Caller)
        }
    }
}

/// The service-management ORDER contracts of `node install`
/// an active unit is stopped BEFORE the pack is swapped in and started
/// AFTER it ("nothing reads or writes the directory while it is
/// replaced"), a failed publish brings the stopped unit back before
/// reporting, a failed stop aborts before anything is swapped, and an
/// ownership-lookup failure touches no machine state at all.
#[test]
fn the_service_order_contract_of_an_upgrade() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().to_path_buf();
    let opts = |pack: String| interflow_cli::node_install::NodeInstall {
        pack: PathBuf::from(pack),
        root: root.clone(),
        user: "interflow".to_owned(),
        passphrase: None,
        restart_stale_units: false,
        allow_downgrade: false,
    };
    let unit = "interflow-promptcn.ingress-edge.service";

    // Fresh install on a quiet box: probe, reload, enable --now.
    let quiet = RecordingSystemctl::quiet();
    interflow_cli::node_install::install_with(&opts(deploy.pack("ingress-edge")), &quiet)
        .expect("first install");
    assert_eq!(
        quiet.calls(),
        vec![
            format!("is-active {unit}"),
            "daemon-reload".to_owned(),
            format!("enable --now {unit}"),
        ],
        "a fresh install never stops anything"
    );

    // The upgrade over a RUNNING unit: stop BEFORE the swap, start AFTER.
    let running = RecordingSystemctl::running();
    interflow_cli::node_install::install_with(&opts(deploy.pack("ingress-edge")), &running)
        .expect("upgrade");
    assert_eq!(
        running.calls(),
        vec![
            format!("is-active {unit}"),
            format!("stop {unit}"),
            "daemon-reload".to_owned(),
            format!("start {unit}"),
        ],
        "stop precedes the swap; start follows it — one interruption"
    );

    // A failed publish (the swap cannot clear `.previous`): the stopped
    // unit comes BACK before the error is reported, and the previous
    // install is intact.
    let previous = srv
        .path()
        .join("realms/promptcn/packs/ingress-edge.previous");
    std::fs::remove_dir_all(&previous).ok(); // the upgrade kept one; replace it
    std::fs::write(&previous, b"not a directory").expect("plant the swap obstacle");
    let rollback = RecordingSystemctl::running();
    let err =
        interflow_cli::node_install::install_with(&opts(deploy.pack("ingress-edge")), &rollback)
            .err()
            .expect("the swap fails over a non-directory .previous");
    assert!(err.to_string().contains("could not be installed"), "{err}");
    assert_eq!(
        rollback.calls(),
        vec![
            format!("is-active {unit}"),
            format!("stop {unit}"),
            format!("start {unit}"),
        ],
        "the failed publish's start IS the rollback"
    );
    assert!(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge/pack.toml")
            .is_file(),
        "the previous install is intact"
    );
}

/// The two abort contracts: a failed `stop` swaps nothing in, and an
/// ownership-lookup failure leaves the machine exactly as it was (no
/// systemctl call at all — the resolution precedes the stop on purpose).
#[test]
fn failures_before_the_swap_touch_no_machine_state() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().to_path_buf();
    let opts = interflow_cli::node_install::NodeInstall {
        pack: PathBuf::from(deploy.pack("ingress-edge")),
        root,
        user: "interflow".to_owned(),
        passphrase: None,
        restart_stale_units: false,
        allow_downgrade: false,
    };

    // The running unit cannot be stopped: abort before anything moves.
    let stop_fails = RecordingSystemctl {
        stop_fails: true,
        ..RecordingSystemctl::running()
    };
    assert!(
        interflow_cli::node_install::install_with(&opts, &stop_fails).is_err(),
        "stop fails"
    );
    assert_eq!(
        stop_fails.calls(),
        vec![
            "is-active interflow-promptcn.ingress-edge.service".to_owned(),
            "stop interflow-promptcn.ingress-edge.service".to_owned(),
        ],
        "nothing follows a failed stop"
    );

    // The service user does not resolve: zero machine state touched.
    let owner_fails = RecordingSystemctl {
        owner_fails: true,
        ..RecordingSystemctl::running()
    };
    assert!(
        interflow_cli::node_install::install_with(&opts, &owner_fails).is_err(),
        "owner lookup fails"
    );
    assert!(
        owner_fails.calls().is_empty(),
        "the lookup precedes the stop: a failure leaves the machine as it was"
    );
    assert!(
        !srv.path()
            .join("realms/promptcn/packs/ingress-edge")
            .exists(),
        "nothing was installed"
    );
}

/// The uid-forked reality of the same upgrade
///: under root —
/// the only writer shape that can install into the system layout — the
/// carried `state/` and audit ledger must land owned by the SERVICE user,
/// not by root. The single-uid fixtures of an unprivileged `just ci`
/// cannot represent "writer root ≠ reader service user"; this runs the
/// real system layout in CI's root container
/// (`IFLOW_SYSTEM_INSTALL_TEST=1` gates it) and asserts ownership file
/// by file, plus the service user's own write verdict on the sidecar lock
/// — the exact face the hub's EACCES died on.
#[cfg(unix)]
#[test]
fn system_install_settles_carried_lineage_ownership() {
    if std::env::var_os("IFLOW_SYSTEM_INSTALL_TEST").is_none() || !running_as_root() {
        eprintln!(
            "skipped: needs root + IFLOW_SYSTEM_INSTALL_TEST=1 \
             (the CI root-container job; an unprivileged run cannot fork uid)"
        );
        return;
    }
    let deploy = Deployment::apply();
    let service_user = "interflow";

    // The system layout's ExecStart check: the unit execs `interflow-cli`
    // for an ingress pack — stage the very binary under test as it.
    std::fs::copy(bin(), "/usr/local/bin/interflow-cli").expect("stage the engine binary");

    // First install: creates the service user and the /srv/interflow
    // layout; nothing to carry yet, but the fresh tree must already be
    // the service user's.
    run_ok(
        &["node", "install", "--pack", &deploy.pack("ingress-edge")],
        &[],
    );
    let target = Path::new("/srv/interflow/realms/promptcn/packs/ingress-edge");
    let uid = id_of(service_user);

    // What a running node writes beside the pack — as root, the wrong
    // owner on purpose: the upgrade must settle it back.
    std::fs::create_dir_all(target.join("state/policy")).unwrap();
    std::fs::write(target.join("state/policy/policy.toml"), "generation = 8\n").unwrap();
    std::fs::write(target.join("audit.jsonl"), b"{\"event\":\"served\"}\n").unwrap();
    std::fs::write(target.join("audit.jsonl.lock"), b"").unwrap();

    // The upgrade: the carry runs inside publish, and the ownership
    // settle runs after it — the order this test exists to pin.
    run_ok(
        &["node", "install", "--pack", &deploy.pack("ingress-edge")],
        &[],
    );

    let mut wrong: Vec<String> = Vec::new();
    assert_tree_owned_by(target, uid, &mut wrong);
    assert!(
        wrong.is_empty(),
        "every file in the live tree belongs to {service_user} — these do not: {wrong:?}"
    );

    // The hub's failure face itself: the service user must be able to
    // open the sidecar lock for append (the EACCES of the 2026-11-29
    // journal line).
    let writable = std::process::Command::new("runuser")
        .args(["-u", service_user, "--", "test", "-w"])
        .arg(target.join("audit.jsonl.lock"))
        .status()
        .expect("runuser spawns")
        .success();
    assert!(
        writable,
        "the service user can write the audit sidecar lock — the hub's \
         audit sink claim depends on it"
    );
}

/// `id -u`/root gate for the system-layout tests (the CLI's own
/// `running_as_root` is private; the test states its own).
#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

#[cfg(unix)]
fn id_of(user: &str) -> u32 {
    let out = std::process::Command::new("id")
        .args(["-u", user])
        .output()
        .expect("id spawns");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u32>()
        .expect("uid parses")
}

#[cfg(unix)]
fn assert_tree_owned_by(dir: &Path, uid: u32, wrong: &mut Vec<String>) {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir).expect("tree walk");
    assert!(meta.is_dir());
    if meta.uid() != uid {
        wrong.push(format!("{} (dir)", dir.display()));
    }
    for entry in std::fs::read_dir(dir).expect("tree walk") {
        let path = entry.expect("tree walk").path();
        if path.is_dir() {
            assert_tree_owned_by(&path, uid, wrong);
        } else if std::fs::metadata(&path).expect("tree walk").uid() != uid {
            wrong.push(path.display().to_string());
        }
    }
}

/// A fresh install has nothing to carry: the staged pack's own material
/// lands verbatim, with no lineage directory conjured.
#[test]
fn a_fresh_install_carries_nothing() {
    let deploy = Deployment::apply();
    let srv = tempfile::tempdir().expect("tempdir");
    let target = srv.path().join("agent-fresh");
    interflow_cli::node_install::swap_pack_into(
        &PathBuf::from(deploy.pack("agent-desktop")),
        &target,
        None,
    )
    .expect("fresh install");
    assert!(target.join("pack.toml").exists());
    assert!(
        !target.join("state").exists(),
        "no lineage to carry on a fresh install"
    );
    assert!(!srv.path().join("agent-fresh.previous").exists());
    assert!(no_staging_left(&srv.path().join("realms/.staging")));
}

/// Installing moves forward only: a pack whose generation is LOWER than
/// the target's current install is refused by default and needs the
/// explicit `--allow-downgrade` — the typed rollback path
#[test]
fn downgrade_requires_the_allow_downgrade_flag() {
    let deploy = Deployment::apply();
    let manifest = deploy.dir.join("interflow.toml").display().to_string();
    let issuer = deploy.dir.join("issuer").display().to_string();

    // Rotate mints generation 2 into a staging directory beside the base.
    let base = deploy.pack("ingress-edge");
    run_ok(
        &[
            "rotate",
            "--manifest",
            &manifest,
            "--issuer",
            &issuer,
            "ingress/edge",
            "--pack",
            &base,
        ],
        &[],
    );
    let gen2 = deploy.pack("ingress-edge-gen2");

    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    run_ok(&["node", "install", "--pack", &gen2, "--root", &root], &[]);

    // Feeding the generation-1 pack back must be refused — with the flag
    // named in the error, before the swap touches anything.
    let refused = run(&["node", "install", "--pack", &base, "--root", &root], &[]);
    assert!(!refused.success, "a strict downgrade must be refused");
    assert!(
        refused.stderr.contains("downgrade refused"),
        "must name the refusal: {}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("--allow-downgrade"),
        "must point at the deliberate path: {}",
        refused.stderr
    );

    // The typed flag is the rollback path; the generation-2 install it
    // displaced lands in `.previous`.
    let rollback = run_ok(
        &[
            "node",
            "install",
            "--pack",
            &base,
            "--root",
            &root,
            "--allow-downgrade",
        ],
        &[],
    );
    assert!(
        rollback.stdout.contains("✔ installed ingress node edge"),
        "{}",
        rollback.stdout
    );
    assert!(
        srv.path()
            .join("realms/promptcn/packs/ingress-edge.previous/pack.toml")
            .exists(),
        "the rolled-over gen-2 install is kept as .previous"
    );
}

/// The rename lifecycle, end to end on a real layout (real directories, real
/// unit files): install the old name, re-apply the manifest with the node
/// renamed (same issuer — generations rise, the old render stays on disk),
/// install the new name — the closing sweep names the old unit AND the old
/// pack (the pair cross-reference alone cannot see), `doctor host` agrees,
/// and `node retire` closes the pair to a silent host.
#[test]
fn rename_leftovers_are_named_and_retired() {
    let deploy = Deployment::apply();
    // Preserve the OLD render exactly as it shipped before the rename.
    let corner = tempfile::tempdir().expect("tempdir");
    interflow_util::copy_dir_recursive(
        std::path::Path::new(&deploy.pack("ingress-edge")),
        &corner.path().join("ingress-edge"),
    )
    .expect("copy old pack");
    deploy.reapply_manifest(&MANIFEST.replace("[ingress.edge]", "[ingress.ecs-edge]"));

    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();

    // The old install itself is clean — its roster is the newest there is.
    let first = run_ok(
        &[
            "node",
            "install",
            "--pack",
            &corner.path().join("ingress-edge").display().to_string(),
            "--root",
            &root,
        ],
        &[],
    );
    assert!(
        !first.stdout.contains("host reconciliation"),
        "an in-service install is silent:\n{}",
        first.stdout
    );

    // The renamed install's closing sweep names the old unit AND old pack.
    let second = run_ok(
        &[
            "node",
            "install",
            "--pack",
            &deploy.pack("ingress-ecs-edge"),
            "--root",
            &root,
        ],
        &[],
    );
    assert!(
        second.stdout.contains("host reconciliation"),
        "the sweep must fire:\n{}",
        second.stdout
    );
    assert!(
        second
            .stdout
            .contains("ingress-edge (pack realms/promptcn/packs/ingress-edge + unit"),
        "the finding names the pack AND its unit:\n{}",
        second.stdout
    );
    assert!(
        second
            .stdout
            .contains("node retire --pack realms/promptcn/packs/ingress-edge"),
        "the executable remedy rides the finding:\n{}",
        second.stdout
    );

    // The standalone face agrees — and says the machine is fine once the
    // leftovers are retired (archive, never delete).
    let doctor = run_ok(&["doctor", "host", "--root", &root], &[]);
    assert!(
        doctor
            .stdout
            .contains("NOT in the realm's current signed roster"),
        "{}",
        doctor.stdout
    );

    let retire = run_ok(
        &[
            "node",
            "retire",
            "--pack",
            "realms/promptcn/packs/ingress-edge",
            "--root",
            &root,
        ],
        &[],
    );
    assert!(
        retire.stdout.contains("✔ retired ingress node edge"),
        "{}",
        retire.stdout
    );
    assert!(
        retire.stdout.contains("archived to"),
        "retirement archives rather than deletes:\n{}",
        retire.stdout
    );
    assert!(
        !srv.path()
            .join("realms/promptcn/packs/ingress-edge")
            .exists(),
        "the retired pack left its live slot"
    );
    assert!(
        !srv.path()
            .join("systemd/interflow-promptcn.ingress-edge.service")
            .exists(),
        "the retired unit file is gone"
    );
    let archived: Vec<_> = std::fs::read_dir(srv.path().join("realms/promptcn/packs"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("ingress-edge.retired-"))
        .collect();
    assert_eq!(archived.len(), 1, "the archive sits beside the packs root");

    let after = run_ok(&["doctor", "host", "--root", &root], &[]);
    assert!(
        after.stdout.contains("no orphans"),
        "after the retirement the host is silent:\n{}",
        after.stdout
    );
}

/// Retire names an INSTALLED pack or refuses — never guesses at directories.
#[test]
fn retire_of_a_non_pack_fails_cleanly() {
    let srv = tempfile::tempdir().expect("tempdir");
    let root = srv.path().display().to_string();
    std::fs::create_dir_all(srv.path().join("realms/promptcn/packs/not-a-pack")).unwrap();
    let refused = run(
        &[
            "node",
            "retire",
            "--pack",
            "realms/promptcn/packs/not-a-pack",
            "--root",
            &root,
        ],
        &[],
    );
    assert!(!refused.success);
    assert!(
        refused
            .stderr
            .contains("does not read as an installed pack"),
        "{}",
        refused.stderr
    );
}

/// The runtime half of the root job
/// after the tree settles, the SERVICE USER actually boots the engine
/// from the installed pack — a black box that catches every
/// "tree looks right, engine dies on start" shape the per-file uid
/// assertions cannot see (a missing x bit on `state/`, a wrong-group
/// key, a mode the engine refuses). The hub runs to its timeout; an
/// agent joins it over loopback so the hub's audit ledger takes a real
/// registration event — the sink writing under the service user is the
/// exact face the 2026-11-29 EACCES regression killed.
#[cfg(unix)]
#[test]
fn system_install_hub_boots_engines_blackbox_as_the_service_user() {
    if std::env::var_os("IFLOW_SYSTEM_INSTALL_TEST").is_none() || !running_as_root() {
        eprintln!(
            "skipped: needs root + IFLOW_SYSTEM_INSTALL_TEST=1 \
             (the CI root-container job)"
        );
        return;
    }
    let hub_port = 28666u16.to_string();
    let manifest = format!(
        r#"
[realm]
id = "promptcn-mesh"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:{hub_port}"
endpoint = "127.0.0.1:{hub_port}"
[workspace.main]
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:21450"
target_agent = "leo-mesh"
remote_addr = "127.0.0.1:21450"
[[agent.leo-mesh.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    );
    let deploy = Deployment::apply_manifest(&manifest);

    // The engines this topology execs: interflow-mesh for hub and mesh
    // agents. CI builds it beside the CLI under test (same profile).
    let cli_bin = PathBuf::from(env!("CARGO_BIN_EXE_interflow-cli"));
    let mesh_bin = cli_bin.parent().expect("target dir").join("interflow-mesh");
    assert!(
        mesh_bin.is_file(),
        "interflow-mesh must be built beside the CLI (CI: \
         cargo build -p interflow-mesh --bin interflow-mesh): {}",
        mesh_bin.display()
    );
    std::fs::copy(&mesh_bin, "/usr/local/bin/interflow-mesh").expect("stage interflow-mesh");
    make_executable("/usr/local/bin/interflow-mesh");
    std::fs::copy(&cli_bin, "/usr/local/bin/interflow-cli").expect("stage interflow-cli");
    make_executable("/usr/local/bin/interflow-cli");

    run_ok(
        &["node", "install", "--pack", &deploy.pack("hub-promptcn")],
        &[],
    );
    run_ok(
        &["node", "install", "--pack", &deploy.pack("agent-leo-mesh")],
        &[],
    );
    let hub_dir = Path::new("/srv/interflow/realms/promptcn-mesh/packs/hub-promptcn");

    // The black box: the hub under the service user until `timeout`
    // claims it (124) — a panic/config exit is any other code. Ledger
    // growth is judged over the WHOLE family (active + sealed segments):
    // a boot seals what it inherited, so the active file alone can start
    // over at zero while the family still grew.
    let audit_before = ledger_family_bytes(hub_dir);
    let hub = Command::new("runuser")
        .args([
            "-u",
            "interflow",
            "--",
            "timeout",
            "8",
            "/usr/local/bin/interflow-mesh",
        ])
        .args(["hub", "--pack"])
        .arg(hub_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn the hub under the service user");
    // Give the hub its (subsecond) readiness, then the agent joins over
    // loopback — one registration, one real audit event.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let agent = Command::new("runuser")
        .args([
            "-u",
            "interflow",
            "--",
            "timeout",
            "5",
            "/usr/local/bin/interflow-mesh",
        ])
        .args(["agent", "--pack"])
        .arg("/srv/interflow/realms/promptcn-mesh/packs/agent-leo-mesh")
        .output()
        .expect("spawn the agent under the service user");
    let hub = hub.wait_with_output().expect("the hub runs to its timeout");

    // The engines log to stdout (tracing) and report fatal errors on
    // stderr — judge both.
    let hub_log = format!(
        "{}{}",
        String::from_utf8_lossy(&hub.stdout),
        String::from_utf8_lossy(&hub.stderr)
    );
    let agent_log = format!(
        "{}{}",
        String::from_utf8_lossy(&agent.stdout),
        String::from_utf8_lossy(&agent.stderr)
    );
    assert_eq!(
        hub.status.code(),
        Some(124),
        "the hub must be killed by `timeout` (running), not exit on its own:\n{hub_log}"
    );
    assert!(
        !hub_log.contains("ERROR"),
        "a clean boot logs no ERROR:\n{hub_log}"
    );
    assert!(
        !hub_log.contains("[audit]"),
        "the audit sink must not complain about ownership:\n{hub_log}"
    );
    assert!(
        !agent_log.contains("ERROR"),
        "the agent registers without errors:\n{agent_log}"
    );
    assert!(
        agent_log.contains("Agent registered"),
        "the agent reached the hub (the registration line):\n{agent_log}"
    );
    assert!(
        ledger_family_bytes(hub_dir) > audit_before,
        "the audit ledger family grew — the sink writes as the service user"
    );
}

#[cfg(unix)]
fn make_executable(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .expect("stat the staged binary")
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).expect("chmod the staged binary");
}

#[cfg(unix)]
fn ledger_family_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            n == "audit.jsonl" || (n.starts_with("audit-") && n.ends_with(".jsonl.gz"))
        })
        .filter_map(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .sum()
}
