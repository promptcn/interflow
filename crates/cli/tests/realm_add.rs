//! `interflow-cli realm add` — one-command realm provisioning.
//!
//! The command owns the deployment-tree layout, the create-only manifest,
//! the issuer store/backup bootstrap and the address-reuse preflight; these
//! cases exercise the shipped binary end to end.

mod common;
use common::{bin, run, run_ok};
use std::path::Path;
use std::process::Command;

fn add_args(root: &Path, realm: &str, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "realm".to_owned(),
        "add".to_owned(),
        realm.to_owned(),
        "--root".to_owned(),
        root.display().to_string(),
        // Keep the test quiet and deterministic: no generated backup
        // identity is printed.
        "--no-issuer-backup".to_owned(),
    ];
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    args
}

fn run_owned(args: &[String]) -> common::RunOutcome {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs)
}

/// An expose realm is fully provisioned in one command: tree, manifest,
/// issuer store and the rendered dist (packs + realm-prefixed units).
#[test]
fn realm_add_provisions_an_expose_realm_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("deploy-root");
    let out = run_owned(&add_args(&root, "customer-a", &[]));
    assert!(out.success, "realm add: {}\n{}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("realm customer-a provisioned"),
        "{}",
        out.stdout
    );

    let tree = root.join("customer-a");
    assert!(tree.join("interflow.toml").is_file());
    assert!(
        tree.join("issuer/store.db").is_file(),
        "issuer store exists"
    );
    assert!(
        tree.join("dist/packs/ingress-edge/pack.toml").is_file(),
        "the apply rendered the ingress pack"
    );
    assert!(
        tree.join("dist/packs/agent-desktop/pack.toml").is_file(),
        "the apply rendered the agent pack"
    );
    assert!(
        tree.join("dist/systemd/interflow-customer-a.ingress-edge.service")
            .is_file(),
        "realm-prefixed unit names"
    );

    // Create-only: a second add for the same id refuses and leaves the
    // tree untouched.
    let again = run_owned(&add_args(&root, "customer-a", &[]));
    assert!(!again.success, "a live realm must not be overwritten");
    assert!(again.stderr.contains("already exists"), "{}", again.stderr);
}

/// `--no-apply` creates only the declaration; a sibling realm declaring
/// the same listener is refused unless the operator opts into the
/// cross-host reading.
#[test]
fn realm_add_checks_listener_reuse_across_deployments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("deploy-root");
    let first = run_owned(&add_args(&root, "realm-a", &["--no-apply"]));
    assert!(first.success, "{}\n{}", first.stdout, first.stderr);

    let clash = run_owned(&add_args(&root, "realm-b", &["--no-apply"]));
    assert!(!clash.success, "the shared public listener must be refused");
    assert!(
        clash.stderr.contains("already declared by deployment") && clash.stderr.contains("realm-a"),
        "{}",
        clash.stderr
    );
    assert!(
        !root.join("realm-b").exists(),
        "a refused realm leaves no tree"
    );

    let allowed = run_owned(&add_args(
        &root,
        "realm-b",
        &["--no-apply", "--allow-address-reuse"],
    ));
    assert!(allowed.success, "{}", allowed.stderr);
    assert!(root.join("realm-b").join("interflow.toml").is_file());
}

/// The shipped binary's `plan validate` rejects the listener typos the
/// manifest now checks at plan time (not at node boot).
#[test]
fn plan_validate_rejects_listener_typos() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("interflow.toml");
    std::fs::write(
        &manifest,
        r#"
[realm]
id = "t"
control_endpoint = "relay.example.com:16666"
[identity]
mode = "offline"
leaf_ttl = "90d"
[workspace.main]
[ingress.edge]
workspaces = ["main"]
listen = "not-an-address"
[agent.desktop]
workspace = "main"
[[agent.desktop.services]]
id = "web"
address = "127.0.0.1:8080"
[[route]]
host = "web.example.com"
service = "main/desktop/web"
"#,
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "plan",
            "validate",
            "--manifest",
            &manifest.display().to_string(),
        ])
        .output()
        .expect("spawn interflow");
    assert!(
        !out.status.success(),
        "a typo'd listen must fail validation"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not a valid socket address"), "{stderr}");
}

/// Silence the unused helper warning in this crate's subset compile.
#[test]
fn the_real_binary_is_the_shipped_face() {
    assert!(bin().is_file() || run_ok(&["--version"]).success);
}
