//! Integration tests for `interflow-cli deployment forget` — the real
//! binary against temp folder shapes: the happy archive, the operator
//! guard (refused, then passed with the explicit flag), and the
//! non-deployment refusal. The forget core's own matrix lives beside it
//! (`crates/cli/src/deployment.rs`); these pin the SHIPPED face — argument
//! parsing, narrative lines, exit codes.

mod common;
use common::run;

use std::path::Path;

/// A temp folder shaped as one deployment copy.
fn shape(dir: &Path, name: &str) -> std::path::PathBuf {
    let root = dir.join(name);
    std::fs::create_dir_all(root.join("dist/packs/agent-desktop")).unwrap();
    std::fs::write(root.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
    std::fs::write(
        root.join("dist/packs/agent-desktop/pack.toml"),
        "node = \"desktop\"\n",
    )
    .unwrap();
    root
}

/// A parseable `backup.json` — written with the config's own serde, so the
/// shape this test asserts is the shape the reader defines.
fn configure_backup(issuer: &Path) {
    std::fs::create_dir_all(issuer).unwrap();
    let cfg = interflow_identity::backup::BackupConfig {
        version: 2,
        recipient: "ifseal1-pk-test".to_owned(),
        backup_dir: issuer.with_file_name("issuer-backups"),
        retention: interflow_identity::backup::DEFAULT_RETENTION,
        initialized_at: "2026-11-14T00:00:00Z".to_owned(),
    };
    std::fs::write(
        issuer.join("backup.json"),
        serde_json::to_string(&cfg).unwrap(),
    )
    .unwrap();
}

/// The happy leg: a participant-shaped copy archives beside itself, the
/// narrative names where it went and how to regret, and the archive keeps
/// its manifest (regret = move it back).
#[test]
fn forget_archives_the_copy_and_narrates_the_regret() {
    let dir = tempfile::tempdir().unwrap();
    let root = shape(dir.path(), "home-win");
    let out = run(&["deployment", "forget", &root.display().to_string()]);
    assert!(
        out.success,
        "stdout: {}\nstderr: {}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("✔ forgot deployment home-win"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("role on this machine: participant"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("archived to"), "{}", out.stdout);
    assert!(
        out.stdout.contains("regret: move the folder back"),
        "{}",
        out.stdout
    );
    assert!(!root.exists(), "the original is gone");

    let archived: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".retired-"))
        .collect();
    assert_eq!(archived.len(), 1);
    assert!(
        archived[0].path().join("interflow.toml").is_file(),
        "the archive keeps its manifest"
    );
}

/// The guard leg: an operator tree (issuer with a configured backup) is
/// refused without the flag — nothing moves — and passes with it.
#[test]
fn operator_trees_are_refused_then_allowed_by_the_explicit_flag() {
    let dir = tempfile::tempdir().unwrap();
    let root = shape(dir.path(), "promptcn");
    configure_backup(&root.join("issuer"));

    let refused = run(&["deployment", "forget", &root.display().to_string()]);
    assert!(!refused.success, "the guard refuses: {}", refused.stdout);
    assert!(
        refused.stderr.contains("source original"),
        "stderr: {}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("--allow-operator"),
        "stderr: {}",
        refused.stderr
    );
    assert!(root.exists(), "nothing moved on refusal");

    let allowed = run(&[
        "deployment",
        "forget",
        &root.display().to_string(),
        "--allow-operator",
    ]);
    assert!(
        allowed.success,
        "stdout: {}\nstderr: {}",
        allowed.stdout, allowed.stderr
    );
    assert!(
        allowed.stdout.contains("role on this machine: operator"),
        "{}",
        allowed.stdout
    );
    assert!(!root.exists(), "the flag really forgot it");
}

/// A folder without a manifest is not a deployment — refused with the
/// path named, exit code non-zero, folder untouched.
#[test]
fn forget_refuses_non_deployments() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    let out = run(&["deployment", "forget", &plain.display().to_string()]);
    assert!(!out.success);
    assert!(
        out.stderr.contains("not a deployment folder"),
        "stderr: {}",
        out.stderr
    );
    assert!(plain.exists());
}
