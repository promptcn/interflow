//! Atomic publication of pack directories, driven through the real binary:
//! every writer — `rotate --out`, the full-render `apply`, `node install` —
//! puts a pack on disk through one primitive. A reader therefore never sees
//! a torn tree, a failed render never damages a live pack, a re-render
//! carries no stale file, and an in-place rotate keeps the previous install
//! where the narration says it does.

mod common;
use common::{run, run_ok};

use std::path::{Path, PathBuf};

const OFFLINE_MANIFEST: &str = r#"
[realm]
id = "promptcn"
control_endpoint = "127.0.0.1:26666"

[public_tls]
mode = "frontend-proxy"

[identity]
mode = "offline"
leaf_ttl = "90d"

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

struct Deployment {
    dir: PathBuf,
    manifest: String,
    issuer: String,
    base: PathBuf,
}

fn apply_fixture(manifest: &str) -> Deployment {
    let dir = tempfile::tempdir().expect("tempdir").keep();
    std::fs::write(dir.join("interflow.toml"), manifest).unwrap();
    let manifest = dir.join("interflow.toml").display().to_string();
    let issuer = dir.join("issuer").display().to_string();
    let out = dir.join("dist").display().to_string();
    run_ok(&[
        "plan",
        "apply",
        "--manifest",
        &manifest,
        "--issuer",
        &issuer,
        "--out",
        &out,
    ]);
    Deployment {
        base: dir.join("dist/packs/ingress-edge"),
        dir,
        manifest,
        issuer,
    }
}

fn apply_again(d: &Deployment, extra: &[&str]) -> common::RunOutcome {
    let out = d.dir.join("dist").display().to_string();
    let mut args = vec![
        "plan",
        "apply",
        "--manifest",
        &d.manifest,
        "--issuer",
        &d.issuer,
        "--out",
        &out,
    ];
    args.extend_from_slice(extra);
    run_ok(&args)
}

fn generation_of(dir: &Path) -> u64 {
    interflow_identity::pack_generation_of(dir).expect("pack.toml reads")
}

fn no_staging_left(packs_root: &Path) -> bool {
    std::fs::read_dir(packs_root)
        .expect("packs root")
        .flatten()
        .all(|entry| !entry.file_name().to_string_lossy().starts_with(".staging-"))
}

/// `rotate --out <the pack itself>` is the shape that rewrites a RUNNING
/// node's directory. It publishes atomically (the previous install kept as
/// `<pack>.previous`, the node-local lineage carried) and its narration
/// states what is now true: the old pack at that path is gone, the step
/// that makes the new generation take effect is a restart.
#[test]
fn rotate_in_place_keeps_the_previous_install_and_says_so() {
    let d = apply_fixture(OFFLINE_MANIFEST);
    assert_eq!(generation_of(&d.base), 1);

    // What a running node wrote into its pack root.
    std::fs::create_dir_all(d.base.join("state/policy")).unwrap();
    std::fs::write(d.base.join("state/policy/live.policy"), b"accepted").unwrap();
    std::fs::write(d.base.join("audit.jsonl"), b"{\"event\":\"served\"}\n").unwrap();

    let base = d.base.display().to_string();
    let out = run_ok(&[
        "rotate",
        "--manifest",
        &d.manifest,
        "--issuer",
        &d.issuer,
        "ingress/edge",
        "--pack",
        &base,
        "--out",
        &base,
    ]);

    // The live slot holds the new generation and loads clean.
    assert_eq!(generation_of(&d.base), 2);
    interflow_identity::CredentialPack::load(&d.base).expect("the published pack loads");
    // The previous install is the OLD content, exactly where the output
    // says; the "stays valid at its old path" line would be false here.
    let previous = d.dir.join("dist/packs/ingress-edge.previous");
    assert_eq!(
        generation_of(&previous),
        1,
        "the backup is the previous content"
    );
    assert!(
        out.stdout.contains(&format!(
            "in place: the previous install is kept at {}",
            previous.display()
        )),
        "the narration names the backup: {}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("rollback: the old pack at"),
        "the old path was replaced — it no longer holds the old pack: {}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("next: restart the node running this directory onto generation 2"),
        "the in-place form names the restart as the step that adopts the generation: {}",
        out.stdout
    );
    assert!(
        !out.stdout.contains("next: distribute the new pack"),
        "nothing is left to distribute: {}",
        out.stdout
    );
    // The node-local lineage travels with the install.
    assert_eq!(
        std::fs::read(d.base.join("state/policy/live.policy")).unwrap(),
        b"accepted"
    );
    assert_eq!(
        std::fs::read(d.base.join("audit.jsonl")).unwrap(),
        b"{\"event\":\"served\"}\n"
    );
    assert!(no_staging_left(&d.dir.join("dist/packs")));
    // The rotated pack carries its embedded revocation snapshot (offline
    // tier) — folded in while staged, so the tree was complete at the swap.
    assert!(d.base.join("trust/crls").is_dir());
}

/// The default rotate form is unchanged: it renders a `-genN` distribution
/// sibling, touches nothing in place, keeps no backup, and still ends with
/// the generic distribution step.
#[test]
fn default_rotate_leaves_the_base_untouched() {
    let d = apply_fixture(OFFLINE_MANIFEST);
    let base = d.base.display().to_string();
    let out = run_ok(&[
        "rotate",
        "--manifest",
        &d.manifest,
        "--issuer",
        &d.issuer,
        "ingress/edge",
        "--pack",
        &base,
    ]);
    assert_eq!(generation_of(&d.base), 1, "the base pack is not rewritten");
    assert_eq!(
        generation_of(&d.dir.join("dist/packs/ingress-edge-gen2")),
        2
    );
    assert!(!d.dir.join("dist/packs/ingress-edge-gen2.previous").exists());
    assert!(
        out.stdout.contains("rollback: the old pack at"),
        "the old pack sits at its own path and stays valid: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains("next: distribute the new pack"),
        "the distribution step stands: {}",
        out.stdout
    );
}

/// A directory that exists but is not a pack is never replaced wholesale —
/// the stance `plan stage` and the sealed installer already take.
#[test]
fn rotate_refuses_to_replace_a_foreign_directory() {
    let d = apply_fixture(OFFLINE_MANIFEST);
    let foreign = d.dir.join("dist/packs/not-a-pack");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("notes.txt"), b"operator's own files").unwrap();
    let base = d.base.display().to_string();
    let foreign = foreign.display().to_string();
    let out = run(&[
        "rotate",
        "--manifest",
        &d.manifest,
        "--issuer",
        &d.issuer,
        "ingress/edge",
        "--pack",
        &base,
        "--out",
        &foreign,
    ]);
    assert!(!out.success, "a foreign directory must be refused");
    assert!(
        out.stderr
            .contains("already exists and is not a pack directory"),
        "the refusal names the directory: {}",
        out.stderr
    );
    assert_eq!(
        std::fs::read(d.dir.join("dist/packs/not-a-pack/notes.txt")).unwrap(),
        b"operator's own files",
        "the foreign directory is intact"
    );
}

/// A full re-render replaces each base pack wholesale: a credential the new
/// manifest no longer issues (a workspace that left the ingress) is gone
/// from the new tree instead of surviving beside the new content — the
/// loader enumerates `identity/*.crt`, so a leftover stayed a live
/// identity, blessed into the new `SHA256SUMS`.
#[test]
fn apply_rerender_drops_credentials_no_render_issues() {
    let two_workspaces = OFFLINE_MANIFEST.replacen(
        "[ingress.edge]\nworkspaces = [\"default\"]",
        "[ingress.edge]\nworkspaces = [\"default\", \"extra\"]",
        1,
    ) + "\n[workspace.extra]\n\n[agent.extra-node]\nworkspace = \"extra\"\n\n\
         [[agent.extra-node.services]]\nid = \"api\"\naddress = \"127.0.0.1:18081\"\n";
    let d = apply_fixture(&two_workspaces);
    let stray = d.base.join("identity/ingress-extra.crt");
    assert!(
        stray.is_file(),
        "fixture: the ingress carries the extra workspace"
    );
    // A GUI leg may run straight from the dist tree: its lineage lives here.
    std::fs::create_dir_all(d.base.join("state/policy")).unwrap();
    std::fs::write(d.base.join("state/policy/live.policy"), b"accepted").unwrap();

    std::fs::write(d.dir.join("interflow.toml"), OFFLINE_MANIFEST).unwrap();
    apply_again(&d, &["--force-rerender"]);

    assert!(
        !stray.exists(),
        "a re-render is built from scratch — the departed workspace's credential must not survive"
    );
    let pack =
        interflow_identity::CredentialPack::load(&d.base).expect("the re-rendered pack loads");
    assert_eq!(pack.ingress_identities().unwrap().len(), 1);
    assert_eq!(
        std::fs::read(d.base.join("state/policy/live.policy")).unwrap(),
        b"accepted",
        "the dist base pack's lineage survives the re-render"
    );
    // The dist tree is a build artifact: no backup is left beside a base.
    assert!(!d.dir.join("dist/packs/ingress-edge.previous").exists());
    assert!(no_staging_left(&d.dir.join("dist/packs")));
}
