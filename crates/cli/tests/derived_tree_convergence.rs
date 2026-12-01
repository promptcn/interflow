//! The derived-tree convergence lock and the policy/identity boundary lock.
//!
//! `plan apply` renders two kinds of material: identity (the packs —
//! expensive, re-rendered only when the identity face moves) and the
//! DERIVED tree (systemd units, the nginx fragment set, `install.sh` — a
//! pure function of the declaration, never identity, never hot-reloaded).
//!
//! The first lock is differential: after ANY apply, on any fork, the
//! derived tree in dist equals what a from-scratch full render of the same
//! declaration produces — set-equal and byte-equal. Every derived file
//! carries the manifest digest in its vintage line, so an artifact some
//! fork forgets to write is red here for every policy edit, whatever its
//! own manifest inputs are.
//!
//! The second lock is the fast path's premise, stated the other way round:
//! a pack's identity, trust and role material (its `node.toml` shape, the
//! anchors its trust bundle carries) is a function of the identity face
//! ALONE. A policy edit that keeps the face — rule content inside the
//! workspaces an agent already trusts, a service address, a route — would
//! re-render a pack with exactly that material, so skipping the render
//! lost nothing; an edit that moves what the pack bakes (a role, a
//! trusted workspace) would not, and takes the full render. (The policy
//! snapshot a pack embeds — its policy file, the `node.toml` services
//! table — is the bootstrap copy and lags by design: the hot lane
//! supersedes it, with the service addresses in the signed policy.)
//!
//! Hub and control endpoints are closed loopback ports: publication
//! degrades to the manual-drop artifact — fast, deterministic, no network.

mod common;

use common::{RunOutcome, run};
use interflow_testkit::plan_corpus;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const REALM: &str = "derived-lock";

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir").keep(),
        }
    }

    /// The deployment edits its manifest in place — the store's binding
    /// contract anchors one file per realm.
    fn write_manifest(&self, text: &str) -> String {
        let path = self.dir.join("interflow.toml");
        std::fs::write(&path, text).expect("manifest write");
        path.display().to_string()
    }

    fn dist(&self) -> PathBuf {
        self.dir.join("dist")
    }

    fn apply_with(&self, extra: &[&str]) -> RunOutcome {
        let manifest = self.dir.join("interflow.toml").display().to_string();
        let issuer = self.dir.join("issuer").display().to_string();
        let out = self.dist().display().to_string();
        let mut args = vec![
            "plan",
            "apply",
            "--manifest",
            &manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ];
        args.extend(extra);
        run(&args)
    }

    fn apply(&self) -> RunOutcome {
        self.apply_with(&[])
    }

    /// An environment with `manifest_text` applied from scratch — the
    /// reference render.
    fn rendered(manifest_text: &str) -> Self {
        let env = Self::new();
        env.write_manifest(manifest_text);
        let applied = env.apply();
        assert!(applied.success, "fixture apply: {}", applied.stderr);
        env
    }
}

// ---------------------------------------------------------------------------
// Reading the trees
// ---------------------------------------------------------------------------

fn collect_files(path: &Path, root: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
    // A topology that renders no fragments has no `nginx/` at all.
    if !path.exists() {
        return;
    }
    if path.is_dir() {
        for entry in std::fs::read_dir(path)
            .expect("readable directory")
            .flatten()
        {
            collect_files(&entry.path(), root, files);
        }
        return;
    }
    let rel = path
        .strip_prefix(root)
        .expect("under the dist root")
        .to_string_lossy()
        .replace('\\', "/");
    files.insert(rel, std::fs::read(path).expect("readable file"));
}

/// Every derived file under a dist root — `nginx/**`, `systemd/**`,
/// `install.sh` — as tree-relative path → bytes, sorted. Anything else
/// under dist (packs, the policy mirror) is not the derived tree.
fn derived_tree(dist: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for top in ["nginx", "systemd"] {
        collect_files(&dist.join(top), dist, &mut files);
    }
    collect_files(&dist.join("install.sh"), dist, &mut files);
    files
}

fn text_of(dist: &Path, rel: &str) -> String {
    let path = dist.join(rel);
    assert!(path.is_file(), "{rel}: missing from dist");
    std::fs::read_to_string(path).expect("a present file reads")
}

fn mtimes(dist: &Path) -> BTreeMap<String, SystemTime> {
    derived_tree(dist)
        .keys()
        .map(|rel| {
            let modified = std::fs::metadata(dist.join(rel))
                .expect("metadata")
                .modified()
                .expect("mtime");
            (rel.clone(), modified)
        })
        .collect()
}

/// Names the differences between two derived trees — never a byte dump.
/// The files in `ignore` are not the renderer's and are left out.
fn assert_derived_trees_equal(actual: &Path, expected: &Path, what: &str) {
    assert_derived_trees_equal_ignoring(actual, expected, what, &[]);
}

fn assert_derived_trees_equal_ignoring(
    actual: &Path,
    expected: &Path,
    what: &str,
    ignore: &[&str],
) {
    let not_ignored = |rel: &&String| !ignore.contains(&rel.as_str());
    let (mut actual, mut expected) = (derived_tree(actual), derived_tree(expected));
    actual.retain(|rel, _| not_ignored(&rel));
    expected.retain(|rel, _| not_ignored(&rel));
    let mut differences = Vec::new();
    for rel in actual.keys().chain(expected.keys()) {
        match (actual.get(rel), expected.get(rel)) {
            (Some(a), Some(e)) if a == e => {}
            (None, None) => {}
            (Some(a), Some(e)) => {
                let (a, e) = (String::from_utf8_lossy(a), String::from_utf8_lossy(e));
                let first = a
                    .lines()
                    .zip(e.lines())
                    .position(|(x, y)| x != y)
                    .map_or_else(
                        || format!("lengths {} vs {}", a.len(), e.len()),
                        |i| format!("first differing line {}", i + 1),
                    );
                differences.push(format!("{rel}: differs ({first})"));
            }
            (Some(_), None) => differences.push(format!("{rel}: only in the actual tree")),
            (None, Some(_)) => differences.push(format!("{rel}: missing from the actual tree")),
        }
    }
    assert!(
        differences.is_empty(),
        "{what}:\n{}",
        differences.join("\n")
    );
}

/// The pack's shape — what it bakes that a signed bundle never delivers
/// later: `node.toml` without its embedded policy snapshot (the
/// `[[services]]` table is the bootstrap copy of the service set the hot
/// lane supersedes), and the trust bundle's anchors by NAME (issuer
/// fingerprints and the policy key are the store's own — a different
/// store renders different bytes for the same shape).
fn pack_shapes(dist: &Path) -> BTreeMap<String, String> {
    let packs = dist.join("packs");
    let mut shapes = BTreeMap::new();
    for entry in std::fs::read_dir(&packs).expect("dist/packs") {
        let dir = entry.expect("readable").path();
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut node = std::fs::read_to_string(dir.join("node.toml")).expect("node.toml");
        while node.contains("[[services]]") {
            node = plan_corpus::without_toml_section(&node, "[[services]]");
        }
        let anchors: Vec<String> = std::fs::read_to_string(dir.join("trust/bundle.toml"))
            .expect("trust/bundle.toml")
            .lines()
            .filter_map(|line| line.split_once(" = ").map(|(name, _)| name.to_owned()))
            .filter(|name| name != "generation" && name != "created" && name != "policy_key")
            .collect();
        shapes.insert(
            name,
            format!("--- node.toml\n{node}\n--- anchors\n{}", anchors.join("\n")),
        );
    }
    shapes
}

/// Every pack directory's SHA256SUMS — the "no pack re-rendered" evidence.
fn pack_digests(dist: &Path) -> BTreeMap<String, String> {
    let packs = dist.join("packs");
    std::fs::read_dir(&packs)
        .expect("dist/packs")
        .flatten()
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path().join("SHA256SUMS");
            assert!(path.is_file(), "{name}/SHA256SUMS: missing");
            let sums = std::fs::read_to_string(path).expect("a present file reads");
            (name, sums)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The corpora
// ---------------------------------------------------------------------------

fn front_proxy_text() -> String {
    plan_corpus::frontend_proxy_manifest_text(REALM, 8080)
}

fn mesh_text() -> String {
    plan_corpus::mesh_manifest_text(REALM, 11434, 8080)
}

/// One corpus under test: its name, its base declaration, and the
/// policy-list edits exercised on it.
type Corpus = (&'static str, String, fn(&str) -> Vec<Mutation>);

/// One policy-list edit and whether it moves what a pack bakes.
struct Mutation {
    name: &'static str,
    manifest: String,
    /// The edit changes a pack's baked shape (a role, a trusted
    /// workspace) and must take the full render.
    shape_change: bool,
}

fn front_proxy_mutations(base: &str) -> Vec<Mutation> {
    vec![
        Mutation {
            name: "a second service + public route",
            manifest: plan_corpus::with_second_route(base, 8081),
            shape_change: false,
        },
        Mutation {
            name: "a service address",
            manifest: plan_corpus::with_service_port(base, 8080, 8081),
            shape_change: false,
        },
        Mutation {
            name: "the public route's host",
            manifest: base.replace(
                "host = \"asr.example.com\"",
                "host = \"speech.example.com\"",
            ),
            shape_change: false,
        },
    ]
}

fn mesh_mutations(base: &str) -> Vec<Mutation> {
    let second_rule = base.replace(
        "[agent.home-win]\n",
        "[[agent.leo-mesh.mesh_ingress]]\nname = \"tts\"\nlisten = \
         \"127.0.0.1:24101\"\ntarget_agent = \"home-win\"\nremote_addr = \
         \"127.0.0.1:11435\"\n\n[agent.home-win]\n",
    );
    vec![
        Mutation {
            name: "a rule's remote address",
            manifest: plan_corpus::mesh_manifest_text(REALM, 11435, 8080),
            shape_change: false,
        },
        Mutation {
            name: "a service address",
            manifest: plan_corpus::mesh_manifest_text(REALM, 11434, 8081),
            shape_change: false,
        },
        Mutation {
            name: "a second rule over a trusted pair",
            manifest: second_rule,
            shape_change: false,
        },
        Mutation {
            name: "a role flip",
            manifest: plan_corpus::with_role_flip(base, 11434),
            shape_change: true,
        },
        Mutation {
            name: "a new trusted workspace",
            manifest: plan_corpus::with_cross_workspace_peer(base, 11434),
            shape_change: true,
        },
    ]
}

// ---------------------------------------------------------------------------
// Lock 1 — the derived tree converges on every fork
// ---------------------------------------------------------------------------

/// For every policy-list edit, on both topologies: the fast path (or, for
/// an edit that moves the face, the full render) leaves dist's derived
/// tree exactly equal to a from-scratch full render of the same
/// declaration.
#[test]
fn every_policy_edit_leaves_the_derived_tree_equal_to_a_full_render() {
    let cases: [Corpus; 2] = [
        ("front proxy", front_proxy_text(), front_proxy_mutations),
        ("mesh", mesh_text(), mesh_mutations),
    ];
    for (topology, base, mutations) in cases {
        for mutation in mutations(&base) {
            let env = Env::rendered(&base);
            env.write_manifest(&mutation.manifest);
            let applied = env.apply();
            assert!(
                applied.success,
                "{topology} / {}: apply failed: {}",
                mutation.name, applied.stderr
            );
            let took_the_fast_path = applied.stdout.contains("policy-only change");
            assert_eq!(
                took_the_fast_path, !mutation.shape_change,
                "{topology} / {}: the fork must follow whether the edit moves what a pack bakes",
                mutation.name
            );
            let reference = Env::rendered(&mutation.manifest);
            assert_derived_trees_equal(
                &env.dist(),
                &reference.dist(),
                &format!("{topology} / {} — derived tree after apply", mutation.name),
            );
        }
    }
}

/// An unchanged declaration whose dist tree lags is not "nothing to do":
/// the next apply heals it. This is the shape a tree damaged before the
/// convergence existed is in.
#[test]
fn unchanged_apply_heals_a_lagging_derived_tree() {
    let env = Env::rendered(&front_proxy_text());
    let vhost = env.dist().join("nginx/http/interflow-vhost-edge.conf");
    std::fs::write(&vhost, "# an older build's fragment output\n").expect("tamper");
    std::fs::remove_file(env.dist().join("nginx/http/interflow-http.conf")).expect("remove");

    let healed = env.apply();
    assert!(healed.success, "healing apply: {}", healed.stderr);
    assert_derived_trees_equal(
        &env.dist(),
        &Env::rendered(&front_proxy_text()).dist(),
        "an unchanged apply must heal a lagging derived tree",
    );
}

/// `--force-rerender` bypasses the gate, not the convergence: a lagging
/// fragment set is healed on that path too.
#[test]
fn force_rerender_converges_the_derived_tree() {
    let env = Env::rendered(&front_proxy_text());
    std::fs::write(
        env.dist().join("systemd/interflow-agent-desktop.service"),
        "a unit some other tool wrote\n",
    )
    .expect("tamper");
    std::fs::remove_file(env.dist().join("install.sh")).expect("remove");
    let forced = env.apply_with(&["--force-rerender"]);
    assert!(forced.success, "{}", forced.stderr);
    assert_derived_trees_equal(
        &env.dist(),
        &Env::rendered(&front_proxy_text()).dist(),
        "--force-rerender must converge the derived tree",
    );
}

/// A converged tree is not rewritten: the same declaration applied again
/// leaves every derived file's modification time alone.
#[test]
fn a_converged_tree_is_not_rewritten() {
    let env = Env::rendered(&front_proxy_text());
    let before = mtimes(&env.dist());
    assert!(!before.is_empty(), "fixture: the derived tree exists");
    std::thread::sleep(std::time::Duration::from_millis(20));

    let again = env.apply();
    assert!(again.success, "{}", again.stderr);
    assert!(
        again.stdout.contains("nothing to do"),
        "a converged tree is a plain no-op: {}",
        again.stdout
    );
    assert!(
        !again.stdout.contains("front proxy"),
        "a converged tree is a plain no-op: {}",
        again.stdout
    );
    assert_eq!(
        mtimes(&env.dist()),
        before,
        "a converged tree must not be rewritten"
    );
}

// ---------------------------------------------------------------------------
// Lock 1b — set semantics of the managed directories
// ---------------------------------------------------------------------------

/// The managed directories hold exactly the render set: a file of the
/// renderer's naming that the set retired is removed (and the front proxy
/// told to drop its copy); anything else lying there is not interflow's to
/// touch.
#[test]
fn superseded_owned_files_are_pruned_and_foreign_files_left_alone() {
    let env = Env::rendered(&front_proxy_text());
    for (rel, body) in [
        (
            "nginx/http/interflow-vhost-ghost.conf",
            "a vhost of a retired ingress\n",
        ),
        (
            "systemd/interflow-agent-ghost.service",
            "a unit of a retired node\n",
        ),
        ("nginx/http/custom.conf", "the operator's own fragment\n"),
        (
            "nginx/http/interflow-notes.txt",
            "interflow-prefixed, not a fragment\n",
        ),
        (
            "nginx/http/notes-interflow-vhost-edge.conf",
            "fragment-suffixed, not interflow's\n",
        ),
    ] {
        std::fs::create_dir_all(env.dist().join(rel).parent().expect("a parent directory"))
            .expect("fixture directory");
        std::fs::write(env.dist().join(rel), body).expect("fixture file writes");
    }

    let foreign: [&str; 3] = [
        "nginx/http/custom.conf",
        "nginx/http/interflow-notes.txt",
        "nginx/http/notes-interflow-vhost-edge.conf",
    ];
    let pruned = env.apply();
    assert!(pruned.success, "{}", pruned.stderr);
    assert_derived_trees_equal_ignoring(
        &env.dist(),
        &Env::rendered(&front_proxy_text()).dist(),
        "an unchanged apply must prune exactly the superseded owned files",
        &foreign,
    );
    for untouched in foreign {
        assert!(
            env.dist().join(untouched).is_file(),
            "{untouched}: not the renderer's file to remove"
        );
    }
    assert!(
        pruned
            .stdout
            .contains("front proxy: install the new nginx fragments"),
        "{}",
        pruned.stdout
    );
    assert!(
        pruned.stdout.contains(
            "remove on the front proxy (no longer rendered): nginx/http/interflow-vhost-ghost.conf"
        ),
        "the operator learns the front proxy still holds the retired fragment: {}",
        pruned.stdout
    );
}

/// A declaration that renders no fragments does not touch `dist/nginx`: a
/// deployment that left the front-proxy topology keeps its fragments in
/// dist, and their retirement on the servers stays the operator's. The
/// units it no longer renders are pruned like any superseded file.
#[test]
fn a_declaration_without_fragments_leaves_dist_nginx_alone() {
    let env = Env::rendered(&front_proxy_text());
    let fragments_before: BTreeMap<String, Vec<u8>> = derived_tree(&env.dist())
        .into_iter()
        .filter(|(rel, _)| rel.starts_with("nginx/"))
        .collect();
    assert!(
        !fragments_before.is_empty(),
        "fixture: fragments were rendered"
    );

    // The same realm, now a mesh deployment with no ingress at all.
    let mesh_only = plan_corpus::mesh_manifest_text(REALM, 11434, 8080);
    env.write_manifest(&mesh_only);
    let applied = env.apply();
    assert!(applied.success, "{}", applied.stderr);
    let fragments_after: BTreeMap<String, Vec<u8>> = derived_tree(&env.dist())
        .into_iter()
        .filter(|(rel, _)| rel.starts_with("nginx/"))
        .collect();
    assert_eq!(
        fragments_after, fragments_before,
        "an empty fragment set leaves dist/nginx alone"
    );
    assert!(
        !env.dist()
            .join("systemd/interflow-ingress-edge.service")
            .exists()
            && !env
                .dist()
                .join("systemd/interflow-agent-desktop.service")
                .exists(),
        "the units the declaration no longer renders are pruned"
    );
    assert!(
        !applied.stdout.contains("front proxy"),
        "no fragment set, no handoff: {}",
        applied.stdout
    );
}

// ---------------------------------------------------------------------------
// Lock 2 — pack bytes are a function of the identity face
// ---------------------------------------------------------------------------

/// A role flip changes what the pack bakes — the node's engine, its dial
/// endpoint, its trust bundle — and takes the full render: a policy-only
/// apply would leave the node on its old role.
#[test]
fn role_flip_is_an_identity_edit() {
    let env = Env::rendered(&mesh_text());
    let before = pack_shapes(&env.dist());
    let flipped = plan_corpus::with_role_flip(&mesh_text(), 11434);
    env.write_manifest(&flipped);

    let applied = env.apply();
    assert!(applied.success, "role flip apply: {}", applied.stderr);
    assert!(
        !applied.stdout.contains("policy-only change"),
        "a role flip must not ride the policy-only fast path: {}",
        applied.stdout
    );
    let reference = Env::rendered(&flipped);
    let node = text_of(&env.dist(), "packs/agent-svc-host/node.toml");
    assert!(
        node.contains("[mesh]"),
        "the flipped agent's pack must bake its new role: {node}"
    );
    assert_ne!(
        pack_shapes(&env.dist()),
        before,
        "the premise: a role flip changes what the packs bake"
    );
    assert_derived_trees_equal(
        &env.dist(),
        &reference.dist(),
        "the derived tree after a role flip",
    );
}

/// A rule naming a peer in a workspace the agent did not trust yet grows
/// its trust bundle — identity material, an identity edit.
#[test]
fn new_cross_workspace_peer_is_an_identity_edit() {
    let env = Env::rendered(&mesh_text());
    let grown = plan_corpus::with_cross_workspace_peer(&mesh_text(), 11434);
    env.write_manifest(&grown);

    let applied = env.apply();
    assert!(
        applied.success,
        "cross-workspace peer apply: {}",
        applied.stderr
    );
    assert!(
        !applied.stdout.contains("policy-only change"),
        "a new trusted workspace must not ride the policy-only fast path: {}",
        applied.stdout
    );
    let bundle = text_of(&env.dist(), "packs/agent-leo-mesh/trust/bundle.toml");
    assert!(
        bundle.contains("workspace/other"),
        "the connector's trust bundle must anchor the new peer workspace: {bundle}"
    );
    assert_derived_trees_equal(
        &env.dist(),
        &Env::rendered(&grown).dist(),
        "the derived tree after a new trusted workspace",
    );
}

/// The fast path's premise, locked from both ends: an edit that keeps the
/// identity face re-renders nothing (every SHA256SUMS unchanged) — and a
/// from-scratch render of the same edit WOULD have produced the same
/// packs, so skipping the render lost nothing. An edit that moves the face
/// would have produced different packs.
#[test]
fn pack_bytes_are_a_function_of_the_identity_face() {
    let cases: [Corpus; 2] = [
        ("front proxy", front_proxy_text(), front_proxy_mutations),
        ("mesh", mesh_text(), mesh_mutations),
    ];
    for (topology, base, mutations) in cases {
        for mutation in mutations(&base) {
            let env = Env::rendered(&base);
            let shapes_before = pack_shapes(&env.dist());
            let digests_before = pack_digests(&env.dist());
            env.write_manifest(&mutation.manifest);
            let applied = env.apply();
            assert!(
                applied.success,
                "{topology} / {}: {}",
                mutation.name, applied.stderr
            );
            let reference = Env::rendered(&mutation.manifest);
            let shapes_reference = pack_shapes(&reference.dist());
            let case = format!("{topology} / {}", mutation.name);
            if mutation.shape_change {
                assert_ne!(
                    shapes_reference, shapes_before,
                    "{case}: the edit must move what the packs bake"
                );
                assert_ne!(
                    pack_digests(&env.dist()),
                    digests_before,
                    "{case}: the packs re-render"
                );
            } else {
                assert!(
                    applied.stdout.contains("policy-only change"),
                    "{case}: the edit keeps the face and takes the fast path"
                );
                assert_eq!(
                    pack_digests(&env.dist()),
                    digests_before,
                    "{case}: no pack re-rendered"
                );
                assert_eq!(
                    shapes_reference, shapes_before,
                    "{case}: a full render would have baked the same packs"
                );
            }
        }
    }
}
