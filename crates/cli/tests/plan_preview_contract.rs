//! Preview honorability — the cross-face contract test class.
//!
//! The plan face's family of defects (three same-day incidents, 2026-11-02)
//! all leaked through the same seam: the matrix was VERTICAL — each face
//! asserted its own output against a state it had built for itself, and no
//! test ever put `plan diff` and `plan apply` on the SAME store and tree
//! and checked that the promises were kept. The family's definition is
//! "face A's statement about state S ≠ face B's behavior on state S", so
//! the only guard that holds it is horizontal: for every corpus state,
//! parse what diff promises, run apply, and require every action to be
//! covered by a promise — an unpromised action is the family, red.
//!
//! The promise/action vocabulary comes from the tested crate itself
//! (`interflow_cli::plan::narration`): diff and apply compose their lines
//! from those constants, and this test parses with the SAME constants —
//! rewording a line reflows the test with it, so the test can never drift
//! from the faces it polices.
//!
//! The corpus (the family's known members; a new seam adds a cell — the
//! shared state builders live in interflow-testkit's `plan_corpus`):
//! - healthy tree × zero drift / policy edits / identity edits
//! - stale baseline cache (digest disagrees, snapshot proves unchanged)
//!   × zero drift / policy edits / identity edits
//! - stale tree, trust (a real revoke past the embedded CRLs) × zero drift,
//!   and the incident's exact order: policy-only apply THEN revoke
//! - stale tree, format (a retired pack.toml vintage) × zero drift / policy edits
//! - watermark divergence (a node state mirror above the bookkeeping)
//! - the derived tree and the front-proxy handoff: a policy edit that adds
//!   a public host, a lagging fragment set under an unchanged declaration,
//!   a converged tree (silence), an edit the served set does not feel
//!   (silence), the re-publish under a handoff
//! - what a pack bakes in: a role flip, a new trusted workspace (identity
//!   edits), and a tree whose packs baked a shape the declaration left
//!   behind
//! - a damaged baseline fails loudly on BOTH faces
//!
//! The hub endpoint is a closed loopback port: publication degrades to the
//! manual-drop artifact — fast, deterministic, no network. Every cell is
//! re-runnable locally with
//! `cargo nextest run -p interflow-cli --test plan_preview_contract`.
//!
//! Backlog: (internal design notes)
//! and (internal design notes).

mod common;

use common::{RunOutcome, run};
use interflow_cli::plan::narration::{action, promise};
use interflow_identity::issuance::IssuerStore;
use interflow_testkit::plan_corpus;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// The scene: one temp directory, one manifest, one issuer store, one dist
// tree — both faces act on the exact same bytes.
// ---------------------------------------------------------------------------

struct Scene {
    dir: PathBuf,
}

impl Scene {
    fn new() -> Self {
        let scene = Self {
            dir: tempfile::tempdir().expect("tempdir").keep(),
        };
        scene.manifest_at(11434, 8080);
        scene
    }

    /// Writes a corpus declaration with `remote_port`/`service_port` at
    /// their canonical values and returns its path.
    fn manifest_at(&self, remote_port: u16, service_port: u16) -> String {
        let text = plan_corpus::mesh_manifest_text("preview-contract", remote_port, service_port);
        self.write_manifest(&text)
    }

    fn write_manifest(&self, text: &str) -> String {
        let path = self.dir.join("interflow.toml");
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    }

    fn issuer_dir(&self) -> PathBuf {
        self.dir.join("issuer")
    }

    fn issuer(&self) -> String {
        self.issuer_dir().display().to_string()
    }

    fn out_dir(&self) -> PathBuf {
        self.dir.join("dist")
    }

    fn out(&self) -> String {
        self.out_dir().display().to_string()
    }

    fn diff(&self, manifest: &str) -> RunOutcome {
        let issuer = self.issuer();
        let out = self.out();
        run(&[
            "plan",
            "diff",
            "--manifest",
            manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ])
    }

    fn apply(&self, manifest: &str) -> RunOutcome {
        let issuer = self.issuer();
        let out = self.out();
        run(&[
            "plan",
            "apply",
            "--manifest",
            manifest,
            "--issuer",
            &issuer,
            "--out",
            &out,
        ])
    }

    /// A real revoke against one pack, no `--manifest`: the deny list moves,
    /// the tree's embedded CRLs do not — the trust-staleness corpus cell.
    fn revoke_home_win(&self) -> RunOutcome {
        let issuer = self.issuer();
        let pack = self.out_dir().join("packs/agent-home-win");
        run(&[
            "revoke",
            "--issuer",
            &issuer,
            "--pack",
            &pack.display().to_string(),
            "--reason",
            "superseded",
        ])
    }

    /// The render fingerprint the "no render" promises are checked against:
    /// every pack directory's SHA256SUMS, byte for byte.
    fn pack_digests(&self) -> Vec<(String, String)> {
        let packs = self.out_dir().join("packs");
        let mut entries = std::fs::read_dir(&packs)
            .expect("dist/packs exists after an apply")
            .map(|e| {
                e.expect("readable")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>();
        entries.sort();
        entries
            .into_iter()
            .map(|dir| {
                let sums = std::fs::read_to_string(packs.join(&dir).join("SHA256SUMS"))
                    .expect("a rendered pack carries SHA256SUMS (the no-render evidence)");
                (dir, sums)
            })
            .collect()
    }

    /// The issuer bookkeeping's live generation.
    fn generation(&self) -> u64 {
        IssuerStore::open(self.issuer_dir())
            .applied_state()
            .unwrap()
            .expect("a state is recorded")
            .policy_generation
    }

    /// The dist policy mirror's generation (the manual-drop artifact).
    fn mirror_generation(&self) -> u64 {
        let text = std::fs::read_to_string(self.out_dir().join("policy/policy.toml"))
            .expect("dist/policy/policy.toml");
        text.lines()
            .find_map(|l| l.trim().strip_prefix("generation = ").map(str::to_owned))
            .map(|g| g.parse().expect("generation parses"))
            .expect("the mirror names its generation")
    }

    /// Rewrites the recorded digest into a stale cache while the record
    /// keeps the live declaration's text as its snapshot — a digest that
    /// disagrees with a snapshot that is still the truth (the shape a
    /// serialized-representation drift, or any cache desync, leaves).
    fn age_the_cache(&self, manifest: &str) {
        let store = IssuerStore::open(self.issuer_dir());
        let mut applied = store
            .applied_state()
            .unwrap()
            .expect("apply recorded a state");
        let snapshot = std::fs::read_to_string(manifest).unwrap();
        applied.stripped_manifest_digest = String::from("sha256:a-stale-cache");
        store
            .record_applied(
                &applied,
                Some(&snapshot),
                interflow_identity::issuance::AppliedKind::FullRender,
            )
            .unwrap();
    }
}

// ---------------------------------------------------------------------------
// The promise parser — driven by the SAME constants diff composes from.
// ---------------------------------------------------------------------------

/// What the diff face promised about the next apply. One bool per promise
/// marker; zero promises on a successful diff is the parser going blind
/// (fail-closed, the `check_version_surface.py` "zero roots is a failure"
/// discipline).
#[allow(clippy::struct_excessive_bools)] // one bool per promise marker — the vocabulary's parsed shape
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct Promises {
    never_applied: bool,
    nothing_to_apply: bool,
    baseline_cache_refresh: bool,
    policy_only_fast_path: bool,
    rerenders_affected_packs: bool,
    pack_tree_stale: bool,
    publishes_above_watermarks: bool,
    watermarks_diverge: bool,
    republishes_above_watermarks: bool,
    fast_path_superseded: bool,
    front_proxy_handoff: bool,
}

impl Promises {
    fn parse(diff: &RunOutcome) -> Self {
        assert!(diff.success, "diff failed: {}", diff.stderr);
        let stdout = &diff.stdout;
        let p = Self {
            never_applied: stdout.contains(promise::FULL_FIRST_RENDER),
            nothing_to_apply: stdout.contains(promise::NOTHING_TO_APPLY),
            baseline_cache_refresh: stdout.contains(promise::BASELINE_CACHE_REFRESH),
            policy_only_fast_path: stdout.contains(promise::POLICY_ONLY_FAST_PATH),
            rerenders_affected_packs: stdout.contains(promise::RERENDERS_AFFECTED_PACKS),
            pack_tree_stale: stdout.contains(promise::PACK_TREE_IS_STALE),
            publishes_above_watermarks: stdout.contains(promise::PUBLISHES_ABOVE_THE_WATERMARKS),
            watermarks_diverge: stdout.contains(promise::WATERMARKS_DIVERGE),
            republishes_above_watermarks: stdout
                .contains(promise::REPUBLISHES_ABOVE_THE_WATERMARKS),
            fast_path_superseded: stdout.contains(promise::FAST_PATH_SUPERSEDED),
            front_proxy_handoff: stdout.contains(promise::FRONT_PROXY_HANDOFF),
        };
        assert!(
            p.any(),
            "the promise parser matched NOTHING — it is blind, not the contract \
             satisfied:\n{}",
            diff.stdout
        );
        p
    }

    const fn any(self) -> bool {
        self.never_applied
            || self.nothing_to_apply
            || self.baseline_cache_refresh
            || self.policy_only_fast_path
            || self.rerenders_affected_packs
            || self.pack_tree_stale
            || self.publishes_above_watermarks
            || self.watermarks_diverge
            || self.republishes_above_watermarks
            || self.fast_path_superseded
            || self.front_proxy_handoff
    }

    /// May apply do this, given what diff promised? This table IS the
    /// family's invariant: an action with no covering promise is the seam.
    fn allows(self, marker: &str) -> bool {
        if marker == action::APPLIED {
            return self.never_applied || self.rerenders_affected_packs || self.pack_tree_stale;
        }
        if marker == action::POLICY_ONLY_CHANGE {
            return self.policy_only_fast_path || self.watermarks_diverge;
        }
        if marker == action::ALREADY_APPLIED {
            return self.nothing_to_apply;
        }
        if marker == action::MANIFEST_UNCHANGED_BUT {
            return self.pack_tree_stale || self.watermarks_diverge;
        }
        if marker == action::REPUBLISHING_ABOVE_THE_WATERMARKS {
            return self.watermarks_diverge;
        }
        if marker == action::RERENDERING_AND_PUBLISHING {
            return self.pack_tree_stale;
        }
        if marker == action::PUBLISHED_TO_HUB || marker == action::MANUAL_DISTRIBUTION {
            // A publish happens whenever a generation is minted — never on
            // the no-op fork (the one place diff may say "no publish").
            return self.never_applied
                || self.rerenders_affected_packs
                || self.pack_tree_stale
                || self.publishes_above_watermarks
                || self.watermarks_diverge
                || self.republishes_above_watermarks
                || self.policy_only_fast_path;
        }
        if marker == action::EMBEDDED_REVOCATION_SNAPSHOT {
            return self.never_applied || self.rerenders_affected_packs || self.pack_tree_stale;
        }
        if marker == action::RESTAMPED {
            return self.baseline_cache_refresh;
        }
        if marker == action::NOTHING_TO_DO {
            return self.nothing_to_apply;
        }
        if marker == action::FRONT_PROXY_HANDOFF {
            return self.front_proxy_handoff;
        }
        false
    }
}

/// The honor check: apply ran on the state diff just read — every action
/// marker in its output must be covered by a promise, and every ✔ line
/// must be one of the known action heads (a new ✔ the vocabulary does not
/// know is red here, not silently passed).
fn assert_honored(p: Promises, diff_out: &str, applied: &RunOutcome) {
    assert!(applied.success, "apply failed: {}", applied.stderr);
    for marker in [
        action::APPLIED,
        action::POLICY_ONLY_CHANGE,
        action::ALREADY_APPLIED,
        action::MANIFEST_UNCHANGED_BUT,
        action::REPUBLISHING_ABOVE_THE_WATERMARKS,
        action::RERENDERING_AND_PUBLISHING,
        action::PUBLISHED_TO_HUB,
        action::MANUAL_DISTRIBUTION,
        action::EMBEDDED_REVOCATION_SNAPSHOT,
        action::RESTAMPED,
        action::NOTHING_TO_DO,
        action::FRONT_PROXY_HANDOFF,
    ] {
        if applied.stdout.contains(marker) {
            assert!(
                p.allows(marker),
                "apply did \"{marker}\" — diff never promised it.\n— diff:\n{diff_out}— \
                 apply:\n{}",
                applied.stdout
            );
        }
    }
    for line in applied.stdout.lines().filter(|l| l.starts_with('✔')) {
        let known = [
            action::APPLIED,
            action::POLICY_ONLY_CHANGE,
            action::ALREADY_APPLIED,
            action::MANIFEST_UNCHANGED_BUT,
            // A one-time infrastructure side effect, not a deployment
            // action — known on purpose so the scanner stays strict about
            // every other ✔ line.
            action::BACKUP_CONFIGURED,
        ]
        .iter()
        .any(|marker| line.contains(marker));
        assert!(
            known,
            "an action line the vocabulary does not know (a new seam?): {line}"
        );
    }
}

/// Runs the read face on the current scene state: its stdout (for failure
/// messages) plus the parsed promises.
fn preview(scene: &Scene, manifest: &str) -> (String, Promises) {
    let diff = scene.diff(manifest);
    let p = Promises::parse(&diff);
    (diff.stdout, p)
}

// ---------------------------------------------------------------------------
// The corpus — healthy tree first.
// ---------------------------------------------------------------------------

/// Never applied → the full first render. Then zero drift → nothing to
/// apply, and apply keeps every byte of the promise: no render (every
/// pack's SHA256SUMS unchanged), no publish (bookkeeping generation and
/// the dist mirror unchanged).
#[test]
fn healthy_tree_zero_drift_honors_nothing_to_apply() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);

    let (first_diff, p) = preview(&scene, &manifest);
    assert!(p.never_applied, "a fresh store promises the first render");
    let first = scene.apply(&manifest);
    assert_honored(p, &first_diff, &first);
    assert!(first.stdout.contains(action::APPLIED));
    assert_eq!(scene.generation(), 1, "the first render mints generation 1");
    let packs = scene.pack_digests();
    let mirror = scene.mirror_generation();

    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.nothing_to_apply && !p.baseline_cache_refresh,
        "a fresh cache needs no refresh: {drift}"
    );
    let second = scene.apply(&manifest);
    assert_honored(p, &drift, &second);
    assert!(second.stdout.contains(action::NOTHING_TO_DO));
    assert_eq!(scene.pack_digests(), packs, "no render");
    assert_eq!(
        scene.generation(),
        1,
        "no publish: the bookkeeping never moved"
    );
    assert_eq!(
        scene.mirror_generation(),
        mirror,
        "no mint: the mirror never moved"
    );
}

/// Policy edits → the policy-only fast path: a generation publishes, no
/// pack re-renders (SHA256SUMS untouched), the bookkeeping advances by
/// exactly one.
#[test]
fn healthy_tree_policy_edits_honor_the_fast_path() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    let packs = scene.pack_digests();

    let manifest = scene.manifest_at(11435, 8080);
    let (drift, p) = preview(&scene, &manifest);
    assert!(p.policy_only_fast_path, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(scene.generation(), 2, "exactly one generation minted");
    assert_eq!(scene.mirror_generation(), 2);
}

/// Identity edits → every pack re-renders (SHA256SUMS move) and a
/// generation publishes above the watermarks. The hub's dial listener is
/// the edit: an identity-face move that keeps the realm (one store still
/// signs one realm).
#[test]
fn healthy_tree_identity_edits_honor_the_full_render() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    let packs = scene.pack_digests();

    let manifest = scene.write_manifest(&plan_corpus::with_hub_listen(
        &plan_corpus::mesh_manifest_text("preview-contract", 11434, 8080),
        16677,
    ));
    let (drift, p) = preview(&scene, &manifest);
    assert!(p.rerenders_affected_packs, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::APPLIED));
    assert_ne!(scene.pack_digests(), packs, "every pack re-rendered");
    assert_eq!(scene.generation(), 2);
}

// ---------------------------------------------------------------------------
// The corpus — a stale baseline cache (the digest disagrees, the snapshot
// proves the face unchanged).
// ---------------------------------------------------------------------------

/// Stale cache, zero drift: applied + the refresh promise, whose "no render
/// and no publish" tail apply keeps byte for byte (packs, bookkeeping and
/// mirror all unchanged).
#[test]
fn stale_cache_zero_drift_honors_the_refresh_promise() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    scene.age_the_cache(&manifest);
    let packs = scene.pack_digests();

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.nothing_to_apply && p.baseline_cache_refresh, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::RESTAMPED));
    assert_eq!(scene.pack_digests(), packs, "no render");
    assert_eq!(scene.generation(), 1, "no publish");
    assert_eq!(scene.mirror_generation(), 1, "no mint");

    // The refresh bought a fresh cache: the next diff promises nothing but
    // the no-op.
    let (drift, p) = preview(&scene, &manifest);
    assert!(p.nothing_to_apply && !p.baseline_cache_refresh, "{drift}");
}

/// Stale cache, policy edits: the fast path carries them (one generation,
/// no pack re-rendered); the refresh rides the fast path's own record.
#[test]
fn stale_cache_policy_edits_ride_the_policy_only_record() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    scene.age_the_cache(&base);
    let packs = scene.pack_digests();

    let manifest = scene.manifest_at(11435, 8080);
    let (drift, p) = preview(&scene, &manifest);
    assert!(p.policy_only_fast_path, "{drift}");
    assert!(
        p.baseline_cache_refresh,
        "the refresh is part of the prediction: {drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(scene.generation(), 2);
}

/// Stale cache, identity edits: the snapshot settles the disagreement as a
/// real identity edit — the honest full-render promise, never an
/// unverifiable hedge and never a silent policy-only pass.
#[test]
fn stale_cache_identity_edits_are_settled_by_the_snapshot() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    scene.age_the_cache(&base);
    let packs = scene.pack_digests();

    let manifest = scene.write_manifest(&plan_corpus::with_hub_listen(
        &plan_corpus::mesh_manifest_text("preview-contract", 11434, 8080),
        16677,
    ));
    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.rerenders_affected_packs,
        "the snapshot proves the edit: {drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::APPLIED));
    assert_ne!(scene.pack_digests(), packs);
    assert_eq!(scene.generation(), 2);
    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.nothing_to_apply,
        "the render recorded a fresh cache: {drift}"
    );
}

// ---------------------------------------------------------------------------
// The corpus — stale trees. The 2026-11-02 incident's own shape.
// ---------------------------------------------------------------------------

/// The incident's exact order, through the shipped binary: apply → a
/// policy-only apply (the fast path does not touch packs) → a real revoke
/// moves the deny list past the tree's embedded CRLs. diff must name the
/// stale tree, promise the re-render AND the publish above the watermarks,
/// and must not promise the no-op or the fast path; apply then does
/// exactly that (full render, fresh embedded snapshots, generation minted
/// above the watermark) and the scene converges back to matches.
#[test]
fn revoke_after_a_policy_only_apply_diff_names_the_stale_tree_and_the_mint() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);

    let manifest = scene.manifest_at(11435, 8080);
    let applied = scene.apply(&manifest);
    assert!(
        applied.stdout.contains(action::POLICY_ONLY_CHANGE),
        "the fast path ran first: {}",
        applied.stdout
    );
    assert_eq!(scene.generation(), 2);

    let revoked = scene.revoke_home_win();
    assert!(revoked.success, "{}", revoked.stderr);

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.pack_tree_stale, "{drift}");
    assert!(
        p.rerenders_affected_packs && p.publishes_above_watermarks,
        "the mint-and-publish is part of the prediction: {drift}"
    );
    assert!(
        !p.baseline_cache_refresh && !p.nothing_to_apply,
        "a stale tree is not a no-op: {drift}"
    );
    let packs = scene.pack_digests();
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::APPLIED));
    assert!(
        applied
            .stdout
            .contains(action::EMBEDDED_REVOCATION_SNAPSHOT),
        "the re-render embeds the fresh deny list: {}",
        applied.stdout
    );
    assert_ne!(scene.pack_digests(), packs, "every pack re-rendered");
    assert_eq!(scene.generation(), 3, "minted above the watermark");

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.nothing_to_apply, "converged: {drift}");
}

/// A retired pack.toml vintage, zero drift: diff names the format fact and
/// the publish; apply re-renders and the pack loads under the current
/// format again.
#[test]
fn stale_format_zero_drift_diff_names_the_retired_vintage() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    plan_corpus::deprecate_pack_format(&scene.out_dir().join("packs/agent-svc-host"));

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.pack_tree_stale, "{drift}");
    assert!(
        drift.contains("pack.toml does not parse as the current pack format"),
        "{drift}"
    );
    assert!(p.publishes_above_watermarks, "{drift}");
    assert!(!p.baseline_cache_refresh, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::APPLIED));
    assert_eq!(scene.generation(), 2);
}

/// A retired vintage with policy edits pending: the full render carries
/// them — diff says the fast path is superseded, and apply never takes it.
#[test]
fn stale_format_policy_edits_are_carried_by_the_full_render() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    plan_corpus::deprecate_pack_format(&scene.out_dir().join("packs/agent-svc-host"));

    let manifest = scene.manifest_at(11435, 8080);
    let (drift, p) = preview(&scene, &manifest);
    assert!(p.pack_tree_stale && p.fast_path_superseded, "{drift}");
    assert!(!p.policy_only_fast_path, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(!applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert!(applied.stdout.contains(action::APPLIED));
    assert_eq!(scene.generation(), 2);
}

// ---------------------------------------------------------------------------
// The corpus — watermark divergence (the locally observable shape).
// ---------------------------------------------------------------------------

/// A node state mirror above the bookkeeping: diff promises the re-publish
/// above the watermarks; apply re-publishes the same policy — minting at
/// the DIST floor + 1, not the bookkeeping + 1 — and no pack moves.
#[test]
fn watermark_divergence_honors_the_republish_above_the_dist_floor() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    plan_corpus::write_state_policy_mirror(&scene.out_dir(), "home-win", 6);
    let packs = scene.pack_digests();

    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.watermarks_diverge && p.republishes_above_watermarks,
        "{drift}"
    );
    assert!(!p.nothing_to_apply, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(
        applied
            .stdout
            .contains(action::REPUBLISHING_ABOVE_THE_WATERMARKS),
        "{}",
        applied.stdout
    );
    assert!(applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(
        scene.generation(),
        7,
        "minted above the dist floor, not the bookkeeping"
    );
    assert_eq!(scene.mirror_generation(), 7);

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.nothing_to_apply, "converged: {drift}");
}

// ---------------------------------------------------------------------------
// The corpus — damaged input fails loudly on BOTH faces.
// ---------------------------------------------------------------------------

/// A damaged bookkeeping db is an error on both faces — never a quiet
/// downgrade to never-applied on one and a full render on the other.
#[test]
fn a_damaged_baseline_fails_loudly_on_both_faces() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    let db = scene.issuer_dir().join("store.db");
    let healthy = std::fs::read(&db).unwrap();
    std::fs::write(&db, &healthy[..healthy.len() / 2]).unwrap();

    let diff = scene.diff(&manifest);
    assert!(!diff.success, "a damaged baseline is not a quiet read");
    assert!(diff.stderr.contains("issuer store db"), "{}", diff.stderr);
    let applied = scene.apply(&manifest);
    assert!(!applied.success, "and not a quiet write either");
    assert!(
        applied.stderr.contains("issuer store db"),
        "{}",
        applied.stderr
    );
}

// ---------------------------------------------------------------------------
// The corpus — the derived tree and the front-proxy handoff.
// ---------------------------------------------------------------------------

/// Every nginx fragment in dist is exactly this build's render of the
/// declaration at `manifest` — the library call is the single source, so
/// the test cannot drift from the renderer.
fn assert_fragments_are_the_fresh_render(scene: &Scene, manifest: &str) {
    let text = std::fs::read_to_string(manifest).unwrap();
    let sha = interflow_util::sha256_hex(text.as_bytes());
    let parsed = interflow_identity::Manifest::parse(&text).unwrap();
    for piece in interflow_cli::render::nginx_fragment_set(&parsed, &sha, None).unwrap() {
        let path = scene.out_dir().join(&piece.rel);
        assert!(path.is_file(), "{}: missing from dist", piece.rel);
        let on_disk = std::fs::read(&path).expect("a present file reads");
        assert_eq!(
            on_disk,
            piece.body.as_bytes(),
            "{}: dist must carry this build's render",
            piece.rel
        );
    }
}

fn dist_text(scene: &Scene, rel: &str) -> String {
    let path = scene.out_dir().join(rel);
    assert!(path.is_file(), "{rel}: missing from dist");
    std::fs::read_to_string(path).expect("a present file reads")
}

/// A scene whose declaration is the front-proxy face, not yet applied;
/// returns the scene and the manifest's path.
fn front_proxy_scene() -> (Scene, String) {
    let scene = Scene::new();
    let manifest = scene.write_manifest(&plan_corpus::frontend_proxy_manifest_text(
        "handoff-contract",
        8080,
    ));
    (scene, manifest)
}

/// Overwrites dist's ingress vhost — the shape of a tree damaged before
/// the derived tree converged (or anything else having rewritten it).
fn tamper_vhost(scene: &Scene) {
    std::fs::write(
        scene.out_dir().join("nginx/http/interflow-vhost-edge.conf"),
        "# an older build's fragment output\n",
    )
    .unwrap();
}

/// The first render wires the fragments in — the one-time hook-up lines
/// are part of the handoff — and a policy-only edit that adds a public
/// host promises the handoff and delivers it: the served set moved, no
/// pack did.
#[test]
fn front_proxy_route_edit_promises_and_delivers_the_handoff() {
    let (scene, base) = front_proxy_scene();
    let (first_diff, p) = preview(&scene, &base);
    assert!(
        p.never_applied && p.front_proxy_handoff,
        "the first render must promise the handoff: {first_diff}"
    );
    let first = scene.apply(&base);
    assert_honored(p, &first_diff, &first);
    assert!(first.stdout.contains(action::FRONT_PROXY_HANDOFF));
    assert!(
        first
            .stdout
            .contains("include /etc/nginx/interflow/http/*.conf;"),
        "a first render carries the one-time hook-up lines: {}",
        first.stdout
    );
    let packs = scene.pack_digests();

    let edited = scene.write_manifest(&plan_corpus::with_second_route(
        &std::fs::read_to_string(&base).unwrap(),
        8081,
    ));
    let (drift, p) = preview(&scene, &edited);
    assert!(
        p.policy_only_fast_path && p.front_proxy_handoff,
        "a new public host takes the fast path and promises the handoff: {drift}"
    );
    let applied = scene.apply(&edited);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert!(applied.stdout.contains(action::FRONT_PROXY_HANDOFF));
    assert!(
        !applied.stdout.contains("include /etc/nginx/interflow/http"),
        "the fragments were wired in already — no hook-up lines: {}",
        applied.stdout
    );
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(scene.generation(), 2, "exactly one generation minted");
    let vhost = dist_text(&scene, "nginx/http/interflow-vhost-edge.conf");
    assert!(
        vhost.contains("server_name tts.example.com;"),
        "the new host has its server block: {vhost}"
    );
    assert_fragments_are_the_fresh_render(&scene, &edited);

    // Converged: the next apply over the same declaration promises nothing
    // and says nothing about the front proxy.
    let (drift, p) = preview(&scene, &edited);
    assert!(p.nothing_to_apply && !p.front_proxy_handoff, "{drift}");
    let again = scene.apply(&edited);
    assert_honored(p, &drift, &again);
    assert!(!again.stdout.contains(action::FRONT_PROXY_HANDOFF));
}

/// An unchanged declaration whose dist tree lags is not "nothing to do":
/// the read face promises the handoff, the write face heals dist and says
/// so in its headline — never "nothing to do" beside an open step.
#[test]
fn front_proxy_zero_drift_heals_a_lagging_fragment_set() {
    let (scene, manifest) = front_proxy_scene();
    assert!(scene.apply(&manifest).success);
    let packs = scene.pack_digests();
    tamper_vhost(&scene);

    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.nothing_to_apply && p.front_proxy_handoff,
        "nothing to mint, a handoff to make: {drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::ALREADY_APPLIED));
    assert!(
        applied
            .stdout
            .contains("but the nginx fragments in dist lagged"),
        "{}",
        applied.stdout
    );
    assert!(
        !applied.stdout.contains(action::NOTHING_TO_DO),
        "an open handoff is not nothing to do: {}",
        applied.stdout
    );
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(scene.generation(), 1, "nothing minted");
    assert_fragments_are_the_fresh_render(&scene, &manifest);
}

/// A converged tree under an unchanged declaration: nothing promised,
/// nothing said, nothing written.
#[test]
fn front_proxy_zero_drift_is_silent_on_a_converged_tree() {
    let (scene, manifest) = front_proxy_scene();
    assert!(scene.apply(&manifest).success);
    let before = std::fs::read(scene.out_dir().join("install.sh")).unwrap();

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.nothing_to_apply && !p.front_proxy_handoff, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::NOTHING_TO_DO));
    assert!(!applied.stdout.contains(action::FRONT_PROXY_HANDOFF));
    assert_eq!(
        std::fs::read(scene.out_dir().join("install.sh")).unwrap(),
        before,
        "a converged tree is not rewritten"
    );
}

/// A policy edit the served fragment set does not feel (a LAN service
/// address): the fragments re-stamp their vintage in dist, silently — a
/// re-stamp asks nothing of the front proxy.
#[test]
fn front_proxy_edit_outside_the_route_set_re_stamps_silently() {
    let (scene, base) = front_proxy_scene();
    assert!(scene.apply(&base).success);
    let packs = scene.pack_digests();

    let edited = scene.write_manifest(&plan_corpus::with_service_port(
        &std::fs::read_to_string(&base).unwrap(),
        8080,
        8081,
    ));
    let (drift, p) = preview(&scene, &edited);
    assert!(
        p.policy_only_fast_path && !p.front_proxy_handoff,
        "a service address moves no fragment the proxy serves: {drift}"
    );
    let applied = scene.apply(&edited);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    assert!(
        !applied.stdout.contains(action::FRONT_PROXY_HANDOFF),
        "a vintage re-stamp is not narrated: {}",
        applied.stdout
    );
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    // … and still converged: the vintage line names the applied declaration.
    assert_fragments_are_the_fresh_render(&scene, &edited);
}

/// The re-publish fork converges the derived tree like every other: a
/// diverged watermark with a lagging fragment set takes the handoff along.
#[test]
fn front_proxy_republish_carries_the_handoff() {
    let (scene, manifest) = front_proxy_scene();
    assert!(scene.apply(&manifest).success);
    let packs = scene.pack_digests();
    plan_corpus::write_state_policy_mirror(&scene.out_dir(), "desktop", 6);
    tamper_vhost(&scene);

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.watermarks_diverge && p.front_proxy_handoff, "{drift}");
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(
        applied
            .stdout
            .contains(action::REPUBLISHING_ABOVE_THE_WATERMARKS)
    );
    assert!(applied.stdout.contains(action::FRONT_PROXY_HANDOFF));
    assert_eq!(scene.pack_digests(), packs, "no pack re-rendered");
    assert_eq!(scene.generation(), 7);
    assert_fragments_are_the_fresh_render(&scene, &manifest);
}

// ---------------------------------------------------------------------------
// The corpus — what a pack bakes in is identity-face.
// ---------------------------------------------------------------------------

/// A role flip changes what the pack bakes — the engine the node runs, its
/// dial endpoint, its trust bundle. Diff promises the full render, apply
/// re-renders every pack, and the flipped agent's node.toml carries its new
/// role.
#[test]
fn role_flip_honors_the_full_render() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);
    let packs = scene.pack_digests();

    let flipped = scene.write_manifest(&plan_corpus::with_role_flip(
        &plan_corpus::mesh_manifest_text("preview-contract", 11434, 8080),
        11434,
    ));
    let (drift, p) = preview(&scene, &flipped);
    assert!(
        p.rerenders_affected_packs,
        "a role flip is an identity edit: {drift}"
    );
    assert!(!p.policy_only_fast_path, "{drift}");
    let applied = scene.apply(&flipped);
    assert_honored(p, &drift, &applied);
    assert!(
        !applied.stdout.contains(action::POLICY_ONLY_CHANGE),
        "{}",
        applied.stdout
    );
    assert!(applied.stdout.contains(action::APPLIED));
    assert_ne!(scene.pack_digests(), packs, "every pack re-rendered");
    let node = dist_text(&scene, "packs/agent-svc-host/node.toml");
    assert!(
        node.contains("[mesh]"),
        "the flipped agent's pack bakes its new role: {node}"
    );
}

/// A rule naming a peer in a workspace the agent did not trust yet grows
/// its trust bundle: an identity edit, so the pack that must verify the
/// peer is re-rendered with the anchor.
#[test]
fn new_trusted_workspace_honors_the_full_render() {
    let scene = Scene::new();
    let base = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&base).success);

    let grown = scene.write_manifest(&plan_corpus::with_cross_workspace_peer(
        &plan_corpus::mesh_manifest_text("preview-contract", 11434, 8080),
        11434,
    ));
    let (drift, p) = preview(&scene, &grown);
    assert!(
        p.rerenders_affected_packs,
        "a new trusted workspace is an identity edit: {drift}"
    );
    assert!(!p.policy_only_fast_path, "{drift}");
    let applied = scene.apply(&grown);
    assert_honored(p, &drift, &applied);
    assert!(!applied.stdout.contains(action::POLICY_ONLY_CHANGE));
    let bundle = dist_text(&scene, "packs/agent-leo-mesh/trust/bundle.toml");
    assert!(
        bundle.contains("workspace/other"),
        "the trust bundle anchors the new peer workspace: {bundle}"
    );
}

/// A pack whose node.toml bakes a role the declaration does not give the
/// node is not applied, whatever the bookkeeping remembers: both faces
/// name it, apply re-renders, and the pack takes its declared role.
#[test]
fn stale_baked_role_names_the_tree_and_rerenders() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    let node_toml = scene.out_dir().join("packs/agent-home-win/node.toml");
    let baked = std::fs::read_to_string(&node_toml).unwrap();
    assert!(baked.contains("[mesh]"), "fixture: the agent is mesh-role");
    std::fs::write(
        &node_toml,
        plan_corpus::without_toml_section(&baked, "[mesh]"),
    )
    .unwrap();

    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.pack_tree_stale && p.rerenders_affected_packs,
        "a baked role the declaration left behind is a stale tree: {drift}"
    );
    assert!(
        drift.contains("node.toml bakes the expose role but the declaration gives it mesh rules"),
        "{drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::RERENDERING_AND_PUBLISHING));
    assert!(dist_text(&scene, "packs/agent-home-win/node.toml").contains("[mesh]"));
    assert_eq!(
        scene.generation(),
        2,
        "the re-render mints above the watermarks"
    );
}

/// A pack whose trust bundle lacks a workspace the declared rules peer
/// with is not applied: the node could not verify the peer the signed
/// policy authorizes.
#[test]
fn stale_trust_scope_names_the_tree_and_rerenders() {
    let scene = Scene::new();
    let manifest = scene.write_manifest(&plan_corpus::with_cross_workspace_peer(
        &plan_corpus::mesh_manifest_text("preview-contract", 11434, 8080),
        11434,
    ));
    assert!(scene.apply(&manifest).success);
    let bundle = scene
        .out_dir()
        .join("packs/agent-leo-mesh/trust/bundle.toml");
    let baked = std::fs::read_to_string(&bundle).unwrap();
    assert!(
        baked.contains("workspace/other"),
        "fixture: the anchor is rendered"
    );
    let mut shrunk = String::new();
    for line in baked
        .lines()
        .filter(|line| !line.contains("workspace/other"))
    {
        shrunk.push_str(line);
        shrunk.push('\n');
    }
    std::fs::write(&bundle, shrunk).unwrap();

    let (drift, p) = preview(&scene, &manifest);
    assert!(
        p.pack_tree_stale && p.rerenders_affected_packs,
        "a trust scope behind the declaration is a stale tree: {drift}"
    );
    assert!(
        drift.contains(
            "its trust bundle lacks the workspace issuer(s) the declared rules peer with (other)"
        ),
        "{drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::RERENDERING_AND_PUBLISHING));
    assert!(
        dist_text(&scene, "packs/agent-leo-mesh/trust/bundle.toml").contains("workspace/other")
    );
}

/// The other direction of a trust scope behind the declaration: a pack
/// whose bundle still anchors a workspace no declared rule peers with.
/// Named the same way — the tree is not applied until the bundle matches.
#[test]
fn stale_trust_scope_with_a_stray_anchor_names_the_tree() {
    let scene = Scene::new();
    let manifest = scene.manifest_at(11434, 8080);
    assert!(scene.apply(&manifest).success);
    let bundle = scene
        .out_dir()
        .join("packs/agent-home-win/trust/bundle.toml");
    let baked = std::fs::read_to_string(&bundle).unwrap();
    std::fs::write(
        &bundle,
        format!(
            "{baked}\"workspace/ghost\" = \"sha256:{hex}\"\n",
            hex = "0".repeat(64)
        ),
    )
    .unwrap();

    let (drift, p) = preview(&scene, &manifest);
    assert!(p.pack_tree_stale && p.rerenders_affected_packs, "{drift}");
    assert!(
        drift.contains("and anchors issuers no declared rule peers with (ghost)"),
        "{drift}"
    );
    let applied = scene.apply(&manifest);
    assert_honored(p, &drift, &applied);
    assert!(applied.stdout.contains(action::RERENDERING_AND_PUBLISHING));
    assert!(
        !dist_text(&scene, "packs/agent-home-win/trust/bundle.toml").contains("workspace/ghost"),
        "the re-render drops the stray anchor"
    );
}
