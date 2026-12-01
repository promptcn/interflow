//! `[[route]] max_body_size` at the shipped CLI face: what `plan validate`
//! states and refuses, what `plan apply` renders, and what the edit costs.
//!
//! A ceiling is the one route attribute that never enters identity: editing
//! it moves the nginx fragment and nothing else — no pack re-renders, and a
//! respelling that keeps the value does not even move the fragment's
//! meaning.

mod common;

use common::{RunOutcome, run, run_ok};
use interflow_testkit::plan_corpus;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const REALM: &str = "body-size";

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(manifest_text: &str) -> Self {
        let env = Self {
            dir: tempfile::tempdir().expect("tempdir").keep(),
        };
        env.write_manifest(manifest_text);
        let applied = env.apply();
        assert!(applied.success, "fixture apply: {}", applied.stderr);
        env
    }

    fn manifest(&self) -> String {
        self.dir.join("interflow.toml").display().to_string()
    }

    fn write_manifest(&self, text: &str) {
        std::fs::write(self.dir.join("interflow.toml"), text).expect("manifest write");
    }

    fn dist(&self) -> PathBuf {
        self.dir.join("dist")
    }

    fn apply(&self) -> RunOutcome {
        let issuer = self.dir.join("issuer").display().to_string();
        let out = self.dist().display().to_string();
        run(&[
            "plan",
            "apply",
            "--manifest",
            &self.manifest(),
            "--issuer",
            &issuer,
            "--out",
            &out,
        ])
    }

    fn vhost(&self) -> String {
        std::fs::read_to_string(self.dist().join("nginx/http/interflow-vhost-edge.conf"))
            .expect("the rendered vhost")
    }
}

/// Every pack directory's SHA256SUMS — unchanged sums are the "no pack
/// re-rendered, nothing re-signed" evidence.
fn pack_digests(dist: &Path) -> BTreeMap<String, String> {
    std::fs::read_dir(dist.join("packs"))
        .expect("dist/packs")
        .flatten()
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path().join("SHA256SUMS");
            assert!(path.is_file(), "{name}/SHA256SUMS: missing");
            let sums = std::fs::read_to_string(&path).expect("a present file reads");
            (name, sums)
        })
        .collect()
}

/// Two routes behind a front proxy, neither declaring a ceiling.
fn two_routes() -> String {
    plan_corpus::with_second_route(
        &plan_corpus::frontend_proxy_manifest_text(REALM, 8080),
        8081,
    )
}

/// The same, with `tts.example.com` declaring its own ceiling: the front-
/// proxy corpus for the body-size tests.
fn base() -> String {
    // The second route is the document's last table.
    format!("{}max_body_size = \"2M\"\n", two_routes())
}

#[test]
fn plan_validate_states_the_ceiling_each_route_will_render() {
    let env = Env::new(&base());
    let out = run_ok(&["plan", "validate", "--manifest", &env.manifest()]);
    assert!(
        out.stdout
            .contains("route asr.example.com → main/desktop/asr (max_body_size 100m, default)"),
        "an undeclared route states the default: {}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("route tts.example.com → main/desktop/tts (max_body_size 2m)"),
        "a declared route states its ceiling, canonically spelled: {}",
        out.stdout
    );

    // Under another public-TLS mode no fragment carries a ceiling, so none
    // is claimed (and none may be declared).
    let acme = two_routes().replace("mode = \"frontend-proxy\"", "mode = \"acme\"");
    env.write_manifest(&acme);
    let out = run_ok(&["plan", "validate", "--manifest", &env.manifest()]);
    assert!(
        out.stdout
            .contains("route asr.example.com → main/desktop/asr\n"),
        "no ceiling is claimed without a front proxy: {}",
        out.stdout
    );
    assert!(!out.stdout.contains("max_body_size"), "{}", out.stdout);
}

/// What the type refuses never reaches `validate()`, let alone nginx: the
/// shipped binary turns each away with the reason in its stderr.
#[test]
fn plan_validate_refuses_what_can_never_be_rendered() {
    for (spelling, refusal) in [
        ("\"0\"", "removes the request-body ceiling"),
        ("\"1.5m\"", "invalid size"),
        ("\"1m;\"", "invalid size"),
        ("\"99999999999999999999m\"", "larger than nginx accepts"),
        ("100", "expected a string"),
    ] {
        let text = format!(
            "{}max_body_size = {spelling}\n",
            plan_corpus::frontend_proxy_manifest_text(REALM, 8080)
        );
        let env = Env {
            dir: tempfile::tempdir().expect("tempdir").keep(),
        };
        env.write_manifest(&text);
        let out = run(&["plan", "validate", "--manifest", &env.manifest()]);
        assert!(!out.success, "{spelling} must be refused");
        assert!(
            out.stderr.contains("max_body_size") && out.stderr.contains(refusal),
            "{spelling}: stderr must name the field and say {refusal:?}:\n{}",
            out.stderr
        );
    }

    // A ceiling with no front proxy to carry it is dead config.
    let acme = format!(
        "{}max_body_size = \"25m\"\n",
        plan_corpus::frontend_proxy_manifest_text(REALM, 8080)
    )
    .replace("mode = \"frontend-proxy\"", "mode = \"acme\"");
    let env = Env {
        dir: tempfile::tempdir().expect("tempdir").keep(),
    };
    env.write_manifest(&acme);
    let out = run(&["plan", "validate", "--manifest", &env.manifest()]);
    assert!(
        !out.success,
        "a ceiling without a front proxy must be refused"
    );
    assert!(
        out.stderr.contains("renders no front proxy"),
        "{}",
        out.stderr
    );
}

/// Editing a ceiling moves the nginx fragment — and nothing else: no pack
/// re-renders, and the operator is handed the fragment step. A respelling
/// that keeps the value changes nothing that is served, so it is not even
/// announced.
#[test]
fn a_ceiling_edit_moves_the_nginx_fragment_and_nothing_else() {
    let env = Env::new(&base());
    let vhost = env.vhost();
    assert!(
        vhost.contains("client_max_body_size 100m;") && vhost.contains("client_max_body_size 2m;"),
        "fixture: both ceilings render — {vhost}"
    );
    let packs = pack_digests(&env.dist());

    // asr.example.com declares its own ceiling.
    let declared = base().replacen(
        "service = \"main/desktop/asr\"\n",
        "service = \"main/desktop/asr\"\nmax_body_size = \"25m\"\n",
        1,
    );
    env.write_manifest(&declared);
    let edited = env.apply();
    assert!(edited.success, "{}", edited.stderr);
    let vhost = env.vhost();
    assert!(
        vhost.contains("client_max_body_size 25m;")
            && !vhost.contains("client_max_body_size 100m;"),
        "the declared ceiling reaches the fragment: {vhost}"
    );
    assert!(
        edited
            .stdout
            .contains("front proxy: install the new nginx fragments"),
        "the operator is handed the fragment step: {}",
        edited.stdout
    );
    assert_eq!(
        pack_digests(&env.dist()),
        packs,
        "a ceiling re-renders no pack and re-signs nothing"
    );

    // The same value, spelled another way: nothing served changes.
    let respelled = declared.replace("max_body_size = \"25m\"", "max_body_size = \"25600K\"");
    env.write_manifest(&respelled);
    let quiet = env.apply();
    assert!(quiet.success, "{}", quiet.stderr);
    assert!(
        !quiet.stdout.contains("front proxy"),
        "a respelling that keeps the value is not a served change: {}",
        quiet.stdout
    );
    let after = env.vhost();
    assert!(
        after.contains("client_max_body_size 25m;"),
        "the fragment still carries the same ceiling: {after}"
    );
    assert_eq!(
        pack_digests(&env.dist()),
        packs,
        "a respelling re-renders no pack"
    );
}
