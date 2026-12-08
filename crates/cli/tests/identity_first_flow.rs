//! End-to-end flow test for the unified `interflow-cli` CLI:
//! setup → plan validate/apply → pack inspect → doctor → seal/install →
//! rotate → revoke. Exercises the real binary against a temp deployment.

mod common;
use common::bin;

use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str], env: &[(&str, &str)]) {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("spawn interflow");
    assert!(
        output.status.success(),
        "interflow {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn manifest() -> String {
    r#"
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
"#
    .to_owned()
}

/// The route host's public certificate pair, placed the way the runbook's
/// certbot sequence would leave it — doctor's certificate-material section
/// reads exactly this layout (via `--certs-dir`, the machine's
/// `/etc/nginx/certs` in production).
fn write_route_certificates(dir: &Path) -> String {
    let certs_dir = dir.join("nginx-certs");
    std::fs::create_dir_all(&certs_dir).unwrap();
    let ca = interflow_certs::material::LoadedCa::generate(
        "route-fixture",
        interflow_certs::Validity::from_now(interflow_certs::CA_VALIDITY_DAYS),
    )
    .unwrap();
    let leaf = ca
        .build_server_cert(
            &[interflow_certs::SanName::parse("asr.example.com").unwrap()],
            interflow_certs::Validity::from_now(90),
        )
        .unwrap();
    std::fs::write(certs_dir.join("asr.example.com.crt"), leaf.cert_pem).unwrap();
    std::fs::write(certs_dir.join("asr.example.com.key"), leaf.key_pem).unwrap();
    certs_dir.display().to_string()
}

#[test]
fn full_identity_first_flow() {
    let dir = tempfile_dir();
    let manifest_path = dir.join("interflow.toml");
    std::fs::write(&manifest_path, manifest()).unwrap();

    let manifest_str = manifest_path_str(&manifest_path);
    run(&["plan", "validate", "--manifest", &manifest_str], &[]);
    run(
        &[
            "plan",
            "apply",
            "--manifest",
            manifest_str.as_str(),
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "--out",
            &dir.join("dist").display().to_string(),
        ],
        &[],
    );
    let ingress = dir.join("dist/packs/ingress-edge");
    let agent = dir.join("dist/packs/agent-desktop");

    run(
        &["pack", "inspect", "--pack", &ingress.display().to_string()],
        &[],
    );
    run(
        &[
            "identity",
            "inspect",
            "--pack",
            &agent.display().to_string(),
        ],
        &[],
    );
    // The frontend-proxy ingress terminates asr.example.com with
    // operator-placed material; doctor's certificate section reads it.
    let certs_dir = write_route_certificates(&dir);
    run(
        &[
            "doctor",
            "ingress",
            "--pack",
            &ingress.display().to_string(),
            "--certs-dir",
            &certs_dir,
        ],
        &[],
    );
    run(
        &[
            "doctor",
            "route",
            "asr.example.com",
            "--pack",
            &ingress.display().to_string(),
            "--certs-dir",
            &certs_dir,
        ],
        &[],
    );
    run(
        &["doctor", "trust", "--pack", &ingress.display().to_string()],
        &[],
    );

    // Seal + install.
    let sealed = dir.join("agent.iflowpack");
    run(
        &[
            "pack",
            "seal",
            "--pack",
            &agent.display().to_string(),
            "--out",
            &sealed.display().to_string(),
            "--passphrase",
        ],
        &[("INTERFLOW_PACK_PASSPHRASE", "correct horse")],
    );
    run(
        &[
            "pack",
            "install",
            "--sealed",
            &sealed.display().to_string(),
            "--out",
            &dir.join("installed").display().to_string(),
            "--passphrase",
        ],
        &[("INTERFLOW_PACK_PASSPHRASE", "correct horse")],
    );

    // Rotate + revoke.
    run(
        &[
            "rotate",
            "--manifest",
            manifest_str.as_str(),
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "agent/desktop",
            "--pack",
            &agent.display().to_string(),
        ],
        &[],
    );
    let rotated = dir.join("dist/packs/agent-desktop-gen2");
    let rotated_pack = interflow_identity::CredentialPack::load(&rotated).unwrap();
    assert_eq!(rotated_pack.metadata.generation, 2);
    assert_eq!(rotated_pack.trust.metadata.generation, 2);
    // Rotate advances the pack's identity generation only; the embedded
    // policy keeps its workspace lineage (epoch 4).
    assert_eq!(rotated_pack.policy.generation, 1);
    assert_eq!(rotated_pack.policy.workspace, "default");
    run(
        &[
            "revoke",
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "--pack",
            &agent.display().to_string(),
            "--reason",
            "cessation-of-operation",
        ],
        &[],
    );
}

/// A wrong-role pack must refuse to run as another role.
#[test]
fn role_bound_packs_refuse_wrong_runtime() {
    let dir = tempfile_dir();
    let manifest_path = dir.join("interflow.toml");
    std::fs::write(&manifest_path, manifest()).unwrap();
    let manifest_str = manifest_path_str(&manifest_path);
    run(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest_str,
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "--out",
            &dir.join("dist").display().to_string(),
        ],
        &[],
    );
    let agent = dir.join("dist/packs/agent-desktop");
    let output = Command::new(bin())
        .args(["ingress", "run", "--pack", &agent.display().to_string()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot start as an ingress"),
        "expected role-bound refusal, got: {stderr}"
    );
}

/// `plan validate` is where the QUIC fail-fasts land: a loopback QUIC face
/// could never be dialed (its UDP port bypasses the front proxy), and a
/// `quic` agent default has no derivable dial address under an
/// implicit-port control endpoint. The mesh face mirrors both on the hub
/// leg, plus the cross-check that a quic dial needs a hub that actually
/// opened its QUIC face.
/// ((internal design notes),
/// (internal design notes))
#[test]
fn plan_validate_rejects_broken_quic_config() {
    // Loopback QUIC face on the ingress.
    let loopback_face = manifest().replacen(
        "control_listen = \"127.0.0.1:26666\"",
        "control_listen = \"127.0.0.1:26666\"\nquic_listen = \"127.0.0.1:36666\"",
        1,
    );
    // quic agent default + implicit-port control endpoint (the fixture
    // dials 127.0.0.1:26666 — swap to a portless endpoint first).
    let implicit_port = manifest()
        .replacen(
            "control_endpoint = \"127.0.0.1:26666\"",
            "control_endpoint = \"tunnel.example.com\"",
            1,
        )
        .replacen(
            "[agent.desktop]\nworkspace = \"default\"",
            "[agent.desktop]\nworkspace = \"default\"\ntransport = \"quic\"",
            1,
        );
    // The mesh leg: a site-to-site section with an agent pair.
    let mesh_section = "\n[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"\nendpoint = \"mesh.example.com:6666\"\n\
        [agent.lan-a]\nworkspace = \"default\"\n\
        [[agent.lan-a.mesh_ingress]]\nname = \"svc\"\nlisten = \"127.0.0.1:13001\"\n\
        target_agent = \"lan-b\"\nremote_addr = \"127.0.0.1:13000\"\n\
        [agent.lan-b]\nworkspace = \"default\"\n\
        [[agent.lan-b.mesh_egress]]\nname = \"svc\"\ntarget_addr = \"127.0.0.1:13000\"\n";
    let mesh_quic_agent = mesh_section.replacen(
        "[agent.lan-a]\nworkspace = \"default\"",
        "[agent.lan-a]\nworkspace = \"default\"\ntransport = \"quic\"",
        1,
    );
    // Loopback QUIC face on the hub.
    let mesh_loopback = format!(
        "{}{}",
        manifest(),
        mesh_section.replacen(
            "listen = \"0.0.0.0:6666\"",
            "listen = \"0.0.0.0:6666\"\nquic_listen = \"127.0.0.1:6666\"",
            1,
        )
    );
    // quic mesh agent + implicit-port hub endpoint: no derivable UDP
    // address.
    let mesh_implicit = format!(
        "{}{}",
        manifest(),
        mesh_quic_agent.replacen("mesh.example.com:6666", "mesh.example.com", 1)
    );
    // quic mesh agent against a hub that never opened its QUIC face:
    // runtime would only surface this as connect timeouts.
    let mesh_no_face = format!("{}{}", manifest(), mesh_quic_agent);
    for (text, expected) in [
        (loopback_face, "loopback"),
        (implicit_port, "explicit port"),
        (mesh_loopback, "loopback"),
        (mesh_implicit, "explicit port"),
        (mesh_no_face, "declares no quic_listen"),
    ] {
        let dir = tempfile_dir();
        let manifest_path = dir.join("interflow.toml");
        std::fs::write(&manifest_path, text).unwrap();
        let output = Command::new(bin())
            .args([
                "plan",
                "validate",
                "--manifest",
                &manifest_path.display().to_string(),
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "mutation must be rejected");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "expected {expected:?} in refusal, got: {stderr}"
        );
    }
}

fn manifest_path_str(p: &Path) -> String {
    p.display().to_string()
}

fn tempfile_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "interflow-cli-e2e-{}-{}",
        std::process::id(),
        uuid_like()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{nanos:x}")
}

/// The nginx fragment-set reconciliation through the real binary: a clean
/// deployed set passes silently, and the rename leftover (the old vhost
/// still deployed beside the current one — the epoch-2 redeploy's shape)
/// is named as superseded AND red as a server-name conflict before include
/// order decides which vintage serves.
#[test]
fn doctor_ingress_names_superseded_nginx_fragments() {
    let dir = tempfile_dir();
    let manifest_path = dir.join("interflow.toml");
    std::fs::write(&manifest_path, manifest()).unwrap();
    run(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest_path.display().to_string(),
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "--out",
            &dir.join("dist").display().to_string(),
        ],
        &[],
    );
    let ingress = dir.join("dist/packs/ingress-edge");
    let certs_dir = write_route_certificates(&dir);

    // Deploy the CURRENT render set under a temp --nginx-dir (real rendered
    // bodies — the same bytes a `plan stage` tree ships).
    let manifest = interflow_identity::Manifest::load(&manifest_path).unwrap();
    let sha = interflow_util::sha256_hex(manifest.to_toml().unwrap().as_bytes());
    let nginx_dir = dir.join("deployed-nginx");
    for fragment in
        interflow_cli::render::nginx_fragment_set(&manifest, &sha, Some(&["edge".to_owned()]))
            .unwrap()
    {
        let path = nginx_dir.join(fragment.rel.strip_prefix("nginx/").unwrap());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, fragment.body).unwrap();
    }
    let nginx_str = nginx_dir.display().to_string();

    // Clean set: silent pass — asserted on the actual stdout, not just the
    // exit status. Warnings never fail the exit code, and "is not deployed"
    // false alarms are exactly what an exit-status-only leg let slip
    let out = Command::new(bin())
        .args([
            "doctor",
            "ingress",
            "--pack",
            ingress.display().to_string().as_str(),
            "--certs-dir",
            certs_dir.as_str(),
            "--nginx-dir",
            nginx_str.as_str(),
        ])
        .output()
        .expect("spawn interflow");
    let clean_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the in-form state must pass:\n{clean_stdout}"
    );
    assert!(
        !clean_stdout.contains("is not deployed"),
        "every fragment in place, each in its own directory — no false alarm:\n{clean_stdout}"
    );

    // The rename leftover: old vhost still deployed under its old node slot.
    std::fs::copy(
        nginx_dir.join("http/interflow-vhost-edge.conf"),
        nginx_dir.join("http/interflow-vhost-old.conf"),
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "doctor",
            "ingress",
            "--pack",
            ingress.display().to_string().as_str(),
            "--certs-dir",
            certs_dir.as_str(),
            "--nginx-dir",
            nginx_str.as_str(),
        ])
        .output()
        .expect("spawn interflow");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "a loaded superseded vhost must be red:\n{stdout}"
    );
    assert!(
        stdout.contains("superseded fragment http/interflow-vhost-old.conf"),
        "the leftover file is named:\n{stdout}"
    );
    assert!(
        stdout.contains("conflicting server name \"asr.example.com\""),
        "the conflict is the readable verdict:\n{stdout}"
    );
    assert!(
        stdout.contains("interflow-vhost-edge.conf") && stdout.contains("interflow-vhost-old.conf"),
        "both files are named in the conflict:\n{stdout}"
    );

    // Removing the leftover restores the silent pass.
    std::fs::remove_file(nginx_dir.join("http/interflow-vhost-old.conf")).unwrap();
    run(
        &[
            "doctor",
            "ingress",
            "--pack",
            &ingress.display().to_string(),
            "--certs-dir",
            &certs_dir,
            "--nginx-dir",
            &nginx_str,
        ],
        &[],
    );
}

/// The off-host axis through the real binary: the pack that is all green
/// on the frontend proxy host must not fake-red on a machine with no
/// claim on the node — the certificate section and the fragment set skip
/// with a run-there note and the exit code stays 0. The two true-red legs
/// pin the other side of the axis: an explicit `--certs-dir` (the
/// operator declaring the layout local) and the machine's own install
/// record both keep "placement never ran" a red on the RIGHT machine.
#[test]
fn doctor_cert_material_off_host_skips_instead_of_faking_red() {
    // The off-host leg models a machine with no interflow/nginx footprint
    // for node edge — skip honestly when this machine happens to carry one.
    if Path::new("/etc/nginx/certs").exists()
        || Path::new("/etc/nginx/interflow").exists()
        || Path::new("/srv/interflow/packs/ingress-edge").exists()
    {
        eprintln!("skipping: this machine carries a local interflow/nginx layout");
        return;
    }
    let dir = tempfile_dir();
    let manifest_path = dir.join("interflow.toml");
    std::fs::write(&manifest_path, manifest()).unwrap();
    run(
        &[
            "plan",
            "apply",
            "--manifest",
            &manifest_path.display().to_string(),
            "--issuer",
            &dir.join("issuer").display().to_string(),
            "--out",
            &dir.join("dist").display().to_string(),
        ],
        &[],
    );
    let ingress = dir.join("dist/packs/ingress-edge");
    let pack_str = ingress.display().to_string();

    // Leg 1 — off-host, default paths: a run-there note, zero fake ✘,
    // exit 0 — asserted on the actual stdout, not just the exit status.
    let out = Command::new(bin())
        .args(["doctor", "ingress", "--pack", pack_str.as_str()])
        .output()
        .expect("spawn interflow");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "off-host must pass, not fake-red:\n{stdout}"
    );
    assert!(
        stdout.contains("off-host — ingress node edge is not placed on this machine"),
        "the off-host note names the node:\n{stdout}"
    );
    assert!(
        stdout.contains("run doctor ingress there"),
        "the guidance says where to run:\n{stdout}"
    );
    assert!(
        !stdout.contains("is incomplete"),
        "no fake red on a machine with no claim on the node:\n{stdout}"
    );
    assert!(
        !stdout.contains("certbot"),
        "off-host never prescribes certbot:\n{stdout}"
    );
    assert!(
        stdout.contains("All checks passed."),
        "the run completes green:\n{stdout}"
    );

    // Leg 2 — explicit --certs-dir into an empty directory: the operator
    // declared the layout local, so missing files are a TRUE red with the
    // true-missing diagnosis.
    let empty_certs = dir.join("empty-certs");
    std::fs::create_dir_all(&empty_certs).unwrap();
    let out = Command::new(bin())
        .args([
            "doctor",
            "ingress",
            "--pack",
            pack_str.as_str(),
            "--certs-dir",
            empty_certs.display().to_string().as_str(),
        ])
        .output()
        .expect("spawn interflow");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "operator-declared local layout keeps the true red:\n{stdout}"
    );
    assert!(
        stdout.contains("is incomplete") && stdout.contains("placement step never ran"),
        "the diagnosis stays the true-missing one:\n{stdout}"
    );

    // Leg 3 — the machine's own install record: the pack landed under the
    // install root (what `node install` leaves), so this machine IS the
    // node's host and the absent certificates are a true red — the axis's
    // positive cell through the real binary.
    let root = dir.join("srv-interflow");
    let packs = root.join("realms").join("promptcn").join("packs");
    std::fs::create_dir_all(&packs).unwrap();
    interflow_util::copy_dir_recursive(&ingress, &packs.join("ingress-edge")).unwrap();
    let out = Command::new(bin())
        .args([
            "doctor",
            "ingress",
            "--pack",
            pack_str.as_str(),
            "--root",
            root.display().to_string().as_str(),
        ])
        .output()
        .expect("spawn interflow");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "the install record places the node here — true missing stays red:\n{stdout}"
    );
    assert!(
        stdout.contains("is incomplete") && stdout.contains("placement step never ran"),
        "on the node's own host the diagnosis is the real one:\n{stdout}"
    );
    assert!(
        !stdout.contains("off-host"),
        "a machine with the install record is never called off-host:\n{stdout}"
    );
}
