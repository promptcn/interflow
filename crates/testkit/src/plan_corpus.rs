//! The plan face's shared corpus — the STATE FAMILIES in which the read
//! face (`plan diff` / `change_state`) and the write face (`plan apply`)
//! have historically disagreed ("the preview promised a no-op the gate
//! refuted"). Both faces' contract tests build their corpus from HERE so
//! "the same state" is literally the same bytes: the CLI's released-binary
//! test (`crates/cli/tests/plan_preview_contract.rs`) and the GUI's From
//! layer test (`src-tauri/src/contract.rs`) classify the same digests.
//!
//! The family's known members (a new backlog entry that exposes another
//! seam adds a row here — that is this module's expansion path):
//!
//! | family member | corpus state | where it leaked |
//! |---|---|---|
//! | stale baseline cache | digest disagrees, snapshot proves unchanged | plan_preview_contract.rs |
//! | stale tree, trust | deny list past the embedded CRLs | offline_lifecycle.rs |
//! | stale tree, format | retired pack.toml vintage | pack_retirement.rs |
//! | watermark divergence | dist floor above bookkeeping | policy_apply_diff.rs |
//! | derived tree lag | dist's units / nginx fragments / install.sh behind the render | derived_tree_convergence.rs |
//! | front-proxy handoff | the served fragment set moves under a policy-only edit | derived_tree_convergence.rs |
//! | baked shape | a pack's role / trust scope ≠ the declaration's (edited or damaged) | derived_tree_convergence.rs |
//!
//! The hub endpoint is a closed loopback port (`127.0.0.1:1`): publication
//! degrades to the manual-drop artifact — fast, deterministic, no network.
//! `remote_port` moves the mesh rule face (policy-only, invisible to the
//! strip rule); `service_port` moves a service (policy material); `realm`
//! moves the identity face.

use interflow_identity::CredentialPack;
use interflow_identity::manifest::Manifest;
use std::path::Path;

/// The corpus declaration: a mesh hub + two mesh agents + one
/// service-only agent (the service agent makes the v1/v2 strip rules
/// disagree; a mesh-only declaration would make them coincide).
#[must_use]
pub fn mesh_manifest_text(realm: &str, remote_port: u16, service_port: u16) -> String {
    format!(
        r#"
[realm]
id = "{realm}"
[identity]
mode = "offline"
leaf_ttl = "7d"
[mesh.hub.promptcn]
listen = "127.0.0.1:16666"
endpoint = "127.0.0.1:1"
[workspace.main]
[agent.svc-host]
workspace = "main"
[[agent.svc-host.services]]
id = "asr"
address = "127.0.0.1:{service_port}"
[agent.leo-mesh]
workspace = "main"
[[agent.leo-mesh.mesh_ingress]]
name = "ollama"
listen = "127.0.0.1:24001"
target_agent = "home-win"
remote_addr = "127.0.0.1:{remote_port}"
[agent.home-win]
workspace = "main"
[[agent.home-win.mesh_egress]]
name = "loopback"
target_cidr = "127.0.0.0/8"
"#
    )
}

/// Moves the hub's DIAL listener (`mesh.hub.<name>.listen`) — an
/// identity-face edit no strip rule empties, WITHOUT the realm change that
/// would violate the issuer store's one-realm binding: the knob the
/// identity-edit corpus cells turn.
#[must_use]
pub fn with_hub_listen(base: &str, listen_port: u16) -> String {
    base.replace(
        "listen = \"127.0.0.1:16666\"",
        &format!("listen = \"127.0.0.1:{listen_port}\""),
    )
}

/// Ages one pack directory back to an unparseable pack.toml vintage
/// (drops the REQUIRED constant field `identity_mode`): the strict loader
/// must refuse it — the format-staleness corpus cell. (The optional
/// scalars — `workspace` among them — no longer produce this shape by
/// design: absence is legal since the pack-config evolution contract of
/// 2026-11-16.)
pub fn deprecate_pack_format(pack_dir: &Path) {
    let path = pack_dir.join("pack.toml");
    let text = std::fs::read_to_string(&path).expect("pack.toml");
    let legacy = text
        .lines()
        .filter(|line| !line.starts_with("identity_mode"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&path, format!("{legacy}\n")).expect("rewrite pack.toml");
    assert!(
        CredentialPack::load(pack_dir).is_err(),
        "the fixture must be strict-unloadable"
    );
}

/// Plants a node state mirror's policy at `generation` — the watermark
/// divergence corpus cell (the mirror is a watermark of record the issuer
/// bookkeeping cannot see).
pub fn write_state_policy_mirror(out_root: &Path, node: &str, generation: u64) {
    let mirror = out_root
        .join("packs")
        .join(format!("agent-{node}"))
        .join("state/policy");
    std::fs::create_dir_all(&mirror).expect("state/policy dir");
    std::fs::write(
        mirror.join("policy.toml"),
        format!("generation = {generation}\n"),
    )
    .expect("state policy mirror");
}

// ---------------------------------------------------------------------------
// The front-proxy face and the edits that move what it serves.
// ---------------------------------------------------------------------------

/// The expose face under a front proxy: one ingress, one service-only
/// agent, one public host. The served nginx fragment set is the derived
/// artifact a policy-only edit moves — and nothing hot-reloads it.
#[must_use]
pub fn frontend_proxy_manifest_text(realm: &str, service_port: u16) -> String {
    format!(
        r#"
[realm]
id = "{realm}"
control_endpoint = "127.0.0.1:1"

[public_tls]
mode = "frontend-proxy"

[identity]
mode = "offline"
leaf_ttl = "90d"

[ingress.edge]
workspaces = ["main"]
listen = "127.0.0.1:8443"
control_listen = "127.0.0.1:1"

[workspace.main]

[agent.desktop]
workspace = "main"

[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:{service_port}"

[[route]]
host = "asr.example.com"
service = "main/desktop/asr"
"#
    )
}

/// Adds a second service and its public route — a policy-only edit the
/// served fragment set follows (a new `server` block, a new name on the
/// port-80 redirect).
#[must_use]
pub fn with_second_route(base: &str, service_port: u16) -> String {
    format!(
        "{base}\
[[agent.desktop.services]]
id = \"tts\"
address = \"127.0.0.1:{service_port}\"

[[route]]
host = \"tts.example.com\"
service = \"main/desktop/tts\"
"
    )
}

/// Moves the service's address — a policy-only edit the served fragment
/// set does not feel (every derived file still re-stamps its vintage).
#[must_use]
pub fn with_service_port(base: &str, from: u16, to: u16) -> String {
    base.replace(
        &format!("address = \"127.0.0.1:{from}\""),
        &format!("address = \"127.0.0.1:{to}\""),
    )
}

// ---------------------------------------------------------------------------
// What a pack bakes in — the identity face's edge.
// ---------------------------------------------------------------------------

/// Flips the service-only agent to the mesh role: the edit that changes
/// what its pack bakes (the engine, the dial endpoint, the trust bundle).
#[must_use]
pub fn with_role_flip(base: &str, remote_port: u16) -> String {
    let start = base
        .find("[[agent.svc-host.services]]")
        .expect("corpus anchor: the service-only agent's services");
    let end = base[start..]
        .find("[agent.leo-mesh]")
        .map(|offset| start + offset)
        .expect("corpus anchor: the mesh agent that follows");
    format!(
        "{}[[agent.svc-host.mesh_ingress]]\nname = \"asr-remote\"\nlisten = \
         \"127.0.0.1:24100\"\ntarget_agent = \"home-win\"\nremote_addr = \
         \"127.0.0.1:{remote_port}\"\n\n{}",
        &base[..start],
        &base[end..]
    )
}

/// Grows the mesh agent's trust scope: a rule naming a peer in a workspace
/// it did not trust yet. The signed policy authorizes the pair; the pack's
/// trust bundle is what lets the node verify the peer.
#[must_use]
pub fn with_cross_workspace_peer(base: &str, remote_port: u16) -> String {
    let grown = format!(
        "{base}[workspace.other]\n\n[agent.remote]\nworkspace = \"other\"\n\n\
         [[agent.remote.mesh_egress]]\nname = \"loopback\"\ntarget_cidr = \"127.0.0.0/8\"\n"
    );
    grown.replace(
        "[agent.home-win]\n",
        &format!(
            "[[agent.leo-mesh.mesh_ingress]]\nname = \"cross\"\nlisten = \
             \"127.0.0.1:24101\"\ntarget_agent = \"remote\"\nremote_addr = \
             \"127.0.0.1:{}\"\n\n[agent.home-win]\n",
            remote_port + 1
        ),
    )
}

/// Removes one `[section]` of a TOML document — header through the last
/// line before the next header (or the end). The corpus's way of damaging
/// what a pack baked.
#[must_use]
pub fn without_toml_section(text: &str, header: &str) -> String {
    let start = text
        .find(&format!("\n{header}\n"))
        .map(|offset| offset + 1)
        .or_else(|| text.starts_with(&format!("{header}\n")).then_some(0))
        .expect("corpus anchor: the section header");
    let end = text[start + header.len() + 1..]
        .find("\n[")
        .map(|offset| start + header.len() + 1 + offset + 1);
    match end {
        Some(end) => format!("{}{}", &text[..start], &text[end..]),
        None => text[..start].to_owned(),
    }
}

/// Convenience wrapper for the corpus consumers that load the declaration
/// after writing [`mesh_manifest_text`] to disk.
pub fn load(path: &Path) -> Manifest {
    Manifest::load(path).expect("corpus manifest parses")
}
