//! The identity-face digest: which parts of a [`Manifest`] the applied
//! baseline's `stripped_manifest_digest` covers.
//!
//! The digest answers one question for `plan apply` / `plan diff`: "did the
//! identity/trust/dial face of the declaration move since the last apply?"
//! Everything the signed policy carries and a node can hot-apply (mesh
//! rules, services, routes) is emptied before hashing, so a policy-only
//! edit leaves the digest alone and takes the policy-only fast path, while
//! any other edit re-renders every pack.
//!
//! The policy lists are emptied by CONTENT, not by existence: what a pack
//! bakes in from their shape — an agent's role, the workspaces its trust
//! bundle anchors — is identity material no signed bundle delivers later,
//! so it rides the digest as an annex. The annex is read through
//! [`Manifest::agent_pack_shape`], the same function the pack renderer
//! calls: the digest counts as identity exactly what the pack carries.
//!
//! The digest is a cache of the applied declaration snapshot, not a truth
//! of its own: when it disagrees with a freshly computed one, the two
//! declaration texts are compared under this same rule (`plan`'s snapshot
//! arbitration) — so the rule needs no version label. Evolving the rule is
//! safe by construction: the same text, stripped by the same rule,
//! compares equal whatever the recorded digest was produced by.

use crate::manifest::{AgentPackShape, Manifest};
use crate::{Error, Result};
use std::collections::BTreeMap;

/// The digest of `manifest` with its policy face emptied: `sha256:<hex>`
/// of the pack-shape annex followed by the canonical JSON of the stripped
/// manifest.
pub fn identity_face_digest(manifest: &Manifest) -> Result<String> {
    // The annex reads the policy lists' shape — taken before the strip
    // empties them.
    let annex: BTreeMap<&str, AgentPackShape> = manifest
        .agent
        .keys()
        .filter_map(|agent_id| {
            manifest
                .agent_pack_shape(agent_id)
                .map(|shape| (agent_id.as_str(), shape))
        })
        .collect();
    let mut stripped = manifest.clone();
    strip_policy_face(&mut stripped);
    let annex = serde_json::to_string(&annex)
        .map_err(|e| Error::serialize("pack shape annex serialization").with_source(e))?;
    let stripped = serde_json::to_string(&stripped)
        .map_err(|e| Error::serialize("manifest serialization").with_source(e))?;
    Ok(format!(
        "sha256:{}",
        interflow_util::sha256_hex(format!("{annex}\n{stripped}").as_bytes())
    ))
}

/// Empties the policy material the identity face does not count: mesh rule
/// lists, each agent's services, and the top-level routes — the whole
/// hot-applied policy face.
fn strip_policy_face(manifest: &mut Manifest) {
    for agent in manifest.agent.values_mut() {
        agent.mesh_ingress.clear();
        agent.mesh_egress.clear();
        agent.services.clear();
    }
    manifest.route.clear();
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const EXPOSE_FACE: &str = r#"
[realm]
id = "promptcn"
control_endpoint = "example.com"

[identity]
mode = "offline"
leaf_ttl = "90d"

[ingress.edge]
workspaces = ["main"]

[workspace.main]

[agent.desktop]
workspace = "main"

[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:8080"

[[route]]
host = "asr.example.com"
service = "main/desktop/asr"
"#;

    /// A hub, a mesh pair, and a service-only agent beside them.
    const MESH_FACE: &str = r#"
[realm]
id = "promptcn"

[identity]
mode = "offline"
leaf_ttl = "7d"

[mesh.hub.central]
listen = "127.0.0.1:16666"
endpoint = "127.0.0.1:1"

[workspace.main]
[workspace.other]

[agent.connector]
workspace = "main"

[[agent.connector.mesh_ingress]]
name = "ragflow"
listen = "127.0.0.1:18000"
target_agent = "backend"
remote_addr = "127.0.0.1:80"

[agent.backend]
workspace = "main"

[[agent.backend.mesh_egress]]
name = "ragflow"
target_addr = "127.0.0.1:80"

[agent.remote]
workspace = "other"

[[agent.remote.mesh_egress]]
name = "shared"
target_addr = "127.0.0.1:81"

[agent.desktop]
workspace = "main"

[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:8080"
"#;

    fn digest_of(text: &str) -> String {
        identity_face_digest(&Manifest::parse(text).unwrap()).unwrap()
    }

    /// The strip is exactly the policy face: editing policy material is
    /// invisible to the digest, editing identity material is not.
    #[test]
    fn the_strip_covers_exactly_the_policy_face() {
        let manifest = Manifest::parse(EXPOSE_FACE).unwrap();
        let digest = identity_face_digest(&manifest).unwrap();
        assert!(digest.starts_with("sha256:"));

        // Removing the policy material from the declaration itself changes
        // nothing — the strip empties it either way.
        let mut bare = manifest.clone();
        bare.agent.get_mut("desktop").unwrap().services.clear();
        bare.route.clear();
        assert_eq!(identity_face_digest(&bare).unwrap(), digest);

        // A service edit alone is policy-only: invisible to the face.
        let mut service_moved = manifest.clone();
        service_moved.agent.get_mut("desktop").unwrap().services[0].address =
            "127.0.0.1:8081".into();
        assert_eq!(identity_face_digest(&service_moved).unwrap(), digest);

        // An identity-face edit is visible.
        let mut renamed = manifest;
        renamed.realm.id = "other".into();
        assert_ne!(identity_face_digest(&renamed).unwrap(), digest);
    }

    /// Rule CONTENT stays policy-face under the annex: a rule edit inside
    /// the workspaces an agent already trusts re-renders nothing.
    #[test]
    fn rule_content_within_the_trusted_workspaces_stays_policy_face() {
        let base = digest_of(MESH_FACE);

        // A second rule over an already-trusted pair.
        let second_rule = MESH_FACE.replace(
            "[agent.backend]\n",
            "[[agent.connector.mesh_ingress]]\nname = \"ragflow-2\"\nlisten = \
             \"127.0.0.1:18004\"\ntarget_agent = \"backend\"\nremote_addr = \"127.0.0.1:80\"\n\n\
             [agent.backend]\n",
        );
        assert_ne!(second_rule, MESH_FACE, "fixture edit anchor missing");
        assert_eq!(digest_of(&second_rule), base);

        // A service address moves, a public route is added: the expose
        // agent's pack shape (no mesh section, its own workspace trusted)
        // is the same before and after.
        let service_moved = MESH_FACE.replace(
            "address = \"127.0.0.1:8080\"",
            "address = \"127.0.0.1:8081\"",
        );
        assert_ne!(service_moved, MESH_FACE, "fixture edit anchor missing");
        assert_eq!(digest_of(&service_moved), base);
    }

    /// A role flip changes what the pack bakes — the engine the node runs,
    /// its dial endpoint, its trust bundle — so it is an identity edit.
    #[test]
    fn a_role_flip_is_an_identity_edit() {
        let base = digest_of(MESH_FACE);
        for flipped in [
            // services → mesh rules
            MESH_FACE.replace(
                "[[agent.desktop.services]]\nid = \"asr\"\naddress = \"127.0.0.1:8080\"\n",
                "[[agent.desktop.mesh_ingress]]\nname = \"asr-remote\"\nlisten = \
                 \"127.0.0.1:18001\"\ntarget_agent = \"backend\"\nremote_addr = \
                 \"127.0.0.1:80\"\n",
            ),
            // mesh rules → services
            MESH_FACE.replace(
                "[[agent.remote.mesh_egress]]\nname = \"shared\"\ntarget_addr = \
                 \"127.0.0.1:81\"\n",
                "[[agent.remote.services]]\nid = \"shared\"\naddress = \"127.0.0.1:81\"\n",
            ),
        ] {
            assert_ne!(flipped, MESH_FACE, "fixture edit anchor missing");
            assert_ne!(
                digest_of(&flipped),
                base,
                "a role flip must move the identity face"
            );
        }
    }

    /// A rule naming a peer in a workspace the agent did not trust yet
    /// grows its trust bundle — identity material, an identity edit.
    #[test]
    fn a_new_trusted_workspace_is_an_identity_edit() {
        let base = digest_of(MESH_FACE);
        let grown = MESH_FACE.replace(
            "[agent.backend]\n",
            "[[agent.connector.mesh_ingress]]\nname = \"cross\"\nlisten = \
             \"127.0.0.1:18002\"\ntarget_agent = \"remote\"\nremote_addr = \"127.0.0.1:81\"\n\n\
             [agent.backend]\n",
        );
        assert_ne!(grown, MESH_FACE, "fixture edit anchor missing");
        assert_ne!(
            digest_of(&grown),
            base,
            "a new trusted workspace must move the face"
        );

        // The reverse direction too: a peer in another workspace starts
        // opening streams to this agent.
        let incoming = MESH_FACE.replace(
            "[agent.desktop]\n",
            "[[agent.remote.mesh_ingress]]\nname = \"back\"\nlisten = \"127.0.0.1:18003\"\n\
             target_agent = \"backend\"\nremote_addr = \"127.0.0.1:80\"\n\n[agent.desktop]\n",
        );
        assert_ne!(incoming, MESH_FACE, "fixture edit anchor missing");
        assert_ne!(digest_of(&incoming), base);
    }

    /// The annex is read through the pack renderer's own source: for every
    /// declared agent the shape the digest hashes is the shape the renderer
    /// bakes.
    #[test]
    fn the_annex_is_the_pack_renderers_shape() {
        let manifest = Manifest::parse(MESH_FACE).unwrap();
        let shapes: BTreeMap<&str, AgentPackShape> = manifest
            .agent
            .keys()
            .filter_map(|id| manifest.agent_pack_shape(id).map(|s| (id.as_str(), s)))
            .collect();
        assert_eq!(
            shapes["connector"],
            AgentPackShape {
                mesh_role: true,
                trust_workspaces: vec!["main".to_owned()],
            }
        );
        assert_eq!(
            shapes["desktop"],
            AgentPackShape {
                mesh_role: false,
                trust_workspaces: vec!["main".to_owned()],
            }
        );
        assert!(
            manifest.agent_pack_shape("undeclared").is_none(),
            "an undeclared agent has no shape"
        );
    }
}
