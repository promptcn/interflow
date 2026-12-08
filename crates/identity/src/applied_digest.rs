//! The identity-face digests: what the applied baseline's
//! `stripped_manifest_digest` covers.
//!
//! The digest answers one question for `plan apply` / `plan diff`: "did the
//! identity/trust/dial face of the declaration move since the last apply?"
//! The face is computed **per pack** from [`Manifest::pack_face`] — exactly
//! what that pack's render bakes (identity, dial endpoint, role, trust
//! scope, listener/topology inputs). Policy content (services, routes,
//! mesh rules and the roster) never appears, so a policy-only edit leaves
//! every face alone and takes the policy-only fast path. An identity edit
//! moves only the faces it actually touches, so apply re-renders only those
//! packs.
//!
//! The digest is a cache of the applied declaration snapshot, not a truth
//! of its own: when it disagrees with a freshly computed one, the two
//! declaration texts are compared under this same rule (`plan`'s snapshot
//! arbitration) — so the rule needs no version label. Evolving the rule is
//! safe by construction: the same text, faced by the same rule, compares
//! equal whatever the recorded digest was produced by.

use crate::manifest::Manifest;
use crate::{Error, Result};
use std::collections::BTreeMap;

/// One digest per pack, keyed `"<kind>/<node>"` (the pack directory
/// identity).
pub fn pack_face_digests(manifest: &Manifest) -> Result<BTreeMap<String, String>> {
    let mut faces = BTreeMap::new();
    insert_faces(
        manifest,
        crate::pack::PackKind::Hub,
        manifest.mesh.hub.keys(),
        &mut faces,
    )?;
    insert_faces(
        manifest,
        crate::pack::PackKind::Ingress,
        manifest.ingress.keys(),
        &mut faces,
    )?;
    insert_faces(
        manifest,
        crate::pack::PackKind::Agent,
        manifest.agent.keys(),
        &mut faces,
    )?;
    Ok(faces)
}

fn insert_faces<'a>(
    manifest: &Manifest,
    kind: crate::pack::PackKind,
    nodes: impl Iterator<Item = &'a String>,
    faces: &mut BTreeMap<String, String>,
) -> Result<()> {
    for node in nodes {
        let Some(face) = manifest.pack_face(kind, node) else {
            continue;
        };
        let bytes = serde_json::to_vec(&face)
            .map_err(|e| Error::serialize("pack face serialization").with_source(e))?;
        faces.insert(
            format!("{}/{}", kind.as_str(), node),
            format!("sha256:{}", interflow_util::sha256_hex(&bytes)),
        );
    }
    Ok(())
}

/// The digest of the whole per-pack face table — the cached summary the
/// applied baseline stores.
pub fn identity_face_digest(manifest: &Manifest) -> Result<String> {
    let faces = serde_json::to_vec(&pack_face_digests(manifest)?)
        .map_err(|e| Error::serialize("pack face table serialization").with_source(e))?;
    Ok(format!("sha256:{}", interflow_util::sha256_hex(&faces)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::manifest::AgentPackShape;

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

    /// Per-pack faces: adding one agent moves only that agent's face (and
    /// the hub's only when its served-workspace set changes) — the property
    /// selective rendering depends on.
    #[test]
    fn adding_an_agent_moves_only_that_agents_face() {
        let base = Manifest::parse(MESH_FACE).unwrap();
        let grown = Manifest::parse(&MESH_FACE.replace(
            "[agent.desktop]\n",
            "[agent.newbie]\nworkspace = \"main\"\n[[agent.newbie.services]]\nid = \"web\"\n\
                 address = \"127.0.0.1:9999\"\n\n[agent.desktop]\n",
        ))
        .unwrap();
        let before = pack_face_digests(&base).unwrap();
        let after = pack_face_digests(&grown).unwrap();
        assert_eq!(
            before.get("agent/connector"),
            after.get("agent/connector"),
            "an unrelated agent's face is untouched"
        );
        assert_eq!(
            before.get("hub/central"),
            after.get("hub/central"),
            "a non-mesh agent does not change the hub's served set"
        );
        assert!(
            after.contains_key("agent/newbie"),
            "the new agent has a face"
        );
        assert_eq!(before.len() + 1, after.len());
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
