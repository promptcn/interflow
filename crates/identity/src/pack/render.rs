//! Pack rendering: manifest -> pack directory (plan apply / pack issue).
//!
//! One renderer per pack kind; the shared directory layout (`pack.toml`,
//! `node.toml`, `identity/`, `trust/`, `policy/`, `SHA256SUMS`) is assembled
//! by [`render_pack`].

use super::{
    IssuedPack, NodeConfig, NodeEdgeConfig, NodeMeshConfig, NodeService, PackKind, PackMetadata,
};
use crate::issuance::{IdentityMaterial, IssuerStore};
use crate::policy::{PolicyBundle, PolicyGenerations};
use crate::timestamp::{rfc3339, rfc3339_now};
use crate::trust::TrustBundle;
use crate::{Error, PrincipalKind, Result};
use interflow_contract::{FORMAT_VERSION, Generation};
use interflow_util::sha256_hex;
use std::collections::BTreeMap;
use std::path::Path;

// ---------------------------------------------------------------------------
// Rendering (plan apply / pack issue)
// ---------------------------------------------------------------------------

/// Renders the ingress pack: control-endpoint identity + one
/// workspace-scoped ingress principal per authorized workspace.
pub struct IngressCredentialPack;

impl IngressCredentialPack {
    /// Renders one ingress pack with a uniform policy generation.
    pub fn render(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        out: &Path,
    ) -> Result<IssuedPack> {
        let policies = PolicyBundle::signed(
            manifest,
            &PolicyGenerations::uniform(generation),
            &store.policy_signer()?,
        )?;
        Self::render_with_policies(store, manifest, node, generation, &policies, out)
    }

    pub fn render_with_policies(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        policies: &PolicyBundle,
        out: &Path,
    ) -> Result<IssuedPack> {
        let ingress_cfg = manifest.ingress.get(node).ok_or_else(|| {
            Error::pack(format!(
                "ingress node {node:?} is not declared in the manifest",
            ))
        })?;
        let ttl = manifest.effective_leaf_ttl()?;
        let control = store.issue_control_endpoint_with_ttl(
            &manifest.realm.id,
            node,
            &manifest.realm.control_endpoint,
            ttl,
        )?;

        let mut principals: BTreeMap<String, IdentityMaterial> = BTreeMap::new();
        principals.insert("control-endpoint".to_owned(), control);
        for workspace in &ingress_cfg.workspaces {
            let material = store.issue_workspace_member_with_ttl(
                &manifest.realm.id,
                workspace,
                PrincipalKind::Ingress,
                node,
                ttl,
            )?;
            principals.insert(format!("ingress/{workspace}"), material);
        }
        let expires = principals
            .values()
            .map(|m| m.not_after)
            .min()
            .ok_or_else(|| Error::pack("ingress pack carries no identities".to_owned()))?;
        // Single-public-port mode (P2): in ACME topologies where the ingress
        // itself terminates TLS on 443, the control endpoint's server name
        // rides the same port via ClientHello SNI dispatch. Fronted
        // topologies keep their own dispatch at the front proxy.
        let control_dispatch_host = match manifest.public_tls.mode {
            crate::manifest::PublicTlsMode::Acme
                if ingress_cfg
                    .listen
                    .rsplit_once(':')
                    .is_some_and(|(_, p)| p == "443") =>
            {
                dns_host(&manifest.realm.control_endpoint)
            }
            _ => None,
        };
        let node_config = NodeConfig {
            kind: PackKind::Ingress,
            node: node.to_owned(),
            listen: Some(ingress_cfg.listen.clone()),
            control_listen: Some(ingress_cfg.control_listen.clone()),
            quic_listen: ingress_cfg.quic_listen.clone(),
            metrics_listen: None,
            control_dispatch_host,
            public_tls: match manifest.public_tls.mode {
                crate::manifest::PublicTlsMode::Acme => "acme".to_owned(),
                crate::manifest::PublicTlsMode::FrontendProxy => "frontend-proxy".to_owned(),
                crate::manifest::PublicTlsMode::Manual => "manual".to_owned(),
            },
            public_tls_email: manifest.public_tls.email.clone(),
            // Canonical: the unset directory resolves to the concrete LE
            // production URL, so node.toml always names the directory the
            // ingress will dial.
            public_tls_directory: manifest
                .public_tls
                .directory
                .clone()
                .unwrap_or_else(|| interflow_util::LETS_ENCRYPT_PRODUCTION.to_owned()),
            services: Vec::new(),
            // The ingress has no dial face.
            transport: String::new(),
            mesh: None,
            // Canonical: always present, fully resolved (overrides over the
            // deployment topology's defaults).
            edge: Some(resolve_edge(
                ingress_cfg.edge.as_ref(),
                fronted_topology(manifest),
            )),
        };
        let trust_workspaces: Vec<String> = principals
            .keys()
            .filter_map(|k| k.split_once('/').map(|(_, ws)| ws.to_owned()))
            .collect();
        render_pack(
            out,
            PackMetadata {
                format_version: FORMAT_VERSION,
                kind: PackKind::Ingress,
                realm: manifest.realm.id.clone(),
                workspace: None,
                node: node.to_owned(),
                generation,
                created: rfc3339_now()?,
                expires: rfc3339(expires)?,
                control_endpoint: manifest.realm.control_endpoint.clone(),
                leaf_ttl_secs: ttl.whole_seconds(),
                identity_mode: manifest.identity.mode,
                registrar_endpoint: if manifest.registrar.endpoint.is_empty() {
                    None
                } else {
                    Some(manifest.registrar.endpoint.clone())
                },
                rendered_by: interflow_buildinfo::VERSION_WITH_TAG.to_owned(),
            },
            &principals,
            store,
            &node_config,
            &trust_workspaces,
            policies,
            PolicyEmbed::Realm {
                slices: &trust_workspaces,
            },
        )
    }
}

/// Renders the agent pack: one workspace-scoped agent principal.
///
/// Mesh-role agents additionally carry their site-to-site rules in the node
/// config and the trust anchors of every workspace they peer with.
pub struct AgentCredentialPack;

impl AgentCredentialPack {
    /// Renders one agent pack with a uniform policy generation.
    pub fn render(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        out: &Path,
    ) -> Result<IssuedPack> {
        let policies = PolicyBundle::signed(
            manifest,
            &PolicyGenerations::uniform(generation),
            &store.policy_signer()?,
        )?;
        Self::render_with_policies(store, manifest, node, generation, &policies, out)
    }

    pub fn render_with_policies(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        policies: &PolicyBundle,
        out: &Path,
    ) -> Result<IssuedPack> {
        let undeclared = || {
            Error::pack(format!(
                "agent node {node:?} is not declared in the manifest"
            ))
        };
        let agent_cfg = manifest.agent.get(node).ok_or_else(undeclared)?;
        // Role and trust scope come from the one source the identity-face
        // digest reads too: what this pack bakes in is exactly what the
        // digest counts as identity.
        let shape = manifest.agent_pack_shape(node).ok_or_else(undeclared)?;
        let ttl = manifest.effective_leaf_ttl()?;
        let material = store.issue_workspace_member_with_ttl(
            &manifest.realm.id,
            &agent_cfg.workspace,
            PrincipalKind::Agent,
            node,
            ttl,
        )?;
        let expires = material.not_after;
        let mesh_role = shape.mesh_role;
        let hub_endpoint = || {
            manifest
                .mesh_hub_endpoint()
                .map(str::to_owned)
                .ok_or_else(|| {
                    Error::pack(
                        "mesh-role agent requires a [mesh.hub.<name>] declaration".to_owned(),
                    )
                })
        };
        let node_config = NodeConfig {
            kind: PackKind::Agent,
            node: node.to_owned(),
            listen: None,
            control_listen: None,
            quic_listen: None,
            metrics_listen: None,
            control_dispatch_host: None,
            public_tls: String::new(),
            public_tls_email: None,
            // No public-TLS face on an agent pack.
            public_tls_directory: String::new(),
            services: agent_cfg
                .services
                .iter()
                .map(|s| NodeService {
                    id: s.id.clone(),
                    address: s.address.clone(),
                })
                .collect(),
            // The manifest-issued dial default, resolved at render time (an
            // unset manifest becomes the explicit "h2"); the dialed face
            // follows the agent's role (expose: control endpoint, mesh:
            // hub).
            transport: agent_cfg
                .transport
                .map_or_else(|| "h2".to_owned(), |t| t.as_str().to_owned()),
            mesh: if mesh_role {
                Some(NodeMeshConfig {
                    hub_endpoint: hub_endpoint()?,
                })
            } else {
                None
            },
            edge: None,
        };
        // A mesh-role agent dials the hub, not the expose control endpoint.
        let dial_endpoint = if mesh_role {
            hub_endpoint()?
        } else {
            manifest.realm.control_endpoint.clone()
        };
        let trust_workspaces = shape.trust_workspaces;
        let mut principals = BTreeMap::new();
        principals.insert(format!("agent/{}", agent_cfg.workspace), material);
        render_pack(
            out,
            PackMetadata {
                format_version: FORMAT_VERSION,
                kind: PackKind::Agent,
                realm: manifest.realm.id.clone(),
                workspace: Some(agent_cfg.workspace.clone()),
                node: node.to_owned(),
                generation,
                created: rfc3339_now()?,
                expires: rfc3339(expires)?,
                control_endpoint: dial_endpoint,
                leaf_ttl_secs: ttl.whole_seconds(),
                identity_mode: manifest.identity.mode,
                registrar_endpoint: if manifest.registrar.endpoint.is_empty() {
                    None
                } else {
                    Some(manifest.registrar.endpoint.clone())
                },
                rendered_by: interflow_buildinfo::VERSION_WITH_TAG.to_owned(),
            },
            &principals,
            store,
            &node_config,
            &trust_workspaces,
            policies,
            PolicyEmbed::Slice(&agent_cfg.workspace),
        )
    }
}

/// Renders the site-to-site hub pack: the control-endpoint server identity
/// (SAN = the hub's dial address) plus the realm-scoped hub client principal
/// that authorizes the hub's registrar renewal traffic.
///
/// carries every workspace the hub admits (its tenant trust table).
pub struct HubCredentialPack;

impl HubCredentialPack {
    /// Renders one hub pack with a uniform policy generation.
    pub fn render(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        out: &Path,
    ) -> Result<IssuedPack> {
        let policies = PolicyBundle::signed(
            manifest,
            &PolicyGenerations::uniform(generation),
            &store.policy_signer()?,
        )?;
        Self::render_with_policies(store, manifest, node, generation, &policies, out)
    }

    pub fn render_with_policies(
        store: &IssuerStore,
        manifest: &crate::manifest::Manifest,
        node: &str,
        generation: Generation,
        policies: &PolicyBundle,
        out: &Path,
    ) -> Result<IssuedPack> {
        let hub_cfg = manifest.mesh.hub.get(node).ok_or_else(|| {
            Error::pack(format!(
                "hub node {node:?} is not declared under [mesh.hub] in the manifest"
            ))
        })?;
        let ttl = manifest.effective_leaf_ttl()?;
        let control = store.issue_control_endpoint_with_ttl(
            &manifest.realm.id,
            node,
            &hub_cfg.endpoint,
            ttl,
        )?;
        let hub_member = store.issue_hub_member_with_ttl(&manifest.realm.id, node, ttl)?;
        let mut principals: BTreeMap<String, IdentityMaterial> = BTreeMap::new();
        principals.insert("control-endpoint".to_owned(), control);
        principals.insert(format!("hub/{}", manifest.realm.id), hub_member);
        let expires = principals
            .values()
            .map(|m| m.not_after)
            .min()
            .ok_or_else(|| Error::pack("hub pack carries no identities".to_owned()))?;
        let trust_workspaces = manifest.mesh_served_workspaces();
        if trust_workspaces.is_empty() {
            return Err(Error::pack(
                "hub pack carries no workspace trust anchor — declare mesh rules on at \
                 least one agent"
                    .to_owned(),
            ));
        }
        let node_config = NodeConfig {
            kind: PackKind::Hub,
            node: node.to_owned(),
            listen: Some(hub_cfg.listen.clone()),
            control_listen: None,
            quic_listen: hub_cfg.quic_listen.clone(),
            metrics_listen: hub_cfg.metrics_listen.clone(),
            control_dispatch_host: None,
            public_tls: String::new(),
            public_tls_email: None,
            // No public-TLS face on a hub pack.
            public_tls_directory: String::new(),
            services: Vec::new(),
            transport: String::new(),
            mesh: None,
            edge: None,
        };
        render_pack(
            out,
            PackMetadata {
                format_version: FORMAT_VERSION,
                kind: PackKind::Hub,
                realm: manifest.realm.id.clone(),
                workspace: None,
                node: node.to_owned(),
                generation,
                created: rfc3339_now()?,
                expires: rfc3339(expires)?,
                control_endpoint: hub_cfg.endpoint.clone(),
                leaf_ttl_secs: ttl.whole_seconds(),
                identity_mode: manifest.identity.mode,
                registrar_endpoint: if manifest.registrar.endpoint.is_empty() {
                    None
                } else {
                    Some(manifest.registrar.endpoint.clone())
                },
                rendered_by: interflow_buildinfo::VERSION_WITH_TAG.to_owned(),
            },
            &principals,
            store,
            &node_config,
            &trust_workspaces,
            policies,
            PolicyEmbed::Realm {
                slices: &trust_workspaces,
            },
        )
    }
}

/// What signed policy documents a pack embeds.
#[derive(Clone, Copy)]
enum PolicyEmbed<'a> {
    /// An agent pack: only its workspace's slice, at the flat
    /// `policy/policy.toml` path the agent loader reads.
    Slice(&'a str),
    /// A hub or ingress pack: the realm-wide document plus one slice per
    /// workspace in the pack's tenant table (so it can serve before the
    /// first publication).
    Realm { slices: &'a [String] },
}

/// Whether the deployment's public leg sits behind a front proxy (nginx
/// stream map / LB): `frontend-proxy` and `manual` topologies do, `acme`
/// terminates TLS on the ingress itself. This is the one bit that decides
/// every `[edge]` topology default below.
const fn fronted_topology(manifest: &crate::manifest::Manifest) -> bool {
    matches!(
        manifest.public_tls.mode,
        crate::manifest::PublicTlsMode::FrontendProxy | crate::manifest::PublicTlsMode::Manual
    )
}

/// Resolves the manifest's human-authored (partial) `[edge]` overrides into
/// the canonical, all-concrete [`NodeEdgeConfig`] the pack carries: every
/// unset field takes the deployment topology's default **at render time**, so
/// node.toml never leaves a knob to the engine's boot-time guessing.
/// The value table mirrors the engine contract pinned in `interflow-util`
/// (`DEFAULT_*_NEW_CONN_RATE_PER_IP_PER_MINUTE`) — single-sourced there so
/// renderer and engine cannot drift.
fn resolve_edge(
    overrides: Option<&crate::manifest::EdgeOverrides>,
    fronted: bool,
) -> NodeEdgeConfig {
    let pick = |slot: Option<&str>, fronted_value: &str, direct_value: &str| {
        let default = if fronted { fronted_value } else { direct_value };
        slot.map_or_else(|| default.to_owned(), str::to_owned)
    };
    NodeEdgeConfig {
        new_conn_rate_per_ip_per_minute: overrides
            .and_then(|o| o.new_conn_rate_per_ip_per_minute)
            .unwrap_or(if fronted {
                interflow_util::DEFAULT_FRONTED_NEW_CONN_RATE_PER_IP_PER_MINUTE
            } else {
                interflow_util::DEFAULT_NEW_CONN_RATE_PER_IP_PER_MINUTE
            }),
        // Fronted default `required`: nothing but the front may talk to the
        // listener (and it always emits XFF); direct default `off`: the TCP
        // peer is the real client.
        x_forwarded_for: pick(
            overrides.and_then(|o| o.x_forwarded_for.as_deref()),
            "required",
            "off",
        ),
        // Fronted default `on`: the front's SNI map emits the PROXY preamble
        // on every target including the mTLS-passthrough control leg;
        // direct default `off`: nothing fronts the control listener.
        control_proxy_protocol: pick(
            overrides.and_then(|o| o.control_proxy_protocol.as_deref()),
            "on",
            "off",
        ),
        acme_http_listen: overrides
            .and_then(|o| o.acme_http_listen.clone())
            .unwrap_or_else(|| "0.0.0.0:80".to_owned()),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pack(
    out: &Path,
    metadata: PackMetadata,
    principals: &BTreeMap<String, IdentityMaterial>,
    store: &IssuerStore,
    node_config: &NodeConfig,
    trust_workspaces: &[String],
    policies: &PolicyBundle,
    embed: PolicyEmbed<'_>,
) -> Result<IssuedPack> {
    // Trust bundle: realm issuer + the workspace issuers this pack's role
    // needs to anchor (per-kind derivation — see the render functions).
    let mut issuers = BTreeMap::new();
    issuers.insert(
        "control".to_owned(),
        store.realm_issuer()?.cert_pem().to_owned(),
    );
    for workspace in trust_workspaces {
        issuers.insert(
            format!("workspace/{workspace}"),
            store.workspace_issuer(workspace)?.cert_pem().to_owned(),
        );
    }
    let policy_key = hex::encode(store.policy_verifier()?.as_bytes());
    let trust = TrustBundle::build(&metadata.realm, metadata.generation, &policy_key, issuers)?;

    // Directory layout.
    let identity_dir = out.join("identity");
    let trust_dir = out.join("trust");
    let policy_dir = out.join("policy");
    for dir in [&identity_dir, &trust_dir, &policy_dir] {
        std::fs::create_dir_all(dir).map_err(|e| Error::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
    }
    for (name, material) in principals {
        let stem = name.replace('/', "-");
        let cert_path = identity_dir.join(format!("{stem}.crt"));
        let key_path = identity_dir.join(format!("{stem}.key"));
        std::fs::write(&cert_path, &material.chain_pem).map_err(|e| Error::Io {
            path: cert_path.display().to_string(),
            source: e,
        })?;
        write_private_key(&key_path, &material.key_pem)?;
    }
    trust.save(&trust_dir)?;
    let toml_bytes = toml::to_string_pretty(&metadata)
        .map_err(|e| Error::serialize("pack.toml".to_string()).with_source(e))?
        .into_bytes();
    std::fs::write(out.join("pack.toml"), &toml_bytes).map_err(|e| Error::Io {
        path: out.join("pack.toml").display().to_string(),
        source: e,
    })?;
    let node_toml = toml::to_string_pretty(node_config)
        .map_err(|e| Error::serialize("node.toml".to_string()).with_source(e))?;
    std::fs::write(out.join("node.toml"), node_toml).map_err(|e| Error::Io {
        path: out.join("node.toml").display().to_string(),
        source: e,
    })?;
    match embed {
        PolicyEmbed::Slice(workspace) => {
            let slice = policies.slices.get(workspace).ok_or_else(|| {
                Error::pack(format!(
                    "policy bundle carries no slice for workspace {workspace:?}"
                ))
            })?;
            slice.save_at(&policy_dir)?;
        }
        PolicyEmbed::Realm { slices } => {
            policies.realm.save_at(&policy_dir)?;
            let slices_dir = policy_dir.join("workspaces");
            for workspace in slices {
                let slice = policies.slices.get(workspace).ok_or_else(|| {
                    Error::pack(format!(
                        "policy bundle carries no slice for workspace {workspace:?}"
                    ))
                })?;
                slice.save_at(&slices_dir.join(workspace))?;
            }
        }
    }
    write_digests(out)?;
    Ok(IssuedPack {
        dir: out.to_owned(),
        metadata,
    })
}

// ---------------------------------------------------------------------------
// Digest manifest
// ---------------------------------------------------------------------------

/// (Re)writes the pack's `SHA256SUMS` over every non-state file. Public so
/// `rotate` can fold the embedded CRL snapshot (`trust/crls/`) into the
/// digest manifest.
pub fn write_digests(dir: &Path) -> Result<()> {
    let mut entries = collect_files(dir)?;
    entries.sort();
    let lines = entries
        .iter()
        .map(|rel| -> Result<String> {
            let bytes = std::fs::read(dir.join(rel)).map_err(|e| Error::Io {
                path: dir.join(rel).display().to_string(),
                source: e,
            })?;
            Ok(format!("{}  {rel}\n", sha256_hex(&bytes)))
        })
        .collect::<Result<Vec<_>>>()?;
    let sums = lines.concat();
    let path = dir.join("SHA256SUMS");
    std::fs::write(&path, sums).map_err(|e| Error::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    Ok(())
}

fn collect_files(root: &Path) -> Result<Vec<String>> {
    let walk = interflow_util::walk_sorted(root).map_err(|e| Error::Io {
        path: root.display().to_string(),
        source: e,
    })?;
    Ok(walk
        .into_iter()
        .filter(|entry| {
            !entry.is_dir
                && entry.rel != "SHA256SUMS"
                && entry.rel != "state"
                && !entry.rel.starts_with("state/")
        })
        .map(|entry| entry.rel)
        .collect())
}

/// The endpoint's host when it is a DNS name (an IP literal carries no SNI,
/// so public-port dispatch cannot key on it). Parsed through the shared
/// authority parser — a hand-rolled `split_once(':')` truncated IPv6
/// literals at the first colon; an unparseable endpoint yields no dispatch
/// host, exactly as before.
fn dns_host(endpoint: &str) -> Option<String> {
    let host = interflow_util::parse_endpoint(endpoint).ok()?.host;
    let looks_dns = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
    let is_ip = host.parse::<std::net::IpAddr>().is_ok();
    (looks_dns && !is_ip).then(|| host.to_ascii_lowercase())
}

fn write_private_key(path: &Path, pem: &str) -> Result<()> {
    std::fs::write(path, pem).map_err(|e| Error::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .map_err(|e| Error::Io {
                path: path.display().to_string(),
                source: e,
            })?
            .permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|e| Error::Io {
            path: path.display().to_string(),
            source: e,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::dns_host;

    /// The SNI dispatch host extraction parses through the shared authority
    /// parser: DNS names arrive whole (lowercased), IPv6 literals carry no
    /// SNI and yield none — never a bracket truncated at the first colon.
    #[test]
    fn dns_host_extracts_names_and_rejects_ip_literals() {
        assert_eq!(
            dns_host("https://relay.example.com:443"),
            Some("relay.example.com".to_owned())
        );
        assert_eq!(
            dns_host("relay.example.com:16666"),
            Some("relay.example.com".to_owned())
        );
        assert_eq!(
            dns_host("relay.example.com"),
            Some("relay.example.com".to_owned())
        );
        // IP literals, IPv4 or IPv6, dispatch on nothing.
        assert_eq!(dns_host("https://192.0.2.1:443"), None);
        assert_eq!(dns_host("[2001:db8::1]:443"), None);
        assert_eq!(dns_host("https://[2001:db8::1]:443"), None);
        // Garbage fails closed into "no dispatch host".
        assert_eq!(dns_host("relay example.com"), None);
        assert_eq!(dns_host(""), None);
    }
}
