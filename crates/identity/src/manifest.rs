//! The desired-state manifest — the single source of truth
//! for a deployment.
//!
//! Everything else (Credential Packs, Trust Bundles, node manifests, service
//! units, frontend-proxy configs) is *rendered* from this file by
//! `interflow-cli plan apply`. Nothing on the public side ever carries an
//! internal listen address or a certificate path.

// `Deserialize` on the fieldless `WorkspaceConfig` makes serde_derive emit
// a `__Field` enum with no variants, and clippy 1.100's `empty_enums` fires
// on that expansion — an attribute on the item itself does not reach it, so
// the expectation is module-scoped. A clippy that stops firing turns it
// into an `unfulfilled_lint_expectations` error, and it goes away.
#![expect(
    clippy::empty_enums,
    reason = "serde_derive's variantless __Field enum for the fieldless WorkspaceConfig"
)]

use crate::{Error, Result, body_size::BodySizeLimit, issuance::LeafTtl, validate_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// A realm: one independent trust domain (`promptcn`, `acme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    /// Realm identifier — the trust-domain name inside principal URIs.
    pub id: String,
    /// The address expose agents dial to reach the control plane. Presented
    /// to users as an endpoint, never as a "hub". Absent in site-to-site-only
    /// realms, where agents dial the mesh hub instead (see `validate`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub control_endpoint: String,
}

/// How the ingress terminates public HTTPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicTlsMode {
    /// The ingress terminates public HTTPS itself with automatic ACME
    /// issuance and renewal (the default product path).
    #[default]
    Acme,
    /// A front proxy (nginx/LB/WAF) terminates public HTTPS and forwards to
    /// the ingress; `plan apply` renders the matching proxy config.
    FrontendProxy,
    /// Explicit manual certificates (advanced/expert deployments).
    Manual,
}

impl PublicTlsMode {
    /// The manifest spelling of the mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::FrontendProxy => "frontend-proxy",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicTlsConfig {
    #[serde(default)]
    pub mode: PublicTlsMode,
    /// ACME contact email (required for `acme` mode in production).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// ACME directory URL. `None` uses Let's Encrypt production.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
}

impl Default for PublicTlsConfig {
    fn default() -> Self {
        Self {
            mode: PublicTlsMode::Acme,
            email: None,
            directory: None,
        }
    }
}

/// How end-entity credentials live.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityMode {
    /// Short leaves (1h–24h) renewed unattended through the registrar —
    /// the multi-tenant / multi-operator default.
    #[default]
    Registrar,
    /// Long leaves (7d–365d, default 90d), no registrar, manual
    /// rotate/revoke. For single-operator deployments the offline issuer is
    /// a *stronger* boundary: it never touches a network.
    Offline,
}

/// End-entity identity lifetime policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub mode: IdentityMode,
    /// Human-readable TTL, e.g. `1h` or `24h`; bounds and default depend on
    /// `mode` (registrar: 1h–24h/24h; offline: 7d–365d/90d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_ttl: Option<String>,
}

/// The independently deployed identity registrar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarConfig {
    /// HTTPS endpoint used for unattended enrollment and renewal.
    #[serde(default)]
    pub endpoint: String,
    /// Loopback listen address of this realm's registrar process. Several
    /// realms may share one host, so each gets its own port.
    #[serde(default = "default_registrar_listen")]
    pub listen: String,
}

fn default_registrar_listen() -> String {
    "127.0.0.1:18666".to_owned()
}

impl Default for RegistrarConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            listen: default_registrar_listen(),
        }
    }
}

/// An ingress node: a public entry point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressConfig {
    /// The workspaces this ingress is authorized to serve. One
    /// workspace-scoped ingress principal credential is issued per entry.
    pub workspaces: Vec<String>,
    /// Public listen address (rendered into the ingress node config).
    #[serde(default = "default_public_listen")]
    pub listen: String,
    /// Control-plane listen address for the embedded control endpoint.
    #[serde(default = "default_control_listen")]
    pub control_listen: String,
    /// Public UDP listen address for the control endpoint's QUIC face
    /// (e.g. `0.0.0.0:16666` — conventionally the same port number as
    /// `control_listen`). Absent = the QUIC transport stays off. The UDP
    /// port is exposed directly — it cannot ride the front proxy's
    /// TCP/SNI leg — so loopback addresses are rejected at validation.
    /// TLS reuses the control-endpoint certificate (both faces share one
    /// key pair; its SAN already covers the hostname clients dial).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_listen: Option<String>,
    /// Public-listener governance overrides (rendered into the ingress
    /// node config's `[edge]` section; absent fields = topology defaults
    /// resolved at render time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<EdgeOverrides>,
}

/// Human-authored `[ingress.<node>] [edge]` overrides.
///
/// person-owned artifact: partial input is the norm, so every field stays
/// optional and the whole section may be absent — the pack renderer resolves
/// the gaps into the canonical, all-concrete
/// [`crate::pack::NodeEdgeConfig`] at render time. (The two structs were one
/// type until 2026-10-10; splitting them keeps the manifest's partial-input
/// discipline from leaking into the pack's canonical-form discipline, and
/// vice versa.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EdgeOverrides {
    /// Per-IP new-connection limit per minute on the public listener
    /// (0 = unlimited). Absent = topology default (fronted 600 / direct 30
    /// — a front proxy opens one new connection per proxied request, so its
    /// budget must scale with request rate, not browser behavior).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_conn_rate_per_ip_per_minute: Option<u32>,
    /// Public-listener `X-Forwarded-For` mode: `"off"` / `"on"` /
    /// `"required"`. Absent = topology default (fronted `required` —
    /// nothing but the front may talk to the listener; direct `off`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_forwarded_for: Option<String>,
    /// Control-listener PROXY protocol mode: `"on"` / `"off"`. Absent =
    /// topology default (fronted `on` — the front's SNI map emits the
    /// preamble on every target including the mTLS-passthrough control
    /// leg; direct `off`). Loopback trust stays engine-fixed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_proxy_protocol: Option<String>,
    /// ACME HTTP-01 challenge listener (`host:port`). Absent = the
    /// `0.0.0.0:80` default the ACME protocol practically requires
    /// (port-80 reachability); an explicit value moves the challenge
    /// listener behind a forward or onto another interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_http_listen: Option<String>,
}

fn default_public_listen() -> String {
    "0.0.0.0:443".to_owned()
}

fn default_control_listen() -> String {
    "127.0.0.1:16666".to_owned()
}

/// A workspace: the isolation and authorization namespace. Single-workspace
/// deployments get `default` and never see the concept.
// The table's presence IS the declaration, so the value type is empty by
// design — which is also what triggers the module-level `empty_enums`
// expectation above (serde_derive's `__Field` enum has no variants).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {}

/// A named service an agent provides locally (`asr` on `127.0.0.1:8080`).
///
/// `address` is the manifest-issued **default** dial target — the pack
/// carries it into `node.toml`, and a machine-local preference may override
/// it at run time (identity and the service *set* stay pack-signed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    pub id: String,
    pub address: String,
}

/// An agent node: the in-network connector that dials the control endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub workspace: String,
    #[serde(default)]
    pub services: Vec<ServiceConfig>,
    /// Site-to-site listen-side rules: forward a local listener through the
    /// mesh hub to a peer agent (empty for expose-only agents).
    #[serde(default)]
    pub mesh_ingress: Vec<MeshIngressRule>,
    /// Site-to-site serve-side rules: what this agent is willing to dial on
    /// its own network for peers.
    #[serde(default)]
    pub mesh_egress: Vec<MeshEgressRule>,
    /// The dial transport this agent's pack carries as its signed default.
    /// Absent = `h2`. Machine-local preferences (the GUI profile) override
    /// it at run time; headless nodes dial exactly this. The dialed face
    /// follows the agent's role (one pack, one role): expose agents dial
    /// the control endpoint, mesh-role agents dial the mesh hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<AgentTransport>,
}

/// The transport an agent dials its upstream face over (expose agents
/// dial the control endpoint; mesh-role agents dial the mesh hub).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentTransport {
    /// HTTP/2 over TLS — the fallback-safe default.
    #[default]
    H2,
    /// QUIC — per-stream loss recovery pays off on lossy/high-RTT WAN
    /// paths. Requires a QUIC face on the dialed side (the ingress's
    /// `quic_listen` for expose agents, the hub's `quic_listen` for
    /// mesh-role agents) and a dial endpoint carrying an explicit port
    /// (the QUIC dial address derives from it; implicit 80/443 cannot
    /// be assumed for UDP).
    Quic,
}

impl AgentTransport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H2 => "h2",
            Self::Quic => "quic",
        }
    }
}

/// A public route: `host` → named service identity.
///
/// The service reference is `<workspace>/<agent>/<service>` — never an
/// internal address. Addresses live in the agent's service declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub host: String,
    pub service: String,
    /// The request-body ceiling this host's front-proxy vhost carries
    /// (nginx size syntax, e.g. `"25m"`). Absent = the renderer's default.
    /// Match the backend's own upload limit — the front proxy answers `413`
    /// above it, before a request ever reaches the tunnel. Front-proxy only:
    /// the value reaches the nginx fragment and nothing else, never the
    /// signed policy or a Credential Pack, so changing it re-signs nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_size: Option<BodySizeLimit>,
}

/// A site-to-site mesh hub node: the public relay LAN agents dial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubNodeConfig {
    /// Hub listen address (rendered into the hub node config).
    #[serde(default = "default_mesh_hub_listen")]
    pub listen: String,
    /// UDP listen address for the hub's QUIC face (e.g. `0.0.0.0:6666` —
    /// conventionally the same port number as `listen`, same number,
    /// different stack). Absent = the QUIC transport stays off; agents
    /// opt in per node via `transport = "quic"` and derive their dial
    /// address from `endpoint`. Private addresses are fine (mesh hubs
    /// need not be public), but loopback is rejected at validation — no
    /// agent on another machine could ever reach it. TLS reuses the
    /// hub's server credential (both faces share one key pair; its SAN
    /// already covers the hostname agents dial).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_listen: Option<String>,
    /// Prometheus exporter listen address (`metrics_listen = "127.0.0.1:9100"`).
    /// Absent = the exporter stays off; presence = on, bound exactly there.
    /// The operator's scrape face for the hub's metrics counters (the
    /// 2026-11-16 lesson: a counter nobody can read is a promise, not a
    /// face) — loopback is the expected form, unlike `quic_listen`, since
    /// the scraper is the operator, not a remote agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_listen: Option<String>,
    /// The dial address agents use to reach this hub (`host:port`, or a
    /// full `https://host:port`). Also the SAN source of the hub's server
    /// credential — agents dial exactly this address.
    pub endpoint: String,
}

fn default_mesh_hub_listen() -> String {
    "0.0.0.0:6666".to_owned()
}

/// Site-to-site (mesh) deployment declarations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    #[serde(default)]
    pub hub: BTreeMap<String, HubNodeConfig>,
}

/// Wire protocol of a mesh rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MeshProtocol {
    #[default]
    Tcp,
    Udp,
}

/// A listen-side mesh rule on an agent: accept local connections and forward
/// them through the hub to `target_agent`'s `remote_addr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshIngressRule {
    pub name: String,
    /// Local listen address — loopback only (the engine refuses otherwise).
    pub listen: String,
    #[serde(default)]
    pub protocol: MeshProtocol,
    /// The peer agent that dials `remote_addr` on its own network.
    pub target_agent: String,
    pub remote_addr: String,
    /// Stream idle timeout (seconds): the stream closes when no data flows in
    /// either direction. Defaults per protocol (tcp 300 / udp 60) — raise it
    /// for long silent requests such as a non-streaming LLM call whose first
    /// byte arrives minutes later. Bounded 1..=86400 at validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
}

/// A serve-side mesh rule on an agent: what this agent is willing to dial
/// for peers (also its egress authorization).
///
/// (one concrete service) or `target_cidr` (a whole authorized range, any
/// port) — the engine's `is_target_allowed` matches both shapes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshEgressRule {
    pub name: String,
    #[serde(default)]
    pub protocol: MeshProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_addr: Option<String>,
    /// Range authorization (`ip/prefix`, e.g. `127.0.0.0/8` for "every
    /// loopback service"): a peer's ingress rule pairs with this rule when
    /// its `remote_addr` IP falls inside the network — port is not
    /// constrained, mirroring the engine's CIDR branch. Widening a pack from
    /// one address to a range grows the blast radius of that pack's leak —
    /// declare the narrowest range that covers the services you actually
    /// serve. Catch-alls (`0.0.0.0/0`, `::/0`) and CIDRs that lie entirely
    /// inside the engine's hard SSRF blocklist (link-local, cloud metadata)
    /// are rejected at validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_cidr: Option<String>,
    /// UDP session idle timeout (seconds), default 60. TCP backends have no
    /// idle budget — they close on EOF — so the knob is UDP-only by name and
    /// by effect. Bounded 1..=86400 at validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_idle_timeout_secs: Option<u64>,
}

impl MeshEgressRule {
    /// The allowlist entry this rule contributes (`host:port` or `ip/prefix`)
    /// — exactly what lands in the engine's `SecurityConfig.allowed_targets`.
    pub fn authorization(&self) -> &str {
        self.target_cidr
            .as_deref()
            .or(self.target_addr.as_deref())
            .unwrap_or("")
    }

    /// Whether this rule authorizes an ingress rule under `protocol` at
    /// `remote_addr`: exact address pairing, or the address IP inside the
    /// rule's CIDR (port unconstrained, mirroring the engine's CIDR branch).
    /// Only called on validated rules, where exactly one target is present
    /// and parses; a malformed CIDR simply fails to contain anything.
    pub fn offers(&self, protocol: MeshProtocol, remote_addr: &SocketAddr) -> bool {
        if self.protocol != protocol {
            return false;
        }
        if let Some(addr) = &self.target_addr {
            return addr == &remote_addr.to_string();
        }
        self.target_cidr
            .as_deref()
            .and_then(|cidr| cidr.parse::<ipnetwork::IpNetwork>().ok())
            .is_some_and(|net| net.contains(remote_addr.ip()))
    }
}

/// Rejects CIDRs that would authorize the entire address space, and CIDRs
/// that lie entirely inside the engine's hard SSRF blocklist
/// (`mesh/src/agent/ssrf_deny.rs`: link-local + cloud metadata). The first
/// is an over-grant footgun; the second authorizes nothing at all — the
/// engine denies that space per-connect — so both are dead config caught at
/// plan time. A wider CIDR that merely *overlaps* the reserved space stays
/// declarable: the engine still denies the reserved slice on every dial.
fn validate_egress_cidr(agent_id: &str, rule_name: &str, cidr: &str) -> Result<()> {
    let net: ipnetwork::IpNetwork = cidr.parse().map_err(|_| {
        Error::manifest(format!(
            "agent '{agent_id}' mesh rule {rule_name:?}: target_cidr {cidr:?} is not a \
             valid network (expected ip/prefix, e.g. \"127.0.0.0/8\")"
        ))
    })?;
    if net.prefix() == 0 {
        return Err(Error::manifest(format!(
            "agent '{agent_id}' mesh rule {rule_name:?}: target_cidr {cidr:?} authorizes the \
             entire address space — declare the narrowest range that covers the services you \
             actually serve"
        )));
    }
    let reserved = match net {
        ipnetwork::IpNetwork::V4(v4) => {
            // Subnet-of 169.254.0.0/16 (same bits ssrf_deny's is_link_local
            // matches), or a /32 on a metadata address outside that space.
            (v4.prefix() >= 16 && (u32::from(v4.ip()) & 0xffff_0000) == 0xa9fe_0000)
                || (v4.prefix() == 32
                    && (v4.ip() == std::net::Ipv4Addr::new(169, 254, 169, 254)
                        || v4.ip() == std::net::Ipv4Addr::new(100, 100, 100, 200)))
        }
        ipnetwork::IpNetwork::V6(v6) => {
            // Subnet-of fe80::/10, or the unspecified /128.
            (v6.prefix() >= 10 && (v6.ip().segments()[0] & 0xffc0) == 0xfe80)
                || (v6.prefix() == 128 && v6.ip().is_unspecified())
        }
    };
    if reserved {
        return Err(Error::manifest(format!(
            "agent '{agent_id}' mesh rule {rule_name:?}: target_cidr {cidr:?} lies entirely \
             inside the hard SSRF blocklist (link-local / cloud metadata) — the engine denies \
             that space on every dial, so the rule would authorize nothing"
        )));
    }
    Ok(())
}

/// Mesh idle-timeout bounds (seconds): one day is the ceiling — an
/// unconfigured-much-longer value would read as "forever" and defeat the
/// resource hygiene the budget exists for.
pub const MESH_IDLE_TIMEOUT_MAX_SECS: u64 = 86_400;

fn validate_mesh_idle_timeout(
    agent_id: &str,
    rule_name: &str,
    field: &str,
    value: Option<u64>,
) -> Result<()> {
    let Some(secs) = value else {
        return Ok(());
    };
    if !(1..=MESH_IDLE_TIMEOUT_MAX_SECS).contains(&secs) {
        return Err(Error::manifest(format!(
            "agent '{agent_id}' mesh rule {rule_name:?}: {field} must be between 1 and \
             {MESH_IDLE_TIMEOUT_MAX_SECS} seconds (found {secs})"
        )));
    }
    Ok(())
}

/// What an agent pack bakes in from the SHAPE of its policy lists.
///
/// The two facts a signed policy bundle cannot deliver later, which is why
/// they belong to the identity face while the rules themselves do not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentPackShape {
    /// The node runs the site-to-site engine: `node.toml` carries a
    /// `[mesh]` section and the pack dials the hub, not the control
    /// endpoint.
    pub mesh_role: bool,
    /// The workspaces whose issuer CAs the pack's trust bundle anchors —
    /// its own, plus every peer it opens streams to or receives them from
    /// (inner peer verification is mutual).
    pub trust_workspaces: Vec<String>,
}

/// Whether an agent declares any site-to-site rule.
const fn agent_has_mesh_rules(agent: &AgentConfig) -> bool {
    !agent.mesh_ingress.is_empty() || !agent.mesh_egress.is_empty()
}

/// The identity-face inputs of one pack: exactly what its renderer bakes,
/// minus anything a signed policy document delivers later.
///
/// This is the per-pack counterpart of the realm-wide identity digest:
/// editing one node's identity moves only that node's face, so `plan apply`
/// re-renders only the affected packs. Policy content (services, routes,
/// mesh rules and the roster) never appears here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackFace {
    pub kind: crate::pack::PackKind,
    pub node: String,
    pub realm: String,
    pub identity_mode: IdentityMode,
    pub leaf_ttl_secs: u64,
    pub registrar_endpoint: Option<String>,
    /// The endpoint this pack's node dials (pack metadata's
    /// `control_endpoint`): the realm control endpoint for expose faces,
    /// the hub endpoint for mesh-role agents, the hub's own endpoint for a
    /// hub pack.
    pub dial_endpoint: String,
    pub role: PackRoleFace,
}

/// The role-specific half of a [`PackFace`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackRoleFace {
    Agent {
        workspace: String,
        transport: String,
        mesh_role: bool,
        trust_workspaces: Vec<String>,
    },
    Ingress {
        workspaces: Vec<String>,
        listen: String,
        control_listen: String,
        quic_listen: Option<String>,
        edge: Option<EdgeOverrides>,
        public_tls: PublicTlsConfig,
    },
    Hub {
        listen: String,
        quic_listen: Option<String>,
        metrics_listen: Option<String>,
        endpoint: String,
        trust_workspaces: Vec<String>,
    },
}

/// The desired-state manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub realm: RealmConfig,
    #[serde(default)]
    pub public_tls: PublicTlsConfig,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub registrar: RegistrarConfig,
    #[serde(default)]
    pub ingress: BTreeMap<String, IngressConfig>,
    // A table whose presence IS the declaration: `[workspace.<name>]` is
    // the manifest's shape, so a set would change the document format.
    #[serde(default)]
    #[allow(clippy::zero_sized_map_values)]
    pub workspace: BTreeMap<String, WorkspaceConfig>,
    #[serde(default)]
    pub agent: BTreeMap<String, AgentConfig>,
    #[serde(default)]
    pub route: Vec<RouteConfig>,
    #[serde(default)]
    pub mesh: MeshConfig,
}

impl Manifest {
    /// Parses a manifest from TOML text.
    pub fn parse(text: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(text)
            .map_err(|e| Error::manifest("TOML parse failed".to_string()).with_source(e))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Loads and validates a manifest from a file.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::Io {
            path: path.display().to_string(),
            source: e,
        })?;
        Self::parse(&text)
    }

    /// Serializes the manifest back to canonical TOML (key order stable via
    /// BTreeMap; routes keep declaration order).
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self)
            .map_err(|e| Error::serialize("manifest serialization".to_string()).with_source(e))
    }

    /// Parses and bounds the configured end-entity TTL. Bounds are the
    /// mode's: registrar leaves renew unattended and stay short; offline
    /// leaves carry the whole rotation cadence.
    pub(crate) fn effective_leaf_ttl(&self) -> Result<LeafTtl> {
        use IdentityMode::{Offline, Registrar};
        // The registrar-tier range text tracks the cfg'd test-build floor
        // (see issuance::MIN_LEAF_TTL_SECONDS).
        #[cfg(not(feature = "short-leaf-ttl"))]
        const REGISTRAR_TTL_RANGE_TEXT: &str = "1h and 24h";
        #[cfg(feature = "short-leaf-ttl")]
        const REGISTRAR_TTL_RANGE_TEXT: &str = "30s and 24h";
        let (min, max, default, range_text) = match self.identity.mode {
            Registrar => (
                super::issuance::MIN_LEAF_TTL_SECONDS,
                super::issuance::MAX_LEAF_TTL_SECONDS,
                super::issuance::DEFAULT_LEAF_TTL_SECONDS,
                REGISTRAR_TTL_RANGE_TEXT,
            ),
            Offline => (
                super::issuance::OFFLINE_MIN_LEAF_TTL_SECONDS,
                super::issuance::OFFLINE_MAX_LEAF_TTL_SECONDS,
                super::issuance::OFFLINE_DEFAULT_LEAF_TTL_SECONDS,
                "7d and 365d",
            ),
        };
        let mode_name = match self.identity.mode {
            IdentityMode::Registrar => "registrar",
            IdentityMode::Offline => "offline",
        };
        let Some(text) = self.identity.leaf_ttl.as_deref() else {
            return LeafTtl::from_seconds(i64::try_from(default).map_err(|e| {
                Error::manifest("identity.leaf_ttl default is out of range").with_source(e)
            })?);
        };
        let seconds = humantime::parse_duration(text)
            .map_err(|e| {
                Error::manifest(format!("identity.leaf_ttl {text:?} is invalid")).with_source(e)
            })?
            .as_secs();
        if (min..=max).contains(&seconds) {
            LeafTtl::from_seconds(
                i64::try_from(seconds).map_err(|e| {
                    Error::manifest("identity.leaf_ttl is out of range").with_source(e)
                })?,
            )
            .map_err(|e| {
                Error::manifest("identity.leaf_ttl exceeds the supported range").with_source(e)
            })
        } else {
            Err(Error::manifest(format!(
                "identity.leaf_ttl must be between {range_text} in identity.mode = \
                 \"{mode_name}\" (found {text:?})"
            )))
        }
    }

    /// Full semantic validation. Every failure is phrased for a human:
    /// identity and routing semantics, never certificate mechanics.
    pub fn validate(&self) -> Result<()> {
        validate_name("realm", &self.realm.id)?;
        // The control endpoint is the expose agents' dial target; a
        // site-to-site-only realm dials the mesh hub instead.
        if !self.ingress.is_empty() && self.realm.control_endpoint.trim().is_empty() {
            return Err(Error::manifest(
                "realm.control_endpoint is required when the manifest declares an ingress \
                 (the address expose agents dial)"
                    .to_owned(),
            ));
        }
        let registrar_endpoint = self.registrar.endpoint.trim();
        match self.identity.mode {
            IdentityMode::Registrar => {
                if registrar_endpoint.is_empty() {
                    return Err(Error::manifest(
                        "registrar.endpoint is required in identity.mode = \"registrar\" — \
                         credentials renew automatically and must not depend on a human-run \
                         rotate command"
                            .to_owned(),
                    ));
                }
                // One shared endpoint parser validates the whole thing: scheme,
                // authority, port. Userinfo and non-ASCII (IDNA) hosts are
                // rejected outright rather than normalized.
                match interflow_util::parse_endpoint(registrar_endpoint) {
                    Ok(parsed) if parsed.scheme.as_deref() == Some("https") => {}
                    Ok(_) => {
                        return Err(Error::manifest(
                            "registrar.endpoint must use https:// — plaintext enrollment is \
                             not allowed"
                                .to_owned(),
                        ));
                    }
                    Err(e) => {
                        return Err(Error::manifest(format!(
                            "registrar.endpoint {registrar_endpoint:?} is not a valid URL"
                        ))
                        .with_source(e));
                    }
                }
            }
            IdentityMode::Offline => {
                if !registrar_endpoint.is_empty() {
                    return Err(Error::manifest(
                        "[registrar] cannot coexist with identity.mode = \"offline\" — the \
                         offline tier has no renewal service; remove the section or switch \
                         the mode"
                            .to_owned(),
                    ));
                }
            }
        }
        match self.registrar.listen.parse::<SocketAddr>() {
            Ok(addr) if !addr.ip().is_loopback() => {
                return Err(Error::manifest(format!(
                    "[registrar].listen {:?} must be a loopback address — several realms may \
                     share one host and the registrar is fronted locally",
                    self.registrar.listen
                )));
            }
            Ok(addr) if addr.port() == 0 => {
                return Err(Error::manifest(format!(
                    "[registrar].listen {:?} uses port 0 — name a concrete loopback port",
                    self.registrar.listen
                )));
            }
            Ok(_) => {}
            Err(_) => {
                return Err(Error::manifest(format!(
                    "[registrar].listen {:?} is not a valid socket address — expected \
                     <ip>:<port> (e.g. 127.0.0.1:18666)",
                    self.registrar.listen
                )));
            }
        }
        _ = self.effective_leaf_ttl()?;

        // Workspaces.
        for name in self.workspace.keys() {
            validate_name("workspace", name)?;
        }

        // Agents + services.
        if self.agent.is_empty() {
            return Err(Error::manifest(
                "at least one [[agent]] is required — a route needs a connector to reach"
                    .to_owned(),
            ));
        }
        let mut service_index: BTreeSet<String> = BTreeSet::new();
        for (agent_id, agent) in &self.agent {
            validate_name("agent", agent_id)?;
            if !self.workspace.contains_key(&agent.workspace) {
                return Err(Error::manifest(format!(
                    "agent '{agent_id}' references unknown workspace {ws:?} — declare \
                     [workspace.{ws}] first",
                    ws = agent.workspace
                )));
            }
            let has_mesh_role = !agent.mesh_ingress.is_empty() || !agent.mesh_egress.is_empty();
            if agent.services.is_empty() && !has_mesh_role {
                return Err(Error::manifest(format!(
                    "agent '{agent_id}' declares neither services nor mesh rules — add an \
                     [[agent.{agent_id}.services]] entry or a mesh rule",
                )));
            }
            if !agent.services.is_empty() && has_mesh_role {
                return Err(Error::manifest(format!(
                    "agent '{agent_id}' mixes public services and mesh rules — one pack, one \
                     role; declare a second agent node for the other role",
                )));
            }
            // `transport` pins the dial default for whichever face this
            // agent dials (one pack, one role): expose agents dial the
            // control endpoint, mesh-role agents dial the hub. A `quic`
            // default fail-fasts on two counts — the QUIC dial address
            // derives from the dialed endpoint (implicit 80/443 cannot
            // be assumed for UDP), and a mesh-role dial needs a hub that
            // actually opened its QUIC face.
            if agent.transport == Some(AgentTransport::Quic) {
                if has_mesh_role {
                    if let Some(hub_endpoint) = self.mesh_hub_endpoint() {
                        if !interflow_util::parse_endpoint(hub_endpoint)
                            .is_ok_and(|endpoint| endpoint.explicit_port.is_some())
                        {
                            return Err(Error::manifest(format!(
                                "agent '{agent_id}' transport = \"quic\" requires a hub \
                                 endpoint carrying an explicit port — the QUIC dial address \
                                 derives from mesh.hub.<name>.endpoint and implicit 80/443 \
                                 cannot be assumed for UDP (e.g. endpoint = \
                                 \"mesh.example.com:6666\")",
                            )));
                        }
                        if !self.mesh.hub.values().any(|hub| hub.quic_listen.is_some()) {
                            return Err(Error::manifest(format!(
                                "agent '{agent_id}' transport = \"quic\" but the mesh hub \
                                 declares no quic_listen — open the hub's QUIC (UDP) face \
                                 first (e.g. quic_listen = \"0.0.0.0:6666\" under \
                                 [mesh.hub.<name>])",
                            )));
                        }
                    }
                    // No hub declared: validate_mesh rejects mesh rules
                    // without one with its own dedicated error.
                } else if !interflow_util::parse_endpoint(&self.realm.control_endpoint)
                    .is_ok_and(|endpoint| endpoint.explicit_port.is_some())
                {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' transport = \"quic\" requires a control endpoint \
                         carrying an explicit port — the QUIC dial address derives from \
                         realm.control_endpoint and implicit 80/443 cannot be assumed for \
                         UDP (e.g. control_endpoint = \"tunnel.example.com:443\")",
                    )));
                }
            }
            let mut seen = BTreeSet::new();
            for service in &agent.services {
                validate_name("service", &service.id)?;
                if !seen.insert(service.id.clone()) {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' declares service {:?} twice",
                        service.id
                    )));
                }
                if service.address.trim().is_empty() {
                    return Err(Error::manifest(format!(
                        "service {}/{} has an empty address",
                        agent_id, service.id
                    )));
                }
                // Strict SocketAddr, the same shape mesh_egress target_addr
                // enforces: the address is the manifest-issued *default* the
                // agent dials, and the engine dials literal IPs (no hostname
                // resolution on that path). Failing here surfaces at
                // `plan validate` instead of at node boot.
                if service.address.parse::<std::net::SocketAddr>().is_err() {
                    return Err(Error::manifest(format!(
                        "service {}/{} has an invalid address {:?} — expected \
                         <ip>:<port> (e.g. 127.0.0.1:3000)",
                        agent_id, service.id, service.address
                    )));
                }
                service_index.insert(format!("{}/{}/{}", agent.workspace, agent_id, service.id));
            }
        }

        // Ingresses.
        if self.ingress.is_empty() && self.mesh.hub.is_empty() {
            return Err(Error::manifest(
                "at least one [ingress.<node>] or [mesh.hub.<name>] is required — public \
                 entry needs an ingress, site-to-site needs a hub"
                    .to_owned(),
            ));
        }
        for (node, ingress) in &self.ingress {
            validate_name("ingress node", node)?;
            if ingress.workspaces.is_empty() {
                return Err(Error::manifest(format!(
                    "ingress '{node}' serves no workspace — list at least one under \
                     ingress.{node}.workspaces"
                )));
            }
            let mut seen = BTreeSet::new();
            for workspace in &ingress.workspaces {
                if !seen.insert(workspace.clone()) {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' lists workspace {workspace:?} twice",
                    )));
                }
                if !self.workspace.contains_key(workspace) {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' references unknown workspace {workspace:?}",
                    )));
                }
            }
            // The QUIC face is dialed over the public internet; its UDP port
            // bypasses the front proxy, so a loopback bind could never be
            // reached. Port 0 is the derived ephemeral-port mode, which only
            // the testkit uses (clients cannot discover a kernel-assigned
            // port from a manifest).
            if let Some(raw) = &ingress.quic_listen {
                match raw.parse::<SocketAddr>() {
                    Ok(addr) if addr.ip().is_loopback() => {
                        return Err(Error::manifest(format!(
                            "ingress '{node}' quic_listen {raw:?} is loopback — the QUIC face \
                             is dialed from the public internet and its UDP port bypasses the \
                             front proxy; bind a public address (e.g. 0.0.0.0:16666)",
                        )));
                    }
                    Ok(addr) if addr.port() == 0 => {
                        return Err(Error::manifest(format!(
                            "ingress '{node}' quic_listen {raw:?} uses port 0 — the derived \
                             ephemeral-port mode is testkit-only; name a concrete public port \
                             (e.g. 0.0.0.0:16666)",
                        )));
                    }
                    Err(_) => {
                        return Err(Error::manifest(format!(
                            "ingress '{node}' quic_listen {raw:?} is not a valid socket \
                             address — expected <ip>:<port> (e.g. 0.0.0.0:16666)",
                        )));
                    }
                    Ok(_) => {}
                }
            }

            // Bind addresses are validated at plan time: a typo used to
            // survive `plan validate`/`apply` and only fail at node start.
            // Same-node duplicates (same protocol) are rejected here; nodes
            // are assumed to live on distinct hosts otherwise.
            let mut tcp_binds: BTreeSet<SocketAddr> = BTreeSet::new();
            let mut udp_binds: BTreeSet<SocketAddr> = BTreeSet::new();
            let mut bind = |raw: &str, proto: &str, tcp: bool| -> Result<()> {
                let addr: SocketAddr = raw.parse().map_err(|_| {
                    Error::manifest(format!(
                        "ingress '{node}' {proto} {raw:?} is not a valid socket address — \
                         expected <ip>:<port> (e.g. 0.0.0.0:443)"
                    ))
                })?;
                if addr.port() == 0 {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' {proto} {raw:?} uses port 0 — the ephemeral-port \
                         mode is testkit-only; name a concrete port"
                    )));
                }
                let set = if tcp { &mut tcp_binds } else { &mut udp_binds };
                if !set.insert(addr) {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' declares {raw:?} twice ({proto} and another \
                         {proto} listener)"
                    )));
                }
                Ok(())
            };
            bind(&ingress.listen, "listen", true)?;
            bind(&ingress.control_listen, "control_listen", true)?;
            if let Some(raw) = &ingress.quic_listen {
                bind(raw, "quic_listen", false)?;
            }
            if let Some(edge) = &ingress.edge
                && let Some(raw) = &edge.acme_http_listen
            {
                bind(raw, "acme_http_listen", true)?;
            }

            // The `[edge]` override section: string-valued modes and the
            // ACME HTTP-01 listener are validated here so a typo dies at
            // `plan apply`, not at node start (the resolver's fail-loud
            // parse stays as the digest-covered tripwire behind it).
            if let Some(edge) = &ingress.edge {
                if let Some(mode) = &edge.x_forwarded_for
                    && !matches!(mode.as_str(), "off" | "on" | "required")
                {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' [edge] x_forwarded_for = {mode:?} is not one \
                         of \"off\" | \"on\" | \"required\"",
                    )));
                }
                if let Some(mode) = &edge.control_proxy_protocol
                    && !matches!(mode.as_str(), "on" | "off")
                {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' [edge] control_proxy_protocol = {mode:?} is \
                         not one of \"on\" | \"off\"",
                    )));
                }
                if let Some(raw) = &edge.acme_http_listen
                    && raw.parse::<SocketAddr>().is_err()
                {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' [edge] acme_http_listen {raw:?} is not a \
                         valid socket address — expected <ip>:<port> (e.g. 0.0.0.0:80)",
                    )));
                }
            }
        }

        // Routes.
        if !self.ingress.is_empty() && self.route.is_empty() {
            return Err(Error::manifest(
                "at least one [[route]] is required when an ingress is declared — declare a \
                 public hostname → service"
                    .to_owned(),
            ));
        }
        let mut hosts = BTreeSet::new();
        for route in &self.route {
            let host = route.host.trim().to_ascii_lowercase();
            if host.is_empty() {
                return Err(Error::manifest("route host must not be empty".to_owned()));
            }
            if !hosts.insert(host) {
                return Err(Error::manifest(format!(
                    "route host {:?} is declared twice",
                    route.host
                )));
            }
            if !service_index.contains(&route.service) {
                return Err(Error::manifest(format!(
                    "route {:?} references unknown service {:?} — expected \
                     <workspace>/<agent>/<service> declared by an agent",
                    route.host, route.service
                )));
            }
        }
        // A body ceiling is rendered into the front proxy's vhost and nowhere
        // else. Under another public-TLS mode there is no vhost to carry it,
        // so a declared ceiling would apply nowhere: dead config, caught at
        // plan time like a `[registrar]` section under the offline tier.
        if self.public_tls.mode != PublicTlsMode::FrontendProxy
            && let Some(route) = self.route.iter().find(|r| r.max_body_size.is_some())
        {
            return Err(Error::manifest(format!(
                "route {:?} declares max_body_size but [public_tls] mode = {:?} renders no \
                 front proxy to carry it — remove the ceiling or switch the mode to \
                 \"frontend-proxy\"",
                route.host,
                self.public_tls.mode.as_str()
            )));
        }
        // The control endpoint's host must never double as a route host: one
        // server name can only dispatch one way (the ingress's public-port
        // SNI mux and the front proxy's stream map share this constraint).
        // Parsed through the shared authority parser so an IPv6 literal
        // arrives bracket-free and whole — a hand-rolled `split_once(':')`
        // truncated it at the first colon and gutted this very check.
        if !self.ingress.is_empty() && !self.realm.control_endpoint.trim().is_empty() {
            let trimmed = self.realm.control_endpoint.trim();
            let control_host = interflow_util::parse_endpoint(trimmed)
                .map_err(|e| {
                    Error::manifest(format!("realm.control_endpoint {trimmed:?} does not parse"))
                        .with_source(e)
                })?
                .host
                .to_ascii_lowercase();
            if hosts.contains(&control_host) {
                return Err(Error::manifest(format!(
                    "realm.control_endpoint host {control_host:?} is also a route host — the \
                     control endpoint needs its own name (e.g. tunnel.<domain>)"
                )));
            }
        }

        // Site-to-site (mesh) face.
        self.validate_mesh()?;

        // Reachability: every workspace served by an ingress has at least
        // one service-providing agent (otherwise its routes could never be
        // satisfied).
        for (node, ingress) in &self.ingress {
            for workspace in &ingress.workspaces {
                let has_agent = self
                    .agent
                    .values()
                    .any(|agent| &agent.workspace == workspace && !agent.services.is_empty());
                if !has_agent {
                    return Err(Error::manifest(format!(
                        "ingress '{node}' serves workspace {workspace:?} which has no agent \
                         providing services",
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates the site-to-site face: hub declarations plus every agent's
    /// mesh rules and their authorization pairs.
    fn validate_mesh(&self) -> Result<()> {
        if self.mesh.hub.len() > 1 {
            return Err(Error::manifest(format!(
                "mesh.hub declares {} hubs — v1 supports exactly one site-to-site hub per \
                 realm",
                self.mesh.hub.len()
            )));
        }
        for (node, hub) in &self.mesh.hub {
            validate_name("hub node", node)?;
            if hub.endpoint.trim().is_empty() {
                return Err(Error::manifest(format!(
                    "mesh.hub.{node}.endpoint is required (the address agents dial)"
                )));
            }
            if let Err(e) = interflow_util::parse_endpoint(hub.endpoint.trim()) {
                return Err(Error::manifest(format!(
                    "mesh.hub.{node}.endpoint {:?} is not a valid address: {e}",
                    hub.endpoint
                )));
            }
            if let Err(e) = hub.listen.parse::<SocketAddr>() {
                return Err(Error::manifest(format!(
                    "mesh.hub.{node}.listen {:?} is not a valid address: {e}",
                    hub.listen
                )));
            }
            // The QUIC face mirrors the ingress semantics: agents dial it
            // over the network (a loopback bind could never be reached,
            // even on a private mesh), and port 0 is the derived
            // ephemeral-port mode, which only the testkit uses. Private
            // (RFC1918) addresses are fine — mesh hubs need not be public.
            if let Some(raw) = hub.quic_listen.as_deref() {
                match raw.parse::<SocketAddr>() {
                    Ok(addr) if addr.ip().is_loopback() => {
                        return Err(Error::manifest(format!(
                            "mesh.hub.{node} quic_listen {raw:?} is loopback — the QUIC face \
                             is dialed by agents over the network and no agent on another \
                             machine could reach it; bind a reachable address (e.g. \
                             0.0.0.0:6666 — private addresses are fine)",
                        )));
                    }
                    Ok(addr) if addr.port() == 0 => {
                        return Err(Error::manifest(format!(
                            "mesh.hub.{node} quic_listen {raw:?} uses port 0 — the derived \
                             ephemeral-port mode is testkit-only; name a concrete port \
                             (e.g. 0.0.0.0:6666)",
                        )));
                    }
                    Err(_) => {
                        return Err(Error::manifest(format!(
                            "mesh.hub.{node} quic_listen {raw:?} is not a valid socket \
                             address — expected <ip>:<port> (e.g. 0.0.0.0:6666)",
                        )));
                    }
                    Ok(_) => {}
                }
            }
            // The Prometheus face inverts the QUIC face's reachability
            // rule: the scraper is the operator (loopback is the expected
            // form), but port 0 is still meaningless in a persisted
            // config — the exporter would land on a different
            // kernel-assigned port every boot and no scrape target could
            // name it.
            if let Some(raw) = hub.metrics_listen.as_deref() {
                match raw.parse::<SocketAddr>() {
                    Ok(addr) if addr.port() == 0 => {
                        return Err(Error::manifest(format!(
                            "mesh.hub.{node} metrics_listen {raw:?} uses port 0 — the \
                             exporter's port must be concrete for a scrape target to name \
                             it (e.g. 127.0.0.1:9100)",
                        )));
                    }
                    Err(_) => {
                        return Err(Error::manifest(format!(
                            "mesh.hub.{node} metrics_listen {raw:?} is not a valid socket \
                             address — expected <ip>:<port> (e.g. 127.0.0.1:9100)",
                        )));
                    }
                    Ok(_) => {}
                }
            }
        }
        if self.mesh.hub.is_empty() {
            // No hub: mesh rules would have nowhere to relay through.
            for (agent_id, agent) in &self.agent {
                if !agent.mesh_ingress.is_empty() || !agent.mesh_egress.is_empty() {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' declares mesh rules but the manifest declares no \
                         [mesh.hub.<name>] — site-to-site needs a hub to relay through",
                    )));
                }
            }
        } else {
            let any_mesh_agent = self
                .agent
                .values()
                .any(|agent| !agent.mesh_ingress.is_empty() || !agent.mesh_egress.is_empty());
            if !any_mesh_agent {
                return Err(Error::manifest(
                    "the mesh hub serves no agent — declare mesh rules on at least one \
                     [[agent]]"
                        .to_owned(),
                ));
            }
        }
        // Egress targets first, across every agent: a malformed target must
        // surface as its own error, not as a downstream pairing miss.
        for (agent_id, agent) in &self.agent {
            let mut egress_names = BTreeSet::new();
            for rule in &agent.mesh_egress {
                validate_name("mesh rule", &rule.name)?;
                validate_mesh_idle_timeout(
                    agent_id,
                    &rule.name,
                    "udp_idle_timeout_secs",
                    rule.udp_idle_timeout_secs,
                )?;
                if !egress_names.insert(rule.name.clone()) {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' declares mesh rule {:?} twice",
                        rule.name
                    )));
                }
                match (&rule.target_addr, &rule.target_cidr) {
                    (Some(addr), None) => {
                        if addr.parse::<SocketAddr>().is_err() {
                            return Err(Error::manifest(format!(
                                "agent '{agent_id}' mesh rule {:?}: target_addr {addr:?} is \
                                 not a valid address",
                                rule.name
                            )));
                        }
                    }
                    (None, Some(cidr)) => {
                        validate_egress_cidr(agent_id, &rule.name, cidr)?;
                    }
                    (Some(_), Some(_)) => {
                        return Err(Error::manifest(format!(
                            "agent '{agent_id}' mesh rule {:?}: declare exactly one of \
                             target_addr or target_cidr — a rule is either one concrete \
                             service or one authorized range",
                            rule.name
                        )));
                    }
                    (None, None) => {
                        return Err(Error::manifest(format!(
                            "agent '{agent_id}' mesh rule {:?}: requires target_addr \
                             (one service) or target_cidr (an authorized range)",
                            rule.name
                        )));
                    }
                }
            }
        }
        for (agent_id, agent) in &self.agent {
            let mut ingress_names = BTreeSet::new();
            for rule in &agent.mesh_ingress {
                validate_name("mesh rule", &rule.name)?;
                validate_mesh_idle_timeout(
                    agent_id,
                    &rule.name,
                    "idle_timeout_secs",
                    rule.idle_timeout_secs,
                )?;
                if !ingress_names.insert(rule.name.clone()) {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' declares mesh rule {:?} twice",
                        rule.name
                    )));
                }
                let listen: SocketAddr = rule.listen.parse().map_err(|e| {
                    Error::manifest(format!(
                        "agent '{agent_id}' mesh rule {:?}: listen {:?} is not a valid \
                         address: {e}",
                        rule.name, rule.listen
                    ))
                })?;
                if !listen.ip().is_loopback() {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' mesh rule {:?} listens on {listen} — mesh \
                         listeners are loopback-only (expose the LAN another way)",
                        rule.name
                    )));
                }
                let remote: SocketAddr = rule.remote_addr.parse().map_err(|e| {
                    Error::manifest(format!(
                        "agent '{agent_id}' mesh rule {:?}: remote_addr {:?} is not a valid \
                         address: {e}",
                        rule.name, rule.remote_addr
                    ))
                })?;
                let Some(target) = self.agent.get(&rule.target_agent) else {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' mesh rule {:?} references unknown agent {:?}",
                        rule.name, rule.target_agent
                    )));
                };
                let offered = target
                    .mesh_egress
                    .iter()
                    .any(|egress| egress.offers(rule.protocol, &remote));
                if !offered {
                    return Err(Error::manifest(format!(
                        "agent '{agent_id}' mesh rule {:?} targets agent {:?} at {}, but that \
                         agent does not offer it — declare a matching [[agent.{}.mesh_egress]] \
                         entry (a target_addr equal to the remote address, or a target_cidr \
                         containing it)",
                        rule.name, rule.target_agent, rule.remote_addr, rule.target_agent
                    )));
                }
            }
        }
        Ok(())
    }

    /// Every bind address the declaration names, tagged `true` = TCP,
    /// `false` = UDP. `realm add` compares two deployments' sets; the
    /// per-node duplicate check lives in [`Manifest::validate`].
    #[must_use]
    pub fn listener_addresses(&self) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        for ingress in self.ingress.values() {
            out.push((true, ingress.listen.clone()));
            out.push((true, ingress.control_listen.clone()));
            if let Some(quic) = &ingress.quic_listen {
                out.push((false, quic.clone()));
            }
            if let Some(edge) = &ingress.edge
                && let Some(acme) = &edge.acme_http_listen
            {
                out.push((true, acme.clone()));
            }
        }
        for hub in self.mesh.hub.values() {
            out.push((true, hub.listen.clone()));
            if let Some(quic) = &hub.quic_listen {
                out.push((false, quic.clone()));
            }
            if let Some(metrics) = &hub.metrics_listen {
                out.push((true, metrics.clone()));
            }
        }
        if !self.registrar.endpoint.is_empty() {
            out.push((true, self.registrar.listen.clone()));
        }
        out
    }

    /// All service identities declared by agents
    /// (`workspace/agent/service` → address).
    pub fn service_index(&self) -> BTreeMap<String, String> {
        let mut index = BTreeMap::new();
        for (agent_id, agent) in &self.agent {
            for service in &agent.services {
                index.insert(
                    format!("{}/{}/{}", agent.workspace, agent_id, service.id),
                    service.address.clone(),
                );
            }
        }
        index
    }

    /// What one declared agent's pack bakes in — `None` when the manifest
    /// does not declare the agent.
    ///
    /// The single source the pack renderer, the identity-face digest and
    /// the apply gate's pack-tree probes all read: the three cannot
    /// disagree about what a pack carries.
    pub fn agent_pack_shape(&self, agent_id: &str) -> Option<AgentPackShape> {
        let agent = self.agent.get(agent_id)?;
        if !agent_has_mesh_rules(agent) {
            return Some(AgentPackShape {
                mesh_role: false,
                trust_workspaces: vec![agent.workspace.clone()],
            });
        }
        Some(AgentPackShape {
            mesh_role: true,
            trust_workspaces: self.mesh_trust_workspaces(agent_id),
        })
    }

    /// Whether an agent participates in the site-to-site face.
    pub fn agent_has_mesh_role(&self, agent_id: &str) -> bool {
        self.agent.get(agent_id).is_some_and(agent_has_mesh_rules)
    }

    /// What one pack's render bakes that a signed policy cannot deliver
    /// later — the per-pack identity face. `None` when the manifest does
    /// not declare that `(kind, node)`.
    pub fn pack_face(&self, kind: crate::pack::PackKind, node: &str) -> Option<PackFace> {
        let leaf_ttl_secs = self.effective_leaf_ttl().ok()?.whole_seconds();
        let registrar_endpoint = if self.registrar.endpoint.is_empty() {
            None
        } else {
            Some(self.registrar.endpoint.clone())
        };
        let base = |dial_endpoint: String, role: PackRoleFace| PackFace {
            kind,
            node: node.to_owned(),
            realm: self.realm.id.clone(),
            identity_mode: self.identity.mode,
            leaf_ttl_secs,
            registrar_endpoint: registrar_endpoint.clone(),
            dial_endpoint,
            role,
        };
        match kind {
            crate::pack::PackKind::Agent => {
                let agent = self.agent.get(node)?;
                let shape = self.agent_pack_shape(node)?;
                let dial_endpoint = if shape.mesh_role {
                    self.mesh_hub_endpoint()?.to_owned()
                } else {
                    self.realm.control_endpoint.clone()
                };
                Some(base(
                    dial_endpoint,
                    PackRoleFace::Agent {
                        workspace: agent.workspace.clone(),
                        transport: agent.transport.map_or_else(
                            || "h2".to_owned(),
                            |transport| transport.as_str().to_owned(),
                        ),
                        mesh_role: shape.mesh_role,
                        trust_workspaces: shape.trust_workspaces,
                    },
                ))
            }
            crate::pack::PackKind::Ingress => {
                let ingress = self.ingress.get(node)?;
                Some(base(
                    self.realm.control_endpoint.clone(),
                    PackRoleFace::Ingress {
                        workspaces: ingress.workspaces.clone(),
                        listen: ingress.listen.clone(),
                        control_listen: ingress.control_listen.clone(),
                        quic_listen: ingress.quic_listen.clone(),
                        edge: ingress.edge.clone(),
                        public_tls: self.public_tls.clone(),
                    },
                ))
            }
            crate::pack::PackKind::Hub => {
                let hub = self.mesh.hub.get(node)?;
                Some(base(
                    hub.endpoint.clone(),
                    PackRoleFace::Hub {
                        listen: hub.listen.clone(),
                        quic_listen: hub.quic_listen.clone(),
                        metrics_listen: hub.metrics_listen.clone(),
                        endpoint: hub.endpoint.clone(),
                        trust_workspaces: self.mesh_served_workspaces(),
                    },
                ))
            }
        }
    }

    /// The single declared hub's dial endpoint (v1 manifests allow exactly
    /// one hub; `None` when the mesh face is absent).
    pub(crate) fn mesh_hub_endpoint(&self) -> Option<&str> {
        self.mesh
            .hub
            .values()
            .next()
            .map(|hub| hub.endpoint.as_str())
    }

    /// Workspaces whose issuer CAs a mesh-role agent must trust: its own,
    /// plus the workspaces of every peer it opens streams to or receives
    /// streams from (inner peer verification is mutual).
    pub fn mesh_trust_workspaces(&self, agent_id: &str) -> Vec<String> {
        let mut workspaces = Vec::new();
        if let Some(agent) = self.agent.get(agent_id) {
            workspaces.push(agent.workspace.clone());
            for rule in &agent.mesh_ingress {
                if let Some(target) = self.agent.get(&rule.target_agent) {
                    workspaces.push(target.workspace.clone());
                }
            }
            for (peer_id, peer) in &self.agent {
                if peer_id == agent_id {
                    continue;
                }
                if peer
                    .mesh_ingress
                    .iter()
                    .any(|rule| rule.target_agent == agent_id)
                {
                    workspaces.push(peer.workspace.clone());
                }
            }
        }
        workspaces.sort();
        workspaces.dedup();
        workspaces
    }

    /// Workspaces whose issuer CAs the mesh hub must trust: every workspace
    /// with at least one mesh-role agent (the hub's tenant trust table).
    pub fn mesh_served_workspaces(&self) -> Vec<String> {
        let mut workspaces: Vec<String> = self
            .agent
            .values()
            .filter(|agent| !agent.mesh_ingress.is_empty() || !agent.mesh_egress.is_empty())
            .map(|agent| agent.workspace.clone())
            .collect();
        workspaces.sort();
        workspaces.dedup();
        workspaces
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const VALID: &str = r#"
[realm]
id = "promptcn"
control_endpoint = "example.com"

[public_tls]
mode = "acme"

[identity]
leaf_ttl = "24h"

[registrar]
endpoint = "https://registrar.example.com"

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

    #[test]
    fn valid_manifest_parses() {
        let m = Manifest::parse(VALID).unwrap();
        assert_eq!(m.realm.id, "promptcn");
        assert_eq!(m.public_tls.mode, PublicTlsMode::Acme);
        assert_eq!(m.route.len(), 1);
        assert_eq!(
            m.service_index().get("main/desktop/asr"),
            Some(&"127.0.0.1:8080".to_owned())
        );
    }

    #[test]
    fn service_address_must_be_a_socket_addr() {
        // Hostnames are not dialable on the engine path (no resolution
        // there); the default must be a literal <ip>:<port>.
        let err = Manifest::parse(&VALID.replace("127.0.0.1:8080", "localhost:8080")).unwrap_err();
        assert!(err.to_string().contains("invalid address"), "{err}");
        let err = Manifest::parse(&VALID.replace("127.0.0.1:8080", "127.0.0.1")).unwrap_err();
        assert!(err.to_string().contains("invalid address"), "{err}");
    }

    /// Listener addresses die at plan time: a typo'd `listen`, a same-node
    /// TCP duplicate, and a non-loopback registrar port all fail here
    /// instead of at node boot.
    #[test]
    fn listener_addresses_are_validated_at_plan_time() {
        let bad = VALID.replace(
            "[ingress.edge]\nworkspaces = [\"main\"]",
            "[ingress.edge]\nworkspaces = [\"main\"]\nlisten = \"not-an-address\"",
        );
        let err = Manifest::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("not a valid socket address"), "{err}");

        let duplicate = VALID.replace(
            "[ingress.edge]\nworkspaces = [\"main\"]",
            "[ingress.edge]\nworkspaces = [\"main\"]\ncontrol_listen = \"0.0.0.0:443\"",
        );
        let err = Manifest::parse(&duplicate).unwrap_err().to_string();
        assert!(err.contains("declares"), "{err}");

        let non_loopback = VALID.replace(
            "[registrar]\nendpoint = \"https://registrar.example.com\"",
            "[registrar]\nendpoint = \"https://registrar.example.com\"\nlisten = \
             \"0.0.0.0:18666\"",
        );
        let err = Manifest::parse(&non_loopback).unwrap_err().to_string();
        assert!(err.contains("loopback"), "{err}");
    }

    #[test]
    fn empty_service_address_is_rejected() {
        let err = Manifest::parse(&VALID.replace("127.0.0.1:8080", "")).unwrap_err();
        assert!(err.to_string().contains("empty address"), "{err}");
    }

    #[test]
    fn leaf_ttl_is_bounded_to_one_day() {
        assert!(Manifest::parse(&VALID.replace("\"24h\"", "\"1h\"")).is_ok());
        // "1s" sits below the floor in both build flavors (the 1h production
        // floor and the 30s short-leaf-ttl test floor).
        assert!(Manifest::parse(&VALID.replace("\"24h\"", "\"1s\"")).is_err());
        assert!(Manifest::parse(&VALID.replace("\"24h\"", "\"25h\"")).is_err());
    }

    #[test]
    fn rejects_machine_format_version_field() {
        let err = Manifest::parse(
            "format_version = 1\n[realm]\nid=\"r\"\ncontrol_endpoint=\"x\"\n[ingress.e]\nworkspaces=[\"w\"]",
        )
        .unwrap_err();
        assert!(
            interflow_util::format_chain(&err).contains("format_version"),
            "unknown-field rejection must name the machine-format field: {}",
            interflow_util::format_chain(&err)
        );
    }

    #[test]
    fn rejects_unknown_service_reference() {
        let text = VALID.replace("main/desktop/asr", "main/desktop/missing");
        let err = Manifest::parse(&text).unwrap_err();
        assert!(err.to_string().contains("unknown service"));
    }

    #[test]
    fn rejects_route_to_unauthorized_workspace() {
        // Add a second workspace + agent, a route into it, but the ingress
        // does not list that workspace.
        let mut text = VALID.to_owned();
        text.push_str("\n[workspace.other]\n[agent.other-desktop]\nworkspace = \"other\"\n");
        text.push_str(
            "[[agent.other-desktop.services]]\nid = \"svc\"\naddress = \"127.0.0.1:9\"\n",
        );
        text.push_str(
            "[[route]]\nhost = \"svc.example.com\"\nservice = \"other/other-desktop/svc\"\n",
        );
        // This is structurally valid today: authorization of workspace entry
        // is enforced at the ingress principal layer (workspace-scoped
        // credentials), so the manifest itself accepts it.
        assert!(Manifest::parse(&text).is_ok());
    }

    #[test]
    fn rejects_duplicate_hosts_and_empty_agents() {
        let dup = format!(
            "{VALID}[[route]]\nhost = \"asr.example.com\"\nservice = \"main/desktop/asr\"\n"
        );
        assert!(
            Manifest::parse(&dup)
                .unwrap_err()
                .to_string()
                .contains("twice")
        );
    }

    /// `[[route]] max_body_size` is a typed ceiling: the document spelling
    /// parses where the manifest is read, and the type itself refuses what
    /// would render badly (non-sizes, nginx's `0`, a bare integer). What is
    /// left for `validate()` is the one rule the type cannot see — a ceiling
    /// needs a front proxy to carry it.
    #[test]
    fn route_max_body_size_is_typed_at_the_boundary() {
        let declared = format!("{VALID}max_body_size = \"25M\"\n");
        let err = Manifest::parse(&declared).unwrap_err();
        assert!(
            err.to_string().contains("renders no front proxy"),
            "the fixture is an ACME deployment: {err}"
        );

        // Behind a front proxy the same declaration is fine, as a value.
        let fronted = declared.replace("mode = \"acme\"", "mode = \"frontend-proxy\"");
        let m = Manifest::parse(&fronted).unwrap();
        assert_eq!(
            m.route[0].max_body_size.map(BodySizeLimit::as_bytes),
            Some(25 * 1024 * 1024)
        );
        assert!(
            m.to_toml().unwrap().contains("max_body_size = \"25m\""),
            "serialization speaks the value's canonical spelling"
        );

        // Undeclared stays undeclared: no default is baked into the document.
        let undeclared = Manifest::parse(VALID).unwrap();
        assert_eq!(undeclared.route[0].max_body_size, None);
        assert!(!undeclared.to_toml().unwrap().contains("max_body_size"));

        for (spelling, refusal) in [
            ("\"1.5m\"", "invalid size"),
            ("\"0\"", "removes the request-body ceiling"),
            ("\"99999999999999999999m\"", "larger than nginx accepts"),
            ("100", "expected a string"),
        ] {
            let text = format!(r"{VALID}max_body_size = {spelling}");
            let err = Manifest::parse(&text).unwrap_err();
            assert!(
                interflow_util::format_chain(&err).contains(refusal),
                "{spelling} must be refused as {refusal:?}: {}",
                interflow_util::format_chain(&err)
            );
        }
    }

    /// The QUIC face is dialed from the public internet over UDP that
    /// bypasses the front proxy: loopback could never be reached, and the
    /// `:0` derived-ephemeral mode is testkit-only (clients cannot discover
    /// a kernel-assigned port from a manifest). Anything else public —
    /// including RFC1918 under cloud NAT and the `0.0.0.0` wildcard — is a
    /// legitimate bind.
    #[test]
    fn ingress_quic_listen_must_be_public_concrete() {
        let with = |quic: &str| {
            VALID.replace(
                "[ingress.edge]",
                &format!("[ingress.edge]\nquic_listen = \"{quic}\""),
            )
        };
        assert!(
            Manifest::parse(&with("0.0.0.0:16666")).is_ok(),
            "a public wildcard bind is the canonical form"
        );
        assert!(
            Manifest::parse(&with("192.0.2.10:16666")).is_ok(),
            "a concrete public address (incl. RFC1918 under cloud NAT) is fine"
        );
        for rejected in ["127.0.0.1:16666", "[::1]:16666"] {
            let err = Manifest::parse(&with(rejected)).unwrap_err().to_string();
            assert!(err.contains("loopback"), "{rejected}: {err}");
        }
        let err = Manifest::parse(&with("0.0.0.0:0")).unwrap_err().to_string();
        assert!(err.contains("port 0"), "{err}");
        let err = Manifest::parse(&with("localhost:16666"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid socket address"), "{err}");
        // Absent = QUIC off; every fixture without the field stays valid.
        assert!(Manifest::parse(VALID).is_ok());
    }

    /// The hub's QUIC face mirrors the ingress semantics: loopback could
    /// never be reached by an agent on another machine, and `:0` is the
    /// testkit-only derived-ephemeral mode. Private (RFC1918) addresses
    /// are legitimate — mesh hubs need not be public.
    #[test]
    fn mesh_hub_quic_listen_must_be_reachable_concrete() {
        let with = |quic: &str| {
            MESH_VALID.replace(
                "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"",
                &format!("[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"\nquic_listen = \"{quic}\""),
            )
        };
        assert!(
            Manifest::parse(&with("0.0.0.0:6666")).is_ok(),
            "a wildcard bind is the canonical form"
        );
        assert!(
            Manifest::parse(&with("192.168.1.10:6666")).is_ok(),
            "a private address is fine — mesh hubs need not be public"
        );
        for rejected in ["127.0.0.1:6666", "[::1]:6666"] {
            let err = Manifest::parse(&with(rejected)).unwrap_err().to_string();
            assert!(err.contains("loopback"), "{rejected}: {err}");
        }
        let err = Manifest::parse(&with("0.0.0.0:0")).unwrap_err().to_string();
        assert!(err.contains("port 0"), "{err}");
        let err = Manifest::parse(&with("localhost:6666"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid socket address"), "{err}");
        // Absent = QUIC off; every fixture without the field stays valid.
        assert!(Manifest::parse(MESH_VALID).is_ok());
    }

    /// The hub's Prometheus face inverts the QUIC reachability rule: the
    /// scraper is the operator, so loopback is the EXPECTED form — only
    /// port 0 (a scrape target could never name a kernel-assigned port
    /// that changes every boot) and unparseable values are rejected.
    /// Absent = exporter off (the small-fleet default).
    #[test]
    fn mesh_hub_metrics_listen_is_operator_scrape_shaped() {
        let with = |metrics: &str| {
            MESH_VALID.replace(
                "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"",
                &format!(
                    "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"\nmetrics_listen = \"{metrics}\""
                ),
            )
        };
        assert!(
            Manifest::parse(&with("127.0.0.1:9100")).is_ok(),
            "loopback is the expected form — the scraper is the operator"
        );
        assert!(
            Manifest::parse(&with("192.168.1.10:9100")).is_ok(),
            "a private address is fine for a fleet-scraped hub"
        );
        let err = Manifest::parse(&with("127.0.0.1:0"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("port 0"), "{err}");
        let err = Manifest::parse(&with("localhost:9100"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid socket address"), "{err}");
        // Absent = exporter off; every fixture without the field stays valid.
        assert!(Manifest::parse(MESH_VALID).is_ok());
    }

    /// `transport` pins the dial default for the agent's dialed face (one
    /// pack, one role): expose agents dial the control endpoint, mesh-role
    /// agents dial the hub. A `quic` default needs an explicit port on the
    /// dialed endpoint (the QUIC dial address derives from it), and a mesh
    /// dial needs a hub that opened its QUIC face.
    #[test]
    fn agent_transport_quic_needs_a_derivable_dial_addr() {
        // Expose face — explicit port: both h2 and quic defaults parse.
        let explicit = VALID.replace(
            "control_endpoint = \"example.com\"",
            "control_endpoint = \"example.com:443\"",
        );
        assert!(Manifest::parse(&explicit).is_ok());
        let quic = explicit.replace(
            "[agent.desktop]\nworkspace = \"main\"",
            "[agent.desktop]\nworkspace = \"main\"\ntransport = \"quic\"",
        );
        assert!(
            Manifest::parse(&quic).is_ok(),
            "quic + explicit port is the enabled form"
        );

        // Expose face — implicit-port control endpoint (the VALID fixture's
        // "example.com"): the headless pack path derives the QUIC dial
        // address from the control endpoint and declines implicit 80/443
        // for UDP.
        let implicit_quic = VALID.replace(
            "[agent.desktop]\nworkspace = \"main\"",
            "[agent.desktop]\nworkspace = \"main\"\ntransport = \"quic\"",
        );
        let err = Manifest::parse(&implicit_quic).unwrap_err().to_string();
        assert!(
            err.contains("explicit port"),
            "implicit-port endpoint cannot carry a quic default: {err}"
        );

        // Mesh face — MESH_VALID's hub endpoint carries an explicit port;
        // a quic default is accepted once the hub opens its QUIC face.
        let mesh_quic = MESH_VALID
            .replace(
                "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"",
                "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"\nquic_listen = \"0.0.0.0:6666\"",
            )
            .replace(
                "[agent.lan-a]\nworkspace = \"main\"",
                "[agent.lan-a]\nworkspace = \"main\"\ntransport = \"quic\"",
            );
        assert!(
            Manifest::parse(&mesh_quic).is_ok(),
            "mesh agent quic + explicit-port endpoint + hub quic_listen is the enabled form"
        );

        // Mesh face without the hub's QUIC face: runtime would only surface
        // this as connect timeouts — fail fast at validate.
        let no_face = mesh_quic.replace("\nquic_listen = \"0.0.0.0:6666\"", "");
        let err = Manifest::parse(&no_face).unwrap_err().to_string();
        assert!(
            err.contains("declares no quic_listen"),
            "a mesh quic dial needs the hub QUIC face: {err}"
        );

        // Mesh face with an implicit-port hub endpoint: same derivation
        // contract as the expose face.
        let implicit_mesh = mesh_quic.replace(
            "endpoint = \"hub.example.com:6666\"",
            "endpoint = \"hub.example.com\"",
        );
        let err = Manifest::parse(&implicit_mesh).unwrap_err().to_string();
        assert!(
            err.contains("explicit port"),
            "implicit-port hub endpoint cannot carry a quic default: {err}"
        );
    }

    /// A site-to-site-only realm: no ingress, no route, no control endpoint —
    /// agents dial the mesh hub instead.
    const MESH_VALID: &str = r#"
[realm]
id = "promptcn"

[registrar]
endpoint = "https://registrar.example.com"

[mesh.hub.central]
listen = "0.0.0.0:6666"
endpoint = "hub.example.com:6666"

[workspace.main]

[agent.lan-a]
workspace = "main"

[[agent.lan-a.mesh_ingress]]
name = "to-lan-b"
listen = "127.0.0.1:3001"
target_agent = "lan-b"
remote_addr = "127.0.0.1:3000"

[agent.lan-b]
workspace = "main"

[[agent.lan-b.mesh_egress]]
name = "web"
target_addr = "127.0.0.1:3000"
"#;

    #[test]
    fn mesh_only_manifest_parses_without_control_endpoint() {
        let m = Manifest::parse(MESH_VALID).unwrap();
        assert_eq!(m.mesh.hub.len(), 1);
        assert_eq!(m.realm.control_endpoint, "");
        assert_eq!(
            m.agent["lan-a"].mesh_ingress[0].target_agent,
            "lan-b".to_owned()
        );
        // Canonical round trip keeps the mesh face.
        let text = m.to_toml().unwrap();
        assert_eq!(Manifest::parse(&text).unwrap(), m);
    }

    #[test]
    fn mesh_rule_requires_matching_egress_pair() {
        let text = MESH_VALID.replace(
            "remote_addr = \"127.0.0.1:3000\"",
            "remote_addr = \"127.0.0.1:9999\"",
        );
        let err = Manifest::parse(&text).unwrap_err();
        assert!(
            err.to_string().contains("does not offer it"),
            "pairing error must be human-readable: {err}"
        );
    }

    /// Range egress: one `target_cidr` rule pairs with every ingress whose
    /// `remote_addr` IP falls inside the network — port unconstrained, the
    /// loopback recipe for "serve every local service without re-signing".
    #[test]
    fn mesh_egress_range_authorizes_any_port_inside_it() {
        let text = MESH_VALID
            .replace(
                "remote_addr = \"127.0.0.1:3000\"",
                "remote_addr = \"127.0.0.1:8055\"",
            )
            .replace(
                "target_addr = \"127.0.0.1:3000\"",
                "target_cidr = \"127.0.0.0/8\"",
            );
        let m = Manifest::parse(&text).unwrap();
        let rule = &m.agent["lan-b"].mesh_egress[0];
        assert_eq!(rule.authorization(), "127.0.0.0/8");
        // Canonical round trip keeps the range face.
        let rendered = m.to_toml().unwrap();
        assert_eq!(Manifest::parse(&rendered).unwrap(), m);
    }

    #[test]
    fn mesh_egress_range_does_not_authorize_outside_addresses() {
        let text = MESH_VALID
            .replace(
                "remote_addr = \"127.0.0.1:3000\"",
                "remote_addr = \"192.168.1.5:80\"",
            )
            .replace(
                "target_addr = \"127.0.0.1:3000\"",
                "target_cidr = \"127.0.0.0/8\"",
            );
        let err = Manifest::parse(&text).unwrap_err();
        assert!(
            err.to_string().contains("does not offer it"),
            "an address outside the range must not pair: {err}"
        );
    }

    #[test]
    fn mesh_egress_rejects_catch_all_cidrs() {
        for cidr in ["0.0.0.0/0", "::/0"] {
            let text = MESH_VALID.replace(
                "target_addr = \"127.0.0.1:3000\"",
                format!("target_cidr = \"{cidr}\"").as_str(),
            );
            let err = Manifest::parse(&text).unwrap_err();
            assert!(
                err.to_string().contains("entire address space"),
                "{cidr} must be rejected as an over-grant: {err}"
            );
        }
    }

    #[test]
    fn mesh_egress_rejects_cidrs_inside_the_ssrf_blocklist() {
        for cidr in ["169.254.0.0/16", "169.254.169.254/32", "fe80::/10", "::"] {
            let text = MESH_VALID.replace(
                "target_addr = \"127.0.0.1:3000\"",
                format!("target_cidr = \"{cidr}\"").as_str(),
            );
            let err = Manifest::parse(&text).unwrap_err();
            assert!(
                err.to_string().contains("SSRF blocklist"),
                "{cidr} authorizes nothing the engine would dial: {err}"
            );
        }
    }

    #[test]
    fn mesh_egress_requires_exactly_one_target() {
        let both = MESH_VALID.replace(
            "target_addr = \"127.0.0.1:3000\"",
            "target_addr = \"127.0.0.1:3000\"\ntarget_cidr = \"127.0.0.0/8\"",
        );
        let err = Manifest::parse(&both).unwrap_err();
        assert!(
            err.to_string()
                .contains("exactly one of target_addr or target_cidr"),
            "{err}"
        );
        let neither = MESH_VALID.replace("\ntarget_addr = \"127.0.0.1:3000\"", "");
        let err = Manifest::parse(&neither).unwrap_err();
        assert!(err.to_string().contains("requires target_addr"), "{err}");
    }

    #[test]
    fn mesh_egress_rejects_malformed_cidr() {
        let text = MESH_VALID.replace(
            "target_addr = \"127.0.0.1:3000\"",
            "target_cidr = \"127.0.0.1/99\"",
        );
        let err = Manifest::parse(&text).unwrap_err();
        assert!(err.to_string().contains("not a valid network"), "{err}");
    }

    #[test]
    fn mesh_listener_is_loopback_only() {
        let text = MESH_VALID.replace("127.0.0.1:3001", "0.0.0.0:3001");
        let err = Manifest::parse(&text).unwrap_err();
        assert!(err.to_string().contains("loopback-only"));
    }

    #[test]
    fn mesh_idle_timeouts_parse_and_round_trip() {
        let text = MESH_VALID
            .replace(
                "remote_addr = \"127.0.0.1:3000\"",
                "remote_addr = \"127.0.0.1:3000\"\nidle_timeout_secs = 1800",
            )
            .replace(
                "target_addr = \"127.0.0.1:3000\"",
                "target_addr = \"127.0.0.1:3000\"\nudp_idle_timeout_secs = 120",
            );
        let m = Manifest::parse(&text).unwrap();
        assert_eq!(
            m.agent["lan-a"].mesh_ingress[0].idle_timeout_secs,
            Some(1800)
        );
        assert_eq!(
            m.agent["lan-b"].mesh_egress[0].udp_idle_timeout_secs,
            Some(120)
        );
        // Canonical round trip keeps the values (and omits them when absent).
        let text = m.to_toml().unwrap();
        assert_eq!(Manifest::parse(&text).unwrap(), m);
        let bare = Manifest::parse(MESH_VALID).unwrap();
        assert_eq!(bare.agent["lan-a"].mesh_ingress[0].idle_timeout_secs, None);
        assert_eq!(
            bare.agent["lan-b"].mesh_egress[0].udp_idle_timeout_secs,
            None
        );
        assert!(!text.contains("idle_timeout_secs = \n"));
    }

    #[test]
    fn mesh_idle_timeouts_are_bounded() {
        for (field, value) in [
            ("idle_timeout_secs", "0"),
            ("idle_timeout_secs", "86401"),
            ("udp_idle_timeout_secs", "0"),
            ("udp_idle_timeout_secs", "999999999"),
        ] {
            let text = match field {
                "idle_timeout_secs" => MESH_VALID.replace(
                    "target_agent = \"lan-b\"",
                    &format!("target_agent = \"lan-b\"\n{field} = {value}"),
                ),
                _ => MESH_VALID.replace(
                    "name = \"web\"",
                    &format!("name = \"web\"\n{field} = {value}"),
                ),
            };
            let err = Manifest::parse(&text)
                .expect_err("expected the out-of-bounds mesh idle timeout to be rejected");
            let msg = err.to_string();
            assert!(msg.contains(field), "{field} must be named: {msg}");
            assert!(
                msg.contains("between 1 and"),
                "bounds must be stated: {msg}"
            );
        }
        // The ceiling itself is legal.
        let text = MESH_VALID.replace(
            "target_agent = \"lan-b\"",
            "target_agent = \"lan-b\"\nidle_timeout_secs = 86400",
        );
        assert!(Manifest::parse(&text).is_ok());
    }

    #[test]
    fn mesh_rules_need_a_hub_and_hubs_need_an_agent() {
        // Mesh rules with neither hub nor ingress: the entry-point check
        // fires first, phrased for the user.
        let no_hub = MESH_VALID.replace(
            "[mesh.hub.central]\nlisten = \"0.0.0.0:6666\"\nendpoint = \"hub.example.com:6666\"\n\n",
            "",
        );
        let err = Manifest::parse(&no_hub).unwrap_err();
        assert!(
            err.to_string()
                .contains("at least one [ingress.<node>] or [mesh.hub.<name>]"),
            "{err}"
        );

        // Mesh rules alongside a complete expose face but no hub: the hub is
        // the missing relay.
        let expose_no_hub = r#"
[realm]
id = "promptcn"
control_endpoint = "example.com"
[registrar]
endpoint = "https://registrar.example.com"
[workspace.main]
[agent.desktop]
workspace = "main"
[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:8080"
[ingress.edge]
workspaces = ["main"]
[[route]]
host = "asr.example.com"
service = "main/desktop/asr"
[agent.peer]
workspace = "main"
[[agent.peer.mesh_egress]]
name = "leak"
target_addr = "127.0.0.1:9"
"#;
        let err = Manifest::parse(expose_no_hub).unwrap_err();
        assert!(
            err.to_string()
                .contains("declares mesh rules but the manifest declares no [mesh.hub"),
            "{err}"
        );

        // A hub whose agents all declare services instead of mesh rules has
        // an empty trust table — rejected.
        let served_by_services = r#"
[realm]
id = "promptcn"
[registrar]
endpoint = "https://registrar.example.com"
[mesh.hub.central]
endpoint = "hub.example.com:6666"
[workspace.main]
[agent.lan-a]
workspace = "main"
[[agent.lan-a.services]]
id = "svc"
address = "127.0.0.1:9"
"#;
        let err = Manifest::parse(served_by_services).unwrap_err();
        assert!(
            err.to_string().contains("the mesh hub serves no agent"),
            "{err}"
        );
    }

    #[test]
    fn one_role_per_agent() {
        let mixed = format!(
            "{MESH_VALID}[[agent.lan-b.services]]\nid = \"svc\"\naddress = \"127.0.0.1:9\"\n"
        );
        let err = Manifest::parse(&mixed).unwrap_err();
        assert!(err.to_string().contains("one pack, one role"));
    }

    #[test]
    fn two_hubs_are_rejected_in_v1() {
        let two =
            format!("{MESH_VALID}[mesh.hub.backup]\nendpoint = \"backup.example.com:6666\"\n");
        let err = Manifest::parse(&two).unwrap_err();
        assert!(err.to_string().contains("exactly one site-to-site hub"));
    }

    #[test]
    fn expose_face_still_requires_control_endpoint_and_routes() {
        let base = r#"
[realm]
id = "promptcn"
[registrar]
endpoint = "https://registrar.example.com"
[workspace.main]
[agent.desktop]
workspace = "main"
[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:8080"
[ingress.edge]
workspaces = ["main"]
"#;
        let err = Manifest::parse(base).unwrap_err();
        assert!(err.to_string().contains("control_endpoint"));
        let with_endpoint = base.replacen(
            "id = \"promptcn\"",
            "id = \"promptcn\"\ncontrol_endpoint = \"example.com\"",
            1,
        );
        let err = Manifest::parse(&with_endpoint).unwrap_err();
        assert!(err.to_string().contains("[[route]]"));
    }

    #[test]
    fn offline_tier_replaces_the_registrar_requirement() {
        let base = r#"
[realm]
id = "promptcn"
control_endpoint = "example.com:16666"
[public_tls]
mode = "frontend-proxy"
[identity]
mode = "offline"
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
        let manifest = Manifest::parse(base).expect("offline manifest validates");
        assert_eq!(
            manifest.effective_leaf_ttl().unwrap().duration(),
            time::Duration::days(90)
        );

        let with_registrar = base.replacen(
            "[ingress.edge]",
            "[registrar]\nendpoint = \"https://registrar.example.com\"\n\n[ingress.edge]",
            1,
        );
        let err = Manifest::parse(&with_registrar).unwrap_err();
        assert!(err.to_string().contains("cannot coexist"));
    }

    #[test]
    fn leaf_ttl_bounds_follow_the_tier() {
        let manifest_text_with_ttl = |ttl: &str| -> String {
            let text = format!(
                r#"
[realm]
id = "promptcn"
[identity]
mode = "offline"
leaf_ttl = "{ttl}"
[workspace.main]
[agent.desktop]
workspace = "main"
[[agent.desktop.mesh_ingress]]
name = "ragflow"
listen = "127.0.0.1:18000"
target_agent = "peer"
remote_addr = "127.0.0.1:80"
[agent.peer]
workspace = "main"
[[agent.peer.mesh_egress]]
name = "ragflow"
target_addr = "127.0.0.1:80"
[mesh.hub.promptcn]
endpoint = "hub.example.com:6666"
"#
            );
            text
        };
        // Validation runs at parse time, so bound failures surface there.
        assert!(Manifest::parse(&manifest_text_with_ttl("6d")).is_err());
        assert!(Manifest::parse(&manifest_text_with_ttl("7d")).is_ok());
        assert!(Manifest::parse(&manifest_text_with_ttl("90d")).is_ok());
        assert!(Manifest::parse(&manifest_text_with_ttl("366d")).is_err());

        // The same 30d is invalid in the default (registrar) tier.
        let registrar_tier = manifest_text_with_ttl("30d").replace("mode = \"offline\"\n", "");
        let err = Manifest::parse(&registrar_tier).unwrap_err();
        assert!(err.to_string().contains("registrar"));
    }

    #[test]
    fn control_endpoint_host_must_differ_from_route_hosts() {
        let base = r#"
[realm]
id = "promptcn"
control_endpoint = "asr.example.com:16666"
[registrar]
endpoint = "https://registrar.example.com"
[public_tls]
mode = "frontend-proxy"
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
        let err = Manifest::parse(base).unwrap_err();
        assert!(err.to_string().contains("tunnel.<domain>"), "{err}");
    }

    /// The conflict check parses through the shared authority parser: a
    /// bracketed IPv6 control endpoint must arrive as the whole address
    /// (`2001:db8::1`), never truncated at the first colon (the hand-rolled
    /// `split_once(':')` keyed `[` and gutted the check), and a garbage
    /// endpoint is a validation error rather than a skipped check.
    #[test]
    fn control_endpoint_host_extraction_handles_ipv6_and_garbage() {
        let base = |endpoint: &str| {
            format!(
                r#"
[realm]
id = "promptcn"
control_endpoint = "{endpoint}"
[registrar]
endpoint = "https://registrar.example.com"
[public_tls]
mode = "frontend-proxy"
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
"#
            )
        };
        // The whole IPv6 address is the extracted host and does not collide
        // with an unrelated DNS route host.
        assert!(Manifest::parse(&base("[2001:db8::1]:443")).is_ok());
        assert!(Manifest::parse(&base("https://[2001:db8::1]:443")).is_ok());
        // An IPv6-address route host does collide with the control host.
        let colliding = base("[2001:db8::1]:443")
            .replace("host = \"asr.example.com\"", "host = \"2001:db8::1\"");
        let err = Manifest::parse(&colliding).unwrap_err();
        assert!(err.to_string().contains("2001:db8::1"), "{err}");
        // A control endpoint that does not parse is a validation error in
        // the branch that inspects it — fail closed instead of skipping.
        let err = Manifest::parse(&base("relay.example.com:notaport")).unwrap_err();
        assert!(err.to_string().contains("does not parse"), "{err}");
    }
}
