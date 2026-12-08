//! Rendered deployment artifacts: systemd units, nginx fragments and the
//! server bootstrap script — all pure functions of the manifest
//!
//! `plan apply` writes them next to the packs (`--out`); `node install`
//! re-derives the unit on the server from the pack itself. Every unit has
//! exactly one writer: `install.sh` is machine bootstrap only and installs
//! no units — node units belong to `node install` (keyed on the pack
//! landing, which is what binds a node to a machine), the registrar unit
//! to the operator bootstrap its header records. All share the
//! install-layout convention:
//!
//! - binaries  `/usr/local/bin/{interflow-cli,interflow-mesh,interflow-registrar}`
//! - packs     `<root>/packs/<kind>-<node>` (`root` defaults to /srv/interflow)
//! - registrar `<root>/registrar/{issuer,tls}` (registrar deployments only)
//!
//! Units are compile products of the manifest — users never hand-write them.
//! nginx is never taken over either: only self-contained fragments are
//! rendered, and hooking them into the user's nginx stays an explicit
//! one-line include per context.

use interflow_buildinfo::BUILD_TAG;
use interflow_identity::body_size::BodySizeLimit;
use interflow_identity::manifest::{IngressConfig, Manifest, PublicTlsMode, RouteConfig};
use interflow_identity::pack::PackKind;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Default server-side install root (`node install --root` overrides it).
pub const DEFAULT_INSTALL_ROOT: &str = "/srv/interflow";
/// System user/group every interflow unit runs as.
pub const INSTALL_USER: &str = "interflow";
/// Loopback port where nginx terminates public TLS after the stream fragment
/// dispatches the public 443 by SNI (frontend-proxy topology).
pub const NGINX_INTERNAL_HTTPS_LISTEN: &str = "127.0.0.1:9443";
/// Loopback listener the rendered registrar unit serves on (fronted by the
/// nginx stream fragment when the deployment converges on a single 443).
pub const REGISTRAR_LISTEN: &str = "127.0.0.1:18666";
/// The `client_max_body_size` a route's vhost carries when `[[route]]`
/// declares no `max_body_size`.
///
/// nginx's own default is 1m, and a server block that carries no directive
/// inherits it: every upload above 1 MB behind a rendered vhost was answered
/// 413 before it reached the tunnel
/// 100m is the ceiling the hand-written vhosts carried before the renderer
/// took them over; a backend with a different limit declares its own.
pub const DEFAULT_MAX_BODY_SIZE: BodySizeLimit = BodySizeLimit::from_mib(100);

/// Server-side install path of a node pack, namespaced by realm so several
/// realms can share one host without colliding on `(kind, node)`.
pub fn installed_pack_dir(root: &str, realm: &str, kind: PackKind, node: &str) -> String {
    format!("{root}/realms/{realm}/packs/{}-{node}", kind.as_str())
}

/// The command line a node runs: the pack's kind (+ mesh role) selects the
/// binary. The single source for unit ExecStart lines and doctor hints.
pub fn node_exec_start(kind: PackKind, mesh_role: bool, pack: &str) -> String {
    let bin = node_engine_binary(kind, mesh_role);
    match (kind, mesh_role) {
        (PackKind::Hub, _) => format!("{bin} hub --pack {pack}"),
        (PackKind::Agent, true) => format!("{bin} agent --pack {pack}"),
        (PackKind::Agent, false) | (PackKind::Ingress, _) => {
            format!("{bin} {} run --pack {pack}", kind.as_str())
        }
    }
}

/// Where `install.sh` places the engine binaries. Unit `ExecStart` lines
/// resolve against it, and `node install`'s pre-flight check confirms the
/// file is actually there (both through this one constant).
pub const ENGINE_BIN_DIR: &str = "/usr/local/bin";

/// The engine binary a node of this kind (+ mesh role) runs — the first
/// token of every [`node_exec_start`] line. `node install` checks the same
/// name for existence before swapping anything in.
pub const fn node_engine_binary(kind: PackKind, mesh_role: bool) -> &'static str {
    match (kind, mesh_role) {
        (PackKind::Hub, _) | (PackKind::Agent, true) => "interflow-mesh",
        (PackKind::Agent, false) | (PackKind::Ingress, _) => "interflow-cli",
    }
}

// ---------------------------------------------------------------------------
// Vintage — every rendered artifact says which build rendered it, from
// which declaration
// ---------------------------------------------------------------------------
//
// Rendered artifacts had no provenance: the nginx fragments on the server
// did not say which build's renderer produced them, so "is this the
// current fragment?" was answerable only by re-rendering and diffing
// Every artifact now carries a one-line self-description — an operator
// `head -2` on the deployed fragment reads the build tag and the manifest
// digest; `plan stage` compares its own fresh render against dist's bytes
// and names any gap. One format, one source: the snapshot and stage tests
// build their expected lines from these functions, so the wording cannot
// drift between renderer and tests.

/// The opening of every vintage line — the one token that marks a line as
/// provenance. [`strip_vintage`] keys on it, so "differs only in its
/// vintage" is a judgment the renderer and its consumers share.
pub const VINTAGE_PREFIX: &str = "# rendered by interflow-cli ";

/// The provenance comment every manifest-derived artifact carries right
/// under its description line.
///
/// Which build rendered it, from which declaration (the sha256 of the
/// manifest file's exact bytes — the same input `plan apply`/`plan stage`
/// rendered from).
pub fn vintage_comment(manifest_sha256: &str) -> String {
    format!("{VINTAGE_PREFIX}{BUILD_TAG} from manifest sha256:{manifest_sha256}\n")
}

/// The build-only provenance line for artifacts rendered without manifest
/// bytes at hand — `node install` re-derives units from the pack, and the
/// build tag is the whole vintage that path owns.
pub fn build_vintage_comment() -> String {
    format!("{VINTAGE_PREFIX}{BUILD_TAG}\n")
}

/// The text without its vintage lines.
///
/// What the artifact DOES, stripped of where it came from. Two renders of
/// the same declaration by different builds differ only in these lines;
/// comparing the stripped forms is how a consumer tells a change the
/// servers must receive from a re-stamp.
pub fn strip_vintage(text: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with(VINTAGE_PREFIX))
        .fold(String::with_capacity(text.len()), |mut out, line| {
            out.push_str(line);
            out.push('\n');
            out
        })
}

/// systemd unit for a node pack — a pure function of the manifest fields.
///
/// `Type=notify`: the engine binaries signal `READY=1` (`sd_notify`, see
/// `interflow-util`'s `systemd` module) once every listener they serve is
/// bound — hub/ingress at their readiness barriers, agents at their local
/// ingress surface. systemd therefore knows readiness exactly; start jobs
/// (and `node install` behind them) block until READY or `TimeoutStartSec`
/// (30s, the same budget the removed TCP probes used). No hardening
/// directive blocks the notify path (`NotifyAccess` defaults to `main`,
/// the ExecStart process itself).
pub fn node_unit(root: &str, realm: &str, kind: PackKind, node: &str, mesh_role: bool) -> String {
    let kind_arg = kind.as_str();
    let pack = installed_pack_dir(root, realm, kind, node);
    let exec_start = node_exec_start(kind, mesh_role, &pack);
    format!(
        "{}[Unit]\nDescription=Interflow {kind_arg} node {node} (realm {realm})\n\
         After=network-online.target\nWants=network-online.target\n\n\
         [Service]\nType=notify\nTimeoutStartSec=30s\n\
         ExecStart={ENGINE_BIN_DIR}/{exec_start}\nRestart=always\nRestartSec=5\n\
         User={INSTALL_USER}\nGroup={INSTALL_USER}\nNoNewPrivileges=true\n\
         ProtectSystem=strict\nReadWritePaths={pack}\n\n\
         [Install]\nWantedBy=multi-user.target\n",
        build_vintage_comment(),
    )
}

/// Whether this deployment runs an independent registrar.
pub const fn has_registrar(manifest: &Manifest) -> bool {
    !manifest.registrar.endpoint.is_empty()
}

/// systemd unit for the independent registrar service.
///
/// No pack ever lands for the registrar — its unit is bound to its host by
/// the operator's one-time bootstrap, which the unit header records in
/// full: install the unit, copy the issuer store, mint the endpoint
/// certificate, enable. install.sh deliberately installs none of this.
pub fn registrar_unit(manifest: &Manifest, root: &str, manifest_sha256: &str) -> String {
    let endpoint = &manifest.registrar.endpoint;
    let leaf_ttl = manifest
        .identity
        .leaf_ttl
        .clone()
        .unwrap_or_else(|| "24h".to_owned());
    let mut hub_flags = String::new();
    for (node, cfg) in &manifest.mesh.hub {
        write!(hub_flags, " \\\n  --hub-endpoint {node}={}", cfg.endpoint)
            .expect("writing to a String cannot fail");
    }
    format!(
        "{vintage}\
         # One-time bootstrap (operator, on the registrar server):\n\
         #   0. install -m 0644 interflow-{realm}.registrar.service /etc/systemd/system/ \\\n\
         #      && systemctl daemon-reload\n\
         #   1. copy the issuer store to {root}/realms/{realm}/registrar/issuer (keep it 0600)\n\
         #   2. interflow-registrar certificate \\\n\
         #        --issuer {root}/realms/{realm}/registrar/issuer \\\n\
         #        --realm {realm} --node registrar --endpoint {endpoint} \\\n\
         #        --out-cert {root}/realms/{realm}/registrar/tls/registrar.crt \\\n\
         #        --out-key {root}/realms/{realm}/registrar/tls/registrar.key\n\
         #   3. systemctl enable --now interflow-{realm}.registrar\n\
         [Unit]\n\
         Description=Interflow registrar (independent identity issuer, realm {realm})\n\
         After=network-online.target\nWants=network-online.target\n\n\
         [Service]\n\
         ExecStart=/usr/local/bin/interflow-registrar serve \\\n\
         \x20 --issuer {root}/realms/{realm}/registrar/issuer \\\n\
         \x20 --listen {registrar_listen} \\\n\
         \x20 --endpoint {endpoint} \\\n\
         \x20 --tls-cert {root}/realms/{realm}/registrar/tls/registrar.crt \\\n\
         \x20 --tls-key {root}/realms/{realm}/registrar/tls/registrar.key \\\n\
         \x20 --leaf-ttl {leaf_ttl} \\\n\
         \x20 --control-endpoint {control_endpoint}{hub_flags}\n\
         Restart=always\nRestartSec=5\nUser={INSTALL_USER}\nGroup={INSTALL_USER}\n\
         NoNewPrivileges=true\nProtectSystem=strict\n\
         ReadWritePaths={root}/realms/{realm}/registrar\n\n\
         [Install]\nWantedBy=multi-user.target\n",
        realm = manifest.realm.id,
        control_endpoint = manifest.realm.control_endpoint,
        registrar_listen = manifest.registrar.listen,
        vintage = vintage_comment(manifest_sha256),
    )
}

/// Hostname of an endpoint (`host:port`, `https://host`, or bare `host`) —
/// parsed through the shared authority parser so an IPv6 literal arrives
/// bracket-free and whole instead of truncated at the first colon (a
/// hand-rolled `split_once(':')` keyed `[` into the SNI map). The endpoints
/// reaching here parsed at issuance already; a parse failure is a broken
/// invariant, surfaced loudly rather than rendered into nginx.
fn endpoint_host(endpoint: &str) -> interflow_core::error::Result<String> {
    interflow_util::parse_endpoint(endpoint)
        .map(|parsed| parsed.host)
        .map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "rendering the nginx stream map from endpoint {endpoint:?}"
            ))
            .with_source(e)
        })
}

/// Loopback dial target for a listen address (`0.0.0.0:` binds become
/// `127.0.0.1:` — the nginx stream fragment dials loopback).
fn loopback_target(listen: &str) -> String {
    if let Some(port) = listen.rsplit_once(':').map(|(_, p)| p) {
        format!("127.0.0.1:{port}")
    } else {
        listen.to_owned()
    }
}

/// The front proxy's own machine facts, as opposed to what the declaration
/// says: the ports it listens on and where it keeps certificates.
///
/// Every fragment is a function of the declaration AND of this layout.
/// Production ever passes one value ([`NginxLayout::deployed`]); a test that
/// stands up a real nginx passes its own — free ports, a scratch certificate
/// directory — through the very same renderer, so what it runs is what ships
/// down to the layout, with no text edited in between.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NginxLayout {
    /// The loopback listener the stream layer dispatches business SNI to
    /// and the vhosts terminate TLS on (`ip:port`).
    pub internal_https_listen: String,
    /// What the stream layer's public listener binds (`443` — every
    /// interface; an `ip:port` narrows it).
    pub public_tls_listen: String,
    /// What the plain-HTTP listener binds (ACME challenges + redirect).
    pub plain_http_listen: String,
    /// Where the vhosts' certificates live: `<dir>/<host>.crt` and `.key`.
    pub certs_dir: PathBuf,
}

impl NginxLayout {
    /// The layout the rendered fragments are written for.
    pub fn deployed() -> Self {
        Self {
            internal_https_listen: NGINX_INTERNAL_HTTPS_LISTEN.to_owned(),
            public_tls_listen: "443".to_owned(),
            plain_http_listen: "80".to_owned(),
            certs_dir: PathBuf::from("/etc/nginx/certs"),
        }
    }
}

/// `nginx/stream/interflow-stream.conf` — SNI dispatch on the single public
/// port.
///
/// Business TLS terminates on the internal https listener, control and
/// registrar server names pass through so their mTLS stays end-to-end.
pub fn nginx_stream_fragment(
    layout: &NginxLayout,
    manifest: &Manifest,
    manifest_sha256: &str,
) -> interflow_core::error::Result<String> {
    let mut entries = Vec::new();
    if !manifest.realm.control_endpoint.is_empty()
        && let Some((_, ingress)) = manifest.ingress.iter().next()
    {
        entries.push((
            endpoint_host(&manifest.realm.control_endpoint)?,
            loopback_target(&ingress.control_listen),
            "control endpoint (mTLS passthrough)",
        ));
    }
    if has_registrar(manifest) {
        entries.push((
            endpoint_host(&manifest.registrar.endpoint)?,
            REGISTRAR_LISTEN.to_owned(),
            "registrar (mTLS passthrough)",
        ));
    }
    let width = entries
        .iter()
        .map(|(host, _, _)| host.len())
        .max()
        .unwrap_or(0);
    let mut map = String::new();
    for (host, target, note) in &entries {
        writeln!(map, "    {host:<width$}  {target};   # {note}")
            .expect("writing to a String cannot fail");
    }
    let internal = &layout.internal_https_listen;
    let public_tls_listen = &layout.public_tls_listen;
    Ok(format!(
        "# Generated by interflow-cli — single public port: 443 SNI dispatch.\n{vintage}\
         #\n\
         # Add once at the TOP LEVEL of nginx.conf (outside http {{}}):\n\
         #   stream {{ include /etc/nginx/interflow/stream/*.conf; }}\n\
         #\n\
         # Business TLS terminates on the internal listener; control and\n\
         # registrar server names pass through so their mTLS stays end-to-end.\n\
         # Point [realm].control_endpoint at `<host>:443` and [registrar].endpoint\n\
         # at `https://<host>`, then close 16666/18666 in the firewall — the\n\
         # public surface is just 443.\n\
         #\n\
         # proxy_protocol on emits a v1 preamble (nginx >= 1.9.2; v2 needs the\n\
         # 1.31+ `v2` parameter — distro nginx stays the baseline) on every map\n\
         # target, restoring the real client IP after 127.0.0.1-fronted\n\
         # connections collapsed per-IP limits into one shared bucket. Three\n\
         # consumers, all tolerant of both versions and of headerless\n\
         # connections: the internal https listener (its `listen ... proxy_protocol`\n\
         # parameter, nginx >= 1.13.11, see nginx/http/interflow-shared.conf),\n\
         # the ingress control endpoint and the registrar (both consume the\n\
         # preamble before their TLS handshake).\n\
         map $ssl_preread_server_name $interflow_backend {{\n\
         \x20   hostnames;\n\
         \x20   default                 {internal};   # business → internal TLS termination\n\
         {map}}}\n\
         \nserver {{\n\
         \x20   listen {public_tls_listen};\n\
         \x20   ssl_preread on;\n\
         \x20   proxy_protocol on;\n\
         \x20   proxy_pass $interflow_backend;\n\
         \x20   proxy_connect_timeout 5s;\n\
         }}\n",
        vintage = vintage_comment(manifest_sha256),
    ))
}

/// `nginx/http/interflow-shared.conf` — frontend-proxy primitives shared by
/// the vhost fragments (real-IP restoration + rate limiting + WebSocket
/// upgrade mapping).
pub fn nginx_shared_fragment(manifest_sha256: &str) -> String {
    format!(
        "# Generated by interflow-cli — shared frontend-proxy primitives.\n{vintage}\
         # Include from the http context together with the vhost fragments:\n\
         #   include /etc/nginx/interflow/http/*.conf;\n\
         \n\
         # Real client IP: the stream layer fronts this listener with PROXY\n\
         # protocol (see nginx/stream/interflow-stream.conf). Requires the realip\n\
         # module (included in distro and nginx.org builds).\n\
         set_real_ip_from 127.0.0.1;\n\
         set_real_ip_from ::1;\n\
         real_ip_header proxy_protocol;\n\
         \n\
         # Rate limiting: 30 requests/s per client IP (real IP post-realip),\n\
         # burst 60 — SPA first-loads fan out dozens of asset requests.\n\
         limit_req_zone $binary_remote_addr zone=interflow_req:10m rate=30r/s;\n\
         # Concurrency: at most 50 connections per client IP.\n\
         limit_conn_zone $binary_remote_addr zone=interflow_conn:10m;\n\
         # Distinguish throttle denials (429) from gateway failures (502/503).\n\
         limit_req_status 429;\n\
         limit_conn_status 429;\n\
         \n\
     # WebSocket upgrade mapping.\n\
     map $http_upgrade $connection_upgrade {{\n\
     \x20   default upgrade;\n\
     \x20   ''      close;\n\
     }}\n",
        vintage = vintage_comment(manifest_sha256),
    )
}

/// `nginx/http/interflow-http.conf` — port 80: ACME challenges + redirect.
pub fn nginx_http_fragment(
    layout: &NginxLayout,
    routes: &[RouteConfig],
    manifest_sha256: &str,
) -> String {
    let hosts: Vec<&str> = routes.iter().map(|r| r.host.as_str()).collect();
    let plain_http_listen = &layout.plain_http_listen;
    format!(
        "# Generated by interflow-cli — port 80: ACME challenges + redirect.\n{vintage}\
         server {{\n\
         \x20   listen {plain_http_listen};\n\
         \x20   server_name {hosts};\n\
         \n\
         \x20   # Let's Encrypt HTTP-01 challenges (certbot --webroot -w /var/www/certbot);\n\
         \x20   # drop this block if you renew certificates another way.\n\
         \x20   location /.well-known/acme-challenge/ {{\n\
         \x20       root /var/www/certbot;\n\
         \x20   }}\n\
         \n\
         \x20   location / {{\n\
         \x20       return 301 https://$host$request_uri;\n\
         \x20   }}\n\
         }}\n",
        hosts = hosts.join(" "),
        vintage = vintage_comment(manifest_sha256),
    )
}

/// `nginx/http/interflow-vhost-<ingress>.conf` — the business vhosts for one
/// ingress: TLS termination on the internal listener, XFF restoration,
/// unbuffered streaming and WebSocket upgrade.
///
/// Each server block also carries its route's request-body ceiling: the
/// declared `max_body_size`, else [`DEFAULT_MAX_BODY_SIZE`]. It sits at
/// server level, so every location of the vhost inherits it — nginx's own
/// default there is 1m, which answered every larger upload 413 before the
/// request reached the tunnel.
pub fn nginx_vhost_fragment(
    layout: &NginxLayout,
    node: &str,
    cfg: &IngressConfig,
    routes: &[RouteConfig],
    manifest_sha256: &str,
) -> String {
    let internal = &layout.internal_https_listen;
    let certs_dir = layout.certs_dir.display();
    let port = cfg
        .listen
        .rsplit_once(':')
        .map_or_else(|| "8443".to_owned(), |(_, p)| p.to_owned());
    let mut servers = String::new();
    for route in routes {
        let host = &route.host;
        let max_body_size = route.max_body_size.unwrap_or(DEFAULT_MAX_BODY_SIZE);
        write!(
            servers,
            "server {{\n\
             \x20   listen {internal} ssl http2 proxy_protocol;\n\
             \x20   server_name {host};\n\
             \n\
             \x20   # Request-body ceiling — match the backend's own upload limit\n\
             \x20   # (per route: [[route]] max_body_size; nginx's own default is 1m).\n\
             \x20   client_max_body_size {max_body_size};\n\
             \n\
             \x20   # Fill in your public certificate (e.g. certbot's\n\
             \x20   # /etc/letsencrypt/live/<domain>/fullchain.pem).\n\
             \x20   ssl_certificate     {certs_dir}/{host}.crt;\n\
             \x20   ssl_certificate_key {certs_dir}/{host}.key;\n\
             \x20   # A public vhost serves any client, not only modern ones — third-party\n\
             \x20   # pushers still arrive on TLS 1.2. 1.2 is admitted on the vhost's terms,\n\
             \x20   # forward secrecy and AEAD only (the ciphers line governs 1.2 alone).\n\
             \x20   ssl_protocols TLSv1.2 TLSv1.3;\n\
             \x20   ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
             ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
             ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n\
             \n\
             \x20   location / {{\n\
             \x20       limit_req zone=interflow_req burst=60 nodelay;\n\
             \x20       limit_conn interflow_conn 50;\n\
             \n\
             \x20       proxy_pass http://127.0.0.1:{port};\n\
             \x20       proxy_http_version 1.1;\n\
             \x20       proxy_set_header Host $host;\n\
             \x20       proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             \x20       proxy_set_header X-Forwarded-Proto https;\n\
             \n\
             \x20       # Token streaming (SSE) must not be buffered by the proxy.\n\
             \x20       proxy_buffering off;\n\
             \n\
             \x20       # WebSocket upgrade.\n\
             \x20       proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection $connection_upgrade;\n\
             \n\
             \x20       proxy_read_timeout 600s;\n\
             \x20       proxy_send_timeout 600s;\n\
             \x20   }}\n\
             \n\
             \x20   # Throttle denials carry Retry-After so well-behaved\n\
             \x20   # clients back off cleanly (same contract as the edge's\n\
             \x20   # own 429s).\n\
             \x20   error_page 429 = @interflow_rate_limited;\n\
             \x20   location @interflow_rate_limited {{\n\
             \x20       add_header Retry-After 1 always;\n\
             \x20       return 429;\n\
             \x20   }}\n\
             }}\n\n",
        )
        .expect("writing to a String cannot fail");
    }
    format!(
        "# Generated by interflow-cli — frontend-proxy vhosts for ingress {node}.\n{vintage}\
         # The public 443 arrives via nginx/stream/interflow-stream.conf SNI dispatch;\n\
         # TLS terminates here on the internal listener. The ingress enables\n\
         # X-Forwarded-For restoration automatically in this topology.\n\n{servers}",
        vintage = vintage_comment(manifest_sha256),
    )
}

/// `install.sh` — idempotent machine bootstrap.
///
/// System user, directories and the `bin/` payload — nothing else. It
/// installs no units and calls no systemctl: node units are written and
/// enabled by `node install --pack` (the pack landing is what binds a node
/// to a machine), and the registrar unit follows its own header's bootstrap
/// sequence. nginx and the registrar's issuer material are likewise out of
/// scope: fragments are hooked in by the operator, secret material by hand.
///
/// Three properties are load-bearing, not conveniences (the 2026-10/11
/// staging incidents, (internal design notes)):
/// every path resolves next to the script itself, never the CWD (running
/// from elsewhere used to resolve `bin/` against the wrong directory and
/// silently skip the binaries); `bin/` is mandatory — missing or empty
/// fails loudly, because a tree without binaries is a partial copy or a
/// hand-assembled one; and a `stage-manifest.json` written by
/// `plan stage` is verified before anything is installed
/// (`install.sh --verify-staging` runs the same check alone, no root
/// needed) — the transfer itself is gated, using system tools only.
pub fn install_sh(manifest: &Manifest, manifest_sha256: &str) -> String {
    let realm = manifest.realm.id.as_str();
    let registrar_unit = registrar_unit_file_name(realm);
    let registrar_hint = if has_registrar(manifest) {
        format!(
            "\n# The registrar unit is not installed here either: follow the\n\
             # bootstrap sequence in systemd/{registrar_unit}.\n"
        )
    } else {
        String::new()
    };
    let packs_root = format!("$SRV_ROOT/realms/{realm}/packs");
    let registrar_root = format!("$SRV_ROOT/realms/{realm}/registrar");
    let registrar_dirs = if has_registrar(manifest) {
        format!(
            "\n# Registrar data layout (content is operator-copied; see\n\
             # systemd/{registrar_unit} for the bootstrap commands).\n\
             install -d -o \"$INTERFLOW_USER\" -g \"$INTERFLOW_GROUP\" -m 0750 \\\n\
             \x20 \"{registrar_root}\" \"{registrar_root}/issuer\" \\\n\
             \x20 \"{registrar_root}/tls\"\n"
        )
    } else {
        String::new()
    };
    format!(
        r#"#!/usr/bin/env bash
# Generated by interflow-cli — bootstrap a server for interflow nodes.
{vintage}# Machine-scope only: user, dirs, bin/ — no units are installed here and no
# service is touched; re-running never duplicates the user. The tree this
# ships in is produced by `interflow-cli plan stage --host <kind>/<node>`
# (bin/ + the node's pack + nginx/ fragments + stage-manifest.json).
# Run as root, from anywhere — paths resolve next to the script:
#   sudo bash install.sh
# Self-contained layout (containers, tests — no system user, everything
# under one root, the same contract `node install --root` offers):
#   bash install.sh --root <dir>
# Pre-check a transferred tree without touching the machine:
#   bash install.sh --verify-staging
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"

sha256_file() {{
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}}

# The transfer-integrity gate: every file stage-manifest.json lists must
# exist and match its sha256, and the tree must hold no unlisted file — a
# partial or modified copy fails here, before anything is installed. The
# verifier uses system tools only; it never executes what it verifies.
# Entries are emitted one per line by `plan stage`:
#   {{"path": "...", "sha256": "...", "bytes": N}}
verify_staging() {{
  local manifest="$SCRIPT_DIR/stage-manifest.json"
  if [[ ! -f "$manifest" ]]; then
    echo "verify-staging: stage-manifest.json not found next to install.sh" >&2
    exit 1
  fi
  local failures=0 listed=0 path want got in_manifest in_tree
  while IFS= read -r entry; do
    path="$(printf '%s' "$entry" | sed -e 's/^.*"path": "//' -e 's/".*$//')"
    want="$(printf '%s' "$entry" | sed -e 's/^.*"sha256": "//' -e 's/".*$//')"
    if [[ ! -f "$SCRIPT_DIR/$path" ]]; then
      echo "verify-staging: $path is listed but missing from the tree" >&2
      failures=$((failures + 1))
      continue
    fi
    got="$(sha256_file "$SCRIPT_DIR/$path")"
    if [[ "$got" != "$want" ]]; then
      echo "verify-staging: $path does not match stage-manifest.json (expected $want, got $got)" >&2
      failures=$((failures + 1))
    fi
    listed=$((listed + 1))
  done < <(grep -oE '"path": "[^"]+", "sha256": "[0-9a-f]{{64}}"' "$manifest")
  if [[ $listed -eq 0 ]]; then
    echo "verify-staging: stage-manifest.json lists no files — it is not a plan stage manifest" >&2
    exit 1
  fi
  in_manifest="$(grep -oE '"path": "[^"]+"' "$manifest" | sed -e 's/^"path": "//' -e 's/"$//' | sort)"
  in_tree="$(cd "$SCRIPT_DIR" && find . -type f ! -path './stage-manifest.json' | sed 's|^\./||' | sort)"
  if [[ "$in_manifest" != "$in_tree" ]]; then
    echo "verify-staging: the tree does not match the manifest's file list (missing or extra files):" >&2
    diff <(printf '%s\n' "$in_manifest") <(printf '%s\n' "$in_tree") >&2 || true
    failures=$((failures + 1))
  fi
  if [[ $failures -gt 0 ]]; then
    echo "verify-staging: FAILED ($failures problem(s)) — re-copy the staging tree from the operator machine" >&2
    exit 1
  fi
  echo "verify-staging: OK — $listed files match stage-manifest.json"
}}

if [[ "${{1:-}}" == "--verify-staging" ]]; then
  verify_staging
  exit 0
fi

# Self-contained layout (--root <dir>): everything lands under the given
# root and no system user is managed — the same contract `node install
# --root` offers, for containers and tests. The default path is the machine
# scope: system user, /srv/interflow, /usr/local/bin.
SELF_ROOT=""
if [[ "${{1:-}}" == "--root" ]]; then
  if [[ -z "${{2:-}}" ]]; then
    echo "install.sh: --root needs a directory argument" >&2
    exit 1
  fi
  SELF_ROOT="$2"
elif [[ -n "${{1:-}}" ]]; then
  echo "install.sh: unknown argument $1 (use --verify-staging or --root <dir>)" >&2
  exit 1
fi

if [[ -z "$SELF_ROOT" && $EUID -ne 0 ]]; then
  echo "install.sh must run as root (sudo bash install.sh), or pass --root <dir> for a" >&2
  echo "self-contained layout (no system user, no /usr/local/bin)" >&2
  exit 1
fi

INTERFLOW_USER={INSTALL_USER}
INTERFLOW_GROUP={INSTALL_USER}
if [[ -n "$SELF_ROOT" ]]; then
  SRV_ROOT="$SELF_ROOT"
  BIN_DIR="$SELF_ROOT/bin"
  install -d -m 0755 "$SRV_ROOT" {packs_root}{registrar_dirs}
else
  SRV_ROOT={DEFAULT_INSTALL_ROOT}
  BIN_DIR=/usr/local/bin

  if ! getent group "$INTERFLOW_GROUP" >/dev/null; then
    groupadd --system "$INTERFLOW_GROUP"
  fi
  if ! id "$INTERFLOW_USER" >/dev/null 2>&1; then
    useradd --system --gid "$INTERFLOW_GROUP" --home-dir "$SRV_ROOT" \
      --shell /usr/sbin/nologin "$INTERFLOW_USER"
    echo "created system user $INTERFLOW_USER"
  fi

  install -d -o "$INTERFLOW_USER" -g "$INTERFLOW_GROUP" -m 0750 \
    "$SRV_ROOT" {packs_root}{registrar_dirs}
fi

# A staging manifest, when present, gates the transfer itself: the same
# check `--verify-staging` runs, before anything is installed.
if [[ -f "$SCRIPT_DIR/stage-manifest.json" ]]; then
  verify_staging
fi

# bin/ carries the engine binaries every interflow host needs. Missing or
# empty means the tree was copied partially or assembled by hand — fail
# loudly instead of preparing half a machine. Produce the tree with:
#   interflow-cli plan stage --host <kind>/<node>
if [[ ! -d "$SCRIPT_DIR/bin" ]] || [[ -z "$(ls -A "$SCRIPT_DIR/bin" 2>/dev/null)" ]]; then
  echo "install.sh: bin/ is missing or empty at $SCRIPT_DIR/bin — the tree was" >&2
  echo "copied partially or assembled by hand; produce it with:" >&2
  echo "  interflow-cli plan stage --host <kind>/<node>" >&2
  exit 1
fi

# Copy with byte-identical skip: a second realm's install.sh on the same
# machine must not replace binaries whose bytes did not change — every
# replacement breaks the inode under running processes and arms the
# disk-swap detection against nodes running the very same build
#.
install_bins() {{
  local f name
  install -d "$BIN_DIR"
  for f in "$SCRIPT_DIR"/bin/*; do
    name="$(basename "$f")"
    if [[ -f "$BIN_DIR/$name" ]] && cmp -s "$f" "$BIN_DIR/$name"; then
      echo "install.sh: bin/$name unchanged (skipped)"
    else
      # Staged swap, never truncate in place: GNU install on Linux
      # rewrites an existing destination under the SAME inode (BSD/macOS
      # installs land a fresh one), and even rm-then-install can hand the
      # just-freed inode number straight back. A real change must break
      # the inode — that break is what the disk-swap detection reads — so
      # the new bytes land beside the old as .new (its inode exists before
      # the old one is freed) and mv swaps the directory entry atomically:
      # a running process keeps its old inode until exit, same discipline
      # as node install's staged swap.
      install -m 0755 "$f" "$BIN_DIR/$name.new"
      mv -f "$BIN_DIR/$name.new" "$BIN_DIR/$name"
    fi
  done
}}
install_bins

# Units are not installed here. Node units are written and enabled by
# `interflow-cli node install --pack realms/{realm}/packs/<kind>-<node>` —
# the pack is the node's only entry point: a machine gets a unit exactly
# when that node's pack lands on it.{registrar_hint}
echo "machine prepared — per node: interflow-cli node install --pack realms/{realm}/packs/<kind>-<node>"
"#,
        vintage = vintage_comment(manifest_sha256),
        packs_root = packs_root,
    )
}

/// Writes a rendered text file, creating its parent directories.
pub(crate) fn write_fragment(path: &Path, body: &str) -> interflow_core::error::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, body)?;
    Ok(())
}

/// The systemd unit file name for one node: the one spelling the dist
/// review copy ([`derived_set`]) and the server's `node install` share.
///
/// The `.` delimiter is deliberate: realm and node names exclude `.`, so
/// the name parses unambiguously even when both contain hyphens.
#[must_use]
pub fn unit_file_name(realm: &str, kind: PackKind, node: &str) -> String {
    format!("interflow-{realm}.{}-{node}.service", kind.as_str())
}

/// `interflow-<realm>.registrar.service`.
pub fn registrar_unit_file_name(realm: &str) -> String {
    format!("interflow-{realm}.registrar.service")
}

/// Writes `systemd/interflow-<realm>.<kind>-<node>.service`.
pub fn write_node_unit(
    out_root: &Path,
    realm: &str,
    kind: PackKind,
    node: &str,
    mesh_role: bool,
    root: &str,
) -> interflow_core::error::Result<()> {
    let path = out_root
        .join("systemd")
        .join(unit_file_name(realm, kind, node));
    write_fragment(&path, &node_unit(root, realm, kind, node, mesh_role))
}

/// Writes `systemd/interflow-<realm>.registrar.service` (registrar
/// deployments).
pub fn write_registrar_unit(
    out_root: &Path,
    manifest: &Manifest,
    root: &str,
    manifest_sha256: &str,
) -> interflow_core::error::Result<()> {
    let path = out_root
        .join("systemd")
        .join(registrar_unit_file_name(&manifest.realm.id));
    write_fragment(&path, &registrar_unit(manifest, root, manifest_sha256))
}

/// One rendered nginx fragment: its tree-relative path, its full body, and
/// — carried from the render, never re-derived from the path — the deployed
/// directory it belongs to and its file name there.
#[derive(Debug, Clone)]
pub struct RenderedFragment {
    pub rel: String,
    pub body: String,
    pub dir: FragmentDir,
    pub file: String,
}

/// The nginx fragment set — the single composition `plan apply` (whole
/// fleet) and `plan stage` (one host's minimal face) both render from.
///
/// `ingress_nodes = None` renders every declared ingress's vhost (the
/// dist face); `Some(&[nodes])` renders the shared set plus exactly those
/// ingresses' vhosts (a staged host tree never carries another ingress's
/// vhost; undeclared names render nothing — the callers gate declaration
/// before composing). The set is a pure function of the manifest and of
/// [`NginxLayout`]: same declaration + same build ⇒ same bytes, which is
/// what makes stage's fresh render byte-comparable with the dist copies.
pub fn nginx_fragment_set_in(
    layout: &NginxLayout,
    manifest: &Manifest,
    manifest_sha256: &str,
    ingress_nodes: Option<&[String]>,
) -> interflow_core::error::Result<Vec<RenderedFragment>> {
    let mut fragments = vec![
        fragment(
            FragmentDir::Stream,
            "interflow-stream.conf",
            nginx_stream_fragment(layout, manifest, manifest_sha256)?,
        ),
        fragment(
            FragmentDir::Http,
            "interflow-shared.conf",
            nginx_shared_fragment(manifest_sha256),
        ),
        fragment(
            FragmentDir::Http,
            "interflow-http.conf",
            nginx_http_fragment(layout, &manifest.route, manifest_sha256),
        ),
    ];
    let nodes: Vec<(&String, &IngressConfig)> = match ingress_nodes {
        None => manifest.ingress.iter().collect(),
        Some(wanted) => wanted
            .iter()
            .filter_map(|node| manifest.ingress.get(node).map(|cfg| (node, cfg)))
            .collect(),
    };
    for (node, cfg) in nodes {
        fragments.push(fragment(
            FragmentDir::Http,
            &format!("interflow-vhost-{node}.conf"),
            nginx_vhost_fragment(layout, node, cfg, &manifest.route, manifest_sha256),
        ));
    }
    Ok(fragments)
}

/// [`nginx_fragment_set_in`] for the deployed layout — the set `plan apply`,
/// `plan stage` and `doctor` render.
pub fn nginx_fragment_set(
    manifest: &Manifest,
    manifest_sha256: &str,
    ingress_nodes: Option<&[String]>,
) -> interflow_core::error::Result<Vec<RenderedFragment>> {
    nginx_fragment_set_in(
        &NginxLayout::deployed(),
        manifest,
        manifest_sha256,
        ingress_nodes,
    )
}

/// Assembles one fragment from its deployed location and its body.
fn fragment(dir: FragmentDir, file: &str, body: String) -> RenderedFragment {
    RenderedFragment {
        rel: FragmentRel {
            dir,
            file: file.to_owned(),
        }
        .tree_rel(),
        body,
        dir,
        file: file.to_owned(),
    }
}

/// A deployed directory the nginx fragment set composes into: the staging
/// tree (`nginx/<dir>/…`) and the deployed root
/// (`/etc/nginx/interflow/<dir>/…`) share this one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FragmentDir {
    Http,
    Stream,
}

impl FragmentDir {
    /// Every directory of the deployed layout, in reconciliation order.
    pub const ALL: [Self; 2] = [Self::Http, Self::Stream];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Stream => "stream",
        }
    }
}

impl std::fmt::Display for FragmentDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One fragment of the render set, file-name half: the deployed directory
/// it belongs to, and its file name there.
///
/// Membership is carried by the type from this single source — never
/// re-derived downstream from a string prefix or the file name (the
/// reconciliation's cross-directory false positives were exactly such a
/// re-derivation;
/// (internal design notes)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragmentRel {
    pub dir: FragmentDir,
    pub file: String,
}

impl FragmentRel {
    /// The staging-tree-relative path (`nginx/http/…` / `nginx/stream/…`) —
    /// the spelling [`nginx_fragment_set`] writes and the reconciliation's
    /// verdict lines quote.
    pub fn tree_rel(&self) -> String {
        format!("nginx/{}/{}", self.dir.as_str(), self.file)
    }
}

/// The fragment file names one host's render produces for the given
/// ingress nodes, each typed with the deployed directory it belongs to.
///
/// The FILE-NAME half of [`nginx_fragment_set`] as its own single source:
/// the deployed-directory reconciliation (`doctor ingress --nginx-dir`)
/// compares against what the renderer actually names, never a re-typed
/// list. The lockstep with `nginx_fragment_set` is test-asserted below.
pub fn nginx_fragment_rel_paths(ingress_nodes: &[String]) -> Vec<FragmentRel> {
    let mut rels = vec![
        FragmentRel {
            dir: FragmentDir::Stream,
            file: "interflow-stream.conf".to_owned(),
        },
        FragmentRel {
            dir: FragmentDir::Http,
            file: "interflow-shared.conf".to_owned(),
        },
        FragmentRel {
            dir: FragmentDir::Http,
            file: "interflow-http.conf".to_owned(),
        },
    ];
    rels.extend(ingress_nodes.iter().map(|node| FragmentRel {
        dir: FragmentDir::Http,
        file: format!("interflow-vhost-{node}.conf"),
    }));
    rels
}

/// Writes a rendered fragment set under `out_root`.
///
/// Each fragment lands at its own relative path. This is the staging
/// tree's writer — a fresh tree, so every file is new; the dist tree
/// converges through [`derived_set`] instead.
pub fn write_fragments(
    out_root: &Path,
    fragments: &[RenderedFragment],
) -> interflow_core::error::Result<()> {
    for piece in fragments {
        write_fragment(&out_root.join(&piece.rel), &piece.body)?;
    }
    Ok(())
}

/// Writes `install.sh` at the dist root.
pub fn write_install_sh(
    out_root: &Path,
    manifest: &Manifest,
    manifest_sha256: &str,
) -> interflow_core::error::Result<()> {
    write_fragment(
        &out_root.join("install.sh"),
        &install_sh(manifest, manifest_sha256),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The derived tree
// ---------------------------------------------------------------------------

/// A directory under the dist root whose contents this renderer names —
/// every file it holds is one [`derived_set`] renders, so a file of the
/// renderer's naming that the set no longer names is superseded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DerivedDir {
    /// `systemd/` — the review copies of the node units.
    Systemd,
    /// `nginx/<dir>/` — the fragment set the front proxy serves.
    Nginx(FragmentDir),
}

impl DerivedDir {
    /// Every managed directory, in reconciliation order.
    pub const ALL: [Self; 3] = [
        Self::Systemd,
        Self::Nginx(FragmentDir::Http),
        Self::Nginx(FragmentDir::Stream),
    ];

    /// The directory's path relative to the dist root.
    #[must_use]
    pub const fn rel(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Nginx(dir) => match dir {
                FragmentDir::Http => "nginx/http",
                FragmentDir::Stream => "nginx/stream",
            },
        }
    }
}

/// The file-name stem every artifact of the managed directories carries.
const OWNED_ARTIFACT_STEM: &str = "interflow-";

/// Where the nginx fragments are deployed on the front proxy — the root
/// the handoff copies into and the deployed-directory reconciliation reads;
/// its `http/` and `stream/` subdirectories are the copy targets.
pub const DEPLOYED_NGINX_ROOT: &str = "/etc/nginx/interflow";

/// Whether `file_name` is one THIS renderer names in `dir`.
///
/// The ownership rule that tells the derived tree's files from anything
/// else lying in the same directory: `interflow-*.service` units,
/// `interflow-*.conf` fragments. One source for the dist tree's pruning
/// and the deployed nginx directory's reconciliation: a name either of
/// them treats as interflow's, both do.
#[must_use]
pub fn is_owned_artifact(dir: DerivedDir, file_name: &str) -> bool {
    let extension = match dir {
        DerivedDir::Systemd => "service",
        DerivedDir::Nginx(_) => "conf",
    };
    file_name.starts_with(OWNED_ARTIFACT_STEM)
        && std::path::Path::new(file_name)
            .extension()
            .is_some_and(|ext| ext == extension)
}

/// What one derived file is — what a change to it means downstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedKind {
    /// A systemd unit under `systemd/`: the review copy. `node install`
    /// re-derives the unit on the server from the pack, so dist's copy
    /// changing asks nothing of anyone.
    Unit,
    /// An nginx fragment: the set the front proxy serves, carried there by
    /// hand. No hot-reload lane reaches it — a change the servers must
    /// receive is an operator step.
    NginxFragment,
    /// `install.sh`: the machine bootstrap script.
    InstallSh,
}

/// Where a derived file lives — its directory membership carried from the
/// render, never re-derived from the path downstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedPlace {
    Systemd { file: String },
    Nginx { dir: FragmentDir, file: String },
    InstallSh,
}

impl DerivedPlace {
    /// The managed directory this file sits in — `None` for `install.sh`,
    /// the one derived file at the dist root.
    #[must_use]
    pub const fn managed_dir(&self) -> Option<DerivedDir> {
        match self {
            Self::Systemd { .. } => Some(DerivedDir::Systemd),
            Self::Nginx { dir, .. } => Some(DerivedDir::Nginx(*dir)),
            Self::InstallSh => None,
        }
    }

    /// The file name inside its directory (or at the dist root).
    #[must_use]
    pub fn file(&self) -> &str {
        match self {
            Self::Systemd { file } | Self::Nginx { file, .. } => file,
            Self::InstallSh => "install.sh",
        }
    }

    /// The path relative to the dist root.
    #[must_use]
    pub fn rel(&self) -> String {
        match self.managed_dir() {
            Some(dir) => format!("{}/{}", dir.rel(), self.file()),
            None => self.file().to_owned(),
        }
    }
}

/// One file of the derived tree.
#[derive(Debug, Clone)]
pub struct DerivedFile {
    pub place: DerivedPlace,
    pub body: String,
}

impl DerivedFile {
    /// The path relative to the dist root.
    #[must_use]
    pub fn rel(&self) -> String {
        self.place.rel()
    }

    /// What this file is.
    #[must_use]
    pub const fn kind(&self) -> DerivedKind {
        match self.place {
            DerivedPlace::Systemd { .. } => DerivedKind::Unit,
            DerivedPlace::Nginx { .. } => DerivedKind::NginxFragment,
            DerivedPlace::InstallSh => DerivedKind::InstallSh,
        }
    }
}

/// The derived tree in full.
///
/// Every deployment artifact that is a pure function of the declaration
/// and carries no identity — the node units, the registrar unit, the
/// nginx fragment set, `install.sh`. Cheap to render and never
/// hot-reloaded, so `plan apply` converges it on EVERY fork; across the
/// policy/identity separation only the packs are ever skipped. One
/// composition: `plan apply`, its freshness probe and the render
/// snapshots all read this list, so an artifact added here is written,
/// probed and locked by the same change.
pub fn derived_set(
    manifest: &Manifest,
    manifest_sha256: &str,
) -> interflow_core::error::Result<Vec<DerivedFile>> {
    let root = DEFAULT_INSTALL_ROOT;
    let realm = manifest.realm.id.as_str();
    let mut files = Vec::new();
    let mut unit = |kind: PackKind, node: &str, mesh_role: bool| {
        files.push(DerivedFile {
            place: DerivedPlace::Systemd {
                file: unit_file_name(realm, kind, node),
            },
            body: node_unit(root, realm, kind, node, mesh_role),
        });
    };
    for node in manifest.mesh.hub.keys() {
        unit(PackKind::Hub, node, true);
    }
    for node in manifest.ingress.keys() {
        unit(PackKind::Ingress, node, false);
    }
    for node in manifest.agent.keys() {
        let mesh_role = manifest.agent_has_mesh_role(node);
        unit(PackKind::Agent, node, mesh_role);
    }
    if has_registrar(manifest) {
        files.push(DerivedFile {
            place: DerivedPlace::Systemd {
                file: registrar_unit_file_name(realm),
            },
            body: registrar_unit(manifest, root, manifest_sha256),
        });
    }
    if manifest.public_tls.mode == PublicTlsMode::FrontendProxy {
        for piece in nginx_fragment_set(manifest, manifest_sha256, None)? {
            files.push(DerivedFile {
                place: DerivedPlace::Nginx {
                    dir: piece.dir,
                    file: piece.file,
                },
                body: piece.body,
            });
        }
    }
    files.push(DerivedFile {
        place: DerivedPlace::InstallSh,
        body: install_sh(manifest, manifest_sha256),
    });
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL_MANIFEST: &str = r#"
        [realm]
        id = "promptcn"

        [identity]
        mode = "offline"

        [mesh.hub.promptcn]
        listen = "0.0.0.0:6666"
        endpoint = "hub.example.com:6666"

        [workspace.main]

        [agent.alpha]
        workspace = "main"

        [[agent.alpha.mesh_egress]]
        name = "svc"
        target_addr = "127.0.0.1:80"
    "#;

    /// The staging incidents' guards, locked at the template level (the
    /// execution-level gates live in the plan_stage integration tests):
    /// paths anchor next to the script, `bin/` is mandatory, and the
    /// staging manifest gate is present. The old fail-open shape
    /// (`if [[ -d bin ]]` … silent skip) must stay dead.
    /// The file-name single source: `nginx_fragment_rel_paths` must stay in
    /// lockstep with what `nginx_fragment_set` actually renders — the
    /// deployed-directory reconciliation compares against it, and a re-typed
    /// list here is how a renamed fragment would slip past the check.
    #[test]
    fn fragment_rel_paths_stay_in_lockstep_with_the_render_set() {
        let manifest = Manifest::parse(
            r#"
[realm]
id = "promptcn"
control_endpoint = "127.0.0.1:26666"
[public_tls]
mode = "frontend-proxy"
[identity]
mode = "offline"
[ingress.edge]
workspaces = ["default"]
listen = "127.0.0.1:18443"
[ingress.second]
workspaces = ["default"]
listen = "127.0.0.1:18444"
[workspace.default]
[agent.desktop]
workspace = "default"
[[agent.desktop.services]]
id = "asr"
address = "127.0.0.1:18080"
[[route]]
host = "asr.example.com"
service = "default/desktop/asr"
"#,
        )
        .expect("two-ingress manifest parses");
        let sha = interflow_util::sha256_hex(b"lockstep".as_slice());
        for nodes in [
            None,
            Some(vec!["edge".to_owned()]),
            Some(vec!["edge".to_owned(), "second".to_owned()]),
        ] {
            let rendered: Vec<String> = nginx_fragment_set(&manifest, &sha, nodes.as_deref())
                .unwrap()
                .into_iter()
                .map(|f| f.rel)
                .collect();
            let expected: Vec<String> = match &nodes {
                None => manifest.ingress.keys().cloned().collect(),
                Some(wanted) => wanted.clone(),
            };
            assert_eq!(
                rendered,
                nginx_fragment_rel_paths(&expected)
                    .iter()
                    .map(FragmentRel::tree_rel)
                    .collect::<Vec<_>>(),
                "the rel-path list IS the render set's file names"
            );
        }
    }

    /// The set's directory shape, as an invariant of the source itself:
    /// the stream half is exactly one file and every vhost lands in http —
    /// whatever the node names look like. Directory membership is a
    /// property the rel paths are BORN with here, never a guess a consumer
    /// makes from the file name (the retired `contains("vhost")` guard
    /// died on exactly that guess;
    /// (internal design notes)).
    #[test]
    fn fragment_directory_membership_is_carried_by_the_source() {
        let rels = nginx_fragment_rel_paths(&[
            "edge".to_owned(),
            "stream-ha".to_owned(),
            "vhost-old".to_owned(),
        ]);
        let stream: Vec<&str> = rels
            .iter()
            .filter(|rel| rel.dir == FragmentDir::Stream)
            .map(|rel| rel.file.as_str())
            .collect();
        assert_eq!(
            stream,
            ["interflow-stream.conf"],
            "the stream half is exactly one file"
        );
        for rel in &rels {
            if rel.file != "interflow-stream.conf" {
                assert_eq!(rel.dir, FragmentDir::Http, "{} belongs in http", rel.file);
            }
        }
        // The tree spellings the staging tree and verdict lines quote.
        assert_eq!(
            rels.iter().map(FragmentRel::tree_rel).collect::<Vec<_>>(),
            [
                "nginx/stream/interflow-stream.conf",
                "nginx/http/interflow-shared.conf",
                "nginx/http/interflow-http.conf",
                "nginx/http/interflow-vhost-edge.conf",
                "nginx/http/interflow-vhost-stream-ha.conf",
                "nginx/http/interflow-vhost-vhost-old.conf",
            ]
        );
    }

    #[test]
    fn install_sh_is_stage_shaped() {
        let manifest = Manifest::parse(MINIMAL_MANIFEST).expect("minimal manifest parses");
        let sha = interflow_util::sha256_hex(MINIMAL_MANIFEST.as_bytes());
        let sh = install_sh(&manifest, &sha);
        assert!(
            sh.contains("SCRIPT_DIR="),
            "every path must anchor next to the script, never the CWD"
        );
        assert!(
            sh.contains("--verify-staging"),
            "the transfer-integrity gate must ship in the script"
        );
        assert!(
            sh.contains("stage-manifest.json"),
            "the staging manifest is verified before anything installs"
        );
        assert!(
            !sh.contains("if [[ -d bin ]]"),
            "the fail-open silent skip of bin/ must stay dead (2026-11-01 incident)"
        );
        assert!(
            sh.contains("bin/ is missing or empty"),
            "a missing or empty bin/ must fail loudly (2026-10-18/2026-11-01 incidents)"
        );
        // The byte-identical skip: re-running install.sh must never replace
        // binaries whose bytes did not change
        assert!(
            sh.contains("install_bins()"),
            "bin/ lands through the skipping copier"
        );
        assert!(
            sh.contains("cmp -s"),
            "the skip decision is a byte comparison"
        );
        assert!(
            sh.contains("unchanged (skipped)"),
            "a skipped binary says so"
        );
        assert!(
            !sh.contains("bin/* /usr/local/bin"),
            "the unconditional whole-directory copy is dead"
        );
        // The self-contained layout mirrors `node install --root`.
        assert!(
            sh.contains("--root"),
            "the self-contained layout flag ships in the script"
        );
    }

    /// The SNI map keys parse through the shared authority parser: an IPv6
    /// control endpoint keys the map on the whole bracket-free address, not
    /// `[` truncated at the first colon (the hand-rolled splitter's bug).
    #[test]
    fn endpoint_host_handles_ipv6_and_schemes() {
        assert_eq!(
            endpoint_host("example.com:16666").expect("authority parses"),
            "example.com"
        );
        assert_eq!(
            endpoint_host("https://relay.example.com").expect("endpoint parses"),
            "relay.example.com"
        );
        assert_eq!(
            endpoint_host("[2001:db8::1]:443").expect("bracketed authority parses"),
            "2001:db8::1"
        );
        assert_eq!(
            endpoint_host("https://[2001:db8::1]:443").expect("bracketed endpoint parses"),
            "2001:db8::1"
        );
        assert!(
            endpoint_host("relay example.com").is_err(),
            "garbage must fail closed, never render into the map"
        );

        // And the map itself: an IPv6 control endpoint lands whole.
        let manifest = Manifest::parse(FRONTEND_MANIFEST).expect("frontend manifest parses");
        let sha = interflow_util::sha256_hex(FRONTEND_MANIFEST.as_bytes());
        let stream = nginx_stream_fragment(&NginxLayout::deployed(), &manifest, &sha)
            .expect("stream fragment renders");
        assert!(
            stream.contains("example.com  127.0.0.1:16666"),
            "the SNI map keys on the endpoint's host: {stream}"
        );
    }

    const FRONTEND_MANIFEST: &str = r#"
        [realm]
        id = "promptcn"
        control_endpoint = "example.com:16666"

        [public_tls]
        mode = "frontend-proxy"

        [identity]
        mode = "offline"

        [ingress.edge]
        workspaces = ["main"]
        listen = "0.0.0.0:8443"
        control_listen = "127.0.0.1:16666"

        [workspace.main]

        [agent.desktop]
        workspace = "main"

        [[agent.desktop.services]]
        id = "app"
        address = "127.0.0.1:8080"

        [[route]]
        host = "app.example.com"
        service = "main/desktop/app"
    "#;

    const TWO_INGRESS_MANIFEST: &str = r#"
        [realm]
        id = "promptcn"
        control_endpoint = "example.com:16666"

        [public_tls]
        mode = "frontend-proxy"

        [identity]
        mode = "offline"

        [ingress.backup]
        workspaces = ["main"]
        listen = "0.0.0.0:8444"
        control_listen = "127.0.0.1:16667"

        [ingress.edge]
        workspaces = ["main"]
        listen = "0.0.0.0:8443"
        control_listen = "127.0.0.1:16666"

        [workspace.main]

        [agent.desktop]
        workspace = "main"

        [[agent.desktop.services]]
        id = "app"
        address = "127.0.0.1:8080"

        [[route]]
        host = "app.example.com"
        service = "main/desktop/app"
    "#;

    /// Every manifest-derived artifact carries the vintage line built by
    /// the very function the snapshot and stage tests build their
    /// expectations from — the format cannot drift between renderer and
    /// tests. The unit (rendered from a pack by `node install`, no
    /// manifest bytes at hand) carries the build-only line.
    #[test]
    fn rendered_artifacts_carry_the_vintage_line() {
        let manifest = Manifest::parse(FRONTEND_MANIFEST).expect("manifest parses");
        let sha = interflow_util::sha256_hex(FRONTEND_MANIFEST.as_bytes());
        let vintage = vintage_comment(&sha);
        for piece in nginx_fragment_set(&manifest, &sha, None).expect("fragment set renders") {
            assert!(
                piece.body.contains(&vintage),
                "{} must carry the vintage line",
                piece.rel
            );
        }
        assert!(
            install_sh(&manifest, &sha).contains(&vintage),
            "install.sh carries the vintage line"
        );
        assert!(
            registrar_unit(&manifest, DEFAULT_INSTALL_ROOT, &sha).contains(&vintage),
            "the registrar unit carries the vintage line"
        );
        let unit = node_unit(
            DEFAULT_INSTALL_ROOT,
            &manifest.realm.id,
            PackKind::Ingress,
            "edge",
            false,
        );
        assert!(
            unit.starts_with(&build_vintage_comment()),
            "the node unit leads with the build-only vintage line"
        );
        assert!(!unit.contains(&vintage));
    }

    /// Every vhost carries a request-body ceiling, and carries its own: the
    /// route's declared one, else the renderer default. The value is a typed
    /// ceiling, so what lands in the directive is exactly what was declared
    /// — canonical spelling, one token — at server level, where every
    /// location inherits it.
    #[test]
    fn every_vhost_carries_its_own_body_size_ceiling() {
        let sha = "sha256:fixture";
        let layout = NginxLayout::deployed();
        let mut manifest = Manifest::parse(FRONTEND_MANIFEST).expect("manifest parses");
        let cfg = manifest
            .ingress
            .get("edge")
            .cloned()
            .expect("the edge ingress");

        let undeclared = nginx_vhost_fragment(&layout, "edge", &cfg, &manifest.route, sha);
        assert!(
            undeclared.contains(&format!(
                "    client_max_body_size {DEFAULT_MAX_BODY_SIZE};\n"
            )),
            "an undeclared route renders the default: {undeclared}"
        );

        manifest.route[0].max_body_size = Some("25M".parse().expect("a size"));
        let declared = nginx_vhost_fragment(&layout, "edge", &cfg, &manifest.route, sha);
        assert!(
            declared.contains("    client_max_body_size 25m;\n"),
            "a declared route renders its own ceiling: {declared}"
        );
        assert!(
            !declared.contains(&DEFAULT_MAX_BODY_SIZE.to_string()),
            "the default yields to the declaration: {declared}"
        );

        // Two routes, one ceiling declared: each server block carries its
        // own, and nothing else's.
        let two = format!(
            "{FRONTEND_MANIFEST}[[route]]\nhost = \"tts.example.com\"\n\
             service = \"main/desktop/app\"\nmax_body_size = \"2m\"\n"
        );
        let two = Manifest::parse(&two).expect("two-route manifest parses");
        let cfg = two.ingress.get("edge").cloned().expect("the edge ingress");
        let body = nginx_vhost_fragment(&layout, "edge", &cfg, &two.route, sha);
        for (host, ceiling) in [
            ("app.example.com", DEFAULT_MAX_BODY_SIZE.to_string()),
            ("tts.example.com", "2m".to_owned()),
        ] {
            let block = body
                .split("server {")
                .find(|block| block.contains(&format!("server_name {host};")))
                .expect("a server block per route");
            assert_eq!(
                block.matches("client_max_body_size").count(),
                1,
                "{host}: exactly one ceiling — {block}"
            );
            assert!(
                block.contains(&format!("client_max_body_size {ceiling};")),
                "{host}: — {block}"
            );
            // Server level: the directive precedes the first location.
            assert!(
                block.find("client_max_body_size") < block.find("location /"),
                "{host}: the ceiling sits above the locations — {block}"
            );
        }
    }

    /// The layout is the whole of the front proxy's machine facts: a
    /// different layout changes exactly those four things and nothing else.
    /// Its render equals the deployed one with the four facts substituted —
    /// so a real nginx standing up on a test layout runs the shipped
    /// fragments down to the layout, not an approximation of them.
    #[test]
    fn the_layout_is_the_whole_difference_between_renders() {
        let manifest = Manifest::parse(TWO_INGRESS_MANIFEST).expect("manifest parses");
        let sha = "sha256:fixture";
        let deployed = NginxLayout::deployed();
        let scratch = NginxLayout {
            internal_https_listen: "127.0.0.1:29443".to_owned(),
            public_tls_listen: "127.0.0.1:2443".to_owned(),
            plain_http_listen: "127.0.0.1:2080".to_owned(),
            certs_dir: PathBuf::from("/scratch/certs"),
        };
        let relayout = |text: &str| {
            text.replace(
                deployed.internal_https_listen.as_str(),
                &scratch.internal_https_listen,
            )
            .replace(
                &format!("listen {};", deployed.public_tls_listen),
                &format!("listen {};", scratch.public_tls_listen),
            )
            .replace(
                &format!("listen {};", deployed.plain_http_listen),
                &format!("listen {};", scratch.plain_http_listen),
            )
            .replace(
                &format!("{}/", deployed.certs_dir.display()),
                &format!("{}/", scratch.certs_dir.display()),
            )
        };
        let shipped = nginx_fragment_set(&manifest, sha, None).expect("deployed set renders");
        let on_scratch =
            nginx_fragment_set_in(&scratch, &manifest, sha, None).expect("scratch set renders");
        assert_eq!(shipped.len(), on_scratch.len());
        for (shipped, on_scratch) in shipped.iter().zip(&on_scratch) {
            assert_eq!(shipped.rel, on_scratch.rel, "the layout moves no file");
            assert_eq!(
                relayout(&shipped.body),
                on_scratch.body,
                "{}: only the layout facts differ",
                shipped.rel
            );
        }
        // The deployed layout is the documented one.
        assert_eq!(deployed.internal_https_listen, NGINX_INTERNAL_HTTPS_LISTEN);
        assert_eq!(
            (
                deployed.public_tls_listen.as_str(),
                deployed.plain_http_listen.as_str()
            ),
            ("443", "80")
        );
        assert_eq!(deployed.certs_dir, PathBuf::from("/etc/nginx/certs"));
    }

    /// The host-filtered set is the minimal face: the shared three plus
    /// exactly the named ingresses' vhosts — a staged tree never carries
    /// another ingress's vhost, and the shared bytes are identical
    /// filtered or not (one source, no per-host variants).
    #[test]
    fn host_filtered_set_is_the_minimal_face() {
        let manifest = Manifest::parse(TWO_INGRESS_MANIFEST).expect("manifest parses");
        let sha = interflow_util::sha256_hex(TWO_INGRESS_MANIFEST.as_bytes());
        let full = nginx_fragment_set(&manifest, &sha, None).expect("fragment set renders");
        assert_eq!(full.len(), 5, "shared three + both vhosts");
        let edge_only = nginx_fragment_set(&manifest, &sha, Some(&["edge".to_owned()]))
            .expect("fragment set renders");
        let rels: Vec<&str> = edge_only.iter().map(|p| p.rel.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                "nginx/stream/interflow-stream.conf",
                "nginx/http/interflow-shared.conf",
                "nginx/http/interflow-http.conf",
                "nginx/http/interflow-vhost-edge.conf",
            ]
        );
        for piece in &full {
            if let Some(same) = edge_only.iter().find(|p| p.rel == piece.rel) {
                assert_eq!(piece.body, same.body, "{}", piece.rel);
            }
        }
    }

    /// The derived set is one composition in a fixed order: every node's
    /// unit, the registrar unit when the deployment runs one, the nginx
    /// fragment set under a front proxy, and `install.sh` — nothing else.
    #[test]
    fn derived_set_is_the_whole_derived_tree() {
        let sha = "sha256:fixture";
        let front_proxy = Manifest::parse(TWO_INGRESS_MANIFEST).expect("manifest parses");
        let rels: Vec<String> = derived_set(&front_proxy, sha)
            .expect("derived set renders")
            .iter()
            .map(DerivedFile::rel)
            .collect();
        assert_eq!(
            rels,
            vec![
                "systemd/interflow-promptcn.ingress-backup.service",
                "systemd/interflow-promptcn.ingress-edge.service",
                "systemd/interflow-promptcn.agent-desktop.service",
                "nginx/stream/interflow-stream.conf",
                "nginx/http/interflow-shared.conf",
                "nginx/http/interflow-http.conf",
                "nginx/http/interflow-vhost-backup.conf",
                "nginx/http/interflow-vhost-edge.conf",
                "install.sh",
            ]
        );

        // A mesh deployment with a registrar renders its hub unit, the
        // registrar unit, and no fragment at all.
        let with_registrar = format!(
            "{}[registrar]\nendpoint = \"https://registrar.example.com\"\n",
            MINIMAL_MANIFEST.replace(
                "mode = \"offline\"",
                "mode = \"registrar\"\nleaf_ttl = \"24h\"",
            )
        );
        let mesh = Manifest::parse(&with_registrar).expect("manifest parses");
        let rels: Vec<String> = derived_set(&mesh, sha)
            .expect("derived set renders")
            .iter()
            .map(DerivedFile::rel)
            .collect();
        assert_eq!(
            rels,
            vec![
                "systemd/interflow-promptcn.hub-promptcn.service",
                "systemd/interflow-promptcn.agent-alpha.service",
                "systemd/interflow-promptcn.registrar.service",
                "install.sh",
            ]
        );
    }

    /// Directory membership is carried from the render: every file's path
    /// is its typed directory plus its typed name, and every file in a
    /// managed directory is one the ownership predicate claims — so the
    /// pruning that removes owned files the set does not name can neither
    /// remove a file the set rendered nor miss one of the renderer's
    /// strays.
    #[test]
    fn derived_set_paths_and_ownership_are_in_lockstep() {
        let sha = interflow_util::sha256_hex(TWO_INGRESS_MANIFEST.as_bytes());
        let manifest = Manifest::parse(TWO_INGRESS_MANIFEST).expect("manifest parses");
        let files = derived_set(&manifest, &sha).expect("derived set renders");
        let mut nginx = 0;
        for file in &files {
            let dir = match &file.place {
                DerivedPlace::Systemd { file: _ } => {
                    assert_eq!(file.kind(), DerivedKind::Unit);
                    DerivedDir::Systemd
                }
                DerivedPlace::Nginx { dir, file: _ } => {
                    assert_eq!(file.kind(), DerivedKind::NginxFragment);
                    assert_eq!(
                        file.rel(),
                        format!("nginx/{}/{}", dir.as_str(), file.place.file())
                    );
                    nginx += 1;
                    DerivedDir::Nginx(*dir)
                }
                DerivedPlace::InstallSh => {
                    assert_eq!(file.kind(), DerivedKind::InstallSh);
                    assert_eq!(file.place.managed_dir(), None);
                    assert_eq!(file.rel(), "install.sh");
                    continue;
                }
            };
            assert_eq!(file.rel(), format!("{}/{}", dir.rel(), file.place.file()));
            assert!(
                is_owned_artifact(dir, file.place.file()),
                "{}: the renderer's own file must be owned",
                file.rel()
            );
        }
        assert_eq!(nginx, 5, "shared three + both vhosts");
    }

    /// The ownership rule is the naming rule and nothing wider: the
    /// operator's own files in the same directories are never interflow's.
    #[test]
    fn owned_artifact_is_exactly_the_renderers_naming() {
        let http = DerivedDir::Nginx(FragmentDir::Http);
        for name in [
            "interflow-http.conf",
            "interflow-vhost-edge.conf",
            "interflow-vhost-a-b.conf",
        ] {
            assert!(is_owned_artifact(http, name), "{name}");
        }
        for name in [
            "custom.conf",
            "interflow-notes.txt",
            "notes-interflow-vhost-edge.conf",
            "interflow-http.conf.bak",
            "INTERFLOW-http.conf",
        ] {
            assert!(!is_owned_artifact(http, name), "{name}");
        }
        assert!(is_owned_artifact(
            DerivedDir::Systemd,
            "interflow-promptcn.registrar.service"
        ));
        assert!(is_owned_artifact(
            DerivedDir::Systemd,
            "interflow-promptcn.agent-desktop.service"
        ));
        assert!(!is_owned_artifact(DerivedDir::Systemd, "custom.service"));
        assert!(!is_owned_artifact(
            DerivedDir::Systemd,
            "interflow-agent.service.old"
        ));
    }

    /// Stripping the vintage leaves what an artifact DOES: two renders of
    /// the same content by different builds (or from differently-stamped
    /// declarations) compare equal without their vintage lines, and any
    /// other difference survives.
    #[test]
    fn strip_vintage_leaves_what_an_artifact_does() {
        assert!(vintage_comment("abc").starts_with(VINTAGE_PREFIX));
        assert!(build_vintage_comment().starts_with(VINTAGE_PREFIX));

        let this_build = vintage_comment("abc");
        let other_build = format!("{VINTAGE_PREFIX}0.0.0_other from manifest sha256:abc\n");
        let a = format!(
            "# Generated by interflow-cli — x\n{this_build}server {{\n    listen 443;\n}}\n"
        );
        let b = format!(
            "# Generated by interflow-cli — x\n{other_build}server {{\n    listen 443;\n}}\n"
        );
        assert_ne!(a, b, "fixture: the vintage lines differ");
        assert_eq!(strip_vintage(&a), strip_vintage(&b));
        assert!(!strip_vintage(&a).contains("rendered by"));

        let moved = b.replace("listen 443", "listen 8443");
        assert_ne!(
            strip_vintage(&a),
            strip_vintage(&moved),
            "a content difference survives the strip"
        );
        let with_unit_vintage = format!("{}[Unit]\n", build_vintage_comment());
        assert_eq!(strip_vintage(&with_unit_vintage), "[Unit]\n");
    }
}
