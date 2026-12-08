//! `interflow-cli realm add` — one-command realm provisioning.
//!
//! The ceremony it collapses (manifest template → issuer store → backup
//! identity → CA/policy material → rendered dist) is the same sequence
//! `setup` + `plan apply` perform by hand; this command owns the
//! deployment-tree layout (`<root>/<realm>/interflow.toml|issuer|dist`),
//! refuses to clobber an existing realm, validates the declaration and
//! the host's listener addresses against every sibling deployment, and
//! then runs the normal apply funnel. One realm still means one manifest,
//! one issuer store and (per process) one realm.

use crate::plan::{self, BackupInitOptions};
use interflow_core::error::{InterflowError, Result};
use interflow_identity::manifest::Manifest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Which product face the new realm targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealmFace {
    /// Public domain → LAN (an ingress + expose agents).
    Expose,
    /// Site-to-site mesh (a hub + mesh agents).
    Mesh,
}

/// Inputs for [`add`].
#[derive(Debug, Clone)]
pub struct RealmAdd {
    /// Realm id — also the deployment folder name.
    pub realm: String,
    /// Deployments root (one folder per realm).
    pub root: PathBuf,
    pub face: RealmFace,
    pub control_endpoint: String,
    pub registrar_endpoint: String,
    pub host: String,
    pub agent: String,
    pub service: String,
    pub service_address: String,
    pub hub_name: String,
    pub hub_endpoint: String,
    /// Run the apply funnel after writing the manifest (the default). With
    /// `false` only the tree + manifest are created.
    pub apply: bool,
    /// Permit a listener address another sibling deployment already
    /// declares (realms on different hosts share an operator machine's
    /// deployment root). The check is a same-host assumption, so the
    /// escape hatch is explicit.
    pub allow_address_reuse: bool,
    pub backup: BackupInitOptions,
}

/// Provisions one realm and returns the operator-facing lines.
pub async fn add(opts: &RealmAdd) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let dir = opts.root.join(&opts.realm);
    let manifest_path = dir.join("interflow.toml");
    if dir.exists() {
        return Err(InterflowError::config(format!(
            "{} already exists — realm {:?} is already provisioned (a new realm is a new \
             identity; pick another id or retire the existing tree first)",
            dir.display(),
            opts.realm
        )));
    }
    let template = match opts.face {
        RealmFace::Expose => plan::setup_template(
            &opts.realm,
            &opts.control_endpoint,
            &opts.registrar_endpoint,
            &opts.host,
            &opts.agent,
            &opts.service,
            &opts.service_address,
        ),
        RealmFace::Mesh => {
            plan::setup_mesh_template(&opts.realm, &opts.hub_name, &opts.hub_endpoint)
        }
    };
    // Validate the declaration and the host's addresses BEFORE creating
    // anything: a refused realm leaves no tree behind.
    let manifest = Manifest::parse(&template).map_err(crate::runtime::pack_error)?;
    check_address_reuse(&opts.root, &dir, &manifest, opts.allow_address_reuse)?;

    std::fs::create_dir_all(&dir)?;
    std::fs::write(&manifest_path, template)?;
    lines.push(format!(
        "✔ realm {} provisioned at {} (manifest {})",
        opts.realm,
        dir.display(),
        manifest_path.display()
    ));

    if opts.apply {
        let report = plan::apply(
            &manifest_path,
            &dir.join("issuer"),
            &dir.join("dist"),
            false,
            &opts.backup,
            false,
        )
        .await?;
        lines.extend(report.lines);
    } else {
        lines.push("  skipped apply (--no-apply): run `interflow-cli plan apply` next".to_owned());
    }
    lines.push(
        "  next: install each node with `interflow-cli node install --pack \
         <dist/packs/<kind>-<node>>`"
            .to_owned(),
    );
    Ok(lines)
}

/// Refuses a listener address another deployment under the same root
/// already declares. The deployment root is one operator machine, not
/// necessarily one target host, so the escape hatch exists.
fn check_address_reuse(
    root: &Path,
    own_dir: &Path,
    manifest: &Manifest,
    allow: bool,
) -> Result<()> {
    if allow {
        return Ok(());
    }
    let own: BTreeMap<(bool, std::net::SocketAddr), String> = manifest
        .listener_addresses()
        .into_iter()
        .filter_map(|(tcp, raw)| raw.parse().ok().map(|addr| ((tcp, addr), raw)))
        .collect();
    let Ok(entries) = std::fs::read_dir(root) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let sibling = entry.path();
        if sibling == own_dir || !sibling.is_dir() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(sibling.join("interflow.toml")) else {
            continue;
        };
        let Ok(other) = Manifest::parse(&text) else {
            continue;
        };
        for (tcp, raw) in other.listener_addresses() {
            let Ok(addr) = raw.parse::<std::net::SocketAddr>() else {
                continue;
            };
            if let Some(own_raw) = own.get(&(tcp, addr)) {
                return Err(InterflowError::config(format!(
                    "listener {} ({own_raw}) is already declared by deployment {} — two \
                     realms on one host cannot bind the same {protocol} address; choose \
                     another port or pass --allow-address-reuse when the realms live on \
                     different hosts",
                    raw,
                    sibling.display(),
                    protocol = if tcp { "TCP" } else { "UDP" },
                )));
            }
        }
    }
    Ok(())
}

/// The deployment tree's default root.
#[must_use]
pub fn default_root() -> PathBuf {
    crate::deployment::deployments_root()
}

/// The manifest path inside a realm's deployment tree.
#[must_use]
pub fn manifest_path(root: &Path, realm: &str) -> PathBuf {
    root.join(realm).join("interflow.toml")
}
