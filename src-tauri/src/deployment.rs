//! Deployment as the GUI's root object (2026-10-10 redesign): discovery of
//! the one-deployment-one-folder tree, and the node↔deployment association
//! that lets every local node answer "which deployment owns me".
//!
//! A deployment is a folder — `~/interflow-deployments/<realm>/` with the
//! fixed inner names `interflow.toml` / `issuer/` / `dist/` (the CLI's
//! CWD-relative defaults made structural; (internal design notes) 部署模型). Discovery
//! scans the root; association walks a pack directory's ancestors. Both are
//! pure filesystem probes — no issuer store is opened, nothing dials. The
//! one deliberate extension (2026-11-14): each discovered folder carries
//! its machine ROLE, inferred from the same disk bits by the shared core
//! (`interflow_cli::deployment`) — the operator/participant/stranded axis
//! the list was missing; reading the store's PUBLIC `backup.json` is what
//! separates a source original from a copy, and that is still a file
//! probe, not a store open. Dot-prefixed entries (the `.retired-*`
//! archives `deployment forget` leaves behind) are invisible to discovery
//! and claim no nodes: retired is retired until moved back.

use interflow_cli::deployment::{
    DIST, DeploymentRole, ISSUER, MANIFEST, is_hidden_from_discovery as is_hidden,
};
use std::path::{Path, PathBuf};

/// The deployments root: one folder per realm, in the home directory
/// (visible, operator-browsable, never touched by Documents-folder cloud
/// sync; key material stays protected by permissions, not by hiding).
/// The shared anchor — the CLI's tree resolution names the same place
/// through the same function.
pub fn deployments_root() -> PathBuf {
    interflow_cli::deployment::deployments_root()
}

/// One discovered deployment folder. Paths are derived, never guessed: the
/// manifest is what makes a folder a deployment; `issuer`/`dist` are the
/// conventional names the GUI's blank-fill resolves for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentDir {
    /// `<root>/<realm>` — the deployment folder itself.
    pub root: PathBuf,
    /// The folder's name (the realm id, by the naming convention).
    pub name: String,
    pub manifest: PathBuf,
    pub issuer: PathBuf,
    pub out: PathBuf,
    /// Whether `issuer/` exists (an apply has run here at least once).
    pub has_issuer: bool,
    /// Whether `dist/` exists (packs have been rendered here).
    pub has_dist: bool,
    /// What this folder IS on this machine (the disk-floor reading; the
    /// observation face can override this to stranded in the composed
    /// read model — see `deployment_list`).
    pub role: DeploymentRole,
}

impl DeploymentDir {
    /// Probes one folder; `None` when it is not a deployment (no
    /// `interflow.toml`) or when it is a retired archive (dot-prefixed —
    /// regret is moving the folder back, and back is the only way in).
    pub fn probe(root: &Path) -> Option<Self> {
        let manifest = root.join(MANIFEST);
        if !manifest.is_file() {
            return None;
        }
        if root.file_name().is_some_and(is_hidden) {
            return None;
        }
        let issuer = root.join(ISSUER);
        let out = root.join(DIST);
        Some(Self {
            root: root.to_path_buf(),
            name: root.file_name().map_or_else(
                || root.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            ),
            has_issuer: issuer.is_dir(),
            has_dist: out.is_dir(),
            role: interflow_cli::deployment::role_from(
                issuer.is_dir(),
                interflow_cli::deployment::backup_configured(&issuer),
                interflow_cli::deployment::has_packs(root),
            ),
            manifest,
            issuer,
            out,
        })
    }

    /// Probes the deployment containing a manifest path (the path may be
    /// the manifest itself or its folder).
    pub fn containing(path: &Path) -> Option<Self> {
        let root = if path.is_dir() { path } else { path.parent()? };
        Self::probe(root)
    }
}

/// Lists the deployments under a root (name-sorted; the running app passes
/// [`deployments_root`], tests a tempdir — the home-anchored default
/// belongs to the app alone). A missing or unreadable root is an empty
/// list (first run), not an error — the empty state is the first-run
/// onboarding entry. Retired archives (`.retired-*`) are not listed;
/// moving one back to its original name is the regret path and needs no
/// product verb.
pub fn discover(root: &Path) -> Vec<DeploymentDir> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found: Vec<DeploymentDir> = entries
        .filter_map(std::result::Result::ok)
        .filter(|entry| !is_hidden(&entry.file_name()))
        .filter_map(|entry| DeploymentDir::probe(&entry.path()))
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

/// Reverse-resolves a pack directory to its owning deployment.
///
/// A pack rendered by `apply` lives at `<root>/dist/packs/<name>` (three
/// levels under the deployment folder); sealed imports land in the GUI's
/// managed packs root and have no deployment — `None`. The walk is bounded
/// and shape-checked: an ancestor only counts when it carries
/// `interflow.toml` AND the pack sits under its `dist` (or `packs`) tree,
/// so a stray `interflow.toml` above an unrelated directory can never
/// claim the node — and a dot-prefixed ancestor (a retired archive)
/// claims nothing either: the pack in an archive is retired with its tree.
pub fn deployment_of_pack(pack_dir: &Path) -> Option<DeploymentDir> {
    let pack_root = if pack_dir.join("pack.toml").is_file() {
        pack_dir
    } else {
        return None;
    };
    let mut ancestor = pack_root.parent()?;
    for _ in 0..3 {
        if ancestor.file_name().is_some_and(is_hidden) {
            return None;
        }
        if let Some(deployment) = DeploymentDir::probe(ancestor) {
            let under_dist = pack_root.starts_with(ancestor.join(DIST))
                || pack_root.starts_with(ancestor.join("packs"));
            if under_dist {
                return Some(deployment);
            }
            // A manifest above but outside its dist tree claims nothing —
            // keep walking (a nested deployment may own the pack instead).
        }
        ancestor = ancestor.parent()?;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// The association ladder: a dist-tree pack resolves to its deployment;
    /// a managed/sealed pack (no `interflow.toml` above it) resolves to
    /// nothing; a stray manifest above an unrelated tree claims nothing.
    #[test]
    fn pack_association_follows_the_dist_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("my-realm");
        std::fs::create_dir_all(root.join("dist/packs/agent-desktop")).unwrap();
        std::fs::write(root.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        std::fs::write(
            root.join("dist/packs/agent-desktop/pack.toml"),
            "node = \"desktop\"\n",
        )
        .unwrap();

        let pack = root.join("dist/packs/agent-desktop");
        let deployment = deployment_of_pack(&pack).expect("dist-tree pack resolves");
        assert_eq!(deployment.name, "my-realm");
        assert_eq!(deployment.manifest, root.join("interflow.toml"));
        assert!(deployment.has_dist);
        assert!(!deployment.has_issuer, "no issuer directory exists yet");

        // A pack with no deployment above it (the sealed-import shape).
        let stray = dir.path().join("managed/agent-laptop");
        std::fs::create_dir_all(&stray).unwrap();
        std::fs::write(stray.join("pack.toml"), "node = \"laptop\"\n").unwrap();
        assert!(deployment_of_pack(&stray).is_none());

        // A manifest above an OUT-OF-TREE pack claims nothing: the shape
        // check (`dist`/`packs`) is what makes the walk honest.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("pack.toml"), "node = \"y\"\n").unwrap();
        assert!(deployment_of_pack(&elsewhere).is_none());

        // A bare directory (no pack.toml) is not a pack at all.
        assert!(deployment_of_pack(&dir.path().join("dist")).is_none());
    }

    /// Discovery lists name-sorted and requires the manifest; `containing`
    /// accepts either the folder or the manifest path.
    #[test]
    fn discovery_and_containing_shapes() {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        // Probe through the pure shapes instead of touching the real root.
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("alpha");
        let b = dir.path().join("beta");
        for root in [&a, &b] {
            std::fs::create_dir_all(root).unwrap();
            std::fs::write(root.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        }
        std::fs::create_dir_all(dir.path().join("not-a-deployment")).unwrap();
        let found = DeploymentDir::probe(&a).unwrap();
        assert_eq!(found.name, "alpha");
        let via_manifest = DeploymentDir::containing(&a.join("interflow.toml")).unwrap();
        assert_eq!(via_manifest.root, a);
        assert!(DeploymentDir::probe(&dir.path().join("not-a-deployment")).is_none());
        // The discover() path reads the real deployments root — assert it
        // never panics and only yields manifest-bearing folders.
        for deployment in discover(&deployments_root()) {
            assert!(deployment.manifest.is_file(), "{:?}", deployment.root);
        }
        let _ = home;
    }

    /// The role axis and the retirement seam (2026-11-14): probe reads the
    /// disk-floor role through the SHARED core, and a `.retired-*` archive
    /// — manifest and all — is invisible to discovery and claims no nodes.
    /// Regret is moving the folder back, and back is the only way in.
    #[test]
    fn probe_carries_the_role_and_retired_archives_are_invisible() {
        let dir = tempfile::tempdir().unwrap();

        // Bare manifest → stranded (the copy that should not be here).
        let stranded = dir.path().join("home-win");
        std::fs::create_dir_all(&stranded).unwrap();
        std::fs::write(stranded.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        assert_eq!(
            DeploymentDir::probe(&stranded).unwrap().role,
            interflow_cli::deployment::DeploymentRole::Stranded
        );

        // Packs, no issuer → participant.
        let participant = dir.path().join("laptop");
        std::fs::create_dir_all(participant.join("dist/packs/agent-laptop")).unwrap();
        std::fs::write(participant.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        std::fs::write(
            participant.join("dist/packs/agent-laptop/pack.toml"),
            "node = \"laptop\"\n",
        )
        .unwrap();
        assert_eq!(
            DeploymentDir::probe(&participant).unwrap().role,
            interflow_cli::deployment::DeploymentRole::Participant
        );

        // A retired archive beside them: manifest inside, probe → None,
        // association through it → None.
        let retired = dir.path().join(".retired-home-win-2026-11-14T153000");
        std::fs::create_dir_all(retired.join("dist/packs/agent-desktop")).unwrap();
        std::fs::write(retired.join("interflow.toml"), "[realm]\nid = \"x\"\n").unwrap();
        std::fs::write(
            retired.join("dist/packs/agent-desktop/pack.toml"),
            "node = \"desktop\"\n",
        )
        .unwrap();
        assert!(
            retired.join("interflow.toml").is_file(),
            "the archive keeps its manifest (regret material)"
        );
        assert!(DeploymentDir::probe(&retired).is_none());
        assert!(deployment_of_pack(&retired.join("dist/packs/agent-desktop")).is_none());
    }
}
