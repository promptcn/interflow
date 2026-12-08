//! Atomic publication of a pack directory — the one write path every
//! installer, rotate and apply uses.
//!
//! Before this module the writers each rolled their own. [`super::render`]
//! wrote straight into the target — file by file, `SHA256SUMS` last — so for
//! the whole write window the directory failed every loader's digest check,
//! a failure midway left a live pack mixed old and new, and files a
//! re-render no longer issued (a removed workspace's ingress credential)
//! stayed on disk and were blessed into the new manifest. The install swap
//! carried `state/` but not the audit ledger, set key permissions on the
//! live tree after the move, and had no rollback between its two renames.
//!
//! The contract here:
//!
//! 1. **Nothing touches the target until the replacement is complete and
//!    validated.** Callers render, copy or unpack into [`stage`]'s sibling
//!    directory; [`publish`] validates the staged tree with the same strict
//!    loader every boot path uses, and only then swaps. A failed render or
//!    an invalid pack leaves the live pack byte-for-byte intact.
//! 2. **The staged tree is built from scratch**, so it carries exactly what
//!    the new render issues — a stale file cannot survive a re-render.
//! 3. **The node-local lineage travels with the install**: `state/` (the
//!    credential ledger, the accepted-policy channel, CRL snapshots, ACME)
//!    and the audit ledger family are copied from the current target onto
//!    the staged tree before validation. Dropping them resets a hub's
//!    serving to the embedded snapshot (the 2026-10-07 reset bug); they are
//!    the node's own state, not the signed pack's content.
//! 4. **The swap is two renames with a rollback**: target →
//!    `<target>.previous`, staged → target; if the second fails the first is
//!    undone. [`BackupPolicy`] then keeps the previous install for manual
//!    rollback, or discards it (a reproducible build artifact).
//! 5. Per-machine posture settles in staging, after the lineage carry and
//!    before the tree is live: key permissions are tightened (`*.key` →
//!    0600) and ownership settles per [`Ownership`]. The order is load
//!    bearing — the carry is executed by the publishing process (root
//!    under `sudo node install`), so a settle placed before it leaves the
//!    carried `state/` and audit ledger root-owned on the live tree
//!
//! Two renames are the cross-platform atomic directory replacement (there is
//! no portable exchange); the window between them is microseconds, and every
//! first-party writer quiesces the consumer first — the GUI stops the node
//! before an update, `node install` stops the unit before the swap.
//!
//! `plan apply` and `rotate --out` deliberately do not: replacing a live
//! directory under a running node is what they are for. There the lineage is
//! copied in the instant before the swap, so a runtime write landing in the
//! old tree during that copy stays with the backup (`Keep`) or is dropped
//! (`Discard`). What writes there is re-derivable by construction — a CRL
//! snapshot is pulled again on the next tick, and a renewal ledger update in
//! a millisecond window leaves the node on its previous, still-valid
//! sequence — and the node restarts onto the new tree right after.

use super::load::is_audit_ledger;
use super::{CredentialPack, Error, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// What happens to the install a publish replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupPolicy {
    /// The previous install stays at `<target>.previous` (one generation —
    /// an older backup is replaced) for manual rollback: the posture of
    /// every install-shaped write.
    Keep,
    /// The previous install is removed once the new one is in place — for a
    /// target that is a reproducible build artifact (`plan apply`'s dist
    /// tree re-renders from the manifest; rollback is a re-render).
    Discard,
}

/// Who the published tree belongs to once it is live — settled in staging,
/// after the lineage carry and before validation, the same posture slot as
/// key tightening.
///
/// A required argument of [`publish`]: every writer must answer the
/// ownership question in its types, so a system install cannot express
/// "publish without settling ownership". The 2026-11-29 regression was
/// exactly a settle that missed the carried lineage — the chown ran before
/// the carry, so `sudo node install` put `state/` and the audit ledger on
/// the live tree as `root:root` and the service user's audit sink died on
/// EACCES at startup.
#[derive(Debug, Clone, Copy)]
pub enum Ownership {
    /// The publishing process keeps the tree. Every unprivileged writer —
    /// `plan apply` on the operator machine, the GUI's update, the sealed
    /// installer — runs as the same user the tree serves.
    Caller,
    /// The whole staged tree — the fresh render AND the carried lineage —
    /// is given to this uid/gid before it goes live: the systemd layout's
    /// service user. The caller resolves the name to numbers; this crate
    /// deliberately knows nothing of system users (it does not depend on
    /// interflow-core or system tooling).
    #[cfg(unix)]
    Service { uid: u32, gid: u32 },
}

/// A sibling directory a caller fills before [`publish`] swaps it into
/// place.
///
/// call (two publishes in one process never share a staging directory).
///
/// Unpublished on drop: any early return — a failed render, a failed
/// validation, a panic — leaves no staging behind.
#[derive(Debug)]
pub struct StagingDir {
    root: PathBuf,
    pack: PathBuf,
    consumed: bool,
}

impl StagingDir {
    /// Where the caller renders / copies / unpacks the pack about to be
    /// published. Not created by [`stage`]: the renderers and the sealed
    /// installer each create it themselves, and `sealed::install` refuses a
    /// target that already exists.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.pack
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.consumed {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

/// Process-wide uniqueness for staging names (the pid scopes other
/// processes).
static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Opens a staging directory beside `target` — same filesystem, so the
/// final move is a rename.
pub fn stage(target: &Path) -> Result<StagingDir> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    stage_in(parent)
}

/// [`stage`] for a caller that learns the target's name only from the pack
/// it is about to stage (`node install` derives the directory from the
/// staged pack's kind and node).
pub fn stage_in(parent: &Path) -> Result<StagingDir> {
    std::fs::create_dir_all(parent).map_err(|e| Error::Io {
        path: parent.display().to_string(),
        source: e,
    })?;
    let root = parent.join(format!(
        ".staging-publish-{}-{}",
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if root.exists() {
        std::fs::remove_dir_all(&root).map_err(|e| Error::Io {
            path: root.display().to_string(),
            source: e,
        })?;
    }
    std::fs::create_dir(&root).map_err(|e| Error::Io {
        path: root.display().to_string(),
        source: e,
    })?;
    Ok(StagingDir {
        pack: root.join("pack"),
        root,
        consumed: false,
    })
}

/// Publishes the staged tree at `staging.path()` into `target`: carry the
/// current install's lineage → settle ownership → validate → tighten keys
/// → swap. Returns the pack as installed at `target`.
///
/// On `Err` the target is exactly what it was: every failure before the
/// swap happens in staging, and a failed swap rolls back.
pub fn publish(
    staging: StagingDir,
    target: &Path,
    backup: BackupPolicy,
    ownership: Ownership,
) -> Result<CredentialPack> {
    let (root, staged) = (staging.root.clone(), staging.pack.clone());
    let mut staging = staging;
    let pack = publish_staged(&root, &staged, target, backup, ownership)?;
    staging.consumed = true;
    Ok(pack)
}

fn publish_staged(
    staging_root: &Path,
    staged: &Path,
    target: &Path,
    backup: BackupPolicy,
    ownership: Ownership,
) -> Result<CredentialPack> {
    carry_lineage(target, staged)?;
    // After the carry by construction: the copied lineage is created by
    // this process, so settling before the carry would miss exactly those
    // files (the 2026-11-29 regression). The two steps live in one
    // function — a refactor cannot reorder them apart.
    settle_ownership(staged, ownership)?;
    // The gate: the same strict funnel every boot path uses, run on the
    // tree about to go live. A pack that fails here never reaches the
    // target, so "it installed but cannot start" cannot happen.
    let mut pack = CredentialPack::load_runtime(staged).map_err(|e| {
        Error::pack(format!(
            "refusing to publish the pack staged at {} (nothing was swapped in)",
            staged.display()
        ))
        .with_source(e)
    })?;
    super::sealed::tighten_dir(staged)?;
    let staged = staged.to_path_buf();
    swap_with(target, backup, || std::fs::rename(&staged, target))?;
    let _ = std::fs::remove_dir_all(staging_root);
    target.clone_into(&mut pack.dir);
    Ok(pack)
}

/// Copies the current install's node-local lineage onto the staged tree.
/// File-by-file overwrite, so the live install's lineage wins over whatever
/// the source tree carried (a copied live pack brings its own `state/`;
/// the target's is the one that matters — the order `node install` always
/// used).
fn carry_lineage(target: &Path, staged: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(target) else {
        return Ok(()); // no current install: nothing to carry
    };
    for entry in entries {
        let entry = entry.map_err(|e| Error::Io {
            path: target.display().to_string(),
            source: e,
        })?;
        let name = entry.file_name();
        let from = entry.path();
        let to = staged.join(&name);
        let carried = if name == "state" {
            interflow_util::copy_dir_recursive(&from, &to)
        } else if is_audit_ledger(&name.to_string_lossy()) {
            std::fs::copy(&from, &to).map(|_| ())
        } else {
            Ok(())
        };
        carried.map_err(|e| Error::Io {
            path: from.display().to_string(),
            source: e,
        })?;
    }
    Ok(())
}

/// Settles the staged tree's ownership — after the carry, so the copied
/// lineage is covered too: files created by `fs::copy` belong to the
/// publishing process (root under `sudo node install`), and a settle
/// placed before the carry would leave exactly those files root-owned on
/// the live tree (the 2026-11-29 regression).
#[cfg(unix)]
fn settle_ownership(staged: &Path, ownership: Ownership) -> Result<()> {
    let Ownership::Service { uid, gid } = ownership else {
        return Ok(()); // the caller keeps the tree: nothing to settle
    };
    fn walk(dir: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
        std::os::unix::fs::chown(dir, Some(uid), Some(gid))?;
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(&path, uid, gid)?;
            } else {
                std::os::unix::fs::chown(&path, Some(uid), Some(gid))?;
            }
        }
        Ok(())
    }
    walk(staged, uid, gid).map_err(|e| Error::Io {
        path: staged.display().to_string(),
        source: e,
    })
}

/// Off unix there is no ownership to transfer (the service-install face is
/// Linux-shaped; `Ownership::Service` is unix-only, so only `Caller` can
/// be constructed and settling is a no-op). The fallible shape is the unix
/// contract callers compile against.
#[cfg(not(unix))]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
fn settle_ownership(_staged: &Path, _ownership: Ownership) -> Result<()> {
    Ok(())
}

/// `<target>` → sibling `<target>.previous` (same parent, same filesystem).
#[must_use]
pub fn previous_path(target: &Path) -> PathBuf {
    let name = format!(
        "{}.previous",
        target
            .file_name()
            .map_or_else(|| "pack".into(), |n| n.to_string_lossy().into_owned())
    );
    target.parent().unwrap_or_else(|| Path::new(".")).join(name)
}

/// Two renames with a rollback. No current install: one rename. A current
/// install: it moves to `<target>.previous` (replacing an older backup —
/// retention is one generation), the staged tree takes its place, and a
/// failed second rename puts the previous install back.
fn swap_with(
    target: &Path,
    backup: BackupPolicy,
    install_new: impl FnOnce() -> std::io::Result<()>,
) -> Result<()> {
    if !target.exists() {
        return install_new().map_err(|e| Error::Io {
            path: target.display().to_string(),
            source: e,
        });
    }
    let previous = previous_path(target);
    if previous.exists() {
        std::fs::remove_dir_all(&previous).map_err(|e| Error::Io {
            path: previous.display().to_string(),
            source: e,
        })?;
    }
    std::fs::rename(target, &previous).map_err(|e| Error::Io {
        path: target.display().to_string(),
        source: e,
    })?;
    if let Err(failed) = install_new() {
        return match std::fs::rename(&previous, target) {
            Ok(()) => Err(Error::Io {
                path: target.display().to_string(),
                source: failed,
            }),
            Err(rollback) => Err(Error::pack(format!(
                "publishing {} failed ({failed}) and putting the previous install back \
                 failed too ({rollback}) — it is intact at {}",
                target.display(),
                previous.display()
            ))),
        };
    }
    if backup == BackupPolicy::Discard
        && let Err(e) = std::fs::remove_dir_all(&previous)
    {
        // The publish itself succeeded; a leftover backup is skipped by every
        // pack inventory, so this is a warning, never a failure.
        tracing::warn!(
            "could not discard the superseded pack {}: {e}",
            previous.display()
        );
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::issuance::IssuerStore;
    use crate::manifest::Manifest;
    use crate::pack::render::AgentCredentialPack;
    use crate::pack::stamp::{PackRelation, PackStamp};

    fn manifest_text() -> String {
        r#"
[realm]
id = "promptcn"
control_endpoint = "relay.example.com:16666"
[identity]
leaf_ttl = "24h"
[registrar]
endpoint = "https://registrar.example.com"
[ingress.edge]
workspaces = ["main"]
[agent.desktop]
workspace = "main"
[[agent.desktop.services]]
id = "web"
address = "127.0.0.1:8080"
[[route]]
host = "web.example.com"
service = "main/desktop/web"
[workspace.main]
"#
        .to_owned()
    }

    struct Fixture {
        issuer: IssuerStore,
        manifest: Manifest,
    }

    fn fixture() -> (tempfile::TempDir, Fixture) {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = IssuerStore::open(tmp.path().join("issuer"));
        issuer.ensure_realm().unwrap();
        issuer.ensure_workspace("main").unwrap();
        issuer.ensure_policy_key().unwrap();
        let manifest = Manifest::parse(&manifest_text()).unwrap();
        (tmp, Fixture { issuer, manifest })
    }

    /// Renders `generation` of the fixture's agent pack into `target` the
    /// way every writer now does: stage → render → publish. Tests publish
    /// as the caller (the unprivileged posture); the ownership settle's
    /// own tests pass their `Ownership` explicitly.
    fn render_into(
        fx: &Fixture,
        generation: u64,
        target: &Path,
        backup: BackupPolicy,
    ) -> CredentialPack {
        let staging = stage(target).unwrap();
        AgentCredentialPack::render(
            &fx.issuer,
            &fx.manifest,
            "desktop",
            generation,
            staging.path(),
        )
        .unwrap();
        publish(staging, target, backup, Ownership::Caller).unwrap()
    }

    #[test]
    fn fresh_publish_installs_a_loadable_pack_and_leaves_no_staging() {
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let packs = root.path().join("packs");
        let target = packs.join("agent-desktop");
        let pack = render_into(&fx, 1, &target, BackupPolicy::Keep);
        assert_eq!(
            pack.dir, target,
            "the returned pack is anchored at the target"
        );
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            pack.stamp(),
            "the target loads as the pack publish returned"
        );
        assert!(
            !packs.join("agent-desktop.previous").exists(),
            "nothing was replaced"
        );
        assert!(
            std::fs::read_dir(&packs).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')),
            "no staging directory survives a publish"
        );
    }

    /// A re-render replaces the tree wholesale: the install is the new
    /// generation, the previous one sits at `<target>.previous` with its own
    /// content intact, and the node-local lineage — `state/` AND the audit
    /// ledger family — traveled to the new install (not into the backup
    /// alone).
    #[test]
    fn republish_swaps_wholesale_keeps_previous_and_carries_the_lineage() {
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent-desktop");
        let first = render_into(&fx, 1, &target, BackupPolicy::Keep);

        // What a running node writes into its pack root.
        std::fs::create_dir_all(target.join("state/credentials/sequences/3")).unwrap();
        std::fs::write(
            target.join("state/credentials/current.json"),
            b"{\"sequence\":3}",
        )
        .unwrap();
        std::fs::write(
            target.join("state/credentials/sequences/3/agent-main.crt"),
            b"leaf",
        )
        .unwrap();
        std::fs::create_dir_all(target.join("state/policy")).unwrap();
        std::fs::write(target.join("state/policy/policy.toml"), b"accepted").unwrap();
        std::fs::write(target.join("audit.jsonl"), b"{\"a\":1}\n").unwrap();
        std::fs::write(
            target.join("audit-20261103T000000Z-0000000000000001.jsonl.gz"),
            b"gz",
        )
        .unwrap();
        std::fs::write(target.join("smuggled.txt"), b"not part of any render").unwrap();

        let second = render_into(&fx, 2, &target, BackupPolicy::Keep);
        assert_eq!(
            first.stamp().relation(&second.stamp()),
            PackRelation::Advanced
        );
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            second.stamp()
        );

        for carried in [
            "state/credentials/current.json",
            "state/credentials/sequences/3/agent-main.crt",
            "state/policy/policy.toml",
            "audit.jsonl",
            "audit-20261103T000000Z-0000000000000001.jsonl.gz",
        ] {
            assert!(
                target.join(carried).is_file(),
                "lineage file {carried} must travel with the install"
            );
        }
        // The staged tree is built from scratch: a file no render issued
        // does not survive into the new install.
        assert!(
            !target.join("smuggled.txt").exists(),
            "a re-render never carries stale files over"
        );

        let previous = previous_path(&target);
        assert!(
            previous.join("pack.toml").is_file(),
            "the previous install is kept"
        );
        assert_eq!(
            PackStamp::probe(&previous),
            Some(first.stamp()),
            "the backup is the previous content, not a copy of the new one"
        );
        assert!(
            previous.join("smuggled.txt").is_file(),
            "the old tree is archived as it was"
        );

        // Retention is one generation: a third publish replaces the backup.
        let third = render_into(&fx, 3, &target, BackupPolicy::Keep);
        assert_eq!(
            CredentialPack::load_runtime(&previous).unwrap().stamp(),
            second.stamp()
        );
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            third.stamp()
        );
    }

    /// The build-artifact posture: the dist tree re-renders from the
    /// manifest, so `plan apply` publishes with `Discard` — atomic and
    /// wholesale, but no `.previous` beside the base packs.
    #[test]
    fn discard_leaves_no_backup() {
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent-desktop");
        render_into(&fx, 1, &target, BackupPolicy::Discard);
        std::fs::create_dir_all(target.join("state")).unwrap();
        std::fs::write(target.join("state/marker"), b"lineage").unwrap();
        render_into(&fx, 2, &target, BackupPolicy::Discard);
        assert!(
            !previous_path(&target).exists(),
            "a discarded backup leaves nothing behind"
        );
        assert_eq!(
            std::fs::read(target.join("state/marker")).unwrap(),
            b"lineage"
        );
    }

    /// The gate: a staged tree that does not load never reaches the target.
    /// The live install stays byte-for-byte, and no staging is left behind.
    #[test]
    fn an_invalid_staged_pack_never_touches_the_target() {
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("packs");
        let target = parent.join("agent-desktop");
        let live = render_into(&fx, 4, &target, BackupPolicy::Keep);
        let before = PackSnapshot::of(&target);

        // A torn render: a file written after SHA256SUMS was sealed.
        {
            let staging = stage(&target).unwrap();
            AgentCredentialPack::render(&fx.issuer, &fx.manifest, "desktop", 5, staging.path())
                .unwrap();
            std::fs::write(staging.path().join("pack.toml"), b"torn").unwrap();
            let err = publish(staging, &target, BackupPolicy::Keep, Ownership::Caller).unwrap_err();
            let text = err.to_string();
            assert!(text.contains("refusing to publish"), "{text}");
        }
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            live.stamp()
        );
        assert_eq!(
            PackSnapshot::of(&target),
            before,
            "the live install is byte-for-byte intact"
        );
        assert!(!previous_path(&target).exists(), "nothing was swapped");
        assert_eq!(
            std::fs::read_dir(&parent).unwrap().count(),
            1,
            "the staging directory is gone"
        );
    }

    /// A failed second rename puts the previous install back, so the live
    /// slot is never left empty by a failed swap.
    #[test]
    fn a_failed_swap_rolls_back_to_the_previous_install() {
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent-desktop");
        let live = render_into(&fx, 1, &target, BackupPolicy::Keep);
        let staging = stage(&target).unwrap();
        AgentCredentialPack::render(&fx.issuer, &fx.manifest, "desktop", 2, staging.path())
            .unwrap();

        let err = swap_with(&target, BackupPolicy::Keep, || {
            Err(std::io::Error::other("injected: the second rename failed"))
        })
        .unwrap_err();
        let chain = interflow_util::format_chain(&err);
        assert!(
            chain.contains("injected"),
            "the failure is reported, cause included: {chain}"
        );
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            live.stamp(),
            "the previous install is back in the live slot"
        );
        assert!(
            !previous_path(&target).exists(),
            "the rollback consumed the backup path"
        );
    }

    /// Private keys land tight: the posture is applied in staging, so the
    /// tree is never live with a loose key — whatever the renderer wrote.
    #[cfg(unix)]
    #[test]
    fn keys_are_tightened_before_the_tree_is_live() {
        use std::os::unix::fs::PermissionsExt;
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent-desktop");
        let staging = stage(&target).unwrap();
        AgentCredentialPack::render(&fx.issuer, &fx.manifest, "desktop", 1, staging.path())
            .unwrap();
        let key = staging.path().join("identity/agent-main.key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        publish(staging, &target, BackupPolicy::Keep, Ownership::Caller).unwrap();
        let mode = std::fs::metadata(target.join("identity/agent-main.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// `Ownership::Caller` is neutral: the tree keeps the publishing user
    /// (every unprivileged writer), and the settle slot does not disturb
    /// the tighten posture.
    #[cfg(unix)]
    #[test]
    fn caller_ownership_leaves_the_tree_alone() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("agent-desktop");
        let staging = stage(&target).unwrap();
        AgentCredentialPack::render(&fx.issuer, &fx.manifest, "desktop", 1, staging.path())
            .unwrap();
        let key = staging.path().join("identity/agent-main.key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let staged_uid = std::fs::metadata(staging.path()).unwrap().uid();
        publish(staging, &target, BackupPolicy::Keep, Ownership::Caller).unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().uid(),
            staged_uid,
            "Caller settles nothing: the publishing user keeps the tree"
        );
        let mode = std::fs::metadata(target.join("identity/agent-main.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "the tighten posture is intact behind the settle slot"
        );
    }

    /// The ownership settle is a publish-time posture with the same failure
    /// contract as every pre-swap step: when it fails (an unprivileged
    /// process cannot give files away — EPERM here), nothing is swapped,
    /// the live install stays byte-for-byte, and no staging survives.
    #[cfg(unix)]
    #[test]
    fn settle_failure_leaves_the_target_untouched() {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/").unwrap().uid() == 0 {
            eprintln!(
                "skipping: root can chown to anyone; the EPERM path needs an \
                       unprivileged run (the root container job covers the root side)"
            );
            return;
        }
        let (_guard, fx) = fixture();
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("packs");
        let target = parent.join("agent-desktop");
        let live = render_into(&fx, 1, &target, BackupPolicy::Keep);
        let before = PackSnapshot::of(&target);

        let staging = stage(&target).unwrap();
        AgentCredentialPack::render(&fx.issuer, &fx.manifest, "desktop", 2, staging.path())
            .unwrap();
        let err = publish(
            staging,
            &target,
            BackupPolicy::Keep,
            Ownership::Service { uid: 99, gid: 99 },
        )
        .unwrap_err();
        let chain = interflow_util::format_chain(&err);
        assert!(
            chain.contains("denied") || chain.contains("not permitted"),
            "the EPERM is reported, cause included: {chain}"
        );
        assert_eq!(
            CredentialPack::load_runtime(&target).unwrap().stamp(),
            live.stamp()
        );
        assert_eq!(
            PackSnapshot::of(&target),
            before,
            "the live install is byte-for-byte intact"
        );
        assert!(!previous_path(&target).exists(), "nothing was swapped");
        assert_eq!(
            std::fs::read_dir(&parent).unwrap().count(),
            1,
            "the staging directory is gone"
        );
    }

    /// A byte-level picture of a pack directory, for "untouched" assertions.
    #[derive(Debug, PartialEq, Eq)]
    struct PackSnapshot(Vec<(String, Vec<u8>)>);

    impl PackSnapshot {
        fn of(dir: &Path) -> Self {
            let files = interflow_util::walk_sorted(dir)
                .unwrap()
                .into_iter()
                .filter(|e| !e.is_dir)
                .map(|e| {
                    let bytes = std::fs::read(dir.join(&e.rel)).unwrap();
                    (e.rel, bytes)
                })
                .collect();
            Self(files)
        }
    }
}
