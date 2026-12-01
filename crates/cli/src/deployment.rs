//! Deployment-folder lifecycle on THIS machine: the machine-role inference
//! that tells one `interflow.toml`-bearing folder from another, and `forget`
//! — the explicit local inverse of open/import.
//!
//! The same folder shape is three different things depending on which
//! machine holds it: the realm's source original on the operator machine
//! (issuer + configured backup + dist tree), dead weight on a participant
//! (packs, no issuer), a poison copy on a stranded machine (the home-win
//! form — a manifest with a self-minted dead-anchor issuer that dials the
//! hub forever). The GUI listed them all with the same face and offered no
//! exit; this module is the vocabulary and the verb that close that gap
//!
//! Everything here is a pure filesystem probe — no issuer store is opened,
//! nothing dials (the same discipline as the GUI's discovery layer). The
//! one exception is `backup::config`, which READS the store's public
//! `backup.json`; a store whose backups are not running is not the realm's
//! provenance, so the operator-role ladder refuses to say "operator" from
//! a file it cannot trust.
//!
//! The tree-resolution rung (2026-11-15, roster rung 2026-11-17):
//! [`resolve_deployment_tree`] answers "which deployment does this command
//! run against" — the caller's root argument, else the current directory's
//! nearest manifest-bearing ancestor, else (when the command already names
//! an agent) the one tree whose manifest roster declares that name, else
//! the single tree under the deployments root. Zero or multiple
//! candidates are errors that name them, never a silent first pick — the
//! same "exactly one" standard the upgrade gate reads image identity by.
//! Still pure probing: nothing opens, nothing dials.

use interflow_core::error::{InterflowError, Result};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The manifest is what makes a folder a deployment.
pub const MANIFEST: &str = "interflow.toml";
/// The issuer store's conventional directory.
pub const ISSUER: &str = "issuer";
/// The dist tree's conventional directory (packs render into `dist/packs`).
pub const DIST: &str = "dist";
/// The conventional inner name of a deployment folder's archive.
pub const ARCHIVE_PREFIX: &str = ".retired-";

/// What a deployment folder IS on this machine — the axis the deployment
/// list was missing: one shape, three roles, and only the operator role
/// makes forgetting it a data-loss decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentRole {
    /// Issuer store present WITH a configured backup — the operator
    /// tree's signature. This machine plausibly holds the realm's source
    /// original; forgetting it is an escalated, explicitly confirmed
    /// action (the same discipline as `--allow-downgrade`).
    Operator,
    /// Packs under the tree but no issuer — a participant's copy. The
    /// deployment declares a topology this machine cannot speak for, but
    /// its packs are real work products.
    Participant,
    /// Everything else: a bare manifest, or an issuer with no configured
    /// backup (the self-minted dead-anchor shape). The hub observation
    /// face can strand ANY disk shape — a folder whose own dial reports
    /// trust-mismatch is stranded no matter what it carries.
    Stranded,
}

impl DeploymentRole {
    /// The product vocabulary (never localized, never overridable).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Participant => "participant",
            Self::Stranded => "stranded",
        }
    }
}

/// A folder is a deployment iff it carries `interflow.toml`.
pub fn manifest_present(root: &Path) -> bool {
    root.join(MANIFEST).is_file()
}

/// Whether the issuer store has a CONFIGURED backup — the operator-tree
/// signature.
///
/// The file must exist AND parse: a malformed `backup.json` means backups
/// are not running, and a tree whose backups are not running must not
/// pass for the realm's source original.
pub fn backup_configured(issuer: &Path) -> bool {
    issuer.is_dir() && matches!(interflow_identity::backup::config(issuer), Ok(Some(_)))
}

/// Whether the tree carries at least one pack.
///
/// `dist/packs/<name>/pack.toml`, or the legacy `packs/<name>` placement
/// the association walk accepts.
pub fn has_packs(root: &Path) -> bool {
    [root.join(DIST).join("packs"), root.join("packs")]
        .iter()
        .any(|packs| {
            std::fs::read_dir(packs).is_ok_and(|entries| {
                entries
                    .filter_map(std::result::Result::ok)
                    .any(|entry| entry.path().join("pack.toml").is_file())
            })
        })
}

/// The role ladder from the pure disk bits. The observation face (the
/// GUI's recorded hub verdict) sits ABOVE this ladder — trust-mismatch
/// strands any shape — so this stays the honest disk-floor reading.
#[must_use]
pub const fn role_from(
    has_issuer: bool,
    backup_configured: bool,
    has_packs: bool,
) -> DeploymentRole {
    if has_issuer && backup_configured {
        DeploymentRole::Operator
    } else if !has_issuer && has_packs {
        DeploymentRole::Participant
    } else {
        DeploymentRole::Stranded
    }
}

/// The disk-floor role of one folder; `None` when it is not a deployment
/// at all.
#[must_use]
pub fn role_of(root: &Path) -> Option<DeploymentRole> {
    if !manifest_present(root) {
        return None;
    }
    Some(role_from(
        root.join(ISSUER).is_dir(),
        backup_configured(&root.join(ISSUER)),
        has_packs(root),
    ))
}

/// The deployments root: one folder per realm, in the home directory.
///
/// Visible, operator-browsable, never touched by Documents-folder cloud
/// sync; key material stays protected by permissions, not by hiding. The
/// GUI's discovery and the CLI's tree resolution name the same place
/// through this one anchor.
pub fn deployments_root() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("interflow-deployments")
}

/// Whether a directory entry is invisible to deployment discovery.
///
/// The dot-prefix is where `forget` parks its archives (`.retired-*`) —
/// an archived folder still contains its manifest, so the shape alone
/// would re-list what was just retired. The GUI's list and the CLI's
/// tree resolution read this one rule.
pub fn is_hidden_from_discovery(entry_name: &OsStr) -> bool {
    entry_name.to_string_lossy().starts_with('.')
}

/// Where a resolved deployment tree came from — the resolution is part of
/// the contract (which realm answers the gate), so the upgrade plan says
/// it out loud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeSource {
    /// The caller named the deployment root on the command line.
    RootArgument,
    /// The working directory sits inside the tree (its nearest
    /// manifest-bearing ancestor).
    CurrentDirectory,
    /// Exactly one discovered tree's manifest roster declares the named
    /// agent (bare or `workspace/`-qualified — the one rule `status wait`
    /// matches by). Unique containment is a mechanical fact, so it
    /// resolves; zero or multiple declarers are errors that name
    /// themselves.
    Roster {
        /// The declaring tree's folder name (the realm id, by the naming
        /// convention) — the plan line names the fact it resolved by.
        tree: String,
    },
    /// Exactly one tree lives under the deployments root — unambiguous,
    /// so it resolves (zero or multiple are errors that name themselves).
    OnlyTree,
}

impl TreeSource {
    /// The plan-line phrase for the resolution narrative.
    pub fn as_str(&self) -> String {
        match self {
            Self::RootArgument => "the deployment root argument".to_owned(),
            Self::CurrentDirectory => "the current directory".to_owned(),
            Self::Roster { tree } => format!("roster: declared in {tree}"),
            Self::OnlyTree => "the only tree under the deployments root".to_owned(),
        }
    }
}

/// One resolved deployment tree: the absolute pair a fleet-facing command
/// needs — which manifest names the hub, which issuer store speaks for
/// the realm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTree {
    /// The tree's root folder (`<root>/interflow.toml` exists).
    pub root: PathBuf,
    pub manifest: PathBuf,
    pub issuer: PathBuf,
    pub source: TreeSource,
}

/// Resolves the deployment tree a command runs against:
///
/// 1. the caller's root argument, when given — relative against the
///    working directory, and naming the manifest itself names its tree
///    (the GUI's open door reads the same way);
/// 2. else the nearest manifest-bearing ancestor of the working
///    directory — dot-prefixed ancestors are skipped, so a retired
///    archive's tree stays retired;
/// 3. else, when the command already names an agent, the discovered tree
///    whose manifest roster declares that name — exactly one declarer
///    resolves (the roster question is answered by the identity crate's
///    section-scoped reading); zero or multiple declarers are judgment
///    errors that name the candidates, or their absence;
/// 4. else discovery under [`deployments_root`] — exactly one tree
///    resolves; zero or multiple are judgment errors that name the
///    candidates, never a silent first pick.
pub fn resolve_deployment_tree(
    root_arg: Option<&Path>,
    agent: Option<&str>,
) -> Result<ResolvedTree> {
    let cwd = std::env::current_dir().unwrap_or_default();
    resolve_under(root_arg, &deployments_root(), &cwd, agent)
}

/// The testable core: every rung is probed against injected locations,
/// never the machine's real home or the process's real working directory.
fn resolve_under(
    root_arg: Option<&Path>,
    deployments_root: &Path,
    cwd: &Path,
    agent: Option<&str>,
) -> Result<ResolvedTree> {
    if let Some(arg) = root_arg {
        // A relative root answers to the caller's directory, not ours.
        let named = if arg.is_absolute() {
            arg.to_path_buf()
        } else {
            cwd.join(arg)
        };
        // Naming the manifest names its tree; anything else must BE the
        // tree's folder.
        let root = if named.is_dir() {
            named
        } else {
            named
                .parent()
                .map_or_else(|| named.clone(), Path::to_path_buf)
        };
        if !manifest_present(&root) {
            return Err(InterflowError::config(format!(
                "{} is not a deployment tree (no {MANIFEST} inside) — name a \
                 deployment root, e.g. ~/interflow-deployments/<realm>",
                arg.display()
            )));
        }
        return Ok(tree_from_root(root, TreeSource::RootArgument));
    }

    // The working directory's nearest manifest-bearing ancestor.
    for ancestor in cwd.ancestors() {
        if ancestor.file_name().is_some_and(is_hidden_from_discovery) {
            // A retired archive claims nothing; keep walking outward.
            continue;
        }
        if manifest_present(ancestor) {
            return Ok(tree_from_root(
                ancestor.to_path_buf(),
                TreeSource::CurrentDirectory,
            ));
        }
    }

    // The roster rung: a named agent pins the tree. Exactly one declarer
    // resolves; zero or multiple are terminal verdicts — the rung never
    // falls through to the unique-tree guess below it, because a name no
    // roster answers to is a fact about the name, not about the count of
    // trees.
    if let Some(agent) = agent {
        let declaring: Vec<(String, PathBuf)> = discovered_trees(deployments_root)
            .into_iter()
            .filter(|(_, root)| roster_declares(root, agent))
            .collect();
        return match declaring.as_slice() {
            [(name, root)] => Ok(tree_from_root(
                root.clone(),
                TreeSource::Roster { tree: name.clone() },
            )),
            [] => Err(InterflowError::config(format!(
                "no tree declares {agent} — check the name or pass a deployment root: \
                 just upgrade-gui <deployment-root> --agent <name>"
            ))),
            many => Err(InterflowError::config(format!(
                "multiple deployment trees declare {agent} — name one: just upgrade-gui \
                 <deployment-root> --agent <name> — found [{}]",
                many.iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        };
    }

    // Discovery under the deployments root: exactly one resolves.
    let candidates: Vec<String> = discovered_trees(deployments_root)
        .into_iter()
        .map(|(_, root)| root.to_string_lossy().into_owned())
        .collect();
    match candidates.as_slice() {
        [only] => Ok(tree_from_root(PathBuf::from(only), TreeSource::OnlyTree)),
        [] => Err(InterflowError::config(format!(
            "no deployment tree resolved — the current directory is not inside one and \
             none live under {} — name one: just upgrade-gui <deployment-root> --agent <name>",
            deployments_root.display()
        ))),
        many => Err(InterflowError::config(format!(
            "multiple deployment trees — name one: just upgrade-gui <deployment-root> \
             --agent <name> — found [{}]",
            many.join(", ")
        ))),
    }
}

/// The deployment trees under the deployments root, as `(folder name,
/// root)` pairs sorted by name — the roster rung and the unique-tree rung
/// read this one enumeration. Dot-prefixed archives are invisible; a
/// folder without a manifest is not a tree.
fn discovered_trees(deployments_root: &Path) -> Vec<(String, PathBuf)> {
    let mut trees: Vec<(String, PathBuf)> = std::fs::read_dir(deployments_root)
        .map(|entries| {
            entries
                .filter_map(std::result::Result::ok)
                .filter(|entry| !is_hidden_from_discovery(&entry.file_name()))
                .filter(|entry| manifest_present(&entry.path()))
                .map(|entry| {
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    trees.sort();
    trees
}

/// Whether the tree's manifest roster declares `agent` — the roster
/// rung's unit question, answered by the identity crate's section-scoped
/// reading ([`interflow_identity::roster::declares`]). An unreadable
/// manifest declares nothing; a broken manifest gets named where it is
/// actually loaded, not by this probe.
fn roster_declares(root: &Path, agent: &str) -> bool {
    std::fs::read_to_string(root.join(MANIFEST))
        .is_ok_and(|text| interflow_identity::roster::declares(&text, agent))
}

/// The pair every rung hands back: root-anchored, absolute.
fn tree_from_root(root: PathBuf, source: TreeSource) -> ResolvedTree {
    ResolvedTree {
        manifest: root.join(MANIFEST),
        issuer: root.join(ISSUER),
        root,
        source,
    }
}

/// The leg names a tree's agent packs stand for — the `--agent`
/// suggestion list.
///
/// A pack renders at `dist/packs/<kind>-<node>`, so `agent-lan-a` runs
/// `lan-a`; a sealed single-file `.iflowpack` artifact beside them is a
/// file, not a pack, and claims nothing. Both pack placements, sorted,
/// deduplicated.
pub fn agent_names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = [root.join(DIST).join("packs"), root.join("packs")]
        .iter()
        .flat_map(|packs| std::fs::read_dir(packs).into_iter().flatten().flatten())
        .filter(|entry| {
            entry.file_type().is_ok_and(|t| t.is_dir())
                && entry.file_name().to_string_lossy().starts_with("agent-")
                && entry.path().join("pack.toml").is_file()
        })
        .filter_map(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .strip_prefix("agent-")
                .map(str::to_owned)
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Options for [`forget`].
pub struct DeploymentForget {
    /// The deployment folder to forget (absolute or CWD-relative).
    pub path: PathBuf,
    /// Operator trees are refused unless this is set — the deliberate,
    /// typed source-original retirement path.
    pub allow_operator: bool,
}

/// What one forget run did — printed by the CLI, asserted by tests,
/// narrated by the GUI.
#[derive(Debug)]
pub struct ForgetReport {
    /// The folder's name (the realm id, by the naming convention).
    pub name: String,
    /// The disk-floor role at forget time (the guard's judgment).
    pub role: DeploymentRole,
    /// Where the folder went — retired copies are archived, never
    /// deleted; regret = move it back.
    pub archived_to: PathBuf,
}

/// Forgets one deployment copy ON THIS MACHINE — the explicit inverse of
/// open/import, symmetric with `node retire` as install's inverse.
///
/// The folder is archived as `.retired-<name>-<YYYY-MM-DDTHHMMSS>` beside
/// itself (same filesystem → an atomic rename; under the deployments root
/// that is exactly `~/interflow-deployments/.retired-...`). The dot prefix
/// keeps discovery honest — an archived folder still contains its
/// manifest, so discovery skips dot-entries rather than re-listing what
/// was just retired. Seconds, not node-retire's date: a regret-and-forget
/// -again loop must not collide with its own history the same day.
///
/// The rename rides a bounded tolerance for a tree another process is
/// momentarily holding ([`rename_archive`]); a refusal that outlives it
/// is the [`InterflowError::Held`] verdict with its prescription, never a
/// bare io error. The caller that owns a watcher on the tree must quiet
/// it BEFORE this call — the rename needs a handle-free tree on Windows.
/// ((internal design notes) §3a;
/// (internal design notes))
pub fn forget(opts: &DeploymentForget) -> Result<ForgetReport> {
    let root = &opts.path;
    let role = role_of(root).ok_or_else(|| {
        InterflowError::config(format!(
            "{} is not a deployment folder (no {MANIFEST} inside) — forget names a \
             deployment root, e.g. ~/interflow-deployments/<realm>",
            root.display()
        ))
    })?;
    if role == DeploymentRole::Operator && !opts.allow_operator {
        return Err(InterflowError::config(format!(
            "{} looks like the source original — an issuer store with a configured \
             backup. Deliberate retirement of the operator tree passes --allow-operator \
             (verify the store's backups restore elsewhere first; the realm's provenance \
             does not survive this machine)",
            root.display()
        )));
    }

    let now = interflow_identity::timestamp::rfc3339_now().unwrap_or_else(|_| "unknown".into());
    let stamp = archive_stamp(&now);
    let name = root.file_name().map_or_else(
        || "deployment".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let archived_to = root
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{ARCHIVE_PREFIX}{name}-{stamp}"));
    if archived_to.exists() {
        return Err(InterflowError::config(format!(
            "{} already exists — remove it before forgetting the same deployment again",
            archived_to.display()
        )));
    }
    rename_archive(root, &archived_to)?;

    Ok(ForgetReport {
        name,
        role,
        archived_to,
    })
}

/// The archive rename, tolerant of a tree another process is momentarily
/// holding: Windows refuses to rename a directory while ANY handle inside
/// it is open (an antivirus scan, a sync client, a search indexer), and a
/// unix `EBUSY` says the same on some filesystems. A short backoff rides
/// out the transient holders (the `atomic_write` precedent, scaled from
/// its microsecond collision window to a scan's release); a refusal that
/// outlives the ladder is the [`InterflowError::Held`] verdict — a named
/// cause with its prescription, not a bare io error.
fn rename_archive(root: &Path, archived_to: &Path) -> Result<()> {
    // 200ms doubling to 1.6s: ~3s worst case, sized for a scan to let go
    // without making the retry prescription's button feel dead.
    const RETRIES: u32 = 4;
    let mut attempt = 0u32;
    let mut last = None;
    while attempt <= RETRIES {
        match std::fs::rename(root, archived_to) {
            Ok(()) => return Ok(()),
            Err(e) if is_tree_held_refusal(&e) => {
                last = Some(e);
                if attempt == RETRIES {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200_u64 << attempt));
                attempt += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let last = last.expect("the exhausted ladder always holds a refusal");
    Err(InterflowError::held(format!(
        "the folder is held open by another process — commonly an antivirus \
         or sync-software scan, or an in-flight observation cycle ({}); retry, \
         or rename the folder to a `{ARCHIVE_PREFIX}` prefix by hand (dot-prefixed \
         entries are skipped by discovery and opening)",
        root.display()
    ))
    .with_source(last))
}

/// A rename refusal that names a HELD tree: on Windows an open handle
/// inside the directory surfaces as `ERROR_ACCESS_DENIED` (os error 5) or
/// a sharing violation (os error 32); on unix only `EBUSY` (16, stable
/// across the platforms we ship) means "someone is using it" — a
/// permission denial there is a permanent fact and retrying would only
/// burn the budget (the same split `atomic_write` makes).
#[cfg(windows)]
fn is_tree_held_refusal(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::PermissionDenied || error.raw_os_error() == Some(32)
}

#[cfg(not(windows))]
fn is_tree_held_refusal(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(16)
}

/// `2026-11-14T07:30:45.123Z` → `2026-11-14T073045` — fixed-width, colon
/// free (Windows-safe), lexicographically sortable. The folder name is
/// the dismissal key of the retirement narrative, so it stays readable.
fn archive_stamp(rfc3339: &str) -> String {
    if rfc3339.len() < 19 {
        return "unknown".to_owned();
    }
    format!("{}T{}", &rfc3339[..10], rfc3339[11..19].replace(':', ""))
}

/// The deployment name inside a retired archive's folder name — the
/// retirement narrative's subject (the startup notice prints it; the
/// dismissal keys on the folder name itself).
///
/// Recognizes exactly the shape [`archive_stamp`] writes; anything else
/// dot-prefixed under the deployments root is not ours to narrate.
pub fn retired_deployment_name(folder_name: &str) -> Option<&str> {
    let rest = folder_name.strip_prefix(ARCHIVE_PREFIX)?;
    // stamp is fixed-width (`YYYY-MM-DDTHHMMSS`, 17 chars) plus its
    // separating '-', so the split point is structural — a `-20` inside
    // the deployment's own name cannot impersonate it.
    let stamp_start = rest.len().checked_sub(18)?;
    let (name, tail) = rest.split_at(stamp_start);
    let stamp = tail.strip_prefix('-')?;
    let stamp_reads_right = stamp.len() == 17
        && stamp.as_bytes()[10] == b'T'
        && stamp
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 10 || b.is_ascii_digit() || (b == b'-' && i < 10));
    (!name.is_empty() && stamp_reads_right).then_some(name)
}

/// The GUI's executable name — the cargo package name the app bundle
/// carries.
///
/// Shared with the bin-side `upgrade gui` module (its `GUI_BIN` re-states
/// it for `pgrep`/`pkill`); the pair must stay in step, like the rust/bash
/// tag-regex mirror.
pub const GUI_EXECUTABLE: &str = "interflow-gui";

/// Where the GUI app bundle installs — the default of `upgrade gui
/// --apps-dir` (the swap target's parent). Mirror of that CLI default;
/// keep the two in step.
pub const GUI_APPS_DIR: &str = "/Applications";

/// The installed GUI's build tag, when this machine carries exactly one
/// Interflow GUI bundle whose executable embeds exactly one tag.
///
/// The same exactly-one identity discipline `upgrade gui` reads DMG images
/// by, applied to the installed app instead. `None` on any absence or
/// ambiguity (no GUI on server machines, several bundles, an unreadable
/// or tag-ambiguous binary): callers narrate only what is certain, never
/// a guess.
///
/// Pure filesystem probing — nothing dials, no process is inspected. The
/// version-skew verdict of `plan apply`/`rotate` reads this to catch the
/// operator-machine shape: GUI legs run packs straight from the dist
/// tree, and a render from a newer CLI hands them a node.toml their older
/// engine will refuse on Start.
pub fn installed_gui_build_tag() -> Option<String> {
    installed_gui_build_tag_in(Path::new(GUI_APPS_DIR))
}

/// The testable core of [`installed_gui_build_tag`]: identity of the GUI
/// bundles under `apps_dir`.
fn installed_gui_build_tag_in(apps_dir: &Path) -> Option<String> {
    let mut bundles: Vec<PathBuf> = std::fs::read_dir(apps_dir)
        .ok()?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().is_some_and(|ext| ext == "app")
                && path.join("Contents/MacOS").join(GUI_EXECUTABLE).is_file()
        })
        .collect();
    bundles.sort();
    let [ref bundle] = bundles[..] else {
        return None; // none installed, or ambiguous — stay silent
    };
    let bytes = std::fs::read(bundle.join("Contents/MacOS").join(GUI_EXECUTABLE)).ok()?;
    let mut tags = interflow_buildinfo::find_build_tags(&bytes);
    tags.sort();
    tags.dedup();
    (tags.len() == 1).then(|| tags.remove(0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, text).unwrap();
    }

    /// A parseable `backup.json` — written with the config's own serde, so
    /// the shape this test asserts is the shape the reader defines.
    fn configure_backup(issuer: &Path) {
        let cfg = interflow_identity::backup::BackupConfig {
            version: 2,
            recipient: "ifseal1-pk-test".to_owned(),
            backup_dir: issuer.with_file_name("issuer-backups"),
            retention: interflow_identity::backup::DEFAULT_RETENTION,
            initialized_at: "2026-11-14T00:00:00Z".to_owned(),
        };
        write(
            &issuer.join("backup.json"),
            &serde_json::to_string(&cfg).unwrap(),
        );
    }

    fn forget_dir(name: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join(name).join(MANIFEST),
            "[realm]\nid = \"x\"\n",
        );
        dir
    }

    /// The role ladder: operator needs issuer AND a configured backup;
    /// participant needs packs and no issuer; everything else strands —
    /// including the self-minted-anchor shape (issuer, no backup).
    #[test]
    fn role_ladder_reads_the_disk_shape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("realm");

        // Bare manifest: stranded.
        write(&root.join(MANIFEST), "[realm]\nid = \"x\"\n");
        assert_eq!(role_of(&root), Some(DeploymentRole::Stranded));

        // Packs, no issuer: participant.
        write(
            &root.join("dist/packs/agent-desktop/pack.toml"),
            "node = \"d\"\n",
        );
        assert_eq!(role_of(&root), Some(DeploymentRole::Participant));

        // Issuer without a configured backup: the self-minted-anchor
        // shape still strands — backups not running, provenance not held.
        std::fs::create_dir_all(root.join(ISSUER)).unwrap();
        assert_eq!(role_of(&root), Some(DeploymentRole::Stranded));

        // Issuer with a configured backup: operator.
        configure_backup(&root.join(ISSUER));
        assert_eq!(role_of(&root), Some(DeploymentRole::Operator));

        // A malformed backup.json is not a configured backup — fail
        // closed, never a silent source-original badge.
        write(&root.join(ISSUER).join("backup.json"), "{ not json");
        assert_eq!(role_of(&root), Some(DeploymentRole::Stranded));

        // Not a deployment at all.
        assert_eq!(role_of(&dir.path().join("nowhere")), None);

        // The legacy `packs/` placement counts as packs too.
        let legacy = dir.path().join("legacy");
        write(&legacy.join(MANIFEST), "[realm]\nid = \"x\"\n");
        write(
            &legacy.join("packs/hub-central/pack.toml"),
            "node = \"c\"\n",
        );
        assert_eq!(role_of(&legacy), Some(DeploymentRole::Participant));

        // The bits ladder is total: every combination has a role.
        for has_issuer in [false, true] {
            for backup in [false, true] {
                for packs in [false, true] {
                    let role = role_from(has_issuer, backup, packs);
                    assert_eq!(
                        role,
                        if has_issuer && backup {
                            DeploymentRole::Operator
                        } else if !has_issuer && packs {
                            DeploymentRole::Participant
                        } else {
                            DeploymentRole::Stranded
                        }
                    );
                }
            }
        }
    }

    /// The archive is a plain sibling rename: original gone, archive
    /// readable, manifest still inside (regret = move it back), stamp
    /// colon-free.
    #[test]
    fn forget_archives_the_copy_beside_itself() {
        let dir = forget_dir("home-win");
        let root = dir.path().join("home-win");
        write(
            &root.join("dist/packs/agent-desktop/pack.toml"),
            "node = \"d\"\n",
        );

        let report = forget(&DeploymentForget {
            path: root.clone(),
            allow_operator: false,
        })
        .unwrap();
        assert_eq!(report.name, "home-win");
        assert_eq!(report.role, DeploymentRole::Participant);
        assert!(!root.exists(), "the original is gone");
        let archived = report.archived_to;
        assert_eq!(archived.parent(), Some(dir.path()));
        let file = archived.file_name().unwrap().to_string_lossy().into_owned();
        assert!(file.starts_with(".retired-home-win-"), "{file}");
        assert!(!file.contains(':'), "Windows-safe stamp: {file}");
        assert!(
            manifest_present(&archived),
            "the archive still carries its manifest — regret = move it back"
        );
    }

    /// The operator guard: an issuer WITH a configured backup is refused
    /// by default and passes with the explicit flag — the same shape as
    /// install's `--allow-downgrade` refusal.
    #[test]
    fn operator_trees_need_the_explicit_flag() {
        let dir = forget_dir("promptcn");
        let root = dir.path().join("promptcn");
        std::fs::create_dir_all(root.join(ISSUER)).unwrap();
        configure_backup(&root.join(ISSUER));

        let refused = forget(&DeploymentForget {
            path: root.clone(),
            allow_operator: false,
        })
        .unwrap_err();
        let text = refused.to_string();
        assert!(text.contains("source original"), "{text}");
        assert!(text.contains("--allow-operator"), "{text}");
        assert!(root.exists(), "nothing moved on refusal");

        let report = forget(&DeploymentForget {
            path: root,
            allow_operator: true,
        })
        .unwrap();
        assert_eq!(report.role, DeploymentRole::Operator);
    }

    /// A folder without a manifest is refused outright; a pre-existing
    /// archive target is refused rather than overwritten.
    #[test]
    fn forget_refuses_non_deployments_and_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let refused = forget(&DeploymentForget {
            path: plain,
            allow_operator: false,
        })
        .unwrap_err();
        assert!(refused.to_string().contains("not a deployment folder"));

        let deployment = dir.path().join("realm");
        write(&deployment.join(MANIFEST), "[realm]\nid = \"x\"\n");
        forget(&DeploymentForget {
            path: deployment.clone(),
            allow_operator: false,
        })
        .unwrap();
        write(&deployment.join(MANIFEST), "[realm]\nid = \"x\"\n");
        // Same second → same target name → refused, history preserved.
        // (Restore-then-forget-again within one second is not a thing a
        // human does; the refusal is the honest answer, not a retry.)
        let collided = forget(&DeploymentForget {
            path: deployment,
            allow_operator: false,
        });
        if let Err(e) = &collided {
            assert!(e.to_string().contains("already exists"));
        } else {
            // Two renames genuinely landed in different seconds — the
            // seconds stamp did its job; both archives coexist.
            let archives: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(std::result::Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(ARCHIVE_PREFIX))
                .collect();
            assert_eq!(archives.len(), 2);
        }
    }

    /// The stamp formatter: readable, colon-free, bounded inputs.
    #[test]
    fn archive_stamp_is_fixed_width_and_windows_safe() {
        assert_eq!(
            archive_stamp("2026-11-14T07:30:45.123456789Z"),
            "2026-11-14T073045"
        );
        assert_eq!(
            archive_stamp("2026-11-14T07:30:45+08:00"),
            "2026-11-14T073045"
        );
        assert_eq!(archive_stamp("short"), "unknown");
    }

    /// The narrative's subject extraction: structural split, and only the
    /// exact stamp shape narrates — a deployment named `win-2026` keeps
    /// its name intact, and foreign dot-folders claim nothing.
    #[test]
    fn retired_name_extraction_reads_only_our_own_archives() {
        assert_eq!(
            retired_deployment_name(".retired-home-win-2026-11-14T153000"),
            Some("home-win")
        );
        // A `-20…` sequence INSIDE the name must not impersonate the
        // stamp — the split is by width, not by search.
        assert_eq!(
            retired_deployment_name(".retired-win-2026-fallback-2026-11-14T153000"),
            Some("win-2026-fallback")
        );
        assert_eq!(retired_deployment_name(".retired-x-notastamp"), None);
        assert_eq!(retired_deployment_name(".DS_Store"), None);
        assert_eq!(retired_deployment_name("home-win"), None);
    }

    /// The Windows face of the race this module's tolerance exists for: a
    /// share-none handle inside the tree (the AV/sync shape) refuses the
    /// directory rename, the bounded retry burns its ladder (~3s), and
    /// the verdict is the Held cause + prescription — never a bare "IO
    /// error". This is the bug doc's live repro, pinned as a regression.
    #[cfg(windows)]
    #[test]
    fn forget_names_the_holder_when_the_tree_is_locked() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = forget_dir("home-win");
        let root = dir.path().join("home-win");
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(root.join(MANIFEST))
            .unwrap();

        let err = forget(&DeploymentForget {
            path: root.clone(),
            allow_operator: false,
        })
        .unwrap_err();
        assert!(matches!(err, InterflowError::Held { .. }), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("held open"), "{text}");
        assert!(
            text.contains(ARCHIVE_PREFIX),
            "the manual escape hatch is named: {text}"
        );
        assert!(!text.starts_with("IO error"), "{text}");
        assert!(root.exists(), "nothing moved while the tree was held");
    }

    /// The POSIX counterpart of the same scene: an open handle inside the
    /// tree does NOT block a directory rename — rename and open handles
    /// are orthogonal on unix, which is exactly why the race is
    /// structurally untestable there. Pinning both sides keeps the
    /// platform difference a documented fact, not a surprise.
    #[cfg(not(windows))]
    #[test]
    fn forget_archives_despite_an_open_handle_on_posix() {
        let dir = forget_dir("home-win");
        let root = dir.path().join("home-win");
        let _open = std::fs::File::open(root.join(MANIFEST)).unwrap();

        let report = forget(&DeploymentForget {
            path: root.clone(),
            allow_operator: false,
        })
        .unwrap();
        assert!(!root.exists());
        assert!(report.archived_to.is_dir());
    }

    fn tree_dir(parent: &Path, name: &str) -> PathBuf {
        let root = parent.join(name);
        write(&root.join(MANIFEST), "[realm]\nid = \"x\"\n");
        root
    }

    /// The root-argument rung: a folder, the manifest inside it, and a
    /// relative root all resolve to the same absolute pair; anything else
    /// is the judgment word, not a bare io error.
    #[test]
    fn root_argument_names_the_tree() {
        let home = tempfile::tempdir().unwrap();
        let realm = tree_dir(home.path(), "promptcn");
        let cwd = home.path().join("elsewhere");
        std::fs::create_dir_all(&cwd).unwrap();
        let deployments = home.path().join("interflow-deployments");

        let by_dir = resolve_under(Some(&realm), &deployments, &cwd, None).unwrap();
        assert_eq!(by_dir.root, realm);
        assert_eq!(by_dir.manifest, realm.join(MANIFEST));
        assert_eq!(by_dir.issuer, realm.join(ISSUER));
        assert_eq!(by_dir.source, TreeSource::RootArgument);

        // Naming the manifest names its tree (the GUI open door's rule).
        let by_manifest =
            resolve_under(Some(&realm.join(MANIFEST)), &deployments, &cwd, None).unwrap();
        assert_eq!(by_manifest.root, realm);

        // Relative answers to the working directory, not the process's.
        let by_relative =
            resolve_under(Some(Path::new("promptcn")), &deployments, home.path(), None).unwrap();
        assert_eq!(by_relative.root, realm);

        let refused = resolve_under(Some(home.path()), &deployments, &cwd, None)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("not a deployment tree"), "{refused}");
        assert!(refused.contains("interflow-deployments"), "{refused}");
    }

    /// The current-directory rung: the nearest manifest-bearing ancestor
    /// wins, and a retired archive's tree stays retired (the dot-prefix
    /// ancestor is skipped, so the walk falls through to discovery).
    #[test]
    fn current_directory_walks_out_and_skips_retired_archives() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let realm = tree_dir(&deployments, "promptcn");
        let deep = realm.join("dist/packs/agent-leg");
        std::fs::create_dir_all(&deep).unwrap();

        let from_inside = resolve_under(None, &deployments, &deep, None).unwrap();
        assert_eq!(from_inside.root, realm);
        assert_eq!(from_inside.source, TreeSource::CurrentDirectory);

        // Inside a retired archive: the archive's own manifest claims
        // nothing — resolution falls through to the one live tree.
        let archive = tree_dir(&deployments, ".retired-old-2026-11-15T120000");
        let archived_pack = archive.join("dist/packs/agent-leg");
        std::fs::create_dir_all(&archived_pack).unwrap();
        let still_only_live = resolve_under(None, &deployments, &archived_pack, None).unwrap();
        assert_eq!(
            still_only_live.root, realm,
            "the archive is invisible; the live tree resolves"
        );
    }

    /// The discovery rung: exactly one tree resolves; zero or multiple
    /// are judgment errors that name the candidates — never a silent
    /// first pick (the same standard the upgrade gate reads image
    /// identity by).
    #[test]
    fn discovery_requires_exactly_one_tree() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let nowhere = home.path().join("nowhere");

        // Zero: the prescription names the entry-point shape.
        let zero = resolve_under(None, &deployments, &nowhere, None)
            .unwrap_err()
            .to_string();
        assert!(zero.contains("no deployment tree resolved"), "{zero}");
        assert!(zero.contains("just upgrade-gui"), "{zero}");

        // One: resolves, source says so.
        let promptcn = tree_dir(&deployments, "promptcn");
        let one = resolve_under(None, &deployments, &nowhere, None).unwrap();
        assert_eq!(one.root, promptcn);
        assert_eq!(one.source, TreeSource::OnlyTree);

        // Two (a dot-prefixed archive does not count as a second): both
        // candidates are named.
        let expose = tree_dir(&deployments, "promptcn-expose");
        tree_dir(&deployments, ".retired-old-2026-11-15T120000");
        let many = resolve_under(None, &deployments, &nowhere, None)
            .unwrap_err()
            .to_string();
        assert!(many.contains("multiple deployment trees"), "{many}");
        assert!(
            many.contains(&format!("[{}, {}]", promptcn.display(), expose.display())),
            "sorted candidates, both named: {many}"
        );
    }

    /// The roster rung: on a multi-tree machine the named agent pins the
    /// tree (bare or `workspace/`-qualified); a name no roster answers to
    /// is the zero-declarer verdict, never a fall-through to the
    /// unique-tree rung below.
    #[test]
    fn roster_rung_pins_the_tree_by_declared_agent() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let nowhere = home.path().join("nowhere");
        let mesh = tree_dir(&deployments, "promptcn-mesh");
        let expose = tree_dir(&deployments, "promptcn-expose");
        write(
            &mesh.join(MANIFEST),
            "[agent.mesh-lan]\nworkspace = \"main\"\n",
        );
        write(
            &expose.join(MANIFEST),
            "[agent.expose-web]\nworkspace = \"expose\"\n",
        );

        // Bare name, multi-tree machine: the declaring tree resolves and
        // the plan line names the fact it resolved by.
        let by_bare = resolve_under(None, &deployments, &nowhere, Some("mesh-lan")).unwrap();
        assert_eq!(by_bare.root, mesh);
        assert_eq!(
            by_bare.source,
            TreeSource::Roster {
                tree: "promptcn-mesh".to_owned()
            }
        );
        assert!(
            by_bare
                .source
                .as_str()
                .contains("roster: declared in promptcn-mesh"),
            "{}",
            by_bare.source.as_str()
        );

        // The qualified name converges on the same tree; the other leg's
        // name converges on the other tree.
        let by_qualified =
            resolve_under(None, &deployments, &nowhere, Some("main/mesh-lan")).unwrap();
        assert_eq!(by_qualified.root, mesh);
        let other = resolve_under(None, &deployments, &nowhere, Some("expose-web")).unwrap();
        assert_eq!(other.root, expose);

        // A qualified name with the wrong workspace is a name no roster
        // answers to.
        let wrong_ws = resolve_under(None, &deployments, &nowhere, Some("expose/mesh-lan"))
            .unwrap_err()
            .to_string();
        assert!(wrong_ws.contains("no tree declares"), "{wrong_ws}");

        // Zero declarers: the verdict names the name and the prescription.
        let absent = resolve_under(None, &deployments, &nowhere, Some("ghost"))
            .unwrap_err()
            .to_string();
        assert!(absent.contains("no tree declares ghost"), "{absent}");
        assert!(absent.contains("just upgrade-gui"), "{absent}");
    }

    /// The multi-declarer verdict lists the candidate trees (mirroring the
    /// unique-tree rung's refusal), a retired archive's declaration is
    /// invisible, and without a named agent the rung stays off entirely.
    #[test]
    fn roster_rung_refuses_multi_declarers_and_stays_off_without_agent() {
        let home = tempfile::tempdir().unwrap();
        let deployments = home.path().join("interflow-deployments");
        let nowhere = home.path().join("nowhere");
        let alpha = tree_dir(&deployments, "alpha");
        let beta = tree_dir(&deployments, "beta");
        for root in [&alpha, &beta] {
            write(&root.join(MANIFEST), "[agent.twin]\nworkspace = \"main\"\n");
        }
        // A retired archive declaring the same agent does not count.
        let archive = tree_dir(&deployments, ".retired-old-2026-11-15T120000");
        write(
            &archive.join(MANIFEST),
            "[agent.twin]\nworkspace = \"main\"\n",
        );

        let many = resolve_under(None, &deployments, &nowhere, Some("twin"))
            .unwrap_err()
            .to_string();
        assert!(
            many.contains("multiple deployment trees declare twin"),
            "{many}"
        );
        assert!(
            many.contains("[alpha, beta]"),
            "sorted names, both listed: {many}"
        );

        // Without a named agent the rung is off: the unique-tree refusal
        // answers instead (the pre-roster behavior).
        let unrostered = resolve_under(None, &deployments, &nowhere, None)
            .unwrap_err()
            .to_string();
        assert!(
            unrostered.contains("multiple deployment trees —"),
            "{unrostered}"
        );
        assert!(!unrostered.contains("declare"), "{unrostered}");
    }

    /// The `--agent` suggestion list: pack directories only, the
    /// `agent-` prefix stripped, sealed `.iflowpack` files and non-agent
    /// kinds invisible.
    #[test]
    fn agent_names_lists_the_trees_legs() {
        let home = tempfile::tempdir().unwrap();
        let realm = tree_dir(home.path(), "promptcn");
        for pack in ["agent-lan-a", "agent-home-win", "hub-central"] {
            write(
                &realm.join(DIST).join("packs").join(pack).join("pack.toml"),
                "node = \"x\"\n",
            );
        }
        // The sealed single-file artifact beside the packs — a file, not
        // a pack, and it must not suggest a leg twice.
        write(
            &realm
                .join(DIST)
                .join("packs")
                .join("agent-home-win.iflowpack"),
            "sealed\n",
        );
        // A bare directory without a pack.toml is not a pack either.
        std::fs::create_dir_all(realm.join(DIST).join("packs").join("agent-ghost")).unwrap();
        // The legacy placement counts too.
        write(
            &realm.join("packs").join("agent-legacy/pack.toml"),
            "node = \"x\"\n",
        );

        assert_eq!(
            agent_names(&realm),
            ["home-win", "lan-a", "legacy"],
            "sorted, prefix-stripped, no files, no hub"
        );
    }

    /// The installed-GUI identity probe: exactly one bundle with exactly
    /// one embedded tag speaks; everything else — no bundle, two bundles,
    /// no tag, an ambiguous pair — stays silent. The verdict that reads
    /// this must never guess.
    #[test]
    fn installed_gui_identity_is_exactly_one_or_silent() {
        let home = tempfile::tempdir().unwrap();
        let apps = home.path().join("Applications");
        std::fs::create_dir_all(&apps).unwrap();
        let gui_bin = |apps: &Path, app: &str| {
            let bin = apps.join(app).join("Contents/MacOS").join(GUI_EXECUTABLE);
            std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
            bin
        };

        assert_eq!(
            installed_gui_build_tag_in(&apps),
            None,
            "nothing installed: silent"
        );

        // Another app's bundle with a differently-named executable is
        // invisible; ours is found wherever it sits.
        let other = apps.join("Other.app/Contents/MacOS/someone-else");
        std::fs::create_dir_all(other.parent().unwrap()).unwrap();
        std::fs::write(&other, b"2026-11-14_faa03cd").unwrap();
        std::fs::write(
            gui_bin(&apps, "Interflow.app"),
            b"\x00noise 2026-11-16_ff05b61 tail\xff",
        )
        .unwrap();
        assert_eq!(
            installed_gui_build_tag_in(&apps),
            Some("2026-11-16_ff05b61".to_owned()),
            "exactly one bundle, exactly one tag: it speaks"
        );

        std::fs::write(gui_bin(&apps, "Interflow-copy.app"), b"2026-11-15_aaa0000").unwrap();
        assert_eq!(
            installed_gui_build_tag_in(&apps),
            None,
            "two candidate bundles: ambiguous, silent"
        );

        std::fs::remove_dir_all(apps.join("Interflow-copy.app")).unwrap();
        std::fs::write(
            gui_bin(&apps, "Interflow.app"),
            b"a 2026-11-16_ff05b61 b 2026-11-15_aaa0000 c",
        )
        .unwrap();
        assert_eq!(
            installed_gui_build_tag_in(&apps),
            None,
            "one bundle, two embedded tags: ambiguous, silent"
        );

        std::fs::write(gui_bin(&apps, "Interflow.app"), b"no tag at all").unwrap();
        assert_eq!(
            installed_gui_build_tag_in(&apps),
            None,
            "no embedded tag: silent"
        );
    }
}
