//! The derived tree's probe and convergence.
//!
//! "Already applied" is a claim about the observable output tree. For the
//! packs the gate's probes settle it; for the DERIVED tree — the units,
//! the nginx fragment set, `install.sh`, every one a pure function of the
//! declaration ([`crate::render::derived_set`]) — the claim is settled
//! here, by rendering the set fresh and reading what dist carries:
//!
//! - [`probe`] is a pure read: which files of the set dist lacks or holds
//!   stale bytes for, and which files the renderer names in the managed
//!   directories that the set no longer does. The gate returns the reading
//!   to both faces — `plan diff` narrates from it, `plan apply` acts on it.
//! - [`converge`] writes exactly what the probe found lagging and removes
//!   what it found superseded. `plan apply` runs it on EVERY fork before
//!   anything is minted: the tree is never identity material, so no fork
//!   has a reason to skip it, and a derived-tree failure must precede a
//!   mint rather than trail one.
//!
//! A lag is SEMANTIC when the file is new or its content without the
//! vintage lines differs from what dist carries: the servers must receive
//! it. A vintage-only lag is a re-stamp — written, never narrated.
//!

use crate::render::{self, DerivedDir, DerivedFile, DerivedKind};
use interflow_core::error::{InterflowError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One file of the render set that dist does not carry as rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DerivedLag {
    /// The path relative to the dist root.
    pub rel: String,
    pub kind: DerivedKind,
    /// Dist carried no such file.
    pub absent: bool,
    /// The servers must receive this file: it is new, or its content
    /// without the vintage lines differs from what dist carries.
    pub semantic: bool,
}

/// How the derived tree in dist stands against the current render.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DerivedDiff {
    /// Render-set files dist lacks or holds stale bytes for, in render
    /// order.
    pub lagging: Vec<DerivedLag>,
    /// Owned files in the managed directories that the render set no
    /// longer names — `(directory, file name)`, sorted.
    pub superseded: Vec<(DerivedDir, String)>,
}

impl DerivedDiff {
    /// Whether the front proxy must receive the nginx fragments before the
    /// declaration is served in full: a fragment the set renders that dist
    /// did not carry as rendered, or one dist carries that the set has
    /// retired.
    #[must_use]
    pub fn front_proxy_handoff(&self) -> bool {
        self.lagging
            .iter()
            .any(|lag| lag.semantic && lag.kind == DerivedKind::NginxFragment)
            || self
                .superseded
                .iter()
                .any(|(dir, _)| matches!(dir, DerivedDir::Nginx(_)))
    }

    /// The paths of the nginx fragments that lag dist — any reason, a
    /// vintage re-stamp included.
    #[must_use]
    pub fn nginx_lagging(&self) -> Vec<&str> {
        self.lagging
            .iter()
            .filter(|lag| lag.kind == DerivedKind::NginxFragment)
            .map(|lag| lag.rel.as_str())
            .collect()
    }

    /// The superseded nginx fragments, by path relative to the dist root.
    #[must_use]
    pub fn nginx_superseded(&self) -> Vec<String> {
        self.superseded
            .iter()
            .filter(|(dir, _)| matches!(dir, DerivedDir::Nginx(_)))
            .map(|(dir, file)| format!("{}/{}", dir.rel(), file))
            .collect()
    }

    /// Whether the nginx fragment set is wholly new to dist — the front
    /// proxy is being wired in for the first time (or wired in again).
    #[must_use]
    pub fn nginx_first_render(&self) -> bool {
        let fragments: Vec<&DerivedLag> = self
            .lagging
            .iter()
            .filter(|lag| lag.kind == DerivedKind::NginxFragment)
            .collect();
        !fragments.is_empty() && fragments.iter().all(|lag| lag.absent)
    }
}

/// Reads the derived tree in dist against the render set: a pure read, no
/// file is touched.
pub(super) fn probe(out_root: &Path, files: &[DerivedFile]) -> DerivedDiff {
    let mut named: BTreeMap<DerivedDir, BTreeSet<String>> = BTreeMap::new();
    let mut lagging = Vec::new();
    for file in files {
        if let Some(dir) = file.place.managed_dir() {
            named
                .entry(dir)
                .or_default()
                .insert(file.place.file().to_owned());
        }
        let rel = file.rel();
        let on_disk = std::fs::read(out_root.join(&rel)).ok();
        if on_disk.as_deref() == Some(file.body.as_bytes()) {
            continue;
        }
        // A file that does not parse as text cannot be a vintage re-stamp.
        let semantic = on_disk.as_ref().is_none_or(|bytes| {
            std::str::from_utf8(bytes).is_err()
                || render::strip_vintage(&String::from_utf8_lossy(bytes))
                    != render::strip_vintage(&file.body)
        });
        lagging.push(DerivedLag {
            rel,
            kind: file.kind(),
            absent: on_disk.is_none(),
            semantic,
        });
    }

    let mut superseded = Vec::new();
    for dir in DerivedDir::ALL {
        // A directory the set renders nothing into is not the renderer's to
        // touch: a deployment that left frontend-proxy keeps its fragments
        // in dist, and their retirement on the servers stays the
        // operator's (the deployed-directory reconciliation names them).
        let Some(named_here) = named.get(&dir) else {
            continue;
        };
        let Ok(entries) = std::fs::read_dir(out_root.join(dir.rel())) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.path().is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if render::is_owned_artifact(dir, &name) && !named_here.contains(&name) {
                superseded.push((dir, name));
            }
        }
    }
    superseded.sort();
    DerivedDiff {
        lagging,
        superseded,
    }
}

/// Brings the derived tree in dist onto the render set: writes the files
/// the probe found lagging, removes the ones it found superseded, touches
/// nothing else. Idempotent — a second run over an unchanged tree finds
/// the diff empty and writes no byte.
pub(super) fn converge(out_root: &Path, files: &[DerivedFile], diff: &DerivedDiff) -> Result<()> {
    let by_rel: BTreeMap<String, &DerivedFile> =
        files.iter().map(|file| (file.rel(), file)).collect();
    for lag in &diff.lagging {
        let Some(file) = by_rel.get(lag.rel.as_str()) else {
            continue;
        };
        render::write_fragment(&out_root.join(&lag.rel), &file.body)?;
    }
    for (dir, name) in &diff.superseded {
        match std::fs::remove_file(out_root.join(dir.rel()).join(name)) {
            Ok(()) => {}
            // Gone between the probe and this write — converged either way.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(InterflowError::from(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{DerivedDiff, converge, probe};
    use crate::render::{self, DerivedDir, DerivedFile, DerivedKind, DerivedPlace, FragmentDir};
    use std::path::Path;

    fn http(body: &str) -> DerivedFile {
        DerivedFile {
            place: DerivedPlace::Nginx {
                dir: FragmentDir::Http,
                file: "interflow-http.conf".to_owned(),
            },
            body: body.to_owned(),
        }
    }

    fn unit(body: &str) -> DerivedFile {
        DerivedFile {
            place: DerivedPlace::Systemd {
                file: "interflow-agent-desktop.service".to_owned(),
            },
            body: body.to_owned(),
        }
    }

    const VINTAGE_A: &str = "# rendered by interflow-cli 1.0.0_a from manifest sha256:aaa\n";
    const VINTAGE_B: &str = "# rendered by interflow-cli 2.0.0_b from manifest sha256:bbb\n";
    const BODY: &str = "server {\n    listen 443;\n}\n";

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// A converged tree: nothing lags, nothing is superseded.
    #[test]
    fn a_converged_tree_probes_empty() {
        let root = tempfile::tempdir().unwrap();
        let files = vec![http(&format!("{VINTAGE_A}{BODY}")), unit("[Unit]\n")];
        for file in &files {
            write(root.path(), &file.rel(), &file.body);
        }
        assert_eq!(probe(root.path(), &files), DerivedDiff::default());
    }

    /// A vintage-only lag is a re-stamp: written by `converge`, never a
    /// handoff — the content the front proxy serves did not change.
    #[test]
    fn a_vintage_only_lag_is_a_silent_re_stamp() {
        let root = tempfile::tempdir().unwrap();
        let files = vec![http(&format!("{VINTAGE_B}{BODY}"))];
        write(root.path(), &files[0].rel(), &format!("{VINTAGE_A}{BODY}"));

        let diff = probe(root.path(), &files);
        assert_eq!(diff.lagging.len(), 1, "the bytes differ");
        assert!(!diff.lagging[0].semantic, "the vintage lines alone differ");
        assert!(!diff.lagging[0].absent);
        assert!(
            !diff.front_proxy_handoff(),
            "a re-stamp asks nothing of the operator"
        );
        assert!(!diff.nginx_first_render());
        assert_eq!(diff.nginx_lagging(), vec!["nginx/http/interflow-http.conf"]);

        converge(root.path(), &files, &diff).unwrap();
        assert_eq!(
            probe(root.path(), &files),
            DerivedDiff::default(),
            "idempotent"
        );
    }

    /// A content difference and an absent file both call for the handoff.
    #[test]
    fn a_semantic_lag_and_an_absent_file_call_for_the_handoff() {
        let root = tempfile::tempdir().unwrap();
        let files = vec![
            http(&format!("{VINTAGE_A}{BODY}")),
            DerivedFile {
                place: DerivedPlace::Nginx {
                    dir: FragmentDir::Stream,
                    file: "interflow-stream.conf".to_owned(),
                },
                body: format!("{VINTAGE_A}stream {{\n}}\n"),
            },
        ];
        write(
            root.path(),
            &files[0].rel(),
            &format!("{VINTAGE_A}server {{\n    listen 8443;\n}}\n"),
        );

        let diff = probe(root.path(), &files);
        assert_eq!(diff.lagging.len(), 2);
        assert!(diff.lagging.iter().all(|lag| lag.semantic));
        assert!(diff.front_proxy_handoff());
        // One fragment was present and differs: the set is not wholly new.
        assert!(!diff.nginx_first_render());

        // A dist tree that carries none of the set: the front proxy is
        // being wired in.
        let fresh = tempfile::tempdir().unwrap();
        let diff = probe(fresh.path(), &files);
        assert!(diff.lagging.iter().all(|lag| lag.absent && lag.semantic));
        assert!(diff.nginx_first_render());
    }

    /// A unit's lag is written like any other and is never a handoff: the
    /// server re-derives its unit from the pack.
    #[test]
    fn a_unit_lag_is_never_a_handoff() {
        let root = tempfile::tempdir().unwrap();
        let files = vec![unit("[Unit]\nDescription=moved\n")];
        write(root.path(), &files[0].rel(), "[Unit]\n");
        let diff = probe(root.path(), &files);
        assert_eq!(diff.lagging.len(), 1);
        assert!(diff.lagging[0].semantic);
        assert_eq!(diff.lagging[0].kind, DerivedKind::Unit);
        assert!(!diff.front_proxy_handoff());
    }

    /// `converge` writes exactly the lagging files and removes exactly the
    /// superseded owned files; everything else in the directories stays.
    #[test]
    fn converge_touches_only_what_the_probe_named() {
        let root = tempfile::tempdir().unwrap();
        let files = vec![
            http(&format!("{VINTAGE_A}{BODY}")),
            DerivedFile {
                place: DerivedPlace::Systemd {
                    file: "interflow-agent-desktop.service".to_owned(),
                },
                body: format!("{}[Unit]\n", render::build_vintage_comment()),
            },
        ];
        write(root.path(), &files[0].rel(), "stale\n");
        write(root.path(), &files[1].rel(), &files[1].body);
        write(
            root.path(),
            "nginx/http/interflow-vhost-ghost.conf",
            "retired\n",
        );
        write(root.path(), "nginx/http/custom.conf", "the operator's\n");
        write(
            root.path(),
            "systemd/interflow-agent-ghost.service",
            "retired\n",
        );

        let diff = probe(root.path(), &files);
        assert_eq!(diff.nginx_lagging(), vec!["nginx/http/interflow-http.conf"]);
        assert_eq!(
            diff.nginx_superseded(),
            vec!["nginx/http/interflow-vhost-ghost.conf"]
        );
        assert_eq!(
            diff.superseded,
            vec![
                (
                    DerivedDir::Systemd,
                    "interflow-agent-ghost.service".to_owned()
                ),
                (
                    DerivedDir::Nginx(FragmentDir::Http),
                    "interflow-vhost-ghost.conf".to_owned()
                ),
            ]
        );
        converge(root.path(), &files, &diff).unwrap();

        assert_eq!(
            std::fs::read_to_string(root.path().join(files[0].rel())).unwrap(),
            files[0].body
        );
        assert!(
            !root
                .path()
                .join("nginx/http/interflow-vhost-ghost.conf")
                .exists()
        );
        assert!(
            !root
                .path()
                .join("systemd/interflow-agent-ghost.service")
                .exists()
        );
        assert!(
            root.path().join("nginx/http/custom.conf").is_file(),
            "a file the renderer does not name is not its to remove"
        );
        assert_eq!(probe(root.path(), &files), DerivedDiff::default());
    }

    /// A managed directory the set renders nothing into is not probed and
    /// not pruned: a deployment that left the front-proxy topology keeps
    /// its fragments in dist.
    #[test]
    fn an_empty_set_leaves_its_directory_alone() {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            "nginx/http/interflow-vhost-edge.conf",
            "kept\n",
        );
        let files = vec![unit("[Unit]\n")];
        write(root.path(), &files[0].rel(), "[Unit]\n");

        let diff = probe(root.path(), &files);
        assert_eq!(
            diff.superseded,
            Vec::new(),
            "dist/nginx is not the renderer's here"
        );
        assert!(!diff.front_proxy_handoff());
        converge(root.path(), &files, &diff).unwrap();
        assert!(
            root.path()
                .join("nginx/http/interflow-vhost-edge.conf")
                .is_file()
        );
    }
}
