//! Pack identity as a value — what "this pack content" means across time.
//!
//! A pack directory is named by a path, but its CONTENT is named by a pair:
//! the rotation generation and the digest of the `SHA256SUMS` manifest. Every
//! question the operator surfaces ask — "is this an upgrade?", "did a
//! re-render change the bytes under the same generation?", "is this a
//! rollback?", "is the node still running what is on disk?" — is a question
//! about two stamps. Before this type each surface answered with its own
//! pair of loose values and its own comparison; [`PackStamp::relation`] is
//! the single place that comparison lives.
//!
//! The stamp deliberately excludes `state/` (the node-local lineage: the
//! credential ledger, the policy channel, CRL snapshots) — a renewal or a
//! hub-served policy never moves a stamp. It names signed pack content.

use super::load::{digests_file_digest, lenient_generation};
use interflow_contract::Generation;
use std::path::Path;

/// The content identity of one pack: its rotation generation plus the
/// digest of its `SHA256SUMS` manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackStamp {
    /// The rotation generation shared by the pack and its signed objects.
    pub generation: Generation,
    /// `sha256:` + hex of the `SHA256SUMS` manifest content.
    pub digest: String,
}

/// How one pack content relates to another for the same node — the doctrine
/// "installing moves forward only; rollbacks are typed" as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackRelation {
    /// The same content.
    Same,
    /// A newer generation: the forward move every install surface accepts.
    Advanced,
    /// The same generation, different bytes — a re-applied manifest
    /// re-renders one generation with new content (an h2→QUIC transport
    /// switch, a narrowed trust scope), which only the digest catches.
    Rewritten,
    /// An older generation: the move no install surface makes on its own.
    /// Deliberate rollbacks are typed (`node install --allow-downgrade`).
    RolledBack,
}

impl PackStamp {
    /// The stamp of what is on disk at `dir` right now: two small reads, no
    /// verification. A probe answers "did the content move", never "may a
    /// node boot here" — that stays the strict loader's job. `None` = the
    /// directory is not a readable pack (no manifest, no digest file).
    #[must_use]
    pub fn probe(dir: &Path) -> Option<Self> {
        let generation = lenient_generation(dir).ok()?;
        let digest = digests_file_digest(dir).ok()?;
        Some(Self { generation, digest })
    }

    /// The digest half alone, as revocation-record provenance when the file
    /// is intact. Tolerant on purpose: the digest is context for humans, not
    /// a gate — a `pack.toml` the lenient generation probe cannot read must
    /// not cost a revocation its provenance.
    #[must_use]
    pub fn digest_of(dir: &Path) -> Option<String> {
        digests_file_digest(dir).ok()
    }

    /// How `next` relates to this stamp.
    #[must_use]
    pub fn relation(&self, next: &PackStamp) -> PackRelation {
        match next.generation.cmp(&self.generation) {
            std::cmp::Ordering::Greater => PackRelation::Advanced,
            std::cmp::Ordering::Less => PackRelation::RolledBack,
            std::cmp::Ordering::Equal if next.digest != self.digest => PackRelation::Rewritten,
            std::cmp::Ordering::Equal => PackRelation::Same,
        }
    }
}

impl PackRelation {
    /// The one-line name a log or a card shows for the move.
    #[must_use]
    pub const fn narrate(self) -> &'static str {
        match self {
            Self::Same => "the same content it started on",
            Self::Advanced => "a newer generation",
            Self::Rewritten => "the same generation re-rendered",
            Self::RolledBack => "an older generation",
        }
    }
}

/// Which signed policy a loaded pack serves, and why — the provenance face
/// for "which distribution channel is this node actually running".
///
/// A bundle in `state/policy` that fails verification or rolls back is
/// rejected and the embedded snapshot keeps serving (fail-keep). The
/// rejection is a condition of the loaded data, so it rides OUT as data:
/// the loop that reloads a running node's pack logs it on the transition,
/// and every read face (the policy watch plane, `identity inspect`) shows
/// it. Before this enum the loader logged the rejection itself on every
/// load, and each periodic loader re-announced one standing condition
/// forever — every 60 s in the renewal loop, every 5 min in the GUI's
/// health refresh
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOrigin {
    /// `state/policy` carries no bundle: the embedded snapshot serves.
    Embedded,
    /// A newer signed bundle in `state/policy` superseded the snapshot.
    StateChannel,
    /// A bundle is present but was rejected (rollback, bad signature, parse
    /// failure); the embedded snapshot keeps serving. The reason names the
    /// category.
    Rejected { reason: String },
}

impl PolicyOrigin {
    /// Whether the live policy came from the node-local channel.
    #[must_use]
    pub const fn from_state_channel(&self) -> bool {
        matches!(self, Self::StateChannel)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn stamp(generation: Generation, digest: &str) -> PackStamp {
        PackStamp {
            generation,
            digest: digest.to_owned(),
        }
    }

    /// The doctrine as a value: forward moves and rewrites are distinct,
    /// equal content is `Same`, and a lower generation is a rollback no
    /// matter what the digest says.
    #[test]
    fn relation_classifies_every_move() {
        let base = stamp(6, "sha256:a");
        assert_eq!(base.relation(&stamp(6, "sha256:a")), PackRelation::Same);
        assert_eq!(base.relation(&stamp(7, "sha256:b")), PackRelation::Advanced);
        assert_eq!(
            base.relation(&stamp(6, "sha256:b")),
            PackRelation::Rewritten,
            "a same-generation re-render is a content move, not a no-op"
        );
        assert_eq!(
            base.relation(&stamp(5, "sha256:b")),
            PackRelation::RolledBack
        );
        // A rolled-back generation is a rollback even when its bytes differ
        // from everything seen before.
        assert_eq!(
            base.relation(&stamp(5, "sha256:c")),
            PackRelation::RolledBack
        );
    }

    /// The probe is provenance, not a gate: it reads a rendered pack's
    /// stamp, agrees with the strict loader's digest, and reports `None`
    /// for anything that is not a readable pack.
    #[test]
    fn probe_reads_a_rendered_pack_and_refuses_non_packs() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = crate::issuance::IssuerStore::open(tmp.path().join("issuer"));
        issuer.ensure_realm().unwrap();
        issuer.ensure_workspace("main").unwrap();
        issuer.ensure_policy_key().unwrap();
        let manifest = crate::manifest::Manifest::parse(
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
"#,
        )
        .unwrap();
        let out = tmp.path().join("packs/agent-desktop");
        crate::pack::render::AgentCredentialPack::render(&issuer, &manifest, "desktop", 4, &out)
            .unwrap();

        let loaded = crate::pack::CredentialPack::load_runtime(&out).unwrap();
        assert_eq!(PackStamp::probe(&out), Some(loaded.stamp()));
        assert!(
            loaded.same_identity(&loaded),
            "a pack is the same member of the mesh as itself"
        );

        // Runtime state never moves the stamp.
        std::fs::create_dir_all(out.join("state/policy")).unwrap();
        std::fs::write(out.join("state/policy/live.policy"), b"hot").unwrap();
        assert_eq!(PackStamp::probe(&out), Some(loaded.stamp()));

        let empty = tempfile::tempdir().unwrap();
        assert_eq!(PackStamp::probe(empty.path()), None);
        assert_eq!(PackStamp::digest_of(empty.path()), None);
    }
}
