//! The manifest roster: which agent nodes a tree's `interflow.toml`
//! declares as its own.
//!
//! A distinct question from manifest *validity* — tree resolution asks it
//! about every tree under the deployments root, so the reading here is
//! deliberately section-scoped: only the `[agent]` table is consulted, and
//! a manifest whose unrelated sections are of a newer shape (one the
//! strict [`crate::manifest::Manifest`] reader would reject) still answers
//! the roster question. The leniency stops at the section boundary: each
//! entry is deserialized as an [`crate::manifest::AgentConfig`] — the one
//! definition of an agent entry — so the entry shape has no second copy
//! here to drift.

use crate::manifest::AgentConfig;

/// Whether the `[agent]` roster of this manifest text declares `sought`
/// (bare or `workspace/`-qualified, per [`agent_id_matches`]).
pub fn declares(manifest_text: &str, sought: &str) -> bool {
    declared_ids(manifest_text)
        .iter()
        .any(|id| agent_id_matches(id, sought))
}

/// The fleet's one agent-name rule: a declared `workspace/agent` id
/// answers to its qualified form exactly, or to the bare name by
/// `/`-suffix. `status wait`, the upgrade gate and roster-keyed tree
/// resolution all read this one predicate — more than one hit is the
/// caller's ambiguity to name, never a silent first match.
pub fn agent_id_matches(declared: &str, sought: &str) -> bool {
    declared == sought || declared.ends_with(&format!("/{sought}"))
}

/// The qualified `workspace/agent` ids the `[agent]` table declares,
/// sorted. Entries that do not parse as an [`AgentConfig`] (missing
/// `workspace`, unknown field) declare nothing; the healthy ones still
/// do. Unparseable text, or a manifest without the table, declares
/// nothing.
fn declared_ids(manifest_text: &str) -> Vec<String> {
    let Ok(value) = toml::from_str::<toml::Value>(manifest_text) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = value
        .get("agent")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|table| table.iter())
        .filter_map(|(id, entry)| {
            let config = entry.clone().try_into::<AgentConfig>().ok()?;
            Some(format!("{}/{}", config.workspace, id))
        })
        .collect();
    ids.sort();
    ids
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A full, strict-valid manifest — the same shape `manifest::tests`
    /// parses (realm/tls/identity/registrar/ingress/workspace/agent/route).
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

[agent.laptop]
workspace = "main"

[[agent.laptop.services]]
id = "ssh"
address = "127.0.0.1:22"

[[route]]
host = "asr.example.com"
service = "main/desktop/asr"
"#;

    /// The leniency contract: a newer unrelated section (one the strict
    /// reader rejects) does not take the roster hostage, and a broken
    /// agent entry is skipped without hiding its healthy neighbors.
    #[test]
    fn roster_reads_only_the_agent_table() {
        // A section the strict Manifest reader does not know yet — the
        // roster still answers.
        let newer = format!("{VALID}\n[future_section]\nkey = 1\n");
        assert!(crate::manifest::Manifest::parse(&newer).is_err());
        assert!(declares(&newer, "desktop"));

        // An entry that fails AgentConfig (workspace missing) declares
        // nothing; the healthy one beside it still does.
        let broken_entry = format!("{VALID}\n[agent.ghost]\nservices = []\n");
        assert!(!declares(&broken_entry, "ghost"));
        assert!(declares(&broken_entry, "desktop"));

        // An entry the strict reader would reject for lacking services or
        // mesh rules still declares — roster membership is a naming fact,
        // not a readiness verdict.
        let bare_member = format!("{VALID}\n[agent.headless]\nworkspace = \"main\"\n");
        assert!(crate::manifest::Manifest::parse(&bare_member).is_err());
        assert!(declares(&bare_member, "headless"));

        // No [agent] table, or not TOML at all: nothing declared.
        assert!(!declares("[realm]\nid = \"x\"\n", "desktop"));
        assert!(!declares("{ not toml", "desktop"));
    }

    /// Bare and qualified forms both hit; the wrong workspace never does.
    #[test]
    fn declares_matches_bare_and_qualified() {
        assert!(declares(VALID, "desktop"));
        assert!(declares(VALID, "main/desktop"));
        assert!(!declares(VALID, "other/desktop"));
        assert!(!declares(VALID, "absent"));
        assert!(
            declares(VALID, "laptop"),
            "a second agent in the table is declared too"
        );
    }

    /// The predicate table: exact qualified, `/`-suffix bare, and the
    /// near-misses that must NOT match.
    #[test]
    fn agent_id_matches_by_exact_or_suffix() {
        assert!(agent_id_matches("main/lan-a", "main/lan-a"));
        assert!(agent_id_matches("main/lan-a", "lan-a"));
        // A longer node name sharing the tail is not a suffix match on `/`.
        assert!(!agent_id_matches("main/x-lan-a", "lan-a"));
        assert!(!agent_id_matches("main/lan-a", "ain-a"));
        assert!(!agent_id_matches("main/lan-a", "other/lan-a"));
    }

    /// The cross-lock: for a strict-valid manifest, the lenient roster
    /// reading agrees exactly with `Manifest`'s own `agent` table — the
    /// shape this test asserts is the shape the reader defines, so the
    /// section-scoped leniency can never drift from the real entry shape.
    #[test]
    fn lenient_reading_locks_to_the_strict_manifest() {
        let strict = crate::manifest::Manifest::parse(VALID).unwrap();
        let from_strict: Vec<String> = {
            let mut ids: Vec<String> = strict
                .agent
                .iter()
                .map(|(id, config)| format!("{}/{}", config.workspace, id))
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(declared_ids(VALID), from_strict);
        assert_eq!(declared_ids(VALID), vec!["main/desktop", "main/laptop"]);
    }
}
