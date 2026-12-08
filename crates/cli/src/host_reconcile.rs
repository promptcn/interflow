//! Host-level reconciliation: units and packs against the signed roster.
//!
//! Retirement used to live in the runbook — "remember to disable the old
//! unit" — and a forgotten step armed a port race that only detonated on the
//! next reboot. This module names the leftovers; it never removes anything
//! (`node retire` is the one explicit action).
//!
//! Three structural judgments, no heuristics:
//!
//! 1. **unit ↔ pack cross-reference** — a unit whose `(kind, node)` has no
//!    installed pack (or a pack with no unit on a unit-managed layout) is a
//!    half-finished change either way;
//! 2. **the signed roster** (format epoch 3) — a pack absent from its
//!    realm's newest roster on this machine is a retired or renamed node's
//!    leftovers; membership is a signed fact, not a guess;
//! 3. **archive/staging exemption** — `*.previous`, `*.retired-<date>` and
//!    `.staging-*` siblings are deliberate history, never findings.

use interflow_identity::pack::PackKind;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One installed pack as the scan sees it.
struct InstalledPack {
    kind: PackKind,
    node: String,
    realm: String,
    dir: PathBuf,
    /// The embedded policy's roster authority when it carries one (format
    /// epoch 3+); `None` = no roster for this pack.
    roster: Option<PackRoster>,
}

/// One pack's roster view: the scope it speaks for (`""` = realm-wide,
/// otherwise the workspace slice it carries), its document generation, and
/// the signed `(kind, node)` rows.
struct PackRoster {
    scope: String,
    generation: u64,
    nodes: Vec<(String, String)>,
}

/// A unit file that names a node
/// (`interflow-<realm>.<kind>-<node>.service`).
struct UnitSlot {
    realm: String,
    kind: PackKind,
    node: String,
    path: PathBuf,
}

/// One reconciliation finding. `describe()` carries the operator-facing
/// line (glyph included); severity decides ⚠ (act before the next boot)
/// vs · (hygiene).
pub struct ReconcileFinding {
    realm: String,
    kind: PackKind,
    node: String,
    detail: FindingDetail,
}

enum FindingDetail {
    /// A unit with no installed pack — at boot systemd starts it against a
    /// missing tree, or worse, against whatever replaced it.
    UnitWithoutPack,
    /// A pack (with its unit, when one is present) that the realm's newest
    /// signed roster does not list — a retired or renamed node's leftovers.
    OffRoster { unit: Option<PathBuf> },
    /// A pack with no unit on a unit-managed layout — half-configured or
    /// half-retired; `node install` finishes it, `node retire` closes it.
    PackWithoutUnit,
}

impl ReconcileFinding {
    /// The operator-facing line, glyph first — the caller indents it.
    pub fn describe(&self) -> String {
        let slot = format!("{}.{}-{}", self.realm, self.kind.as_str(), self.node);
        let pack = format!(
            "realms/{}/packs/{}-{}",
            self.realm,
            self.kind.as_str(),
            self.node
        );
        match &self.detail {
            FindingDetail::UnitWithoutPack => format!(
                "⚠ unit interflow-{slot}.service has no installed pack — disable and remove \
                 it (interflow-cli node retire --pack {pack}), or it races for ports \
                 on the next boot",
            ),
            FindingDetail::OffRoster { unit } => match unit {
                Some(unit_path) => format!(
                    "⚠ {slot} (pack {pack} + unit {}) is NOT in the realm's current \
                     signed roster — retired or renamed; retire it: interflow-cli node \
                     retire --pack {pack}",
                    unit_path.display()
                ),
                None => format!(
                    "⚠ pack {pack} is NOT in the realm's current signed roster — \
                     retired or renamed; retire it: interflow-cli node retire --pack \
                     {pack}",
                ),
            },
            FindingDetail::PackWithoutUnit => format!(
                "· pack {pack} has no unit on this layout — run node install for it \
                 or retire it (interflow-cli node retire --pack {pack})",
            ),
        }
    }

    /// Whether the finding is a ⚠ (act) rather than a · (hygiene).
    pub const fn is_warning(&self) -> bool {
        !matches!(self.detail, FindingDetail::PackWithoutUnit)
    }
}

/// A directory name that is deliberate history, not a live install:
/// rollback (`<name>.previous`), retirement archives
/// (`<name>.retired-<date>`), and install staging (`.staging-*`).
fn is_history(name: &str) -> bool {
    name.starts_with('.') || name.ends_with(".previous") || name.contains(".retired-")
}

/// Parses `interflow-<realm>.<kind>-<node>.service` into its slot. Any
/// other name (the registrar unit, operator files) is not a node unit →
/// `None`. The `.` delimiter is unambiguous: realm and node names exclude
/// `.`, while both may contain `-`.
fn parse_unit_name(path: &Path) -> Option<(String, PackKind, String)> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("interflow-")?.strip_suffix(".service")?;
    let (realm, slot) = rest.split_once('.')?;
    if realm.is_empty() {
        return None;
    }
    let (kind_str, node) = slot.split_once('-')?;
    let kind = match kind_str {
        "ingress" => PackKind::Ingress,
        "agent" => PackKind::Agent,
        "hub" => PackKind::Hub,
        _ => return None,
    };
    (!node.is_empty()).then(|| (realm.to_owned(), kind, node.to_owned()))
}

/// Scans the realm-namespaced install root (`<root>/realms/<realm>/packs`).
fn scan_packs(realms_root: &Path) -> Vec<InstalledPack> {
    let Ok(realms) = std::fs::read_dir(realms_root) else {
        return Vec::new();
    };
    let mut packs = Vec::new();
    for realm_dir in realms.flatten() {
        let name = realm_dir.file_name();
        let Some(name) = name.to_str() else { continue };
        if is_history(name) || !realm_dir.path().is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(realm_dir.path().join("packs")) else {
            continue;
        };
        for entry in entries.flatten() {
            let pack_name = entry.file_name();
            let Some(pack_name) = pack_name.to_str() else {
                continue;
            };
            if is_history(pack_name) || !entry.path().is_dir() {
                continue;
            }
            let Ok((kind, node, realm)) =
                interflow_identity::pack_kind_node_realm_of(&entry.path())
            else {
                continue;
            };
            let roster =
                interflow_identity::pack_roster_of(&entry.path()).map(|authority| PackRoster {
                    scope: authority.scope,
                    generation: authority.generation,
                    nodes: authority
                        .nodes
                        .into_iter()
                        .map(|node| (node.kind, node.node))
                        .collect(),
                });
            packs.push(InstalledPack {
                kind,
                node,
                realm,
                dir: entry.path(),
                roster,
            });
        }
    }
    packs
}

fn scan_units(unit_dir: &Path) -> Vec<UnitSlot> {
    let Ok(entries) = std::fs::read_dir(unit_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter_map(|path| {
            parse_unit_name(&path).map(|(realm, kind, node)| UnitSlot {
                realm,
                kind,
                node,
                path,
            })
        })
        .collect()
}

/// `(realm, scope)` — `""` scope is the realm-wide document.
type RosterScope = (String, String);
/// The signed roster rows as `(kind, node)` pairs.
type RosterRows = Vec<(String, String)>;

/// The newest roster per `(realm, scope)` among the installed packs. Scopes
/// are independent lineages, so generations are only compared within one
/// scope — a workspace slice's number says nothing about another
/// workspace's or the realm document's. A scope whose packs all predate the
/// roster face (or whose policies are unreadable) simply has no entry —
/// roster judgment is skipped for it, never guessed. Same-generation ties
/// break on the directory name purely for determinism.
fn newest_rosters_by_scope(packs: &[InstalledPack]) -> BTreeMap<RosterScope, (u64, RosterRows)> {
    let mut by_scope: BTreeMap<RosterScope, (u64, String, RosterRows)> = BTreeMap::new();
    for pack in packs {
        let Some(roster) = &pack.roster else {
            continue;
        };
        let key = (pack.realm.clone(), roster.scope.clone());
        let dir_name = pack
            .dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let better = by_scope
            .get(&key)
            .is_none_or(|(current_gen, current_dir, _)| {
                (roster.generation, &dir_name) > (*current_gen, current_dir)
            });
        if better {
            by_scope.insert(key, (roster.generation, dir_name, roster.nodes.clone()));
        }
    }
    by_scope
        .into_iter()
        .map(|(key, (generation, _, nodes))| (key, (generation, nodes)))
        .collect()
}

/// The roster that covers one pack: the realm-wide document when the realm
/// has one, otherwise the pack's own scope. `None` = unjudgeable.
fn covering_roster<'a>(
    rosters: &'a BTreeMap<RosterScope, (u64, RosterRows)>,
    pack: &InstalledPack,
) -> Option<&'a (u64, RosterRows)> {
    let realm_scope = (pack.realm.clone(), String::new());
    if let Some(roster) = rosters.get(&realm_scope) {
        return Some(roster);
    }
    let own_scope = pack.roster.as_ref()?.scope.clone();
    rosters.get(&(pack.realm.clone(), own_scope))
}

/// Scans one host's footprint.
///
/// `unit_dir` is the systemd unit directory (self-contained layouts use
/// `<root>/systemd`); `realms_root` is the realm-namespaced install root
/// (`<root>/realms`). Purely read-only; findings are named, never acted
/// on.
pub fn scan(unit_dir: &Path, realms_root: &Path) -> Vec<ReconcileFinding> {
    let packs = scan_packs(realms_root);
    let units = scan_units(unit_dir);
    let rosters = newest_rosters_by_scope(&packs);
    let unit_dir_exists = unit_dir.is_dir();
    let same_slot = |unit: &UnitSlot, pack: &InstalledPack| {
        unit.realm == pack.realm && unit.kind == pack.kind && unit.node == pack.node
    };

    let mut findings = Vec::new();
    // 1. Units with no installed pack.
    for unit in &units {
        if !packs.iter().any(|pack| same_slot(unit, pack)) {
            findings.push(ReconcileFinding {
                realm: unit.realm.clone(),
                kind: unit.kind,
                node: unit.node.clone(),
                detail: FindingDetail::UnitWithoutPack,
            });
        }
    }
    for pack in &packs {
        // 2. The signed roster: absent membership names retired/renamed
        //    leftovers, pack AND unit together.
        let roster_knows_it = covering_roster(&rosters, pack).is_none_or(|(_, roster)| {
            roster
                .iter()
                .any(|(kind, node)| *kind == pack.kind.as_str() && node == &pack.node)
        });
        if !roster_knows_it {
            let unit = units
                .iter()
                .find(|unit| same_slot(unit, pack))
                .map(|unit| unit.path.clone());
            findings.push(ReconcileFinding {
                realm: pack.realm.clone(),
                kind: pack.kind,
                node: pack.node.clone(),
                detail: FindingDetail::OffRoster { unit },
            });
            continue;
        }
        // 3. A rostered pack with no unit on a unit-managed layout.
        if unit_dir_exists && !units.iter().any(|unit| same_slot(unit, pack)) {
            findings.push(ReconcileFinding {
                realm: pack.realm.clone(),
                kind: pack.kind,
                node: pack.node.clone(),
                detail: FindingDetail::PackWithoutUnit,
            });
        }
    }
    findings
}

/// The ingress node names installed under a packs root (history siblings
/// excluded) — the nginx fragment reconciliation's expected-vhost source.
///
/// A machine's nginx carries vhosts for the ingress nodes installed ON it,
/// and the packs root is the host's own record of that set.
pub fn installed_ingress_nodes(realms_root: &Path, realm: &str) -> Vec<String> {
    let mut nodes: Vec<String> = scan_packs(realms_root)
        .into_iter()
        .filter(|pack| pack.realm == realm && pack.kind == PackKind::Ingress)
        .map(|pack| pack.node)
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes
}

/// Whether the machine doctor runs on hosts the pack's node.
///
/// The axis every host-local check needs as an INPUT and the old
/// file-world matrix lacked: "no certificate at the path" has two causes
/// (真缺件 vs 你不在那台机器上) and only placement separates them.
/// (internal design notes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePlacement {
    /// This machine is the node's host (or the operator declared the layout
    /// local) — host-local checks run for real and missing files are red.
    OnThisHost,
    /// Neither the machine's own records nor the operator claim the node
    /// here — host-local checks skip with a note; the fix is "run doctor
    /// on the right machine", never a prescription executed here.
    OffHost,
}

/// The four facts `resolve_placement` decides on.
///
/// Every one is a record that EXISTS at birth (the install landing,
/// nginx's own fragment, the conventional layout, the operator's flag);
/// none is guessed downstream.
// Four independent records, honestly one bit each — collapsing them into
// a bitmask or an enum would hide which records were consulted.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementFacts {
    /// `--certs-dir` was passed explicitly — the operator declares the
    /// layout lives on THIS machine (strongest intent; overrides all).
    pub certs_dir_explicit: bool,
    /// The conventional certificate directory exists locally.
    pub certs_dir_present: bool,
    /// The install record (`<root>/packs/<kind>-<node>`, where
    /// `node install` lands packs) contains this node — the pack landing
    /// is what binds a node to a machine.
    pub node_installed_here: bool,
    /// This node's deployed vhost fragment is on this machine — nginx's
    /// own record that it terminates this node's public TLS here.
    pub node_vhost_fragment_here: bool,
}

/// The pure core: any one claiming signal places the node on this host.
///
/// Off-host is the single cell where nothing does; the installed-record
/// signal is what keeps a freshly-installed node whose placement never ran
/// a TRUE red on the right machine instead of an off-host skip.
pub const fn resolve_placement(facts: &PlacementFacts) -> NodePlacement {
    let PlacementFacts {
        certs_dir_explicit,
        certs_dir_present,
        node_installed_here,
        node_vhost_fragment_here,
    } = facts;
    if *certs_dir_explicit
        || *certs_dir_present
        || *node_installed_here
        || *node_vhost_fragment_here
    {
        NodePlacement::OnThisHost
    } else {
        NodePlacement::OffHost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes a minimal installable pack: pack.toml carrying the identity
    /// face plus (optionally) an embedded policy with a roster.
    fn write_pack(
        realms_root: &Path,
        kind: &str,
        node: &str,
        realm: &str,
        generation: u64,
        roster: Option<&[(&str, &str)]>,
    ) -> PathBuf {
        let dir = realms_root
            .join(realm)
            .join("packs")
            .join(format!("{kind}-{node}"));
        std::fs::create_dir_all(dir.join("policy")).unwrap();
        std::fs::write(
            dir.join("pack.toml"),
            format!(
                "format_version = 3\nkind = \"{kind}\"\nrealm = \"{realm}\"\nworkspace = \
                 \"\"\nnode = \"{node}\"\ngeneration = {generation}\ncreated = \
                 \"2026-11-04T00:00:00Z\"\nexpires = \"2026-12-04T00:00:00Z\"\ncontrol_endpoint \
                 = \"hub.example.com:6666\"\nleaf_ttl_secs = 7776000\nidentity_mode = \
                 \"offline\"\n"
            ),
        )
        .unwrap();
        if let Some(roster) = roster {
            let mut policy = format!(
                "generation = {generation}\nroutes = []\nservices = \
                 []\ningress_authorizations = []\nmesh = []\nmesh_egress = []\n"
            );
            for (kind, node) in roster {
                policy.push_str("\n[[nodes]]\nkind = \"");
                policy.push_str(kind);
                policy.push_str("\"\nnode = \"");
                policy.push_str(node);
                policy.push_str("\"\n");
            }
            std::fs::write(dir.join("policy").join("policy.toml"), policy).unwrap();
        }
        dir
    }

    fn write_unit(unit_dir: &Path, realm: &str, kind: &str, node: &str) {
        std::fs::create_dir_all(unit_dir).unwrap();
        std::fs::write(
            unit_dir.join(format!("interflow-{realm}.{kind}-{node}.service")),
            "# unit\n",
        )
        .unwrap();
    }

    fn temp_layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let units = root.join("systemd");
        let realms = root.join("realms");
        std::fs::create_dir_all(&realms).unwrap();
        (tmp, units, realms)
    }

    fn described(findings: &[ReconcileFinding]) -> Vec<String> {
        findings.iter().map(ReconcileFinding::describe).collect()
    }

    /// The in-service shape: every pack rostered, every pack with its unit —
    /// zero findings, multi-realm included.
    #[test]
    fn in_service_multi_realm_layout_is_silent() {
        let (_tmp, units, packs) = temp_layout();
        let roster = &[
            ("ingress", "ecs-edge"),
            ("agent", "worker"),
            ("hub", "ecs-hub"),
        ];
        write_pack(&packs, "ingress", "ecs-edge", "expose", 8, Some(roster));
        write_pack(&packs, "hub", "ecs-hub", "mesh", 5, Some(roster));
        write_pack(&packs, "agent", "worker", "mesh", 5, Some(roster));
        write_unit(&units, "expose", "ingress", "ecs-edge");
        write_unit(&units, "mesh", "hub", "ecs-hub");
        write_unit(&units, "mesh", "agent", "worker");
        assert!(
            scan(&units, &packs).is_empty(),
            "an in-service multi-realm host must produce zero findings"
        );
    }

    /// The rename shape from the epoch-2 redeploy: the old unit AND the old
    /// pack both remain (mutually consistent, invisible to cross-reference)
    /// — the newest roster names BOTH, with the retire instruction.
    #[test]
    fn renamed_pair_is_named_by_the_roster() {
        let (_tmp, units, packs) = temp_layout();
        let old_roster = &[("hub", "promptcn"), ("ingress", "edge")];
        let new_roster = &[("hub", "ecs-hub"), ("ingress", "ecs-edge")];
        write_pack(&packs, "hub", "promptcn", "mesh", 4, Some(old_roster));
        write_pack(&packs, "ingress", "edge", "expose", 4, Some(old_roster));
        write_pack(&packs, "hub", "ecs-hub", "mesh", 9, Some(new_roster));
        write_pack(&packs, "ingress", "ecs-edge", "expose", 9, Some(new_roster));
        write_unit(&units, "mesh", "hub", "promptcn");
        write_unit(&units, "expose", "ingress", "edge");
        write_unit(&units, "mesh", "hub", "ecs-hub");
        write_unit(&units, "expose", "ingress", "ecs-edge");
        let lines = described(&scan(&units, &packs));
        assert_eq!(lines.len(), 2, "exactly the two stale pairs: {lines:?}");
        for line in &lines {
            assert!(
                line.contains("NOT in the realm's current signed roster"),
                "{line}"
            );
            assert!(
                line.contains("node retire"),
                "the executable remedy: {line}"
            );
        }
        assert!(
            lines
                .iter()
                .any(|l| l.contains("realms/mesh/packs/hub-promptcn")
                    && l.contains("interflow-mesh.hub-promptcn.service")),
            "the finding names the pack AND the unit: {lines:?}"
        );
        assert!(
            lines[0].starts_with("⚠") && lines[1].starts_with("⚠"),
            "roster findings are warnings: {lines:?}"
        );
    }

    /// Half-finished changes: a unit whose pack is gone (the boot-race
    /// trap), and a rostered pack with no unit.
    #[test]
    fn cross_reference_names_both_half_states() {
        let (_tmp, units, packs) = temp_layout();
        let roster = &[("hub", "ecs-hub"), ("ingress", "ecs-edge")];
        write_pack(&packs, "hub", "ecs-hub", "mesh", 9, Some(roster));
        write_pack(&packs, "ingress", "ecs-edge", "expose", 9, Some(roster));
        // The old ingress's unit survived its pack's removal.
        write_unit(&units, "expose", "ingress", "edge");
        // The hub pack never got its unit.
        write_unit(&units, "expose", "ingress", "ecs-edge");
        let lines = described(&scan(&units, &packs));
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains(
                "unit interflow-expose.ingress-edge.service has no \
                 installed pack"
            ) && l.starts_with("⚠")),
            "the unit-without-pack danger is named: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("realms/mesh/packs/hub-ecs-hub has no unit")
                    && l.starts_with("·")),
            "the pack-without-unit hygiene note is named: {lines:?}"
        );
    }

    /// Deliberate history is never a finding; pre-roster policies are never
    /// guessed at (graceful degradation to cross-reference only).
    #[test]
    fn history_dirs_and_pre_roster_packs_are_exempt() {
        let (_tmp, units, packs) = temp_layout();
        // Rollback + retirement archives + staging siblings.
        write_pack(&packs, "hub", "ecs-hub", "mesh", 9, None);
        std::fs::rename(
            packs.join("mesh").join("packs").join("hub-ecs-hub"),
            packs
                .join("mesh")
                .join("packs")
                .join("hub-ecs-hub.previous"),
        )
        .unwrap();
        write_pack(&packs, "ingress", "edge", "expose", 4, None);
        std::fs::rename(
            packs.join("expose").join("packs").join("ingress-edge"),
            packs
                .join("expose")
                .join("packs")
                .join("ingress-edge.retired-2026-11-04"),
        )
        .unwrap();
        std::fs::create_dir_all(
            packs
                .join("mesh")
                .join("packs")
                .join(".staging-install-999"),
        )
        .unwrap();
        write_unit(&units, "mesh", "hub", "ecs-hub");
        // A pre-epoch-3 pack (policy without the nodes face): roster judgment
        // is skipped — its unit exists, its pack parses, zero findings.
        write_pack(&packs, "agent", "laptop", "mesh", 2, None);
        write_pack(&packs, "hub", "ecs-hub", "mesh", 9, None);
        write_unit(&units, "mesh", "agent", "laptop");
        assert!(
            scan(&units, &packs).is_empty(),
            "history and pre-roster shapes must stay silent"
        );
    }

    /// The registrar unit is not a node unit; foreign files in the packs
    /// root are not packs.
    #[test]
    fn non_node_surfaces_are_ignored() {
        let (_tmp, units, packs) = temp_layout();
        write_unit(&units, "mesh", "hub", "ecs-hub");
        write_pack(&packs, "hub", "ecs-hub", "mesh", 9, None);
        std::fs::create_dir_all(&units).unwrap();
        std::fs::write(units.join("interflow-registrar.service"), "# unit\n").unwrap();
        std::fs::create_dir_all(packs.join("not-a-pack")).unwrap();
        std::fs::write(packs.join("README.md"), "hi\n").unwrap();
        assert!(scan(&units, &packs).is_empty());
    }

    /// A missing unit directory (GUI-style pack roots) skips the unit face;
    /// roster judgment still runs.
    #[test]
    fn missing_unit_dir_degrades_to_roster_only() {
        let (_tmp, units, packs) = temp_layout();
        let new_roster = &[("agent", "laptop")];
        write_pack(&packs, "agent", "laptop", "mesh", 5, Some(new_roster));
        write_pack(&packs, "agent", "old-laptop", "mesh", 2, Some(new_roster));
        // No unit dir at all.
        let lines = described(&scan(&units, &packs));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("agent-old-laptop"), "{lines:?}");
    }

    /// The placement matrix: all sixteen signal combinations, the missing
    /// vantage axis made testable — the same file world resolves
    /// differently for an observer on the node's host vs anywhere else.
    /// Off-host is exactly the one cell where nothing claims the node here.
    #[test]
    fn placement_matrix_has_exactly_one_off_host_cell() {
        let mut off_host_cells = 0;
        for explicit in [false, true] {
            for certs_present in [false, true] {
                for installed in [false, true] {
                    for fragment in [false, true] {
                        let facts = PlacementFacts {
                            certs_dir_explicit: explicit,
                            certs_dir_present: certs_present,
                            node_installed_here: installed,
                            node_vhost_fragment_here: fragment,
                        };
                        let placement = resolve_placement(&facts);
                        if explicit || certs_present || installed || fragment {
                            assert_eq!(placement, NodePlacement::OnThisHost, "{facts:?}");
                        } else {
                            assert_eq!(placement, NodePlacement::OffHost, "{facts:?}");
                            off_host_cells += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(off_host_cells, 1, "off-host is the nothing-claims-it cell");
    }

    /// The installed record alone places the node here — a freshly
    /// installed node whose certificate placement never ran stays a TRUE
    /// red on the right machine (the case a layout-probe-only gate would
    /// have wrongly skipped).
    #[test]
    fn install_record_alone_places_the_node_on_this_host() {
        assert_eq!(
            resolve_placement(&PlacementFacts {
                certs_dir_explicit: false,
                certs_dir_present: false,
                node_installed_here: true,
                node_vhost_fragment_here: false,
            }),
            NodePlacement::OnThisHost
        );
    }
}
