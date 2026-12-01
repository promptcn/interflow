#!/usr/bin/env python3
"""Single source of the public-export trim patterns for README.md / justfile,
plus the commit-time no-wrap rule for docs/ references.

docs/ never exports (documentation/ is the born-public directory that ships
verbatim, guard-enforced by check_version_contract.py), and some
private-only tooling must not appear in the public tree — the exporter
rewrites those references in the PUBLISHED copies instead of maintaining
two documents. This module is the one place those transformations live:

- export_public.sh applies them to the exported copies (`--apply-readme` /
  `--apply-justfile`).
- `just ci` and the export preflight dry-run `--verify` against the PRIVATE
  tree so pattern drift fails at commit time, not at export time (a pattern
  once drifted for days because nothing checked it between exports).
- `--verify` also enforces the no-wrap rule below, for the same
  commit-time reason: the strip pass's comment surgery is line-oriented,
  so a wrapped docs/ path is a shape it cannot strip.

Each pattern must match its private source EXACTLY once. `--verify` is a
private-tree check by design: the published copies have the patterns applied
and will not match.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The strip pass in export_public.sh rewrites docs/ references in exported
# source comments with line-oriented regex surgery: a reference whose path
# wraps across lines survives as a fragment and reddens export gate 5 — the
# 2026-10-17 v0.11.0 export died on eight wrapped refs that had drifted in
# unnoticed since the previous export. This rule fails the wrap at commit
# time, over exactly the strip pass's scope. Out of scope: the guard/tool
# scripts gate 5 exempts (their pattern data and exemption lists
# legitimately name archive paths) and the private-only scripts that never
# export at all.
WRAP_SCOPE_ROOTS = (
    "THREAT_MODEL.md",
    "SECURITY.md",
    "Cargo.toml",
    "Dockerfile",
    "deny.toml",
    ".gitleaks.toml",
    "crates",
    "src",
    "src-tauri",
    "scripts",
    ".github",
)
WRAP_SCOPE_EXEMPT_SCRIPTS = {
    "export_public.sh",       # private-only: is the strip pass itself
    "release_public.sh",      # private-only release tooling
    "bump_version.py",        # private-only release tooling
    "check_config_reference.py",  # private-only guard (subject never exports)
    "check_private_tests.py",     # private-only guard (subject never exports)
    "check_version_contract.py",  # shipped, gate-5 exempt (pattern data)
    "check_product_language.py",  # shipped, gate-5 exempt (scan targets)
    "check_doc_surfaces.py",      # shipped, gate-5 exempt (scan targets)
    "check_changelog_debt.py",    # shipped, gate-5 exempt (path denylist)
    "export_trim.py",             # this file (trim-pattern data)
}
WRAPPED_REF = re.compile(r"docs/[A-Za-z0-9_.\-/]+")


def wrapped_ref_violations(root: Path) -> list[str]:
    findings: list[str] = []
    for name in WRAP_SCOPE_ROOTS:
        base = root / name
        if base.is_file():
            paths = [base]
        elif base.is_dir():
            paths = [p for p in base.rglob("*") if p.is_file()]
        else:
            continue
        for path in paths:
            rel = path.relative_to(root)
            if rel.parts[0] == "scripts" and rel.name in WRAP_SCOPE_EXEMPT_SCRIPTS:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                for match in WRAPPED_REF.finditer(line):
                    # A sentence period after the path is greedy-matched too
                    # (the class includes '.'); trim it before judging.
                    path = match.group(0).rstrip(".")
                    if not path.endswith(".md"):
                        findings.append(
                            f"{rel.as_posix()}:{lineno}: docs/ reference wraps — the "
                            "path must reach .md on one line (the export strip pass "
                            "is line-oriented surgery; a wrapped ref ships as a "
                            "fragment and fails the export gate)"
                        )
    return findings

# (name, old, new) — applied to the public copy of README.md.
README_TRIMS = [
    (
        "layout-tree",
        "├── examples/      ← generic, runnable scenario examples\n"
        "├── deployments/   ← environment-specific deployment configs (private)\n"
        "├── docs/          ← backlog (research / TODO) / development (implementation notes) / product (decision records)\n"
        "├── documentation/ ← published documentation: versioning & rotation policy\n",
        "├── examples/      ← generic, runnable scenario examples\n"
        "├── documentation/ ← published documentation: versioning & rotation policy\n",
    ),
    (
        "quickstart-identity-first",
        "See\n[docs/identity-first.md](docs/identity-first.md) for packs, rotation,\n"
        "revocation, `doctor`, and the registrar;",
        "See the deployment guide for packs, rotation, revocation, `doctor`, and\n"
        "the registrar;",
    ),
    (
        "adr-binary-size",
        'both transports available by default": `docs/product/2026-09-12-binary-size-positioning.md`',
        'both transports available by default"',
    ),
    (
        "adr-plugin-system",
        "keeping the hub pure: `docs/product/2026-09-12-plugin-system-positioning.md`",
        "keeping the hub pure",
    ),
    (
        "wire-format-ref",
        "reason codes — docs/design/wire-format.md)",
        "reason codes)",
    ),
    (
        "comparison-anchors",
        "anchors in `docs/backlog/2026-09-11-udp-and-quic-research.md`.",
        "anchors in [THREAT_MODEL.md](THREAT_MODEL.md).",
    ),
    (
        "techstack-config-reference",
        "defaults single-sourced in code — see `docs/config-reference.md`)",
        "defaults single-sourced in code)",
    ),
]

# (name, old, new) — applied to the public copy of justfile. The
# config-reference and private-tests guards drive private-side scripts
# against private-side subjects (docs/, deployments/ — neither exports), so
# the recipes and their `ci` dependencies drop out of the public tree;
# version-contract reads documentation/versioning.md, which ships with the
# export, so its recipe stays fully functional in both trees.
JUSTFILE_TRIMS = [
    (
        "config-reference-recipe",
        "# Config-reference drift guard (docs/config-reference.md never exports, so\n"
        "# public CI cannot run it — enforced here and by export_public.sh preflight)\n"
        "config-reference:\n"
        "    python3 scripts/check_config_reference.py\n"
        "\n",
        "",
    ),
    (
        "private-tests-recipe",
        "# Private-fixture test placement guard (deployments/ is private-only;\n"
        "# tests reading it must be named private_*.rs so the export drops them\n"
        "# wholesale — enforced here and by export_public.sh preflight)\n"
        "private-tests:\n"
        "    python3 scripts/check_private_tests.py\n"
        "\n",
        "",
    ),
    (
        "private-identifiers-recipe",
        "# Private-identifier guard (export gates 1–4 as a commit-time check: private\n"
        "# machine/service names, the contact domain outside SECURITY.md, absolute\n"
        "# local paths, key material — scans the export whitelist, the same list the\n"
        "# exporter copies from; enforced here and by export_public.sh on both trees)\n"
        "private-identifiers:\n"
        "    python3 scripts/check_private_identifiers.py\n"
        "\n",
        "",
    ),
    (
        # Its comment cites the private environment-axes table; the recipe's
        # subject (the dated development archive) never exports.
        "unverified-axes-recipe",
        "# Unverified-axis guard: implementation records that self-mark something\n"
        "# as unverified (尚未验证) must name the environment axis it cannot be\n"
        "# represented on (未验证项：<项> = <轴>). The enum and the per-axis CI\n"
        "# state live in the environment-axes table at\n"
        "# docs/ci-environment-axes.md\n"
        "# Effective 2026-11-29; earlier records are grandfathered (dated records\n"
        "# are never edited after the fact).\n"
        "unverified-axes:\n"
        "    python3 scripts/check_unverified_axes.py\n"
        "\n",
        "",
    ),
    (
        "export-trim-recipe",
        "# Export-trim pattern drift guard: the README/justfile trim patterns must\n"
        "# match the private sources exactly once, or the trim stage would fail\n"
        "# mid-export (also run by export_public.sh preflight; the recipe drops out\n"
        "# of the public justfile, whose README/justfile carry the patterns applied).\n"
        "export-trim:\n"
        "    python3 scripts/export_trim.py --verify\n",
        "",
    ),
]
# The `ci` recipe needs no trim: it selects stages through
# scripts/ci_stages.sh --daily, which skips the private-only stages where
# their scripts are absent — the same recipe line serves both trees.


def apply_to_file(path: Path, trims: list[tuple[str, str, str]]) -> None:
    text = path.read_text(encoding="utf-8")
    for name, old, new in trims:
        n = text.count(old)
        if n != 1:
            sys.exit(f"FAIL: trim pattern {name!r} matched {n} times (expected 1) in {path}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


def verify(private_root: Path) -> int:
    failures = 0
    for file_name, trims in (("README.md", README_TRIMS), ("justfile", JUSTFILE_TRIMS)):
        path = private_root / file_name
        if not path.is_file():
            print(f"FAIL: {file_name} missing under {private_root}")
            return 1
        text = path.read_text(encoding="utf-8")
        for name, old, _new in trims:
            n = text.count(old)
            if n != 1:
                failures += 1
            print(f"{'OK' if n == 1 else 'MISMATCH':8} {file_name}: {name}: {n} match(es)")
    wraps = wrapped_ref_violations(private_root)
    for finding in wraps:
        print(f"MISMATCH  {finding}")
        failures += 1
    # The published copies must carry no private docs/ reference: simulate
    # the trims in memory and run the exporter's gate-5 pattern on the
    # result. A recipe whose comment cites docs/ lands green in `just ci`
    # and dies at export gate 5 — the 2026-11-29 unverified-axes recipe did
    # exactly that; this check moves that failure to commit time.
    for file_name, trims in (("README.md", README_TRIMS), ("justfile", JUSTFILE_TRIMS)):
        published = (private_root / file_name).read_text(encoding="utf-8")
        for _name, old, new in trims:
            published = published.replace(old, new)
        for lineno, line in enumerate(published.splitlines(), start=1):
            if re.search(r"docs/[A-Za-z0-9_.-]", line):
                failures += 1
                print(
                    f"MISMATCH  published {file_name}:{lineno}: a private docs/ reference "
                    f"survives the trims — add a trim for that block: {line.strip()[:90]}"
                )
    if failures:
        print("FAIL: export trim patterns drifted from the private sources (or a docs/ reference wraps, or survives into the published copy) — update export_trim.py together with README.md/justfile, and keep docs/ paths on one line")
        return 1
    print("export trim patterns verified: each matches the private tree exactly once; no wrapped docs/ references; the published copies cite no private docs/")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--verify"]:
        return verify(ROOT)
    if len(argv) == 2 and argv[0] == "--apply-readme":
        apply_to_file(Path(argv[1]), README_TRIMS)
        print("==> README trimmed for the public tree")
        return 0
    if len(argv) == 2 and argv[0] == "--apply-justfile":
        apply_to_file(Path(argv[1]), JUSTFILE_TRIMS)
        print("==> justfile trimmed for the public tree")
        return 0
    print(
        "usage: export_trim.py --verify | --apply-readme <path> | --apply-justfile <path>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
