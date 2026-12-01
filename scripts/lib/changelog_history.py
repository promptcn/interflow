"""CHANGELOG history helpers shared by the guards (ships with the export).

`commit_introducing(root, version)` — the commit where `## [version]` went
0 -> 1 in CHANGELOG.md — is the "bump commit" every history-based changelog
rule counts from: check_changelog_debt.py diffs product surfaces since it,
and check_version_contract.py's epoch rule compares FORMAT_VERSION against
the tree it captured. One definition, two guards, both history shapes
(granular private commits, one commit per export publicly).
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

HEADING_RE = re.compile(r"(?m)^## \[([^\]]+)\]")


def git(root: Path, *args: str) -> str:
    """Run git, returning stdout; a non-zero exit raises RuntimeError for the
    caller's fail-closed handling."""
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def heading_count(text: str, version: str) -> int:
    return len(re.findall(rf"(?m)^## \[{re.escape(version)}\]", text))


def versioned_headings(text: str) -> list[str]:
    """Versioned section headings in file order; `[Unreleased]` excluded."""
    return [h for h in HEADING_RE.findall(text) if h.strip().lower() != "unreleased"]


def top_version(text: str) -> str | None:
    headings = versioned_headings(text)
    return headings[0] if headings else None


def commit_introducing(root: Path, version: str) -> str | None:
    """The newest commit where the '## [version]' heading went 0 -> 1.

    `git log -S` (pickaxe) lists only the commits that changed how often the
    heading text occurs — one or two in practice — instead of walking every
    commit that ever touched the file with a `git show` each (a hundred
    commits, ten seconds, on every pre-commit). Among those, the newest one
    that carries the heading while its parent does not is the bump (a
    missing parent — the root commit, one predating the file, or the edge of
    a shallow clone — counts as not carrying it)."""
    needle = f"## [{version}]"
    shas = git(root, "log", "--format=%H", f"-S{needle}", "--", "CHANGELOG.md").split()
    for sha in shas:
        content = git(root, "show", f"{sha}:CHANGELOG.md")
        if heading_count(content, version) < 1:
            continue
        try:
            parent_content = git(root, "show", f"{sha}^:CHANGELOG.md")
        except RuntimeError:
            parent_content = ""  # root commit, or parent predates the file
        if heading_count(parent_content, version) == 0:
            return sha
    return None
