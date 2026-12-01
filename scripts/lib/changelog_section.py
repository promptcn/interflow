#!/usr/bin/env python3
"""The CHANGELOG section of one version — the release body's single source.

`## [X.Y.Z]` in CHANGELOG.md is curated once and becomes, verbatim, three
things: the annotated tag's body (scripts/release_public.sh), the GitHub
Release body (release.yml reads the tag annotation), and the text the
immutability contract compares every existing tag against. This module
extracts it ONE way so the three cannot disagree, and holds the GitHub
Release API's body limit so an oversized section fails at the bump
(scripts/bump_version.py), not at the tag.

Extraction is byte-compatible with the awk pipeline it replaced: the lines
after the heading up to the next `## ` heading, leading empty lines
dropped, trailing newlines collapsed to one — which is what `git tag -F -`
received before, so existing tag annotations keep comparing verbatim.

Usage (release tooling; ships so the public tree can run the same guards):
    python3 scripts/lib/changelog_section.py 0.13.0 [--root DIR] [--max-chars N]
Prints the section; exits 1 when it is absent/empty or longer than the cap.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# GitHub's Releases API rejects a body longer than 125,000 characters.
MAX_RELEASE_BODY_CHARS = 125_000

HEADING_LINE = re.compile(r"^## \[([^\]]+)\]")
SUBHEADING_RE = re.compile(r"(?m)^### (.+?)\s*$")

# The writer's own breaking-change marker, in either changelog shape:
#   - the dated-diary form: a `### … breaking …` subheading;
#   - the type-grouped form a release is curated into: a bullet whose scope
#     carries the tag, `- identity (breaking): …` (or `- **Breaking** — …`).
# Either must be paired with a `### Migration` section — the operator
# instructions are part of the breaking-change contract
# (documentation/versioning.md, "Format epoch" and "CHANGELOG").
BREAKING_SUBHEADING = re.compile(r"(?mi)^### .*\bbreaking\b")
BREAKING_BULLET_LEAD = re.compile(
    r"(?mi)^- (?:\*\*breaking\*\*|[^:\n]*\([^)\n]*\bbreaking\b[^)\n]*\)\s*:)"
)
MIGRATION_SUBHEADING = re.compile(r"(?m)^### Migration\b")


def requires_migration(body: str) -> bool:
    """True when a section declares a breaking change — a `### … breaking …`
    subheading or a `(breaking)` bullet lead — which the contract pairs with
    a `### Migration` section and a MINOR-or-higher bump."""
    return bool(BREAKING_SUBHEADING.search(body) or BREAKING_BULLET_LEAD.search(body))


def section(text: str, version: str) -> str:
    """The body of `## [version]` (its heading line excluded): everything up
    to the next `## ` heading, leading empty lines dropped, trailing newlines
    collapsed. '' when the section does not exist or is empty."""
    lines = text.split("\n")
    start = None
    for index, line in enumerate(lines):
        match = HEADING_LINE.match(line)
        if match and match.group(1).strip() == version:
            start = index + 1
            break
    if start is None:
        return ""
    end = len(lines)
    for index in range(start, len(lines)):
        if lines[index].startswith("## "):
            end = index
            break
    body = lines[start:end]
    while body and body[0] == "":
        body.pop(0)
    return "\n".join(body).rstrip("\n")


def read_changelog(root: Path) -> str:
    return (root / "CHANGELOG.md").read_text(encoding="utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="the section's version, e.g. 0.13.0")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument(
        "--max-chars",
        type=int,
        default=MAX_RELEASE_BODY_CHARS,
        help="the GitHub Release body cap (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    try:
        body = section(read_changelog(Path(args.root)), args.version)
    except OSError as exc:
        print(f"FAIL: cannot read CHANGELOG.md under {args.root}: {exc}", file=sys.stderr)
        return 1
    if not body.strip():
        print(f"FAIL: CHANGELOG.md has no [{args.version}] section", file=sys.stderr)
        return 1
    if len(body) > args.max_chars:
        print(
            f"FAIL: the [{args.version}] section is {len(body)} characters; the GitHub "
            f"Release body cap is {args.max_chars} — shorten the section before cutting",
            file=sys.stderr,
        )
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
