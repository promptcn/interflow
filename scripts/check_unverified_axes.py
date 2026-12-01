#!/usr/bin/env python3
"""Unverified-axis contract for implementation records.

Implementation records (one dated file per batch) self-mark what they
did NOT verify. The 2026-11-29 review (three production-first-attempt
failures whose commit messages knew the gap but nothing caught it) turned
that prose into a contract over the dated implementation records (one
file per batch under the development notes directory). The axis enum and
the per-axis CI state live in the contract table:
(internal design notes)
:

  a line that DECLARES something unverified (the phrase 尚未验证) must be
  backed by a sanctioned field in the same record naming the ENVIRONMENT
  AXIS that cannot be represented in the test fixtures:

      未验证项：<item> = <axis>

  axis ∈ the fixed enum in (internal design notes)
  (root / systemd / off-host / cross-machine / cross-version / network /
   real-issuer / data-scale / operator-path / target-libc).

Counting is per file: #sanctioned-fields >= #declarative-lines. Citations
(「…未验证」一项, quoting a backlog title) and negations (无环境轴未验证项)
do not declare anything and do not trigger.

Effective 2026-11-29: earlier records predate the contract and are
grandfathered unchanged (dated records are never edited after the fact) —
see (internal design notes).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEVELOPMENT = ROOT / "docs" / "development"
EFFECTIVE = "2026-11-29"

AXES = (
    "root",
    "systemd",
    "off-host",
    "cross-machine",
    "cross-version",
    "network",
    "real-issuer",
    "data-scale",
    "operator-path",
    "target-libc",
)

DECLARATION = "尚未验证"
FIELD = re.compile(
    r"未验证项[：:]\s*[^=。\n]+?=\s*(" + "|".join(AXES) + r")\b"
)
DATED = re.compile(r"^(\d{4})-(\d{2})-(\d{2})-")


def failures() -> list[str]:
    found: list[str] = []
    for path in sorted(DEVELOPMENT.glob("*.md")):
        m = DATED.match(path.name)
        if not m:
            continue
        dated = "-".join(m.groups())
        if dated < EFFECTIVE:
            continue  # grandfathered: the contract starts 2026-11-29
        text = path.read_text(encoding="utf-8")
        # An axis outside the enum is wrong no matter how many
        # declarations the file carries.
        unknown = [
            bad
            for bad in re.findall(r"未验证项[：:]\s*[^=。\n]+?=\s*([A-Za-z-]+)", text)
            if bad not in AXES
        ]
        if unknown:
            found.append(
                f"{path.relative_to(ROOT)}: axis not in the enum: "
                f"{', '.join(sorted(set(unknown)))} — the enum lives in "
                f"(internal design notes)"
            )
        declarations = sum(
            1 for line in text.splitlines() if DECLARATION in line
        )
        if declarations == 0:
            continue
        fields = FIELD.findall(text)
        if len(fields) < declarations:
            found.append(
                f"{path.relative_to(ROOT)}: {declarations} unverified "
                f"declaration(s) ({DECLARATION}) but {len(fields)} "
                f"sanctioned field(s) — every declaration needs "
                f"`未验证项：<项> = <轴>` with an axis from "
                f"(internal design notes)"
            )
    return found


def main() -> int:
    bad = failures()
    for line in bad:
        print(line, file=sys.stderr)
    if bad:
        return 1
    print("unverified-axis contract clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
