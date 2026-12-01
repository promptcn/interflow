#!/usr/bin/env python3
"""CI-stage roster lockstep guard (binaries.list precedent, for CI jobs).

Every stage the public CI runs is defined ONCE — its command line in
scripts/ci_stages.sh, its name and coverage in scripts/lib/ci_stages.list —
and the places that select stages (ci.yml's jobs, the exporter's local
parity, `just ci`, the pre-commit hook) pick from that roster by name or by
set. This guard holds the pieces together so the v0.12.0 shape cannot come
back: four jobs existed only as ci.yml command lines, the export parity ran
the test stages alone, and eight red rounds reached public main before the
difference was noticed.

  1. every non-platform stage is invoked by ci.yml THROUGH the script, and
     every platform stage names a ci.yml job (the runner IS the stage);
  2. every stage ci.yml invokes is on the roster;
  3. command lines live only in the script: an inlined `cargo clippy` /
     `cargo fmt` / `cargo nextest` / … in a non-platform job is a second
     definition — only the platform jobs, whose Linux-container and Windows
     shapes the script cannot take, may spell commands;
  4. the script's set expansions (--hook / --daily / --all-local) equal what
     the roster says they are;
  5. the consumers select by set, never by a hand-kept list: `just ci` runs
     --daily and `just ci-parity` --all-local; export_public.sh (private
     tree) runs --all-local on the export and --private on the source;
     .githooks/pre-commit (private tree) runs --hook;
  6. every invocation the consumers spell RESOLVES — the script's own
     --print settles each one, so a set word where a stage name belongs or
     a stage that is not on the roster reddens here, at commit time, instead
     of at the first real export.
  7. one compiler, declared once: rust-toolchain.toml pins an exact x.y.z
     and every workflow toolchain step installs that channel from the file
     (`@master` + `toolchain: ${{ steps.toolchain.outputs.channel }}`, never
     a floating `@stable`) — in ci.yml and in release.yml alike.

Ships with the export and runs in the public CI (guards stage): ci.yml and
the script are public, so the lockstep is checked where the jobs run.
Private-only consumers are checked when present and skipped when not.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROSTER = ROOT / "scripts/lib/ci_stages.list"
SCRIPT = ROOT / "scripts/ci_stages.sh"
WORKFLOW = ROOT / ".github/workflows/ci.yml"
JUSTFILE = ROOT / "justfile"
EXPORTER = ROOT / "scripts/export_public.sh"
HOOK = ROOT / ".githooks/pre-commit"

COVERAGES = ("daily", "release", "private", "platform")
HOOK_FLAGS = ("y", "n")
SETS = ("hook", "daily", "all-local", "private")

# A workflow job: two-space-indented id, then its four-space-indented body.
JOB_RE = re.compile(r"(?m)^  ([A-Za-z0-9_-]+):\n((?:    .*\n|\n)*)")
# A stage invocation, on one line: `run: bash scripts/ci_stages.sh <args>`.
INVOCATION_RE = re.compile(r"run:\s*bash scripts/ci_stages\.sh([^\n]*)")
# Any invocation in any consumer: the script's path, then its arguments up
# to the end of the line or a shell separator.
ANY_INVOCATION_RE = re.compile(r"scripts/ci_stages\.sh((?:\s+[^\s|&;`\"'>)]+)+)")
# Command lines that belong in the script, nowhere else in the workflow.
INLINED_COMMANDS = (
    "cargo fmt",
    "cargo clippy",
    "cargo machete",
    "cargo deny",
    "cargo nextest",
    "cargo test",
    "npm ci",
    "npm run",
)


def parse_roster() -> tuple[dict[str, tuple[str, str]], list[str]]:
    """stage -> (coverage, hook), in file order, plus the file's own problems."""
    stages: dict[str, tuple[str, str]] = {}
    problems: list[str] = []
    for lineno, raw in enumerate(ROSTER.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) != 4:
            problems.append(f"{ROSTER.name}:{lineno}: expected 'stage | coverage | hook | summary'")
            continue
        name, coverage, hook, _summary = cells
        if not re.fullmatch(r"[a-z0-9-]+", name):
            problems.append(f"{ROSTER.name}:{lineno}: stage name {name!r} must be [a-z0-9-]+")
        if coverage not in COVERAGES:
            problems.append(f"{ROSTER.name}:{lineno}: coverage {coverage!r} must be one of {COVERAGES}")
        if hook not in HOOK_FLAGS:
            problems.append(f"{ROSTER.name}:{lineno}: hook {hook!r} must be y or n")
        if name in stages:
            problems.append(f"{ROSTER.name}:{lineno}: stage {name!r} is listed twice")
        stages[name] = (coverage, hook)
    return stages, problems


def expected_set(stages: dict[str, tuple[str, str]], stage_set: str) -> list[str]:
    """What a set means, straight from the roster columns."""
    if stage_set == "hook":
        return [name for name, (_coverage, hook) in stages.items() if hook == "y"]
    if stage_set == "daily":
        return [name for name, (coverage, _hook) in stages.items() if coverage in ("daily", "private")]
    if stage_set == "all-local":
        return [name for name, (coverage, _hook) in stages.items() if coverage != "platform"]
    if stage_set == "private":
        return [name for name, (coverage, _hook) in stages.items() if coverage == "private"]
    raise ValueError(stage_set)


def script_expansion(stage_set: str) -> list[str]:
    result = subprocess.run(
        ["bash", str(SCRIPT), "--list", stage_set],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"ci_stages.sh --list {stage_set} failed")
    return result.stdout.split()


def workflow_reach(jobs: dict[str, str], stages: dict[str, tuple[str, str]], problems: list[str]) -> set[str]:
    """Every roster stage ci.yml reaches, by name or through a set."""
    reached: set[str] = set()
    for job, block in jobs.items():
        for args in INVOCATION_RE.findall(block):
            for token in args.split():
                if token.startswith("--"):
                    try:
                        reached.update(script_expansion(token[2:]))
                    except RuntimeError as exc:
                        problems.append(f"ci.yml job {job}: {exc}")
                elif token in stages:
                    reached.add(token)
                else:
                    problems.append(
                        f"ci.yml job {job} invokes stage {token!r}, which is not on the roster "
                        f"({ROSTER.relative_to(ROOT).as_posix()})"
                    )
    return reached


def main() -> int:
    stages, problems = parse_roster()
    if not stages:
        print("ci stage roster: scripts/lib/ci_stages.list carries no stages", file=sys.stderr)
        return 1

    # 0. the script parses. Bash reads a script command by command, so a
    #    broken tail hides behind every --list / --print exit above it —
    #    only `bash -n` sees the whole file.
    syntax = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
    if syntax.returncode != 0:
        problems.append(f"scripts/ci_stages.sh does not parse: {syntax.stderr.strip().splitlines()[-1]}")

    workflow = WORKFLOW.read_text(encoding="utf-8")
    jobs = dict(JOB_RE.findall(workflow))
    platform_jobs = {name for name, (coverage, _hook) in stages.items() if coverage == "platform"}
    reached = workflow_reach(jobs, stages, problems)

    # 1. every stage that can run on a CI runner has a workflow job behind it
    #    (private stages are the private tree's by definition — their
    #    subjects never export — and platform stages ARE jobs).
    for name, (coverage, _hook) in stages.items():
        if coverage == "private":
            continue
        if coverage == "platform":
            if name not in jobs:
                problems.append(
                    f"platform stage {name!r} names no ci.yml job — the job id IS the stage "
                    "(scripts/lib/ci_stages.list)"
                )
        elif name not in reached:
            problems.append(
                f"ci.yml never runs stage {name!r} — add `bash scripts/ci_stages.sh {name}` to "
                "the job that owns it (a stage the workflow skips is a check the public CI lost)"
            )

    # 2/3. command lines live in the script; platform jobs spell their own.
    # Comments and step names are prose; everything else is a command line.
    for job, block in jobs.items():
        if job in platform_jobs:
            continue
        for line in block.splitlines():
            stripped = line.strip()
            if stripped.startswith(("#", "- name:", "- uses:", "run: bash scripts/ci_stages.sh")):
                continue
            for command in INLINED_COMMANDS:
                if command in stripped:
                    problems.append(
                        f"ci.yml job {job} spells `{command}` — the command line belongs in "
                        "scripts/ci_stages.sh; invoke the stage instead"
                    )

    # 4. the script's set expansions agree with the roster.
    for stage_set in SETS:
        try:
            actual = script_expansion(stage_set)
        except RuntimeError as exc:
            problems.append(str(exc))
            continue
        expected = expected_set(stages, stage_set)
        if actual != expected:
            problems.append(
                f"ci_stages.sh --list {stage_set} expands to {actual}; the roster says {expected}"
            )

    # 5. the consumers select by set, never by a hand-kept list.
    justfile = JUSTFILE.read_text(encoding="utf-8")
    for recipe, stage_set in (("ci", "--daily"), ("ci-parity", "--all-local")):
        match = re.search(rf"(?m)^{re.escape(recipe)}(?:\s[^:]*)?:[^\n]*\n((?:    .*\n|\n)*)", justfile)
        if not match:
            problems.append(f"justfile has no `{recipe}` recipe")
        elif f"scripts/ci_stages.sh {stage_set}" not in match.group(1):
            problems.append(f"justfile recipe `{recipe}` must run `bash scripts/ci_stages.sh {stage_set}`")
    if EXPORTER.is_file():
        exporter = EXPORTER.read_text(encoding="utf-8")
        if "scripts/ci_stages.sh --all-local" not in exporter:
            problems.append("export_public.sh must run `ci_stages.sh --all-local` on the exported tree (the parity)")
        if "--private" not in exporter:
            problems.append("export_public.sh must run the `--private` stages in its preflight (`ci_stages.sh … --private`)")
    if HOOK.is_file() and "scripts/ci_stages.sh --hook" not in HOOK.read_text(encoding="utf-8"):
        problems.append(".githooks/pre-commit must run `bash scripts/ci_stages.sh --hook`")

    # 6. every invocation a consumer spells actually resolves: the script's
    #    own --print settles each one (a set word where a stage name belongs,
    #    a stage that is not on the roster — the 0.13.0 export died on
    #    exactly that, in a line rule 5 had just regex-approved).
    for path in (WORKFLOW, JUSTFILE, EXPORTER, HOOK):
        if not path.is_file():
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for args in ANY_INVOCATION_RE.findall(line):
                tokens = [token.rstrip(":,;)\\") for token in args.split()]
                tokens = [token for token in tokens if token and not token.startswith("#")]
                if not tokens:
                    continue
                result = subprocess.run(
                    ["bash", str(SCRIPT), *tokens, "--print"],
                    capture_output=True, text=True, check=False,
                )
                if result.returncode != 0:
                    problems.append(
                        f"{path.relative_to(ROOT).as_posix()}:{lineno}: `ci_stages.sh {' '.join(tokens)}` "
                        f"does not resolve — {result.stderr.strip().splitlines()[-1] if result.stderr.strip() else 'unknown stage or set'}"
                    )

    # 7. one compiler, declared once. rust-toolchain.toml pins an exact
    #    channel, and every workflow toolchain step installs THAT channel
    #    (read from the file) — never a floating "stable". A floating channel
    #    let CI and the development machine drift the day a new stable
    #    shipped: the v0.11.0 cut (CI 1.99.1 vs local 1.98.1, seventeen
    #    new-lint sites) and the first v0.13.0 staging run (CI 1.100.1 vs
    #    local 1.99.1, four). Release builds read the same pin, so the
    #    compiler that passed ci is the compiler that ships.
    toolchain_file = ROOT / "rust-toolchain.toml"
    pin_match = re.search(
        r'(?m)^channel\s*=\s*"([^"]+)"\s*$', toolchain_file.read_text(encoding="utf-8")
    ) if toolchain_file.is_file() else None
    if not pin_match:
        problems.append("rust-toolchain.toml is missing or carries no `channel = \"…\"` line")
    elif not re.fullmatch(r"\d+\.\d+\.\d+", pin_match.group(1)):
        problems.append(
            f"rust-toolchain.toml pins {pin_match.group(1)!r} — an exact x.y.z, not a floating channel: "
            "CI installs what this file says, so a bump must be a deliberate edit"
        )
    dockerfile = ROOT / "Dockerfile"
    if pin_match and dockerfile.is_file():
        image = re.search(r"(?m)^FROM rust:([^\s-]+)", dockerfile.read_text(encoding="utf-8"))
        if not image or image.group(1) != pin_match.group(1):
            problems.append(
                f"Dockerfile builds with rust:{image.group(1) if image else '?'} — the image must be the pinned "
                f"toolchain rust:{pin_match.group(1)} (rust-toolchain.toml is the one source)"
            )
    for path in (WORKFLOW, ROOT / ".github/workflows/release.yml"):
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            match = re.search(r"dtolnay/rust-toolchain@(\S+)", line)
            if not match:
                continue
            window = "\n".join(lines[max(0, index - 6): index + 5])
            if match.group(1) != "master":
                problems.append(
                    f"{path.name}:{index + 1}: dtolnay/rust-toolchain@{match.group(1)} — the toolchain step must "
                    "take the channel from rust-toolchain.toml (`@master` with `toolchain: ${{ steps.toolchain.outputs.channel }}`)"
                )
            elif "toolchain: ${{ steps.toolchain.outputs.channel }}" not in window:
                problems.append(
                    f"{path.name}:{index + 1}: the toolchain step does not install the pinned channel "
                    "(missing `toolchain: ${{ steps.toolchain.outputs.channel }}`)"
                )
            elif not re.search(r"(?m)^\s*id:\s*toolchain\s*$", window):
                problems.append(
                    f"{path.name}:{index + 1}: no \"pin the toolchain\" step (id: toolchain) before the toolchain action"
                )

    if problems:
        print("ci stage roster:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(
        f"ci stage roster clean: {len(stages)} stages, {len(reached)} reached by ci.yml, "
        f"{len(platform_jobs)} platform-only, consumers select by set"
        + (f", toolchain pinned to {pin_match.group(1)}" if pin_match else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
