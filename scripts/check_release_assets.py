#!/usr/bin/env python3
"""Release-asset roster check: the Release page against the workflow matrix.

The last leg of the release pipeline's asset integrity chain (2026-11-08
backlog): the staging steps assert the artifacts exist, the upload steps
(fail_on_unmatched_files: true) assert the globs matched, and this script
asserts the uploads actually LANDED on the Release page — replacing the
manual post-release page audit.

The expected roster is derived from THIS repository's release workflow
matrices (single source: a new target or bundle form extends the check
automatically). The workflow is parsed with anchored regexes, no YAML
dependency — the same fail-loud approach as check_binary_roster.py; a
workflow shape the parser cannot follow reddens here instead of passing
vacuously.

- CLI (`build-matrix`): exact filenames — interflow-<tag>-<target>.<archive>
  plus a `.sha256` sibling, per matrix include entry.
- GUI (`gui`): tauri-generated bundle names are the bundler's business, so
  the check is per-CLASS counts (each `bundles` list entry maps to one
  extension: dmg/AppImage/deb/exe/msi) plus equal `.sha256` counts — the
  workflow's own checksum steps already assert exactly one artifact per
  bundle dir.

Also enforces the workflow's own hygiene: every softprops/action-gh-release
step must set fail_on_unmatched_files: true (a new upload step without it
reopens the silent-partial-release gap).

Works as the CI job (GH_TOKEN + GITHUB_REPOSITORY preset by the runner) and
as a manual audit command from any clone of a public repository:

    python3 scripts/check_release_assets.py --tag v0.12.0

Asset names come from `gh api` when the gh CLI is installed, otherwise from
an anonymous REST read (GH_TOKEN, if set, raises the rate limit; the
repository is GH_REPO / GITHUB_REPOSITORY, else the clone's origin remote).
The Releases API is eventually consistent: right after the parallel upload
legs finish it can still serve the previous asset list, so the roster is
polled — up to --attempts reads --interval seconds apart — and only a
roster still incomplete on the last read fails. The verifier's own first
cuts reddened for a different reason: the `gh api` branch passed a
repo-relative endpoint (`releases/tags/<tag>`), which gh does not prefix,
so CI (where gh is installed) 404'd within seconds while local audits
passed on the anonymous-REST fallback. The endpoint now carries the full
`repos/{owner}/{repo}/...` path. Exits non-zero naming every missing
asset.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from collections import Counter

# bundle form (the matrix `bundles` spelling) -> the extension of the file
# tauri drops in that bundle dir
BUNDLE_EXT = {
    "dmg": ".dmg",
    "appimage": ".AppImage",
    "deb": ".deb",
    "nsis": ".exe",
    "msi": ".msi",
}

ARCHIVE_EXT = {"tar.gz", "zip"}

# CLI matrix include entries: "- target: X\n os: Y\n archive: Z"
CLI_INCLUDE_RE = re.compile(r"^\s*- target: (\S+)\n\s*os: \S+\n\s*archive: (\S+)", re.M)
# GUI matrix include entries: "- target: X\n os: Y\n bundles: a,b"
GUI_INCLUDE_RE = re.compile(r"^\s*- target: (\S+)\n\s*os: \S+\n\s*bundles: ([\w,]+)", re.M)


def die(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def gh(*args: str) -> str:
    env = dict(os.environ)
    # CI presets GITHUB_REPOSITORY; gh api honors GH_REPO. Locally gh
    # infers the repo from the git remote when neither is set — and the
    # caller may pin the target repo explicitly via GH_REPO.
    repo = env.get("GH_REPO") or env.get("GITHUB_REPOSITORY")
    if repo:
        env["GH_REPO"] = repo
    proc = subprocess.run(
        ["gh", *args], capture_output=True, text=True, env=env, check=False
    )
    if proc.returncode != 0:
        die(f"gh {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def repo_slug() -> str:
    """owner/repo: the runner's env first, then the clone's origin remote."""
    repo = os.environ.get("GH_REPO") or os.environ.get("GITHUB_REPOSITORY")
    if repo:
        return repo
    remote = subprocess.run(
        ["git", "remote", "get-url", "origin"], capture_output=True, text=True, check=False
    )
    match = re.search(r"github\.com[:/]([^/:]+/[^/]+?)(?:\.git)?$", remote.stdout.strip())
    if not match:
        die("cannot tell which repository to audit: set GH_REPO, or run inside the clone")
    return match.group(1)


def asset_names(tag: str) -> list[str]:
    """The Release's asset names: `gh api` where the CLI exists, else an
    anonymous REST read of the public repository."""
    if shutil.which("gh"):
        # The full API path is required: gh substitutes {owner}/{repo}
        # placeholders but does not prefix a bare `releases/...` endpoint
        # (that 404s — the v0.13.0/v0.14.0 verifier reds).
        return [line for line in gh("api", f"repos/{repo_slug()}/releases/tags/{tag}", "--jq", ".assets[].name").splitlines() if line.strip()]
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo_slug()}/releases/tags/{tag}", headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            release = json.load(response)
    except OSError as exc:
        die(f"cannot read release {tag} from {repo_slug()}: {exc}")
    return [asset["name"] for asset in release.get("assets", [])]


def job_block(text: str, job_id: str) -> str:
    """The indented block of one job (up to the next top-level key)."""
    match = re.search(rf"^  {re.escape(job_id)}:\n((?:    .*\n|\n)*)", text, re.M)
    if not match:
        die(f"job {job_id!r} not found in the workflow")
    return match.group(1)


def upload_step_hygiene(text: str) -> list[str]:
    """Every action-gh-release step must fail on unmatched files."""
    problems = []
    for match in re.finditer(r"uses: softprops/action-gh-release@\S+", text):
        window = text[match.start() : match.start() + 400]
        if "fail_on_unmatched_files: true" not in window:
            problems.append(
                f"upload step near offset {match.start()} does not set "
                "fail_on_unmatched_files: true — an empty glob match would "
                "pass silently"
            )
    if not re.search(r"uses: softprops/action-gh-release@", text):
        problems.append("no softprops/action-gh-release step found at all")
    return problems


def expected_cli(cli_block: str, tag: str) -> list[str]:
    includes = CLI_INCLUDE_RE.findall(cli_block)
    if not includes:
        die("no build-matrix include entries parsed (workflow shape drifted?)")
    names = []
    for target, archive in includes:
        if archive not in ARCHIVE_EXT:
            die(f"unknown archive form {archive!r} for {target}")
        base = f"interflow-{tag}-{target}.{archive}"
        names += [base, f"{base}.sha256"]
    return names


def expected_gui(gui_block: str) -> list[tuple[str, int]]:
    includes = GUI_INCLUDE_RE.findall(gui_block)
    if not includes:
        die("no gui include entries parsed (workflow shape drifted?)")
    classes: Counter[str] = Counter()
    for _target, bundles in includes:
        for bundle in bundles.split(","):
            ext = BUNDLE_EXT.get(bundle.strip().lower())
            if ext is None:
                die(f"unknown bundle form {bundle!r} in the gui matrix")
            classes[ext] += 1
    return sorted(classes.items())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--workflow",
        default=".github/workflows/release.yml",
        help="path to release.yml (default: %(default)s)",
    )
    ap.add_argument("--tag", required=True, help="release tag, e.g. v0.12.0")
    ap.add_argument(
        "--attempts",
        type=int,
        default=10,
        help="how many times to read the page before a gap is final (default: %(default)s)",
    )
    ap.add_argument(
        "--interval",
        type=float,
        default=20.0,
        help="seconds between reads (default: %(default)s)",
    )
    args = ap.parse_args()

    try:
        text = open(args.workflow, encoding="utf-8").read()
    except OSError as exc:
        die(f"cannot read {args.workflow}: {exc}")

    problems = upload_step_hygiene(text)
    if problems:
        for p in problems:
            print(f"FAIL: {p}", file=sys.stderr)
        sys.exit(1)

    expected = expected_cli(job_block(text, "build-matrix"), args.tag)
    gui_classes = expected_gui(job_block(text, "gui"))

    def gaps(assets: list[str]) -> list[str]:
        actual = set(assets)
        missing = [name for name in expected if name not in actual]
        for ext, count in gui_classes:
            have = [a for a in assets if a.endswith(ext) and not a.endswith(".sha256")]
            have_sha = [a for a in assets if a.endswith(f"{ext}.sha256")]
            if len(have) < count:
                missing.append(
                    f"{count} x *{ext} (found {len(have)}: {', '.join(have) or 'none'})"
                )
            if len(have_sha) < count:
                missing.append(
                    f"{count} x *{ext}.sha256 (found {len(have_sha)}: "
                    f"{', '.join(have_sha) or 'none'})"
                )
        return missing

    assets: list[str] = []
    missing: list[str] = []
    for attempt in range(1, args.attempts + 1):
        assets = [name.strip() for name in asset_names(args.tag) if name.strip()]
        missing = gaps(assets)
        if not missing:
            break
        if attempt < args.attempts:
            print(
                f"==> release {args.tag}: {len(assets)} assets so far, roster incomplete "
                f"({len(missing)} gap(s)) — reading again in {args.interval}s "
                f"(attempt {attempt}/{args.attempts})"
            )
            time.sleep(args.interval)

    print(f"==> release {args.tag}: {len(assets)} assets on the page")
    for a in sorted(assets):
        print(f"    {a}")

    if missing:
        print(file=sys.stderr)
        for m in missing:
            print(f"FAIL: missing expected asset: {m}", file=sys.stderr)
        print(
            "FAIL: the Release page does not carry the full matrix roster "
            f"after {args.attempts} read(s) (see above) — a partial release shipped",
            file=sys.stderr,
        )
        sys.exit(1)

    print("==> release asset roster complete (CLI exact + GUI classes)")


if __name__ == "__main__":
    main()
