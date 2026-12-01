#!/bin/bash
# Thin repo adapter for `interflow-cli upgrade gui`: resolves the staged
# DMG by its exact tauri-generated name (the same single source
# scripts/build-dmg.sh uses) unless the caller names one with --dmg, then
# hands off to the CLI. The CLI owns the machine semantics — image
# identity, quit, swap, relaunch, registration gate, and the deployment
# tree (manifest/issuer resolution); this script owns the repo layout,
# and only that. Operator flow: `just dmg` then
# `just upgrade-gui --agent <name>` (the tree resolves by the roster's
# unique declaration of that agent; a deployment root can still be named
# explicitly to override).
#
# No `cd`: the CLI process inherits the caller's working directory, so
# its tree resolution probes the directory the operator is actually in.
#
# The CLI that runs the swap is the one already built for this checkout
# (the same `cargo build --release --bin interflow-cli` that produced the
# staged DMG's build tag). Same-origin is enforced downstream anyway — the
# CLI compares the DMG's embedded build tag against its own and refuses on
# zero/multiple/mismatched strings — so recompiling here added nothing but
# a full rebuild whose fingerprint state depends on what ran before (the
# `just dmg` → `upgrade-gui` ordering rebuilt every time; see
# 2026-11-29-upgrade-gui-adapter-cargo-run-redundant-full-recompile.md).
set -e
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# A caller-supplied --dmg (either spelling) passes straight through.
HAVE_DMG=0
for arg in "$@"; do
    case "$arg" in
        --dmg|--dmg=*) HAVE_DMG=1 ;;
    esac
done

if [ "$HAVE_DMG" -eq 0 ]; then
    # staged_dmg_path's node probes read repo-relative paths: run them
    # with the repo root as their own CWD, keep the caller's for the CLI.
    source "$REPO_ROOT/scripts/lib/staged_dmg.sh"
    STAGED_DMG="$REPO_ROOT/$( (cd "$REPO_ROOT" && staged_dmg_path) )"
    if [ ! -f "$STAGED_DMG" ]; then
        echo "Error: no staged DMG at $STAGED_DMG — build it first: just dmg" >&2
        ls -l "$REPO_ROOT/target/release/bundle/dmg" >&2 2>/dev/null || true
        exit 1
    fi
    set -- --dmg "$STAGED_DMG" "$@"
fi

CLI="$REPO_ROOT/target/release/interflow-cli"
if [ ! -x "$CLI" ]; then
    echo "Error: $CLI is missing — build it first: cargo build --release --bin interflow-cli" >&2
    exit 1
fi
exec "$CLI" upgrade gui "$@"
