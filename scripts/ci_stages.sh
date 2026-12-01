#!/usr/bin/env bash
# The CI job set as one script — the single source of every stage's command
# line, for the same reason ci_test_stages.sh owns the test stages: the
# v0.12.0 cut burned eight red rounds on public main, four of them on jobs
# (clippy, the GUI typecheck, fmt) whose commands existed only in ci.yml
# while the export's local parity ran the test stages alone. A second,
# hand-copied definition drifted, and nothing could run "what CI will run"
# against the exported tree before it shipped.
#
# Consumers (all run the SAME definition; there is no other copy):
#   - .github/workflows/ci.yml: each job keeps its runner and dependency
#     setup and runs `bash scripts/ci_stages.sh <stage>`.
#   - scripts/export_public.sh: `--all-local` on the exported tree before it
#     commits — every stage a dev machine can reproduce (the public-CI
#     parity), so what reaches the public repo already passed its own jobs.
#   - `just ci` (`--daily`) and `just ci-parity` (`--all-local`) on the
#     private tree; .githooks/pre-commit (`--hook`) at commit time.
#
# The roster is scripts/lib/ci_stages.list (stage | coverage | hook):
#   daily    `just ci` + the export parity + ci.yml
#   release  the export parity + ci.yml (slow cross-builds)
#   private  the private tree only (the exporter's presence is the marker),
#            skipped in an exported tree so one roster serves both
#   platform ci.yml only — needs a runner a dev machine is not (a root
#            container, Windows); the staging branch proves it before main
#   hook=y   a pure working-tree check, safe at commit time
# scripts/check_ci_stages.py holds the roster, this script and ci.yml in
# lockstep.
#
# Selection — any argument is a stage name or a set, in any mix:
#   ci_stages.sh <stage>...      the named stages, in the order given
#   ci_stages.sh --hook          every hook-safe stage (.githooks/pre-commit)
#   ci_stages.sh --daily         daily + private stages (`just ci`)
#   ci_stages.sh --all-local     every non-platform stage (export parity,
#                                `just ci-parity`)
#   ci_stages.sh --private       the private-only stages (export preflight)
#   ci_stages.sh guards changelog-debt --private   a mix, as the exporter runs it
#   ci_stages.sh --list <set>    print a set's expansion instead of running
#   ci_stages.sh <selection> --print   resolve the selection and print it —
#                                how scripts/check_ci_stages.py proves every
#                                consumer's invocation is valid
# Each stage prints its banner and, on failure, a tail-proof
# `!! FAILED stage: <name>` marker (an operator tailing a long parity log
# loses the banner printed minutes earlier). Under GitHub Actions failures
# also surface as ::error:: annotations — the anonymous-log-reader channel.
#
# Environment defaults mirror ci.yml's top-level env block unless the caller
# already set them, so a local run compiles under the flags CI compiles
# under. Tools CI installs ahead of time (cargo-deny, cargo-machete) are
# installed on demand when missing locally.
#
# Bash-3.2-safe (macOS /bin/bash): plain strings and case words, no
# associative arrays, no mapfile.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ROSTER="$HERE/lib/ci_stages.list"

export RUSTFLAGS="${RUSTFLAGS:--D warnings}"
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"

usage() {
    echo "usage: ci_stages.sh <stage>... | --hook | --daily | --all-local | --list <set>" >&2
    echo "       stages on the roster: $(roster_names | tr '\n' ' ')" >&2
    echo "       (this script's header explains each set; the roster is scripts/lib/ci_stages.list)" >&2
}

# ---------- the roster ----------

roster_names() {
    awk -F'|' '/^[[:space:]]*#/ || !NF { next } { name = $1; gsub(/[[:space:]]/, "", name); print name }' "$ROSTER"
}
coverage_of() {
    awk -F'|' -v s="$1" '$1 ~ "^[[:space:]]*" s "[[:space:]]*$" { c = $2; gsub(/[[:space:]]/, "", c); print c; exit }' "$ROSTER"
}
hook_of() {
    awk -F'|' -v s="$1" '$1 ~ "^[[:space:]]*" s "[[:space:]]*$" { h = $3; gsub(/[[:space:]]/, "", h); print h; exit }' "$ROSTER"
}

# Private stages belong to the private tree, decided by one positive
# marker: scripts/export_public.sh (it never exports). NOT by "the stage's
# script is present" — export_trim.py and check_unverified_axes.py ship
# with the export, and the trim verify reads the PRIVATE README/justfile
# (the published copies carry the trims applied, so it can only fail
# there: the 0.13.0 export's first parity died on exactly that).
is_private_tree() {
    [ -f "$ROOT/scripts/export_public.sh" ]
}

expand() { # $1 = hook | daily | all-local | private | all → the set's stages, roster order
    for s in $(roster_names); do
        cov="$(coverage_of "$s")"
        hook="$(hook_of "$s")"
        # `if` without else, never `test && echo`: under `set -e` a false
        # test as a loop's last command ends the expansion with status 1.
        case "$1" in
            hook) if [ "$hook" = y ]; then echo "$s"; fi ;;
            daily) if [ "$cov" = daily ] || [ "$cov" = private ]; then echo "$s"; fi ;;
            all-local) if [ "$cov" != platform ]; then echo "$s"; fi ;;
            private) if [ "$cov" = private ]; then echo "$s"; fi ;;
            all) echo "$s" ;;
            *) echo "FAIL: unknown stage set '$1' (hook | daily | all-local | private | all)" >&2; exit 1 ;;
        esac
    done
    return 0
}

# ---------- selection ----------
# Any argument is either a stage name or a set (--hook / --daily /
# --all-local / --private), in any order and mix; `--print` resolves the
# selection and prints it instead of running — what the lockstep guard uses
# to prove every consumer's invocation is valid.

STAGES=""
PRINT_ONLY=0
if [ "$#" -eq 0 ]; then
    usage
    exit 2
fi
case "$1" in
    --list) expand "${2:-all}"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
esac
for s in "$@"; do
    case "$s" in
        --print) PRINT_ONLY=1 ;;
        --hook|--daily|--all-local|--private) STAGES="$STAGES $(expand "${s#--}")" ;;
        --list)
            echo "FAIL: --list <set> must be the first argument (it prints a set, it runs nothing)" >&2
            exit 1
            ;;
        *)
            case " $(roster_names | tr '\n' ' ') " in
                *" $s "*) STAGES="$STAGES $s" ;;
                *) echo "FAIL: unknown stage '$s' — the roster is scripts/lib/ci_stages.list" >&2; exit 1 ;;
            esac
            ;;
    esac
done
[ -n "${STAGES// /}" ] || { echo "FAIL: no stage selected" >&2; exit 1; }
# Set expansions arrive newline-separated; one line for the summary banner.
# shellcheck disable=SC2086  # word-split on purpose: rejoin with single spaces
STAGES="$(echo $STAGES)"
if [ "$PRINT_ONLY" = 1 ]; then
    for s in $STAGES; do echo "$s"; done
    exit 0
fi

# ---------- the stages ----------

# One named check: its label on its own line, a tail-proof failure marker,
# and a ::error:: annotation under GitHub Actions.
run_check() {
    local label="$1"
    shift
    echo "--> $label"
    if ! "$@"; then
        echo "!! FAILED check: $label" >&2
        [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::$label failed"
        return 1
    fi
}

ensure_tool() { # $1 = cargo-installed binary, $2 = its install line
    command -v "$1" >/dev/null 2>&1 && return 0
    echo "==> $1 is missing — installing ($2)"
    cargo install --locked "$1"
}

# The build-guard stage runs in its own subshell: the dirty-tree probe
# leaves two files behind that must not survive an interrupted run.
stage_build_guard() {
    (
        set -e
        cd "$ROOT"
        trap 'rm -f dirty-probe.txt guard-out.log' EXIT
        command -v 7z >/dev/null 2>&1 \
            || { echo "FAIL: 7z is required for the build-guard self-test (brew install sevenzip / apt install p7zip-full)" >&2; exit 1; }
        run_check "build guard self-test" bash scripts/lib/build_guard.sh --self-test
        # The refusal itself, against a real build script: a dirty tree must
        # stop the build before any tool check and must name its escape
        # hatch. The guard runs first, so the refusal costs no compile time.
        echo "scratch" > dirty-probe.txt
        if bash scripts/build-linux.sh x86_64 > guard-out.log 2>&1; then
            cat guard-out.log
            echo "FAIL: build-linux.sh succeeded on a dirty tree — the guard did not hold" >&2
            exit 1
        fi
        grep -q -- "--allow-dirty" guard-out.log || {
            cat guard-out.log
            echo "FAIL: the refusal does not name the escape hatch (--allow-dirty)" >&2
            exit 1
        }
        echo "    refused a dirty tree as expected, naming --allow-dirty"
    )
}

run_stage() {
    cd "$ROOT"
    case "$1" in
        guards)
            run_check "product language" python3 scripts/check_product_language.py
            run_check "version contract" python3 scripts/check_version_contract.py
            run_check "version surface" python3 scripts/check_version_surface.py
            run_check "binary roster" python3 scripts/check_binary_roster.py
            run_check "retired surfaces" python3 scripts/check_doc_surfaces.py
            run_check "CI stage roster" python3 scripts/check_ci_stages.py
            ;;
        changelog-debt) run_check "changelog debt" python3 scripts/check_changelog_debt.py ;;
        # The guards' own red-path probes. A self-test that never runs is a
        # guard whose teeth nobody re-checks — and they build throwaway git
        # repositories, so they stay out of the commit path (hook = n).
        # Private-only guards run here only where their script exists.
        guard-selftests)
            run_check "changelog-debt self-test" python3 scripts/check_changelog_debt.py --self-test
            run_check "version-contract self-test" python3 scripts/check_version_contract.py --self-test
            if [ -f scripts/check_private_identifiers.py ]; then
                run_check "private-identifiers self-test" python3 scripts/check_private_identifiers.py --self-test
            fi
            ;;
        config-reference) run_check "config reference" python3 scripts/check_config_reference.py ;;
        private-tests) run_check "private-test placement" python3 scripts/check_private_tests.py ;;
        private-identifiers) run_check "private identifiers" python3 scripts/check_private_identifiers.py ;;
        unverified-axes) run_check "unverified-axis contract" python3 scripts/check_unverified_axes.py ;;
        export-trim) run_check "export trim patterns" python3 scripts/export_trim.py --verify ;;
        fmt) run_check "rustfmt" cargo fmt --all -- --check ;;
        build-guard) stage_build_guard ;;
        # interflow-gui is excluded here and covered by the gui stage: its
        # webkit2gtk/Node toolchain is heavy and failure isolation is
        # clearer on its own.
        clippy) run_check "clippy (workspace minus the GUI crate)" \
            cargo clippy --workspace --exclude interflow-gui --all-targets --all-features ;;
        # The six test stages and the pebble environment contract stay in
        # ci_test_stages.sh; the mesh e2e tier is its own stage (and CI job)
        # because it is wall-clock-bound on real timers.
        test) run_check "test stages (lib/bins/doc/rest/ambient-proxy)" \
            bash scripts/ci_test_stages.sh lib bins doc rest ambient-proxy ;;
        test-mesh) run_check "test stages (mesh e2e)" bash scripts/ci_test_stages.sh mesh ;;
        gui)
            # dist/ must exist before cargo compiles src-tauri: the build
            # script embeds the frontend assets at compile time — hence
            # typecheck + build before the Rust-side checks.
            run_check "frontend dependencies" npm ci
            run_check "frontend typecheck" npm run typecheck
            run_check "frontend build" npm run build
            run_check "frontend tests (vitest)" npm run test
            run_check "clippy (GUI)" cargo clippy -p interflow-gui --all-targets --all-features
            # --no-fail-fast: every failing test surfaces in one run. The
            # first Windows run of this suite cancelled nine tests behind its
            # first failure and hid a second one behind that (nextest's
            # default fail-fast); a platform face this slow to reach must
            # report all of its failures at once.
            run_check "GUI tests (nextest)" \
                cargo nextest run -p interflow-gui --all-features --no-fail-fast
            ;;
        deny)
            ensure_tool cargo-deny "cargo install --locked cargo-deny"
            run_check "cargo deny" cargo deny --all-features check
            ;;
        machete)
            ensure_tool cargo-machete "cargo install --locked cargo-machete"
            run_check "cargo machete" cargo machete
            ;;
        musl) run_check "tests on the production libc (musl)" \
            bash scripts/musl-test.sh -p interflow-cli --only interflow_cli- ;;
        *)
            echo "FAIL: stage '$1' is on the roster but has no command in $0" >&2
            return 1
            ;;
    esac
}

for s in $STAGES; do
    [ -n "$s" ] || continue
    cov="$(coverage_of "$s")"
    if [ "$cov" = platform ]; then
        echo "FAIL: stage '$s' is platform-only — ci.yml runs it on a dedicated runner" >&2
        exit 1
    fi
    if [ "$cov" = private ] && ! is_private_tree; then
        echo "==> stage: $s — skipped (private-tree stage; this is an exported tree)"
        continue
    fi
    echo "==> stage: $s"
    rc=0
    ( set -e; run_stage "$s" ) || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "!! FAILED stage: $s (details above)" >&2
        [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::stage $s failed"
        exit "$rc"
    fi
done
echo "==> stages passed:$STAGES"
