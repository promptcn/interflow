#!/usr/bin/env bash
# Production-libc test runner: builds the test executables of a crate for
# x86_64-unknown-linux-musl — the target every shipped Linux binary is built
# for (scripts/build-linux.sh, the release workflow) — and runs them ON that
# libc. scripts/linux-test.sh reproduces CI's glibc container; this one
# reproduces the binary the host actually runs, where the allocator, stdio
# and std::process behaviours that differ under musl live. The 2026-11-30
# doctor-journal RSS diagnosis theorized about musl's allocator for two
# rounds with no way to run a test on it — this script is that loop.
#
# Usage: scripts/musl-test.sh [--only <exe-substring>] <cargo-zigbuild selection args...> [-- <test-args...>]
#   scripts/musl-test.sh -p interflow-cli --only interflow_cli-
#   scripts/musl-test.sh -p interflow-cli --only interflow_cli- -- doctor_journal --nocapture
#   RUST_LOG=interflow_cli=debug scripts/musl-test.sh -p interflow-cli --only interflow_cli- -- doctor_journal
#
# `--tests` selects every test target of the crate (cargo has no "bin unit
# tests only" selection), so `--only` narrows what RUNS: the CLI's two unit
# harnesses — the bin's and the lib's — are both `deps/interflow_cli-<hash>`;
# its e2e executables are named after their files and belong to the stage
# runner.
#
# Build: `cargo zigbuild --tests --message-format=json` — the cross toolchain
# the release artifacts use, nothing hand-rolled. The test executables are
# collected from cargo's own `compiler-artifact` messages (profile.test ==
# true), so nothing depends on target/'s layout.
#
# Run: natively on an x86_64 Linux host (a CI runner executes the static
# musl binaries as they are); elsewhere (a dev Mac) inside an amd64 alpine
# container — the production libc plus a real /proc for the VmHWM-style
# assertions. The repository is mounted at its OWN absolute path because
# cargo bakes host paths into the executables (CARGO_MANIFEST_DIR,
# CARGO_BIN_EXE_*); RUST_LOG passes through for deep-diving one test.
#
# Scope: the unit / bin / integration tests of the selected crate, on the
# libtest runner (one process per test executable, tests in threads) —
# cargo-nextest cannot execute binaries built for a foreign target, and the
# workspace's e2e suites keep their stage runner (scripts/ci_test_stages.sh).
# Tests that need per-test process isolation already re-exec themselves
# (the doctor_journal memory tests).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET=x86_64-unknown-linux-musl
IMAGE="${INTERFLOW_MUSL_IMAGE:-alpine:3.20}"

# zig: a `zig` on PATH, or the pip `ziglang` wheel — the cargo-zigbuild-
# documented CI install, which exposes the interpreter as
# `python3 -m ziglang` and ships no `zig` console script. cargo-zigbuild
# finds either; this check must too (the first v0.13.0 staging runs died on
# it alone: zig=none, pipzig=0.17.1).
if ! command -v zig >/dev/null 2>&1 && ! python3 -m ziglang version >/dev/null 2>&1; then
  echo "FAIL: zig is required (brew install zig, or pip install ziglang — cargo-zigbuild finds either)" >&2
  exit 1
fi
command -v cargo-zigbuild >/dev/null 2>&1 \
  || { echo "FAIL: cargo-zigbuild is required (cargo install --locked cargo-zigbuild)" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 \
  || { echo "FAIL: python3 is required (collects the test executables)" >&2; exit 1; }
if ! rustup target list --installed | grep -q "^${TARGET}\$"; then
  echo "==> rustup target add ${TARGET}"
  rustup target add "$TARGET"
fi

# Selection args and test args split at `--` (bash-3.2-safe: plain strings).
# `--only <substring>` leaves the script (it runs nothing itself) and
# narrows the executables that run.
BUILD_ARGS=""
TEST_ARGS=""
ONLY=""
seen_dd=0
next_is_only=0
for arg in "$@"; do
  if [ "$next_is_only" -eq 1 ]; then
    ONLY="$arg"
    next_is_only=0
  elif [ "$arg" = "--only" ]; then
    next_is_only=1
  elif [ "$arg" = "--" ] && [ "$seen_dd" -eq 0 ]; then
    seen_dd=1
  elif [ "$seen_dd" -eq 0 ]; then
    BUILD_ARGS="${BUILD_ARGS} ${arg}"
  else
    TEST_ARGS="${TEST_ARGS} ${arg}"
  fi
done
if [ -z "${BUILD_ARGS// /}" ]; then
  echo "FAIL: no cargo selection given (e.g. -p interflow-cli)" >&2
  exit 1
fi

NATIVE=0
ROSETTA=0
if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ]; then
  NATIVE=1
else
  command -v docker >/dev/null 2>&1 \
    || { echo "FAIL: Docker is required off an x86_64 Linux host (the amd64 container runs the musl executables)" >&2; exit 1; }
  # Apple Silicon translates amd64 binaries with Rosetta, and the kernel then
  # reports every translated process's /proc/<pid>/exe as the TRANSLATOR
  # (/run/rosetta/rosetta), not the program's own file. The stale-exec
  # real-process test asserts the kernel's rename-over presentation of that
  # very link (inode mismatch / deleted marker), so its premise is false
  # under Rosetta by construction — 3/3 deterministic, serial or not, load or
  # not (the 0.13.0 export's first full parity died on it). One test is
  # skipped, with the reason printed; the CI musl job runs it natively.
  # Probed on a SIBLING process: a process reading its own /proc/self/exe
  # still sees its own file under Rosetta — every OTHER pid shows the
  # translator.
  if [ "$(docker run --rm --platform linux/amd64 "$IMAGE" sh -c 'sleep 1 & readlink /proc/$!/exe' 2>/dev/null)" = "/run/rosetta/rosetta" ]; then
    ROSETTA=1
  fi
fi
if [ "$ROSETTA" -eq 1 ]; then
  TEST_ARGS="${TEST_ARGS} --skip stale_exec::tests::real_process_replacement_is_detected"
  echo "==> Rosetta-emulated container: /proc/<pid>/exe is the translator's path — skipping"
  echo "    stale_exec::tests::real_process_replacement_is_detected (a kernel /proc assertion; it runs natively in the CI musl job)"
fi

# BUILD_ARGS / TEST_ARGS are word-split on purpose (plain strings, bash-3.2).
# shellcheck disable=SC2086
EXE_LIST="$(mktemp)"
trap 'rm -f "$EXE_LIST"' EXIT

echo "==> cargo zigbuild --target ${TARGET} --tests${BUILD_ARGS}"
# shellcheck disable=SC2086
cargo zigbuild --target "$TARGET" --tests --message-format=json-render-diagnostics $BUILD_ARGS \
  | python3 "${REPO_ROOT}/scripts/lib/collect_test_executables.py" "$EXE_LIST"

if [ ! -s "$EXE_LIST" ]; then
  echo "FAIL: the selection built no test executables (profile.test == true) — check the cargo args" >&2
  exit 1
fi
if [ -n "$ONLY" ]; then
  # Keep the executables whose file name carries the substring.
  grep -E "/[^/]*${ONLY}[^/]*\$" "$EXE_LIST" > "${EXE_LIST}.only" || true
  mv "${EXE_LIST}.only" "$EXE_LIST"
  if [ ! -s "$EXE_LIST" ]; then
    echo "FAIL: --only '${ONLY}' matched none of the built test executables" >&2
    exit 1
  fi
fi

# One test executable. The runner differs by host only.
run_exe() {
  local exe="$1"
  echo "==> run ${exe#"${REPO_ROOT}"/} ${TEST_ARGS}"
  if [ "$NATIVE" -eq 1 ]; then
    # shellcheck disable=SC2086
    "$exe" $TEST_ARGS
  else
    docker run --rm --platform linux/amd64 \
      -v "${REPO_ROOT}:${REPO_ROOT}" -w "${REPO_ROOT}" \
      -e RUST_LOG \
      "$IMAGE" "$exe" $TEST_ARGS
  fi
}

FAILED=""
PASSED=0
while IFS= read -r exe; do
  if run_exe "$exe"; then
    PASSED=$((PASSED + 1))
  else
    FAILED="${FAILED}
  ${exe#"${REPO_ROOT}"/}"
  fi
done < "$EXE_LIST"

if [ -n "$FAILED" ]; then
  echo "!! musl test executable(s) failed:${FAILED}" >&2
  exit 1
fi
echo "==> ${PASSED} musl test executable(s) passed"
