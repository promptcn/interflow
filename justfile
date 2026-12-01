# Justfile — common commands. Requires just: `cargo install just` or `brew install just`.
# Run `just` to list all targets.

default:
    @just --list

# Format all code
fmt:
    cargo fmt --all

# Check formatting (CI mode)
fmt-check:
    cargo fmt --all -- --check

# clippy
lint: _gc-target
    cargo clippy --workspace --all-targets -- -D warnings

# GC guard: keep target/ bounded. Runs before the heavy compile recipes:
# when target/ exceeds `threshold` GB (default 35), shrink it to `cap`
# (default 30GB) with cargo-sweep, oldest build fingerprints first —
# removed artifacts regenerate on demand at the next build. Degrades to
# an install hint when cargo-sweep is missing; the compile proceeds.
#
# Layering (2026-10-11): the hard invariant is [profile.dev]
# incremental = false in Cargo.toml — it killed the target/debug/incremental
# vector at every entry point, which this hook can never cover (RA, cargo
# aliases, tauri dev, raw cargo all bypass just). This guard only bounds the
# deps-fingerprint vector reachable from just recipes, and it converges
# precisely because incremental/ no longer exists (sweep --maxsize never
# touches it).
_gc-target threshold="35" cap="30GB":
    #!/usr/bin/env bash
    set -eu
    gb=$(du -sg target 2>/dev/null | cut -f1)
    gb=${gb:-0}
    [ "$gb" -gt {{threshold}} ] || exit 0
    echo "target/ at ${gb}GB (threshold {{threshold}}GB) — sweeping to {{cap}}"
    command -v cargo-sweep >/dev/null 2>&1 || {
        echo 'cargo-sweep missing: brew install cargo-sweep / cargo install cargo-sweep --locked — skipping GC' >&2
        exit 0
    }
    cargo sweep --maxsize "{{cap}}"

# Run all tests (cargo-nextest: per-test process isolation + cross-binary
# parallelism — the e2e suite is wall-clock-bound on timers, measured ~4.6x
# faster than a sequential libtest run. Install: brew install cargo-nextest
# or `cargo install cargo-nextest --locked`. Doc tests stay on libtest
# (nextest does not run them); --all-features matches the CI stages.)
test: _gc-target
    command -v cargo-nextest >/dev/null 2>&1 || { echo 'cargo-nextest missing: brew install cargo-nextest / cargo install cargo-nextest --locked'; exit 1; }
    cargo nextest run --workspace --all-features
    cargo test --workspace --all-features --doc --no-fail-fast

# Run integration tests only
test-e2e: _gc-target
    command -v cargo-nextest >/dev/null 2>&1 || { echo 'cargo-nextest missing: brew install cargo-nextest / cargo install cargo-nextest --locked'; exit 1; }
    cargo nextest run --workspace --all-features --test '*'

# All criterion benchmarks (microbench + e2e anchors; see also `bench-loss`
# for the scenario bench). Not part of `ci` — criterion runs are slow and
# machine-sensitive; benches still compile in CI via clippy --all-targets.
bench: _gc-target
    cargo bench -p interflow-core --bench frame_codec --bench tunnel_dispatch --bench inner_tls_config
    cargo bench -p interflow-mesh --bench hub_relay --bench quic_send --bench e2e_throughput --bench e2e_throughput_multi --bench ping_pong_latency --bench udp_throughput
    cargo bench -p interflow-expose --bench expose_rps
    cargo bench -p interflow-cli --bench journal_fold

# QUIC vs h2 concurrent-stream loss comparison (scenario benchmark; see --help for options)
bench-loss:
    cargo bench -p interflow-mesh --bench loss_hol

# soak long-run guardrail (real process topology: soak-node hub/agent processes + impairment proxy + assertion suite;
# run several rounds nightly / before releases. Smoke test: `just soak -- --quick`; see --help for options.
# Run logs under bench-results/soak-* are capacity-bounded (--retention-mb, results.json always kept) and gzipped after the run)
soak *args:
    cargo build --release -p interflow-testkit --features fault-injection --bin interflow-soak-node
    cargo run --release -p interflow-testkit --bin soak {{args}}

# Unused-dependency gate (cargo-machete; install: cargo install cargo-machete --locked)
machete:
    cargo machete

# Check dependencies for vulnerabilities
deny:
    cargo deny check 2>/dev/null || cargo install cargo-deny --locked && cargo deny check

version-contract:
    python3 scripts/check_version_contract.py

# CLI version-surface guard: every clap `Parser` root in the workspace
# carries `version = interflow_buildinfo::VERSION_WITH_TAG`, so `--version`
# answers with the shared build identity on every binary (mesh's `version`
# subcommand prints the same line). Ships with the public export — it
# scans crate sources (also in ci.yml and the export preflight).
version-surface:
    python3 scripts/check_version_surface.py

# Changelog accumulation guard: product-surface commits after the last
# version bump must be visible in CHANGELOG.md (entries under [Unreleased],
# or folded into the still-unreleased current section). Ships with the
# public export — the rule is diff-based and holds under both trees'
# history shapes (also in ci.yml and the export preflight).
changelog-debt:
    python3 scripts/check_changelog_debt.py


# User-facing language guard: product surfaces never speak in design
# generation numbers (the dated archive under docs/ is exempt).
product-language:
    python3 scripts/check_product_language.py

# Retired-surface guard: user-facing docs never mention CLI flags / binary
# names / config shapes that no longer exist (docs/ archives and ADRs are
# exempt). Ships with the public export; private-only paths are skipped.
doc-surfaces:
    python3 scripts/check_doc_surfaces.py

# Binary-roster single-source guard: scripts/lib/binaries.list is the one
# roster; build-*.sh derive from it and the release workflow's hand-written
# matrix is asserted in lockstep (also in ci.yml).
binary-roster:
    python3 scripts/check_binary_roster.py

# Local CI-equivalent checks: every stage the CI workflow runs that this
# machine can reproduce, selected from the stage roster by
# scripts/ci_stages.sh --daily (the daily and private stages of
# scripts/lib/ci_stages.list — the same script ci.yml's jobs run, so the
# local set and the public one cannot drift). The release-only cross-builds
# (machete, the musl run) are `just ci-parity`. The individual recipes
# above are dev-loop shortcuts into the same stages; `just ci` is what
# "green" means.
#
# deny rides the daily set (public ci.yml has the same job): the advisory-db
# snapshot decides red/green, not the tree's cleanliness — without it a
# locally-green refactor can ship into advisories disclosed since the last
# fetch (2026-10-17 and 2026-11-03 both bit exactly there). machete stays
# out of the daily set on purpose: a missing tool must not turn a
# contributor's daily run into a cargo install (the stage installs it on
# demand where it does run — the export parity and ci.yml).
ci: _gc-target
    bash scripts/ci_stages.sh --daily
    @echo "Local CI passed"

# Everything CI runs that this machine can reproduce — the export's own
# parity set (scripts/ci_stages.sh --all-local): the daily stages plus the
# release-only cross-builds (machete, the musl test run). What the exported
# tree must pass before it is pushed anywhere.
ci-parity:
    bash scripts/ci_stages.sh --all-local

# Install the commit-time guards (once per clone): core.hooksPath →
# .githooks, whose pre-commit runs the hook-safe stages of the CI roster
# (scripts/ci_stages.sh --hook — pure working-tree checks, seconds). Git
# never version-controls hook configuration, so every clone opts in by
# hand; where this ran, "enforced at commit time" is literally true.
hooks:
    git config core.hooksPath .githooks
    @echo "commit-time guards installed: core.hooksPath=.githooks (a one-off bypass is git commit --no-verify)"

# Release build (produces the binaries on the roster: scripts/lib/binaries.list)
build-release:
    cargo build --release --locked

# ===== Generic examples =====

# Scenario A: public domain → LAN service
example-public-domain-plan:
    cargo build --release --bin interflow-cli
    "{{justfile_directory()}}/target/release/interflow-cli" setup \
        --realm example \
        --control-endpoint 127.0.0.1:16666 \
        --registrar-endpoint https://127.0.0.1:18666 \
        --host app.example.com \
        --agent lan-agent \
        --service web \
        --service-address 127.0.0.1:3000 \
        --out "{{justfile_directory()}}/examples/public-domain-to-lan/interflow.local.toml"
    "{{justfile_directory()}}/target/release/interflow-cli" plan apply \
        --manifest "{{justfile_directory()}}/examples/public-domain-to-lan/interflow.local.toml" \
        --issuer "{{justfile_directory()}}/examples/public-domain-to-lan/issuer" \
        --out "{{justfile_directory()}}/examples/public-domain-to-lan/dist"

example-public-domain-ingress:
    cargo run --release --bin interflow-cli -- ingress run \
        --pack examples/public-domain-to-lan/dist/packs/ingress-edge

example-public-domain-agent:
    cargo run --release --bin interflow-cli -- agent run \
        --pack examples/public-domain-to-lan/dist/packs/agent-lan-agent

# ===== Common =====

# GUI DMG packaging (equivalent to ./scripts/build-dmg.sh, incl. fallback cleanup of create-dmg leaks)
dmg:
    bash scripts/build-dmg.sh

# macOS GUI leg upgrade in one command: quit old GUI → swap .app from the
# staged DMG (just dmg) → relaunch (nodes auto-resume per persisted start
# intent) → bounded-wait the leg's re-registration with the image's build
# tag (non-zero exit names the missing leg). macOS counterpart of the
# Windows installer's finish-page Run checkbox. e.g.
#   just upgrade-gui --agent <name>
# The tree resolves from the current directory outward, then by the one
# tree whose manifest roster declares --agent, then from the single tree
# under ~/interflow-deployments (zero or multiple candidates are named,
# never guessed); name a root explicitly
# (just upgrade-gui <deployment-root> --agent <name>) to override.
# --dmg/--manifest/--issuer pass straight through.
[no-cd]
upgrade-gui *args:
    bash "{{justfile_directory()}}/scripts/upgrade-gui.sh" {{args}}

# Windows GUI NSIS installer, cross-compiled from this host (msvc ABI via cargo-xwin; no MSI off-Windows)
nsis:
    bash scripts/build-windows-gui.sh

# Shrink target/ below a size cap, oldest build fingerprints first
# (default 30GB, e.g. `just sweep 20GB`). Install: brew install cargo-sweep
# or `cargo install cargo-sweep --locked`.
sweep cap="30GB":
    command -v cargo-sweep >/dev/null 2>&1 || { echo 'cargo-sweep missing: brew install cargo-sweep / cargo install cargo-sweep --locked'; exit 1; }
    cargo sweep --maxsize {{cap}}

# Clean build artifacts
clean:
    cargo clean
