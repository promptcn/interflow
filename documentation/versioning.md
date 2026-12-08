# Version and rotation model

Interflow deliberately separates four user-visible ideas:

| Concept | Example | Purpose |
|---|---:|---|
| Product version | `0.9.0` | Identifies a source release or binary, and tells the operator what the upgrade asks of them (SemVer scopes below). It never decides wire compatibility. |
| Format epoch | `FORMAT_VERSION = 2` | The single compatibility epoch for Interflow-owned frames, inner hello, and Credential Packs. |
| Generation | `1, 2, 3, …` | The single signed-object rotation counter used for anti-rollback. |
| Local migration counter | `backup.json` v1 → v2 | Versions an operator-machine-local file with a single writer; legacy shapes migrate on read instead of failing closed (below). |

## Product version — SemVer with explicit scopes

The product version follows Semantic Versioning 2.0.0 with the compatibility
scopes defined below. Nothing in the toolchain consumes it mechanically —
release artifacts are binaries and images, never crate publishes — so the
number's entire job is the signal it sends to an operator.

- **PATCH** (`0.9.0 → 0.9.1`): a drop-in batch. Bug fixes and internal work
  only — no new config keys, no CLI surface change, no pack re-render, wire
  changes additive-only per the epoch contract. Upgrading requires nothing
  beyond the usual binary swap.
- **MINOR** (`0.9.0 → 0.10.0`): a feature batch — new capabilities, new
  config keys (optional, with defaults), new CLI commands. While the project
  is in `0.x`, MINOR is also the compatibility axis (SemVer rule 4): breaking
  changes ride a MINOR and must follow the epoch procedure below.
- **MAJOR** (`1.0.0`): reserved for the stability declaration (the 1.0 gate
  below); afterwards MAJOR is what carries breaking changes.

Downgrades are never supported. The rollback path is the `.previous`
installation kept by `node install` and the issuer store's automatic
backups; machine-owned stores migrate forward only (below), so an older
binary refuses a newer store rather than guessing at it.

A fix-only sync that should not release simply lands on `main` untagged (the
default — see release cutting). The PATCH slot exists so that a fixes-only
batch that *should* release has an honest number to wear.

The version is defined once by the Cargo workspace (`[workspace.package]`)
and mirrored in the GUI package manifest; `check_version_contract.py` pins
every mirror, including the CHANGELOG's newest versioned section. Internal
crate dependencies carry exactly one version literal, in one file: each is
declared once in `[workspace.dependencies]` as a path + version dual spec
(`interflow-x = { path = "crates/x", version = "<workspace version>" }`)
and inherited by members with `interflow-x.workspace = true`, so no member
manifest has a version to drift. Nothing is published to crates.io — the
source export is the distribution — so the version requirement's only job
is to not be a wildcard (cargo-deny bans version-less specs; a bare path
spec once reddened the public CI on all twelve); the checker holds it equal
to the workspace version in that one place, and `bump_version.py` moves it
with every bump.

The CLI version surface follows the same single-source rule. Every clap
`Parser` root in the workspace declares `version =
interflow_buildinfo::VERSION_WITH_TAG`, so `--version` (and `-V`) on any
binary — product CLIs and dev tools alike — answers
`<name> <semver> (<build tag>)`, the identity the hub's startup log and
the GUI header also carry. `interflow-mesh` keeps its pre-flag `version`
subcommand as a second spelling of the identical line (a test holds the
byte-for-byte parity). `check_version_surface.py` holds the attribute on
every root, fail-closed and without an opt-out: a new binary can neither
ship without a version face nor regress to clap's bare `version`
(CARGO_PKG_VERSION without the tag — the "which code is this" gap the tag
exists to close).

## Format epoch

Every Interflow-owned machine format — data-plane frames, the inner-stream
hello, and Credential Pack metadata — shares `FORMAT_VERSION`, declared only
by `interflow-contract`. The value is a **monotonic epoch**: a breaking
change to any of those formats bumps it, and endpoints or packs carrying any
other value are rejected fail-closed rather than migrated.

During the current `0.x` protocol-churn phase the check is strict equality
on both sides: a mixed-version realm fails closed at the first frame, and
upgrades follow the coordinated-upgrade runbook. When the protocol
stabilizes, the
1.0 gate requires the rolling window — the hub accepting epoch `N-1` for one
release cycle — so a realm can roll binaries without a paired stop.

A breaking change must carry all of (deliberately lean; this phase is
expected to repeat):

1. `FORMAT_VERSION` +1 in `interflow-contract`;
2. a MINOR bump — breaking changes never ship in a PATCH;
3. a `Migration` section in that release's CHANGELOG entry;
4. a pass over the coordinated-upgrade runbook (ordering, window behavior).

Steps 2 and 3 are the guards' job, not memory: `check_version_contract.py`
reads `FORMAT_VERSION` at the previous release's bump commit and fails
while the section that spans the change carries no `### Migration`, and
`bump_version.py` refuses a PATCH for a section that declares a breaking
change or carries a Migration section. A breaking change that does not
touch the epoch (a container format, an operator-visible default) declares
itself with the writer's own marker — a `### … breaking …` subheading, or
in a curated release a `(breaking)` bullet lead such as
`- identity (breaking): …` — and the same pairing applies: the marker
without a Migration section is red.

The 2026-10-10 frame-type renumbering and signed-policy strictening happened
under the old "redefine in place" doctrine and is archived as the last
in-place change of epoch 1. Epoch 2 opened with the 2026-11-03
breaking-refactor batch: the signed Runtime Policy's `services[].address`
and `mesh_egress` became required keys (the absent-field serde shims that
read older policies retired with the epoch), every pack re-rendered, and
every deployment re-provisioned — no migration path, by design.

### Additive changes never bump the epoch

Additive evolution is a load-bearing compatibility guarantee, not an accident
— receivers keep tolerating:

- unknown frame types (skipped unless `FLAG_MUST_UNDERSTAND`);
- unknown flag bits (ignored on receive);
- unknown keys in JSON control-plane payloads;
- unknown capability bits.

The compatibility-contract tests in `interflow-core` pin each of these. A
sender may use a new wire feature only once the peer advertised support —
capability bits in the Hello/HelloAck handshake (`interflow_contract::caps`).
A change that cannot be expressed as an addition is breaking and bumps the
epoch instead; there is no third kind.

### Pack-internal config: optional scalars default, required scalars epoch

The additive rule extends into the pack's TOML faces (`pack.toml`,
`node.toml`, and the signed/embedded `policy.toml` + `bundle.toml`), with
serde as the mechanism. An **optional scalar** (an `Option<...>` knob)
must carry `#[serde(default)]` alongside the canonical always-write
serializer — `None` still renders as `""`, so a rendered pack's bytes are
unchanged, but a pack *without* the key is an older render and loads with
the knob off: adding an optional field is zero-migration (no re-render, no
restart, no epoch bump). A **required** field is a claim that absence is
damage; adding one, or promoting an optional field to required, is a
breaking change that must ride the epoch ceremony above (the paired-window
batch discipline of epochs 2 and 3).

The census golden-set tests in `interflow-identity` enforce the split
mechanically: they derive each struct's required-field set from the serde
definition itself and pin it to a golden constant, so quietly dropping a
default — or quietly adding a required field — is red in CI until the
golden set is updated as a visible act. The remaining skew direction is
deliberate: an *older engine* still refuses a newer pack's unknown keys
(`deny_unknown_fields` stays, fail-closed), so tools that rewrite consumed
packs narrate the ordering instead — `plan apply`/`rotate` print a verdict
when the installed local GUI's engine predates the render.

## Local migration counters

The format epoch above versions everything that more than one process must
agree on at the same time, and its discipline is strict equality — nothing
migrates. A second, narrower kind of version exists: a **local migration
counter** versions a file that lives on a single operator machine, has one
writer (this binary), and whose old bytes on real disks must keep loading.
Fail-closed would strand every legacy file at upgrade time, so these
formats migrate instead: read the old shape, normalize it in memory, stamp
the new value on the next write.

Discriminating criterion — who has to agree, and what happens to legacy
bytes. Cross-process agreement (frames, the inner-stream hello, Credential
Pack metadata) is the epoch: a peer carrying any other value is rejected,
never migrated. A file only this binary reads and writes on one machine,
where an operator's existing older file must keep working, is a local
migration counter: it migrates on read.

Current membership:

- The fleet snapshot's `snapshot_schema` counter
  (`crates/mesh/src/hub/snapshot.rs`, `FLEET_SNAPSHOT_SCHEMA_VERSION`). The
  saved capture (`status snapshot --out`) is an observation record on the
  operator's machine: a capture taken before a pack-epoch upgrade must stay
  readable by `status diff` and `doctor link --upgrade-check --baseline`, so
  the document's compatibility is its own schema counter, never the pack
  `FORMAT_VERSION`. The counter also rides the `GET /snapshot` document so a
  CLI never misreads a hub's shape, but that check is reader compatibility —
  accept a schema at or below this build's, refuse newer — not the epoch's
  peer admission, which the frame layer owns. A capture written before the
  counter existed carries no field and reads as schema 0 (the schema-1
  shape).
- `backup.json`'s `version` field (`crates/identity/src/backup.rs`): v2 is
  the one and only shape — the `version` field is required and
  `backup_dir` is absolute (the v1 CWD-relative quirk retired with the
  2026-11-03 breaking batch, which re-provisions every store). The counter
  stays: it is how a future local shape change stays narrow instead of
  growing an epoch.
- The SQLite `user_version` stores in "State and rotation planes" below
  are the same doctrine in engine form: machine-owned, one shape per build
  generation, a store written by another generation refused rather than
  guessed at.

Declaration form — the guard. A local migration counter whose constant name
would otherwise hit `check_version_contract.py`'s forbidden legacy terms is
*declared*, and the declaration has two halves that must both hold (the
`LOCAL_MIGRATION_COUNTERS` list in that script is the single source of who
is registered):

1. registered there: named file + named term + this section;
2. the counter's declaration site cites this section by anchor —
   `documentation/versioning.md#local-migration-counters`.

Registration without the anchor citation, the citation without
registration, or an entry pointing at a section that no longer exists all
fail the scan. The forbidden terms stay forbidden everywhere else, and
renaming a counter to dodge the word list is the anti-pattern this
mechanism exists to make unnecessary — and to expose.

## State and rotation planes

- Human-authored desired-state and node configuration files carry no
  machine-format field.
- Machine-owned state stores migrate by SQLite's `user_version` (the issuer
  store's `store.db`, the GUI's `prefs.db`): the shape lives in code, bumps
  forward only, and a store written by a newer build is refused rather than
  guessed at. This is not a counter in a human document — the
  no-machine-fields rule above governs what people edit, and these stores
  are never hand-edited.
- A Credential Pack and the Trust Bundle and Runtime Policy embedded in it
  must carry the same generation. Loading rejects any mismatch.
- `interflow-cli rotate` issues generation `N + 1`. Runtime policy older than
  the highest generation accepted by a node is rejected.
- Local registrar-driven leaf renewals may switch active credential files
  atomically, but they do not change the signed-object generation.
- TLS, HTTP/2, QUIC, and PROXY-protocol version selection belongs to those
  external protocol implementations. Their versions are not Interflow
  internal format versions.

## The 1.0 gate

The project declares 1.0 only when all of these hold:

- the rolling epoch window is implemented and has survived one real breaking
  change on the live fleet (hub accepting `N-1` across a full cycle);
- a run of consecutive MINOR releases shipped without an epoch bump;
- the coordinated-upgrade runbook has been exercised end-to-end at least
  twice on real machines;
- the identity and security model has been stable across that same window.

At 1.0 the SemVer axes take their standard meanings: PATCH = compatible
fixes, MINOR = compatible features, MAJOR = breaking.

## Release cutting

A product version "ships" when `vX.Y.Z` is tagged on the public repo —
`release.yml` builds the five CLI targets, the four GUI bundles and the
docker image, and the Release page is created with the tag annotation as
its body. The export never tags, and it never writes to `main`: cutting the
release is a separate, explicitly deliberate step, because not every export
is a release — post-release fix syncs (CI fixes, doc touch-ups) reach `main`
untagged by design.

The gate between an export and `main` is the `staging` branch. Every
export is committed there and pushed; GitHub runs the whole `ci` workflow
on it *and* a release rehearsal (`release.yml` with publishing switched
off), and `main` is fast-forwarded only after both are green. The public
`main` therefore never carries a red commit — including on the two
platform-only jobs (a root container, Windows) that no development machine
can run. Five steps:

1. Private version-bump commit — `scripts/bump_version.py X.Y.Z`
   (`--dry-run` runs the checks and prints the plan): refuses a dirty tree,
   an empty `[Unreleased]` (bookkeeping debt is paid before the version
   moves), a version that does not increase, a PATCH for a section that
   declares a breaking change or carries a Migration section, and a section
   longer than the GitHub Release body cap; mirrors the version (workspace
   `Cargo.toml` with its internal dual specs, GUI `package.json` +
   `package-lock.json` via `npm version`, Cargo.lock's workspace members via
   `cargo update -w`), promotes `[Unreleased]` to `[X.Y.Z] - date` and
   re-opens a fresh empty `[Unreleased]`, re-runs the version-contract
   check, and lands as a dedicated 🔖 commit.
2. `./scripts/export_public.sh <target> --update "Release vX.Y.Z:
   <milestone summary>"` — runs the preflight stages on the private tree,
   copies the whitelist, sanitizes, gates, and then makes the exported tree
   run **its own** CI stages (`scripts/ci_stages.sh --all-local`: every
   stage the public workflow runs that a development machine can reproduce
   — the guards, fmt, clippy, the GUI typecheck/build/tests, deny, machete,
   the test stages, the musl run) before committing on `staging` and
   pushing it. `--no-push` stops before the push. The parity is the same
   script ci.yml's jobs run, so a job cannot exist only in the workflow.
3. `./scripts/promote_public.sh <target>` — waits (polled by run id) for
   `ci` and the release rehearsal on staging's HEAD, then fast-forwards
   `main` to exactly that commit. Contracts before anything moves: the
   clone is clean on `staging`, HEAD == origin/staging (what GitHub judged
   is what ships), origin/main is an ancestor (the push is a
   fast-forward, never a rewrite), and no run on that commit concluded
   other than green. An untagged sync is this step alone.
4. Cut: `./scripts/release_public.sh <target> vX.Y.Z` — promotes first when
   the clone is still on `staging`, then, after its contracts hold (tag ==
   the target tree's workspace version; the CHANGELOG carries a `## [X.Y.Z]`
   section within the body cap; every already-released section still
   matches its tag annotation verbatim; at least one completed green `ci`
   run for the commit and none that concluded otherwise; tag unused locally
   and on the remote; HEAD == origin/main; clean tree), creates an
   annotated tag whose body is that CHANGELOG section and pushes it. Any
   failed contract leaves nothing behind.
5. Wait for `release.yml`; the Release page then shows the CLI archives,
   GUI bundles, checksums and the docker image (22 assets), with the
   CHANGELOG section as the body — identical to the tag annotation by
   construction. `python3 scripts/check_release_assets.py --tag vX.Y.Z`
   audits the page against the workflow's matrices (anonymously, from any
   clone).

Only tag commits the export flow produced and the staging gate admitted.
Never tag a commit that reached `main` by any other path.

## CHANGELOG

`CHANGELOG.md` (repo root, exported) is the single user-facing record of
what changed. Keep-a-Changelog 1.1 format, English, `Added / Changed /
Fixed / Security` sections — plus a `Migration` section in any release that
bumps the epoch, requires pack re-renders, or asks the operator to do
anything before rolling out.

Bookkeeping is enforced, not remembered:

- The file always opens with `## [Unreleased]` — entries accumulate there
  as work lands, and the bump promotes the whole section in one move
  (enforced by `scripts/check_version_contract.py`).
- Entries are written with the change, never reconstructed at release
  time: once commits after a bump have touched product surfaces
  (everything tracked except the private trees, repo infrastructure and
  CI/build configuration), the changelog must have gained at least one
  entry line since that same bump (`scripts/check_changelog_debt.py`, in
  `just ci`, the export preflight and the public CI). Where the entry
  lives is style — `[Unreleased]` is the documented home; folding into the
  still-unreleased current section counts as visible. There is no
  marker or opt-out syntax: a batch with nothing user-facing to say pays
  with one honest line.
- Entries never reference private paths and stand alone — the file ships
  verbatim with the export, so a pointer into the private archive tree
  would publish as a dead link (`check_version_contract.py` fails it at
  commit time; the exporter's reference gates catch any survivor).
- Entries carry no private identifier and no real third-party name lifted
  from production logs — no machine or service name from the private
  fleet, no operator path, no key material
  (`scripts/check_private_identifiers.py`, which scans exactly what would
  export; the exporter runs it on both trees).
- Before the bump, `[Unreleased]` is curated into the release's final
  shape: entries grouped under the type headings, a later entry that
  superseded an earlier one merged into a single final-state statement, no
  self-references to "the entry above". The section freezes at the tag —
  what a reader sees in the Release body is what the section said that day.
- A breaking change is declared with the writer's marker (a
  `### … breaking …` subheading or a `(breaking)` bullet lead) and must be
  paired with a `### Migration` section; the pair rides a MINOR at least.
  The guard holds the pairing, the bump holds the scope.
- A released section is immutable: the tag annotation is the published
  Release body, so post-release facts go under `[Unreleased]` for the
  next version, never into a shipped section. `release_public.sh` refuses
  a cut while any existing tag no longer matches its section verbatim,
  and `bump_version.py` refuses to promote an empty `[Unreleased]`.

"Enforced at commit time" is literal where `just hooks` ran: it points
`core.hooksPath` at `.githooks`, whose `pre-commit` runs the hook-safe
stages of the CI roster (`scripts/ci_stages.sh --hook` — the pure
working-tree guards, seconds). Git never version-controls hook
configuration, so the hook is opt-in per clone; `just ci`, the export
preflight and the public CI run the same guards regardless, so an
unhooked clone finds the drift one commit later, not one release later.

The release flow above makes the tag annotation, and therefore the Release
body, a verbatim copy of the versioned section — the extractor
`scripts/lib/changelog_section.py` is the one all three uses share — and
the contracts above keep it that way after the cut.
