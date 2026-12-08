//! The lifecycle loop as the node's one observer of its own pack directory
//!
//! TLS consumption is startup-only, so a pack replaced under a running node
//! — `rotate --out` on the live directory, a full-render apply — leaves the
//! engine on the pack it started with while the directory moves on. Before
//! the pack watch the loop silently adopted whatever the directory held
//! and nothing said the node had fallen behind its own disk. These cases
//! pin the contract: the move is published on the face and announced once,
//! the loop keeps serving the boot pack, damage and foreign installs fail
//! closed, and the publish primitive's two-rename window cannot take a node
//! down by timing. Real loop, real registrar, only time faked.

mod common;
use common::{
    SERIAL, agent_fixture, capture, drive_chunks, drive_to_completion, offline_pack_dir,
    prime_crls, spawn_observed,
};

use interflow_identity::issuance::IssuerStore;
use interflow_identity::manifest::Manifest;
use interflow_identity::pack::publish::{self, BackupPolicy, Ownership};
use interflow_identity::pack::render::AgentCredentialPack;
use interflow_identity::{PackRelation, policy::RuntimePolicy};
use interflow_renewal::{CrlPollFace, RestartReason};
use interflow_testkit::clock::FakeClock;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The loop's pacing fact, as the fake clock sees it.
const TICK: Duration = interflow_renewal::LIFECYCLE_TICK;

/// Replaces the pack at `pack_dir` with `generation` of the fixture's agent
/// rendered from `edit(manifest text)` — the way `plan apply` puts a pack on
/// disk (staged, validated, swapped in whole). This is the out-of-band move
/// every case here starts from.
fn rerender(
    issuer_dir: &Path,
    manifest_path: &Path,
    pack_dir: &Path,
    node: &str,
    generation: u64,
    edit: impl FnOnce(&str) -> String,
) {
    let text = std::fs::read_to_string(manifest_path).expect("manifest");
    let manifest = Manifest::parse(&edit(&text)).expect("edited manifest parses");
    let issuer = IssuerStore::open(issuer_dir);
    let staging = publish::stage(pack_dir).expect("staging");
    AgentCredentialPack::render(&issuer, &manifest, node, generation, staging.path())
        .expect("render");
    publish::publish(staging, pack_dir, BackupPolicy::Discard, Ownership::Caller).expect("publish");
}

struct Online {
    fixture: common::AgentFixture,
    issuer_dir: PathBuf,
    manifest_path: PathBuf,
}

impl Online {
    async fn new(ttl: &str) -> Self {
        let fixture = agent_fixture(ttl).await;
        let issuer_dir = fixture.registrar.issuer_dir().to_path_buf();
        let manifest_path = fixture.dir.path().join("interflow.toml");
        Self {
            fixture,
            issuer_dir,
            manifest_path,
        }
    }

    fn pack_dir(&self) -> &Path {
        &self.fixture.pack_dir
    }

    fn rerender(&self, generation: u64, edit: impl FnOnce(&str) -> String) {
        rerender(
            &self.issuer_dir,
            &self.manifest_path,
            self.pack_dir(),
            "desktop",
            generation,
            edit,
        );
    }
}

/// A signed policy bundle in `state/policy` at `generation` — what a
/// hub-served update leaves behind. Once the embedded snapshot's generation
/// passes it, the loader rejects the bundle and keeps the embedded one.
fn write_stale_policy_bundle(online: &Online, generation: u64) {
    let issuer = IssuerStore::open(&online.issuer_dir);
    let manifest = Manifest::load(&online.manifest_path).expect("manifest");
    // An agent's update channel carries ITS workspace slice (epoch 4); a
    // realm-wide document would be rejected as a scope mismatch before the
    // anti-rollback check this fixture exercises.
    let pack = interflow_identity::CredentialPack::load(online.pack_dir()).expect("pack");
    let workspace = pack.metadata.workspace.unwrap_or_default();
    let policy = RuntimePolicy::from_manifest_slice(&manifest, &workspace, generation);
    let (bytes, signature) = policy
        .signed(&issuer.policy_signer().expect("signer"))
        .unwrap();
    let dir = online.pack_dir().join("state/policy");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("policy.toml"), bytes).unwrap();
    std::fs::write(dir.join("policy.sig"), signature).unwrap();
}

/// A registrar-tier node re-renders its own directory in place: generation
/// 2, pointing at a registrar that does not answer, carrying a policy
/// bundle its new embedded floor rejects. The loop notices within one
/// tick, says it once, and keeps serving the pack it started on — the
/// CRL polls still go to the BOOT pack's registrar and succeed, the loop
/// still renews the boot ledger to completion, and the on-disk pack's
/// rejected bundle is announced once rather than per pass.
#[tokio::test]
async fn a_pack_replaced_under_a_running_node_is_seen_once_and_not_adopted() {
    let _serial = SERIAL.lock().await;
    capture::install_once();
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;

    let live_endpoint = {
        let text = std::fs::read_to_string(&online.manifest_path).unwrap();
        text.lines()
            .find_map(|line| line.trim().strip_prefix("endpoint = "))
            .expect("registrar endpoint")
            .trim_matches('"')
            .to_owned()
    };
    capture::clear();
    let clock = FakeClock::at_real_now();
    let crl_face = Arc::new(CrlPollFace::new());
    let (scheduler, pack_face) = spawn_observed(online.pack_dir(), &clock, &crl_face);

    // Steady state: the directory holds the boot pack.
    drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::Same);
    assert_eq!(pack_face.snapshot().changed_at_unix, 0, "nothing moved yet");

    // The out-of-band rotate.
    write_stale_policy_bundle(&online, 1);
    online.rerender(2, |text| {
        text.replace(&live_endpoint, "https://127.0.0.1:9")
    });
    assert!(
        std::fs::read_to_string(online.pack_dir().join("pack.toml"))
            .unwrap()
            .contains("https://127.0.0.1:9"),
        "fixture: the directory now points at a dead registrar"
    );

    // Seen within one tick; announced once however long it stands.
    drive_chunks(&clock, &scheduler, TICK, 4).await;
    assert!(
        !scheduler.is_finished(),
        "a moved-on directory is not a failure"
    );
    let seen = pack_face.snapshot();
    assert_eq!(seen.relation, PackRelation::Advanced);
    assert_eq!(seen.boot_generation, 1);
    assert_eq!(seen.on_disk_generation, 2);
    assert!(
        seen.changed_at_unix > 0,
        "the face carries the moment of the move"
    );
    assert_eq!(
        capture::count("pack_changed:"),
        1,
        "announced once, not per pass"
    );
    assert!(capture::count("a newer generation") >= 1);

    // Serving the boot pack: the polls never touched the dead registrar.
    assert_eq!(capture::count("crl_stale"), 0);
    assert_eq!(crl_face.snapshot().failures_total, 0);
    let polled_at = crl_face.snapshot().last_success_unix;
    let fake_now = u64::try_from(clock.now().unix_timestamp()).unwrap();
    assert!(
        polled_at + TICK.as_secs() >= fake_now,
        "the CRL poll succeeded on this tick's fake time ({polled_at} vs {fake_now})"
    );

    // The on-disk pack's rejected bundle: one attributed line, then silent.
    assert_eq!(capture::count("policy_update_rejected"), 1);

    // And the loop still renews the ledger it started with, to the clean
    // exit a supervisor acts on.
    let reason = drive_to_completion(&clock, scheduler, Duration::from_mins(5), 260).await;
    assert_eq!(
        reason.expect("renews while drifted"),
        RestartReason::CredentialsRenewed
    );
    assert_eq!(
        capture::count("pack_changed:"),
        1,
        "still the one announcement"
    );
}

/// The relation is read off the verified tree, not a torn probe: the same
/// generation re-rendered is a content move, an older generation is a
/// rollback — each published and named for what it is.
#[tokio::test]
async fn a_rerender_and_a_rollback_are_each_named() {
    let _serial = SERIAL.lock().await;
    capture::install_once();
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;

    // Boot on generation 2, so a generation-1 tree is a rollback. The CRL
    // state rides the re-render (the publish primitive carries `state/`),
    // so the priming above still holds.
    online.rerender(2, |text| text.replace("127.0.0.1:18080", "127.0.0.1:18081"));
    capture::clear();
    let clock = FakeClock::at_real_now();
    let (scheduler, pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 1).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::Same);

    // Rolled back: the old content in the live slot.
    online.rerender(1, std::borrow::ToOwned::to_owned);
    drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::RolledBack);
    assert_eq!(pack_face.snapshot().on_disk_generation, 1);
    assert_eq!(capture::count("an older generation"), 1);

    // Re-written: back to the boot generation, with different bytes.
    online.rerender(2, |text| text.replace("127.0.0.1:18080", "127.0.0.1:18082"));
    drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::Rewritten);
    assert_eq!(capture::count("the same generation re-rendered"), 1);
    assert!(!scheduler.is_finished());
    scheduler.abort();
}

/// Damage is not a move: a directory that no longer reads as a pack ends
/// the loop with the condition named — the fail-closed exit an unreadable
/// pack always was.
#[tokio::test]
async fn a_damaged_install_fails_closed_naming_the_condition() {
    let _serial = SERIAL.lock().await;
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;
    let clock = FakeClock::at_real_now();
    let (scheduler, _pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 1).await;

    std::fs::remove_file(online.pack_dir().join("pack.toml")).unwrap();
    // The next tick finds nothing; the loop then re-probes once
    // (PROBE_RETRY) before it calls the directory damaged — sub-tick
    // chunks carry it across that wait.
    drive_chunks(&clock, &scheduler, TICK, 1).await;
    let err = drive_to_completion(&clock, scheduler, Duration::from_millis(300), 12)
        .await
        .expect_err("damage ends the loop");
    let text = err.to_string();
    assert!(
        text.contains("no longer reads as this node's install"),
        "the on-disk condition is named: {text}"
    );
    assert!(text.contains("refusing to continue"), "{text}");
    assert!(text.contains("started on generation 1"), "{text}");
}

/// Another node's pack in this directory is not a move either: the loop
/// refuses to run beside a foreign install.
#[tokio::test]
async fn another_nodes_pack_in_the_directory_fails_closed() {
    let _serial = SERIAL.lock().await;
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;
    let clock = FakeClock::at_real_now();
    let (scheduler, _pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 1).await;

    rerender(
        &online.issuer_dir,
        &online.manifest_path,
        online.pack_dir(),
        "other",
        2,
        |text| text.replace("desktop", "other"),
    );
    let err = drive_to_completion(&clock, scheduler, TICK, 4)
        .await
        .expect_err("a foreign install ends the loop");
    let text = err.to_string();
    assert!(
        text.contains("refusing to run beside another node's install"),
        "{text}"
    );
}

/// While the directory has moved on, the ledger is read strictly: nothing
/// may conjure credential material out of the in-memory boot pack. A ledger
/// that is gone ends the loop.
#[tokio::test]
async fn a_drifted_node_whose_ledger_is_gone_ends_the_loop() {
    let _serial = SERIAL.lock().await;
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;
    let clock = FakeClock::at_real_now();
    let (scheduler, _pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 1).await;

    online.rerender(2, std::borrow::ToOwned::to_owned);
    drive_chunks(&clock, &scheduler, TICK, 1).await;
    std::fs::remove_dir_all(online.pack_dir().join("state/credentials")).unwrap();
    let err = drive_to_completion(&clock, scheduler, TICK, 4)
        .await
        .expect_err("a vanished ledger ends the loop");
    assert!(err.to_string().contains("ledger is gone"), "{err}");
}

/// The publish primitive replaces a directory with two renames; between
/// them the path is absent. A pass that lands in that window re-probes and
/// finds the new tree — the window is bridged, not fatal. (`rotate --out`
/// does not stop the node first; timing alone must not take it down.)
#[tokio::test]
async fn the_two_rename_window_is_bridged_by_the_re_probe() {
    let _serial = SERIAL.lock().await;
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;
    let clock = FakeClock::at_real_now();
    let (scheduler, pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 1).await;

    // The first half of the window: the old tree has moved aside and the
    // new one is not in place yet.
    std::fs::remove_file(online.pack_dir().join("pack.toml")).unwrap();
    drive_chunks(&clock, &scheduler, TICK, 1).await;
    assert!(
        !scheduler.is_finished(),
        "one unanswered probe is not damage yet"
    );

    // The second half lands while the loop waits out PROBE_RETRY.
    online.rerender(2, std::borrow::ToOwned::to_owned);
    let finished = drive_chunks(&clock, &scheduler, TICK, 4).await;
    assert!(!finished, "the re-probe found the published tree");
    assert_eq!(pack_face.snapshot().relation, PackRelation::Advanced);
    scheduler.abort();
}

/// A standing `state/policy` rejection is state, not an event per pass:
/// announced once with the node's attribution, then silent.
#[tokio::test]
async fn a_standing_policy_rejection_is_announced_once() {
    let _serial = SERIAL.lock().await;
    capture::install_once();
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;

    // Boot on generation 2 with a generation-1 bundle on disk: the
    // embedded floor rejects it on every load.
    online.rerender(2, std::borrow::ToOwned::to_owned);
    write_stale_policy_bundle(&online, 1);
    capture::clear();
    let clock = FakeClock::at_real_now();
    let (scheduler, _pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));

    drive_chunks(&clock, &scheduler, TICK, 6).await;
    assert_eq!(
        capture::count("policy_update_rejected"),
        1,
        "one attributed line for one standing condition"
    );
    assert!(
        capture::count("rollback") >= 1,
        "the category rides the line"
    );
    scheduler.abort();
}

/// A file browser's metadata (`.DS_Store` and kin) in the LIVE pack
/// directory is exempted by name and announced once as data — the loop
/// keeps running. Anything else unlisted still fail-closes the loop within
/// one tick, naming the file. This is the 2026-11-29 shape exactly: the
/// steady-state full reload was the tripwire a Finder browse tripped.
#[tokio::test]
async fn os_metadata_in_a_live_pack_dir_is_announced_and_survived() {
    let _serial = SERIAL.lock().await;
    capture::install_once();
    let online = Online::new("24h").await;
    prime_crls(online.pack_dir()).await;
    capture::clear();
    let clock = FakeClock::at_real_now();
    let (scheduler, _pack_face) =
        spawn_observed(online.pack_dir(), &clock, &Arc::new(CrlPollFace::new()));

    // Steady: an empty exemption announces nothing.
    drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert_eq!(capture::count("os_metadata_ignored"), 0);
    assert!(!scheduler.is_finished());

    // The Finder browse.
    std::fs::write(online.pack_dir().join(".DS_Store"), b"view state").unwrap();
    drive_chunks(&clock, &scheduler, TICK, 4).await;
    assert!(
        !scheduler.is_finished(),
        "OS metadata is not a failure — the node keeps running"
    );
    assert_eq!(
        capture::count("os_metadata_ignored"),
        1,
        "one line for one standing file, not one per pass"
    );
    assert!(
        capture::count(".DS_Store") >= 1,
        "the ignored file is named in the announcement"
    );

    // A real stray file is still the tripwire it always was: fail-closed
    // within one tick, the file named in the damage.
    std::fs::write(online.pack_dir().join("stray.txt"), b"x").unwrap();
    let finished = drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert!(finished, "an unlisted non-OS file fail-closes the loop");
    scheduler.abort();
}

/// An offline node is the one an operator rotates by hand, and its only
/// observer used to look once an hour: the same tick now covers both tiers,
/// so the move is on the face within one tick.
#[tokio::test]
async fn an_offline_node_notices_a_replaced_pack_within_one_tick() {
    let _serial = SERIAL.lock().await;
    capture::install_once();
    let (dir, pack_dir) = offline_pack_dir().await;
    capture::clear();
    let clock = FakeClock::at_real_now();
    let (scheduler, pack_face) = spawn_observed(&pack_dir, &clock, &Arc::new(CrlPollFace::new()));
    drive_chunks(&clock, &scheduler, TICK, 2).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::Same);

    rerender(
        &dir.path().join("issuer"),
        &dir.path().join("interflow.toml"),
        &pack_dir,
        "desktop",
        2,
        std::borrow::ToOwned::to_owned,
    );
    drive_chunks(&clock, &scheduler, TICK, 1).await;
    assert_eq!(pack_face.snapshot().relation, PackRelation::Advanced);
    assert_eq!(capture::count("pack_changed:"), 1);
    assert!(!scheduler.is_finished());
    scheduler.abort();
}
