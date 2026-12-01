//! e2e: `doctor journal` on the operator path — the EXACT command the
//! `upgrade-check` closing hint suggests (`doctor journal --since -30m`),
//! run against a synthetic journal through a PATH-shimmed `journalctl`
//! ((internal design notes)
//! §3.2: this is the test whose absence let all three defects pass CI).
//! The shim records its argv and cats a fixture, so the black box covers
//! both halves of the default path: the read is NOT bounded by `--since`
//! (args assertion) and the face judges levels/first-seen correctly.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// One shimmed invocation's outcome.
struct ShimRun {
    success: bool,
    stdout: String,
    stderr: String,
    /// The argv `journalctl` received, one arg per line.
    journal_args: Vec<String>,
}

struct Shim {
    dir: PathBuf,
}

impl Shim {
    /// A `journalctl` stand-in on PATH: records argv, cats the fixture.
    fn install(fixture: &Path, args_file: &Path) -> Self {
        let dir =
            std::env::temp_dir().join(format!("interflow-journal-shim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shim = dir.join("journalctl");
        // Double-quoted paths: the shell never word-splits a temp path.
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexec cat \"{}\"\n",
                args_file.display(),
                fixture.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { dir }
    }

    /// Runs the real binary with the shim first on PATH and an empty
    /// HOME (no operator noise file — deterministic exempt counts).
    fn run(&self, args: &[&str], args_file: &Path) -> ShimRun {
        // The PATH list separator is platform shape (`:` vs `;`) — the
        // std join/split pair is the only correct way to prepend a dir.
        let path = std::env::join_paths(std::iter::once(self.dir.clone()).chain(
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
        ))
        .expect("no PATH entry carries the separator char");
        let home = self.dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let output = Command::new(common::bin())
            .args(args)
            .env("PATH", &path)
            .env("HOME", &home)
            .output()
            .expect("spawn interflow-cli");
        let journal_args = std::fs::read_to_string(args_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect();
        ShimRun {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            journal_args,
        }
    }
}

fn now_us() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap()
}

fn row(us: u64, priority: Option<&str>, message: &str) -> String {
    serde_json::json!({
        "__REALTIME_TIMESTAMP": us.to_string(),
        "PRIORITY": priority,
        "MESSAGE": message,
        "_SYSTEMD_UNIT": "interflow-hub-x.service",
    })
    .to_string()
}

/// The synthetic journal: 3 info engine rows + 1 unleveled systemd
/// lifecycle row + 1 new WARN + the 429 family (first seen 90 days ago,
/// recurring in the window — the STOCK shape).
fn fixture() -> String {
    let now = now_us();
    let m = 60_000_000u64;
    let d = 86_400_000_000u64;
    [
        row(
            now - 2 * m,
            Some("6"),
            "2026-11-29T23:04:10.123Z  INFO interflow_edge: Agent connecting (attempt 1)",
        ),
        row(
            now - m,
            Some("6"),
            "2026-11-29T23:04:40.456Z  INFO interflow_edge: heartbeat supervisor: agents=2 down=0 (tick #320)",
        ),
        row(
            now - m + 1_000_000,
            Some("6"),
            "2026-11-29T23:04:41.789Z  INFO interflow_edge: Edge public listener started on 0.0.0.0:443 (build=2026-11-29_573cc57)",
        ),
        row(
            now - 50_000_000,
            None,
            "Stopping Interflow ingress node ecs-edge.service...",
        ),
        row(
            now - 30_000_000,
            Some("4"),
            "2026-11-29T23:05:20.001Z  WARN interflow_mesh::scanner: no route matched host=203.0.113.7",
        ),
        row(
            now - 90 * d,
            Some("4"),
            "2026-08-31T23:05:20.001Z  WARN interflow_mesh::hub: node-status report rejected: 429 Too Many Requests from 10.0.0.7:51234",
        ),
        row(
            now - 45_000_000,
            Some("4"),
            "2026-11-29T23:05:05.002Z  WARN interflow_mesh::hub: node-status report rejected: 429 Too Many Requests from 10.0.0.9:51300",
        ),
    ]
    .join("\n")
}

/// The hint command, verbatim: default path = whole-journal read,
/// warning-and-worse gate, STOCK decidable. The three defects of the
/// bug doc each fail a distinct assertion here.
#[test]
fn hint_command_run_verbatim_judges_levels_and_stock() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("journal.jsonl");
    std::fs::write(&fixture_path, fixture()).unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&fixture_path, &args_file);

    let run = shim.run(&["doctor", "journal", "--since", "-30m"], &args_file);
    assert!(run.success, "stderr: {}", run.stderr);

    // The default read is the WHOLE journal — `--since` bounds the
    // window, never the read (bug doc §2.1).
    assert!(
        !run.journal_args.iter().any(|a| a.starts_with("--since")),
        "journalctl argv bounded the default read: {:?}",
        run.journal_args
    );
    assert!(run.stdout.contains("over the WHOLE journal"));

    // Levels: info and unleveled systemd rows are not the face.
    for noise in ["Agent connecting", "tick #", "listener started", "Stopping"] {
        assert!(!run.stdout.contains(noise), "info noise leaked: {noise}");
    }
    // The judgment: one NEW warn, one STOCK 429 template (two rows).
    assert!(run.stdout.contains("⚠ NEW:"), "{}", run.stdout);
    assert!(run.stdout.contains("no route matched host=<addr>"));
    assert!(run.stdout.contains("· stock:"), "{}", run.stdout);
    assert!(run.stdout.contains("Too Many Requests"));
    assert!(run.stdout.contains("×2 total, ×1 in window"));
    assert!(run.stdout.contains("1 new, 1 stock, 0 exempt template(s)."));
    assert!(run.stdout.contains("scanned 7 journal lines"));
}

/// `--all-levels` opens the gate: the info rows come back (with their
/// own numbers folded into the template), the systemd row too.
#[test]
fn all_levels_opens_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("journal.jsonl");
    std::fs::write(&fixture_path, fixture()).unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&fixture_path, &args_file);

    let run = shim.run(
        &["doctor", "journal", "--since", "-30m", "--all-levels"],
        &args_file,
    );
    assert!(run.success, "stderr: {}", run.stderr);
    assert!(run.stdout.contains("levels: ALL"));
    assert!(run.stdout.contains("Agent connecting (attempt <n>)"));
    assert!(run.stdout.contains("(tick #<n>)"));
    // Build tags fold whole — the same line from another build would
    // join this template instead of minting a NEW one.
    assert!(
        run.stdout
            .contains("listener started on <addr>:<port> (build=<build>)")
    );
    assert!(run.stdout.contains("Stopping Interflow ingress node"));
    assert!(run.stdout.contains("5 new, 1 stock, 0 exempt template(s)."));
}

/// The production-shape sample through the real binary, on the operator's
/// own command: every MESSAGE form `journalctl` emits reaches the table.
/// Before the owned parse path existed the binary folded 45 of the 155
/// rows — the 110 byte-array and escaped ones vanished — and this face
/// read fewer templates than the journal held. The whole-history window
/// (`--since 100000d` saturates to "everything") makes every template
/// NEW, so the template count is the number the operator can check.
#[test]
fn real_sample_forms_reach_the_table_on_the_operator_path() {
    let sample =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/journal-o-json/sample.jsonl");
    let dir = tempfile::tempdir().unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&sample, &args_file);

    let run = shim.run(
        &["doctor", "journal", "--since", "100000d", "--all-levels"],
        &args_file,
    );
    assert!(run.success, "stderr: {}", run.stderr);
    assert!(
        run.stdout
            .contains("scanned 155 journal lines (parsed 155, dropped 0"),
        "{}",
        run.stdout
    );
    // 113 templates in all: the ones matching the built-in noise patterns
    // (the TLS handshake failures, the superseded re-registrations) read
    // as exempt, the rest as NEW against a window that covers everything.
    assert!(
        run.stdout.contains("template(s)."),
        "no verdict line: {}",
        run.stdout
    );
    let verdict = run
        .stdout
        .lines()
        .find(|l| l.ends_with("template(s)."))
        .unwrap();
    let numbers: Vec<u64> = verdict
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(numbers.len(), 3, "new / stock / exempt: {verdict}");
    assert_eq!(numbers[1], 0, "nothing is older than the window: {verdict}");
    assert_eq!(
        numbers.iter().sum::<u64>(),
        113,
        "every template of the sample: {verdict}"
    );
    // ANSI-era text folds as its sentence, colors gone.
    assert!(
        run.stdout
            .contains("Failed to send Open notification: stream_id=<hex>"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("no route matched host=<host> (peer=<addr>:<port>, effective=<addr>)"),
        "{}",
        run.stdout
    );
    // The scan footer reports peak RSS and CPU time by scope, and emits no
    // dropped-rows warning when every row parsed.
    #[cfg(unix)]
    assert!(
        run.stdout.contains("peak RSS — this process ") && run.stdout.contains("· journalctl "),
        "{}",
        run.stdout
    );
    #[cfg(unix)]
    assert!(
        run.stdout.contains("CPU time — this process ") && run.stdout.contains("· journalctl "),
        "{}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("were not folded"),
        "clean scan must not warn about dropped rows: {}",
        run.stdout
    );
}

/// Dropped-row visibility on the operator path
/// 1 malformed JSON + 1 missing MESSAGE + 1 valid byte-array row → footer
/// splits `parsed 1, dropped 2`, prints a WARN naming both kinds plus the
/// raw inspection command, and still folds the valid byte-array row.
#[test]
fn dropped_rows_surface_in_footer_and_warn_on_operator_path() {
    let now = now_us();
    let content = [
        "{ not json".to_owned(),
        format!("{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\" }}"),
        format!(
            "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \
             \"MESSAGE\" : [ 27, 91, 51, 51, 109, 87, 65, 82, 78, 27, 91, 48, 109, 32, 98, 121, 116, 101, 45, 114, 111, 119 ] }}"
        ),
    ]
    .join("\n");
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("dropped.jsonl");
    std::fs::write(&fixture_path, content).unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&fixture_path, &args_file);

    let run = shim.run(&["doctor", "journal", "--since", "-30m"], &args_file);
    assert!(run.success, "stderr: {}", run.stderr);
    assert!(
        run.stdout.contains("⚠ NEW: WARN byte-row"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("scanned 3 journal lines (parsed 1, dropped 2"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("⚠ 2 row(s) were not folded"),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("malformed-json ×1"), "{}", run.stdout);
    assert!(run.stdout.contains("missing-message ×1"), "{}", run.stdout);
    assert!(
        run.stdout.contains("invisible to NEW/STOCK"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("journalctl --no-pager -o json -u 'interflow-*' | head"),
        "{}",
        run.stdout
    );
}

/// `--profile` emits the four-stage timing and row-form breakdown line in
/// the footer without changing template classification.
#[test]
fn profile_flag_emits_stage_and_form_breakdown() {
    let sample =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/snapshots/journal-o-json/sample.jsonl");
    let dir = tempfile::tempdir().unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&sample, &args_file);

    let run = shim.run(
        &[
            "doctor",
            "journal",
            "--since",
            "100000d",
            "--all-levels",
            "--profile",
        ],
        &args_file,
    );
    assert!(run.success, "stderr: {}", run.stderr);
    assert!(
        run.stdout.contains("profile — read ")
            && run.stdout.contains("· parse ")
            && run.stdout.contains("· normalize ")
            && run.stdout.contains("· fold ")
            && run
                .stdout
                .contains("forms: plain 45 · escaped 1 · byte-array 109 · dropped 0"),
        "{}",
        run.stdout
    );
}

/// `--first-seen-since` narrows the read (the bounded mode): the
/// header's restricted wording appears and journalctl DOES get a floor.
#[test]
fn first_seen_since_bounds_the_read_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let fixture_path = dir.path().join("journal.jsonl");
    std::fs::write(&fixture_path, fixture()).unwrap();
    let args_file = dir.path().join("journalctl.argv");
    let shim = Shim::install(&fixture_path, &args_file);

    let run = shim.run(
        &[
            "doctor",
            "journal",
            "--since",
            "-30m",
            "--first-seen-since",
            "1d",
        ],
        &args_file,
    );
    assert!(run.success, "stderr: {}", run.stderr);
    assert!(
        run.stdout
            .contains("within the --first-seen-since lookback")
    );
    assert!(
        run.journal_args
            .iter()
            .any(|a| a == "--since" || a.starts_with("--since")),
        "the bounded read must pass its floor to journalctl: {:?}",
        run.journal_args
    );
}
