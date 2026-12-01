//! The one way the CLI reads a unit journal: `journalctl` streamed
//! through a pipe, never held in memory
//!
//! The 2026-11-29 OOM taught the invariant the hard way: a diagnostic
//! command must not be the largest RSS on the host it diagnoses — the
//! OOM killer picks exactly that, and next time it may pick the
//! production unit instead of the CLI. Every journal read therefore
//! goes through [`JournalStream`]: stdout is piped and consumed line by
//! line, stderr is drained on its own thread (a chatty journalctl must
//! not deadlock the 64 KB pipe), the child is killed and reaped on
//! drop even when the consumer stops early, and [`GuardedReader`]
//! bounds the bytes a runaway journal can push through — the command
//! fails with a prescription instead of being killed by the kernel.
//!
//! The invariant is about THIS process's anon footprint, and a reading of
//! it must say which process it covers. `/usr/bin/time -v` on the CLI
//! prints max(this process, journalctl) — `wait4` reports `RUSAGE_BOTH`,
//! self plus the children the command reaped — so the child's page-cache
//! footprint arrives billed to the command. Measured on the production
//! host (2026-12-01, a five-month journal): journalctl peaks at ~300 MB,
//! 99.7% of it file-backed pages of the journal files it maps, while the
//! CLI itself peaks at 6.5 MB. [`peak_rss_kib`] reads both numbers by
//! scope and [`JournalStream::child_peak_rss`] hands the child's to the
//! doctor footer

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::Duration;

/// Streaming read budget: room for a five-month journal on a small
/// host (816 MB measured 2026-11-29), low enough that a pathological
/// journal self-reports instead of scanning for hours.
pub const DEFAULT_MAX_JOURNAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Stdout pipe buffer size: matches the 64 KiB default Linux pipe buffer,
/// cutting `read(2)` syscalls 8× compared with `BufReader`'s 8 KiB default
/// over a 1 GiB journal stream while adding only 56 KiB to this process.
const JOURNAL_PIPE_BUF_BYTES: usize = 64 * 1024;

/// Which processes a peak-RSS reading covers (unix).
///
/// The scope is the whole point of the reading: the kernel keeps two
/// separate maxima, and `/usr/bin/time -v` prints their larger without
/// saying so.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RssScope {
    /// This process alone (`RUSAGE_SELF`) — the number the anti-journal
    /// invariant is about.
    ThisProcess,
    /// The largest child this process has reaped so far
    /// (`RUSAGE_CHILDREN`) — the quantity a `/usr/bin/time -v` of this
    /// command reports whenever it exceeds the process's own peak.
    ReapedChildren,
}

#[cfg(unix)]
fn usage_for(scope: RssScope) -> Option<nix::sys::resource::Usage> {
    use nix::sys::resource::UsageWho;
    let who = match scope {
        RssScope::ThisProcess => UsageWho::RUSAGE_SELF,
        RssScope::ReapedChildren => UsageWho::RUSAGE_CHILDREN,
    };
    nix::sys::resource::getrusage(who).ok()
}

#[cfg(unix)]
fn max_rss_kib_of(usage: &nix::sys::resource::Usage) -> Option<u64> {
    let maxrss = u64::try_from(usage.max_rss()).ok()?;
    Some(if cfg!(target_os = "macos") {
        maxrss / 1024
    } else {
        maxrss
    })
}

#[cfg(unix)]
fn cpu_time_of(usage: &nix::sys::resource::Usage) -> Duration {
    let user = timeval_to_duration(usage.user_time());
    let sys = timeval_to_duration(usage.system_time());
    user.saturating_add(sys)
}

#[cfg(unix)]
fn timeval_to_duration(tv: nix::sys::time::TimeVal) -> Duration {
    let secs = u64::try_from(tv.tv_sec()).unwrap_or(0);
    let micros = u64::try_from(tv.tv_usec()).unwrap_or(0);
    Duration::from_secs(secs).saturating_add(Duration::from_micros(micros))
}

/// Peak resident set in KiB as the kernel accounts it (`getrusage(2)`),
/// or `None` where the host has no rusage. Linux reports `ru_maxrss` in
/// KiB, macOS in bytes; the macOS figure is converted.
#[cfg(unix)]
pub fn peak_rss_kib(scope: RssScope) -> Option<u64> {
    max_rss_kib_of(&usage_for(scope)?)
}

/// Cumulative CPU time (user + system) from `getrusage(2)`, or `None` when unavailable.
///
/// Unlike `ru_maxrss` (a running maximum), `ru_utime + ru_stime` is additive,
/// so subtracting a pre-spawn snapshot yields the exact CPU time of the child
/// reaped in between.
#[cfg(unix)]
pub fn cpu_time(scope: RssScope) -> Option<Duration> {
    Some(cpu_time_of(&usage_for(scope)?))
}

/// The reaped child's peak resident set in KiB, as far as the kernel's
/// accounting can tell.
///
/// `RUSAGE_CHILDREN` is a running MAXIMUM over every child this process
/// has reaped, never a per-child figure: the child's exact peak is known
/// when it raised that maximum, and only bounded from above otherwise.
/// Plain data (readers are unix-only), so the doctor footer's formatter
/// is testable on every platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildPeakRss {
    /// The child raised the reaped-children maximum: its exact peak.
    Exact(u64),
    /// An earlier reaped child was at least as large: an upper bound.
    AtMost(u64),
}

impl ChildPeakRss {
    /// The figure in KiB — exact or an upper bound, per the variant.
    pub const fn kib(self) -> u64 {
        match self {
            Self::Exact(kib) | Self::AtMost(kib) => kib,
        }
    }
}

/// Brackets one child's lifetime to read its own peak RSS and CPU time out
/// of `RUSAGE_CHILDREN`.
///
/// [`Self::before_spawn`] takes the standing maximum (RSS) and cumulative
/// total (CPU); [`Self::after_reap_usage`] reads both again once the child
/// is reaped: RSS is exact when the maximum grew and bounded otherwise,
/// while CPU time is always the exact delta.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct ChildPeakTracker {
    before_kib: u64,
    before_cpu: Duration,
}

#[cfg(unix)]
impl ChildPeakTracker {
    /// The reaped-children usage before the child exists. `None` where
    /// the host has no rusage — the tracker simply stays absent.
    pub fn before_spawn() -> Option<Self> {
        let usage = usage_for(RssScope::ReapedChildren)?;
        Some(Self {
            before_kib: max_rss_kib_of(&usage)?,
            before_cpu: cpu_time_of(&usage),
        })
    }

    /// After the child is reaped (its `wait` returned): returns its peak
    /// RSS (exact when it raised the standing maximum, `AtMost` otherwise)
    /// and its exact CPU time (user + system).
    pub fn after_reap_usage(&self) -> Option<(ChildPeakRss, Duration)> {
        let usage = usage_for(RssScope::ReapedChildren)?;
        let after_kib = max_rss_kib_of(&usage)?;
        let rss = if after_kib > self.before_kib {
            ChildPeakRss::Exact(after_kib)
        } else {
            ChildPeakRss::AtMost(self.before_kib)
        };
        let cpu = cpu_time_of(&usage).saturating_sub(self.before_cpu);
        Some((rss, cpu))
    }

    /// Peak-RSS-only convenience projection of [`Self::after_reap_usage`].
    pub fn after_reap(&self) -> Option<ChildPeakRss> {
        Some(self.after_reap_usage()?.0)
    }
}

/// How journalctl shapes its output.
#[derive(Clone, Copy)]
pub enum JournalFormat {
    /// `-o json` — one JSON object per line (timestamps included).
    Json,
    /// `-o cat` — the MESSAGE text only, no journal prefix.
    Cat,
}

/// A running `journalctl` whose stdout streams.
///
/// Spawn it, read [`JournalStream::stdout`] line by line, then
/// [`JournalStream::finish`] for the exit status. Dropping an
/// unfinished stream kills and reaps the child — an early stop never
/// leaves journalctl behind.
pub struct JournalStream {
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
    stderr_drain: Option<std::thread::JoinHandle<Vec<u8>>>,
    /// The child's resource bracket: opened at spawn, closed by `finish`
    /// (the reaping path). Absent on hosts without rusage.
    #[cfg(unix)]
    peak_tracker: Option<ChildPeakTracker>,
    #[cfg(unix)]
    child_peak: Option<ChildPeakRss>,
    #[cfg(unix)]
    child_cpu: Option<Duration>,
}

impl JournalStream {
    /// Spawns `journalctl --no-pager -o <format> -u <unit>… [--since @<secs>]`.
    /// Only the mechanics live here; callers map failures into their own
    /// prescriptions (doctor narrates, install degrades).
    pub fn spawn(
        units: &[String],
        format: JournalFormat,
        since_secs: Option<u64>,
    ) -> std::io::Result<Self> {
        let mut cmd = Command::new("journalctl");
        cmd.args([
            "--no-pager",
            "-o",
            match format {
                JournalFormat::Json => "json",
                JournalFormat::Cat => "cat",
            },
        ]);
        for unit in units {
            cmd.args(["-u", unit]);
        }
        if let Some(secs) = since_secs {
            cmd.args(["--since", &format!("@{secs}")]);
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        // Before the spawn: the reaped-children maximum the child will be
        // measured against.
        #[cfg(unix)]
        let peak_tracker = ChildPeakTracker::before_spawn();
        let mut child = cmd.spawn()?;
        let stdout = BufReader::with_capacity(
            JOURNAL_PIPE_BUF_BYTES,
            child.stdout.take().expect("stdout was piped"),
        );
        let mut piped_stderr = child.stderr.take().expect("stderr was piped");
        // Drain stderr concurrently: unread, a 64 KB pipe of complaints
        // would block journalctl's stdout and deadlock the scan.
        let stderr_drain = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = piped_stderr.read_to_end(&mut buf);
            buf
        });
        Ok(Self {
            child,
            stdout,
            stderr_drain: Some(stderr_drain),
            #[cfg(unix)]
            peak_tracker,
            #[cfg(unix)]
            child_peak: None,
            #[cfg(unix)]
            child_cpu: None,
        })
    }

    /// The streamed stdout. Nothing on this path buffers beyond the
    /// reader's own window — the anti-journal invariant.
    pub const fn stdout(&mut self) -> &mut BufReader<std::process::ChildStdout> {
        &mut self.stdout
    }

    /// The reaped journalctl's peak resident set (unix), known once
    /// [`Self::finish`] has reaped it; `None` before, or on a host
    /// without rusage.
    ///
    /// This is the number a `/usr/bin/time -v` of the whole command
    /// reports whenever it exceeds the CLI's own peak: file-backed pages
    /// of the journal files journalctl maps, reclaimable, not the
    /// command's anon footprint.
    #[cfg(unix)]
    pub const fn child_peak_rss(&self) -> Option<ChildPeakRss> {
        self.child_peak
    }

    /// The reaped journalctl's exact CPU time (user + system, unix), known
    /// once [`Self::finish`] has reaped it; `None` before, or on a host
    /// without rusage. Paired with [`cpu_time`] on `ThisProcess`, the doctor
    /// footer distinguishes a slow journalctl from a slow CLI fold without
    /// a separate `journalctl > /dev/null` baseline.
    #[cfg(unix)]
    pub const fn child_cpu_time(&self) -> Option<Duration> {
        self.child_cpu
    }

    /// Drains whatever is left of stdout, then waits for the exit
    /// status. Clean exit → `Ok`; anything else → a one-line refusal
    /// carrying the drained stderr, for the caller's error surface.
    pub fn finish(&mut self) -> Result<(), String> {
        let _ = std::io::copy(&mut self.stdout, &mut std::io::sink());
        let stderr = self
            .stderr_drain
            .take()
            .and_then(|drain| drain.join().ok())
            .unwrap_or_default();
        let status = self.child.wait();
        // The child is reaped: its peak RSS and CPU time are now part of
        // the kernel's reaped-children accounting.
        #[cfg(unix)]
        if status.is_ok()
            && let Some((peak, cpu)) = self
                .peak_tracker
                .take()
                .and_then(|tracker| tracker.after_reap_usage())
        {
            self.child_peak = Some(peak);
            self.child_cpu = Some(cpu);
        }
        match status {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!(
                "journalctl refused ({status}): {}",
                String::from_utf8_lossy(&stderr).trim()
            )),
            Err(e) => Err(format!("journalctl could not be reaped: {e}")),
        }
    }
}

impl Drop for JournalStream {
    fn drop(&mut self) {
        // An unfinished scan (guard trip, early return) must not leave
        // journalctl running or zombie'd behind the CLI. Dropping the
        // stdout handle already closes the pipe; kill + wait make it
        // certain.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Bounds how many bytes a read may yield.
///
/// The difference between a command that fails with a prescription and
/// one the kernel kills. Enforcement is at buffer-chunk granularity (a
/// pipe delivers 8 KB chunks), which is noise against a multi-GiB
/// budget.
pub struct GuardedReader<R> {
    inner: R,
    max_bytes: u64,
    read: u64,
}

impl<R> GuardedReader<R> {
    pub const fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            max_bytes,
            read: 0,
        }
    }

    /// Bytes counted so far (for scan footers).
    pub const fn bytes_read(&self) -> u64 {
        self.read
    }
}

impl<R: BufRead> Read for GuardedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read > self.max_bytes {
            return Err(budget_error(self.max_bytes));
        }
        Ok(n)
    }
}

impl<R: BufRead> BufRead for GuardedReader<R> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let len = self.inner.fill_buf()?.len();
        if self.read + len as u64 > self.max_bytes {
            return Err(budget_error(self.max_bytes));
        }
        // Re-borrow for the returned slice; the check above is done.
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.read += amt as u64;
        self.inner.consume(amt);
    }
}

fn budget_error(max_bytes: u64) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "the journal stream passed its {max_bytes}-byte budget — bound the scan \
             (--since / --first-seen-since) or raise --max-journal-bytes"
        ),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A read within budget passes and counts.
    #[test]
    fn guard_passes_within_budget() {
        let mut guarded = GuardedReader::new(Cursor::new(b"ab\ncd\n".to_vec()), 6);
        let mut out = String::new();
        guarded.read_to_string(&mut out).expect("within budget");
        assert_eq!(out, "ab\ncd\n");
        assert_eq!(guarded.bytes_read(), 6);
    }

    /// A read past the budget trips with the prescription, not silence.
    #[test]
    fn guard_trips_past_budget() {
        let mut guarded = GuardedReader::new(Cursor::new(b"ab\ncd\n".to_vec()), 5);
        let err = guarded
            .read_to_string(&mut String::new())
            .expect_err("six bytes against a five-byte budget");
        assert!(err.to_string().contains("--max-journal-bytes"));
    }

    /// Boxes without journalctl (the dev Mac, the CI containers) surface
    /// the spawn failure the callers map into their own faces.
    #[test]
    fn spawn_reports_a_missing_journalctl() {
        if Command::new("journalctl").arg("--version").output().is_ok() {
            // This box HAS journalctl; the absence path belongs to the
            // environments without it.
            return;
        }
        assert!(
            JournalStream::spawn(
                &["interflow-hub.service".to_owned()],
                JournalFormat::Json,
                None
            )
            .is_err()
        );
    }

    /// Both scopes read on every unix host the CLI ships for, and the
    /// figures are KiB-scaled (a reading of a few "KiB" that is really
    /// bytes would show up as an absurdly tiny self peak).
    #[cfg(unix)]
    #[test]
    fn peak_rss_reads_by_scope() {
        let this_process = peak_rss_kib(RssScope::ThisProcess).expect("rusage on unix");
        assert!(
            this_process >= 64,
            "a process is at least tens of KiB resident, read {this_process} KiB"
        );
        peak_rss_kib(RssScope::ReapedChildren).expect("rusage on unix");
        cpu_time(RssScope::ThisProcess).expect("rusage on unix");
        cpu_time(RssScope::ReapedChildren).expect("rusage on unix");
    }

    /// The scope contract, executed: a child's memory is the child's. A
    /// re-exec'd child of this test binary touches 96 MiB; after the
    /// reaping parent waits for it, the reaped-children maximum names
    /// that footprint and the parent's own peak stays far below it. A
    /// second, tiny child then reads as AtMost — the kernel keeps one
    /// maximum, not a history, and the tracker says so instead of
    /// inventing a figure. This is the fact `/usr/bin/time -v` hides:
    /// its number is the larger of the two scopes.
    ///
    /// The bound is half the touched size: Linux — the production target —
    /// accounts a process's peak exactly at exit, but macOS samples it
    /// while the thread runs, so a short-lived child's figure lands under
    /// what it touched (measured 2026-12-01: a 96 MiB child read 58–106
    /// MiB across runs, 32 MiB once under a full workspace test load). The
    /// fat child therefore stays on-core for a moment after touching its
    /// block, giving the sampler enough samples to converge.
    ///
    /// Runs inside a re-exec'd process of its own (the measuring parent):
    /// the test binary's own peak is not what is under test.
    #[cfg(unix)]
    #[test]
    fn child_peak_is_billed_to_the_child() {
        // The re-exec'd roles of this very test binary, selected by env.
        const ROLE: &str = "IFLOW_CHILD_PEAK_ROLE";
        match std::env::var(ROLE).as_deref() {
            Ok("touch") => {
                // The fat child: 96 MiB, every page touched so it is
                // resident when the parent reaps it, then kept hot on-core
                // for the sampler's sake.
                let mut block = vec![0u8; 96 * 1024 * 1024];
                for (i, byte) in block.iter_mut().enumerate() {
                    *byte = u8::try_from(i % 251).unwrap();
                }
                let until = std::time::Instant::now() + std::time::Duration::from_millis(250);
                let mut sum = 0u64;
                while std::time::Instant::now() < until {
                    for chunk in block.chunks(4096) {
                        sum += u64::from(chunk[0]);
                    }
                }
                std::hint::black_box((&mut block, sum));
            }
            Ok("noop") => {}
            Ok("measure") => measure_child_peaks(),
            _ => {
                let exe = std::env::current_exe().expect("test binary path");
                let status = std::process::Command::new(exe)
                    .args([
                        "journal_source::tests::child_peak_is_billed_to_the_child",
                        "--exact",
                        "--nocapture",
                    ])
                    .env(ROLE, "measure")
                    .status()
                    .expect("re-exec the measuring parent");
                assert!(
                    status.success(),
                    "the child output above carries the failure"
                );
            }
        }
    }

    /// The measuring parent: a process of its own, so the figures are
    /// not polluted by sibling tests.
    #[cfg(unix)]
    fn measure_child_peaks() {
        const ROLE: &str = "IFLOW_CHILD_PEAK_ROLE";
        let test = "journal_source::tests::child_peak_is_billed_to_the_child";
        let exe = std::env::current_exe().expect("test binary path");

        let tracker = ChildPeakTracker::before_spawn().expect("rusage on unix");
        let status = std::process::Command::new(exe.clone())
            .args([test, "--exact"])
            .env(ROLE, "touch")
            .status()
            .expect("re-exec the fat child");
        assert!(status.success(), "the fat child exited clean");
        let (fat_rss, fat_cpu) = tracker.after_reap_usage().expect("rusage on unix");
        let fat = fat_rss.kib();
        assert!(
            fat >= 48 * 1024,
            "the reaped child's 96 MiB must show in the reaped-children maximum, read {fat} KiB"
        );
        assert!(
            fat_cpu >= Duration::from_millis(50),
            "the 250 ms spinning child's CPU time must be billed to the child, read {fat_cpu:?}"
        );
        let own = peak_rss_kib(RssScope::ThisProcess).expect("rusage on unix");
        println!("child peak {fat} KiB, child CPU {fat_cpu:?}, measuring parent {own} KiB");
        assert!(
            own < 24 * 1024,
            "the measuring parent itself stayed small (the child's memory is not here), read {own} KiB"
        );

        // A tiny child after a fat one: the maximum did not move, so its
        // peak is only bounded — the kernel keeps one maximum, not a
        // history, and the tracker says so instead of inventing a figure.
        // Its CPU delta, by contrast, is still exact (small, far below the
        // 250 ms spinner).
        let tracker = ChildPeakTracker::before_spawn().expect("rusage on unix");
        let status = std::process::Command::new(exe)
            .args([test, "--exact"])
            .env(ROLE, "noop")
            .status()
            .expect("re-exec the tiny child");
        assert!(status.success(), "the tiny child exited clean");
        match tracker.after_reap_usage() {
            Some((ChildPeakRss::AtMost(kib), tiny_cpu)) if kib >= 48 * 1024 => {
                assert!(
                    tiny_cpu < fat_cpu,
                    "noop child CPU ({tiny_cpu:?}) should be smaller than spinner ({fat_cpu:?})"
                );
            }
            other => panic!(
                "a child under the standing maximum reads AtMost(that maximum), got {other:?}"
            ),
        }
    }
}
