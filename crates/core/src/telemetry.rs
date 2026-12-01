//! Logging and metrics initialization.
//!
//! - [`set_log_level`] supports re-setting the level at runtime via SIGHUP.
//! - [`init_logging`] accepts `format = "plain" | "json"`, defaulting to plain;
//!   ANSI color follows [`ansi_enabled`] (`NO_COLOR` / `CLICOLOR_FORCE` / tty).
//! - [`TARGET_TRANSPORT_STATS`] is the filterable target of the QUIC
//!   transport-stats samplers.
//! - [`init_metrics`] starts the Prometheus exporter on a dedicated listener.

use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::sync::OnceLock;
use tracing_subscriber::reload::Handle;
use tracing_subscriber::{EnvFilter, Registry, layer::SubscriberExt, util::SubscriberInitExt};

type LogHandle = Handle<EnvFilter, Registry>;

static LOG_HANDLE: OnceLock<LogHandle> = OnceLock::new();

/// Dedicated tracing target of the QUIC transport-stats samplers.
///
/// Hub-side and egress-side twins sample at a 10 s cadence. The
/// CC-forensics anchor of the 2026-09-16 quic-stall case file must stay
/// reachable without opening crate-wide debug — enable with a filter
/// directive like `info,transport_stats=debug`.
pub const TARGET_TRANSPORT_STATS: &str = "transport_stats";

/// Log format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Plain text (default).
    #[default]
    Plain,
    /// Structured JSON.
    Json,
}

/// Initializes logging (first call) or updates the level (subsequent calls).
///
/// `format` only takes effect on the first call — a Subscriber cannot be
/// replaced once initialized.
pub fn init_logging(level: &str, format: LogFormat) {
    if let Some(handle) = LOG_HANDLE.get() {
        match EnvFilter::try_new(level) {
            Ok(env_filter) => {
                if let Err(e) = handle.reload(env_filter) {
                    tracing::warn!("failed to hot-reload log level (keeping previous level): {e}");
                }
            }
            Err(e) => {
                // A typo in a hot-reloaded filter must not silently drop the
                // process back to `info`; keep the previous level and say so.
                tracing::warn!("invalid log level filter {level:?} (keeping previous level): {e}");
            }
        }
        return;
    }

    let env_filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Plain => {
            let (subscriber, reload_handle) = build_plain_subscriber(
                std::io::stdout,
                ansi_enabled(),
                journal_connected(),
                env_filter,
            );
            match LOG_HANDLE.set(reload_handle) {
                Ok(()) => subscriber.init(),
                // Concurrent initialization race: another thread already
                // initialized; this thread's format choice is discarded.
                Err(_winner) => tracing::debug!(
                    "logging already initialized by a concurrent call, ignoring this format argument"
                ),
            }
        }
        LogFormat::Json => {
            let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(env_filter);
            match LOG_HANDLE.set(reload_handle) {
                Ok(()) => {
                    let registry = tracing_subscriber::registry().with(filter_layer);
                    registry
                        .with(
                            tracing_subscriber::fmt::layer()
                                .with_target(true)
                                .with_ansi(false)
                                .json(),
                        )
                        .init();
                }
                Err(_winner) => tracing::debug!(
                    "logging already initialized by a concurrent call, ignoring this format argument"
                ),
            }
        }
    }
}

/// The `init_logging` Plain assembly point: the reload filter + the fmt
/// layer with the shared display policy, wired to `writer`. Production
/// passes `io::stdout` with env-derived `ansi`/`journal`; the assembly
/// golden test passes a capture writer with fixed values — the test runs
/// THIS construction, not a hand-built lookalike
fn build_plain_subscriber<W>(
    writer: W,
    ansi: bool,
    journal: bool,
    filter: EnvFilter,
) -> (impl tracing::Subscriber, LogHandle)
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(filter);
    let subscriber = tracing_subscriber::registry().with(filter_layer).with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .event_format(priority_prefixed_format_with(ansi, journal)),
    );
    (subscriber, reload_handle)
}

/// Updates the log level at runtime (equivalent to `init_logging(level, LogFormat::Plain)`).
pub fn set_log_level(level: &str) {
    init_logging(level, LogFormat::Plain);
}

/// True when systemd connected this process's stdout/stderr to the
/// journal.
///
/// systemd sets `JOURNAL_STREAM=device:inode` for such services
/// (systemd.exec(7)) — the moment plain-format log lines should carry
/// the syslog priority prefix. See [`priority_prefixed_format`].
pub fn journal_connected() -> bool {
    std::env::var_os("JOURNAL_STREAM").is_some()
}

/// The syslog/journald priority for a tracing level (`PRIORITY` is 0–7,
/// lower = more severe). journald defaults journal-connected stdout to
/// priority 6 for EVERY line, which is why the prefix exists at all.
pub const fn syslog_priority(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::ERROR => 3,
        tracing::Level::WARN => 4,
        tracing::Level::INFO => 6,
        tracing::Level::DEBUG | tracing::Level::TRACE => 7,
    }
}

/// A `FormatEvent` decorator that prefixes each formatted line with its
/// syslog priority (`<4>…`).
///
/// journald parses a leading `<N>` on journal-connected streams, records
/// `PRIORITY=N`, and strips the prefix from the stored MESSAGE — the
/// standard way a process without libsystemd gets real levels into the
/// journal, which the journal faces then read back (`doctor journal`
/// gates on `PRIORITY ≤ 4`):
///
///
/// `enabled` is decided once at construction; on a terminal or a file
/// the output stays byte-identical to the unwrapped formatter.
pub struct PriorityPrefix<F> {
    inner: F,
    enabled: bool,
}

impl<S, N, F> tracing_subscriber::fmt::FormatEvent<S, N> for PriorityPrefix<F>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> tracing_subscriber::fmt::FormatFields<'a> + 'static,
    F: tracing_subscriber::fmt::FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: tracing_subscriber::fmt::format::Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        if self.enabled {
            write!(writer, "<{}>", syslog_priority(event.metadata().level()))?;
        }
        self.inner.format_event(ctx, writer, event)
    }
}

/// Display policy for every plain-text interflow log line: tracing
/// target shown (module attribution — unifies init_logging / GUI /
/// engine), ANSI per `ansi_enabled()`.
///
/// Owned HERE, not at subscriber call sites:
/// `SubscriberBuilder::with_target`/`with_ansi` mutate the builder's
/// current `Format`, and a later `.event_format(...)` replaces that
/// whole formatter — silently discarding them
/// Call sites therefore pass no builder-level format knobs.
fn plain_display_format(ansi: bool) -> tracing_subscriber::fmt::format::Format {
    tracing_subscriber::fmt::format()
        .with_target(true)
        .with_ansi(ansi)
}

/// The plain formatter wrapped with the journal priority prefix when
/// `JOURNAL_STREAM` says the lines land in a journal — one construction
/// path, so every fmt-layer call site stays type-uniform.
pub fn priority_prefixed_format() -> PriorityPrefix<tracing_subscriber::fmt::format::Format> {
    priority_prefixed_format_with(ansi_enabled(), journal_connected())
}

/// The parameterized construction behind [`priority_prefixed_format`].
///
/// Every subscriber assembly (core, pack-driven nodes, CLI nodes) passes
/// its env-derived values here, and tests pass fixed ones — the display
/// policy and the prefix stay one-source while the assembly points get
/// testable.
pub fn priority_prefixed_format_with(
    ansi: bool,
    journal: bool,
) -> PriorityPrefix<tracing_subscriber::fmt::format::Format> {
    PriorityPrefix {
        inner: plain_display_format(ansi),
        enabled: journal,
    }
}

/// The pack/CLI-node subscriber assembly: the fmt stack + the shared
/// display policy wired to `writer`.
///
/// ONE construction for `init_pack_logging` (mesh) and `init_node_logging`
/// (cli) — they were byte-identical twins before this — and one face for
/// the assembly goldens: production passes `io::stdout` with env-derived
/// `ansi` / `journal`, the goldens pass a capture writer with fixed
/// values, so the test runs exactly what ships
pub fn build_journal_subscriber<W>(
    writer: W,
    ansi: bool,
    journal: bool,
    filter: EnvFilter,
) -> tracing_subscriber::fmt::Subscriber<
    tracing_subscriber::fmt::format::DefaultFields,
    PriorityPrefix<tracing_subscriber::fmt::format::Format>,
    EnvFilter,
    W,
>
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .event_format(priority_prefixed_format_with(ansi, journal))
        .with_writer(writer)
        .finish()
}

/// ANSI coloring decision for log output.
///
/// Conventional precedence: `NO_COLOR` (any non-empty value) turns color
/// off unconditionally; `CLICOLOR_FORCE` (any value other than `0`) forces
/// it on; otherwise color follows whether stdout is a terminal. Redirected
/// output (files, pipes) therefore carries no escape sequences.
pub fn ansi_enabled() -> bool {
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let force = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0");
    decide_ansi(no_color, force, std::io::stdout().is_terminal())
}

const fn decide_ansi(no_color: bool, force_color: bool, is_tty: bool) -> bool {
    if no_color {
        false
    } else {
        force_color || is_tty
    }
}

/// Starts the Prometheus exporter on the given address.
///
/// Failures only log, never abort. Returns the address the exporter is
/// reachable on — a `:0` (kernel-assigned) port materializes here, so
/// callers hosting the exporter on an ephemeral port read it from this
/// instead of racing a pick-then-bind window.
///
/// Note: in the current version of metrics-exporter-prometheus (0.18) the
/// path is fixed at `/metrics`, and the builder accepts only a `SocketAddr`
/// (no pre-bound listener, no address report). The port is therefore
/// materialized by a synchronous bind→read→release→hand-off sequence inside
/// this function — the release-to-rebind gap is a few microseconds on one
/// thread, the tightest the upstream API allows.
pub fn init_metrics(listen_addr: std::net::SocketAddr, path: &str) -> Option<std::net::SocketAddr> {
    let actual = {
        let probe = std::net::TcpListener::bind(listen_addr).ok()?;
        probe.local_addr().ok()?
    };
    match metrics_exporter_prometheus::PrometheusBuilder::new()
        .with_http_listener(actual)
        .install()
    {
        Ok(()) => {
            tracing::info!("Prometheus metrics enabled: http://{actual}{path}");
            Some(actual)
        }
        Err(e) => {
            tracing::warn!("failed to enable Prometheus metrics: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The OnceLock global makes the first-init path single-shot for the
    /// whole test binary, so the init/hot-reload sequence lives in one test.
    #[test]
    fn init_then_hot_reload_survives_invalid_filters() {
        init_logging("info", LogFormat::Plain);
        // Hot switch: the level reloads; the format of the first call stays
        // in effect — a Subscriber cannot be replaced once initialized.
        set_log_level("interflow_mesh=debug");
        set_log_level("debug");
        // An invalid directive must not panic (previous level kept).
        set_log_level("interflow_mesh=not-a-level");
    }

    /// A capturing MakeWriter: the subscriber runs under
    /// `with_default` (thread-local), so the process-global init above
    /// is untouched while the formatted bytes land in the Vec.
    #[derive(Clone)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for Capture {
        type Writer = Self;
        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    fn captured_lines_via(
        fmt_event: PriorityPrefix<tracing_subscriber::fmt::format::Format>,
    ) -> Vec<String> {
        let capture = Capture(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(capture.clone())
                .event_format(fmt_event),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("hello info");
            tracing::warn!("hello warn");
            tracing::error!("hello error");
        });
        let bytes = capture.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Fixture: the production display policy with ANSI forced off for
    /// byte-stable assertions. Built by the shared parameterized
    /// constructor (`priority_prefixed_format_with`) — the same one the
    /// assembly points call — so the fixture cannot silently diverge from
    /// what ships (the pre-fix fixture rebuilt the format by hand and
    /// reproduced the very bug under test).
    fn captured_lines(enabled: bool) -> Vec<String> {
        captured_lines_via(priority_prefixed_format_with(false, enabled))
    }

    /// The journal priority prefix: every line opens with its syslog
    /// `<N>` and otherwise keeps the plain default format.
    #[test]
    fn journal_prefix_marks_each_level() {
        let lines = captured_lines(true);
        assert_eq!(lines.len(), 3, "one line per event");
        for line in &lines {
            assert!(
                line.starts_with('<'),
                "line opens with the prefix: {line:?}"
            );
        }
        let marks = |prefix: &str, needle: &str| {
            lines
                .iter()
                .any(|l| l.starts_with(prefix) && l.contains(needle))
        };
        assert!(marks("<6>", "hello info"), "INFO maps to 6: {lines:?}");
        assert!(marks("<4>", "hello warn"), "WARN maps to 4: {lines:?}");
        assert!(marks("<3>", "hello error"), "ERROR maps to 3: {lines:?}");
    }

    /// Without the journal connected the format is byte-identical to
    /// the unwrapped plain formatter — no prefix leaks to terminals.
    #[test]
    fn journal_prefix_stays_silent_when_not_connected() {
        for line in captured_lines(false) {
            assert!(!line.starts_with('<'), "unexpected prefix: {line:?}");
        }
        assert!(
            captured_lines(false)
                .iter()
                .any(|l| l.contains("hello warn"))
        );
    }

    /// The declared display policy: plain lines carry the tracing
    /// target. Uses the real production constructor, so dropping the
    /// knob inside `plain_display_format` goes red here
    #[test]
    fn plain_lines_carry_tracing_target() {
        let lines = captured_lines_via(priority_prefixed_format());
        assert!(!lines.is_empty(), "no events captured");
        for line in &lines {
            assert!(
                line.contains("interflow_core::telemetry"),
                "tracing target missing from plain line: {line:?}"
            );
        }
    }

    /// ANSI-off must mean byte-plain output: no escape sequences on
    /// redirected/no-TTY streams (`NO_COLOR`, journal files, pipes).
    #[test]
    fn plain_lines_stay_escape_free_when_ansi_off() {
        for enabled in [false, true] {
            for line in captured_lines(enabled) {
                assert!(!line.contains("\x1b["), "ANSI escape leaked: {line:?}");
            }
        }
    }

    /// The wrapper must not suppress the inner formatter's ANSI — the
    /// policy wires `with_ansi(ansi_enabled())`, which resolves true on
    /// terminals and under `CLICOLOR_FORCE`.
    #[test]
    fn plain_lines_render_ansi_when_policy_says_so() {
        let lines = captured_lines_via(PriorityPrefix {
            inner: plain_display_format(true),
            enabled: false,
        });
        assert!(
            lines.iter().any(|l| l.contains("\x1b[")),
            "no ANSI escape rendered: {lines:?}"
        );
    }

    /// The level → syslog priority table itself.
    #[test]
    fn syslog_priority_table() {
        assert_eq!(syslog_priority(&tracing::Level::ERROR), 3);
        assert_eq!(syslog_priority(&tracing::Level::WARN), 4);
        assert_eq!(syslog_priority(&tracing::Level::INFO), 6);
        assert_eq!(syslog_priority(&tracing::Level::DEBUG), 7);
        assert_eq!(syslog_priority(&tracing::Level::TRACE), 7);
    }

    #[test]
    fn ansi_decision_precedence() {
        // NO_COLOR wins over everything.
        assert!(!decide_ansi(true, true, true));
        // CLICOLOR_FORCE keeps color on non-terminals (piping into a pager).
        assert!(decide_ansi(false, true, false));
        // Default: follow the terminal.
        assert!(decide_ansi(false, false, true));
        assert!(!decide_ansi(false, false, false));
    }

    #[test]
    fn transport_stats_target_is_stable_and_filterable() {
        // A bare word without `::` — EnvFilter matches it as a target
        // directive distinct from every module path, and the filter string
        // soak/config files rely on stays stable.
        assert_eq!(TARGET_TRANSPORT_STATS, "transport_stats");
        assert!(!TARGET_TRANSPORT_STATS.contains("::"));
        assert!(EnvFilter::try_new(format!("info,{TARGET_TRANSPORT_STATS}=debug")).is_ok());
    }

    // -------------------------------------------------------------------
    // Assembly-point goldens
    // — each
    // subscriber assembly runs for real against a capture writer and its
    // output lines are shape-asserted. Function-level tests prove the
    // formatter works; ONLY these prove every call site still gets what
    // it wants after an event_format-style whole-formatter swap.
    // -------------------------------------------------------------------

    /// The one plain-line shape all four subscriber assemblies share:
    /// `[<N>]<RFC3339 ts>␠␠LEVEL␠<target>:␠<message>` — journal prefix
    /// optional, exactly two spaces before the level, target always
    /// present, no escape sequences when the policy says ANSI-off. The
    /// mesh / cli / GUI goldens encode this same spec.
    fn assert_plain_shape(line: &str, journal: bool, level: &str, target: &str, message: &str) {
        if journal {
            assert!(
                line.starts_with('<') && line.contains('>'),
                "journal-connected line must open with the priority prefix: {line:?}"
            );
        } else {
            assert!(
                !line.starts_with('<'),
                "terminal line must not carry a priority prefix: {line:?}"
            );
        }
        assert!(
            !line.contains("\x1b["),
            "ANSI-off policy violated: {line:?}"
        );
        // Strip the optional `<N>` prefix, then require
        // `<ts>␠␠<LEVEL>␠<target>: <message>`.
        let body = journal
            .then(|| line.find('>').map(|i| &line[i + 1..]))
            .flatten()
            .unwrap_or(line);
        let ts = body.split(' ').next().expect("ts is the first token");
        assert_eq!(ts.len(), 27, "RFC3339 micros shape: {line:?}");
        assert!(ts.ends_with('Z'), "UTC timestamp: {line:?}");
        assert!(
            body[27..].starts_with("  "),
            "ts→level separator is exactly two spaces: {line:?}"
        );
        assert!(body[29..].starts_with(level), "level word: {line:?}");
        assert!(
            body.ends_with(&format!("{target}: {message}")),
            "target: message tail missing: {line:?}"
        );
    }

    /// 金集 ①: the `init_logging` Plain assembly — runs the exact
    /// production constructor (`build_plain_subscriber`, the one
    /// `init_logging` calls with `io::stdout` + env-derived knobs) against
    /// a capture writer, both journal states. Swapping the assembly's
    /// formatter for a bare `format()` goes red HERE; the function-level
    /// tests above stay green.
    #[test]
    fn init_logging_plain_assembly_golden() {
        for journal in [false, true] {
            let capture = Capture(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
            let (subscriber, _handle) =
                build_plain_subscriber(capture.clone(), false, journal, EnvFilter::new("info"));
            tracing::subscriber::with_default(subscriber, || {
                tracing::info!("hello info");
                tracing::warn!("hello warn");
            });
            let bytes = capture.0.lock().unwrap().clone();
            let lines: Vec<String> = String::from_utf8(bytes)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect();
            assert_eq!(lines.len(), 2, "one line per event: {lines:?}");
            assert_plain_shape(
                &lines[0],
                journal,
                "INFO",
                "interflow_core::telemetry::tests",
                "hello info",
            );
            assert_plain_shape(
                &lines[1],
                journal,
                "WARN",
                "interflow_core::telemetry::tests",
                "hello warn",
            );
            if journal {
                assert!(lines[0].starts_with("<6>"), "INFO → 6: {:?}", lines[0]);
                assert!(lines[1].starts_with("<4>"), "WARN → 4: {:?}", lines[1]);
            }
        }
    }
}
