//! tracing capture layer: captures library-level tracing events into the GUI (no stdout output).
//!
//! The GUI process never calls `interflow_core::telemetry::init_logging` (the global subscriber);
//! instead, it assembles its own Registry + EnvFilter + GuiLogLayer.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use tracing::field::Visit;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer};

/// A single log line pushed to the frontend.
#[derive(Clone, Debug, Serialize, Deserialize, specta::Type)]
pub struct LogLine {
    pub ts: String,
    pub level: String,
    pub target: String,
    pub message: String,
    /// Node attribution: the `node` field the engine crates (and the node
    /// manager itself) attach to their events — the pack's node name.
    /// `None` = not attributable to one node (shown only in the all-nodes
    /// view).
    pub node: Option<String>,
}

/// Rust-side ring buffer (replayed when the frontend starts/reconnects).
pub struct LogBuffer {
    inner: Mutex<VecDeque<LogLine>>,
}

const MAX_LINES: usize = 2000;

impl LogBuffer {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(MAX_LINES)),
        }
    }

    pub fn snapshot(&self) -> Vec<LogLine> {
        self.inner
            .lock()
            .map(|buf| buf.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut buf) = self.inner.lock() {
            buf.clear();
        }
    }

    fn push(&self, line: LogLine) {
        if let Ok(mut buf) = self.inner.lock() {
            if buf.len() == MAX_LINES {
                buf.pop_front();
            }
            buf.push_back(line);
        }
    }
}

struct GuiLogLayer {
    tx: tokio::sync::mpsc::Sender<LogLine>,
}

impl GuiLogLayer {
    fn send(&self, line: LogLine) {
        // Even if the frontend is gone, the observed library code must not be affected; when full, the
        // oldest lines are dropped (the channel itself never drops — buffer truncation is the fallback).
        let _ = self.tx.try_send(line);
    }
}

pub struct MessageVisitor {
    pub message: String,
    pub node: Option<String>,
}

impl MessageVisitor {
    pub const fn new() -> Self {
        Self {
            message: String::new(),
            node: None,
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "node" => self.node = Some(format!("{value:?}")),
            _ => {}
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "message" => self.message = value.to_string(),
            "node" => self.node = Some(value.to_string()),
            _ => {}
        }
    }
}

impl<S: Subscriber> Layer<S> for GuiLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);
        if visitor.message.is_empty() {
            return;
        }
        self.send(LogLine {
            ts: rfc3339_now(),
            level: level_name(*event.metadata().level()),
            target: event.metadata().target().to_string(),
            message: visitor.message,
            node: visitor.node,
        });
    }
}

fn level_name(level: Level) -> String {
    match level {
        Level::ERROR => "ERROR".into(),
        Level::WARN => "WARN".into(),
        Level::INFO => "INFO".into(),
        Level::DEBUG => "DEBUG".into(),
        Level::TRACE => "TRACE".into(),
    }
}

/// RFC3339 UTC timestamp, byte-identical to the CLI/journal fmt timer
/// (tracing_subscriber's default `SystemTime` timer): `2026-09-17T03:31:59.123456Z`.
/// Sharing the formatter is what lets GUI lines correlate with hub-side
/// journalctl lines at microsecond precision. No new dependency — `SystemTime`
/// is the fmt layer's default timer.
pub fn rfc3339_now() -> String {
    use tracing_subscriber::fmt::format::Writer;
    use tracing_subscriber::fmt::time::FormatTime;
    let mut buf = String::new();
    // `Writer::new` borrows the buffer as the same `fmt::Write` sink the fmt
    // layer passes its default timer in normal CLI/journal logging.
    let _ = tracing_subscriber::fmt::time::SystemTime.format_time(&mut Writer::new(&mut buf));
    buf
}

/// Initialize the global subscriber: the GUI capture layer plus (when the
/// local data dir is writable) a second, on-disk layer. The ring buffer
/// and frontend panel stay the live face; the rotating file is the
/// post-mortem face — the 2026-11-13 wedge incident's evidence chain died
/// with the process because memory-only logs are unreadable exactly when
/// the GUI hangs ((internal design notes)
/// §3.3).
pub fn init(log_tx: tokio::sync::mpsc::Sender<LogLine>) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(GuiLogLayer { tx: log_tx })
        .with(file_layer())
        .init();
}

/// The on-disk layer: `data_local_dir/interflow/logs/gui.log.YYYY-MM-DD`
/// (beside panic.log), daily rotation, at most 7 files, written through a
/// non-blocking worker whose guard lives in a static for the process's
/// lifetime (dropping it would drop buffered lines). `None` — with one
/// stderr notice, emitted before any subscriber exists — when the
/// directory cannot be made; the GUI must still come up memory-only.
fn file_layer<S>() -> Option<impl tracing_subscriber::Layer<S> + Send + Sync + 'static>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a> + 'static,
{
    let Some(root) = dirs::data_local_dir() else {
        eprintln!("interflow-gui: no local data dir — logs stay memory-only");
        return None;
    };
    let dir = root.join("interflow").join("logs");
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!(
            "interflow-gui: log directory {} unavailable — logs stay memory-only",
            dir.display()
        );
        return None;
    }
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .max_log_files(7)
        .filename_prefix("gui")
        .filename_suffix("log")
        .build(dir)
        .ok()?;
    let (writer, guard) = tracing_appender::non_blocking(appender);
    static APPENDER_GUARD: std::sync::OnceLock<tracing_appender::non_blocking::WorkerGuard> =
        std::sync::OnceLock::new();
    let _ = APPENDER_GUARD.set(guard);
    Some(
        tracing_subscriber::fmt::layer()
            .event_format(file_display_format())
            .with_writer(writer),
    )
}

/// The on-disk face's display policy: the default plain format with ANSI
/// off — target always present (module attribution, same as every
/// interflow plain face), no escapes in files. ONE construction shared by
/// `file_layer` and the assembly golden, so the fixture cannot diverge
/// from what ships.
fn file_display_format() -> tracing_subscriber::fmt::format::Format {
    tracing_subscriber::fmt::format().with_ansi(false)
}

/// Log pump: channel → ring buffer + `log` event pushed to the frontend.
pub async fn pump(app: AppHandle, mut rx: tokio::sync::mpsc::Receiver<LogLine>) {
    while let Some(line) = rx.recv().await {
        if let Some(state) = app.try_state::<super::SharedState>() {
            let Ok(guard) = state.lock() else {
                return;
            };
            guard.logs.push(line.clone());
        }
        let _ = tauri_specta::Event::emit(&crate::contract::LogEvent(line), &app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The timestamp must be the exact RFC3339 UTC shape the CLI/journal
    /// timer emits (`2026-09-17T03:31:59.123456Z`, 27 bytes), so GUI lines
    /// correlate with journalctl lines at microsecond precision.
    #[test]
    fn rfc3339_now_matches_journal_timer_shape() {
        let ts = rfc3339_now();
        let b = ts.as_bytes();
        assert_eq!(b.len(), 27, "unexpected length: {ts:?}");
        let separators = [
            (4usize, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (26, b'Z'),
        ];
        for (i, c) in separators {
            assert_eq!(b[i], c, "unexpected byte at {i}: {ts:?}");
        }
        for (i, &c) in b.iter().enumerate() {
            if !separators.iter().any(|(j, _)| *j == i) {
                assert!(c.is_ascii_digit(), "expected digit at {i}: {ts:?}");
            }
        }
    }

    // -------------------------------------------------------------------
    // 装配点金集 ④（(internal design notes)）:
    // GUI 不走 init_logging，自带两个面——结构化捕获（GuiLogLayer）与
    // 落盘文件（file_layer，缺省 plain 格式 ANSI-off）。两面对真实构造
    // 各跑一次并按四面同一形状规约断言。
    // -------------------------------------------------------------------

    /// Same shape spec as core's assembly golden (no journal prefix — the
    /// file face never carries one): `ts␠␠LEVEL␠target: message`.
    fn assert_file_line_shape(line: &str, level: &str, target: &str, message: &str) {
        assert!(
            !line.starts_with('<'),
            "the file face never carries a priority prefix: {line:?}"
        );
        assert!(
            !line.contains("\x1b["),
            "ANSI-off policy violated: {line:?}"
        );
        let ts = line.split(' ').next().expect("ts is the first token");
        assert_eq!(ts.len(), 27, "RFC3339 micros shape: {line:?}");
        assert!(ts.ends_with('Z'), "UTC timestamp: {line:?}");
        assert!(
            line[27..].starts_with("  "),
            "ts→level separator is exactly two spaces: {line:?}"
        );
        assert!(line[29..].starts_with(level), "level word: {line:?}");
        assert!(
            line.ends_with(&format!("{target}: {message}")),
            "target: message tail missing: {line:?}"
        );
    }

    /// 金集 ④a: the structured capture face — the real `GuiLogLayer` runs
    /// in a registry under `with_default`; target/message/node attribution
    /// must survive the visit into the frontend `LogLine`.
    #[tokio::test]
    async fn gui_log_layer_capture_golden() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("info"))
            .with(GuiLogLayer { tx });
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "interflow_mesh::hub::heartbeat", node = "hub-ecs-hub", "hello captured");
        });
        let line = rx.try_recv().expect("one captured line");
        assert_eq!(line.target, "interflow_mesh::hub::heartbeat");
        assert_eq!(line.message, "hello captured");
        assert_eq!(line.node.as_deref(), Some("hub-ecs-hub"));
        assert_eq!(line.level, "INFO");
        assert_eq!(line.ts.len(), 27, "RFC3339 shape: {:?}", line.ts);
        assert!(line.ts.ends_with('Z'));
    }

    /// 金集 ④b: the on-disk face — `file_display_format` (the exact
    /// construction `file_layer` wires) against a capture writer; the
    /// same plain shape as the CLI faces, target present, no escapes.
    #[test]
    fn gui_file_face_golden() {
        struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for CaptureWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct CaptureMW(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl tracing_subscriber::fmt::MakeWriter<'_> for CaptureMW {
            type Writer = CaptureWriter;
            fn make_writer(&self) -> Self::Writer {
                CaptureWriter(self.0.clone())
            }
        }
        let capture = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .event_format(file_display_format())
                .with_writer(CaptureMW(capture.clone())),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "interflow_mesh::pack", "hello file face");
        });
        let bytes = capture.lock().unwrap().clone();
        let lines: Vec<String> = String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 1, "one line per event: {lines:?}");
        assert_file_line_shape(&lines[0], "INFO", "interflow_mesh::pack", "hello file face");
    }
}
