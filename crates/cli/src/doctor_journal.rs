//! `doctor journal` — the steady-window journal face
//!
//! Two upgrade acceptances in one day were ✔ while the steady-window
//! journal held what the acceptance could not see (a dead audit sink, a
//! 35,918-line 429 spray) — and both were caught by a hand-run
//! `journalctl | grep`. The missing face is not the grep; it is the
//! **first-seen / total** judgment per message template: whether a
//! WARN/ERROR line is NEW (this window's regression) or STOCK (present
//! for months) is the whole reading, and `journalctl` will not compute
//! it.
//!
//! The WARN/ERROR scope is the journal's own `PRIORITY` field: rows at
//! warning or worse (≤ 4) fold, info rows and systemd's unleveled
//! lifecycle lines drop, and `--all-levels` opens the gate. Levels
//! arrive because the engine emits the syslog `<N>` prefix on
//! journal-connected stdout (interflow_core::telemetry) — history from
//! pre-fix engines reads as info throughout
//!
//! The whole journal is read ONCE — one `journalctl -o json` pass
//! STREAMED line by line into the template table (crate::journal_source):
//! no per-template queries, no cache, and no whole-journal retention —
//! this process's memory is O(templates), never O(journal bytes)
//! Every form `journalctl` gives a MESSAGE folds — a plain string, a
//! JSON-escaped string, or the byte array it emits for text that carried
//! ANSI color sequences (every engine line before the 2026-11-30
//! subscriber fix) — and the footer reports the scan's peak RSS by SCOPE:
//! this process against the journalctl child, whose page-cache footprint a
//! `/usr/bin/time -v` of the command bills to it
//! The default read floor is the journal's BEGINNING — STOCK is
//! decidable on the bare command; `--first-seen-since` is the explicit
//! narrowing for slow hosts. What counts as noise is
//! deployment-specific, so the exempt list is code defaults PLUS an
//! operator file (`~/.config/interflow/journal-noise.toml`), never
//! hardcoded alone.

#[cfg(any(unix, test))]
use crate::journal_source::ChildPeakRss;
use crate::outln;
use interflow_core::error::InterflowError;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// CLI face (clap).
#[derive(clap::Args)]
pub struct JournalArgs {
    /// Lookback window ("-30m" / "2h" / "1d"; default -30m — the steady
    /// window after an upgrade).
    #[arg(long, allow_hyphen_values = true)]
    pub since: Option<String>,
    /// Unit(s) to read (repeatable; default: every `interflow-*` unit).
    #[arg(long = "unit")]
    pub units: Vec<String>,
    /// Lookback bounding the first-seen/total stats ("-90d"; default:
    /// the WHOLE journal — exact origins, the slow full scan).
    #[arg(long, allow_hyphen_values = true)]
    pub first_seen_since: Option<String>,
    /// Streaming byte budget; past it the scan self-fails with a
    /// prescription instead of grinding on (default 2 GiB).
    #[arg(long)]
    pub max_journal_bytes: Option<u64>,
    /// Fold EVERY priority (info noise, systemd lifecycle rows) instead
    /// of the default warning-and-worse gate.
    #[arg(long)]
    pub all_levels: bool,
    /// Noise-list TOML (default: `~/.config/interflow/journal-noise.toml`
    /// when present — see the module docs for the format).
    #[arg(long)]
    pub noise: Option<PathBuf>,
    /// Print per-stage wall-time and row-form breakdown (read / parse /
    /// normalize / fold) in the footer. Off by default so the hot loop
    /// takes no per-row timestamps.
    #[arg(long)]
    pub profile: bool,
}

/// One aggregated message template. Equality is whole-row equality of the
/// stats — the memory tests fold a fixture and its plain projection and
/// require the two tables to be identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateStats {
    /// First-ever occurrence, unix microseconds.
    pub first_seen_us: u64,
    /// Last occurrence (the window test).
    pub last_seen_us: u64,
    /// Total occurrences in the WHOLE journal.
    pub total: u64,
    /// Occurrences inside the window.
    pub in_window: u64,
}

/// Normalizes one journal MESSAGE into its template.
///
/// Strips the values that differ between two instances of the same line while
/// keeping the vocabulary that identifies the sentence. A number in a log line
/// is a value, not the sentence — strike counts, tick numbers, attempts,
/// status codes all fold (`strikes=1` and `strikes=3` are ONE template; so are
/// `429` and `503`). Timestamps, addresses, opaque hex circuits and build tags
/// carry their own richer markers, and those branches run first.
///
/// One-call wrapper the semantic anchor tests assert against; the fold path
/// uses the allocation-free [`normalize_into`] with a reused scratch buffer.
#[allow(dead_code)]
pub fn normalize_template(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    normalize_into(message, &mut out);
    out
}

/// Writes the template for `message` into `out` (cleared first). The
/// allocation-free core of the fold: the scan runs on raw bytes (every
/// pattern is ASCII; multi-byte UTF-8 rides through whole), and the
/// caller reuses one scratch buffer across the whole journal — the
/// steady-state fold allocates nothing per row.
fn normalize_into(message: &str, out: &mut String) {
    out.clear();
    let b = message.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        // `host=` values fold WHOLE (`host=<host>`): a scanned SNI domain
        // (`xn--mnqs8dh4af1e.com`) is a variable, and folding it whole
        // keeps the digit-eating pass below from shredding IDN labels into
        // `<n>` residue that reads like a broken domain. Runs first of all
        // branches (a key-tagged value is one variable regardless of what
        // digit shapes it contains); an IPv4 value is left to the `<addr>`
        // branch, which reads richer (`host=<addr>[:<port>]`). The key
        // must start a token, so `localhost=` never half-matches.
        if c == b'h' && token_boundary(b, i) && matches_host_eq(b, i) {
            let at = i + 5;
            let starts_token = b
                .get(at)
                .is_some_and(|&v| !v.is_ascii_whitespace() && v != b'(' && v != b')');
            let is_ipv4 = starts_token && b[at].is_ascii_digit() && looks_like_ipv4(b, at);
            if starts_token && !is_ipv4 {
                out.push_str("host=<host>");
                i = skip_host_token(b, at);
            } else {
                // Empty value stays literal; an IPv4 value re-enters the
                // loop so the address branch gives it its richer marker.
                out.push_str("host=");
                i = at;
            }
            continue;
        }
        // Build tags: 2026-11-29_573cc57(-dirty) — the date AND the
        // commit hash are per-build values; the same sentence from two
        // builds is ONE template (a re-deploy must not mint "new"
        // templates). Runs before every digit-eating branch: the hash's
        // hex letters would otherwise survive as template residue.
        if c.is_ascii_digit() && looks_like_build_tag(b, i) {
            out.push_str("<build>");
            i = skip_build_tag(b, i);
            continue;
        }
        // ISO-8601 timestamps: 2026-11-29T15:54:09(.123)Z —
        // digits-dash-digit-digits 'T' …
        if c.is_ascii_digit() && looks_like_iso(b, i) {
            out.push_str("<ts>");
            while i < b.len()
                && (b[i].is_ascii_digit()
                    || matches!(b[i], b'-' | b':' | b'.' | b'T' | b'Z' | b'+'))
            {
                i += 1;
            }
            continue;
        }
        // IPv4 (with optional :port).
        if c.is_ascii_digit() && looks_like_ipv4(b, i) {
            out.push_str("<addr>");
            i = skip_ipv4(b, i);
            if i < b.len() && b[i] == b':' {
                out.push_str(":<port>");
                i = skip_digits(b, i + 1);
            }
            continue;
        }
        // Long hex runs: opaque circuits (32 hex) and similar tokens.
        if c.is_ascii_hexdigit() && run_len(b, i, |c| c.is_ascii_hexdigit()) >= 16 {
            out.push_str("<hex>");
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            continue;
        }
        // Digit runs: ticks, attempts, strike counts, status codes —
        // every number folds (`<n>`); the branches above keep their
        // richer markers.
        if c.is_ascii_digit() {
            out.push_str("<n>");
            i = skip_digits(b, i);
            continue;
        }
        if c < 0x80 {
            out.push(c as char);
            i += 1;
        } else {
            // A multi-byte UTF-8 sequence rides through whole (the input
            // is a valid &str, so decoding from here always succeeds).
            let ch = message[i..].chars().next().expect("valid utf8 slice");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
}

fn run_len(b: &[u8], from: usize, pred: fn(u8) -> bool) -> usize {
    let mut n = 0;
    while from + n < b.len() && pred(b[from + n]) {
        n += 1;
    }
    n
}

/// True when `b[i]` begins a token: start of line, or right after a
/// separator the journal shapes actually use (whitespace, parens, comma).
/// Guards the key-tagged folds (`host=`) against matching mid-word —
/// `localhost=` must never half-match at its embedded `host=`.
const fn token_boundary(b: &[u8], i: usize) -> bool {
    i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'(' | b')' | b',')
}

/// The literal `host=` starting at `i` (the engine logs lowercase keys).
fn matches_host_eq(b: &[u8], i: usize) -> bool {
    b.get(i..i + 5).is_some_and(|w| w == b"host=")
}

/// The `host=` token runs to whitespace / parens — the journal shapes are
/// `host=example.com (peer=…)` and `host=example.com …`.
const fn skip_host_token(b: &[u8], i: usize) -> usize {
    let mut at = i;
    while at < b.len() && !b[at].is_ascii_whitespace() && b[at] != b'(' && b[at] != b')' {
        at += 1;
    }
    at
}

fn looks_like_iso(b: &[u8], i: usize) -> bool {
    // d{4}-d{2}-d{2}T
    let need = |k: usize, pred: fn(u8) -> bool| b.get(i + k).is_some_and(|&c| pred(c));
    (0..4).all(|k| need(k, |c| c.is_ascii_digit()))
        && need(4, |c| c == b'-')
        && need(5, |c| c.is_ascii_digit())
        && need(6, |c| c.is_ascii_digit())
        && need(7, |c| c == b'-')
        && need(8, |c| c.is_ascii_digit())
        && need(9, |c| c.is_ascii_digit())
        && need(10, |c| c == b'T' || c == b' ')
}

/// `d{4}-d{2}-d{2}_[0-9a-f]{7}` — the engine's build tag shape
/// (`2026-11-29_573cc57`): date + short lowercase-hash commit. The
/// ISO-lookalike date is NOT a timestamp here (no `T`/space at index
/// 10), which is why this branch may run first.
fn looks_like_build_tag(b: &[u8], i: usize) -> bool {
    let need = |k: usize, pred: fn(u8) -> bool| b.get(i + k).is_some_and(|&c| pred(c));
    (0..4).all(|k| need(k, |c| c.is_ascii_digit()))
        && need(4, |c| c == b'-')
        && need(5, |c| c.is_ascii_digit())
        && need(6, |c| c.is_ascii_digit())
        && need(7, |c| c == b'-')
        && need(8, |c| c.is_ascii_digit())
        && need(9, |c| c.is_ascii_digit())
        && need(10, |c| c == b'_')
        && (11..18).all(|k| need(k, |c| c.is_ascii_digit() || matches!(c, b'a'..=b'f')))
}

/// Past `d{4}-d{2}-d{2}_[0-9a-f]{7}`, swallowing the optional `-dirty`
/// suffix (`2026-11-29_573cc57-dirty`).
fn skip_build_tag(b: &[u8], i: usize) -> usize {
    let mut at = i + 18;
    if b.get(at..at + 6).is_some_and(|w| w == b"-dirty") {
        at += 6;
    }
    at
}

fn looks_like_ipv4(b: &[u8], i: usize) -> bool {
    let mut at = i;
    for octet in 0..4 {
        let n = run_len(b, at, |c| c.is_ascii_digit());
        if n == 0 || n > 3 {
            return false;
        }
        at += n;
        if octet < 3 {
            if b.get(at) != Some(&b'.') {
                return false;
            }
            at += 1;
        }
    }
    // Not part of a longer hex/token run (a version like 1.24.0.1? then
    // it still normalizes — harmless for template identity).
    true
}

fn skip_ipv4(b: &[u8], i: usize) -> usize {
    let mut at = skip_digits(b, i);
    for _ in 0..3 {
        if b.get(at) == Some(&b'.') {
            at = skip_digits(b, at + 1);
        }
    }
    at
}

const fn skip_digits(b: &[u8], i: usize) -> usize {
    let mut at = i;
    while at < b.len() && b[at].is_ascii_digit() {
        at += 1;
    }
    at
}

/// Why a `journalctl -o json` row could not enter the template table.
///
/// A face that judges NEW vs STOCK must never silently drop rows into a
/// black hole: every scanned line is accounted for as either `parsed` or
/// `dropped` under exactly one `DropKind`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DropKind {
    /// Invalid JSON syntax, trailing tokens, or non-object top-level value.
    MalformedJson,
    /// `MESSAGE` is present with a JSON shape neither string nor byte array
    /// (number, bool, object, or array carrying a non-byte element).
    UnsupportedMessage,
    /// `MESSAGE` key is absent or `null`.
    MissingMessage,
    /// `MESSAGE` decoded to an empty string (literal `""`, `[]`, or ANSI
    /// control sequences with no text).
    EmptyMessage,
    /// `__REALTIME_TIMESTAMP` key is absent or `null`.
    MissingTimestamp,
    /// `__REALTIME_TIMESTAMP` is present but not a parseable unix-µs `u64`.
    InvalidTimestamp,
}

impl DropKind {
    /// Stable, operator-facing kebab-case tag printed in the footer warning.
    pub const fn label(self) -> &'static str {
        match self {
            Self::MalformedJson => "malformed-json",
            Self::UnsupportedMessage => "unsupported-message",
            Self::MissingMessage => "missing-message",
            Self::EmptyMessage => "empty-message",
            Self::MissingTimestamp => "missing-timestamp",
            Self::InvalidTimestamp => "invalid-timestamp",
        }
    }
}

/// Which JSON representation the row's `MESSAGE` took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageForm {
    Plain,
    Escaped,
    ByteArray,
}

/// Reused per-scan scratch buffers owned by the fold loop (alongside the
/// line buffer and template scratch).
///
/// The single-pass row parser upholds three runtime invariants:
///
/// - **INV1 (steady-state zero allocations)**: after the first row of each
///   shape warms `bytes` and `text` to the maximum row width, plain rows and
///   byte-array rows allocate NOTHING on the heap (and escaped rows allocate
///   nothing in this crate; only `serde_json`'s internal unescape buffer on
///   escaped strings allocates, affecting 0.15% of a production journal).
/// - **INV2 (at most one pass per line)**: every row passes through the JSON
///   tokenizer once via a custom `DeserializeSeed` visitor — never a borrowed
///   attempt that fails at `MESSAGE` (near the end of a ~1.6 KB row) followed
///   by a second full-line parse from byte 0
/// - **INV3 (unconditional, zero-allocation metadata & validation)**:
///   `__REALTIME_TIMESTAMP`, `PRIORITY`, and `MESSAGE` are always validated
///   before the level gate — so `parsed`/`dropped` counts are byte-identical
///   under `WarnAndWorse` and `All`, and timestamp/priority parse in place
///   without allocating a `String`.
#[derive(Default)]
struct RowScratch {
    /// Reused byte buffer for `journalctl -o json` byte-array `MESSAGE`s
    /// (text carrying control characters such as pre-2026-11-30 ANSI SGR).
    bytes: Vec<u8>,
    /// Reused text buffer for JSON-escaped `MESSAGE`s and ANSI-stripped byte
    /// arrays.
    text: String,
}

/// One validated row, borrowing its message text from either the raw line
/// buffer (plain strings) or `RowScratch::text` (escaped / decoded rows).
#[derive(Debug)]
struct ParsedRow<'a> {
    realtime_us: u64,
    priority: Option<u8>,
    message: &'a str,
    form: MessageForm,
}

enum TimestampSlot {
    Missing,
    Invalid,
    Valid(u64),
}

enum MessageSlot<'de> {
    Missing,
    Unsupported,
    Plain(&'de str),
    Escaped,
    Bytes,
}

struct RawRow<'de> {
    realtime_us: TimestampSlot,
    priority: Option<u8>,
    message: MessageSlot<'de>,
}

/// Known JSON object keys — every other key (the ~25 metadata fields on a
/// production journal row) maps to `Ignore` and is skipped in place via
/// `serde::de::IgnoredAny` with zero allocations.
enum RowField {
    RealtimeUs,
    Priority,
    Message,
    Ignore,
}

impl<'de> serde::Deserialize<'de> for RowField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FieldVisitor;

        impl serde::de::Visitor<'_> for FieldVisitor {
            type Value = RowField;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a journal field name")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(match value {
                    "__REALTIME_TIMESTAMP" => RowField::RealtimeUs,
                    "PRIORITY" => RowField::Priority,
                    "MESSAGE" => RowField::Message,
                    _ => RowField::Ignore,
                })
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

/// In-place `__REALTIME_TIMESTAMP` parser: parses unix microseconds straight
/// into `u64` with zero allocation; `null` maps to `Missing`, any other
/// non-string or unparseable JSON value drains cleanly into `Invalid` so
/// shape errors never masquerade as `MalformedJson`.
impl<'de> serde::Deserialize<'de> for TimestampSlot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct TimestampVisitor;

        impl<'de> serde::de::Visitor<'de> for TimestampVisitor {
            type Value = TimestampSlot;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a timestamp string")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(TimestampSlot::Missing)
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(value
                    .parse::<u64>()
                    .map_or(TimestampSlot::Invalid, TimestampSlot::Valid))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(TimestampSlot::Valid(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(u64::try_from(value).map_or(TimestampSlot::Invalid, TimestampSlot::Valid))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(TimestampSlot::Invalid)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(TimestampSlot::Invalid)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(TimestampSlot::Invalid)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(TimestampSlot::Invalid)
            }
        }

        deserializer.deserialize_any(TimestampVisitor)
    }
}

/// In-place `PRIORITY` parser: accepts journald's string (`"0"`..`"7"`),
/// numeric `u8`, or `null` (systemd unleveled lifecycle rows) with zero
/// allocation; unexpected valid JSON shapes drain cleanly to `None`.
struct PrioritySlot(Option<u8>);

impl<'de> serde::Deserialize<'de> for PrioritySlot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PriorityVisitor;

        impl<'de> serde::de::Visitor<'de> for PriorityVisitor {
            type Value = PrioritySlot;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a priority string, integer, or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(PrioritySlot(None))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PrioritySlot(value.parse::<u8>().ok()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(PrioritySlot(u8::try_from(value).ok()))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(PrioritySlot(u8::try_from(value).ok()))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PrioritySlot(None))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PrioritySlot(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(PrioritySlot(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(PrioritySlot(None))
            }
        }

        deserializer.deserialize_any(PriorityVisitor)
    }
}

/// One element of a `MESSAGE` byte array: `Some(u8)` for an integer in
/// `0..=255`, `None` for any other valid JSON value (consumed without syntax
/// error so `[ 300, 400 ]` reports `UnsupportedMessage`, while a truncated
/// `[ 300,` still reports `MalformedJson`).
struct ByteOrInvalid(Option<u8>);

impl<'de> serde::Deserialize<'de> for ByteOrInvalid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ByteVisitor;

        impl<'de> serde::de::Visitor<'de> for ByteVisitor {
            type Value = ByteOrInvalid;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte (0..=255)")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(u8::try_from(value).ok()))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(u8::try_from(value).ok()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(None))
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(None))
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(None))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ByteOrInvalid(None))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ByteOrInvalid(None))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ByteOrInvalid(None))
            }
        }

        deserializer.deserialize_any(ByteVisitor)
    }
}

/// Token-dispatched `MESSAGE` seed: borrows plain strings directly from the
/// line buffer, writes escaped strings into `scratch.text`, and streams byte
/// arrays directly into `scratch.bytes` — never `#[serde(untagged)]` (whose
/// `Content` tree materialized ~21 KB/row and 1.5 GB VmHWM on musl) and
/// never re-parsing the line a second time.
struct MessageSeed<'s> {
    scratch: &'s mut RowScratch,
}

impl<'de> serde::de::DeserializeSeed<'de> for MessageSeed<'_> {
    type Value = MessageSlot<'de>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct MessageVisitor<'s> {
            scratch: &'s mut RowScratch,
        }

        impl<'de> serde::de::Visitor<'de> for MessageVisitor<'_> {
            type Value = MessageSlot<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string, byte array, or null")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(MessageSlot::Plain(value))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                self.scratch.text.clear();
                self.scratch.text.push_str(value);
                Ok(MessageSlot::Escaped)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                self.scratch.text.clear();
                self.scratch.text.push_str(&value);
                Ok(MessageSlot::Escaped)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                self.scratch.bytes.clear();
                let mut valid = true;
                while let Some(ByteOrInvalid(elem)) = seq.next_element()? {
                    match elem {
                        Some(b) if valid => self.scratch.bytes.push(b),
                        _ => valid = false,
                    }
                }
                Ok(if valid {
                    MessageSlot::Bytes
                } else {
                    MessageSlot::Unsupported
                })
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(MessageSlot::Missing)
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(MessageSlot::Unsupported)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(MessageSlot::Unsupported)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(MessageSlot::Unsupported)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(MessageSlot::Unsupported)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(MessageSlot::Unsupported)
            }
        }

        deserializer.deserialize_any(MessageVisitor {
            scratch: self.scratch,
        })
    }
}

struct RowSeed<'s> {
    scratch: &'s mut RowScratch,
}

impl<'de> serde::de::DeserializeSeed<'de> for RowSeed<'_> {
    type Value = RawRow<'de>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RowVisitor<'s> {
            scratch: &'s mut RowScratch,
        }

        impl<'de> serde::de::Visitor<'de> for RowVisitor<'_> {
            type Value = RawRow<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a journalctl -o json object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut realtime_us = TimestampSlot::Missing;
                let mut priority = None;
                let mut message = MessageSlot::Missing;
                while let Some(field) = map.next_key::<RowField>()? {
                    match field {
                        RowField::RealtimeUs => {
                            realtime_us = map.next_value::<TimestampSlot>()?;
                        }
                        RowField::Priority => {
                            priority = map.next_value::<PrioritySlot>()?.0;
                        }
                        RowField::Message => {
                            message = map.next_value_seed(MessageSeed {
                                scratch: self.scratch,
                            })?;
                        }
                        RowField::Ignore => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(RawRow {
                    realtime_us,
                    priority,
                    message,
                })
            }
        }

        deserializer.deserialize_map(RowVisitor {
            scratch: self.scratch,
        })
    }
}

/// Parses one `-o json` row in a SINGLE pass into `scratch` (INV1/INV2/INV3).
/// Every failure is classified into a [`DropKind`] rather than silently
/// swallowed as `None`.
fn parse_row_into<'a>(
    line: &'a str,
    scratch: &'a mut RowScratch,
) -> Result<ParsedRow<'a>, DropKind> {
    let mut de = serde_json::Deserializer::from_str(line);
    let raw = match serde::de::DeserializeSeed::deserialize(RowSeed { scratch }, &mut de) {
        Ok(raw) if de.end().is_ok() => raw,
        _ => return Err(DropKind::MalformedJson),
    };

    let (message, form) = match raw.message {
        MessageSlot::Unsupported => return Err(DropKind::UnsupportedMessage),
        MessageSlot::Missing => return Err(DropKind::MissingMessage),
        MessageSlot::Plain(text) => {
            if text.is_empty() {
                return Err(DropKind::EmptyMessage);
            }
            (text, MessageForm::Plain)
        }
        MessageSlot::Escaped => {
            if scratch.text.is_empty() {
                return Err(DropKind::EmptyMessage);
            }
            (scratch.text.as_str(), MessageForm::Escaped)
        }
        MessageSlot::Bytes => {
            decode_message_into(&scratch.bytes, &mut scratch.text);
            if scratch.text.is_empty() {
                return Err(DropKind::EmptyMessage);
            }
            (scratch.text.as_str(), MessageForm::ByteArray)
        }
    };

    let realtime_us = match raw.realtime_us {
        TimestampSlot::Valid(us) => us,
        TimestampSlot::Missing => return Err(DropKind::MissingTimestamp),
        TimestampSlot::Invalid => return Err(DropKind::InvalidTimestamp),
    };

    Ok(ParsedRow {
        realtime_us,
        priority: raw.priority,
        message,
        form,
    })
}

/// Decodes a byte-array MESSAGE into `out` (cleared first), stripping its
/// ANSI escape sequences. Valid UTF-8 (virtually every row) takes a
/// zero-allocation slice-copy path; invalid UTF-8 falls back to lossy
/// decoding so garbled bytes still fold instead of dropping the row.
fn decode_message_into(bytes: &[u8], out: &mut String) {
    if let Ok(text) = std::str::from_utf8(bytes) {
        strip_ansi_into(text, out);
    } else {
        let lossy = String::from_utf8_lossy(bytes);
        strip_ansi_into(&lossy, out);
    }
}

/// Strips ANSI escape sequences (CSI, OSC with BEL or ST, two-char escapes,
/// lone trailing ESC) from valid UTF-8 `text` into `out` via contiguous
/// slice copies (`push_str`). All ANSI delimiters (`0x1b`, `[`, `]`,
/// `0x40..=0x7e`, `0x07`, `\`) are ASCII (< 0x80), so every slice offset
/// lands on a UTF-8 character boundary.
fn strip_ansi_into(text: &str, out: &mut String) {
    out.clear();
    let b = text.as_bytes();
    if !b.contains(&0x1b) {
        out.push_str(text);
        return;
    }
    let mut i = 0;
    let mut start = 0;
    while i < b.len() {
        if b[i] != 0x1b {
            i += 1;
            continue;
        }
        if i > start {
            out.push_str(&text[start..i]);
        }
        i += 1; // consume ESC
        match b.get(i) {
            // CSI (ESC [ … final byte): the SGR colors; a byte in
            // 0x40..=0x7e ends the sequence.
            Some(b'[') => {
                i += 1;
                while i < b.len() {
                    let next = b[i];
                    i += 1;
                    if (0x40..=0x7e).contains(&next) {
                        break;
                    }
                }
            }
            // OSC (ESC ] …): a string ended by BEL (0x07) or ST (ESC \).
            Some(b']') => {
                i += 1;
                while i < b.len() {
                    match b[i] {
                        0x07 => {
                            i += 1;
                            break;
                        }
                        0x1b => {
                            i += 1;
                            if b.get(i) == Some(&b'\\') {
                                i += 1;
                                break;
                            }
                        }
                        _ => i += 1,
                    }
                }
            }
            // Two-character escape (ESC 7, ESC M, …): consume the second
            // scalar whole so multi-byte UTF-8 after ESC stays aligned.
            Some(_) => {
                if let Some(ch) = text[i..].chars().next() {
                    i += ch.len_utf8();
                }
            }
            None => {}
        }
        start = i;
    }
    if start < b.len() {
        out.push_str(&text[start..]);
    }
}

/// One-call convenience wrapper over [`decode_message_into`] (the semantic
/// anchor tests assert against; the fold path reuses `RowScratch::text`).
#[cfg(test)]
fn decode_message(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    decode_message_into(bytes, &mut out);
    out
}

/// journald's numeric priority for "warning" — the default face's
/// cutoff: warning and everything more severe folds, info and debug do
/// not.
const WARN_PRIORITY: u8 = 4;

/// Which rows the fold admits.
///
/// The WARN/ERROR scope of the face is journald's own `PRIORITY` vocabulary
/// (the engine writes real levels via the syslog `<N>` prefix on
/// journal-connected stdout; see `interflow_core::telemetry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LevelGate {
    /// `PRIORITY ≤ 4` only; unleveled rows drop with the info noise.
    WarnAndWorse,
    /// Every row regardless of level or absence of one.
    All,
}

/// Per-stage wall-time and row-form breakdown collected when `--profile`
/// is enabled (zero overhead when off: compiled out via `const PROFILE`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FoldProfile {
    /// Cumulative time blocked in `BufRead::read_line` (waiting on `journalctl`).
    pub read: Duration,
    /// Cumulative time in single-pass JSON parsing + byte-array ANSI decoding.
    pub parse: Duration,
    /// Cumulative time in `normalize_into`.
    pub normalize: Duration,
    /// Cumulative time in template-table lookup/insert.
    pub fold: Duration,
    /// Parsed rows whose `MESSAGE` was a borrowed plain JSON string.
    pub plain_rows: u64,
    /// Parsed rows whose `MESSAGE` required JSON unescaping.
    pub escaped_rows: u64,
    /// Parsed rows whose `MESSAGE` was a `journalctl` byte array.
    pub byte_array_rows: u64,
}

/// What one streaming scan produced — the template table plus the
/// scan's own accounting (for the footer lines).
///
/// Accounting invariants (held across every level gate):
/// - `lines == parsed + dropped`
/// - `dropped == dropped_kinds.values().sum::<u64>()`
/// - `folded_rows <= parsed` (and `folded_rows == parsed` under `LevelGate::All`)
#[derive(Debug)]
pub struct TemplateFold {
    pub templates: BTreeMap<String, TemplateStats>,
    /// `-o json` rows consumed from the stream.
    pub lines: u64,
    /// Journal bytes streamed.
    pub bytes: u64,
    /// Valid rows (parsed JSON + non-empty `MESSAGE` + valid timestamp),
    /// counted before the level gate.
    pub parsed: u64,
    /// Rows that could not enter the fold (malformed JSON, unknown MESSAGE
    /// shape, missing/empty MESSAGE, missing/invalid timestamp).
    pub dropped: u64,
    /// Breakdown of `dropped` by failure reason.
    pub dropped_kinds: BTreeMap<DropKind, u64>,
    /// Rows admitted past the level gate and folded — the footer's
    /// empty-gate diagnostic reads the gap against `parsed`.
    pub folded_rows: u64,
    /// Present only when collected via [`fold_templates_profiled`].
    pub profile: Option<FoldProfile>,
}

/// The single-pass aggregation, streamed.
///
/// `reader` yields `journalctl -o json` rows one line at a time and each folds
/// straight into the template table — nothing beyond one line buffer, one
/// reused row-decode scratch, one template scratch, and the table is ever
/// held. `window_start_us` classifies lines, `gate` decides which levels fold
/// at all.
pub fn fold_templates(
    reader: impl std::io::BufRead,
    window_start_us: u64,
    gate: LevelGate,
) -> std::io::Result<TemplateFold> {
    fold_templates_inner::<false>(reader, window_start_us, gate)
}

/// Same single-pass streaming fold as [`fold_templates`], with per-stage
/// wall-time and row-form profiling populated in `TemplateFold::profile`.
pub fn fold_templates_profiled(
    reader: impl std::io::BufRead,
    window_start_us: u64,
    gate: LevelGate,
) -> std::io::Result<TemplateFold> {
    fold_templates_inner::<true>(reader, window_start_us, gate)
}

fn fold_templates_inner<const PROFILE: bool>(
    mut reader: impl std::io::BufRead,
    window_start_us: u64,
    gate: LevelGate,
) -> std::io::Result<TemplateFold> {
    let mut fold = TemplateFold {
        templates: BTreeMap::new(),
        lines: 0,
        bytes: 0,
        parsed: 0,
        dropped: 0,
        dropped_kinds: BTreeMap::new(),
        folded_rows: 0,
        profile: None,
    };
    let mut profile = FoldProfile::default();
    let mut buf = String::new();
    // Reused row-decode buffers (byte array + unescaped/ANSI-stripped text)
    // and template scratch: once warmed, plain rows and byte-array rows whose
    // template is already in the table allocate NOTHING (INV1). A `String`
    // key is minted only when a template is genuinely new.
    let mut row_scratch = RowScratch::default();
    let mut template_scratch = String::new();
    loop {
        buf.clear();
        let read_start = PROFILE.then(std::time::Instant::now);
        let n = reader.read_line(&mut buf)?;
        if let Some(t) = read_start {
            profile.read += t.elapsed();
        }
        if n == 0 {
            if PROFILE {
                fold.profile = Some(profile);
            }
            return Ok(fold);
        }
        fold.lines += 1;
        fold.bytes += n as u64;

        let parse_start = PROFILE.then(std::time::Instant::now);
        let parsed = parse_row_into(buf.trim_end(), &mut row_scratch);
        if let Some(t) = parse_start {
            profile.parse += t.elapsed();
        }
        let row = match parsed {
            Ok(row) => row,
            Err(kind) => {
                fold.dropped += 1;
                *fold.dropped_kinds.entry(kind).or_insert(0) += 1;
                continue;
            }
        };
        fold.parsed += 1;
        if PROFILE {
            match row.form {
                MessageForm::Plain => profile.plain_rows += 1,
                MessageForm::Escaped => profile.escaped_rows += 1,
                MessageForm::ByteArray => profile.byte_array_rows += 1,
            }
        }
        // The gate scopes only the FOLD: `lines`/`bytes`/`parsed`/`dropped`
        // stay identical across both gates so the footer's accounting never
        // shifts when `--all-levels` toggles.
        if gate == LevelGate::WarnAndWorse && row.priority.is_none_or(|p| p > WARN_PRIORITY) {
            continue;
        }
        fold.folded_rows += 1;

        let norm_start = PROFILE.then(std::time::Instant::now);
        normalize_into(row.message, &mut template_scratch);
        if let Some(t) = norm_start {
            profile.normalize += t.elapsed();
        }

        let fold_start = PROFILE.then(std::time::Instant::now);
        if let Some(entry) = fold.templates.get_mut(template_scratch.as_str()) {
            entry.first_seen_us = entry.first_seen_us.min(row.realtime_us);
            entry.last_seen_us = entry.last_seen_us.max(row.realtime_us);
            entry.total += 1;
            if row.realtime_us >= window_start_us {
                entry.in_window += 1;
            }
        } else {
            let entry = TemplateStats {
                first_seen_us: row.realtime_us,
                last_seen_us: row.realtime_us,
                total: 1,
                in_window: u64::from(row.realtime_us >= window_start_us),
            };
            fold.templates.insert(template_scratch.clone(), entry);
        }
        if let Some(t) = fold_start {
            profile.fold += t.elapsed();
        }
    }
}

/// A noise-list entry (code default or operator file).
#[derive(Debug, Clone)]
pub struct NoiseRule {
    pub label: String,
    pub pattern: regex::Regex,
}

/// The built-in defaults — deliberately a minimal list of universal noise.
///
/// The edge 429 family is NOT here on purpose: adding it would declare the
/// open case uninteresting
/// ((internal design notes)
/// fixes it; until the fix ships, the lines stay visible).
pub fn builtin_noise() -> Vec<NoiseRule> {
    [
        ("scanner-tls", "TLS handshake failed"),
        ("superseded-reregistration", "superseded by re-registration"),
    ]
    .into_iter()
    .map(|(label, pattern)| NoiseRule {
        label: label.to_owned(),
        pattern: regex::Regex::new(pattern).expect("builtin noise patterns compile"),
    })
    .collect()
}

/// The noise-file shape: defaults stay unless `ignore_defaults = true`;
/// `[[noise]]` entries add on top.
#[derive(Debug, Default, serde::Deserialize)]
struct NoiseFile {
    #[serde(default)]
    ignore_defaults: bool,
    #[serde(default)]
    noise: Vec<NoiseEntry>,
}

#[derive(Debug, serde::Deserialize)]
struct NoiseEntry {
    label: String,
    pattern: String,
}

/// Resolves the effective noise list: builtins (unless ignored) + the
/// operator file (`explicit`, or the conventional
/// `~/.config/interflow/journal-noise.toml` when it exists).
pub fn resolve_noise(
    explicit: Option<&std::path::Path>,
) -> interflow_core::error::Result<Vec<NoiseRule>> {
    let Some(path) = explicit.map(PathBuf::from).or_else(default_noise_path) else {
        return Ok(builtin_noise());
    };
    let text = std::fs::read_to_string(&path).map_err(|e| {
        InterflowError::config(format!(
            "cannot read the noise list {}: {e} — fix the file or pass --noise explicitly",
            path.display()
        ))
    })?;
    let file: NoiseFile = toml::from_str(&text).map_err(|e| {
        InterflowError::config(format!(
            "noise list {} does not parse: {e} — expected `ignore_defaults = \
             true|false` and `[[noise]]` blocks with `label` and `pattern`",
            path.display()
        ))
    })?;
    let mut rules = if file.ignore_defaults {
        Vec::new()
    } else {
        builtin_noise()
    };
    for entry in file.noise {
        let pattern = regex::Regex::new(&entry.pattern).map_err(|e| {
            InterflowError::config(format!(
                "noise entry {:?} in {} has an invalid pattern: {e}",
                entry.label,
                path.display()
            ))
        })?;
        rules.push(NoiseRule {
            label: entry.label,
            pattern,
        });
    }
    Ok(rules)
}

fn default_noise_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let path = PathBuf::from(home).join(".config/interflow/journal-noise.toml");
    path.is_file().then_some(path)
}

/// Parses a lookback span: `-30m` / `30m` / `2h` / `1d` (the window
/// and `--first-seen-since` share the grammar).
pub fn parse_window(text: &str) -> interflow_core::error::Result<Duration> {
    let trimmed = text.trim().trim_start_matches('-');
    let (num, unit) = trimmed.split_at(
        trimmed
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(trimmed.len()),
    );
    let value: u64 = num.parse().map_err(|_| {
        InterflowError::config(format!(
            "cannot read the span {text:?} — expected forms like -30m / 2h / 1d"
        ))
    })?;
    let secs = match unit.trim() {
        "m" | "min" => value * 60,
        "h" => value * 3600,
        "d" => value * 86_400,
        "" => value,
        other => {
            return Err(InterflowError::config(format!(
                "unknown span unit {other:?} in {text:?} — m / h / d"
            )));
        }
    };
    Ok(Duration::from_secs(secs))
}

/// The floor the journalctl read may start from: the window needs
/// everything at or after `window_start_us`, the first-seen lookback
/// may cut deeper — whichever is OLDER wins (older = smaller µs), and
/// NO lookback means 0, the journal's beginning: the default face must
/// be able to see STOCK, so the default read is the WHOLE history and
/// `--first-seen-since` is the operator's explicit narrowing. A lookback
/// newer than the window still never starves the window.
fn read_floor_us(window_start_us: u64, first_seen_floor_us: Option<u64>) -> u64 {
    first_seen_floor_us.unwrap_or(0).min(window_start_us)
}

/// The command body — pure classification + rendering around one
/// STREAMED `journalctl -o json` pass (crate::journal_source). Async
/// for the `DoctorCommand::run` contract the dispatcher awaits
/// uniformly.
#[allow(clippy::unused_async)]
pub async fn run(args: &JournalArgs) -> interflow_core::error::Result<()> {
    let window = match &args.since {
        Some(text) => parse_window(text)?,
        None => Duration::from_mins(30),
    };
    let first_seen_lookback = match &args.first_seen_since {
        Some(text) => Some(parse_window(text)?),
        None => None,
    };
    let units = if args.units.is_empty() {
        vec!["interflow-*".to_owned()]
    } else {
        args.units.clone()
    };
    let rules = resolve_noise(args.noise.as_deref())?;
    let now_us = unix_micros_now();
    let window_us = u64::try_from(window.as_micros()).unwrap_or(u64::MAX);
    let window_start_us = now_us.saturating_sub(window_us);
    let first_seen_floor_us = first_seen_lookback.map(|span| {
        let us = u64::try_from(span.as_micros()).unwrap_or(u64::MAX);
        now_us.saturating_sub(us)
    });
    let floor_us = read_floor_us(window_start_us, first_seen_floor_us);
    let gate = if args.all_levels {
        LevelGate::All
    } else {
        LevelGate::WarnAndWorse
    };

    // The header prints BEFORE the scan: a full-history pass is tens of
    // seconds of silent streaming, and the lookback footnote frames the
    // numbers before they appear.
    outln!(
        "Interflow doctor journal — window {}m, unit(s) {}",
        window.as_secs() / 60,
        units.join(", ")
    );
    match first_seen_floor_us {
        None => outln!(
            "first/total are over the WHOLE journal — exact origins \
             (narrow with --first-seen-since)"
        ),
        Some(floor) => outln!(
            "first/total are within the --first-seen-since lookback (since {}) — \
             earlier occurrences may exist",
            iso_of(floor)
        ),
    }
    if args.all_levels {
        outln!("levels: ALL (--all-levels) — info and unleveled systemd rows fold too");
    }
    outln!();

    let started = std::time::Instant::now();
    #[cfg(unix)]
    let self_cpu_before =
        crate::journal_source::cpu_time(crate::journal_source::RssScope::ThisProcess);
    let mut stream = crate::journal_source::JournalStream::spawn(
        &units,
        crate::journal_source::JournalFormat::Json,
        (floor_us > 0).then_some(floor_us / 1_000_000),
    )
    .map_err(|e| {
        InterflowError::config(format!(
            "cannot run journalctl: {e} — `doctor journal` runs ON the host, \
             where the unit journal lives"
        ))
    })?;
    let max_bytes = args
        .max_journal_bytes
        .unwrap_or(crate::journal_source::DEFAULT_MAX_JOURNAL_BYTES);
    let guarded = crate::journal_source::GuardedReader::new(stream.stdout(), max_bytes);
    let fold = if args.profile {
        fold_templates_profiled(guarded, window_start_us, gate)
    } else {
        fold_templates(guarded, window_start_us, gate)
    }
    .map_err(|e| {
        InterflowError::config(format!(
            "{e} — the scan streams and never buffers the journal; this stops \
             before the host's OOM killer has an opinion"
        ))
    })?;
    stream.finish().map_err(|refusal| {
        InterflowError::config(format!(
            "{refusal} — the reading user needs journal access (membership in \
             systemd-journal, or sudo)"
        ))
    })?;
    #[cfg(unix)]
    let self_cpu = crate::journal_source::cpu_time(crate::journal_source::RssScope::ThisProcess)
        .zip(self_cpu_before)
        .map(|(after, before)| after.saturating_sub(before));

    // Templates present in the window, in first-seen order.
    let mut present: Vec<(&String, &TemplateStats)> = fold
        .templates
        .iter()
        .filter(|(_, s)| s.last_seen_us >= window_start_us)
        .collect();
    present.sort_by_key(|(_, s)| s.first_seen_us);

    let mut news = 0;
    let mut stocks = 0;
    let mut exempt = 0;
    for (template, s) in &present {
        if let Some(rule) = rules.iter().find(|r| r.pattern.is_match(template)) {
            exempt += 1;
            outln!(
                "  · exempt [{}]: {template}  (first {}, ×{} total)",
                rule.label,
                iso_of(s.first_seen_us),
                s.total
            );
        } else if s.first_seen_us >= window_start_us {
            news += 1;
            outln!(
                "  ⚠ NEW: {template}  (first {}, ×{} in window)",
                iso_of(s.first_seen_us),
                s.in_window
            );
            if let Some(fix) = prescription(template) {
                outln!("      → {fix}");
            }
        } else {
            stocks += 1;
            outln!(
                "  · stock: {template}  (first {}, ×{} total, ×{} in window)",
                iso_of(s.first_seen_us),
                s.total,
                s.in_window
            );
        }
    }
    outln!();
    if present.is_empty() {
        outln!("All quiet — no template occurred inside the window.");
    } else {
        outln!("{news} new, {stocks} stock, {exempt} exempt template(s).");
    }
    outln!(
        "scanned {} journal lines (parsed {}, dropped {} · {}) in {:.1}s",
        fold.lines,
        fold.parsed,
        fold.dropped,
        mb_of(fold.bytes),
        started.elapsed().as_secs_f64()
    );
    // The footprint, by scope. A `/usr/bin/time -v` of this command prints
    // the larger of the two figures without saying which; over a big
    // journal that is always journalctl's page cache, two orders of
    // magnitude above the CLI's own peak.
    #[cfg(unix)]
    if let Some(note) = peak_rss_note(
        crate::journal_source::peak_rss_kib(crate::journal_source::RssScope::ThisProcess),
        stream.child_peak_rss(),
    ) {
        outln!("{note}");
    }
    // The CPU time, by scope: distinguishes a slow journalctl from a slow
    // CLI fold without needing a separate `journalctl > /dev/null` baseline
    #[cfg(unix)]
    if let Some(note) = cpu_time_note(self_cpu, stream.child_cpu_time()) {
        outln!("{note}");
    }
    if let Some(ref profile) = fold.profile {
        outln!("{}", profile_note(profile, fold.dropped));
    }
    if let Some((warn_line, hint_line)) = dropped_rows_note(&fold.dropped_kinds, &units) {
        outln!("{warn_line}");
        outln!("{hint_line}");
    }
    // An empty level gate over a non-empty parsed scan is a READING, not a
    // quiet journal: history written by pre-leveled engines carries
    // PRIORITY=6 throughout, and the face must say so instead of looking
    // silently pristine. Gated on `fold.parsed > 0` so an all-dropped
    // stream does not masquerade as "all info".
    if gate == LevelGate::WarnAndWorse && fold.folded_rows == 0 && fold.parsed > 0 {
        outln!(
            "none of the scanned rows were warning-or-worse (PRIORITY ≤ 4) — \
             history from engines predating leveled journal output reads as info; \
             --all-levels opens the gate"
        );
    }
    Ok(())
}

/// Whole-MiB-plus-a-tenth display for the scan footer — display
/// rounding, not arithmetic of record.
fn mb_of(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MB")
}

/// The footer's scope line: the scan's peak RSS per process, so a reader
/// never bills journalctl to the command. `/usr/bin/time -v` of this
/// command prints the LARGER of the two figures without saying which —
/// its `wait4` rusage is `RUSAGE_BOTH` — and over a big journal that is
/// always the child (file-backed pages of the journal it maps). `None`
/// when a reading is missing (a host without rusage): no line beats a
/// half-true one.
#[cfg(any(unix, test))]
fn peak_rss_note(
    this_process_kib: Option<u64>,
    journalctl: Option<ChildPeakRss>,
) -> Option<String> {
    let this_process_kib = this_process_kib?;
    let journalctl = match journalctl? {
        ChildPeakRss::Exact(kib) => mb_of(kib * 1024),
        ChildPeakRss::AtMost(kib) => format!("at most {}", mb_of(kib * 1024)),
    };
    Some(format!(
        "peak RSS — this process {} · journalctl {} · a /usr/bin/time -v of this command \
         reports the larger of the two",
        mb_of(this_process_kib * 1024),
        journalctl
    ))
}

/// The footer's CPU-time scope line: exact kernel-accounted CPU seconds for
/// this process against the reaped `journalctl` child. `None` when either
/// reading is absent — no line beats a half-true one.
#[cfg(any(unix, test))]
fn cpu_time_note(this_process: Option<Duration>, journalctl: Option<Duration>) -> Option<String> {
    let this_process = this_process?;
    let journalctl = journalctl?;
    Some(format!(
        "CPU time — this process {:.1}s · journalctl {:.1}s",
        this_process.as_secs_f64(),
        journalctl.as_secs_f64()
    ))
}

/// The footer's `--profile` stage-breakdown line: cumulative wall time in
/// each of the four loop stages plus parsed/dropped row-form counts.
fn profile_note(profile: &FoldProfile, dropped: u64) -> String {
    format!(
        "profile — read {:.1}s · parse {:.1}s · normalize {:.1}s · fold {:.1}s \
         · forms: plain {} · escaped {} · byte-array {} · dropped {}",
        profile.read.as_secs_f64(),
        profile.parse.as_secs_f64(),
        profile.normalize.as_secs_f64(),
        profile.fold.as_secs_f64(),
        profile.plain_rows,
        profile.escaped_rows,
        profile.byte_array_rows,
        dropped
    )
}

/// The footer's dropped-rows warning + inspection prescription when any
/// scanned row failed to fold (`None` when `dropped_kinds` is empty or all
/// counts are zero).
fn dropped_rows_note(
    dropped_kinds: &BTreeMap<DropKind, u64>,
    units: &[String],
) -> Option<(String, String)> {
    let total: u64 = dropped_kinds.values().sum();
    if total == 0 {
        return None;
    }
    let breakdown = dropped_kinds
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(kind, count)| format!("{} ×{count}", kind.label()))
        .collect::<Vec<_>>()
        .join(", ");
    let unit_flags = units
        .iter()
        .map(|u| format!("-u {}", shell_quote_unit(u)))
        .collect::<Vec<_>>()
        .join(" ");
    let warn =
        format!("⚠ {total} row(s) were not folded ({breakdown}) — they are invisible to NEW/STOCK");
    let hint = format!("    → see the raw rows: journalctl --no-pager -o json {unit_flags} | head");
    Some((warn, hint))
}

/// Quotes a `--unit` argument for copy-paste shell prescriptions only when
/// it carries glob or whitespace characters (`interflow-*` → `'interflow-*'`).
fn shell_quote_unit(unit: &str) -> String {
    if unit
        .bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b' ' | b'\t' | b'\''))
    {
        format!("'{}'", unit.replace('\'', "'\\''"))
    } else {
        unit.to_owned()
    }
}

/// The prescription for a NEW template — the judgment is the prescription
/// (a bare line says nothing about what to do).
fn prescription(template: &str) -> Option<&'static str> {
    if template.contains("[audit]") || template.contains("audit disabled") {
        return Some(
            "the audit sink died at startup — check the install tree's ownership: \
             sudo ls -la <pack dir>; the [audit] line names the cause",
        );
    }
    // Normalization folds every digit run (`429` becomes `<n>`), so the
    // rate-limit hook is the phrase the 429 family carries verbatim.
    if template.contains("Too Many Requests") {
        return Some(
            "control-plane rate limiting — see \
             (internal design notes)",
        );
    }
    if template.contains("ERROR") {
        return Some("a new ERROR class in the window — read one full instance before acting");
    }
    None
}

fn unix_micros_now() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_micros()),
    )
    .unwrap_or(0)
}

fn iso_of(us: u64) -> String {
    let secs = i64::try_from(us / 1_000_000).unwrap_or(0);
    let dt = time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or_else(|_| {
        time::OffsetDateTime::from_unix_timestamp(0).expect("the epoch parses")
    });
    dt.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| secs.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// The in-memory entry point as a test adapter: fold a fixture of
    /// `-o json` rows through a Cursor at the DEFAULT level gate.
    fn aggregate(lines: &[String], window_start_us: u64) -> BTreeMap<String, TemplateStats> {
        aggregate_at_gate(lines, window_start_us, LevelGate::WarnAndWorse)
    }

    fn aggregate_at_gate(
        lines: &[String],
        window_start_us: u64,
        gate: LevelGate,
    ) -> BTreeMap<String, TemplateStats> {
        fold_templates(
            std::io::Cursor::new(lines.join("\n").into_bytes()),
            window_start_us,
            gate,
        )
        .expect("the fixture folds")
        .templates
    }

    /// A warning-level row — the shape post-fix engine lines take in
    /// the journal (real PRIORITY via the syslog `<N>` prefix).
    fn line(us: u64, message: &str) -> String {
        line_row(us, message, Some("4"))
    }

    fn line_row(us: u64, message: &str, priority: Option<&str>) -> String {
        serde_json::json!({
            "__REALTIME_TIMESTAMP": us.to_string(),
            "PRIORITY": priority,
            "MESSAGE": message,
            "_SYSTEMD_UNIT": "interflow-hub-x.service",
        })
        .to_string()
    }

    /// The judgment this whole face exists for: same template, two
    /// instances with different values — and the NEW/STOCK line is
    /// decided by first-seen, not by presence.
    #[test]
    fn first_seen_decides_new_vs_stock() {
        let old = 1_700_000_000_000_000u64; // µs
        let now = old + 3_600_000_000_000; // +1h
        let stats = aggregate(
            &[
                line(
                    old,
                    "node-status report rejected: 429 Too Many Requests from 10.0.0.7:51234",
                ),
                line(
                    old + 1000,
                    "node-status report rejected: 429 Too Many Requests from 10.0.0.9:51244",
                ),
                line(
                    now,
                    "node-status report rejected: 429 Too Many Requests from 10.1.2.3:4",
                ),
            ],
            now - 30 * 60_000_000,
        );
        let (template, s) = stats.iter().next().expect("one template");
        assert_eq!(
            template,
            "node-status report rejected: <n> Too Many Requests from <addr>:<port>"
        );
        assert_eq!(s.total, 3);
        assert_eq!(s.in_window, 1);
        assert!(s.first_seen_us < now - 30 * 60_000_000, "stock");

        // The same line first seen INSIDE the window is NEW.
        let stats = aggregate(
            &[line(now, "ERROR [audit] audit disabled for this process")],
            now - 30 * 60_000_000,
        );
        let (_, s) = stats.iter().next().expect("one template");
        assert!(s.first_seen_us >= now - 30 * 60_000_000, "new");
    }

    /// Normalization keeps the SENTENCE and folds every value: numbers
    /// of any length (ticks, strikes, attempts, status codes),
    /// timestamps, addresses, hex circuits — and build tags whole.
    #[test]
    fn normalization_folds_numbers_addresses_and_builds() {
        assert_eq!(
            normalize_template(
                "demanding liveness unanswered strikes=1 silent_ms=13137 budget_ms=210000 node=3eeefc1cabababababababababababab"
            ),
            "demanding liveness unanswered strikes=<n> silent_ms=<n> budget_ms=<n> node=<hex>"
        );
        assert_eq!(
            normalize_template(
                "QUIC agent connection lost (circuit=3eeefc1c9911223344556677889900aabb): closed at 2026-11-29T15:54:09.123Z by 192.0.2.44"
            ),
            "QUIC agent connection lost (circuit=<hex>): closed at <ts> by <addr>"
        );
        // Short digit runs are values, not signatures — the bug-doc
        // cases that minted a template per strike count / tick.
        assert_eq!(
            normalize_template("strikes=1"),
            normalize_template("strikes=3")
        );
        assert_eq!(
            normalize_template("(tick #320)"),
            normalize_template("(tick #360)")
        );
        assert_eq!(
            normalize_template("attempt 1"),
            normalize_template("attempt 14")
        );
        assert_eq!(
            normalize_template("429 Too Many Requests"),
            "<n> Too Many Requests"
        );
        assert_eq!(
            normalize_template("hub audit writing gen 7"),
            "hub audit writing gen <n>"
        );
        // Build tags fold WHOLE — the same sentence from two builds is
        // ONE template (the false-NEW of the 2026-11-29 default run).
        assert_eq!(
            normalize_template("peer watcher armed build=2026-11-29_573cc57"),
            "peer watcher armed build=<build>"
        );
        assert_eq!(
            normalize_template("build=2026-11-29_573cc57"),
            normalize_template("build=2026-11-28_deadbea")
        );
        assert_eq!(
            normalize_template("build=2026-11-29_573cc57-dirty"),
            "build=<build>"
        );
    }

    /// `host=` values fold whole: scanner SNI domains (IDN labels with
    /// digits) become ONE template instead of digit-shredded residue, a
    /// bare IP keeps the richer `<addr>` shape, and the key never
    /// half-matches inside a longer token.
    #[test]
    fn host_values_fold_whole_and_ips_keep_their_marker() {
        // The three scanner shapes from the backlog doc: two IDN SNI
        // probes (with and without the www. prefix) and one plain domain
        // — all ONE template now.
        let www = normalize_template(
            "no route matched host=www.xn--mnqs8dh4af1e.com (peer=10.2.3.4:55123, effective=10.0.0.1) node=10.0.0.5:443",
        );
        let bare = normalize_template(
            "no route matched host=xn--mnqs8dh4af1e.com (peer=10.2.3.4:55123, effective=10.0.0.1) node=10.0.0.5:443",
        );
        let plain = normalize_template(
            "no route matched host=syhangcheyu.top (peer=10.2.3.4:55123, effective=10.0.0.1) node=10.0.0.5:443",
        );
        let expected = "no route matched host=<host> (peer=<addr>:<port>, effective=<addr>) node=<addr>:<port>";
        assert_eq!(www, expected);
        assert_eq!(bare, expected);
        assert_eq!(plain, expected);

        // A bare IP keeps the existing branch: `host=<addr>[:<port>]`.
        assert_eq!(
            normalize_template("no route matched host=10.0.0.7 (peer=10.2.3.4:55123)"),
            "no route matched host=<addr> (peer=<addr>:<port>)"
        );
        assert_eq!(
            normalize_template("sni mismatch host=192.0.2.44:8443 denied"),
            "sni mismatch host=<addr>:<port> denied"
        );

        // The key must start a token: `localhost=` never half-matches.
        assert_eq!(
            normalize_template("localhost=on probe host=www.example.com"),
            "localhost=on probe host=<host>"
        );
        // Empty value stays literal.
        assert_eq!(normalize_template("connected host="), "connected host=");
    }

    /// The level gate is journald's own PRIORITY vocabulary: warning
    /// and worse fold, info/debug and unleveled rows drop,
    /// `--all-levels` opens the gate. Counted lines keep flowing either
    /// way — the footer reports the scan's true shape.
    #[test]
    fn priority_gate_folds_warn_and_worse_only() {
        let now = 1_800_000_000_000_000u64;
        let rows = [
            line_row(now, "err native row", Some("3")),
            line_row(now, "warn native row", Some("4")),
            line_row(now, "notice row", Some("5")),
            line_row(now, "info row", Some("6")),
            line_row(now, "debug row", Some("7")),
            line_row(now, "systemd lifecycle row", None),
        ];
        let gated = aggregate(&rows, now - 1);
        assert_eq!(gated.len(), 2, "only err+warn fold: {gated:?}");
        assert!(gated.contains_key("err native row"));
        assert!(gated.contains_key("warn native row"));

        let all = aggregate_at_gate(&rows, now - 1, LevelGate::All);
        assert_eq!(all.len(), 6, "the open gate folds every row: {all:?}");

        // The counters behind the footer's empty-gate diagnostic.
        let fold = fold_templates(
            std::io::Cursor::new(rows.join("\n").into_bytes()),
            now - 1,
            LevelGate::WarnAndWorse,
        )
        .expect("the fixture folds");
        assert_eq!(fold.lines, 6, "every row stays counted");
        assert_eq!(fold.folded_rows, 2, "the gate scoped the fold");
    }

    /// The noise list: builtins apply by name, a file ADDS to them (or
    /// replaces them with `ignore_defaults`), and the file's parse
    /// failures are prescriptions, not panics.
    #[test]
    fn noise_resolution_layers_defaults_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("noise.toml");
        std::fs::write(
            &file,
            "ignore_defaults = true\n[[noise]]\nlabel = \"mynoise\"\npattern = \"my known spam\"\n",
        )
        .unwrap();
        let rules = resolve_noise(Some(&file)).unwrap();
        assert_eq!(rules.len(), 1, "defaults replaced");
        assert!(rules[0].pattern.is_match("some my known spam line"));

        std::fs::write(&file, "[[noise]]\nlabel = \"x\"\npattern = \"(unclosed\"\n").unwrap();
        assert!(
            resolve_noise(Some(&file)).is_err(),
            "an invalid pattern is a config error"
        );

        let rules = resolve_noise(None).unwrap();
        assert!(
            rules.iter().any(|r| r.label == "scanner-tls"),
            "defaults stand without a file"
        );
    }

    /// The window parser accepts both spellings and refuses garbage.
    #[test]
    fn window_parsing() {
        assert_eq!(parse_window("-30m").unwrap(), Duration::from_mins(30));
        assert_eq!(parse_window("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_window("1d").unwrap(), Duration::from_hours(24));
        assert_eq!(parse_window("-90d").unwrap().as_secs(), 90 * 86_400);
        assert!(parse_window("soon").is_err());
        assert!(parse_window("3 fortnights").is_err());
    }

    /// The read floor: whichever of window / first-seen lookback is
    /// OLDER wins (older = smaller µs), and no lookback means 0 — the
    /// journal's beginning, so the DEFAULT run can see STOCK (the
    /// 2026-11-29 regression fixed the other way round).
    #[test]
    fn read_floor_takes_the_older_bound() {
        let now = 1_800_000_000_000_000u64;
        let window = now - 30 * 60_000_000;
        assert_eq!(read_floor_us(window, None), 0, "the whole journal");
        let ninety_d = now - 90 * 86_400_000_000;
        assert_eq!(read_floor_us(window, Some(ninety_d)), ninety_d);
        // A lookback NEWER than the window must not starve the window.
        assert_eq!(read_floor_us(window, Some(now - 5 * 60_000_000)), window);
    }

    /// The byte guard turns a runaway journal into a prescription, not
    /// an OOM kill (the acceptance shape of the bug doc §4).
    #[test]
    fn the_byte_guard_self_fails_instead_of_dying() {
        let rows: Vec<String> = (0..50)
            .map(|i| line(1_700_000_000_000_000 + i, "guard probe"))
            .collect();
        let err = fold_templates(
            crate::journal_source::GuardedReader::new(
                std::io::Cursor::new(rows.join("\n").into_bytes()),
                64,
            ),
            0,
            LevelGate::WarnAndWorse,
        )
        .expect_err("50 rows cannot fit a 64-byte budget");
        assert!(err.to_string().contains("--max-journal-bytes"));
    }

    // ---- Production-shape fixture -------------------------------------

    /// A committed production-shape fixture: real `journalctl -o json`
    /// rows from a five-month journal, sanitized
    /// (tests/snapshots/journal-o-json/README.md). The hand-written rows
    /// above pin semantics; these pin scale and shape — 23–36 fields and
    /// 1–2.5 KB per row against the 4 fields and ~190 B the memory tests
    /// used to fold, a gap that let the same blind spot through three
    /// times.
    fn real_sample(name: &str) -> Vec<String> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/snapshots/journal-o-json")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("fixture {}: {e}", path.display()))
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The three MESSAGE forms as `journalctl` emits them.
    const REAL_FORMS: &str = "sample.jsonl";
    /// The same rows with every byte-array MESSAGE decoded and
    /// ANSI-stripped: all-plain, the form the engine emits today.
    const PLAIN_PROJECTION: &str = "sample-plain.jsonl";

    /// Pins of the committed sample (README): what folding it produces.
    const SAMPLE_TEMPLATES: usize = 113;
    const SAMPLE_WARN_ROWS: u64 = 20;
    const SAMPLE_WARN_TEMPLATES: usize = 7;

    /// Row-form tally of a written fixture.
    #[derive(Default)]
    struct FixtureForms {
        plain: u64,
        escaped: u64,
        byte_array: u64,
    }

    /// Writes `rows` `-o json` lines by cycling `sample`, each line
    /// written in place — the FIXTURE never sits in memory either, so any
    /// RSS growth belongs to the fold alone. Returns the tally by row form.
    fn write_journal_fixture(
        path: impl AsRef<std::path::Path>,
        sample: &[String],
        rows: u64,
    ) -> FixtureForms {
        use std::io::Write;
        let mut out = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
        let mut scratch = RowScratch::default();
        let mut forms = FixtureForms::default();
        for i in 0..rows {
            let row = &sample[usize::try_from(i % sample.len() as u64).unwrap()];
            match parse_row_into(row, &mut scratch).expect("sample row parses") {
                ParsedRow {
                    form: MessageForm::Plain,
                    ..
                } => forms.plain += 1,
                ParsedRow {
                    form: MessageForm::Escaped,
                    ..
                } => forms.escaped += 1,
                ParsedRow {
                    form: MessageForm::ByteArray,
                    ..
                } => forms.byte_array += 1,
            }
            writeln!(out, "{row}").unwrap();
        }
        out.flush().unwrap();
        forms
    }

    fn fold_file(path: impl AsRef<std::path::Path>) -> TemplateFold {
        fold_templates(
            std::io::BufReader::new(std::fs::File::open(path).unwrap()),
            0,
            LevelGate::WarnAndWorse,
        )
        .expect("the fixture folds")
    }

    fn fold_lines(lines: &[String], gate: LevelGate) -> TemplateFold {
        fold_templates(std::io::Cursor::new(lines.join("\n").into_bytes()), 0, gate)
            .expect("the fixture folds")
    }

    fn fold_lines_profiled(lines: &[String], gate: LevelGate) -> TemplateFold {
        fold_templates_profiled(std::io::Cursor::new(lines.join("\n").into_bytes()), 0, gate)
            .expect("the fixture folds")
    }

    fn assert_accounting_invariants(fold: &TemplateFold, gate: LevelGate) {
        assert_eq!(
            fold.lines,
            fold.parsed + fold.dropped,
            "scanned == parsed + dropped must hold: {fold:?}"
        );
        assert_eq!(
            fold.dropped,
            fold.dropped_kinds.values().sum::<u64>(),
            "dropped == sum(dropped_kinds) must hold: {fold:?}"
        );
        assert!(
            fold.folded_rows <= fold.parsed,
            "folded_rows ({}) cannot exceed parsed ({})",
            fold.folded_rows,
            fold.parsed
        );
        if gate == LevelGate::All {
            assert_eq!(
                fold.folded_rows, fold.parsed,
                "under --all-levels every parsed row folds"
            );
        }
        if let Some(ref p) = fold.profile {
            assert_eq!(
                p.plain_rows + p.escaped_rows + p.byte_array_rows,
                fold.parsed,
                "profile row-form counts must sum to parsed"
            );
        }
    }

    /// Of `sample` cycled to `rows` lines, the rows the default gate folds:
    /// whole cycles plus the partial cycle at the end.
    fn warn_rows_in(sample: &[String], rows: u64) -> u64 {
        let cycles = rows / sample.len() as u64;
        let rest = usize::try_from(rows % sample.len() as u64).unwrap();
        cycles * fold_lines(sample, LevelGate::WarnAndWorse).folded_rows
            + fold_lines(&sample[..rest], LevelGate::WarnAndWorse).folded_rows
    }

    #[cfg(target_os = "linux")]
    fn vm_hwm_kb() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        status
            .lines()
            .find(|l| l.starts_with("VmHWM:"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
    }

    /// The real sample folds whole, in every form, to the table its plain
    /// projection folds to. Before the owned path existed the fold skipped
    /// both non-plain forms — 110 of these 155 rows: every byte-array
    /// MESSAGE (the ANSI-era rows) and the escaped one — which left the
    /// face blind to about a third of the journal the sample came from.
    /// The two tables must be IDENTICAL: decoding a byte array and
    /// stripping its ANSI sequences yields exactly the plain twin, so a
    /// template's first-seen is the same whichever era its rows come from.
    #[test]
    fn real_sample_folds_every_form_to_the_plain_projection() {
        let real = real_sample(REAL_FORMS);
        let plain = real_sample(PLAIN_PROJECTION);
        assert_eq!(real.len(), 155, "the committed sample's row count (README)");
        assert_eq!(plain.len(), real.len());
        // Shape guard: production rows are 1–2.5 KB over 23–30 fields. A
        // fixture that shrinks back to hand-written size is the blind spot
        // this fixture exists to close.
        let mut sizes: Vec<usize> = real.iter().map(String::len).collect();
        sizes.sort_unstable();
        let median_bytes = sizes[sizes.len() / 2];
        assert!(
            (1_000..=2_600).contains(&median_bytes),
            "median row is {median_bytes} B"
        );
        assert!(
            real.iter()
                .all(|l| l.contains("\"_SYSTEMD_UNIT\"") && l.contains("__CURSOR"))
        );
        let real_fold = fold_lines_profiled(&real, LevelGate::All);
        let plain_fold = fold_lines_profiled(&plain, LevelGate::All);
        assert_accounting_invariants(&real_fold, LevelGate::All);
        assert_accounting_invariants(&plain_fold, LevelGate::All);

        let real_profile = real_fold.profile.as_ref().expect("profiled fold");
        assert_eq!(
            (
                real_profile.plain_rows,
                real_profile.escaped_rows,
                real_profile.byte_array_rows,
                real_fold.dropped
            ),
            (45, 1, 109, 0),
            "sample.jsonl pins: 45 plain, 1 escaped, 109 byte-array, 0 dropped"
        );
        let plain_profile = plain_fold.profile.as_ref().expect("profiled fold");
        assert!(
            plain.iter().all(|l| !l.contains("\"MESSAGE\" : [")),
            "the plain projection has no byte-array MESSAGE left"
        );
        assert_eq!(
            (
                plain_profile.plain_rows,
                plain_profile.escaped_rows,
                plain_profile.byte_array_rows,
                plain_fold.dropped
            ),
            (154, 1, 0, 0),
            "sample-plain.jsonl pins: 154 plain, 1 escaped, 0 byte-array, 0 dropped"
        );

        assert_eq!(real_fold.lines, 155);
        assert_eq!(
            real_fold.folded_rows, 155,
            "every row folds, whatever its MESSAGE form"
        );
        assert_eq!(plain_fold.folded_rows, 155);
        assert_eq!(
            real_fold.templates, plain_fold.templates,
            "the real forms and their plain projection fold to one table"
        );
        // The default gate keeps its shape AND identical parsed/dropped
        // accounting on real rows (INV3).
        let warned = fold_lines(&real, LevelGate::WarnAndWorse);
        assert_accounting_invariants(&warned, LevelGate::WarnAndWorse);
        println!(
            "sample pins: templates={} warn_rows={} warn_templates={}",
            real_fold.templates.len(),
            warned.folded_rows,
            warned.templates.len()
        );
        assert_eq!(real_fold.templates.len(), SAMPLE_TEMPLATES);
        assert_eq!(warned.folded_rows, SAMPLE_WARN_ROWS);
        assert_eq!(warned.templates.len(), SAMPLE_WARN_TEMPLATES);
        assert_eq!(warned.lines, 155, "the gate scopes only the fold");
        assert_eq!(warned.parsed, 155, "parsed count is gate-independent");
        assert_eq!(warned.dropped, 0);
    }

    /// MESSAGE with JSON escapes folds. The zero-copy refactor (borrowed
    /// `&str` fields) made every such row fail its parse and vanish from
    /// the table — serde's `&str` accepts borrowed strings only, and a
    /// message with a quote, a backslash or a control character is never
    /// borrowed. The production journal holds 1,059 such rows in 693,957.
    #[test]
    fn escaped_message_rows_still_fold() {
        let now = 1_800_000_000_000_000u64;
        let rows = [
            line(
                now,
                "Error: \"edge dial hub failed: certificate only valid for \"tunnel.example.com\"\"",
            ),
            line(now + 1, "path C:\\srv\\interflow\\hub.crt mode too wide"),
            line(now + 2, "first line\nsecond line\ttabbed"),
            line(now + 3, "control \u{1} byte"),
        ];
        let fold = fold_lines(&rows, LevelGate::WarnAndWorse);
        assert_eq!(fold.folded_rows, 4, "every escaped row folds: {fold:?}");
        for expected in [
            "Error: \"edge dial hub failed: certificate only valid for \"tunnel.example.com\"\"",
            "path C:\\srv\\interflow\\hub.crt mode too wide",
            "first line\nsecond line\ttabbed",
            "control \u{1} byte",
        ] {
            assert!(
                fold.templates.contains_key(expected),
                "missing {expected:?}; folded {:?}",
                fold.templates.keys().collect::<Vec<_>>()
            );
        }
    }

    /// A byte-array MESSAGE folds as the text it carries, ANSI sequences
    /// gone — the same template as the plain row of that text. Before the
    /// owned path every such row failed its parse: a third of a production
    /// capture, the ANSI-era rows.
    #[test]
    fn byte_array_messages_fold_as_their_text() {
        let now = 1_800_000_000_000_000u64;
        let colored = "\u{1b}[2m2026-10-06T16:05:00.355228Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m \
                       no route matched host=example.com node=127.0.0.1:8443";
        let plain = "2026-10-06T16:05:00.355228Z  WARN no route matched host=example.com \
                     node=127.0.0.1:8443";
        let array_row = |us: u64, text: &[u8]| {
            let bytes: Vec<String> = text.iter().map(u8::to_string).collect();
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{us}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : [ {} ] }}",
                bytes.join(", ")
            )
        };
        // Invalid UTF-8 decodes lossily instead of dropping the row.
        let mut lossy = b"garbled ".to_vec();
        lossy.extend_from_slice(&[0xff, 0xfe]);
        lossy.extend_from_slice(b" tail");
        let rows = vec![
            array_row(now, colored.as_bytes()),
            line(now + 1, plain),
            array_row(
                now + 2,
                "\u{1b}[31mERROR\u{1b}[0m Failed to send Open notification: stream_id=abc"
                    .as_bytes(),
            ),
            array_row(now + 3, &lossy),
        ];
        let fold = fold_lines(&rows, LevelGate::WarnAndWorse);
        assert_eq!(fold.folded_rows, 4, "every byte-array row folds: {fold:?}");
        let one_template = "<ts>  WARN no route matched host=<host> node=<addr>:<port>";
        assert_eq!(
            fold.templates[one_template].total, 2,
            "the colored row and the plain row are ONE template"
        );
        assert_eq!(
            fold.templates["ERROR Failed to send Open notification: stream_id=abc"].total,
            1
        );
        assert_eq!(fold.templates["garbled \u{fffd}\u{fffd} tail"].total, 1);
    }

    /// The escape-sequence stripper: CSI (the SGR colors, with their
    /// parameter and intermediate bytes), OSC in both terminations,
    /// two-character escapes, a lone trailing ESC; text without sequences
    /// — multibyte included — passes through unchanged.
    #[test]
    fn ansi_sequences_are_presentation_not_sentence() {
        assert_eq!(decode_message(b"\x1b[33m WARN\x1b[0m tail"), " WARN tail");
        assert_eq!(decode_message(b"\x1b[?25lvisible"), "visible");
        assert_eq!(
            decode_message(b"\x1b]8;;http://x\x07link\x1b]8;;\x1b\\text"),
            "linktext"
        );
        assert_eq!(decode_message(b"a\x1b7b"), "ab");
        assert_eq!(decode_message(b"tail\x1b"), "tail");
        assert_eq!(decode_message("连接错误(TLS)".as_bytes()), "连接错误(TLS)");
        assert_eq!(decode_message(b"\xff"), "\u{fffd}");
    }

    /// Every dropped row is classified under one `DropKind`, never silently
    /// swallowed; `lines == parsed + dropped` and `dropped == sum(kinds)`
    /// hold under both gates. Includes the boundary between an out-of-range
    /// byte array (`[ 300, 400 ]` → `UnsupportedMessage`) and truncated JSON
    /// (`[ 300,` → `MalformedJson`).
    #[test]
    fn rows_neither_shape_holds_are_classified_and_counted() {
        let now = 1_800_000_000_000_000u64;
        let rows = [
            "{ not json".to_owned(),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"MESSAGE\" : [ 300, "
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"MESSAGE\" : \"ok\" }} trailing"
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : 42 }}"
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : [ 300, 400 ] }}"
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : {{ \"nested\": 1 }} }}"
            ),
            format!("{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\" }}"),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : null }}"
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : \"\" }}"
            ),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \"MESSAGE\" : [ 27, 91, 48, 109 ] }}"
            ),
            "{ \"PRIORITY\" : \"4\", \"MESSAGE\" : \"no timestamp\" }".to_owned(),
            "{ \"__REALTIME_TIMESTAMP\" : \"not-a-num\", \"PRIORITY\" : \"4\", \"MESSAGE\" : \"bad ts\" }".to_owned(),
            "{ \"__REALTIME_TIMESTAMP\" : true, \"PRIORITY\" : \"4\", \"MESSAGE\" : \"bool ts\" }".to_owned(),
            line(now + 3, "fine warn row"),
            line_row(now + 4, "fine info row", Some("6")),
        ];
        for gate in [LevelGate::WarnAndWorse, LevelGate::All] {
            let fold = fold_lines_profiled(&rows, gate);
            assert_accounting_invariants(&fold, gate);
            assert_eq!(fold.lines, 15);
            assert_eq!(fold.parsed, 2, "parsed count is gate-independent");
            assert_eq!(fold.dropped, 13);
            assert_eq!(fold.dropped_kinds.get(&DropKind::MalformedJson), Some(&3));
            assert_eq!(
                fold.dropped_kinds.get(&DropKind::UnsupportedMessage),
                Some(&3)
            );
            assert_eq!(fold.dropped_kinds.get(&DropKind::MissingMessage), Some(&2));
            assert_eq!(fold.dropped_kinds.get(&DropKind::EmptyMessage), Some(&2));
            assert_eq!(
                fold.dropped_kinds.get(&DropKind::MissingTimestamp),
                Some(&1)
            );
            assert_eq!(
                fold.dropped_kinds.get(&DropKind::InvalidTimestamp),
                Some(&2)
            );
            let expected_folded = if gate == LevelGate::All { 2 } else { 1 };
            assert_eq!(fold.folded_rows, expected_folded);
        }
    }

    /// Backlog acceptance triplet
    /// 1 malformed JSON + 1 missing MESSAGE + 1 byte-array row → `dropped 2`,
    /// both kinds named in the warning, byte-array row folded.
    #[test]
    fn dropped_acceptance_triplet_warns_and_folds_byte_array() {
        let now = 1_800_000_000_000_000u64;
        let rows = [
            "{ broken".to_owned(),
            format!("{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\" }}"),
            format!(
                "{{ \"__REALTIME_TIMESTAMP\" : \"{now}\", \"PRIORITY\" : \"4\", \
                 \"MESSAGE\" : [ 27, 91, 51, 51, 109, 87, 65, 82, 78, 27, 91, 48, 109, 32, 111, 107 ] }}"
            ),
        ];
        let fold = fold_lines(&rows, LevelGate::WarnAndWorse);
        assert_accounting_invariants(&fold, LevelGate::WarnAndWorse);
        assert_eq!(fold.lines, 3);
        assert_eq!(fold.parsed, 1);
        assert_eq!(fold.dropped, 2);
        assert_eq!(fold.folded_rows, 1);
        assert!(fold.templates.contains_key("WARN ok"));

        let units = vec!["interflow-*".to_owned()];
        let (warn, hint) = dropped_rows_note(&fold.dropped_kinds, &units).expect("non-zero warns");
        assert!(warn.contains("⚠ 2 row(s) were not folded"), "{warn}");
        assert!(warn.contains("malformed-json ×1"), "{warn}");
        assert!(warn.contains("missing-message ×1"), "{warn}");
        assert!(warn.contains("invisible to NEW/STOCK"), "{warn}");
        assert!(
            hint.contains("journalctl --no-pager -o json -u 'interflow-*' | head"),
            "{hint}"
        );
    }

    /// Single-pass parser agrees across all three MESSAGE forms and numeric
    /// or string PRIORITY, while returning typed `DropKind` errors.
    #[test]
    fn parse_row_single_pass_agrees_across_forms() {
        let mut scratch = RowScratch::default();
        let plain = line(7, "plain row");
        let parsed_plain = parse_row_into(&plain, &mut scratch).expect("plain parses");
        assert_eq!(parsed_plain.form, MessageForm::Plain);
        assert_eq!(parsed_plain.realtime_us, 7);
        assert_eq!(parsed_plain.priority, Some(4));
        assert_eq!(parsed_plain.message, "plain row");

        let escaped = line(7, "quote \" here");
        let parsed_escaped = parse_row_into(&escaped, &mut scratch).expect("escaped parses");
        assert_eq!(parsed_escaped.form, MessageForm::Escaped);
        assert_eq!(parsed_escaped.realtime_us, 7);
        assert_eq!(parsed_escaped.priority, Some(4));
        assert_eq!(parsed_escaped.message, "quote \" here");

        let array =
            "{ \"__REALTIME_TIMESTAMP\" : \"7\", \"PRIORITY\" : 4, \"MESSAGE\" : [ 104, 105 ] }";
        let parsed_array = parse_row_into(array, &mut scratch).expect("byte-array parses");
        assert_eq!(parsed_array.form, MessageForm::ByteArray);
        assert_eq!(parsed_array.realtime_us, 7);
        assert_eq!(parsed_array.priority, Some(4));
        assert_eq!(parsed_array.message, "hi");

        assert_eq!(
            parse_row_into("{ not json", &mut scratch).unwrap_err(),
            DropKind::MalformedJson
        );
    }

    /// Footer formatting helpers: `dropped_rows_note`, `cpu_time_note`, and
    /// `profile_note` format cleanly and omit absent readings.
    #[test]
    fn footer_notes_format_cleanly() {
        assert_eq!(
            dropped_rows_note(&BTreeMap::new(), &["interflow-*".into()]),
            None
        );
        let mut kinds = BTreeMap::new();
        kinds.insert(DropKind::UnsupportedMessage, 2);
        let (warn, hint) =
            dropped_rows_note(&kinds, &["interflow-hub.service".into()]).expect("warn");
        assert!(warn.contains("⚠ 2 row(s) were not folded (unsupported-message ×2)"));
        assert!(hint.contains("-u interflow-hub.service | head"), "{hint}");

        let cpu = cpu_time_note(
            Some(Duration::from_millis(2_400)),
            Some(Duration::from_millis(31_100)),
        )
        .unwrap();
        assert_eq!(cpu, "CPU time — this process 2.4s · journalctl 31.1s");
        assert_eq!(cpu_time_note(None, Some(Duration::ZERO)), None);
        assert_eq!(cpu_time_note(Some(Duration::ZERO), None), None);

        let prof = profile_note(
            &FoldProfile {
                read: Duration::from_millis(2_100),
                parse: Duration::from_millis(1_800),
                normalize: Duration::from_millis(300),
                fold: Duration::from_millis(100),
                plain_rows: 45,
                escaped_rows: 1,
                byte_array_rows: 109,
            },
            0,
        );
        assert_eq!(
            prof,
            "profile — read 2.1s · parse 1.8s · normalize 0.3s · fold 0.1s \
             · forms: plain 45 · escaped 1 · byte-array 109 · dropped 0"
        );
    }

    /// The footer's scope line names both figures, so the reader never
    /// bills journalctl to the command; a missing reading prints nothing
    /// rather than a half-true line.
    #[test]
    fn peak_rss_note_names_both_scopes() {
        let note = peak_rss_note(Some(6_620), Some(ChildPeakRss::Exact(300_852))).unwrap();
        assert_eq!(
            note,
            "peak RSS — this process 6.5 MB · journalctl 293.8 MB · a /usr/bin/time -v of \
             this command reports the larger of the two"
        );
        let bounded = peak_rss_note(Some(6_620), Some(ChildPeakRss::AtMost(2_048))).unwrap();
        assert!(bounded.contains("journalctl at most 2.0 MB"), "{bounded}");
        assert_eq!(peak_rss_note(None, Some(ChildPeakRss::Exact(1))), None);
        assert_eq!(peak_rss_note(Some(1), None), None);
    }

    /// The regression shape of the OOM bug
    /// a large journal must fold with O(templates) memory — peak RSS must
    /// not grow with line count. The input is the production-shape sample
    /// (looped to 1k and 100k rows), in both of its forms. VmHWM is
    /// process-wide (sibling tests allocate too), so the measurement runs
    /// in a re-exec'd child of this very test binary.
    #[test]
    fn folding_memory_does_not_scale_with_input() {
        if std::env::var_os("IFLOW_JOURNAL_RSS_CHILD").is_none() {
            let exe = std::env::current_exe().expect("test binary path");
            let status = std::process::Command::new(exe)
                .args([
                    "doctor_journal::tests::folding_memory_does_not_scale_with_input",
                    "--exact",
                    "--nocapture",
                ])
                .env("IFLOW_JOURNAL_RSS_CHILD", "1")
                .status()
                .expect("re-exec the test binary");
            assert!(
                status.success(),
                "the child output above carries the failure"
            );
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for name in [REAL_FORMS, PLAIN_PROJECTION] {
            let sample = real_sample(name);
            write_journal_fixture(dir.path().join("small.jsonl"), &sample, 1_000);
            write_journal_fixture(dir.path().join("big.jsonl"), &sample, 100_000);
            #[cfg(target_os = "linux")]
            let small_hwm = vm_hwm_kb();
            let small = fold_file(dir.path().join("small.jsonl"));
            assert_eq!(small.lines, 1_000);
            assert_eq!(small.templates.len(), SAMPLE_WARN_TEMPLATES);
            let big = fold_file(dir.path().join("big.jsonl"));
            assert_eq!(big.lines, 100_000);
            assert_eq!(big.templates.len(), SAMPLE_WARN_TEMPLATES);
            assert_eq!(
                big.templates.values().map(|s| s.total).sum::<u64>(),
                big.folded_rows
            );
            // What the gate folds is a property of the sample, computed
            // from the sample itself — the fixture and the claim cannot
            // drift apart.
            assert_eq!(small.folded_rows, warn_rows_in(&sample, 1_000));
            assert_eq!(big.folded_rows, warn_rows_in(&sample, 100_000));
            #[cfg(target_os = "linux")]
            {
                let grew = vm_hwm_kb()
                    .unwrap_or(0)
                    .saturating_sub(small_hwm.unwrap_or(0));
                println!("{name}: peak RSS grew {grew} KB folding 100k rows");
                assert!(
                    grew < 4 * 1024,
                    "{name}: peak RSS grew {grew} KB folding 100k rows — the fold is \
                     retaining lines again"
                );
            }
        }
    }

    /// Allocation counting for the live-bytes test below — wraps the
    /// system allocator and tracks live bytes + allocation count in
    /// atomics. Test-builds only (the workspace denies `unsafe_code`
    /// outside test modules).
    #[allow(unsafe_code)]
    struct CountingAlloc;

    #[global_allocator]
    static TEST_ALLOC: CountingAlloc = CountingAlloc;

    static LIVE_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static ALLOC_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[allow(unsafe_code)]
    unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            let ptr = unsafe { std::alloc::System.alloc(layout) };
            if !ptr.is_null() {
                LIVE_BYTES.fetch_add(layout.size() as u64, std::sync::atomic::Ordering::Relaxed);
                ALLOC_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
            unsafe { std::alloc::System.dealloc(ptr, layout) };
            LIVE_BYTES.fetch_sub(layout.size() as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The allocator-side pins of the fold (INV1), on the production-shape
    /// sample: live bytes stay O(templates) on both forms, and steady-state
    /// allocations are ZERO for both plain rows AND byte-array rows:
    ///
    /// - plain rows borrow `&str` from the reused line buffer (0 allocs);
    /// - byte-array rows stream bytes into reused `RowScratch::bytes` and
    ///   ANSI-strip into reused `RowScratch::text` (0 allocs once warmed —
    ///   down from 12.9/row and 914,232 total in the two-pass parser);
    /// - only the rare JSON-escaped rows (~0.15%, 1 of 155) allocate inside
    ///   `serde_json`'s internal unescape scratch, so BOTH 100k-row runs
    ///   (plain projection AND real forms with 70,323 byte-array rows) share
    ///   the same tight escaped-row allocation bound;
    /// - a pure byte-array differential check (100 rows vs 10,000 rows)
    ///   asserts **exactly 0** additional allocations across 9,900 extra
    ///   byte-array rows.
    ///
    /// Runs in a re-exec'd child so sibling tests' allocations never pollute
    /// the counters.
    #[test]
    fn folding_allocations_stay_flat_per_row() {
        if std::env::var_os("IFLOW_JOURNAL_LIVE_CHILD").is_none() {
            let exe = std::env::current_exe().expect("test binary path");
            let status = std::process::Command::new(exe)
                .args([
                    "doctor_journal::tests::folding_allocations_stay_flat_per_row",
                    "--exact",
                    "--nocapture",
                ])
                .env("IFLOW_JOURNAL_LIVE_CHILD", "1")
                .status()
                .expect("re-exec the test binary");
            assert!(
                status.success(),
                "the child output above carries the failure"
            );
            return;
        }
        LIVE_BYTES.store(0, std::sync::atomic::Ordering::Relaxed);
        ALLOC_COUNT.store(0, std::sync::atomic::Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();

        // (1) all-plain projection: 100k rows.
        let plain = real_sample(PLAIN_PROJECTION);
        write_journal_fixture(dir.path().join("plain-small.jsonl"), &plain, 1_000);
        let plain_forms =
            write_journal_fixture(dir.path().join("plain-big.jsonl"), &plain, 100_000);
        assert_eq!(plain_forms.byte_array, 0);
        assert!(
            plain_forms.escaped <= 100_000 / 100,
            "{} plain-projection rows escaped — only escaped strings may allocate",
            plain_forms.escaped
        );
        let _ = fold_file(dir.path().join("plain-small.jsonl"));
        let (live_before, count_before) = counters();
        let big = fold_file(dir.path().join("plain-big.jsonl"));
        assert_eq!(big.lines, 100_000);
        assert_eq!(big.dropped, 0);
        let (live_grew, count_grew) = grew_since(live_before, count_before);
        println!(
            "plain projection, 100k rows ({} escaped): live +{live_grew} B, {count_grew} allocations",
            plain_forms.escaped
        );
        assert!(
            live_grew < 1024 * 1024,
            "live bytes grew {live_grew} B folding 100k rows — something is retaining rows"
        );
        assert!(
            count_grew <= ESCAPED_ROW_ALLOCATION_BUDGET * plain_forms.escaped + 256,
            "{count_grew} allocations for 100k plain-projection rows ({} escaped) — \
             plain rows are churning again",
            plain_forms.escaped
        );

        // (2) real forms (70,323 byte-array + 29,031 plain + 646 escaped):
        // shares the EXACT same escaped-only bound — byte-array rows pay 0.
        let real = real_sample(REAL_FORMS);
        write_journal_fixture(dir.path().join("real-small.jsonl"), &real, 1_000);
        let real_forms = write_journal_fixture(dir.path().join("real-big.jsonl"), &real, 100_000);
        assert!(
            real_forms.byte_array > 50_000,
            "{} byte-array rows in 100k — the sample no longer exercises byte-array decoding",
            real_forms.byte_array
        );
        let _ = fold_file(dir.path().join("real-small.jsonl"));
        let (live_before, count_before) = counters();
        let big = fold_file(dir.path().join("real-big.jsonl"));
        assert_eq!(big.lines, 100_000);
        assert_eq!(big.dropped, 0);
        let (live_grew, count_grew) = grew_since(live_before, count_before);
        println!(
            "real forms, 100k rows ({} byte-array, {} escaped): live +{live_grew} B, {count_grew} allocations",
            real_forms.byte_array, real_forms.escaped
        );
        assert!(
            live_grew < 1024 * 1024,
            "live bytes grew {live_grew} B folding 100k rows — something is retaining rows"
        );
        assert!(
            count_grew <= ESCAPED_ROW_ALLOCATION_BUDGET * real_forms.escaped + 256,
            "{count_grew} allocations for 100k real rows ({} byte-array, {} escaped) — \
             byte-array rows are allocating again",
            real_forms.byte_array,
            real_forms.escaped
        );

        // (3) INV1 exact differential zero-allocation proof for pure
        // byte-array rows: folding 10,000 rows vs 100 rows of the same
        // production byte-array sample must make the EXACT SAME number of
        // heap allocations (0 per steady-state byte-array row).
        let byte_array_sample: Vec<String> = real
            .iter()
            .filter(|l| l.contains("\"MESSAGE\" : ["))
            .cloned()
            .collect();
        assert!(byte_array_sample.len() >= 100);
        let small_buf: Vec<u8> = (0..200)
            .map(|i| byte_array_sample[i % byte_array_sample.len()].as_str())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        let big_buf: Vec<u8> = (0..10_000)
            .map(|i| byte_array_sample[i % byte_array_sample.len()].as_str())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        let (_, c0) = counters();
        let f_small = fold_templates(std::io::Cursor::new(&small_buf), 0, LevelGate::All).unwrap();
        let (_, c1) = counters();
        let f_big = fold_templates(std::io::Cursor::new(&big_buf), 0, LevelGate::All).unwrap();
        let (_, c2) = counters();
        let allocs_small = c1 - c0;
        let allocs_big = c2 - c1;
        assert_eq!(f_small.parsed, 200);
        assert_eq!(f_big.parsed, 10_000);
        assert_eq!(f_small.templates.len(), f_big.templates.len());
        println!(
            "pure byte-array steady state: 200 rows = {allocs_small} allocs, \
             10,000 rows = {allocs_big} allocs (delta = {} over +9,800 rows)",
            allocs_big.saturating_sub(allocs_small)
        );
        assert_eq!(
            allocs_big, allocs_small,
            "INV1 violated: steady-state byte-array rows allocated ({allocs_small} for 200 rows \
             vs {allocs_big} for 10,000 rows)"
        );
    }

    /// Allocation ceiling per JSON-escaped row (`serde_json`'s internal
    /// unescape scratch grows by doubling on escaped strings only; plain and
    /// byte-array rows pay 0).
    const ESCAPED_ROW_ALLOCATION_BUDGET: u64 = 4;

    fn counters() -> (u64, u64) {
        (
            LIVE_BYTES.load(std::sync::atomic::Ordering::Relaxed),
            ALLOC_COUNT.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    fn grew_since(live_before: u64, count_before: u64) -> (u64, u64) {
        let (live, count) = counters();
        (live - live_before, count - count_before)
    }
}
