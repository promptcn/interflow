//! `doctor journal` streaming fold microbenchmark.
//!
//! Run with `just bench` or `cargo bench -p interflow-cli --bench journal_fold`.
//! Measures the real production-shape `journalctl -o json` sample
//! (`tests/snapshots/journal-o-json/`) under both level gates and per MESSAGE
//! form (plain string, byte array, JSON-escaped string), pinning the
//! single-pass zero-churn invariant: non-plain rows must not pay a double
//! JSON scan or per-row allocation storm.

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use interflow_cli::doctor_journal::{LevelGate, fold_templates};
use std::io::Cursor;
use std::path::Path;

fn load_fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/journal-o-json")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {}: {e}", path.display()))
}

fn cycle_lines(lines: &[&str], target_rows: usize) -> Vec<u8> {
    assert!(!lines.is_empty());
    let mut out = Vec::with_capacity(target_rows * 1700);
    for i in 0..target_rows {
        out.extend_from_slice(lines[i % lines.len()].as_bytes());
        out.push(b'\n');
    }
    out
}

fn bench_fold_sample(c: &mut Criterion) {
    let real = load_fixture("sample.jsonl");
    let plain = load_fixture("sample-plain.jsonl");

    let mut group = c.benchmark_group("doctor_journal_fold_155rows");
    for (fixture_name, data) in [("real_forms", &real), ("plain_projection", &plain)] {
        group.throughput(Throughput::Bytes(data.len() as u64));
        for (gate_name, gate) in [
            ("warn_and_worse", LevelGate::WarnAndWorse),
            ("all_levels", LevelGate::All),
        ] {
            group.bench_with_input(
                BenchmarkId::new(fixture_name, gate_name),
                data,
                |b, input| {
                    b.iter(|| {
                        let fold = fold_templates(
                            Cursor::new(std::hint::black_box(input.as_slice())),
                            0,
                            gate,
                        )
                        .unwrap();
                        std::hint::black_box(fold);
                    });
                },
            );
        }
    }
    group.finish();
}

fn bench_fold_by_form(c: &mut Criterion) {
    let raw = String::from_utf8(load_fixture("sample.jsonl")).unwrap();
    let mut plain_lines = Vec::new();
    let mut array_lines = Vec::new();
    let mut escaped_lines = Vec::new();

    for line in raw.lines() {
        if line.contains("\"MESSAGE\" : [") {
            array_lines.push(line);
        } else if let Some(rest) = line.split("\"MESSAGE\" : \"").nth(1) {
            // A plain line has no backslash inside its MESSAGE value; an
            // escaped line carries `\"`, `\\`, etc.
            if rest.contains('\\') {
                escaped_lines.push(line);
            } else {
                plain_lines.push(line);
            }
        }
    }

    // 1,000 rows per form so every benchmark does comparable macro work and
    // steady-state buffer reuse dominates over one-time scratch warmup.
    const ROWS: usize = 1_000;
    let plain_buf = cycle_lines(&plain_lines, ROWS);
    let array_buf = cycle_lines(&array_lines, ROWS);
    let escaped_buf = cycle_lines(&escaped_lines, ROWS);

    let mut group = c.benchmark_group("doctor_journal_fold_1k_by_form");
    for (label, buf) in [
        ("plain", &plain_buf),
        ("byte_array", &array_buf),
        ("escaped", &escaped_buf),
    ] {
        group.throughput(Throughput::Elements(ROWS as u64));
        group.bench_with_input(BenchmarkId::from_parameter(label), buf, |b, input| {
            b.iter(|| {
                let fold = fold_templates(
                    Cursor::new(std::hint::black_box(input.as_slice())),
                    0,
                    LevelGate::All,
                )
                .unwrap();
                std::hint::black_box(fold);
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_fold_sample, bench_fold_by_form);
criterion_main!(benches);
