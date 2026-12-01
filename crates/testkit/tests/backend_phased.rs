//! Phased SSE backend: seq continuity and pattern integrity through
//! silence→burst→recovery (the soak gate's core load component; the anchor
//! test that must fail until fixed).

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]

use interflow_testkit::backend::{BackendPhase, decode_chunk, sse_backend, verify_chunk_payload};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Read exactly one fixed-size chunk (a read only completes when full, same semantics as
/// the consumer).
async fn read_chunk(sock: &mut TcpStream, chunk_bytes: usize) -> Vec<u8> {
    let mut buf = vec![0u8; chunk_bytes];
    sock.read_exact(&mut buf).await.expect("read chunk");
    buf
}

/// Verify one chunk: seq must equal the expected value and the payload pattern must be intact.
fn expect_chunk(buf: &[u8], want_seq: u32) {
    let (ts, seq) = decode_chunk(buf);
    assert_eq!(
        seq, want_seq,
        "seq must be strictly consecutive (zero-corruption anchor)"
    );
    assert!(ts > 0, "0 is the reserved not-encoded sentinel");
    if let Err(off) = verify_chunk_payload(buf, seq) {
        assert!(
            false,
            "pattern corrupted: seq={seq} first mismatched offset {off}"
        );
    }
}

/// The silent-window assertion, straggler-proof.
///
/// The phase flip is asynchronous to the backend's send task: chunks the
/// backend produced BEFORE observing the flip can still land on the wire
/// right after it — under scheduler load (a loaded parallel test run),
/// several ticks' worth. Those stragglers are legitimate seq continuation,
/// not broken silence. Consume them (whole chunks, seq-validated, advancing
/// `want`) until the connection stays quiet for `quiet`; then hold the
/// remainder of `window` quiet. A backend that keeps producing AFTER the
/// flip never quiesces and outlives `window` — that failure is asserted
/// here. (The 2026-11-08 export-parity flake: the old "no bytes for the
/// whole window" form reddened healthy runs whenever a starved backend
/// task delivered a pre-flip chunk inside the window.)
async fn assert_silence_honored(
    sock: &mut TcpStream,
    chunk_bytes: usize,
    want: &mut u32,
    quiet: Duration,
    window: Duration,
) {
    let flip_at = Instant::now();
    loop {
        match tokio::time::timeout(quiet, read_chunk(sock, chunk_bytes)).await {
            Err(_) => break, // quiet for a full poll: caught up with pre-flip production
            Ok(buf) => {
                expect_chunk(&buf, *want);
                *want += 1;
                assert!(
                    flip_at.elapsed() < window,
                    "sending never stopped after the Silent flip (stragglers kept arriving \
                     for {:?})",
                    flip_at.elapsed()
                );
            }
        }
    }
    let hold = window.saturating_sub(flip_at.elapsed());
    let mut probe = [0u8; 1];
    let r = tokio::time::timeout(hold, sock.read(&mut probe)).await;
    assert!(
        r.is_err(),
        "no bytes should arrive during the silent window (quiet held only {:?} of {:?})",
        flip_at.elapsed(),
        window
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn silence_then_burst_keeps_seq_and_pattern() {
    let chunk = 64;
    let (addr, backend, _task) = sse_backend(chunk, Duration::from_millis(20)).await;
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.set_nodelay(true).expect("nodelay");

    // 1) Normal phase: seq 0..=4 strictly increasing, pattern all correct
    let mut want = 0u32;
    while want < 5 {
        expect_chunk(&read_chunk(&mut sock, chunk).await, want);
        want += 1;
    }

    // 2) Silent phase: within 500ms of the flip, sending stops and STAYS
    //    stopped (pre-flip stragglers consumed first — see the helper)
    backend.set_phase(BackendPhase::Silent);
    assert_silence_honored(
        &mut sock,
        chunk,
        &mut want,
        Duration::from_millis(100),
        Duration::from_millis(500),
    )
    .await;

    // 3) Recovery + burst=8: arrives back-to-back, seq strictly consecutive.
    //    The 2s budget is calibrated to catch "the burst machinery is broken
    //    / nothing arrives" — NOT sub-second latency: 8 chunks at the broken
    //    paced shape (20ms each = 160ms) would still fit a 500ms budget, so
    //    a tight one buys no discriminating power, only load sensitivity
    //    (the 2026-11-08 export-parity flake class: a starved runner blew it).
    backend.set_burst_chunks(8);
    backend.set_phase(BackendPhase::Normal);
    let t0 = Instant::now();
    for _ in 0..8u32 {
        expect_chunk(&read_chunk(&mut sock, chunk).await, want);
        want += 1;
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "the burst must arrive after recovery without waiting out the ticker (actual {:?})",
        t0.elapsed()
    );

    // 4) Ticker recovery: subsequent chunks continue with no reset, no gaps
    expect_chunk(&read_chunk(&mut sock, chunk).await, want);
    want += 1;
    expect_chunk(&read_chunk(&mut sock, chunk).await, want);
    want += 1;

    // 5) Default burst=0 (unset): after a second silence→recovery the ticker resumes sending,
    //    seq stays consecutive
    backend.set_burst_chunks(0);
    backend.set_phase(BackendPhase::Silent);
    tokio::time::sleep(Duration::from_millis(120)).await;
    backend.set_phase(BackendPhase::Normal);
    // The ticker idles during silence; after recovery at most one period is skipped —
    // receive two chunks to verify continuity
    let buf = read_chunk(&mut sock, chunk).await;
    let (_, seq) = decode_chunk(&buf);
    want = want.max(seq);
    expect_chunk(&buf, want);
    want += 1;
    expect_chunk(&read_chunk(&mut sock, chunk).await, want);
    want += 1;

    // Read-side discard semantics: writing something into the connection must not break the
    // backend (the SSE backend does not echo; this only verifies the connection is alive)
    sock.write_all(b"ping").await.expect("write probe");
    expect_chunk(&read_chunk(&mut sock, chunk).await, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn phase_flip_is_broadcast_to_all_connections() {
    let chunk = 64;
    let (addr, backend, _task) = sse_backend(chunk, Duration::from_millis(20)).await;
    let mut a = TcpStream::connect(addr).await.expect("connect a");
    let mut b = TcpStream::connect(addr).await.expect("connect b");

    // Both connections start from seq 0 independently (per-connection counters)
    let mut want_a = 0u32;
    let mut want_b = 0u32;
    expect_chunk(&read_chunk(&mut a, chunk).await, want_a);
    want_a += 1;
    expect_chunk(&read_chunk(&mut b, chunk).await, want_b);
    want_b += 1;

    // Global silence: both connections stop sending at once (straggler-proof
    // window — same form as the anchor test above)
    backend.set_phase(BackendPhase::Silent);
    assert_silence_honored(
        &mut a,
        chunk,
        &mut want_a,
        Duration::from_millis(100),
        Duration::from_millis(300),
    )
    .await;
    assert_silence_honored(
        &mut b,
        chunk,
        &mut want_b,
        Duration::from_millis(100),
        Duration::from_millis(300),
    )
    .await;

    // Global recovery + burst: both connections burst at once, seq consecutive on each
    backend.set_burst_chunks(2);
    backend.set_phase(BackendPhase::Normal);
    for (sock, want) in [(&mut a, &mut want_a), (&mut b, &mut want_b)] {
        expect_chunk(&read_chunk(sock, chunk).await, *want);
        *want += 1;
        expect_chunk(&read_chunk(sock, chunk).await, *want);
    }
}
