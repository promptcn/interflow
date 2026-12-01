//! Race injection for the port helpers (the 2026-11-08 free-port TOCTOU
//! backlog): a concurrent `:0` bind-release storm is exactly the loaded
//! parallel-run condition under which the kernel's ephemeral allocator
//! reused a just-probed port and killed the sixth parity run's
//! `pack_quic_assembly` at its echo listener bind. The doctrine form must
//! stay panic-free with a provably held port; the re-roll recipe (for
//! manifest-signed ports, where the window is inherent) must converge.

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]

use interflow_testkit::net::{ephemeral_tcp_listener, free_port};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Spawn bind-release churn threads: every iteration binds `:0`, reads the
/// port, and drops the socket — the allocator-reuse storm a loaded nextest
/// run produces through its fixtures.
fn spawn_storm(threads: usize) -> (Arc<AtomicBool>, Vec<std::thread::JoinHandle<()>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let handles = (0..threads)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr());
                }
            })
        })
        .collect();
    (stop, handles)
}

fn stop_storm(stop: &AtomicBool, handles: Vec<std::thread::JoinHandle<()>>) {
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("storm thread");
    }
}

#[test]
fn free_port_keeps_answering_under_a_bind_storm() {
    // The doc'd residual window means a returned number may be stolen again
    // before a later explicit bind — what is asserted is the helper's own
    // contract: it keeps answering, panic-free, with usable (non-zero)
    // numbers, while the storm churns the allocator.
    let (stop, handles) = spawn_storm(4);
    for _ in 0..200 {
        assert_ne!(free_port(), 0);
    }
    stop_storm(&stop, handles);
}

#[tokio::test]
async fn ephemeral_listener_holds_its_port_under_a_bind_storm() {
    // Zero-window proof: the returned port is read FROM the live socket and
    // stays held by it — a second bind on the same number must fail with
    // AddrInUse, deterministically, storm or no storm.
    let (stop, handles) = spawn_storm(4);
    for _ in 0..100 {
        let (_listener, port) = ephemeral_tcp_listener().await.expect("ephemeral bind");
        let second = TcpListener::bind(("127.0.0.1", port));
        assert!(
            second.is_err(),
            "port {port} must be held by the returned listener"
        );
    }
    stop_storm(&stop, handles);
}

#[tokio::test]
async fn site_reroll_recipe_converges_under_a_bind_storm() {
    // The pack-path recipe from testkit::net's docs: pre-chosen port,
    // explicit bind, re-roll on AddrInUse. The storm can steal the port in
    // the (here widened) window; the recipe must converge within a bounded
    // number of attempts instead of panicking.
    let (stop, handles) = spawn_storm(4);
    let mut bound = None;
    for _ in 0..10 {
        let port = free_port();
        // Widen the window on purpose: stand in for the manifest render /
        // pack signing that makes pre-chosen ports necessary.
        tokio::time::sleep(Duration::from_millis(2)).await;
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => {
                bound = Some(listener);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("unexpected bind error: {e}"),
        }
    }
    let listener = bound.expect("the re-roll recipe must converge under a storm");
    let port = listener.local_addr().expect("local addr").port();
    let second = TcpListener::bind(("127.0.0.1", port));
    assert!(second.is_err(), "the converged bind must hold its port");
    stop_storm(&stop, handles);
}
