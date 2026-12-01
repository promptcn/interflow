//! e2e: request bodies through the tunnel, at sizes no other test sends.
//!
//! The edge is a byte pipe behind a peeked request head: nothing buffers a
//! body whole and nothing caps it, so an upload of any size *should* traverse
//! edge → hub → agent → backend. Until this test nothing proved it — the
//! largest content-verified payload through the tunnel was 256 KiB, and no
//! test had sent a request body at all. A request-body ceiling at the front
//! proxy is what lets a large upload reach the tunnel; this is the lock that
//! the tunnel carries it once there, byte for byte, fixed-length or chunked.

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]
use interflow_expose::client::ExposeArgs;
use interflow_expose::edge::{
    ControlEndpointTls, EdgeConfig, EdgeListenerPolicy, IngressPrincipal, Route, WorkspaceTrust,
};
use interflow_mesh::config::{ServiceAddresses, TransportKind};
use interflow_testkit::backend::{ByteTally, PatternBody, upload_sink};
use interflow_testkit::certs::TestCerts;
use interflow_testkit::{spawn_edge, wait_agent_connected};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ROUTE_HOST: &str = "test.local";
const MIB: u64 = 1024 * 1024;

/// Sends one fixed-length POST and returns the response with the tally of
/// the body sent.
async fn upload_fixed(edge: SocketAddr, path: &str, len: u64) -> (String, ByteTally) {
    let mut sock = TcpStream::connect(edge)
        .await
        .expect("connect the edge listener");
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {ROUTE_HOST}\r\nContent-Length: {len}\r\n\
         Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(head.as_bytes())
        .await
        .expect("write the head");
    let mut body = PatternBody::new(len);
    let mut tally = ByteTally::default();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let chunk = body.next_chunk(&mut buf);
        if chunk.is_empty() {
            break;
        }
        sock.write_all(chunk).await.expect("write the body");
        tally.push(chunk);
    }
    (read_to_end(sock).await, tally)
}

/// Sends one chunked POST (no Content-Length) and returns the response with
/// the tally of the de-chunked body sent.
async fn upload_chunked(edge: SocketAddr, path: &str, len: u64) -> (String, ByteTally) {
    let mut sock = TcpStream::connect(edge)
        .await
        .expect("connect the edge listener");
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {ROUTE_HOST}\r\nTransfer-Encoding: chunked\r\n\
         Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(head.as_bytes())
        .await
        .expect("write the head");
    let mut body = PatternBody::new(len);
    let mut tally = ByteTally::default();
    // Uneven chunk sizes: the body does not align with anything on the way.
    let mut buf = vec![0u8; 48 * 1024 + 7];
    loop {
        let chunk = body.next_chunk(&mut buf);
        if chunk.is_empty() {
            break;
        }
        sock.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await
            .expect("write a chunk size");
        sock.write_all(chunk).await.expect("write a chunk");
        sock.write_all(b"\r\n").await.expect("write a chunk end");
        tally.push(chunk);
    }
    sock.write_all(b"0\r\n\r\n")
        .await
        .expect("write the terminating chunk");
    (read_to_end(sock).await, tally)
}

async fn read_to_end(mut sock: TcpStream) -> String {
    let mut response = Vec::new();
    sock.read_to_end(&mut response)
        .await
        .expect("read the response");
    String::from_utf8_lossy(&response).into_owned()
}

/// The backend's receipt matches the body that was sent, byte for byte.
fn assert_receipt(response: &str, sent: &ByteTally, what: &str) {
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "{what}: the backend must answer 200 — {response}"
    );
    assert!(
        response.ends_with(&sent.receipt()),
        "{what}: the receipt must tally the body exactly as sent — {response}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_bodies_traverse_the_tunnel_intact() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "info,interflow_core=debug,interflow_mesh=debug,interflow_expose=debug".into()
            }),
        )
        .try_init();

    // 1. The backend: an upload sink that answers each request with a
    //    receipt of the body it received.
    let sink = upload_sink().await;

    // 2. Edge (hub server + edge agent + public listener).
    let certs = TestCerts::generate("e2e-upload", "expose-test");
    let (principal_cert, principal_key) = certs.named_client_cert("edge");
    let edge_config = EdgeConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        control_listen_addr: "127.0.0.1:0".parse().unwrap(),
        control_tls: ControlEndpointTls {
            cert: certs.server_cert_path(),
            key: certs.server_key_path(),
        },
        workspace_trust: vec![WorkspaceTrust {
            workspace: "test".to_string(),
            ca: certs.ca_path(),
        }],
        principals: vec![IngressPrincipal {
            workspace: "test".to_string(),
            cert: principal_cert,
            key: principal_key,
        }],
        routes: vec![Route {
            host: ROUTE_HOST.into(),
            workspace: "test".to_string(),
            agent_id: "expose-test".to_string(),
            service_id: "web".to_string(),
        }],
        listener: EdgeListenerPolicy {
            ..EdgeListenerPolicy::default()
        },
        agent_recovery_timeout: Duration::from_secs(120),
        ..EdgeConfig::default()
    };
    let edge = spawn_edge(edge_config).await;
    let edge_listen = edge.public_addr();
    let hub_port = edge.control_addr().port();

    // 3. The expose client, egressing to the sink.
    let (client_cert, client_key) = certs.client_paths();
    let client_args = ExposeArgs {
        log_name: None,
        service_addresses: ServiceAddresses::of(&[("web", sink.addr)], &[]),
        pack_dir: None,
        hub_url: format!("https://127.0.0.1:{hub_port}"),
        client_cert: Some(client_cert.display().to_string()),
        client_key: Some(client_key.display().to_string()),
        agent_id: "expose-test".into(),
        ingress_ca_path: Some(certs.ca_path().display().to_string()),
        ca_path: Some(certs.ca_path().display().to_string()),
        transport: TransportKind::H2,
        hub_quic_addr: None,
        identity_offline: false,
        renewal_face: None,
    };
    let client = interflow_expose::client::start(&client_args).expect("expose client start");
    assert!(
        wait_agent_connected(&client, Duration::from_secs(5)).await,
        "expose client should register within 5s"
    );
    let client_handle = tokio::task::spawn(async move { client.join().await });

    // 4. Uploads. 100 MiB is the ceiling a vhost renders by default — the
    //    largest body a route lets through without declaring otherwise.
    let budget = Duration::from_secs(180);
    for (index, len) in [MIB, 8 * MIB, 100 * MIB].into_iter().enumerate() {
        let started = Instant::now();
        let (response, sent) = tokio::time::timeout(
            budget,
            upload_fixed(edge_listen, &format!("/upload/fixed/{index}"), len),
        )
        .await
        .unwrap_or_else(|_| panic!("{len} bytes: the upload did not finish within {budget:?}"));
        eprintln!(
            "upload: {} MiB fixed-length through the tunnel in {:.2?}",
            len / MIB,
            started.elapsed()
        );
        assert_receipt(&response, &sent, &format!("{len} bytes, fixed-length"));
    }
    let started = Instant::now();
    let (response, sent) = tokio::time::timeout(
        budget,
        upload_chunked(edge_listen, "/upload/chunked", 8 * MIB),
    )
    .await
    .expect("the chunked upload did not finish within the budget");
    eprintln!(
        "upload: 8 MiB chunked through the tunnel in {:.2?}",
        started.elapsed()
    );
    assert_receipt(&response, &sent, "8 MiB, chunked");

    // 5. The backend saw exactly these four requests, each once, each with
    //    its head intact.
    let receipts = sink.receipts();
    assert_eq!(receipts.len(), 4, "one request per upload: {receipts:?}");
    for (index, len) in [MIB, 8 * MIB, 100 * MIB].into_iter().enumerate() {
        let receipt = sink
            .receipts_for(&format!("POST /upload/fixed/{index} HTTP/1.1"))
            .pop()
            .unwrap_or_else(|| panic!("no receipt for upload {index}"));
        assert_eq!(receipt.body.bytes, len, "upload {index} arrived whole");
        assert!(
            receipt.head.contains(&format!("Host: {ROUTE_HOST}")),
            "the head arrives intact: {}",
            receipt.head
        );
    }
    let chunked = sink
        .receipts_for("POST /upload/chunked HTTP/1.1")
        .pop()
        .expect("a receipt for the chunked upload");
    assert_eq!(
        chunked.body.bytes,
        8 * MIB,
        "the chunked upload arrived whole"
    );

    edge.shutdown().await.expect("edge shutdown");
    client_handle.abort();
}
