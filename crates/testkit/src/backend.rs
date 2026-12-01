//! Test backends: TCP echo, the UDP echo family, an SSE-style timestamped-chunk backend,
//! and the upload sink.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

/// Start a simple TCP echo server; returns (bound address, JoinHandle).
pub async fn echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

/// Send a byte stream to `addr` and read back an equal-length response.
pub async fn echo_round_trip(addr: SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut sock = TcpStream::connect(addr).await?;
    sock.write_all(payload).await?;
    sock.flush().await?;
    let mut received = vec![0u8; payload.len()];
    sock.read_exact(&mut received).await?;
    Ok(received)
}

// ---------------------------------------------------------------------------
// Upload sink — a backend that receives a request body and answers with a receipt
// ---------------------------------------------------------------------------

/// A byte count and a streaming FNV-1a over the same bytes. Together they
/// tell "arrived exactly" from "arrived short, duplicated or corrupted"
/// without either side holding the body: a 100 MiB upload is two numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteTally {
    /// Bytes fed to the tally.
    pub bytes: u64,
    /// FNV-1a (64-bit) over every byte fed, in order.
    pub fnv1a: u64,
}

impl Default for ByteTally {
    fn default() -> Self {
        Self {
            bytes: 0,
            fnv1a: Self::OFFSET_BASIS,
        }
    }
}

impl ByteTally {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    /// Feeds `chunk` to the tally.
    pub fn push(&mut self, chunk: &[u8]) {
        for byte in chunk {
            self.fnv1a ^= u64::from(*byte);
            self.fnv1a = self.fnv1a.wrapping_mul(Self::PRIME);
        }
        self.bytes += chunk.len() as u64;
    }

    /// The tally as the JSON receipt the sink answers with.
    pub fn receipt(&self) -> String {
        format!(
            "{{\"bytes\":{},\"fnv1a\":\"{:016x}\"}}",
            self.bytes, self.fnv1a
        )
    }
}

/// A deterministic, non-repeating body: an xorshift stream, so a dropped,
/// duplicated or reordered run of bytes cannot cancel out in a checksum.
/// Distinct lengths are distinct streams.
#[derive(Debug, Clone)]
pub struct PatternBody {
    state: u64,
    remaining: u64,
}

impl PatternBody {
    /// A body of exactly `len` bytes.
    pub fn new(len: u64) -> Self {
        Self {
            state: len.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            remaining: len,
        }
    }

    /// Fills `buf` with the next bytes; empty once spent.
    pub fn next_chunk<'a>(&mut self, buf: &'a mut [u8]) -> &'a [u8] {
        let n = buf.len().min(self.remaining as usize);
        for slot in &mut buf[..n] {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *slot = self.state as u8;
        }
        self.remaining -= n as u64;
        &buf[..n]
    }

    /// The whole body, for clients that send it in one piece.
    pub fn into_vec(mut self) -> Vec<u8> {
        let mut out = vec![0u8; self.remaining as usize];
        let mut offset = 0;
        while offset < out.len() {
            let (_, tail) = out.split_at_mut(offset);
            let n = self.next_chunk(tail).len();
            offset += n;
        }
        out
    }
}

/// What the sink saw on one connection: the request head, and the body as a
/// backend consumes it (chunked bodies de-chunked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadReceipt {
    /// The request head as text — request line and headers, verbatim.
    pub head: String,
    /// The body that arrived behind it.
    pub body: ByteTally,
}

/// A backend that receives one HTTP upload per connection, reads it to its
/// end, and answers `200` with a JSON receipt of the body (`bytes`, `fnv1a`).
///
/// The echo backend reflects what it reads, which only works for a client
/// that reads back while it sends; an upload client that sends a whole body
/// first stalls against it. This sink writes nothing until the request is
/// fully received, so a client may simply send — the shape every real
/// upload backend has.
#[derive(Debug, Clone)]
pub struct UploadSink {
    /// Where the sink listens.
    pub addr: SocketAddr,
    receipts: Arc<Mutex<Vec<UploadReceipt>>>,
}

impl UploadSink {
    /// Every upload received so far, in arrival order.
    pub fn receipts(&self) -> Vec<UploadReceipt> {
        self.lock().clone()
    }

    /// The receipts whose request head contains `marker` (a path, a header
    /// line, a value).
    pub fn receipts_for(&self, marker: &str) -> Vec<UploadReceipt> {
        self.lock()
            .iter()
            .filter(|receipt| receipt.head.contains(marker))
            .cloned()
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<UploadReceipt>> {
        self.receipts.lock().expect("upload sink receipts")
    }
}

/// Starts the upload sink.
pub async fn upload_sink() -> UploadSink {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upload sink");
    let addr = listener.local_addr().expect("upload sink addr");
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&receipts);
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let receipts = Arc::clone(&shared);
            tokio::spawn(async move {
                if let Ok(receipt) = receive_upload(sock).await {
                    receipts.lock().expect("upload sink receipts").push(receipt);
                }
            });
        }
    });
    UploadSink { addr, receipts }
}

async fn receive_upload(sock: TcpStream) -> std::io::Result<UploadReceipt> {
    const MAX_HEAD: usize = 64 * 1024;
    let mut reader = BufReader::new(sock);

    // The head: line by line up to the blank one.
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line).await? == 0 {
            return Err(eof("the request head ended before its blank line"));
        }
        head.extend_from_slice(&line);
        if line == b"\r\n" {
            break;
        }
        if head.len() > MAX_HEAD {
            return Err(bad("the request head exceeds 64 KiB"));
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let header = |name: &str| -> Option<String> {
        head_text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_ascii_lowercase())
        })
    };

    // The body, as a backend consumes it.
    let mut body = ByteTally::default();
    if header("transfer-encoding").is_some_and(|value| value.contains("chunked")) {
        read_chunked(&mut reader, &mut body).await?;
    } else if let Some(length) = header("content-length") {
        let length = length
            .parse()
            .map_err(|_| bad("Content-Length is not a number"))?;
        read_counted(&mut reader, length, &mut body).await?;
    }

    // The receipt, then the connection's end.
    let receipt = body.receipt();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{receipt}",
        receipt.len()
    );
    let stream = reader.get_mut();
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(UploadReceipt {
        head: head_text,
        body,
    })
}

/// Reads exactly `count` bytes into the tally.
async fn read_counted(
    reader: &mut BufReader<TcpStream>,
    mut remaining: u64,
    tally: &mut ByteTally,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(eof("the body ended before all of its bytes arrived"));
        }
        tally.push(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(())
}

async fn read_line(
    reader: &mut BufReader<TcpStream>,
    what: &'static str,
) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    if reader.read_until(b'\n', &mut line).await? == 0 {
        return Err(eof(what));
    }
    Ok(line)
}

/// Reads a chunked body through its terminating `0` chunk and trailers,
/// feeding the de-chunked payload to the tally.
async fn read_chunked(
    reader: &mut BufReader<TcpStream>,
    tally: &mut ByteTally,
) -> std::io::Result<()> {
    loop {
        let line = read_line(
            reader,
            "the chunked body ended before its terminating chunk",
        )
        .await?;
        // A chunk size may carry extensions after `;`.
        let size = String::from_utf8_lossy(&line);
        let size = size.trim().split(';').next().unwrap_or_default();
        let size = u64::from_str_radix(size, 16).map_err(|_| bad("a chunk size is not hex"))?;
        if size == 0 {
            loop {
                let trailer =
                    read_line(reader, "the chunked body ended inside its trailers").await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }
        read_counted(reader, size, tally).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(bad("a chunk is not followed by CRLF"));
        }
    }
}

fn eof(what: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, what)
}

fn bad(what: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

/// Start a UDP echo server (every received datagram is echoed back verbatim to its source).
pub async fn spawn_udp_echo() -> (SocketAddr, JoinHandle<()>) {
    let sock = bind_udp("127.0.0.1:0".parse().expect("addr")).expect("bind udp echo");
    let addr = sock.local_addr().expect("udp echo addr");
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, handle)
}

/// Start a UDP echo where only the first datagram's reply is delayed.
///
/// Late-reply scenario: the first reply arrives after the session's idle
/// reclamation (dropped via the cleanup path), while subsequent datagrams are
/// answered immediately (verifying the stack stays healthy after cleanup).
pub async fn spawn_udp_echo_first_delayed(delay: Duration) -> (SocketAddr, JoinHandle<()>) {
    let sock = bind_udp("127.0.0.1:0".parse().expect("addr")).expect("bind udp echo");
    let addr = sock.local_addr().expect("udp echo addr");
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut first = true;
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if first {
                first = false;
                tokio::time::sleep(delay).await;
            }
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    (addr, handle)
}

/// UDP client: send one datagram and wait for the reply (with timeout).
pub async fn udp_round_trip_once(
    sock: &UdpSocket,
    server: SocketAddr,
    payload: &[u8],
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    sock.send_to(payload, server).await?;
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "udp round trip timeout")
        })??;
    Ok(buf[..n].to_vec())
}

/// UDP echo round trip with retries: absorbs agent startup/registration delay (each
/// retry rebuilds the session). Returns the first successful reply.
pub async fn udp_echo_round_trip(
    server: SocketAddr,
    payload: &[u8],
    overall_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + overall_timeout;
    let sock = bind_udp("127.0.0.1:0".parse().expect("addr"))?;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "udp echo stack never became ready",
            ));
        }
        match udp_round_trip_once(
            &sock,
            server,
            payload,
            remaining.min(Duration::from_secs(2)),
        )
        .await
        {
            Ok(resp) => return Ok(resp),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Bind a UDP client socket (concurrent tests need several distinct source ports).
pub async fn udp_client() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp client")
}

/// Reuse the mesh's UDP socket assembly (with buffers and other settings aligned with production).
pub fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    interflow_mesh::agent::ingress_udp::bind_udp_socket(addr)
}

// ---------------------------------------------------------------------------
// SSE-style timestamped-chunk backend (for the loss-comparison bench)
// ---------------------------------------------------------------------------

/// Chunk header size in bytes: u64 send-time nanos + u32 sequence number.
pub const CHUNK_HEADER: usize = 12;

fn chunk_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Current time in nanos relative to the in-process chunk epoch (encoded into the chunk header).
///
/// Wire contract: an encoded timestamp is always ≥ 1; 0 is reserved as the
/// "not encoded" sentinel (decoding a never-encoded, all-zero buffer yields ts == 0).
/// `elapsed()` can legitimately read 0 nanoseconds close to the epoch, hence the floor.
pub fn chunk_now_nanos() -> u64 {
    chunk_epoch().elapsed().as_nanos().max(1) as u64
}

/// Convert a nanos value back to an Instant (within the same process).
pub fn chunk_instant(nanos: u64) -> Instant {
    chunk_epoch() + Duration::from_nanos(nanos)
}

/// Encode a chunk: `[u64 send_ts_nanos (>=1)][u32 seq][padding]`.
/// `send_ts_nanos == 0` is rejected: 0 is the reserved not-encoded sentinel
/// (see [`chunk_now_nanos`]).
pub fn encode_chunk(buf: &mut [u8], seq: u32, send_ts_nanos: u64) {
    assert!(
        buf.len() >= CHUNK_HEADER,
        "chunk must be at least {CHUNK_HEADER} bytes"
    );
    assert!(
        send_ts_nanos > 0,
        "send_ts_nanos must be >= 1: 0 is the reserved not-encoded sentinel"
    );
    buf[..8].copy_from_slice(&send_ts_nanos.to_be_bytes());
    buf[8..12].copy_from_slice(&seq.to_be_bytes());
    // Fill with a fixed pattern so content integrity can be verified quickly
    for (i, b) in buf[CHUNK_HEADER..].iter_mut().enumerate() {
        *b = ((seq as usize + i) % 251) as u8;
    }
}

/// Decode a chunk header: `(send_ts_nanos, seq)`.
/// A returned ts == 0 means the buffer was never encoded (reserved sentinel).
pub fn decode_chunk(buf: &[u8]) -> (u64, u32) {
    assert!(
        buf.len() >= CHUNK_HEADER,
        "chunk must be at least {CHUNK_HEADER} bytes"
    );
    let ts = u64::from_be_bytes(buf[..8].try_into().expect("ts bytes"));
    let seq = u32::from_be_bytes(buf[8..12].try_into().expect("seq bytes"));
    (ts, seq)
}

/// Verify a chunk's padding pattern (the `(seq+i)%251` written by [`encode_chunk`]).
/// `Ok(())` = content intact; `Err(off)` = offset of the first mismatched byte in the
/// payload area (after the header).
pub fn verify_chunk_payload(buf: &[u8], seq: u32) -> Result<(), usize> {
    for (i, b) in buf[CHUNK_HEADER..].iter().enumerate() {
        if *b != ((seq as usize + i) % 251) as u8 {
            return Err(i);
        }
    }
    Ok(())
}

/// Backend phase (for the phased SSE backend).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendPhase {
    /// Normal: fixed-size sends on the ticker.
    #[default]
    Normal,
    /// Silent: stop sending but keep the connection alive (the read side keeps discarding as
    /// usual — SSE clients send no upstream data).
    Silent,
}

/// Phase-control handle for the SSE backend (cloneable; watch broadcast, all connections
/// flip simultaneously).
///
/// `burst_chunks` sets how many chunks each connection immediately sends back-to-back on a
/// Silent→Normal flip (default 0 = pure ticker recovery, identical to the unphased version).
#[derive(Clone)]
pub struct SseBackendHandle {
    tx: tokio::sync::watch::Sender<BackendPhase>,
    burst_chunks: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl SseBackendHandle {
    /// Flip the phase on all connections. A Silent→Normal flip immediately sends a burst per connection.
    pub fn set_phase(&self, phase: BackendPhase) {
        let _ = self.tx.send(phase);
    }

    /// Current phase.
    pub fn phase(&self) -> BackendPhase {
        *self.tx.borrow()
    }

    /// Set the burst chunk count for Silent→Normal recovery.
    pub fn set_burst_chunks(&self, n: usize) {
        self.burst_chunks
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }
}

/// SSE-style backend: every connection continuously sends fixed-size timestamped chunks at a
/// fixed interval (no request echo); global phase switching is available via the returned
/// handle (periodic silence/burst, for the soak gate). Per-connection seq increases
/// monotonically from 0 and is never reset across phases — the anchor for the
/// zero-corruption assertion.
pub async fn sse_backend(
    chunk_bytes: usize,
    interval: Duration,
) -> (SocketAddr, SseBackendHandle, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sse");
    let addr = listener.local_addr().expect("sse addr");
    let (tx, rx) = tokio::sync::watch::channel(BackendPhase::Normal);
    let burst_chunks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handle = SseBackendHandle {
        tx,
        burst_chunks: std::sync::Arc::clone(&burst_chunks),
    };
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut rx = rx.clone();
            let burst_chunks = std::sync::Arc::clone(&burst_chunks);
            tokio::spawn(async move {
                let mut buf = vec![0u8; chunk_bytes];
                let mut seq: u32 = 0;
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            if *rx.borrow() == BackendPhase::Normal {
                                encode_chunk(&mut buf, seq, chunk_now_nanos());
                                if sock.write_all(&buf).await.is_err() {
                                    break;
                                }
                                seq = seq.wrapping_add(1);
                            }
                        }
                        changed = rx.changed() => {
                            if changed.is_err() {
                                return; // all handles dropped: nobody controls the phase anymore
                            }
                            if *rx.borrow() == BackendPhase::Normal {
                                // Silent→Normal: immediately burst to fill the silent-window gap
                                let burst =
                                    burst_chunks.load(std::sync::atomic::Ordering::Relaxed);
                                for _ in 0..burst {
                                    encode_chunk(&mut buf, seq, chunk_now_nanos());
                                    if sock.write_all(&buf).await.is_err() {
                                        return;
                                    }
                                    seq = seq.wrapping_add(1);
                                }
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle, task)
}

#[cfg(test)]
mod upload_sink_tests {
    use super::*;

    async fn send(addr: SocketAddr, parts: &[&[u8]]) -> String {
        let mut sock = TcpStream::connect(addr).await.expect("connect the sink");
        for part in parts {
            sock.write_all(part).await.expect("send");
        }
        let mut response = String::new();
        sock.read_to_string(&mut response)
            .await
            .expect("read the receipt");
        response
    }

    /// The tally is the published FNV-1a, so both ends of a test compute
    /// the same number from the same bytes.
    #[test]
    fn the_tally_is_fnv1a() {
        let mut tally = ByteTally::default();
        assert_eq!(
            tally.fnv1a, 0xcbf2_9ce4_8422_2325,
            "the empty input's FNV-1a"
        );
        tally.push(b"foobar");
        assert_eq!(tally.fnv1a, 0x8594_4171_f739_67e8, "the reference vector");
        assert_eq!(tally.bytes, 6);
    }

    /// The sink reads a fixed-length and a chunked body to their end and
    /// tallies the payload in both — and an upload that never completes is
    /// not an upload.
    #[tokio::test]
    async fn the_sink_tallies_fixed_and_chunked_bodies() {
        let sink = upload_sink().await;
        let body: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut expected = ByteTally::default();
        expected.push(&body);

        let fixed = format!(
            "POST /fixed HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let response = send(sink.addr, &[fixed.as_bytes(), &body]).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with(&expected.receipt()), "{response}");

        // Chunked, in uneven pieces.
        let mut chunked =
            format!("POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n")
                .into_bytes();
        for piece in body.chunks(7_777) {
            chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            chunked.extend_from_slice(piece);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        let response = send(sink.addr, &[&chunked]).await;
        assert!(response.ends_with(&expected.receipt()), "{response}");

        assert_eq!(sink.receipts().len(), 2);
        assert_eq!(sink.receipts_for("POST /chunked")[0].body, expected);
        assert!(
            sink.receipts_for("POST /fixed")[0].head.contains("Host: x"),
            "the head is kept verbatim"
        );

        // A body shorter than its Content-Length never completes: the
        // connection's end is not a receipt.
        let short = format!(
            "POST /short HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len() + 1
        );
        let mut sock = TcpStream::connect(sink.addr)
            .await
            .expect("connect the sink");
        sock.write_all(short.as_bytes())
            .await
            .expect("send the head");
        sock.write_all(&body).await.expect("send the body");
        drop(sock);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(sink.receipts_for("POST /short").len(), 0);
        assert_eq!(sink.receipts().len(), 2, "nothing else was recorded");
    }
}
