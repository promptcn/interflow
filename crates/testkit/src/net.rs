//! Ephemeral-port helpers for e2e tests — two shapes, two doctrines.
//!
//! - A test that binds its OWN listener (echo backends, fixtures) never
//!   needs the port number before the socket exists: bind `:0`, read the
//!   actual address, hand it onward — zero race window
//!   ([`ephemeral_tcp_listener`]). This is the default form; the mesh e2e
//!   suite's echo servers feed the read-back port into the manifest AFTER
//!   binding.
//! - The pack model signs ports into the manifest BEFORE any listener
//!   exists (the hub reads its listen address from the signed pack), so
//!   those ports must be pre-chosen: [`free_port`] probes and releases.
//!   The release-to-consumer-bind window is INHERENT to that model — under
//!   a concurrent `:0` bind storm (a loaded parallel test run), the
//!   kernel's ephemeral allocator can hand the just-released number to
//!   another binder before the consumer's bind lands (the 2026-11-08
//!   export-parity incident). The doctrine-compliant recipe there is
//!   site-level re-roll: draw the ports, build the manifest, boot; when
//!   the boot dies (AddrInUse surfacing as the hub never becoming ready),
//!   re-draw the ports and rebuild the whole site — see the mesh e2e
//!   `site()` helpers for the reference shape.

/// Probe an unused TCP port on 127.0.0.1.
///
/// The probe socket is dropped before the number is returned: between the
/// drop and the caller's explicit bind, a concurrent `:0` binder can be
/// handed this exact number by the ephemeral allocator (see the module
/// docs). Only use this when the port must be known before any listener
/// exists — ports signed into a manifest. For listeners the test itself
/// binds, use [`ephemeral_tcp_listener`] instead; it has no window at all.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Bind a loopback TCP listener on an OS-chosen ephemeral port and return
/// it together with the actual port — the readiness doctrine for listeners
/// a test owns: the number is read FROM the live socket, so there is no
/// free-port window for the ephemeral allocator to race. Bind first, then
/// feed the returned port into manifests/endpoints.
pub async fn ephemeral_tcp_listener() -> std::io::Result<(tokio::net::TcpListener, u16)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}
