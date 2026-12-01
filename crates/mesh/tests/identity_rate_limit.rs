//! The request-level gate is IDENTITY-keyed
//! two principals sharing one loopback IP each get their own bucket, and
//! a principal over its own quota is 429'd while the other sails through.
//! Under the pre-fix IP keying this test's second half cannot pass — both
//! principals shared one bucket, which is exactly the five-month 429
//! spray the fix ends.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use interflow_mesh::hub::http::query_agents;
use interflow_mesh::hub::policy::ServerTrust;
use interflow_testkit::config::hub_config;
use interflow_testkit::spawn_hub;

fn certs() -> &'static interflow_testkit::certs::TestCerts {
    static C: std::sync::OnceLock<interflow_testkit::certs::TestCerts> = std::sync::OnceLock::new();
    C.get_or_init(|| interflow_testkit::certs::TestCerts::generate("e2e", "identity-rate-limit"))
}

/// Quota per identity for the test: small enough to exhaust in one blast.
const QUOTA: u32 = 3;

fn gated_hub_config() -> interflow_mesh::config::HubConfig {
    let mut config = hub_config(0, certs(), Vec::new());
    // The IP-keyed gates are OFF — whatever this test observes is the
    // identity-keyed request gate alone (and both principals share one
    // loopback IP, so IP keying would have them share one bucket).
    config.auth.rate_limit_per_minute = 0;
    config.auth.identity_rate_limit_per_minute = QUOTA;
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn request_gate_keys_by_identity_not_ip() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let hub = spawn_hub(gated_hub_config()).await;
    let addr = hub.local_addr().expect("the hub bound a port");
    let endpoint = addr.to_string();
    let certs = certs();
    let fingerprint =
        interflow_core::tls::sha256_of_pem_cert(&certs.server_cert_path(), "control endpoint")
            .unwrap();

    // Two principals, one loopback source IP.
    let (cert_a, key_a) = certs.named_client_cert("agent-a");
    let (cert_b, key_b) = certs.named_client_cert("agent-b");
    let trust = ServerTrust::Pinned(&fingerprint);

    // Combined QUOTA + (QUOTA - 1) = 5 calls from ONE loopback IP, every
    // one inside its own principal's quota — under IP keying (one shared
    // bucket of QUOTA) the later calls here cannot pass.
    for i in 0..QUOTA {
        query_agents(&endpoint, trust, &cert_a, &key_a)
            .await
            .unwrap_or_else(|e| panic!("principal A call {} inside quota: {e}", i + 1));
    }
    for i in 0..QUOTA - 1 {
        query_agents(&endpoint, trust, &cert_b, &key_b)
            .await
            .unwrap_or_else(|e| panic!("principal B call {} inside quota: {e}", i + 1));
    }

    // Principal A over ITS quota: 429 …
    let over = query_agents(&endpoint, trust, &cert_a, &key_a)
        .await
        .expect_err("principal A is over its own quota");
    assert!(
        over.to_string().contains("429"),
        "the denial names its status: {over}"
    );
    // … while B's LAST in-quota slot still answers — A's excess spent
    // nothing of B's bucket (no shared IP bucket).
    query_agents(&endpoint, trust, &cert_b, &key_b)
        .await
        .expect("principal B's final in-quota call answers after A's excess");
    // And B's own next call is its own over-quota 429 — B has a QUOTA,
    // not immunity.
    let over_b = query_agents(&endpoint, trust, &cert_b, &key_b)
        .await
        .expect_err("principal B is now over its own quota too");
    assert!(
        over_b.to_string().contains("429"),
        "the denial names its status: {over_b}"
    );
}
