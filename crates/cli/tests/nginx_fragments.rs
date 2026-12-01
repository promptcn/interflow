//! The rendered nginx fragments under a real nginx.
//!
//! Three gates only the real binary can give.
//!
//! `nginx -t` is the syntax gate: the set as shipped parses, every module it
//! needs is there, every certificate path resolves.
//!
//! The upload gate is the first incident, end to end. A real nginx — the
//! stream SNI dispatch, the PROXY-protocol preamble, TLS termination on the
//! internal vhost — stands in front of the real edge, the real agent and an
//! upload backend. An upload above nginx's own 1 MB default must reach the
//! backend, at the ceiling a route declares and at the one it renders by
//! default; one byte more must be answered `413` without the backend ever
//! seeing it. A rendered vhost that carried no `client_max_body_size`
//! failed exactly the second of these, and nothing but nginx knows.
//!
//! The protocol-version gate is the second incident. A public vhost serves
//! any client, and one with no TLS 1.3 to offer — Aliyun CAMS, Apache
//! HttpClient on Java 8u152 — was refused by a vhost rendered `TLSv1.3`
//! only. The handshake never completed, so nothing reached the application
//! and nothing on that side could show why. A visitor offering TLS 1.2
//! alone must be served through the same chain, one offering 1.3 alone must
//! be too, and 1.2 must be admitted on the vhost's terms only — forward
//! secrecy and AEAD, never a CBC suite. rustls offers no CBC suite, so that
//! last check drives `openssl s_client`.
//!
//! The fragments are rendered through the production renderer with a test
//! [`NginxLayout`] — loopback ports, a scratch certificate directory — so
//! what runs here is the shipped bytes down to the layout, with no text
//! edited in between.
//!
//! nginx is a system binary, not a build product: where it is not on PATH
//! the gates skip, and say so; the cipher check likewise without openssl.

#![allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs
)]

use interflow_certs::material::LoadedCa;
use interflow_certs::{CA_VALIDITY_DAYS, SanName, Validity};
use interflow_cli::render::{NginxLayout, nginx_fragment_set_in};
use interflow_expose::client::ExposeArgs;
use interflow_expose::edge::{
    ControlEndpointTls, EdgeConfig, EdgeListenerPolicy, IngressPrincipal, Route, WorkspaceTrust,
};
use interflow_identity::Manifest;
use interflow_mesh::config::{ServiceAddresses, TransportKind};
use interflow_testkit::backend::{ByteTally, PatternBody, UploadSink, upload_sink};
use interflow_testkit::certs::TestCerts;
use interflow_testkit::net::free_port;
use interflow_testkit::{EdgeHandle, spawn_edge, wait_agent_connected};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Renders the default ceiling.
const WIDE: &str = "wide.example.com";
/// Declares its own, small ceiling.
const NARROW: &str = "narrow.example.com";
const MIB: u64 = 1024 * 1024;

/// The wrapper an unprivileged nginx needs around the rendered fragments.
/// Nothing of the product is in this file: the fragments sit under the
/// prefix in their staging-tree layout, and this includes them the way the
/// operator's `nginx.conf` does.
const HARNESS: &str = "\
include /etc/nginx/modules-enabled/*.conf;
pid nginx.pid;
error_log logs/error.log warn;
events { }
stream { include nginx/stream/*.conf; }
http {
    include nginx/http/*.conf;
    access_log off;
    # nginx compiles its scratch directories in as absolute paths owned by
    # the service user; keep them under the test prefix.
    client_body_temp_path client_body_temp;
    proxy_temp_path proxy_temp;
    fastcgi_temp_path fastcgi_temp;
    uwsgi_temp_path uwsgi_temp;
    scgi_temp_path scgi_temp;
}
";

// ---------------------------------------------------------------------------
// Finding the binaries
// ---------------------------------------------------------------------------

/// `name` on PATH.
fn on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// nginx on PATH.
fn nginx_binary() -> Option<PathBuf> {
    on_path("nginx")
}

// ---------------------------------------------------------------------------
// The site: a rendered fragment set under an nginx prefix
// ---------------------------------------------------------------------------

/// A layout nginx can stand up on here and now: three loopback ports drawn
/// before nginx binds them, and certificates under the prefix.
///
/// Drawing a port and binding it later leaves a window a parallel binder
/// can take (see testkit's `net` module); the gates re-draw on that failure.
fn scratch_layout(prefix: &Path) -> NginxLayout {
    let loopback = || format!("127.0.0.1:{}", free_port());
    NginxLayout {
        internal_https_listen: loopback(),
        public_tls_listen: loopback(),
        plain_http_listen: loopback(),
        certs_dir: prefix.join("certs"),
    }
}

/// A front-proxy declaration for one ingress — the in-process edge, by its
/// two ports — serving `routes` (`host`, declared ceiling or `None`), the
/// agent egressing `web` to `backend_port`.
fn manifest_text(
    backend_port: u16,
    edge_port: u16,
    control_port: u16,
    routes: &[(&str, Option<&str>)],
) -> String {
    let mut text = format!(
        "\
        [realm]
        id = \"nginx-gate\"
        control_endpoint = \"control.example.com:{control_port}\"

        [public_tls]
        mode = \"frontend-proxy\"

        [identity]
        mode = \"offline\"
        leaf_ttl = \"90d\"

        [ingress.edge]
        workspaces = [\"main\"]
        listen = \"127.0.0.1:{edge_port}\"
        control_listen = \"127.0.0.1:{control_port}\"

        [workspace.main]

        [agent.desktop]
        workspace = \"main\"

        [[agent.desktop.services]]
        id = \"web\"
        address = \"127.0.0.1:{backend_port}\"
        "
    );
    for (host, declared) in routes {
        text.push_str(&format!(
            "\n[[route]]\nhost = \"{host}\"\nservice = \"main/desktop/web\"\n"
        ));
        if let Some(declared) = declared {
            text.push_str(&format!("max_body_size = \"{declared}\"\n"));
        }
    }
    text
}

/// Lays a rendered fragment set out under `prefix` with the harness config
/// that includes it, and issues each route host its vhost certificate.
fn write_site(
    prefix: &Path,
    layout: &NginxLayout,
    ca: &LoadedCa,
    manifest_text: &str,
    manifest: &Manifest,
) -> Result<(), String> {
    std::fs::create_dir_all(prefix.join("logs")).map_err(|e| format!("logs dir: {e}"))?;
    std::fs::create_dir_all(&layout.certs_dir).map_err(|e| format!("certs dir: {e}"))?;
    // Debian/Ubuntu ship some modules (the stream module among them) as
    // dynamic modules: the modules-enabled include in HARNESS pulls in
    // their `load_module modules/<name>.so` lines, and that path is
    // RELATIVE to the prefix — this test's scratch directory — so the
    // loader needs the system's module directory reachable from here
    // (the first v0.13.0 staging runs: `unknown directive "stream"`, then,
    // with the module package installed, `dlopen() …/modules/
    // ngx_stream_module.so failed`). Homebrew compiles the modules in and
    // has no such directory: nothing to link.
    #[cfg(unix)]
    for modules in [
        Path::new("/usr/lib/nginx/modules"),
        Path::new("/usr/lib64/nginx/modules"),
    ] {
        if modules.is_dir() {
            let _ = std::os::unix::fs::symlink(modules, prefix.join("modules"));
            break;
        }
    }
    std::fs::write(prefix.join("nginx.conf"), HARNESS).map_err(|e| format!("nginx.conf: {e}"))?;
    let sha = interflow_util::sha256_hex(manifest_text.as_bytes());
    let set = nginx_fragment_set_in(layout, manifest, &sha, None)
        .map_err(|e| format!("rendering the fragment set: {e}"))?;
    for piece in &set {
        let path = prefix.join(&piece.rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&path, &piece.body).map_err(|e| format!("{}: {e}", piece.rel))?;
    }
    for route in &manifest.route {
        let leaf = ca
            .build_server_cert(
                &[SanName::parse(&route.host).map_err(|e| format!("{}: {e}", route.host))?],
                Validity::from_now(90),
            )
            .map_err(|e| format!("{}: issuing its certificate: {e}", route.host))?;
        std::fs::write(
            layout.certs_dir.join(format!("{}.crt", route.host)),
            leaf.cert_pem,
        )
        .map_err(|e| format!("{}.crt: {e}", route.host))?;
        std::fs::write(
            layout.certs_dir.join(format!("{}.key", route.host)),
            leaf.key_pem,
        )
        .map_err(|e| format!("{}.key: {e}", route.host))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The nginx process
// ---------------------------------------------------------------------------

/// A running nginx (or one about to be tested), bound to one prefix.
struct Nginx {
    binary: PathBuf,
    prefix: PathBuf,
    child: Option<Child>,
}

impl Nginx {
    fn invoke(&self, extra: &[&str]) -> Output {
        Command::new(&self.binary)
            .arg("-p")
            .arg(format!("{}/", self.prefix.display()))
            .arg("-c")
            .arg(self.prefix.join("nginx.conf"))
            .args(extra)
            .stderr(Stdio::piped())
            .output()
            .expect("run nginx")
    }

    fn error_log(&self) -> String {
        std::fs::read_to_string(self.prefix.join("logs/error.log")).unwrap_or_default()
    }

    /// The exit status, once the process has exited.
    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.as_mut()?.try_wait().ok().flatten()
    }

    /// The syntax gate: `nginx -t` over the site.
    fn test_config(&self) -> Output {
        self.invoke(&["-t"])
    }

    /// Starts nginx in the foreground on the site and waits until `public`
    /// accepts connections. The process is the caller's: dropped, it stops.
    async fn start(
        binary: &Path,
        prefix: PathBuf,
        layout: &NginxLayout,
        public: SocketAddr,
    ) -> Result<Nginx, String> {
        let mut nginx = Nginx {
            binary: binary.to_path_buf(),
            prefix,
            child: None,
        };
        let log = std::fs::File::create(nginx.prefix.join("logs/process.log"))
            .map_err(|e| format!("process log: {e}"))?;
        let child = Command::new(binary)
            .arg("-p")
            .arg(format!("{}/", nginx.prefix.display()))
            .arg("-c")
            .arg(nginx.prefix.join("nginx.conf"))
            .arg("-g")
            .arg("daemon off;")
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| format!("process log: {e}"))?)
            .stderr(log)
            .spawn()
            .map_err(|e| format!("starting nginx: {e}"))?;
        nginx.child = Some(child);

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = nginx.exited() {
                return Err(format!(
                    "nginx exited before it listened ({status}):\n{}",
                    nginx.error_log()
                ));
            }
            let connect =
                tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(public)).await;
            if connect.is_ok_and(|connected| connected.is_ok()) {
                return Ok(nginx);
            }
            if Instant::now() > deadline {
                let process_log = std::fs::read_to_string(nginx.prefix.join("logs/process.log"))
                    .unwrap_or_default();
                return Err(format!(
                    "nginx did not listen on {public} within 10s (layout {layout:?}; prefix {}):\n\
                     error.log:\n{}\nprocess.log:\n{process_log}",
                    nginx.prefix.display(),
                    nginx.error_log()
                ));
            }
        }
    }
}

impl Drop for Nginx {
    /// Graceful first — the pid file addresses the master — then sure.
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.invoke(&["-s", "quit"]);
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if self.exited().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The expose chain behind the front proxy
// ---------------------------------------------------------------------------

/// The real edge and agent, on kernel-assigned loopback ports.
struct Chain {
    edge: EdgeHandle,
    client: tokio::task::JoinHandle<()>,
}

impl Chain {
    async fn start(backend: SocketAddr, hosts: &[&str]) -> Chain {
        let certs = TestCerts::generate("nginx-gate", "expose-test");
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
            routes: hosts
                .iter()
                .map(|host| Route {
                    host: (*host).to_string(),
                    workspace: "test".to_string(),
                    agent_id: "expose-test".to_string(),
                    service_id: "web".to_string(),
                })
                .collect(),
            listener: EdgeListenerPolicy {
                ..EdgeListenerPolicy::default()
            },
            agent_recovery_timeout: Duration::from_secs(120),
            ..EdgeConfig::default()
        };
        let edge = spawn_edge(edge_config).await;
        let hub_port = edge.control_addr().port();

        let (client_cert, client_key) = certs.client_paths();
        let client_args = ExposeArgs {
            log_name: None,
            service_addresses: ServiceAddresses::of(&[("web", backend)], &[]),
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
            "the expose client should register within 5s"
        );
        let client = tokio::task::spawn(async move {
            let _ = client.join().await;
        });
        Chain { edge, client }
    }

    async fn stop(self) {
        self.client.abort();
        let _ = self.edge.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// A site: the chain behind a real nginx
// ---------------------------------------------------------------------------

/// A site standing for a traffic gate: the expose chain behind a real nginx
/// fronting it with the rendered fragments. The caller's — `stop`ped, every
/// part of it goes.
struct Site {
    nginx: Nginx,
    chain: Chain,
    sink: UploadSink,
    ca: LoadedCa,
    /// Where nginx takes TLS from the public.
    public: SocketAddr,
    /// Where nginx takes plain HTTP.
    plain: SocketAddr,
}

impl Site {
    /// Draws the layout's ports before nginx binds them: when a parallel
    /// binder takes one first, the failure says `Address already in use` and
    /// the caller re-draws the whole site.
    async fn start(nginx: &Path, routes: &[(&str, Option<&str>)]) -> Result<Site, String> {
        let sink = upload_sink().await;
        let hosts: Vec<&str> = routes.iter().map(|(host, _)| *host).collect();
        let chain = Chain::start(sink.addr, &hosts).await;
        let text = manifest_text(
            sink.addr.port(),
            chain.edge.public_addr().port(),
            chain.edge.control_addr().port(),
            routes,
        );
        let manifest = Manifest::parse(&text).map_err(|e| format!("the gate's manifest: {e}"))?;
        let ca = LoadedCa::generate("nginx-gate", Validity::from_now(CA_VALIDITY_DAYS))
            .map_err(|e| format!("the gate's CA: {e}"))?;
        let prefix = tempfile::tempdir().unwrap().keep();
        let layout = scratch_layout(&prefix);
        write_site(&prefix, &layout, &ca, &text, &manifest)?;
        let public: SocketAddr = layout
            .public_tls_listen
            .parse()
            .map_err(|_| "the layout's public listen is not a socket address".to_owned())?;
        let plain: SocketAddr = layout
            .plain_http_listen
            .parse()
            .map_err(|_| "the layout's plain-HTTP listen is not a socket address".to_owned())?;
        let running = Nginx::start(nginx, prefix, &layout, public).await;
        let nginx = match running {
            Ok(nginx) => nginx,
            Err(failure) => {
                chain.stop().await;
                return Err(failure);
            }
        };
        Ok(Site {
            nginx,
            chain,
            sink,
            ca,
            public,
            plain,
        })
    }

    async fn stop(self) {
        self.chain.stop().await;
        drop(self.nginx);
    }
}

// ---------------------------------------------------------------------------
// Gate 1 — the syntax gate
// ---------------------------------------------------------------------------

#[test]
fn the_rendered_set_passes_nginx_t() {
    let Some(nginx) = nginx_binary() else {
        eprintln!("skipping: nginx is not on PATH");
        return;
    };
    let ca = LoadedCa::generate("nginx-gate", Validity::from_now(CA_VALIDITY_DAYS)).unwrap();

    let default_ceilings = manifest_text(8080, 8443, 16666, &[(WIDE, None), (NARROW, None)]);
    // Declared ceilings in their other spellings, the registrar tier (its
    // own stream-map entry), and a second ingress's vhost.
    let declared = manifest_text(
        8080,
        8443,
        16666,
        &[(WIDE, Some("100M")), (NARROW, Some("2m"))],
    )
    .replacen(
        "mode = \"offline\"\nleaf_ttl = \"90d\"",
        "mode = \"registrar\"\nleaf_ttl = \"12h\"\n\n[registrar]\nendpoint = \
             \"https://registrar.example.com\"",
        1,
    ) + "\n[ingress.second]\nworkspaces = [\"main\"]\nlisten = \"127.0.0.1:8444\"\ncontrol_listen = \
           \"127.0.0.1:16667\"\n";

    for (name, text) in [
        ("default ceilings", default_ceilings),
        ("declared ceilings", declared),
    ] {
        let prefix = tempfile::tempdir().unwrap().keep();
        let layout = scratch_layout(&prefix);
        let manifest = Manifest::parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        write_site(&prefix, &layout, &ca, &text, &manifest)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let nginx = Nginx {
            binary: nginx.clone(),
            prefix,
            child: None,
        };
        let tested = nginx.test_config();
        let stderr = String::from_utf8_lossy(&tested.stderr);
        assert!(
            tested.status.success() && stderr.contains("test is successful"),
            "{name}: nginx -t refused the rendered set:\n{stderr}"
        );

        // Not a vacuous pass. `nginx -T` dumps the configuration nginx just
        // validated: every directive line of every rendered fragment must be
        // in it. (An include path that matches nothing is a valid config —
        // a gate that never checked would stay green on an empty nginx.)
        let dumped = nginx.invoke(&["-T"]);
        let dumped = String::from_utf8_lossy(&dumped.stdout).into_owned();
        for piece in nginx_fragment_set_in(&layout, &manifest, "sha256:dump", None).unwrap() {
            for line in piece.body.lines().map(str::trim) {
                let is_directive = !line.is_empty()
                    && !line.starts_with('#')
                    && !line.starts_with("server {")
                    && line != "}"
                    && !line.ends_with('{');
                if is_directive {
                    assert!(
                        dumped.contains(line),
                        "{name}: {} reached the config nginx validated — {line:?} is missing from nginx -T",
                        piece.rel
                    );
                }
            }
        }
        eprintln!(
            "nginx -t: {name} — {}",
            stderr.trim().lines().next_back().unwrap_or("")
        );
    }
}

// ---------------------------------------------------------------------------
// The traffic gates
// ---------------------------------------------------------------------------

/// Runs `gate` against freshly drawn sites: the layout's ports are drawn
/// before nginx binds them, and when a parallel binder takes one first the
/// whole site is re-drawn.
async fn gated(gate: impl AsyncFn(&Path) -> Result<(), String>) {
    let Some(nginx) = nginx_binary() else {
        eprintln!("skipping: nginx is not on PATH");
        return;
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    for attempt in 0..3 {
        match gate(&nginx).await {
            Ok(()) => return,
            Err(failure) if attempt < 2 && failure.contains("Address already in use") => {
                eprintln!("a drawn port was taken before nginx bound it — re-drawing the site");
            }
            Err(failure) => panic!("{failure}"),
        }
    }
}

// Gate 2 — the upload gate

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_pass_a_real_nginx_at_the_ceiling_and_stop_one_byte_over() {
    gated(upload_gate).await;
}

async fn upload_gate(nginx: &Path) -> Result<(), String> {
    let site = Site::start(nginx, &[(WIDE, None), (NARROW, Some("2m"))]).await?;
    let outcome = uploads_through(&site.nginx, &site.sink, site.public, site.plain, &site.ca).await;
    site.stop().await;
    outcome
}

async fn uploads_through(
    nginx: &Nginx,
    sink: &UploadSink,
    public: SocketAddr,
    plain: SocketAddr,
    ca: &LoadedCa,
) -> Result<(), String> {
    let trust = reqwest::Certificate::from_pem(ca.cert_pem().as_bytes())
        .map_err(|e| format!("the gate's trust anchor: {e}"))?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(trust)
        .resolve(WIDE, public)
        .resolve(NARROW, public)
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|e| format!("the gate's HTTPS client: {e}"))?;

    // In limit: the backend receives every upload, byte for byte. 100 MiB is
    // the ceiling a vhost renders by default; 2 MiB on the route that
    // declares `2m` is the incident's own shape — more than nginx's 1 MB
    // default, less than what the backend accepts.
    let mut sent: Vec<(String, ByteTally)> = Vec::new();
    for (host, path, len) in [
        (NARROW, "/upload/declared-ceiling", 2 * MIB),
        (WIDE, "/upload/default-ceiling", 100 * MIB),
    ] {
        let started = Instant::now();
        let (status, body, tally) = upload(&client, host, path, len).await?;
        assert_eq!(
            status, 200,
            "{path}: {len} bytes to {host} must pass — {body}"
        );
        assert_eq!(
            body,
            tally.receipt(),
            "{path}: the backend's receipt must tally the body as sent"
        );
        eprintln!(
            "upload: {} MiB to {host} through nginx and the tunnel in {:.2?}",
            len / MIB,
            started.elapsed()
        );
        sent.push((format!("POST {path} HTTP/1.1"), tally));
    }

    // One byte over: the front proxy answers 413 and nothing reaches the
    // tunnel.
    for (host, path, len) in [
        (NARROW, "/upload/one-over", 2 * MIB + 1),
        (WIDE, "/upload/default-one-over", 100 * MIB + 1),
    ] {
        let (status, body, _) = upload(&client, host, path, len).await?;
        assert_eq!(
            status, 413,
            "{path}: one byte over {host}'s ceiling must be answered 413 by the front proxy — {body}"
        );
    }

    let receipts = sink.receipts();
    assert_eq!(
        receipts.len(),
        2,
        "exactly the two in-limit uploads reach the backend: {:?}",
        receipts
    );
    for (request, tally) in &sent {
        let receipt = sink
            .receipts_for(request)
            .pop()
            .unwrap_or_else(|| panic!("the backend saw no {request}"));
        assert_eq!(receipt.body, *tally, "{request} arrived byte for byte");
        let head = receipt.head.to_ascii_lowercase();
        assert!(
            head.contains("x-forwarded-for:"),
            "{request}: the front proxy restores the visitor IP — {}",
            receipt.head
        );
    }
    // The only error nginx may log is the verdict under test — the body-size
    // check refusing the two over-limit uploads. Anything else (a module
    // missing, a certificate that did not load, an upstream that failed) is
    // a fragment the real binary disagrees with. Benign teardown noise is
    // tolerated BY FAMILY, not by message: after the 413 the client side
    // closes mid-flight, and whichever socket op nginx happens to be in
    // (read/kevent, writev, …) observes the close as reset-by-peer,
    // broken-pipe or connection-abort — that is the verdict's aftermath, not
    // another verdict. The phrases are the OS strerror text inside nginx's
    // errno parentheses and arrive CAPITALIZED (`(54: Connection reset by
    // peer)` on macOS, `(104: …)` on Linux), so the family is matched
    // case-insensitively — a case-sensitive match never fires and the flake
    // comes straight back.
    let unexpected: Vec<String> = nginx
        .error_log()
        .lines()
        .filter(|line| {
            let lowered = line.to_ascii_lowercase();
            let teardown = lowered.contains("while proxying")
                && (lowered.contains("connection reset by peer")
                    || lowered.contains("broken pipe")
                    || lowered.contains("software caused connection abort"));
            !line.contains("client intended to send too large body")
                && !line.contains("[warn]")
                && !teardown
        })
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        unexpected.is_empty(),
        "the front proxy logged something other than the body-size verdicts:\n{}",
        unexpected.join("\n")
    );

    // The plain-HTTP fragment: one redirect, to the same path on HTTPS.
    let redirect = reqwest::Client::builder()
        .no_proxy()
        .resolve(WIDE, plain)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("the gate's HTTP client: {e}"))?;
    let response = redirect
        .get(format!("http://{WIDE}/some/path?q=1"))
        .send()
        .await
        .map_err(|e| format!("the plain-HTTP redirect: {e}"))?;
    assert_eq!(response.status().as_u16(), 301);
    assert_eq!(
        response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("https://wide.example.com/some/path?q=1")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Gate 3 — the protocol-version gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls12_and_tls13_only_visitors_are_served_and_12_admits_no_cbc_suite() {
    gated(tls_versions_gate).await;
}

async fn tls_versions_gate(nginx: &Path) -> Result<(), String> {
    let site = Site::start(nginx, &[(WIDE, None), (NARROW, None)]).await?;
    let outcome = tls_versions_through(&site).await;
    site.stop().await;
    outcome
}

async fn tls_versions_through(site: &Site) -> Result<(), String> {
    // Each version alone: the visitor offers nothing else, so a completed
    // handshake is that version being served — through nginx, the tunnel
    // and back, to the backend's own receipt.
    let tls12: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    for (versions, tag) in [(tls12, "1.2"), (tls13, "1.3")] {
        let client = visitor(site, versions)?;
        for host in [WIDE, NARROW] {
            let response = client
                .get(format!("https://{host}/tls-versions/{tag}"))
                .send()
                .await
                .map_err(|e| {
                    format!(
                        "a visitor offering TLS {tag} alone to {host} was not served — \
                         the vhost fragment's ssl_protocols: {e}"
                    )
                })?;
            let status = response.status().as_u16();
            let body = response
                .text()
                .await
                .map_err(|e| format!("reading the response: {e}"))?;
            assert_eq!(
                status, 200,
                "a visitor offering TLS {tag} alone to {host} must be served through nginx \
                 and the tunnel — {body}"
            );
            assert_eq!(
                body,
                ByteTally::default().receipt(),
                "TLS {tag} to {host}: the backend's receipt must answer the empty body that was sent"
            );
        }
    }
    // The backend's side of it: four requests arrived, each carrying the
    // visitor IP the front proxy restores.
    for tag in ["1.2", "1.3"] {
        let receipts = site.sink.receipts_for(&format!("GET /tls-versions/{tag} "));
        assert_eq!(
            receipts.len(),
            2,
            "both vhosts' TLS {tag} requests must reach the backend"
        );
        for receipt in &receipts {
            let head = receipt.head.to_ascii_lowercase();
            assert!(
                head.contains("x-forwarded-for:"),
                "TLS {tag}: the front proxy restores the visitor IP — {}",
                receipt.head
            );
        }
    }

    // 1.2 on the vhost's terms. rustls offers no CBC suite, so the visitor
    // here is openssl's: a handshake offering only forward-secret AEAD
    // suites must complete (the probe itself works), one offering only CBC
    // suites must not.
    let Some(openssl) = on_path("openssl") else {
        eprintln!("skipping the cipher check: openssl is not on PATH");
        return Ok(());
    };
    let forward_secret_aead = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
    let cbc = "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA";
    assert!(
        tls12_offering(&openssl, site.public, WIDE, forward_secret_aead)
            .await?
            .is_some(),
        "a TLS 1.2 handshake offering a forward-secret AEAD suite must complete — without \
         it the probe below says nothing"
    );
    assert_eq!(
        tls12_offering(&openssl, site.public, WIDE, cbc).await?,
        None,
        "a TLS 1.2 handshake offering only CBC suites must be refused — the vhost fragment's \
         ssl_ciphers"
    );
    Ok(())
}

/// A visitor that offers exactly `versions` and trusts the site's CA alone.
fn visitor(
    site: &Site,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<reqwest::Client, String> {
    let anchor = CertificateDer::from_pem_slice(site.ca.cert_pem().as_bytes())
        .map_err(|e| format!("the gate's trust anchor: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(anchor)
        .map_err(|e| format!("the gate's trust anchor: {e}"))?;
    let tls = rustls::ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .resolve(WIDE, site.public)
        .resolve(NARROW, site.public)
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("the gate's visitor: {e}"))
}

/// Offers exactly `ciphers` on a TLS 1.2 handshake with `host` through the
/// public listener: the suite nginx settled on, or `None` when the handshake
/// was refused.
async fn tls12_offering(
    openssl: &Path,
    public: SocketAddr,
    host: &str,
    ciphers: &str,
) -> Result<Option<String>, String> {
    let probe = tokio::process::Command::new(openssl)
        .args([
            "s_client",
            "-connect",
            &public.to_string(),
            "-servername",
            host,
            "-tls1_2",
            "-cipher",
            ciphers,
        ])
        .stdin(Stdio::null())
        .output();
    let output = tokio::time::timeout(Duration::from_secs(30), probe)
        .await
        .map_err(|_| format!("openssl s_client offering {ciphers} did not finish in 30s"))?
        .map_err(|e| format!("openssl s_client: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // The session block names the negotiated suite; a refused handshake
    // leaves it `(NONE)` (LibreSSL: `0000`).
    Ok(text
        .lines()
        .find_map(|line| line.trim().strip_prefix("Cipher")?.trim().strip_prefix(':'))
        .map(|rest| rest.trim())
        .filter(|negotiated| *negotiated != "(NONE)" && *negotiated != "0000")
        .map(ToOwned::to_owned))
}

/// One fixed-length POST of a pattern body. `(status, body, what was sent)`.
async fn upload(
    client: &reqwest::Client,
    host: &str,
    path: &str,
    len: u64,
) -> Result<(u16, String, ByteTally), String> {
    let body = PatternBody::new(len).into_vec();
    let mut tally = ByteTally::default();
    tally.push(&body);
    let response = client
        .post(format!("https://{host}{path}"))
        .body(body)
        .send()
        .await
        .map_err(|e| format!("{path}: {len} bytes to {host}: the request failed: {e}"))?;
    let status = response.status().as_u16();
    let text = response
        .text()
        .await
        .map_err(|e| format!("{path}: reading the response: {e}"))?;
    Ok((status, text, tally))
}
