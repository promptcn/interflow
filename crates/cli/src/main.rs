//! The unified identity-first `interflow-cli` CLI.
//!
//! Beginner surface: setup / plan / ingress run / agent run / doctor.
//! Operator surface: pack / trust / rotate / revoke / identity.

mod doctor;
mod doctor_biography;
mod doctor_link;
mod probe;
mod status;
mod upgrade;

use clap::{Parser, Subcommand, ValueEnum};
use interflow_cli::doctor_journal;
use interflow_cli::outln;
use interflow_cli::plan;
use interflow_cli::realm;
use interflow_cli::runtime;
use interflow_identity::pack::CredentialPack;
use interflow_identity::pack::sealed::{SealKey, install, seal};
use std::path::PathBuf;

/// Top-level `interflow-cli` CLI.
#[derive(Parser)]
#[command(
    name = env!("CARGO_PKG_NAME"),
    version = interflow_buildinfo::VERSION_WITH_TAG,
    about = "Identity-first tunnels: Ingress / Agent / Service / Route"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Which deployment face `setup` renders a starter for.
#[derive(Subcommand, ValueEnum, Clone, Copy)]
enum SetupFace {
    /// Public hostname → LAN service (registrar-tier starter).
    Expose,
    /// Site-to-site relay (offline-tier starter).
    Mesh,
}

/// `interflow-cli realm …` subcommands.
#[derive(Subcommand)]
enum RealmCommand {
    /// Provision a new realm in one command: deployment tree, manifest,
    /// issuer store, automatic backups, CA/policy material and the
    /// rendered dist tree (normally followed by `node install`).
    Add(RealmAddArgs),
}

#[derive(clap::Args)]
struct RealmAddArgs {
    /// Realm id — also the deployment folder name.
    realm: String,
    /// Deployments root (default `~/interflow-deployments`).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Product face the realm targets.
    #[arg(long, value_enum, default_value_t = SetupFace::Expose)]
    face: SetupFace,
    #[arg(long, default_value = "relay.example.com")]
    control_endpoint: String,
    #[arg(long, default_value = "https://registrar.example.com")]
    registrar_endpoint: String,
    #[arg(long, default_value = "app.example.com")]
    host: String,
    #[arg(long, default_value = "desktop")]
    agent: String,
    #[arg(long, default_value = "asr")]
    service: String,
    #[arg(long, default_value = "127.0.0.1:8080")]
    service_address: String,
    #[arg(long, default_value = "central")]
    hub_name: String,
    #[arg(long, default_value = "mesh.example.com:6666")]
    hub_endpoint: String,
    /// Only create the tree + manifest; skip the apply funnel.
    #[arg(long)]
    no_apply: bool,
    /// Permit a listener address another sibling deployment already
    /// declares (realms on different hosts share this machine's root).
    #[arg(long)]
    allow_address_reuse: bool,
    #[arg(long)]
    backup_dir: Option<PathBuf>,
    #[arg(long)]
    backup_recipient: Option<String>,
    #[arg(long)]
    backup_identity_out: Option<PathBuf>,
    #[arg(long)]
    no_issuer_backup: bool,
}

/// `interflow-cli audit …` subcommands.
#[derive(Subcommand)]
enum AuditCommand {
    /// Replay the hash chain across the whole ledger: every record's
    /// `record_hash` is recomputed, sequences advance, and every
    /// `previous_hash` links to the preceding record (segments in chain
    /// order, gzip segments transparent, the active file last).
    Verify {
        /// The ledger's `audit.jsonl`, or a directory containing one (a
        /// pack directory).
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Create a deployment manifest template (the single source of truth).
    Setup {
        /// Deployment face the template targets.
        #[arg(long, value_enum, default_value_t = SetupFace::Expose)]
        face: SetupFace,
        /// Realm identifier (a trust domain, e.g. `promptcn`).
        #[arg(long, default_value = "promptcn")]
        realm: String,
        /// Public control endpoint hostname (expose face).
        #[arg(long, default_value = "relay.example.com")]
        control_endpoint: String,
        /// Independent identity registrar endpoint (expose face).
        #[arg(long, default_value = "https://registrar.example.com")]
        registrar_endpoint: String,
        /// First public hostname to route (expose face).
        #[arg(long, default_value = "app.example.com")]
        host: String,
        /// Name of the first agent node (expose face; the identity; see
        /// `(internal design notes)`).
        #[arg(long, default_value = "desktop")]
        agent: String,
        /// Service id + local address for the first agent (expose face).
        #[arg(long, default_value = "asr")]
        service: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        service_address: String,
        /// Hub node name (mesh face).
        #[arg(long, default_value = "central")]
        hub_name: String,
        /// Hub dial endpoint `host:port` agents reach it at (mesh face).
        #[arg(long, default_value = "mesh.example.com:6666")]
        hub_endpoint: String,
        /// Output manifest path.
        #[arg(long, default_value = "interflow.toml")]
        out: PathBuf,
    },
    /// Provision and manage realms (one manifest + issuer store each).
    Realm {
        #[command(subcommand)]
        command: RealmCommand,
    },
    /// Validate or apply a deployment manifest.
    Plan {
        #[command(subcommand)]
        command: PlanCommand,
    },
    /// Stream-proposal queue (approve/reject from the issuer machine).
    Proposals {
        #[command(subcommand)]
        command: ProposalsCommand,
    },
    /// Stream-level planned unavailability: pause one stream (stop its
    /// listener, release its port) or resume it. Idempotent.
    Stream {
        #[command(subcommand)]
        command: StreamCommand,
    },
    /// Node-level planned unavailability: declare a leg's coming absence
    /// expected (no accidental-death signals), or lift the declaration.
    /// The declaration also lifts itself when the node rejoins.
    Maintenance {
        #[command(subcommand)]
        command: MaintenanceCommand,
    },
    /// Run an ingress from a Credential Pack.
    Ingress {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Run an agent from a Credential Pack.
    Agent {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Install a node pack onto this server (idempotent; re-run = upgrade).
    Node {
        #[command(subcommand)]
        command: NodeOp,
    },
    /// Deployment-copy lifecycle on THIS machine — the machine-local verb
    /// the GUI's list never had: forget archives this machine's copy of a
    /// deployment (never deletes it; the realm's source original lives on
    /// the operator machine).
    Deployment {
        #[command(subcommand)]
        command: DeploymentOp,
    },
    /// The fleet's steady state: capture a snapshot from the running hub,
    /// diff two captures (the upgrade acceptance reading).
    Status {
        #[command(subcommand)]
        command: status::StatusCommand,
    },
    /// Inspect and manage Credential Packs.
    Pack {
        #[command(subcommand)]
        command: PackCommand,
    },
    /// Machine-local upgrade: swap a binary this machine runs and gate on
    /// the fleet reading it come back (exit code is the acceptance).
    Upgrade {
        #[command(subcommand)]
        command: upgrade::UpgradeCommand,
    },
    /// Export the realm Trust Bundle (public verification material).
    Trust {
        /// Pack whose trust material to export.
        #[arg(long)]
        pack: PathBuf,
        /// Output directory.
        #[arg(long, default_value = "trust-bundle")]
        out: PathBuf,
    },
    /// Inspect the identity a credential pack carries.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Verify an audit ledger (hash chain across the active file and all
    /// sealed segments, gzip segments included).
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Diagnose identity, trust, routes, and connectivity in product terms.
    Doctor {
        #[command(subcommand)]
        command: doctor::DoctorCommand,
    },
    /// Rotate a node credential (issues the next pack generation).
    Rotate {
        /// Manifest describing the deployment.
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        /// Issuer store directory (operator machine only).
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// Node to rotate: `ingress/<name>` or `agent/<name>`.
        node: String,
        /// Existing pack directory (reads the current generation).
        #[arg(long)]
        pack: Option<PathBuf>,
        /// Output pack directory.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Rebind the issuer store to this manifest when it is already bound
        /// to another one (same realm). Only for the same deployment after a
        /// move/rename — separate scenarios get their own realm + store.
        #[arg(long)]
        issuer_allow_shared: bool,
    },
    /// Revoke a credential by pack digest (records a deny entry + CRL).
    Revoke {
        /// Issuer store directory (operator machine only).
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// The pack (directory) to revoke.
        #[arg(long)]
        pack: PathBuf,
        /// Also revoke the node-owned renewal ledger this pack's
        /// `state/credentials` points at — the serial a RUNNING node
        /// authenticates with. The ledger follows the node across pack
        /// generations, so revoking it evicts and locks out the live node:
        /// this is the explicit "kill the node's runtime credential" intent.
        /// Without the flag a revoked pack (current, archived or `.previous`)
        /// only ever denies its own bootstrap identities.
        #[arg(long)]
        include_active_credentials: bool,
        /// Revocation reason — recorded in the deny list AND carried as the
        /// CRL's RFC 5280 reason code, so a leak emergency is
        /// distinguishable from a planned retirement downstream.
        #[arg(long, value_enum, default_value_t = RevokeReason::KeyCompromise)]
        reason: RevokeReason,
        /// Deployment manifest — when given, revoke's finisher pushes the
        /// fresh CRLs to the hub's control plane (`PUT /crls`): the hub
        /// hot-swaps its verification plane and rejects the revoked
        /// credentials within seconds, no restart. Without it the push is
        /// skipped and the remaining steps are narrated honestly.
        #[arg(long, short = 'm')]
        manifest: Option<PathBuf>,
    },
    /// Manage the issuer store's encrypted backup (the deployment's entire
    /// signing capability — realm CA, workspace CAs, policy key, deny list).
    /// Every store change checkpoints automatically once configured; these
    /// commands configure, inspect, and recover.
    Issuer {
        #[command(subcommand)]
        command: IssuerCommand,
    },
}

/// The RFC 5280-aligned revocation reasons `revoke` records.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum RevokeReason {
    /// Credential or key compromise — the leak-emergency default.
    #[value(name = "key-compromise")]
    KeyCompromise,
    /// The node was retired / decommissioned.
    #[value(name = "cessation-of-operation")]
    CessationOfOperation,
    /// Replaced by a newer credential (what rotation records).
    #[value(name = "superseded")]
    Superseded,
    /// Administrative removal, no RFC severity.
    #[value(name = "unspecified")]
    Unspecified,
}

impl RevokeReason {
    const fn as_reason(self) -> &'static str {
        match self {
            Self::KeyCompromise => "key-compromise",
            Self::CessationOfOperation => "cessation-of-operation",
            Self::Superseded => "superseded",
            Self::Unspecified => "unspecified",
        }
    }
}

/// `interflow-cli issuer …` subcommands.
#[derive(Subcommand)]
enum IssuerCommand {
    /// Backup lifecycle: configure, checkpoint, inspect, rekey.
    Backup {
        #[command(subcommand)]
        command: IssuerBackupCommand,
    },
    /// Decrypt + fully parse a backup archive (no restore): the pre-recovery
    /// health check. Needs the offline recovery identity.
    Verify {
        /// Backup archive to inspect.
        #[arg(long)]
        backup: PathBuf,
        /// Path to the recovery identity file (`-` reads stdin).
        #[arg(long)]
        identity: String,
    },
    /// Restore an issuer store from a backup into a fresh directory and
    /// validate every CA, the policy key, and the deny list.
    Restore {
        /// Backup archive to restore.
        #[arg(long)]
        backup: PathBuf,
        /// Path to the recovery identity file (`-` reads stdin).
        #[arg(long)]
        identity: String,
        /// Fresh target directory (must be empty or absent — a live store is
        /// never overwritten).
        #[arg(long)]
        to: PathBuf,
    },
}

#[derive(Subcommand)]
enum IssuerBackupCommand {
    /// Configure backups for a store that has none (one-time). Generates an
    /// offline identity unless `--recipient` supplies a pre-generated one.
    Init {
        /// Issuer store directory.
        #[arg(long, default_value = "issuer")]
        dir: PathBuf,
        /// Directory the versioned backups land in (default: `<dir>-backups`).
        #[arg(long)]
        backup_dir: Option<PathBuf>,
        /// age recipient (age1...) for operators who pre-generate their key —
        /// then no secret ever touches this machine.
        #[arg(long)]
        recipient: Option<String>,
        /// Also write the generated recovery identity to this path.
        #[arg(long)]
        identity_out: Option<PathBuf>,
        /// Versions to keep.
        #[arg(long, default_value_t = interflow_identity::backup::DEFAULT_RETENTION)]
        retention: u32,
    },
    /// Force a checkpoint now (belt-and-braces; mutations already do).
    Now {
        /// Issuer store directory.
        #[arg(long, default_value = "issuer")]
        dir: PathBuf,
    },
    /// Show configuration, version inventory, and whether the newest backup
    /// matches the store as it stands.
    Status {
        /// Issuer store directory.
        #[arg(long, default_value = "issuer")]
        dir: PathBuf,
    },
    /// Replace the encryption key: prints a new one-time identity, keeps the
    /// backup directory and retention, checkpoints immediately. Old backups
    /// stay readable by the OLD identity only.
    Rekey {
        /// Issuer store directory.
        #[arg(long, default_value = "issuer")]
        dir: PathBuf,
        /// Also write the new recovery identity to this path.
        #[arg(long)]
        identity_out: Option<PathBuf>,
    },
    /// Move the backup target directory (e.g. onto a second medium): keeps
    /// the encryption key and retention, checkpoints into the new directory
    /// immediately. Prior versions stay in the old directory, readable by
    /// the same recovery identity.
    Relocate {
        /// Issuer store directory.
        #[arg(long, default_value = "issuer")]
        dir: PathBuf,
        /// New directory the versioned backups land in.
        #[arg(long)]
        backup_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Start this node from a Credential Pack directory (a node is an
    /// identity, not a machine — a machine can run any number of them).
    Run {
        /// Credential Pack directory (or install a sealed pack first).
        #[arg(long)]
        pack: PathBuf,
    },
}

#[derive(Subcommand)]
enum NodeOp {
    /// Install a Credential Pack (directory or `.iflowpack`) into the server
    /// layout, write + enable its systemd unit and probe readiness.
    Install {
        /// Pack source: a rendered pack directory or a sealed `.iflowpack`.
        #[arg(long)]
        pack: PathBuf,
        /// Install root (system paths require root).
        #[arg(long, default_value = interflow_cli::render::DEFAULT_INSTALL_ROOT)]
        root: PathBuf,
        /// Service user the unit runs as.
        #[arg(long, default_value = interflow_cli::render::INSTALL_USER)]
        user: String,
        /// Read the passphrase interactively (sealed packs; env
        /// INTERFLOW_PACK_PASSPHRASE always works).
        #[arg(long)]
        passphrase: bool,
        /// Restart OTHER units found still running a replaced engine
        /// binary after this install (换盘不换进程 detection) — the
        /// DEFAULT: a unit on a swapped disk has no reason to keep
        /// running the old bytes. Kept as an accepted no-op for command
        /// history from before the default flipped.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        restart_units: bool,
        /// Do NOT restart other units found still running a replaced
        /// engine binary — the explicit opt-out; the findings are printed
        /// with the exact restart commands instead.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        no_restart_units: bool,
        /// Allow installing a pack whose generation is LOWER than the
        /// target's current install — the deliberate, typed rollback path
        /// (the policy anti-rollback may still refuse the older material
        /// at the next start).
        #[arg(long)]
        allow_downgrade: bool,
    },
    /// Retire one installed node: disable + remove its unit and archive the
    /// pack directory (never deleted). The explicit inverse of install —
    /// orphans it names (and `doctor host`) race for ports at the next
    /// boot until retired.
    Retire {
        /// The INSTALLED pack directory to retire (e.g.
        /// /srv/interflow/packs/hub-promptcn, or a path relative to --root).
        #[arg(long)]
        pack: PathBuf,
        /// Install root (system paths require root).
        #[arg(long, default_value = interflow_cli::render::DEFAULT_INSTALL_ROOT)]
        root: PathBuf,
    },
    /// Append a node to the manifest — structured and non-destructive
    /// (comments and layout stay; the edited manifest must pass the full
    /// validation funnel before anything is written).
    Add {
        /// Node to add: `agent/<name>`, `ingress/<name>` or `hub/<name>`.
        node: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        /// Agent workspace (default: the manifest's sole workspace, else
        /// `default`).
        #[arg(long)]
        workspace: Option<String>,
        /// Expose service `id:address`, repeatable (e.g. asr:127.0.0.1:8080).
        #[arg(long = "service")]
        service: Vec<String>,
        /// Mesh listen rule `name:listen:remote@target-agent`, repeatable;
        /// prefix `udp/` for UDP (listen/remote are IPv4 host:port — IPv6
        /// or idle_timeout_secs tuning belong in the manifest itself).
        #[arg(long = "mesh-ingress")]
        mesh_ingress: Vec<String>,
        /// Mesh serve rule `name:host:port` or `name:ip/prefix`, repeatable;
        /// prefix `udp/` for UDP.
        #[arg(long = "mesh-egress")]
        mesh_egress: Vec<String>,
        /// Workspaces this ingress serves, comma-separated (ingress only).
        #[arg(long, value_delimiter = ',')]
        ingress_workspaces: Vec<String>,
        /// Hub dial endpoint `host:port` (hub only).
        #[arg(long)]
        endpoint: Option<String>,
    },
}

/// The operator's stream-proposal queue face (kube-CSR shape: nodes
/// propose via their GUIs; the mint stays with whoever holds the issuer
/// store — this machine).
#[derive(Subcommand)]
enum ProposalsCommand {
    /// List the hub's queue (pending + recently decided).
    List {
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
    /// Approve: edit the manifest (the single source of truth), apply
    /// (mint + publish), and record the decision at the hub.
    Approve {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        #[arg(long)]
        issuer_allow_shared: bool,
    },
    /// Reject with a reason (the requester's GUI shows it as the receipt).
    Reject {
        #[arg(long)]
        id: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
}

/// The stream-level planned-unavailability verbs (symmetric, idempotent).
#[derive(Subcommand)]
enum StreamCommand {
    /// Pause one stream: the node stops its listener and releases the
    /// port (e.g. to lend 127.0.0.1:11434 to a local process). Survives
    /// node restarts; only `stream resume` lifts it.
    Pause {
        /// The node whose stream to pause (bare name or qualified
        /// `tenant/agent`).
        #[arg(long)]
        agent: String,
        /// The stream (ingress rule) name.
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
    /// Resume one paused stream (the only unpause).
    Resume {
        /// The node whose stream to resume.
        #[arg(long)]
        agent: String,
        /// The stream (ingress rule) name.
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
}

/// The node-level planned-unavailability verbs (symmetric, idempotent).
#[derive(Subcommand)]
enum MaintenanceCommand {
    /// Declare a node under maintenance: its absence is expected, not an
    /// accident — no eviction accounting, probe windows exempt. Lifts
    /// itself when the node rejoins.
    On {
        /// The node (bare name or qualified `tenant/agent`).
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
    /// Lift a maintenance declaration explicitly (the rejoined-node path
    /// lifts it automatically).
    Off {
        /// The node (bare name or qualified `tenant/agent`).
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
    },
}

#[derive(Subcommand)]
enum PlanCommand {
    /// Check the manifest without changing anything.
    Validate {
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
    },
    /// Show what the next `plan apply` would change: the declaration vs
    /// the exact text of the last applied state, with the change
    /// classification on top — the same fork decision apply takes, read
    /// against the same output tree (pack-tree freshness, local watermarks).
    /// Nothing is minted or dialed.
    Diff {
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// The output root `plan apply` renders into — probed for pack-tree
        /// freshness and watermark divergence (the same default as apply).
        #[arg(long, default_value = "dist")]
        out: PathBuf,
    },
    /// Issue identities + packs + node configs from the manifest.
    Apply {
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        /// Issuer store directory (created if missing; keep it secret).
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// Output root for packs and proxy configs.
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// Rebind the issuer store to this manifest when it is already bound
        /// to another one (same realm). Only for the same deployment after a
        /// move/rename — separate scenarios get their own realm + store.
        #[arg(long)]
        issuer_allow_shared: bool,
        /// Directory the issuer store's encrypted backup versions land in
        /// (default: `<issuer>-backups`, configured once on first apply).
        #[arg(long)]
        backup_dir: Option<PathBuf>,
        /// Use this age recipient (age1...) for backups instead of
        /// generating a new offline identity (pre-generated keys).
        #[arg(long)]
        backup_recipient: Option<String>,
        /// Also write the one-time generated recovery identity to this path
        /// (e.g. a mounted USB stick) instead of only printing it.
        #[arg(long)]
        backup_identity_out: Option<PathBuf>,
        /// Leave the issuer store without automatic backups (CI, throwaway
        /// stores) — `doctor issuer` keeps flagging it.
        #[arg(long)]
        no_issuer_backup: bool,
        /// Skip the no-op gate and re-render every pack even when the
        /// manifest is unchanged — the explicit exit for pack-format
        /// retirements and renderer-vintage refreshes. The policy
        /// generation still mints above every watermark (no reset).
        #[arg(long)]
        force_rerender: bool,
    },
    /// Produce one host's minimal staging tree — verified bin/, the host's
    /// validated pack, its nginx fragments (ingress), install.sh, a
    /// per-file sha256 manifest and a deterministic tar — everything a
    /// server needs, nothing it does not. `install.sh --verify-staging`
    /// on the target checks the transfer before anything installs.
    Stage {
        /// The host to stage for: agent/<name>, ingress/<name> or
        /// hub/<name>, as declared in the manifest.
        #[arg(long)]
        host: String,
        /// Additional nodes staged into the SAME tree (repeatable) — one
        /// physical machine hosting several nodes (e.g. an ingress edge and
        /// a hub) stages one tree: bin/ and install.sh once, every node's
        /// pack, the nginx fragment union.
        #[arg(long = "with")]
        with: Vec<String>,
        #[arg(long, default_value = "interflow.toml")]
        manifest: PathBuf,
        /// Issuer store directory (read-only — the freshness gate's
        /// baseline; staging is refused while the next apply would
        /// re-render packs).
        #[arg(long, default_value = "issuer")]
        issuer: PathBuf,
        /// The dist root `plan apply` rendered (pack + nginx source).
        #[arg(long, default_value = "dist")]
        out: PathBuf,
        /// Directory holding the built engine binaries; a
        /// build-manifest.*.json record is consumed and verified when
        /// present (exact canonical names otherwise).
        #[arg(long, default_value = "artifacts")]
        artifacts: PathBuf,
        /// Staging output directory (default: stage/<kind>-<node>).
        #[arg(long)]
        to: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PackCommand {
    /// Seal a pack directory into a distributable `.iflowpack`.
    Seal {
        #[arg(long)]
        pack: PathBuf,
        /// Output file (default: beside the pack directory,
        /// `<pack dir name>.iflowpack`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Passphrase (reads INTERFLOW_PACK_PASSPHRASE, then prompts).
        #[arg(long)]
        passphrase: bool,
        /// Generate a 144-bit passphrase, seal with it, print it once —
        /// skips the prompt entirely.
        #[arg(long)]
        generate_passphrase: bool,
        /// age recipient (age1...) instead of a passphrase.
        #[arg(long)]
        recipient: Option<String>,
    },
    /// Install (decrypt + validate) a sealed pack.
    Install {
        #[arg(long)]
        sealed: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Passphrase (reads INTERFLOW_PACK_PASSPHRASE, then prompts).
        #[arg(long)]
        passphrase: bool,
    },
    /// Load and fully validate a pack (digests, identity, policy).
    Inspect {
        #[arg(long)]
        pack: PathBuf,
    },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Show the product identity of a pack (add --expert for X.509 detail).
    Inspect {
        #[arg(long)]
        pack: PathBuf,
        #[arg(long)]
        expert: bool,
    },
    /// Force one renewal cycle for diagnostics.
    Renew {
        #[arg(long)]
        pack: PathBuf,
    },
}

#[derive(Subcommand)]
enum DeploymentOp {
    /// Forget this machine's copy of one deployment: archive the folder as
    /// `.retired-<name>-<timestamp>` beside itself — never deleted, regret
    /// = move it back. The explicit inverse of open/import, symmetric with
    /// `node retire` as install's inverse. Sealed imports, managed packs
    /// and running nodes on this machine are untouched.
    Forget {
        /// The deployment folder (e.g. ~/interflow-deployments/<realm>).
        path: PathBuf,
        /// Allow forgetting a tree that looks like the source original (an
        /// issuer store with a configured backup) — the deliberate, typed
        /// operator-tree retirement path. Verify the store's backups
        /// restore elsewhere first.
        #[arg(long)]
        allow_operator: bool,
    },
}

#[tokio::main]
async fn main() -> interflow_core::error::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Setup {
            face,
            realm,
            control_endpoint,
            registrar_endpoint,
            host,
            agent,
            service,
            service_address,
            hub_name,
            hub_endpoint,
            out,
        } => {
            if out.exists() {
                return Err(interflow_core::error::InterflowError::config(format!(
                    "{} already exists — refusing to overwrite a live manifest",
                    out.display()
                )));
            }
            let template = match face {
                SetupFace::Expose => plan::setup_template(
                    &realm,
                    &control_endpoint,
                    &registrar_endpoint,
                    &host,
                    &agent,
                    &service,
                    &service_address,
                ),
                SetupFace::Mesh => plan::setup_mesh_template(&realm, &hub_name, &hub_endpoint),
            };
            std::fs::write(&out, template)?;
            outln!("Manifest template written to {}", out.display());
            outln!("Next:");
            match face {
                SetupFace::Expose => {
                    outln!(
                        "  1. edit {} (or append nodes: interflow-cli node add agent/<name> --service id:address)",
                        out.display()
                    );
                    outln!("  2. interflow-cli plan apply --manifest {}", out.display());
                }
                // The skeleton ships no placeholder agent — the first node
                // add is what makes the mesh manifest deployable.
                SetupFace::Mesh => {
                    outln!(
                        "  1. service side:   interflow-cli node add agent/<name> --mesh-egress <rule>:127.0.0.1:8080"
                    );
                    outln!(
                        "     connect side:   interflow-cli node add agent/<name> --mesh-ingress <rule>:127.0.0.1:8080:127.0.0.1:8080@<peer>"
                    );
                    outln!("  2. interflow-cli plan apply --manifest {}", out.display());
                }
            }
            Ok(())
        }
        Command::Realm { command } => match command {
            RealmCommand::Add(args) => {
                let opts = realm::RealmAdd {
                    realm: args.realm,
                    root: args.root.unwrap_or_else(realm::default_root),
                    face: match args.face {
                        SetupFace::Expose => realm::RealmFace::Expose,
                        SetupFace::Mesh => realm::RealmFace::Mesh,
                    },
                    control_endpoint: args.control_endpoint,
                    registrar_endpoint: args.registrar_endpoint,
                    host: args.host,
                    agent: args.agent,
                    service: args.service,
                    service_address: args.service_address,
                    hub_name: args.hub_name,
                    hub_endpoint: args.hub_endpoint,
                    apply: !args.no_apply,
                    allow_address_reuse: args.allow_address_reuse,
                    backup: plan::BackupInitOptions {
                        skip: args.no_issuer_backup,
                        recipient: args.backup_recipient,
                        backup_dir: args.backup_dir,
                        identity_out: args.backup_identity_out,
                    },
                };
                for line in realm::add(&opts).await? {
                    outln!("{line}");
                }
                Ok(())
            }
        },
        Command::Plan { command } => match command {
            PlanCommand::Validate { manifest } => {
                for line in plan::validate(&manifest)? {
                    outln!("{line}");
                }
                Ok(())
            }
            PlanCommand::Diff {
                manifest,
                issuer,
                out,
            } => {
                for line in plan::diff(&manifest, &issuer, &out).await? {
                    outln!("{line}");
                }
                Ok(())
            }
            PlanCommand::Apply {
                manifest,
                issuer,
                out,
                issuer_allow_shared,
                backup_dir,
                backup_recipient,
                backup_identity_out,
                no_issuer_backup,
                force_rerender,
            } => {
                let backup = plan::BackupInitOptions {
                    skip: no_issuer_backup,
                    recipient: backup_recipient,
                    backup_dir,
                    identity_out: backup_identity_out,
                };
                for line in plan::apply(
                    &manifest,
                    &issuer,
                    &out,
                    issuer_allow_shared,
                    &backup,
                    force_rerender,
                )
                .await?
                .lines
                {
                    outln!("{line}");
                }
                Ok(())
            }
            PlanCommand::Stage {
                host,
                with,
                manifest,
                issuer,
                out,
                artifacts,
                to,
            } => {
                for line in plan::stage::stage(&plan::stage::StageOptions {
                    host,
                    with,
                    manifest,
                    issuer,
                    out,
                    artifacts,
                    to,
                })
                .await?
                .lines
                {
                    outln!("{line}");
                }
                Ok(())
            }
        },
        Command::Proposals { command } => match command {
            ProposalsCommand::List { manifest, issuer } => {
                match plan::list_proposals(&manifest, &issuer).await? {
                    None => outln!("the manifest names no hub endpoint"),
                    Some(list) if list.is_empty() => outln!("queue empty — no proposals"),
                    Some(list) => {
                        for p in list {
                            let status = match &p.status {
                                interflow_mesh::hub::proposals::StoredStatus::Pending => {
                                    "pending".to_string()
                                }
                                interflow_mesh::hub::proposals::StoredStatus::Approved {
                                    generation,
                                } => format!("approved (gen {generation})"),
                                interflow_mesh::hub::proposals::StoredStatus::Rejected {
                                    reason,
                                } => format!("rejected ({reason})"),
                            };
                            outln!(
                                "{}  [{}]  {} wants → {} @ {} (listen {}, rule {})",
                                p.id,
                                status,
                                p.requester,
                                p.rule.target_agent,
                                p.rule.remote_addr,
                                p.rule.listen,
                                p.rule.name
                            );
                        }
                    }
                }
                Ok(())
            }
            ProposalsCommand::Approve {
                id,
                manifest,
                issuer,
                out,
                issuer_allow_shared,
            } => {
                let report =
                    plan::approve_proposal(&manifest, &issuer, &out, &id, issuer_allow_shared)
                        .await?;
                for line in report.lines {
                    outln!("{line}");
                }
                Ok(())
            }
            ProposalsCommand::Reject {
                id,
                reason,
                manifest,
                issuer,
            } => {
                plan::reject_proposal(&manifest, &issuer, &id, &reason).await?;
                outln!("rejected {id}: {reason}");
                Ok(())
            }
        },
        Command::Ingress { command } => match command {
            NodeCommand::Run { pack } => runtime::run_ingress(&pack).await,
        },
        Command::Agent { command } => match command {
            NodeCommand::Run { pack } => runtime::run_agent(&pack).await,
        },
        Command::Node { command } => match command {
            NodeOp::Install {
                pack,
                root,
                user,
                passphrase,
                restart_units: _,
                no_restart_units,
                allow_downgrade,
            } => {
                let pass = read_passphrase(passphrase).ok();
                let report = interflow_cli::node_install::install(
                    &interflow_cli::node_install::NodeInstall {
                        pack,
                        root,
                        user,
                        passphrase: pass,
                        restart_stale_units: !no_restart_units,
                        allow_downgrade,
                    },
                )?;
                outln!(
                    "✔ installed {} node {} → {}{}",
                    report.kind.as_str(),
                    report.node,
                    report.installed_to.display(),
                    if report.upgraded {
                        "  (upgraded; previous kept as .previous)"
                    } else {
                        ""
                    },
                );
                outln!("  unit: {}", report.unit_path.display());
                if report.service_started {
                    outln!("  service: started (systemd, ready)");
                } else {
                    outln!("  service: not managed (non-system layout) — start manually if needed");
                }
                // The engine's own boot narration, restated: the serving
                // line precedes ready; the watcher's first tick trails it
                // by up to one interval — install already waited for it.
                if report.service_started {
                    if let Some(line) = &report.boot.serving_line {
                        outln!("  boot: {line}");
                    }
                    if let Some(line) = &report.boot.watcher_line {
                        outln!("        {line}");
                    } else {
                        outln!(
                            "  · watcher first tick not seen within 15s — check later: \
                             journalctl -u {} | grep 'watcher armed'",
                            report.unit_path.file_name().map_or_else(
                                || report.unit_path.display().to_string(),
                                |n| n.to_string_lossy().into_owned()
                            )
                        );
                    }
                }
                if !report.stale_processes.is_empty() {
                    outln!(
                        "⚠ {} running process(es) still use the OLD disk (binary replaced \
                         underneath them) — a unit on a swapped disk has no reason to keep \
                         running the old bytes:",
                        report.stale_processes.len()
                    );
                    for finding in &report.stale_processes {
                        outln!("  · {}", finding.describe());
                    }
                    if report.restarted_units.is_empty() {
                        let mut targets: Vec<&str> = report
                            .stale_processes
                            .iter()
                            .filter_map(|f| f.restart_target())
                            .collect();
                        targets.sort_unstable();
                        targets.dedup();
                        if targets.is_empty() {
                            outln!(
                                "  no product unit owns the stale process(es) — restart \
                                 manually (see the pid(s) above)"
                            );
                        } else {
                            let commands: Vec<String> = targets
                                .iter()
                                .map(|u| format!("systemctl restart {u}"))
                                .collect();
                            outln!(
                                "  not restarted (--no-restart-units) — do it now: {}",
                                commands.join(" && ")
                            );
                        }
                    } else {
                        outln!(
                            "  ✔ restarted onto the new disk: {}",
                            report.restarted_units.join(", ")
                        );
                    }
                }
                if !report.host_findings.is_empty() {
                    outln!(
                        "⚠ host reconciliation: {} leftover(s) no installed set or signed \
                         roster accounts for:",
                        report.host_findings.len()
                    );
                    for finding in &report.host_findings {
                        outln!("  {}", finding.describe());
                    }
                }
                Ok(())
            }
            NodeOp::Retire { pack, root } => {
                // A relative --pack resolves against the install root's
                // packs/ directory — the shape the reconciliation output
                // hands the operator (`node retire --pack packs/hub-x`).
                let pack = if pack.is_absolute() {
                    pack
                } else {
                    root.join(&pack)
                };
                let report = interflow_cli::node_install::retire(
                    &interflow_cli::node_install::NodeRetire {
                        pack,
                        root: root.clone(),
                    },
                )?;
                outln!("✔ retired {} node {}", report.kind.as_str(), report.node,);
                if report.unit_disabled {
                    outln!("  unit: stopped and disabled (systemd)");
                }
                if report.unit_removed {
                    outln!("  unit file: removed (daemon-reloaded)");
                } else {
                    outln!("  unit file: none was present");
                }
                outln!("  pack: archived to {}", report.archived_to.display());
                // The sweep after the sweep: anything the retirement left
                // behind is named while the operator is looking.
                let unit_dir =
                    if root == std::path::Path::new(interflow_cli::render::DEFAULT_INSTALL_ROOT) {
                        std::path::PathBuf::from("/etc/systemd/system")
                    } else {
                        root.join("systemd")
                    };
                let findings = interflow_cli::host_reconcile::scan(&unit_dir, &root.join("realms"));
                if !findings.is_empty() {
                    outln!("⚠ host reconciliation: leftovers remain:");
                    for finding in &findings {
                        outln!("  {}", finding.describe());
                    }
                }
                Ok(())
            }
            NodeOp::Add {
                node,
                manifest,
                workspace,
                service,
                mesh_ingress,
                mesh_egress,
                ingress_workspaces,
                endpoint,
            } => {
                let (kind, name) = plan::AddNodeKind::parse(&node)?;
                let spec = plan::AddNodeSpec {
                    kind,
                    node: name,
                    workspace,
                    services: service
                        .iter()
                        .map(|token| parse_service_flag(token))
                        .collect::<interflow_core::error::Result<Vec<_>>>()?,
                    mesh_ingress: mesh_ingress
                        .iter()
                        .map(|token| parse_mesh_ingress_flag(token))
                        .collect::<interflow_core::error::Result<Vec<_>>>()?,
                    mesh_egress: mesh_egress
                        .iter()
                        .map(|token| parse_mesh_egress_flag(token))
                        .collect::<interflow_core::error::Result<Vec<_>>>()?,
                    ingress_workspaces,
                    hub_endpoint: endpoint,
                };
                let outcome = plan::add_node(&manifest, &spec)?;
                outln!(
                    "✔ {} appended to {} (pack: packs/{}, backup: {}.bak)",
                    node,
                    manifest.display(),
                    outcome.pack_dir_name,
                    manifest.display()
                );
                outln!(
                    "Next: interflow-cli plan apply --manifest {}",
                    manifest.display()
                );
                Ok(())
            }
        },
        Command::Stream { command } => match command {
            StreamCommand::Pause {
                agent,
                name,
                manifest,
                issuer,
            } => {
                interflow_cli::streams::stream_pause_resume(&manifest, &issuer, &agent, &name, true)
                    .await
            }
            StreamCommand::Resume {
                agent,
                name,
                manifest,
                issuer,
            } => {
                interflow_cli::streams::stream_pause_resume(
                    &manifest, &issuer, &agent, &name, false,
                )
                .await
            }
        },
        Command::Maintenance { command } => match command {
            MaintenanceCommand::On {
                agent,
                manifest,
                issuer,
            } => interflow_cli::streams::maintenance_on_off(&manifest, &issuer, &agent, true).await,
            MaintenanceCommand::Off {
                agent,
                manifest,
                issuer,
            } => {
                interflow_cli::streams::maintenance_on_off(&manifest, &issuer, &agent, false).await
            }
        },
        Command::Status { command } => command.run().await,
        Command::Upgrade { command } => command.run().await,
        Command::Pack { command } => match command {
            PackCommand::Seal {
                pack,
                out,
                passphrase,
                generate_passphrase,
                recipient,
            } => {
                // Default output: beside the pack directory, named after it.
                let out = out.unwrap_or_else(|| {
                    let name = pack
                        .file_name()
                        .map_or_else(|| "pack".to_owned(), |n| n.to_string_lossy().into_owned());
                    pack.with_file_name(format!("{name}.iflowpack"))
                });
                let key = if let Some(recipient) = recipient {
                    SealKey::Recipient(recipient)
                } else if generate_passphrase {
                    // Generated 144-bit, printed exactly once — the same
                    // local-terminal trust boundary as typing one in.
                    let pass = interflow_identity::pack::sealed::generate_passphrase()
                        .map_err(runtime::pack_error)?;
                    seal(&pack, &out, &SealKey::Passphrase(pass.clone()))
                        .map_err(runtime::pack_error)?;
                    outln!("sealed {} → {}", pack.display(), out.display());
                    outln!("passphrase (shown once): {pass}");
                    return Ok(());
                } else {
                    SealKey::Passphrase(read_passphrase(passphrase)?)
                };
                seal(&pack, &out, &key).map_err(runtime::pack_error)?;
                outln!("sealed {} → {}", pack.display(), out.display());
                Ok(())
            }
            PackCommand::Install {
                sealed,
                out,
                passphrase,
            } => {
                let pass = read_passphrase(passphrase)?;
                if out.exists() {
                    return Err(interflow_core::error::InterflowError::config(format!(
                        "install target {} already exists — move it aside first",
                        out.display()
                    )));
                }
                // Unpack into staging, then publish: an install target is
                // never a half-unpacked tree, and nothing lands until the
                // unpacked pack validates.
                let staging =
                    interflow_identity::pack::publish::stage(&out).map_err(runtime::pack_error)?;
                install(&sealed, staging.path(), &pass).map_err(runtime::pack_error)?;
                let installed = interflow_identity::pack::publish::publish(
                    staging,
                    &out,
                    interflow_identity::pack::publish::BackupPolicy::Discard,
                    interflow_identity::pack::publish::Ownership::Caller,
                )
                .map_err(runtime::pack_error)?;
                outln!(
                    "installed {} ({}, generation {}, digest {})",
                    out.display(),
                    installed.metadata.kind.as_str(),
                    installed.metadata.generation,
                    installed.pack_digest
                );
                Ok(())
            }
            PackCommand::Inspect { pack } => {
                let loaded = CredentialPack::load(&pack).map_err(runtime::pack_error)?;
                outln!("{}", serde_json::to_string_pretty(&loaded.summary())?);
                Ok(())
            }
        },
        Command::Trust {
            pack: pack_dir,
            out,
        } => {
            let loaded = CredentialPack::load(&pack_dir).map_err(runtime::pack_error)?;
            loaded.trust.save(&out).map_err(runtime::pack_error)?;
            outln!(
                "Trust Bundle realm={} generation={} digest={} → {}",
                loaded.trust.metadata.realm,
                loaded.trust.metadata.generation,
                loaded.trust.digest().map_err(runtime::pack_error)?,
                out.display()
            );
            Ok(())
        }
        Command::Identity { command } => match command {
            IdentityCommand::Inspect {
                pack: pack_dir,
                expert,
            } => doctor::identity_inspect(&pack_dir, expert),
            IdentityCommand::Renew { pack: pack_dir } => {
                runtime::init_node_logging();
                let report = interflow_renewal::renew_all(&pack_dir, true).await?;
                outln!(
                    "renewed {} credential(s) for {}",
                    report.renewed.len(),
                    report.pack_dir.display()
                );
                for principal in report.renewed {
                    outln!("  ✔ {principal}");
                }
                Ok(())
            }
        },
        Command::Audit {
            command: AuditCommand::Verify { path },
        } => {
            let files = if path.is_dir() {
                interflow_core::security::discover_audit_files(&path)
            } else {
                vec![path.clone()]
            };
            if files.is_empty() {
                outln!("no audit ledger found under {}", path.display());
                return Ok(());
            }
            match interflow_core::security::verify_audit_files(&files) {
                Ok(report) => {
                    outln!(
                        "✔ audit ledger verified: {} record(s) across {} file(s), {} chain(s){}",
                        report.records,
                        report.segments,
                        report.chains,
                        if report.truncated_start {
                            " (starts mid-chain: older segments were pruned by retention)"
                        } else {
                            ""
                        }
                    );
                    Ok(())
                }
                Err(e) => {
                    outln!("✘ audit ledger broken: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Doctor { command } => command.run().await,
        Command::Rotate {
            manifest,
            issuer,
            node,
            pack: pack_dir,
            out,
            issuer_allow_shared,
        } => {
            for line in plan::rotate(
                &manifest,
                &issuer,
                &node,
                pack_dir.as_deref(),
                out.as_deref(),
                issuer_allow_shared,
            )? {
                outln!("{line}");
            }
            Ok(())
        }
        Command::Revoke {
            issuer,
            pack: pack_dir,
            include_active_credentials,
            reason,
            manifest,
        } => {
            for line in plan::revoke(
                &issuer,
                &pack_dir,
                reason.as_reason(),
                manifest.as_deref(),
                include_active_credentials,
            )
            .await?
            {
                outln!("{line}");
            }
            Ok(())
        }
        Command::Deployment { command } => match command {
            DeploymentOp::Forget {
                path,
                allow_operator,
            } => {
                let report = interflow_cli::deployment::forget(
                    &interflow_cli::deployment::DeploymentForget {
                        path,
                        allow_operator,
                    },
                )?;
                outln!("✔ forgot deployment {}", report.name);
                outln!("  role on this machine: {}", report.role.as_str());
                outln!("  copy: archived to {}", report.archived_to.display());
                outln!("  regret: move the folder back to its original name");
                outln!("  untouched: sealed imports, managed packs, running nodes");
                Ok(())
            }
        },
        Command::Issuer { command } => run_issuer(command),
    }
}

/// Reads a recovery identity: a file path, or `-` for stdin.
fn read_identity_arg(spec: &str) -> interflow_core::error::Result<String> {
    let raw = if spec == "-" {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
        line
    } else {
        std::fs::read_to_string(spec).map_err(|e| {
            interflow_core::error::InterflowError::config(format!(
                "cannot read recovery identity {spec:?}"
            ))
            .with_source(e)
        })?
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err(interflow_core::error::InterflowError::config(
            "recovery identity must not be empty",
        ));
    }
    Ok(trimmed)
}

fn print_identity_banner(secret: &str) {
    outln!("┌─ ONE-TIME RECOVERY IDENTITY — store it OFFLINE (password manager / printed) ┐");
    outln!("│ {secret}");
    outln!("│ It is the ONLY key that can restore backups. It is never stored on this");
    outln!("│ machine; losing it makes every backup permanently unreadable.");
    outln!("└──────────────────────────────────────────────────────────────────────────────┘");
}

fn print_one_time_identity(
    secret: &str,
    identity_out: Option<&PathBuf>,
) -> interflow_core::error::Result<()> {
    // The durable artifact lands BEFORE anything is announced: stdout may
    // be a pipe the reader already abandoned, and the file — not the
    // banner — is the copy that must survive any output trouble.
    if let Some(out) = identity_out {
        interflow_util::atomic_write(
            out,
            format!("{secret}\n").as_bytes(),
            interflow_util::WriteMode::Set(0o600),
        )?;
        print_identity_banner(secret);
        outln!(
            "recovery identity also written to {} (0600) — move that medium offline",
            out.display()
        );
    } else {
        print_identity_banner(secret);
    }
    Ok(())
}

fn run_issuer(command: IssuerCommand) -> interflow_core::error::Result<()> {
    use interflow_identity::backup as store_backup;
    match command {
        IssuerCommand::Backup { command } => match command {
            IssuerBackupCommand::Init {
                dir,
                backup_dir,
                recipient,
                identity_out,
                retention,
            } => {
                let backup_dir =
                    backup_dir.unwrap_or_else(|| store_backup::default_backup_dir(&dir));
                if let Some(recipient) = &recipient {
                    let cfg = store_backup::configure(&dir, recipient, &backup_dir, retention)
                        .map_err(runtime::pack_error)?;
                    outln!(
                        "✔ backups configured → {} (recipient supplied; no secret was \
                         generated here)",
                        cfg.backup_dir.display()
                    );
                } else {
                    let identity =
                        store_backup::generate_identity().map_err(runtime::pack_error)?;
                    let cfg =
                        store_backup::configure(&dir, &identity.recipient, &backup_dir, retention)
                            .map_err(runtime::pack_error)?;
                    outln!(
                        "✔ backups configured → {} — every change now checkpoints an \
                         encrypted, versioned copy",
                        cfg.backup_dir.display()
                    );
                    print_one_time_identity(&identity.secret, identity_out.as_ref())?;
                }
                Ok(())
            }
            IssuerBackupCommand::Now { dir } => {
                match store_backup::checkpoint(&dir).map_err(runtime::pack_error)? {
                    store_backup::Checkpoint::Written { path } => {
                        outln!("✔ checkpoint written: {}", path.display());
                    }
                    store_backup::Checkpoint::Unchanged => {
                        outln!("· newest backup already matches the store — nothing to do");
                    }
                    store_backup::Checkpoint::Unconfigured => {
                        outln!("✘ this store has no backup configuration");
                        outln!(
                            "Fix: `interflow-cli issuer backup init --dir {}` (or re-run plan \
                             apply)",
                            dir.display()
                        );
                        return Err(interflow_core::error::InterflowError::config(
                            "issuer store backup is not configured",
                        ));
                    }
                }
                Ok(())
            }
            IssuerBackupCommand::Status { dir } => {
                let status = store_backup::status(&dir).map_err(runtime::pack_error)?;
                let Some(cfg) = status.config else {
                    outln!("✘ no backup configuration for {}", dir.display());
                    outln!(
                        "Fix: `interflow-cli issuer backup init --dir {}`",
                        dir.display()
                    );
                    return Err(interflow_core::error::InterflowError::config(
                        "issuer store backup is not configured",
                    ));
                };
                {
                    outln!("backup dir:  {}", cfg.backup_dir.display());
                    outln!("recipient:   {}", cfg.recipient);
                    outln!("retention:   {} versions", cfg.retention);
                    outln!(
                        "versions:    {} (newest: {})",
                        status.versions.len(),
                        status
                            .versions
                            .last()
                            .map_or_else(|| "none yet".to_owned(), |p| p.display().to_string())
                    );
                    if status.versions.is_empty() {
                        outln!(
                            "✘ no backup has landed yet — run `interflow-cli issuer backup now`"
                        );
                        return Err(interflow_core::error::InterflowError::config(
                            "no issuer store backup exists",
                        ));
                    }
                    if status.newest_is_current {
                        outln!("✔ newest backup matches the current store content");
                    } else {
                        outln!("✘ the store changed since the last successful backup");
                        outln!(
                            "Fix: `interflow-cli issuer backup now --dir {}`",
                            dir.display()
                        );
                        return Err(interflow_core::error::InterflowError::config(
                            "issuer store backup is stale",
                        ));
                    }
                    if status.same_device == Some(true) {
                        outln!(
                            "· warning: backup dir shares the disk with the store — point \
                             it at a second medium (`issuer backup relocate --backup-dir`)"
                        );
                    }
                    Ok(())
                }
            }
            IssuerBackupCommand::Rekey { dir, identity_out } => {
                let next = store_backup::generate_identity().map_err(runtime::pack_error)?;
                let cfg =
                    store_backup::rekey(&dir, &next.recipient).map_err(runtime::pack_error)?;
                // Checkpoint immediately so the newest version follows the
                // new key (old versions stay sealed to the old identity).
                match store_backup::checkpoint(&dir).map_err(runtime::pack_error)? {
                    store_backup::Checkpoint::Written { path } => {
                        outln!(
                            "✔ rekeyed; first backup under the new key: {}",
                            path.display()
                        );
                    }
                    _ => outln!("✔ rekeyed; next change checkpoints under the new key"),
                }
                outln!("backups stay in {}", cfg.backup_dir.display());
                outln!("old backups remain readable ONLY by the previous identity");
                print_one_time_identity(&next.secret, identity_out.as_ref())
            }
            IssuerBackupCommand::Relocate { dir, backup_dir } => {
                let Some(previous) = store_backup::config(&dir).map_err(runtime::pack_error)?
                else {
                    outln!("✘ this store has no backup configuration");
                    outln!(
                        "Fix: `interflow-cli issuer backup init --dir {}`",
                        dir.display()
                    );
                    return Err(interflow_core::error::InterflowError::config(
                        "issuer store backup is not configured",
                    ));
                };
                let old_dir = previous.backup_dir;
                let prior_versions = store_backup::version_count(&old_dir);
                let cfg = store_backup::relocate(&dir, &backup_dir).map_err(runtime::pack_error)?;
                // Checkpoint immediately so the new medium carries a current
                // version before the operator walks away.
                match store_backup::checkpoint(&dir).map_err(runtime::pack_error)? {
                    store_backup::Checkpoint::Written { path } => {
                        outln!(
                            "✔ relocated; first backup in the new location: {}",
                            path.display()
                        );
                    }
                    _ => outln!("✔ relocated; next change checkpoints into the new location"),
                }
                outln!("backups now land in {}", cfg.backup_dir.display());
                outln!(
                    "{prior_versions} prior version(s) remain in {} — untouched, readable by \
                     the same recovery identity",
                    old_dir.display()
                );
                Ok(())
            }
        },
        IssuerCommand::Verify { backup, identity } => {
            let identity = read_identity_arg(&identity)?;
            let report = store_backup::verify(&backup, &identity).map_err(runtime::pack_error)?;
            outln!("✔ {} decrypts and parses cleanly", backup.display());
            outln!(
                "members: {} files, {} private key file(s)",
                report.members.len(),
                report.key_files
            );
            for cert in &report.certs {
                outln!(
                    "  cert {}: {} (expires {})",
                    cert.path,
                    cert.subject,
                    cert.not_after
                );
            }
            Ok(())
        }
        IssuerCommand::Restore {
            backup,
            identity,
            to,
        } => {
            let identity = read_identity_arg(&identity)?;
            let report =
                store_backup::restore(&backup, &identity, &to).map_err(runtime::pack_error)?;
            outln!("✔ issuer store restored to {}", report.root.display());
            outln!("  realm CA fingerprint: {}", report.realm_fingerprint);
            outln!(
                "  policy signing key:   {}",
                if report.policy_key { "ok" } else { "MISSING" }
            );
            for ws in &report.workspaces {
                outln!("  workspace {} CA: {}", ws.name, ws.fingerprint);
            }
            outln!("  deny list: {} revocation(s)", report.revocations);
            // The restored store carries no backup configuration by design:
            // the old machine's backup_dir is an absolute path that means
            // nothing here. Re-arm backups for THIS machine before applying.
            outln!("  backups:   not configured — the old machine's backup config never travels");
            if let Ok(recipient) = store_backup::recipient_of(&identity) {
                outln!(
                    "Next: `interflow-cli issuer backup init --dir {} --recipient {recipient}` \
                     (reuses the recovery identity you already hold), then `plan apply --issuer \
                     {}`",
                    report.root.display(),
                    report.root.display()
                );
            } else {
                outln!(
                    "Next: `interflow-cli issuer backup init --dir {}`, then `plan apply \
                     --issuer {}`",
                    report.root.display(),
                    report.root.display()
                );
            }
            Ok(())
        }
    }
}

fn read_passphrase(interactive: bool) -> interflow_core::error::Result<String> {
    if let Ok(pass) = std::env::var("INTERFLOW_PACK_PASSPHRASE") {
        return Ok(pass);
    }
    if !interactive {
        return Err(interflow_core::error::InterflowError::config(
            "passphrase required: pass --passphrase and set INTERFLOW_PACK_PASSPHRASE \
             or enter it interactively",
        ));
    }
    eprint!("Credential Pack passphrase: ");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
    if trimmed.is_empty() {
        return Err(interflow_core::error::InterflowError::config(
            "passphrase must not be empty",
        ));
    }
    Ok(trimmed)
}

fn flag_error(message: String) -> interflow_core::error::InterflowError {
    interflow_core::error::InterflowError::config(message)
}

/// `id:address` — the address keeps its own colons, so split at the first.
fn parse_service_flag(token: &str) -> interflow_core::error::Result<plan::AddServiceSpec> {
    let Some((id, address)) = token.split_once(':') else {
        return Err(flag_error(format!(
            "service {token:?} must look like id:address (e.g. asr:127.0.0.1:8080)"
        )));
    };
    if id.is_empty() || address.is_empty() {
        return Err(flag_error(format!(
            "service {token:?} has an empty id or address"
        )));
    }
    Ok(plan::AddServiceSpec {
        id: id.to_owned(),
        address: address.to_owned(),
    })
}

/// `[udp/]name:listen:remote@target-agent`. listen and remote are IPv4
/// host:port pairs — four colon-separated fields between the name and the
/// `@`; IPv6 targets or `idle_timeout_secs` tuning belong in the manifest
/// itself (the structured append is a shorthand, not a replacement).
fn parse_mesh_ingress_flag(token: &str) -> interflow_core::error::Result<plan::AddMeshIngressSpec> {
    let (udp, body) = match token.strip_prefix("udp/") {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let Some((body, target_agent)) = body.rsplit_once('@') else {
        return Err(flag_error(format!(
            "mesh ingress {token:?} must look like name:listen:remote@target-agent \
             (e.g. ollama:127.0.0.1:11434:127.0.0.1:11434@home-win)"
        )));
    };
    let Some((name, endpoints)) = body.split_once(':') else {
        return Err(flag_error(format!(
            "mesh ingress {token:?} has no :listen:remote after the rule name"
        )));
    };
    let fields: Vec<&str> = endpoints.split(':').collect();
    if fields.len() != 4 || fields.iter().any(|f| f.is_empty()) || name.is_empty() {
        return Err(flag_error(format!(
            "mesh ingress {token:?}: listen and remote must be IPv4 host:port pairs \
             (IPv6 → edit the manifest)"
        )));
    }
    Ok(plan::AddMeshIngressSpec {
        name: name.to_owned(),
        listen: format!("{}:{}", fields[0], fields[1]),
        udp,
        target_agent: target_agent.to_owned(),
        remote_addr: format!("{}:{}", fields[2], fields[3]),
        idle_timeout_secs: None,
    })
}

/// `[udp/]name:addr` — `addr` is one concrete `host:port` (target_addr) or
/// an `ip/prefix` range (target_cidr).
fn parse_mesh_egress_flag(token: &str) -> interflow_core::error::Result<plan::AddMeshEgressSpec> {
    let (udp, body) = match token.strip_prefix("udp/") {
        Some(rest) => (true, rest),
        None => (false, token),
    };
    let Some((name, addr)) = body.split_once(':') else {
        return Err(flag_error(format!(
            "mesh egress {token:?} must look like name:host:port or name:ip/prefix \
             (e.g. ollama:127.0.0.1:11434, loopback:127.0.0.0/8)"
        )));
    };
    if name.is_empty() || addr.is_empty() {
        return Err(flag_error(format!(
            "mesh egress {token:?} has an empty name or target"
        )));
    }
    if addr.contains('/') {
        Ok(plan::AddMeshEgressSpec {
            name: name.to_owned(),
            udp,
            target_addr: None,
            target_cidr: Some(addr.to_owned()),
        })
    } else {
        Ok(plan::AddMeshEgressSpec {
            name: name.to_owned(),
            udp,
            target_addr: Some(addr.to_owned()),
            target_cidr: None,
        })
    }
}
