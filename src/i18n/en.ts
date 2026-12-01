// English dictionary — the key source of truth. `as const` makes every key
// a literal type; `zh.ts` is typed `Record<keyof typeof EN, string>`, so a
// missing translation fails typecheck (never a raw key reaching the user).
//
// Vocabulary rules (mirrored on the Rust side, see src-tauri/src/i18n.rs):
// product terms — Credential Pack, manifest, pack, hub, realm, workspace,
// agent, ingress, egress, leaf, gen, QUIC, h2, TLS — stay English in both
// languages, matching the docs and the CLI they are
// cross-referenced against. The compact duration form ("<1d", "3d") and
// kind badges (Expose/Mesh/Hub/Ingress) likewise stay shared vocabulary.

export const EN = {
  // ---- app shell ------------------------------------------------------
  "app.versionTitle": "View the build identity",
  "app.versionDirtyTitle":
    "Built from uncommitted local changes — treat as the builder's, not the commit's",
  "app.version": "Version",
  "app.buildTag": "Build tag",
  "app.copyBuildIdentity": "Copy build identity",
  "app.dismiss": "dismiss",
  "notice.prefsRetired":
    "Stored preferences were written by an older build and were retired by this upgrade — remove prefs.db to start fresh, then import your node pack or open a current deployment.",
  "notice.deploymentGone":
    "The remembered deployment no longer opens as one — retired by an upgrade or moved. Open a current deployment or import a node pack.",
  "notice.deploymentRetired":
    "A deployment copy was retired on this machine: {name} now lives in the .retired-* archive under ~/interflow-deployments. Regret = move the folder back to its original name; the entry reappears.",

  // ---- shared words ---------------------------------------------------
  "common.cancel": "Cancel",
  "common.close": "Close",
  "common.apply": "Apply",
  "common.start": "Start",
  "common.stop": "Stop",
  "common.remove": "Remove",
  "common.edit": "Edit",
  "common.more": "More actions",
  "common.browse": "Browse",
  "common.generate": "Generate",
  "common.generatePassphraseTitle": "generate a 144-bit passphrase",
  "common.reset": "reset",
  "common.retry": "Retry",
  "common.copy": "Copy",
  "common.copied": "Copied",
  "common.done": "Done",
  "common.passphrase": "Passphrase",
  "common.addService": "+ service",
  "common.addRule": "+ rule",
  "common.packDefaultTitle": "Pack default: {addr}",
  "common.overriddenTitle": "local override",

  // ---- node state (api.stateText) --------------------------------------
  "state.unknown": "Unknown",
  "state.starting": "Starting…",
  "state.connecting": "Connecting…",
  "state.running": "Running",
  "state.stopping": "Stopping…",
  "state.stopped": "Stopped",
  "state.connected": "Connected ({id})",
  "state.reconnecting": "Reconnecting ({reason}, retrying in {secs}s)",
  "state.failed": "Failed: {error}",

  // ---- kind blurbs (api.kindBlurb) -------------------------------------
  "kindBlurb.expose": "exposes local services under a public domain",
  "kindBlurb.mesh": "site-to-site mesh endpoint",
  "kindBlurb.hub": "site-to-site relay between networks",
  "kindBlurb.ingress": "public entry point for expose routes",

  // ---- overview cards ---------------------------------------------------
  "overview.runningCount": "{n} running",
  "overview.stoppedCount": "{n} stopped",
  "overview.failedCount": "{n} failed",
  "overview.policyStaleCount": "{n} policy stale",
  "overview.pendingCount": "{n} pending",
  "overview.packChangedCount": "{n} pack changed",
  "overview.packChangedTitle":
    "These nodes still run the pack they started with while their directories hold other content",
  "overview.none": "no nodes yet",
  "overview.addNode": "+ Add node",
  "overview.allStoppedNotice": "All nodes are stopped — start them?",
  "overview.startAll": "Start all",
  "overview.actionFailed": "{action} {name} failed: {error}",

  // ---- node card ---------------------------------------------------------
  "nodeCard.quicConfirmed": "QUIC · hub-confirmed",
  "nodeCard.h2Confirmed": "h2 · hub-confirmed",
  "nodeCard.connected": "Connected",
  "nodeCard.reconnecting": "Reconnecting",
  "nodeCard.failed": "Failed",
  "nodeCard.policyStale": "policy stale",
  "nodeCard.listenerDown": "listener down",
  "nodeCard.meshRules": "{in} ingress · {out} egress",
  "nodeCard.listens": "Listens on {addr}",
  "nodeCard.autoStart": "auto-start",
  "nodeCard.credentialsExpireTitle": "Credentials expire {time}",
  "nodeCard.packAdvanced": "gen {to} on disk",
  "nodeCard.packAdvancedTitle":
    "The pack at this node's directory is now generation {to}; this node still runs generation {from}. Apply to restart onto it",
  "nodeCard.packRewritten": "pack re-rendered",
  "nodeCard.packRewrittenTitle":
    "The pack at this node's directory was re-rendered at generation {gen}; this node still runs the previous content. Apply to restart onto it",
  "nodeCard.packRolledBack": "older pack on disk",
  "nodeCard.packRolledBackTitle":
    "The pack at this node's directory is an older generation ({to}) than this node runs ({from}). The node keeps what it runs; a deliberate rollback goes through the CLI's --allow-downgrade",
  "nodeCard.applyTitle":
    "Restart onto the pack on disk (validated first; state and start intent are kept)",
  "nodeDetail.packOnDisk": "Pack on disk",
  "nodeDetail.applyFailed": "Could not restart onto the pack on disk: {error}",

  // ---- agent runtime preferences (add dialog + detail page share them) --
  "prefs.transport": "Transport",
  "prefs.hubQuicAddr": "Hub QUIC address",
  "prefs.hubQuicPlaceholder": "(optional) host:port — derived if empty",
  "prefs.hubQuicDerived": "blank = derived from the pack ({addr})",
  "prefs.transportPersistTitle":
    "pack default: {value} — only a different choice is persisted as this machine's preference",

  // ---- add-node dialog ---------------------------------------------------
  "addNode.title": "Add a node",
  "addNode.choosePackDir": "Choose the Credential Pack directory",
  "addNode.credentialPack": "Credential Pack",
  "addNode.packDirPlaceholder": "Credential Pack directory",
  "addNode.inspect": "Inspect",
  "addNode.orImportSealed": "…or import a sealed pack",
  "addNode.chooseSealed": "Choose a sealed .iflowpack",
  "addNode.sealedFilter": "Interflow sealed pack",
  "addNode.sealedPlaceholder": "path to a .iflowpack",
  "addNode.import": "Import",
  "addNode.identity": "Identity",
  "addNode.listensOn": "Listens on",
  "addNode.connectsTo": "Connects to",
  "addNode.services": "Services",
  "addNode.meshRules": "Mesh rules",
  "addNode.credentialsExpire": "Credentials expire",
  "addNode.timeLeft": "{time} left",
  "addNode.addButton": "Add node",

  // ---- node detail page ---------------------------------------------------
  "nodeDetail.allNodes": "All nodes",
  "nodeDetail.status": "Status",
  "nodeDetail.viewConfig": "Config",
  "nodeDetail.health": "Health",
  "nodeDetail.removeTitle": "the pack directory is untouched",
  "nodeDetail.receiptBase": "connected via {transport} — hub confirmed",
  "nodeDetail.receiptEgress": " · egress {ip}",
  "nodeDetail.receiptRegistered": " · registered {time}",
  "nodeDetail.quicTimeout":
    "QUIC dial keeps timing out — check UDP egress / the hub security group; switching this node's transport to h2 restores connectivity",
  "nodeDetail.willReconnect":
    "Will reconnect automatically once the network recovers",
  "nodeDetail.identity": "Identity",
  "nodeDetail.credentialPack": "Credential Pack",
  "nodeDetail.generation": "Generation",
  "nodeDetail.policyGeneration": "Policy",
  "nodeDetail.policySourcePack": "pack",
  "nodeDetail.policySourceState": "state/policy",
  "nodeDetail.policyRejected": "state/policy bundle rejected",
  "nodeDetail.policyRejectedTitle":
    "A bundle in state/policy was rejected — older than the embedded snapshot, or unverifiable — so the pack's embedded snapshot keeps serving. The node's log names the reason",
  "nodeDetail.policyHubGen": " · hub gen {gen}",
  "nodeDetail.policyStaleTitle":
    "The hub serves a policy generation below this node's watermark — re-apply to mint above it",
  "nodeDetail.policyPull": "Control-plane pull",
  "nodeDetail.policyPullTitle":
    "The control-plane pull channel's own liveness — never having pulled (while online) means new policies will never arrive",
  "nodeDetail.policyPullNever": "never completed a pull ⚠",
  "nodeDetail.policyPullOk": "{ago} ago · {fails} failure(s)",
  "nodeDetail.crlPoll": "CRL polling",
  "nodeDetail.crlPollTitle":
    "The renewal loop\u2019s CRL-poll liveness — the confirmation instant of the last successful poll (a no-change poll counts: polled, nothing moved). A level that stops advancing while the node runs is a wedged poll loop; the 1h fail-closed bound only fires if the loop itself still runs.",
  "nodeDetail.crlPollOk": "{ago} ago · {fails} failed poll(s)",
  "nodeDetail.policyTitle":
    "The signed policy this node actually runs, and which channel it came from",
  "nodeDetail.credentialsExpire": "Credentials expire",
  "nodeDetail.credentialsExpireTitle":
    "When this node's leaf credentials stop working — rotate before then",
  "nodeDetail.meshRules": "Mesh rules",
  "nodeDetail.atAgent": "at {agent}",
  "nodeDetail.listeners": "Listeners",
  "nodeDetail.listenersNone": "No ingress rules declared",
  "nodeDetail.listenerBoundTitle":
    "Actually bound here — a `:0` pick shows the materialized port, not what the policy wants",
  "nodeDetail.listenerDownTitle":
    "A declared ingress rule has no listener serving it — the bind error is in this node's logs.",
  "nodeDetail.listenerNotServing": "not serving",
  "nodeDetail.listenerRetry": "retry pending",
  "nodeDetail.peersNone": "No other agents in this workspace yet",
  "nodeDetail.peersUpdated": "updated {ago} ago",
  "nodeDetail.peerOnline": "online",
  "nodeDetail.peerOffline": "offline",
  "nodeDetail.peerLeafTitle":
    "This peer's leaf credential health — same tiering as the node's own credentials",
  "nodeDetail.runtimePrefs": "Runtime preferences",
  "nodeDetail.stopToEdit": "stop the node to edit",
  "nodeDetail.quicInherited": "QUIC inherited from the pack default",
  "nodeDetail.serviceAddresses": "Service addresses",
  "nodeDetail.emptyDefault": "empty = pack default",
  "nodeDetail.revertTitle": "Revert to pack default",
  "nodeDetail.addrError": "Must be loopback <ip>:<port>, e.g. 127.0.0.1:5173",
  "nodeDetail.savePrefs": "Save preferences",
  "nodeDetail.saved": "Saved ✓",
  "nodeDetail.prefsNotSaved": "Preferences not saved: {error}",
  "nodeDetail.startFailed": "Start failed: {error}",
  "nodeDetail.stopFailed": "Stop failed: {error}",
  "nodeDetail.removeFailed": "Remove failed: {error}",
  "nodeDetail.logs": "Logs",
  "nodeDetail.thisNode": "This node",
  "nodeDetail.thisMachine": "This machine",
  "nodeDetail.localImport": "local sealed import",

  // ---- log pane chrome ----------------------------------------------------
  "log.clear": "Clear logs",
  "log.copy": "Copy logs",

  // ---- deploy face ----------------------------------------------------------
  "deploy.packs": "Packs",
  "overview.go": "Go",
  "overview.stepLoad": "Load the manifest (paths above)",
  "overview.stepFileMissing": "Cannot read the manifest: {error}",
  "overview.chooseAction": "Open manifest…",
  "overview.createTitle": "New deployment",
  "overview.createHint":
    "Pick a starter skeleton — the file you save becomes the manifest this pane works \
     from. This starts a brand-NEW deployment; to join an existing one, open its folder \
     or import its node pack.",
  "overview.stepFixSyntax": "Fix the manifest's TOML syntax: {error}",
  "overview.stepIssues": "Resolve {n} issue(s): {first}",
  "overview.stepValid": "Document valid",
  "overview.stepFirstNode": "Declare the first agent node",
  "overview.stepFirstStream": "Add the first stream",
  "overview.stepFirstService": "Declare the first service",
  "overview.editManifestAction": "Edit manifest",
  "overview.stepSave": "Save unsaved edits",
  "overview.stepApplied": "Applied · gen {gen} live",
  "overview.changeUnknown": "Apply state unknown",
  "overview.changeNever": "First apply pending",
  "overview.changeApplied": "All applied · gen {gen}",
  "overview.changePolicy": "Rule edits pending apply",
  "overview.changeIdentity": "Identity changes pending apply",
  "overview.changePackTreeStale": "Pack tree stale · re-render pending apply",
  "overview.changeWatermarksDiverged": "Watermarks diverged · re-publish pending apply",

  "stream.addTitle": "Add stream",
  "stream.adjustTitle": "Adjust stream {name}",
  "stream.semantics":
    "This agent listens on loopback <listen>; traffic is relayed through the hub to <target>, which dials <remote> from its own network.",
  "stream.agent": "Agent",
  "stream.name": "Name",
  "stream.listen": "Listen (loopback)",
  "stream.protocol": "Protocol",
  "stream.target": "Target agent",
  "stream.noTargets": "declare another agent first",
  "stream.remote": "Remote address",
  "stream.idle": "Idle budget (s)",
  "stream.idlePlaceholder": "default (5min)",
  "stream.listenError": "Must be loopback <ip>:<port>, e.g. 127.0.0.1:11434",
  "stream.remoteError": "Must be <host>:<port>",
  "stream.previewOk": "validator accepts this stream ✓",
  "stream.previewReject": "The validator rejects this stream:",
  "stream.previewIncomplete":
    "Fill in the fields — the validator previews live",
  "overview.reject": "Reject",

  "proposal.title": "Request stream",
  "proposal.decisionLands":
    "The operator approves or rejects; the decision lands in Requested streams.",
  "proposal.submit": "Submit request",
  "proposal.queued":
    "Queued ✓ — the operator will see it; the decision lands in Requested streams",
  "proposal.duplicate":
    "An identical request is already queued — waiting for the operator",
  "proposal.denied": "The hub rejected the request: ",
  "proposal.requestStream": "Request stream",
  "proposal.statusPending": "pending",
  "proposal.pendingCount": "{n} pending",
  "proposal.statusApproved": "approved · gen {gen}",
  "proposal.statusRejected": "rejected",
  "nodeDetail.requestedStreams": "Requested streams",
  "nodeDetail.proposalRejectedTitle": "Rejected: {reason}",

  "form.deployTime": "Deploy-time configuration",
  "form.deployTimeTitle":
    "Realm, identity tier, public TLS, hub, workspaces — decided once per deployment; expand to edit",
  "deploy.savedLine": "saved {path}",
  "deploy.updatedGen": "updated — gen {from} → {to}",
  "deploy.updatedContent": "updated — content (gen {a} → {b})",
  "deploy.restarted": " (restarted)",
  "deploy.leftStopped": " (left stopped)",
  "deploy.sealedLine": "sealed {pack} → {target}",
  "deploy.copiedLine": "copied: {command}",
  "deploy.onServerLine": "on the target server: {command}",

  // ---- pack grid ----------------------------------------------------------
  "pack.refresh": "Refresh",
  "pack.issuePack": "+ Issue pack…",
  "pack.issuePackTitle":
    "append a node to the manifest, apply, seal into Downloads",
  "pack.noPacks": "No packs yet — apply the manifest or Refresh.",
  "pack.genExpires": "gen {gen} · expires {expires}",
  "pack.notOnMachine": "not on this machine",
  "pack.update": "Update",
  "pack.updateTo": "Update → gen {gen}",
  "pack.updateTitle": "stop, swap the pack in place (state kept), restart",
  "pack.updateTitleContent":
    "same generation, different content — stop, swap the pack in place (state kept), restart",
  "pack.downgradeHint":
    "the local node already runs gen {local}, newer than this pack (gen {pack}) — installing it would be a downgrade; deliberate rollbacks go through the CLI",
  "pack.windowUpdateBadge": "gen {gen} to install",
  "pack.windowUpdateTitle":
    "rotate rendered generation {gen} and this machine's node has not installed it yet — update from it, or open the card for distribution",
  "pack.windowDistributeBadge": "gen {gen} to distribute",
  "pack.windowDistributeTitle":
    "rotate rendered generation {gen} for this identity — distribute it to its machine over a trusted channel (seal it or copy the install command)",

  // ---- pack detail page -----------------------------------------------------
  "packDetail.backPacks": "Packs",
  "packDetail.identity": "Identity",
  "packDetail.fromPath": "from {path}",
  "packDetail.principal": "Principal",
  "packDetail.generation": "Generation",
  "packDetail.localNode": "Local node",
  "packDetail.updateToGen": "Update {name} to gen {gen}",
  "packDetail.updateName": "Update {name}",
  "packDetail.reinstallInto": "Reinstall into {name}",
  "packDetail.distribute": "Distribute",
  "packDetail.distributeFrom": "Shipping",
  "packDetail.sealButton": "Seal .iflowpack…",
  "packDetail.sealAs": "Seal {name} as .iflowpack",
  "packDetail.copyInstall": "Copy install command",
  "packDetail.maintenance": "Maintenance",
  "packDetail.rotate": "Rotate",
  "packDetail.revoke": "Revoke…",
  "packDetail.revokeConfirm": "Revoke",
  "packDetail.sealTitle": "Seal {name}",
  "packDetail.sealDesc": "The recipient enters it on import.",
  "packDetail.sealConfirm": "Seal",
  "packDetail.revokeTitle": "Revoke {name}?",
  "packDetail.revokeMessage":
    "Credentials stop being accepted everywhere (deny list + CRL). This cannot be undone.",

  // ---- manifest page ----------------------------------------------------------
  "manifest.recent": "Recent",
  "manifest.manifest": "Manifest",
  "manifest.chooseManifest": "Choose the manifest",
  "manifest.saveToTitle": "Choose where to save the manifest",
  "manifest.load": "Load",
  "manifest.save": "Save",
  "manifest.issuer": "Issuer",
  "manifest.chooseIssuer": "Choose the issuer directory",
  "manifest.output": "Output",
  "manifest.chooseDist": "Choose the dist directory",
  "manifest.form": "Form",
  "manifest.toml": "TOML",
  "manifest.unparseable": "✕ unparseable — fix in TOML",
  "manifest.issueCount": "✕ {n} issue",
  "manifest.issuesCount": "✕ {n} issues",
  "manifest.valid": "✓ valid",
  "manifest.unsavedHint": "unsaved — Save writes the file (with a .bak)",
  "manifest.conflictTitle": "Manifest changed on disk",
  "manifest.conflictBody":
    "Another writer (a terminal CLI run, another window) saved this file while it was open here. The disk's current version is shown below — take it and re-apply your change on top.",
  "manifest.conflictTakeDisk": "Use the disk version",
  "manifest.conflictKeep": "Keep my edits (unsaved)",
  "manifest.conflictShort":
    "manifest changed on disk — the disk version was loaded; re-apply the change",
  "manifest.loadHint": "load a manifest, or generate a template",
  "manifest.parseFail":
    "The text does not parse — switch to the TOML view to fix it; the Form view returns as soon as it does.",
  "manifest.parsing": "parsing…",
  "manifest.validate": "Validate",
  "manifest.applyButton": "Apply — issue packs",
  "manifest.exposeTemplate": "Expose template…",
  "manifest.meshTemplate": "Mesh template…",
  "manifest.realm": "Realm",
  "manifest.hubName": "Hub name",
  "manifest.hubEndpoint": "Hub endpoint",
  "manifest.controlEndpoint": "Control endpoint",
  "manifest.registrarEndpoint": "Registrar endpoint",
  "manifest.publicHost": "Public host",
  "manifest.agentNode": "Agent node",
  "manifest.serviceId": "Service id",
  "manifest.serviceAddress": "Service address",

  // ---- manifest form view --------------------------------------------------------
  "form.editsLandHint": "edits land in the document — Save writes the file",
  "form.realmTitle": "Realm",
  "form.realmHint":
    "one independent trust domain — the identity inside principal URIs",
  "form.id": "Id",
  "form.controlEndpoint": "Control endpoint",
  "form.controlEndpointPh":
    "blank = site-to-site only (agents dial the mesh hub)",
  "form.identityTitle": "Identity tier",
  "form.identityHint": "one decision: credential lifetime + how it renews",
  "form.mode": "Mode",
  "form.modeRegistrar": "registrar — short leaves, automatic renewal",
  "form.modeOffline": "offline — long leaves, manual rotate",
  "form.leafTtl": "Leaf TTL",
  "form.leafTtlPh": "blank = default ({def}); {min}–{max}",
  "form.registrarPh": "https://registrar.example.com (required)",
  "form.registrarPhOffline": "blank — offline tier has none",
  "form.publicTlsTitle": "Public TLS",
  "form.publicTlsHint": "how the ingress terminates public HTTPS",
  "form.tlsAcme": "acme — automatic",
  "form.tlsFrontend": "frontend-proxy — nginx/LB terminates",
  "form.tlsManual": "manual — expert",
  "form.acmeEmail": "ACME email",
  "form.acmeDirectory": "ACME directory",
  "form.acmeDirectoryPh": "blank = Let's Encrypt production",
  "form.hubTitle": "Mesh hub",
  "form.hubHint":
    "the public relay site-to-site agents dial (v1: one per realm)",
  "form.addHub": "+ hub",
  "form.noHub":
    "No hub — add one before (or while) declaring mesh agents; a hub without agents shows as an issue until the first one arrives.",
  "form.hubRemoveTitle": "Remove hub {name}?",
  "form.hubRemoveMessage":
    "The hub leaves the manifest; agents keep their rules until you remove those too (a hub-less mesh shows as an issue).",
  "form.workspacesTitle": "Workspaces",
  "form.workspacesHint": "isolation and authorization namespaces",
  "form.removeWsTitle": "remove (rejected while anything still references it)",
  "form.noneDeclared": "none declared",
  "form.newWorkspacePh": "new workspace name",
  "form.addWorkspace": "+ workspace",
  "form.roleExpose": "expose role",
  "form.roleMesh": "mesh role",
  "form.roleMixed": "mixed (rejected)",
  "form.roleEmpty": "no role (rejected)",
  "form.agentsTitle": "Agents",
  "form.agentsHint": "one pack, one role: services or mesh rules — never both",
  "form.addNode": "+ node",
  "form.agentsPickerTitle": "Pick the agent to edit",
  "form.agentsStatAgent": "{n} agent",
  "form.agentsStatAgents": "{n} agents",
  "form.agentsStatMesh": "{n} mesh",
  "form.agentsStatExpose": "{n} expose",
  "form.agentsStatMixed": "{n} mixed",
  "form.agentsStatEmpty": "{n} empty",
  "form.agentsStatServices": "{n} services",
  "form.agentsStatIn": "{n} ingress",
  "form.agentsStatOut": "{n} egress",
  "form.pickerInOut": "{i} in/{o} out",
  "form.singleWorkspaceTitle": "the manifest has a single workspace",
  "form.retargetWorkspaceTitle": "retarget the workspace",
  "form.transportTitle":
    "the dial transport pinned as this agent's signed default — expose agents dial the ingress, mesh agents dial the hub",
  "form.servicesExpose": "Services — expose to public routes",
  "form.meshIngressTitle": "Mesh ingress — forward a local listener to a peer",
  "form.meshEgressTitle": "Mesh egress — what this agent dials for peers",
  "form.rangeSuffix": " (range)",
  "form.noAgents":
    "No agents — the manifest needs at least one (a fresh mesh skeleton shows this as an issue until the first node arrives).",
  "form.agentRemoveTitle": "Remove agent {name}?",
  "form.agentRemoveMessage":
    "The agent and all its rules leave the manifest. Peers targeting it will show pairing issues until their rules are updated too.",
  "form.ingressTitle": "Ingress nodes",
  "form.ingressHint": "public entry points for expose routes",
  "form.addIngress": "+ ingress",
  "form.noIngress":
    "No ingress — this realm is site-to-site only (a hub serves as the entry).",
  "form.perIpRate": "{n}/min per IP",
  "form.declareWorkspaceFirst":
    "Declare a workspace first — an ingress serves workspaces.",
  "form.ingressRemoveTitle": "Remove ingress {name}?",
  "form.ingressRemoveMessage":
    "The ingress leaves the manifest; its routes must go too (or the document shows issues).",
  "form.routesTitle": "Routes",
  "form.routesHint":
    "public hostname → service identity (workspace/agent/service)",
  "form.addRoute": "+ route",
  "form.noRoutes": "no routes (required once an ingress exists)",
  "form.routeMaxBody": "max body {size}",
  "form.routeMaxBodyDefault": "max body {size} (default)",

  // ---- manifest edit dialogs ---------------------------------------------------
  "dialogs.serviceTitle": "Service {id} — {agent}",
  "dialogs.newServiceTitle": "New service — {agent}",
  "dialogs.serviceHint":
    "id + the manifest-issued default dial address (strict ip:port).",
  "dialogs.ruleTitle": "Rule {name} — {agent}",
  "dialogs.newIngressRuleTitle": "New mesh ingress rule — {agent}",
  "dialogs.newEgressRuleTitle": "New mesh egress rule — {agent}",
  "dialogs.idleTimeoutLabel": "idle timeout (s)",
  "dialogs.idlePh": "blank = default (tcp 300 / udp 60)",
  "dialogs.ingressRuleHint":
    "The peer's egress must cover the remote address; the validator refuses unmatched pairs. Idle bounds: 1–86400.",
  "dialogs.udpIdleLabel": "udp idle timeout (s)",
  "dialogs.udpIdlePh": "blank = default 60",
  "dialogs.egressRuleHint":
    "A `/` authorizes a whole range — declare the narrowest that covers what you serve.",
  "dialogs.routeTitle": "Route {host}",
  "dialogs.newRouteTitle": "New route",
  "dialogs.routeHint":
    "The service reference is an identity, never an address; the control endpoint's host cannot double as a route host.",
  "dialogs.maxBodySizeLabel": "Max body size",
  "dialogs.phBlankMaxBodySize": "blank = default ({size})",
  "dialogs.hubTitle": "Hub {name}",
  "dialogs.newHubTitle": "New mesh hub",
  "dialogs.nameLabel": "Name",
  "dialogs.listenLabel": "listen",
  "dialogs.quicListenLabel": "QUIC listen",
  "dialogs.hubHint":
    "The endpoint is what agents dial and the SAN source of the hub's server credential; the QUIC listen is the hub's UDP face (conventionally the same port as listen).",
  "dialogs.ingressTitle": "Ingress {node}",
  "dialogs.newIngressTitle": "New ingress node",
  "dialogs.publicListen": "public listen",
  "dialogs.controlListen": "control listen",
  "dialogs.rateLabel": "per-IP new-conn/min",
  "dialogs.addNodeTitle": "Add node to the manifest",
  "dialogs.addConfirm": "Add",
  "dialogs.onePackOneRole":
    "One pack, one role — an agent declares services or mesh rules, never both.",
  "dialogs.peerAuthHint":
    "The peer's egress must already authorize the remote address (protocol included); the validator refuses unmatched pairs.",
  "dialogs.phListen": "listen 127.0.0.1:11434",
  "dialogs.phRemote": "remote 127.0.0.1:11434",
  "dialogs.phToAgent": "→ agent",
  "dialogs.phHubName": "hub name",
  "dialogs.phHubEndpoint": "endpoint mesh.example.com:6666",
  "dialogs.phBlankHubListen": "blank = 0.0.0.0:6666",
  "dialogs.phBlankQuicHub": "blank = QUIC off (e.g. 0.0.0.0:6666)",
  "dialogs.phNodeName": "node name",
  "dialogs.phWorkspace": "workspace (blank = sole/default)",
  "dialogs.phWorkspaces": "workspaces, comma-separated",
  "dialogs.phWorkspacesDefault": "workspaces, comma-separated (default)",
  "dialogs.phBlank443": "blank = 0.0.0.0:443",
  "dialogs.phBlankControl": "blank = 127.0.0.1:16666",
  "dialogs.phBlankQuicIngress": "blank = QUIC off (e.g. 0.0.0.0:16666)",
  "dialogs.phRate": "blank = engine default (fronted 600 / direct 30)",
  "dialogs.phEgressTarget":
    "127.0.0.1:8080 (one service) or 127.0.0.0/8 (a range)",

  // ---- issue wizard ------------------------------------------------------------
  "issue.title": "Issue a pack",
  "issue.blurbMesh": "site-to-site endpoint (ingress/egress rules)",
  "issue.blurbExpose": "dials local services into a public domain",
  "issue.blurbHub": "the public relay (one per realm)",
  "issue.doneSealed":
    "{name} is sealed and in your Downloads folder. The target machine's GUI asks for this passphrase on import:",
  "issue.doneRendered":
    "{name} is rendered under {out}/packs/ — seal it from its pack card when you're ready.",
  "issue.manifestRewritten":
    "The manifest was rewritten non-destructively (comments kept; the previous copy is beside it as .bak).",
  "issue.context": "Context",
  "issue.nodeName": "Node name",
  "issue.workspace": "Workspace",
  "issue.workspacePh": "empty = the manifest's sole workspace / default",
  "issue.endpoint": "Endpoint",
  "issue.workspaces": "Workspaces",
  "issue.services": "Services",
  "issue.phPeerAgent": "peer agent",
  "issue.willAppend": "will append (non-destructive; comments kept)",
  "issue.issueOnly": "Issue only",
  "issue.issueDownload": "Issue & download",
  "issue.appendedLine": "✔ {node} appended to {manifest} → packs/{pack}",
  "issue.sealedLine": "sealed → {path}",

  // ---- deployment-centric shell (2026-10-11 IA) ------------------------
  // Plain-word vocabulary per the mapping table: the main views say
  // "publish / config version / node"; the engine terms (manifest,
  // pack, generation, apply) stay in the advanced view and tooltips.
  "dep.nav.overview": "Overview",
  "dep.nav.fleet": "Fleet",
  "dep.nav.streams": "Streams",
  "dep.nav.services": "Services",
  "dep.nav.advanced": "Advanced",
  "dep.nav.local": "This machine",
  "dep.nav.localEntry": "{host} · {count} nodes",
  "dep.nav.localGroup": "This machine",
  "fleet.hubReported": "hub-reported",
  "fleet.observed": "observed locally",
  "fleet.observedAt": "observed locally · updated {ago} ago",
  "fleet.degraded":
    "hub unreachable — showing this machine's agents' observation",
  "fleet.hubNeverConfigured":
    "no observation credential on this machine — agent-only machines: import the node pack (node-mode local observation works); showing this machine's agents' observation",
  "fleet.hubMaterialUnusable":
    "this machine's issuer material is incomplete or unreadable — restore it from backup or re-import the pack; showing this machine's agents' observation",
  "fleet.hubTrustMismatch":
    "this machine's trust anchor does not match the hub — re-import the current pack or switch to node mode; showing this machine's agents' observation",
  "fleet.hubTrustMismatchAction": "Remove this copy & go node-mode",
  "fleet.importPackAction": "Import a node pack…",
  "fleet.none":
    "The fleet appears here once a site link (mesh agent) node is running.",
  "fleet.unavailable":
    "Fleet overview unavailable — the deployment read failed (see the error banner).",
  "fleet.openNode": "Open node",
  "fleet.localNode": "this machine",
  "fleet.unknown": "unknown",
  "fleet.undeclared": "undeclared",
  "fleet.maintenance": "maintenance",
  "fleet.maintenanceHint": "planned absence — the leg being down is expected, not an accident; the declaration lifts itself when the node rejoins",
  "fleet.maintenanceHintPaused": "planned absence; {count} stream(s) paused",
  "fleet.maintenanceDeclare": "declare maintenance",
  "fleet.maintenanceLift": "lift maintenance",
  "fleet.undeclaredHint":
    "registered at the hub but not declared by the manifest, or a local sealed import",
  "fleet.lineageStale": "serving behind floor",
  "fleet.lineageStaleHint":
    "The policy generation the hub serves is behind its own floor watermark — the signature of a stalled lineage.",
  "fleet.policyPulled": "pulled {ago} ago",
  "fleet.policySilent": "policy face silent {ago}",
  "fleet.policySilentHint":
    "The watermark holds but its confirmation instant stopped advancing — the policy watcher may be dead while the node stays online; the hub-side sweeper pushes this transition the moment it crosses the threshold.",
  "fleet.policyNever": "no completed pull",
  "fleet.crlPolled": "crl polled {ago} ago",
  "fleet.crlSilent": "crl poll silent {ago}",
  "fleet.crlSilentHint":
    "The renewal loop\u2019s confirmation instant stopped advancing \u2014 the CRL poll loop may be wedged while the node stays online (the 1h fail-closed bound only fires if the loop itself still runs).",
  "fleet.crlFailures": "{count} failed polls",
  "fleet.routeBreaker": "route breaker OPEN: {host} ({ago})",
  "fleet.routeBreakerHint":
    "The edge gateway is rejecting traffic to this host pre-dial; the last recovery probe was {probe} ago — a probe age that keeps growing on a stuck entry is the dead-recovery-machinery signature.",
  "fleet.watchersArmed": "watchers {count}/{count} armed",
  "fleet.watcherSilent": "watcher {name} silent {ago}",
  "fleet.connReconnects": "{count} reconnects/h",
  "fleet.connReconnectingHint":
    "This leg re-established its session inside the reconnect window — chronic instability. Reconnects climbing together with the renewal backoff ladder is the long-term-loss edge.",
  "fleet.connProbes": "{count} probes unanswered",
  "fleet.connProbesHint":
    "Demanding liveness roundtrips went unanswered while the heartbeat stays in-register — the one-way-blackhole signature. Check `circuit evicted` on the hub before assuming the network.",
  "fleet.leafRemaining": "leaf {left} left",
  "fleet.leafYellowOfflineHint":
    "Fewer than one rotate-ceremony lead remains on this offline-tier leaf — rotate with interflow-cli rotate before the red line (the node stops serving at expiry).",
  "fleet.leafYellowRegistrarHint":
    "The registrar-tier leaf is aging past its warn line — renewal is not landing as fast as the leaf burns; check the registrar.",
  "fleet.leafRedHint":
    "Inside the backup window: rotate NOW with interflow-cli rotate — the node stops serving at expiry, and a failed ceremony here has no margin left.",
  "fleet.fossilStream": "stream {name} idle {ago}",
  "fleet.fossilHint":
    "This stream rule is mounted and its listener armed, but no byte has crossed for longer than a multiple of its own idle budget — the service may be gone or the rule ready to remove (removal is a plan-apply operation).",
  "fleet.headroomTight": "sessions {pct}% headroom",
  "fleet.headroomHint":
    "Remaining stream-admission capacity fell under the warn line — chronic growth will hit the admission wall; check the session count growth before it rejects Opens.",
  "fleet.queuedOps": "{count} queued op(s) waiting ({ago})",
  "fleet.queuedHint":
    "Operator stream ops queued at the hub for this leg — the node is offline or has not exchanged; they apply on its next check-in.",
  "fleet.queuedStuckHint":
    "The leg is ONLINE but queued ops outlived the delivery budget — the node's intent watcher is not consuming (a working loop delivers within one watch interval).",
  "fleet.queuedDropped": "mailbox dropped {count} op(s)",
  "fleet.queuedDroppedHint":
    "The hub's stream-op mailbox overflowed at least once — an op was dropped (the oldest undelivered one); re-issue if it mattered.",
  "fleet.watcherSilentHint":
    "This resident hub task stopped ticking more than 3\u00d7 its own {interval}s cadence \u2014 the task is wedged while the hub keeps serving; check the journal for its last output before the silence started.",
  "nodeDetail.egressBreakers": "Egress breakers",
  "nodeDetail.egressBreakersNone": "all targets healthy",
  "nodeDetail.breakerOpen": "OPEN {ago}",
  "nodeDetail.breakerProbe": "probed {ago} ago",
  "nodeDetail.egressBreakersHint":
    "The per-target circuit breakers currently OPEN (connect failures tripped them; Opens are rejected pre-dial). The probe age shows when the recovery prober last checked — one that stops advancing while entries stay open is a dead prober.",
  "dep.switcher.realms": "Local realms (read-only)",
  "dep.switcher.lockedHint":
    "inferred from this machine's packs — fleet observation only, read-only",
  "dep.switcher.lockedShort": "read-only",
  "dep.advanced.file": "Deployment file",
  "dep.switcher.open": "Open deployment…",
  "dep.switcher.hint": "One folder = one deployment (~/interflow-deployments)",
  "dep.switcher.title": "Deployments",
  "dep.role.operator":
    "issuer store with a configured backup — plausibly the realm's source original; forgetting it is an escalated action",
  "dep.role.participant": "packs but no issuer — a participant's copy of the deployment",
  "dep.role.stranded":
    "no issuer of its own, or its own hub dial reports trust-mismatch — a copy that cannot speak for this machine; the exit is one click away",
  "dep.forget.action": "Forget {name} on this machine…",
  "dep.forget.title": "Forget this copy",
  "dep.forget.body":
    "{name} ({root}) is ARCHIVED out of this machine's deployment list — moved aside, never deleted.",
  "dep.forget.unaffected":
    "Sealed imports, managed packs and running nodes on this machine are untouched.",
  "dep.forget.current": "This is the open scope — it closes in the same action.",
  "dep.forget.regret":
    "Regret = move the .retired-* folder back to its original name; the entry reappears.",
  "dep.forget.confirm": "Forget this copy",
  "dep.forget.operatorTitle": "This looks like the source original",
  "dep.forget.operatorBody":
    "{name} ({root}) carries an issuer store with a CONFIGURED BACKUP — the operator tree's signature. Forgetting it removes this machine's copy of the realm's signing capability; verify its backups restore elsewhere first.",
  "dep.forget.operatorConfirm": "Forget the source original",
  "dep.forget.errorTitle": "Forgetting failed",
  "dep.forget.done":
    "{name} retired — archived to {dest}. Regret = move it back to its original name.",
  "dep.sidebar.collapse": "Collapse sidebar",
  "dep.sidebar.expand": "Expand sidebar",
  "dep.onboarding.title": "Open a deployment to begin",
  "dep.onboarding.body":
    "A deployment is one folder — the deployment file, the issuer store, and the rendered node credentials live together. Pick an existing one or create it from a template.",
  "dep.onboarding.open": "Open deployment…",
  "dep.onboarding.create": "New from template…",
  "dep.onboarding.importPack": "Import a node pack…",
  "dep.onboarding.importPackHint":
    "A .iflowpack carries the node's identity and hub endpoint — agent machines start here, no deployment tree needed.",
  "dep.onboarding.advanced": "Advanced",
  "dep.onboarding.createHint":
    "Starts a brand-new deployment (not joining an existing one).",
  "dep.onboarding.discovered": "Found on this machine",
  "dep.status.saved": "All changes published",
  "dep.status.dirty": "Unsaved edits",
  "dep.status.unpublished": "Unpublished changes",
  "dep.status.unpublishedHot": "publishes hot (<=10s to the fleet)",
  "dep.status.unpublishedRestart":
    "publishing re-renders packs and restarts local nodes",
  "dep.status.pending": "{n} request(s) waiting",
  "dep.publish": "Publish",
  "dep.publishing": "Publishing…",
  "dep.publish.policyOnly":
    "Published · config version {gen} — hot, <=10s to the fleet",
  "dep.publish.fullRender":
    "Published · config version {gen} — packs re-rendered",
  "dep.publish.noOp": "Already published",
  "dep.publish.updated": "{n} node(s) updated and restarted",
  "dep.publish.failed": "{n} node update(s) failed — retry from the node page",
  "dep.publish.frontProxyHandoff":
    "nginx fragments changed — copy the dist tree's nginx/ into the front proxy and reload nginx (the commands are in the apply output)",
  "dep.overview.fleet": "Members",
  "dep.overview.col.node": "Node",
  "dep.overview.col.here": "Here",
  "dep.overview.col.online": "Online",
  "dep.overview.col.version": "Version",
  "dep.overview.here.running": "running",
  "dep.overview.here.stopped": "stopped",
  "dep.overview.here.absent": "—",
  "dep.overview.here.open": "Open node",
  "dep.overview.nextSteps": "Next steps",
  "dep.overview.lastPublish": "Last publish",
  "dep.overview.proposals": "Stream requests",
  "dep.overview.hubUnreachable":
    "The hub is unreachable — online status and convergence unknown. Check the hub node or paths.",
  "dep.overview.hubNeverConfigured":
    "No observation credential on this machine — online status and convergence unknown. Agent-only machines: import the node pack (node-mode local observation works).",
  "dep.overview.hubMaterialUnusable":
    "This machine's issuer material is incomplete or unreadable — online status and convergence unknown. Restore it from backup or re-import the pack.",
  "dep.overview.hubTrustMismatch":
    "This machine's trust anchor does not match the hub — online status and convergence unknown. Re-import the current pack or switch to node mode.",
  "dep.overview.hubOpen": "Open the hub node",
  "dep.overview.converged": "fleet converged ✓",
  "dep.overview.catchingUp": "{n} node(s) catching up",
  "dep.overview.emptyAgents":
    "No nodes declared yet — issue the first node credential to begin.",
  "dep.overview.localOtherRealm":
    "{name} — runs here, belongs to another deployment (realm: {realm}); switch deployments to manage it",
  "dep.overview.localOther":
    "{name} — runs here, belongs to another deployment; switch deployments to manage it",
  "dep.overview.issueNode": "+ Add node",
  "dep.streams.title": "Streams",
  "dep.streams.col.name": "Name",
  "dep.streams.col.route": "Forward",
  "dep.streams.col.status": "Status",
  "dep.streams.add": "+ Add stream",
  "dep.streams.save": "Save",
  "dep.streams.adjust": "Adjust",
  "dep.streams.pause": "pause",
  "dep.streams.resume": "resume",
  "dep.streams.rename": "Rename",
  "dep.streams.delete": "Delete",
  "dep.streams.renameTitle": "Rename stream",
  "dep.streams.renameFrom": "Current name",
  "dep.streams.renameTo": "New name",
  "dep.streams.deleteTitle": "Delete stream {name}?",
  "dep.streams.deleteBody":
    "The stream stops serving after the next publish; the manifest entry is removed immediately.",
  "dep.streams.status.serving": "serving",
  "dep.streams.status.paused": "paused",
  "dep.streams.status.down": "down",
  "dep.streams.status.catchingUp": "catching up",
  "dep.streams.status.unknown": "unknown",
  "dep.streams.openSourceNode": "Open the source node",
  "dep.streams.openTargetNode": "Open the target node",
  "dep.streams.drawer.semantics":
    "This agent listens on loopback {listen}; traffic relays through the hub to {target}, which dials {remote} from its own network.",
  "dep.streams.drawer.source": "Source",
  "dep.streams.drawer.listen": "Listen",
  "dep.streams.drawer.bound": "bound",
  "dep.streams.drawer.target": "Target",
  "dep.streams.drawer.idle": "Idle timeout",
  "dep.streams.drawer.idleDefault": "default",
  "dep.streams.drawer.error": "Last error",
  "dep.streams.drawer.gen": "gen {floor} → {serving}",
  "dep.streams.empty":
    "No streams yet — add the first one to forward a port to another node.",
  "dep.services.routes": "Public routes",
  "dep.services.col.host": "Host",
  "dep.services.col.service": "Service",
  "dep.services.col.maxBodySize": "Max body",
  "dep.services.maxBodyDefault": "(default)",
  "dep.services.routeAdd": "+ Add route",
  "dep.services.node": "Node services",
  "dep.services.col.node": "Node",
  "dep.services.col.address": "Effective address",
  "dep.services.col.default": "Default",
  "dep.services.editDefault": "Edit default",
  "dep.services.delete": "Delete",
  "dep.services.overridden": "overridden on this machine",
  "dep.services.notHere": "not on this machine",
  "dep.services.addressTitle": "Where this machine dials {service}",
  "dep.services.addressLive":
    "Applies live — the next connection dials the new target.",
  "dep.services.deleteRouteTitle": "Delete route {name}?",
  "dep.services.deleteRouteBody":
    "The route leaves the manifest immediately and stops serving at the next publish.",
  "dep.services.deleteServiceTitle": "Delete service {name}?",
  "dep.services.deleteServiceBody":
    "The service leaves the manifest immediately; the change reaches nodes at the next publish.",
  "dep.services.empty": "No services declared yet.",
  "dep.node.addHere": "Add on this machine now",
  "dep.node.addedHere": "Added — opening Nodes…",
} as const;

export type TKey = keyof typeof EN;
