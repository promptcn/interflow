import { Plus } from "lucide-react";
import {
  api,
  effectiveTransport,
  formatAgeSecs,
  formatAgoSecs,
  formatRemainingSecs,
  isRunning,
  leafPhase,
  policyInverted,
  stateText,
  type NodeInfo,
} from "../api";
import { CRL_SILENT_AFTER_SECS } from "../lib/fleetRows";
import { packMovedOn, packWatchAction, packWatchFace } from "../lib/packStatus";
import { localeOf, useT } from "../i18n";
import { cn } from "../lib/utils";
import { Button, Hint, InfoRow, SectionPanel } from "./ui";

/// The detail page's default view: what gets a glance every day — state
/// and operations, health signals — one screen, no scrolling
/// (2026-10-09 frequency layering). The health rows moved here from the
/// old Identity section: warn/critical phases are push-mode exceptions,
/// and exceptions live where the user lands, not one click away. Peers
/// moved out to its own view (2026-10-12): peer presence is fleet-level
/// context, not this node's private status.
export default function NodeStatusView({
  node,
  onChanged,
  onError,
  onRemoved,
  onRequestStream,
}: {
  node: NodeInfo;
  onChanged: () => Promise<void>;
  onError: (message: string) => void;
  onRemoved: () => void;
  onRequestStream: () => void;
}) {
  const { t, lang } = useT();
  const running = isRunning(node.state);
  // The hub's registration receipt rides with the Connected state — the
  // egress address the hub observed plus the registration moment.
  const receipt =
    typeof node.state === "object" && node.state !== null && node.state.Connected
      ? node.state.Connected.hub_receipt
      : null;
  // The agent's own QUIC-timeout reason carries the "switch to h2" hint in
  // its text; surface the actionable short form instead of burying it in
  // the state line (the full reason still shows there).
  const quicDialTimeout =
    typeof node.state === "object" &&
    node.state !== null &&
    node.state.Reconnecting?.reason.includes("QUIC connect") === true;
  const reconnecting =
    typeof node.state === "object" && node.state !== null && "Reconnecting" in node.state;
  const stale = policyInverted(node.policy);
  // The pack-watch face: only when the directory moved on.
  const moved = node.pack && packMovedOn(node.pack) ? packWatchFace(node.pack, t) : null;
  // The CRL-poll level's silent classification, judged against the render
  // clock (the local face has no capture anchor — the renewal loop's own
  // atomics ARE the truth here, and the panel degrades honestly when the
  // level ages past the silent threshold).
  const crlSilent = (() => {
    if (!node.crl) return null;
    if (node.crl.last_success_unix === 0) return null;
    const age = Math.max(0, Math.floor(Date.now() / 1000) - node.crl.last_success_unix);
    return age > CRL_SILENT_AFTER_SECS ? age : null;
  })();

  const start = async () => {
    try {
      await api.startNode(node.id);
      await onChanged();
    } catch (e) {
      onError(t("nodeDetail.startFailed", { error: String(e) }));
    }
  };

  const stop = async () => {
    try {
      await api.stopNode(node.id);
      await onChanged();
    } catch (e) {
      onError(t("nodeDetail.stopFailed", { error: String(e) }));
    }
  };

  // Restart onto the pack at the node's directory — the action behind the
  // pack-watch face. The directory is validated first; a failure leaves the
  // running node untouched and names the reason.
  const apply = async () => {
    try {
      await api.reconcileNode(node.id);
      await onChanged();
    } catch (e) {
      onError(t("nodeDetail.applyFailed", { error: String(e) }));
    }
  };

  const remove = async () => {
    try {
      await api.removeNode(node.id);
      onRemoved();
      await onChanged();
    } catch (e) {
      onError(t("nodeDetail.removeFailed", { error: String(e) }));
    }
  };

  return (
    <>
      <SectionPanel
        title={t("nodeDetail.status")}
        actions={
          <>
            <Button variant="primary" disabled={running} onClick={start}>
              {t("common.start")}
            </Button>
            <Button disabled={!running} onClick={stop}>
              {t("common.stop")}
            </Button>
            <Hint text={t("nodeDetail.removeTitle")}>
              <Button variant="danger" disabled={running} onClick={remove}>
                {t("common.remove")}
              </Button>
            </Hint>
            {moved && packWatchAction(node.pack) === "apply" && (
              <Hint text={t("nodeCard.applyTitle")}>
                <Button onClick={apply}>{t("common.apply")}</Button>
              </Hint>
            )}
            {node.kind === "mesh_agent" && running && (
              <Button onClick={onRequestStream}>
                <Plus className="size-4" />
                {t("proposal.requestStream")}
              </Button>
            )}
          </>
        }
      >
        <span className="text-base">{stateText(node.state, t)}</span>
        {receipt && (
          <span className="text-small text-fg-3">
            {t("nodeDetail.receiptBase", {
              transport: effectiveTransport(node) === "quic" ? "QUIC" : "h2",
            })}
            {receipt.egress_ip ? t("nodeDetail.receiptEgress", { ip: receipt.egress_ip }) : ""}
            {t("nodeDetail.receiptRegistered", {
              time: new Date(receipt.registered_at_unix * 1000).toLocaleTimeString(
                localeOf(lang),
              ),
            })}
          </span>
        )}
        {quicDialTimeout && (
          <span className="text-small text-warn">{t("nodeDetail.quicTimeout")}</span>
        )}
        {reconnecting && !quicDialTimeout && (
          <span className="text-small text-fg-3">{t("nodeDetail.willReconnect")}</span>
        )}
      </SectionPanel>

      {(node.policy || node.credential || moved) && (
        <SectionPanel title={t("nodeDetail.health")}>
          {/* The directory against the pack this node started on
              (2026-11-28): what is on disk, and whether a restart adopts
              it. */}
          {moved && (
            <InfoRow label={t("nodeDetail.packOnDisk")}>
              <Hint text={moved.title}>
                <span
                  className={cn(
                    "text-small",
                    moved.tone === "critical" ? "text-critical" : "text-warn",
                  )}
                >
                  {node.pack?.on_disk_generation
                    ? t("nodeCard.packAdvanced", { to: node.pack.on_disk_generation })
                    : moved.badge}
                </span>
              </Hint>
            </InfoRow>
          )}
          {node.policy && (
            <InfoRow label={t("nodeDetail.policyGeneration")}>
              {(() => {
                // A rejected `state/policy` bundle is a standing condition
                // of the node (the embedded snapshot serves): shown here for
                // as long as it stands, logged once by the lifecycle loop.
                const rejected = node.policy.rejected;
                const text = `gen ${node.policy.generation} · ${
                  node.policy.source === "state_policy"
                    ? t("nodeDetail.policySourceState")
                    : t("nodeDetail.policySourcePack")
                }${
                  node.policy.hub_generation != null
                    ? t("nodeDetail.policyHubGen", { gen: String(node.policy.hub_generation) })
                    : ""
                }${rejected ? ` · ${t("nodeDetail.policyRejected")}` : ""}`;
                return (
                  <Hint
                    text={
                      stale
                        ? t("nodeDetail.policyStaleTitle")
                        : rejected
                          ? t("nodeDetail.policyRejectedTitle")
                          : t("nodeDetail.policyTitle")
                    }
                  >
                    <span
                      className={cn(
                        "text-small",
                        stale || rejected ? "text-warn" : "text-fg-3",
                      )}
                    >
                      {text}
                    </span>
                  </Hint>
                );
              })()}
            </InfoRow>
          )}
          {node.policy?.pull && (
            <InfoRow label={t("nodeDetail.policyPull")}>
              <Hint text={t("nodeDetail.policyPullTitle")}>
                <span
                  className={cn(
                    "text-small",
                    node.policy.pull.last_ok_unix === 0 ? "text-warn" : "text-fg-3",
                  )}
                >
                  {node.policy.pull.last_ok_unix === 0
                    ? t("nodeDetail.policyPullNever")
                    : t("nodeDetail.policyPullOk", {
                        ago: formatAgoSecs(node.policy.pull.last_ok_unix),
                        fails: String(node.policy.pull.failures_total),
                      })}
                </span>
              </Hint>
            </InfoRow>
          )}
          {node.crl && (
            <InfoRow label={t("nodeDetail.crlPoll")}>
              <Hint text={t("nodeDetail.crlPollTitle")}>
                <span
                  className={cn(
                    "text-small",
                    crlSilent ? "text-warn" : "text-fg-3",
                  )}
                >
                  {t("nodeDetail.crlPollOk", {
                    ago: formatAgoSecs(node.crl.last_success_unix),
                    fails: String(node.crl.failures_total),
                  })}
                  {crlSilent ? ` · ${t("fleet.crlSilent", { ago: formatAgeSecs(crlSilent) })} ⚠` : ""}
                </span>
              </Hint>
            </InfoRow>
          )}
          {node.credential && (
            <InfoRow label={t("nodeDetail.credentialsExpire")}>
              <Hint text={t("nodeDetail.credentialsExpireTitle")}>
                <span
                  className={cn(
                    "text-small",
                    leafPhase(node.credential) === "warn" && "text-warn",
                    leafPhase(node.credential) === "critical" && "text-critical",
                    leafPhase(node.credential) === null && "text-fg-3",
                  )}
                >
                  {node.credential.not_after} ·{" "}
                  {t("addNode.timeLeft", { time: formatRemainingSecs(node.credential.remaining_secs) })}
                </span>
              </Hint>
            </InfoRow>
          )}
        </SectionPanel>
      )}

      {/* The egress breaker table's open set (mesh agents, running,
          breaker enabled — 2026-10-19): stuck-OPEN targets and the
          recovery prober's own liveness, both legible from the row
          instants without pulling the metrics face. */}
      {node.kind === "mesh_agent" && running && node.breakers != null && (
        <SectionPanel title={t("nodeDetail.egressBreakers")}>
          {node.breakers.length === 0 ? (
            <span className="text-small text-fg-3">{t("nodeDetail.egressBreakersNone")}</span>
          ) : (
            node.breakers.map((b) => (
              <InfoRow key={b.target} label={b.target}>
                <Hint text={t("nodeDetail.egressBreakersHint")}>
                  <span className="text-small text-warn">
                    {t("nodeDetail.breakerOpen", {
                      ago: formatAgeSecs(Math.max(0, Math.floor(Date.now() / 1000) - b.opened_unix)),
                    })}
                    {" · "}
                    {t("nodeDetail.breakerProbe", {
                      ago: formatAgeSecs(Math.max(0, Math.floor(Date.now() / 1000) - b.last_probe_unix)),
                    })}
                  </span>
                </Hint>
              </InfoRow>
            ))
          )}
        </SectionPanel>
      )}

      {/* What is REALLY listening (mesh agents, running) — the actual-state
          counterpart of the rules: per-rule bound address (port picks
          materialized) or the bind failure. A green card plus a gone
          listener shows as exactly that (the 2026-10-09 honesty axis). */}
      {node.kind === "mesh_agent" && running && node.listeners != null && (
        <SectionPanel title={t("nodeDetail.listeners")}>
          {node.listeners.length === 0 ? (
            <span className="text-small text-fg-3">{t("nodeDetail.listenersNone")}</span>
          ) : (
            node.listeners.map((l) => (
              <InfoRow key={l.rule} label={l.rule}>
                {l.bound_addr != null ? (
                  <Hint text={t("nodeDetail.listenerBoundTitle")}>
                    <span className="font-mono text-small text-fg-3">{l.bound_addr}</span>
                  </Hint>
                ) : (
                  <Hint text={l.last_error ?? t("nodeDetail.listenerDownTitle")}>
                    <span className="text-small text-critical">
                      {t("nodeDetail.listenerNotServing")}
                    </span>
                  </Hint>
                )}
                {/* A bound listener with a recorded error = a replace retry
                    pending (the old listener keeps serving) — warn, not
                    critical. */}
                {l.bound_addr != null && l.last_error != null && (
                  <Hint text={l.last_error}>
                    <span className="text-small text-warn">{t("nodeDetail.listenerRetry")}</span>
                  </Hint>
                )}
              </InfoRow>
            ))
          )}
        </SectionPanel>
      )}
    </>
  );
}
