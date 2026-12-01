import { useEffect, useState } from "react";
import { Archive, Lock } from "lucide-react";
import { api, type DeploymentDto, type DeploymentForgetDto } from "../api";
import { useT } from "../i18n";
import { createEntryVisible } from "../lib/shellFace";
import CreateDeploymentDialog from "../components/CreateDeploymentDialog";
import { Button, Modal } from "../components/ui";
import { DialogTitle } from "../components/ui/dialog";
import { InfoHint } from "../components/ui/tooltip";
import { useDeployment } from "./DeploymentContext";
import ForgetDeploymentDialog from "./ForgetDeploymentDialog";
import { RoleBadge } from "./RoleBadge";

/// The sidebar's scope picker (the realm-axis group's header,
/// 2026-10-15 nav re-axis): the switcher governs the WHOLE sidebar. Its
/// list is two kinds of realm context — discovered deployments
/// (writable: the manifest-editing scope) and 🔒 realms inferred from
/// this machine's packs (read-only: presence only, no deployment tree
/// behind them; a realm already covered by a discovered deployment
/// never double-lists). With no scope open the header stays a quiet
/// action (打开部署… — never a fault tone) while the group's body stays
/// collapsed, and on a node-carrying machine with no deployments found
/// the picker drops the create entry and its guidance copy — nodes are
/// the truth there, not a missing deployment.
export default function DeploymentSwitcher({
  collapsed = false,
  hasNodes = false,
  realms = [],
  realmScope = null,
  onPickDeployment,
  onPickRealm,
  onCloseScope,
}: {
  collapsed?: boolean;
  hasNodes?: boolean;
  /// This machine's inferred 🔒 realm candidates (pack principals of
  /// its mesh agents — the shell's `meshRealms(nodes)`).
  realms?: string[];
  /// The active 🔒 realm scope, if any (mutually exclusive with an open
  /// deployment).
  realmScope?: string | null;
  onPickDeployment: (root: string) => Promise<boolean>;
  onPickRealm: (name: string) => void;
  onCloseScope: () => Promise<void>;
}) {
  const { t } = useT();
  const { deployment } = useDeployment();
  const [open, setOpen] = useState(false);
  const [list, setList] = useState<DeploymentDto[]>([]);
  const [listLoaded, setListLoaded] = useState(false);
  const [root, setRoot] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [forgetTarget, setForgetTarget] = useState<DeploymentDto | null>(null);
  const [forgot, setForgot] = useState<DeploymentForgetDto | null>(null);

  /// The list re-pull, factored out of the open effect: a forget must
  /// refresh what the modal shows WITHOUT waiting for a reopen (the effect
  /// keys on `open` alone — the seam this helper exists to close).
  const refreshList = () => {
    void api
      .deploymentList()
      .then((l) => {
        setList(l);
        setListLoaded(true);
      })
      .catch(() => setListLoaded(true));
  };

  useEffect(() => {
    if (!open) return;
    setListLoaded(false);
    refreshList();
    void api
      .deployDefaults()
      .then((d) => setRoot(d.root))
      .catch(() => {});
  }, [open]);

  /// A discovered deployment already carries the realm's writable face —
  /// its realm never double-lists as a 🔒 entry.
  const lockedRealms = realms.filter((r) => !list.some((d) => d.name === r));

  /// The deployed-end form (nodes on board, no deployments found) speaks
  /// the neutral picker — open-only, no onboarding guidance.
  const nodeOnlyForm = listLoaded && list.length === 0 && hasNodes;

  const pick = async (path: string) => {
    setBusy(true);
    const ok = await onPickDeployment(path);
    setBusy(false);
    if (ok) setOpen(false);
  };

  const headerTitle = deployment
    ? `${deployment.name} — ${deployment.root}`
    : realmScope !== null
      ? `${realmScope} 🔒`
      : t("dep.switcher.open");

  return (
    <>
      <button
        onClick={() => setOpen(true)}
        title={headerTitle}
        className={`flex w-full cursor-pointer items-center rounded-lg border border-line bg-bg-2 py-2 text-left outline-none transition-colors duration-150 hover:bg-bg-hover focus-visible:ring-[3px] focus-visible:ring-accent-tint ${
          collapsed ? "justify-center px-0" : "gap-2 px-2.5"
        }`}
      >
        <span className="inline-block size-2 shrink-0 rounded-full bg-accent" />
        {!collapsed && (
          <>
            <span className="flex min-w-0 flex-1 items-center gap-1.5">
              <span className="truncate text-base font-medium">
                {deployment
                  ? deployment.name
                  : realmScope !== null
                    ? realmScope
                    : t("dep.switcher.open")}
              </span>
              {deployment === null && realmScope !== null && (
                <Lock
                  className="size-3.5 shrink-0 text-fg-3"
                  aria-label="read-only"
                />
              )}
            </span>
            <span className="text-small text-fg-3">▾</span>
          </>
        )}
      </button>

      {open && (
        <Modal onClose={() => setOpen(false)}>
          <DialogTitle>
            {t("dep.switcher.title")}
            {!nodeOnlyForm && (
              <InfoHint
                text={t("dep.switcher.hint")}
                className="relative -top-px"
              />
            )}
          </DialogTitle>
          <div className="flex max-h-[50vh] flex-col gap-1 overflow-auto">
            {forgot !== null && (
              // The retirement narrative, said once at the moment of the
              // act: where the copy went, how to regret. (Later launches
              // get the startup notice; this banner is the act's receipt.)
              <div className="flex items-start gap-2 rounded-lg border border-warn/45 bg-warn/10 px-3 py-2 text-small text-warn">
                <span className="min-w-0 flex-1 break-words">
                  {t("dep.forget.done", {
                    name: forgot.name,
                    dest: forgot.archived_to,
                  })}
                </span>
                <Button variant="link" size="sm" onClick={() => setForgot(null)}>
                  {t("app.dismiss")}
                </Button>
              </div>
            )}
            {list.map((d) => (
              // The row: the pick target plus this machine's ROLE badge and
              // the row's exit verb (2026-11-14). A stranded copy's exit
              // stays lit — the poison form carries its own cue; the quiet
              // roles reveal theirs on hover.
              <div
                key={d.root}
                className={`group flex items-center gap-1 rounded-lg ${
                  deployment?.root === d.root ? "bg-accent-tint" : ""
                }`}
              >
                <button
                  disabled={busy}
                  onClick={() => void pick(d.root)}
                  className="flex min-w-0 flex-1 cursor-pointer items-baseline justify-between rounded-lg px-2.5 py-1.5 text-left outline-none transition-colors duration-150 hover:bg-bg-hover focus-visible:ring-[3px] focus-visible:ring-accent-tint"
                >
                  <span className="flex items-center gap-1.5 text-base font-medium">
                    {d.name}
                    <RoleBadge role={d.role} />
                  </span>
                  <span className="font-mono text-micro text-fg-3">{d.root}</span>
                </button>
                <button
                  disabled={busy}
                  title={t("dep.forget.action", { name: d.name })}
                  onClick={() => setForgetTarget(d)}
                  className={`shrink-0 cursor-pointer rounded-lg p-1.5 outline-none transition-colors duration-150 hover:bg-bg-hover focus-visible:ring-[3px] focus-visible:ring-accent-tint ${
                    d.role === "stranded"
                      ? "text-warn"
                      : "text-fg-3 opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
                  }`}
                >
                  <Archive className="size-4" aria-label={t("dep.forget.action", { name: d.name })} />
                </button>
              </div>
            ))}
            {list.length === 0 && (
              <p className="m-0 px-2.5 py-1.5 text-small text-fg-3">
                {t("dep.onboarding.discovered")} — ∅
              </p>
            )}
            {lockedRealms.length > 0 && (
              <>
                <span className="mt-2 px-2.5 text-small font-semibold uppercase tracking-[0.05em] text-fg-3">
                  {t("dep.switcher.realms")}
                </span>
                {lockedRealms.map((name) => (
                  <button
                    key={name}
                    disabled={busy}
                    title={t("dep.switcher.lockedHint")}
                    onClick={() => {
                      onPickRealm(name);
                      setOpen(false);
                    }}
                    className={`flex cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 text-left outline-none transition-colors duration-150 hover:bg-bg-hover focus-visible:ring-[3px] focus-visible:ring-accent-tint ${
                      deployment === null && realmScope === name
                        ? "bg-accent-tint"
                        : ""
                    }`}
                  >
                    <Lock className="size-3.5 shrink-0 text-fg-3" aria-hidden />
                    <span className="text-base font-medium">{name}</span>
                    <span className="ml-auto text-micro text-fg-3">
                      {t("dep.switcher.lockedShort")}
                    </span>
                  </button>
                ))}
              </>
            )}
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="secondary"
              onClick={async () => {
                const { open } = await import("@tauri-apps/plugin-dialog");
                const picked = await open({
                  title: t("dep.onboarding.open"),
                  directory: true,
                  defaultPath: root ?? undefined,
                });
                if (typeof picked === "string") await pick(picked);
              }}
            >
              {t("dep.onboarding.open")}
            </Button>
            {createEntryVisible(list.length > 0, hasNodes) && (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setCreateOpen(true)}
              >
                {t("dep.onboarding.create")}
              </Button>
            )}
            {(deployment !== null || realmScope !== null) && (
              <Button
                size="sm"
                variant="link"
                onClick={async () => {
                  await onCloseScope();
                  setOpen(false);
                }}
              >
                {t("common.close")}
              </Button>
            )}
          </div>
        </Modal>
      )}

      {createOpen && (
        <CreateDeploymentDialog
          root={root}
          onClose={() => setCreateOpen(false)}
          onCreated={(path) => {
            setCreateOpen(false);
            void pick(path.replace(/\/[^/]*$/, ""));
          }}
        />
      )}

      {forgetTarget !== null && (
        <ForgetDeploymentDialog
          target={forgetTarget}
          isCurrent={deployment?.root === forgetTarget.root}
          onDone={async (report) => {
            setForgetTarget(null);
            setForgot(report);
            // The open scope's close rode the forget backend-side (watcher
            // aborted, remembered current cleared); the shell's own scope
            // state resets through the same close path a manual close uses.
            if (report.was_current) await onCloseScope();
            refreshList();
          }}
          onClose={() => setForgetTarget(null)}
        />
      )}
    </>
  );
}
