import { useState } from "react";
import {
  api,
  DeploymentForgetError,
  type DeploymentDto,
  type DeploymentForgetDto,
} from "../api";
import { useT } from "../i18n";
import { ConfirmDialog } from "../components/ui";

/// The shared confirmation flow for forgetting this machine's copy of a
/// deployment (2026-11-14): one narrative confirm — what moves, what
/// stays untouched, how to regret — and for a tree that reads as the
/// source original an ESCALATED second confirm (the GUI face of the
/// CLI's --allow-operator: the guard is passable, only deliberately).
/// The busy window covers the tree's watcher quieting and the archive
/// rename; `onDone` receives where the copy went and whether the open
/// scope just closed with it. Failures arrive as the TYPED verdict face
/// (`DeploymentForgetError`): the message already carries cause +
/// prescription in the user's language, and the Retry button appears
/// exactly when retrying is the prescription (a locked tree, a watcher
/// that outlived its stop budget) — never on a guard refusal.
export default function ForgetDeploymentDialog({
  target,
  isCurrent,
  onDone,
  onClose,
}: {
  target: DeploymentDto;
  /// The forgotten copy is the open scope — its close rides the forget
  /// (the narrative says so; the caller resets its scope state).
  isCurrent: boolean;
  onDone: (report: DeploymentForgetDto) => void | Promise<void>;
  onClose: () => void;
}) {
  const { t } = useT();
  const [operatorConfirmed, setOperatorConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; retryable: boolean } | null>(
    null,
  );
  const escalated = target.role === "operator" && !operatorConfirmed;

  const runForget = () => {
    setBusy(true);
    api
      .deploymentForget(target.root, target.role === "operator")
      .then(async (report) => {
        await onDone(report);
      })
      .catch((e) => {
        setError(
          e instanceof DeploymentForgetError
            ? { message: e.message, retryable: e.retryable }
            : {
                message: e instanceof Error ? e.message : String(e),
                retryable: false,
              },
        );
        setBusy(false);
      });
  };

  if (error !== null) {
    return (
      <ConfirmDialog
        title={t("dep.forget.errorTitle")}
        message={error.message}
        confirmLabel={error.retryable ? t("common.retry") : t("common.close")}
        onConfirm={
          error.retryable
            ? () => {
                setError(null);
                runForget();
              }
            : onClose
        }
        onClose={onClose}
      />
    );
  }

  return (
    <ConfirmDialog
      title={escalated ? t("dep.forget.operatorTitle") : t("dep.forget.title")}
      message={[
        escalated
          ? t("dep.forget.operatorBody", { name: target.name, root: target.root })
          : t("dep.forget.body", { name: target.name, root: target.root }),
        t("dep.forget.unaffected"),
        isCurrent ? t("dep.forget.current") : null,
        t("dep.forget.regret"),
      ]
        .filter((line) => line !== null)
        .join("\n\n")}
      confirmLabel={
        escalated ? t("dep.forget.operatorConfirm") : t("dep.forget.confirm")
      }
      danger={escalated}
      busy={busy}
      onConfirm={() => {
        // The operator guard's GUI face: the first confirm only ESCALATES
        // (the dialog re-renders with the source-original narrative); the
        // second one is the deliberate pass — the same two-step shape the
        // CLI names --allow-operator.
        if (escalated) {
          setOperatorConfirmed(true);
          return;
        }
        runForget();
      }}
      onClose={onClose}
    />
  );
}
