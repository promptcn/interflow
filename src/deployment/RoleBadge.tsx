import { Badge } from "../components/ui";
import { useT, type TFn } from "../i18n";
import type { DeploymentRoleDto } from "../api";

/// The machine-role badge (2026-11-14): what a deployment folder IS on
/// this machine — the axis the list was missing. Same invariant as
/// KindBadge: the term is the product vocabulary (the DTO's wire tag,
/// never localized, never overridable) and the hover title is the
/// localized judgment basis, so "term + explanation" is a component
/// invariant rather than per-call-site discipline. The stranded tone is
/// warn BY DESIGN — the poison-copy form carries its exit cue.
const ROLE_TONE = {
  operator: "accent",
  participant: "neutral",
  stranded: "warn",
} as const satisfies Record<DeploymentRoleDto, "accent" | "neutral" | "warn">;

const ROLE_BLURB = {
  operator: "dep.role.operator",
  participant: "dep.role.participant",
  stranded: "dep.role.stranded",
} as const satisfies Record<DeploymentRoleDto, Parameters<TFn>[0]>;

export function RoleBadge({ role }: { role: DeploymentRoleDto }) {
  const { t } = useT();
  return (
    <Badge tone={ROLE_TONE[role]} title={t(ROLE_BLURB[role])}>
      {role}
    </Badge>
  );
}
