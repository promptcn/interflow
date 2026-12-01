import type { ManifestSummaryDto } from "../api";

/**
 * The front proxy's part of the route form.
 *
 * Under `frontend-proxy` each route's request-body ceiling is rendered into
 * its vhost, so the form shows the ceiling — and the default an undeclared
 * route gets, so a hint never disagrees with what will be rendered. Under
 * the other public-TLS modes nothing carries a ceiling (a declared one is
 * dead config the validator refuses), and the form shows none.
 */
export function routeFrontProxy(
  summary: ManifestSummaryDto,
): { defaultMaxBodySize: string } | null {
  return summary.public_tls.mode === "frontend-proxy"
    ? { defaultMaxBodySize: summary.default_max_body_size }
    : null;
}

/**
 * What the route form submits for the ceiling, given what it shows.
 *
 * Behind a front proxy the field is the whole truth: blank means "the
 * default", anything else is the typed ceiling. Where no front proxy exists
 * the field is not shown, so a ceiling the document already holds is
 * submitted back untouched — the form resubmits what it shows, never what
 * it hides.
 */
export function routeCeilingSubmission(
  frontProxy: { defaultMaxBodySize: string } | null,
  typed: string,
  declared: string | null,
): string | null {
  if (frontProxy === null) return declared;
  const trimmed = typed.trim();
  return trimmed === "" ? null : trimmed;
}
