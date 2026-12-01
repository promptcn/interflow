import { describe, expect, it } from "vitest";
import { routeCeilingSubmission, routeFrontProxy } from "./routeForm";
import type { ManifestSummaryDto } from "../api";

function summary(mode: ManifestSummaryDto["public_tls"]["mode"]): ManifestSummaryDto {
  return {
    realm: { id: "portal", control_endpoint: "" },
    public_tls: { mode, email: null, directory: null },
    identity: {
      mode: "offline",
      leaf_ttl: null,
      leaf_ttl_bounds: { min: "7d", max: "365d", default: "90d" },
      registrar_endpoint: "",
    },
    workspaces: ["main"],
    agents: [],
    ingress: [],
    routes: [],
    default_max_body_size: "100m",
    hubs: [],
    issues: [],
  };
}

describe("routeFrontProxy", () => {
  it("carries the rendered default only behind a front proxy", () => {
    expect(routeFrontProxy(summary("frontend-proxy"))).toEqual({
      defaultMaxBodySize: "100m",
    });
    // The validator refuses a declared ceiling here; the form shows none.
    expect(routeFrontProxy(summary("acme"))).toBeNull();
    expect(routeFrontProxy(summary("manual"))).toBeNull();
  });
});

describe("routeCeilingSubmission", () => {
  const frontProxy = { defaultMaxBodySize: "100m" };

  it("behind a front proxy the field is the whole truth", () => {
    expect(routeCeilingSubmission(frontProxy, "", null)).toBeNull();
    expect(routeCeilingSubmission(frontProxy, "   ", "25m")).toBeNull();
    expect(routeCeilingSubmission(frontProxy, " 25M ", null)).toBe("25M");
  });

  it("with no front proxy a held ceiling is submitted back untouched", () => {
    expect(routeCeilingSubmission(null, "", "25m")).toBe("25m");
    expect(routeCeilingSubmission(null, "2m", null)).toBeNull();
  });
});
