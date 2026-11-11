import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import { AuditPage } from "./AuditPage";

describe("AuditPage · chain verification", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reports a failed verification and lets it be run again, instead of spinning", async () => {
    let healthy = false;
    stubApi((_method, path) => {
      if (path.startsWith("/audit?")) return { items: [], total: 0, limit: 50, offset: 0 };
      if (path === "/audit/facets") return { actions: [], entity_types: [], actors: [] };
      if (path === "/audit/verify") return healthy ? { ok: true, entries: 12, first_bad_id: null } : apiError(500, "boom");
      return undefined;
    });
    renderApp(<AuditPage />, { permissions: ["audit:read"], url: "/audit" });

    expect(await screen.findByText("Couldn't verify the chain")).toBeInTheDocument();
    expect(screen.queryByText("Verifying chain")).not.toBeInTheDocument();

    healthy = true;
    await userEvent.click(screen.getByRole("button", { name: "Re-verify" }));
    expect(await screen.findByText("Chain intact")).toBeInTheDocument();
    expect(screen.queryByText("Couldn't verify the chain")).not.toBeInTheDocument();
  });
});
