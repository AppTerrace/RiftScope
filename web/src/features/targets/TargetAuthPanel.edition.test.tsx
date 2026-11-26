/* A target's login on an install whose edition has no authenticated scanning:
   one line in place of the form — and, where credentials were kept from
   before, what they do to its scans and the way to clear them. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { TargetAuth } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { TargetAuthPanel } from "./TargetAuthPanel";

const TARGET = {
  id: "t1",
  project_id: "p1",
  hostname: "shop.example.test",
  base_url: "https://shop.example.test",
  actionable: true,
} as TargetRow;

function serve(stored: TargetAuth, edition: "community" | "standard" = "community") {
  return stubApi((method, path) => {
    if (path === "/system/entitlements") return entitlements(edition);
    if (path === "/targets/t1/identities") return [];
    if (path === "/targets/t1/auth") return method === "DELETE" ? { ...stored, kind: "none" } : stored;
    return undefined;
  });
}

const render = () =>
  renderApp(<TargetAuthPanel target={TARGET} />, { permissions: ["targets:manage", "scans:run"] });

describe("TargetAuthPanel without the edition", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is one line in place of the form", async () => {
    serve({ kind: "none", config: {}, secret_set: false, updated_at: null });
    render();
    expect(await screen.findByText("Authenticated scanning needs Standard.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
    for (const gone of ["Method", "Account"]) expect(screen.queryByLabelText(gone)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Save/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Clear/ })).not.toBeInTheDocument();
  });

  it("says stored credentials stop the scans, and clears them", async () => {
    const calls = serve({ kind: "cookie", config: {}, secret_set: true, updated_at: null });
    render();
    expect(await screen.findByText("Scans of this target are refused while it has credentials.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Clear/ }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /targets/t1/auth"));
  });

  it("is the whole form where the edition has it", async () => {
    serve({ kind: "none", config: {}, secret_set: false, updated_at: null }, "standard");
    render();
    expect(await screen.findByLabelText("Method")).toBeInTheDocument();
    expect(screen.queryByText(/needs Standard/)).not.toBeInTheDocument();
  });
});
