/* The license as the UI reads it: a known edition marks what it lacks; a
   refusal, a failure or an answer of the wrong shape marks nothing and blocks
   nothing. */
import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import type { Feature } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { EditionBadge } from "./EditionBadge";
import { useEntitlements } from "./useEntitlements";

/** Says what the hook says about `feature`, next to the feature's marker. */
function Probe({ feature }: { feature: Feature }) {
  const ent = useEntitlements();
  return (
    <div>
      <output aria-label="has">{String(ent.has(feature))}</output>
      <output aria-label="needs">{String(ent.needs(feature))}</output>
      <output aria-label="organizations full">{String(ent.full("organizations"))}</output>
      <output aria-label="target limit">{JSON.stringify(ent.limit("active_targets"))}</output>
      <EditionBadge feature={feature} />
    </div>
  );
}

const read = (name: string) => screen.getByRole("status", { name }).textContent;

function serve(answer: () => unknown) {
  return stubApi((method, path) => (method === "GET" && path === "/system/entitlements" ? answer() : undefined));
}

describe("useEntitlements", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("marks what Community lacks with the edition that adds it", async () => {
    serve(() => entitlements("community"));
    renderApp(<Probe feature="focus" />);
    const marker = await screen.findByRole("button", {
      name: "Professional: Focus scans and function catalogs need Professional or above. This install runs Community.",
    });
    expect(marker).toHaveTextContent("Professional");
    expect(read("has")).toBe("false");
    expect(read("needs")).toBe("professional");
    // One organization of one: the next is refused.
    expect(read("organizations full")).toBe("true");
    expect(read("target limit")).toBe(JSON.stringify({ used: 0, max: 5 }));
  });

  it("marks nothing the edition includes, and treats a limit of 0 as none", async () => {
    const calls = serve(() => entitlements("enterprise"));
    renderApp(<Probe feature="mobile" />);
    await vi.waitFor(() => expect(calls).toContain("GET /system/entitlements"));
    await vi.waitFor(() => expect(read("target limit")).toBe("null"));
    expect(read("has")).toBe("true");
    expect(read("needs")).toBe("null");
    expect(read("organizations full")).toBe("false");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("names the add-on for mobile app analysis", async () => {
    serve(() => entitlements("standard"));
    renderApp(<Probe feature="mobile" />);
    expect(
      await screen.findByRole("button", {
        name: "Enterprise or Mobile add-on: Mobile app analysis needs Enterprise or the Mobile add-on. This install runs Standard.",
      }),
    ).toBeInTheDocument();
  });

  it("reads a 403 as unknown: nothing is marked or blocked, and it is not asked again", async () => {
    const calls = serve(() => apiError(403, "Not available to client viewers"));
    renderApp(<Probe feature="focus" />);
    await vi.waitFor(() => expect(calls).toContain("GET /system/entitlements"));
    expect(read("has")).toBe("true");
    expect(read("needs")).toBe("null");
    expect(read("organizations full")).toBe("false");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(calls.filter((c) => c === "GET /system/entitlements")).toHaveLength(1);
  });

  it("reads a failure, or an answer it does not recognise, as unknown", async () => {
    serve(() => apiError(500, "boom"));
    const { unmount } = renderApp(<Probe feature="api_tokens" />);
    await vi.waitFor(() => expect(read("has")).toBe("true"));
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    unmount();

    vi.unstubAllGlobals();
    const calls = serve(() => ({ detail: "something else entirely" }));
    renderApp(<Probe feature="api_tokens" />);
    await vi.waitFor(() => expect(calls).toContain("GET /system/entitlements"));
    expect(read("has")).toBe("true");
    expect(read("needs")).toBe("null");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("does not ask on behalf of a client viewer, whom the API refuses", async () => {
    const calls = serve(() => entitlements("community"));
    const viewer = { id: "v1", role: "ClientViewer", permissions: [] } as unknown as Me;
    renderApp(<Probe feature="focus" />, { user: viewer });
    // Give a request the chance to go out.
    await new Promise((r) => setTimeout(r, 20));
    expect(calls).toEqual([]);
    expect(read("has")).toBe("true");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
