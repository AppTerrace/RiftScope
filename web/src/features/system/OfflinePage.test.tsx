/* Licensing & Offline: a license goes up as one small request, a content
   bundle in pieces. */
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi, uploadStub } from "@/test/harness";
import { OfflinePage } from "./OfflinePage";

const LICENSE = {
  installed: false,
  state: "unlicensed",
  org: null,
  license_id: null,
  target_cap: null,
  targets_used: 0,
  modules: [],
  issued_at: null,
  expires_at: null,
  days_to_expiry: null,
  grace_days_left: null,
  message: "No license installed — running open (development / trial).",
};
const STATUS = { air_gapped: true, vendor_key_id: "k1", dev_vendor_key: false, license: LICENSE, active_bundle: null };
const BUNDLE = {
  id: "b1",
  bundle_version: "2026.10.27",
  bundle_date: "2026-10-27",
  key_id: "k1",
  sha256: "ab".repeat(32),
  counts: {},
  kinds: ["nvd_cve"],
  active: true,
  created_at: "2026-11-01T00:00:00Z",
};

describe("OfflinePage uploads", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve() {
    const sent: { path: string; body: FormData }[] = [];
    const calls = stubApi((method, path, body) => {
      const piece = uploadStub(method, path, body);
      if (piece !== undefined) return piece;
      if (path === "/system/offline") return STATUS;
      if (path === "/system/bundles" && method === "GET") return [];
      if (method === "POST" && (path === "/system/bundles" || path === "/system/license")) {
        sent.push({ path, body: body as FormData });
        return path === "/system/bundles" ? BUNDLE : { ...LICENSE, installed: true, state: "valid", org: "Acme" };
      }
      return undefined;
    });
    return { calls, sent };
  }

  const pick = async (label: string, file: File) => {
    const button = await screen.findByRole("button", { name: label });
    // Each button owns the file input just before it.
    await userEvent.upload(button.previousElementSibling as HTMLInputElement, file);
  };

  it("sends a bundle in pieces and imports it by naming the upload", async () => {
    const { calls, sent } = serve();
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    await pick("Import bundle", new File([new Uint8Array(32)], "content.riftbundle"));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(calls).toContain("POST /uploads");
    expect(calls).toContain("PUT /uploads/u1?offset=0");
    expect(sent[0]!.body.get("upload")).toBe("u1");
    expect(sent[0]!.body.get("file")).toBeNull();
  });

  it("sends a license, a few kilobytes, as the one request it always was", async () => {
    const { calls, sent } = serve();
    renderApp(<OfflinePage />, { permissions: ["system:manage"] });
    await pick("Install license", new File(["{}"], "acme.riftlicense"));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.path).toBe("/system/license");
    expect(sent[0]!.body.get("file")).toBeInstanceOf(File);
    expect(calls).not.toContain("POST /uploads");
  });
});
