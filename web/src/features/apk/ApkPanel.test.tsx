import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingRow } from "@/lib/types";
import type { ApkAnalysis, ApkAnalysisDetail } from "@/lib/types_apk";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { ApkPanel } from "./ApkPanel";

function analysis(over: Partial<ApkAnalysis> = {}): ApkAnalysis {
  return {
    id: "a1",
    project_id: "p1",
    target_id: "t1",
    filename: "shop-release.apk",
    size: 7_340_032,
    sha256: "9f2c".padEnd(64, "0"),
    package: "com.example.shop",
    app_label: "Shop",
    version_name: "2.3.0",
    version_code: "41",
    min_sdk: 24,
    target_sdk: 34,
    partial_reason: "",
    findings_new: 2,
    findings_total: 3,
    findings_reopened: 0,
    uploaded_by_name: "Tess Tester",
    created_at: new Date().toISOString(),
    ...over,
  };
}

function detail(over: Partial<ApkAnalysisDetail> = {}): ApkAnalysisDetail {
  return {
    ...analysis(),
    report: {
      flags: { debuggable: true, allow_backup: false, test_only: false, uses_cleartext_traffic: null },
      network_security_config: null,
      permissions: ["android.permission.INTERNET", "android.permission.CAMERA"],
      components: [
        { kind: "activity", name: "com.example.shop.Main", exported: true, enabled: true, permission: "", launcher: true, schemes: [] },
        { kind: "service", name: "com.example.shop.Sync", exported: true, enabled: true, permission: "", launcher: false, schemes: [] },
        { kind: "service", name: "com.example.shop.Private", exported: false, enabled: true, permission: "", launcher: false, schemes: [] },
      ],
      component_count: 3,
      signing: {
        schemes: ["v1", "v2"],
        certificates: [
          {
            subject: "CN=Example Release,O=Example,C=US",
            issuer: "CN=Example Release,O=Example,C=US",
            sha256: "ab".repeat(32),
            not_before: "2024-01-01",
            not_after: "2049-01-01",
            signature_hash: "sha256",
            key_type: "RSA",
            key_bits: 2048,
            debug: false,
          },
        ],
      },
      files: 120,
      files_scanned: 9,
      dex_files: 2,
      native_abis: ["arm64-v8a"],
      hosts: ["api.example.test", "cdn.acme.io"],
      host_count: 2,
      cleartext_hosts: ["api.example.test"],
    },
    checks: {
      apk_manifest: { findings: 2, complete: true, detail: "", notes: [] },
      apk_network: { findings: 1, complete: true, detail: "", notes: [] },
      apk_signing: { findings: 0, complete: true, detail: "", notes: [] },
      apk_secrets: { findings: 0, complete: true, detail: "", notes: [] },
      apk_code: { findings: 0, complete: true, detail: "", notes: [] },
    },
    summary: null,
    finding_ids: ["f1"],
    ...over,
  };
}

const FINDING: FindingRow = {
  id: "f1",
  project_id: "p1",
  target_id: "t1",
  title: "Android app is debuggable",
  severity: "high",
  confidence: "high",
  cvss_score: 7.1,
  cvss4_score: 7.0,
  severity_confirmed: false,
  priority: "p1",
  cwe: "CWE-489",
  cve: "",
  owasp_category: "M8:2024",
  endpoint: "apk://com.example.shop/AndroidManifest.xml",
  param: "debuggable",
  engine: "apk",
  status: "open",
  is_manual: false,
  last_seen_at: new Date().toISOString(),
  target_hostname: "api.example.test",
  in_latest_scan: true,
};

function api(list: ApkAnalysis[], one: ApkAnalysisDetail = detail(), upload?: () => unknown) {
  return stubApi((method, path) => {
    if (method === "GET" && path === "/targets/t1/apk") return list;
    if (method === "POST" && path === "/targets/t1/apk") return upload ? upload() : one;
    if (method === "GET" && path === `/apk/${one.id}`) return one;
    if (method === "GET" && path === `/apk/${one.id}/findings`) return [FINDING];
    return undefined;
  });
}

describe("ApkPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("invites an upload when nothing was analysed, only for those who may", async () => {
    api([]);
    const { unmount } = renderApp(<ApkPanel targetId="t1" />, { permissions: ["scans:run"] });
    expect(await screen.findByText("No app analysed yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyse APK" })).toBeEnabled();
    expect(screen.getByText(/never installed, run or sent anywhere/)).toBeInTheDocument();
    unmount();

    renderApp(<ApkPanel targetId="t1" />, { permissions: [] });
    expect(await screen.findByText("No app analysed yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Analyse APK" })).not.toBeInTheDocument();
  });

  it("lists the builds analysed with what each found", async () => {
    api([
      analysis(),
      analysis({
        id: "a0",
        version_name: "2.2.0",
        version_code: "38",
        findings_total: 4,
        findings_new: 0,
        findings_reopened: 1,
        partial_reason: "apk_secrets: assets/big.bin is larger than 48 MB",
      }),
    ]);
    renderApp(<ApkPanel targetId="t1" />, { permissions: ["scans:run"] });
    const newest = (await screen.findByText("2.3.0 (41)")).closest("tr")!;
    expect(within(newest).getByText("Shop")).toBeInTheDocument();
    expect(within(newest).getByText("com.example.shop")).toBeInTheDocument();
    expect(within(newest).getByText("2 new")).toBeInTheDocument();
    expect(within(newest).getByText("24 → 34")).toBeInTheDocument();
    const older = screen.getByText("2.2.0 (38)").closest("tr")!;
    expect(within(older).getByText("1 reopened")).toBeInTheDocument();
    expect(within(older).getByText("partial")).toHaveAttribute("title", expect.stringContaining("larger than 48 MB"));
    expect(screen.getByText("2 builds")).toBeInTheDocument();
  });

  it("uploads the picked file and opens the analysis it gets back", async () => {
    const calls = api([], detail());
    renderApp(<ApkPanel targetId="t1" />, { permissions: ["scans:run", "findings:read"] });
    await screen.findByText("No app analysed yet");
    const file = new File([new Uint8Array([0x50, 0x4b, 3, 4])], "shop-release.apk");
    await userEvent.upload(screen.getByLabelText("APK file"), file);

    const dialog = await screen.findByRole("dialog");
    expect(calls).toContain("POST /targets/t1/apk");
    expect(within(dialog).getByText("Shop")).toBeInTheDocument();
    expect(within(dialog).getByText("com.example.shop · 2.3.0 (41)")).toBeInTheDocument();
    expect(within(dialog).getByText("debuggable")).toBeInTheDocument();
    expect(within(dialog).getByText("v1 + v2")).toBeInTheDocument();
    expect(within(dialog).getByText("CN=Example Release,O=Example,C=US")).toBeInTheDocument();
    // The findings this build was seen with, from its own endpoint.
    expect(await within(dialog).findByText("Android app is debuggable")).toBeInTheDocument();
    expect(calls).toContain("GET /apk/a1/findings");
    // The list is asked for again, so the new build shows up in it.
    await waitFor(() => expect(calls.filter((c) => c === "GET /targets/t1/apk").length).toBeGreaterThan(1));
  });

  it("keeps the panel as it was when the server refuses the file", async () => {
    const calls = api([analysis()], detail(), () => apiError(422, "This file is not a ZIP archive, so it is not an APK"));
    renderApp(<ApkPanel targetId="t1" />, { permissions: ["scans:run"] });
    await screen.findByText("2.3.0 (41)");
    await userEvent.upload(screen.getByLabelText("APK file"), new File(["nope"], "notes.apk"));
    await waitFor(() => expect(calls).toContain("POST /targets/t1/apk"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Analyse APK" })).toBeEnabled());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByText("2.3.0 (41)")).toBeInTheDocument();
  });

  it("shows coverage, the change since the previous build, and the app's surface", async () => {
    const one = detail({
      partial_reason: "apk_secrets: assets/big.bin is larger than 48 MB",
      checks: {
        ...detail().checks,
        apk_secrets: { findings: 0, complete: false, detail: "assets/big.bin is larger than 48 MB", notes: [] },
        apk_manifest: {
          findings: 2,
          complete: true,
          detail: "",
          notes: ["15 more exported service component(s) are not reported one by one"],
        },
      },
      summary: {
        previous_analysis_id: "a0",
        previous_version_name: "2.2.0",
        previous_version_code: "38",
        previous_created_at: null,
        counts: { new: 1, reopened: 0, no_longer_observed: 2, unchanged: 1, not_checked: 1 },
        new: [],
        reopened: [],
        no_longer_observed: [],
      },
    });
    api([analysis({ partial_reason: one.partial_reason })], one);
    renderApp(<ApkPanel targetId="t1" />, { permissions: ["findings:read"] });
    await userEvent.click(await screen.findByRole("button", { name: /Open the analysis of Shop 2\.3\.0 \(41\)/ }));
    const dialog = await screen.findByRole("dialog");

    expect(within(dialog).getByText("Some checks could not look at everything.")).toBeInTheDocument();
    expect(within(dialog).getByText("Incomplete: assets/big.bin is larger than 48 MB")).toBeInTheDocument();
    expect(within(dialog).getByText("incomplete")).toBeInTheDocument();
    expect(within(dialog).getByText(/15 more exported service/)).toBeInTheDocument();

    expect(within(dialog).getByText("Since the previous build analysed, 2.2.0")).toBeInTheDocument();
    expect(
      within(dialog).getByText(/1 from the previous build was in a check that could not look at everything/),
    ).toBeInTheDocument();

    // Exported components only; the private service is not part of the surface.
    await userEvent.click(within(dialog).getByText("Exported components"));
    expect(within(dialog).getByText("com.example.shop.Sync")).toBeInTheDocument();
    expect(within(dialog).queryByText("com.example.shop.Private")).not.toBeInTheDocument();
    expect(within(dialog).getByText("2 of 3")).toBeInTheDocument();
    // A host the app reaches over http:// is marked.
    const host = within(dialog).getByText("api.example.test").closest("li")!;
    expect(within(host).getByText("http://")).toBeInTheDocument();
  });
});
