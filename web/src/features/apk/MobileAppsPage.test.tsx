import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingRow } from "@/lib/types";
import type { ApkAnalysis, ApkAnalysisDetail } from "@/lib/types_apk";
import { apiError, apkUploadStub, renderApp, stubApi } from "@/test/harness";
import { MobileAppsPage } from "./MobileAppsPage";

function analysis(over: Partial<ApkAnalysis> = {}): ApkAnalysis {
  return {
    id: "a1",
    project_id: "p1",
    target_id: "t1",
    target_hostname: "com.example.shop",
    target_label: "Shop",
    project_name: "Q4 assessment",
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
      libraries: [
        { name: "androidx.core:core", version: "1.9.0", source: "META-INF/androidx.core_core.version" },
        { name: "OkHttp", version: "4.9.0", source: "classes.dex" },
      ],
      library_count: 2,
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

const PROJECTS = [
  { id: "p1", name: "Q4 assessment", organization_name: "Acme", status: "active" },
  { id: "p2", name: "Mobile release", organization_name: "Acme", status: "draft" },
  { id: "p3", name: "Last year", organization_name: "Acme", status: "closed" },
];

function api(list: ApkAnalysis[], one: ApkAnalysisDetail = detail(), upload?: () => unknown) {
  return stubApi((method, path, body) => {
    const piece = apkUploadStub(method, path, body);
    if (piece !== undefined) return piece;
    if (method === "GET" && path === "/apk") return list;
    if (method === "GET" && path === "/projects") return PROJECTS;
    if (method === "POST" && /^\/projects\/p[12]\/apk$/.test(path)) return upload ? upload() : one;
    if (method === "GET" && path === `/apk/${one.id}`) return one;
    if (method === "GET" && path === `/apk/${one.id}/findings`) return [FINDING];
    return undefined;
  });
}

async function pickProject(name: RegExp) {
  await userEvent.click(screen.getByRole("combobox", { name: "Project" }));
  await userEvent.click(await screen.findByRole("option", { name }));
}

describe("MobileAppsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("invites an upload when nothing was analysed, only for those who may", async () => {
    api([]);
    const { unmount } = renderApp(<MobileAppsPage />, { permissions: ["scans:run"] });
    expect(await screen.findByText("No app analysed yet")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Analyse APK" })[0]).toBeEnabled();
    expect(screen.getByText(/never installed, run or sent anywhere/)).toBeInTheDocument();
    unmount();

    renderApp(<MobileAppsPage />, { permissions: [] });
    expect(await screen.findByText("No app analysed yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Analyse APK" })).not.toBeInTheDocument();
  });

  it("lists every analysed build with its project and what it found", async () => {
    api([
      analysis(),
      analysis({
        id: "a0",
        target_id: "t2",
        target_hostname: "com.example.admin",
        target_label: "",
        package: "com.example.admin",
        app_label: "Admin",
        version_name: "2.2.0",
        version_code: "38",
        findings_total: 4,
        findings_new: 0,
        findings_reopened: 1,
        partial_reason: "apk_secrets: assets/big.bin is larger than 48 MB",
      }),
    ]);
    renderApp(<MobileAppsPage />, { permissions: ["scans:run"] });
    const newest = (await screen.findByText("2.3.0 (41)")).closest("tr")!;
    expect(within(newest).getByText("Shop")).toBeInTheDocument();
    expect(within(newest).getByText("com.example.shop")).toBeInTheDocument();
    expect(within(newest).getByText("2 new")).toBeInTheDocument();
    expect(within(newest).getByText("24 → 34")).toBeInTheDocument();
    // The app is a target: its package leads to its page, its project to the project.
    expect(within(newest).getByRole("link", { name: "com.example.shop" })).toHaveAttribute(
      "href",
      "/projects/p1/targets/t1",
    );
    expect(within(newest).getByRole("link", { name: "Q4 assessment" })).toHaveAttribute("href", "/projects/p1");
    const older = screen.getByText("2.2.0 (38)").closest("tr")!;
    expect(within(older).getByText("1 reopened")).toBeInTheDocument();
    expect(within(older).getByText("partial")).toHaveAttribute("title", expect.stringContaining("larger than 48 MB"));
  });

  it("searches across app, package and project", async () => {
    api([
      analysis(),
      analysis({ id: "a0", package: "com.example.admin", app_label: "Admin", target_hostname: "com.example.admin", project_name: "Mobile release" }),
    ]);
    renderApp(<MobileAppsPage />, { permissions: [] });
    await screen.findByText("com.example.shop");
    await userEvent.type(screen.getByRole("searchbox", { name: "Search analysed apps" }), "mobile release");
    await waitFor(() => expect(screen.queryByText("com.example.shop")).not.toBeInTheDocument());
    expect(screen.getByText("com.example.admin")).toBeInTheDocument();
    await userEvent.clear(screen.getByRole("searchbox", { name: "Search analysed apps" }));
    await userEvent.type(screen.getByRole("searchbox", { name: "Search analysed apps" }), "nothing like this");
    expect(await screen.findByText("No analysed apps match")).toBeInTheDocument();
  });

  it("needs a project and a file, adds the app to that project, and opens the analysis", async () => {
    const calls = api([], detail());
    renderApp(<MobileAppsPage />, { permissions: ["scans:run", "findings:read"] });
    await screen.findByText("No app analysed yet");
    await userEvent.click(screen.getAllByRole("button", { name: "Analyse APK" })[0]!);

    const form = await screen.findByRole("dialog", { name: "Analyse an APK" });
    const submit = within(form).getByRole("button", { name: "Analyse" });
    expect(submit).toBeDisabled();
    // A closed project's targets are frozen, so it is not offered.
    await userEvent.click(screen.getByRole("combobox", { name: "Project" }));
    expect(screen.queryByRole("option", { name: /Last year/ })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole("option", { name: /Mobile release/ }));
    expect(submit).toBeDisabled(); // a project alone is not enough
    const file = new File([new Uint8Array([0x50, 0x4b, 3, 4])], "shop-release.apk");
    await userEvent.upload(within(form).getByLabelText("APK file"), file);
    expect(within(form).getByText(/shop-release\.apk/)).toBeInTheDocument();
    await userEvent.click(submit);

    const result = await screen.findByRole("dialog", { name: "Shop" });
    expect(calls).toContain("POST /projects/p2/apk");
    expect(within(result).getByText("com.example.shop · 2.3.0 (41)")).toBeInTheDocument();
    expect(within(result).getByText("v1 + v2")).toBeInTheDocument();
    // The findings this build was seen with, from its own endpoint.
    expect(await within(result).findByText("Android app is debuggable")).toBeInTheDocument();
    expect(calls).toContain("GET /apk/a1/findings");
    // The list is asked for again, so the new build shows up in it.
    await waitFor(() => expect(calls.filter((c) => c === "GET /apk").length).toBeGreaterThan(1));
    expect(screen.queryByRole("dialog", { name: "Analyse an APK" })).not.toBeInTheDocument();
  });

  it("keeps the form open with the file when the server refuses it", async () => {
    const calls = api([analysis()], detail(), () => apiError(422, "This file is not a ZIP archive, so it is not an APK"));
    renderApp(<MobileAppsPage />, { permissions: ["scans:run"] });
    await screen.findByText("2.3.0 (41)");
    await userEvent.click(screen.getByRole("button", { name: "Analyse APK" }));
    const form = await screen.findByRole("dialog", { name: "Analyse an APK" });
    await pickProject(/Q4 assessment/);
    await userEvent.upload(within(form).getByLabelText("APK file"), new File(["nope"], "notes.apk"));
    await userEvent.click(within(form).getByRole("button", { name: "Analyse" }));
    await waitFor(() => expect(calls).toContain("POST /projects/p1/apk"));
    await waitFor(() => expect(within(form).getByRole("button", { name: "Analyse" })).toBeEnabled());
    expect(within(form).getByText(/notes\.apk/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: "Shop" })).not.toBeInTheDocument();
  });

  it("opens the analysis named in the URL, with coverage, changes and the app's surface", async () => {
    const one = detail({
      partial_reason: "apk_secrets: assets/big.bin is larger than 48 MB",
      checks: {
        ...detail().checks,
        apk_secrets: { findings: 0, complete: false, detail: "assets/big.bin is larger than 48 MB", notes: [] },
        apk_components: {
          findings: 0,
          complete: true,
          skipped: true,
          detail: "",
          notes: ["No CVE feed is imported, so the 2 libraries identified were not checked for known CVEs."],
        },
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
    renderApp(<MobileAppsPage />, { permissions: ["findings:read"], url: "/mobile?analysis=a1" });
    const dialog = await screen.findByRole("dialog", { name: "Shop" });

    expect(within(dialog).getByText("Some checks could not look at everything.")).toBeInTheDocument();
    expect(within(dialog).getByText("Incomplete: assets/big.bin is larger than 48 MB")).toBeInTheDocument();
    expect(within(dialog).getByText("incomplete")).toBeInTheDocument();
    expect(within(dialog).getByText(/15 more exported service/)).toBeInTheDocument();

    expect(within(dialog).getByText("Since the previous build analysed, 2.2.0")).toBeInTheDocument();
    expect(
      within(dialog).getByText(/1 from the previous build was in a check that could not look at everything/),
    ).toBeInTheDocument();

    // No CVE feed: the Components check says it did not check, not that it is clean.
    const components = within(dialog).getByText("Components").closest("li")!;
    expect(within(components).getByText("not checked")).toBeInTheDocument();
    expect(within(components).getByText(/No CVE feed is imported/)).toBeInTheDocument();
    // The libraries it identified are listed with their versions.
    await userEvent.click(within(dialog).getByText("Libraries identified"));
    const lib = within(dialog).getByText("androidx.core:core").closest("li")!;
    expect(within(lib).getByText("1.9.0")).toBeInTheDocument();
    expect(lib).toHaveAttribute("title", "Identified from META-INF/androidx.core_core.version");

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
