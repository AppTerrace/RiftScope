/* A mobile app as a target: added from the project's Add targets, listed with
   the project's other targets, and with its own kind of target page. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ProjectDetailPage } from "@/features/projects/ProjectDetailPage";
import { TargetPage } from "@/features/targets/TargetPage";
import type { Project } from "@/lib/types";
import type { ApkAnalysis } from "@/lib/types_apk";
import { apiError, uploadStub, renderApp, stubApi } from "@/test/harness";

// Follow a running job every few milliseconds instead of every few seconds.
vi.mock("./version", async (original) => ({ ...(await original<typeof import("./version")>()), FOLLOW_MS: 30 }));

const PROJECT = {
  id: "p1",
  organization_id: "o1",
  organization_name: "Acme",
  name: "Q4 Assessment",
  description: "",
  status: "active",
  criticality: "medium",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  roe_document: { id: "d1", filename: "roe.pdf", size: 1200, sha256: "ab".repeat(32) },
  roe_signed_by: "A. Signer",
  roe_signed_on: "2026-01-01",
  allow_destructive: false,
  destructive_authorized_by: null,
  destructive_authorized_at: null,
  allow_private_ips: false,
  allow_port_scan: false,
  keep_screenshots: false,
  compliance_frameworks: ["pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"],
  window_open: true,
  created_at: "2026-01-01T00:00:00Z",
} as unknown as Project;

const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const REASON = "A mobile app is analysed from its APK or IPA; it is not scanned over the network";

const WEB = {
  id: "t1",
  project_id: "p1",
  project_name: "Q4 Assessment",
  type: "web_app",
  label: "",
  base_url: "https://shop.example.test",
  hostname: "shop.example.test",
  status: "ready",
  verification_status: "verified",
  actionable: true,
  gate_reasons: [],
  open_findings: NO_FINDINGS,
  last_scan_at: null,
  last_scan_status: null,
  scan_settings: {},
};
const APP = {
  ...WEB,
  id: "t2",
  type: "mobile_app",
  label: "Shop",
  base_url: "android://com.example.shop",
  hostname: "com.example.shop",
  status: "draft",
  verification_status: "unverified",
  actionable: false,
  gate_reasons: [REASON],
  open_findings: { ...NO_FINDINGS, high: 1 },
  last_scan_at: new Date().toISOString(),
  last_scan_status: "completed",
};

const BUILD: ApkAnalysis = {
  id: "a1",
  project_id: "p1",
  target_id: "t2",
  target_hostname: "com.example.shop",
  target_label: "Shop",
  project_name: "Q4 Assessment",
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
  findings_new: 1,
  findings_total: 1,
  findings_reopened: 0,
  uploaded_by_name: "Lee Lead",
  created_at: new Date().toISOString(),
};
const DETAIL = {
  ...BUILD,
  report: {
    flags: { debuggable: true, allow_backup: false, test_only: false, uses_cleartext_traffic: null },
    network_security_config: null,
    permissions: [],
    components: [],
    component_count: 0,
    signing: { schemes: ["v2"], certificates: [] },
    files: 10,
    files_scanned: 3,
    dex_files: 1,
    native_abis: [],
    hosts: [],
    host_count: 0,
    cleartext_hosts: [],
  },
  checks: {},
  summary: null,
  finding_ids: [],
};

/** Shows where the router is, so a test can see a navigation. */
function Where() {
  return <div data-testid="where">{useLocation().pathname}</div>;
}

function serve(extra: (method: string, path: string) => unknown = () => undefined) {
  return stubApi((method, path, body) => {
    const custom = extra(method, path) ?? uploadStub(method, path, body);
    if (custom !== undefined) return custom;
    if (path === "/projects/p1" && method === "GET") return PROJECT;
    if (path === "/projects/p1/targets") return [WEB, APP];
    if (path === "/projects/p1/reports") return [];
    if (path === "/targets/t2" && method === "GET") return APP;
    if (path === "/targets/t2/apk" && method === "GET") return [BUILD];
    if (path === "/targets/t2/findings") return [];
    if (path === "/apk/a1") return DETAIL;
    if (path === "/apk/a1/findings") return [];
    return undefined;
  });
}

const renderProject = (permissions: string[]) =>
  renderApp(
    <>
      <Where />
      <Routes>
        <Route path="/projects/:id" element={<ProjectDetailPage />} />
        <Route path="/projects/:projectId/targets/:targetId" element={<div>target page</div>} />
      </Routes>
    </>,
    { permissions, url: "/projects/p1" },
  );

describe("a mobile app among a project's targets", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is listed by its package, with no ownership check and no gate of its own", async () => {
    serve();
    renderProject(["projects:read", "targets:read", "targets:verify"]);
    // Named first, its package under its name.
    const row = (await screen.findByRole("link", { name: "Shop" })).closest("tr")!;
    expect(within(row).getByTitle("com.example.shop")).toBeInTheDocument();
    // One state says why there is no ownership check or gate to pass.
    expect(within(row).getByRole("button", { name: /^Static analysis/ })).toBeInTheDocument();
    expect(within(row).getByText("Analysed")).toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Gate" })).not.toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Verification" })).not.toBeInTheDocument();
    expect(within(row).queryByText("locked")).not.toBeInTheDocument();
    // It cannot be picked for an authorization letter…
    expect(within(row).getByRole("checkbox")).toBeDisabled();
    // …and it is not counted against the gate: one network target, and it is ready.
    expect(screen.getByText("1 of 1 ready to scan")).toBeInTheDocument();
  });

  it("says what kind of target each one is, in a column of its own", async () => {
    serve();
    renderProject(["projects:read", "targets:read", "targets:verify"]);
    const app = (await screen.findByRole("link", { name: "Shop" })).closest("tr")!;
    const web = screen.getByRole("link", { name: "shop.example.test" }).closest("tr")!;
    const headers = screen.getAllByRole("columnheader").map((h) => h.textContent);
    const type = headers.indexOf("Type");
    expect(headers[type - 1]).toBe("Target"); // right after the address
    expect(within(app).getAllByRole("cell")[type]).toHaveTextContent(/^Mobile app$/);
    expect(within(web).getAllByRole("cell")[type]).toHaveTextContent(/^Web app$/);
  });

  it("is added from Add targets by choosing the type and uploading its APK", async () => {
    const calls = serve((method, path) => (method === "POST" && path === "/projects/p1/apk" ? DETAIL : undefined));
    renderProject(["projects:read", "targets:read", "targets:manage"]);
    await userEvent.click(await screen.findByRole("button", { name: "Add targets" }));
    const dialog = await screen.findByRole("dialog", { name: "Add targets" });
    // Starts as a paste of addresses, like before.
    expect(within(dialog).getByLabelText("Targets")).toBeInTheDocument();

    await userEvent.click(within(dialog).getByRole("combobox", { name: "Type" }));
    await userEvent.click(await screen.findByRole("option", { name: "Mobile app" }));
    // An app has no address: the paste and the scheme give way to a file.
    expect(within(dialog).queryByLabelText("Targets")).not.toBeInTheDocument();
    expect(within(dialog).queryByText("Scheme for bare IPs and hosts")).not.toBeInTheDocument();
    const add = within(dialog).getByRole("button", { name: "Add mobile app" });
    expect(add).toBeDisabled();

    await userEvent.upload(within(dialog).getByLabelText("APK or IPA file"), new File(["PK"], "shop-release.apk"));
    await userEvent.click(add);
    await waitFor(() => expect(calls).toContain("POST /projects/p1/apk"));
    // Nothing was sent to the address-based endpoint, and it lands on the app's page.
    expect(calls.some((c) => c.startsWith("POST /projects/p1/targets"))).toBe(false);
    await waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent("/targets/t2"));
  });

  it("keeps the dialog open and says why when the file is refused", async () => {
    serve((method, path) =>
      method === "POST" && path === "/projects/p1/apk"
        ? apiError(422, "This file is not a ZIP archive, so it is not an APK")
        : undefined,
    );
    renderProject(["projects:read", "targets:read", "targets:manage"]);
    await userEvent.click(await screen.findByRole("button", { name: "Add targets" }));
    const dialog = await screen.findByRole("dialog", { name: "Add targets" });
    await userEvent.click(within(dialog).getByRole("combobox", { name: "Type" }));
    await userEvent.click(await screen.findByRole("option", { name: "Mobile app" }));
    await userEvent.upload(within(dialog).getByLabelText("APK or IPA file"), new File(["nope"], "notes.apk"));
    await userEvent.click(within(dialog).getByRole("button", { name: "Add mobile app" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("not a ZIP archive");
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1");
  });
});

describe("a mobile app's target page", () => {
  afterEach(() => vi.unstubAllGlobals());

  const renderTarget = (permissions: string[]) =>
    renderApp(
      <Routes>
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>,
      { permissions, url: "/targets/t2" },
    );

  it("has builds where another target has scans, and nothing about the network", async () => {
    const calls = serve();
    renderTarget(["targets:read", "targets:manage", "scans:run", "findings:read"]);
    expect(await screen.findByRole("heading", { name: "Builds" })).toBeInTheDocument();
    expect(screen.getByText("com.example.shop")).toBeInTheDocument();
    // The header says why there is no gate to pass, when its state is opened.
    expect(screen.getByRole("button", { name: `Static analysis only: ${REASON}` })).toBeInTheDocument();
    // The next build is asked for from the header, whatever tab is open.
    expect(screen.getByRole("button", { name: "Analyse a build" })).toBeInTheDocument();
    expect(await screen.findByText("2.3.0 (41)")).toBeInTheDocument();
    for (const absent of ["Scans", "Schedules", "Gate", "Verification", "Login", "Function catalog"]) {
      expect(screen.queryByRole("heading", { name: absent })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: /Run scan/ })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "How it is tested" })).toBeInTheDocument();
    // None of the network-only panels asked the API for anything.
    expect(calls.some((c) => /scans|schedules|verification|auth|specs/.test(c))).toBe(false);
  });

  it("analyses the next build from the page", async () => {
    const calls = serve((method, path) => (method === "POST" && path === "/targets/t2/apk" ? DETAIL : undefined));
    renderTarget(["targets:read", "scans:run", "findings:read"]);
    await screen.findByText("2.3.0 (41)");
    await userEvent.upload(screen.getByLabelText("APK file"), new File(["PK"], "shop-2.4.0.apk"));
    expect(await screen.findByRole("dialog", { name: "Shop" })).toBeInTheDocument();
    expect(calls).toContain("POST /targets/t2/apk");
  });

  it("analyses the next build from the header, whatever tab is open", async () => {
    const calls = serve((method, path) => (method === "POST" && path === "/targets/t2/apk" ? DETAIL : undefined));
    renderApp(
      <Routes>
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>,
      { permissions: ["targets:read", "scans:run", "findings:read"], url: "/targets/t2?tab=findings" },
    );
    expect(await screen.findByRole("tab", { name: /^Findings/ })).toHaveAttribute("aria-selected", "true");
    // One way to ask for it: the header's.
    expect(screen.getAllByRole("button", { name: "Analyse a build" })).toHaveLength(1);
    await userEvent.upload(screen.getByLabelText("APK file"), new File(["PK"], "shop-2.4.0.apk"));
    expect(await screen.findByRole("dialog", { name: "Shop" })).toBeInTheDocument();
    expect(calls).toContain("POST /targets/t2/apk");
  });

  it("shows an iOS app's build with its own facts, and takes an IPA for the next one", async () => {
    // An IPA's report has another shape than an APK's: no manifest flags, no
    // certificates, no components. The page must not read it as one.
    const iosApp = { ...APP, base_url: "ios://com.example.shop" };
    const iosBuild = { ...BUILD, platform: "ios" as const, filename: "Shop.ipa", min_sdk: null, target_sdk: null };
    const iosDetail = {
      ...iosBuild,
      report: {
        platform: "ios",
        bundle_id: "com.example.shop",
        executable: "Shop",
        minimum_os: "15.0",
        built_with_sdk: "iphoneos18.2",
        device_families: ["iPhone"],
        url_schemes: ["shop"],
        asks_permission_for: ["NSCameraUsageDescription"],
        queried_schemes: [],
        signing: { profile: "development", profile_name: "Shop Dev", team: "Example Ltd", expires: "2027-03-01T00:00:00", devices: 2, signed: true },
        entitlements: ["get-task-allow"],
        binary: { architectures: ["arm64"], position_independent: true, encrypted: true, libraries: [] },
        frameworks: [{ name: "Alamofire", version: "5.9.1", id: "org.alamofire.Alamofire" }],
        hosts: ["api.example.test"],
        cleartext_hosts: ["api.example.test"],
        files_scanned: 12,
        review: { excerpts: 4, strings: 31, secrets_masked: 1, executable_read: false },
      },
      checks: {
        ipa_binary: { findings: 0, complete: false, detail: "the executable is encrypted", notes: [] },
        ipa_transport: { findings: 1, complete: true, detail: "", notes: [] },
      },
      stages: {
        mobsf: { status: "unavailable", detail: "MobSF is not configured (RS_MOBSF_URL)" },
        decompile: { status: "unavailable", detail: "An iOS app is not decompiled." },
        ai_review: { status: "unavailable", detail: "The AI layer is disabled" },
      },
      summary: null,
      finding_ids: [],
    };
    const calls = serve((method, path) => {
      if (path === "/targets/t2" && method === "GET") return iosApp;
      if (path === "/targets/t2/apk" && method === "GET") return [iosBuild];
      if (path === "/targets/t2/apk" && method === "POST") return iosDetail;
      if (path === "/apk/a1") return iosDetail;
      return undefined;
    });
    renderTarget(["targets:read", "scans:run", "findings:read"]);
    const row = (await screen.findByText("2.3.0 (41)")).closest("tr")!;
    expect(within(row).getByText("iOS")).toBeInTheDocument();
    // What an iOS app's analysis cannot do is behind the panel's ⓘ.
    await userEvent.click(screen.getByRole("button", { name: "About How it is tested" }));
    expect(
      within(screen.getByRole("dialog", { name: "About How it is tested" })).getByText(/An iOS app is not decompiled/),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    // The upload on an iOS app's page asks for an IPA.
    expect(screen.queryByLabelText("APK file")).not.toBeInTheDocument();
    await userEvent.upload(screen.getByLabelText("IPA file"), new File(["PK"], "Shop-2.4.0.ipa"));
    const dialog = await screen.findByRole("dialog", { name: "Shop" });
    expect(calls).toContain("POST /targets/t2/apk");
    expect(within(dialog).getByText(/min iOS 15\.0/)).toHaveTextContent("built with iphoneos18.2");
    expect(within(dialog).getByText("encrypted — not read")).toBeInTheDocument();
    expect(within(dialog).getByText("Development")).toBeInTheDocument();
    expect(within(dialog).getByText("debuggable")).toBeInTheDocument();
    // Its checks are named, and the one that could not read the executable says so.
    expect(within(dialog).getByText("Executable", { selector: "div" })).toBeInTheDocument();
    expect(within(dialog).getByText(/Incomplete: the executable is encrypted/)).toBeInTheDocument();
    expect(within(dialog).getByText("Frameworks bundled")).toBeInTheDocument();
    expect(within(dialog).queryByText("Manifest flags")).not.toBeInTheDocument();
    expect(within(dialog).queryByText("Exported components")).not.toBeInTheDocument();
  });

  it("offers no upload to someone who may only read", async () => {
    serve();
    renderTarget(["targets:read"]);
    await screen.findByText("2.3.0 (41)");
    expect(screen.queryByRole("button", { name: "Analyse a build" })).not.toBeInTheDocument();
  });

  it("follows a build's deep analysis until it ends, and then shows what it found", async () => {
    // The upload was answered while MobSF and the decompilers were still to
    // run: the job ends on the server, with nothing on the page to tell it.
    let listed = 0;
    const calls = serve((method, path) => {
      if (method !== "GET" || path !== "/targets/t2/apk") return undefined;
      listed += 1;
      return listed === 1
        ? [{ ...BUILD, job_status: "running" }]
        : [{ ...BUILD, job_status: "done", findings_total: 4, findings_new: 4 }];
    });
    renderTarget(["targets:read", "scans:run", "findings:read"]);
    const row = (await screen.findByText("2.3.0 (41)")).closest("tr")!;
    expect(within(row).getByText("analysing")).toBeInTheDocument();
    const findingsBefore = calls.filter((c) => c.startsWith("GET /targets/t2/findings")).length;

    await waitFor(() => expect(within(row).queryByText("analysing")).not.toBeInTheDocument(), { timeout: 3000 });
    expect(within(row).getByText("4 new")).toBeInTheDocument();
    // What the job filed with the target is asked for again…
    await waitFor(() =>
      expect(calls.filter((c) => c.startsWith("GET /targets/t2/findings")).length).toBeGreaterThan(findingsBefore),
    );
    // …and a build that is done is not asked about any more.
    const settled = listed;
    await new Promise((r) => setTimeout(r, 150));
    expect(listed).toBe(settled);
  });
});
