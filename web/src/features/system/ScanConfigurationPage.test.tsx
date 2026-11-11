import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ApkRule } from "@/lib/types_apk";
import { apiError, renderApp, stubApi, uploadStub } from "@/test/harness";
import { ScanConfigurationPage } from "./ScanConfigurationPage";

const SETTINGS = {
  rate_passive: 2,
  rate_active: 4,
  rate_thorough: 8,
  request_timeout_seconds: 10,
  max_requests_per_scan: 5000,
  user_agent: "RiftScope",
  nuclei_rate_limit: 20,
  nuclei_timeout_seconds: 3600,
  zap_timeout_seconds: 900,
  max_concurrent_scans: 2,
  crawl_max_pages: 30,
  crawl_max_depth: 2,
  disabled_checks: [],
  second_approver: "off",
  apk_rules: {},
};

function rule(over: Partial<ApkRule> = {}): ApkRule {
  return {
    id: "debuggable",
    check: "apk_manifest",
    title: "App is debuggable",
    cwe: "CWE-489",
    owasp: "M8:2024",
    enabled: true,
    default_cwe: "CWE-489",
    default_owasp: "M8:2024",
    origin: "builtin",
    ...over,
  };
}

const CIPHER = rule({
  id: "weak_cipher",
  check: "apk_code",
  title: "Weak cipher or cipher mode",
  cwe: "CWE-327",
  owasp: "M10:2024",
  default_cwe: "CWE-327",
  default_owasp: "M10:2024",
});

/** A small server: the rules can be changed, and it answers as the API does. */
function serve(initial: ApkRule[] = [rule(), CIPHER]) {
  let rules = initial;
  const bodies: { path: string; body: unknown }[] = [];
  const calls = stubApi((method, path, body) => {
    if (path === "/system/scan-settings") return { settings: SETTINGS, defaults: SETTINGS, checks: [], updated_at: null };
    if (path === "/system/scan-wordlists") return { categories: [] };
    if (path === "/system/scan-header-rules") return { rules: [] };
    if (path === "/system/apk-rules" && method === "GET") return rules;
    const one = /^\/system\/apk-rules\/(.+)$/.exec(path);
    if (one && (method === "PUT" || method === "DELETE")) {
      bodies.push({ path, body });
      const current = rules.find((r) => r.id === decodeURIComponent(one[1]!))!;
      const b = (method === "PUT" ? body : {}) as { cwe?: string | null; owasp?: string | null; enabled?: boolean };
      if (b.cwe === "CWE-999999") return apiError(422, "CWE must look like 'CWE-489'");
      const cwe = b.cwe ?? current.default_cwe;
      const owasp = b.owasp ?? current.default_owasp;
      const enabled = b.enabled ?? true;
      const edited = cwe !== current.default_cwe || owasp !== current.default_owasp;
      const next: ApkRule = {
        ...current,
        cwe,
        owasp,
        enabled,
        origin: !enabled ? "disabled" : edited ? "overridden" : "builtin",
      };
      rules = rules.map((r) => (r.id === next.id ? next : r));
      return next;
    }
    return undefined;
  });
  return { calls, bodies };
}

const ADMIN = ["scans:run", "system:manage"];

describe("the Nuclei templates tab", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the archive in pieces and says how many templates it held", async () => {
    const NONE = { binary: true, templates: false, available: false, source: null, count: 0, uploaded: null };
    const HELD = { ...NONE, templates: true, available: true, source: "uploaded", count: 9321 };
    let named: unknown;
    const calls = stubApi((method, path, body) => {
      const piece = uploadStub(method, path, body);
      if (piece !== undefined) return piece;
      if (path === "/system/scan-engines") return { nuclei: named ? HELD : NONE };
      if (method === "POST" && path === "/system/nuclei-templates") {
        named = (body as FormData).get("upload");
        return HELD;
      }
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/system/scan-configuration?tab=templates" });
    await screen.findByText("No templates yet.");
    // The button owns the file input just before it.
    const input = screen.getByRole("button", { name: "Upload templates" }).previousElementSibling;
    await userEvent.upload(input as HTMLInputElement, new File([new Uint8Array(64)], "nuclei-templates.zip"));

    await waitFor(() => expect(calls).toContain("POST /system/nuclei-templates"));
    // The archive went ahead in pieces; the request that installs it names the upload.
    expect(calls).toContain("POST /uploads");
    expect(calls).toContain("PUT /uploads/u1?offset=0");
    expect(named).toBe("u1");
    expect(await screen.findByText("9,321")).toBeInTheDocument();
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
  });
});

describe("ScanConfigurationPage tabs", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("opens on Engine and asks the API only for the open tab", async () => {
    const { calls } = serve();
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/system/scan-configuration" });
    const tabs = within(screen.getByRole("tablist", { name: "Scan configuration sections" })).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual([
      "Engine",
      "Presets",
      "Nuclei templates",
      "Header rules",
      "Probe lists",
      "APK rules",
      "History",
    ]);
    expect(screen.getByRole("tab", { name: "Engine" })).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(calls).toContain("GET /system/scan-settings"));
    expect(calls).not.toContain("GET /system/apk-rules");
    expect(calls).not.toContain("GET /system/scan-wordlists");
    expect(calls).not.toContain("GET /system/scan-header-rules");
  });

  it("switches tab on click and loads that part", async () => {
    const { calls } = serve();
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/system/scan-configuration" });
    await userEvent.click(screen.getByRole("tab", { name: "APK rules" }));
    expect(screen.getByRole("tab", { name: "APK rules" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("App is debuggable")).toBeInTheDocument();
    expect(calls).toContain("GET /system/apk-rules");
    await userEvent.click(screen.getByRole("tab", { name: "Probe lists" }));
    await waitFor(() => expect(calls).toContain("GET /system/scan-wordlists"));
    expect(screen.queryByText("App is debuggable")).not.toBeInTheDocument();
  });

  it("opens the tab named in the URL, and Engine for a name it does not know", async () => {
    serve();
    const first = renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/system/scan-configuration?tab=apk" });
    expect(await screen.findByText("App is debuggable")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "APK rules" })).toHaveAttribute("aria-selected", "true");
    first.unmount();
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/system/scan-configuration?tab=nonsense" });
    expect(screen.getByRole("tab", { name: "Engine" })).toHaveAttribute("aria-selected", "true");
  });
});

describe("APK rules", () => {
  afterEach(() => vi.unstubAllGlobals());

  const open = (permissions = ADMIN) =>
    renderApp(<ScanConfigurationPage />, { permissions, url: "/system/scan-configuration?tab=apk" });

  it("lists the rules check by check with their CWE and OWASP category", async () => {
    serve([rule(), rule({ ...CIPHER, cwe: "CWE-326", origin: "overridden" })]);
    open();
    const manifest = (await screen.findByRole("heading", { name: "Manifest" })).closest("section")!;
    expect(within(manifest).getByText("CWE-489")).toBeInTheDocument();
    expect(within(manifest).getByText("M8:2024")).toBeInTheDocument();
    const code = screen.getByRole("heading", { name: "Code" }).closest("section")!;
    expect(within(code).getByText("CWE-326")).toBeInTheDocument();
    expect(within(code).getByText("was CWE-327")).toBeInTheDocument();
    expect(within(code).getByText("1 rule · 1 changed")).toBeInTheDocument();
    // Only a rule that was changed can be reset.
    expect(within(code).getByRole("button", { name: /^Reset / })).toBeInTheDocument();
    expect(within(manifest).queryByRole("button", { name: /^Reset / })).not.toBeInTheDocument();
  });

  it("changes a rule's CWE", async () => {
    const { bodies } = serve();
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit App is debuggable" }));
    const dialog = await screen.findByRole("dialog", { name: "App is debuggable" });
    const save = within(dialog).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled(); // nothing changed yet
    const cwe = within(dialog).getByLabelText("CWE");
    await userEvent.clear(cwe);
    await userEvent.type(cwe, "489x");
    expect(within(dialog).getByText("A CWE looks like CWE-489")).toBeInTheDocument();
    expect(save).toBeDisabled();
    await userEvent.clear(cwe);
    await userEvent.type(cwe, "cwe-215");
    await userEvent.click(save);

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(bodies).toEqual([
      { path: "/system/apk-rules/debuggable", body: { cwe: "CWE-215", owasp: null, enabled: true } },
    ]);
    // The list was asked for again and shows the change.
    expect(await screen.findByText("CWE-215")).toBeInTheDocument();
    expect(screen.getByText("was CWE-489")).toBeInTheDocument();
  });

  it("shows the server's reason when a value is refused, and stays open", async () => {
    serve();
    open();
    await userEvent.click(await screen.findByRole("button", { name: "Edit App is debuggable" }));
    const dialog = await screen.findByRole("dialog", { name: "App is debuggable" });
    await userEvent.clear(within(dialog).getByLabelText("CWE"));
    await userEvent.type(within(dialog).getByLabelText("CWE"), "CWE-999999");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("CWE must look like");
  });

  it("switches a rule off without losing its edited CWE, and resets it", async () => {
    const { bodies } = serve([rule(), rule({ ...CIPHER, cwe: "CWE-326", origin: "overridden" })]);
    open();
    await userEvent.click(await screen.findByRole("switch", { name: "Weak cipher or cipher mode: report this rule" }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({
      path: "/system/apk-rules/weak_cipher",
      body: { cwe: "CWE-326", owasp: null, enabled: false },
    });
    await waitFor(() =>
      expect(screen.getByRole("switch", { name: "Weak cipher or cipher mode: report this rule" })).not.toBeChecked(),
    );

    await userEvent.click(screen.getByRole("button", { name: "Reset Weak cipher or cipher mode to its built-in values" }));
    await waitFor(() => expect(screen.queryByText("was CWE-327")).not.toBeInTheDocument());
    expect(screen.getByRole("switch", { name: "Weak cipher or cipher mode: report this rule" })).toBeChecked();
  });

  it("is read-only for someone who cannot manage the system", async () => {
    serve([rule({ enabled: false, origin: "disabled" })]);
    open(["scans:run"]);
    expect(await screen.findByText("App is debuggable")).toBeInTheDocument();
    expect(screen.getByText("off")).toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Edit / })).not.toBeInTheDocument();
    expect(screen.getByText(/Only an administrator can change it/)).toBeInTheDocument();
  });
});
