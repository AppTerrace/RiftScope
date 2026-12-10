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
  max_scan_minutes: 240,
  user_agent: "RiftScope",
  nuclei_rate_limit: 20,
  nuclei_timeout_seconds: 3600,
  zap_timeout_seconds: 900,
  zap_active_timeout_seconds: 1800,
  zap_active_stored_xss: false,
  max_concurrent_scans: 2,
  crawl_max_pages: 30,
  crawl_max_depth: 2,
  crawl_max_pages_passive: 30,
  crawl_max_depth_passive: 2,
  crawl_max_pages_thorough: 100,
  crawl_max_depth_thorough: 3,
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
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=templates" });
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
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration" });
    const tabs = within(screen.getByRole("tablist", { name: "Scan configuration sections" })).getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual([
      "Engine",
      "Approval policy",
      "Presets",
      "Nuclei templates",
      "Header rules",
      "Probe lists",
      "Attack values",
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
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration" });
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
    const first = renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=apk" });
    expect(await screen.findByText("App is debuggable")).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "APK rules" })).toHaveAttribute("aria-selected", "true");
    first.unmount();
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=nonsense" });
    expect(screen.getByRole("tab", { name: "Engine" })).toHaveAttribute("aria-selected", "true");
  });
});

describe("APK rules", () => {
  afterEach(() => vi.unstubAllGlobals());

  const open = (permissions = ADMIN) =>
    renderApp(<ScanConfigurationPage />, { permissions, url: "/admin/scan-configuration?tab=apk" });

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
    expect(screen.getByText(/Read only: an Admin changes the scan configuration/)).toBeInTheDocument();
  });
});

describe("where the rules come from", () => {
  afterEach(() => vi.unstubAllGlobals());

  const CSP = {
    header: "content-security-policy",
    title: "Missing security header: content-security-policy",
    severity: "high",
    cwe: "CWE-1021",
    owasp: "A05:2021",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    description: "No Content-Security-Policy.",
    requires_https: false,
  };
  const WEB_RULES = { package: "web-rules", version: "2026.11.03.1", released_at: "2026-11-03" };

  function serveHeaders(rules: unknown[], source: unknown = WEB_RULES) {
    const puts: { path: string; body: Record<string, unknown> }[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/system/scan-header-rules") return { rules, source };
      if (method === "PUT" && path.startsWith("/system/scan-header-rules/")) {
        puts.push({ path, body: body as Record<string, unknown> });
        return rules[0];
      }
      return undefined;
    });
    return { calls, puts };
  }

  it("names the vendor's package, or says the rules are built in", async () => {
    serveHeaders([{ ...CSP, enabled: true, origin: "builtin", default: CSP, drift: [] }]);
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=headers" });
    expect(await screen.findByText("vendor · web-rules 2026.11.03.1")).toBeInTheDocument();
    vi.unstubAllGlobals();

    serveHeaders([{ ...CSP, enabled: true, origin: "builtin", default: CSP }], null);
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=headers" });
    expect(await screen.findByText("built-in")).toBeInTheDocument();
  });

  it("flags a field the vendor changed under an override, and settles it either way", async () => {
    const drift = [{ field: "severity", was: "medium", now: "low", mine: "high" }];
    const { puts } = serveHeaders([
      { ...CSP, enabled: true, origin: "overridden", default: { ...CSP, severity: "low" }, drift },
    ]);
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=headers" });
    expect(await screen.findByText("Vendor changed since your override")).toBeInTheDocument();
    expect(screen.getByText(/severity: vendor medium → low; yours is high and stays in force/)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Keep mine" }));
    await waitFor(() => expect(puts).toHaveLength(1));
    expect(puts[0]!.path).toBe("/system/scan-header-rules/content-security-policy");
    expect(puts[0]!.body).toMatchObject({ severity: "high", enabled: true });

    await userEvent.click(screen.getByRole("button", { name: "Take vendor's" }));
    await waitFor(() => expect(puts).toHaveLength(2));
    expect(puts[1]!.body).toMatchObject({ severity: "low", cwe: "CWE-1021", enabled: true });
  });

  it("keeps an override of a rule the vendor removed, out of use, with only a way to delete it", async () => {
    serveHeaders([{ ...CSP, enabled: false, origin: "retired", default: null, drift: [] }]);
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=headers" });
    expect(await screen.findByText("removed by vendor")).toBeInTheDocument();
    expect(screen.getByText(/kept but no scan uses it/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Delete content-security-policy" })).toBeInTheDocument();
    expect(screen.queryByRole("switch")).not.toBeInTheDocument();
  });

  it("asks before it deletes a rule", async () => {
    const { calls } = serveHeaders([{ ...CSP, enabled: false, origin: "retired", default: null, drift: [] }]);
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=headers" });
    await userEvent.click(await screen.findByRole("button", { name: "Delete content-security-policy" }));
    const question = within(screen.getByRole("dialog", { name: "Delete the rule for content-security-policy?" }));
    await userEvent.click(question.getByRole("button", { name: "Cancel" }));
    expect(calls.some((c) => c.startsWith("DELETE"))).toBe(false);

    await userEvent.click(screen.getByRole("button", { name: "Delete content-security-policy" }));
    await userEvent.click(screen.getByRole("button", { name: "Delete rule" }));
    await vi.waitFor(() => expect(calls.some((c) => c.startsWith("DELETE /system/scan-header-rules/"))).toBe(true));
  });

  it("says when an upload hides the vendor's Nuclei templates", async () => {
    const vendor = { kind: "package", version: "2026.11.10.1", released_at: "2026-11-10", count: 4210 };
    stubApi((_method, path) => {
      if (path === "/system/scan-engines") {
        return {
          nuclei: {
            binary: true,
            templates: true,
            available: true,
            source: "uploaded",
            count: 9321,
            uploaded: { filename: "mine.zip", uploaded_at: "2026-11-12T00:00:00Z", count: 9321 },
            vendor,
            vendor_hidden: true,
          },
        };
      }
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=templates" });
    const notice = await screen.findByRole("status");
    expect(notice).toHaveTextContent("The vendor's templates (2026.11.10.1, 4,210 templates) are installed but not used");
    expect(notice).toHaveTextContent("Remove the upload to use them.");
    expect(screen.getByRole("button", { name: "Replace upload" })).toBeInTheDocument();
  });

  it("warns before importing a configuration made over other vendor rules", async () => {
    stubApi((_method, path) => {
      if (path === "/system/scan-settings") return { settings: SETTINGS, defaults: SETTINGS, checks: [], updated_at: null };
      if (path === "/system/definitions") {
        return [{ package: "web-rules", version: "2026.11.03.1", active: true }];
      }
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration" });
    const doc = {
      version: 1,
      settings: { rate_active: 2, apk_rules: { debuggable: { cwe: "CWE-215" } } },
      wordlists: [],
      header_rules: [],
      based_on: { "web-rules": "2026.10.01.1" },
    };
    const input = (await screen.findByRole("button", { name: "Export" })).previousElementSibling;
    await userEvent.upload(input as HTMLInputElement, new File([JSON.stringify(doc)], "riftscope-scan-config.json"));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("every APK-rule change");
    expect(within(dialog).getByText(/APK-rule changes/).textContent).toMatch(/^1\s/);
    expect(await within(dialog).findByText(/This file was made over web-rules 2026.10.01.1/)).toHaveTextContent(
      "this install uses web-rules 2026.11.03.1",
    );
  });
});

describe("the approval policy", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("has a tab of its own, apart from the engine's rates, and saves only the policy", async () => {
    const sent: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/system/scan-settings" && method === "PUT") {
        sent.push(body);
        return { settings: body, defaults: SETTINGS, checks: [], updated_at: null };
      }
      if (path === "/system/scan-settings") return { settings: SETTINGS, defaults: SETTINGS, checks: [], updated_at: null };
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration" });
    await screen.findByLabelText("Max concurrent scans");
    expect(screen.queryByText("Who may approve a plan")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("tab", { name: "Approval policy" }));
    expect(await screen.findByText("Who may approve a plan")).toBeInTheDocument();
    expect(screen.getByText("One approver per plan, who may be the person who asked.")).toBeInTheDocument();
    const save = screen.getByRole("button", { name: "Save policy" });
    expect(save).toBeDisabled();
    await userEvent.click(screen.getByRole("radio", { name: "A second person when a plan changes the target" }));
    await userEvent.click(save);
    await waitFor(() => expect(sent).toHaveLength(1));
    // Every other setting goes back as it was; a letter still needs a second person.
    expect(sent[0]).toEqual({ ...SETTINGS, second_approver: "destructive", letter_second_approver: true });
  });

  it("lets an admin stop asking for a second approver of letters, and says what that means", async () => {
    const sent: unknown[] = [];
    stubApi((method, path, body) => {
      if (path === "/system/scan-settings" && method === "PUT") {
        sent.push(body);
        return { settings: body, defaults: SETTINGS, checks: [], updated_at: null };
      }
      if (path === "/system/scan-settings") return { settings: SETTINGS, defaults: SETTINGS, checks: [], updated_at: null };
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=approval" });
    const letters = await screen.findByRole("switch", { name: "Letters need a second approver" });
    // On unless it was switched off: an API that does not say is one that always asked.
    expect(letters).toBeChecked();
    expect(screen.getByText("A second Lead or Admin approves each letter.")).toBeInTheDocument();
    await userEvent.click(letters);
    expect(
      screen.getByText("Whoever uploaded a letter may approve it; it is recorded as their own approval."),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ ...SETTINGS, letter_second_approver: false });
  });

  it("keeps the letter rule as it is when the engine settings are saved", async () => {
    const sent: Record<string, unknown>[] = [];
    const stored = { ...SETTINGS, letter_second_approver: false };
    stubApi((method, path, body) => {
      if (path === "/system/scan-settings" && method === "PUT") {
        sent.push(body as Record<string, unknown>);
        return { settings: body, defaults: SETTINGS, checks: [], updated_at: null };
      }
      if (path === "/system/scan-settings") return { settings: stored, defaults: SETTINGS, checks: [], updated_at: null };
      return undefined;
    });
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration" });
    const field = await screen.findByLabelText("Max concurrent scans");
    await userEvent.clear(field);
    await userEvent.type(field, "3");
    await userEvent.click(screen.getByRole("button", { name: /^Save/ }));
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.letter_second_approver).toBe(false);
  });

  it("is shown, not offered, to someone who cannot change it", async () => {
    serve();
    renderApp(<ScanConfigurationPage />, { permissions: ["scans:run"], url: "/admin/scan-configuration?tab=approval" });
    expect(await screen.findByText("One approver")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save policy" })).not.toBeInTheDocument();
    expect(screen.getByText("Read only: an Admin changes the scan configuration.")).toBeInTheDocument();
  });
});

describe("the probe lists", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("say how a built-in entry is switched off once, behind one tip", async () => {
    const category = (key: string) => ({
      category: key,
      label: key,
      hint: "",
      defaults: ["/admin/"],
      effective: ["/admin/"],
      entries: [],
      vendor: false,
    });
    stubApi((_method, path) =>
      path === "/system/scan-wordlists" ? { categories: [category("dir"), category("sensitive_file"), category("api_doc")] } : undefined,
    );
    renderApp(<ScanConfigurationPage />, { permissions: ADMIN, url: "/admin/scan-configuration?tab=probes" });
    expect(await screen.findByText("3 probe lists")).toBeInTheDocument();
    expect(screen.queryByText(/Click a built-in entry/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About probe lists" }));
    expect(await screen.findByRole("dialog", { name: "About probe lists" })).toHaveTextContent(
      "Click a built-in entry to switch it off or back on",
    );
  });
});
