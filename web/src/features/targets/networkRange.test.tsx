/* A network range as a target: added from Add targets as a CIDR, with a target
   page that leaves out what is about an application, and a schedule that asks
   for the ports instead of the checks. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { renderApp, stubApi } from "@/test/harness";
import { AddTargetsDialog } from "./AddTargetsDialog";
import { TargetPage } from "./TargetPage";

// jsdom has no ResizeObserver, which the Radix switch measures itself with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const PROJECT = { id: "p1", name: "Q4 Assessment", status: "active" } as Project;

const RANGE = {
  id: "t3",
  project_id: "p1",
  project_name: "Q4 Assessment",
  project_status: "active",
  window_open: true,
  type: "network_range",
  label: "Office LAN",
  base_url: "10.0.0.0/24",
  hostname: "10.0.0.0/24",
  status: "ready",
  verification_status: "verified",
  verification_method: "signed_letter",
  verified_at: "2026-10-01T00:00:00Z",
  letter_document_id: "d7",
  created_at: "2026-10-01T00:00:00Z",
  auth_kind: "none",
  tech_stack: "generic",
  actionable: true,
  gate_reasons: [],
  // As the API says: a private range needs port scans and private addresses.
  roe_needs: ["port_scans", "private_addresses"],
  roe_gaps: [],
  scan_settings: {},
} as TargetRow;

afterEach(() => vi.unstubAllGlobals());

describe("adding a network range", () => {
  function serve() {
    const bulk: Record<string, unknown>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/projects/p1/targets/bulk") {
        const sent = body as { dry_run: boolean; lines: string[] };
        bulk.push(sent);
        return {
          created: sent.dry_run ? 0 : 1,
          rows: [
            {
              line: 1,
              input: sent.lines[0],
              base_url: "10.0.0.0/24",
              hostname: "10.0.0.0/24",
              label: "Office LAN",
              outcome: sent.dry_run ? "ok" : "created",
              message: "",
              warning: null,
              target_id: sent.dry_run ? null : "t3",
            },
          ],
        };
      }
      return undefined;
    });
    renderApp(<AddTargetsDialog project={PROJECT} />, { permissions: ["targets:manage"] });
    return bulk;
  }

  it("is pasted as a CIDR per line, with no scheme to choose", async () => {
    const bulk = serve();
    await userEvent.click(screen.getByRole("button", { name: "Add targets" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Add targets" }));
    // An address has a scheme; a range does not.
    expect(dialog.getByRole("radiogroup", { name: "Scheme for bare IPs and hosts" })).toBeInTheDocument();

    await userEvent.click(dialog.getByRole("combobox", { name: "Type" }));
    await userEvent.click(await screen.findByRole("option", { name: "Network range" }));
    expect(dialog.queryByRole("radiogroup", { name: "Scheme for bare IPs and hosts" })).not.toBeInTheDocument();
    expect(dialog.queryByLabelText("Targets")).not.toBeInTheDocument();
    const paste = dialog.getByLabelText("Ranges");
    expect(paste).toHaveAttribute("placeholder", expect.stringContaining("10.0.0.0/24  Office LAN"));
    expect(dialog.getByText(/One IPv4 range in CIDR form per line, optionally followed by a label/)).toBeInTheDocument();
    expect(dialog.getByText(/until a signed authorization letter that names it is approved/)).toBeInTheDocument();

    await userEvent.type(paste, "10.0.0.0/24  Office LAN");
    // The API checks the line first; the preview shows the range as written, not as a URL.
    const add = await dialog.findByRole("button", { name: "Add 1 target" });
    expect(bulk[bulk.length - 1]).toMatchObject({
      type: "network_range",
      lines: ["10.0.0.0/24  Office LAN"],
      dry_run: true,
    });
    expect(dialog.getByText("10.0.0.0/24")).toBeInTheDocument();
    expect(dialog.queryByText(/https?:\/\/10\.0\.0\.0/)).not.toBeInTheDocument();
    expect(dialog.queryByRole("link")).not.toBeInTheDocument();

    await userEvent.click(add);
    await vi.waitFor(() =>
      expect(bulk[bulk.length - 1]).toMatchObject({
        type: "network_range",
        lines: ["10.0.0.0/24  Office LAN"],
        dry_run: false,
      }),
    );
  });
});

describe("a network range's target page", () => {
  const RANGE_PROJECT = {
    ...PROJECT,
    organization_name: "Acme",
    window_start: "2026-01-01T00:00:00Z",
    window_end: "2099-01-01T00:00:00Z",
    roe_document: { id: "d1", filename: "roe.pdf" },
    roe_signed_by: "J. Park",
    roe_signed_on: null,
    allow_destructive: false,
    allow_private_ips: true,
    allow_port_scan: true,
  } as unknown as Project;

  function serve(target: TargetRow = RANGE, url = "/targets/t3") {
    vi.stubGlobal("ResizeObserver", NoopResizeObserver);
    const schedules: Record<string, unknown>[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/targets/t3" && method === "GET") return target;
      if (path === "/projects/p1" && method === "GET") return RANGE_PROJECT;
      if (path === "/targets/t3/schedules" && method === "GET") return [];
      if (path === "/targets/t3/schedules" && method === "POST") {
        schedules.push(body as Record<string, unknown>);
        return { id: "sch1", approved_by: null, ...(body as object) };
      }
      if (path === "/targets/t3/scans") return [];
      if (path === "/targets/t3/findings") return [];
      if (path === "/targets/t3/attempts") return [];
      if (path === "/targets/t3/verification") return { method: "dns_txt", token: "tok" };
      if (path === "/system/scan-settings") return { settings: { disabled_checks: [] }, checks: [] };
      return undefined;
    });
    renderApp(
      <Routes>
        <Route path="/targets/:targetId" element={<TargetPage />} />
      </Routes>,
      {
        permissions: ["targets:read", "targets:manage", "targets:verify", "scans:run", "findings:read", "projects:read"],
        url,
      },
    );
    return { calls, schedules };
  }

  it("has runs, whether it can be tested and its verification, and nothing that is about an application", async () => {
    const { calls } = serve();
    expect(await screen.findByRole("heading", { name: "Office LAN" })).toBeInTheDocument();
    // The range as written: not a link, and no scheme put in front of it.
    expect(screen.getByText("10.0.0.0/24")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /10\.0\.0\.0/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/:\/\/10\.0\.0\.0/)).not.toBeInTheDocument();
    // Its type, in the header and over the panel that says how it is tested.
    expect(within(screen.getByRole("list", { name: "About this target" })).getByText(/^Network range/)).toBeInTheDocument();
    expect(screen.getByText("Network range", { selector: "span.label-mono" })).toBeInTheDocument();

    for (const present of ["Recent runs", "Can it be tested now?", "How it is tested"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
    // What its RoE covers for it, among what testing needs.
    expect(
      await within(screen.getByRole("list", { name: "What testing needs" })).findByText(/port scans, private addresses/),
    ).toBeInTheDocument();
    // A range has no pentest: its latest results are its latest scan alone.
    expect(screen.queryByRole("heading", { name: "Pentest" })).not.toBeInTheDocument();
    // Why it has none of them is a click away, beside the panel's title.
    await userEvent.click(screen.getByRole("button", { name: "About How it is tested" }));
    expect(
      within(screen.getByRole("dialog", { name: "About How it is tested" })).getByText(
        /there is no login, function catalog, Focus scan, crawl or\s+external engine for it/,
      ),
    ).toBeInTheDocument();
    // What its scan sends, and the one case in which it tries a login.
    expect(
      within(screen.getByRole("dialog", { name: "About How it is tested" })).getByText(
        /No login is tried, unless the scan was asked\s+through the API with the destructive authorization/,
      ),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    // A range keeps no coverage; its runs and settings are tabs of their own.
    expect(screen.queryByRole("tab", { name: "Coverage" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: /^Runs/ }));
    for (const present of ["Scans", "Schedules"]) {
      expect(await screen.findByRole("heading", { name: present })).toBeInTheDocument();
    }
    expect(screen.queryByRole("heading", { name: "Pentest" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Settings" }));
    expect(await screen.findByRole("heading", { name: "This target" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Verification" })).toBeInTheDocument();
    for (const absent of ["Login", "Function catalog", "Flows"]) {
      expect(screen.queryByRole("heading", { name: absent })).not.toBeInTheDocument();
    }
    expect(screen.getByRole("button", { name: /New scan/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "More actions" }));
    expect(await screen.findByRole("menuitem", { name: "Delete target…" })).toBeInTheDocument();
    // Neither the login nor the catalog asked the API for anything: both would be refused.
    expect(calls.some((c) => /\/auth|\/specs|\/catalog|\/apk|\/pentests|\/methodology/.test(c))).toBe(false);
  });

  it("keeps the rate ceiling of its scan settings, and drops the paths, headers and certificate", async () => {
    serve({ ...RANGE, scan_settings: { max_rate_per_second: 5 } } as TargetRow, "/targets/t3?tab=settings");
    const rate = await screen.findByLabelText("Maximum connection attempts per second");
    expect(rate).toHaveValue(5);
    expect(screen.queryByLabelText("Excluded paths")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Extra request headers")).not.toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Accept this target's certificate" })).not.toBeInTheDocument();
  });

  it("schedules a scan by its profile, ports and rate", async () => {
    const { schedules } = serve(RANGE, "/targets/t3?tab=runs");
    await userEvent.click(await screen.findByRole("button", { name: /New schedule/ }));
    const dialog = within(await screen.findByRole("dialog", { name: "New schedule" }));
    const profiles = within(dialog.getByRole("radiogroup", { name: "Scan profile" })).getAllByRole("radio");
    expect(profiles.map((p) => p.textContent)).toEqual(["Quick", "Full"]);
    expect(dialog.getByRole("combobox", { name: "Ports" })).toHaveTextContent("Common ports");
    expect(dialog.getByLabelText("Connection attempts per second")).toBeInTheDocument();
    expect(dialog.queryByRole("radiogroup", { name: "Scan intensity" })).not.toBeInTheDocument();
    for (const absent of [
      "Choose the checks",
      "Include Nuclei templates",
      "Include ZAP passive scan",
      "Crawl the site first",
      "Include network services (port scan)",
    ]) {
      expect(dialog.queryByRole("switch", { name: absent })).not.toBeInTheDocument();
    }

    await userEvent.type(dialog.getByLabelText("Name"), "Weekly sweep");
    await userEvent.click(dialog.getByRole("combobox", { name: "Ports" }));
    await userEvent.click(await screen.findByRole("option", { name: "Extended (1–1024 and common)" }));
    await userEvent.click(dialog.getByRole("button", { name: "Create schedule" }));
    await vi.waitFor(() => expect(schedules).toHaveLength(1));
    expect(schedules[0]).toMatchObject({
      name: "Weekly sweep",
      profile: "full",
      checks: null,
      use_nuclei: false,
      options: { port_scan: true, ports: "extended" },
    });
  });
});
