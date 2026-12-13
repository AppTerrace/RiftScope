import { fireEvent, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { browserZone } from "@/lib/timezones";
import type { Project, ProjectRow } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ProjectsPage } from "./ProjectsPage";

const DAY = 864e5;
const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();
const NONE = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

const project = (over: Partial<ProjectRow>): ProjectRow => ({
  id: "p1",
  organization_id: "o1",
  organization_name: "Acme",
  name: "DX",
  description: "",
  pic: "",
  status: "active",
  criticality: "critical",
  window_start: at(-30),
  window_end: at(60),
  roe_document: { id: "d1", filename: "roe.pdf", size: 1, sha256: "x" } as Project["roe_document"],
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
  open_findings: NONE,
  target_count: 0,
  unverified_targets: 0,
  plans_waiting: 0,
  ...over,
});

const PROJECTS = [
  project({ id: "p1", name: "DX", description: "External web and API assessment", pic: "Jane Client" }),
  project({ id: "p2", name: "EBILLING" }),
];

/** Puts `text` in a field at once, as a paste: quicker than typing it key by key. */
async function fill(field: HTMLElement, text: string) {
  await userEvent.click(field);
  await userEvent.paste(text);
}

async function choose(combobox: HTMLElement, option: string) {
  await userEvent.click(combobox);
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

/** The page with where it is: what the address bar would show. */
function Where() {
  const location = useLocation();
  return <output aria-label="Address">{location.pathname + location.search}</output>;
}

const renderList = (permissions: string[], url = "/projects") =>
  renderApp(
    <Routes>
      <Route
        path="/projects"
        element={
          <>
            <ProjectsPage />
            <Where />
          </>
        }
      />
      <Route path="/projects/:id" element={<Where />} />
    </Routes>,
    { permissions, url },
  );

const names = () => within(screen.getByRole("table")).getAllByRole("link").map((a) => a.textContent);

afterEach(() => {
  vi.unstubAllGlobals();
  localStorage.clear();
});

describe("ProjectsPage", () => {
  it("says how the projects stand under the title, with no eyebrow", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/projects"
        ? [
            project({ id: "p1", name: "Shipment Tracking", window_end: at(18) }),
            project({ id: "p2", name: "Patient Portal Assessment", window_end: at(3.2) }),
            project({ id: "p3", name: "Depot Network Review", status: "draft", window_start: at(40), window_end: at(60) }),
          ]
        : undefined,
    );
    renderList(["projects:read"]);
    expect(await screen.findByText("2 active · 1 draft · Patient Portal Assessment closes in 3 days")).toBeInTheDocument();
    expect(screen.queryByText("Assess")).not.toBeInTheDocument();
    // What the page is for is behind the title's ⓘ.
    expect(screen.getByRole("button", { name: "About Projects" })).toBeInTheDocument();
  });

  it("lists each project's window, needs, open findings, description and person in charge", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderList(["projects:read"]);

    const table = await screen.findByRole("table");
    const heads = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    // Someone who may not read targets has no Targets column.
    expect(heads).toEqual([
      "Project",
      "Status",
      "Window",
      "Needs",
      "Open findings",
      "Criticality",
      "Person in charge",
      "Description",
    ]);
    const dx = within(table).getByRole("link", { name: "DX" }).closest("tr")!;
    expect(within(dx).getByText("External web and API assessment")).toBeInTheDocument();
    expect(within(dx).getByText("Jane Client")).toBeInTheDocument();
    expect(within(dx).getByRole("img", { name: "None open" })).toBeInTheDocument();
    // Nothing waits and no one is named yet: a dash, not an empty cell.
    const ebilling = within(table).getByRole("link", { name: "EBILLING" }).closest("tr")!;
    expect(within(ebilling).getAllByText("—")).toHaveLength(3);
  });

  it("says what each project needs, and its open findings by severity", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/projects"
        ? [
            project({ id: "p1", name: "Live", unverified_targets: 2, plans_waiting: 1, target_count: 5,
              open_findings: { critical: 1, high: 4, medium: 0, low: 0, info: 0 } }),
            project({ id: "p2", name: "Unsigned", status: "draft", roe_document: null, roe_signed_by: "", roe_signed_on: null,
              window_start: at(10), window_end: at(20) }),
            project({ id: "p3", name: "Signed", status: "draft", window_start: at(5), window_end: at(20) }),
            project({ id: "p4", name: "Overdue", window_start: at(-20), window_end: at(-2), window_open: false }),
            project({ id: "p5", name: "Done", status: "closed", window_end: at(-40) }),
          ]
        : undefined,
    );
    renderList(["projects:read", "targets:read"]);
    const table = await screen.findByRole("table");
    const needs = (name: string) =>
      within(within(table).getByRole("link", { name }).closest("tr")!).getAllByRole("cell")[3]!.textContent;
    expect(needs("Live")).toBe("2 unverified1 plan waiting");
    expect(needs("Unsigned")).toBe("RoE missing");
    expect(needs("Signed")).toBe("To activate");
    expect(needs("Overdue")).toBe("Window ended");
    expect(needs("Done")).toBe("—");
    const live = within(table).getByRole("link", { name: "Live" }).closest("tr")!;
    expect(within(live).getByRole("img", { name: "5 open: 1 critical, 4 high" })).toBeInTheDocument();
    expect(within(live).getAllByRole("cell")[5]).toHaveTextContent(/^5$/);
  });

  it("sorts by the window: what closes soonest first, then drafts by when they open, then closed ones", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/projects"
        ? [
            project({ id: "a", name: "Closed long ago", status: "closed", window_end: at(-90) }),
            project({ id: "b", name: "Closes in a month", window_end: at(30) }),
            project({ id: "c", name: "Draft for next year", status: "draft", window_start: at(300), window_end: at(320) }),
            project({ id: "d", name: "Closes tomorrow", window_end: at(1) }),
            project({ id: "e", name: "Draft for next week", status: "draft", window_start: at(7), window_end: at(20) }),
            project({ id: "f", name: "Closed last week", status: "closed", window_end: at(-7) }),
          ]
        : undefined,
    );
    renderList(["projects:read"]);
    await screen.findByRole("table");
    expect(names()).toEqual([
      "Closes tomorrow",
      "Closes in a month",
      "Draft for next week",
      "Draft for next year",
      "Closed last week",
      "Closed long ago",
    ]);
  });

  it("finds a project by its person in charge", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderList(["projects:read"]);
    await screen.findByRole("link", { name: "EBILLING" });

    await userEvent.type(screen.getByRole("searchbox", { name: "Search projects" }), "jane");
    expect(await screen.findByRole("link", { name: "DX" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "EBILLING" })).not.toBeInTheDocument();
  });

  it("asks for nothing more than the list: each row carries its counts", async () => {
    const calls = stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderList(["projects:read", "targets:read"]);
    await screen.findByRole("table");
    expect(calls).toEqual(["GET /projects"]);
  });
});

describe("ProjectsPage · New project", () => {
  const ORGS = [{ id: "o1", name: "Acme", notes: "", created_at: "2026-01-01T00:00:00Z" }];

  function serve({ orgs: initial = ORGS }: { orgs?: typeof ORGS } = {}) {
    let orgs = initial;
    const posted: { path: string; body: unknown }[] = [];
    const calls = stubApi((method, path, body) => {
      if (method === "GET" && path === "/projects") return [];
      if (method === "GET" && path === "/organizations") return orgs;
      if (method === "GET" && path === "/users")
        return [
          { id: "u1", name: "Maya Okafor", email: "maya@x", role: "Admin", is_active: true },
          { id: "u2", name: "Old Admin", email: "old@x", role: "Admin", is_active: false },
          { id: "u3", name: "Daniel Reyes", email: "dan@x", role: "Lead", is_active: true },
        ];
      if (method === "POST" && path === "/organizations") {
        posted.push({ path, body });
        const added = { id: "o2", name: (body as { name: string }).name, notes: "", created_at: "2026-11-26T00:00:00Z" };
        orgs = [...orgs, added];
        return added;
      }
      if (method === "POST" && path === "/projects") {
        posted.push({ path, body });
        return project({ id: "new", name: "Q4" });
      }
      return undefined;
    });
    return { posted, calls };
  }

  it("creates a draft with its description and person in charge, then opens it", async () => {
    const { posted } = serve();
    renderList(["projects:read", "projects:manage"]);

    await userEvent.click((await screen.findAllByRole("button", { name: "New project" }))[0]!);
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    expect(dialog.getByText("Project criticality")).toBeInTheDocument();
    // Optional, and said so.
    expect(dialog.getByText("Optional", { selector: "#eng-desc-hint" })).toBeInTheDocument();

    // A disabled Create says why.
    const create = dialog.getByRole("button", { name: "Create project" });
    expect(create).toBeDisabled();
    expect(dialog.getByText("Pick an organization")).toBeInTheDocument();
    await choose(dialog.getByRole("combobox", { name: "Organization" }), "Acme");
    expect(dialog.getByText("Name the project")).toBeInTheDocument();

    await fill(dialog.getByLabelText("Name"), "Q4");
    await fill(dialog.getByLabelText("Description"), "External web and API assessment ");
    await fill(dialog.getByLabelText("Person in charge"), " Jane Client");
    expect(create).toBeEnabled();
    await userEvent.click(create);

    await vi.waitFor(() =>
      expect(posted[0]?.body).toMatchObject({
        organization_id: "o1",
        name: "Q4",
        // Sent trimmed.
        description: "External web and API assessment",
        pic: "Jane Client",
      }),
    );
    await vi.waitFor(() => expect(screen.getByLabelText("Address")).toHaveTextContent(/^\/projects\/new$/));
  });

  it("opens from /projects?new=1, and the address forgets it once closed", async () => {
    serve();
    renderList(["projects:read", "projects:manage"], "/projects?new=1");
    const dialog = await screen.findByRole("dialog", { name: "New project" });
    expect(screen.getByLabelText("Address", { selector: "output" })).toHaveTextContent("/projects?new=1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByLabelText("Address")).toHaveTextContent(/^\/projects$/);
  });

  it("is not opened from the address for someone who may not create projects", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderList(["projects:read"], "/projects?new=1");
    await screen.findByRole("table");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New project" })).not.toBeInTheDocument();
  });

  it("creates a new organization with the project, in one submit", async () => {
    const { posted } = serve();
    renderList(["projects:read", "projects:manage", "orgs:manage"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    const box = dialog.getByRole("combobox", { name: "Organization" });
    await fill(box, "Brightwater Logistics");
    // What is typed is the answer: the list offers it, and the button says what it makes.
    expect(await screen.findByRole("option", { name: "New organization “Brightwater Logistics”" })).toBeInTheDocument();
    expect(dialog.getByText("New: it is added with the project")).toBeInTheDocument();
    await fill(dialog.getByLabelText("Name"), "Q4");
    await userEvent.click(dialog.getByRole("button", { name: "Create project and “Brightwater Logistics”" }));
    await vi.waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[0]).toEqual({ path: "/organizations", body: { name: "Brightwater Logistics" } });
    expect(posted[1]).toMatchObject({ path: "/projects", body: { organization_id: "o2", name: "Q4" } });
    expect(await screen.findByLabelText("Address")).toHaveTextContent(/^\/projects\/new$/);
  });

  it("finds a listed organization as it is typed, whatever its capitals", async () => {
    const { posted } = serve();
    renderList(["projects:read", "projects:manage", "orgs:manage"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    await fill(dialog.getByRole("combobox", { name: "Organization" }), "acme");
    await fill(dialog.getByLabelText("Name"), "Q4");
    await userEvent.click(dialog.getByRole("button", { name: "Create project" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ path: "/projects", body: { organization_id: "o1" } });
  });

  it("asks before adding an organization whose name is close to a listed one", async () => {
    const { posted } = serve({ orgs: [{ ...ORGS[0]!, name: "Garuda Logistics" }] });
    renderList(["projects:read", "projects:manage", "orgs:manage"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    await fill(dialog.getByRole("combobox", { name: "Organization" }), "PT Garuda Logistik");
    await fill(dialog.getByLabelText("Name"), "Q4");
    await userEvent.click(dialog.getByRole("button", { name: "Create project and “PT Garuda Logistik”" }));
    const ask = within(
      await screen.findByRole("dialog", { name: "Add “PT Garuda Logistik” as a new organization?" }),
    );
    expect(ask.getByText("“Garuda Logistics” is already listed, and the names are close.")).toBeInTheDocument();
    // Nothing is made before the answer.
    expect(posted).toHaveLength(0);
    await userEvent.click(ask.getByRole("button", { name: "Use “Garuda Logistics”" }));
    await vi.waitFor(() => expect(posted).toHaveLength(1));
    expect(posted[0]).toMatchObject({ path: "/projects", body: { organization_id: "o1" } });
  });

  it("adds the close name all the same when that is the answer", async () => {
    const { posted } = serve({ orgs: [{ ...ORGS[0]!, name: "Garuda Logistics" }] });
    renderList(["projects:read", "projects:manage", "orgs:manage"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    await fill(dialog.getByRole("combobox", { name: "Organization" }), "Garuda Logistik");
    await fill(dialog.getByLabelText("Name"), "Q4");
    await userEvent.click(dialog.getByRole("button", { name: "Create project and “Garuda Logistik”" }));
    await userEvent.click(await screen.findByRole("button", { name: "Add “Garuda Logistik”" }));
    await vi.waitFor(() => expect(posted).toHaveLength(2));
    expect(posted[0]).toEqual({ path: "/organizations", body: { name: "Garuda Logistik" } });
  });

  it("asks for a name when there is no organization yet", async () => {
    serve({ orgs: [] });
    renderList(["projects:read", "projects:manage", "orgs:manage"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    expect(await dialog.findByPlaceholderText("Find one, or name a new one")).toBeInTheDocument();
    expect(dialog.getByText("Name the organization")).toBeInTheDocument();
  });

  it("tells a lead which Admin adds an organization", async () => {
    serve();
    renderList(["projects:read", "projects:manage", "users:read"], "/projects?new=1");
    const dialog = within(await screen.findByRole("dialog", { name: "New project" }));
    expect(await dialog.findByText("Not listed? Ask Maya Okafor (Admin) to add it.")).toBeInTheDocument();
    await fill(dialog.getByRole("combobox", { name: "Organization" }), "Brightwater");
    // Nothing to choose, and nothing to make: Create says why it waits.
    expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
    expect(dialog.getByText("No organization by that name")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Create project" })).toBeDisabled();
  });
});

describe("ProjectsPage · the sample project", () => {
  const LEAD = ["projects:read", "projects:manage", "targets:manage", "scans:run"];

  it("is offered where the install has a practice target and no sample yet, and made in one click", async () => {
    const calls = stubApi((method, path) => {
      if (path === "/sample")
        return method === "POST"
          ? { available: true, problem: null, project_id: "p-sample", target_id: "t-practice" }
          : { available: true, problem: null, project_id: null, target_id: null };
      return [];
    });
    renderList(LEAD);
    await userEvent.click(await screen.findByRole("button", { name: "Create the sample project" }));
    await vi.waitFor(() => expect(calls).toContain("POST /sample"));
  });

  it("is not offered without a practice target, once the sample exists, or to someone who could not make it", async () => {
    const sample = { available: false, problem: null, project_id: null as string | null, target_id: null };
    stubApi((_method, path) => (path === "/sample" ? sample : []));
    const none = renderList(LEAD);
    await screen.findByRole("button", { name: "New project" });
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
    expect(screen.queryByRole("button", { name: "Create the sample project" })).not.toBeInTheDocument();
    none.unmount();

    Object.assign(sample, { available: true, project_id: "p-sample" });
    const made = renderList(LEAD);
    await screen.findByRole("button", { name: "New project" });
    expect(screen.queryByRole("button", { name: "Create the sample project" })).not.toBeInTheDocument();
    made.unmount();

    Object.assign(sample, { project_id: null });
    renderList(["projects:read", "projects:manage"]);
    await screen.findByRole("button", { name: "New project" });
    expect(screen.queryByRole("button", { name: "Create the sample project" })).not.toBeInTheDocument();
  });
});

describe("ProjectsPage · the authorization window", () => {
  it("is entered on the clock of the zone chosen, in 24-hour time, and sent as that moment", async () => {
    const sent: Partial<Project>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/projects") {
        sent.push(body as Partial<Project>);
        return { id: "p9", name: "Q1", ...(body as object) };
      }
      if (path === "/organizations") return [{ id: "o1", name: "Acme", notes: "" }];
      return [];
    });
    renderList(["projects:read", "projects:manage"]);
    await userEvent.click(await screen.findByRole("button", { name: "New project" }));
    const dialog = within(await screen.findByRole("dialog"));
    // The reader's own zone to start with.
    expect(dialog.getByLabelText("Window time zone")).toHaveValue(browserZone());

    fireEvent.change(dialog.getByLabelText("Window time zone"), { target: { value: "Asia/Jakarta" } });
    fireEvent.change(dialog.getByLabelText("Window opens"), { target: { value: "2027-03-09" } });
    fireEvent.change(dialog.getByLabelText("Opens at"), { target: { value: "09:00" } });
    fireEvent.change(dialog.getByLabelText("Window closes"), { target: { value: "2027-03-20" } });
    fireEvent.change(dialog.getByLabelText("Closes at"), { target: { value: "17:00" } });
    // Under each end, the same moment in UTC: what the server compares against.
    expect(dialog.getByText(/2027-03-09 02:00 UTC$/)).toBeInTheDocument();
    expect(dialog.getByText(/2027-03-20 10:00 UTC$/)).toBeInTheDocument();

    await userEvent.click(dialog.getByRole("combobox", { name: /Organization/ }));
    await userEvent.click(await screen.findByRole("option", { name: "Acme" }));
    await userEvent.type(dialog.getByLabelText("Name"), "Q1");
    await userEvent.click(dialog.getByRole("button", { name: "Create project" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      window_start: "2027-03-09T02:00:00.000Z",
      window_end: "2027-03-20T10:00:00.000Z",
      timezone: "Asia/Jakarta",
    });
  });

  it("does not take a time that is not on the 24-hour clock, nor a window that closes before it opens", async () => {
    stubApi((_method, path) => (path === "/organizations" ? [{ id: "o1", name: "Acme", notes: "" }] : []));
    renderList(["projects:read", "projects:manage"]);
    await userEvent.click(await screen.findByRole("button", { name: "New project" }));
    const dialog = within(await screen.findByRole("dialog"));
    await userEvent.click(dialog.getByRole("combobox", { name: /Organization/ }));
    await userEvent.click(await screen.findByRole("option", { name: "Acme" }));
    await userEvent.type(dialog.getByLabelText("Name"), "Q1");
    expect(dialog.getByRole("button", { name: "Create project" })).toBeEnabled();

    fireEvent.change(dialog.getByLabelText("Opens at"), { target: { value: "9:00 PM" } });
    expect(dialog.getByText("24-hour time, like 09:00")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Create project" })).toBeDisabled();

    fireEvent.change(dialog.getByLabelText("Opens at"), { target: { value: "09:00" } });
    fireEvent.change(dialog.getByLabelText("Window opens"), { target: { value: "2027-03-09" } });
    fireEvent.change(dialog.getByLabelText("Window closes"), { target: { value: "2027-03-08" } });
    expect(dialog.getByText("Must be after the window opens.")).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Create project" })).toBeDisabled();
  });
});

describe("ProjectsPage · paging", () => {
  // In the order the window sorts them: P01 closes first.
  const many = (n: number) =>
    Array.from({ length: n }, (_, i) =>
      project({
        id: `p${i + 1}`,
        name: `P${String(i + 1).padStart(2, "0")}`,
        window_end: at(i + 1),
      }),
    );

  it("shows ten at a time, pages through the rest, and starts over when the filter changes", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/projects"
        ? many(23).map((p, i) => (i % 2 ? { ...p, status: "draft" as const, window_start: at(i + 1), window_end: at(i + 30) } : p))
        : undefined,
    );
    renderList(["projects:read"]);
    await screen.findByRole("link", { name: "P01" });

    expect(names()).toHaveLength(10);
    const pager = screen.getByRole("navigation", { name: "Pagination" });
    expect(pager).toHaveTextContent("1–10 of 23");
    expect(pager).toHaveTextContent("Page 1 of 3");

    await userEvent.click(within(pager).getByRole("button", { name: "Next page" }));
    expect(pager).toHaveTextContent("11–20 of 23");

    await userEvent.click(within(pager).getByRole("button", { name: "Last page" }));
    expect(names()).toHaveLength(3);

    // A narrower list starts again from its first page.
    await userEvent.click(screen.getByRole("radio", { name: /Draft/ }));
    expect(names()[0]).toBe("P02");
    expect(screen.getByRole("navigation", { name: "Pagination" })).toHaveTextContent("1–10 of 11");
  });

  it("remembers the rows-per-page choice", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? many(23) : undefined));
    const first = renderList(["projects:read"]);
    await screen.findByRole("link", { name: "P01" });

    await choose(screen.getByRole("combobox", { name: "Rows per page" }), "25");
    expect(names()).toHaveLength(23);
    first.unmount();

    renderList(["projects:read"]);
    await screen.findByRole("link", { name: "P01" });
    expect(names()).toHaveLength(23);
    expect(screen.getByRole("combobox", { name: "Rows per page" })).toHaveTextContent("25");
  });

  it("counts a short list and offers the size, with no pages to turn", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? many(5) : undefined));
    renderList(["projects:read"]);
    await screen.findByRole("link", { name: "P05" });

    const pager = screen.getByRole("navigation", { name: "Pagination" });
    expect(pager).toHaveTextContent("1–5 of 5");
    expect(within(pager).queryByRole("button", { name: "Next page" })).not.toBeInTheDocument();
  });
});
