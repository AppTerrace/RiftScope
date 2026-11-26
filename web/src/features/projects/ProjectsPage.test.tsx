import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Project } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ProjectsPage } from "./ProjectsPage";

const project = (over: Partial<Project>): Project => ({
  id: "p1",
  organization_id: "o1",
  organization_name: "Acme",
  name: "DX",
  description: "",
  pic: "",
  status: "active",
  criticality: "critical",
  window_start: "2026-01-01T00:00:00Z",
  window_end: "2027-01-01T00:00:00Z",
  roe_document: null,
  roe_signed_by: "",
  roe_signed_on: null,
  allow_destructive: false,
  destructive_authorized_by: null,
  destructive_authorized_at: null,
  allow_private_ips: false,
  allow_port_scan: false,
  keep_screenshots: false,
  compliance_frameworks: ["pci_dss", "iso_27001", "owasp_asvs", "owasp_masvs"],
  window_open: true,
  created_at: "2026-01-01T00:00:00Z",
  ...over,
});

const PROJECTS = [
  project({ id: "p1", name: "DX", description: "External web and API assessment", pic: "Jane Client" }),
  project({ id: "p2", name: "EBILLING" }),
];

async function choose(combobox: HTMLElement, option: string) {
  await userEvent.click(combobox);
  await userEvent.click(await screen.findByRole("option", { name: option }));
}

describe("ProjectsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists each project's description and person in charge, and leaves the RoE to the project's page", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderApp(<ProjectsPage />, { permissions: ["projects:read"] });

    const table = await screen.findByRole("table");
    const heads = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    // Someone who may not read targets has no Targets column.
    expect(heads).toEqual(["Project", "Description", "Person in charge", "Status", "Criticality", "Window", "Created"]);
    const dx = within(table).getByRole("link", { name: "DX" }).closest("tr")!;
    expect(within(dx).getByText("External web and API assessment")).toBeInTheDocument();
    expect(within(dx).getByText("Jane Client")).toBeInTheDocument();
    // No one named yet: a dash, not an empty cell.
    const ebilling = within(table).getByRole("link", { name: "EBILLING" }).closest("tr")!;
    expect(within(ebilling).getAllByText("—")).toHaveLength(2);
  });

  it("counts each project's targets from the one list of targets", async () => {
    const calls = stubApi((method, path) => {
      if (method === "GET" && path === "/projects") return PROJECTS;
      if (method === "GET" && path === "/targets") {
        return [{ project_id: "p1" }, { project_id: "p1" }, { project_id: "p1" }, { project_id: "p9" }];
      }
      return undefined;
    });
    renderApp(<ProjectsPage />, { permissions: ["projects:read", "targets:read"] });

    const table = await screen.findByRole("table");
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual([
      "Project",
      "Description",
      "Person in charge",
      "Targets",
      "Status",
      "Criticality",
      "Window",
      "Created",
    ]);
    const dx = within(table).getByRole("link", { name: "DX" }).closest("tr")!;
    await vi.waitFor(() => expect(within(dx).getAllByRole("cell")[3]).toHaveTextContent(/^3$/));
    const ebilling = within(table).getByRole("link", { name: "EBILLING" }).closest("tr")!;
    expect(within(ebilling).getAllByRole("cell")[3]).toHaveTextContent(/^0$/);
    // One request for every project, not one each.
    expect(calls.filter((c) => c.includes("/targets"))).toEqual(["GET /targets"]);

    // Sorted by it, most targets first, then fewest.
    await userEvent.click(within(table).getByRole("button", { name: /Targets/ }));
    expect(within(table).getAllByRole("link").map((a) => a.textContent)).toEqual(["DX", "EBILLING"]);
    await userEvent.click(within(table).getByRole("button", { name: /Targets/ }));
    expect(within(table).getAllByRole("link").map((a) => a.textContent)).toEqual(["EBILLING", "DX"]);
  });

  it("finds a project by its person in charge", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? PROJECTS : undefined));
    renderApp(<ProjectsPage />, { permissions: ["projects:read"] });
    await screen.findByRole("link", { name: "EBILLING" });

    await userEvent.type(screen.getByRole("searchbox", { name: "Search projects" }), "jane");
    expect(await screen.findByRole("link", { name: "DX" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "EBILLING" })).not.toBeInTheDocument();
  });

  it("creates a project with its description and person in charge", async () => {
    let posted: unknown;
    stubApi((method, path, body) => {
      if (method === "GET" && path === "/projects") return [];
      if (method === "GET" && path === "/organizations") return [{ id: "o1", name: "Acme" }];
      if (method === "POST" && path === "/projects") {
        posted = body;
        return project({ id: "new", name: "Q4" });
      }
      return undefined;
    });
    renderApp(<ProjectsPage />, { permissions: ["projects:read", "projects:manage"] });

    await userEvent.click((await screen.findAllByRole("button", { name: "New project" }))[0]!);
    const dialog = await screen.findByRole("dialog", { name: "New project" });
    expect(within(dialog).getByText("Project criticality")).toBeInTheDocument();
    expect(within(dialog).queryByText("Asset criticality")).not.toBeInTheDocument();

    await choose(within(dialog).getByRole("combobox", { name: "Organization" }), "Acme");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Q4");
    await userEvent.type(within(dialog).getByLabelText("Description"), "External web and API assessment ");
    await userEvent.type(within(dialog).getByLabelText("Person in charge"), " Jane Client");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create project" }));

    await vi.waitFor(() =>
      expect(posted).toMatchObject({
        organization_id: "o1",
        name: "Q4",
        // Sent trimmed.
        description: "External web and API assessment",
        pic: "Jane Client",
      }),
    );
  });
});

const ZONE = "(GMT[+-][\\d:]+|[A-Z]{3,5})";

describe("ProjectsPage · the authorization window", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says which time zone the window is entered in, and sends the same instant", async () => {
    const sent: Partial<Project>[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/projects") {
        sent.push(body as Partial<Project>);
        return { id: "p9", name: "Q1", ...(body as object) };
      }
      if (path === "/organizations") return [{ id: "o1", name: "Acme", notes: "" }];
      return [];
    });
    renderApp(<ProjectsPage />, { permissions: ["projects:read", "projects:manage"] });
    await userEvent.click(await screen.findByRole("button", { name: "New project" }));
    const dialog = await screen.findByRole("dialog");
    const opens = within(dialog).getByLabelText(new RegExp(`^Window opens \\(${ZONE}\\)$`));
    const closes = within(dialog).getByLabelText(new RegExp(`^Window closes \\(${ZONE}\\)$`));

    // What goes to the server is unchanged: the entered local time, as an instant.
    await userEvent.click(within(dialog).getByRole("combobox", { name: /Organization/ }));
    await userEvent.click(await screen.findByRole("option", { name: "Acme" }));
    await userEvent.type(within(dialog).getByLabelText("Name"), "Q1");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create project" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]!.window_start).toBe(new Date((opens as HTMLInputElement).value).toISOString());
    expect(sent[0]!.window_end).toBe(new Date((closes as HTMLInputElement).value).toISOString());
  });
});

describe("ProjectsPage · paging", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  // Newest first, as the page sorts by default: P01 is the newest.
  const many = (n: number) =>
    Array.from({ length: n }, (_, i) =>
      project({
        id: `p${i + 1}`,
        name: `P${String(i + 1).padStart(2, "0")}`,
        status: i % 2 ? "draft" : "active",
        created_at: new Date(Date.UTC(2026, 0, 31 - i)).toISOString(),
      }),
    );
  const names = () => screen.getAllByRole("link").map((a) => a.textContent);

  it("shows ten at a time, pages through the rest, and starts over when the filter changes", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? many(23) : undefined));
    renderApp(<ProjectsPage />, { permissions: ["projects:read"] });
    await screen.findByRole("link", { name: "P01" });

    expect(names()).toHaveLength(10);
    const pager = screen.getByRole("navigation", { name: "Pagination" });
    expect(pager).toHaveTextContent("1–10 of 23");
    expect(pager).toHaveTextContent("Page 1 of 3");

    await userEvent.click(within(pager).getByRole("button", { name: "Next page" }));
    expect(names()[0]).toBe("P11");
    expect(pager).toHaveTextContent("11–20 of 23");

    await userEvent.click(within(pager).getByRole("button", { name: "Last page" }));
    expect(names()).toEqual(["P21", "P22", "P23"]);

    // A narrower list starts again from its first page.
    await userEvent.click(screen.getByRole("radio", { name: /Draft/ }));
    expect(names()[0]).toBe("P02");
    expect(screen.getByRole("navigation", { name: "Pagination" })).toHaveTextContent("1–10 of 11");
  });

  it("remembers the rows-per-page choice", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? many(23) : undefined));
    const first = renderApp(<ProjectsPage />, { permissions: ["projects:read"] });
    await screen.findByRole("link", { name: "P01" });

    await choose(screen.getByRole("combobox", { name: "Rows per page" }), "25");
    expect(names()).toHaveLength(23);
    first.unmount();

    renderApp(<ProjectsPage />, { permissions: ["projects:read"] });
    await screen.findByRole("link", { name: "P01" });
    expect(names()).toHaveLength(23);
    expect(screen.getByRole("combobox", { name: "Rows per page" })).toHaveTextContent("25");
  });

  it("counts a short list and offers the size, with no pages to turn", async () => {
    stubApi((method, path) => (method === "GET" && path === "/projects" ? many(5) : undefined));
    renderApp(<ProjectsPage />, { permissions: ["projects:read"] });
    await screen.findByRole("link", { name: "P05" });

    const pager = screen.getByRole("navigation", { name: "Pagination" });
    expect(pager).toHaveTextContent("1–5 of 5");
    expect(within(pager).queryByRole("button", { name: "Next page" })).not.toBeInTheDocument();
  });
});
