import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { DesignDocument, DesignItem, DesignOverview, DesignRuleLedger, TargetRow } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { DesignPanel } from "./DesignPanel";

const TARGET = { id: "t1", project_id: "p1", type: "web_app", label: "Shop" } as unknown as TargetRow;

const DOC: DesignDocument = {
  id: "d1",
  target_id: "t1",
  filename: "kestrel.md",
  source_format: "markdown",
  size: 4000,
  pages: 0,
  replaces_id: null,
  read_state: "read",
  reader: "built-in",
  reader_note: "the project does not let a design document be read by a model outside the installation",
  note: "",
  read_at: "2026-11-27T10:00:00Z",
  created_at: "2026-11-27T10:00:00Z",
  uploaded_by_name: "Lea Lead",
  sections: 4,
  sections_read: 4,
  sections_carried: 0,
  sections_by_model: 0,
  sections_fell_back: 0,
  items: 3,
  items_pending: 2,
  items_approved: 1,
  items_excluded: 0,
  dropped: 1,
};

const OVERVIEW: DesignOverview = {
  documents: [DOC],
  counts: { permission: { pending: 1, approved: 1 }, role: { pending: 1 } },
  accounts: [
    { label: "none", title: "No account of this role was given", rank: -2 },
    { label: "nobody", title: "Nobody (no session)", rank: -1 },
    { label: "desk", title: "desk", rank: 80 },
  ],
  reader: "built-in",
  reader_note: "the project does not let a design document be read by a model outside the installation",
  leaves_installation: true,
  allow_design_to_model: false,
  kinds: ["function", "role", "permission"],
  rules: {},
};

const item = (over: Partial<DesignItem>): DesignItem => ({
  id: "i1",
  target_id: "t1",
  document_id: "d1",
  number: 1,
  kind: "permission",
  statement: "Only desk staff open the daily report.",
  quote: "Only desk staff open the daily report at GET /staff/report.",
  section_title: "5. The desk",
  page: 0,
  attributes: {},
  links: {},
  status: "pending",
  source: "built-in",
  stale: false,
  ...over,
});
const ITEMS = [
  item({}),
  item({ id: "i2", number: 2, kind: "role", statement: "Desk staff", attributes: { role: "Desk staff" }, links: { account: "desk" } }),
];

const LEDGER: DesignRuleLedger = {
  total: 3,
  tested: 2,
  counts: { broken: 1, held: 1, partly: 0, not_tested: 1, for_person: 0 },
  rules: [
    {
      id: "r1", number: 4, kind: "permission", statement: "Only desk staff open the daily report.",
      quote: "Only desk staff open the daily report at GET /staff/report.", section: "5. The desk", page: 0,
      role: "Desk staff", account: "none", verdict: "broken", why: "served to 'primary'", where: "GET /staff/report",
      finding_ids: ["f1"],
    },
  ],
};

function serve() {
  const sent: { method: string; path: string; body: unknown }[] = [];
  stubApi((method, path, body) => {
    if (path === "/system/entitlements") return entitlements("professional");
    if (method !== "GET") sent.push({ method, path, body });
    if (method === "GET" && path === "/targets/t1/design") return OVERVIEW;
    if (method === "GET" && path === "/targets/t1/design/rules") return LEDGER;
    if (method === "GET" && path.startsWith("/targets/t1/design/items")) return ITEMS;
    if (method === "GET" && path === "/targets/t1/design/catalog") {
      return { functions: [{ function_id: "c1" }], new: [{ method: "GET", path: "/track", name: "Track" }], functions_changed: 0, functions_added: 0 };
    }
    if (method === "GET" && path === "/targets/t1/design/compare") {
      return {
        never_seen: [{ method: "GET", path: "/export", rule: 7, statement: "x" }],
        undocumented: [{ method: "", path: "/debug", from: "scan" }],
        undocumented_left_out: 0,
        roles_without_account: [{ item_id: "i2", role: "Desk staff", suggested: "desk", rules: [1] }],
        scanned: true,
      };
    }
    if (method === "POST" && path === "/targets/t1/design/items/decide") return { changed: 2 };
    if (method === "PATCH") return ITEMS[1];
    if (method === "POST" && path === "/targets/t1/design/catalog") {
      return { functions: [], new: [], functions_changed: 1, functions_added: 1 };
    }
    if (method === "POST" && path === "/ai/proposals") return { id: "pr1" };
    return undefined;
  });
  return sent;
}

describe("DesignPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows a document as states and counts, and why a model does not read behind a tip", async () => {
    serve();
    renderApp(<DesignPanel target={TARGET} />, { permissions: ["targets:read", "scans:run", "ai:propose"] });

    const docs = await screen.findByRole("region", { name: "Design documents" });
    expect(await within(docs).findByText("kestrel.md")).toBeInTheDocument();
    expect(within(docs).getByText("Read")).toBeInTheDocument();
    expect(within(docs).getByText(/4 of 4 sections · 3 items · 1 dropped/)).toBeInTheDocument();
    expect(within(docs).getByText(/Read by the built-in reader/)).toBeInTheDocument();
    // The reason is one click away, not a paragraph on the page.
    expect(screen.queryByText(/outside the installation/)).not.toBeInTheDocument();
    await userEvent.click(within(docs).getByRole("button", { name: "About who reads" }));
    expect(await screen.findByText(/A model does not read here/)).toBeInTheDocument();
  });

  it("says how the rules stand, and what a rule rests on behind its tip", async () => {
    serve();
    renderApp(<DesignPanel target={TARGET} />, { permissions: ["targets:read"] });
    const rules = await screen.findByRole("region", { name: "Rules of the design" });
    expect(await within(rules).findByText("3 rules · 2 tested · 1 not held · 1 not tested")).toBeInTheDocument();
    expect(within(rules).getByText("Not held")).toBeInTheDocument();
    expect(within(rules).getByText("GET /staff/report")).toBeInTheDocument();
    expect(screen.queryByText(/served to 'primary'/)).not.toBeInTheDocument();
    // Someone who may only read is offered nothing that changes anything.
    expect(screen.queryByRole("button", { name: /Approve/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Upload a document" })).not.toBeInTheDocument();
  });

  it("lets a tester approve what was read, name a role's account, fill in the catalog and ask for a brief", async () => {
    const user = userEvent.setup();
    const sent = serve();
    renderApp(<DesignPanel target={TARGET} />, { permissions: ["targets:read", "scans:run", "ai:propose"] });

    const read = await screen.findByRole("region", { name: "What was read" });
    expect(await within(read).findByText("Only desk staff open the daily report.")).toBeInTheDocument();
    // An account that was only suggested is not yet the role's.
    const account = within(read).getByLabelText("Account of Desk staff");
    expect(account).toHaveValue("");
    expect(within(read).getByText("Suggested: desk")).toBeInTheDocument();

    await user.selectOptions(account, "none");
    await user.click(within(read).getByRole("button", { name: "Approve item 1" }));
    await user.click(within(read).getByRole("button", { name: "Approve 2 pending" }));
    const next = screen.getByRole("region", { name: "From the rules" });
    expect(await within(next).findByText(/1 function to fill in · 1 to add/)).toBeInTheDocument();
    expect(within(next).getByText(/Documented, never seen: 1/)).toBeInTheDocument();
    expect(within(next).getByText(/Roles with no account: 1/)).toBeInTheDocument();
    await user.click(within(next).getByRole("button", { name: "Fill in the catalog" }));
    await user.click(within(next).getByRole("button", { name: "Propose a design brief" }));

    await vi.waitFor(() =>
      expect(sent).toEqual([
        { method: "PATCH", path: "/design/items/i2", body: { account: "none" } },
        { method: "PATCH", path: "/design/items/i1", body: { status: "approved" } },
        { method: "POST", path: "/targets/t1/design/items/decide", body: { status: "approved" } },
        { method: "POST", path: "/targets/t1/design/catalog", body: undefined },
        { method: "POST", path: "/ai/proposals", body: { agent: "design_brief", subject_id: "t1" } },
      ]),
    );
  });
});
