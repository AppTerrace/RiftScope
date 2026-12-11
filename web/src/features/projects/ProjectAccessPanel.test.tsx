/* Who can open a project: open to the team, or restricted to the people
   ticked. The list is sent whole; whoever restricts stays on it, unless an
   administrator. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me, Project, ProjectAccess, ProjectPerson } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ProjectAccessPanel } from "./ProjectAccessPanel";
import { RestrictedBadge } from "./RestrictedBadge";

const LEAD: ProjectPerson = { id: "u-lead", name: "Lia Lead", email: "lia@firm.test", role: "Lead" };
const TESTER: ProjectPerson = { id: "u-tester", name: "Tom Tester", email: "tom@firm.test", role: "Tester" };
const ADMIN: ProjectPerson = { id: "u-admin", name: "", email: "root@firm.test", role: "Admin" };
const PROJECT = { id: "p1", name: "Q4 Assessment" } as Project;

function serve(stored: Partial<ProjectAccess>, me: ProjectPerson = LEAD) {
  const sent: unknown[] = [];
  let access: ProjectAccess = { restricted: false, members: [], candidates: [LEAD, TESTER, ADMIN], ...stored };
  stubApi((method, path, body) => {
    if (path !== "/projects/p1/access") return undefined;
    if (method === "PUT") {
      const b = body as { restricted: boolean; member_ids: string[] };
      sent.push(b);
      access = { ...access, restricted: b.restricted, members: access.candidates.filter((c) => b.member_ids.includes(c.id)) };
    }
    return access;
  });
  renderApp(<ProjectAccessPanel project={PROJECT} />, {
    permissions: ["projects:manage"],
    user: { id: me.id, role: me.role, email: me.email, name: me.name, permissions: [] } as unknown as Me,
  });
  return sent;
}

describe("ProjectAccessPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows an open project with nothing to save, and no list", async () => {
    serve({});
    expect(await screen.findByRole("switch", { name: "Restricted to its members" })).not.toBeChecked();
    expect(screen.queryByRole("list", { name: "Members" })).not.toBeInTheDocument();
    expect(screen.getByText("Everyone on the team who can see this client")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("restricts to the people ticked, and keeps whoever restricts on the list", async () => {
    const sent = serve({});
    await userEvent.click(await screen.findByRole("switch", { name: "Restricted to its members" }));
    const list = within(screen.getByRole("list", { name: "Members" }));
    // The Lead who restricts is ticked and cannot untick themselves.
    const me = list.getByRole("checkbox", { name: /Lia Lead/ });
    expect(me).toBeChecked();
    expect(me).toBeDisabled();
    expect(list.getByText("(you)")).toBeInTheDocument();
    await userEvent.click(list.getByRole("checkbox", { name: /Tom Tester/ }));
    expect(screen.getByText("2 members, and administrators")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ restricted: true, member_ids: ["u-lead", "u-tester"] });
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeDisabled());
  });

  it("lets an administrator restrict without being a member", async () => {
    const sent = serve({}, ADMIN);
    await userEvent.click(await screen.findByRole("switch", { name: "Restricted to its members" }));
    const list = within(screen.getByRole("list", { name: "Members" }));
    // An account with no name is listed by its address.
    expect(list.getByRole("checkbox", { name: /root@firm\.test/ })).not.toBeChecked();
    await userEvent.click(list.getByRole("checkbox", { name: /Tom Tester/ }));
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ restricted: true, member_ids: ["u-tester"] });
  });

  it("opens a restricted project again and keeps its list", async () => {
    const sent = serve({ restricted: true, members: [LEAD, TESTER] });
    const on = await screen.findByRole("switch", { name: "Restricted to its members" });
    expect(on).toBeChecked();
    expect(screen.getByText("2 members, and administrators")).toBeInTheDocument();
    await userEvent.click(on);
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toEqual({ restricted: false, member_ids: ["u-lead", "u-tester"] });
  });

  it("says what the explanation is behind the panel's tip, not in the panel", async () => {
    serve({});
    await screen.findByRole("switch", { name: "Restricted to its members" });
    expect(screen.queryByText(/answer as not found/)).not.toBeInTheDocument();
  });
});

describe("RestrictedBadge", () => {
  it("opens its tip on focus and on a tap, and Escape closes it", async () => {
    renderApp(<RestrictedBadge />);
    const mark = screen.getByText("Restricted");
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
    await userEvent.click(mark);
    const tip = await screen.findByRole("tooltip");
    expect(tip).toHaveTextContent("Only its members and administrators can open this project.");
    expect(mark).toHaveAttribute("aria-describedby", tip.id);
    await userEvent.keyboard("{Escape}");
    await vi.waitFor(() => expect(screen.queryByRole("tooltip")).not.toBeInTheDocument());
    // The tap left the focus on the mark: away, and back by keyboard.
    mark.blur();
    await userEvent.tab();
    expect(mark).toHaveFocus();
    expect(await screen.findByRole("tooltip")).toBeInTheDocument();
  });
});
