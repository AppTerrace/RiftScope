import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, renderApp, stubApi } from "@/test/harness";
import { AttackValuesPanel, type AttackValue, type AttackValues } from "./AttackValuesPanel";

const value = (over: Partial<AttackValue>): AttackValue => ({
  id: null,
  tactic: "sql.pause",
  text: "' AND SLEEP({d}) AND 'a' LIKE 'a",
  pair: "",
  context: "text",
  database: "MySQL",
  system: "",
  source: "built-in",
  enabled: true,
  ...over,
});

const set = (values: AttackValue[], refused: AttackValues["refused"] = []): AttackValues => ({
  values,
  tactics: ["sql.condition", "sql.pause", "command.print", "command.pause", "traversal.file"],
  refused,
  per_place: { "sql.pause": 6, "sql.condition": 4 },
  digest: "d1",
});

function serve(first: AttackValues, answer: (body: Record<string, unknown>) => unknown) {
  let current = first;
  const sent: { method: string; path: string; body: unknown }[] = [];
  stubApi((method, path, body) => {
    if (method === "GET" && path === "/system/attack-values") return current;
    sent.push({ method, path, body });
    if (method === "POST" && path === "/system/attack-values") {
      const out = answer(body as Record<string, unknown>);
      if (!(out instanceof Response)) current = { ...current, values: [...current.values, out as AttackValue] };
      return out;
    }
    if (method === "PATCH") return { ...(current.values.find((v) => v.id) as AttackValue), enabled: false };
    if (method === "DELETE") return new Response(null, { status: 204 });
    return undefined;
  });
  return sent;
}

describe("AttackValuesPanel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("lists the values by tactic with where each comes from, and what a tactic promises behind a tip", async () => {
    serve(set([value({}), value({ tactic: "command.pause", text: ";sleep {d};", database: "", system: "unix" })]), () => ({}));
    renderApp(<AttackValuesPanel canManage />);

    const pauses = await screen.findByRole("region", { name: "SQL pause" });
    const row = within(pauses).getByText("' AND SLEEP({d}) AND 'a' LIKE 'a").closest("li")!;
    expect(within(row).getByText("MySQL")).toBeInTheDocument();
    expect(within(row).getByText("built-in")).toBeInTheDocument();
    // A built-in value has no switch and cannot be removed.
    expect(within(pauses).queryByRole("switch")).not.toBeInTheDocument();
    // The promise is one click away, not a paragraph on the screen.
    expect(screen.queryByText(/Exactly one pause in a database's own syntax/)).not.toBeInTheDocument();
    expect(screen.getByText("2 values")).toBeInTheDocument();
  });

  it("adds a value, and says why the server refused one that breaks the promise", async () => {
    const user = userEvent.setup();
    const sent = serve(set([value({})]), (body) =>
      String(body.text).includes("DROP")
        ? apiError(422, "around the pause only what joins it to the value may stand")
        : value({ id: "v1", text: String(body.text), source: "custom" }),
    );
    renderApp(<AttackValuesPanel canManage />);

    const pauses = await screen.findByRole("region", { name: "SQL pause" });
    const field = within(pauses).getByLabelText("New SQL pause value");
    await user.type(field, "'; DROP TABLE users; WAITFOR DELAY '0:0:{{d}'--");
    await user.click(within(pauses).getByRole("button", { name: "Add" }));
    expect(await within(pauses).findByRole("alert")).toHaveTextContent("only what joins it to the value");

    await user.clear(field);
    await user.type(field, "') AND SLEEP({{d}) AND ('a' LIKE 'a");
    await user.click(within(pauses).getByRole("button", { name: "Add" }));
    await within(pauses).findByText("') AND SLEEP({d}) AND ('a' LIKE 'a");
    expect(sent.at(-1)).toEqual({
      method: "POST",
      path: "/system/attack-values",
      body: { tactic: "sql.pause", text: "') AND SLEEP({d}) AND ('a' LIKE 'a", pair: "", database: "" },
    });
    // One's own can be switched off and removed.
    const own = within(pauses).getByText("') AND SLEEP({d}) AND ('a' LIKE 'a").closest("li")!;
    expect(within(own).getByRole("switch")).toBeChecked();
    await user.click(within(own).getByRole("button", { name: /^Remove/ }));
    await vi.waitFor(() => expect(sent.at(-1)).toMatchObject({ method: "DELETE", path: "/system/attack-values/v1" }));
  });

  it("asks for a condition's pair, and offers nothing to change to someone who only reads", async () => {
    serve(set([value({ id: "v9", source: "custom" })], [{ tactic: "command.pause", text: ";sleep {d};reboot", reasons: ["No other command"] }]), () => ({}));
    const { unmount } = renderApp(<AttackValuesPanel canManage />);
    const conditions = await screen.findByRole("region", { name: "SQL condition" });
    expect(within(conditions).getByLabelText("The same condition made false")).toBeInTheDocument();
    // A value that is stored and not sent is a count, with why behind a tip.
    expect(screen.getByText("1 not sent")).toBeInTheDocument();
    unmount();

    renderApp(<AttackValuesPanel canManage={false} />);
    const pauses = await screen.findByRole("region", { name: "SQL pause" });
    expect(within(pauses).queryByRole("switch")).not.toBeInTheDocument();
    expect(within(pauses).queryByRole("button", { name: "Add" })).not.toBeInTheDocument();
  });
});
