import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { AttackerProfilePicker } from "./AttackerProfile";
import { ATTACKERS } from "./attackers";
import type { ScanForm } from "./useScanForm";

const form = (over: Partial<ScanForm> = {}): ScanForm =>
  ({
    target: { id: "t1" },
    signsIn: false,
    catalog: [],
    profile: "full",
    functionIds: [],
    crawl: true,
    render: true,
    renderAvailable: true,
    destructive: false,
    selectedChecks: new Array(17).fill("x"),
    applyPreset: vi.fn(),
    ...over,
  }) as unknown as ScanForm;

const pick = async (name: string) => {
  await userEvent.click(screen.getByRole("combobox", { name: "Attack as" }));
  await userEvent.click(await screen.findByRole("option", { name: new RegExp(`^${name}`) }));
};

afterEach(() => vi.unstubAllGlobals());

describe("AttackerProfilePicker", () => {
  it("fills the form as a preset does, and never asks for state-changing tests", async () => {
    stubApi(() => undefined);
    const f = form();
    renderApp(<AttackerProfilePicker form={f} />, { permissions: ["scans:run"] });

    await pick("Outsider");
    expect(f.applyPreset).toHaveBeenCalledWith(
      expect.objectContaining({ id: "attacker:outsider", profile: "full", intensity: "active", options: { crawl: true, render: true } }),
    );
    expect(screen.getByText("Runs: 17 checks · crawl · browser. State-changing tests: off.")).toBeInTheDocument();
    const needs = within(screen.getByRole("list", { name: "What it needs" }));
    expect(needs.getByText("No account")).toBeInTheDocument();
    // No profile carries the opt-in: a recipe has no place for it.
    for (const a of ATTACKERS) expect(JSON.stringify(a.recipe)).not.toMatch(/destructive/);
  });

  it("says what the target lacks for a signed-in user", async () => {
    stubApi(() => undefined);
    renderApp(<AttackerProfilePicker form={form()} />, { permissions: ["scans:run"] });

    await pick("Signed-in user");
    const need = screen.getByText("The target's sign-in").closest("li")!;
    expect(within(need).getByText(/missing/)).toBeInTheDocument();
  });

  it("counts the further accounts for two users, where they can be read", async () => {
    const calls = stubApi((_m, path) => (path === "/targets/t1/identities" ? [{ id: "i1", label: "Second", rank: 1 }] : undefined));
    renderApp(<AttackerProfilePicker form={form({ signsIn: true })} />, { permissions: ["scans:run", "targets:manage"] });

    await pick("Two users");
    expect(await screen.findByText("A second account on the target · 1 set")).toBeInTheDocument();
    expect(screen.getAllByText(/· there/)).toHaveLength(2);
    expect(calls).toContain("GET /targets/t1/identities");
  });

  it("does not guess at accounts it may not read", async () => {
    const calls = stubApi(() => undefined);
    renderApp(<AttackerProfilePicker form={form({ signsIn: true })} />, { permissions: ["scans:run"] });

    await pick("Two users");
    const need = screen.getByText("A second account on the target").closest("li")!;
    expect(within(need).queryByText(/there|missing/)).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /targets/t1/identities");
  });

  it("counts the approved functions for an API", async () => {
    stubApi(() => undefined);
    const f = form({ profile: "focus", catalog: [{ id: "f1" }, { id: "f2" }] as never, functionIds: ["f1", "f2"] });
    renderApp(<AttackerProfilePicker form={f} />, { permissions: ["scans:run"] });

    await pick("API with its description");
    expect(f.applyPreset).toHaveBeenCalledWith(expect.objectContaining({ profile: "focus" }));
    expect(screen.getByText("Approved functions in the catalog · 2")).toBeInTheDocument();
    expect(screen.getByText("Runs: 17 checks · 2 functions. State-changing tests: off.")).toBeInTheDocument();
  });

  it("keeps how it works behind the tip", async () => {
    stubApi(() => undefined);
    renderApp(<AttackerProfilePicker form={form()} />, { permissions: ["scans:run"] });
    expect(screen.queryByText(/everything stays editable/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About attacking as" }));
    expect(await screen.findByText(/everything stays editable/)).toBeInTheDocument();
  });
});
