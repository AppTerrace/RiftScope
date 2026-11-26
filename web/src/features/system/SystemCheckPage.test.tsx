import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { renderApp, stubApi } from "@/test/harness";
import { SystemCheckPage } from "./SystemCheckPage";

const check = (key: string, label: string, state: string, says: string, fix = "", where = "") => ({
  key,
  label,
  state,
  says,
  fix,
  where,
});

const FOUND = {
  generated_at: "2026-11-26T09:30:00Z",
  ok: false,
  counts: { ok: 1, warning: 1, problem: 1, off: 1 },
  checks: [
    check("database", "Database", "ok", "Reachable, and at this version's revision (0056).", "Never shown"),
    check(
      "browser:worker",
      "Scan browser",
      "warning",
      "Chromium 156 starts, without its sandbox: this host does not allow it.",
      "Run the container with the Docker profile deploy/seccomp-chromium.json.",
      "worker worker",
    ),
    check("callback", "Callback listener", "problem", "An address is configured and no listener has reported lately.", "Start the callback service."),
    check("mail", "Email", "off", "Not configured: notifications are not sent by email.", "Set RS_SMTP_HOST."),
  ],
};

afterEach(() => vi.unstubAllGlobals());

describe("Admin · System check", () => {
  it("says how many checks there are and how each stands, with what to do where it is not well", async () => {
    stubApi((_method, path) => (path === "/system/checks" ? FOUND : undefined));
    renderApp(<SystemCheckPage />, { permissions: ["system:manage"] });

    const summary = await screen.findByText(/^4 checks/);
    expect(summary).toHaveTextContent("4 checks · 1 OK · 1 warning · 1 problem · 1 not set up");

    const rows = screen.getAllByRole("listitem");
    expect(rows).toHaveLength(4);
    // A check that is well says so and asks nothing.
    expect(within(rows[0]!).getByText("OK")).toBeInTheDocument();
    expect(within(rows[0]!).queryByText("Never shown")).not.toBeInTheDocument();
    // The browser: which process, how it stands, and the fix.
    expect(within(rows[1]!).getByText("worker worker")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("Warning")).toHaveClass("text-sev-medium");
    expect(within(rows[1]!).getByText(/deploy\/seccomp-chromium\.json/)).toBeInTheDocument();
    expect(within(rows[2]!).getByText("Problem")).toHaveClass("text-danger");
    expect(within(rows[3]!).getByText("Not set up")).toBeInTheDocument();
  });

  it("looks again only when asked", async () => {
    const calls = stubApi((_method, path) => (path === "/system/checks" ? FOUND : undefined));
    renderApp(<SystemCheckPage />, { permissions: ["system:manage"] });
    await screen.findByText(/^4 checks/);
    const asked = () => calls.filter((c) => c === "GET /system/checks").length;
    expect(asked()).toBe(1);
    await userEvent.click(screen.getByRole("button", { name: "Check again" }));
    expect(asked()).toBe(2);
  });
});
