import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";

import type { ScanAppeared, ScanSummary } from "@/lib/types_scans";
import { ScanChangeSummary } from "./ScanChangeSummary";

const SUMMARY: ScanSummary = {
  previous_scan_id: "s0",
  previous_finished_at: "2026-12-01T09:00:00Z",
  counts: { new: 0, reopened: 0, no_longer_observed: 0, unchanged: 4, not_checked: 0 },
  new: [],
  reopened: [],
  no_longer_observed: [],
};

const APPEARED: ScanAppeared = {
  compared_scans: 3,
  counts: { hosts: 1, ports: 52, functions: 0 },
  hosts: ["10.20.30.5"],
  ports: ["10.20.30.5:8080/tcp", "10.20.30.5:8443/tcp"],
  functions: [],
  not_compared: ["functions"],
};

function show(summary: ScanSummary) {
  render(
    <MemoryRouter>
      <ScanChangeSummary summary={summary} />
    </MemoryRouter>,
  );
}

describe("ScanChangeSummary: what is new on the target", () => {
  it("counts each kind, and names one when its count is opened", async () => {
    show({ ...SUMMARY, appeared: APPEARED });
    expect(screen.getByText("New on the target")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "1 host" })).toBeEnabled();
    // A kind no earlier run looked for is said so, not shown as none.
    expect(screen.getByText("API functions: not compared")).toBeInTheDocument();
    expect(screen.queryByText("10.20.30.5:8080/tcp")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "52 open ports" }));
    const list = screen.getByRole("list", { name: "New open ports" });
    expect(within(list).getByText("10.20.30.5:8080/tcp")).toBeInTheDocument();
    expect(within(list).getByText(/and 50 more/)).toBeInTheDocument();

    // How it is worked out is behind the tip, not on the screen.
    expect(screen.queryByText(/retests left out/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About New on the target" }));
    expect(screen.getByText(/last 3 completed scans had not, retests left out/)).toBeInTheDocument();
  });

  it("says nothing when nothing appeared, or the run kept no comparison", () => {
    show({ ...SUMMARY, appeared: { ...APPEARED, counts: { hosts: 0, ports: 0, functions: 0 }, hosts: [], ports: [] } });
    expect(screen.queryByText("New on the target")).not.toBeInTheDocument();
    expect(screen.getByText(/4 seen again unchanged/)).toBeInTheDocument();
  });
});
