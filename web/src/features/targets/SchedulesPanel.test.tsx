import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import { dateTime } from "@/lib/format";
import type { Me, Scan } from "@/lib/types";
import type { ScanSchedule, Watch } from "@/lib/types_scans";
import { entitlements } from "@/test/entitlements";
import { renderApp, stubApi } from "@/test/harness";
import { SchedulesPanel } from "./SchedulesPanel";
import { approvalState, cadenceBody, cadenceProblem, lastResultText, nextRunText, type CadenceDraft } from "./schedules";


const SCHEDULE: ScanSchedule = {
  id: "sch1",
  project_id: "p1",
  target_id: "t1",
  name: "Nightly",
  profile: "full",
  intensity: "passive",
  checks: null,
  rate_per_second: null,
  use_nuclei: false,
  options: {},
  cadence: "daily",
  interval_hours: null,
  time_of_day: "02:30",
  weekdays: null,
  cadence_label: "daily at 02:30 UTC",
  enabled: true,
  next_run_at: "2026-11-11T02:30:00Z",
  last_run_at: null,
  last_result: "",
  last_detail: "",
  last_scan: null,
  created_by: "u1",
  changed_by: "u1",
  changed_by_name: "Requester",
  approved_by: null,
  approved_by_name: null,
  approved_at: null,
  second_approver_required: true,
  approval_problem: "The schedule has no standing approval",
  created_at: "2026-11-10T10:00:00Z",
  updated_at: "2026-11-10T10:00:00Z",
};
const APPROVED: ScanSchedule = {
  ...SCHEDULE,
  approved_by: "u2",
  approved_by_name: "Reviewer",
  approved_at: "2026-11-10T11:00:00Z",
  approval_problem: "",
};

const NOT_WATCHED: Watch = {
  target_id: "t1",
  state: "off",
  recipe: null,
  recipe_label: "Passive weekly · Active monthly",
  unavailable: "",
  schedules: [],
  notifies: true,
};
const WEEKLY: ScanSchedule = {
  ...SCHEDULE,
  id: "w1",
  name: "Watch: passive, weekly",
  cadence: "weekly",
  time_of_day: "02:00",
  weekdays: [0],
  cadence_label: "weekly on Mon at 02:00 UTC",
  second_approver_required: false,
  watch: "default",
};
const MONTHLY: ScanSchedule = {
  ...WEEKLY,
  id: "w2",
  name: "Watch: active, monthly",
  intensity: "active",
  cadence: "interval",
  interval_hours: 720,
  time_of_day: null,
  weekdays: null,
  cadence_label: "every 30 days",
};
const WATCHED: Watch = { ...NOT_WATCHED, state: "awaiting_approval", recipe: "default", schedules: [WEEKLY, MONTHLY] };

function renderPanel(schedules: ScanSchedule[], userId: string, can: (p: string) => boolean = () => true) {
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      calls.push(`${method} ${url}`);
      const body = method === "GET" && url.endsWith("/schedules") ? schedules : url.endsWith("/watch") ? NOT_WATCHED : url.includes("scan-settings") ? { settings: { disabled_checks: [] }, checks: [] } : APPROVED;
      return new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
    }),
  );
  const auth: AuthValue = { user: { id: userId } as Me, isLoading: false, can, refetch: vi.fn(), logout: vi.fn() };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <SchedulesPanel targetId="t1" />
      </AuthContext>
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("schedule helpers", () => {
  it("lets anyone but the requester approve when a second person is required", () => {
    const mine = approvalState(SCHEDULE, "u1");
    expect(mine).toMatchObject({ approved: false, canApprove: false });
    expect(mine.reason).toMatch(/second person/);
    expect(approvalState(SCHEDULE, "u2")).toMatchObject({ approved: false, canApprove: true, reason: "" });
    // Policy off: the requester may approve their own schedule.
    expect(approvalState({ ...SCHEDULE, second_approver_required: false }, "u1").canApprove).toBe(true);
    expect(approvalState(APPROVED, "u1")).toMatchObject({ approved: true, canApprove: false });
    // An approval that no longer holds counts as none.
    expect(approvalState({ ...APPROVED, approval_problem: "policy changed" }, "u3").approved).toBe(false);
  });

  it("builds and validates the cadence", () => {
    const draft = (over: Partial<CadenceDraft> & Pick<CadenceDraft, "cadence">): CadenceDraft => ({
      intervalHours: "6",
      time: "02:00",
      weekdays: [0],
      zone: "Asia/Jakarta",
      ...over,
    });
    // An interval has no time of day for a zone to place.
    expect(cadenceBody(draft({ cadence: "interval" as const }))).toEqual({
      cadence: "interval",
      interval_hours: 6,
      time_of_day: null,
      weekdays: null,
      timezone: "UTC",
    });
    expect(cadenceBody(draft({ cadence: "weekly" as const, weekdays: [3, 0] }))).toEqual({
      cadence: "weekly",
      interval_hours: null,
      time_of_day: "02:00",
      weekdays: [0, 3],
      timezone: "Asia/Jakarta",
    });
    expect(cadenceBody(draft({ cadence: "daily" as const, time: "23:15", weekdays: [3] })).weekdays).toBeNull();
    expect(cadenceProblem(draft({ cadence: "interval" as const, intervalHours: "0", time: "", weekdays: [] }))).not.toBe("");
    expect(cadenceProblem(draft({ cadence: "interval" as const, intervalHours: "1.5", time: "", weekdays: [] }))).not.toBe("");
    expect(cadenceProblem(draft({ cadence: "weekly" as const, weekdays: [] }))).toMatch(/one day/);
    expect(cadenceProblem(draft({ cadence: "daily" as const, time: "25:00", weekdays: [] }))).not.toBe("");
    expect(cadenceProblem(draft({ cadence: "daily" as const, weekdays: [] }))).toBe("");
  });

  it("says when it runs next, or why it will not", () => {
    expect(nextRunText(SCHEDULE)).toBe("Will not run until it is approved");
    expect(nextRunText(APPROVED)).toBe(`Next run ${dateTime(APPROVED.next_run_at)}`);
    expect(nextRunText({ ...APPROVED, enabled: false })).toBe("Paused");
    expect(nextRunText({ ...APPROVED, enabled: false, last_result: "disabled" })).toBe("Disabled");
  });

  it("puts the last result into words", () => {
    expect(lastResultText(SCHEDULE)).toBe("Has not run yet");
    const skipped = { ...APPROVED, last_result: "skipped" as const, last_run_at: "2026-11-10T11:00:00Z", last_detail: "Scanning is halted by the kill switch" };
    expect(lastResultText(skipped)).toBe(`Skipped ${dateTime("2026-11-10T11:00:00Z")} · Scanning is halted by the kill switch`);
    const scan = {
      status: "completed",
      finished_at: "2026-11-10T10:00:00Z",
      created_at: "2026-11-10T09:59:00Z",
      findings_total: 7,
      error: "",
      summary: { counts: { new: 2, reopened: 1, no_longer_observed: 0, unchanged: 4, not_checked: 0 } },
    } as unknown as Scan;
    expect(lastResultText({ ...APPROVED, last_result: "started", last_scan: scan })).toBe(
      `Last run ${dateTime("2026-11-10T10:00:00Z")} · completed, 7 findings — 2 new, 1 reopened, 0 no longer observed`,
    );
    const queued = { ...scan, status: "queued", queue_position: 3, finished_at: null } as unknown as Scan;
    expect(lastResultText({ ...APPROVED, last_result: "started", last_scan: queued })).toMatch(
      /Queued · #3 in line$/,
    );
    const disabled = { ...APPROVED, enabled: false, last_result: "disabled" as const, last_detail: "The project's authorization window has closed" };
    expect(lastResultText(disabled)).toMatch(/^Disabled itself: The project's authorization window/);
  });
});

describe("SchedulesPanel", () => {
  it("explains to the requester why they cannot approve their own schedule", async () => {
    renderPanel([SCHEDULE], "u1");
    const row = (await screen.findByText("Nightly")).closest("li")!;
    const approve = within(row).getByRole("button", { name: /Needs a second approver/ });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute("title", expect.stringContaining("second person"));
    // The explanation is on the page, not only in a tooltip.
    expect(within(row).getByText(/You last changed this schedule/)).toBeInTheDocument();
    expect(within(row).getByText("awaiting approval")).toBeInTheDocument();
    expect(within(row).getByText("Will not run until it is approved")).toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: /Run now/ })).not.toBeInTheDocument();
  });

  it("lets a second person approve", async () => {
    const calls = renderPanel([SCHEDULE], "u2");
    const row = (await screen.findByText("Nightly")).closest("li")!;
    await userEvent.click(within(row).getByRole("button", { name: "Approve" }));
    await vi.waitFor(() => expect(calls).toContain("POST /api/schedules/sch1/approve"));
  });

  it("shows an approved schedule's next run and can run it now", async () => {
    const calls = renderPanel([APPROVED], "u1");
    const row = (await screen.findByText("Nightly")).closest("li")!;
    expect(within(row).getByText("approved")).toBeInTheDocument();
    expect(within(row).getByText(/^Next run /)).toBeInTheDocument();
    expect(within(row).getByText(/Standing approval by Reviewer/)).toBeInTheDocument();
    expect(within(row).getByText("Has not run yet")).toBeInTheDocument();
    await userEvent.click(within(row).getByRole("button", { name: /Run now/ }));
    await vi.waitFor(() => expect(calls).toContain("POST /api/schedules/sch1/run"));
  });

  it("is read-only for someone who cannot run scans", async () => {
    renderPanel([APPROVED], "u9", (p) => p !== "scans:run");
    const row = (await screen.findByText("Nightly")).closest("li")!;
    // Nothing to act on: the one button left is the tip that explains the approval.
    expect(within(row).getAllByRole("button").map((b) => b.getAttribute("aria-label"))).toEqual([
      "About standing approval",
    ]);
    expect(screen.queryByRole("button", { name: /New schedule/ })).not.toBeInTheDocument();
  });

  it("opens the form with a time in the reader's zone and no Focus profile", async () => {
    renderPanel([], "u1");
    await userEvent.click(await screen.findByRole("button", { name: /New schedule/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText("Time")).toHaveValue("02:00");
    // The zone offered is the browser's own, and UTC can be chosen.
    const zone = within(dialog).getByLabelText("Time zone");
    expect(zone).toHaveValue(Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC");
    expect(within(zone).getByRole("option", { name: "UTC" })).toBeInTheDocument();
    const profiles = within(within(dialog).getByRole("radiogroup", { name: "Scan profile" })).getAllByRole("radio");
    expect(profiles.map((p) => p.textContent)).toEqual(["Quick", "Full"]);
    // Without a name there is nothing to create.
    expect(within(dialog).getByRole("button", { name: "Create schedule" })).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText("Name"), "Weekly light");
    expect(within(dialog).getByRole("button", { name: "Create schedule" })).toBeEnabled();
  });

  it("offers a port scan with its ports, and saves both as options", async () => {
    renderPanel([], "u1");
    await userEvent.click(await screen.findByRole("button", { name: /New schedule/ }));
    const dialog = within(await screen.findByRole("dialog"));
    await userEvent.type(dialog.getByLabelText("Name"), "Weekly perimeter");
    // No ports to choose until a port scan is asked for.
    expect(dialog.queryByRole("combobox", { name: "Ports" })).not.toBeInTheDocument();
    await userEvent.click(dialog.getByRole("switch", { name: "Include network services (port scan)" }));
    expect(dialog.getByRole("combobox", { name: "Ports" })).toHaveTextContent("Common ports");

    // "Custom" with nothing listed cannot be saved.
    await userEvent.click(dialog.getByRole("combobox", { name: "Ports" }));
    await userEvent.click(await screen.findByRole("option", { name: "Custom" }));
    expect(dialog.getByRole("button", { name: "Create schedule" })).toBeDisabled();
    await userEvent.type(dialog.getByRole("textbox", { name: "Custom port list" }), "22,80,8000-8100");
    await userEvent.click(dialog.getByRole("button", { name: "Create schedule" }));

    const posted = await vi.waitFor(() => {
      const call = vi.mocked(fetch).mock.calls.find(([, init]) => init?.method === "POST");
      expect(call).toBeDefined();
      return JSON.parse(String(call![1]!.body));
    });
    expect(posted).toMatchObject({
      name: "Weekly perimeter",
      options: { port_scan: true, ports: "22,80,8000-8100" },
    });
  });
});

describe("SchedulesPanel · Watch", () => {
  /** The panel over an API that keeps the watch it is told to make. */
  function renderWatch(start: Watch, permissions = ["scans:run"]) {
    let watch = start;
    const bodies: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (path === "/system/entitlements") return entitlements("enterprise");
      if (path === "/targets/t1/schedules") return watch.schedules;
      if (path === "/targets/t1/watch") {
        if (method === "POST") {
          bodies.push(body);
          watch = WATCHED;
        }
        if (method === "DELETE") watch = NOT_WATCHED;
        return watch;
      }
      return undefined;
    });
    renderApp(<SchedulesPanel targetId="t1" />, { permissions, user: { id: "u2" } as Me });
    return { calls, bodies };
  }

  it("switches on with the recipe's schedules, which wait for approval", async () => {
    const { calls, bodies } = renderWatch(NOT_WATCHED);
    const toggle = await screen.findByRole("switch", { name: "Watch" });
    expect(toggle).not.toBeChecked();
    // What it would make is said beside it; how it works is behind the tip.
    expect(screen.getByText("Passive weekly · Active monthly")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "About Watch" })).toBeInTheDocument();
    await userEvent.click(toggle);
    await vi.waitFor(() => expect(calls).toContain("POST /targets/t1/watch"));
    // The weekly run is at 02:00 where the reader is.
    expect(bodies).toEqual([{ timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" }]);
    const weekly = (await screen.findByText("Watch: passive, weekly")).closest("li")!;
    expect(within(weekly).getByText("watch")).toBeInTheDocument();
    expect(within(weekly).getByRole("button", { name: "Approve" })).toBeEnabled();
    expect(screen.getByText("every 30 days", { exact: false })).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Watch" })).toBeChecked();
  });

  it("asks before it deletes the schedules it made", async () => {
    const { calls } = renderWatch(WATCHED);
    const toggle = await screen.findByRole("switch", { name: "Watch" });
    expect(toggle).toBeChecked();
    await userEvent.click(toggle);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/The 2 schedules Watch made are deleted/)).toBeInTheDocument();
    expect(calls).not.toContain("DELETE /targets/t1/watch");
    await userEvent.click(within(dialog).getByRole("button", { name: "Stop watching" }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /targets/t1/watch"));
    await vi.waitFor(() => expect(screen.getByRole("switch", { name: "Watch" })).not.toBeChecked());
    expect(screen.queryByText("Watch: passive, weekly")).not.toBeInTheDocument();
  });

  it("says where the watch stands, and when nobody is told of what it finds", async () => {
    renderWatch({ ...WATCHED, state: "active", notifies: false }, ["scans:run", "system:manage"]);
    expect(await screen.findByText("watching")).toBeInTheDocument();
    expect(screen.getByText(/No channel is told of new findings/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Notifications" })).toHaveAttribute("href", "/admin/notifications");
  });

  it("cannot be switched by someone who cannot run scans, nor shown where it cannot be", async () => {
    renderWatch(WATCHED, []);
    expect(await screen.findByRole("switch", { name: "Watch" })).toBeDisabled();
    vi.unstubAllGlobals();
    cleanup();
    renderWatch({ ...NOT_WATCHED, recipe_label: "", unavailable: "A mobile app is analysed from its file." });
    expect(await screen.findByText("No schedules")).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Watch" })).not.toBeInTheDocument();
  });
});

describe("SchedulesPanel · without the edition", () => {
  /** Signed in as someone who may run scans, on an install that runs Community. */
  function renderLocked(schedules: ScanSchedule[], watch: Watch = NOT_WATCHED) {
    stubApi((method, path) => {
      if (path === "/system/entitlements") return entitlements("community");
      if (method === "GET" && path === "/targets/t1/schedules") return schedules;
      if (method === "GET" && path === "/targets/t1/watch") return watch;
      return undefined;
    });
    renderApp(<SchedulesPanel targetId="t1" />, { permissions: ["scans:run"], user: { id: "u2" } as Me });
  }

  it("says in one line what it needs, in place of the form", async () => {
    renderLocked([]);
    expect(await screen.findByText("Watch and scheduled scans need Standard.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
    expect(screen.queryByRole("button", { name: /New schedule/ })).not.toBeInTheDocument();
    expect(screen.queryByText("No schedules")).not.toBeInTheDocument();
  });

  it("keeps the schedules already made, and says their runs are skipped", async () => {
    renderLocked([APPROVED]);
    expect(await screen.findByText("Nightly")).toBeInTheDocument();
    expect(screen.getByText("Watch and scheduled scans need Standard.")).toBeInTheDocument();
    expect(screen.getByText("Schedules are kept; their runs are skipped.")).toBeInTheDocument();
    // Pausing never needs the edition.
    expect(screen.getByRole("button", { name: "Pause" })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Run now/ })).toBeDisabled();
  });

  it("offers no Watch to switch on, and lets one made earlier be switched off", async () => {
    renderLocked([]);
    expect(await screen.findByText("Watch and scheduled scans need Standard.")).toBeInTheDocument();
    expect(screen.queryByRole("switch", { name: "Watch" })).not.toBeInTheDocument();
    vi.unstubAllGlobals();
    cleanup();
    renderLocked([WEEKLY, MONTHLY], WATCHED);
    expect(await screen.findByRole("switch", { name: "Watch" })).toBeEnabled();
  });
});
