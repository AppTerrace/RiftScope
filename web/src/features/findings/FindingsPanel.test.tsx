/* A target's Results panel: "Latest" is what the newest run reported — as
   many findings as that run's own count — and All history is everything, the
   findings the newest run did not report marked for why. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingRow } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { FindingsPanel } from "./FindingsPanel";

const row = (over: Partial<FindingRow>): FindingRow => ({
  id: "f",
  project_id: "p1",
  target_id: "t2",
  title: "Finding",
  severity: "high",
  confidence: "medium",
  cvss_score: 0,
  cvss4_score: 8.8,
  severity_confirmed: false,
  priority: "p2",
  cwe: "CWE-693",
  cve: "",
  owasp_category: "",
  endpoint: "apk://com.example.shop/lib",
  param: "",
  engine: "apk",
  status: "open",
  is_manual: false,
  last_seen_at: "2026-11-12T00:00:00Z",
  target_hostname: "com.example.shop",
  in_latest_scan: true,
  latest_run: "reported",
  ...over,
});

const FINDINGS = [
  row({ id: "a", title: "Native libraries without stack canary (3)" }),
  row({ id: "b", title: "App can be installed on a vulnerable unpatched Android version" }),
  row({ id: "c", title: "The App uses the encryption mode CBC", severity: "medium", status: "confirmed" }),
  // From the review of an earlier build: the newest build was not reviewed.
  row({ id: "d", title: "Certificate validation is overridden", latest_run: "not_checked" }),
  // The newest build looked for it and it was gone.
  row({ id: "e", title: "Android app is debuggable", in_latest_scan: false, latest_run: "no_longer_observed" }),
];

const serve = (rows: FindingRow[]) =>
  stubApi((method, path) => (method === "GET" && path === "/targets/t2/findings" ? rows : undefined));

const titles = () =>
  screen
    .getAllByRole("row", { name: /^Open finding: / })
    .map((r) => r.getAttribute("aria-label")!.replace("Open finding: ", ""))
    .sort();

describe("a target's findings", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("follows the latest build: what it reported, not what an earlier one did", async () => {
    serve(FINDINGS);
    renderApp(<FindingsPanel targetId="t2" app />);

    expect(await screen.findByRole("radio", { name: /^Latest build\s*3$/ })).toBeChecked();
    expect(screen.getByRole("radio", { name: /^All history\s*5$/ })).not.toBeChecked();
    expect(screen.getByText("3 open")).toBeInTheDocument();
    expect(titles()).toEqual([
      "App can be installed on a vulnerable unpatched Android version",
      "Native libraries without stack canary (3)",
      "The App uses the encryption mode CBC",
    ]);
    // What the latest build did not look for is left out, and said to be.
    expect(screen.getByText("1 finding not checked by the latest build is left out here.")).toBeInTheDocument();
    // Why, and that it is not taken as fixed, behind the ⓘ.
    await userEvent.click(screen.getByRole("button", { name: "About findings not checked by the latest run" }));
    expect(
      within(screen.getByRole("dialog", { name: "About findings not checked by the latest run" })).getByText(/not taken as fixed/),
    ).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");

    await userEvent.click(screen.getByRole("button", { name: "Show all history" }));
    expect(screen.getByRole("radio", { name: /^All history\s*5$/ })).toBeChecked();
    expect(screen.getByText("5 open")).toBeInTheDocument();
    expect(screen.queryByText(/left out here/)).not.toBeInTheDocument();
    const notChecked = screen.getByRole("row", { name: "Open finding: Certificate validation is overridden" });
    expect(within(notChecked).getByText("Not checked by latest run")).toBeInTheDocument();
    expect(within(notChecked).queryByText("Not in latest build")).not.toBeInTheDocument();
    const gone = screen.getByRole("row", { name: "Open finding: Android app is debuggable" });
    expect(within(gone).getByText("Not in latest build")).toBeInTheDocument();
    const reported = screen.getByRole("row", { name: "Open finding: Native libraries without stack canary (3)" });
    expect(within(reported).queryByText("Not checked by latest run")).not.toBeInTheDocument();
    expect(within(reported).queryByText("Not in latest build")).not.toBeInTheDocument();
  });

  it("does not call a latest scan clean when it only did not look", async () => {
    serve([
      row({ id: "a", engine: "baseline", title: "Missing security header", latest_run: "not_checked" }),
      row({ id: "b", engine: "baseline", title: "Cookie without Secure", latest_run: "not_checked" }),
    ]);
    renderApp(<FindingsPanel targetId="t2" />);

    expect(await screen.findByRole("radio", { name: /^Latest scan\s*0$/ })).toBeChecked();
    expect(screen.getByText("Latest scan reported nothing")).toBeInTheDocument();
    expect(screen.getByText("2 findings not checked by the latest scan are left out here.")).toBeInTheDocument();
    expect(screen.queryByText("Latest scan is clean")).not.toBeInTheDocument();
  });

  it("calls a latest scan clean when it looked and found nothing", async () => {
    serve([row({ id: "a", engine: "baseline", in_latest_scan: false, latest_run: "no_longer_observed" })]);
    renderApp(<FindingsPanel targetId="t2" />);

    expect(await screen.findByText("Latest scan is clean")).toBeInTheDocument();
    expect(screen.queryByText(/not checked by the latest/i)).not.toBeInTheDocument();
  });
});

describe("a target's findings · after a pentest", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("calls the latest run a pentest when its newest round is the newest scan", async () => {
    const done = { status: "completed", pentest_id: "pt1", created_at: "2026-11-23T10:56:00Z", finished_at: "2026-11-23T11:05:00Z" };
    stubApi((method, path) => {
      if (method !== "GET") return undefined;
      if (path === "/targets/t2/findings")
        return [row({ id: "a", endpoint: "/a" }), row({ id: "b", endpoint: "/b", latest_run: "not_checked" })];
      if (path.split("?")[0] === "/targets/t2/scans") return [{ id: "r3", round: 3, ...done }];
      return undefined;
    });
    renderApp(<FindingsPanel targetId="t2" />, { permissions: ["findings:read"] });
    expect(await screen.findByRole("radio", { name: /Latest pentest/ })).toBeInTheDocument();
    expect(screen.getByText("1 finding not checked by the latest pentest is left out here.")).toBeInTheDocument();
  });
});
