import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import type { Scan } from "@/lib/types";
import type { ScanStage } from "@/lib/types_scans";
import { planImpact, sentByImpact } from "./impact";
import { PlanSummary } from "./PlanSummary";
import { ImpactSent } from "./ScanParts";

const stage = (key: string, sent?: Record<string, number>, impact?: string): ScanStage => ({
  key,
  kind: "check",
  state: "done",
  started_at: null,
  seconds: 1,
  requests: 0,
  detail: "",
  ...(impact ? { impact } : {}),
  ...(sent ? { sent } : {}),
});

describe("impact classes", () => {
  it("lists a plan's classes least first, and none for an older plan", () => {
    expect(planImpact({ impact: ["probes", "reads", "signs_in"] })).toEqual(["reads", "signs_in", "probes"]);
    expect(planImpact({})).toEqual([]);
    // A name this build does not know is left out, not shown as it came.
    expect(planImpact({ impact: ["reads", "something_new"] })).toEqual(["reads"]);
  });

  it("sums what a run sent under each class over its stages", () => {
    const stages = [
      stage("auth.login", { signs_in: 3 }, "signs_in"),
      stage("crawl", { reads: 40 }, "reads"),
      stage("injection_probes", { probes: 120, signs_in: 2 }, "probes"),
      stage("store"),
    ];
    expect(sentByImpact(stages)).toEqual([
      { impact: "reads", sent: 40 },
      { impact: "signs_in", sent: 5 },
      { impact: "probes", sent: 120 },
    ]);
    expect(sentByImpact(undefined)).toEqual([]);
  });

  it("shows a finished run's counts by class, and nothing for an older run", () => {
    const scan = { timeline: [stage("crawl", { reads: 1240 }), stage("active_sql_injection", { destructive: 12 })] };
    const { unmount } = render(<ImpactSent scan={scan as unknown as Scan} />);
    const group = screen.getByRole("group", { name: "Requests sent, by impact class" });
    expect(group).toHaveTextContent("1,240 Reads");
    expect(group).toHaveTextContent("12 Destructive");
    // What the classes mean is behind the tip, not on the page.
    expect(screen.getByRole("button", { name: "What these impact classes mean" })).toBeInTheDocument();
    expect(group).not.toHaveTextContent("Requests made to break");
    unmount();
    const { container } = render(<ImpactSent scan={{ timeline: [stage("crawl")] } as unknown as Scan} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("names the classes a plan carries where a reviewer reads what it sends", () => {
    render(
      <PlanSummary
        plan={{
          test_classes: ["security_headers", "injection_probes"],
          impact: ["reads", "signs_in", "probes"],
          destructive_classes: [],
          notes: [],
        }}
        destructive={false}
      />,
    );
    expect(screen.getByLabelText("Impact classes this plan carries")).toHaveTextContent(
      "Reads · Signs in · Probes with input",
    );
    // Signing in is the one change a read-only plan makes, and is said.
    expect(screen.getByText(/but the sessions of the test accounts it signs in/)).toBeInTheDocument();
  });
});
