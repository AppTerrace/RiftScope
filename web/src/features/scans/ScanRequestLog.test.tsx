import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { ScanRequest } from "@/lib/types";
import { RequestLog } from "./ScanRequestLog";

let seq = 0;
const request = (check: string, path: string, over: Partial<ScanRequest> = {}): ScanRequest => ({
  seq: ++seq,
  check,
  method: "GET",
  url: `https://shop.example${path}`,
  allowed: true,
  status: 200,
  reasons: [],
  elapsed_ms: 12,
  created_at: "2026-10-27T12:00:02Z",
  ...over,
});

const log = (): ScanRequest[] => {
  seq = 0;
  return [
    request("security_headers", "/"),
    request("input_reflection", "/?q=a"),
    request("input_reflection", "/?name=a"),
    request("input_reflection", "/admin?q=a", { allowed: false, status: null, reasons: ["Excluded path"] }),
    request("open_redirect", "/?next=b"),
    request("open_redirect", "/?url=b", { status: null, reasons: ["timed out"] }),
  ];
};

const stage = (name: string) => screen.getByRole("button", { name: new RegExp(`^${name}`) });
const noop = () => {};

describe("the request log, stage by stage", () => {
  it("shows a finished run as one line per stage, which opens onto its requests", async () => {
    render(<RequestLog requests={log()} live={false} filter={null} onClearFilter={noop} />);

    expect(screen.getByText(/Requests · 6/)).toBeInTheDocument();
    // In the order the run went through them, each with what it sent.
    expect(screen.getAllByRole("button", { expanded: false }).map((b) => b.textContent)).toEqual([
      "Security headers1 request",
      "Input reflection· 1 blocked3 requests",
      "Open redirect· 1 unanswered2 requests",
    ]);
    expect(screen.queryByText("/?q=a")).not.toBeInTheDocument();

    await userEvent.click(stage("Input reflection"));
    expect(stage("Input reflection")).toHaveAttribute("aria-expanded", "true");
    const rows = within(screen.getByRole("region", { name: "Requests of Input reflection" }));
    expect(rows.getByText("/?q=a")).toBeInTheDocument();
    expect(rows.getByText("Excluded path")).toBeInTheDocument();
    // The others stay as they were.
    expect(screen.queryByText("/?next=b")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Open every stage" }));
    expect(screen.getByText("/?next=b")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Fold every stage" }));
    expect(screen.queryByText("/?q=a")).not.toBeInTheDocument();
  });

  it("keeps the stage at work open while the scan runs, and folds it when the run moves on", () => {
    const all = log();
    const view = render(<RequestLog requests={all.slice(0, 3)} live filter={null} onClearFilter={noop} />);
    expect(stage("Input reflection")).toHaveAttribute("aria-expanded", "true");
    expect(stage("Security headers")).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByText("/?name=a")).toBeInTheDocument();

    view.rerender(<RequestLog requests={all} live filter={null} onClearFilter={noop} />);
    expect(stage("Open redirect")).toHaveAttribute("aria-expanded", "true");
    expect(stage("Input reflection")).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByText("/?next=b")).toBeInTheDocument();
    expect(screen.queryByText("/?name=a")).not.toBeInTheDocument();
  });

  it("opens the one stage the log is filtered to", () => {
    render(<RequestLog requests={log()} live={false} filter="open_redirect" onClearFilter={noop} />);
    expect(screen.getByText(/Requests · 2/)).toBeInTheDocument();
    expect(screen.getByRole("button", { expanded: true })).toHaveTextContent(/^Open redirect.*2 requests$/);
    expect(screen.getByText("/?url=b")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Security headers/ })).not.toBeInTheDocument();
  });
});
