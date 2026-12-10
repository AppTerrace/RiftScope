/* The sample project on Home: offered on a new install that has a practice
   target, to whoever may make it; and, once it exists, the way to it and the
   one click that removes it. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Sample } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { SamplePanel } from "./SamplePanel";

afterEach(() => vi.restoreAllMocks());

const NONE: Sample = { available: false, problem: null, project_id: null, target_id: null };
const OFFERED: Sample = { ...NONE, available: true };
const MADE: Sample = { ...OFFERED, project_id: "p-sample", target_id: "t-practice" };

const LEAD = ["projects:read", "projects:manage", "targets:read", "targets:manage", "scans:run"];

function Where() {
  const at = useLocation();
  return <output aria-label="Address">{at.pathname + at.search}</output>;
}

function render(sample: Sample, { permissions = LEAD, hasProjects = false as boolean | undefined } = {}) {
  let now = sample;
  const calls = stubApi((method, path) => {
    if (path !== "/sample") return [];
    if (method === "POST") now = MADE;
    if (method === "DELETE") now = { ...now, project_id: null, target_id: null };
    return now;
  });
  renderApp(
    <>
      <Routes>
        <Route path="/" element={<SamplePanel hasProjects={hasProjects} />} />
        <Route path="*" element={null} />
      </Routes>
      <Where />
    </>,
    { permissions, url: "/" },
  );
  return calls;
}

const settled = () => vi.waitFor(() => expect(fetch).toHaveBeenCalled());

describe("the sample project on Home", () => {
  it("is not there on an install without a practice target", async () => {
    render(NONE);
    await settled();
    expect(screen.queryByText(/practice target/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("is offered on a new install, made in one click, and goes straight to the scan", async () => {
    const calls = render(OFFERED);
    await userEvent.click(await screen.findByRole("button", { name: "Create the sample project" }));
    await vi.waitFor(() => expect(calls).toContain("POST /sample"));
    // New scan opens with the practice target chosen.
    await vi.waitFor(() => expect(screen.getByLabelText("Address")).toHaveTextContent("/scans?new=1&target=t-practice"));
  });

  it("is not offered once there is a project, nor while that is not known", async () => {
    render(OFFERED, { hasProjects: true });
    await settled();
    expect(screen.queryByRole("button", { name: "Create the sample project" })).not.toBeInTheDocument();
  });

  it("is not offered to someone who may not make a project and a target", async () => {
    render(OFFERED, { permissions: ["projects:read", "targets:read", "scans:run"] });
    await settled();
    expect(screen.queryByRole("button", { name: "Create the sample project" })).not.toBeInTheDocument();
  });

  it("says why it could not be made", async () => {
    stubApi((method, path) =>
      path === "/sample" ? (method === "POST" ? apiError(409, "This install has no practice target") : OFFERED) : [],
    );
    renderApp(<SamplePanel hasProjects={false} />, { permissions: LEAD });
    await userEvent.click(await screen.findByRole("button", { name: "Create the sample project" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("This install has no practice target");
  });

  it("once made, is marked, leads to the scan, and is removed in one click", async () => {
    const calls = render(MADE, { hasProjects: true });
    await screen.findByRole("heading", { name: "Sample project" });
    const panel = screen;
    expect(panel.getByText("Sample")).toBeInTheDocument();
    expect(panel.getByRole("link", { name: "Scan the practice target" })).toHaveAttribute(
      "href",
      "/scans?new=1&target=t-practice",
    );
    expect(panel.getByRole("link", { name: "Open" })).toHaveAttribute("href", "/projects/p-sample");
    await userEvent.click(panel.getByRole("button", { name: "Remove the sample" }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /sample"));
    // No second question, and it is gone.
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByRole("heading", { name: "Sample project" })).not.toBeInTheDocument());
  });

  it("is shown, without Remove, to someone who can only read it", async () => {
    render(MADE, { permissions: ["projects:read", "targets:read"], hasProjects: true });
    expect(await screen.findByRole("heading", { name: "Sample project" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove the sample" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Scan the practice target" })).not.toBeInTheDocument();
  });

  it("tells an Admin that the configured practice target is not used", async () => {
    render({ ...NONE, problem: "RS_PRACTICE_TARGET_URL is not an address inside this install" });
    expect(await screen.findByRole("note")).toHaveTextContent(
      "The practice target is not used: RS_PRACTICE_TARGET_URL is not an address inside this install.",
    );
  });
});
