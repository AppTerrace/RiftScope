/* The stages that follow the built-in checks, and the way from the endpoints
   an app names to the scans of its backend. */
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ApkAnalysisDetail } from "@/lib/types_apk";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { ApkEndpoints, ApkStages } from "./ApkDeepAnalysis";
import { ApkEnginesPanel } from "./ApkEnginesPanel";

function analysis(over: Partial<ApkAnalysisDetail> = {}): ApkAnalysisDetail {
  return {
    id: "a1",
    project_id: "p1",
    target_id: "t-app",
    job_status: "running",
    stages: {
      // As the database returns them: in no particular order.
      ai_review: { status: "queued", detail: "" },
      mobsf: { status: "done", detail: "15 findings, 15 new", seconds: 42.4, info: { security_score: 39 } },
      decompile: { status: "running", detail: "" },
    },
    endpoints: {
      hosts: [
        {
          host: "api.example.test",
          schemes: ["https"],
          target_id: "t-api",
          paths: [
            { path: "/v1/login", methods: ["POST"], params: ["next"], sources: ["a/Api.java"] },
            { path: "/v1/users/{id}", methods: [], params: [], sources: ["classes.dex"] },
          ],
        },
        { host: "tracker.vendor.io", schemes: ["https"], target_id: null, paths: [{ path: "/collect", methods: [], params: [], sources: [] }] },
        { host: "cdn.vendor.io", schemes: ["https"], target_id: null, paths: [{ path: "/", methods: [], params: [], sources: [] }] },
      ],
      relative: [{ path: "/v1/orders", methods: ["GET", "POST"], params: [], sources: ["a/Api.java"] }],
      host_count: 3,
      path_count: 5,
      dropped: 0,
    },
    ...over,
  } as ApkAnalysisDetail;
}

const TARGETS = [
  { id: "t-api", project_id: "p1", type: "api", hostname: "api.example.test" },
  { id: "t-web", project_id: "p1", type: "web_app", hostname: "www.example.test" },
  { id: "t-app", project_id: "p1", type: "mobile_app", hostname: "com.example.shop" },
];

describe("the deep analysis of a build", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows each stage in the order it runs, with where it is", () => {
    renderApp(<ApkStages analysis={analysis()} />);
    const section = screen.getByRole("region", { name: "Deep analysis" });
    const rows = within(section).getAllByRole("listitem");
    expect(rows.map((r) => r.querySelector("div.text-sm")?.textContent)).toEqual(["MobSF", "Decompile", "AI code review"]);
    expect(within(section).getByText(/Running in the background/)).toBeInTheDocument();
    expect(within(rows[0]!).getByText("done")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("15 findings, 15 new")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("39/100")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("42 s")).toBeInTheDocument();
    expect(within(rows[1]!).getByText("running")).toBeInTheDocument();
    expect(within(rows[2]!).getByText("waiting")).toBeInTheDocument();
  });

  it("says why a stage did not run, and points to a proposal that waits for a person", () => {
    const a = analysis({
      job_status: "done",
      stages: {
        mobsf: { status: "unavailable", detail: "MobSF is not configured (RS_MOBSF_URL)" },
        decompile: { status: "failed", detail: "jadx wrote no source (exit code 1): boom" },
        ai_review: { status: "done", detail: "3 findings proposed — waiting for a person to approve under Admin › AI agents", info: { proposal_id: "pr1" } },
      },
    });
    renderApp(<ApkStages analysis={a} />);
    expect(screen.getByText("Finished")).toBeInTheDocument();
    expect(screen.getByText("MobSF is not configured (RS_MOBSF_URL)")).toBeInTheDocument();
    expect(screen.getByText("not set up")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Review the proposal/ })).toHaveAttribute("href", "/admin/ai");
  });

  it("is left out for a build analysed before there were stages", () => {
    const { container } = renderApp(<ApkStages analysis={analysis({ stages: undefined })} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("lets a person request the review that was not run by itself", async () => {
    // A hosted model is not sent an app's code unasked; the stage says to ask.
    const held = analysis({
      job_status: "done",
      stages: {
        mobsf: { status: "unavailable", detail: "MobSF is not configured" },
        decompile: { status: "done", detail: "12 files decompiled" },
        ai_review: { status: "skipped", detail: "Decompiled code is not sent to a hosted model automatically." },
      },
    });
    const sent: unknown[] = [];
    stubApi((method, path, body) => {
      if (method === "POST" && path === "/ai/proposals") {
        sent.push(body);
        return { id: "pr1" };
      }
      return undefined;
    });
    const { unmount } = renderApp(<ApkStages analysis={held} />, { permissions: ["ai:propose"] });
    await userEvent.click(screen.getByRole("button", { name: "Request the review" }));
    await waitFor(() => expect(sent).toEqual([{ agent: "apk_review", subject_id: "a1" }]));
    expect(await screen.findByRole("link", { name: /Review the proposal/ })).toHaveAttribute("href", "/admin/ai");
    unmount();

    // Not offered to someone who may not ask, nor where there is no code to review.
    renderApp(<ApkStages analysis={held} />, { permissions: [] }).unmount();
    expect(screen.queryByRole("button", { name: "Request the review" })).not.toBeInTheDocument();
    const undecompiled = { ...held, stages: { ...held.stages, decompile: { status: "failed", detail: "" } } };
    renderApp(<ApkStages analysis={undecompiled as ApkAnalysisDetail} />, { permissions: ["ai:propose"] });
    expect(screen.queryByRole("button", { name: "Request the review" })).not.toBeInTheDocument();
  });
});

describe("the endpoints an app names", () => {
  afterEach(() => vi.unstubAllGlobals());

  function serve(importing: (body: unknown) => unknown = () => ({ functions: [{}, {}] })) {
    const bodies: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (method === "GET" && path === "/projects/p1/targets") return TARGETS;
      if (method === "POST" && path === "/apk/a1/endpoints/import") {
        bodies.push(body);
        return importing(body);
      }
      return undefined;
    });
    return { calls, bodies };
  }

  it("tells the project's own backend apart and sends its paths to that target's catalog", async () => {
    const { bodies } = serve();
    renderApp(<ApkEndpoints analysis={analysis()} />, { permissions: ["scans:run"] });
    const section = screen.getByRole("region", { name: "Endpoints the app names" });
    expect(within(section).getByText("5 paths · 3 hosts")).toBeInTheDocument();
    expect(within(section).getByText(/Nothing here is scanned/)).toBeInTheDocument();

    const own = within(section).getByText("api.example.test").closest("li")!;
    expect(within(own).getByText("target of this project")).toBeInTheDocument();
    // The paths are listed on request, with the method where the code says it.
    await userEvent.click(within(own).getByText("api.example.test"));
    expect(within(own).getByText("/v1/users/{id}")).toBeInTheDocument();
    expect(within(own).getByText("?next")).toBeInTheDocument();

    await userEvent.click(await within(own).findByRole("button", { name: "Send to its catalog" }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toEqual({ target_id: "t-api", host: "api.example.test", include_host: true, include_relative: false });

    // From there to the attack on that backend: the target's own scan dialog,
    // where a plan is made and approved before anything is sent.
    expect(within(own).getByRole("link", { name: "Attack scan" })).toHaveAttribute(
      "href",
      "/projects/p1/targets/t-api?scan=attack",
    );
    // A host that is not a target of the project is not attacked from here.
    const other = within(section).getAllByRole("listitem").filter((li) => li !== own);
    for (const li of other) expect(within(li).queryByRole("link", { name: "Attack scan" })).not.toBeInTheDocument();
  });

  it("lets another host's paths, or the API client's, be tested on a target a person picks", async () => {
    const { bodies } = serve();
    renderApp(<ApkEndpoints analysis={analysis()} />, { permissions: ["scans:run"] });
    const section = screen.getByRole("region", { name: "Endpoints the app names" });
    // Hosts that are not the project's are kept together, out of the way.
    await userEvent.click(within(section).getByText(/2 other hosts the app names/));
    const other = within(section).getByText("tracker.vendor.io").closest("li")!;
    expect(within(other).queryByRole("combobox")).not.toBeInTheDocument();
    await userEvent.click(within(other).getByText("tracker.vendor.io"));
    expect(within(other).getByText(/Not a target of this project/)).toBeInTheDocument();
    await userEvent.click(await within(other).findByRole("combobox", { name: /tracker\.vendor\.io/ }));
    // The app's own target is not offered: it is never scanned.
    expect(screen.queryByRole("option", { name: "com.example.shop" })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole("option", { name: "www.example.test" }));
    await waitFor(() => expect(bodies).toHaveLength(1));
    expect(bodies[0]).toMatchObject({ target_id: "t-web", host: "tracker.vendor.io", include_host: true });

    // A host named only by its root has nothing to send.
    const bare = within(section).getByText("cdn.vendor.io").closest("li")!;
    await userEvent.click(within(bare).getByText("cdn.vendor.io"));
    expect(within(bare).queryByRole("combobox")).not.toBeInTheDocument();

    const client = within(section).getByText("API client paths").closest("li")!;
    await userEvent.click(within(client).getByRole("combobox", { name: /API client paths/ }));
    await userEvent.click(await screen.findByRole("option", { name: "api.example.test" }));
    await waitFor(() => expect(bodies).toHaveLength(2));
    expect(bodies[1]).toEqual({ target_id: "t-api", include_host: false, include_relative: true });
  });

  it("offers nothing to send to someone who may only read, and says so when refused", async () => {
    const { calls } = serve();
    const { unmount } = renderApp(<ApkEndpoints analysis={analysis()} />, { permissions: ["findings:read"] });
    expect(screen.getByText("api.example.test")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send to its catalog" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Attack scan" })).not.toBeInTheDocument();
    expect(calls).toEqual([]);
    unmount();

    vi.unstubAllGlobals();
    serve(() => apiError(422, "The app names no paths for this target."));
    renderApp(<ApkEndpoints analysis={analysis()} />, { permissions: ["scans:run"] });
    await userEvent.click(await screen.findByRole("button", { name: "Send to its catalog" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Send to its catalog" })).toBeEnabled());
  });

  it("is left out when the app names nothing", () => {
    const { container } = renderApp(<ApkEndpoints analysis={analysis({ endpoints: undefined })} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("is left out for a build analysed before endpoints were kept", () => {
    // Such a build comes back with an empty object, not with nothing.
    const old = analysis({ endpoints: {} as ApkAnalysisDetail["endpoints"] });
    const { container } = renderApp(<ApkEndpoints analysis={old} />, { permissions: ["scans:run"] });
    expect(container).toBeEmptyDOMElement();
  });
});

describe("what is set up for the deep analysis", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says which stages are ready and what is missing for the rest", async () => {
    stubApi((method, path) =>
      method === "GET" && path === "/system/apk-engines"
        ? {
            stages: {
              mobsf: { status: "queued", detail: "" },
              decompile: { status: "unavailable", detail: "jadx is not installed where APKs are analysed" },
              ai_review: { status: "skipped", detail: "The AI layer uses a hosted model, and decompiled code is not sent to it automatically." },
            },
            mobsf: { configured: true, reachable: false, detail: "MobSF could not be reached (ConnectError)" },
            jadx: false,
            apktool: false,
          }
        : undefined,
    );
    renderApp(<ApkEnginesPanel />);
    const mobsf = (await screen.findByText("MobSF")).closest("li")!;
    // Configured, but not answering: that is what the operator needs to see.
    expect(within(mobsf).getByText("not reachable")).toBeInTheDocument();
    expect(within(mobsf).getByText(/could not be reached/)).toBeInTheDocument();
    const decompile = screen.getByText("Decompile").closest("li")!;
    expect(within(decompile).getByText("not set up")).toBeInTheDocument();
    expect(within(decompile).getByText(/jadx is not installed/)).toBeInTheDocument();
    const review = screen.getByText("AI code review").closest("li")!;
    expect(within(review).getByText("on request")).toBeInTheDocument();
  });
});
