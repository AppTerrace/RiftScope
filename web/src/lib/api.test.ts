/* A refusal from the license is an object, not a string: every kind of request
   says its message, and the refusal can be read back. */
import { afterEach, describe, expect, it, vi } from "vitest";

import { apiError, stubApi } from "@/test/harness";
import { api, ApiError, licenseRefusal, UNREACHABLE } from "./api";

const FEATURE = {
  code: "feature",
  feature: "focus",
  edition: "professional",
  message: "Focus scans and function catalogs needs the Professional edition or above; this install runs Community",
};
const LIMIT = {
  code: "limit",
  limit: "active_targets",
  max: 5,
  used: 5,
  message: "This install's Community edition allows 5 active targets, and 5 are in use",
};

describe("api errors", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says the license's message for a JSON request and for a file upload", async () => {
    stubApi((_method, path) => apiError(403, path === "/targets/t1/specs" ? FEATURE : LIMIT));
    await expect(api.post("/projects/p1/targets", {})).rejects.toThrow(LIMIT.message);
    const upload = api.postFile("/targets/t1/specs", new File(["# API"], "spec.md"));
    await expect(upload).rejects.toThrow(FEATURE.message);
    await expect(upload).rejects.not.toThrow("[object Object]");
  });

  it("reads a refusal back, and only a refusal", async () => {
    stubApi((_method, path) => (path === "/a" ? apiError(403, FEATURE) : path === "/b" ? apiError(403, LIMIT) : apiError(403, "Forbidden")));
    const caught = (p: Promise<unknown>) => p.then(() => null, (e: unknown) => e);

    expect(licenseRefusal(await caught(api.get("/a")))).toMatchObject({ code: "feature", feature: "focus", edition: "professional" });
    expect(licenseRefusal(await caught(api.get("/b")))).toMatchObject({ code: "limit", limit: "active_targets", max: 5, used: 5 });
    expect(licenseRefusal(await caught(api.get("/c")))).toBeNull();
    expect(licenseRefusal(new ApiError(409, "Conflict", { code: "feature", message: "x" }))).toBeNull();
    expect(licenseRefusal(new Error("network"))).toBeNull();
  });
});

describe("api failures that are not the person's doing", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says the server cannot be reached when no answer comes back", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))));
    const failed = api.get("/projects").then(() => null, (e: unknown) => e);
    expect(await failed).toBeInstanceOf(ApiError);
    expect(await failed).toMatchObject({ status: 0, message: UNREACHABLE });
  });

  it("says a server fault as a sentence with what to do, and keeps a message the API wrote", async () => {
    stubApi((_method, path) =>
      path === "/bare"
        ? new Response("Internal Server Error", { status: 500 })
        : path === "/phrase"
          ? apiError(502, "Bad Gateway")
          : apiError(503, "The scanner is restarting; try again in a minute"),
    );
    const fault = "The server had a problem (error 500). Try again; if it keeps happening, tell your administrator.";
    await expect(api.get("/bare")).rejects.toThrow(fault);
    await expect(api.get("/phrase")).rejects.toThrow(fault.replace("500", "502"));
    await expect(api.get("/said")).rejects.toThrow("The scanner is restarting; try again in a minute");
  });
});
