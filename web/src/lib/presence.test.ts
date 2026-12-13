/* A read the page makes with nobody at it says so, and the server then does
   not count it as use of the session (api/app/sessions.py). */
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "./api";
import { ATTENDED_MS, noteInput, unattended } from "./presence";

function sent(): { method: string; headers: Record<string, string> }[] {
  const calls: { method: string; headers: Record<string, string> }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init?: RequestInit) => {
      calls.push({ method: init?.method ?? "GET", headers: (init?.headers ?? {}) as Record<string, string> });
      return new Response("[]", { headers: { "content-type": "application/json" } });
    }),
  );
  return calls;
}

describe("presence", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    noteInput();
  });

  it("counts a person as there for a minute after a click, a key or a scroll", () => {
    const at = 1_800_000_000_000;
    noteInput(at);
    expect(unattended(at + 1_000)).toBe(false);
    expect(unattended(at + ATTENDED_MS)).toBe(false);
    expect(unattended(at + ATTENDED_MS + 1)).toBe(true);
    for (const type of ["pointerdown", "keydown", "wheel", "touchstart"]) {
      noteInput(0);
      expect(unattended()).toBe(true);
      window.dispatchEvent(new Event(type));
      expect(unattended(), type).toBe(false);
    }
  });

  it("counts nobody as there when the tab is not the one in view", () => {
    noteInput();
    vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    expect(unattended()).toBe(true);
  });

  it("marks a read made with nobody there, and never something a person sent", async () => {
    const calls = sent();
    noteInput();
    await api.get("/projects");
    expect(calls[0]?.headers).not.toHaveProperty("X-RiftScope-Background");

    noteInput(Date.now() - ATTENDED_MS - 5_000);
    await api.get("/projects");
    expect(calls[1]?.headers["X-RiftScope-Background"]).toBe("1");
    // Saving, approving, sending a file: a person's doing whenever it goes out.
    await api.post("/projects", { name: "x" });
    await api.putJson("/system/retention", {});
    for (const call of calls.slice(2)) {
      expect(call.headers).not.toHaveProperty("X-RiftScope-Background");
      expect(call.headers["X-RiftScope-CSRF"]).toBe("1");
    }
  });
});
