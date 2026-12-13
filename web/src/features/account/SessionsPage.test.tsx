import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Me } from "@/lib/types";
import type { SessionRow } from "@/lib/types_platform";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { browserLabel } from "./browserLabel";
import { SessionsPage } from "./SessionsPage";

const ME = { id: "u1", email: "maya@example.test", name: "Maya Okafor" } as Me;
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const CHROME_PHONE =
  "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36";

function session(over: Partial<SessionRow>): SessionRow {
  return {
    id: "s1",
    method: "password",
    ip: "10.0.0.7",
    user_agent: FIREFOX,
    created_at: "2026-12-12T08:00:00Z",
    last_seen_at: "2026-12-12T09:30:00Z",
    expires_at: "2026-12-12T16:00:00Z",
    current: false,
    ...over,
  };
}

const HERE = session({ id: "s1", current: true });
const PHONE = session({ id: "s2", user_agent: CHROME_PHONE, ip: "203.0.113.9", method: "sso" });

afterEach(() => vi.unstubAllGlobals());

describe("browserLabel", () => {
  it("reads a browser and a system, and says when it cannot", () => {
    expect(browserLabel(FIREFOX)).toBe("Firefox on Linux");
    expect(browserLabel(CHROME_PHONE)).toBe("Chrome on Android");
    expect(
      browserLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0"),
    ).toBe("Edge on Windows");
    expect(
      browserLabel("Mozilla/5.0 (Macintosh; Intel Mac OS X 15_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"),
    ).toBe("Safari on macOS");
    expect(browserLabel("curl/8.9.1")).toBe("curl/8.9.1");
    expect(browserLabel("")).toBe("Unknown browser");
  });
});

describe("SessionsPage", () => {
  it("lists where the person is signed in and marks the browser they are in", async () => {
    stubApi((method, path) => (method === "GET" && path === "/auth/sessions" ? [HERE, PHONE] : undefined));
    renderApp(<SessionsPage />, { user: ME, url: "/account/sessions" });

    const here = (await screen.findByText("Firefox on Linux")).closest("tr")!;
    expect(within(here).getByText("This browser")).toBeInTheDocument();
    expect(within(here).getByText("10.0.0.7")).toBeInTheDocument();
    expect(within(here).queryByRole("button")).not.toBeInTheDocument(); // it ends by signing out
    const phone = screen.getByText("Chrome on Android").closest("tr")!;
    expect(within(phone).getByText("Single sign-on")).toBeInTheDocument();
    expect(within(phone).getByText("203.0.113.9")).toBeInTheDocument();
    expect(screen.getByText("2 open")).toBeInTheDocument();
    // Nothing of the administrator's for someone who is not one.
    expect(screen.queryByText("Everyone's sessions")).not.toBeInTheDocument();
  });

  it("ends one other session, and all the others after the question", async () => {
    const user = userEvent.setup();
    let open = [HERE, PHONE, session({ id: "s3", ip: "10.0.0.8" })];
    const calls = stubApi((method, path) => {
      if (method === "GET" && path === "/auth/sessions") return open;
      if (method === "POST" && path === "/auth/sessions/s2/end") {
        open = open.filter((s) => s.id !== "s2");
        return { ended: 1 };
      }
      if (method === "POST" && path === "/auth/sessions/end-others") {
        const ended = open.length - 1;
        open = [HERE];
        return { ended };
      }
      return undefined;
    });
    renderApp(<SessionsPage />, { user: ME, url: "/account/sessions" });

    await user.click(await screen.findByRole("button", { name: "End the session on Chrome on Android" }));
    expect(calls).toContain("POST /auth/sessions/s2/end");
    expect(await screen.findByText("2 open")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "End all others" }));
    const dialog = await screen.findByRole("dialog");
    expect(calls).not.toContain("POST /auth/sessions/end-others"); // nothing until confirmed
    await user.click(within(dialog).getByRole("button", { name: "End other sessions" }));
    expect(calls).toContain("POST /auth/sessions/end-others");
    expect(await screen.findByText("1 open")).toBeInTheDocument();
    // Alone, there are no others to end.
    expect(screen.queryByRole("button", { name: "End all others" })).not.toBeInTheDocument();
  });

  it("says what the server said when nothing was ended", async () => {
    const user = userEvent.setup();
    stubApi((method, path) =>
      method === "GET" && path === "/auth/sessions" ? [HERE, PHONE] : apiError(404, "Session not found"),
    );
    renderApp(<SessionsPage />, { user: ME, url: "/account/sessions" });
    await user.click(await screen.findByRole("button", { name: "End the session on Chrome on Android" }));
    expect(await screen.findByText("Chrome on Android")).toBeInTheDocument();
  });

  it("shows an administrator one person's sessions and ends them all", async () => {
    const user = userEvent.setup();
    let theirs = [PHONE];
    const calls = stubApi((method, path) => {
      if (method === "GET" && path === "/users/u2/sessions") return theirs;
      if (method === "GET" && path === "/users") return [{ id: "u2", name: "Tom Reyes", email: "tom@example.test" }];
      if (method === "POST" && path === "/users/u2/sessions/end") {
        theirs = [];
        return { ended: 1 };
      }
      return undefined;
    });
    renderApp(<SessionsPage />, { user: ME, permissions: ["users:manage"], url: "/account/sessions?user=u2" });

    expect(await screen.findByText("Sessions of Tom Reyes")).toBeInTheDocument();
    const row = (await screen.findByText("Chrome on Android")).closest("tr")!;
    expect(within(row).queryByRole("button")).not.toBeInTheDocument();
    expect(calls).not.toContain("GET /auth/sessions");

    await user.click(screen.getByRole("button", { name: "End their sessions" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/sign in again to continue/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "End sessions" }));
    expect(calls).toContain("POST /users/u2/sessions/end");
    expect(await screen.findByText("Not signed in anywhere")).toBeInTheDocument();
  });

  it("lets an administrator end everyone's sessions, after the question", async () => {
    const user = userEvent.setup();
    const calls = stubApi((method, path) => {
      if (method === "GET" && path === "/auth/sessions") return [HERE];
      if (method === "POST" && path === "/users/sessions/end-all") return { ended: 14 };
      return undefined;
    });
    renderApp(<SessionsPage />, { user: ME, permissions: ["users:manage"], url: "/account/sessions" });

    await user.click(await screen.findByRole("button", { name: "End everyone's sessions" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/except you in this one/)).toBeInTheDocument();
    expect(calls).not.toContain("POST /users/sessions/end-all");
    await user.click(within(dialog).getByRole("button", { name: "End all sessions" }));
    expect(calls).toContain("POST /users/sessions/end-all");
  });

  it("does not take another person's id from the address for someone who is not an administrator", async () => {
    const calls = stubApi((method, path) => (method === "GET" && path === "/auth/sessions" ? [HERE] : undefined));
    renderApp(<SessionsPage />, { user: ME, url: "/account/sessions?user=u2" });
    expect(await screen.findByText("Where you are signed in")).toBeInTheDocument();
    expect(calls).toEqual(["GET /auth/sessions"]);
  });
});
