/* A scan whose sign-in waits for a code a person types: the prompt on the
   scan's page, who may answer it, and what is sent. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Scan } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { SignInCodePrompt } from "./SignInCodePrompt";
import { progressTitle } from "./stages";

const waiting = (progress: Partial<Scan["progress"]> = {}) =>
  ({
    id: "s1",
    status: "running",
    progress: {
      phase: "auth",
      waiting_for: "code",
      waiting_as: "the scan's own account",
      waiting_until: new Date(Date.now() + 9 * 60_000).toISOString(),
      ...progress,
    },
  }) as unknown as Scan;

describe("SignInCodePrompt", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the code a person types to the run, and nothing else", async () => {
    const sent: unknown[] = [];
    const calls = stubApi((method, path, body) => {
      if (method === "POST" && path === "/scans/s1/sign-in-code") {
        sent.push(body);
        return new Response(null, { status: 204 });
      }
      return undefined;
    });
    renderApp(<SignInCodePrompt scan={waiting()} />, { permissions: ["scans:run"] });
    expect(screen.getByRole("region", { name: "Sign-in code" })).toBeInTheDocument();
    expect(screen.getByText("Signing in as: the scan's own account")).toBeInTheDocument();
    expect(screen.getByText(/left$/)).toBeInTheDocument();
    // Not a code: nothing to send.
    const send = screen.getByRole("button", { name: "Send code" });
    expect(send).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Code"), "48!");
    expect(send).toBeDisabled();
    await userEvent.clear(screen.getByLabelText("Code"));
    await userEvent.type(screen.getByLabelText("Code"), "481 516");
    await userEvent.click(send);
    expect(sent).toEqual([{ code: "481 516" }]);
    expect(calls).toEqual(["POST /scans/s1/sign-in-code"]);
    // The field is emptied: the code stays nowhere on the page.
    expect(screen.getByLabelText("Code")).toHaveValue("");
  });

  it("says when the last code was turned down, and only then", () => {
    stubApi(() => undefined);
    const { unmount } = renderApp(<SignInCodePrompt scan={waiting({ waiting_again: true })} />, {
      permissions: ["scans:run"],
    });
    expect(screen.getByText("The last code was not accepted.")).toBeInTheDocument();
    // The account is named as it is: the warning stands beside it.
    expect(screen.getByText("Signing in as: the scan's own account")).toBeInTheDocument();
    unmount();
    renderApp(<SignInCodePrompt scan={waiting({ waiting_again: false })} />, { permissions: ["scans:run"] });
    expect(screen.queryByText("The last code was not accepted.")).not.toBeInTheDocument();
  });

  it("keeps how it works behind the tip", async () => {
    stubApi(() => undefined);
    renderApp(<SignInCodePrompt scan={waiting()} />, { permissions: ["scans:run"] });
    expect(screen.queryByText(/kept nowhere/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "About Sign-in code" }));
    expect(await screen.findByText(/passed to the run and kept nowhere/)).toBeInTheDocument();
  });

  it("tells someone who may not run scans who can enter it", () => {
    stubApi(() => undefined);
    renderApp(<SignInCodePrompt scan={waiting()} />, { permissions: ["targets:read"] });
    expect(screen.getByText("Someone who may run scans has to enter the code.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Code")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send code" })).not.toBeInTheDocument();
  });

  it("is not there for a scan that waits for nothing", () => {
    stubApi(() => undefined);
    const { container } = renderApp(<SignInCodePrompt scan={waiting({ waiting_for: "" })} />, {
      permissions: ["scans:run"],
    });
    expect(container).toBeEmptyDOMElement();
    expect(progressTitle({ phase: "auth", waiting_for: "" })).toBe("Logging in");
    expect(progressTitle({ phase: "auth", waiting_for: "code" })).toBe("Waiting for a sign-in code");
  });
});
