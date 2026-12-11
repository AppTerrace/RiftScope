/* Confirming who is signed in before an action that asks for it. The API
   layer asks through the dialog and sends the action again once the server
   accepted the answer; a cancelled dialog leaves the action refused. */
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SecondFactorSuggestion } from "@/features/account/SecondFactorSuggestion";
import { api, ApiError, type StepUpMethod } from "@/lib/api";
import type { Me } from "@/lib/types";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { StepUpDialog } from "./StepUpDialog";

const refusal = (method: StepUpMethod) =>
  new Response(
    JSON.stringify({ detail: { code: "step_up_required", method, message: "Confirm that it is you" } }),
    { status: 403, headers: { "content-type": "application/json" } },
  );

/** A server that refuses POST /tokens until /auth/step-up was answered right. */
function serve(method: StepUpMethod, right: string) {
  const state = { confirmed: false, made: 0, tried: [] as unknown[] };
  stubApi((m, path, body) => {
    if (m === "POST" && path === "/tokens") {
      if (!state.confirmed) return refusal(method);
      state.made += 1;
      return { id: "t1" };
    }
    if (m === "POST" && path === "/auth/step-up") {
      state.tried.push(body);
      const b = body as { code?: string; password?: string };
      if ((b.code ?? b.password) !== right) return apiError(400, "The code does not match");
      state.confirmed = true;
      return new Response(null, { status: 204 });
    }
    return undefined;
  });
  renderApp(<StepUpDialog />);
  return state;
}

describe("StepUpDialog", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("asks for a code, and the action goes through once it is right", async () => {
    const state = serve("code", "123456");
    const made = api.post<{ id: string }>("/tokens", { name: "ci" });
    const code = await screen.findByLabelText("Code from your authenticator app");
    await userEvent.type(code, "000000");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect(await screen.findByText("The code does not match")).toBeInTheDocument();
    expect(state.made).toBe(0);
    await userEvent.clear(code);
    await userEvent.type(code, "123456");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await expect(made).resolves.toEqual({ id: "t1" });
    expect(state.tried).toEqual([{ code: "000000" }, { code: "123456" }]);
    expect(state.made).toBe(1);
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("asks for the password where the account has no second factor", async () => {
    const state = serve("password", "correct horse");
    const made = api.post<{ id: string }>("/tokens", { name: "ci" });
    await userEvent.type(await screen.findByLabelText("Your password"), "correct horse");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await expect(made).resolves.toEqual({ id: "t1" });
    expect(state.tried).toEqual([{ password: "correct horse" }]);
  });

  it("leaves the action refused when the dialog is cancelled", async () => {
    const state = serve("code", "123456");
    const made = api.post("/tokens", { name: "ci" }).catch((e: unknown) => e);
    await screen.findByLabelText("Code from your authenticator app");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    const refused = await made;
    expect(refused).toBeInstanceOf(ApiError);
    expect((refused as ApiError).status).toBe(403);
    expect(state.made).toBe(0);
    expect(state.tried).toEqual([]);
  });

  it("tells an account of an identity provider to sign in again", async () => {
    serve("sign_in", "");
    const made = api.post("/tokens", { name: "ci" }).catch((e: unknown) => e);
    expect(await screen.findByText(/Sign out and in again, then repeat the action/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await made).toBeInstanceOf(ApiError);
  });

  it("does not ask twice for one action", async () => {
    // A server that goes on refusing after a right answer: the second
    // refusal is the action's own failure, not another dialog.
    let confirmations = 0;
    stubApi((m, path) => {
      if (m === "POST" && path === "/tokens") return refusal("password");
      if (m === "POST" && path === "/auth/step-up") {
        confirmations += 1;
        return new Response(null, { status: 204 });
      }
      return undefined;
    });
    renderApp(<StepUpDialog />);
    const made = api.post("/tokens", { name: "ci" }).catch((e: unknown) => e);
    await userEvent.type(await screen.findByLabelText("Your password"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect(await made).toBeInstanceOf(ApiError);
    expect(confirmations).toBe(1);
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });
});

describe("SecondFactorSuggestion", () => {
  afterEach(() => sessionStorage.clear());
  const me = (over: Partial<Me>) => ({ id: "u1", role: "Tester", permissions: [], ...over }) as Me;

  it("is shown to an account the server says it suggests one to, and can be put away", async () => {
    renderApp(<SecondFactorSuggestion />, { user: me({ second_factor_suggested: true }) });
    expect(screen.getByRole("status")).toHaveTextContent("has no second factor");
    expect(screen.getByRole("link", { name: "Set one up" })).toHaveAttribute("href", "/account/second-factor");
    await userEvent.click(screen.getByRole("button", { name: "Dismiss second factor suggestion" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("is not shown otherwise", () => {
    renderApp(<SecondFactorSuggestion />, { user: me({ second_factor_suggested: false }) });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });
});
