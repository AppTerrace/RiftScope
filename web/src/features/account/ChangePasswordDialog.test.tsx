import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { toastStore } from "@/lib/toast";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { ChangePasswordDialog } from "./ChangePasswordDialog";

const NEW = "a-long-new-passphrase";

function renderDialog(answer: () => unknown) {
  const bodies: unknown[] = [];
  const calls = stubApi((method, path, body) => {
    if (method === "POST" && path === "/auth/password") {
      bodies.push(body);
      return answer();
    }
    return undefined;
  });
  const onOpenChange = vi.fn();
  renderApp(<ChangePasswordDialog open onOpenChange={onOpenChange} />);
  return { calls, bodies, onOpenChange };
}

async function fill(current: string, next: string, confirm: string) {
  await userEvent.type(screen.getByLabelText("Current password"), current);
  await userEvent.type(screen.getByLabelText("New password"), next);
  await userEvent.type(screen.getByLabelText("New password again"), confirm);
  await userEvent.click(screen.getByRole("button", { name: "Change password" }));
}

describe("ChangePasswordDialog", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the current and the new password, then closes and says so", async () => {
    const { bodies, onOpenChange } = renderDialog(() => new Response(null, { status: 204 }));
    await fill("old-password", NEW, NEW);
    await vi.waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
    expect(bodies).toEqual([{ current_password: "old-password", new_password: NEW }]);
    expect(toastStore.getSnapshot()).toContainEqual(
      expect.objectContaining({ title: "Password changed", tone: "success" }),
    );
  });

  it("sends nothing while the new password is too short or the two differ", async () => {
    const { calls } = renderDialog(() => new Response(null, { status: 204 }));
    await fill("old-password", "short", "short");
    expect(screen.getByLabelText("New password")).toHaveAccessibleDescription("Use at least 12 characters.");
    await userEvent.clear(screen.getByLabelText("New password"));
    await userEvent.type(screen.getByLabelText("New password"), NEW);
    await userEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByLabelText("New password again")).toHaveAccessibleDescription(
      "The two new passwords are not the same.",
    );
    expect(calls).toEqual([]);
  });

  it.each([
    [400, "Current password is incorrect"],
    [429, "Too many wrong attempts. Try again later."],
  ])("shows the server's refusal (%i) and stays open", async (status, message) => {
    const { onOpenChange } = renderDialog(() => apiError(status, message));
    await fill("wrong-password", NEW, NEW);
    expect(await screen.findByText(message)).toHaveAttribute("role", "alert");
    expect(onOpenChange).not.toHaveBeenCalled();
    // The wrong guess is cleared; what they chose is kept.
    expect(screen.getByLabelText("Current password")).toHaveValue("");
    expect(screen.getByLabelText("New password")).toHaveValue(NEW);
  });
});
