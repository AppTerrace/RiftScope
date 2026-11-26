import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AiSettings } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { AiSettingsPage } from "./AiSettingsPage";

const status = (over: Partial<AiSettings["status"]> = {}): AiSettings["status"] => ({
  enabled: true,
  mode: "heuristic",
  configured_mode: "heuristic",
  model_label: "built-in proposer (deterministic, offline)",
  offline: true,
  air_gapped: false,
  redact_pii: true,
  base_url_set: false,
  models_licensed: true,
  error: null,
  ...over,
});

const settings = (over: Partial<AiSettings> = {}): AiSettings => ({
  mode: "heuristic",
  mode_source: "environment",
  model: "claude-opus-5-5",
  model_source: "environment",
  has_saved_key: false,
  key_hint: "",
  key_unreadable: false,
  key_source: "none",
  environment: { mode: "heuristic", model: "claude-opus-5-5", has_key: false, base_url_set: false },
  enabled: true,
  air_gapped: false,
  models_licensed: true,
  modes: [
    { value: "heuristic", unavailable: "" },
    { value: "anthropic", unavailable: "A Claude API key is needed" },
    { value: "self_hosted", unavailable: "The model's address is set on the server (RS_AI_BASE_URL), and none is set" },
    { value: "disabled", unavailable: "" },
  ],
  hosted_models: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
  status: status(),
  updated_at: null,
  updated_by_name: null,
  ...over,
});

const HOSTED = settings({
  mode: "anthropic",
  mode_source: "saved",
  model: "claude-sonnet-5-5",
  model_source: "saved",
  has_saved_key: true,
  key_hint: "WXYZ",
  key_source: "saved",
  status: status({ mode: "anthropic", configured_mode: "anthropic", model_label: "claude-sonnet-5-5 (hosted)", offline: false }),
  updated_at: "2026-11-26T10:00:00Z",
  updated_by_name: "Ana Admin",
});

/** Answers the page's requests; `puts` collects what it asked to change. */
function serve(first: AiSettings, answer: (body: Record<string, unknown>) => unknown = () => HOSTED) {
  const puts: Record<string, unknown>[] = [];
  const calls = stubApi((method, path, body) => {
    if (path === "/system/entitlements") return entitlements("standard");
    if (method === "GET" && path === "/ai/settings") return first;
    if (method === "PUT" && path === "/ai/settings") {
      puts.push(body as Record<string, unknown>);
      return answer(body as Record<string, unknown>);
    }
    if (method === "POST" && path === "/ai/settings/test") {
      return { ok: true, message: "The key is valid and Claude Sonnet 5.5 is there." };
    }
    return undefined;
  });
  return { puts, calls };
}

describe("AiSettingsPage", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows who answers and where the setting comes from", async () => {
    serve(settings());
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const now = await screen.findByRole("region", { name: "Answering now" });
    expect(within(now).getByText("Propose-only")).toBeInTheDocument();
    expect(within(now).getByText("Built-in proposer, on this server")).toBeInTheDocument();
    expect(within(now).getByText("server setting")).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: /Built-in proposer/ })).toBeChecked();
    // No address on the server: a self-hosted model cannot be chosen here.
    expect(screen.getByRole("radio", { name: /Self-hosted model.*no address is set on the server/ })).toBeDisabled();
    // Nothing was saved, so there is nothing to give back.
    expect(screen.queryByRole("button", { name: "Use the server's settings" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Claude API key")).not.toBeInTheDocument();
  });

  it("saves the hosted model with its key, and never shows the key again", async () => {
    const user = userEvent.setup();
    const { puts } = serve(settings());
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    await user.click(await screen.findByRole("radio", { name: /Claude, hosted/ }));
    // What leaves the installation is said on the page, not behind a tip.
    expect(screen.getByText(/is sent to Anthropic, with secrets masked first/)).toBeInTheDocument();
    expect(screen.getByLabelText("Model")).toHaveValue("claude-opus-5-5");
    // Without a key anywhere, the hosted model cannot be saved.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("A key is needed for the hosted model")).toBeInTheDocument();

    const key = screen.getByLabelText("Claude API key");
    expect(key).toHaveAttribute("type", "password");
    await user.type(key, "sk-ant-test-0123456789WXYZ");
    await user.clear(screen.getByLabelText("Model"));
    await user.type(screen.getByLabelText("Model"), "claude-sonnet-5-5");
    await user.click(screen.getByRole("button", { name: "Save" }));

    const now = await screen.findByRole("region", { name: "Answering now" });
    await within(now).findByText("claude-sonnet-5-5, hosted");
    expect(puts).toEqual([{ mode: "anthropic", model: "claude-sonnet-5-5", api_key: "sk-ant-test-0123456789WXYZ" }]);
    expect(within(now).getByText("saved here")).toBeInTheDocument();
    expect(within(now).getByText(/by Ana Admin/)).toBeInTheDocument();
    // The form starts over from what was saved: the key field is empty again.
    expect(screen.getByLabelText("Claude API key")).toHaveValue("");
    expect(screen.getByText("Saved, ends in WXYZ. Leave empty to keep it.")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("sk-ant-test");
  });

  it("keeps the saved key when only the model changes", async () => {
    const user = userEvent.setup();
    const { puts } = serve(HOSTED, () => ({ ...HOSTED, model: "claude-opus-5-5" }));
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const model = await screen.findByLabelText("Model");
    await user.clear(model);
    await user.type(model, "claude-opus-5-5");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("claude-opus-5-5, hosted");
    expect(puts).toEqual([{ mode: "anthropic", model: "claude-opus-5-5" }]);
  });

  it("tests the connection and says what the server answered", async () => {
    const user = userEvent.setup();
    const { calls } = serve(HOSTED);
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    await user.click(await screen.findByRole("button", { name: "Test connection" }));
    expect(await screen.findByText("The key is valid and Claude Sonnet 5.5 is there.")).toBeInTheDocument();
    expect(calls).toContain("POST /ai/settings/test");
  });

  it("gives the settings back to the server, and removes the key only when asked twice", async () => {
    const user = userEvent.setup();
    const { puts } = serve(HOSTED, (body) =>
      body.clear_api_key ? apiError(422, "A Claude API key is needed") : settings(),
    );
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    await user.click(await screen.findByRole("button", { name: "Remove saved key" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove the saved API key?" });
    expect(within(dialog).getByText("Ends in WXYZ")).toBeInTheDocument();
    expect(puts).toEqual([]);
    await user.click(within(dialog).getByRole("button", { name: "Remove key" }));
    // The server refused (the hosted model would be left without a key), and says why.
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("A Claude API key is needed");
    expect(puts).toEqual([{ mode: "anthropic", model: "claude-sonnet-5-5", clear_api_key: true }]);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));

    await user.click(screen.getByRole("button", { name: "Use the server's settings" }));
    await screen.findByText("server setting");
    expect(puts[1]).toEqual({ mode: null });
  });

  it("says what stands in the way: the server's switch, the edition, a key it cannot read", async () => {
    serve(
      settings({
        ...HOSTED,
        enabled: false,
        models_licensed: false,
        key_unreadable: true,
        has_saved_key: false,
        key_hint: "",
        air_gapped: true,
        status: status({ enabled: false, mode: "disabled" }),
      }),
    );
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    expect(await screen.findByText(/switched off on the server/)).toBeInTheDocument();
    expect(screen.getByText(/can no longer be read/)).toBeInTheDocument();
    expect(screen.getByText(/not part of this edition/)).toBeInTheDocument();
    const now = screen.getByRole("region", { name: "Answering now" });
    expect(within(now).getByText("Off")).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: /Claude, hosted.*this installation is air-gapped/ })).toBeDisabled();
  });
});
