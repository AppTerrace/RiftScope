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
    { value: "hosted", unavailable: "An API key is needed for the hosted model" },
    { value: "self_hosted", unavailable: "The model's address is set on the server (RS_AI_BASE_URL), and none is set" },
    { value: "disabled", unavailable: "" },
  ],
  hosted_models: ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
  hosted_backend: "anthropic",
  catalog_version: "2026-12-12",
  catalog_own: false,
  level: "less",
  level_source: "environment",
  bulk_model: "",
  monthly_token_cap: 0,
  month: { since: "2026-11-01T00:00:00Z", proposals: 0, tokens: 0, by_role: {}, cap: 0, reached: false },
  status: status(),
  updated_at: null,
  updated_by_name: null,
  ...over,
});

const HOSTED = settings({
  mode: "hosted",
  mode_source: "saved",
  model: "claude-sonnet-5-5",
  model_source: "saved",
  has_saved_key: true,
  key_hint: "WXYZ",
  key_source: "saved",
  status: status({ mode: "hosted", configured_mode: "hosted", model_label: "claude-sonnet-5-5 (hosted)", offline: false }),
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
    if (method === "PUT" && path === "/ai/settings/level") {
      puts.push(body as Record<string, unknown>);
      return answer(body as Record<string, unknown>);
    }
    if (method === "PUT" && path === "/ai/settings/models") {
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
    expect(screen.queryByLabelText("API key")).not.toBeInTheDocument();
  });

  it("saves the hosted model with its key, and never shows the key again", async () => {
    const user = userEvent.setup();
    const { puts } = serve(settings());
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    await user.click(await screen.findByRole("radio", { name: /Hosted model/ }));
    // What leaves the installation is said on the page, not behind a tip.
    expect(screen.getByText(/is sent to the provider of the hosted model \(anthropic\), with secrets masked first/)).toBeInTheDocument();
    expect(screen.getByLabelText("Model")).toHaveValue("claude-opus-5-5");
    // Without a key anywhere, the hosted model cannot be saved.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByText("A key is needed for the hosted model")).toBeInTheDocument();

    const key = screen.getByLabelText("API key");
    expect(key).toHaveAttribute("type", "password");
    await user.type(key, "sk-ant-test-0123456789WXYZ");
    await user.clear(screen.getByLabelText("Model"));
    await user.type(screen.getByLabelText("Model"), "claude-sonnet-5-5");
    await user.click(screen.getByRole("button", { name: "Save" }));

    const now = await screen.findByRole("region", { name: "Answering now" });
    await within(now).findByText("claude-sonnet-5-5, hosted");
    expect(puts).toEqual([{ mode: "hosted", model: "claude-sonnet-5-5", api_key: "sk-ant-test-0123456789WXYZ" }]);
    expect(within(now).getByText("saved here")).toBeInTheDocument();
    expect(within(now).getByText(/by Ana Admin/)).toBeInTheDocument();
    // The form starts over from what was saved: the key field is empty again.
    expect(screen.getByLabelText("API key")).toHaveValue("");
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
    expect(puts).toEqual([{ mode: "hosted", model: "claude-opus-5-5" }]);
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
      body.clear_api_key ? apiError(422, "An API key is needed for the hosted model") : settings(),
    );
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    await user.click(await screen.findByRole("button", { name: "Remove saved key" }));
    const dialog = await screen.findByRole("dialog", { name: "Remove the saved API key?" });
    expect(within(dialog).getByText("Ends in WXYZ")).toBeInTheDocument();
    expect(puts).toEqual([]);
    await user.click(within(dialog).getByRole("button", { name: "Remove key" }));
    // The server refused (the hosted model would be left without a key), and says why.
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("An API key is needed for the hosted model");
    expect(puts).toEqual([{ mode: "hosted", model: "claude-sonnet-5-5", clear_api_key: true }]);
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
    expect(screen.getByRole("radio", { name: /Hosted model.*this installation is air-gapped/ })).toBeDisabled();
  });

  it("chooses how much of the work a model does and a month's cap", async () => {
    const user = userEvent.setup();
    const saved = { ...HOSTED, level: "half" as const, level_source: "saved" as const, bulk_model: "claude-haiku-5-5", monthly_token_cap: 2000000 };
    const { puts } = serve(HOSTED, (body) => (body.level === null ? HOSTED : saved));
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const panel = await screen.findByRole("region", { name: "How much AI" });
    expect(within(panel).getByRole("radio", { name: /^Less/ })).toBeChecked();
    // A model answers: nothing says the level is idle.
    expect(within(panel).queryByText("No model answers")).not.toBeInTheDocument();
    // Nothing was saved, so there is nothing to give back.
    expect(within(panel).queryByRole("button", { name: "Use the server's level" })).not.toBeInTheDocument();

    await user.click(within(panel).getByRole("radio", { name: /^Half/ }));
    await user.type(within(panel).getByLabelText("Most tokens a month"), "2000000");
    await user.click(within(panel).getByRole("button", { name: "Save level" }));

    const after = await screen.findByRole("region", { name: "How much AI" });
    await within(after).findByRole("button", { name: "Use the server's level" });
    expect(puts).toEqual([{ level: "half", monthly_token_cap: 2000000 }]);
    expect(within(after).getByRole("radio", { name: /^Half/ })).toBeChecked();
    expect(within(after).getByLabelText("Most tokens a month")).toHaveValue("2000000");

    await user.click(within(after).getByRole("button", { name: "Use the server's level" }));
    await vi.waitFor(() => expect(puts[1]).toEqual({ level: null, monthly_token_cap: null }));
  });

  it("shows what the month has spent as counts, and says when the cap is reached", async () => {
    serve(
      settings({
        ...HOSTED,
        level: "full",
        monthly_token_cap: 100000,
        month: {
          since: "2026-11-01T00:00:00Z",
          proposals: 42,
          tokens: 120500,
          by_role: { plans: 20000, reads_findings: 100000, answers: 500 },
          cap: 100000,
          reached: true,
        },
      }),
    );
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const month = await screen.findByLabelText("This month");
    expect(month).toHaveTextContent("120,500 / 100,000 tokens");
    expect(month).toHaveTextContent("42 proposals by a model");
    expect(month).toHaveTextContent("Planning 20,000");
    expect(month).toHaveTextContent("Reading findings 100,000");
    // What questions asked on a project's Ask tab cost counts toward the same cap.
    expect(month).toHaveTextContent("Answering questions 500");
    expect(month).not.toHaveTextContent("Apps and reports");
    expect(month).toHaveTextContent("Cap reached: the built-in proposer answers, and Ask answers nothing");
  });

  it("says the level is idle while no model answers, and refuses a cap that is no number", async () => {
    const user = userEvent.setup();
    const { puts } = serve(settings());
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const panel = await screen.findByRole("region", { name: "How much AI" });
    expect(within(panel).getByText("No model answers")).toBeInTheDocument();
    await user.type(within(panel).getByLabelText("Most tokens a month"), "lots");
    expect(within(panel).getByText("A whole number, or empty for no cap")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Save level" })).toBeDisabled();
    expect(puts).toEqual([]);
  });
  it("puts a model in each seat, moves a role and caps the month in money", async () => {
    const user = userEvent.setup();
    const seated = settings({
      ...HOSTED,
      model: "claude-opus-5-5",
      seats: [
        { seat: "planning", title: "Planning", does: "", own: "claude-opus-5-5", model: "claude-opus-5-5", own_address: false },
        { seat: "run", title: "Run", does: "", own: "", model: "claude-opus-5-5", own_address: false },
        { seat: "reading", title: "Reading", does: "", own: "", model: "claude-opus-5-5", own_address: false },
      ],
      roles: [
        { role: "composer", title: "Requests a model writes", often: "up to 6 steps a case", seat: "run", effort: "medium", default_seat: "run", default_effort: "medium", moved: false, model: "claude-opus-5-5" },
        { role: "triage", title: "Triage of the rest", often: "once a finding", seat: "reading", effort: "low", default_seat: "reading", default_effort: "low", moved: false, model: "claude-opus-5-5" },
      ],
      presets: [
        { key: "one", title: "One model", does: "", planning: "", run: "", reading: "" },
        { key: "balanced", title: "Balanced", does: "", planning: "claude-opus-5-5", run: "claude-sonnet-5-5", reading: "claude-haiku-5-5" },
      ],
      prices: [
        { model: "claude-opus-5-5", input: 4, output: 20, cache_read: 0.2, cache_write: 5, source: "built-in", in_use: true },
        { model: "claude-haiku-5-5", input: 0.1, output: 0.5, cache_read: 0.01, cache_write: 0.125, source: "built-in", in_use: false },
      ],
      monthly_cost_cap: 0,
      month: {
        since: "2026-11-01T00:00:00Z", proposals: 4, tokens: 90000, by_role: {}, cap: 0, reached: false,
        cost: 1.25, cost_by_seat: { planning: 1.2, reading: 0.05 }, cost_cap: 0, unpriced: ["local-model"],
      },
    });
    const { puts } = serve(seated, () => seated);
    renderApp(<AiSettingsPage />, { permissions: ["system:manage"] });

    const panel = await screen.findByRole("region", { name: "A model for each kind of work" });
    // The planning seat is the model chosen with the mode: shown, not typed here.
    expect(within(panel).getByLabelText("Planning")).toHaveValue("claude-opus-5-5");
    expect(within(panel).getByLabelText("Planning")).toHaveAttribute("readonly");
    // What the month cost, by seat, and a model that has no price is named.
    const month = within(panel).getByLabelText("This month in money");
    expect(within(month).getByText("US$1.25")).toBeInTheDocument();
    expect(within(month).getByText(/reading US\$0\.05/)).toBeInTheDocument();
    expect(within(month).getByText(/No price: local-model/)).toBeInTheDocument();

    await user.click(within(panel).getByRole("button", { name: "Balanced" }));
    expect(within(panel).getByLabelText("Run")).toHaveValue("claude-sonnet-5-5");
    expect(within(panel).getByLabelText("Reading")).toHaveValue("claude-haiku-5-5");
    await user.selectOptions(within(panel).getByLabelText("Seat of Requests a model writes"), "planning");
    await user.clear(within(panel).getByLabelText("Input price of claude-haiku-5-5"));
    await user.type(within(panel).getByLabelText("Input price of claude-haiku-5-5"), "0.2");
    await user.type(within(panel).getByLabelText("Most money a month (US$)"), "25");
    await user.click(within(panel).getByRole("button", { name: "Save models" }));

    await vi.waitFor(() =>
      expect(puts).toEqual([
        {
          run_model: "claude-sonnet-5-5",
          reading_model: "claude-haiku-5-5",
          // Only what sits elsewhere than the table puts it, and only a price that was changed.
          roles: { composer: { seat: "planning", effort: "medium" } },
          prices: { "claude-haiku-5-5": { input: 0.2, output: 0.5 } },
          monthly_cost_cap: 25,
        },
      ]),
    );
  });
});
