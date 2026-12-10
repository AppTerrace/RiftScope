import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TooltipProvider } from "@/components/ui";
import type { NotificationChannel, NotificationDelivery, NotificationMeta } from "@/lib/types_platform";
import type { Entitlements } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { NotificationsPage } from "./NotificationsPage";

const META: NotificationMeta = {
  events: [
    { id: "scan.finished", label: "A scan finished" },
    { id: "finding.reopened", label: "A finding was reopened" },
  ],
  formats: [
    { id: "plain", label: "Plain JSON" },
    { id: "slack", label: "Slack" },
    { id: "teams", label: "Microsoft Teams" },
  ],
  smtp_configured: false,
  smtp_from: "",
  allow_http: false,
  allow_private: false,
  max_attempts: 5,
};

const WEBHOOK: NotificationChannel = {
  id: "c1",
  name: "Ops chat",
  kind: "webhook",
  format: "plain",
  url: "https://hooks.example.test/services/T000/SECRETPATH",
  recipients: [],
  has_secret: true,
  events: ["scan.finished"],
  enabled: true,
  configured: true,
  created_at: "2026-11-01T10:00:00Z",
  updated_at: "2026-11-01T10:00:00Z",
};

const EMAIL: NotificationChannel = {
  ...WEBHOOK,
  id: "c2",
  name: "Leads",
  kind: "email",
  url: "",
  recipients: ["lead@example.test"],
  has_secret: false,
  configured: false,
};

function delivery(over: Partial<NotificationDelivery>): NotificationDelivery {
  return {
    id: "d1",
    channel_id: "c1",
    channel_name: "Ops chat",
    channel_kind: "webhook",
    event: "scan.finished",
    status: "delivered",
    attempts: 1,
    max_attempts: 5,
    response_status: 200,
    last_error: "",
    created_at: "2026-11-10T09:00:00Z",
    last_attempt_at: "2026-11-10T09:00:01Z",
    next_attempt_at: null,
    delivered_at: "2026-11-10T09:00:01Z",
    ...over,
  };
}

// jsdom has no ResizeObserver, which the Radix checkbox and switch measure with.
class NoopResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function renderPage(
  channels: NotificationChannel[],
  deliveries: NotificationDelivery[] = [],
  license?: Entitlements,
) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal("ResizeObserver", NoopResizeObserver);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ method, url, body });
      let data: unknown;
      if (license && url.endsWith("/system/entitlements")) data = license;
      else if (url.endsWith("/meta")) data = META;
      else if (url.includes("/deliveries")) data = deliveries;
      else if (url.endsWith("/test")) data = delivery({ status: "failed", last_error: "HTTP 502", event: "test" });
      else if (method === "GET") data = channels;
      else if (method === "DELETE") return new Response(null, { status: 204 });
      else data = { ...WEBHOOK, ...(body as object) };
      return new Response(JSON.stringify(data), { headers: { "content-type": "application/json" } });
    }),
  );
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <TooltipProvider>
        <NotificationsPage />
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

describe("NotificationsPage", () => {
  it("is one line when the edition lacks notifications and no channel was kept", async () => {
    renderPage([], [], entitlements("community"));
    expect(await screen.findByText(/Channels are kept; nothing is sent\./)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 20)); // the channels have been read
    expect(screen.queryByText("Where notifications go")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Add channel/ })).not.toBeInTheDocument();
  });


  it("lists channels, and says an email channel can't send without mail settings", async () => {
    renderPage([WEBHOOK, EMAIL], [delivery({}), delivery({ id: "d2", status: "failed", attempts: 5, last_error: "HTTP 500" })]);
    expect(await screen.findByText("Ops chat", { selector: "span" })).toBeInTheDocument();
    // The webhook shows its host, not the token-bearing URL path.
    expect(screen.getByText("hooks.example.test")).toBeInTheDocument();
    expect(screen.queryByText(/SECRETPATH/)).not.toBeInTheDocument();
    expect(screen.getByText("signed")).toBeInTheDocument();
    // Never "Enabled" beside "not configured": the switch's own words say it cannot send.
    const email = screen.getByRole("switch", { name: "Send to Leads" }).closest("tr")!;
    expect(within(email).getByText("Can't send")).toBeInTheDocument();
    expect(screen.queryByText(/not configured/i)).not.toBeInTheDocument();
    expect(screen.queryByText("Enabled")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Email can't send: this server has no mail settings");
    // Events by name, in the channels and in the log.
    expect(within(email).getByText("Scan finished")).toBeInTheDocument();
    expect(screen.queryByText("scan.finished")).not.toBeInTheDocument();
    // The delivery log, with attempts and the error.
    expect(await screen.findByText("HTTP 500")).toBeInTheDocument();
    expect(screen.getByText("5 / 5")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
  });

  it("adds a webhook channel with a secret and the chosen events", async () => {
    const user = userEvent.setup();
    const calls = renderPage([]);
    await user.click(await screen.findByRole("button", { name: "Add channel" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Name"), "Ops chat");
    await user.type(within(dialog).getByLabelText("Webhook URL"), "https://hooks.example.test/x");
    await user.type(within(dialog).getByLabelText("Signing secret"), "k3y");
    // Every event is ticked to start with; drop one.
    await user.click(within(dialog).getByRole("checkbox", { name: /A finding was reopened/ }));
    await user.click(within(dialog).getByRole("button", { name: "Add channel" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "Ops chat",
      kind: "webhook",
      format: "plain",
      url: "https://hooks.example.test/x",
      recipients: [],
      secret: "k3y",
      events: ["scan.finished"],
    });
  });

  it("adds a Slack channel, which has a format and no signing secret", async () => {
    const user = userEvent.setup();
    const calls = renderPage([]);
    await user.click(await screen.findByRole("button", { name: "Add channel" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText("Name"), "Ops chat");
    await user.type(within(dialog).getByLabelText("Webhook URL"), "https://hooks.example.test/x");
    await user.type(within(dialog).getByLabelText("Signing secret"), "k3y");
    await user.click(within(dialog).getByRole("radio", { name: "Slack" }));
    // A chat tool checks no signature: the field goes, and what was typed is not sent.
    expect(within(dialog).queryByLabelText("Signing secret")).not.toBeInTheDocument();
    expect(within(dialog).getByText("Not signed.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Add channel" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "Ops chat",
      kind: "webhook",
      format: "slack",
      url: "https://hooks.example.test/x",
      recipients: [],
      secret: null,
      events: ["scan.finished", "finding.reopened"],
    });
  });

  it("turns a signed channel into a Teams one by removing its secret with the change", async () => {
    const user = userEvent.setup();
    const calls = renderPage([WEBHOOK, { ...WEBHOOK, id: "c3", name: "Team room", format: "teams", has_secret: false }]);
    // In the list a chat channel says its format where another says whether it is signed.
    const row = (await screen.findByRole("switch", { name: "Send to Team room" })).closest("tr")!;
    expect(within(row).getByText("teams")).toBeInTheDocument();
    expect(within(row).queryByText("unsigned")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Edit Ops chat" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("radio", { name: "Plain JSON" })).toBeChecked();
    await user.click(within(dialog).getByRole("radio", { name: "Microsoft Teams" }));
    expect(within(dialog).getByText("Not signed: the signing secret is removed.")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({
      name: "Ops chat",
      events: ["scan.finished"],
      url: WEBHOOK.url,
      format: "teams",
      secret: "",
    });
  });

  it("keeps the stored secret when editing unless told otherwise", async () => {
    const user = userEvent.setup();
    const calls = renderPage([WEBHOOK]);
    await user.click(await screen.findByRole("button", { name: "Edit Ops chat" }));
    const dialog = await screen.findByRole("dialog");
    // The secret is never prefilled.
    expect(within(dialog).getByLabelText("Signing secret")).toHaveValue("");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    const body = calls.find((c) => c.method === "PATCH")?.body as Record<string, unknown>;
    expect(body).toEqual({ name: "Ops chat", events: ["scan.finished"], url: WEBHOOK.url });
    expect("secret" in body).toBe(false);
  });

  it("sends a test message, disables and deletes a channel", async () => {
    const user = userEvent.setup();
    const calls = renderPage([WEBHOOK]);
    await user.click(await screen.findByRole("button", { name: "Send a test message to Ops chat" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/notifications/channels/c1/test")).toBe(true));

    await user.click(screen.getByRole("switch", { name: "Send to Ops chat" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ enabled: false });

    await user.click(screen.getByRole("button", { name: "Delete Ops chat" }));
    const dialog = await screen.findByRole("dialog");
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    await user.click(within(dialog).getByRole("button", { name: "Delete channel" }));
    await waitFor(() => expect(calls.find((c) => c.method === "DELETE")?.url).toBe("/api/notifications/channels/c1"));
  });
});
