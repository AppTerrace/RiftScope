import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { FindingExchange, FindingProof } from "@/lib/types";
import { renderApp, stubApi } from "@/test/harness";
import { ProofCard } from "./ProofCard";

const exchange = (over: Partial<FindingExchange> = {}): FindingExchange => ({
  id: "x1",
  scan_id: "s1",
  role: "proof",
  who: "",
  method: "GET",
  url: "https://app.test/orders/7",
  request_headers: [
    ["User-Agent", "RiftScope"],
    ["Cookie", "sid=[REDACTED:credential]"],
  ],
  request_body: "",
  request_body_bytes: 0,
  request_body_cut: false,
  status: 200,
  response_headers: [
    ["content-type", "application/json"],
    ["set-cookie", "a=[REDACTED:credential]; Path=/\nb=[REDACTED:credential]; Path=/"],
  ],
  response_body: '{"id": 7, "owner": "alice"}',
  response_body_bytes: 27,
  response_body_cut: false,
  elapsed_ms: 12,
  note: "",
  created_at: "2026-11-21T10:00:00Z",
  curl: "curl -i -X GET 'https://app.test/orders/7' -H 'Cookie: sid=[REDACTED:credential]'",
  ...over,
});

const serve = (proof: FindingProof) =>
  stubApi((method, path) => (method === "GET" && path === "/findings/f1/proof" ? proof : undefined));

describe("ProofCard", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("shows the request, the answer and a command to send it again", async () => {
    serve({
      exchanges: [
        exchange({ who: "bob", note: "asked as 'bob'" }),
        exchange({ id: "x2", role: "compared", who: "alice", response_body_cut: true, response_body_bytes: 90000 }),
      ],
      screenshot: null,
    });
    renderApp(<ProofCard finding={{ id: "f1" }} />);
    const rows = await screen.findAllByRole("listitem");
    expect(rows).toHaveLength(2);
    const first = within(rows[0]!);
    expect(first.getByText(/Showed the finding/)).toHaveTextContent("Showed the finding · sent as bob · asked as 'bob'");
    expect(first.getByText(/GET https:\/\/app.test\/orders\/7/)).toHaveTextContent("Cookie: sid=[REDACTED:credential]");
    await userEvent.click(first.getByRole("tab", { name: "Answer" }));
    // A cookie a line: two cookies are two header lines.
    expect(first.getByText(/HTTP 200/)).toHaveTextContent("set-cookie: a=[REDACTED:credential]; Path=/ set-cookie: b=");
    expect(first.getByText(/HTTP 200/)).toHaveTextContent('"owner": "alice"');
    await userEvent.click(first.getByRole("tab", { name: "curl" }));
    expect(first.getByText(/^curl -i -X GET/)).toBeInTheDocument();
    // What it was compared with, and that its answer was cut.
    const second = within(rows[1]!);
    expect(second.getByText(/Compared with/)).toHaveTextContent("sent as alice");
    await userEvent.click(second.getByRole("tab", { name: "Answer" }));
    expect(second.getByText(/HTTP 200/)).toHaveTextContent("cut: the answer was 90000 characters long");
    expect(screen.getByRole("link", { name: /HAR/ })).toHaveAttribute("href", "/api/findings/f1/proof.har");
    expect(screen.queryByRole("img")).not.toBeInTheDocument();
  });

  it("shows the screenshot where one was kept", async () => {
    serve({ exchanges: [], screenshot: { content_type: "image/jpeg", size: 2000, created_at: "2026-11-21T10:00:00Z" } });
    renderApp(<ProofCard finding={{ id: "f1" }} />);
    const picture = await screen.findByRole("img");
    expect(picture).toHaveAttribute("src", "/api/findings/f1/screenshot");
    expect(screen.getByText(/blanked before/)).toBeInTheDocument();
    // No request was kept: there is none to download.
    expect(screen.queryByRole("link", { name: /HAR/ })).not.toBeInTheDocument();
  });

  it("is not there for a finding that kept nothing", async () => {
    const calls = serve({ exchanges: [], screenshot: null });
    renderApp(<ProofCard finding={{ id: "f1" }} />);
    await waitFor(() => expect(calls).toEqual(["GET /findings/f1/proof"]));
    expect(screen.queryByRole("region", { name: "Proof" })).not.toBeInTheDocument();
  });
  it("shows what a record says of itself: when it was sent and its digest", async () => {
    serve({
      exchanges: [
        exchange({
          sent_at: "2026-11-21T09:59:58.120000Z",
          digest: "ab".repeat(32),
          digest_alg: "sha-256/v1",
          digest_origin: "capture",
          intact: true,
        }),
      ],
      screenshot: null,
    });
    renderApp(<ProofCard finding={{ id: "f1" }} />);
    const row = within((await screen.findAllByRole("listitem"))[0]!);
    await userEvent.click(row.getByRole("tab", { name: "Record" }));
    const record = row.getByText(/^Sent: 2026-11-21 09:59:58 UTC/);
    expect(record).toHaveTextContent("Stored: 2026-11-21 10:00:00 UTC");
    expect(record).toHaveTextContent(`Digest (sha-256/v1): ${"ab".repeat(32)}`);
    expect(record).toHaveTextContent("Digest taken: when the record was stored");
    expect(record).toHaveTextContent("Stored record: matches the digest");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(row.queryByText(/Changed after it was stored/)).not.toBeInTheDocument();
  });

  it("says when a record no longer matches its digest, and keeps earlier proof apart", async () => {
    serve({
      exchanges: [exchange({ digest: "cd".repeat(32), digest_alg: "sha-256/v1", intact: false })],
      screenshot: null,
      earlier: [
        exchange({
          id: "x0",
          url: "https://app.test/orders/6",
          superseded_at: "2026-11-22T08:00:00Z",
          digest: "ef".repeat(32),
          digest_alg: "sha-256/v1",
          digest_origin: "migration",
          intact: true,
        }),
      ],
      changed: 1,
    });
    renderApp(<ProofCard finding={{ id: "f1" }} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("1 record no longer matches its digest");
    const current = within(screen.getByRole("list", { name: "Requests kept" }));
    expect(current.getAllByRole("listitem")).toHaveLength(1);
    expect(current.getByText(/Showed the finding/)).toHaveTextContent("Changed after it was stored");
    await userEvent.click(current.getByRole("tab", { name: "Record" }));
    expect(current.getByText(/^Sent: not recorded/)).toHaveTextContent("Stored record: DOES NOT MATCH the digest");
    // What a newer scan superseded is kept, under its own heading.
    await userEvent.click(screen.getByText(/Earlier proof \(1\)/));
    const before = within(screen.getByRole("list", { name: "Earlier proof" }));
    expect(before.getByText(/GET https:\/\/app.test\/orders\/6/)).toBeInTheDocument();
    await userEvent.click(before.getByRole("tab", { name: "Record" }));
    expect(before.getByText(/^Sent: not recorded/)).toHaveTextContent("Superseded: 2026-11-22 08:00:00 UTC");
    expect(before.getByText(/^Sent: not recorded/)).toHaveTextContent(
      "Digest taken: at an upgrade, after the record was stored",
    );
  });
});
