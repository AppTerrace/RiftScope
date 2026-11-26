import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TooltipProvider } from "@/components/ui";
import { AuthContext, type AuthValue } from "@/features/auth/auth-context";
import type { AiProposal } from "@/lib/types_ext";
import { AiConsolePage } from "./AiConsolePage";

const proposal = (over: Partial<AiProposal>): AiProposal => ({
  id: "p1",
  agent: "remediation",
  status: "applied",
  subject_type: "finding",
  subject_id: "f1",
  project_id: "e1",
  title: "Remediation for CWE-79",
  summary: "Encode output in the template layer.",
  proposed: {
    summary: "Encode output in the template layer.",
    short_term: "Turn on the WAF rule.",
    permanent_fix: "Use contextual output encoding.",
  },
  rationale: "",
  mode: "heuristic",
  model: "builtin",
  redaction: {},
  usage: {},
  apply_ref: "finding:f1",
  created_by_name: "Lead",
  reviewed_by_name: "Lead",
  reviewed_at: "2026-11-10T10:00:00Z",
  decision_note: "",
  created_at: "2026-11-10T09:00:00Z",
  ...over,
});

const EXISTS =
  "the library already has guidance for CWE-79 on generic (“Reflected / stored XSS”); promoting would replace it for every project";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** Renders the console against a fake API. `promote` answers each POST to
 *  /promote in turn; the requests are returned as they are made. */
function renderConsole(
  proposals: AiProposal[],
  permissions: string[],
  promote: Array<() => Response> = [],
) {
  const sent: Array<{ url: string; body: unknown }> = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        sent.push({ url, body: JSON.parse(String(init.body)) });
        const next = promote.shift();
        return next ? next() : json(proposals[0]);
      }
      if (url.startsWith("/api/ai/proposals")) return json(proposals);
      if (url === "/api/ai/agents") return json([]);
      if (url.startsWith("/api/ai/stats")) return json({ detail: "Not found" }, 404);
      return json({
        enabled: true,
        mode: "heuristic",
        configured_mode: "heuristic",
        offline: true,
        air_gapped: false,
        redact_pii: true,
        base_url_set: false,
        model_label: "built-in proposer",
        error: null,
      });
    }),
  );
  const auth: AuthValue = {
    user: null,
    isLoading: false,
    can: (p) => permissions.includes(p),
    refetch: vi.fn(),
    logout: vi.fn(),
  };
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AuthContext value={auth}>
        <TooltipProvider>
          <MemoryRouter initialEntries={["/admin/ai"]}>
            <AiConsolePage />
          </MemoryRouter>
        </TooltipProvider>
      </AuthContext>
    </QueryClientProvider>,
  );
  return sent;
}

async function showApplied() {
  await userEvent.click(await screen.findByRole("tab", { name: /Decided/ }));
}

describe("AiConsolePage — promoting a remediation to the shared library", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("is a separate step from approval, and asks before replacing an entry", async () => {
    const promoted = proposal({ apply_ref: "finding:f1; resolution:CWE-79/generic" });
    const sent = renderConsole(
      [proposal({})],
      ["ai:propose", "ai:approve", "system:manage"],
      [
        () => json({ detail: { code: "guide_exists", message: EXISTS } }, 409),
        () => json(promoted),
      ],
    );
    await showApplied();
    await userEvent.click(await screen.findByRole("button", { name: "Promote to library" }));

    const dialog = await screen.findByRole("dialog", { name: "Promote to the resolution library" });
    expect(within(dialog).getByText(/every project's findings and reports read it/)).toBeInTheDocument();
    expect(within(dialog).getByText("Use contextual output encoding.")).toBeInTheDocument();

    // First attempt never overwrites: the server says an entry exists.
    await userEvent.click(within(dialog).getByRole("button", { name: "Promote" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("already has guidance for CWE-79");
    expect(sent).toEqual([{ url: "/api/ai/proposals/p1/promote", body: { replace: false } }]);
    expect(within(dialog).queryByRole("button", { name: "Promote" })).not.toBeInTheDocument();

    // Replacing is its own, explicit click.
    await userEvent.click(within(dialog).getByRole("button", { name: "Replace existing entry" }));
    await vi.waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[1]).toEqual({ url: "/api/ai/proposals/p1/promote", body: { replace: true } });
    await vi.waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("is offered only to someone who manages the system", async () => {
    renderConsole([proposal({})], ["ai:propose", "ai:approve"]);
    await showApplied();
    expect(await screen.findByText("Remediation for CWE-79")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Promote to library" })).not.toBeInTheDocument();
  });

  it("is not offered for other proposals, or twice", async () => {
    renderConsole(
      [
        proposal({ id: "a", title: "Already promoted", apply_ref: "finding:f1; resolution:CWE-79/generic" }),
        proposal({ id: "b", title: "A rating", agent: "triage", apply_ref: "rating_confirmed" }),
        proposal({ id: "c", title: "Not approved yet", status: "pending", apply_ref: "" }),
      ],
      ["ai:propose", "ai:approve", "system:manage"],
    );
    // Pending: approve / reject only.
    expect(await screen.findByText("Not approved yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Promote to library" })).not.toBeInTheDocument();
    await showApplied();
    expect(await screen.findByText("Already promoted")).toBeInTheDocument();
    expect(screen.getByText("A rating")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Promote to library" })).not.toBeInTheDocument();
    expect(screen.getByText("in library")).toBeInTheDocument();
  });
});
