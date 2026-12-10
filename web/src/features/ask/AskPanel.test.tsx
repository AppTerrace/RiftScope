/* The Ask tab's panel: a question in words, the answer with the records it
   was read from, who answered and where it went, what the answer suggests,
   what a question would send, the earlier conversations, and each state in
   which no model answers. */
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AskConversation, AskMessage, AskPreview, AskStatus } from "@/lib/types_ext";
import { entitlements } from "@/test/entitlements";
import { apiError, renderApp, stubApi } from "@/test/harness";
import { AskPanel } from "./AskPanel";

const F1 = "11111111-1111-4111-8111-111111111111";
const S1 = "22222222-2222-4222-8222-222222222222";
const T1 = "33333333-3333-4333-8333-333333333333";

const READY: AskStatus = {
  state: "ready",
  says: "",
  setting: "",
  mode: "self_hosted",
  model: "local-model",
  level: "half",
  leaves_installation: false,
  design_withheld: false,
  turns_at_most: 8,
  tool_calls_at_most: 24,
  seconds_at_most: 120,
  questions_an_hour: 60,
  question_chars: 2000,
};

const stands = (state: AskStatus["state"], says: string, setting: string): AskStatus => ({
  ...READY,
  state,
  says,
  setting,
  model: "",
});

const message = (over: Partial<AskMessage>): AskMessage => ({
  id: "m",
  role: "assistant",
  text: "",
  created_at: "2026-12-10T10:00:00Z",
  status: "answered",
  note: "",
  records: [],
  records_read: 0,
  suggestions: [],
  left_out: 0,
  withheld: 0,
  mode: "self_hosted",
  model: "local-model",
  left_installation: false,
  masked: 0,
  tool_calls: 0,
  ...over,
});

const QUESTION = message({ id: "q1", role: "user", status: "", text: "Which findings were never retested?", model: "" });
const ANSWER = message({
  id: "a1",
  text: `One was never retested: [finding:${F1}].`,
  records: [
    { kind: "scan", id: S1, label: "Scan of 4 Dec", cited: false },
    { kind: "finding", id: F1, label: "SQL injection in /search", cited: true },
    { kind: "target", id: T1, label: "Shop", cited: false },
  ],
  records_read: 3,
  tool_calls: 2,
  masked: 1,
});

const conversation = (over: Partial<AskConversation> = {}): AskConversation => ({
  id: "c1",
  project_id: "p1",
  target_id: null,
  title: "Which findings were never retested?",
  questions: 1,
  created_at: "2026-12-10T10:00:00Z",
  updated_at: "2026-12-10T10:00:00Z",
  messages: [QUESTION, ANSWER],
  ...over,
});

const PREVIEW: AskPreview = {
  state: "ready",
  says: "",
  setting: "",
  model_called: true,
  mode: "self_hosted",
  model: "local-model",
  leaves_installation: false,
  design_withheld: false,
  system: "Answer only from what the tools return.",
  history: [],
  user: "Project: Q4 Assessment\n\nQuestion: Which findings are open?",
  tools: [
    { name: "list_findings", description: "" },
    { name: "get_finding", description: "" },
  ],
  turns_at_most: 8,
  tool_calls_at_most: 24,
  redaction: { auth_header: 1 },
};

function Where() {
  const at = useLocation();
  return <div data-testid="where">{at.pathname + at.search}</div>;
}

type Handler = (method: string, path: string, body: unknown) => unknown;

/** The panel over an API that says Ask is ready and nothing was asked yet,
 *  then whatever `over` answers first. Returns the calls and the bodies sent. */
function serve(
  over: Handler = () => undefined,
  {
    permissions = ["ai:propose"],
    url = "/projects/p1?tab=ask",
    targetId,
  }: { permissions?: string[]; url?: string; targetId?: string } = {},
) {
  const sent: Record<string, unknown> = {};
  const calls = stubApi((method, path, body) => {
    if (method !== "GET") sent[`${method} ${path}`] = body;
    const custom = over(method, path, body);
    if (custom !== undefined) return custom;
    if (method !== "GET") return undefined;
    if (path.startsWith("/ai/ask/status?")) return READY;
    if (path.startsWith("/ai/ask/conversations?")) return [];
    return undefined;
  });
  renderApp(
    <>
      <Where />
      <AskPanel projectId="p1" targetId={targetId} />
    </>,
    { permissions, url },
  );
  return { calls, sent };
}

describe("the Ask panel", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says which model answers and that what it reads stays, before anything is asked", async () => {
    const { calls } = serve();
    expect(await screen.findByText("Ask about this project")).toBeInTheDocument();
    expect(screen.getByText("local-model")).toBeInTheDocument();
    expect(screen.getByText("Stays in this installation")).toBeInTheDocument();
    expect(screen.queryByText("Design document withheld")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Ask" })).toBeDisabled();
    expect(await screen.findByText("Nothing asked here yet.")).toBeInTheDocument();
    expect(calls).toContain("GET /ai/ask/status?project_id=p1");
    expect(calls).toContain("GET /ai/ask/conversations?project_id=p1");
    // Nothing is sent to a model, or prepared for one, by opening the tab.
    expect(calls.some((c) => c.startsWith("POST"))).toBe(false);
  });

  it("says when what the model reads leaves the installation and the design document is held back", async () => {
    serve((_m, path) =>
      path.startsWith("/ai/ask/status?")
        ? { ...READY, mode: "anthropic", model: "hosted-model", leaves_installation: true, design_withheld: true }
        : undefined,
    );
    expect(await screen.findByText("Leaves this installation")).toBeInTheDocument();
    expect(screen.getByText("Design document withheld")).toBeInTheDocument();
  });

  it("asks, and shows the answer with the records it was read from, the ones it names first", async () => {
    const { sent } = serve((method, path) =>
      method === "POST" && path === "/ai/ask" ? conversation() : undefined,
    );
    const box = await screen.findByLabelText("Question");
    await userEvent.type(box, "Which findings were never retested?");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));

    const turn = within(await screen.findByRole("list", { name: "Conversation" }));
    expect(await turn.findByText("Which findings were never retested?")).toBeInTheDocument();
    // The reference in the answer is the record's name, linked to its page.
    const inline = turn.getAllByRole("link", { name: "SQL injection in /search" })[0]!;
    expect(inline).toHaveAttribute("href", `/findings/${F1}`);
    expect(turn.queryByText(new RegExp(F1))).not.toBeInTheDocument();
    const read = within(turn.getByRole("list", { name: "Records read" }));
    expect(read.getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual([
      `/findings/${F1}`,
      `/scans/${S1}`,
      `/targets/${T1}`,
    ]);
    for (const fact of ["local-model", "Stayed in this installation", "2 readings", "1 value masked"]) {
      expect(turn.getByText(fact)).toBeInTheDocument();
    }
    expect(sent["POST /ai/ask"]).toEqual({
      project_id: "p1",
      target_id: null,
      conversation_id: null,
      question: "Which findings were never retested?",
    });
    // The conversation is in the address; the box is ready for the next question.
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=ask&conversation=c1");
    expect(screen.getByLabelText("Next question")).toHaveValue("");
  });

  it("asks the next question in the open conversation", async () => {
    const { sent } = serve(
      (method, path) => {
        if (method === "GET" && path === "/ai/ask/conversations/c1") return conversation();
        if (method === "POST" && path === "/ai/ask") return conversation({ questions: 2 });
        return undefined;
      },
      { url: "/projects/p1?tab=ask&conversation=c1" },
    );
    await userEvent.type(await screen.findByLabelText("Next question"), "And since the last scan?");
    await userEvent.keyboard("{Control>}{Enter}{/Control}");
    await vi.waitFor(() =>
      expect(sent["POST /ai/ask"]).toMatchObject({ conversation_id: "c1", question: "And since the last scan?" }),
    );
  });

  it("asks about the target on a target's page", async () => {
    const { calls, sent } = serve(
      (method, path) => (method === "POST" && path === "/ai/ask" ? conversation({ target_id: "t1" }) : undefined),
      { targetId: "t1", url: "/targets/t1?tab=ask" },
    );
    expect(await screen.findByText("Ask about this target")).toBeInTheDocument();
    expect(calls).toContain("GET /ai/ask/conversations?project_id=p1&target_id=t1");
    await userEvent.type(screen.getByLabelText("Question"), "What was not tested?");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));
    await vi.waitFor(() => expect(sent["POST /ai/ask"]).toMatchObject({ project_id: "p1", target_id: "t1" }));
  });

  it("says there is no answer, and why in RiftScope's own words, when a model gave none", async () => {
    serve(
      (method, path) =>
        method === "GET" && path === "/ai/ask/conversations/c1"
          ? conversation({
              messages: [
                QUESTION,
                message({ id: "a1", status: "stopped", note: "Nothing was answered: too many readings. Ask about less at once." }),
              ],
            })
          : undefined,
      { url: "/projects/p1?tab=ask&conversation=c1" },
    );
    expect(await screen.findByText("No answer.")).toBeInTheDocument();
    expect(screen.getByText("Nothing was answered: too many readings. Ask about less at once.")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Records read" })).not.toBeInTheDocument();
  });

  it("says that a claim was left out of an answer", async () => {
    serve(
      (method, path) =>
        method === "GET" && path === "/ai/ask/conversations/c1"
          ? conversation({
              messages: [
                QUESTION,
                message({
                  id: "a1",
                  text: "Nothing else is open.",
                  left_out: 1,
                  note: "One claim was left out: it named a record that was not read.",
                }),
              ],
            })
          : undefined,
      { url: "/projects/p1?tab=ask&conversation=c1" },
    );
    expect(await screen.findByText("Nothing else is open.")).toBeInTheDocument();
    expect(screen.getByText("One claim was left out: it named a record that was not read.")).toBeInTheDocument();
    expect(screen.getByText("1 claim left out")).toBeInTheDocument();
  });

  it("offers what an answer suggests as a button that asks for an ordinary proposal", async () => {
    const suggested = conversation({
      messages: [
        QUESTION,
        { ...ANSWER, suggestions: [{ agent: "triage", subject_type: "finding", subject_id: F1, label: "SQL injection in /search" }] },
      ],
    });
    const { calls, sent } = serve(
      (method, path) => {
        if (method === "GET" && path === "/ai/ask/conversations/c1") return suggested;
        if (method === "POST" && path === "/ai/proposals") return { id: "ap1", status: "pending" };
        return undefined;
      },
      { url: "/projects/p1?tab=ask&conversation=c1" },
    );
    const list = within(await screen.findByRole("list", { name: "Suggested proposals" }));
    // Showing the answer proposed nothing.
    expect(calls).not.toContain("POST /ai/proposals");
    await userEvent.click(list.getByRole("button", { name: "Propose a rating: SQL injection in /search" }));
    await vi.waitFor(() => expect(sent["POST /ai/proposals"]).toEqual({ agent: "triage", subject_id: F1 }));
    expect(await list.findByText(/Proposed for SQL injection in \/search/)).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Approvals" })).toHaveAttribute("href", "/approvals");
    expect(list.queryByRole("button")).not.toBeInTheDocument();
  });

  it("shows what a question would send only when asked to, without asking a model", async () => {
    const { calls, sent } = serve((method, path) =>
      method === "POST" && path === "/ai/ask/preview" ? PREVIEW : undefined,
    );
    await userEvent.type(await screen.findByLabelText("Question"), "Which findings are open?");
    expect(calls).not.toContain("POST /ai/ask/preview");
    await userEvent.click(screen.getByRole("button", { name: "See what a question sends" }));
    expect(
      await screen.findByText("This is sent to the model inside this installation. It does not leave your network."),
    ).toBeInTheDocument();
    expect(screen.getByText(/1 value masked: auth header 1\./)).toBeInTheDocument();
    expect(screen.getByLabelText("The question, and where it is asked, for the model")).toHaveTextContent(
      "Question: Which findings are open?",
    );
    expect(screen.getByLabelText("Tools the model may read with, for the model")).toHaveTextContent("list_findings");
    expect(screen.getByLabelText("Standing instructions, for the model")).toHaveTextContent(
      "Answer only from what the tools return.",
    );
    await vi.waitFor(() =>
      expect(sent["POST /ai/ask/preview"]).toEqual({
        project_id: "p1",
        target_id: null,
        conversation_id: null,
        question: "Which findings are open?",
      }),
    );
    expect(calls).not.toContain("POST /ai/ask");
  });

  it("says inline why a question was not taken", async () => {
    serve((method, path) =>
      method === "POST" && path === "/ai/ask"
        ? apiError(429, "You asked 60 questions in the last hour. Ask again later.")
        : undefined,
    );
    await userEvent.type(await screen.findByLabelText("Question"), "And now?");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByText("You asked 60 questions in the last hour. Ask again later.")).toBeInTheDocument();
    // What was typed is kept for another try.
    expect(screen.getByLabelText("Question")).toHaveValue("And now?");
  });

  it("shows the state it is in after a question was refused because a setting changed", async () => {
    let refused = false;
    serve((method, path) => {
      if (method === "POST" && path === "/ai/ask") {
        refused = true;
        return apiError(409, {
          code: "ask_unavailable",
          state: "cap",
          message: "this month's token cap is reached",
          setting: "the monthly token cap in AI settings",
        });
      }
      if (path.startsWith("/ai/ask/status?") && refused) {
        return stands("cap", "this month's token cap is reached", "the monthly token cap in AI settings");
      }
      return undefined;
    });
    await userEvent.type(await screen.findByLabelText("Question"), "And now?");
    await userEvent.click(screen.getByRole("button", { name: "Ask" }));
    expect(await screen.findByText("This month's cap is used up")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });

  describe("where no model answers", () => {
    it("says that no model is configured, which setting would change it, and links there for who may", async () => {
      serve(
        (_m, path) =>
          path.startsWith("/ai/ask/status?")
            ? stands("no_model", "the built-in proposer answers here, and it cannot answer a question", "the model in AI settings")
            : undefined,
        { permissions: ["ai:propose", "system:manage"] },
      );
      expect(await screen.findByText("No model is configured to answer questions")).toBeInTheDocument();
      expect(
        screen.getByText("the built-in proposer answers here, and it cannot answer a question."),
      ).toBeInTheDocument();
      expect(screen.getByText("Changed in: the model in AI settings.")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "AI settings" })).toHaveAttribute("href", "/admin/ai-settings");
      expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
      expect(screen.queryByText("Answered by")).not.toBeInTheDocument();
    });

    it("names the setting without a link for someone who may not change it", async () => {
      serve((_m, path) =>
        path.startsWith("/ai/ask/status?")
          ? stands("level", "the AI level is Less: a model only plans", "the AI level in AI settings")
          : undefined,
      );
      expect(await screen.findByText("The AI level is below Half")).toBeInTheDocument();
      expect(screen.getByText("Changed in: the AI level in AI settings.")).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "AI settings" })).not.toBeInTheDocument();
    });

    it("points to the project's own settings where the project's level is the one too low", async () => {
      serve(
        (_m, path) =>
          path.startsWith("/ai/ask/status?")
            ? stands("project_level", "this project's AI level is Less", "the AI level in this project's settings")
            : undefined,
        { permissions: ["ai:propose", "projects:manage"] },
      );
      expect(await screen.findByText("This project's AI level is below Half")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Project settings" })).toHaveAttribute(
        "href",
        "/projects/p1?tab=settings",
      );
    });

    it("is one line that names the edition where the licence has no models", async () => {
      serve((_m, path) => {
        if (path === "/system/entitlements") return entitlements("standard");
        if (path.startsWith("/ai/ask/status?")) return stands("not_licensed", "this edition has no models", "the licence");
        return undefined;
      });
      expect(await screen.findByText("Answers by a model are not in this edition")).toBeInTheDocument();
      expect(await screen.findByText("Answers by a model need Professional.")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Licensing" })).toHaveAttribute("href", "/admin/licensing");
      expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    });

    it("says that the month's cap is used up, and keeps earlier answers readable", async () => {
      serve(
        (method, path) => {
          if (path.startsWith("/ai/ask/status?")) {
            return stands("cap", "this month's token cap is reached", "the monthly token cap in AI settings");
          }
          if (method === "GET" && path === "/ai/ask/conversations/c1") return conversation();
          return undefined;
        },
        { url: "/projects/p1?tab=ask&conversation=c1" },
      );
      expect(await screen.findByText("This month's cap is used up")).toBeInTheDocument();
      expect(screen.getByText("this month's token cap is reached.")).toBeInTheDocument();
      expect(await screen.findByText("Which findings were never retested?")).toBeInTheDocument();
      expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    });
  });

  it("says that Ask could not be loaded, and tries again", async () => {
    let failed = false;
    serve((_m, path) => {
      if (!path.startsWith("/ai/ask/status?") || failed) return undefined;
      failed = true;
      return apiError(500, "The server could not say");
    });
    expect(await screen.findByText("Couldn't load Ask")).toBeInTheDocument();
    expect(screen.getByText("The server could not say")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Retry|Try again/ }));
    expect(await screen.findByLabelText("Question")).toBeInTheDocument();
  });

  it("lists this person's earlier conversations, and opens one", async () => {
    const { calls } = serve((method, path) => {
      if (method !== "GET") return undefined;
      if (path.startsWith("/ai/ask/conversations?")) {
        return [
          { ...conversation(), messages: undefined },
          { ...conversation({ id: "c2", title: "What changed since the last scan?", questions: 3 }), messages: undefined },
        ];
      }
      if (path === "/ai/ask/conversations/c2") {
        return conversation({
          id: "c2",
          messages: [{ ...QUESTION, text: "What changed since the last scan?" }, message({ id: "a2", text: "Two findings are new." })],
        });
      }
      return undefined;
    });
    const list = within(await screen.findByRole("list", { name: "Your conversations" }));
    expect(list.getByText("1 question", { exact: false })).toBeInTheDocument();
    expect(list.getByText("3 questions", { exact: false })).toBeInTheDocument();
    expect(calls).not.toContain("GET /ai/ask/conversations/c2");
    await userEvent.click(list.getByRole("button", { name: /What changed since the last scan\?/ }));
    expect(await screen.findByText("Two findings are new.")).toBeInTheDocument();
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=ask&conversation=c2");
    expect(list.getByRole("button", { name: /What changed since the last scan\?/ })).toHaveAttribute(
      "aria-current",
      "true",
    );
    // A new conversation leaves the open one.
    await userEvent.click(screen.getByRole("button", { name: "New conversation" }));
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/projects\/p1\?tab=ask$/);
    expect(await screen.findByText("Ask about this project")).toBeInTheDocument();
  });

  it("deletes the open conversation, after asking", async () => {
    const { calls } = serve(
      (method, path) => {
        if (method === "GET" && path === "/ai/ask/conversations/c1") return conversation();
        if (method === "DELETE" && path === "/ai/ask/conversations/c1") return new Response(null, { status: 204 });
        return undefined;
      },
      { url: "/projects/p1?tab=ask&conversation=c1" },
    );
    await userEvent.click(await screen.findByRole("button", { name: "Delete…" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Delete this conversation?" }));
    expect(calls).not.toContain("DELETE /ai/ask/conversations/c1");
    await userEvent.click(dialog.getByRole("button", { name: "Delete conversation" }));
    await vi.waitFor(() => expect(calls).toContain("DELETE /ai/ask/conversations/c1"));
    await vi.waitFor(() => expect(screen.getByTestId("where")).toHaveTextContent(/^\/projects\/p1\?tab=ask$/));
  });

  it("says that a conversation is not here when it is gone or somebody else's", async () => {
    serve(undefined, { url: "/projects/p1?tab=ask&conversation=zz" });
    expect(await screen.findByText("That conversation is not here")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Start a new one" }));
    expect(screen.getByTestId("where")).toHaveTextContent(/^\/projects\/p1\?tab=ask$/);
    expect(await screen.findByText("Ask about this project")).toBeInTheDocument();
  });
});
