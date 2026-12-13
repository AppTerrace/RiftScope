/* Ask, apart from the screen: an answer's text cut into words and the records
   it names, where each record's page is, and what stands under an answer. */
import { describe, expect, it } from "vitest";

import type { AskMessage, AskRecord } from "@/lib/types_ext";
import { answerFacts, pieces, recordPath, settingPage, suggestionAction, turns } from "./ask";

const F1 = "11111111-1111-4111-8111-111111111111";
const S1 = "22222222-2222-4222-8222-222222222222";
const NOT_READ = "99999999-9999-4999-8999-999999999999";

const finding: AskRecord = { kind: "finding", id: F1, label: "SQL injection in /search", cited: true };
const scan: AskRecord = { kind: "scan", id: S1, label: "Scan of 4 Dec", cited: false };

const message = (over: Partial<AskMessage> = {}): AskMessage => ({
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

describe("an answer's text", () => {
  it("is its words, with each reference replaced by the record it names", () => {
    expect(pieces(`One is open: [finding:${F1}]. It came from [scan: ${S1} ].`, [finding, scan])).toEqual([
      { text: "One is open: " },
      { record: finding },
      { text: ". It came from " },
      { record: scan },
      { text: "." },
    ]);
  });

  it("finds a record whatever the case of its id", () => {
    expect(pieces(`[finding:${F1.toUpperCase()}]`, [finding])).toEqual([{ record: finding }]);
  });

  it("recognizes a wrapped reference without changing nearby notes or times", () => {
    const prefix = "[Project notes] at [12:30] ";
    expect(pieces(`${prefix}[finding:\n ${F1}\r\n]`, [finding])).toEqual([
      { text: prefix },
      { record: finding },
    ]);
  });

  it("never makes a link of a reference to a record that is not among those read", () => {
    expect(pieces(`See [finding:${NOT_READ}].`, [finding])).toEqual([
      { text: "See " },
      { text: "finding" },
      { text: "." },
    ]);
  });

  it("leaves brackets that are not a reference as they are", () => {
    const text = "The header [sic] and [finding:not-an-id] stay.";
    expect(pieces(text, [finding])).toEqual([{ text }]);
  });
});

describe("a record's page", () => {
  it("is the record's own, and a pentest's is on its target", () => {
    expect(recordPath({ kind: "finding", id: "f" })).toBe("/findings/f");
    expect(recordPath({ kind: "scan", id: "s" })).toBe("/scans/s");
    expect(recordPath({ kind: "target", id: "t" })).toBe("/targets/t");
    expect(recordPath({ kind: "project", id: "p" })).toBe("/projects/p");
    expect(recordPath({ kind: "pentest", id: "e", target_id: "t" })).toBe("/targets/t?tab=runs");
  });

  it("is nowhere for a pentest whose target is not known", () => {
    expect(recordPath({ kind: "pentest", id: "e" })).toBeNull();
  });
});

describe("what stands under an answer", () => {
  it("is the model, where what it read went, and how much it read", () => {
    expect(answerFacts(message({ tool_calls: 3 }))).toEqual([
      "local-model",
      "Stayed in this installation",
      "3 readings",
    ]);
  });

  it("counts what was masked, held back and left out, and only then", () => {
    expect(
      answerFacts(
        message({ model: "hosted-model", left_installation: true, tool_calls: 1, masked: 2, withheld: 1, left_out: 1 }),
      ),
    ).toEqual([
      "hosted-model",
      "Left this installation",
      "1 reading",
      "2 values masked",
      "1 part of the design withheld",
      "1 claim left out",
    ]);
  });
});

describe("a conversation's turns", () => {
  it("pair each question with what came of it, and a question still waiting with nothing", () => {
    const q1 = message({ id: "q1", role: "user", status: "" });
    const a1 = message({ id: "a1" });
    const q2 = message({ id: "q2", role: "user", status: "" });
    expect(turns([q1, a1, q2])).toEqual([
      { question: q1, answer: a1 },
      { question: q2, answer: null },
    ]);
  });

  it("drop an answer that has no question", () => {
    expect(turns([message({ id: "a0" })])).toEqual([]);
  });
});

describe("the setting behind a state", () => {
  it("is on the installation's AI settings, the licence's page or the project's own", () => {
    expect(settingPage("no_model", "p1")).toMatchObject({ to: "/admin/ai-settings", permission: "system:manage" });
    expect(settingPage("level", "p1")).toMatchObject({ to: "/admin/ai-settings" });
    expect(settingPage("cap", "p1")).toMatchObject({ to: "/admin/ai-settings" });
    expect(settingPage("not_licensed", "p1")).toMatchObject({ to: "/admin/licensing" });
    expect(settingPage("project_level", "p1")).toEqual({
      to: "/projects/p1?tab=settings",
      label: "Project settings",
      permission: "projects:manage",
    });
  });

  it("is no page for a setting of the server itself", () => {
    expect(settingPage("disabled", "p1")).toBeNull();
    expect(settingPage("ready", "p1")).toBeNull();
  });
});

describe("a suggestion's button", () => {
  it("names the proposal it would ask for", () => {
    const s = { subject_type: "finding", subject_id: F1, label: "x" };
    expect(suggestionAction({ ...s, agent: "triage" })).toBe("Propose a rating");
    expect(suggestionAction({ ...s, agent: "remediation" })).toBe("Propose fix advice");
    expect(suggestionAction({ ...s, agent: "round_designer" })).toBe("Propose the next round");
    expect(suggestionAction({ ...s, agent: "reporter" })).toBe("Propose");
  });
});
