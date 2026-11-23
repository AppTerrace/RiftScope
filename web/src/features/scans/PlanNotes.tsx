import { AlertTriangle, Check, Minus } from "lucide-react";
import { useState } from "react";

import { cn } from "@/lib/cn";

/** What a plan says of itself, for whoever is asked to approve it. The API
 *  writes each note as a sentence or a few ("Crawl included: up to 30 pages…
 *  The browser sends nothing by itself…"); here each is shown as its topic,
 *  its first sentence, and the rest a click away. What changes the target is
 *  put first and marked; what the plan leaves out is listed last, apart. */
export function PlanNotes({
  notes,
  className,
  first = 5,
}: {
  notes: string[];
  className?: string;
  /** How many are shown before "Show all": what changes the target always is. */
  first?: number;
}) {
  const [all, setAll] = useState(false);
  const read = notes.map(readNote);
  const warnings = read.filter((n) => n.kind === "warning");
  const doing = read.filter((n) => n.kind === "does");
  const leftOut = read.filter((n) => n.kind === "left-out");
  const listed = [...warnings, ...doing];
  const shown = all ? listed : listed.slice(0, Math.max(first, warnings.length));
  const hidden = listed.length - shown.length + (all ? 0 : leftOut.length);
  return (
    <div className={cn("space-y-2", className)}>
      <ul aria-label="Plan notes" className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        {shown.map((n) => (
          <Note key={n.text} note={n} />
        ))}
      </ul>
      {hidden > 0 && (
        <button
          type="button"
          onClick={() => setAll(true)}
          className="text-xs text-fg-subtle underline-offset-2 hover:text-fg hover:underline"
        >
          Show all {listed.length + leftOut.length} notes
        </button>
      )}
      {all && leftOut.length > 0 && (
        <div>
          <div className="label-mono mb-1">Not in this plan</div>
          <ul aria-label="Left out of this plan" className="space-y-0.5">
            {leftOut.map((n) => (
              <li key={n.text} className="flex items-start gap-1.5 text-xs text-fg-subtle">
                <Minus className="mt-0.5 size-3 shrink-0" />
                <span>
                  {n.topic && <span className="text-fg-muted">{n.topic.replace(/\s*not included$/i, "")}: </span>}
                  {[n.summary, n.rest].filter(Boolean).join(" ")}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function Note({ note: n }: { note: ReadNote }) {
  const [open, setOpen] = useState(false);
  const warning = n.kind === "warning";
  const Icon = warning ? AlertTriangle : Check;
  return (
    <li className={cn("flex items-start gap-2 px-2.5 py-2 text-xs", warning && "bg-danger/5")}>
      <Icon className={cn("mt-0.5 size-3.5 shrink-0", warning ? "text-danger" : "text-accent-text")} />
      <div className="min-w-0">
        {n.topic && <div className={cn("font-medium", warning ? "text-danger" : "text-fg")}>{n.topic}</div>}
        <div className="text-fg-muted">{n.summary}</div>
        {n.rest && open && <p className="mt-1 text-fg-muted">{n.rest}</p>}
        {n.rest && (
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="mt-0.5 text-fg-subtle underline-offset-2 hover:text-fg hover:underline"
          >
            {open ? "Less" : "More"}
          </button>
        )}
      </div>
    </li>
  );
}

type ReadNote = {
  text: string;
  topic: string;
  summary: string;
  rest: string;
  kind: "warning" | "does" | "left-out";
};

// Words the API writes in capitals for what a plan does to the target.
const WARNING = /\bDESTRUCTIVE\b|\b(?:ARE|IS) SENT\b|\bIS MADE\b|\bSTAYS\b|\bAN ACTIVE SCAN\b/;
const LEFT_OUT = /\bnot included$|^not (?:run|sent|listed)\b/i;

/** A note as topic, first sentence and the rest. */
function readNote(text: string): ReadNote {
  let topic = "";
  let body = text.trim();
  // "Topic: …" or "Topic — …", where the topic is short and not a sentence.
  const head = body.match(/^([^:.—]{2,80}?)(?::\s+| — )(.+)$/s);
  if (head) {
    topic = head[1]!.trim();
    body = head[2]!.trim();
  }
  body = body.charAt(0).toUpperCase() + body.slice(1);
  const [summary, rest] = firstSentence(body);
  const kind = WARNING.test(text) ? "warning" : LEFT_OUT.test(topic) ? "left-out" : "does";
  return { text, topic, summary, rest, kind };
}

/** The first sentence of ``text`` and what follows it. A long first sentence
 *  is cut at its first clause (";" or " — ") instead, so a summary stays a
 *  line or two. */
function firstSentence(text: string): [string, string] {
  const sentence = text.match(/^(.{20,}?[.!?])\s+(?=[A-Z(])/s);
  let cut = sentence ? sentence[1]!.length : text.length;
  if (cut > 180) {
    const clause = text.slice(30, 180).search(/; | — /);
    if (clause >= 0) cut = 30 + clause;
  }
  const summary = text.slice(0, cut).replace(/[;,]\s*$/, "").trim();
  let rest = text.slice(cut).replace(/^\s*(?:;|—)\s*/, "").trim();
  if (rest) rest = rest.charAt(0).toUpperCase() + rest.slice(1);
  return [summary, rest];
}
