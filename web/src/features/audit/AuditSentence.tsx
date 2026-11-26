import { useState } from "react";
import { Link } from "react-router-dom";

import { cn } from "@/lib/cn";
import type { AuditSentence, Piece } from "./describe";

/** Pieces of a sentence: words as they are, names as links to their pages. */
export function Pieces({ pieces }: { pieces: Piece[] }) {
  return (
    <>
      {pieces.map((p, i) =>
        typeof p === "string" ? (
          <span key={i}>{p}</span>
        ) : p.to ? (
          <Link key={i} to={p.to} className="font-medium text-fg hover:underline">
            {p.text}
          </Link>
        ) : (
          <span key={i} className="font-medium text-fg">
            {p.text}
          </span>
        ),
      )}
    </>
  );
}

/** "Maya Okafor approved the full scan of Patient portal"; without `who`,
 *  "Approved the full scan of Patient portal" (a table that names the actor in
 *  its own column). */
export function SentenceView({ sentence, who = true }: { sentence: AuditSentence; who?: boolean }) {
  const [first, ...rest] = sentence.did;
  const opening =
    !who && typeof first === "string" ? [first.charAt(0).toUpperCase() + first.slice(1), ...rest] : sentence.did;
  return (
    <span className="[overflow-wrap:anywhere]">
      {who && <span className="font-medium text-fg">{sentence.who} </span>}
      <Pieces pieces={opening} />
    </span>
  );
}

/** How long details may be before they are cut to two lines with "More". */
const LONG = 140;

/** What the entry recorded, cut to two lines until opened: a long detail
 *  never widens the table. */
export function DetailLine({ text, className }: { text: string; className?: string }) {
  const [open, setOpen] = useState(false);
  if (!text) return null;
  const long = text.length > LONG;
  return (
    <div className={cn("mt-0.5 text-xs text-fg-subtle", className)}>
      <p className={cn("font-mono text-2xs [overflow-wrap:anywhere]", long && !open && "line-clamp-2")}>{text}</p>
      {long && (
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
          className="text-2xs font-medium text-fg-muted hover:text-fg hover:underline"
        >
          {open ? "Less" : "More"}
        </button>
      )}
    </div>
  );
}
