import { Check, Copy, Download } from "lucide-react";
import { useState } from "react";

import { Button, InfoTip } from "@/components/ui";
import type { Finding, FindingExchange } from "@/lib/types";
import { useFindingProof } from "./useFindingActions";

/** What each kept exchange is to its finding, in a tester's words. */
const ROLE: Record<FindingExchange["role"], string> = {
  proof: "Showed the finding",
  compared: "Compared with",
  observed: "The check's last request here",
  retest: "Retest",
};

type Part = "request" | "answer" | "curl" | "record";
const PARTS: [Part, string][] = [
  ["request", "Request"],
  ["answer", "Answer"],
  ["curl", "curl"],
  ["record", "Record"],
];

/** A time as the record has it, in UTC to the second. */
function utc(iso: string | null | undefined): string {
  if (!iso) return "not recorded";
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

/** What the record says of itself: when it was sent and stored, its digest,
 *  and whether what is stored still matches it. */
function recordText(ex: FindingExchange): string {
  const lines = [`Sent: ${utc(ex.sent_at)}`, `Stored: ${utc(ex.created_at)}`];
  if (ex.superseded_at) lines.push(`Superseded: ${utc(ex.superseded_at)}`);
  if (ex.digest) {
    lines.push(`Digest (${ex.digest_alg}): ${ex.digest}`);
    lines.push(
      ex.digest_origin === "migration"
        ? "Digest taken: at an upgrade, after the record was stored"
        : "Digest taken: when the record was stored",
    );
    lines.push(
      ex.intact === false
        ? "Stored record: DOES NOT MATCH the digest"
        : ex.intact
          ? "Stored record: matches the digest"
          : "Stored record: not checked",
    );
  } else {
    lines.push("Digest: none");
  }
  return lines.join("\n");
}

function requestText(ex: FindingExchange): string {
  const head = [`${ex.method} ${ex.url}`, ...ex.request_headers.map(([name, value]) => `${name}: ${value}`)];
  const cut = ex.request_body_cut ? `\n… cut: ${ex.request_body_bytes} bytes were sent` : "";
  return head.join("\n") + (ex.request_body ? `\n\n${ex.request_body}${cut}` : "");
}

function answerText(ex: FindingExchange): string {
  const head = [
    `HTTP ${ex.status}`,
    ...ex.response_headers.flatMap(([name, value]) => value.split("\n").map((line) => `${name}: ${line}`)),
  ];
  const cut = ex.response_body_cut ? `\n… cut: the answer was ${ex.response_body_bytes} characters long` : "";
  return head.join("\n") + (ex.response_body ? `\n\n${ex.response_body}${cut}` : "");
}

function Exchange({ exchange: ex }: { exchange: FindingExchange }) {
  const [part, setPart] = useState<Part>("request");
  const [copied, setCopied] = useState(false);
  const text =
    part === "request"
      ? requestText(ex)
      : part === "answer"
        ? answerText(ex)
        : part === "curl"
          ? ex.curl
          : recordText(ex);

  const copy = async () => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <li className="rounded-[var(--radius-md)] border border-border">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-1.5">
        <span className="text-xs text-fg">
          {ROLE[ex.role]}
          {ex.who && <span className="text-fg-muted"> · sent as {ex.who}</span>}
          {ex.note && <span className="text-fg-muted"> · {ex.note}</span>}
          {ex.intact === false && <span className="font-medium text-danger"> · Changed after it was stored</span>}
        </span>
        <span className="font-mono text-xs text-fg-muted tabular-nums">
          {ex.method} → {ex.status} · {ex.elapsed_ms} ms
        </span>
      </div>
      <div className="flex items-center justify-between gap-2 px-3 pt-2">
        <div role="tablist" aria-label="Part of the exchange" className="flex gap-1">
          {PARTS.map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={part === key}
              onClick={() => setPart(key)}
              className={
                "rounded-[var(--radius-sm)] px-2 py-0.5 text-xs " +
                (part === key ? "bg-bg-subtle text-fg" : "text-fg-muted hover:text-fg")
              }
            >
              {label}
            </button>
          ))}
        </div>
        <Button size="sm" onClick={copy} aria-label={`Copy the ${part}`}>
          {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <pre className="m-3 mt-2 max-h-56 overflow-auto rounded-[var(--radius-sm)] bg-bg-subtle p-2.5 font-mono text-xs whitespace-pre-wrap text-fg-muted">
        {text}
      </pre>
    </li>
  );
}

/** The requests a scan sent and the answers it got that showed this finding,
 *  as they were — sessions and secrets masked before they were stored — with
 *  each as a command to send it again, and the picture the scan's browser
 *  took where the project keeps screenshots. Nothing when nothing was kept. */
export function ProofCard({ finding: f }: { finding: Pick<Finding, "id"> }) {
  const proof = useFindingProof(f.id);
  const kept = proof.data?.exchanges ?? [];
  const earlier = proof.data?.earlier ?? [];
  const changed = proof.data?.changed ?? 0;
  const shot = proof.data?.screenshot ?? null;
  if (proof.isLoading || proof.isError || (kept.length === 0 && earlier.length === 0 && !shot)) return null;

  return (
    <section aria-label="Proof" className="space-y-2 border-t border-border p-3.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <span className="text-sm font-medium text-fg">Requests kept</span>
          <InfoTip label="About Requests kept">
            What the scan sent and what it was answered. Sessions and secrets are masked: to send a request again,
            put your own session in the masked place. Each record has a digest taken when it was stored and is
            checked against it every time it is read; Record shows the digest and when the request was sent.
          </InfoTip>
        </div>
        {kept.length > 0 && (
          <Button size="sm" asChild>
            <a href={`/api/findings/${f.id}/proof.har`} download>
              <Download /> HAR
            </a>
          </Button>
        )}
      </div>
      {changed > 0 && (
        <p role="alert" className="flex items-center gap-1.5 text-xs font-medium text-danger">
          {changed} {changed === 1 ? "record no longer matches its digest" : "records no longer match their digest"}
          <InfoTip label="About a record that does not match">
            What is stored is not what was stored when the digest was taken: the record was changed in the database
            afterwards. This is written to the audit log. Do not rely on the record; run the check again.
          </InfoTip>
        </p>
      )}
      {kept.length > 0 && (
        <ul aria-label="Requests kept" className="space-y-2">
          {kept.map((ex) => (
            <Exchange key={ex.id} exchange={ex} />
          ))}
        </ul>
      )}
      {earlier.length > 0 && (
        <details>
          <summary className="cursor-pointer text-xs text-fg-muted">
            Earlier proof ({earlier.length})
            <span className="sr-only"> — kept from scans and retests before the latest</span>
          </summary>
          <ul aria-label="Earlier proof" className="mt-2 space-y-2">
            {earlier.map((ex) => (
              <Exchange key={ex.id} exchange={ex} />
            ))}
          </ul>
        </details>
      )}
      {shot && (
        <figure>
          <img
            src={`/api/findings/${f.id}/screenshot`}
            alt="The page as the scan's browser showed it"
            className="max-w-full rounded-[var(--radius-sm)] border border-border"
          />
          <figcaption className="mt-1 text-xs text-fg-subtle">
            Password fields and the scan's own session were blanked before the picture was taken.
            {shot.intact === false && (
              <span className="font-medium text-danger"> The picture was changed after it was stored.</span>
            )}
          </figcaption>
        </figure>
      )}
    </section>
  );
}
