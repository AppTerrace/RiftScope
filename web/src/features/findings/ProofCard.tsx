import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Download, FileSearch } from "lucide-react";
import { useState } from "react";

import { Button, InfoTip } from "@/components/ui";
import { api } from "@/lib/api";
import type { Finding, FindingExchange, FindingProof } from "@/lib/types";

/** What each kept exchange is to its finding, in a tester's words. */
const ROLE: Record<FindingExchange["role"], string> = {
  proof: "Showed the finding",
  compared: "Compared with",
  observed: "The check's last request here",
  retest: "Retest",
};

type Part = "request" | "answer" | "curl";
const PARTS: [Part, string][] = [
  ["request", "Request"],
  ["answer", "Answer"],
  ["curl", "curl"],
];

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
  const text = part === "request" ? requestText(ex) : part === "answer" ? answerText(ex) : ex.curl;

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
 *  took where the project keeps screenshots. */
export function ProofCard({ finding: f }: { finding: Pick<Finding, "id"> }) {
  const proof = useQuery({
    queryKey: ["finding-proof", f.id],
    queryFn: () => api.get<FindingProof>(`/findings/${f.id}/proof`),
  });
  const kept = proof.data?.exchanges ?? [];
  const shot = proof.data?.screenshot ?? null;
  if (proof.isLoading || proof.isError || (kept.length === 0 && !shot)) return null;

  return (
    <section aria-label="Proof" className="rounded-[var(--radius-md)] border border-border p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <FileSearch className="size-3.5 text-fg-muted" aria-hidden />
          <span className="label-mono">Proof</span>
          <InfoTip label="About Proof">
            What the scan sent and what it was answered. Sessions and secrets are masked: to send a request again,
            put your own session in the masked place.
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
      {kept.length > 0 && (
        <ul aria-label="Requests kept" className="mt-2 space-y-2">
          {kept.map((ex) => (
            <Exchange key={ex.id} exchange={ex} />
          ))}
        </ul>
      )}
      {shot && (
        <figure className="mt-2">
          <img
            src={`/api/findings/${f.id}/screenshot`}
            alt="The page as the scan's browser showed it"
            className="max-w-full rounded-[var(--radius-sm)] border border-border"
          />
          <figcaption className="mt-1 text-xs text-fg-subtle">
            The page as the scan's browser showed it. Password fields and the scan's own session were blanked before
            the picture was taken.
          </figcaption>
        </figure>
      )}
    </section>
  );
}
