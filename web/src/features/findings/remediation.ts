/* A finding's fix advice as a request and as a ticket to paste. */
import { api } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Finding, FindingRemediation, ResolutionStack } from "@/lib/types";

/** The advice as plain Markdown, for pasting into a ticket or a chat. */
export function asTicket(f: Finding, r: FindingRemediation): string {
  const where = [f.endpoint, f.param && `(${f.param})`].filter(Boolean).join(" ");
  const lines = [
    `## ${f.title}`,
    "",
    `**Severity:** ${f.severity}${f.cvss4_score > 0 ? ` (CVSS 4.0 ${f.cvss4_score.toFixed(1)})` : ""}  `,
    `**Where:** ${where || "—"}  `,
    [f.cwe, f.cve].filter(Boolean).join(" · "),
    "",
    f.description,
    "",
    `### Fix: ${r.title}`,
    "",
  ];
  if (r.short_term) lines.push(`**Do now:** ${r.short_term}`, "");
  if (r.permanent_fix) lines.push(`**Permanent fix:** ${r.permanent_fix}`, "");
  if (r.code_example) lines.push("```" + r.code_language, r.code_example, "```", "");
  if (r.engine_advice) lines.push(`**Scan engine's advice:** ${r.engine_advice}`, "");
  const checks = r.verify.filter((v) => v.run);
  if (checks.length > 0) {
    lines.push("### Verify the fix", "");
    for (const v of checks) lines.push("```sh", v.run, "```", `Expect: ${v.expect}`, "");
  }
  if (r.references.length > 0) lines.push("### References", "", ...r.references.map((u) => `- ${u}`));
  return lines.filter((l) => l !== undefined).join("\n").replace(/\n{3,}/g, "\n\n").trim() + "\n";
}

/** The advice for a finding, for the target's stack or, with `stack`, another's
 *  (GET /findings/{id}/remediation). */
export function remediationQuery(id: string, stack: ResolutionStack | null = null) {
  return {
    queryKey: ["remediation", id, stack] as const,
    queryFn: () => api.get<FindingRemediation>(`/findings/${id}/remediation${stack ? `?stack=${stack}` : ""}`),
  };
}

/** Copies the finding and its fix as Markdown, and says so. */
export async function copyTicket(f: Finding, r: FindingRemediation) {
  try {
    await navigator.clipboard.writeText(asTicket(f, r));
    toast("Copied as a ticket", { tone: "success", description: "Markdown: the finding, the fix and how to verify it." });
  } catch {
    toast("Couldn't copy", { tone: "error", description: "The browser blocked clipboard access." });
  }
}

/** What a reference link says: the CVE or CWE it is about ("CVE-2021-41773"),
 *  otherwise the site it is on. Two links that would read the same also say
 *  the last part of their path. */
export function referenceLabels(urls: string[]): string[] {
  const own = urls.map((u) => {
    const cve = /CVE-\d{4}-\d{4,}/i.exec(u);
    if (cve) return cve[0].toUpperCase();
    const cwe = /cwe\.mitre\.org\/data\/definitions\/(\d+)/i.exec(u);
    if (cwe) return `CWE-${cwe[1]}`;
    try {
      return new URL(u).hostname.replace(/^www\./, "");
    } catch {
      return u;
    }
  });
  return own.map((label, i) => {
    if (own.indexOf(label) === own.lastIndexOf(label)) return label;
    try {
      const tail = new URL(urls[i]!).pathname.split("/").filter(Boolean).pop();
      return tail ? `${label} · ${decodeURIComponent(tail).replace(/\.html?$/, "")}` : label;
    } catch {
      return label;
    }
  });
}
