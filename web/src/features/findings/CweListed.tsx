import { InfoTip } from "@/components/ui";
import type { Finding } from "@/lib/types";

/** What the list says of an identifier, in the words a person reads. */
const STATE: Record<string, string> = {
  unknown: "Not in the list",
  malformed: "Not a CWE identifier",
  grouping: "A grouping, not a weakness",
  view: "A view of the list, not a weakness",
  deprecated: "Deprecated",
  prohibited: "Not for classifying a vulnerability",
  discouraged: "Discouraged for classifying a vulnerability",
  allowed_with_review: "Allowed, with review",
  allowed: "Allowed",
};

/** What the installed CWE list says of a finding's weakness: its name there,
 *  whether the list allows classifying a vulnerability by it, and which
 *  version of the list said so. Behind a tip beside the identifier: most
 *  readers need the identifier, an assessor needs this. Absent for a finding
 *  with no weakness class. */
export function CweListed({ finding: f }: { finding: Pick<Finding, "cwe" | "cwe_listed"> }) {
  const listed = f.cwe_listed;
  if (!f.cwe || !listed || !listed.state || listed.state === "none") return null;
  return (
    <InfoTip label={`About ${f.cwe}`} title={listed.name || f.cwe} align="start">
      <dl className="space-y-1.5 text-xs">
        <div>
          <dt className="text-fg-muted">CWE List Version {listed.list_version}</dt>
          <dd className="text-fg">{STATE[listed.state] ?? listed.state}</dd>
        </div>
      </dl>
      {listed.why_not && <p className="mt-2 text-xs text-fg-muted [overflow-wrap:anywhere]">{listed.why_not}</p>}
      {listed.why_not && (
        <p className="mt-2 text-xs text-fg-muted">
          Kept as it was filed. A report's table of standards counts the findings whose identifier the list does not
          allow.
        </p>
      )}
    </InfoTip>
  );
}
