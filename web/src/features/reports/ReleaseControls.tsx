import { BadgeCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Badge, Button, CopyField, Dialog, DialogClose, DialogContent, InfoTip } from "@/components/ui";
import { dayTime } from "@/lib/format";
import type { Report } from "@/lib/types";
import { reportFile, useReleaseReport } from "./release";

/** The digest of the file a download hands out, to compare with the file
 *  someone holds. Behind a tip: most readers never need it. */
export function FileDigest({ report: r }: { report: Report }) {
  if (!r.sha256) return null;
  return (
    <InfoTip label={`File digest of ${r.filename}`} title="File digest" align="start">
      <CopyField value={r.sha256} label="SHA-256" wrap />
      <p className="mt-2 text-xs text-fg-muted">
        {r.digest_origin === "migration"
          ? "Taken at an upgrade, after this report was stored."
          : "Taken when this report was generated."}{" "}
        {r.status === "draft" ? "It is of the draft file; the released file has its own. " : ""}
        Each download is checked against it. A copy of the file that gives another value is not this file.
      </p>
      {r.status === "released" && (
        <p className="mt-2 text-xs text-fg-muted">
          <a
            className="font-medium text-fg underline underline-offset-2"
            href={`/api/reports/${r.id}/manifest`}
            download={`${r.filename}.manifest.json`}
          >
            Signed manifest
          </a>
          : this installation's signed statement of which file was released, by whom and when. Hand it over with
          the report.
        </p>
      )}
      <StandardsUsed report={r} />
    </InfoTip>
  );
}

/** Every standard the report used, each in its version, with how many of
 *  the report's findings are mapped to it. Absent on a report from before
 *  that was recorded. */
function StandardsUsed({ report: r }: { report: Report }) {
  const used = r.standards ?? [];
  if (!used.length) return null;
  return (
    <div className="mt-3 border-t border-border pt-2">
      <p className="text-xs font-medium text-fg">Standards and versions</p>
      <ul className="mt-1 space-y-0.5 text-xs text-fg-muted">
        {used.map((s) => (
          <li key={`${s.standard} ${s.version}`} className="flex justify-between gap-3">
            <span>
              {s.title}
              {s.counted_by && " · its Top 10 table counts by this"}
            </span>
            {typeof s.findings === "number" && (
              <span className="shrink-0 tabular-nums">
                {s.findings}
                {s.computed ? ` + ${s.computed} worked out` : ""}
              </span>
            )}
          </li>
        ))}
      </ul>
      <p className="mt-1.5 text-xs text-fg-muted">
        As stored when this report was generated; the numbers are its findings mapped to each. The report's own
        file lists where each list was read.
      </p>
    </div>
  );
}

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Why a draft is not released as it stands: findings of its body that
 *  nobody signed off, or that have nothing on record behind them. Said in
 *  two words beside the status; what to do about it is behind the tip. */
export function HeldBack({ report: r }: { report: Report }) {
  const held = r.held;
  if (!held || r.status !== "draft" || r.superseded) return null;
  const parts = [
    held.sign_off ? count(held.sign_off, "finding not signed off", "findings not signed off") : "",
    held.evidence ? count(held.evidence, "finding with no evidence", "findings with no evidence") : "",
  ].filter(Boolean);
  const said = held.regenerate ? "Generate again to release" : parts.join(" · ");
  return (
    <span className="inline-flex items-center gap-1 text-xs text-fg-muted">
      {said}
      <InfoTip label={`Why ${r.filename} is not released`} title="Held back from release" align="start">
        <p className="text-xs text-fg-muted">
          {held.regenerate
            ? "This draft was generated before findings were signed off one by one, so it does not say which of its findings a person vouched for. Generate the report again and release that version."
            : "A report's body takes findings that a person confirmed and that have something on record behind them. This draft marks the others. Confirm each (or give it its evidence, or mark it false positive), generate the report again, and release that version: a draft stays as it was generated."}
        </p>
        {!held.regenerate && (
          <Link to="/findings?status=unsigned" className="mt-2 inline-block text-xs text-fg underline underline-offset-2">
            Show the findings that hold a report back
          </Link>
        )}
      </InfoTip>
    </span>
  );
}

/** Draft or released, and which version. A draft that a later version
 *  replaced says so: it can no longer be released. */
export function ReleaseState({ report: r }: { report: Report }) {
  const version = r.version > 1 ? <span className="font-mono text-2xs text-fg-subtle">v{r.version}</span> : null;
  if (r.status === "released") {
    const by = r.released_by_name ? ` by ${r.released_by_name}` : "";
    const when = r.released_at ? `, ${dayTime(r.released_at)}` : "";
    return (
      <span className="inline-flex items-center gap-1.5">
        <Badge tone="outline" title={`Released${by}${when}`}>
          <BadgeCheck /> Released
        </Badge>
        {version}
        <FileDigest report={r} />
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5">
      <Badge
        tone="neutral"
        title={
          r.superseded
            ? "A later version replaced this draft"
            : "Not released: a client viewer cannot see it, and its pages are marked Draft"
        }
      >
        {r.superseded ? "Draft · replaced" : "Draft"}
      </Badge>
      {version}
      <FileDigest report={r} />
      <HeldBack report={r} />
    </span>
  );
}

/** Release, behind a question: it cannot be taken back. */
export function ReleaseButton({ report: r }: { report: Report }) {
  const [asking, setAsking] = useState(false);
  const release = useReleaseReport();
  return (
    <>
      <Button size="sm" variant="primary" onClick={() => setAsking(true)}>
        Release
      </Button>
      {asking && (
        <Dialog open onOpenChange={(o) => !o && setAsking(false)}>
          <DialogContent
            title="Release this report?"
            description={reportFile(r)}
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button
                  size="sm"
                  variant="primary"
                  loading={release.isPending}
                  onClick={() => release.mutate(r, { onSettled: () => setAsking(false) })}
                >
                  Release report
                </Button>
              </>
            }
          >
            <p className="text-sm text-fg-muted">
              Client viewers will be able to read and download it, and its pages lose the Draft mark. Your name and
              the time are recorded. A release cannot be taken back; a change is a new version.
            </p>
          </DialogContent>
        </Dialog>
      )}
    </>
  );
}
