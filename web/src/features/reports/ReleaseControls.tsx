import { BadgeCheck } from "lucide-react";
import { useState } from "react";

import { Badge, Button, Dialog, DialogClose, DialogContent } from "@/components/ui";
import { dayTime } from "@/lib/format";
import type { Report } from "@/lib/types";
import { reportFile, useReleaseReport } from "./release";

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
