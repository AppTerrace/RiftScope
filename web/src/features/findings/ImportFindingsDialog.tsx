/* Import another tool's results into one target's findings. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { useRef, useState } from "react";
import { Link } from "react-router-dom";

import { Button, Dialog, DialogClose, DialogContent, InfoTip } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, type ApiError } from "@/lib/api";
import { findingPath } from "./lifecycle";
import { invalidateFindings } from "./useFindingActions";
import { IMPORT_ACCEPT, IMPORT_MAX_MB, toolName, type FindingImportResult, type ImportExample } from "./work";

const EXAMPLES_SHOWN = 20;

/** One kind of result: how many, and up to twenty of them by name. */
function Group({
  label,
  count,
  examples,
  open = false,
}: {
  label: string;
  count: number;
  examples: ImportExample[];
  open?: boolean;
}) {
  if (count === 0) {
    return (
      <div className="flex items-baseline justify-between gap-3 px-3 py-2 text-sm">
        <span className="text-fg-muted">{label}</span>
        <span className="font-mono text-fg-subtle tabular-nums">0</span>
      </div>
    );
  }
  return (
    <details open={open} className="px-3 py-2 text-sm">
      {/* Not a flex row: the summary keeps its marker, which says it opens. */}
      <summary className="cursor-pointer text-fg">
        {label}
        <span className="float-right font-mono font-medium tabular-nums">{count.toLocaleString()}</span>
      </summary>
      <ul className="mt-2 space-y-1.5">
        {examples.map((e, i) => (
          <li key={i} className="min-w-0 text-xs">
            {e.finding_id ? (
              <Link to={findingPath(e.finding_id)} className="text-accent-text underline-offset-2 hover:underline">
                {e.title}
              </Link>
            ) : (
              <span className="text-fg">{e.title}</span>
            )}
            {e.where && <span className="block font-mono [overflow-wrap:anywhere] text-fg-subtle">{e.where}</span>}
            {e.why && <span className="block text-fg-muted">{e.why}</span>}
          </li>
        ))}
      </ul>
      {count > examples.length && (
        <p className="mt-1.5 text-xs text-fg-muted">
          and {(count - examples.length).toLocaleString()} more (the first {EXAMPLES_SHOWN} are shown)
        </p>
      )}
    </details>
  );
}

/** What an import did: the counts of every way a result can go. */
export function ImportSummary({ result: r }: { result: FindingImportResult }) {
  return (
    <div className="space-y-2">
      <p role="status" className="text-sm text-fg">
        {toolName(r.tool)} · {r.parsed.toLocaleString()} result{r.parsed === 1 ? "" : "s"} in{" "}
        <span className="font-mono text-xs [overflow-wrap:anywhere]">{r.filename}</span>
      </p>
      <div className="divide-y divide-border rounded-[var(--radius-md)] border border-border">
        <Group label="Imported" count={r.imported} examples={r.imported_examples} open />
        <Group label="Already known" count={r.already_known} examples={r.already_known_examples} />
        <Group label="Not this target's" count={r.not_this_target} examples={r.not_this_target_examples} />
        <Group label="Refused" count={r.refused} examples={r.refused_examples} />
      </div>
      <p className="font-mono text-2xs break-all text-fg-subtle" title="SHA-256 of the file">
        {r.sha256}
      </p>
    </div>
  );
}

/** The Import action of a target's findings: pick a file, and read what
 *  became of every result in it. Shown to those who may write findings. */
export function ImportFindings({ targetId }: { targetId: string }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const run = useMutation({
    mutationFn: (picked: File) =>
      api.postFile<FindingImportResult>(`/targets/${targetId}/findings/import`, picked),
    onSuccess: () => {
      invalidateFindings(qc);
      void qc.invalidateQueries({ queryKey: ["target", targetId, "findings"] });
    },
  });
  if (!can("findings:write")) return null;
  const close = (o: boolean) => {
    setOpen(o);
    if (!o) run.reset();
  };
  return (
    <>
      <Button size="sm" variant="secondary" onClick={() => setOpen(true)}>
        <Upload /> Import
      </Button>
      <Dialog open={open} onOpenChange={close}>
        <DialogContent
          style={{ maxWidth: "34rem" }}
          title="Import findings"
          description={
            <span className="inline-flex items-center gap-1">
              Burp Suite, ZAP, Nuclei or Nessus
              <InfoTip label="About importing">
                <p>
                  A Burp Suite issues export (XML), a ZAP report (JSON or XML), Nuclei results (JSON lines) or a
                  Nessus export (.nessus), up to {IMPORT_MAX_MB} MB. The file says which it is.
                </p>
                <p>
                  A result on another host is not imported. One this target already has, at the same address for
                  the same parameter and weakness, is not added again: the finding notes that the tool reported it
                  too. Imported findings are entered as a tester&apos;s own and say which tool they came from.
                </p>
                <p>Nothing is sent to the target: an import only reads the file.</p>
              </InfoTip>
            </span>
          }
          footer={
            <>
              <DialogClose asChild>
                <Button size="sm">{run.isSuccess ? "Done" : "Cancel"}</Button>
              </DialogClose>
              <Button size="sm" variant="primary" loading={run.isPending} onClick={() => file.current?.click()}>
                <Upload /> {run.isSuccess ? "Import another file" : "Choose a file"}
              </Button>
            </>
          }
        >
          <input
            ref={file}
            type="file"
            accept={IMPORT_ACCEPT}
            aria-label="File to import"
            className="sr-only"
            onChange={(e) => {
              const picked = e.target.files?.[0];
              if (picked) run.mutate(picked);
              e.target.value = "";
            }}
          />
          {run.isError ? (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(run.error as ApiError).message}
            </p>
          ) : run.data ? (
            <ImportSummary result={run.data} />
          ) : (
            <p className="text-sm text-fg-muted">{run.isPending ? "Reading the file…" : "No file chosen yet."}</p>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}
