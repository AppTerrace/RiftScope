import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FileText } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  DialogTrigger,
  Field,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { REPORT_FORMAT, REPORT_FORMATS, REPORT_KIND, REPORT_LANG } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { Report, ReportFormat, ReportKind, ReportLang } from "@/lib/types";

export function GenerateReportDialog({
  engagementId,
  reports,
}: {
  engagementId: string;
  reports: Report[];
}) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<ReportKind>("executive");
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [lang, setLang] = useState<ReportLang>("en");
  const [baseId, setBaseId] = useState<string>("latest");

  function pickKind(k: ReportKind) {
    setKind(k);
    if (!REPORT_FORMATS[k].includes(format)) setFormat(REPORT_FORMATS[k][0] ?? "pdf");
  }

  const generate = useMutation({
    mutationFn: () =>
      api.post<Report>(`/engagements/${engagementId}/reports`, {
        kind,
        format,
        lang,
        base_report_id: kind === "delta" && baseId !== "latest" ? baseId : null,
      }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["reports", engagementId] });
      setOpen(false);
      toast("Report generated", {
        tone: "success",
        description: `${REPORT_KIND[r.kind].label} · ${REPORT_FORMAT[r.format]}`,
      });
    },
    onError: (e) => toast("Couldn't generate", { tone: "error", description: (e as ApiError).message }),
  });

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="primary"><FileText /> Generate report</Button>
      </DialogTrigger>
      <DialogContent
        style={{ maxWidth: "32rem" }}
        title="Generate report"
        description="Every report is built from the same stored findings."
        footer={
          <>
            <DialogClose asChild><Button size="sm">Cancel</Button></DialogClose>
            <Button size="sm" variant="primary" loading={generate.isPending} onClick={() => generate.mutate()}>
              Generate
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Field id="r-kind" label="Report">
            <Select value={kind} onValueChange={(v) => pickKind(v as ReportKind)}>
              <SelectTrigger id="r-kind"><SelectValue /></SelectTrigger>
              <SelectContent>
                {(Object.keys(REPORT_KIND) as ReportKind[]).map((k) => (
                  <SelectItem key={k} value={k}>{REPORT_KIND[k].label} — {REPORT_KIND[k].hint}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="r-format" label="Format">
              <Select value={format} onValueChange={(v) => setFormat(v as ReportFormat)}>
                <SelectTrigger id="r-format"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {REPORT_FORMATS[kind].map((f) => (
                    <SelectItem key={f} value={f}>{REPORT_FORMAT[f]}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field id="r-lang" label="Language">
              <Select value={lang} onValueChange={(v) => setLang(v as ReportLang)}>
                <SelectTrigger id="r-lang"><SelectValue /></SelectTrigger>
                <SelectContent>
                  {(Object.keys(REPORT_LANG) as ReportLang[]).map((l) => (
                    <SelectItem key={l} value={l}>{REPORT_LANG[l]}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </div>

          {kind === "delta" && (
            <Field id="r-base" label="Compare against" hint="The delta diffs against this prior report.">
              <Select value={baseId} onValueChange={setBaseId}>
                <SelectTrigger id="r-base"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="latest">Most recent report</SelectItem>
                  {reports.map((r) => (
                    <SelectItem key={r.id} value={r.id}>
                      {REPORT_KIND[r.kind].label} · {relativeTime(r.created_at)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {kind === "closure" && (
            <p className="text-xs text-fg-subtle">
              A formal letter stating the assessment is complete. Best generated once findings are
              resolved or risk-accepted.
            </p>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
