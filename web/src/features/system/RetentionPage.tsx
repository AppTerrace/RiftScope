import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  ErrorState,
  Field,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Skeleton,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Tr,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Retention, RetentionDue, RetentionPeriods } from "@/lib/types";
import { useDebounced } from "@/lib/useDebounced";

import { CLASSES, MAX_DAYS, dueText, type Kind } from "./retention";

const total = (due: RetentionDue | undefined): number =>
  Object.values(due ?? {}).reduce((sum, counts) => sum + Object.values(counts ?? {}).reduce((a, b) => a + b, 0), 0);

type Form = Record<Kind, string>;

const formOf = (r: RetentionPeriods): Form => ({
  proof: String(r.proof),
  report: String(r.report),
  finding: String(r.finding),
  ai_log: String(r.ai_log),
});

/** A field's number of days, or null where what was typed is not one. */
function daysOf(text: string): number | null {
  if (!/^\d{1,5}$/.test(text.trim())) return null;
  const n = Number(text.trim());
  return n <= MAX_DAYS ? n : null;
}

/** One line for the page's header: what is set. */
function standing(r: Retention): string {
  const set = CLASSES.filter((c) => r[c.key] > 0);
  if (set.length === 0) return "No period is set: nothing is removed.";
  return CLASSES.map((c) => `${c.label} ${r[c.key] > 0 ? `${r[c.key].toLocaleString("en")} days` : "kept"}`).join(
    " · ",
  );
}

/** Admin → Data retention: how long each class of data is kept once a project
 *  is closed, what the periods as typed would remove, and the two classes that
 *  are set elsewhere. An administrator's page; saving asks for a recent
 *  sign-in, and nothing is removed for a day after a change. */
export function RetentionPage() {
  const qc = useQueryClient();
  const retention = useQuery({
    queryKey: ["retention"],
    queryFn: () => api.get<Retention>("/system/retention"),
  });
  const r = retention.data;
  // What was typed since the page was read or saved; until then the fields
  // show what is saved.
  const [edited, setForm] = useState<Form | null>(null);
  const form = edited ?? (r ? formOf(r) : null);
  const [confirming, setConfirming] = useState(false);
  // When the page was opened: what "still waiting" is measured against.
  const [opened] = useState(() => Date.now());

  const typed = form
    ? (Object.fromEntries(CLASSES.map((c) => [c.key, daysOf(form[c.key])])) as Record<Kind, number | null>)
    : null;
  const valid = !!typed && CLASSES.every((c) => typed[c.key] !== null);
  const changed = !!r && !!typed && valid && CLASSES.some((c) => typed[c.key] !== r[c.key]);
  const wanted = useDebounced(changed && typed ? (typed as RetentionPeriods) : null, 300);
  const preview = useQuery({
    queryKey: ["retention", "preview", wanted],
    queryFn: () =>
      api.get<RetentionDue>(
        `/system/retention/preview?proof=${wanted!.proof}&report=${wanted!.report}&finding=${wanted!.finding}&ai_log=${wanted!.ai_log}`,
      ),
    enabled: !!wanted,
  });
  // What is shown as due: under the periods as typed while they differ from
  // what is saved, under the saved ones otherwise.
  const due: RetentionDue | undefined = changed ? (wanted ? preview.data : undefined) : r?.due;

  const save = useMutation({
    mutationFn: (body: RetentionPeriods) => api.putJson<Retention>("/system/retention", body),
    onSuccess: (saved) => {
      qc.setQueryData(["retention"], saved);
      setForm(null);
      setConfirming(false);
      toast("Retention periods saved", {
        tone: "success",
        description: saved.in_force_at ? `Acted on from ${stamp(saved.in_force_at)}` : undefined,
      });
    },
    onError: (e) => toast("Periods not saved", { tone: "error", description: (e as ApiError).message }),
  });

  const waiting = !!r?.in_force_at && Date.parse(r.in_force_at) > opened;

  return (
    <div>
      <PageHeader
        title="Data retention"
        description={r ? standing(r) : undefined}
        info={
          <>
            <p>
              How long evidence, reports, findings and AI logs are kept once a project is closed. 0 keeps a class
              for good, and that is how every installation starts.
            </p>
            <p>
              Nothing is removed for a day after a period is set or changed. After that an hourly sweep removes
              what is past its period and writes what it removed to the audit log, as counts.
            </p>
            <p>
              Never removed here: a project, its targets and scans, its authorization record and the signed
              documents recorded with it, and the audit log.
            </p>
          </>
        }
      />
      <PageBody className="space-y-4">
        {retention.isError ? (
          <Panel>
            <ErrorState message={(retention.error as Error).message} onRetry={() => void retention.refetch()} />
          </Panel>
        ) : (
          <>
            {waiting && r && (
              <p role="status" className="border-l-2 border-warning bg-bg-subtle px-3 py-2 text-sm text-fg">
                Changed {stamp(r.updated_at)}. Nothing is removed under these periods before {stamp(r.in_force_at)}.
              </p>
            )}
            <Panel className="overflow-hidden">
              <PanelHeader
                eyebrow="Periods"
                title="Keep for"
                info="Days, counted from the day a project was closed. A project that is open, or was reopened, loses nothing however old it is."
                actions={
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={!changed || save.isPending}
                    onClick={() => setConfirming(true)}
                  >
                    Save periods
                  </Button>
                }
              />
              {!r || !form ? (
                <PanelBody>
                  <div role="status" aria-label="Loading" className="space-y-2.5">
                    <Skeleton className="h-8 w-full" />
                    <Skeleton className="h-8 w-full" />
                    <Skeleton className="h-8 w-full" />
                  </div>
                </PanelBody>
              ) : (
                <Table framed={false}>
                  <Thead>
                    <Tr>
                      <Th>Class</Th>
                      <Th className="w-56">Days kept</Th>
                      <Th>{changed ? "Would be removed now" : "Past its period now"}</Th>
                    </Tr>
                  </Thead>
                  <Tbody>
                    {CLASSES.map((c) => {
                      const days = typed?.[c.key] ?? null;
                      const error = days === null ? `A whole number of days, 0 to ${MAX_DAYS.toLocaleString("en")}` : null;
                      return (
                        <Tr key={c.key}>
                          <Td className="align-top">
                            <Field id={`keep-${c.key}`} label={c.label} tip={c.tip} error={error}>
                              <div className="flex items-center gap-2">
                                <Input
                                  id={`keep-${c.key}`}
                                  type="number"
                                  inputMode="numeric"
                                  min={0}
                                  max={MAX_DAYS}
                                  step={1}
                                  value={form[c.key]}
                                  aria-invalid={!!error}
                                  onChange={(e) => setForm({ ...form, [c.key]: e.target.value })}
                                  className="w-28 font-mono text-xs"
                                />
                                <span className="text-xs text-fg-subtle">days</span>
                              </div>
                            </Field>
                          </Td>
                          <Td className="align-top text-sm text-fg-muted">
                            {days === null ? "" : days === 0 ? "Kept for good" : `${days.toLocaleString("en")} days ${c.from}`}
                          </Td>
                          <Td className="align-top text-sm">
                            {days === null || days === 0 ? (
                              <span className="text-fg-subtle">Nothing</span>
                            ) : due === undefined ? (
                              <Skeleton className="h-4 w-32" />
                            ) : (
                              <span className={total({ [c.key]: due[c.key] }) > 0 ? "text-fg" : "text-fg-subtle"}>
                                {dueText(due[c.key])}
                              </span>
                            )}
                          </Td>
                        </Tr>
                      );
                    })}
                  </Tbody>
                </Table>
              )}
            </Panel>

            <Panel className="overflow-hidden">
              <PanelHeader
                eyebrow="Set elsewhere"
                title="Request log and backups"
                info="Two classes are not set on this page: one is a setting of the server, the other belongs to the script that takes backups, whose files are outside the installation."
              />
              <Table framed={false}>
                <Thead>
                  <Tr>
                    <Th>Class</Th>
                    <Th className="w-56">Kept</Th>
                    <Th>Set with</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  <Tr>
                    <Td>Request log of scans</Td>
                    <Td className="text-sm text-fg-muted">
                      {!r ? (
                        <Skeleton className="h-4 w-24" />
                      ) : r.request_log_days > 0 ? (
                        `${r.request_log_days.toLocaleString("en")} days after a scan ends`
                      ) : (
                        "For good"
                      )}
                    </Td>
                    <Td className="font-mono text-xs">RS_SCAN_REQUEST_LOG_DAYS</Td>
                  </Tr>
                  <Tr>
                    <Td>Backups</Td>
                    <Td className="text-sm text-fg-muted">As the backup script is run</Td>
                    <Td className="font-mono text-xs">RS_BACKUP_KEEP_DAYS</Td>
                  </Tr>
                </Tbody>
              </Table>
            </Panel>
          </>
        )}
      </PageBody>

      <Dialog open={confirming} onOpenChange={(o) => !o && setConfirming(false)}>
        {confirming && typed && valid && (
          <DialogContent
            title="Save these periods?"
            description="Nothing is removed for a day, so a mistyped number can be put right. After that, what is past its period is removed for good and cannot be brought back from here."
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button
                  size="sm"
                  variant="danger"
                  disabled={save.isPending}
                  onClick={() => save.mutate(typed as RetentionPeriods)}
                >
                  Save periods
                </Button>
              </>
            }
          >
            <ul className="space-y-1.5 text-sm">
              {CLASSES.map((c) => {
                const days = typed[c.key] ?? 0;
                return (
                  <li key={c.key} className="flex items-baseline justify-between gap-4">
                    <span className="text-fg">{c.label}</span>
                    <span className="text-right text-fg-muted">
                      {days === 0
                        ? "kept for good"
                        : `${days.toLocaleString("en")} days · now past it: ${
                            preview.data ? dueText(preview.data[c.key]).toLowerCase() : "counting…"
                          }`}
                    </span>
                  </li>
                );
              })}
            </ul>
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}
