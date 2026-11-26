import { useQuery } from "@tanstack/react-query";
import { Check, Minus, TriangleAlert, X } from "lucide-react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import { Button, ErrorState, LoadingState, Panel } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";

type CheckState = "ok" | "warning" | "problem" | "off";

interface SystemCheckItem {
  key: string;
  label: string;
  state: CheckState;
  /** What was found, in a sentence. */
  says: string;
  /** What to do about it; "" where nothing is to be done. */
  fix: string;
  /** The process it is about, where it is about one. */
  where: string;
}

interface SystemCheck {
  generated_at: string;
  ok: boolean;
  counts: Record<CheckState, number>;
  checks: SystemCheckItem[];
}

/** How a state is said, in words beside its mark (never colour alone). */
const STATE: Record<CheckState, { label: string; tone: string }> = {
  ok: { label: "OK", tone: "text-fg-muted" },
  warning: { label: "Warning", tone: "text-sev-medium" },
  problem: { label: "Problem", tone: "text-danger" },
  off: { label: "Not set up", tone: "text-fg-subtle" },
};

function Mark({ state }: { state: CheckState }) {
  const cls = cn("size-3.5 shrink-0", STATE[state].tone);
  switch (state) {
    case "ok":
      return <Check aria-hidden className={cls} />;
    case "warning":
      return <TriangleAlert aria-hidden className={cls} />;
    case "problem":
      return <X aria-hidden className={cls} />;
    default:
      return <Minus aria-hidden className={cls} />;
  }
}

const ORDER: CheckState[] = ["ok", "warning", "problem", "off"];
const SUMMARY: Record<CheckState, string> = { ok: "OK", warning: "warning", problem: "problem", off: "not set up" };
const plural = (n: number, word: string) => (word === "OK" || word === "not set up" || n === 1 ? word : `${word}s`);

/** Admin → System check: whether this installation can do what it is asked
 *  to, looked at now. Each line is one part (the database, the process that
 *  runs scans, the scan's browser, the engines, mail, updates…): how it
 *  stands, and what to do where it does not stand well. A problem here is
 *  what would otherwise show up inside a scan's result. */
export function SystemCheckPage() {
  const query = useQuery({
    queryKey: ["system", "checks"],
    queryFn: () => api.get<SystemCheck>("/system/checks"),
    // It starts a browser on the server: asked for when the page is opened
    // and when someone says so, not behind their back.
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  });
  const found = query.data;
  return (
    <>
      <PageHeader
        title="System check"
        description="Whether this installation can do what a scan asks of it."
        info={
          <>
            <p>
              Looked at when the page opens: the database, the process that runs scans, the scan&apos;s browser, the
              engines in the image, mail, updates, the address and the disk. Nothing is sent to a target.
            </p>
            <p>
              A <em>warning</em> works but should be known; a <em>problem</em> is something set up that does not work;{" "}
              <em>not set up</em> is an optional part nobody configured.
            </p>
            <p>
              A monitoring system can ask the same at <span className="font-mono">/api/system/checks?strict=true</span>
              , which answers 503 while a problem stands.
            </p>
          </>
        }
        actions={
          <Button loading={query.isFetching} onClick={() => void query.refetch()}>
            Check again
          </Button>
        }
      />
      <PageBody className="space-y-3">
        {query.isLoading ? (
          <LoadingState label="Looking at the installation (this starts a browser, so it takes a few seconds)" />
        ) : query.isError || !found ? (
          <ErrorState message={(query.error as Error | null)?.message} onRetry={() => void query.refetch()} />
        ) : (
          <>
            <p className="label-mono" role="status">
              {found.checks.length} checks
              {ORDER.filter((s) => found.counts[s] > 0).map((s) => (
                <span key={s} className={STATE[s].tone}>
                  {" "}
                  · {found.counts[s]} {plural(found.counts[s], SUMMARY[s])}
                </span>
              ))}
              <span className="text-fg-subtle"> · {dateTime(found.generated_at)}</span>
            </p>
            <Panel>
              <ul className="divide-y divide-border">
                {found.checks.map((c) => (
                  <li key={c.key} className="grid grid-cols-[1rem_minmax(0,1fr)] gap-x-2.5 px-3.5 py-2.5">
                    <span className="flex h-5 items-center">
                      <Mark state={c.state} />
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-baseline gap-x-2">
                        <h2 className="text-sm font-medium text-fg">{c.label}</h2>
                        {c.where && <span className="font-mono text-xs text-fg-subtle">{c.where}</span>}
                        <span className={cn("text-xs", STATE[c.state].tone)}>{STATE[c.state].label}</span>
                      </div>
                      <p className="mt-0.5 text-sm text-fg-muted [overflow-wrap:anywhere]">{c.says}</p>
                      {c.fix && c.state !== "ok" && (
                        <p className="mt-1 text-xs text-fg [overflow-wrap:anywhere]">
                          <span className="label-mono mr-1.5">To do</span>
                          {c.fix}
                        </p>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </Panel>
          </>
        )}
      </PageBody>
    </>
  );
}
