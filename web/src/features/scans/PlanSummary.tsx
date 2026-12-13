import { AlertTriangle, Check } from "lucide-react";
import { useId, useState, type ReactNode } from "react";

import { Button, InfoTip } from "@/components/ui";
import { cn } from "@/lib/cn";
import { useNow } from "@/lib/useNow";
import { IMPACT_LABEL, IMPACT_MEANS, planImpact, type Impact } from "./impact";
import { andList, checkLabel, checkNames, limitDuration, planFacts, plural, type PlanChange, type PlanLike } from "./planFacts";
import { PlanNotes } from "./PlanNotes";
import { fullDate } from "./scanWords";

const sentenceStart = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** A plan as a reviewer reads it before deciding, summary first: what it
 *  sends, what it changes on the target, what holds it in — then its checks
 *  in one line. The same for a scan's plan, a round's, and a plan just made.
 *
 *  `windowEnd` is when the project's authorization window closes, where it
 *  is known: the run stops there. */
export function PlanSummary({
  plan,
  destructive,
  windowEnd,
}: {
  plan: PlanLike;
  destructive: boolean;
  windowEnd?: string | null;
}) {
  const f = planFacts(plan, destructive);
  const now = useNow(false);
  const attacks = plan.destructive_classes?.length ?? 0;
  const checks = f.checks.length;
  // "19 checks on up to 30 pages…", "1 attack on 14 pages…", or a range's own words.
  const runs = f.range
    ? f.scope
    : `${[checks > 0 || attacks === 0 ? plural(checks, "check") : "", attacks > 0 ? plural(attacks, "attack") : ""]
        .filter(Boolean)
        .join(" and ")} ${f.scope}`;
  const closes = windowEnd && Date.parse(windowEnd) > now ? windowEnd : null;
  const classes = planImpact(plan);
  // Without an engine the estimate is the built-in checks' own: where it is
  // under the budget, it is the nearer bound. With one, it holds the engines'
  // most as well, and the budget is what binds the built-in checks.
  const withinBudget =
    !f.nuclei && !f.zap && f.estimate !== null && (f.budget === null || f.estimate <= f.budget);
  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-3">
        <Block title="What it sends">
          <p className="font-medium text-fg">{f.methods}</p>
          <p className="text-fg-muted">{runs}</p>
          {f.engines.length > 0 && <p className="text-fg-muted">{sentenceStart(andList(f.engines))}</p>}
          {f.inputTests && <p className="text-fg-muted">{sentenceStart(f.inputTests)}</p>}
          {classes.length > 0 && <ImpactClasses classes={classes} />}
        </Block>
        <Changes changes={f.changes} signsIn={classes.includes("signs_in")} />
        <Block title="Limits">
          {f.range ? (
            f.estimate !== null && (
              <p>
                Up to <Figure>{f.estimate.toLocaleString()}</Figure> connection attempts
              </p>
            )
          ) : withinBudget || f.budget === null ? (
            f.estimate !== null && (
              <p>
                Up to <Figure>{f.estimate.toLocaleString()}</Figure> requests
              </p>
            )
          ) : (
            <p>
              <Figure>{f.budget.toLocaleString()}</Figure> requests for the built-in checks
            </p>
          )}
          {f.overBudget && f.budget !== null && (
            <p className="text-xs text-fg-muted">The estimate is higher: the run stops at the budget, with partial results.</p>
          )}
          {/* The tip sits in the line's text, so it wraps with it rather than onto a line of its own. */}
          {f.nuclei && (
            <p>
              <Figure>{f.nuclei.requests.toLocaleString()}</Figure> at most for Nuclei,{" "}
              <span className="whitespace-nowrap">
                {limitDuration(f.nuclei.seconds)} <EnginesTip facts={f} />
              </span>
            </p>
          )}
          {f.zap && (
            <p>
              ZAP for at most <Figure>{limitDuration(f.zap.seconds)}</Figure>
              {!f.nuclei && (
                <>
                  {" "}
                  <EnginesTip facts={f} />
                </>
              )}
            </p>
          )}
          {f.rate !== null && (
            <p className="text-fg-muted">
              {f.rate.toLocaleString()} {f.range ? "attempts per second" : "per second"}
              {closes && ` · stops when the window closes, ${fullDate(closes)}`}
            </p>
          )}
        </Block>
      </div>
      <PlanChecks checks={f.checks} skipped={f.skipped} />
    </div>
  );
}

/** The impact classes a plan carries, in a line; what each means is in the tip. */
function ImpactClasses({ classes }: { classes: Impact[] }) {
  return (
    <p className="text-fg-muted">
      <span aria-label="Impact classes this plan carries">{classes.map((c) => IMPACT_LABEL[c]).join(" · ")}</span>{" "}
      <ImpactTip classes={classes} />
    </p>
  );
}

/** What each of some impact classes means, and what holds a run to them. */
export function ImpactTip({ classes }: { classes: readonly Impact[] }) {
  return (
    <InfoTip label="What these impact classes mean" title="Impact classes">
      <ul className="space-y-1.5">
        {classes.map((c) => (
          <li key={c}>
            <span className="font-medium text-fg">{IMPACT_LABEL[c]}.</span> {IMPACT_MEANS[c]}
          </li>
        ))}
      </ul>
      <p>
        Every check declares its class, the plan lists the classes it carries, and the run refuses a request under
        any other.
      </p>
    </InfoTip>
  );
}

function Figure({ children }: { children: ReactNode }) {
  return <span className="font-semibold text-fg tabular-nums">{children}</span>;
}

/** Why the engines' requests are not in the budget. */
function EnginesTip({ facts: f }: { facts: ReturnType<typeof planFacts> }) {
  return (
    <InfoTip label={f.nuclei ? "Why Nuclei is counted apart" : "Why ZAP is counted apart"}>
      {f.nuclei && (
        <p>
          Nuclei sends at most {f.nuclei.rate.toLocaleString()} requests a second for at most{" "}
          {limitDuration(f.nuclei.seconds)}; a template set that needs more ends with partial results.
        </p>
      )}
      {f.zap && <p>ZAP stops at its own time limit too.</p>}
      <p>
        The external engines are not counted in the built-in checks&apos; budget, and are held to the scope, the
        window and the kill switch like everything else.
      </p>
    </InfoTip>
  );
}

function Block({
  title,
  tone,
  children,
}: {
  title: string;
  tone?: "safe" | "danger";
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className={cn(
        "min-w-0 space-y-1.5 rounded-[var(--radius-lg)] border px-3.5 py-3 text-sm",
        tone === "safe"
          ? "border-accent-line bg-accent-weak"
          : tone === "danger"
            ? "border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak"
            : "border-border",
      )}
    >
      <h3
        id={id}
        className={cn(
          "text-xs font-medium",
          tone === "safe" ? "text-accent-text" : tone === "danger" ? "text-danger" : "text-fg-muted",
        )}
      >
        {title}
      </h3>
      {children}
    </section>
  );
}

const FIRST_CHANGES = 3;

/** What the plan does to the target: nothing, or each change in a line. */
function Changes({ changes, signsIn = false }: { changes: PlanChange[]; signsIn?: boolean }) {
  const [all, setAll] = useState(false);
  if (changes.length === 0) {
    return (
      <Block title="Changes to the target" tone="safe">
        <p className="flex items-center gap-1.5 font-semibold text-accent-text">
          <Check className="size-4 shrink-0" aria-hidden /> None
        </p>
        <p className="text-accent-text">
          Read-only. Nothing is created, changed or deleted
          {signsIn ? ", but the sessions of the test accounts it signs in." : "."}
        </p>
      </Block>
    );
  }
  const shown = all ? changes : changes.slice(0, FIRST_CHANGES);
  return (
    <Block title="Changes to the target" tone="danger">
      <p className="flex items-center gap-1.5 font-semibold text-danger">
        <AlertTriangle className="size-4 shrink-0" aria-hidden /> State-changing
      </p>
      <ul aria-label="What it changes" className="space-y-1">
        {shown.map((c) => (
          <li key={c.title} className="text-xs text-fg [overflow-wrap:anywhere]">
            <span className="font-medium">{c.title}</span>
            {c.detail && <span className="text-fg-muted"> — {c.detail}</span>}
          </li>
        ))}
      </ul>
      {changes.length > FIRST_CHANGES && (
        <button
          type="button"
          aria-expanded={all}
          onClick={() => setAll(!all)}
          className="text-xs text-fg-muted underline-offset-2 hover:text-fg hover:underline"
        >
          {all ? "Fewer" : `${changes.length - FIRST_CHANGES} more`}
        </button>
      )}
    </Block>
  );
}

/** A plan's checks in one line — "19 checks: Security headers, …" — and
 *  the whole list a click away. */
export function PlanChecks({ checks, skipped = [] }: { checks: readonly string[]; skipped?: readonly string[] }) {
  const [all, setAll] = useState(false);
  const names = checkNames(checks);
  if (names.length === 0) return null;
  const long = names.length > 4 || skipped.length > 0;
  return (
    <div className="flex items-start justify-between gap-3 rounded-[var(--radius-md)] bg-bg-subtle px-3.5 py-2 text-sm">
      <p className={cn("min-w-0 flex-1 py-0.5", !all && "truncate")}>
        <span className="font-medium text-fg">{plural(names.length, "check")}:</span>{" "}
        <span className="text-fg-muted">{names.join(", ")}</span>
        {all && skipped.length > 0 && (
          <span className="mt-1 block text-xs text-fg-subtle">
            Switched off in Scan configuration: {skipped.map(checkLabel).join(", ")}
          </span>
        )}
      </p>
      {long && (
        <Button size="sm" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer" : "Show all"}
        </Button>
      )}
    </div>
  );
}

/** What each part of the plan does, in the API's words: a topic and a
 *  sentence each, the rest behind More. */
export function PlanNotesSection({ notes }: { notes: readonly string[] }) {
  const id = useId();
  if (notes.length === 0) return null;
  return (
    <section aria-labelledby={id} className="space-y-2">
      <h3 id={id} className="text-sm font-medium text-fg">
        What each part does
      </h3>
      <PlanNotes notes={[...notes]} />
    </section>
  );
}
