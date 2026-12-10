import { useQuery } from "@tanstack/react-query";
import { ChevronRight, CornerDownRight, Waypoints } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";

import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  InfoTip,
  Panel,
  PanelHeader,
  PanelToolbar,
  Segmented,
  SeverityBadge,
  Skeleton,
} from "@/components/ui";
import { findingPath } from "@/features/findings/lifecycle";
import { cn } from "@/lib/cn";
import { dayDate } from "@/lib/format";
import { scanPath } from "@/lib/nav";
import { oneOf, useQueryState } from "@/lib/useQueryState";
import { KIND_WORD, MAP_URL, STATE_WORD, targetMapQuery, testedWords, untestedOnly } from "./map";
import type { MapBasis, MapFinding, MapNode, NodeState, TargetMap } from "./types";

type Show = "all" | "untested";

/** Children of one node drawn at a time: a large target's level is opened in
 *  steps, not all at once. */
const STEP = 100;

const n = (count: number) => count.toLocaleString();
const plural = (count: number, one: string, many = `${one}s`) => `${n(count)} ${count === 1 ? one : many}`;

/** Where a value goes, as the scan names the kind. */
const PLACE_KIND: Record<string, string> = {
  query: "query parameter",
  form: "form field",
  json: "JSON field",
  path: "path segment",
  header: "header",
  cookie: "cookie",
  multipart: "multipart field",
  body: "body",
};

const DOT: Record<NodeState, string> = {
  finding: "bg-danger",
  clean: "bg-accent-line",
  with_page: "bg-accent-line",
  partly: "border border-accent-line bg-transparent",
  cut_short: "border border-[var(--sev-medium)] bg-transparent",
  not_sent: "border border-[var(--sev-medium)] bg-transparent",
  untested: "border border-[var(--sev-medium)] bg-transparent",
  unknown: "border border-fg-subtle bg-transparent",
  no_places: "bg-border-strong",
  listed: "bg-fg-subtle",
  named: "bg-fg-subtle",
};

/** How a node stands: a word, with a dot beside it — never the dot alone. */
function StateWord({ state }: { state: NodeState }) {
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 text-xs whitespace-nowrap text-fg-muted">
      <span aria-hidden className={cn("size-1.5 rounded-full", DOT[state])} />
      {STATE_WORD[state]}
    </span>
  );
}

/** The run the states are read from, in a few words. */
function basisWords(basis: MapBasis): string {
  const day = basis.as_of ? dayDate(basis.as_of) : "";
  if (basis.kind === "pentest") return `Newest pentest · ${plural(basis.rounds, "round")}${day && ` · ${day}`}`;
  if (basis.kind === "scan") return `Newest completed scan${day && ` · ${day}`}`;
  if (basis.kind === "build") return `Newest build${day && ` · ${day}`}`;
  return "";
}

/** One finding under the node it was found at; where a follow-up reached it,
 *  the line from what led to it. */
function FindingRow({ finding: f, level }: { finding: MapFinding; level: number }) {
  return (
    <li className="border-t border-border/60">
      <div className="flex min-w-0 items-center gap-2 py-1.5 pr-3.5" style={{ paddingLeft: indent(level) + 20 }}>
        <SeverityBadge severity={f.severity} />
        <Link
          to={findingPath(f.id)}
          className="min-w-0 truncate text-xs font-medium text-fg underline-offset-2 hover:underline"
        >
          {f.title}
        </Link>
        {f.param && <span className="hidden shrink-0 font-mono text-2xs text-fg-subtle sm:inline">{f.param}</span>}
      </div>
      {f.led_by && (
        <div
          className="flex min-w-0 items-start gap-1.5 pr-3.5 pb-1.5 text-xs text-fg-muted"
          style={{ paddingLeft: indent(level) + 28 }}
        >
          <CornerDownRight aria-hidden className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" />
          <span className="min-w-0 [overflow-wrap:anywhere]">
            <span className="text-fg-subtle">Reached from </span>
            {f.led_by}
          </span>
          <InfoTip label="About what led to this finding">
            <p>
              An earlier test of the same scan learned this about the target, and a follow-up test used it to reach
              the finding: one weakness led to the next.
            </p>
            <p>The technical report lists these under Attack paths.</p>
          </InfoTip>
        </div>
      )}
    </li>
  );
}

const indent = (level: number) => 14 + (level - 1) * 18;

/** Which nodes are open, and how one is opened or closed. */
interface Opening {
  isOpen: (id: string) => boolean;
  toggle: (id: string) => void;
}

/** One node and, once opened, what is under it. */
function Node({ node, level, opening }: { node: MapNode; level: number; opening: Opening }) {
  const place = node.kind === "place";
  const below = node.findings.length + node.children.length;
  const isOpen = below > 0 && opening.isOpen(node.id);
  const name = place ? node.label : [node.method, node.label].filter(Boolean).join(" ");
  const tested = place ? "" : testedWords(node.counts);

  const facts = (
    <>
      {/* A path with no method keeps the column, so the paths line up. */}
      {!place && (node.method || node.kind === "address") && (
        <span className="w-11 shrink-0 font-mono text-2xs text-fg-subtle uppercase">{node.method}</span>
      )}
      <span className={cn("min-w-0 truncate font-mono text-xs", place ? "text-fg-muted" : "font-medium text-fg")}>
        {node.label}
      </span>
      {place ? (
        <span className="shrink-0 text-xs text-fg-subtle">{PLACE_KIND[node.place_kind] ?? node.place_kind}</span>
      ) : (
        node.detail && <span className="hidden min-w-0 truncate text-xs text-fg-subtle sm:inline">{node.detail}</span>
      )}
      {node.http_status !== null && node.http_status >= 400 && (
        <span className="shrink-0 font-mono text-2xs text-fg-subtle">HTTP {node.http_status}</span>
      )}
      {/* A badge draws itself as a row, so a narrow screen hides the span around them. */}
      {(node.catalog_status || node.seen_called || (place && node.changes_state)) && (
        <span className="hidden shrink-0 items-center gap-2 md:flex">
          {node.catalog_status && <Badge tone="outline">Catalog: {node.catalog_status}</Badge>}
          {node.seen_called && <Badge tone="outline">Seen called</Badge>}
          {place && node.changes_state && <Badge tone="outline">Changes state</Badge>}
        </span>
      )}
    </>
  );
  const standing = (
    <span className="ml-auto flex shrink-0 items-center gap-3 pl-2">
      {tested && <span className="hidden text-xs text-fg-subtle tabular-nums lg:inline">{tested}</span>}
      {node.counts.findings > 0 && (
        <span className="text-xs font-medium text-fg tabular-nums">{plural(node.counts.findings, "finding")}</span>
      )}
      <StateWord state={node.state} />
    </span>
  );

  return (
    <li className="border-t border-border/60 first:border-t-0">
      <div
        role="group"
        aria-label={`${KIND_WORD[node.kind]} ${name}: ${STATE_WORD[node.state]}`}
        className="flex min-w-0 items-center pr-3.5 hover:bg-surface-hover"
        style={{ paddingLeft: indent(level) }}
      >
        {below > 0 ? (
          <button
            type="button"
            onClick={() => opening.toggle(node.id)}
            aria-expanded={isOpen}
            aria-label={`${KIND_WORD[node.kind]} ${name}`}
            className="flex min-h-9 min-w-0 flex-1 items-center gap-2 py-1.5 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[var(--ring)]"
          >
            <ChevronRight
              aria-hidden
              className={cn(
                "size-3.5 shrink-0 text-fg-subtle transition-transform duration-[var(--dur-fast)]",
                isOpen && "rotate-90",
              )}
            />
            {facts}
          </button>
        ) : (
          <div className="flex min-h-9 min-w-0 flex-1 items-center gap-2 py-1.5">
            <span aria-hidden className="size-3.5 shrink-0" />
            {facts}
          </div>
        )}
        {standing}
        {place && node.why && (
          <InfoTip label={`Why ${node.label} was not tested`} className="ml-1.5" align="end">
            <p>{node.why}</p>
          </InfoTip>
        )}
      </div>
      {isOpen && (
        <ul>
          <Below node={node} level={level + 1} opening={opening} />
        </ul>
      )}
    </li>
  );
}

/** What is under a node: its findings, then its places and the nodes below,
 *  a step of them at a time. */
function Below({ node, level, opening }: { node: MapNode; level: number; opening: Opening }) {
  const [shown, setShown] = useState(STEP);
  const rest = node.children.length - shown;
  return (
    <>
      {node.findings.map((f) => (
        <FindingRow key={f.id} finding={f} level={level} />
      ))}
      {node.children.slice(0, shown).map((child) => (
        <Node key={child.id} node={child} level={level} opening={opening} />
      ))}
      {rest > 0 && (
        <li className="border-t border-border/60 py-1.5" style={{ paddingLeft: indent(level) + 14 }}>
          <Button size="sm" variant="ghost" onClick={() => setShown((s) => s + STEP)}>
            Show {n(Math.min(STEP, rest))} more of {n(rest)}
          </Button>
        </li>
      )}
      {/* The top level's is said with the rest of what the map left out. */}
      {level > 1 && node.children_left_out > 0 && (
        <li
          className="border-t border-border/60 py-1.5 pr-3.5 text-xs text-fg-subtle"
          style={{ paddingLeft: indent(level) + 22 }}
        >
          {n(node.children_left_out)} more are past the size of one map.
        </li>
      )}
    </>
  );
}

/** The tree under the root. `opened`: every node starts open (the untested
 *  part is short, and its places are what is looked for); otherwise each
 *  starts closed. A click turns one node the other way. */
function Tree({ root, opened }: { root: MapNode; opened: boolean }) {
  const [turned, setTurned] = useState<ReadonlySet<string>>(new Set());
  const opening: Opening = {
    isOpen: (id) => turned.has(id) !== opened,
    toggle: (id) =>
      setTurned((was) => {
        const next = new Set(was);
        if (!next.delete(id)) next.add(id);
        return next;
      }),
  };
  return (
    <ul aria-label="Map of the target">
      <Below node={root} level={1} opening={opening} />
    </ul>
  );
}

const LEFT_OUT: Record<string, [string, string]> = {
  nodes: ["address", "addresses"],
  places: ["place", "places"],
  hosts: ["host", "hosts"],
  services: ["service", "services"],
  findings: ["finding", "findings"],
  other_origin: ["address of another origin", "addresses of another origin"],
};

/** How far the tests got, in counts; why places were not tested, by reason,
 *  behind the ⓘ beside their count. */
function Summary({ map }: { map: TargetMap }) {
  const c = map.root.counts;
  const reasons = Object.entries(map.why_not).sort((a, b) => b[1] - a[1]);
  const left = Object.entries(map.left_out).filter(([, count]) => count > 0);
  return (
    <div className="space-y-1 border-b border-border px-3.5 py-2.5">
      <ul aria-label="How the map stands" className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-fg-muted">
        {c.places > 0 && (
          <>
            <Count n={c.places} label={c.places === 1 ? "place" : "places"} />
            <Count n={c.tested} label="tested" />
            <li className="flex items-center gap-1.5">
              <CountWords n={c.untested} label="untested" />
              {reasons.length > 0 && (
                <InfoTip label="About untested places" title="Not tested, by reason" side="bottom" align="start">
                  <ul className="space-y-1">
                    {reasons.map(([why, count]) => (
                      <li key={why} className="[overflow-wrap:anywhere]">
                        {why} <span className="font-mono text-fg-subtle tabular-nums">{n(count)}</span>
                      </li>
                    ))}
                  </ul>
                </InfoTip>
              )}
            </li>
            {c.unknown > 0 && (
              <li className="flex items-center gap-1.5">
                <CountWords n={c.unknown} label="with no record" />
                <InfoTip label="About places with no record" side="bottom" align="start">
                  <p>
                    The run these places come from kept no coverage ledger, so nothing says whether a test got
                    through at them. A newer run records it.
                  </p>
                </InfoTip>
              </li>
            )}
          </>
        )}
        <Count n={c.findings} label={c.findings === 1 ? "open finding" : "open findings"} />
      </ul>
      {left.length > 0 && (
        <p className="text-xs text-fg-subtle">
          Past the size of one map:{" "}
          {left.map(([kind, count]) => plural(count, ...(LEFT_OUT[kind] ?? [kind, kind]))).join(", ")}.
        </p>
      )}
    </div>
  );
}

/** A number and what it counts, read together: "12 places". */
function CountWords({ n: count, label }: { n: number; label: string }) {
  return (
    <span className="flex items-baseline gap-1">
      <span className="font-mono font-medium text-fg tabular-nums">{n(count)}</span>
      <span>{label}</span>
    </span>
  );
}

function Count(props: { n: number; label: string }) {
  return (
    <li>
      <CountWords {...props} />
    </li>
  );
}

const NOTHING_YET: Record<string, [string, string]> = {
  mobile_app: [
    "No build analysed yet",
    "The map is drawn from the app's newest build: the hosts and paths it names, and its open findings.",
  ],
  network_range: [
    "No completed scan yet",
    "The map is drawn from the newest completed scan: the hosts that answered and the services listed on each.",
  ],
};

/** The target as a tree that opens level by level: its origin, the pages and
 *  API functions under it, the places a value can be put in, and its open
 *  findings — each with how the newest pentest (or, without one, the newest
 *  completed scan) left it. Read from what the runs kept: opening it sends
 *  nothing to the target. */
export function MapPanel({ targetId }: { targetId: string }) {
  const query = useQuery(targetMapQuery(targetId));
  const [params, setParams] = useQueryState(MAP_URL);
  const show = oneOf<Show>(params.show, ["all", "untested"], "all");

  const map = query.data;
  const untested = useMemo(() => (map ? untestedOnly(map.root) : null), [map]);
  const root = map ? (show === "untested" ? untested : map.root) : null;
  const web = map ? !["mobile_app", "network_range"].includes(map.target_type) : false;
  const drawn = !!map && (map.root.children.length > 0 || map.root.findings.length > 0);
  const basis = map ? basisWords(map.basis) : "";
  const scanId = map?.basis.kind === "scan" ? map.basis.scan_ids[0] : undefined;

  return (
    <Panel className="overflow-hidden">
      <PanelHeader
        eyebrow="Coverage"
        title="Map"
        info={
          <>
            <p>
              The target as a tree: its origin, the pages and API functions under it, the places a value can be put
              in (a parameter, a field, a header, a cookie, a part of a path), and its open findings.
            </p>
            <p>
              Each place says how the newest pentest left it, its rounds read together; where there is no pentest,
              the newest completed scan. <b className="font-medium text-fg">Tested, clean</b>: a test was asked there
              to the end and reported nothing. <b className="font-medium text-fg">Finding</b>: one reported
              something. <b className="font-medium text-fg">Cut short</b>: it was the place's turn and the asking did
              not finish. <b className="font-medium text-fg">Not sent</b>: it was never its turn; the ⓘ on its row
              says why.
            </p>
            <p>A host or a service is listed, not tested place by place: it carries a finding or it does not.</p>
            <p>The map is read from what the runs kept. Opening it sends nothing to the target.</p>
          </>
        }
        actions={
          basis &&
          (scanId ? (
            <Link to={scanPath(scanId)} className="text-xs text-fg-muted underline-offset-2 hover:text-fg hover:underline">
              {basis}
            </Link>
          ) : (
            <span className="text-xs text-fg-muted">{basis}</span>
          ))
        }
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading the map" className="divide-y divide-border">
          {[0, 1, 2, 3, 4].map((row) => (
            <div key={row} className="flex h-9 items-center gap-3 px-3.5" style={{ paddingLeft: 14 + (row % 3) * 18 }}>
              <Skeleton className="w-40" />
              <Skeleton className="ml-auto w-20" />
            </div>
          ))}
        </div>
      ) : query.isError || !map ? (
        <ErrorState
          title="Couldn't load the map"
          message={(query.error as Error | null)?.message}
          onRetry={() => void query.refetch()}
        />
      ) : !drawn ? (
        <EmptyState
          icon={Waypoints}
          title={map.basis.kind === "none" ? (NOTHING_YET[map.target_type]?.[0] ?? "Nothing has run to the end yet") : "Nothing to map yet"}
          description={
            map.basis.kind === "none"
              ? (NOTHING_YET[map.target_type]?.[1] ??
                "The map is drawn from the newest pentest with a finished round or, without one, the newest completed scan.")
              : "The run this map is read from kept no page, function or place of the target."
          }
        />
      ) : (
        <>
          {web && map.root.counts.untested > 0 && (
            <PanelToolbar>
              <Segmented<Show>
                label="Which part of the map"
                value={show}
                onChange={(s) => setParams({ show: s === "all" ? "" : s })}
                options={[
                  { value: "all", label: "Everything" },
                  { value: "untested", label: "Untested", count: map.root.counts.untested },
                ]}
              />
            </PanelToolbar>
          )}
          <Summary map={map} />
          {root ? (
            <>
              <div className="flex min-w-0 items-center gap-2 border-b border-border bg-bg-subtle px-3.5 py-2">
                <span className="label-mono shrink-0">{KIND_WORD[root.kind]}</span>
                <span className="min-w-0 truncate font-mono text-xs font-medium text-fg">{root.label}</span>
                {root.detail && <span className="hidden min-w-0 truncate text-xs text-fg-subtle sm:inline">{root.detail}</span>}
                <span className="ml-auto">
                  <StateWord state={root.state} />
                </span>
              </div>
              {/* Everything opens level by level; the untested part opens to its places. */}
              <Tree key={show} root={root} opened={show === "untested"} />
            </>
          ) : (
            <EmptyState title="Nothing untested" description="A test got through at every place this map knows." />
          )}
        </>
      )}
    </Panel>
  );
}
