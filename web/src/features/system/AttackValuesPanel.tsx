import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";

import {
  Badge,
  Button,
  ErrorState,
  InfoTip,
  Input,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  TableSkeleton,
} from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";

/** One value of the set a scan uses (`GET /system/attack-values`). */
export interface AttackValue {
  /** Set for an administrator's own: it can be switched off or removed. */
  id: string | null;
  tactic: string;
  text: string;
  pair: string;
  context: string;
  database: string;
  system: string;
  source: "built-in" | "vendor" | "custom";
  enabled: boolean;
}

export interface AttackValues {
  values: AttackValue[];
  tactics: string[];
  /** Stored or installed, and not sent: each with why. */
  refused: { tactic: string; text: string; reasons: string[] }[];
  /** How many values of a tactic one place is sent at most. */
  per_place: Record<string, number>;
  digest: string;
}

const KEY = ["attack-values"];

const TACTIC: Record<string, { label: string; promise: string; placeholder: string }> = {
  "sql.condition": {
    label: "SQL condition",
    promise:
      "A condition written after the value, and the same one made false. Joined with AND, written with quotes, brackets, =, %, the numbers {n} and {m} and the word LIKE. No other word, no semicolon, no comment.",
    placeholder: "') AND ('{n}' LIKE '{n}",
  },
  "sql.pause": {
    label: "SQL pause",
    promise:
      "Exactly one pause in a database's own syntax, for {d} seconds: SLEEP({d}), pg_sleep({d}), WAITFOR DELAY '0:0:{d}' or DBMS_PIPE.RECEIVE_MESSAGE('x',{d}). Around it only what joins it to the value.",
    placeholder: "') AND SLEEP({d}) AND ('a' LIKE 'a",
  },
  "command.print": {
    label: "Command echo",
    promise:
      "Exactly one echo of a multiplication: echo $(({a}*{b})) or set /a {a}*{b}. Around it only what separates it from the value: ; | & quotes $( ) and a line break.",
    placeholder: "\necho $(({a}*{b}))",
  },
  "command.pause": {
    label: "Command wait",
    promise:
      "Exactly one wait: sleep {d}, ping -n {n} 127.0.0.1 or timeout /t {d} /nobreak. Around it only what separates it from the value.",
    placeholder: "&timeout /t {d} /nobreak&",
  },
  "traversal.file": {
    label: "Traversal path",
    promise: "A path that climbs (../ or ..\\) to etc/passwd or windows\\win.ini, and nothing else.",
    placeholder: "..%2f..%2f..%2fetc/passwd",
  },
};

const DATABASES = ["MySQL", "PostgreSQL", "SQL Server", "Oracle", "SQLite"];
const ANY = "any";

/** What the attack classes write after a value: the built-in values, a
 *  definition package's, and the administrator's own. Each is held to what
 *  its tactic promises before it is saved; one that breaks it is refused
 *  with the reason. */
export function AttackValuesPanel({ canManage }: { canManage: boolean }) {
  const query = useQuery({ queryKey: KEY, queryFn: () => api.get<AttackValues>("/system/attack-values") });
  if (query.isPending) return <TableSkeleton rows={4} cols={3} />;
  if (query.isError) {
    return <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />;
  }
  const data = query.data;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="label-mono">
          {data.values.length} value{data.values.length === 1 ? "" : "s"}
        </span>
        <InfoTip label="About attack values">
          What the SQL-injection and command-injection classes write after the value they test. Only a scan with
          both keys sends them. Each value keeps a promise that is checked before it is saved, whoever wrote it:
          one pause, one echo, a condition joined with AND, and nothing else. So no value holds a second statement,
          another command, a redirection or a table&apos;s name. Adding or removing one makes plans that send these
          classes stale: they were approved with the values as they were.
        </InfoTip>
        {data.refused.length > 0 && (
          <span className="flex items-center gap-1.5">
            <Badge tone="danger">{data.refused.length} not sent</Badge>
            <InfoTip label="About values that are not sent">
              {data.refused.map((r) => `${r.text}: ${r.reasons.join("; ")}`).join(" · ")}
            </InfoTip>
          </span>
        )}
      </div>
      {data.tactics.map((tactic) => (
        <TacticPanel
          key={tactic}
          tactic={tactic}
          values={data.values.filter((v) => v.tactic === tactic)}
          perPlace={data.per_place[tactic]}
          canManage={canManage}
        />
      ))}
    </div>
  );
}

function TacticPanel({
  tactic,
  values,
  perPlace,
  canManage,
}: {
  tactic: string;
  values: AttackValue[];
  perPlace: number | undefined;
  canManage: boolean;
}) {
  const qc = useQueryClient();
  const about = TACTIC[tactic] ?? { label: tactic, promise: "", placeholder: "" };
  const [text, setText] = useState("");
  const [pair, setPair] = useState("");
  const [database, setDatabase] = useState(ANY);
  const done = () => void qc.invalidateQueries({ queryKey: KEY });

  const add = useMutation({
    mutationFn: () =>
      api.post<AttackValue>("/system/attack-values", {
        tactic,
        text,
        pair: tactic === "sql.condition" ? pair : "",
        database: tactic.startsWith("sql.") && database !== ANY ? database : "",
      }),
    onSuccess: () => {
      setText("");
      setPair("");
      done();
      toast("Value added", { tone: "success" });
    },
  });
  const flip = useMutation({
    mutationFn: (v: AttackValue) => api.patch<AttackValue>(`/system/attack-values/${v.id}`, { enabled: !v.enabled }),
    onSuccess: done,
    onError: (e) => toast("Couldn't update", { tone: "error", description: (e as ApiError).message }),
  });
  const remove = useMutation({
    mutationFn: (v: AttackValue) => api.del(`/system/attack-values/${v.id}`),
    onSuccess: done,
    onError: (e) => toast("Couldn't remove", { tone: "error", description: (e as ApiError).message }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (text) add.mutate();
  };

  return (
    <Panel className="overflow-hidden" aria-label={about.label}>
      <PanelHeader
        eyebrow="Attack values"
        title={about.label}
        info={
          <>
            {about.promise}
            {perPlace ? ` A place is sent ${perPlace} of them at most, whatever the list holds.` : ""}
          </>
        }
        actions={<span className="font-mono text-2xs text-fg-subtle">{values.length}</span>}
      />
      <PanelBody className="space-y-2">
        <ul className="divide-y divide-border">
          {values.map((v) => (
            <li key={`${v.text}-${v.source}`} className="flex flex-wrap items-center gap-2 py-1.5">
              <code className="min-w-0 flex-1 font-mono text-xs break-all whitespace-pre-wrap text-fg">{v.text}</code>
              {v.database && <Badge tone="outline">{v.database}</Badge>}
              {v.system && <Badge tone="outline">{v.system}</Badge>}
              <Badge tone="outline" mono>
                {v.source}
              </Badge>
              {canManage && v.id && (
                <>
                  <Switch
                    checked={v.enabled}
                    onCheckedChange={() => flip.mutate(v)}
                    aria-label={`${v.enabled ? "Disable" : "Enable"} ${v.text}`}
                  />
                  <Button size="sm" variant="ghost" aria-label={`Remove ${v.text}`} onClick={() => remove.mutate(v)}>
                    <Trash2 aria-hidden />
                  </Button>
                </>
              )}
            </li>
          ))}
        </ul>
        {canManage && (
          <form onSubmit={submit} className="space-y-2 border-t border-border pt-2">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                aria-label={`New ${about.label} value`}
                value={text}
                onChange={(e) => setText(e.target.value)}
                placeholder={about.placeholder}
                maxLength={300}
                spellCheck={false}
                autoComplete="off"
                className="min-w-48 flex-1 font-mono"
              />
              {tactic === "sql.condition" && (
                <Input
                  aria-label="The same condition made false"
                  value={pair}
                  onChange={(e) => setPair(e.target.value)}
                  placeholder="') AND ('{n}' LIKE '{m}"
                  maxLength={300}
                  spellCheck={false}
                  autoComplete="off"
                  className="min-w-48 flex-1 font-mono"
                />
              )}
              {tactic.startsWith("sql.") && (
                <Select value={database} onValueChange={setDatabase}>
                  <SelectTrigger aria-label="Database" className="w-36">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ANY}>Any database</SelectItem>
                    {DATABASES.map((d) => (
                      <SelectItem key={d} value={d}>
                        {d}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
              <Button type="submit" size="sm" loading={add.isPending} disabled={!text}>
                <Plus aria-hidden /> Add
              </Button>
            </div>
            {add.isError && (
              <p role="alert" className="text-sm text-danger">
                {(add.error as ApiError).message}
              </p>
            )}
          </form>
        )}
      </PanelBody>
    </Panel>
  );
}
