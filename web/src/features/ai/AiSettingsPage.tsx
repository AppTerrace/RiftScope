import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleCheck, CircleX, Lock, PlugZap, ShieldAlert, TriangleAlert } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Dialog,
  DialogClose,
  DialogContent,
  ErrorState,
  Field,
  InfoTip,
  Input,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  UsageBar,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { EditionBadge } from "@/features/licensing/EditionBadge";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { toast } from "@/lib/toast";
import type {
  AiLevel,
  AiLevelChange,
  AiMode,
  AiModelsChange,
  AiSeatKey,
  AiSettings,
  AiSettingsChange,
  AiSettingsTest,
} from "@/lib/types_ext";
import { AI_LEVELS, aiLevelLabel, modelAnswers } from "./levels";

const AI_SETTINGS_KEY = ["ai-settings"];

const MODES: { value: AiMode; label: string; aside: string }[] = [
  { value: "heuristic", label: "Built-in proposer", aside: "no model, nothing leaves this server" },
  { value: "hosted", label: "Hosted model", aside: "a provider's API, with your key" },
  { value: "self_hosted", label: "Self-hosted model", aside: "an endpoint on your network" },
  { value: "disabled", label: "Off", aside: "no agent proposes" },
];

const isMode = (v: string): v is AiMode => MODES.some((m) => m.value === v);

/** Who answers, as the AI agents page says it. */
function answeredBy(s: AiSettings): string {
  const st = s.status;
  if (!st.enabled || st.mode === "disabled") return "No agent proposes";
  if (st.mode === "misconfigured") return st.error ?? "It cannot answer as it is set";
  if (st.mode === "hosted") return `${s.model}, hosted`;
  if (st.mode === "self_hosted") return `${s.model}, self-hosted`;
  return "Built-in proposer, on this server";
}

/** Admin › AI settings: which model answers the AI agents, and the hosted
 *  model's API key. What is saved here is used in place of the server's own
 *  settings (RS_AI_*); the key is stored encrypted and never shown again. */
export function AiSettingsPage() {
  const q = useQuery({ queryKey: AI_SETTINGS_KEY, queryFn: () => api.get<AiSettings>("/ai/settings") });
  const s = q.data;
  return (
    <>
      <PageHeader
        title="AI settings"
        info={
          <>
            Which model answers when an AI agent is asked for a proposal, and the key it is asked with. What is saved
            here is used in place of the server&apos;s own settings (<code>RS_AI_*</code>) at the next proposal, with
            no restart. The key is stored encrypted and is never shown again. The agents still only propose: a person
            approves every change.
          </>
        }
        actions={
          <Link to="/admin/ai" className="text-sm font-medium text-accent-text hover:underline">
            AI agents
          </Link>
        }
      />
      <PageBody className="max-w-3xl space-y-4">
        {q.isPending ? (
          <LoadingState label="Reading the AI settings" />
        ) : q.isError || !s ? (
          <ErrorState message={(q.error as Error | null)?.message} onRetry={() => void q.refetch()} />
        ) : (
          <>
            <Notices settings={s} />
            <Now settings={s} />
            {/* A save answers with new settings: the form starts over from them. */}
            <SettingsForm key={`${s.updated_at}-${s.mode}-${s.model}-${s.key_hint}`} settings={s} />
            <LevelPanel
              key={`level-${s.updated_at}-${s.level}-${s.bulk_model}-${s.monthly_token_cap}`}
              settings={s}
            />
            {s.seats && s.seats.length > 0 && (
              <ModelsPanel
                key={`models-${s.updated_at}-${s.model}-${s.bulk_model}-${s.monthly_cost_cap ?? 0}`}
                settings={s}
              />
            )}
          </>
        )}
      </PageBody>
    </>
  );
}

function Notice({ tone, icon, children }: { tone: "danger" | "neutral"; icon: ReactNode; children: ReactNode }) {
  return (
    <div
      className={cn(
        "flex flex-wrap items-start gap-2 px-3 py-2 text-sm",
        tone === "danger"
          ? "border-l-2 border-danger bg-danger-weak text-fg"
          : "rounded-[var(--radius-md)] border border-border bg-bg-subtle text-fg-muted",
      )}
    >
      <span className="mt-0.5 shrink-0">{icon}</span>
      <span className="min-w-0 flex-1">{children}</span>
    </div>
  );
}

/** What stands in the way of the settings below, each said once. */
function Notices({ settings: s }: { settings: AiSettings }) {
  return (
    <>
      {!s.enabled && (
        <Notice tone="neutral" icon={<Lock className="size-3.5 text-fg-subtle" aria-hidden />}>
          The AI layer is switched off on the server (<code>RS_AI_ENABLED</code>). What is saved here is kept, and
          used once it is on.
        </Notice>
      )}
      {s.key_unreadable && (
        <Notice tone="danger" icon={<ShieldAlert className="size-4 text-danger" aria-hidden />}>
          The saved API key can no longer be read: the server&apos;s secret key changed. Enter the key again.
        </Notice>
      )}
      {!s.models_licensed && (
        <Notice tone="neutral" icon={<Lock className="size-3.5 text-fg-subtle" aria-hidden />}>
          <span className="inline-flex flex-wrap items-center gap-2">
            Model-backed proposals are not part of this edition: the built-in proposer answers, whatever is chosen
            here.
            <EditionBadge feature="ai.models" />
          </span>
        </Notice>
      )}
    </>
  );
}

/** How the layer stands now, and a way to ask the model whether it is there. */
function Now({ settings: s }: { settings: AiSettings }) {
  const test = useMutation({ mutationFn: () => api.post<AiSettingsTest>("/ai/settings/test") });
  const st = s.status;
  const off = !st.enabled || st.mode === "disabled";
  const broken = st.mode === "misconfigured";
  return (
    <Panel aria-label="Answering now">
      <PanelHeader
        title="Answering now"
        info="The connection test looks the saved model up with the saved key. It generates nothing, and sends nothing about a project or a target."
        actions={
          <Button size="sm" onClick={() => test.mutate()} loading={test.isPending}>
            <PlugZap aria-hidden />
            Test connection
          </Button>
        }
      />
      <PanelBody className="space-y-2 text-sm">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
          <Badge tone={off ? "neutral" : broken ? "danger" : "accent"}>
            {off ? "Off" : broken ? "Misconfigured" : "Propose-only"}
          </Badge>
          <span className="text-fg">{answeredBy(s)}</span>
          <Badge tone="outline" mono>
            {s.mode_source === "saved" ? "saved here" : "server setting"}
          </Badge>
        </div>
        {s.updated_at && s.mode_source === "saved" && (
          <p className="text-xs text-fg-subtle">
            Changed {stamp(s.updated_at)}
            {s.updated_by_name ? ` by ${s.updated_by_name}` : ""}
          </p>
        )}
        {(test.data || test.isError) && (
          <p role="status" className="flex items-start gap-1.5 text-sm text-fg">
            {test.data?.ok ? (
              <CircleCheck className="mt-0.5 size-4 shrink-0 text-accent-text" aria-hidden />
            ) : (
              <CircleX className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
            )}
            <span>{test.data ? test.data.message : `The test could not run: ${(test.error as Error).message}`}</span>
          </p>
        )}
      </PanelBody>
    </Panel>
  );
}

function SettingsForm({ settings: s }: { settings: AiSettings }) {
  const qc = useQueryClient();
  const [mode, setMode] = useState<AiMode>(isMode(s.mode) ? s.mode : "heuristic");
  const [model, setModel] = useState(s.model);
  const [apiKey, setApiKey] = useState("");
  const [removing, setRemoving] = useState(false);

  const applied = (data: AiSettings, said: string) => {
    qc.setQueryData(AI_SETTINGS_KEY, data);
    // The AI agents page and the Admin overview show who answers.
    void qc.invalidateQueries({ queryKey: ["ai-status"] });
    toast(said, { tone: "success" });
  };
  const change = (body: AiSettingsChange) => api.putJson<AiSettings>("/ai/settings", body);

  const save = useMutation({
    mutationFn: () =>
      change({
        mode,
        model: mode === "hosted" || mode === "self_hosted" ? model.trim() : null,
        ...(mode === "hosted" && apiKey.trim() ? { api_key: apiKey.trim() } : {}),
      }),
    onSuccess: (d) => applied(d, "AI settings saved"),
  });
  const reset = useMutation({
    mutationFn: () => change({ mode: null }),
    onSuccess: (d) => applied(d, "The server's settings are used again"),
  });
  const removeKey = useMutation({
    // What is saved stays as it is; only the key goes.
    mutationFn: () =>
      change({
        mode: s.mode_source === "saved" && isMode(s.mode) ? s.mode : null,
        model: s.model_source === "saved" ? s.model : null,
        clear_api_key: true,
      }),
    onSuccess: (d) => {
      setRemoving(false);
      applied(d, "Saved API key removed");
    },
  });

  const pick = (next: AiMode) => {
    setMode(next);
    // Each kind of model has its own names: start from the one this kind last had.
    if (next === "hosted") {
      setModel(s.mode === "hosted" ? s.model : (s.hosted_models[0] ?? ""));
    } else if (next === "self_hosted") {
      setModel(
        s.mode === "self_hosted" ? s.model : s.environment.mode === "self_hosted" ? s.environment.model : "",
      );
    }
  };
  // A hosted model can be chosen without a key yet: the key is typed below.
  const blocked = (m: AiMode): string => {
    if (m === "hosted") return s.air_gapped ? "this installation is air-gapped" : "";
    if (m === "self_hosted") return s.environment.base_url_set ? "" : "no address is set on the server";
    return "";
  };
  const hasKey = s.has_saved_key || s.environment.has_key;
  const needsKey = mode === "hosted" && !hasKey && !apiKey.trim();
  const needsModel = (mode === "hosted" || mode === "self_hosted") && !model.trim();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!needsKey && !needsModel) save.mutate();
  };
  // The form is made anew when what is saved changes: what it opened with is
  // what is saved. A typed key is guarded like the rest, and kept nowhere.
  const now = JSON.stringify([mode, model, apiKey]);
  const [opened] = useState(now);
  useUnsavedChanges({
    dirty: now !== opened,
    what: "the AI settings",
    onSave: needsKey || needsModel ? undefined : () => save.mutate(),
    saving: save.isPending,
  });

  return (
    <Panel aria-label="Settings">
      <PanelHeader
        title="Settings"
        info={
          <>
            Saving applies at the next proposal, in the API and in the worker, with no restart. Two things stay the
            server&apos;s: its off switch (<code>RS_AI_ENABLED</code>) and the address of a self-hosted model (
            <code>RS_AI_BASE_URL</code>), because an address inside your network that this server will call is not
            taken from a web form.
          </>
        }
      />
      <PanelBody>
        <form onSubmit={submit} className="space-y-5">
          <fieldset className="space-y-1">
            <legend className="mb-1.5 text-sm font-medium text-fg">Answered by</legend>
            {MODES.map((m) => {
              const why = blocked(m.value);
              return (
                <label
                  key={m.value}
                  className={cn(
                    "flex cursor-pointer items-start gap-2 rounded-[var(--radius-md)] px-1 py-1 text-sm text-fg",
                    why && "cursor-not-allowed text-fg-subtle",
                  )}
                >
                  <input
                    type="radio"
                    name="ai-mode"
                    checked={mode === m.value}
                    disabled={!!why}
                    onChange={() => pick(m.value)}
                    className="mt-0.5 size-3.5 shrink-0 accent-[var(--accent-line)]"
                  />
                  <span className="min-w-0">
                    {m.label}
                    <span className="text-fg-subtle"> · {why || m.aside}</span>
                  </span>
                </label>
              );
            })}
          </fieldset>

          {mode === "hosted" && (
            <>
              <p className="flex items-start gap-2 rounded-[var(--radius-md)] border-l-2 border-border-strong bg-bg-subtle px-3 py-2 text-sm text-fg">
                <TriangleAlert className="mt-0.5 size-4 shrink-0 text-fg-muted" aria-hidden />
                <span>
                  A hosted model is another party. What an agent is shown of a finding, a target&apos;s pages and
                  forms, or an app&apos;s code is sent to the provider of the hosted model
                  {s.hosted_backend ? ` (${s.hosted_backend})` : ""}, with secrets masked first.
                </span>
              </p>
              <Field
                id="ai-model"
                label="Model"
                tip="A model id of the hosted provider. The list suggests the ones in this installation's model catalog; any id can be typed, and Test connection says whether the key can use it."
                error={needsModel ? "A model is needed" : null}
              >
                <Input
                  id="ai-model"
                  list="ai-hosted-models"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  maxLength={120}
                  spellCheck={false}
                  autoComplete="off"
                  className="font-mono"
                />
              </Field>
              <datalist id="ai-hosted-models">
                {s.hosted_models.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
              <Field
                id="ai-key"
                label="API key"
                tip="A key from the hosted provider's console. It is stored encrypted on this server, sent only to that provider, and never shown again: this page shows its last four characters."
                hint={
                  s.has_saved_key
                    ? `Saved, ends in ${s.key_hint}. Leave empty to keep it.`
                    : s.environment.has_key
                      ? "The server has one (RS_AI_API_KEY). Enter a key to use another."
                      : undefined
                }
                error={needsKey ? "A key is needed for the hosted model" : null}
                aside={
                  s.has_saved_key ? (
                    <button
                      type="button"
                      onClick={() => setRemoving(true)}
                      className="text-xs text-fg-muted hover:text-fg hover:underline"
                    >
                      Remove saved key
                    </button>
                  ) : undefined
                }
              >
                <Input
                  id="ai-key"
                  type="password"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  maxLength={512}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={s.has_saved_key ? "••••••••" : "sk-ant-…"}
                  className="font-mono"
                />
              </Field>
            </>
          )}

          {mode === "self_hosted" && (
            <>
              <Field
                id="ai-model"
                label="Model"
                hint="The name the endpoint serves it under"
                error={needsModel ? "A model is needed" : null}
              >
                <Input
                  id="ai-model"
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  maxLength={120}
                  spellCheck={false}
                  autoComplete="off"
                  className="font-mono"
                />
              </Field>
              <p className="flex items-center gap-1 text-sm text-fg-muted">
                Address and key: the server&apos;s
                <InfoTip label="About the address">
                  The endpoint&apos;s address is <code>RS_AI_BASE_URL</code> and its key, where it asks for one, is{" "}
                  <code>RS_AI_API_KEY</code>, both in the server&apos;s environment. The hosted model&apos;s key saved on this
                  page is never sent to it.
                </InfoTip>
              </p>
            </>
          )}

          {(save.isError || reset.isError) && (
            <p role="alert" className="text-sm text-danger">
              {((save.error ?? reset.error) as ApiError).message}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
            <Button type="submit" variant="primary" loading={save.isPending} disabled={needsKey || needsModel}>
              Save
            </Button>
            {s.mode_source === "saved" && (
              <Button type="button" variant="ghost" loading={reset.isPending} onClick={() => reset.mutate()}>
                Use the server&apos;s settings
              </Button>
            )}
            {s.mode_source === "saved" && (
              <InfoTip label="About the server's settings">
                Gives the mode and the model back to the server&apos;s environment (<code>RS_AI_MODE</code>, now{" "}
                <span className="font-mono">{s.environment.mode}</span>). A saved key is kept until it is removed.
              </InfoTip>
            )}
          </div>
        </form>
      </PanelBody>

      <Dialog
        open={removing}
        onOpenChange={(o) => {
          if (!o) {
            setRemoving(false);
            removeKey.reset();
          }
        }}
      >
        {removing && (
          <DialogContent
            title="Remove the saved API key?"
            description={
              s.environment.has_key
                ? "The hosted model is then asked with the server's own key (RS_AI_API_KEY)."
                : "The hosted model cannot answer without a key: choose another mode first, or it is refused."
            }
            footer={
              <>
                <DialogClose asChild>
                  <Button size="sm">Cancel</Button>
                </DialogClose>
                <Button size="sm" variant="danger" loading={removeKey.isPending} onClick={() => removeKey.mutate()}>
                  Remove key
                </Button>
              </>
            }
          >
            <p className="font-mono text-xs text-fg-muted">Ends in {s.key_hint}</p>
            {removeKey.isError && (
              <p role="alert" className="mt-2 text-sm text-danger">
                {(removeKey.error as ApiError).message}
              </p>
            )}
          </DialogContent>
        )}
      </Dialog>
    </Panel>
  );
}

const ROLES: { key: string; label: string }[] = [
  { key: "plans", label: "Planning" },
  { key: "reads_findings", label: "Reading findings" },
  { key: "reads_whole", label: "Apps and reports" },
  { key: "answers", label: "Answering questions" },
];

const count = (n: number) => n.toLocaleString("en");

/** What models were asked this month, as counts: proposals, tokens against
 *  the cap, and which kind of agent the tokens went to. */
function ThisMonth({ settings: s }: { settings: AiSettings }) {
  const m = s.month;
  const spent = ROLES.filter((r) => (m.by_role[r.key] ?? 0) > 0);
  return (
    <div aria-label="This month" className="space-y-1.5 rounded-[var(--radius-md)] border border-border px-3 py-2">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
        <span className="label-mono">This month</span>
        <span className={cn("font-mono text-xs tabular-nums", m.reached ? "text-danger" : "text-fg")}>
          {count(m.tokens)}
          <span className="text-fg-subtle"> / {m.cap > 0 ? count(m.cap) : "∞"} tokens</span>
        </span>
      </div>
      <UsageBar used={m.tokens} max={m.cap} />
      <p className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-muted">
        <span>
          {count(m.proposals)} proposal{m.proposals === 1 ? "" : "s"} by a model
        </span>
        {spent.map((r) => (
          <span key={r.key}>
            {r.label} {count(m.by_role[r.key] ?? 0)}
          </span>
        ))}
        {m.reached && (
          <span className="text-danger">Cap reached: the built-in proposer answers, and Ask answers nothing</span>
        )}
      </p>
    </div>
  );
}

/** How much of the agents' work a model does — No AI, Less, Half or Full —
 *  with a second model for the agents that read findings and a month's cap:
 *  the three things that decide what the layer costs. */
function LevelPanel({ settings: s }: { settings: AiSettings }) {
  const qc = useQueryClient();
  const [level, setLevel] = useState<AiLevel>(s.level);
  const [cap, setCap] = useState(s.monthly_token_cap > 0 ? String(s.monthly_token_cap) : "");

  const change = (body: AiLevelChange) => api.putJson<AiSettings>("/ai/settings/level", body);
  const applied = (data: AiSettings, said: string) => {
    qc.setQueryData(AI_SETTINGS_KEY, data);
    void qc.invalidateQueries({ queryKey: ["ai-status"] });
    toast(said, { tone: "success" });
  };
  const capNumber = cap.trim() === "" ? 0 : Number(cap);
  const badCap = !Number.isInteger(capNumber) || capNumber < 0;
  const save = useMutation({
    mutationFn: () => change({ level, monthly_token_cap: capNumber }),
    onSuccess: (d) => applied(d, `AI level: ${aiLevelLabel(d.level)}`),
  });
  const reset = useMutation({
    mutationFn: () => change({ level: null, monthly_token_cap: null }),
    onSuccess: (d) => applied(d, "The server's level is used again"),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!badCap) save.mutate();
  };
  const now = JSON.stringify([level, cap]);
  const [opened] = useState(now);
  useUnsavedChanges({
    dirty: now !== opened,
    what: "the AI level",
    onSave: badCap ? undefined : () => save.mutate(),
    saving: save.isPending,
  });
  const asked = modelAnswers(s.status.mode);

  return (
    <Panel aria-label="How much AI">
      <PanelHeader
        title="How much AI"
        info={
          <>
            Whether a model answers an agent at all; which model answers is set below. What an agent costs is how
            often it asks. Planning asks a few times a pentest. Triage, fix advice and
            compliance mapping ask once for every finding, each of the three: sixty findings are 180 calls. Every
            agent also has a built-in form that asks no model. Where the level leaves an agent out, that form
            answers, and the proposal says so. A project can choose a lower level than this one, never a higher.
          </>
        }
        actions={
          !asked ? (
            <span className="flex items-center gap-1.5">
              <Badge tone="outline">No model answers</Badge>
              <InfoTip label="About the level without a model">
                With the built-in proposer, or with the layer off, no model is asked whatever is chosen here. The
                level is kept, and used once a model answers.
              </InfoTip>
            </span>
          ) : undefined
        }
      />
      <PanelBody>
        <form onSubmit={submit} className="space-y-5">
          <fieldset className="space-y-1">
            <legend className="mb-1.5 text-sm font-medium text-fg">A model answers for</legend>
            {AI_LEVELS.map((l) => (
              <label
                key={l.value}
                className="flex cursor-pointer items-start gap-2 rounded-[var(--radius-md)] px-1 py-1 text-sm text-fg"
              >
                <input
                  type="radio"
                  name="ai-level"
                  checked={level === l.value}
                  onChange={() => setLevel(l.value)}
                  className="mt-0.5 size-3.5 shrink-0 accent-[var(--accent-line)]"
                />
                <span className="min-w-0">
                  {l.label}
                  <span className="text-fg-subtle"> · {l.aside}</span>
                </span>
              </label>
            ))}
          </fieldset>

          <Field
            id="ai-token-cap"
            label="Most tokens a month"
            tip="Tokens in and out of every proposal a model answers, in a calendar month (UTC). Once reached, the built-in proposer answers until the month ends. Empty: no cap."
            error={badCap ? "A whole number, or empty for no cap" : null}
          >
            <Input
              id="ai-token-cap"
              inputMode="numeric"
              value={cap}
              onChange={(e) => setCap(e.target.value)}
              maxLength={15}
              autoComplete="off"
              placeholder="No cap"
              className="font-mono"
            />
          </Field>

          <ThisMonth settings={s} />

          {(save.isError || reset.isError) && (
            <p role="alert" className="text-sm text-danger">
              {((save.error ?? reset.error) as ApiError).message}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
            <Button type="submit" variant="primary" loading={save.isPending} disabled={badCap}>
              Save level
            </Button>
            {s.level_source === "saved" && (
              <Button type="button" variant="ghost" loading={reset.isPending} onClick={() => reset.mutate()}>
                Use the server&apos;s level
              </Button>
            )}
          </div>
        </form>
      </PanelBody>
    </Panel>
  );
}


const SEAT_TIP: Record<AiSeatKey, string> = {
  planning:
    "Plans a round and defines the attack: the round designer, the scan planner, the design brief. A few calls a pentest, each steering a whole round. It is the model chosen above, and it answers any seat left empty.",
  run: "Works inside a scan: the director, the requests a model writes, a report's summary, the triage of High and Critical findings. Many small calls, each checked by code. Empty: the planning model.",
  reading:
    "Reads in bulk: a design document section by section, a specification's functions, fix advice and compliance mapping for every finding. Its answers are checked against what was read. Empty: the planning model.",
};
const EFFORTS = ["", "low", "medium", "high", "xhigh", "max"];
const money = (n: number) => `US$${n.toLocaleString("en", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const selectClass =
  "h-7 rounded-[var(--radius-md)] border border-border bg-bg px-1.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-line)]";

/** A model for each kind of work: the three seats, the roles that sit in
 *  them, what each model costs, and the month's cap in money. */
function ModelsPanel({ settings: s }: { settings: AiSettings }) {
  const qc = useQueryClient();
  const seat = (key: AiSeatKey) => s.seats?.find((x) => x.seat === key);
  const [run, setRun] = useState(seat("run")?.own ?? "");
  const [reading, setReading] = useState(seat("reading")?.own ?? "");
  const [cap, setCap] = useState((s.monthly_cost_cap ?? 0) > 0 ? String(s.monthly_cost_cap) : "");
  const [roles, setRoles] = useState(() =>
    Object.fromEntries((s.roles ?? []).map((r) => [r.role, { seat: r.seat, effort: r.effort }])),
  );
  const [prices, setPrices] = useState(() =>
    Object.fromEntries((s.prices ?? []).map((p) => [p.model, { input: String(p.input), output: String(p.output) }])),
  );
  const capNumber = cap.trim() === "" ? 0 : Number(cap);
  const badCap = !Number.isFinite(capNumber) || capNumber < 0;
  const hosted = s.mode === "hosted";

  const save = useMutation({
    mutationFn: () => {
      const moved: NonNullable<AiModelsChange["roles"]> = {};
      for (const r of s.roles ?? []) {
        const now = roles[r.role];
        if (now && (now.seat !== r.default_seat || now.effort !== r.default_effort)) moved[r.role] = now;
      }
      // A price is sent where it was saved before, or differs from the one shown.
      const priced: NonNullable<AiModelsChange["prices"]> = {};
      for (const p of s.prices ?? []) {
        const now = prices[p.model];
        if (!now) continue;
        const input = Number(now.input);
        const output = Number(now.output);
        if (!Number.isFinite(input) || !Number.isFinite(output) || input < 0 || output < 0) continue;
        if (p.source === "saved" || input !== p.input || output !== p.output) priced[p.model] = { input, output };
      }
      return api.putJson<AiSettings>("/ai/settings/models", {
        run_model: run.trim(),
        reading_model: reading.trim(),
        roles: moved,
        prices: priced,
        monthly_cost_cap: capNumber,
      } satisfies AiModelsChange);
    },
    onSuccess: (d) => {
      qc.setQueryData(AI_SETTINGS_KEY, d);
      void qc.invalidateQueries({ queryKey: ["ai-status"] });
      toast("Models saved", { tone: "success" });
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!badCap) save.mutate();
  };
  const now = JSON.stringify([run, reading, cap, roles, prices]);
  const [opened] = useState(now);
  useUnsavedChanges({
    dirty: now !== opened,
    what: "the AI models",
    onSave: badCap ? undefined : () => save.mutate(),
    saving: save.isPending,
  });
  const m = s.month;
  const bySeat = Object.entries(m.cost_by_seat ?? {}).filter(([, v]) => v > 0);

  return (
    <Panel aria-label="A model for each kind of work">
      <PanelHeader
        title="A model for each kind of work"
        info={
          <>
            <p>
              Three seats. Planning takes the highest model: it asks a few times a pentest, and each answer steers a
              whole round. Run works inside a scan, with many small calls. Reading reads documents and findings in
              bulk, where a smaller model is enough because code checks what it read.
            </p>
            <p>
              An empty seat is answered by the planning model, so one model still works. Where a model declines a
              request, the next seat up is asked once; after that the built-in form answers.
            </p>
          </>
        }
      />
      <PanelBody>
        <form onSubmit={submit} className="space-y-5">
          {hosted && (s.presets?.length ?? 0) > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="label-mono">Presets</span>
              {s.presets!.map((p) => (
                <Button
                  key={p.key}
                  type="button"
                  size="sm"
                  variant="secondary"
                  title={p.does}
                  onClick={() => {
                    setRun(p.run);
                    setReading(p.reading);
                  }}
                >
                  {p.title}
                </Button>
              ))}
              <InfoTip label="About the presets">
                A preset fills the run and reading seats. The planning model is the one chosen with the mode above:
                change it there. Nothing is saved until Save models.
              </InfoTip>
            </div>
          )}

          <Field id="ai-seat-planning" label="Planning" tip={SEAT_TIP.planning}>
            <Input id="ai-seat-planning" value={seat("planning")?.model ?? s.model} readOnly className="font-mono" />
          </Field>
          <Field id="ai-seat-run" label="Run" tip={SEAT_TIP.run}>
            <Input
              id="ai-seat-run"
              list={hosted ? "ai-seat-models" : undefined}
              value={run}
              onChange={(e) => setRun(e.target.value)}
              maxLength={120}
              spellCheck={false}
              autoComplete="off"
              placeholder="The planning model"
              className="font-mono"
            />
          </Field>
          <Field
            id="ai-seat-reading"
            label="Reading"
            tip={
              SEAT_TIP.reading +
              (seat("reading")?.own_address
                ? " On this server the reading seat has an address of its own: a model inside the network."
                : "")
            }
          >
            <Input
              id="ai-seat-reading"
              list={hosted && !seat("reading")?.own_address ? "ai-seat-models" : undefined}
              value={reading}
              onChange={(e) => setReading(e.target.value)}
              maxLength={120}
              spellCheck={false}
              autoComplete="off"
              placeholder="The planning model"
              className="font-mono"
            />
          </Field>
          <datalist id="ai-seat-models">
            {s.hosted_models.map((x) => (
              <option key={x} value={x} />
            ))}
          </datalist>

          <Field
            id="ai-cost-cap"
            label="Most money a month (US$)"
            tip="What models cost in a calendar month (UTC), from each model's price below. Once reached, the built-in form of each agent answers until the month ends. Empty: no cap. The cap in tokens above still holds beside it."
            error={badCap ? "An amount, or empty for no cap" : null}
          >
            <Input
              id="ai-cost-cap"
              inputMode="decimal"
              value={cap}
              onChange={(e) => setCap(e.target.value)}
              maxLength={12}
              autoComplete="off"
              placeholder="No cap"
              className="font-mono"
            />
          </Field>

          <div aria-label="This month in money" className="space-y-1.5 rounded-[var(--radius-md)] border border-border px-3 py-2">
            <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
              <span className="label-mono">This month</span>
              <span className={cn("font-mono text-xs tabular-nums", m.reached ? "text-danger" : "text-fg")}>
                {money(m.cost ?? 0)}
                <span className="text-fg-subtle"> / {(m.cost_cap ?? 0) > 0 ? money(m.cost_cap!) : "no cap"}</span>
              </span>
            </div>
            <UsageBar used={m.cost ?? 0} max={m.cost_cap ?? 0} />
            {(bySeat.length > 0 || (m.unpriced?.length ?? 0) > 0) && (
              <p className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-fg-muted">
                {bySeat.map(([key, v]) => (
                  <span key={key}>
                    {key} {money(v)}
                  </span>
                ))}
                {(m.unpriced?.length ?? 0) > 0 && (
                  <span className="text-warning">No price: {m.unpriced!.join(", ")}</span>
                )}
              </p>
            )}
          </div>

          <details className="rounded-[var(--radius-md)] border border-border">
            <summary className="cursor-pointer px-3 py-2 text-sm text-fg">
              Roles · {(s.roles ?? []).filter((r) => roles[r.role]?.seat !== r.default_seat).length} moved
            </summary>
            <table className="w-full border-t border-border text-xs">
              <thead className="text-left text-fg-subtle">
                <tr>
                  <th className="px-3 py-1.5 font-medium">Role</th>
                  <th className="px-2 py-1.5 font-medium">Asks</th>
                  <th className="px-2 py-1.5 font-medium">Seat</th>
                  <th className="px-2 py-1.5 font-medium">Effort</th>
                </tr>
              </thead>
              <tbody>
                {(s.roles ?? []).map((r) => (
                  <tr key={r.role} className="border-t border-border">
                    <td className="px-3 py-1.5 text-fg">{r.title}</td>
                    <td className="px-2 py-1.5 text-fg-muted">{r.often}</td>
                    <td className="px-2 py-1.5">
                      <select
                        aria-label={`Seat of ${r.title}`}
                        className={selectClass}
                        value={roles[r.role]?.seat ?? r.seat}
                        onChange={(e) =>
                          setRoles((all) => ({
                            ...all,
                            [r.role]: { effort: all[r.role]?.effort ?? r.effort, seat: e.target.value as AiSeatKey },
                          }))
                        }
                      >
                        <option value="planning">Planning</option>
                        <option value="run">Run</option>
                        <option value="reading">Reading</option>
                      </select>
                    </td>
                    <td className="px-2 py-1.5">
                      <select
                        aria-label={`Effort of ${r.title}`}
                        className={selectClass}
                        value={roles[r.role]?.effort ?? r.effort}
                        onChange={(e) =>
                          setRoles((all) => ({
                            ...all,
                            [r.role]: { seat: all[r.role]?.seat ?? r.seat, effort: e.target.value },
                          }))
                        }
                      >
                        {EFFORTS.map((x) => (
                          <option key={x} value={x}>
                            {x || "model's own"}
                          </option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>

          <details className="rounded-[var(--radius-md)] border border-border">
            <summary className="cursor-pointer px-3 py-2 text-sm text-fg">Prices · US$ a million tokens</summary>
            <table className="w-full border-t border-border text-xs">
              <thead className="text-left text-fg-subtle">
                <tr>
                  <th className="px-3 py-1.5 font-medium">Model</th>
                  <th className="px-2 py-1.5 font-medium">In</th>
                  <th className="px-2 py-1.5 font-medium">Out</th>
                  <th className="px-2 py-1.5 font-medium">From</th>
                </tr>
              </thead>
              <tbody>
                {(s.prices ?? []).map((p) => (
                  <tr key={p.model} className="border-t border-border">
                    <td className="px-3 py-1.5 font-mono text-fg">
                      {p.model}
                      {p.in_use && <span className="ml-1.5 text-fg-subtle">in use</span>}
                    </td>
                    {(["input", "output"] as const).map((side) => (
                      <td key={side} className="px-2 py-1.5">
                        <input
                          aria-label={`${side === "input" ? "Input" : "Output"} price of ${p.model}`}
                          inputMode="decimal"
                          className={cn(selectClass, "w-20 font-mono")}
                          value={prices[p.model]?.[side] ?? ""}
                          onChange={(e) =>
                            setPrices((all) => {
                              const was = all[p.model] ?? { input: String(p.input), output: String(p.output) };
                              return { ...all, [p.model]: { ...was, [side]: e.target.value } };
                            })
                          }
                        />
                      </td>
                    ))}
                    <td className="px-2 py-1.5 text-fg-muted">
                      {p.source === "saved" ? "set here" : p.source === "built-in" ? "list price" : "no price"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>

          {save.isError && (
            <p role="alert" className="text-sm text-danger">
              {(save.error as ApiError).message}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
            <Button type="submit" variant="primary" loading={save.isPending} disabled={badCap}>
              Save models
            </Button>
          </div>
        </form>
      </PanelBody>
    </Panel>
  );
}
