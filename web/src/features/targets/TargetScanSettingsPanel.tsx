import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Save, ShieldAlert } from "lucide-react";
import { useId, useState } from "react";

import { Button, Field, InfoTip, Input, Panel, PanelHeader, StatusDot, Switch, inputClass } from "@/components/ui";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";
import { toast } from "@/lib/toast";
import type { Target, TargetScanSettings } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";

interface FormState {
  excluded: string; // one path prefix per line
  actionWords: string; // words, separated by commas or spaces
  rate: string; // "" = no ceiling
  headers: string; // "Name: value" per line
  acceptCertificate: boolean;
  resetUrl: string;
  resetField: string;
  resetAccount: string;
  resetJson: boolean;
  idleMinutes: string; // "" = the idle-session test is off
  aiApplication: boolean;
}

function toForm(s: TargetScanSettings | undefined): FormState {
  return {
    excluded: (s?.excluded_paths ?? []).join("\n"),
    actionWords: (s?.action_words ?? []).join(", "),
    rate: s?.max_rate_per_second != null ? String(s.max_rate_per_second) : "",
    headers: Object.entries(s?.extra_headers ?? {})
      .map(([name, value]) => `${name}: ${value}`)
      .join("\n"),
    acceptCertificate: s?.accept_invalid_certificate ?? false,
    resetUrl: s?.reset_url ?? "",
    resetField: s?.reset_field ?? "",
    resetAccount: s?.reset_account ?? "",
    resetJson: s?.reset_json ?? false,
    idleMinutes: s?.idle_session_minutes ? String(s.idle_session_minutes) : "",
    aiApplication: s?.ai_application ?? false,
  };
}

const lines = (text: string) =>
  text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

/** "Name: value" lines to a header map; the first line that is not one is the error. */
function parseHeaderLines(text: string): { headers: Record<string, string>; error: string | null } {
  const headers: Record<string, string> = {};
  for (const line of lines(text)) {
    const at = line.indexOf(":");
    const name = at > 0 ? line.slice(0, at).trim() : "";
    const value = at > 0 ? line.slice(at + 1).trim() : "";
    if (!name || !value) return { headers, error: `"${line}" is not a "Name: value" line` };
    headers[name] = value;
  }
  return { headers, error: null };
}

/** What every scan of this one target must respect: paths to leave alone, a
 *  rate ceiling, extra request headers, and whether its certificate is accepted
 *  unverified. Everyone who sees the target sees these; managers change them.
 *  A network range has no paths, headers or certificate: only the rate ceiling
 *  applies to it. */
export function TargetScanSettingsPanel({ target }: { target: TargetRow }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("targets:manage");
  const saved = target.scan_settings;
  const range = target.type === "network_range";
  const resetLegendId = useId();

  const [form, setForm] = useState<FormState>(() => toForm(saved));
  // Re-seed when the stored settings change (saved here or elsewhere); the key
  // lives in state, so typing is not clobbered by an unrelated refetch.
  const seedKey = `${target.id}:${target.scan_settings_updated_at ?? ""}`;
  const [seededKey, setSeededKey] = useState(seedKey);
  if (seedKey !== seededKey) {
    setSeededKey(seedKey);
    setForm(toForm(saved));
  }
  const set = <K extends keyof FormState>(key: K, value: FormState[K]) => setForm((f) => ({ ...f, [key]: value }));

  const parsed = parseHeaderLines(form.headers);
  const rate = form.rate.trim() === "" ? null : Number(form.rate);
  const rateError = rate !== null && !(rate >= 0.1 && rate <= 50) ? "Between 0.1 and 50, or empty for no ceiling" : null;
  const badPath = lines(form.excluded).find((p) => !p.startsWith("/") || p.startsWith("//") || p === "/");
  const pathError = badPath
    ? badPath === "/"
      ? "'/' would exclude the whole site"
      : `"${badPath}" must start with a single "/"`
    : null;
  const words = form.actionWords
    .split(/[\s,]+/)
    .map((w) => w.trim().toLowerCase())
    .filter(Boolean);
  const badWord = words.find((w) => !/^[a-z0-9]{2,40}$/.test(w));
  const wordError = badWord ? `"${badWord}" must be 2 to 40 letters or digits` : null;
  const reset = [form.resetUrl.trim(), form.resetField.trim(), form.resetAccount.trim()];
  const resetGiven = reset.filter(Boolean).length;
  const resetError =
    resetGiven > 0 && resetGiven < 3
      ? "The reset test needs all three: the form's path, the field and the account"
      : reset[0] && (!reset[0].startsWith("/") || reset[0].startsWith("//"))
        ? "The reset form is a path of this target, starting with a single \"/\""
        : null;
  const idle = form.idleMinutes.trim() === "" ? 0 : Number(form.idleMinutes);
  const idleError = !(Number.isInteger(idle) && idle >= 0 && idle <= 60) ? "Whole minutes, 1 to 60, or empty for off" : null;
  const invalid = !!(parsed.error || rateError || pathError || resetError || wordError || idleError);

  const body = (): TargetScanSettings => ({
    excluded_paths: lines(form.excluded),
    action_words: [...new Set(words)],
    max_rate_per_second: rate,
    extra_headers: parsed.headers,
    accept_invalid_certificate: form.acceptCertificate,
    reset_url: reset[0],
    reset_field: reset[1],
    reset_account: reset[2],
    reset_json: resetGiven === 3 && form.resetJson,
    idle_session_minutes: idleError ? 0 : idle,
    ai_application: form.aiApplication,
  });
  const dirty = JSON.stringify(toForm(saved)) !== JSON.stringify(form);
  const customised = Object.keys(saved ?? {}).length > 0;

  const save = useMutation({
    mutationFn: () => api.putJson<Target>(`/targets/${target.id}/scan-settings`, body()),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["target", target.id] });
      qc.invalidateQueries({ queryKey: ["audit", "target", target.id] });
      toast("Scan settings saved", {
        tone: "success",
        description: range ? "They apply to the next scan." : "They apply to the next scan, retest and test login.",
      });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  useUnsavedChanges({
    dirty: canManage && dirty,
    what: "the scan settings",
    onSave: invalid ? undefined : () => save.mutate(),
    onDiscard: () => setForm(toForm(saved)),
    saving: save.isPending,
  });

  return (
    <Panel>
      <PanelHeader
        eyebrow="Scan settings"
        title="This target"
        info={
          range
            ? "What every scan of this range must respect. Paths, request headers and certificates are about an application, and a range has none."
            : "What every scan of this target must respect. A retest and a test login follow them too."
        }
        actions={
          saved?.accept_invalid_certificate ? (
            <StatusDot tone="danger" label="Certificate not verified" />
          ) : (
            <StatusDot tone={customised ? "accent" : "neutral"} label={customised ? "Customised" : "Defaults"} />
          )
        }
      />
      <div className="space-y-4 px-3.5 py-3">
        {!range && (
        <Field
          id="ts-excluded"
          label="Excluded paths"
          hint="One path prefix per line, such as /admin/"
          tip="The scanner never requests them; each refusal is in the scan's request log."
          error={pathError}
        >
          <textarea
            id="ts-excluded"
            rows={3}
            spellCheck={false}
            disabled={!canManage}
            aria-invalid={!!pathError}
            className={cn(inputClass, "h-auto min-h-16 resize-y py-2 font-mono text-xs leading-5")}
            value={form.excluded}
            onChange={(e) => set("excluded", e.target.value)}
          />
        </Field>
        )}

        {!range && (
        <Field
          id="ts-action-words"
          label="Words for links that change something"
          hint="Optional · separated by commas, such as tambah, hapus"
          tip="A scan that may not change anything does not request a link named for what it does, such as /cart/add or ?delete=1. The built-in list covers common words in English and a few other languages; add this application's own here."
          error={wordError}
        >
          <Input
            id="ts-action-words"
            spellCheck={false}
            disabled={!canManage}
            aria-invalid={!!wordError}
            value={form.actionWords}
            onChange={(e) => set("actionWords", e.target.value)}
            className="font-mono text-xs"
          />
        </Field>
        )}

        <Field
          id="ts-rate"
          label={range ? "Maximum connection attempts per second" : "Maximum requests per second"}
          hint="Empty = no ceiling"
          tip={
            range
              ? "Caps every plan's rate for the whole range."
              : "Caps every plan's rate for this target (and Nuclei's)."
          }
          error={rateError}
        >
          <div className="w-28">
            <Input
              id="ts-rate"
              type="number"
              min={0.1}
              max={50}
              step={0.5}
              disabled={!canManage}
              aria-invalid={!!rateError}
              value={form.rate}
              onChange={(e) => set("rate", e.target.value)}
              placeholder="no ceiling"
              className="font-mono text-xs"
            />
          </div>
        </Field>

        {!range && (
        <>
        <Field
          id="ts-headers"
          label="Extra request headers"
          hint="One “Name: value” per line, such as X-Pentest: your-label. Not for secrets."
          tip="Sent on every request. Credentials go under Login, where they are encrypted, and always win."
          error={parsed.error}
        >
          <textarea
            id="ts-headers"
            rows={2}
            spellCheck={false}
            disabled={!canManage}
            aria-invalid={!!parsed.error}
            className={cn(inputClass, "h-auto min-h-12 resize-y py-2 font-mono text-xs leading-5")}
            value={form.headers}
            onChange={(e) => set("headers", e.target.value)}
          />
        </Field>

        <div
          className={cn(
            "rounded-[var(--radius-md)] border p-3",
            form.acceptCertificate
              ? "border-[color-mix(in_srgb,var(--danger)_40%,var(--border))] bg-danger-weak"
              : "border-border",
          )}
        >
          <div className="flex items-start gap-2.5">
            <Switch
              checked={form.acceptCertificate}
              disabled={!canManage}
              onCheckedChange={(v) => set("acceptCertificate", v)}
              aria-label="Accept this target's certificate"
              className="mt-0.5"
            />
            <span className="flex items-center gap-1.5 text-sm font-medium text-fg">
              {form.acceptCertificate && <ShieldAlert className="size-3.5 text-danger" />}
              Accept this target&apos;s certificate
              <InfoTip label="About Accept this target's certificate">
                The scanner&apos;s requests to this target skip certificate verification, so a target
                with a self-signed or internal-CA certificate can be scanned. Scope, window and
                address checks still apply, the TLS check still reports what is wrong with the
                certificate, and the change is recorded in the audit log.
              </InfoTip>
            </span>
          </div>
        </div>

        <fieldset
          aria-labelledby={resetLegendId}
          className={cn(
            "rounded-[var(--radius-md)] border p-3",
            resetGiven === 3
              ? "border-[color-mix(in_srgb,var(--accent)_40%,var(--border))]"
              : "border-border",
          )}
        >
          {/* The group is named by the words alone, not by the tip's button. */}
          <legend className="flex items-center gap-1.5 px-1 text-sm font-medium text-fg">
            <span id={resetLegendId}>Password-reset test</span>
            <InfoTip label="About Password-reset test">
              Empty, no scan sends a reset form. Filled in, a scan that holds both destructive keys
              and runs the default-passwords class sends the form twice: once for a name that does
              not exist, once for the account below. The scan reads no mail; it only compares the
              two answers.
            </InfoTip>
          </legend>
          <p className="mb-3 text-xs text-fg-muted">
            Filled in, it <strong>sends one reset mail to the account</strong>, so name one whose
            mailbox you own.
          </p>
          {/* Three across only where the group is wide enough for each label
              on one line — the panel is half the page on a wide screen — so
              the three boxes line up; narrower, they stack. */}
          <div className="@container">
            <div className="grid gap-3 @sm:grid-cols-3">
              <Field id="ts-reset-url" label="Reset form path" hint="Such as /forgot-password" error={resetError}>
                <Input
                  id="ts-reset-url"
                  disabled={!canManage}
                  aria-invalid={!!resetError}
                  value={form.resetUrl}
                  onChange={(e) => set("resetUrl", e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
              <Field id="ts-reset-field" label="Account field" hint="Such as email">
                <Input
                  id="ts-reset-field"
                  disabled={!canManage}
                  value={form.resetField}
                  onChange={(e) => set("resetField", e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
              <Field id="ts-reset-account" label="Account you own" hint="A mailbox you read">
                <Input
                  id="ts-reset-account"
                  disabled={!canManage}
                  value={form.resetAccount}
                  onChange={(e) => set("resetAccount", e.target.value)}
                  className="font-mono text-xs"
                />
              </Field>
            </div>
          </div>
          <div className="mt-3 flex items-center gap-2 text-xs text-fg-muted">
            <Switch
              checked={form.resetJson}
              disabled={!canManage || resetGiven < 3}
              onCheckedChange={(v) => set("resetJson", v)}
              aria-label="Send the reset form as JSON"
            />
            <span>Send it as JSON (an API&apos;s reset function) rather than as a form</span>
          </div>
        </fieldset>

        <Field
          id="ts-idle"
          label="Idle session should end after (minutes)"
          hint="Empty = not tested · 60 at most"
          tip="A scan with the session check signs one account in once more when it begins, sends nothing with that session, and asks it the logged-in check when everything else is done. Still signed in after this many minutes is a finding. A scan never waits for it: one that ends sooner says so."
          error={idleError}
        >
          <div className="w-28">
            <Input
              id="ts-idle"
              type="number"
              min={1}
              max={60}
              step={1}
              disabled={!canManage}
              aria-invalid={!!idleError}
              value={form.idleMinutes}
              onChange={(e) => set("idleMinutes", e.target.value)}
              className="font-mono text-xs"
            />
          </div>
        </Field>

        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm text-fg">
            <Switch
              checked={form.aiApplication}
              disabled={!canManage}
              onCheckedChange={(v) => set("aiApplication", v)}
              aria-label="This target is an AI application"
            />
            <span>This target is an AI application</span>
            <InfoTip label="What declaring an AI application does" align="start">
              A chat, an assistant or an agent built on a language model. Nothing is guessed from the target: it is
              one because you say so here, and the function that hands its text to a model is marked as taking a
              prompt in the Function Catalog. A scan that holds both keys then asks those functions six further
              things beside the prompt canary, each with a fixed text and judged by a rule in code: an instruction
              in a stored document, another account&apos;s planted data, a tool call asked for by a document, the
              feature&apos;s hidden instructions, limits on length, and its answer written into the page. Each
              request is a call of the feature. The plan says what will be sent, or why nothing is.
            </InfoTip>
          </div>
          <p className="text-xs text-fg-muted">
            Declared, a scan with both keys <strong>stores test notes in the target</strong> and removes them only
            where the target offers a way.
          </p>
        </div>
        </>
        )}

        {canManage && (
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button
              variant="primary"
              size="sm"
              loading={save.isPending}
              disabled={!dirty || invalid}
              onClick={() => save.mutate()}
            >
              <Save /> Save
            </Button>
            {dirty && (
              <Button variant="ghost" size="sm" onClick={() => setForm(toForm(saved))}>
                Discard changes
              </Button>
            )}
          </div>
        )}
        {target.scan_settings_updated_at && (
          <p className="font-mono text-2xs text-fg-subtle">
            Updated {dateTime(target.scan_settings_updated_at)}
          </p>
        )}
      </div>
    </Panel>
  );
}
