import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, ShieldCheck, ShieldOff } from "lucide-react";
import { useState, type FormEvent } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Badge,
  Button,
  Checkbox,
  CopyField,
  Dialog,
  DialogClose,
  DialogContent,
  Field,
  Input,
  Label,
  Panel,
  PanelBody,
  PanelHeader,
  StatusDot,
} from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { RecoveryCodes, SecondFactorStart } from "@/lib/types";

const PAGE_INFO =
  "A second factor asks for a six-digit code from an authenticator app on your phone after your password, " +
  "and after your identity provider too. Ten recovery codes stand in for the phone when you do not have it: " +
  "each works once. Wrong codes count towards the same lock as wrong passwords.";

/** The signed-in person's own second factor: set it up, see how many recovery
 *  codes are left, make new ones, turn it off. */
export function SecondFactorPage() {
  const { user } = useAuth();
  const [changing, setChanging] = useState<"codes" | "off" | null>(null);
  const enabled = !!user?.second_factor;
  const left = user?.recovery_codes_left ?? 0;

  return (
    <div>
      <PageHeader
        title="Second factor"
        description={enabled ? "On: a code is asked after your password." : undefined}
        info={PAGE_INFO}
      />
      <PageBody className="max-w-3xl space-y-4">
        {!user?.has_password ? (
          <Panel>
            <PanelHeader title="Authenticator app" />
            <PanelBody className="text-sm text-fg-muted">
              You sign in through your identity provider: its second factor applies.
            </PanelBody>
          </Panel>
        ) : enabled ? (
          <Panel>
            <PanelHeader
              title="Authenticator app"
              actions={<StatusDot tone="accent" label="On" />}
              info="Turning it off asks for your password and a code (or a recovery code). New recovery codes replace the old ones, which stop working."
            />
            <PanelBody className="space-y-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-medium text-fg">Recovery codes</div>
                  <div className="text-xs text-fg-muted">{left} of 10 unused</div>
                </div>
                {left <= 3 && <Badge tone="danger">Running low</Badge>}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" onClick={() => setChanging("codes")}>
                  New recovery codes…
                </Button>
                <Button size="sm" variant="danger" onClick={() => setChanging("off")}>
                  <ShieldOff /> Turn off…
                </Button>
              </div>
            </PanelBody>
          </Panel>
        ) : (
          <Panel>
            <PanelHeader title="Authenticator app" actions={<StatusDot tone="pending" label="Off" />} />
            <PanelBody>
              <Enrolment />
            </PanelBody>
          </Panel>
        )}
      </PageBody>

      <Dialog open={!!changing} onOpenChange={(o) => !o && setChanging(null)}>
        {changing && <ChangeForm key={changing} kind={changing} onClose={() => setChanging(null)} />}
      </Dialog>
    </div>
  );
}

/** Setting up the factor, in three steps: the password, the secret for the
 *  app and a code from it, then the recovery codes. Used on the account page
 *  and on the screen an installation that requires a factor shows first. */
export function Enrolment({ onDone }: { onDone?: () => void }) {
  const { refetch } = useAuth();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);

  const start = useMutation({
    mutationFn: () => api.post<SecondFactorStart>("/auth/second-factor/enrol", { password }),
    onSettled: () => setPassword(""),
  });
  const confirm = useMutation({
    mutationFn: () => api.post<RecoveryCodes>("/auth/second-factor/confirm", { code }),
    onSuccess: (r) => setCodes(r.recovery_codes),
    onError: () => setCode(""),
  });

  async function finish() {
    await refetch();
    toast("Second factor on", { tone: "success", description: "Your other sessions were signed out." });
    onDone?.();
  }

  if (codes) return <RecoveryCodesView codes={codes} onDone={() => void finish()} />;

  if (start.data) {
    const secret = start.data;
    return (
      <form
        className="space-y-4"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          confirm.mutate();
        }}
      >
        <p className="text-sm text-fg-muted">Add RiftScope to your authenticator app with this key.</p>
        <CopyField label="Setup key" value={secret.secret_grouped} />
        <CopyField label="Setup address (otpauth)" value={secret.uri} wrap />
        <Field
          id="enrol-code"
          label="Code from the app"
          hint="Six digits"
          tip="In the app, choose to add an account and enter the setup key (most apps call it “Enter a setup key”), or open the setup address on the phone. The app then shows a new six-digit code every 30 seconds: type the one it shows now. Nothing changes until this code is confirmed."
        >
          <Input
            id="enrol-code"
            autoComplete="one-time-code"
            inputMode="numeric"
            required
            className="w-40 font-mono tracking-[0.2em]"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        {confirm.isError && <Refusal error={confirm.error} />}
        <Button type="submit" size="sm" variant="primary" loading={confirm.isPending}>
          <ShieldCheck /> Confirm
        </Button>
      </form>
    );
  }

  return (
    <form
      className="space-y-4"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        start.mutate();
      }}
    >
      <Field id="enrol-password" label="Your password" tip="Asked so that a session left open cannot be used to tie your account to someone else's phone.">
        <Input
          id="enrol-password"
          type="password"
          autoComplete="current-password"
          required
          className="max-w-xs"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      {start.isError && <Refusal error={start.error} />}
      <Button type="submit" size="sm" variant="primary" loading={start.isPending}>
        Set up
      </Button>
    </form>
  );
}

/** Ten codes, shown this once, and a check that they were kept. */
function RecoveryCodesView({ codes, onDone, doneLabel = "Done" }: { codes: string[]; onDone: () => void; doneLabel?: string }) {
  const [kept, setKept] = useState(false);
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-4">
      <p className="text-sm font-medium text-fg">Recovery codes · shown once</p>
      <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-x-6 gap-y-1 rounded-[var(--radius-md)] border border-border bg-bg-subtle p-3 font-mono text-sm text-fg sm:w-fit">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <Button
        size="sm"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(codes.join("\n"));
            setCopied(true);
          } catch {
            /* clipboard may be blocked */
          }
        }}
      >
        {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy all"}
      </Button>
      <div className="flex items-center gap-2">
        <Checkbox id="codes-kept" checked={kept} onCheckedChange={(v) => setKept(v === true)} />
        <Label htmlFor="codes-kept">I have kept these codes somewhere safe</Label>
      </div>
      <Button size="sm" variant="primary" disabled={!kept} onClick={onDone}>
        {doneLabel}
      </Button>
    </div>
  );
}

function Refusal({ error }: { error: unknown }) {
  return (
    <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
      {error instanceof ApiError ? error.message : "Something went wrong. Try again."}
    </p>
  );
}

/** New recovery codes, or turning the factor off: the password and a code. */
function ChangeForm({ kind, onClose }: { kind: "codes" | "off"; onClose: () => void }) {
  const { refetch } = useAuth();
  const qc = useQueryClient();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const change = useMutation<RecoveryCodes | null>({
    mutationFn: async () => {
      if (kind === "codes") return api.post<RecoveryCodes>("/auth/second-factor/recovery-codes", { password, code });
      await api.post<void>("/auth/second-factor/disable", { password, code });
      return null;
    },
    onSuccess: async () => {
      if (kind === "off") {
        onClose();
        toast("Second factor off", { tone: "success" });
      }
      await refetch();
      void qc.invalidateQueries({ queryKey: ["me"] });
    },
    onError: () => {
      setPassword("");
      setCode("");
    },
  });

  if (kind === "codes" && change.data) {
    return (
      <DialogContent title="New recovery codes">
        <RecoveryCodesView codes={change.data.recovery_codes} onDone={onClose} />
      </DialogContent>
    );
  }
  const off = kind === "off";
  return (
    <DialogContent
      title={off ? "Turn the second factor off?" : "Make new recovery codes?"}
      description={
        off
          ? "A password alone signs in afterwards. Where this installation requires a second factor, you are asked to set up a new one at once."
          : "The old codes stop working."
      }
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            type="submit"
            form="second-factor-change"
            size="sm"
            variant={off ? "danger" : "primary"}
            loading={change.isPending}
          >
            {off ? "Turn off" : "Make new codes"}
          </Button>
        </>
      }
    >
      <form
        id="second-factor-change"
        className="space-y-4"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          change.mutate();
        }}
      >
        <Field id="change-password" label="Your password">
          <Input
            id="change-password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
        <Field id="change-code" label="Code" hint="From the app, or a recovery code">
          <Input
            id="change-code"
            autoComplete="one-time-code"
            required
            className="font-mono"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        {change.isError && <Refusal error={change.error} />}
      </form>
    </DialogContent>
  );
}
