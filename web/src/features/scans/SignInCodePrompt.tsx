/* A scan that waits for a person: its sign-in asked for a code that was sent
   to someone (by SMS, by e-mail), and the run stands still until it is typed
   here. Who may run scans may type it; anyone else is told who can. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useState } from "react";

import { Button, Field, Input, Panel, PanelHeader } from "@/components/ui";
import { useAuth } from "@/features/auth/useAuth";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toast";
import type { Scan } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { clockTime, waitsForCode } from "./stages";

/** What a person types as a code: a few letters and digits, with the spaces
 *  and dashes people put in them. */
const looksLikeACode = (typed: string) => /^[A-Za-z0-9]{4,12}$/.test(typed.replace(/[\s-]/g, ""));

export function SignInCodePrompt({ scan }: { scan: Scan }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const now = useNow();
  const [code, setCode] = useState("");
  const until = scan.progress?.waiting_until ? Date.parse(scan.progress.waiting_until) : NaN;
  const left = Number.isFinite(until) ? Math.max(0, until - now) : null;
  const send = useMutation({
    mutationFn: () => api.post<void>(`/scans/${scan.id}/sign-in-code`, { code: code.trim() }),
    onSuccess: () => {
      setCode("");
      qc.invalidateQueries({ queryKey: ["scan", scan.id] });
      toast("Code sent to the run", { tone: "success" });
    },
    onError: (e) => toast("Couldn't send the code", { tone: "error", description: (e as ApiError).message }),
  });
  if (!waitsForCode(scan.progress)) return null;
  const account = scan.progress?.waiting_as ?? "";
  const again = scan.progress?.waiting_again === true;
  return (
    <Panel aria-label="Sign-in code" className="overflow-hidden border-accent-line">
      <PanelHeader
        eyebrow="Waiting for a person"
        title="Sign-in code"
        info="The target's sign-in asked for a code it sends to whoever holds the account, by SMS or e-mail. Type it here and the sign-in goes on. The code is passed to the run and kept nowhere. A code the target turns down is asked for again, three codes in all. If none comes in time, the sign-in fails, and the scan with it. Stop ends the scan now."
        actions={
          left !== null ? (
            <span className="font-mono text-xs text-fg-muted tabular-nums">{clockTime(left)} left</span>
          ) : undefined
        }
      />
      <div className="space-y-2.5 px-3.5 py-3">
        {account && <p className="text-xs text-fg-muted">Signing in as: {account}</p>}
        {again && <p className="text-xs text-sev-medium">The last code was not accepted.</p>}
        {can("scans:run") ? (
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (looksLikeACode(code)) send.mutate();
            }}
          >
            <div className="w-44">
              <Field id="scan-sign-in-code" label="Code" hint="As it was sent">
                <Input
                  id="scan-sign-in-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={24}
                  leading={<KeyRound />}
                />
              </Field>
            </div>
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={send.isPending}
              disabled={!looksLikeACode(code)}
              className="mb-[1.375rem]"
            >
              Send code
            </Button>
          </form>
        ) : (
          <p className="text-xs text-fg">Someone who may run scans has to enter the code.</p>
        )}
      </div>
    </Panel>
  );
}
