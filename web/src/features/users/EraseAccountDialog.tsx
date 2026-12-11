import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { Button, CopyField, DialogClose, DialogContent, Field, InfoTip, Input } from "@/components/ui";
import { ENTITLEMENTS_KEY } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import type { EraseResult, UserRow } from "@/lib/types";

const REMOVED: Record<string, string> = {
  api_tokens: "API tokens",
  recovery_codes: "Recovery codes",
  ai_conversations: "AI conversations",
  unconfirmed_drafts: "Unconfirmed drafts",
  project_memberships: "Project memberships",
  tester_entries: "Entries as a named tester",
};
const REWRITTEN: Record<string, string> = {
  halted_by_name: "Name on a halted project",
  scan_config_versions: "Address in the scan configuration history",
  finding_assignments: "Findings unassigned",
};

function Counts({ title, labels, counts }: { title: string; labels: Record<string, string>; counts: Record<string, number> }) {
  const rows = Object.entries(counts).filter(([, n]) => n > 0);
  if (rows.length === 0) return null;
  return (
    <div>
      <div className="label-mono mb-1">{title}</div>
      <ul className="space-y-0.5 text-sm">
        {rows.map(([key, n]) => (
          <li key={key} className="flex justify-between gap-4">
            <span className="text-fg">{labels[key] ?? key}</span>
            <span className="font-mono text-xs text-fg-muted tabular-nums">{n.toLocaleString("en")}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Erasing an account's personal data: the address is typed to confirm, and
 *  the answer is shown as it came — what was removed, what is kept, and where
 *  the address can still be read. It cannot be taken back. */
export function EraseAccountDialog({ user, onDone }: { user: UserRow; onDone: () => void }) {
  const qc = useQueryClient();
  const [typed, setTyped] = useState("");
  const [result, setResult] = useState<EraseResult | null>(null);
  const erase = useMutation({
    mutationFn: () => api.post<EraseResult>(`/users/${user.id}/erase`, { confirm: typed.trim() }),
    onSuccess: (done) => {
      setResult(done);
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ENTITLEMENTS_KEY }); // seats in use
    },
  });
  const matches = typed.trim().toLowerCase() === user.email.toLowerCase();

  if (result) {
    const found = result.address_still_found;
    const earlier = result.kept.earlier_audit_entries_with_the_address ?? 0;
    return (
      <DialogContent
        title="Personal data erased"
        description="The account can never sign in again. Its work stays, recorded as an erased account's."
        footer={
          <DialogClose asChild>
            <Button size="sm" variant="primary" onClick={onDone}>
              Done
            </Button>
          </DialogClose>
        }
      >
        <div className="space-y-3.5">
          <Counts title="Removed" labels={REMOVED} counts={result.removed} />
          <Counts title="Rewritten" labels={REWRITTEN} counts={result.rewritten} />
          <div>
            <div className="label-mono mb-1 flex items-center gap-1">
              Still holds the address
              <InfoTip label="About what is kept">
                <p>
                  Audit entries written before this version name their actor by address. They are kept: an entry
                  cannot be rewritten without breaking the chain that shows the log was not changed.
                </p>
                <p>
                  Whether they may be kept after a request to erase is a question for your legal counsel. Stored
                  reports, evidence and signed documents are encrypted and were not searched.
                </p>
              </InfoTip>
            </div>
            <ul className="space-y-0.5 text-sm">
              <li className="flex justify-between gap-4">
                <span className="text-fg">Earlier audit entries</span>
                <span className="font-mono text-xs text-fg-muted tabular-nums">{earlier.toLocaleString("en")}</span>
              </li>
              {found.map((f) => (
                <li key={`${f.table}.${f.column}`} className="flex justify-between gap-4">
                  <span className="font-mono text-xs text-fg">
                    {f.table}.{f.column}
                  </span>
                  <span className="font-mono text-xs text-fg-muted tabular-nums">{f.rows.toLocaleString("en")}</span>
                </li>
              ))}
            </ul>
            {result.not_searched.length > 0 && (
              <p className="mt-1.5 text-xs text-fg-subtle">
                Not searched in time: {result.not_searched.join(", ")}
              </p>
            )}
          </div>
          {result.pseudonym && (
            <CopyField label="Pseudonym in new audit entries" value={result.pseudonym} />
          )}
        </div>
      </DialogContent>
    );
  }

  return (
    <DialogContent
      title="Erase this account's personal data?"
      description="The address, name and everything the account signs in with are removed, and it can never sign in again. This cannot be taken back."
      footer={
        <>
          <DialogClose asChild>
            <Button size="sm">Cancel</Button>
          </DialogClose>
          <Button
            size="sm"
            variant="danger"
            type="submit"
            form="erase-account"
            disabled={!matches}
            loading={erase.isPending}
          >
            Erase personal data
          </Button>
        </>
      }
    >
      <form
        id="erase-account"
        className="space-y-3"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (matches) erase.mutate();
        }}
      >
        <Field
          id="erase-confirm"
          label={`Type ${user.email} to confirm`}
          tip={
            <>
              <p>
                The account&apos;s row stays, because findings, scans, approvals and reports refer to it. It is
                shown as an erased account from then on.
              </p>
              <p>
                Removed with it: its API tokens, recovery codes, conversations with the AI layer, unconfirmed
                drafts, and its entries as a project member and named tester.
              </p>
              <p>
                Not reached: audit entries written before this version, authorization records, and stored
                reports that name the person. The answer lists where the address can still be read.
              </p>
            </>
          }
        >
          <Input
            id="erase-confirm"
            autoComplete="off"
            spellCheck={false}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            className="font-mono text-xs"
          />
        </Field>
        {erase.isError && (
          <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
            {(erase.error as ApiError).message}
          </p>
        )}
      </form>
    </DialogContent>
  );
}
