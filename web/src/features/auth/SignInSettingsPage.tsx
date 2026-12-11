import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";

import { PageBody, PageHeader } from "@/components/layout/PageHeader";
import {
  Button,
  CopyField,
  ErrorState,
  Field,
  InfoTip,
  Input,
  Label,
  LoadingState,
  Panel,
  PanelBody,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  StatusDot,
  Switch,
} from "@/components/ui";
import { stamp } from "@/features/admin/when";
import { api, ApiError } from "@/lib/api";
import { ROLE_LABEL } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { GroupMapping, GroupRole, Organization, Role, SignInSettings } from "@/lib/types";

const ROLES: Role[] = ["Admin", "Lead", "Tester", "Developer", "ClientViewer"];
const EVERY = "__every__";
const KEY = ["sign-in-settings"];

const PAGE_INFO =
  "How people sign in to this installation. Password sign-in, OpenID Connect, SAML and the second-factor rule are " +
  "set in the server's environment (deploy/README.md) and shown here; changing them takes a restart. The roles " +
  "a provider's groups give are set here.";

/** Admin › Sign-in: the ways in, the second-factor rule, what to give a SAML
 *  provider, and the roles its groups give. */
export function SignInSettingsPage() {
  const query = useQuery({ queryKey: KEY, queryFn: () => api.get<SignInSettings>("/sign-in/settings") });
  const s = query.data;
  const ways = s
    ? [s.password_login_enabled && "password", s.oidc.enabled && s.oidc.provider_name, s.saml.enabled && s.saml.provider_name].filter(
        Boolean,
      )
    : [];
  return (
    <div>
      <PageHeader title="Sign-in" description={s ? `Ways in: ${ways.join(", ") || "none"}` : undefined} info={PAGE_INFO} />
      <PageBody className="max-w-4xl space-y-4">
        {query.isPending ? (
          <LoadingState />
        ) : query.isError ? (
          <ErrorState message={(query.error as Error).message} onRetry={() => void query.refetch()} />
        ) : (
          <>
            <WaysIn s={query.data} />
            <SecondFactorRule s={query.data} />
            <ForTheProvider s={query.data} />
            <GroupMappingPanel key={JSON.stringify(query.data.group_mapping)} mapping={query.data.group_mapping} />
          </>
        )}
      </PageBody>
    </div>
  );
}

function Row({ name, tip, children }: { name: string; tip?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid gap-1 border-b border-border py-2.5 last:border-b-0 sm:grid-cols-[180px_minmax(0,1fr)] sm:gap-4">
      <dt className="flex items-center gap-1 text-sm text-fg-muted">
        {name}
        {tip && <InfoTip label={`About ${name}`}>{tip}</InfoTip>}
      </dt>
      <dd className="min-w-0 text-sm text-fg">{children}</dd>
    </div>
  );
}

const onOff = (on: boolean) => <StatusDot tone={on ? "accent" : "pending"} label={on ? "On" : "Off"} />;

function newPeople(auto: boolean, role: string) {
  return auto ? `Created at their first sign-in, as ${ROLE_LABEL[role] ?? role}` : "Refused until an administrator adds them";
}

function WaysIn({ s }: { s: SignInSettings }) {
  return (
    <Panel>
      <PanelHeader
        title="Ways in"
        info="Set in the environment: RS_PASSWORD_LOGIN_ENABLED, RS_OIDC_* and RS_SAML_*. An identity provider links to an existing account by its e-mail address; an account that has a second factor is asked for its code after the provider too."
      />
      <PanelBody className="py-1">
        <dl>
          <Row name="Password">{onOff(s.password_login_enabled)}</Row>
          <Row name="OpenID Connect">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              {onOff(s.oidc.enabled)}
              {s.oidc.enabled && <span>{s.oidc.provider_name}</span>}
              {s.oidc.issuer && <span className="font-mono text-xs text-fg-muted">{s.oidc.issuer}</span>}
            </div>
            {s.oidc.enabled && (
              <p className="mt-1 text-xs text-fg-muted">{newPeople(s.oidc.auto_provision, s.oidc.default_role)}</p>
            )}
          </Row>
          <Row name="SAML">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              {onOff(s.saml.enabled)}
              {s.saml.enabled && <span>{s.saml.provider_name}</span>}
              {s.saml.idp_entity_id && <span className="font-mono text-xs text-fg-muted">{s.saml.idp_entity_id}</span>}
            </div>
            {s.saml.enabled && (
              <p className="mt-1 text-xs text-fg-muted">{newPeople(s.saml.auto_provision, s.saml.default_role)}</p>
            )}
          </Row>
          {(s.saml.enabled || s.saml.certificates.length > 0) && (
            <Row
              name="SAML certificate"
              tip="The provider's signing certificate as configured (RS_SAML_IDP_CERTIFICATE). An answer is taken only when it is signed by one of these; an expired one is refused."
            >
              {s.saml.certificates.length === 0 ? (
                <span className="text-danger">None that can be read</span>
              ) : (
                <ul className="space-y-1">
                  {s.saml.certificates.map((c) => (
                    <li key={c.sha256}>
                      <div className="truncate">{c.subject}</div>
                      <div className="font-mono text-xs text-fg-muted">
                        until {stamp(c.not_after)} · SHA-256 {c.sha256.slice(0, 23)}…
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Row>
          )}
        </dl>
      </PanelBody>
    </Panel>
  );
}

function SecondFactorRule({ s }: { s: SignInSettings }) {
  return (
    <Panel>
      <PanelHeader
        title="Second factor"
        info="A code from an authenticator app after the password, for accounts that have a password; each person sets it up under Second factor in their account menu. RS_SECOND_FACTOR_ROLES names the roles whose accounts set it up before anything else (a new installation names Admin, Lead and Tester); RS_REQUIRE_SECOND_FACTOR=true holds every such account to it. Wrong passwords and wrong codes count towards the same lock."
      />
      <PanelBody className="py-1">
        <dl>
          <Row name="Required">
            {s.require_second_factor
              ? "Yes, for every account with a password"
              : s.second_factor_roles?.length
                ? `Yes, for ${s.second_factor_roles.map((r) => ROLE_LABEL[r] ?? r).join(", ")} accounts with a password`
                : "No, each person chooses"}
          </Row>
          <Row name="Accounts with one">
            {s.local_accounts_with_second_factor} of {s.local_accounts} with a password
          </Row>
          <Row name="Lock">
            {s.max_failed_logins} wrong attempts lock an account for {s.lockout_minutes} minutes
          </Row>
        </dl>
      </PanelBody>
    </Panel>
  );
}

function ForTheProvider({ s }: { s: SignInSettings }) {
  return (
    <Panel>
      <PanelHeader
        title="For the identity provider"
        info="What the provider's administrator registers RiftScope with. A SAML provider takes the metadata address, or the entity id and the answer address; it must sign its assertions (SHA-256 or newer) and not encrypt them. SAML needs RiftScope on https: the provider posts its answer from its own site, and the browser brings RiftScope's sign-in cookie along only over https."
      />
      <PanelBody className="space-y-3">
        <CopyField label="OpenID Connect redirect address" value={s.oidc.callback_url} />
        <CopyField label="SAML metadata" value={s.saml.metadata_url} />
        <CopyField label="SAML entity id" value={s.saml.sp_entity_id} />
        <CopyField label="SAML answer address (ACS)" value={s.saml.acs_url} />
      </PanelBody>
    </Panel>
  );
}

type Draft = { group: string; role: Role; organization: string };

const toDraft = (e: GroupRole): Draft => ({
  group: e.group,
  role: e.role,
  organization: e.organization_id ?? (e.role === "Developer" ? EVERY : ""),
});

function GroupMappingPanel({ mapping }: { mapping: GroupMapping }) {
  const qc = useQueryClient();
  const [enabled, setEnabled] = useState(mapping.enabled);
  const [claim, setClaim] = useState(mapping.claim);
  const [rows, setRows] = useState<Draft[]>(mapping.entries.map(toDraft));
  const orgs = useQuery({ queryKey: ["organizations"], queryFn: () => api.get<Organization[]>("/organizations") });

  const save = useMutation({
    mutationFn: () =>
      api.putJson<GroupMapping>("/sign-in/group-mapping", {
        enabled,
        claim,
        entries: rows.map((r) => ({
          group: r.group,
          role: r.role,
          organization_id:
            (r.role === "ClientViewer" || r.role === "Developer") && r.organization && r.organization !== EVERY
              ? r.organization
              : null,
        })),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: KEY });
      toast("Group mapping saved", { tone: "success", description: "It applies from each person's next sign-in." });
    },
  });

  const set = (i: number, change: Partial<Draft>) => setRows((all) => all.map((r, j) => (j === i ? { ...r, ...change } : r)));
  const move = (i: number, by: number) =>
    setRows((all) => {
      const next = [...all];
      const [row] = next.splice(i, 1);
      next.splice(i + by, 0, row!);
      return next;
    });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    save.mutate();
  }

  return (
    <Panel>
      <PanelHeader
        title="Roles from groups"
        info="At each sign-in through OpenID Connect or SAML, the first row whose group the person is in gives their role (and a client viewer's or pinned developer's organization), replacing a change made by hand. Taken out of the group, a person is lowered at their next sign-in. In none of the groups, they cannot sign in through the provider: there is no default role. The last active administrator keeps the role whatever the groups say."
        actions={
          <div className="flex items-center gap-2">
            <Switch id="mapping-enabled" checked={enabled} onCheckedChange={setEnabled} aria-label="Roles from groups" />
            <Label htmlFor="mapping-enabled" className="text-xs text-fg-muted">
              {enabled ? "On" : "Off"}
            </Label>
          </div>
        }
      />
      <PanelBody>
        <form className="space-y-4" onSubmit={onSubmit}>
          <Field
            id="mapping-claim"
            label="Claim or attribute"
            hint="Usually groups"
            tip="The ID-token claim (OpenID Connect) or the assertion attribute (SAML) that lists a person's groups, e.g. groups, or http://schemas.microsoft.com/ws/2008/06/identity/claims/groups for Entra ID."
          >
            <Input id="mapping-claim" className="max-w-md font-mono" value={claim} onChange={(e) => setClaim(e.target.value)} />
          </Field>

          {rows.length > 0 && (
            <ol aria-label="Groups and roles" className="space-y-2">
              {rows.map((r, i) => (
                <li key={i} className="flex flex-wrap items-end gap-2 rounded-[var(--radius-md)] border border-border p-2">
                  <div className="min-w-48 flex-1">
                    <Label htmlFor={`group-${i}`} className="block text-xs">
                      Group
                    </Label>
                    <Input id={`group-${i}`} className="mt-1 font-mono" value={r.group} onChange={(e) => set(i, { group: e.target.value })} />
                  </div>
                  <div>
                    <Label htmlFor={`role-${i}`} className="block text-xs">
                      Role
                    </Label>
                    <Select value={r.role} onValueChange={(v) => set(i, { role: v as Role, organization: v === "Developer" ? EVERY : "" })}>
                      <SelectTrigger id={`role-${i}`} className="mt-1 w-40" aria-label={`Role for row ${i + 1}`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {ROLES.map((role) => (
                          <SelectItem key={role} value={role}>
                            {ROLE_LABEL[role]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  {(r.role === "ClientViewer" || r.role === "Developer") && (
                    <div>
                      <Label htmlFor={`org-${i}`} className="block text-xs">
                        Organization
                      </Label>
                      <Select value={r.organization} onValueChange={(v) => set(i, { organization: v })} disabled={!orgs.data}>
                        <SelectTrigger id={`org-${i}`} className="mt-1 w-48" aria-label={`Organization for row ${i + 1}`}>
                          <SelectValue placeholder="Select an organization" />
                        </SelectTrigger>
                        <SelectContent>
                          {r.role === "Developer" && <SelectItem value={EVERY}>Every organization</SelectItem>}
                          {(orgs.data ?? []).map((o) => (
                            <SelectItem key={o.id} value={o.id}>
                              {o.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  )}
                  <div className="ml-auto flex gap-1">
                    <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move row ${i + 1} up`} disabled={i === 0} onClick={() => move(i, -1)}>
                      <ArrowUp />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Move row ${i + 1} down`}
                      disabled={i === rows.length - 1}
                      onClick={() => move(i, 1)}
                    >
                      <ArrowDown />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Remove row ${i + 1}`}
                      onClick={() => setRows((all) => all.filter((_, j) => j !== i))}
                    >
                      <Trash2 />
                    </Button>
                  </div>
                </li>
              ))}
            </ol>
          )}

          <Button type="button" size="sm" onClick={() => setRows((all) => [...all, { group: "", role: "Tester", organization: "" }])}>
            <Plus /> Add a group
          </Button>

          {enabled && (
            <p role="note" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-xs text-fg">
              People in none of these groups cannot sign in through the identity provider.
            </p>
          )}
          {save.isError && (
            <p role="alert" className="border-l-2 border-danger bg-danger-weak px-3 py-2 text-sm text-fg">
              {(save.error as ApiError).message}
            </p>
          )}
          <Button type="submit" size="sm" variant="primary" loading={save.isPending}>
            Save
          </Button>
        </form>
      </PanelBody>
    </Panel>
  );
}
