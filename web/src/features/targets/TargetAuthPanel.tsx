import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Lock, LogIn, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";

import {
  Button,
  Field,
  InfoTip,
  Input,
  LoadingState,
  Panel,
  PanelHeader,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  StatusDot,
  Switch,
  inputClass,
} from "@/components/ui";
import { useUnsavedChanges } from "@/components/layout/useUnsavedChanges";
import { useAuth } from "@/features/auth/useAuth";
import { useEntitlements } from "@/features/licensing/useEntitlements";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { dateTime } from "@/lib/format";
import { TARGET_AUTH_KIND } from "@/lib/labels";
import { toast } from "@/lib/toast";
import type { TargetAuth, TargetAuthKind, TargetAuthTestResult, TargetIdentity } from "@/lib/types";
import type { TargetRow } from "@/lib/types_ext";
import { EditionLock } from "@/features/licensing/EditionLock";
import { type CarriedState, carriedPayload, carriedProblem, initialCarried } from "./carried";
import { TargetAuthCarried } from "./TargetAuthCarried";

type Kind = TargetAuthKind;

/** The editable form fields for one target's authentication. The secret is kept
 *  separate so an edit can leave it blank to keep the stored value. */
interface FormState {
  kind: Kind;
  secret: string;
  header_name: string;
  name: string; // API key parameter name
  location: "header" | "query";
  login_url: string;
  login_method: "POST" | "GET";
  login_format: "form" | "json";
  username: string;
  username_field: string;
  password_field: string;
  logged_in_url: string;
  logged_in_contains: string;
  prefetch_login: boolean;
  extra_fields: string; // "name=value" per line
  /** The password is asked for on the page after the username. */
  two_page_login: boolean;
  /** Where that second step is sent, when no page says. */
  password_url: string;
  /** A second factor: the field its code goes in ("" = none), when it is
   *  sent, where, and the shared secret — kept apart like the password. */
  totp_field: string;
  totp_step: "with_password" | "next";
  totp_url: string;
  totp_secret: string;
  /** A browser login: the hosts beside the target's own its browser may
   *  reach while it signs in (one a line), and a recorded login to repeat
   *  — null: what is stored stands; "": remove it. */
  sign_in_hosts: string;
  recorded_login: string | null;
  /** Where the account signs out ("" = a logout link a crawl finds). */
  logout_url: string;
  /** Its rank among the target's accounts, as typed. */
  rank: string;
  /** Who gives the login's code: an authenticator secret on file, or a
   *  person, on the scan's page, each time the scan signs in. */
  code_source: "totp" | "person";
  /** What the login carries beside its method (TargetAuthCarried). */
  carried: CarriedState;
}

/** The rank of the target's own account, and of a new one, when nobody said. */
const PRIMARY_RANK = 100;
const ACCOUNT_RANK = 50;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function initialForm(auth: TargetAuth | undefined): FormState {
  const c = (auth?.config ?? {}) as Record<string, unknown>;
  const str = (v: unknown, fallback = "") => (typeof v === "string" ? v : fallback);
  return {
    kind: auth?.kind ?? "none",
    secret: "",
    header_name: str(c.header_name, "Authorization"),
    name: str(c.name, "X-API-Key"),
    location: c.location === "query" ? "query" : "header",
    login_url: str(c.login_url),
    login_method: c.login_method === "GET" ? "GET" : "POST",
    login_format: c.login_format === "json" ? "json" : "form",
    username: str(c.username),
    username_field: str(c.username_field, "username"),
    password_field: str(c.password_field, "password"),
    logged_in_url: str(c.logged_in_url),
    logged_in_contains: str(c.logged_in_contains),
    // Default on; only an explicit false turns it off.
    prefetch_login: c.prefetch_login !== false,
    extra_fields: Object.entries(isRecord(c.extra_fields) ? c.extra_fields : {})
      .map(([name, value]) => `${name}=${String(value)}`)
      .join("\n"),
    two_page_login: c.two_page_login === true,
    password_url: str(c.password_url),
    totp_field: str(c.totp_field),
    totp_step: c.totp_step === "with_password" ? "with_password" : "next",
    totp_url: str(c.totp_url),
    totp_secret: "",
    sign_in_hosts: (Array.isArray(c.sign_in_hosts) ? c.sign_in_hosts : []).map(String).join("\n"),
    recorded_login: null,
    logout_url: str(c.logout_url),
    rank: String(auth?.rank ?? PRIMARY_RANK),
    code_source: c.code_source === "person" ? "person" : "totp",
    carried: initialCarried(auth),
  };
}

/** "name=value" lines to the extra fields a form login posts. A value may be
 *  empty and may itself contain "="; the first line that cannot be a field, or
 *  that would replace the username or password, is the error. */
function parseFieldLines(
  text: string,
  reserved: Map<string, string>,
): { fields: Record<string, string>; error: string | null } {
  const fields = new Map<string, string>();
  let error: string | null = null;
  for (const line of text.split("\n").map((l) => l.trim()).filter(Boolean)) {
    const at = line.indexOf("=");
    const name = at > 0 ? line.slice(0, at).trim() : "";
    if (!name) error = `"${line}" is not a "name=value" line`;
    else if (reserved.has(name)) error = `"${name}" is already the ${reserved.get(name)} field`;
    if (error) break;
    fields.set(name, line.slice(at + 1).trim());
  }
  return { fields: Object.fromEntries(fields), error };
}

function secretLabel(kind: Kind): string {
  return kind === "header"
    ? "Header value"
    : kind === "cookie"
      ? "Cookie value"
      : kind === "api_key"
        ? "API key value"
        : "Password";
}

/** Where a login's one-time code comes from. Shown once a code is asked. */
function CodeSource({
  id,
  value,
  disabled,
  onChange,
}: {
  id: string;
  value: "totp" | "person";
  disabled: boolean;
  onChange: (v: "totp" | "person") => void;
}) {
  return (
    <>
      <Field
        id={id}
        label="The code comes from"
        tip="An authenticator secret lets the scan compute the code by itself. A person: for a code sent by SMS or e-mail. The scan then waits on its page each time it signs in — up to ten minutes unless the installation says otherwise — for someone who may run scans to type the code; it is passed to the run and kept nowhere. With nobody there, the sign-in fails and the scan with it."
      >
        <Select value={value} onValueChange={(v) => onChange(v as "totp" | "person")} disabled={disabled}>
          <SelectTrigger id={id}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="totp">An authenticator secret (TOTP)</SelectItem>
            <SelectItem value="person">A person, on the scan&apos;s page</SelectItem>
          </SelectContent>
        </Select>
      </Field>
      {value === "person" && (
        <p className="text-xs text-sev-medium">A scan of this target waits for a person each time it signs in.</p>
      )}
    </>
  );
}

/** How the scanner logs in before probing this target's authenticated surface.
 *  Credentials are stored encrypted; this panel never shows a saved secret. */
export function TargetAuthPanel({ target }: { target: TargetRow }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const canManage = can("targets:manage");
  const canRun = can("scans:run");
  // Saving and testing credentials need the edition; clearing them never does.
  const ent = useEntitlements();
  const licensed = ent.has("scan.authenticated");
  const locked = !!ent.needs("scan.authenticated");

  // Which account is on screen: the target's own (null), which every scan
  // runs as, or one of its further accounts — used only to ask as someone else.
  const [account, setAccount] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [newLabel, setNewLabel] = useState("");
  const accountsQ = useQuery({
    queryKey: ["target", target.id, "identities"],
    queryFn: () => api.get<TargetIdentity[]>(`/targets/${target.id}/identities`),
    enabled: canManage,
    retry: false,
  });
  // (An older server has no such list: then there are none.)
  const accounts = Array.isArray(accountsQ.data) ? accountsQ.data : [];
  const base = account ? `/targets/${target.id}/identities/${account}` : `/targets/${target.id}/auth`;
  const authQ = useQuery({
    queryKey: ["target", target.id, "auth", account ?? "primary"],
    queryFn: () => api.get<TargetAuth>(base),
  });
  const [form, setForm] = useState<FormState>(() => initialForm(authQ.data));
  // Re-seed the form when the stored config loads or changes. React's "adjust
  // state during render" pattern: compare the current identity against the one
  // we last seeded from (kept in state, not a ref), so edits aren't clobbered.
  const [seededKey, setSeededKey] = useState<string | null>(null);
  const seedKey = authQ.data
    ? `${account ?? "primary"}:${authQ.data.kind}:${authQ.data.updated_at ?? ""}:${authQ.data.rank ?? ""}`
    : null;
  if (seedKey && seedKey !== seededKey) {
    setSeededKey(seedKey);
    setForm(initialForm(authQ.data));
  }

  function set<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((f) => ({ ...f, [key]: value }));
  }
  function invalidate() {
    qc.invalidateQueries({ queryKey: ["target", target.id] });
    qc.invalidateQueries({ queryKey: ["target", target.id, "auth"] });
    qc.invalidateQueries({ queryKey: ["target", target.id, "identities"] });
    qc.invalidateQueries({ queryKey: ["audit", "target", target.id] });
  }

  // Checked against the field names as typed (blank means the default name).
  const extra = parseFieldLines(
    form.extra_fields,
    new Map([
      [form.username_field.trim() || "username", "username"],
      [form.password_field.trim() || "password", "password"],
    ]),
  );
  const invalid = form.kind === "form" && !!extra.error;
  const asJson = form.login_format === "json";

  const loggedInCheck = (
    <>
      <Field
        id="auth-logged-in-url"
        label="Logged-in check URL"
        hint="A page that only works when logged in, such as …/account"
        tip="Optional but recommended: without it nothing shows that the credentials are accepted."
      >
        <Input
          id="auth-logged-in-url"
          value={form.logged_in_url}
          disabled={!canManage}
          onChange={(e) => set("logged_in_url", e.target.value)}
        />
      </Field>
      <Field id="auth-logged-in-contains" label="Expected text on that page" hint="Such as Sign out">
        <Input
          id="auth-logged-in-contains"
          value={form.logged_in_contains}
          disabled={!canManage}
          onChange={(e) => set("logged_in_contains", e.target.value)}
        />
      </Field>
    </>
  );

  const payload = () => {
    const p: Record<string, unknown> = { kind: form.kind };
    if (form.secret) p.secret = form.secret;
    // Saving replaces the whole configuration, so what this panel has no input
    // for (set through the API) is sent back as stored rather than dropped.
    const stored = (authQ.data?.config ?? {}) as Record<string, unknown>;
    if (form.kind !== "none" && Array.isArray(stored.logout_markers)) {
      p.logout_markers = stored.logout_markers;
    }
    if (form.kind !== "none" && Array.isArray(stored.logged_out_statuses)) {
      p.logged_out_statuses = stored.logged_out_statuses;
    }
    // The logged-in check is asked of every kind of credential. (Left out
    // when a header, cookie or key has none: that is how it is stored.)
    if (form.kind === "form" || (form.kind !== "none" && form.logged_in_url.trim())) {
      p.logged_in_url = form.logged_in_url;
      p.logged_in_contains = form.logged_in_contains;
    }
    if (form.kind === "header") p.header_name = form.header_name;
    if (form.kind === "api_key") {
      p.name = form.name;
      p.location = form.location;
    }
    if (form.kind === "form") {
      Object.assign(p, {
        login_url: form.login_url,
        // A JSON login is always a POST; the page has no input for the method.
        login_method: form.login_format === "json" ? "POST" : form.login_method,
        login_format: form.login_format,
        username: form.username,
        username_field: form.username_field,
        password_field: form.password_field,
        prefetch_login: form.prefetch_login,
        extra_fields: extra.fields,
      });
      if (form.two_page_login) {
        p.two_page_login = true;
        if (form.password_url.trim()) p.password_url = form.password_url.trim();
      }
      if (form.totp_field.trim()) {
        Object.assign(p, {
          totp_field: form.totp_field.trim(),
          totp_step: form.totp_step,
          totp_url: form.totp_url,
        });
        if (form.code_source === "person") p.code_source = "person";
        // Like the password: only sent when one was typed.
        else if (form.totp_secret) p.totp_secret = form.totp_secret;
        // An option this panel has no input for is sent back as stored.
        if (stored.totp_digits === 8) p.totp_digits = 8;
      }
    }
    if (form.kind === "digest") p.username = form.username;
    if (form.kind === "browser") {
      Object.assign(p, {
        login_url: form.login_url,
        username: form.username,
        sign_in_hosts: form.sign_in_hosts
          .split("\n")
          .map((h) => h.trim())
          .filter(Boolean),
      });
      if (form.recorded_login !== null) p.recorded_login = form.recorded_login;
      if (form.totp_field.trim()) {
        p.totp_field = "code";
        if (form.code_source === "person") p.code_source = "person";
        else if (form.totp_secret) p.totp_secret = form.totp_secret;
        if (stored.totp_digits === 8) p.totp_digits = 8;
      }
    }
    Object.assign(p, carriedPayload(form.carried, form.kind));
    if (form.kind !== "none") {
      if (form.logout_url.trim()) p.logout_url = form.logout_url.trim();
      // The rank is sent when it was changed; unsent, what is stored stands.
      const rank = Number(form.rank);
      if (form.rank.trim() && Number.isInteger(rank) && rank !== (authQ.data?.rank ?? PRIMARY_RANK)) {
        p.rank = rank;
      }
    }
    return p;
  };

  const addAccount = useMutation({
    mutationFn: () =>
      api.post<TargetIdentity>(`/targets/${target.id}/identities`, { label: newLabel.trim(), rank: ACCOUNT_RANK }),
    onSuccess: (created) => {
      invalidate();
      setAdding(false);
      setNewLabel("");
      setAccount(created.id);
      toast("Account added", { tone: "success", description: "Set how it signs in, then save." });
    },
    onError: (e) => toast("Couldn't add the account", { tone: "error", description: (e as ApiError).message }),
  });
  const removeAccount = useMutation({
    mutationFn: () => api.del<void>(base),
    onSuccess: () => {
      setAccount(null);
      invalidate();
      toast("Account removed", { tone: "success", description: "Its credentials were deleted." });
    },
    onError: (e) => toast("Couldn't remove the account", { tone: "error", description: (e as ApiError).message }),
  });
  const rankInvalid = !/^\d{1,4}$/.test(form.rank.trim()) || Number(form.rank) > 1000;

  const saveJson = useMutation({
    mutationFn: () => api.putJson<TargetAuth>(base, payload()),
    onSuccess: (data) => {
      invalidate();
      setForm((f) => ({
        ...f,
        secret: "",
        totp_secret: "",
        recorded_login: null,
        carried: {
          ...f.carried,
          cert_pem: "",
          cert_key: "",
          cert_passphrase: "",
          signing_secret: "",
          refresh_token: "",
        },
      }));
      toast(data.kind === "none" ? "Authentication cleared" : "Authentication saved", {
        tone: "success",
      });
    },
    onError: (e) => toast("Couldn't save", { tone: "error", description: (e as ApiError).message }),
  });
  const clear = useMutation({
    mutationFn: () => api.del<TargetAuth>(`/targets/${target.id}/auth`), // the target's own only
    onSuccess: () => {
      invalidate();
      toast("Authentication cleared", { tone: "success", description: "Scans run anonymously." });
    },
    onError: (e) => toast("Couldn't clear", { tone: "error", description: (e as ApiError).message }),
  });
  const configured = (authQ.data?.kind ?? "none") !== "none";
  // The stored secret belongs to the stored method: it is only reusable while
  // the method is unchanged (a cookie is not a password).
  const secretKept = !!authQ.data?.secret_set && form.kind === authQ.data.kind;
  // (A certificate alone has no secret of that kind: its key is its own field.)
  const needsSecret = form.kind !== "none" && form.kind !== "certificate" && !secretKept;
  const carriedWrong = carriedProblem(form.carried, form.kind, authQ.data);
  // The second factor's secret is kept the same way, while a code was already
  // configured for this login.
  const storedConfig = (authQ.data?.config ?? {}) as Record<string, unknown>;
  const totpKept = secretKept && typeof storedConfig.totp_field === "string" && !!storedConfig.totp_field;
  const needsTotpSecret =
    (form.kind === "form" || form.kind === "browser") &&
    !!form.totp_field.trim() &&
    form.code_source !== "person" &&
    !totpKept &&
    !form.totp_secret;
  const storedSteps = Array.isArray(storedConfig.steps) && form.kind === authQ.data?.kind ? storedConfig.steps.length : 0;
  // Edits not saved yet. The secret field starts empty, so typing one counts.
  const dirty = JSON.stringify(form) !== JSON.stringify(initialForm(authQ.data));
  // Guarded, never kept as a draft: it holds secrets.
  const savable =
    licensed && !invalid && !rankInvalid && !(needsSecret && !form.secret) && !needsTotpSecret && !carriedWrong;
  useUnsavedChanges({
    dirty: canManage && dirty,
    what: "the sign-in settings",
    onSave: savable ? () => saveJson.mutate() : undefined,
    onDiscard: () => setForm(initialForm(authQ.data)),
    saving: saveJson.isPending,
  });

  const test = useMutation({
    // Try what is on screen, not only what is stored: an unsaved edit is sent
    // along (and not stored). Unedited, the stored configuration is tried as is.
    mutationFn: () => {
      const unsaved = dirty;
      return api
        .post<TargetAuthTestResult>(`${base}/test`, unsaved ? payload() : undefined)
        .then((r) => ({ ...r, unsaved }));
    },
    onSuccess: (r) =>
      toast(r.ok ? "Login succeeded" : "Login failed", {
        tone: r.ok ? "success" : "error",
        description:
          r.ok && r.unsaved ? `${r.detail} — not saved yet: Save to use it in scans.` : r.detail,
      }),
    onError: (e) => toast("Couldn't test login", { tone: "error", description: (e as ApiError).message }),
  });

  const header = (
    <PanelHeader
      eyebrow="Authenticated scanning"
      title="Login"
      info="Give the scanner credentials to reach this target's authenticated surface. Secrets are encrypted at rest, never shown again, and kept out of findings and request logs."
      actions={
        <StatusDot
          tone={configured ? "accent" : "neutral"}
          label={configured ? TARGET_AUTH_KIND[authQ.data!.kind].label : "Anonymous"}
        />
      }
    />
  );

  // Without the edition there is nothing to fill in: one line says so. Stored
  // credentials stop the target's scans, and Clear (which never needs the
  // edition) takes them away.
  if (locked) {
    return (
      <Panel>
        {header}
        <div className="space-y-2.5 px-3.5 py-3">
          <EditionLock feature="scan.authenticated" />
          {configured && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-fg">Scans of this target are refused while it has credentials.</p>
              {canManage && (
                <Button variant="danger" size="sm" loading={clear.isPending} onClick={() => clear.mutate()}>
                  <Trash2 /> Clear
                </Button>
              )}
            </div>
          )}
        </div>
      </Panel>
    );
  }

  return (
    <Panel>
      {header}
      <div className="space-y-4 px-3.5 py-3">
        {authQ.isPending ? (
          <LoadingState label="Loading" />
        ) : (
          <>
            {canManage && (
              <div className="space-y-2 border-b border-border pb-3">
                <Field
                  id="auth-account"
                  label="Account"
                  hint={account ? "A further account: never what a scan runs as." : "The account every scan runs as."}
                  tip={account ? "A scan asks, with GET, for what another account is shown as this one." : undefined}
                >
                  <div className="flex items-center gap-2">
                    <Select value={account ?? "primary"} onValueChange={(v) => setAccount(v === "primary" ? null : v)}>
                      <SelectTrigger id="auth-account">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="primary">The scan&apos;s own account</SelectItem>
                        {accounts.map((a) => (
                          <SelectItem key={a.id} value={a.id}>
                            {a.label} · rank {a.rank}
                            {a.kind === "none" ? " · no login yet" : ""}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    {!adding && (
                      <Button size="sm" disabled={!licensed || accounts.length >= 5} onClick={() => setAdding(true)}>
                        <Plus /> Add account
                      </Button>
                    )}
                  </div>
                </Field>
                {adding && (
                  <Field
                    id="auth-new-account"
                    label="Name of the new account"
                    hint="A role, or a test user (customer, auditor)"
                    tip="What it is called in plans, logs and findings."
                  >
                    <div className="flex items-center gap-2">
                      <Input
                        id="auth-new-account"
                        value={newLabel}
                        maxLength={40}
                        onChange={(e) => setNewLabel(e.target.value)}
                      />
                      <Button
                        size="sm"
                        variant="primary"
                        loading={addAccount.isPending}
                        disabled={!newLabel.trim()}
                        onClick={() => addAccount.mutate()}
                      >
                        Add
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setAdding(false)}>
                        Cancel
                      </Button>
                    </div>
                  </Field>
                )}
              </div>
            )}
            <Field id="auth-kind" label="Method" tip={TARGET_AUTH_KIND[form.kind].hint}>
              <Select
                value={form.kind}
                onValueChange={(v) => set("kind", v as Kind)}
                disabled={!canManage}
              >
                <SelectTrigger id="auth-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(TARGET_AUTH_KIND) as Kind[]).map((k) => (
                    <SelectItem key={k} value={k} hint={TARGET_AUTH_KIND[k].hint}>
                      {TARGET_AUTH_KIND[k].label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>

            {form.kind === "header" && (
              <Field id="auth-header-name" label="Header name" hint="Such as Authorization">
                <Input
                  id="auth-header-name"
                  value={form.header_name}
                  disabled={!canManage}
                  onChange={(e) => set("header_name", e.target.value)}
                />
              </Field>
            )}

            {form.kind === "api_key" && (
              <>
                <Field id="auth-key-name" label="Parameter name" hint="Such as X-API-Key">
                  <Input
                    id="auth-key-name"
                    value={form.name}
                    disabled={!canManage}
                    onChange={(e) => set("name", e.target.value)}
                  />
                </Field>
                <Field id="auth-key-loc" label="Sent as">
                  <Select
                    value={form.location}
                    onValueChange={(v) => set("location", v as "header" | "query")}
                    disabled={!canManage}
                  >
                    <SelectTrigger id="auth-key-loc">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="header">Request header</SelectItem>
                      <SelectItem value="query">Query parameter</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
              </>
            )}

            {form.kind === "form" && (
              <>
                <Field
                  id="auth-login-format"
                  label="Credentials sent as"
                  hint={asJson ? "For a sign-in page built with JavaScript" : "For a login page with an HTML form"}
                  tip={
                    asJson
                      ? "The scanner calls the same API the page does, and carries the cookie or bearer token it answers with."
                      : "If the page is built with JavaScript, choose JSON."
                  }
                >
                  <Select
                    value={form.login_format}
                    onValueChange={(v) => set("login_format", v as "form" | "json")}
                    disabled={!canManage}
                  >
                    <SelectTrigger id="auth-login-format">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="form">Form fields (HTML form)</SelectItem>
                      <SelectItem value="json">JSON (API login)</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field
                  id="auth-login-url"
                  label="Login URL"
                  hint={
                    asJson
                      ? "The URL the sign-in calls, such as …/api/auth/login"
                      : "The page with the login form, or the URL the form posts to, such as …/login"
                  }
                  tip={asJson ? "Browser dev tools → Network, sign in, the POST request." : undefined}
                >
                  <Input
                    id="auth-login-url"
                    value={form.login_url}
                    disabled={!canManage}
                    onChange={(e) => set("login_url", e.target.value)}
                  />
                </Field>
                <div className="grid grid-cols-2 gap-2">
                  <Field id="auth-user-field" label="Username field">
                    <Input
                      id="auth-user-field"
                      value={form.username_field}
                      disabled={!canManage}
                      onChange={(e) => set("username_field", e.target.value)}
                    />
                  </Field>
                  <Field id="auth-pass-field" label="Password field">
                    <Input
                      id="auth-pass-field"
                      value={form.password_field}
                      disabled={!canManage}
                      onChange={(e) => set("password_field", e.target.value)}
                    />
                  </Field>
                </div>
                <Field id="auth-username" label="Username">
                  <Input
                    id="auth-username"
                    value={form.username}
                    disabled={!canManage}
                    onChange={(e) => set("username", e.target.value)}
                    autoComplete="off"
                  />
                </Field>
                {loggedInCheck}
                {/* An API endpoint has no page to read first. */}
                {!asJson && (
                  <div className="flex items-start gap-2 text-sm text-fg">
                    <Switch
                      checked={form.prefetch_login}
                      disabled={!canManage}
                      onCheckedChange={(v) => set("prefetch_login", v)}
                      aria-label="Fetch the login page first"
                    />
                    <span className="flex items-center gap-1.5">
                      Fetch the login page first
                      <InfoTip label="About Fetch the login page first">
                        Picks up hidden fields (CSRF tokens) and session cookies. Leave on unless the
                        login is a plain API endpoint.
                      </InfoTip>
                    </span>
                  </div>
                )}
                <div className="flex items-start gap-2 text-sm text-fg">
                  <Switch
                    checked={form.two_page_login}
                    disabled={!canManage}
                    onCheckedChange={(v) => set("two_page_login", v)}
                    aria-label="The password is asked for on a second page"
                  />
                  <span className="flex items-center gap-1.5">
                    The password is asked for on a second page
                    <InfoTip label="About The password is asked for on a second page">
                      {asJson
                        ? "The username is sent first, then the password in a request of its own."
                        : "The username is sent first; the password goes into the form the answer shows, with that form's hidden fields."}
                    </InfoTip>
                  </span>
                </div>
                {form.two_page_login && (
                  <Field
                    id="auth-password-url"
                    label={asJson ? "Address the password is sent to" : "Address the password is sent to (optional)"}
                    tip={
                      asJson
                        ? "A JSON login has no page that says where the second step goes."
                        : "Only when the page after the username does not show a form with the password field."
                    }
                  >
                    <Input
                      id="auth-password-url"
                      value={form.password_url}
                      disabled={!canManage}
                      onChange={(e) => set("password_url", e.target.value)}
                      placeholder="https://app.example.com/login/password"
                      autoComplete="off"
                    />
                  </Field>
                )}
                <Field
                  id="auth-totp-field"
                  label="One-time code field (two-factor)"
                  hint="Optional · such as code"
                  tip="The name of the field a 6-digit authenticator code goes in. Leave empty when the login has no second factor."
                >
                  <Input
                    id="auth-totp-field"
                    value={form.totp_field}
                    disabled={!canManage}
                    onChange={(e) => set("totp_field", e.target.value)}
                    autoComplete="off"
                  />
                </Field>
                {form.totp_field.trim() && (
                  <CodeSource
                    id="auth-code-source"
                    value={form.code_source}
                    disabled={!canManage}
                    onChange={(v) => set("code_source", v)}
                  />
                )}
                {form.totp_field.trim() && (
                  <>
                    {form.code_source !== "person" && (
                    <Field
                      id="auth-totp-secret"
                      label="Authenticator secret"
                      hint={
                        totpKept
                          ? "A secret is stored. Leave blank to keep it, or enter a new one."
                          : "Base32, or the otpauth:// address"
                      }
                      tip={
                        totpKept
                          ? undefined
                          : "Enrol the scanner as an authenticator and paste the key shown. Stored encrypted; never shown again."
                      }
                    >
                      <Input
                        id="auth-totp-secret"
                        type="password"
                        value={form.totp_secret}
                        disabled={!canManage}
                        onChange={(e) => set("totp_secret", e.target.value)}
                        autoComplete="off"
                      />
                    </Field>
                    )}
                    <div className="flex items-start gap-2 text-sm text-fg">
                      <Switch
                        checked={form.totp_step === "with_password"}
                        disabled={!canManage}
                        onCheckedChange={(v) => set("totp_step", v ? "with_password" : "next")}
                        aria-label="Send the code together with the password"
                      />
                      <span className="flex items-center gap-1.5">
                        Send the code together with the password
                        <InfoTip label="About Send the code together with the password">
                          Off: the code goes into the form on the page after the password.
                        </InfoTip>
                      </span>
                    </div>
                    {form.totp_step === "next" && (
                      <Field
                        id="auth-totp-url"
                        label={asJson ? "Address the code is sent to" : "Address the code is sent to (optional)"}
                        tip={
                          asJson
                            ? "A JSON login has no page that says where the code goes."
                            : "Only when the page after the password does not show a form with that field."
                        }
                      >
                        <Input
                          id="auth-totp-url"
                          value={form.totp_url}
                          disabled={!canManage}
                          onChange={(e) => set("totp_url", e.target.value)}
                          placeholder="https://app.example.com/login/verify"
                          autoComplete="off"
                        />
                      </Field>
                    )}
                  </>
                )}
                <Field
                  id="auth-extra-fields"
                  label="Extra form fields"
                  hint="One “name=value” per line, such as tenant=…. Not for secrets."
                  tip="Sent with the login (a tenant, a fixed hidden field). These are stored unencrypted and shown here."
                  error={extra.error}
                >
                  <textarea
                    id="auth-extra-fields"
                    rows={2}
                    spellCheck={false}
                    disabled={!canManage}
                    aria-invalid={!!extra.error}
                    className={cn(inputClass, "h-auto min-h-12 resize-y py-2 font-mono text-xs leading-5")}
                    value={form.extra_fields}
                    onChange={(e) => set("extra_fields", e.target.value)}
                  />
                </Field>
              </>
            )}

            {form.kind === "browser" && (
              <>
                <Field
                  id="auth-browser-login-url"
                  label="Login page"
                  hint="Where signing in starts, such as …/login"
                  tip="The scanner's browser opens it and types the user name, the password and — where a page asks — a one-time code, as a person would."
                >
                  <Input
                    id="auth-browser-login-url"
                    value={form.login_url}
                    disabled={!canManage}
                    onChange={(e) => set("login_url", e.target.value)}
                  />
                </Field>
                <Field id="auth-browser-username" label="User name">
                  <Input
                    id="auth-browser-username"
                    value={form.username}
                    disabled={!canManage}
                    onChange={(e) => set("username", e.target.value)}
                    autoComplete="off"
                  />
                </Field>
                <div className="flex items-start gap-2 text-sm text-fg">
                  <Switch
                    checked={!!form.totp_field.trim()}
                    disabled={!canManage}
                    onCheckedChange={(v) => set("totp_field", v ? "code" : "")}
                    aria-label="The login asks for a one-time code"
                  />
                  <span>
                    <span className="flex items-center gap-1.5">
                      The login asks for a one-time code
                      <InfoTip label="About The login asks for a one-time code">
                        A code from an authenticator app is computed from its secret. A code sent by SMS
                        or e-mail is typed by a person on the scan&apos;s page while the scan waits. A push
                        approval, a passkey and a CAPTCHA are not something the browser can answer.
                      </InfoTip>
                    </span>
                  </span>
                </div>
                {form.totp_field.trim() && (
                  <CodeSource
                    id="auth-browser-code-source"
                    value={form.code_source}
                    disabled={!canManage}
                    onChange={(v) => set("code_source", v)}
                  />
                )}
                {form.totp_field.trim() && form.code_source !== "person" && (
                  <Field
                    id="auth-browser-totp-secret"
                    label="Authenticator secret"
                    hint={
                      totpKept
                        ? "A secret is stored. Leave blank to keep it, or enter a new one."
                        : "Base32, or the otpauth:// address"
                    }
                    tip={
                      totpKept
                        ? undefined
                        : "Enrol the scanner as an authenticator and paste the key shown. Stored encrypted; never shown again."
                    }
                  >
                    <Input
                      id="auth-browser-totp-secret"
                      type="password"
                      value={form.totp_secret}
                      disabled={!canManage}
                      onChange={(e) => set("totp_secret", e.target.value)}
                      autoComplete="off"
                    />
                  </Field>
                )}
                <Field
                  id="auth-sign-in-hosts"
                  label="Sign-in hosts"
                  hint="One host a line. The password is sent there."
                  tip="For single sign-on: the hosts beside the target's own that the browser may reach while it signs in (login.example.com, or login.example.com:8443). They are reachable for the login only — never by a scan's checks — and every plan names them."
                >
                  <textarea
                    id="auth-sign-in-hosts"
                    rows={2}
                    spellCheck={false}
                    disabled={!canManage}
                    className={cn(inputClass, "h-auto min-h-12 resize-y py-2 font-mono text-xs leading-5")}
                    placeholder="login.example.com"
                    value={form.sign_in_hosts}
                    onChange={(e) => set("sign_in_hosts", e.target.value)}
                  />
                </Field>
                <Field
                  id="auth-recorded-login"
                  label="Recorded login (optional)"
                  hint="Chrome DevTools → Recorder, exported as JSON"
                  tip="For a login that cannot be found by looking at its pages (a password form behind a Credentials or Email tab is found: that tab is chosen first): record signing in once in Chrome DevTools → Recorder, export it as JSON, and choose the file. Only plain steps are repeated (go to, click, type, a key, wait for an element); what was typed while recording is not kept — the user name and the password above are typed instead."
                >
                  <div className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
                    <input
                      id="auth-recorded-login"
                      type="file"
                      accept=".json,application/json"
                      disabled={!canManage}
                      className="text-xs"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        if (f) void f.text().then((text) => set("recorded_login", text));
                        e.target.value = "";
                      }}
                    />
                    <span>
                      {form.recorded_login === null
                        ? storedSteps > 0
                          ? `${storedSteps} recorded step(s) stored`
                          : "None: the browser finds the fields itself"
                        : form.recorded_login === ""
                          ? "The recording will be removed"
                          : "A new recording will be read when saved"}
                    </span>
                    {canManage && (storedSteps > 0 || form.recorded_login) && form.recorded_login !== "" && (
                      <Button size="sm" variant="ghost" onClick={() => set("recorded_login", "")}>
                        Remove recording
                      </Button>
                    )}
                  </div>
                </Field>
              </>
            )}

            {form.kind === "digest" && (
              <Field id="auth-digest-username" label="User name">
                <Input
                  id="auth-digest-username"
                  value={form.username}
                  disabled={!canManage}
                  onChange={(e) => set("username", e.target.value)}
                  autoComplete="off"
                />
              </Field>
            )}

            {/* A pasted cookie expires and a key is revoked: the check is what
                tells a scan (and Test login) that these are still accepted. */}
            {form.kind !== "none" && form.kind !== "form" && loggedInCheck}

            {form.kind !== "none" && form.kind !== "certificate" && (
              <Field
                id="auth-secret"
                label={secretLabel(form.kind)}
                hint={
                  secretKept
                    ? "A secret is stored. Leave blank to keep it, or enter a new one."
                    : form.kind === "cookie"
                      ? "The whole Cookie header value, e.g. sessionid=abc123; csrftoken=xyz"
                      : undefined
                }
              >
                <Input
                  id="auth-secret"
                  type="password"
                  value={form.secret}
                  disabled={!canManage}
                  onChange={(e) => set("secret", e.target.value)}
                  autoComplete="new-password"
                  leading={<Lock />}
                  placeholder={secretKept ? "••••••••  (unchanged)" : secretLabel(form.kind)}
                />
              </Field>
            )}

            <TargetAuthCarried
              state={form.carried}
              onChange={(next) => set("carried", next)}
              kind={form.kind}
              stored={authQ.data}
              disabled={!canManage}
            />

            {form.kind !== "none" && (
              <>
                <Field
                  id="auth-rank"
                  label="Rank among this target's accounts"
                  hint="0 to 1000; a higher number may do more"
                  tip="A scan asks for what a higher account is shown as each lower one, and as accounts of the same rank."
                  error={rankInvalid ? "A whole number from 0 to 1000" : undefined}
                >
                  <Input
                    id="auth-rank"
                    inputMode="numeric"
                    value={form.rank}
                    disabled={!canManage}
                    onChange={(e) => set("rank", e.target.value)}
                  />
                </Field>
                <Field
                  id="auth-logout-url"
                  label="Logout address"
                  hint="Optional · such as …/logout"
                  tip="Never requested as the scan's own session: a second session is signed out there, to see whether logging out ends it. Left empty, a logout link a crawl finds is used."
                >
                  <Input
                    id="auth-logout-url"
                    value={form.logout_url}
                    disabled={!canManage}
                    onChange={(e) => set("logout_url", e.target.value)}
                  />
                </Field>
              </>
            )}

            {canManage && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                  variant="primary"
                  size="sm"
                  loading={saveJson.isPending}
                  disabled={!savable}
                  onClick={() => saveJson.mutate()}
                >
                  <ShieldCheck /> Save
                </Button>
                {canRun && form.kind !== "none" && (
                  <Button
                    variant="secondary"
                    size="sm"
                    loading={test.isPending}
                    disabled={
                      !licensed || invalid || (needsSecret && !form.secret) || needsTotpSecret || !!carriedWrong
                    }
                    onClick={() => test.mutate()}
                  >
                    <LogIn /> Test login
                  </Button>
                )}
                {configured && !account && (
                  <Button
                    variant="ghost"
                    size="sm"
                    loading={clear.isPending}
                    onClick={() => clear.mutate()}
                  >
                    <Trash2 /> Clear
                  </Button>
                )}
                {account && (
                  <Button
                    variant="ghost"
                    size="sm"
                    loading={removeAccount.isPending}
                    onClick={() => removeAccount.mutate()}
                  >
                    <Trash2 /> Remove account
                  </Button>
                )}
              </div>
            )}

            {canManage && carriedWrong && <p className="text-xs text-sev-medium">{carriedWrong}</p>}

            {!target.actionable && form.kind !== "none" && canRun && (
              <p className="flex items-start gap-1.5 text-2xs text-fg-subtle">
                <KeyRound className="mt-0.5 size-3 shrink-0" />
                Test login and authenticated scans need the target to be ready to scan.
              </p>
            )}
            {authQ.data?.updated_at && (
              <p className="font-mono text-2xs text-fg-subtle">
                Updated {dateTime(authQ.data.updated_at)}
              </p>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}
