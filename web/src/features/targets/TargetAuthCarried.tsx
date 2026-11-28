/* What a login may carry beside its method: a client certificate (mutual
   TLS), a rule that signs every request, and a refresh address that renews a
   token. Each is a switch; its fields show while it is on. A secret that is
   stored is never shown: its field is left empty to keep it. */
import {
  Field,
  InfoTip,
  Input,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  Switch,
  inputClass,
} from "@/components/ui";
import { cn } from "@/lib/cn";
import { calendarDate } from "@/lib/format";
import type { TargetAuth, TargetAuthKind } from "@/lib/types";
import {
  type CarriedState,
  PART_LABEL,
  SIGNED_PARTS,
  type SignedPart,
  canRefresh,
  kept,
  str,
} from "./carried";

function SwitchRow({
  label,
  checked,
  disabled,
  onChange,
  children,
}: {
  label: string;
  checked: boolean;
  disabled: boolean;
  onChange: (on: boolean) => void;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-2 text-sm text-fg">
      <Switch checked={checked} disabled={disabled} onCheckedChange={onChange} aria-label={label} />
      <span className="flex items-center gap-1.5">
        {label}
        <InfoTip label={`About ${label}`}>{children}</InfoTip>
      </span>
    </div>
  );
}

function PemFile({
  id,
  label,
  chosen,
  disabled,
  onText,
}: {
  id: string;
  label: string;
  chosen: boolean;
  disabled: boolean;
  onText: (text: string) => void;
}) {
  return (
    <Field id={id} label={label} hint="A PEM file">
      <div className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
        <input
          id={id}
          type="file"
          accept=".pem,.crt,.cer,.key,application/x-pem-file,text/plain"
          disabled={disabled}
          className="text-xs"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void f.text().then(onText);
            e.target.value = "";
          }}
        />
        {chosen && <span>Chosen: saved with the next Save</span>}
      </div>
    </Field>
  );
}

/** The three sections, below a login's own fields. `disabled`: the reader
 *  may not manage the target. */
export function TargetAuthCarried({
  state,
  onChange,
  kind,
  stored,
  disabled,
}: {
  state: CarriedState;
  onChange: (next: CarriedState) => void;
  kind: TargetAuthKind;
  stored: TargetAuth | undefined;
  disabled: boolean;
}) {
  const set = <K extends keyof CarriedState>(key: K, value: CarriedState[K]) =>
    onChange({ ...state, [key]: value });
  if (kind === "none") return null;
  const has = kept(stored, kind);
  const only = kind === "certificate";
  const certOn = state.cert || only;
  const togglePart = (part: SignedPart) =>
    set("parts", state.parts.includes(part) ? state.parts.filter((p) => p !== part) : [...state.parts, part]);

  return (
    <div className="space-y-4 border-t border-border pt-3">
      {!only && (
        <SwitchRow
          label="Client certificate (mutual TLS)"
          checked={state.cert}
          disabled={disabled}
          onChange={(v) => set("cert", v)}
        >
          For a target that takes no connection without a certificate it knows. Every connection of a scan
          to the target&apos;s own address presents it — the scan&apos;s requests, its sign-in and its
          browser. Nuclei and ZAP cannot be given a certificate: a scan of this target does not start
          them, and says so. The key is stored encrypted and never shown again.
        </SwitchRow>
      )}
      {certOn && (
        <>
          {has.certificate && (
            <p className="font-mono text-xs text-fg-muted">
              Stored: {str(has.certificate.subject, "a certificate")}
              {str(has.certificate.not_after) && ` · ends ${calendarDate(str(has.certificate.not_after))}`}
            </p>
          )}
          <PemFile
            id="auth-cert-pem"
            label={has.certificate ? "Certificate (to replace it)" : "Certificate"}
            chosen={!!state.cert_pem}
            disabled={disabled}
            onText={(text) => set("cert_pem", text)}
          />
          <PemFile
            id="auth-cert-key"
            label={has.certificate ? "Private key (to replace it)" : "Private key"}
            chosen={!!state.cert_key}
            disabled={disabled}
            onText={(text) => set("cert_key", text)}
          />
          <Field
            id="auth-cert-passphrase"
            label="Key passphrase"
            hint={has.certificate ? "Optional · blank keeps the stored one" : "Optional"}
            tip="Only when the private key is encrypted."
          >
            <Input
              id="auth-cert-passphrase"
              type="password"
              value={state.cert_passphrase}
              disabled={disabled}
              onChange={(e) => set("cert_passphrase", e.target.value)}
              autoComplete="new-password"
            />
          </Field>
        </>
      )}

      <SwitchRow
        label="Sign every request"
        checked={state.signing}
        disabled={disabled}
        onChange={(v) => set("signing", v)}
      >
        For an API that checks a signature on each request. The scan computes an HMAC over the parts
        chosen here, in the order they were chosen, joined as said, and sends it in the header named —
        on every request to the target&apos;s own address, as the last thing before the request leaves.
        The secret is stored encrypted and is never sent. Nuclei and ZAP cannot sign: they run without
        the signature, and their results say so.
      </SwitchRow>
      {state.signing && (
        <>
          <Field id="auth-sign-algorithm" label="Algorithm">
            <Select
              value={state.algorithm}
              onValueChange={(v) => set("algorithm", v as CarriedState["algorithm"])}
              disabled={disabled}
            >
              <SelectTrigger id="auth-sign-algorithm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="hmac-sha256">HMAC-SHA256</SelectItem>
                <SelectItem value="hmac-sha512">HMAC-SHA512</SelectItem>
              </SelectContent>
            </Select>
          </Field>
          <Field
            id="auth-sign-parts"
            label="Signed, in this order"
            hint={state.parts.length > 0 ? state.parts.map((p) => PART_LABEL[p]).join(" → ") : "Nothing chosen"}
            tip="Choose the parts in the order the API builds its text from. Method is upper case; Path and Query are as sent; Body hash is the SHA-256 of the body in hex; Timestamp and Nonce are made new for each request."
          >
            <div id="auth-sign-parts" role="group" aria-label="Signed parts" className="flex flex-wrap gap-1.5">
              {SIGNED_PARTS.map((part) => {
                const at = state.parts.indexOf(part);
                return (
                  <button
                    key={part}
                    type="button"
                    aria-pressed={at >= 0}
                    disabled={disabled}
                    onClick={() => togglePart(part)}
                    className={cn(
                      "inline-flex h-7 items-center gap-1.5 rounded-[var(--radius-md)] border px-2 text-xs",
                      at >= 0 ? "border-accent-line bg-accent-weak text-fg" : "border-border text-fg-muted",
                    )}
                  >
                    {at >= 0 && <span className="font-mono tabular-nums">{at + 1}</span>}
                    {PART_LABEL[part]}
                  </button>
                );
              })}
            </div>
          </Field>
          <div className="grid grid-cols-2 gap-2">
            <Field id="auth-sign-separator" label="Joined by">
              <Select
                value={state.separator}
                onValueChange={(v) => set("separator", v as CarriedState["separator"])}
                disabled={disabled}
              >
                <SelectTrigger id="auth-sign-separator">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="newline">A new line</SelectItem>
                  <SelectItem value="none">Nothing</SelectItem>
                  <SelectItem value="pipe">|</SelectItem>
                  <SelectItem value="colon">:</SelectItem>
                  <SelectItem value="ampersand">&amp;</SelectItem>
                  <SelectItem value="space">A space</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <Field id="auth-sign-encoding" label="Written as">
              <Select
                value={state.encoding}
                onValueChange={(v) => set("encoding", v as CarriedState["encoding"])}
                disabled={disabled}
              >
                <SelectTrigger id="auth-sign-encoding">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="hex">Hex</SelectItem>
                  <SelectItem value="base64">Base64</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Field id="auth-sign-header" label="Signature header">
              <Input
                id="auth-sign-header"
                value={state.header}
                disabled={disabled}
                onChange={(e) => set("header", e.target.value)}
              />
            </Field>
            <Field
              id="auth-sign-prefix"
              label="Text before the signature"
              hint="Optional"
              tip="Fixed text the header begins with, such as “HMAC-SHA256 Signature=”. Never the secret."
            >
              <Input
                id="auth-sign-prefix"
                value={state.prefix}
                disabled={disabled}
                onChange={(e) => set("prefix", e.target.value)}
              />
            </Field>
          </div>
          {state.parts.includes("timestamp") && (
            <div className="grid grid-cols-2 gap-2">
              <Field id="auth-sign-ts-header" label="Timestamp header">
                <Input
                  id="auth-sign-ts-header"
                  value={state.timestamp_header}
                  disabled={disabled}
                  onChange={(e) => set("timestamp_header", e.target.value)}
                />
              </Field>
              <Field id="auth-sign-ts-format" label="Timestamp as">
                <Select
                  value={state.timestamp_format}
                  onValueChange={(v) => set("timestamp_format", v as CarriedState["timestamp_format"])}
                  disabled={disabled}
                >
                  <SelectTrigger id="auth-sign-ts-format">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="unix">Seconds (Unix)</SelectItem>
                    <SelectItem value="unix_ms">Milliseconds (Unix)</SelectItem>
                    <SelectItem value="iso8601">ISO 8601 (UTC)</SelectItem>
                  </SelectContent>
                </Select>
              </Field>
            </div>
          )}
          {state.parts.includes("nonce") && (
            <Field id="auth-sign-nonce-header" label="Nonce header">
              <Input
                id="auth-sign-nonce-header"
                value={state.nonce_header}
                disabled={disabled}
                onChange={(e) => set("nonce_header", e.target.value)}
              />
            </Field>
          )}
          <Field
            id="auth-sign-body-header"
            label="Body hash header"
            hint="Optional"
            tip="Where the API also wants the body's SHA-256 in a header of its own."
          >
            <Input
              id="auth-sign-body-header"
              value={state.body_hash_header}
              disabled={disabled}
              onChange={(e) => set("body_hash_header", e.target.value)}
            />
          </Field>
          <div className="grid grid-cols-2 gap-2">
            <Field
              id="auth-sign-secret"
              label="Signing secret"
              hint={has.signingSecret ? "Stored · blank keeps it" : undefined}
            >
              <Input
                id="auth-sign-secret"
                type="password"
                value={state.signing_secret}
                disabled={disabled}
                onChange={(e) => set("signing_secret", e.target.value)}
                autoComplete="new-password"
              />
            </Field>
            <Field
              id="auth-sign-secret-encoding"
              label="Secret is"
              tip="How the secret becomes the key: as it is written, or decoded from hex or base64 first."
            >
              <Select
                value={state.secret_encoding}
                onValueChange={(v) => set("secret_encoding", v as CarriedState["secret_encoding"])}
                disabled={disabled}
              >
                <SelectTrigger id="auth-sign-secret-encoding">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="text">Text</SelectItem>
                  <SelectItem value="hex">Hex</SelectItem>
                  <SelectItem value="base64">Base64</SelectItem>
                </SelectContent>
              </Select>
            </Field>
          </div>
        </>
      )}

      {canRefresh(kind) && (
        <>
          <SwitchRow
            label="Renew the token with a refresh token"
            checked={state.refresh}
            disabled={disabled}
            onChange={(v) => set("refresh", v)}
          >
            When the access token is within a minute of the expiry it states, or the target answers as
            logged out, the scan exchanges the refresh token for a new one here before it tries a whole
            sign-in. One request, logged like a request of the login. If it fails, what happened before
            happens: a sign-in where there is one, the end of the session where there is none.
          </SwitchRow>
          {state.refresh && (
            <>
              <Field id="auth-refresh-url" label="Refresh address" hint="Such as …/oauth/token">
                <Input
                  id="auth-refresh-url"
                  value={state.refresh_url}
                  disabled={disabled}
                  onChange={(e) => set("refresh_url", e.target.value)}
                />
              </Field>
              <div className="grid grid-cols-2 gap-2">
                <Field
                  id="auth-refresh-format"
                  label="Sent as"
                  tip="Form fields is the standard OAuth2 request (grant_type=refresh_token). JSON sends the same fields as a JSON body."
                >
                  <Select
                    value={state.refresh_format}
                    onValueChange={(v) => set("refresh_format", v as "form" | "json")}
                    disabled={disabled}
                  >
                    <SelectTrigger id="auth-refresh-format">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="form">Form fields (OAuth2)</SelectItem>
                      <SelectItem value="json">JSON</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field id="auth-refresh-field" label="Refresh token field">
                  <Input
                    id="auth-refresh-field"
                    value={state.refresh_field}
                    disabled={disabled}
                    onChange={(e) => set("refresh_field", e.target.value)}
                  />
                </Field>
              </div>
              <Field
                id="auth-refresh-token"
                label="Refresh token"
                hint={
                  has.refreshToken
                    ? "Stored · blank keeps it"
                    : kind === "form"
                      ? "Optional · the login's own is used"
                      : undefined
                }
                tip={
                  kind === "form"
                    ? "A login that answers with a refresh token beside its access token needs none here."
                    : "The refresh token that was issued with the pasted token. Stored encrypted; never shown again."
                }
              >
                <Input
                  id="auth-refresh-token"
                  type="password"
                  value={state.refresh_token}
                  disabled={disabled}
                  onChange={(e) => set("refresh_token", e.target.value)}
                  autoComplete="new-password"
                />
              </Field>
              <Field
                id="auth-refresh-fields"
                label="Further fields"
                hint="Optional · one “name=value” per line, such as client_id=…. Not for secrets."
              >
                <textarea
                  id="auth-refresh-fields"
                  rows={2}
                  spellCheck={false}
                  disabled={disabled}
                  className={cn(inputClass, "h-auto min-h-12 resize-y py-2 font-mono text-xs leading-5")}
                  value={state.refresh_fields}
                  onChange={(e) => set("refresh_fields", e.target.value)}
                />
              </Field>
              <Field
                id="auth-refresh-hosts"
                label="Refresh host, if not the target's"
                hint="Optional · one host a line. The refresh token is sent there."
                tip="Only when the refresh address is on another host than the target (an identity provider). Named exactly, https only; reachable for the refresh and for nothing else."
              >
                <textarea
                  id="auth-refresh-hosts"
                  rows={1}
                  spellCheck={false}
                  disabled={disabled}
                  className={cn(inputClass, "h-auto min-h-9 resize-y py-2 font-mono text-xs leading-5")}
                  placeholder="login.example.com"
                  value={state.refresh_hosts}
                  onChange={(e) => set("refresh_hosts", e.target.value)}
                />
              </Field>
            </>
          )}
        </>
      )}
    </div>
  );
}
