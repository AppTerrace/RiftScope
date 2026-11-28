/* What a login may carry beside its method — a client certificate, a signing
   rule, a refresh address — as the form holds it, as it is sent, and what
   stops it from being saved. The fields are in TargetAuthCarried.tsx. */
import type { TargetAuth, TargetAuthKind } from "@/lib/types";

/** The parts a signature can be computed over, as the API names them. */
export const SIGNED_PARTS = ["method", "path", "query", "body_hash", "timestamp", "nonce"] as const;
export type SignedPart = (typeof SIGNED_PARTS)[number];
export const PART_LABEL: Record<SignedPart, string> = {
  method: "Method",
  path: "Path",
  query: "Query",
  body_hash: "Body hash",
  timestamp: "Timestamp",
  nonce: "Nonce",
};

export interface CarriedState {
  /** A client certificate: on, and — when new files were chosen — their text. */
  cert: boolean;
  cert_pem: string;
  cert_key: string;
  cert_passphrase: string;
  /** A signing rule. */
  signing: boolean;
  algorithm: "hmac-sha256" | "hmac-sha512";
  parts: SignedPart[];
  separator: "newline" | "none" | "pipe" | "colon" | "ampersand" | "space";
  header: string;
  encoding: "hex" | "base64";
  prefix: string;
  timestamp_header: string;
  timestamp_format: "unix" | "unix_ms" | "iso8601";
  nonce_header: string;
  body_hash_header: string;
  secret_encoding: "text" | "hex" | "base64";
  signing_secret: string;
  /** Renewing the token. */
  refresh: boolean;
  refresh_url: string;
  refresh_format: "form" | "json";
  refresh_field: string;
  refresh_fields: string; // "name=value" per line
  refresh_token: string;
  /** Hosts beside the target's own a refresh may go to (one a line). */
  refresh_hosts: string;
}

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
export const str = (v: unknown, fallback = "") => (typeof v === "string" ? v : fallback);
const oneOf = <T extends string>(v: unknown, options: readonly T[], fallback: T): T =>
  options.includes(v as T) ? (v as T) : fallback;

/** Whether a method has a token a refresh address can renew. */
export const canRefresh = (kind: TargetAuthKind) => kind === "form" || kind === "header";

export function initialCarried(auth: TargetAuth | undefined): CarriedState {
  const c = (auth?.config ?? {}) as Record<string, unknown>;
  const rule = isRecord(c.signing) ? c.signing : null;
  const kind = auth?.kind ?? "none";
  return {
    cert: isRecord(c.client_certificate),
    cert_pem: "",
    cert_key: "",
    cert_passphrase: "",
    signing: !!rule,
    algorithm: oneOf(rule?.algorithm, ["hmac-sha256", "hmac-sha512"], "hmac-sha256"),
    parts: (Array.isArray(rule?.parts) ? rule.parts : ["method", "path", "timestamp"]).filter(
      (p): p is SignedPart => SIGNED_PARTS.includes(p as SignedPart),
    ),
    separator: oneOf(rule?.separator, ["newline", "none", "pipe", "colon", "ampersand", "space"], "newline"),
    header: str(rule?.header, "X-Signature"),
    encoding: oneOf(rule?.encoding, ["hex", "base64"], "hex"),
    prefix: str(rule?.prefix),
    timestamp_header: str(rule?.timestamp_header, rule ? "" : "X-Timestamp"),
    timestamp_format: oneOf(rule?.timestamp_format, ["unix", "unix_ms", "iso8601"], "unix"),
    nonce_header: str(rule?.nonce_header, rule ? "" : "X-Nonce"),
    body_hash_header: str(rule?.body_hash_header),
    secret_encoding: oneOf(rule?.secret_encoding, ["text", "hex", "base64"], "text"),
    signing_secret: "",
    refresh: !!str(c.refresh_url),
    refresh_url: str(c.refresh_url),
    refresh_format: c.refresh_format === "json" ? "json" : "form",
    refresh_field: str(c.refresh_field, "refresh_token"),
    refresh_fields: Object.entries(isRecord(c.refresh_fields) ? c.refresh_fields : {})
      .map(([name, value]) => `${name}=${String(value)}`)
      .join("\n"),
    refresh_token: "",
    // A browser login's sign-in hosts are its own setting, on its own field.
    refresh_hosts:
      kind === "browser" ? "" : (Array.isArray(c.sign_in_hosts) ? c.sign_in_hosts : []).map(String).join("\n"),
  };
}

const lines = (text: string) =>
  text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

function fieldLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of lines(text)) {
    const at = line.indexOf("=");
    if (at > 0) out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return out;
}

/** What is kept of each, by the stored settings (a secret itself is never
 *  sent back: only that there is one). */
export function kept(stored: TargetAuth | undefined, kind: TargetAuthKind) {
  const c = (stored?.config ?? {}) as Record<string, unknown>;
  return {
    certificate: isRecord(c.client_certificate) ? c.client_certificate : null,
    signingSecret: isRecord(c.signing),
    // A refresh token was issued with the credentials of one method.
    refreshToken: c.refresh_token_set === true && stored?.kind === kind,
  };
}

/** The settings to send with a save (merged into the login's own). Nothing
 *  is added for what is off. */
export function carriedPayload(s: CarriedState, kind: TargetAuthKind): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  if (kind === "none") return p;
  if (s.cert || kind === "certificate") {
    p.client_certificate = {
      ...(s.cert_pem ? { certificate: s.cert_pem } : {}),
      ...(s.cert_key ? { key: s.cert_key } : {}),
      ...(s.cert_passphrase ? { passphrase: s.cert_passphrase } : {}),
    };
  }
  if (s.signing) {
    p.signing = {
      algorithm: s.algorithm,
      parts: s.parts,
      separator: s.separator,
      header: s.header.trim(),
      encoding: s.encoding,
      prefix: s.prefix,
      timestamp_header: s.parts.includes("timestamp") ? s.timestamp_header.trim() : "",
      timestamp_format: s.timestamp_format,
      nonce_header: s.parts.includes("nonce") ? s.nonce_header.trim() : "",
      body_hash_header: s.body_hash_header.trim(),
      secret_encoding: s.secret_encoding,
      ...(s.signing_secret ? { secret: s.signing_secret } : {}),
    };
  }
  if (s.refresh && canRefresh(kind)) {
    Object.assign(p, {
      refresh_url: s.refresh_url.trim(),
      refresh_format: s.refresh_format,
      refresh_field: s.refresh_field.trim() || "refresh_token",
      refresh_fields: fieldLines(s.refresh_fields),
    });
    if (s.refresh_token) p.refresh_token = s.refresh_token;
    const hosts = lines(s.refresh_hosts);
    if (hosts.length > 0) p.sign_in_hosts = hosts;
  }
  return p;
}

/** Why what is on screen cannot be saved yet, in a few words (null: it can). */
export function carriedProblem(
  s: CarriedState,
  kind: TargetAuthKind,
  stored: TargetAuth | undefined,
): string | null {
  if (kind === "none") return null;
  const has = kept(stored, kind);
  if ((s.cert || kind === "certificate") && !has.certificate && !(s.cert_pem && s.cert_key)) {
    return "Choose the certificate and its key";
  }
  if ((s.cert || kind === "certificate") && !!s.cert_pem !== !!s.cert_key) {
    return "Choose the certificate and its key, both";
  }
  if (s.signing) {
    if (s.parts.length === 0) return "Choose what the signature is computed over";
    if (!s.header.trim()) return "Name the signature's header";
    if (s.parts.includes("timestamp") && !s.timestamp_header.trim()) return "Name the timestamp's header";
    if (s.parts.includes("nonce") && !s.nonce_header.trim()) return "Name the nonce's header";
    if (!has.signingSecret && !s.signing_secret) return "Enter the signing secret";
  }
  if (s.refresh && canRefresh(kind)) {
    if (!s.refresh_url.trim()) return "Enter the refresh address";
    if (kind === "header" && !has.refreshToken && !s.refresh_token) return "Enter the refresh token";
  }
  return null;
}
