/* Thin fetch wrapper. Sends the CSRF header on every mutating request and
   surfaces API error messages as thrown ApiError instances. */
import { unattended } from "./presence";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly detail?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** Structured 409 reasons returned by the gate / egress policy, if present. */
export function errorReasons(e: unknown): string[] {
  if (e instanceof ApiError && e.detail && typeof e.detail === "object") {
    const d = e.detail as { reasons?: unknown; message?: unknown };
    if (Array.isArray(d.reasons)) return d.reasons.map(String);
  }
  return e instanceof Error ? [e.message] : [];
}

/** A 403 the license gave (docs/licensing.md §5): a feature the edition does
 *  not include, a limit that is used up, or content past the update date. */
export interface LicenseRefusal {
  code: "feature" | "limit" | "entitlement";
  message: string;
  feature?: string;
  edition?: string;
  limit?: string;
  max?: number;
  used?: number;
}

export function licenseRefusal(e: unknown): LicenseRefusal | null {
  if (!(e instanceof ApiError) || e.status !== 403 || !e.detail || typeof e.detail !== "object") return null;
  const d = e.detail as Partial<LicenseRefusal>;
  return d.code === "feature" || d.code === "limit" || d.code === "entitlement"
    ? { ...d, code: d.code, message: e.message }
    : null;
}

/** What a failed request says: FastAPI's `detail` is a string, a list of
 *  validation errors, or an object with a `message` (the license's refusals,
 *  the gate's reasons). */
function errorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const msg: unknown = (detail[0] as { msg?: unknown } | undefined)?.msg;
    return typeof msg === "string" ? msg : fallback;
  }
  if (detail && typeof detail === "object") {
    const msg = (detail as { message?: unknown }).message;
    if (typeof msg === "string" && msg) return msg;
  }
  return fallback;
}

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

/** How an account confirms who is signed in: a code where it has a second
 *  factor, its password where it has none, a new sign-in where it signs in
 *  through an identity provider. */
export type StepUpMethod = "code" | "password" | "sign_in";

export interface StepUpAsk {
  method: StepUpMethod;
  message: string;
}

/** Asks the person to confirm; resolves true once the server accepted it. */
type StepUpHandler = (ask: StepUpAsk) => Promise<boolean>;

let stepUpHandler: StepUpHandler | null = null;

/** The app's one place that asks (features/auth/StepUpDialog.tsx) registers
 *  here. An action the server refuses with `step_up_required` (deleting a
 *  project, granting destructive testing, making an API token, when the
 *  sign-in is not recent) is then sent again once the person has confirmed,
 *  so no screen has to know which actions ask. */
export function onStepUp(handler: StepUpHandler | null): void {
  stepUpHandler = handler;
}

function stepUpAsk(status: number, detail: unknown): StepUpAsk | null {
  if (status !== 403 || !detail || typeof detail !== "object") return null;
  const d = detail as { code?: unknown; method?: unknown; message?: unknown };
  if (d.code !== "step_up_required") return null;
  const method = d.method === "code" || d.method === "password" ? d.method : "sign_in";
  return { method, message: typeof d.message === "string" ? d.message : "Confirm that it is you" };
}

/** The server could not be reached at all (offline, a proxy down, the API
 *  stopped): `fetch` throws instead of answering. */
export const UNREACHABLE = "Can't reach the server. Check your connection, then try again.";

/** A fault of the server's own (5xx) that came with no words of its own: said
 *  plainly, with what to do, in place of "Internal Server Error". */
export function serverFault(status: number): string {
  return `The server had a problem (error ${status}). Try again; if it keeps happening, tell your administrator.`;
}

/** What a failed answer says. A 5xx that carries only the web server's bare
 *  status line ("Internal Server Error", "Bad Gateway") says it in words. */
function failureMessage(status: number, detail: unknown): string {
  const bare =
    detail == null ||
    (typeof detail === "string" &&
      /^(internal server error|bad gateway|service unavailable|gateway time-?out)$/i.test(detail.trim()));
  if (status >= 500 && bare) return serverFault(status);
  return errorMessage(detail, Array.isArray(detail) ? "Request failed" : `Request failed (${status})`);
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  return (await send<T>(method, path, body)).data;
}

async function send<T>(method: string, path: string, body?: unknown): Promise<{ data: T; headers: Headers }> {
  return body === undefined
    ? sendBody<T>(method, path)
    : sendBody<T>(method, path, JSON.stringify(body), "application/json");
}

/** `body` goes out as it is: JSON text, raw bytes, or a form (which sets its
 *  own Content-Type, so none is given for it). */
async function sendBody<T>(
  method: string,
  path: string,
  body?: BodyInit,
  contentType?: string,
  confirmed = false,
): Promise<{ data: T; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (!SAFE.has(method)) headers["X-RiftScope-CSRF"] = "1";
  // A read made with nobody at the page does not keep the session in use.
  else if (unattended()) headers["X-RiftScope-Background"] = "1";
  if (contentType) headers["Content-Type"] = contentType;

  let res: Response;
  try {
    res = await fetch(`/api${path}`, { method, headers, credentials: "same-origin", body });
  } catch (e) {
    // An aborted request is the caller's own doing: it is passed on as it is.
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, UNREACHABLE, e);
  }

  if (res.status === 204) return { data: undefined as T, headers: res.headers };
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    const detail: unknown = data?.detail;
    // Asked to confirm who is signed in: ask once, then send it again.
    const ask = confirmed ? null : stepUpAsk(res.status, detail);
    if (ask && stepUpHandler && (await stepUpHandler(ask))) {
      return sendBody<T>(method, path, body, contentType, true);
    }
    throw new ApiError(res.status, failureMessage(res.status, detail), detail);
  }
  return { data: data as T, headers: res.headers };
}

/** One page of a list endpoint that reports its full size in X-Total-Count. */
export interface Page<T> {
  items: T[];
  /** Rows on the server, across all pages. */
  total: number;
}

async function getPage<T>(path: string): Promise<Page<T>> {
  const { data, headers } = await send<T[]>("GET", path);
  const total = Number(headers.get("X-Total-Count"));
  return { items: data, total: Number.isFinite(total) && total >= data.length ? total : data.length };
}


/** Multipart upload of `file`, plus form fields; an array value repeats its field. */
async function upload<T>(
  method: string,
  path: string,
  file: File,
  fields: Record<string, string | string[]> = {},
): Promise<T> {
  const form = new FormData();
  form.append("file", file);
  for (const [name, value] of Object.entries(fields)) {
    for (const v of Array.isArray(value) ? value : [value]) form.append(name, v);
  }
  const res = await fetch(`/api${path}`, {
    method,
    headers: { "X-RiftScope-CSRF": "1" },
    credentials: "same-origin",
    body: form,
  });
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    const detail: unknown = data?.detail;
    const fallback = Array.isArray(detail) ? "Upload failed" : `Upload failed (${res.status})`;
    throw new ApiError(res.status, errorMessage(detail, fallback), detail);
  }
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  /** GET a paged list together with its X-Total-Count. */
  getPage,
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b),
  patch: <T>(p: string, b?: unknown) => request<T>("PATCH", p, b),
  /** JSON PUT (distinct from `put`, which is a multipart file upload). */
  putJson: <T>(p: string, b?: unknown) => request<T>("PUT", p, b),
  /** DELETE; `b` is a JSON body where the route asks for one (a reason). */
  del: <T>(p: string, b?: unknown) => request<T>("DELETE", p, b),
  put: <T>(p: string, f: File, fields?: Record<string, string | string[]>) => upload<T>("PUT", p, f, fields),
  postFile: <T>(p: string, f: File, fields?: Record<string, string | string[]>) =>
    upload<T>("POST", p, f, fields),
  /** PUT raw bytes: one piece of a file sent in pieces. */
  putBytes: async <T>(p: string, bytes: Blob) => (await sendBody<T>("PUT", p, bytes, "application/octet-stream")).data,
  /** POST form fields, with no file. */
  postForm: async <T>(p: string, fields: Record<string, string>) => {
    const form = new FormData();
    for (const [name, value] of Object.entries(fields)) form.append(name, value);
    return (await sendBody<T>("POST", p, form)).data;
  },
  /** POST form fields and any number of files, each under `field`. */
  postFiles: async <T>(p: string, fields: Record<string, string>, files: File[], field = "files") => {
    const form = new FormData();
    for (const [name, value] of Object.entries(fields)) form.append(name, value);
    for (const file of files) form.append(field, file);
    return (await sendBody<T>("POST", p, form)).data;
  },
};
