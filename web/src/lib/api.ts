/* Thin fetch wrapper. Sends the CSRF header on every mutating request and
   surfaces API error messages as thrown ApiError instances. */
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

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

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
): Promise<{ data: T; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (!SAFE.has(method)) headers["X-RiftScope-CSRF"] = "1";
  if (contentType) headers["Content-Type"] = contentType;

  const res = await fetch(`/api${path}`, { method, headers, credentials: "same-origin", body });

  if (res.status === 204) return { data: undefined as T, headers: res.headers };
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    const detail = data?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : Array.isArray(detail)
          ? (detail[0]?.msg ?? "Request failed")
          : detail && typeof detail === "object" && typeof detail.message === "string"
            ? detail.message
            : `Request failed (${res.status})`;
    throw new ApiError(res.status, message, detail);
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
    const detail = data?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : Array.isArray(detail)
          ? (detail[0]?.msg ?? "Upload failed")
          : `Upload failed (${res.status})`;
    throw new ApiError(res.status, message, detail);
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
  del: <T>(p: string) => request<T>("DELETE", p),
  put: <T>(p: string, f: File, fields?: Record<string, string | string[]>) => upload<T>("PUT", p, f, fields),
  postFile: <T>(p: string, f: File) => upload<T>("POST", p, f),
  /** PUT raw bytes: one piece of a file sent in pieces. */
  putBytes: async <T>(p: string, bytes: Blob) => (await sendBody<T>("PUT", p, bytes, "application/octet-stream")).data,
  /** POST form fields, with no file. */
  postForm: async <T>(p: string, fields: Record<string, string>) => {
    const form = new FormData();
    for (const [name, value] of Object.entries(fields)) form.append(name, value);
    return (await sendBody<T>("POST", p, form)).data;
  },
};
