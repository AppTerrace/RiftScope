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
  const headers: Record<string, string> = {};
  if (!SAFE.has(method)) headers["X-RiftScope-CSRF"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (res.status === 204) return undefined as T;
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
  return data as T;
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
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b),
  patch: <T>(p: string, b?: unknown) => request<T>("PATCH", p, b),
  /** JSON PUT (distinct from `put`, which is a multipart file upload). */
  putJson: <T>(p: string, b?: unknown) => request<T>("PUT", p, b),
  del: <T>(p: string) => request<T>("DELETE", p),
  put: <T>(p: string, f: File, fields?: Record<string, string | string[]>) => upload<T>("PUT", p, f, fields),
  postFile: <T>(p: string, f: File) => upload<T>("POST", p, f),
};
