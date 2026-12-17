// Thin client for the gateway control-plane API (same origin).
// Authentication is a bearer token; tenancy is the X-Organization-ID header,
// which the server checks against the caller's membership on every request.

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: unknown;

  constructor(status: number, code: string, detail: unknown, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export interface ApiResult<T> {
  data: T;
  etag: string | null;
}

export interface RequestOptions {
  body?: unknown;
  ifMatch?: string | number;
  organizationId?: string | null;
}

export type TokenProvider = () => Promise<string>;

/** Turn any error body the gateway can return into a stable code and message. */
export function describeError(status: number, body: unknown): { code: string; message: string } {
  if (body && typeof body === "object") {
    const record = body as Record<string, unknown>;
    const detail = record["detail"];
    if (detail && typeof detail === "object" && !Array.isArray(detail)) {
      const code = (detail as Record<string, unknown>)["code"];
      if (typeof code === "string") {
        const reason = (detail as Record<string, unknown>)["reason_code"];
        return { code, message: typeof reason === "string" ? `${code} (${reason})` : code };
      }
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const first = detail[0] as Record<string, unknown>;
      const location = Array.isArray(first["loc"]) ? (first["loc"] as unknown[]).slice(1).join(".") : "";
      const message = typeof first["msg"] === "string" ? first["msg"] : "Invalid request";
      return { code: "VALIDATION_ERROR", message: location ? `${location}: ${message}` : message };
    }
    const error = record["error"];
    if (error && typeof error === "object") {
      const code = (error as Record<string, unknown>)["code"];
      if (typeof code === "string") return { code, message: code };
    }
  }
  return { code: `HTTP_${status}`, message: `Request failed (${status})` };
}

export function createClient(getToken: TokenProvider) {
  async function request<T>(method: string, path: string, options: RequestOptions = {}): Promise<ApiResult<T>> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${await getToken()}`,
      Accept: "application/json",
    };
    if (options.organizationId) headers["X-Organization-ID"] = options.organizationId;
    if (options.ifMatch !== undefined) headers["If-Match"] = `"${options.ifMatch}"`;
    let body: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    const response = await fetch(path, { method, headers, body, credentials: "omit", cache: "no-store" });
    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }
    if (!response.ok) {
      const { code, message } = describeError(response.status, parsed);
      throw new ApiError(response.status, code, parsed, message);
    }
    const data = (parsed && typeof parsed === "object" && "data" in parsed
      ? (parsed as { data: T }).data
      : parsed) as T;
    return { data, etag: response.headers.get("ETag") };
  }

  async function download(path: string, organizationId: string | null, filename: string): Promise<void> {
    const headers: Record<string, string> = { Authorization: `Bearer ${await getToken()}` };
    if (organizationId) headers["X-Organization-ID"] = organizationId;
    const response = await fetch(path, { headers, credentials: "omit", cache: "no-store" });
    if (!response.ok) {
      let parsed: unknown = null;
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }
      const { code, message } = describeError(response.status, parsed);
      throw new ApiError(response.status, code, parsed, message);
    }
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return { request, download };
}

export type ApiClient = ReturnType<typeof createClient>;
