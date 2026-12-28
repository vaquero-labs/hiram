// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked zero-dependency fetch, SHA-256 verification, and SSE transport for @hiram/sdk.
import { createHash } from "node:crypto";
import type { OperationEvent } from "./types.ts";

export class HiramApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;

  constructor(status: number, code: string, message: string, retryable = false) {
    super(`HTTP ${status} (${code}): ${message}`);
    this.name = "HiramApiError";
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function verifyBytes(
  bytes: Uint8Array,
  expectedSha256?: string | null,
  expectedLength?: number | null,
): string {
  if (expectedLength != null && bytes.byteLength !== expectedLength) {
    throw new HiramApiError(
      200,
      "digest_mismatch",
      `byte length mismatch: expected ${expectedLength}, got ${bytes.byteLength}`,
    );
  }
  const actual = sha256Hex(bytes);
  if (expectedSha256 != null && actual !== expectedSha256) {
    throw new HiramApiError(
      200,
      "digest_mismatch",
      `sha256 mismatch: expected ${expectedSha256}, got ${actual}`,
    );
  }
  return actual;
}

export function parseSseEvents(raw: string): OperationEvent[] {
  const events: OperationEvent[] = [];
  let id = "";
  let event = "";
  let data: string[] = [];
  const flush = (): void => {
    if (data.length === 0) return;
    events.push({ id, event: event || "message", data: data.join("\n") });
    id = "";
    event = "";
    data = [];
  };
  for (const rawLine of raw.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line === "") {
      flush();
      continue;
    }
    if (line.startsWith(":")) continue;
    if (line.startsWith("id:")) id = line.slice(3).trim();
    else if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) {
      const rest = line.slice(5);
      data.push(rest.startsWith(" ") ? rest.slice(1) : rest);
    }
  }
  flush();
  return events;
}

export interface RawResponse {
  status: number;
  headers: Headers;
  bytes: Uint8Array;
}

export class HttpTransport {
  readonly baseUrl: string;
  readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
  }

  async request(
    method: string,
    path: string,
    headers: Record<string, string> = {},
    body?: Uint8Array | string,
  ): Promise<RawResponse> {
    const reqHeaders: Record<string, string> = { ...headers };
    if (this.token) reqHeaders["Authorization"] = `Bearer ${this.token}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: reqHeaders,
      body: body as BodyInit | undefined,
    });
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (!res.ok) {
      try {
        const parsed = JSON.parse(new TextDecoder().decode(bytes)) as {
          error?: { code?: string; message?: string; retryable?: boolean };
        };
        if (parsed.error?.code) {
          throw new HiramApiError(
            res.status,
            parsed.error.code,
            parsed.error.message ?? "",
            Boolean(parsed.error.retryable),
          );
        }
      } catch (err) {
        if (err instanceof HiramApiError) throw err;
      }
      throw new HiramApiError(res.status, "http_error", new TextDecoder().decode(bytes));
    }
    return { status: res.status, headers: res.headers, bytes };
  }
}
