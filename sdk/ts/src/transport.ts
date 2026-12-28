// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked zero-dependency fetch, SHA-256 verification, and incremental SSE transport for @hiram/sdk.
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

/**
 * Incremental UTF-8-safe Server-Sent Events parser for arbitrary byte chunks,
 * preserving split multi-byte UTF-8 sequences, multiline `data:` fields, and comments.
 */
export class SseDecoder {
  private buf: Uint8Array = new Uint8Array(0);
  private started = false;
  private lastEventId = "";
  private eventType = "";
  private dataLines: string[] = [];
  private hasData = false;
  private readonly utf8 = new TextDecoder("utf-8", { fatal: true });

  push(chunk: Uint8Array): OperationEvent[] {
    if (chunk.byteLength === 0) return [];
    const merged = new Uint8Array(this.buf.byteLength + chunk.byteLength);
    merged.set(this.buf, 0);
    merged.set(chunk, this.buf.byteLength);
    this.buf = merged;

    const events: OperationEvent[] = [];
    let start = 0;
    for (let i = 0; i < this.buf.byteLength; i++) {
      if (this.buf[i] === 0x0a) {
        let end = i;
        if (end > start && this.buf[end - 1] === 0x0d) end--;
        const ev = this.processLine(this.buf.subarray(start, end));
        if (ev) events.push(ev);
        start = i + 1;
      }
    }
    this.buf = start > 0 ? this.buf.slice(start) : this.buf;
    return events;
  }

  finish(): OperationEvent | null {
    if (this.buf.byteLength > 0) {
      let end = this.buf.byteLength;
      if (this.buf[end - 1] === 0x0d) end--;
      const tail = this.buf.subarray(0, end);
      this.buf = new Uint8Array(0);
      const ev = this.processLine(tail);
      if (ev) return ev;
    }
    return this.flushEvent();
  }

  private processLine(rawLine: Uint8Array): OperationEvent | null {
    let slice = rawLine;
    if (!this.started) {
      this.started = true;
      if (
        slice.byteLength >= 3 &&
        slice[0] === 0xef &&
        slice[1] === 0xbb &&
        slice[2] === 0xbf
      ) {
        slice = slice.subarray(3);
      }
    }
    let line: string;
    try {
      line = this.utf8.decode(slice);
    } catch (err) {
      throw new HiramApiError(200, "bad_utf8", String(err));
    }
    if (line === "") return this.flushEvent();
    if (line.startsWith(":")) return null;
    const colon = line.indexOf(":");
    const field = colon >= 0 ? line.slice(0, colon) : line;
    const rawVal = colon >= 0 ? line.slice(colon + 1) : "";
    const val = rawVal.startsWith(" ") ? rawVal.slice(1) : rawVal;
    if (field === "id") {
      if (!val.includes("\0")) this.lastEventId = val;
    } else if (field === "event") {
      this.eventType = val;
    } else if (field === "data") {
      this.dataLines.push(val);
      this.hasData = true;
    }
    return null;
  }

  private flushEvent(): OperationEvent | null {
    const evName = this.eventType || "message";
    this.eventType = "";
    if (!this.hasData) return null;
    this.hasData = false;
    const data = this.dataLines.join("\n");
    this.dataLines = [];
    return { id: this.lastEventId, event: evName, data };
  }
}

export function parseSseEvents(raw: string): OperationEvent[] {
  const dec = new SseDecoder();
  const events = dec.push(new TextEncoder().encode(raw));
  const tail = dec.finish();
  if (tail) events.push(tail);
  return events;
}

function decodeApiError(status: number, bytes: Uint8Array): HiramApiError {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as {
      error?: { code?: string; message?: string; retryable?: boolean };
    };
    if (parsed.error?.code) {
      return new HiramApiError(
        status,
        parsed.error.code,
        parsed.error.message ?? "",
        Boolean(parsed.error.retryable),
      );
    }
  } catch {
    // Fall through to generic http_error.
  }
  return new HiramApiError(status, "http_error", new TextDecoder().decode(bytes));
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
      throw decodeApiError(res.status, bytes);
    }
    return { status: res.status, headers: res.headers, bytes };
  }

  async *openSseStream(
    path: string,
    headers: Record<string, string> = {},
    signal?: AbortSignal,
  ): AsyncGenerator<OperationEvent, void, void> {
    const controller = new AbortController();
    const onAbort = (): void => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) {
        controller.abort(signal.reason);
      } else {
        signal.addEventListener("abort", onAbort, { once: true });
      }
    }
    const reqHeaders: Record<string, string> = {
      Accept: "text/event-stream",
      ...headers,
    };
    if (this.token) reqHeaders["Authorization"] = `Bearer ${this.token}`;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let finished = false;
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method: "GET",
        headers: reqHeaders,
        signal: controller.signal,
      });
      if (!res.ok) {
        const bytes = new Uint8Array(await res.arrayBuffer());
        throw decodeApiError(res.status, bytes);
      }
      if (!res.body) {
        finished = true;
        return;
      }
      reader = res.body.getReader();
      const decoder = new SseDecoder();
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          finished = true;
          const tail = decoder.finish();
          if (tail) yield tail;
          return;
        }
        if (value && value.byteLength > 0) {
          for (const ev of decoder.push(value)) {
            yield ev;
          }
        }
      }
    } finally {
      if (signal) signal.removeEventListener("abort", onAbort);
      if (!finished) {
        controller.abort();
      }
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancellation errors during teardown.
        }
        reader.releaseLock();
      }
    }
  }
}
