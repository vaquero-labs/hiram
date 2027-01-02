// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
import { HiramApiError, HttpTransport, verifyBytes } from "./transport.ts";
import type {
  ArtifactDescriptor,
  AsyncOperationResponse,
  CapabilitiesResponse,
  OperationEvent,
} from "./types.ts";

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function decodeJson<T>(bytes: Uint8Array): T {
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

export class HiramClient {
  private readonly tx: HttpTransport;

  constructor(baseUrl: string, token: string) {
    this.tx = new HttpTransport(baseUrl, token);
  }

  async capabilities(): Promise<CapabilitiesResponse> {
    const res = await this.tx.request("GET", "/v1/capabilities");
    return decodeJson<CapabilitiesResponse>(res.bytes);
  }

  private async postOp(
    path: string,
    key: string,
    payload: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      path,
      { "Content-Type": "application/json", "Idempotency-Key": key },
      JSON.stringify(payload),
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  private async readStepPath(path: string): Promise<Uint8Array> {
    const { open, stat } = await import("node:fs/promises");
    const meta = await stat(path);
    const limit = 64 << 20;
    if (!meta.isFile() || meta.size <= 0 || meta.size > limit) {
      throw new RangeError("expected a nonempty STEP file up to 64 MiB");
    }
    const handle = await open(path, "r");
    try {
      const bytes = new Uint8Array(meta.size);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, null);
        if (bytesRead === 0) throw new Error("STEP file changed during read");
        offset += bytesRead;
      }
      if ((await handle.stat()).size !== bytes.length) throw new Error("STEP file changed during read");
      return bytes;
    } finally {
      await handle.close();
    }
  }

  async fileAnalyzePath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileAnalyze(key, await this.readStepPath(path));
  }

  async fileVolumePath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileVolume(key, await this.readStepPath(path));
  }

  async fileSurfaceAreaPath(key: string, path: string): Promise<AsyncOperationResponse> {
    return this.fileSurfaceArea(key, await this.readStepPath(path));
  }

  async fileMassPath(key: string, path: string, densitySpec: Record<string, unknown>): Promise<AsyncOperationResponse> {
    return this.fileMass(key, await this.readStepPath(path), densitySpec);
  }

  async fileCenterOfMassPath(key: string, path: string, densitySpec: Record<string, unknown>): Promise<AsyncOperationResponse> {
    return this.fileCenterOfMass(key, await this.readStepPath(path), densitySpec);
  }

  async fileConvertPath(key: string, path: string, targetFormat: string): Promise<AsyncOperationResponse> {
    return this.fileConvert(key, targetFormat, { stepBytes: await this.readStepPath(path) });
  }

  fileAnalyze(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/analyze", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
    });
  }

  fileVolume(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/volume", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      outputUnit: "mm3",
    });
  }

  fileSurfaceArea(key: string, stepBytes: Uint8Array): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/surface-area", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      outputUnit: "mm2",
    });
  }

  fileMass(
    key: string,
    stepBytes: Uint8Array,
    densitySpec: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/mass", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      densitySpec,
      coincidentPolicy: "occurrence_sum",
    });
  }

  fileCenterOfMass(
    key: string,
    stepBytes: Uint8Array,
    densitySpec: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/file/center-of-mass", key, {
      stepBase64: toBase64(stepBytes),
      sourceFormat: "step",
      densitySpec,
      coincidentPolicy: "occurrence_sum",
    });
  }

  fileConvert(
    key: string,
    targetFormat: string,
    options: { stepBytes?: Uint8Array; sourceAnalysisKey?: string; policy?: string },
  ): Promise<AsyncOperationResponse> {
    const policy =
      options.policy ?? (targetFormat === "stl" ? "certified-mesh-v1" : "preview-v1");
    const payload: Record<string, unknown> = {
      sourceFormat: "step",
      targetFormat,
      policy,
    };
    if (options.stepBytes) payload["stepBase64"] = toBase64(options.stepBytes);
    if (options.sourceAnalysisKey) payload["sourceAnalysisKey"] = options.sourceAnalysisKey;
    return this.postOp("/v1/file/convert", key, payload);
  }

  camVerify(
    key: string,
    programBytes: Uint8Array,
    contextBytes: Uint8Array,
    referenceBytes?: Uint8Array,
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {
      programBase64: toBase64(programBytes),
      contextBase64: toBase64(contextBytes),
    };
    if (referenceBytes) payload["referenceBase64"] = toBase64(referenceBytes);
    return this.postOp("/v1/cam/verify", key, payload);
  }

  camVerifyV2(
    key: string,
    programBytes: Uint8Array,
    contextBytes: Uint8Array,
    options?: Record<string, unknown>,
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {
      ...(options ?? {}),
      programBase64: toBase64(programBytes),
      contextBase64: toBase64(contextBytes),
    };
    return this.postOp("/v2/cam/verify", key, payload);
  }

  fdmSlice(
    key: string,
    projectBytes: Uint8Array,
    planSha256: string,
    plate = 1,
  ): Promise<AsyncOperationResponse> {
    return this.postOp("/v1/fdm/slice", key, {
      projectBase64: toBase64(projectBytes),
      plate,
      planSha256,
    });
  }

  fdmVerify(
    key: string,
    options: {
      gcodeBytes?: Uint8Array;
      packageBytes?: Uint8Array;
      policy?: Record<string, unknown>;
      dialect?: string;
    },
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {};
    if (options.gcodeBytes) payload["gcodeBase64"] = toBase64(options.gcodeBytes);
    if (options.packageBytes) payload["packageBase64"] = toBase64(options.packageBytes);
    if (options.policy) payload["policy"] = options.policy;
    if (options.dialect) payload["dialect"] = options.dialect;
    return this.postOp("/v1/fdm/verify", key, payload);
  }

  fdmVerifyV2(
    key: string,
    options: {
      gcodeBytes?: Uint8Array;
      packageBytes?: Uint8Array;
      bgcodeBytes?: Uint8Array;
      cadSpec?: Record<string, unknown>;
      policy?: Record<string, unknown>;
      dialect?: string;
      machineProfile?: string;
      strictFlow?: boolean;
      treatThermalWarningsAsFail?: boolean;
    },
  ): Promise<AsyncOperationResponse> {
    const payload: Record<string, unknown> = {};
    if (options.gcodeBytes) payload["gcodeBase64"] = toBase64(options.gcodeBytes);
    if (options.packageBytes) payload["packageBase64"] = toBase64(options.packageBytes);
    if (options.bgcodeBytes) payload["bgcodeBase64"] = toBase64(options.bgcodeBytes);
    if (options.cadSpec) payload["cadSpec"] = options.cadSpec;
    if (options.policy) payload["policy"] = options.policy;
    if (options.dialect) payload["dialect"] = options.dialect;
    if (options.machineProfile) payload["machineProfile"] = options.machineProfile;
    if (options.strictFlow !== undefined) payload["strictFlow"] = options.strictFlow;
    if (options.treatThermalWarningsAsFail !== undefined) {
      payload["treatThermalWarningsAsFail"] = options.treatThermalWarningsAsFail;
    }
    return this.postOp("/v2/fdm/verify", key, payload);
  }

  async lookupOperation(key: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request("GET", `/v1/async/operations/${key}`);
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  async cancelOperation(key: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      `/v1/async/operations/${key}/cancel`,
      { "Content-Type": "application/json" },
      "{}",
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  async getReceipt(key: string, expectedSha256?: string): Promise<Uint8Array> {
    const res = await this.tx.request("GET", `/v1/async/operations/${key}/receipt`);
    const actual = verifyBytes(res.bytes, expectedSha256);
    if (res.headers.get("x-hiram-receipt-sha256") !== actual) {
      throw new HiramApiError(200, "digest_mismatch", "missing or incorrect receipt digest header");
    }
    return res.bytes;
  }

  async getArtifact(key: string, role: string): Promise<{ bytes: Uint8Array; sha256: string }> {
    const receiptBytes = await this.getReceipt(key);
    const receipt = decodeJson<{ artifacts: ArtifactDescriptor[] }>(receiptBytes);
    const desc = receipt.artifacts.find((a) => a.role === role);
    if (!desc) throw new Error(`role ${role} missing from verified receipt`);
    if (!desc.sha256 || !Number.isSafeInteger(desc.bytes) || desc.bytes <= 0) {
      throw new HiramApiError(200, "bad_receipt", "incomplete artifact descriptor");
    }
    const res = await this.tx.request("GET", `/v1/async/operations/${key}/artifacts/${role}`);
    const sha256 = verifyBytes(res.bytes, desc.sha256, desc.bytes);
    return { bytes: res.bytes, sha256 };
  }

  async ackOperation(key: string, receiptSha256: string): Promise<AsyncOperationResponse> {
    const res = await this.tx.request(
      "POST",
      `/v1/async/operations/${key}/ack`,
      { "Content-Type": "application/json" },
      JSON.stringify({ receiptSha256 }),
    );
    return decodeJson<AsyncOperationResponse>(res.bytes);
  }

  /**
   * Open a live incremental pre-EOF SSE stream for `key`.
   * Breaking out of `for await` or aborting `options.signal` closes the stream immediately.
   */
  iterEvents(
    key: string,
    options?: { lastEventId?: string; signal?: AbortSignal },
  ): AsyncGenerator<OperationEvent, void, void> {
    const hdrs: Record<string, string> = {};
    if (options?.lastEventId) hdrs["Last-Event-ID"] = options.lastEventId;
    return this.tx.openSseStream(`/v1/async/operations/${key}/events`, hdrs, options?.signal);
  }

  async streamEvents(key: string, lastEventId?: string): Promise<OperationEvent[]> {
    const events: OperationEvent[] = [];
    for await (const ev of this.iterEvents(key, { lastEventId })) {
      events.push(ev);
    }
    return events;
  }
}
