// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
export const API_VERSION = "0.0.2-beta" as const;
export const OPENAPI_31_SHA256 = "9cdbca0e795430c1bf5a64815c8951cf47c6132da9dd94320637b14184f7dfad" as const;
export const OPENAPI_32_SHA256 = "e9c5dfb82fd8aac9a0e2c436fae263ffbaf565002d4037c751aad3dcf4863969" as const;
export const CATALOG_SHA256 = "26bc97ff984e89de4124184e893fd0ba3d4e00f336c36da01bdf2dadf5b5b506" as const;

export interface CatalogOperation {
  readonly id: string;
  readonly method: string;
  readonly path: string;
  readonly sseOnly: boolean;
}

export const CATALOG_OPERATIONS: readonly CatalogOperation[] = [
  { id: "capabilities.get", method: "GET", path: "/v1/capabilities", sseOnly: false },
  { id: "file.analyze", method: "POST", path: "/v1/file/analyze", sseOnly: false },
  { id: "file.volume", method: "POST", path: "/v1/file/volume", sseOnly: false },
  { id: "file.surface_area", method: "POST", path: "/v1/file/surface-area", sseOnly: false },
  { id: "file.convert", method: "POST", path: "/v1/file/convert", sseOnly: false },
  { id: "cam.verify", method: "POST", path: "/v1/cam/verify", sseOnly: false },
  { id: "fdm.slice", method: "POST", path: "/v1/fdm/slice", sseOnly: false },
  { id: "operations.lookup", method: "GET", path: "/v1/async/operations/{key}", sseOnly: false },
  { id: "operations.cancel", method: "POST", path: "/v1/async/operations/{key}/cancel", sseOnly: false },
  { id: "operations.receipt", method: "GET", path: "/v1/async/operations/{key}/receipt", sseOnly: false },
  { id: "operations.artifact", method: "GET", path: "/v1/async/operations/{key}/artifacts/{role}", sseOnly: false },
  { id: "operations.ack", method: "POST", path: "/v1/async/operations/{key}/ack", sseOnly: false },
  { id: "operations.events", method: "GET", path: "/v1/async/operations/{key}/events", sseOnly: true },
];

export interface SourceDescriptor {
  kind: string;
  sha256: string;
  bytes: number;
}

export interface ArtifactDescriptor {
  role: string;
  sha256: string;
  bytes: number;
}

export interface OperationLinks {
  selfHref: string;
  receiptHref: string;
  cancelHref: string;
  ackHref: string;
  eventsHref: string;
  artifactHrefs: Record<string, string>;
}

export interface AsyncOperationResponse {
  key: string;
  operation: string;
  profile: string;
  authority: string;
  workerKey: string;
  jobId?: string;
  manifestSha256: string;
  status: string;
  workerState?: string;
  revision: number;
  execution: number;
  code?: string;
  availability?: string;
  receiptSha256?: string;
  pins: Record<string, unknown>;
  options: Record<string, unknown>;
  inputs: SourceDescriptor[];
  artifacts?: ArtifactDescriptor[];
  projection?: Record<string, unknown>;
  links: OperationLinks;
}

export interface CapabilitiesResponse {
  apiVersion: string;
  principal: string;
  openApi31Url: string;
  openApi32Url: string;
  profiles: Record<string, unknown>;
  operations: Array<Record<string, unknown>>;
  unavailableOperations: Array<Record<string, unknown>>;
}

export interface OperationEvent {
  id: string;
  event: string;
  data: string;
}
