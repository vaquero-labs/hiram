// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
export const API_VERSION = "0.0.2-beta" as const;
export const OPENAPI_31_SHA256 = "61f7a54060ae1a89d7222819bfc986793f5c705fe21959271c517d7eaa06a42d" as const;
export const OPENAPI_32_SHA256 = "bb480c0141c1e4b16d765e8fdd584cfc14c8b0b89ae771c2c529025e46a0005d" as const;
export const CATALOG_SHA256 = "bd50ac4806afacd978d6c441c58d87a03c0f241ce152c14f5ef3b895023e08e4" as const;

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
