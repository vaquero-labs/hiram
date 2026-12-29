// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
export const API_VERSION = "0.0.3-beta" as const;
export const OPENAPI_31_SHA256 = "1ae091df01f6d795f509733713737a571498424702e8b44ba9b1f54bbc7ac50e" as const;
export const OPENAPI_32_SHA256 = "6d563b8394c7f20f3a8461d1daad7f0ba84bb0e9c7ae780e2915b279bccf12ba" as const;
export const CATALOG_SHA256 = "3a7b5fabef43156cac23cb2d3599321be82d8aa63c3d084cda1fa1bd660778b3" as const;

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
  { id: "file.mass", method: "POST", path: "/v1/file/mass", sseOnly: false },
  { id: "file.center_of_mass", method: "POST", path: "/v1/file/center-of-mass", sseOnly: false },
  { id: "file.convert", method: "POST", path: "/v1/file/convert", sseOnly: false },
  { id: "cam.verify", method: "POST", path: "/v1/cam/verify", sseOnly: false },
  { id: "cam.verify.v2", method: "POST", path: "/v2/cam/verify", sseOnly: false },
  { id: "fdm.slice", method: "POST", path: "/v1/fdm/slice", sseOnly: false },
  { id: "fdm.verify", method: "POST", path: "/v1/fdm/verify", sseOnly: false },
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
