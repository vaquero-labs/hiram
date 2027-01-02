// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
export const API_VERSION = "0.0.3-beta" as const;
export const OPENAPI_31_SHA256 = "4d3bb43d047b8d85594a026088ecc2bb6851eade46d66f24f6a897a6cd4bfe6c" as const;
export const OPENAPI_32_SHA256 = "bfd9a28e9c22a2f62d7b172c238a487980a78a3ae46a0ec5550950e905a2ad7e" as const;
export const CATALOG_SHA256 = "9173d6b372b5726c742ab9c2364fa9ab3932509141d6df23738571116dd9fe00" as const;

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
  { id: "fdm.verify.v2", method: "POST", path: "/v2/fdm/verify", sseOnly: false },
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
