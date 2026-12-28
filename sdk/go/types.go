// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import "encoding/json"

const (
	APIVersion      = "0.0.3-beta"
	OpenAPI31SHA256 = "884671682d67962d18b99b6e523dd07f0cf21ace935fcc9e16c5fcd14c4308a5"
	OpenAPI32SHA256 = "4ce10bcdce4dea7a980f007b38823aa2f8e48cde52eb8eb8c9725b1f153c3a10"
	CatalogSHA256   = "46f168d7b4400c8ac02831a414820ea11531e5cf11eb97b0f14900b69494e05c"
)

type CatalogOp struct {
	ID      string
	Method  string
	Path    string
	SSEOnly bool
}

var CatalogOperations = []CatalogOp{
	{ID: "capabilities.get", Method: "GET", Path: "/v1/capabilities", SSEOnly: false},
	{ID: "file.analyze", Method: "POST", Path: "/v1/file/analyze", SSEOnly: false},
	{ID: "file.volume", Method: "POST", Path: "/v1/file/volume", SSEOnly: false},
	{ID: "file.surface_area", Method: "POST", Path: "/v1/file/surface-area", SSEOnly: false},
	{ID: "file.mass", Method: "POST", Path: "/v1/file/mass", SSEOnly: false},
	{ID: "file.center_of_mass", Method: "POST", Path: "/v1/file/center-of-mass", SSEOnly: false},
	{ID: "file.convert", Method: "POST", Path: "/v1/file/convert", SSEOnly: false},
	{ID: "cam.verify", Method: "POST", Path: "/v1/cam/verify", SSEOnly: false},
	{ID: "cam.verify.v2", Method: "POST", Path: "/v2/cam/verify", SSEOnly: false},
	{ID: "fdm.slice", Method: "POST", Path: "/v1/fdm/slice", SSEOnly: false},
	{ID: "fdm.verify", Method: "POST", Path: "/v1/fdm/verify", SSEOnly: false},
	{ID: "operations.lookup", Method: "GET", Path: "/v1/async/operations/{key}", SSEOnly: false},
	{ID: "operations.cancel", Method: "POST", Path: "/v1/async/operations/{key}/cancel", SSEOnly: false},
	{ID: "operations.receipt", Method: "GET", Path: "/v1/async/operations/{key}/receipt", SSEOnly: false},
	{ID: "operations.artifact", Method: "GET", Path: "/v1/async/operations/{key}/artifacts/{role}", SSEOnly: false},
	{ID: "operations.ack", Method: "POST", Path: "/v1/async/operations/{key}/ack", SSEOnly: false},
	{ID: "operations.events", Method: "GET", Path: "/v1/async/operations/{key}/events", SSEOnly: true},
}

type SourceDescriptor struct {
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type ArtifactDescriptor struct {
	Role   string `json:"role"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type OperationLinks struct {
	SelfHref      string            `json:"selfHref"`
	ReceiptHref   string            `json:"receiptHref"`
	CancelHref    string            `json:"cancelHref"`
	AckHref       string            `json:"ackHref"`
	EventsHref    string            `json:"eventsHref"`
	ArtifactHrefs map[string]string `json:"artifactHrefs"`
}

type AsyncOperationResponse struct {
	Key            string               `json:"key"`
	Operation      string               `json:"operation"`
	Profile        string               `json:"profile"`
	Authority      string               `json:"authority"`
	WorkerKey      string               `json:"workerKey"`
	JobID          string               `json:"jobId,omitempty"`
	ManifestSHA256 string               `json:"manifestSha256"`
	Status         string               `json:"status"`
	WorkerState    string               `json:"workerState,omitempty"`
	Revision       uint64               `json:"revision"`
	Execution      uint32               `json:"execution"`
	Code           string               `json:"code,omitempty"`
	Availability   string               `json:"availability,omitempty"`
	ReceiptSHA256  string               `json:"receiptSha256,omitempty"`
	Pins           json.RawMessage      `json:"pins"`
	Options        json.RawMessage      `json:"options"`
	Inputs         []SourceDescriptor   `json:"inputs"`
	Artifacts      []ArtifactDescriptor `json:"artifacts,omitempty"`
	Projection     json.RawMessage      `json:"projection,omitempty"`
	Links          OperationLinks       `json:"links"`
}

type CapabilitiesResponse struct {
	APIVersion            string                     `json:"apiVersion"`
	Principal             string                     `json:"principal"`
	OpenAPI31URL          string                     `json:"openApi31Url"`
	OpenAPI32URL          string                     `json:"openApi32Url"`
	Profiles              map[string]json.RawMessage `json:"profiles"`
	Operations            []json.RawMessage          `json:"operations"`
	UnavailableOperations []json.RawMessage          `json:"unavailableOperations"`
}

type OperationEvent struct {
	ID    string `json:"id"`
	Event string `json:"event"`
	Data  string `json:"data"`
}
