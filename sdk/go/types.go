// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import "encoding/json"

const (
	APIVersion      = "0.0.2-beta"
	OpenAPI31SHA256 = "3cc1b14e8cd7bcf3fcfe7d2b8fc20fe8402de5d60546566c9a85a754fe227cf2"
	OpenAPI32SHA256 = "917e9e75b1534c26e8a60c706c02f9288cb4fac35bcf2cccbbec694971aca064"
	CatalogSHA256   = "9995c08b423bbe62b4203bee1e9881eddf17cdbe0335d8c40b76c2bc3479552c"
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
