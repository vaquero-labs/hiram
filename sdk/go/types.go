// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import "encoding/json"

const (
	APIVersion      = "0.0.2-beta"
	OpenAPI31SHA256 = "61f7a54060ae1a89d7222819bfc986793f5c705fe21959271c517d7eaa06a42d"
	OpenAPI32SHA256 = "bb480c0141c1e4b16d765e8fdd584cfc14c8b0b89ae771c2c529025e46a0005d"
	CatalogSHA256   = "bd50ac4806afacd978d6c441c58d87a03c0f241ce152c14f5ef3b895023e08e4"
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
	{ID: "file.convert", Method: "POST", Path: "/v1/file/convert", SSEOnly: false},
	{ID: "cam.verify", Method: "POST", Path: "/v1/cam/verify", SSEOnly: false},
	{ID: "fdm.slice", Method: "POST", Path: "/v1/fdm/slice", SSEOnly: false},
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
