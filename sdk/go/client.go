// SPDX-License-Identifier: AGPL-3.0-only
// Generated deterministically by hiram-gateway::codegen from hiram-wire::CATALOG.
package hiram

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type Client struct {
	tx *transport
}

func NewClient(baseURL, token string) *Client {
	return &Client{tx: newTransport(baseURL, token)}
}

func (c *Client) Capabilities() (*CapabilitiesResponse, error) {
	_, _, raw, err := c.tx.do("GET", "/v1/capabilities", nil, nil)
	if err != nil {
		return nil, err
	}
	var out CapabilitiesResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) postOp(path, key string, payload any) (*AsyncOperationResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	_, _, raw, err := c.tx.do("POST", path, map[string]string{
		"Content-Type":    "application/json",
		"Idempotency-Key": key,
	}, body)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func readStepPath(path string) ([]byte, error) {
	const limit = 64 << 20
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("expected a nonempty STEP file up to 64 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > limit {
		return nil, fmt.Errorf("invalid STEP file length")
	}
	return data, nil
}

func (c *Client) FileAnalyzePath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileAnalyze(key, step)
}

func (c *Client) FileVolumePath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileVolume(key, step)
}

func (c *Client) FileSurfaceAreaPath(key, path string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileSurfaceArea(key, step)
}

func (c *Client) FileMassPath(key, path string, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileMass(key, step, densitySpec)
}

func (c *Client) FileCenterOfMassPath(key, path string, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileCenterOfMass(key, step, densitySpec)
}

func (c *Client) FileConvertPath(key, path string, targetFormat string) (*AsyncOperationResponse, error) {
	step, err := readStepPath(path)
	if err != nil {
		return nil, err
	}
	return c.FileConvert(key, targetFormat, step)
}

func (c *Client) FileAnalyze(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/analyze", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
	})
}

func (c *Client) FileVolume(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/volume", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
		"outputUnit":   "mm3",
	})
}

func (c *Client) FileSurfaceArea(key string, step []byte) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/surface-area", key, map[string]any{
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"sourceFormat": "step",
		"outputUnit":   "mm2",
	})
}

func (c *Client) FileMass(key string, step []byte, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/mass", key, map[string]any{
		"stepBase64":       base64.StdEncoding.EncodeToString(step),
		"sourceFormat":     "step",
		"densitySpec":      densitySpec,
		"coincidentPolicy": "occurrence_sum",
	})
}

func (c *Client) FileCenterOfMass(key string, step []byte, densitySpec map[string]any) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/center-of-mass", key, map[string]any{
		"stepBase64":       base64.StdEncoding.EncodeToString(step),
		"sourceFormat":     "step",
		"densitySpec":      densitySpec,
		"coincidentPolicy": "occurrence_sum",
	})
}

func (c *Client) FileConvert(key, targetFormat string, step []byte) (*AsyncOperationResponse, error) {
	policy := "preview-v1"
	if targetFormat == "stl" {
		policy = "certified-mesh-v1"
	}
	return c.postOp("/v1/file/convert", key, map[string]any{
		"sourceFormat": "step",
		"targetFormat": targetFormat,
		"stepBase64":   base64.StdEncoding.EncodeToString(step),
		"policy":       policy,
	})
}

func (c *Client) FileConvertFromAnalysis(key, sourceAnalysisKey string) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/file/convert", key, map[string]any{
		"sourceFormat":      "step",
		"targetFormat":      "glb",
		"sourceAnalysisKey": sourceAnalysisKey,
		"policy":            "preview-v1",
	})
}

func (c *Client) CamVerify(key string, program, context, reference []byte) (*AsyncOperationResponse, error) {
	payload := map[string]any{
		"programBase64": base64.StdEncoding.EncodeToString(program),
		"contextBase64": base64.StdEncoding.EncodeToString(context),
	}
	if len(reference) > 0 {
		payload["referenceBase64"] = base64.StdEncoding.EncodeToString(reference)
	}
	return c.postOp("/v1/cam/verify", key, payload)
}

func (c *Client) CamVerifyV2(key string, program, context []byte, options map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	for k, v := range options {
		payload[k] = v
	}
	payload["programBase64"] = base64.StdEncoding.EncodeToString(program)
	payload["contextBase64"] = base64.StdEncoding.EncodeToString(context)
	return c.postOp("/v2/cam/verify", key, payload)
}

func (c *Client) FdmSlice(key string, project []byte, plate int, planSHA256 string) (*AsyncOperationResponse, error) {
	return c.postOp("/v1/fdm/slice", key, map[string]any{
		"projectBase64": base64.StdEncoding.EncodeToString(project),
		"plate":         plate,
		"planSha256":    planSHA256,
	})
}

func (c *Client) FdmVerify(key string, gcode, pkg []byte, policy map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	if len(gcode) > 0 {
		payload["gcodeBase64"] = base64.StdEncoding.EncodeToString(gcode)
	}
	if len(pkg) > 0 {
		payload["packageBase64"] = base64.StdEncoding.EncodeToString(pkg)
	}
	if policy != nil {
		payload["policy"] = policy
	}
	return c.postOp("/v1/fdm/verify", key, payload)
}

func (c *Client) FdmVerifyV2(key string, gcode, pkg, bgcode []byte, options map[string]any) (*AsyncOperationResponse, error) {
	payload := map[string]any{}
	for k, v := range options {
		payload[k] = v
	}
	if len(gcode) > 0 {
		payload["gcodeBase64"] = base64.StdEncoding.EncodeToString(gcode)
	}
	if len(pkg) > 0 {
		payload["packageBase64"] = base64.StdEncoding.EncodeToString(pkg)
	}
	if len(bgcode) > 0 {
		payload["bgcodeBase64"] = base64.StdEncoding.EncodeToString(bgcode)
	}
	return c.postOp("/v2/fdm/verify", key, payload)
}

func (c *Client) LookupOperation(key string) (*AsyncOperationResponse, error) {
	_, _, raw, err := c.tx.do("GET", "/v1/async/operations/"+key, nil, nil)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) CancelOperation(key string) (*AsyncOperationResponse, error) {
	_, _, raw, err := c.tx.do("POST", "/v1/async/operations/"+key+"/cancel",
		map[string]string{"Content-Type": "application/json"}, []byte("{}"))
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetReceipt(key, expectedSHA string) ([]byte, error) {
	_, hdrs, raw, err := c.tx.do("GET", "/v1/async/operations/"+key+"/receipt", nil, nil)
	if err != nil {
		return nil, err
	}
	actual, err := VerifyBytes(raw, expectedSHA, 0)
	if err != nil {
		return nil, err
	}
	if hdrs.Get("X-Hiram-Receipt-Sha256") != actual {
		return nil, &APIError{Status: 200, Code: "digest_mismatch", Message: "missing or incorrect receipt digest header"}
	}
	return raw, nil
}

func (c *Client) GetArtifact(key, role string) ([]byte, string, error) {
	receiptBytes, err := c.GetReceipt(key, "")
	if err != nil {
		return nil, "", err
	}
	var receipt struct {
		Artifacts []ArtifactDescriptor `json:"artifacts"`
	}
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		return nil, "", err
	}
	var target *ArtifactDescriptor
	for i := range receipt.Artifacts {
		if receipt.Artifacts[i].Role == role {
			target = &receipt.Artifacts[i]
			break
		}
	}
	if target == nil {
		return nil, "", fmt.Errorf("role %q missing from receipt", role)
	}
	if target.SHA256 == "" || target.Bytes <= 0 {
		return nil, "", &APIError{Status: 200, Code: "bad_receipt", Message: "incomplete artifact descriptor"}
	}
	_, _, raw, err := c.tx.do("GET", "/v1/async/operations/"+key+"/artifacts/"+role, nil, nil)
	if err != nil {
		return nil, "", err
	}
	digest, err := VerifyBytes(raw, target.SHA256, target.Bytes)
	if err != nil {
		return nil, "", err
	}
	return raw, digest, nil
}

func (c *Client) AckOperation(key, receiptSHA string) (*AsyncOperationResponse, error) {
	body, err := json.Marshal(map[string]string{"receiptSha256": receiptSHA})
	if err != nil {
		return nil, err
	}
	_, _, raw, err := c.tx.do("POST", "/v1/async/operations/"+key+"/ack",
		map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return nil, err
	}
	var out AsyncOperationResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// OpenEventStream opens a live incremental pre-EOF SSE stream for `key`.
// Cancel `ctx` or call `stream.Close()` to stop early without waiting for EOF.
func (c *Client) OpenEventStream(ctx context.Context, key, lastEventID string) (*EventStream, error) {
	hdrs := map[string]string{}
	if lastEventID != "" {
		hdrs["Last-Event-ID"] = lastEventID
	}
	return c.tx.openSSEStream(ctx, "/v1/async/operations/"+key+"/events", hdrs)
}

func (c *Client) StreamEvents(key, lastEventID string) ([]OperationEvent, error) {
	stream, err := c.OpenEventStream(context.Background(), key, lastEventID)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	var events []OperationEvent
	for {
		ev, ok, err := stream.Next()
		if err != nil {
			return nil, err
		}
		if !ok {
			return events, nil
		}
		events = append(events, ev)
	}
}
