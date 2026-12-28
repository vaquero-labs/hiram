// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked stdlib HTTP, SHA-256 verification, and SSE transport for hiram-go.
package hiram

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type APIError struct {
	Status    int
	Code      string
	Message   string
	Retryable bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("HTTP %d (%s): %s", e.Status, e.Code, e.Message)
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func VerifyBytes(data []byte, expectedSHA string, expectedLen int) (string, error) {
	if expectedLen > 0 && len(data) != expectedLen {
		return "", &APIError{
			Status:  200,
			Code:    "digest_mismatch",
			Message: fmt.Sprintf("byte length mismatch: expected %d, got %d", expectedLen, len(data)),
		}
	}
	actual := SHA256Hex(data)
	if expectedSHA != "" && actual != expectedSHA {
		return "", &APIError{
			Status:  200,
			Code:    "digest_mismatch",
			Message: fmt.Sprintf("sha256 mismatch: expected %s, got %s", expectedSHA, actual),
		}
	}
	return actual, nil
}

func ParseSSEEvents(raw string) []OperationEvent {
	var events []OperationEvent
	var id, event string
	var data []string
	flush := func() {
		if len(data) == 0 {
			return
		}
		ev := event
		if ev == "" {
			ev = "message"
		}
		events = append(events, OperationEvent{ID: id, Event: ev, Data: strings.Join(data, "\n")})
		id, event, data = "", "", nil
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "id:"); ok {
			id = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(line, "event:"); ok {
			event = strings.TrimSpace(rest)
		} else if rest, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(rest, " "))
		}
	}
	flush()
	return events
}

type transport struct {
	baseURL string
	token   string
	http    *http.Client
}

func newTransport(baseURL, token string) *transport {
	return &transport{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 60 * time.Second},
	}
}

func (t *transport) do(method, path string, headers map[string]string, body []byte) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, t.baseURL+path, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error struct {
				Code      string `json:"code"`
				Message   string `json:"message"`
				Retryable bool   `json:"retryable"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &envelope) == nil && envelope.Error.Code != "" {
			return resp.StatusCode, resp.Header, raw, &APIError{
				Status:    resp.StatusCode,
				Code:      envelope.Error.Code,
				Message:   envelope.Error.Message,
				Retryable: envelope.Error.Retryable,
			}
		}
		return resp.StatusCode, resp.Header, raw, &APIError{
			Status:  resp.StatusCode,
			Code:    "http_error",
			Message: string(raw),
		}
	}
	return resp.StatusCode, resp.Header, raw, nil
}
