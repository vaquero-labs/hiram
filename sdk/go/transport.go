// SPDX-License-Identifier: AGPL-3.0-only
// Hand-checked stdlib HTTP, SHA-256 verification, and incremental SSE transport for hiram-go.
package hiram

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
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

// SSEDecoder incrementally decodes Server-Sent Events across arbitrary byte chunks,
// preserving split multi-byte UTF-8 sequences, multiline data fields, and comments.
type SSEDecoder struct {
	buf         []byte
	started     bool
	lastEventID string
	eventType   string
	dataLines   []string
	hasData     bool
}

func NewSSEDecoder() *SSEDecoder {
	return &SSEDecoder{}
}

func (d *SSEDecoder) Push(chunk []byte) ([]OperationEvent, error) {
	d.buf = append(d.buf, chunk...)
	var out []OperationEvent
	for {
		idx := bytes.IndexByte(d.buf, '\n')
		if idx < 0 {
			break
		}
		line := d.buf[:idx]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		ev, err := d.processLine(line)
		d.buf = d.buf[idx+1:]
		if err != nil {
			return nil, err
		}
		if ev != nil {
			out = append(out, *ev)
		}
	}
	return out, nil
}

func (d *SSEDecoder) Finish() (*OperationEvent, error) {
	if len(d.buf) > 0 {
		line := d.buf
		d.buf = nil
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		ev, err := d.processLine(line)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			return ev, nil
		}
	}
	return d.flushEvent(), nil
}

func (d *SSEDecoder) processLine(rawLine []byte) (*OperationEvent, error) {
	if !d.started {
		d.started = true
		rawLine = bytes.TrimPrefix(rawLine, []byte{0xef, 0xbb, 0xbf})
	}
	if !utf8.Valid(rawLine) {
		return nil, &APIError{Status: 200, Code: "bad_utf8", Message: "invalid UTF-8 in SSE stream"}
	}
	line := string(rawLine)
	if line == "" {
		return d.flushEvent(), nil
	}
	if strings.HasPrefix(line, ":") {
		return nil, nil
	}
	field, val := line, ""
	if idx := strings.IndexByte(line, ':'); idx >= 0 {
		field = line[:idx]
		val = strings.TrimPrefix(line[idx+1:], " ")
	}
	switch field {
	case "id":
		if !strings.ContainsRune(val, '\x00') {
			d.lastEventID = val
		}
	case "event":
		d.eventType = val
	case "data":
		d.dataLines = append(d.dataLines, val)
		d.hasData = true
	}
	return nil, nil
}

func (d *SSEDecoder) flushEvent() *OperationEvent {
	evName := d.eventType
	d.eventType = ""
	if !d.hasData {
		return nil
	}
	d.hasData = false
	if evName == "" {
		evName = "message"
	}
	data := strings.Join(d.dataLines, "\n")
	d.dataLines = nil
	return &OperationEvent{ID: d.lastEventID, Event: evName, Data: data}
}

func ParseSSEEvents(raw string) []OperationEvent {
	dec := NewSSEDecoder()
	events, _ := dec.Push([]byte(raw))
	if last, err := dec.Finish(); err == nil && last != nil {
		events = append(events, *last)
	}
	return events
}

// EventStream yields SSE events incrementally before the HTTP connection reaches EOF.
// Calling Close() cancels the request context and closes the connection immediately.
type EventStream struct {
	resp    *http.Response
	cancel  context.CancelFunc
	dec     *SSEDecoder
	pending []OperationEvent
	eof     bool
	closed  bool
	buf     []byte
}

func (s *EventStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	if s.resp != nil && s.resp.Body != nil {
		return s.resp.Body.Close()
	}
	return nil
}

func (s *EventStream) Next() (OperationEvent, bool, error) {
	if len(s.pending) > 0 {
		ev := s.pending[0]
		s.pending = s.pending[1:]
		return ev, true, nil
	}
	if s.eof || s.closed {
		return OperationEvent{}, false, nil
	}
	for {
		n, readErr := s.resp.Body.Read(s.buf)
		if n > 0 {
			events, decErr := s.dec.Push(s.buf[:n])
			if decErr != nil {
				_ = s.Close()
				return OperationEvent{}, false, decErr
			}
			if len(events) > 0 {
				if errors.Is(readErr, io.EOF) {
					s.eof = true
				}
				s.pending = append(s.pending, events[1:]...)
				return events[0], true, nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				s.eof = true
				_ = s.Close()
				last, decErr := s.dec.Finish()
				if decErr != nil {
					return OperationEvent{}, false, decErr
				}
				if last != nil {
					return *last, true, nil
				}
				return OperationEvent{}, false, nil
			}
			_ = s.Close()
			return OperationEvent{}, false, readErr
		}
	}
}

type transport struct {
	baseURL    string
	token      string
	http       *http.Client
	streamHTTP *http.Client
}

func newTransport(baseURL, token string) *transport {
	return &transport{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http:    &http.Client{Timeout: 60 * time.Second},
		streamHTTP: &http.Client{
			Timeout: 0,
			Transport: &http.Transport{
				DisableCompression:    true,
				ResponseHeaderTimeout: 30 * time.Second,
			},
		},
	}
}

func decodeHTTPError(status int, raw []byte) error {
	var envelope struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Error.Code != "" {
		return &APIError{
			Status:    status,
			Code:      envelope.Error.Code,
			Message:   envelope.Error.Message,
			Retryable: envelope.Error.Retryable,
		}
	}
	return &APIError{
		Status:  status,
		Code:    "http_error",
		Message: string(raw),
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
		return resp.StatusCode, resp.Header, raw, decodeHTTPError(resp.StatusCode, raw)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func (t *transport) openSSEStream(ctx context.Context, path string, headers map[string]string) (*EventStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	streamCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(streamCtx, "GET", t.baseURL+path, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := t.streamHTTP.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 262144))
		_ = resp.Body.Close()
		cancel()
		return nil, decodeHTTPError(resp.StatusCode, raw)
	}
	return &EventStream{
		resp:   resp,
		cancel: cancel,
		dec:    NewSSEDecoder(),
		buf:    make([]byte, 4096),
	}, nil
}
