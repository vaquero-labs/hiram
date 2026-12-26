package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"testing"
)

func TestHTTP(t *testing.T) {
	header := []byte(`{"v":1,"id":"id","op":"capabilities","authority":null,"body":{}}`)
	for _, tc := range []struct {
		auth, media string
		want        int
		binary      bool
	}{
		{"", "application/json", 401, false},
		{"Bearer test", "text/plain", 415, false},
		{"Bearer test", "application/json", 200, false},
		{"Bearer test", "application/octet-stream", 200, true},
	} {
		data := []byte{0, 255, 10}
		body := header
		if tc.binary {
			body = data
		}
		called := false
		serve := handler("test", func(h, b []byte) ([]byte, []byte, error) {
			called = true
			if !bytes.Equal(h, header) || tc.binary != bytes.Equal(b, data) {
				t.Fatal("control or bytes changed")
			}
			return h, b, nil
		})
		req := httptest.NewRequest("POST", "/v1", bytes.NewReader(body))
		req.Header.Set("Authorization", tc.auth)
		req.Header.Set("Content-Type", tc.media)
		if tc.binary {
			req.Header.Set("Orca-Control", string(header))
		}
		w := httptest.NewRecorder()
		serve.ServeHTTP(w, req)
		if w.Code != tc.want || called != (tc.want == 200) {
			t.Fatal(w.Code)
		}
		if called && (!bytes.Equal(body, w.Body.Bytes()) || tc.binary && w.Header().Get("Orca-Control") != string(header)) {
			t.Fatal("bad HTTP response")
		}
	}
}

func TestSocketPath(t *testing.T) {
	t.Setenv("HIRAM_ORCA_SOCKET", "")
	os.Unsetenv("HIRAM_ORCA_SOCKET")
	t.Setenv("HIRAM_HOME", "/opt/.hiram")
	if path, err := socketPath(); err != nil || path != "/opt/.hiram/orca/run/worker.sock" {
		t.Fatal(path, err)
	}
	t.Setenv("HIRAM_HOME", "relative")
	if _, err := socketPath(); err == nil {
		t.Fatal("relative home accepted")
	}
	t.Setenv("HIRAM_ORCA_SOCKET", "/run/hiram/custom.sock")
	if path, err := socketPath(); err != nil || path != "/run/hiram/custom.sock" {
		t.Fatal(path, err)
	}
}
