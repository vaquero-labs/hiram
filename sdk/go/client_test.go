// SPDX-License-Identifier: AGPL-3.0-only
package hiram

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCatalogAndByteVerification(t *testing.T) {
	found := map[string]bool{}
	for _, op := range CatalogOperations {
		found[op.ID] = true
		if op.ID == "operations.events" && !op.SSEOnly {
			t.Fatal("operations.events must be SSEOnly")
		}
	}
	for _, req := range []string{"file.volume", "file.mass", "file.center_of_mass", "file.convert", "cam.verify", "cam.verify.v2", "fdm.slice", "fdm.verify", "operations.events"} {
		if !found[req] {
			t.Fatalf("missing expected catalog operation %s", req)
		}
	}

	raw := []byte(`{"volumeMm3":136445.10482466174}`)
	digest := SHA256Hex(raw)
	if got, err := VerifyBytes(raw, digest, len(raw)); err != nil || got != digest {
		t.Fatalf("VerifyBytes failed: %v %s", err, got)
	}
	tampered := append([]byte(nil), raw...)
	tampered[0] ^= 0xff
	if _, err := VerifyBytes(tampered, digest, len(raw)); err == nil {
		t.Fatal("expected tampered bytes to be rejected")
	}

	events := ParseSSEEvents(":keepalive\nid: 3\nevent: snapshot\ndata: {\"status\":\"succeeded\"}\n\n")
	if len(events) != 1 || events[0].ID != "3" || events[0].Event != "snapshot" {
		t.Fatalf("unexpected SSE events: %+v", events)
	}
}

func TestNegativeAndWave2VectorsOffline(t *testing.T) {
	artifact := []byte(`{"totalMassG":27.0}`)
	goodReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": SHA256Hex(artifact), "bytes": len(artifact)}},
	})
	goodSHA := SHA256Hex(goodReceipt)
	badDescReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": SHA256Hex(artifact), "bytes": 0}},
	})
	alteredDescReceipt, _ := json.Marshal(map[string]any{
		"artifacts": []map[string]any{{"role": "report", "sha256": strings.Repeat("f", 64), "bytes": len(artifact)}},
	})

	type step struct {
		status int
		hdr    string
		body   []byte
	}
	steps := []step{
		{200, "", goodReceipt},
		{200, goodSHA, goodReceipt},
		{200, SHA256Hex(badDescReceipt), badDescReceipt},
		{200, SHA256Hex(alteredDescReceipt), alteredDescReceipt},
		{200, "", artifact},
		{400, "", []byte(`{"error":{"code":"bad_density","message":"nonpositive","retryable":false,"status":400}}`)},
		{503, "", []byte(`{"error":{"code":"profile_unavailable","message":"offline","retryable":true,"status":503}}`)},
		{200, "", []byte(`{"key":"m1","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"c1","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"v2","status":"succeeded"}`)},
		{200, "", []byte(`{"key":"stl1","status":"succeeded"}`)},
	}
	idx := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := steps[idx]
		idx++
		w.Header().Set("Content-Type", "application/json")
		if st.hdr != "" {
			w.Header().Set("X-Hiram-Receipt-Sha256", st.hdr)
		}
		w.WriteHeader(st.status)
		_, _ = w.Write(st.body)
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "tok")
	if _, err := client.GetReceipt("k1", ""); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("missing header must fail digest_mismatch, got %v", err)
	}
	if _, err := client.GetReceipt("k1", strings.Repeat("0", 64)); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("wrong expected receipt must fail digest_mismatch, got %v", err)
	}
	if _, _, err := client.GetArtifact("k1", "report"); err == nil || err.(*APIError).Code != "bad_receipt" {
		t.Fatalf("incomplete descriptor must fail bad_receipt, got %v", err)
	}
	if _, _, err := client.GetArtifact("k1", "report"); err == nil || err.(*APIError).Code != "digest_mismatch" {
		t.Fatalf("altered descriptor must fail digest_mismatch, got %v", err)
	}
	if _, err := client.FileMass("m-bad", []byte("STEP"), map[string]any{"mode": "uniform", "densityGPerMm3": -1.0, "source": "al"}); err == nil || err.(*APIError).Status != 400 || err.(*APIError).Code != "bad_density" {
		t.Fatalf("expected 400 bad_density, got %v", err)
	}
	if _, err := client.FdmVerify("f-unavail", []byte("G1 X1"), nil, nil); err == nil || err.(*APIError).Status != 503 || err.(*APIError).Code != "profile_unavailable" || !err.(*APIError).Retryable {
		t.Fatalf("expected retryable 503 profile_unavailable, got %v", err)
	}
	goodRho := map[string]any{"mode": "uniform", "densityGPerMm3": 0.0027, "source": "al6061"}
	if op, err := client.FileMass("m1", []byte("STEP"), goodRho); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileMass failed: %v %+v", err, op)
	}
	if op, err := client.FileCenterOfMass("c1", []byte("STEP"), goodRho); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileCenterOfMass failed: %v %+v", err, op)
	}
	if op, err := client.CamVerifyV2("v2", []byte("G1 X1"), []byte("{}"), nil); err != nil || op.Status != "succeeded" {
		t.Fatalf("CamVerifyV2 failed: %v %+v", err, op)
	}
	if op, err := client.FileConvert("stl1", "stl", []byte("STEP")); err != nil || op.Status != "succeeded" {
		t.Fatalf("FileConvert stl failed: %v %+v", err, op)
	}
}

func TestLiveReplayIfConfigured(t *testing.T) {
	url := os.Getenv("HIRAM_TEST_API_URL")
	if url == "" {
		t.Skip("HIRAM_TEST_API_URL is unset")
	}
	client := NewClient(url, os.Getenv("HIRAM_TEST_API_TOKEN"))
	key := os.Getenv("HIRAM_TEST_KEY")
	expectedReceipt := os.Getenv("HIRAM_TEST_RECEIPT_SHA256")

	op, err := client.LookupOperation(key)
	if err != nil {
		t.Fatal(err)
	}
	if op.Status != "succeeded" || op.ReceiptSHA256 != expectedReceipt {
		t.Fatalf("unexpected op: %+v", op)
	}
	receipt, err := client.GetReceipt(key, expectedReceipt)
	if err != nil || SHA256Hex(receipt) != expectedReceipt {
		t.Fatalf("receipt mismatch: %v", err)
	}
	_, err = client.GetReceipt(key, SHA256Hex([]byte("wrong receipt")))
	if apiErr, ok := err.(*APIError); !ok || apiErr.Code != "digest_mismatch" {
		t.Fatalf("wrong digest was not rejected: %v", err)
	}
	metricsBytes, _, err := client.GetArtifact(key, "metrics")
	if err != nil {
		t.Fatal(err)
	}
	var metrics struct {
		VolumeMm3 float64 `json:"volumeMm3"`
		AreaMm2   float64 `json:"areaMm2"`
	}
	if err := json.Unmarshal(metricsBytes, &metrics); err != nil {
		t.Fatal(err)
	}
	if metrics.VolumeMm3 <= 0 || metrics.AreaMm2 <= 0 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}
}
