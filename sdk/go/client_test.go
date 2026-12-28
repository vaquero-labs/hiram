package hiram

import (
	"encoding/json"
	"os"
	"testing"
)

func TestCatalogAndByteVerification(t *testing.T) {
	foundVolume, foundEvents := false, false
	for _, op := range CatalogOperations {
		if op.ID == "file.volume" {
			foundVolume = true
		}
		if op.ID == "operations.events" && op.SSEOnly {
			foundEvents = true
		}
	}
	if !foundVolume || !foundEvents {
		t.Fatal("missing expected catalog operations")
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
