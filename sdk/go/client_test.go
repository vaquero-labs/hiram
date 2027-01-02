// SPDX-License-Identifier: AGPL-3.0-only
package hiram

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCatalogAndByteVerification(t *testing.T) {
	found := map[string]bool{}
	for _, op := range CatalogOperations {
		found[op.ID] = true
		if op.ID == "operations.events" && !op.SSEOnly {
			t.Fatal("operations.events must be SSEOnly")
		}
	}
	for _, req := range []string{"file.volume", "file.mass", "file.center_of_mass", "file.convert", "cam.verify", "cam.verify.v2", "fdm.slice", "fdm.verify", "fdm.verify.v2", "operations.events"} {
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
	dec := NewSSEDecoder()
	evs, err := dec.Push([]byte("\xef\xbb\xbfid: 7\ndata: a\n\n:keepalive\n\nid: bad\x00id\ndata: b\n\n"))
	if err != nil || len(evs) != 2 || evs[0].ID != "7" || evs[1].ID != "7" || evs[1].Data != "b" {
		t.Fatalf("unexpected incremental SSE decode: %v %+v", err, evs)
	}
	if _, err := NewSSEDecoder().Push([]byte{0xff, 0xfe, '\n'}); err == nil || err.(*APIError).Code != "bad_utf8" {
		t.Fatalf("expected bad_utf8 on invalid UTF-8, got %v", err)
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

func TestIncrementalPreEOFSSEChunkedAndRawSplitUTF8AndEarlyClose(t *testing.T) {
	for _, chunked := range []bool{true, false} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gate := make(chan struct{})
		peerClosed := make(chan bool, 1)
		seenLastID := make(chan bool, 1)

		go func(chunked bool) {
			defer ln.Close()
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			rd := bufio.NewReader(conn)
			gotLastID := false
			for {
				line, err := rd.ReadString('\n')
				if err != nil {
					break
				}
				if strings.HasPrefix(strings.ToLower(line), "last-event-id: 0") {
					gotLastID = true
				}
				if strings.TrimRight(line, "\r\n") == "" {
					break
				}
			}
			seenLastID <- gotLastID

			writePart := func(b []byte) {
				if chunked {
					_, _ = fmt.Fprintf(conn, "%x\r\n", len(b))
					_, _ = conn.Write(b)
					_, _ = conn.Write([]byte("\r\n"))
				} else {
					_, _ = conn.Write(b)
				}
			}
			if chunked {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"))
			} else {
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"))
			}
			writePart([]byte(":keepalive\n\nid: 1\nevent: snapshot\ndata: {\"revision\":1}\n\n"))
			select {
			case <-gate:
			case <-time.After(5 * time.Second):
				return
			}
			mu := []byte("\u00b5")
			wrench := []byte("\U0001f527")
			writePart([]byte(":heartbeat\r\n\r\nid: 2\r\nevent: progress\r\ndata: line-1 "))
			writePart(mu[:1])
			writePart(mu[1:])
			writePart([]byte("\r\ndata:  line-2 "))
			writePart(wrench[:2])
			writePart(wrench[2:])
			writePart([]byte("\r\n\r\n"))

			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			var probe [1]byte
			_, readErr := conn.Read(probe[:])
			peerClosed <- (readErr != nil)
		}(chunked)

		client := NewClient("http://"+ln.Addr().String(), "tok")
		ctx, cancel := context.WithCancel(context.Background())
		stream, err := client.OpenEventStream(ctx, "k-sse", "0")
		if err != nil {
			cancel()
			t.Fatalf("chunked=%v open failed: %v", chunked, err)
		}
		start := time.Now()
		ev1, ok, err := stream.Next()
		if err != nil || !ok {
			t.Fatalf("chunked=%v event 1 failed: ok=%v err=%v", chunked, ok, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("chunked=%v event 1 waited for EOF", chunked)
		}
		if ev1.ID != "1" || ev1.Event != "snapshot" || ev1.Data != `{"revision":1}` {
			t.Fatalf("unexpected ev1: %+v", ev1)
		}
		close(gate)
		ev2, ok, err := stream.Next()
		if err != nil || !ok {
			t.Fatalf("chunked=%v event 2 failed: ok=%v err=%v", chunked, ok, err)
		}
		wantData := "line-1 \u00b5\n line-2 \U0001f527"
		if ev2.ID != "2" || ev2.Event != "progress" || ev2.Data != wantData {
			t.Fatalf("unexpected ev2: %+v (want data %q)", ev2, wantData)
		}
		// Close/cancel early BEFORE server sends EOF.
		cancel()
		_ = stream.Close()
		select {
		case closed := <-peerClosed:
			if !closed {
				t.Fatalf("chunked=%v server did not detect early close", chunked)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("chunked=%v timed out waiting for server close detection", chunked)
		}
		if !<-seenLastID {
			t.Fatalf("chunked=%v missing Last-Event-ID header", chunked)
		}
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
	if path := os.Getenv("HIRAM_TEST_STEP_PATH"); path != "" {
		byPath, err := client.FileVolumePath(key, path)
		if err != nil || byPath.ReceiptSHA256 != expectedReceipt {
			t.Fatalf("file path replay: %v", err)
		}
	}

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
	stream, err := client.OpenEventStream(context.Background(), key, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	ev, ok, err := stream.Next()
	if err != nil || !ok || ev.Event != "snapshot" {
		t.Fatalf("unexpected live SSE snapshot: ok=%v err=%v ev=%+v", ok, err, ev)
	}
	var snap struct {
		ReceiptSHA256 string `json:"receiptSha256"`
	}
	if err := json.Unmarshal([]byte(ev.Data), &snap); err != nil || snap.ReceiptSHA256 != expectedReceipt {
		t.Fatalf("unexpected SSE snapshot receipt: %v %s", err, ev.Data)
	}
	if tamperURL := os.Getenv("HIRAM_TEST_TAMPER_URL"); tamperURL != "" {
		tclient := NewClient(tamperURL, os.Getenv("HIRAM_TEST_API_TOKEN"))
		if _, err := tclient.GetReceipt("missing-header", ""); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper missing header not rejected: %v", err)
		}
		if _, err := tclient.GetReceipt("wrong-expected", strings.Repeat("0", 64)); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper wrong expected receipt not rejected: %v", err)
		}
		if _, _, err := tclient.GetArtifact("altered-desc", "metrics"); err == nil || err.(*APIError).Code != "digest_mismatch" {
			t.Fatalf("live tamper altered artifact descriptor not rejected: %v", err)
		}
	}
}
