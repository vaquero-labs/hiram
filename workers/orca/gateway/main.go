// Command gateway carries the existing v1 control envelope over HTTP.
// It has no spool access, job state, command execution, or retry logic.
package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	maxControl  = 65536
	maxUpload   = 4 << 20
	maxDownload = 32 << 20
)

func socketPath() (string, error) {
	if socket, ok := os.LookupEnv("HIRAM_ORCA_SOCKET"); ok {
		if !filepath.IsAbs(socket) {
			return "", errors.New("HIRAM_ORCA_SOCKET must be absolute")
		}
		return socket, nil
	}
	home, ok := os.LookupEnv("HIRAM_HOME")
	if !ok {
		user, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = filepath.Join(user, ".hiram")
	}
	if !filepath.IsAbs(home) {
		return "", errors.New("HIRAM_HOME must be absolute")
	}
	return filepath.Join(home, "orca", "run", "worker.sock"), nil
}

// readBounded copies at most `limit` bytes from r using bounded streaming (`io.CopyN`),
// failing closed if the stream exceeds `limit` without using unbounded `io.ReadAll`.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	n, err := io.CopyN(&buf, r, limit+1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n > limit {
		return nil, errors.New("payload exceeds limit")
	}
	return buf.Bytes(), nil
}

func exchange(control, data []byte) ([]byte, []byte, error) {
	socket, err := socketPath()
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return nil, nil, err
	}
	packet := net.Buffers{binary.BigEndian.AppendUint32(nil, uint32(len(control))), control, data}
	if _, err := packet.WriteTo(conn); err != nil {
		return nil, nil, err
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return nil, nil, err
	}
	var n uint32
	if err := binary.Read(conn, binary.BigEndian, &n); err != nil || n == 0 || n > maxControl {
		return nil, nil, errors.New("invalid response length")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, nil, err
	}
	payload, err := readBounded(conn, maxDownload)
	if err != nil || !json.Valid(reply) {
		return nil, nil, errors.New("invalid response")
	}
	return reply, payload, nil
}

// streamExchange forwards an HTTP body directly to the worker Unix socket and streams
// any binary download straight back to `w` using `io.CopyN` without full-body buffering.
func streamExchange(w http.ResponseWriter, control []byte, body io.Reader) error {
	socket, err := socketPath()
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
		return err
	}
	prefix := binary.BigEndian.AppendUint32(nil, uint32(len(control)))
	if _, err := (&net.Buffers{prefix, control}).WriteTo(conn); err != nil {
		return err
	}
	if body != nil {
		n, err := io.CopyN(conn, body, maxUpload+1)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if n > maxUpload {
			return errors.New("upload exceeds limit")
		}
	}
	if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
		return err
	}
	var n uint32
	if err := binary.Read(conn, binary.BigEndian, &n); err != nil || n == 0 || n > maxControl {
		return errors.New("invalid response length")
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil || !json.Valid(reply) {
		return errors.New("invalid response")
	}
	// Peek up to 1 byte to distinguish JSON-only replies from binary artifact downloads.
	var first [1]byte
	peeked, peekErr := conn.Read(first[:])
	if peekErr != nil && !errors.Is(peekErr, io.EOF) {
		return peekErr
	}
	if peeked > 0 {
		var compact bytes.Buffer
		if json.Compact(&compact, reply) != nil {
			return errors.New("invalid worker reply")
		}
		w.Header().Set("Orca-Control", compact.String())
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(first[:peeked]); err != nil {
			return err
		}
		if _, err := io.CopyN(w, conn, maxDownload-int64(peeked)); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		var extra [1]byte
		if n, _ := conn.Read(extra[:]); n > 0 {
			return errors.New("download exceeds limit")
		}
		return nil
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(reply)
	return err
}

type transport func([]byte, []byte) ([]byte, []byte, error)

func handler(token string, call transport) http.Handler {
	capacity := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/v1" || r.Method != "POST" || r.URL.RawQuery != "" {
			http.Error(w, "POST /v1 required", 404)
			return
		}
		if subtle.ConstantTimeCompare([]byte("Bearer "+token), []byte(r.Header.Get("Authorization"))) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		select {
		case capacity <- struct{}{}:
			defer func() { <-capacity }()
		default:
			http.Error(w, "busy", 503)
			return
		}
		var header, data []byte
		var err error
		switch r.Header.Get("Content-Type") {
		case "application/json":
			header, err = readBounded(http.MaxBytesReader(w, r.Body, maxControl), maxControl)
		case "application/octet-stream":
			header = []byte(r.Header.Get("Orca-Control"))
			if len(header) > maxControl || !json.Valid(header) {
				http.Error(w, "invalid control or body size", 400)
				return
			}
			if call == nil {
				if err := streamExchange(w, header, http.MaxBytesReader(w, r.Body, maxUpload)); err != nil {
					var maxErr *http.MaxBytesError
					if errors.As(err, &maxErr) {
						http.Error(w, "invalid control or body size", 400)
					} else {
						http.Error(w, "worker unavailable", 502)
					}
				}
				return
			}
			data, err = readBounded(http.MaxBytesReader(w, r.Body, maxUpload), maxUpload)
		default:
			http.Error(w, "unsupported media type", 415)
			return
		}
		if err != nil || len(header) > maxControl || !json.Valid(header) {
			http.Error(w, "invalid control or body size", 400)
			return
		}
		if call == nil {
			if err := streamExchange(w, header, nil); err != nil {
				http.Error(w, "worker unavailable", 502)
			}
			return
		}
		reply, payload, err := call(header, data)
		if err != nil {
			http.Error(w, "worker unavailable", 502)
			return
		}
		if len(payload) > 0 {
			var compact bytes.Buffer
			if json.Compact(&compact, reply) != nil {
				http.Error(w, "invalid worker reply", 502)
				return
			}
			w.Header().Set("Orca-Control", compact.String())
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(payload)
		} else {
			w.Header().Set("Content-Type", "application/json")
			w.Write(reply)
		}
	})
}

func main() {
	token := os.Getenv("HIRAM_ORCA_API_TOKEN")
	if len(token) < 32 {
		log.Fatal("Set HIRAM_ORCA_API_TOKEN to a random value with at least 32 characters")
	}
	server := http.Server{Addr: ":8080", Handler: handler(token, nil),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 12 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 72 << 10}
	log.Fatal(server.ListenAndServe())
}
