// Independent Go consumer of the common Hiram conformance corpus.
// CAM is deliberately absent from the gateway binary.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

var hashPattern = regexp.MustCompile("^[a-f0-9]{64}$")
var idPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,96}$")

func hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func unique(d *json.Decoder, depth int) bool {
	tok, err := d.Token()
	if err != nil || depth > 16 {
		return false
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return true
	}
	keys := map[string]bool{}
	for d.More() {
		if tok == json.Delim('{') {
			k, err := d.Token()
			name, ok := k.(string)
			if err != nil || !ok || keys[name] {
				return false
			}
			keys[name] = true
		}
		if !unique(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func decode(raw []byte, dst any) bool {
	if len(raw) > maxControl || !utf8.Valid(raw) || !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !unique(d, 0) {
		return false
	}
	if _, err := d.Token(); err != io.EOF {
		return false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst) == nil
}

type blob struct {
	SHA256 string
	Bytes  uint64
}
type pins map[string]string
type sliceManifest struct {
	Kind, WorkerSha256, PackSha256, ProfilesSha256, PlanSha256 string
	Plate                                                      int
	Project                                                    blob
}
type analyzeManifest struct {
	Kind    string
	Pins    pins
	Step    blob
	Drawing *blob
}
type programManifest struct {
	Kind, Operation, AnalysisReceiptSha256 string
	Pins                                   pins
	Step, Plan                             blob
}
type submit struct {
	V                 int
	ID, Op, Authority string
	Body              struct {
		Key, ManifestSha256 string
		Tags                []string
		Metadata            map[string]string
	}
}
type success struct {
	V                                                              int
	Key, Authority, JobID, State, ManifestSha256, Code, FinishedAt string
	Execution                                                      uint32
	Kind                                                           string
	Pins                                                           pins
	WorkerSha256, PackSha256, ProfilesSha256                       string
	Artifacts                                                      []struct {
		Role, SHA256 string
		Bytes        uint64
	}
}

func vector(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../..", path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func validVector(t *testing.T, path string, b []byte) bool {
	folder, name := filepath.Dir(path), filepath.Base(path)
	m := vector(t, folder+"/manifest.json")
	if name == "manifest.json" {
		m = b
	}
	var p pins
	var inputs []blob
	var names, roles []string
	var kind string
	var input, output uint64 = 64 << 20, 128 << 20
	switch filepath.Base(folder) {
	case "v1":
		var s sliceManifest
		if !decode(m, &s) || s.Kind != "slice.v1" || s.Plate != 1 || !hashPattern.MatchString(s.PlanSha256) {
			return false
		}
		p = pins{"workerSha256": s.WorkerSha256, "packSha256": s.PackSha256, "profilesSha256": s.ProfilesSha256}
		names = []string{"workerSha256", "packSha256", "profilesSha256"}
		roles = []string{"sliced_package", "report"}
		inputs = []blob{s.Project}
		input, output = maxUpload, maxDownload
	case "analyze":
		var a analyzeManifest
		if !decode(m, &a) || a.Kind != "analyze.v1" {
			return false
		}
		p, kind = a.Pins, a.Kind
		names = []string{"workerSha256", "brepPackSha256"}
		roles = []string{"metrics", "features", "glb", "face_map"}
		inputs = []blob{a.Step}
		if a.Drawing != nil {
			inputs = append(inputs, *a.Drawing)
		}
	case "cam":
		var c programManifest
		if !decode(m, &c) || c.Kind != "cam.v1" || !idPattern.MatchString(c.Operation) || !hashPattern.MatchString(c.AnalysisReceiptSha256) {
			return false
		}
		p, kind = c.Pins, c.Kind
		names = []string{"workerSha256", "brepPackSha256", "camPackSha256", "postPackSha256", "kinematicsSha256", "toolLibrarySha256"}
		roles = []string{"program", "setup", "simulation"}
		inputs = []blob{c.Step, c.Plan}
	default:
		return false
	}
	if len(p) != len(names) {
		return false
	}
	for _, k := range names {
		if !hashPattern.MatchString(p[k]) {
			return false
		}
	}
	for _, item := range inputs {
		if item.Bytes == 0 || item.Bytes > input || !hashPattern.MatchString(item.SHA256) {
			return false
		}
		input -= item.Bytes
	}
	switch name {
	case "manifest.json":
		return true
	case "submit.json":
		var s submit
		if !decode(b, &s) || s.V != 1 || !idPattern.MatchString(s.ID) || s.Op != "submit" || s.Authority != "shop-01" || !idPattern.MatchString(s.Body.Key) || s.Body.ManifestSha256 != hash(m) || len(s.Body.Tags) > 16 {
			return false
		}
		for i, tag := range s.Body.Tags {
			if !idPattern.MatchString(tag) || slices.Contains(s.Body.Tags[:i], tag) {
				return false
			}
		}
		return true
	case "receipt.json":
		var r success
		var job struct {
			Body struct {
				Key, Authority, JobID, ManifestSha256, ReceiptSha256 string
				Execution                                            uint32
			}
		}
		if json.Unmarshal(vector(t, folder+"/succeeded.json"), &job) != nil {
			return false
		}
		j := job.Body
		if !decode(b, &r) || r.V != 1 || r.Kind != kind || r.State != "succeeded" || r.Code != "ok" || r.Execution == 0 || r.Execution != j.Execution || r.Authority != j.Authority || r.JobID != j.JobID || r.Key != j.Key || r.ManifestSha256 != hash(m) || r.ManifestSha256 != j.ManifestSha256 || r.FinishedAt == "" {
			return false
		}
		if kind == "" {
			if r.Pins != nil {
				return false
			}
			r.Pins = pins{"workerSha256": r.WorkerSha256, "packSha256": r.PackSha256, "profilesSha256": r.ProfilesSha256}
		}
		if !reflect.DeepEqual(p, r.Pins) || len(r.Artifacts) != len(roles) {
			return false
		}
		for _, a := range r.Artifacts {
			i := slices.Index(roles, a.Role)
			if i < 0 || !hashPattern.MatchString(a.SHA256) || a.Bytes == 0 || a.Bytes > output {
				return false
			}
			output -= a.Bytes
			roles = slices.Delete(roles, i, i+1)
		}
		return true
	}
	return false
}

func TestContracts(t *testing.T) {
	for _, line := range strings.Split(strings.TrimSpace(string(vector(t, "spec/v1/SHA256SUMS"))), "\n") {
		digest, path, _ := strings.Cut(line, "  ")
		b := vector(t, path)
		if hash(b) != digest {
			t.Error(path, "digest changed")
		}
		switch filepath.Base(path) {
		case "manifest.json", "submit.json", "receipt.json":
			if !validVector(t, path, b) {
				t.Error(path)
			}
		case "succeeded.json":
			var reply struct {
				Body struct{ ReceiptSha256 string }
			}
			if json.Unmarshal(b, &reply) != nil || reply.Body.ReceiptSha256 != hash(vector(t, filepath.Dir(path)+"/receipt.json")) {
				t.Error(path, "receipt bytes")
			}
		}
	}
	var cases []struct {
		Name, Path, Old, New string
		Valid                bool
	}
	if err := json.Unmarshal(vector(t, "spec/v1/cases.json"), &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		raw := vector(t, tc.Path)
		edit := bytes.Replace(raw, []byte(tc.Old), []byte(tc.New), 1)
		if bytes.Equal(raw, edit) || validVector(t, tc.Path, edit) != tc.Valid {
			t.Error(tc.Name)
		}
	}
}
