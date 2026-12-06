// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/pkg/schema"
)

var uuidV7Expr = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// fakeSender records what the scan upload hands to the device client.
type fakeSender struct {
	calls int
	key   string
	body  []byte
	err   error
}

func (f *fakeSender) SendScan(_ context.Context, key string, body []byte) error {
	f.calls++
	f.key, f.body = key, body

	return f.err
}

func TestUploadFlagsAndEnrolment(t *testing.T) {
	enrolled := t.TempDir()
	if err := os.MkdirAll(filepath.Join(enrolled, "control"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(enrolled, "control", "device.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		args  []string
		home  string
		usage bool
	}{
		{"no flag, not enrolled", nil, t.TempDir(), false},
		{"upload, not enrolled", []string{"--upload"}, t.TempDir(), true},
		{"upload, no home", []string{"--upload"}, "", true},
		{"upload-required alone", []string{"--upload-required"}, enrolled, true},
		{"upload, enrolled", []string{"--upload"}, enrolled, false},
		{"upload and required, enrolled", []string{"--upload", "--upload-required"}, enrolled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var uf uploadFlags

			c := &cobra.Command{Use: "scan", RunE: func(*cobra.Command, []string) error { return nil }}
			addUploadFlags(c, &uf)

			if err := c.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}

			err := checkUpload(uf, tc.home)
			if got := errors.Is(err, errUsage); got != tc.usage {
				t.Errorf("usage error = %v (%v), want %v", got, err, tc.usage)
			}
		})
	}
}

// uploadTestResult is the example result of the documentation with an
// absolute root added, as a non-deterministic run writes it.
func uploadTestResult(t *testing.T) schema.Result {
	t.Helper()

	data, err := os.ReadFile("../../docs/examples/scan/scan-result.json")
	if err != nil {
		t.Fatal(err)
	}

	var res schema.Result
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatal(err)
	}

	var run map[string]any
	if err := json.Unmarshal(res.Run, &run); err != nil {
		t.Fatal(err)
	}

	run["roots"] = []string{"/abs/root"}
	if res.Run, err = json.Marshal(run); err != nil {
		t.Fatal(err)
	}

	return res
}

func testRun(s scanSender, required bool) uploadRun {
	return uploadRun{
		Flags:  uploadFlags{upload: true, required: required},
		Fields: func(id string) []string { return map[string][]string{"SCN-502": {"server"}}[id] },
		Sender: s,
		Now:    func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) },
		Rand:   bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)),
	}
}

func TestFinishUploadSendsProjection(t *testing.T) {
	s := &fakeSender{}

	var stderr bytes.Buffer
	if code := finishUpload(t.Context(), testRun(s, false), uploadTestResult(t), ExitFindings, &stderr); code != ExitFindings {
		t.Fatalf("exit code %d, want the scan's %d; stderr %s", code, ExitFindings, stderr.String())
	}

	if s.calls != 1 || stderr.Len() != 0 {
		t.Fatalf("calls %d, stderr %q", s.calls, stderr.String())
	}

	zr, err := gzip.NewReader(bytes.NewReader(s.body))
	if err != nil {
		t.Fatalf("body is not gzip: %v", err)
	}

	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}

	var req struct {
		ClientScanID string `json:"client_scan_id"`
		Scan         struct {
			Run      map[string]any   `json:"run"`
			Findings []schema.Finding `json:"findings"`
		} `json:"scan"`
	}
	if err := json.Unmarshal(plain, &req); err != nil {
		t.Fatal(err)
	}

	if !uuidV7Expr.MatchString(req.ClientScanID) || s.key != req.ClientScanID {
		t.Errorf("client_scan_id %q, Idempotency-Key %q", req.ClientScanID, s.key)
	}

	if !strings.HasPrefix(req.ClientScanID, "01a2310c-0100-7") {
		t.Errorf("client_scan_id %q does not carry the injected time", req.ClientScanID)
	}

	if req.Scan.Run["projection"] != "upload" || req.Scan.Run["roots"] != nil {
		t.Errorf("run = %v", req.Scan.Run)
	}

	found := false

	for _, f := range req.Scan.Findings {
		if f.Message != f.Title || f.Remediation != "" {
			t.Errorf("finding %s: message %q, remediation %q", f.RuleID, f.Message, f.Remediation)
		}

		if f.RuleID == "SCN-502" {
			found = true

			if string(f.Evidence) != `{"server":"docs"}` {
				t.Errorf("SCN-502 evidence = %s", f.Evidence)
			}
		}
	}

	if !found {
		t.Error("the SCN-502 finding of the example is missing")
	}
}

func TestFinishUploadFailure(t *testing.T) {
	big := uploadTestResult(t)
	big.Inventory = json.RawMessage(`"` + strings.Repeat("a", 6<<20) + `"`)

	for _, tc := range []struct {
		name     string
		res      schema.Result
		sender   *fakeSender
		nilSend  bool
		required bool
		want     int
		calls    int
		warning  string
	}{
		{"send fails", uploadTestResult(t), &fakeSender{err: errors.New("x")}, false, false, ExitOK, 1, "not uploaded"},
		{"send fails, required", uploadTestResult(t), &fakeSender{err: errors.New("x")}, false, true, ExitInternal, 1, "not uploaded"},
		{"too large", big, &fakeSender{}, false, false, ExitOK, 0, "fewer units"},
		{"too large, required", big, &fakeSender{}, false, true, ExitInternal, 0, "fewer units"},
		{"no device client", uploadTestResult(t), nil, true, true, ExitInternal, 0, "not uploaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s scanSender = tc.sender
			if tc.nilSend {
				s = nil
			}

			var stderr bytes.Buffer
			if code := finishUpload(t.Context(), testRun(s, tc.required), tc.res, ExitOK, &stderr); code != tc.want {
				t.Errorf("exit code %d, want %d", code, tc.want)
			}

			if tc.sender != nil && tc.sender.calls != tc.calls {
				t.Errorf("calls %d, want %d", tc.sender.calls, tc.calls)
			}

			if !strings.Contains(stderr.String(), tc.warning) || strings.Contains(stderr.String(), "x\n") {
				t.Errorf("stderr %q, want a warning with %q", stderr.String(), tc.warning)
			}
		})
	}

	s := &fakeSender{}
	if code := finishUpload(t.Context(), uploadRun{Sender: s}, uploadTestResult(t), ExitFindings, io.Discard); code != ExitFindings || s.calls != 0 {
		t.Errorf("without --upload: exit %d, calls %d", code, s.calls)
	}
}
