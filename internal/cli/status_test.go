// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/config"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
)

func validateStatus(raw []byte) error {
	src, err := os.ReadFile("../../docs/schemas/status-v1.schema.json")
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("file:///status.json", doc); err != nil {
		return err
	}
	s, err := c.Compile("file:///status.json")
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return s.Validate(v)
}

// statusDevice enrols dir/.secruna as Alice of organisation acme at https://example.com and returns it.
func statusDevice(t *testing.T, dir string) string {
	t.Helper()
	home := filepath.Join(dir, ".secruna")
	dev := loginDeviceFixture(t)
	dev.OrgName, dev.User = "acme", "Alice"
	if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
		t.Fatal(err)
	}
	setChoiceMembership(t.Context(), t, home, dev)
	return home
}

func runCLI(ctx context.Context, t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(ctx, args, &stdout, &stderr, Build{Version: "v0.1.0"})
	return code, stdout.String(), stderr.String()
}

// TestStatusEnrolledGolden: on an enrolled device with one queued and one sent scan upload, secruna status shows
// the enrolment, the sync, the upload mode with its source, the last upload and the queued one, in the golden
// table and JSON; the JSON validates against secruna.status/v1 (FR-4.20, ADR 0033 item 4).
func TestStatusEnrolledGolden(t *testing.T) {
	dir := statusHome(t)
	home := statusDevice(t, dir)
	repo := uploadRepo(t)
	refused := &fakeControl{fail: func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") }}
	if _, stderr := scanWith(t, dir, refused, time.Second, repo); !strings.Contains(stderr, "queued") {
		t.Fatalf("first scan was not queued: %s", stderr)
	}
	if _, stderr := scanWith(t, dir, &fakeControl{}, time.Second, repo); !strings.Contains(stderr, "uploaded to acme") {
		t.Fatalf("second scan was not sent: %s", stderr)
	}
	statusWrite(t, filepath.Join(home, "state", "sync.json"), []byte(`{"last_sync_at":"2026-12-14T09:55:00Z","uploaded_through_seq":42}`))

	for _, tc := range []struct{ format, golden string }{{"json", "enrolled.json"}, {"table", "enrolled.txt"}} {
		code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", tc.format)
		if code != ExitOK {
			t.Fatalf("%s: exit %d: %s", tc.format, code, stderr)
		}
		want, err := os.ReadFile(filepath.Join("testdata", "status", tc.golden))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(string(want), stdout); diff != "" {
			t.Errorf("%s output (-want +got):\n%s", tc.format, diff)
		}
		if tc.format == "json" {
			if err := validateStatus([]byte(stdout)); err != nil {
				t.Errorf("secruna.status/v1: %v", err)
			}
		}
	}
}

// TestStatusAfterConfigOff: after secruna config set control.scan_upload off the mode reads "off (your setting)".
func TestStatusAfterConfigOff(t *testing.T) {
	statusDevice(t, statusHome(t))
	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "off"); code != ExitOK {
		t.Fatalf("config set: exit %d: %s", code, stderr)
	}
	code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", "json")
	if code != ExitOK || validateStatus([]byte(stdout)) != nil {
		t.Fatalf("exit %d, invalid or missing status: %s %s", code, stdout, stderr)
	}
	var got struct {
		ScanUpload struct{ Mode, Source, Summary string } `json:"scan_upload"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if got.ScanUpload.Mode != "off" || got.ScanUpload.Source != "user" || got.ScanUpload.Summary != "off (your setting)" {
		t.Fatalf("scan upload %+v, want off (your setting)", got.ScanUpload)
	}
	_, table, _ := runCLI(t.Context(), t, "status")
	if !strings.Contains(table, "scan upload   off (your setting)") {
		t.Fatalf("table:\n%s", table)
	}
}

func TestStatusEnrolmentBounds(t *testing.T) {
	for _, field := range []string{"organisation", "organisation fallback", "user", "device_label", "control_host"} {
		for _, n := range []int{256, 257} {
			t.Run(field+strings.Repeat("+", n-256), func(t *testing.T) {
				home := statusDevice(t, statusHome(t))
				d, err := controlclient.ReadDevice(t.Context(), home)
				if err != nil {
					t.Fatal(err)
				}
				value := strings.Repeat("é", n)
				switch field {
				case "organisation":
					d.OrgName = value
				case "organisation fallback":
					d.OrgName, d.OrgID = "", value
				case "user":
					d.User = value
				case "device_label":
					d.Label = strings.Repeat("a", n)
				case "control_host":
					d.ControlURL = "https://" + strings.Repeat("a", n-len(".example.com")) + ".example.com"
				}
				if err := controlclient.SaveDevice(t.Context(), home, d); err != nil {
					t.Fatal(err)
				}
				setChoiceMembership(t.Context(), t, home, d)
				code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", "json")
				// Device labels already have a stricter 64-character limit.
				if n > 256 || field == "device_label" {
					if code != ExitInternal || stdout != "" || strings.Contains(stderr, value) {
						t.Fatalf("oversized %s: exit %d, stdout %q, stderr %q", field, code, stdout, stderr)
					}
					return
				}
				if code != ExitOK || validateStatus([]byte(stdout)) != nil {
					t.Fatalf("boundary %s: exit %d, stdout %q, stderr %q", field, code, stdout, stderr)
				}
			})
		}
	}
}

// TestStatusTableNamesShortenedValues: the table, also inside doctor, says when it shows only the start of an
// organisation, user or host, and names the output that has the full value; a value that fits adds no line.
func TestStatusTableNamesShortenedValues(t *testing.T) {
	const note = "shortened     organisation, user · full values: secruna status --format json"
	home := statusDevice(t, statusHome(t))
	d, err := controlclient.ReadDevice(t.Context(), home)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		runes int
		want  bool
	}{{"fits", maxField, false}, {"one too long", maxField + 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			value := strings.Repeat("é", tc.runes)
			d.OrgName, d.User = value, value
			if err := controlclient.SaveDevice(t.Context(), home, d); err != nil {
				t.Fatal(err)
			}
			code, table, stderr := runCLI(t.Context(), t, "status")
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if got := strings.HasSuffix(table, "\n"+note+"\n"); got != tc.want || strings.Contains(table, "shortened") != tc.want {
				t.Errorf("shortened line: %t, want %t; table:\n%s", got, tc.want, table)
			}
			if strings.Contains(table, value) == tc.want {
				t.Errorf("full value in the table: %t, want %t", !tc.want, tc.want)
			}
			res := withStatusBlock(t.Context(), home, doctor.Result{Status: doctor.StatusOK})
			if got := res.Block[len(res.Block)-1] == note; got != tc.want {
				t.Errorf("doctor shortened line: %t, want %t", got, tc.want)
			}
			if _, raw, _ := runCLI(t.Context(), t, "status", "--format", "json"); strings.Count(raw, value) != 2 {
				t.Errorf("json does not carry both full values: %s", raw)
			}
		})
	}
}

func TestStatusTableSanitisesDeviceID(t *testing.T) {
	home := statusDevice(t, statusHome(t))
	r, err := buildStatus(t.Context(), home, statusStore(home))
	if err != nil {
		t.Fatal(err)
	}
	r.Enrolment.DeviceID = "dev_\x1b[2J\n\u202eexample"
	out := strings.Join(statusLines(r), "\n")
	if !strings.Contains(out, "(dev_[2Jexample)") {
		t.Fatalf("device id was not sanitised: %q", out)
	}
}

func TestDoctorCommandCarriesStatus(t *testing.T) {
	statusDevice(t, statusHome(t))
	var stdout, stderr bytes.Buffer
	code := ExitOK
	options := func(home string, clients []string, _ string) doctor.Options {
		// Invalid version stops the real Control callback before any clock, key or network use.
		o := doctorOptions(home, clients, "invalid\n")
		o.Now = func() time.Time { return time.Unix(0, 0) }
		o.Emit = nil
		return o
	}
	cmd := newGuardDoctorUsing(t.Context(), &stdout, &stderr, Build{}, &code, options, deviceTimer)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if code != ExitFindings || !strings.Contains(stdout.String(), "the device client cannot start") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	_, table, _ := runCLI(t.Context(), t, "status")
	for _, line := range strings.Split(strings.TrimSuffix(table, "\n"), "\n") {
		if !strings.Contains(stdout.String(), "\n      "+line+"\n") {
			t.Errorf("doctor missing status line %q: %s", line, stdout.String())
		}
	}
}

// TestStatusUploadModes: every mode and source of ADR 0033 item 4; a config.yaml that cannot be read is off, as
// for the scan that would not upload (fail closed).
func TestStatusUploadModes(t *testing.T) {
	for _, tc := range []struct {
		name, file            string
		locks                 []config.Value
		mode, source, summary string
	}{
		{"default", "", nil, "on", "default", "on (default)"},
		{"user off", "control:\n  scan_upload: off\n", nil, "off", "user", "off (your setting)"},
		{"user on", "control:\n  scan_upload: on\n", nil, "on", "user", "on (your setting)"},
		{"organisation", "control:\n  scan_upload: off\n", []config.Value{{Key: "control.scan_upload", Value: "on", Source: config.SourceOrganisation}}, "enforced", "organisation", "enforced by your organisation"},
		{"organisation off", "control:\n  scan_upload: on\n", []config.Value{{Key: "control.scan_upload", Value: "off", Source: config.SourceOrganisation}}, "off", "organisation", "off (set by your organisation)"},
		{"managed", "", []config.Value{{Key: "control.scan_upload", Value: "on", Source: config.SourceManaged}}, "on", "managed", "on (managed by your IT department)"},
		{"unreadable", "control: [\n", nil, "off", "unreadable", "off (config.yaml cannot be read)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tc.file != "" {
				if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := uploadSetting(t.Context(), config.Store{Path: path, Locks: tc.locks})
			want := statusUploadSetting{Mode: tc.mode, Source: tc.source, Summary: tc.summary}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestStatusNotEnrolled: on a device that is not enrolled secruna status prints "not enrolled", writes nothing
// and contacts no host (NFR-1.4).
func TestStatusNotEnrolled(t *testing.T) {
	dir := statusHome(t)
	attempts := watchEgress(t, "control.example.com")
	code, stdout, stderr := runCLI(t.Context(), t, "status")
	if code != ExitOK || !strings.HasPrefix(stdout, "not enrolled") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if want := "not enrolled · secruna login enrols it\n"; stdout != want {
		t.Errorf("table: got %q, want %q", stdout, want)
	}
	code, stdout, _ = runCLI(t.Context(), t, "status", "--format", "json")
	if code != ExitOK || stdout != "{\n  \"schema\": \"secruna.status/v1\",\n  \"enrolled\": false\n}\n" || validateStatus([]byte(stdout)) != nil {
		t.Fatalf("exit %d, json %q", code, stdout)
	}
	if n := attempts(); n != 0 {
		t.Fatalf("status on a device that is not enrolled made %d connection attempts", n)
	}
	if _, err := os.Stat(filepath.Join(dir, ".secruna")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("status created the Secruna home: %v", err)
	}
	if code, _, _ := runCLI(t.Context(), t, "status", "--format", "yaml"); code != ExitUsage {
		t.Fatalf("unknown format: exit %d, want %d", code, ExitUsage)
	}
}

// stateCapture is a fake Control that keeps every device-state report.
type stateCapture struct {
	fakeControl
	reports [][]byte
}

func (s *stateCapture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/v1/device/state" {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		s.reports = append(s.reports, body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	return s.fakeControl.RoundTrip(r)
}

// TestStatusDeviceStateReport: after secruna config set control.scan_upload off, the next device-state report
// sent to a fake Control carries scan_upload.mode off with its source and the enrolment method, and validates
// against the device-state schema (guard-runtime §14.7, ADR 0033 item 4).
func TestStatusDeviceStateReport(t *testing.T) {
	home := statusDevice(t, statusHome(t))
	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "off"); code != ExitOK {
		t.Fatalf("config set: exit %d: %s", code, stderr)
	}
	if err := controlclient.RecordScanUpload(t.Context(), home, controlclient.LastScanUpload{At: "2026-12-14T09:00:00Z", ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", Status: "sent"}); err != nil {
		t.Fatal(err)
	}
	control := &stateCapture{}
	ctx := withSyncDeps(t.Context(), syncDeps{
		now: func() time.Time { return uploadNow }, jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
		},
		transport: control,
	})
	if code, _, stderr := runCLI(ctx, t, "sync", "--home", home, "--reason", "manual"); code != ExitOK {
		t.Fatalf("sync exit %d: %s", code, stderr)
	}
	if len(control.reports) != 1 {
		t.Fatalf("device-state reports: %d, want 1", len(control.reports))
	}
	if err := validateDeviceState(control.reports[0]); err != nil {
		t.Fatalf("device-state schema: %v", err)
	}
	var got struct {
		ScanUpload *struct {
			Mode, Source string
			Queued       *int64
			LastUploadAt string `json:"last_upload_at"`
			LastUploadID string `json:"last_upload_id"`
		} `json:"scan_upload"`
		Enrolment *struct{ Method, Identity string } `json:"enrolment"`
	}
	if err := json.Unmarshal(control.reports[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.ScanUpload == nil || got.ScanUpload.Mode != "off" || got.ScanUpload.Source != "user" || got.ScanUpload.Queued == nil || *got.ScanUpload.Queued != 0 ||
		got.ScanUpload.LastUploadID != "scn_01jd3m9x7k2q4w8e6r5t1y0v9z" || got.ScanUpload.LastUploadAt != "2026-12-14T09:00:00Z" {
		t.Fatalf("scan_upload = %s", control.reports[0])
	}
	if got.Enrolment == nil || got.Enrolment.Method != "interactive" || got.Enrolment.Identity != "verified" {
		t.Fatalf("enrolment = %+v", got.Enrolment)
	}
}

// TestDoctorControlCarriesStatus: the Control check of secruna guard doctor carries the status block, which doctor
// prints under the check line.
func TestDoctorControlCarriesStatus(t *testing.T) {
	dir := statusHome(t)
	home := statusDevice(t, dir)
	res := withStatusBlock(t.Context(), home, doctor.Result{Status: doctor.StatusOK, Detail: "Control answers"})
	_, table, _ := runCLI(t.Context(), t, "status")
	if diff := cmp.Diff(strings.Split(strings.TrimSuffix(table, "\n"), "\n"), res.Block); diff != "" {
		t.Fatalf("doctor block (-status +doctor):\n%s", diff)
	}
	out := doctor.Render([]doctor.Line{{Client: "all", Check: doctor.CheckControl, Result: res}})
	if !strings.Contains(out, "\n      scan upload   on (default) · last — · queued 0\n") {
		t.Fatalf("doctor output:\n%s", out)
	}
}

// TestScanUploadRecordsLast: each scan upload outcome, sent, queued or failed, becomes the last upload of status.
func TestScanUploadRecordsLast(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sender *fakeSender
		queue  bool
		want   controlclient.LastScanUpload
	}{
		{"sent", &fakeSender{}, true, controlclient.LastScanUpload{At: "2026-12-01T10:00:00Z", ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", Status: "sent"}},
		{"queued", &fakeSender{err: errors.New("down")}, true, controlclient.LastScanUpload{At: "2026-12-01T10:00:00Z", Status: "queued"}},
		{"failed", &fakeSender{err: errors.New("down")}, false, controlclient.LastScanUpload{At: "2026-12-01T10:00:00Z", Status: "failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			u := testRun(tc.sender, false)
			u.Home = home
			if tc.queue {
				u.Queue = &fakeQueue{}
			}
			finishUpload(t.Context(), u, uploadTestResult(t), ExitOK, io.Discard)
			got, err := controlclient.ReadScanUploads(t.Context(), home)
			if err != nil || got.Last == nil {
				t.Fatalf("last upload %+v, %v", got, err)
			}
			if diff := cmp.Diff(tc.want, *got.Last); diff != "" {
				t.Fatalf("(-want +got):\n%s", diff)
			}
		})
	}
}

// TestStatusLastSentUpload: after an attempt that was not sent, status shows that attempt and the last sent upload,
// and the device-state report carries the sent one: Control never shows an attempt as an upload.
func TestStatusLastSentUpload(t *testing.T) {
	home := statusDevice(t, statusHome(t))
	report := func() string {
		t.Helper()
		var state controlclient.DeviceState
		if err := statusStateMembers(t.Context(), home, &state); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(state.ScanUpload)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	record := func(u controlclient.LastScanUpload) {
		t.Helper()
		if err := controlclient.RecordScanUpload(t.Context(), home, u); err != nil {
			t.Fatal(err)
		}
	}
	record(controlclient.LastScanUpload{At: "2026-12-14T08:00:00Z", Status: "failed"})
	if got := report(); strings.Contains(got, "last_upload") {
		t.Fatalf("a failed attempt was reported as an upload: %s", got)
	}
	record(controlclient.LastScanUpload{At: "2026-12-14T09:00:00Z", ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", Status: "sent"})
	record(controlclient.LastScanUpload{At: "2026-12-14T10:00:00Z", Status: "queued"})
	if got := report(); !strings.Contains(got, `"last_upload_at":"2026-12-14T09:00:00Z","last_upload_id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z"`) {
		t.Fatalf("scan_upload = %s, want the sent upload", got)
	}
	_, table, _ := runCLI(t.Context(), t, "status")
	if want := "last 2026-12-14 10:00 UTC queued (last sent 2026-12-14 09:00 UTC scn_01jd3m9x7k2q4w8e6r5t1y0v9z) · queued 0\n"; !strings.Contains(table, want) {
		t.Errorf("table:\n%s\nwant %q", table, want)
	}
	code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", "json")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if err := validateStatus([]byte(stdout)); err != nil {
		t.Errorf("secruna.status/v1: %v", err)
	}
	var got struct {
		ScanUpload controlclient.ScanUploads `json:"scan_upload"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatal(err)
	}
	if u := got.ScanUpload; u.Last == nil || u.Last.Status != "queued" || u.LastSent == nil || u.LastSent.At != "2026-12-14T09:00:00Z" {
		t.Errorf("scan_upload: %s", stdout)
	}
}

// TestStatusManagedEnrolment: the user that a trusted managed configuration of the same Control asserts, or no
// user, is a token enrolment with an asserted identity, never a verified one, in status and in the device state.
func TestStatusManagedEnrolment(t *testing.T) {
	const control = "https://control.example.com"
	doc := managedDoc("")
	for _, tc := range []struct {
		name, user, origin string
		src                managedFS
		method, identity   string
	}{
		{"asserted user", "alice@example.com", control, rootOwned(doc), "token", "asserted"},
		{"unclaimed", "unclaimed", control, managedFS{}, "token", "asserted"},
		{"another user", "Alice", control, rootOwned(doc), "interactive", "verified"},
		{"another Control", "alice@example.com", "https://example.com", rootOwned(doc), "interactive", "verified"},
		{"untrusted configuration", "alice@example.com", control, managedFS{content: doc, owner: 501, mode: 0o644}, "interactive", "verified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := statusDevice(t, statusHome(t))
			d, err := controlclient.ReadDevice(t.Context(), home)
			if err != nil {
				t.Fatal(err)
			}
			d.User, d.ControlURL = tc.user, tc.origin
			if err := controlclient.SaveDevice(t.Context(), home, d); err != nil {
				t.Fatal(err)
			}
			ctx := managedCommandContext(t, tc.src)
			code, stdout, stderr := runCLI(ctx, t, "status")
			if want := "method " + tc.method + ", identity " + tc.identity + "\n"; code != ExitOK || !strings.Contains(stdout, want) {
				t.Errorf("exit %d, stdout %q, stderr %q, want %q", code, stdout, stderr, want)
			}
			var state controlclient.DeviceState
			if err := statusStateMembers(ctx, home, &state); err != nil {
				t.Fatal(err)
			}
			if raw, err := json.Marshal(state.Enrolment); err != nil || string(raw) != `{"method":"`+tc.method+`","identity":"`+tc.identity+`"}` {
				t.Errorf("device-state enrolment %s, %v", raw, err)
			}
		})
	}
}

// TestStatusManagedLock: with lock_settings the upload is on (managed by your IT department); a stored off, which a
// scan still honours, and the organisation's lock are shown as they are.
func TestStatusManagedLock(t *testing.T) {
	for _, tc := range []struct {
		name, file, lock string
		enforced         bool
		want             string
	}{
		{"default", "", "true", false, "on (managed by your IT department)"},
		{"stored on", "control:\n  scan_upload: on\n", "true", false, "on (managed by your IT department)"},
		{"stored off", "control:\n  scan_upload: off\n", "true", false, "off (your setting)"},
		{"no lock", "", "false", false, "on (default)"},
		{"organisation first", "", "true", true, "enforced by your organisation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := statusHome(t)
			home := filepath.Join(dir, ".secruna")
			if tc.enforced {
				enforcedHome(t, dir, "enforced", false)
			} else {
				statusDevice(t, dir)
			}
			if tc.file != "" {
				statusWrite(t, filepath.Join(home, "config.yaml"), []byte(tc.file))
			}
			ctx := managedCommandContext(t, rootOwned(managedDoc(`,"lock_settings":`+tc.lock)))
			code, stdout, stderr := runCLI(ctx, t, "status")
			if code != ExitOK || !strings.Contains(stdout, "\nscan upload   "+tc.want+" · ") {
				t.Fatalf("exit %d, stdout %q, stderr %q, want %q", code, stdout, stderr, tc.want)
			}
			// What status says is what a scan does.
			if due := planUpload(ctx, uploadFlags{}, false, home).due(); due != !strings.HasPrefix(tc.want, "off") {
				t.Errorf("status shows %q, upload due: %t", tc.want, due)
			}
		})
	}
}

// Unreadable state must not look like a device that has never synced or uploaded.
func TestStatusUnreadableState(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{"state/scan-upload.json", "{"},
		{"state/scan-upload.json", `{"last":null}`},
		{"state/scan-upload.json", `{"last":{"at":"2026-12-14T11:00:00Z","status":"queued"},"last_sent":null}`},
		{"state/sync.json", "{"},
		{"state/sync.json", `{"last_sync_at":"invalid"}`},
		{"state/sync.json", `{"uploaded_through_seq":-1}`},
		{"control/bundle.dsse.json", "{"},
		{"control/membership.dsse.json", "{"},
		{"config.yaml", "control: ["},
		{"state/scan-upload.json", "directory"},
	} {
		t.Run(tc.file+tc.body, func(t *testing.T) {
			home := statusDevice(t, statusHome(t))
			path := filepath.Join(home, tc.file)
			if tc.body == "directory" {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				statusWrite(t, path, []byte(tc.body))
			}
			for _, format := range []string{"table", "json"} {
				code, stdout, stderr := runCLI(t.Context(), t, "status", "--format", format)
				if code != ExitInternal || stdout != "" || !strings.Contains(stderr, "not assessed") {
					t.Errorf("%s: exit %d, stdout %q, stderr %q", format, code, stdout, stderr)
				}
			}
			res := withStatusBlock(t.Context(), home, doctor.Result{Status: doctor.StatusOK})
			if res.Status == doctor.StatusOK || !strings.Contains(strings.Join(res.Block, " "), "not assessed") {
				t.Errorf("doctor reported unreadable state as assessed: %+v", res)
			}
			var state controlclient.DeviceState
			if err := statusStateMembers(t.Context(), home, &state); err == nil || state.ScanUpload != nil {
				t.Errorf("unreadable state became an upload report: %+v, %v", state.ScanUpload, err)
			}
		})
	}
}

// Check the public wire vocabulary independently of the generated Go structs.
func TestStatusWireVocabulary(t *testing.T) {
	state, err := os.ReadFile("../../docs/examples/guard/device-api/state.request.json")
	if err != nil {
		t.Fatal(err)
	}
	home := statusDevice(t, statusHome(t))
	status, err := buildStatus(t.Context(), home, statusStore(home))
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"interactive", "token", "workload", "managed", "ci"} {
		status.Enrolment.Method = method
		raw, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		valid := method != "managed" && method != "ci"
		if err := validateStatus(raw); (err == nil) != valid {
			t.Errorf("status method %s: valid=%t, error=%v", method, valid, err)
		}
	}
	for _, tc := range []struct {
		name, upload, method string
		valid                bool
	}{
		{"default", `{"mode":"on","source":"default","queued":0}`, "interactive", true},
		{"user", `{"mode":"off","source":"user"}`, "interactive", true},
		{"enforced", `{"mode":"enforced","source":"organisation"}`, "token", true},
		{"managed", `{"mode":"on","source":"managed"}`, "workload", true},
		{"last upload", `{"mode":"on","source":"default","last_upload_at":"2026-12-14T09:00:00Z","last_upload_id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z"}`, "interactive", true},
		{"unreadable source", `{"mode":"off","source":"unreadable"}`, "interactive", false},
		{"nested last", `{"mode":"on","source":"default","last":{"at":"2026-12-14T09:00:00Z","status":"sent"}}`, "interactive", false},
		{"managed method", `{"mode":"on","source":"managed"}`, "managed", false},
		{"ci method", `{"mode":"on","source":"managed"}`, "ci", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var report map[string]json.RawMessage
			if err := json.Unmarshal(state, &report); err != nil {
				t.Fatal(err)
			}
			report["scan_upload"] = json.RawMessage(tc.upload)
			report["enrolment"] = json.RawMessage(`{"method":"` + tc.method + `","identity":"verified"}`)
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateDeviceState(raw); (err == nil) != tc.valid {
				t.Errorf("valid=%t, error=%v", tc.valid, err)
			}
		})
	}
}
