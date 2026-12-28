// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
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

func (f *fakeSender) SendScan(_ context.Context, key string, body []byte) (string, error) {
	f.calls++
	f.key, f.body = key, body

	if f.err != nil {
		return "", f.err
	}

	return "scn_01jd3m9x7k2q4w8e6r5t1y0v9z", nil
}

// fakeQueue records what the scan upload queues.
type fakeQueue struct{ items []controlclient.ScanUpload }

func (f *fakeQueue) Put(_ context.Context, u controlclient.ScanUpload) ([]string, error) {
	f.items = append(f.items, u)
	return nil, nil
}

// enrolledHome writes the enrolment of loginDeviceFixture (organisation acme at https://example.com) into
// dir/.secruna and returns that directory.
func enrolledHome(t *testing.T, dir string) string {
	t.Helper()

	home := filepath.Join(dir, ".secruna")
	dev := loginDeviceFixture(t)
	dev.OrgName = "acme"

	if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
		t.Fatal(err)
	}
	setChoiceMembership(t.Context(), t, home, dev)

	return home
}

func TestUploadFlagsAndEnrolment(t *testing.T) {
	enrolled := enrolledHome(t, t.TempDir())

	for _, tc := range []struct {
		name  string
		args  []string
		home  string
		usage bool
	}{
		{"no flag, not enrolled", nil, t.TempDir(), false},
		{"no-upload, not enrolled", []string{"--no-upload"}, t.TempDir(), false},
		{"upload, not enrolled", []string{"--upload"}, t.TempDir(), true},
		{"upload-required, not enrolled", []string{"--upload-required"}, t.TempDir(), true},
		{"upload, no home", []string{"--upload"}, "", true},
		{"upload-required alone, enrolled", []string{"--upload-required"}, enrolled, false},
		{"upload, enrolled", []string{"--upload"}, enrolled, false},
		{"upload and required, enrolled", []string{"--upload", "--upload-required"}, enrolled, false},
		{"upload and no-upload, enrolled", []string{"--upload", "--no-upload"}, enrolled, true},
		{"upload and no-upload, not enrolled", []string{"--upload", "--no-upload"}, t.TempDir(), true},
		{"upload-required and no-upload", []string{"--upload-required", "--no-upload"}, enrolled, true},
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

// TestUploadPlan is the decision of ADR 0033 item 2 for each case before anything is sent: not enrolled sends
// nothing and says nothing; --upload and --upload-required send whatever the setting; --no-upload and --staged
// skip the automatic upload; control.scan_upload off skips it with the header line; an unreadable config.yaml
// sends nothing (fail closed: the user's opt-out cannot be read).
func TestUploadPlan(t *testing.T) {
	dir := t.TempDir()
	on := enrolledHome(t, filepath.Join(dir, "on"))
	off := enrolledHome(t, filepath.Join(dir, "off"))
	broken := enrolledHome(t, filepath.Join(dir, "broken"))

	for home, text := range map[string]string{off: "control:\n  scan_upload: off\n", broken: "control: [\n"} {
		if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name         string
		uf           uploadFlags
		staged       bool
		home         string
		mode, header string
	}{
		{"not enrolled", uploadFlags{}, false, filepath.Join(dir, "none"), "", ""},
		{"not enrolled, no-upload", uploadFlags{noUpload: true}, false, filepath.Join(dir, "none"), "", ""},
		{"enrolled", uploadFlags{}, false, on, uploadAutomatic, ""},
		{"enrolled, no-upload", uploadFlags{noUpload: true}, false, on, uploadOff, ""},
		{"enrolled, staged", uploadFlags{}, true, on, uploadOff, ""},
		{"enrolled, staged, upload", uploadFlags{upload: true}, true, on, uploadExplicit, ""},
		{"setting off", uploadFlags{}, false, off, uploadOff, "not uploaded: turned off (secruna config)"},
		{"setting off, upload", uploadFlags{upload: true}, false, off, uploadExplicit, ""},
		{"setting off, upload-required", uploadFlags{required: true}, false, off, uploadExplicit, ""},
		{"config unreadable", uploadFlags{}, false, broken, uploadOff, "not uploaded: config.yaml cannot be read (secruna config)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := planUpload(t.Context(), tc.uf, tc.staged, tc.home)
			if p.Mode != tc.mode || p.Header != tc.header {
				t.Errorf("plan %+v, want mode %q header %q", p, tc.mode, tc.header)
			}
		})
	}
}

// stateAnswer is the complete answer of Control to a device-state report.
const stateAnswer = `{"received_at":"2026-12-14T10:00:00.000Z","min_guard_version":"0.1.0","outdated":false,"revoked":false,"server_time":"2026-12-14T10:00:00.000Z"}`

// fakeControl answers POST /v1/device/scans like Control (201 with an scn_ id) unless fail is set, and the
// fetches of secruna sync with 304 and its device-state report with 200; it counts the scan uploads.
type fakeControl struct {
	mu    sync.Mutex
	scans []string // Idempotency-Key of each scan upload
	fail  func(*http.Request) (*http.Response, error)
}

func (f *fakeControl) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	h := http.Header{"Date": {uploadNow.Format(http.TimeFormat)}, "Content-Type": {"application/json"}}
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}

	switch r.URL.Path {
	case "/v1/device/scans":
		f.scans = append(f.scans, r.Header.Get("Idempotency-Key"))
		if f.fail != nil {
			return f.fail(r)
		}

		return reply(201, `{"id":"scn_01jd3m9x7k2q4w8e6r5t1y0v9z","received_at":"2026-12-14T10:00:00Z","findings":1}`)
	case "/v1/device/membership", "/v1/device/bundle":
		return reply(304, "")
	case "/v1/device/state":
		return reply(200, stateAnswer)
	}

	return reply(404, `{"code":"not_found"}`)
}

// uploadNow is the fake clock of the upload tests.
var uploadNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) //nolint:gochecknoglobals // immutable test data

// scanWith runs secruna scan in-process with the home directory dir (HOME) and Control replaced by control.
func scanWith(t *testing.T, dir string, control http.RoundTripper, timeout time.Duration, args ...string) (int, string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

	ctx := withUploadDeps(t.Context(), uploadDeps{
		now: func() time.Time { return uploadNow }, rand: bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)),
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
		},
		transport: control, timeout: timeout,
	})

	var stdout, stderr bytes.Buffer
	code := Run(ctx, append([]string{"scan", "--fail-on", "high", "--today", "2026-12-14"}, args...), &stdout, &stderr, Build{Version: "v0.1.0"})

	return code, stderr.String()
}

// uploadRepo is a git work tree whose .mcp.json starts an unpinned package.
func uploadRepo(t *testing.T) string {
	t.Helper()

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(`{"mcpServers":{"files":{"command":"npx","args":["-y","example-files-server"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	return repo
}

func queued(t *testing.T, home string) []string {
	t.Helper()

	ids, err := controlclient.ScanQueue{Home: home, Now: func() time.Time { return uploadNow }}.Items(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	return ids
}

// TestScanAutomaticUpload runs secruna scan against a fake Control for each row of ADR 0033 item 2 (FR-4.19,
// NFR-1.4): an enrolled device uploads without a flag and prints the header line; --no-upload, the setting off,
// --staged and a device that is not enrolled send nothing; --upload overrides the setting and --staged;
// --upload --no-upload exits 2;
// a failed upload keeps the scan's exit code (exit 3 with --upload-required) and is queued.
func TestScanAutomaticUpload(t *testing.T) {
	repo := uploadRepo(t)
	// Give --staged a real index and loose blob, isolated from the user's Git settings.
	for _, args := range [][]string{{"init", "--template=", "--initial-branch=main", "--object-format=sha1"}, {"add", ".mcp.json"}} {
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + repo, "USERPROFILE=" + repo, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("prepare indexed repository: %v: %s", err, out)
		}
	}
	t.Setenv("GIT_INDEX_FILE", "")

	// The scan's own exit code, from a device that is not enrolled.
	want, _ := scanWith(t, t.TempDir(), &fakeControl{}, time.Second, repo)
	if want != ExitOK && want != ExitFindings {
		t.Fatalf("baseline scan exit %d", want)
	}
	if staged, stderr := scanWith(t, t.TempDir(), &fakeControl{}, time.Second, "--staged", repo); staged != want {
		t.Fatalf("staged baseline exit %d, want %d; stderr %q", staged, want, stderr)
	}

	refused := func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") }

	for _, tc := range []struct {
		name     string
		enrolled bool
		setting  string
		args     []string
		fail     bool
		code     int // -1: the scan's own code
		sent     int
		queued   int
		stderr   string
	}{
		{"not enrolled", false, "", nil, false, -1, 0, 0, ""},
		{"not enrolled, upload", false, "", []string{"--upload"}, false, ExitUsage, 0, 0, "--upload needs an enrolled device"},
		{"enrolled", true, "", nil, false, -1, 1, 0, "uploaded to acme (example.com) as scn_01jd3m9x7k2q4w8e6r5t1y0v9z\n"},
		{"enrolled, setting on", true, "on", nil, false, -1, 1, 0, "uploaded to acme (example.com) as scn_"},
		{"enrolled, no-upload", true, "", []string{"--no-upload"}, false, -1, 0, 0, ""},
		{"enrolled, staged", true, "", []string{"--staged"}, false, -1, 0, 0, ""},
		{"enrolled, staged, upload", true, "", []string{"--staged", "--upload"}, false, -1, 1, 0, "uploaded to acme (example.com) as scn_"},
		{"upload and no-upload", true, "", []string{"--upload", "--no-upload"}, false, ExitUsage, 0, 0, "exclude each other"},
		{"setting off", true, "off", nil, false, -1, 0, 0, "not uploaded: turned off (secruna config)"},
		{"setting off, upload", true, "off", []string{"--upload"}, false, -1, 1, 0, "uploaded to acme (example.com) as scn_"},
		{"setting off, upload-required", true, "off", []string{"--upload-required"}, false, -1, 1, 0, "uploaded to acme (example.com) as scn_"},
		{"staged, upload-required", true, "", []string{"--staged", "--upload-required"}, false, -1, 1, 0, "uploaded to acme (example.com) as scn_"},
		{"upload fails", true, "", nil, true, -1, 1, 1, "queued for the next secruna sync"},
		{"upload-required fails", true, "", []string{"--upload-required"}, true, ExitInternal, 1, 1, "not uploaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			home := filepath.Join(dir, ".secruna")

			if tc.enrolled {
				enrolledHome(t, dir)
			}

			if tc.setting != "" {
				if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: "+tc.setting+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			control := &fakeControl{}
			if tc.fail {
				control.fail = refused
			}

			code, stderr := scanWith(t, dir, control, time.Second, append(tc.args, repo)...)
			if wantCode := map[bool]int{true: want, false: tc.code}[tc.code == -1]; code != wantCode {
				t.Errorf("exit %d, want %d; stderr %q", code, wantCode, stderr)
			}

			if len(control.scans) != tc.sent {
				t.Errorf("%d uploads reached Control, want %d", len(control.scans), tc.sent)
			}

			if got := queued(t, home); len(got) != tc.queued {
				t.Errorf("%d items queued, want %d", len(got), tc.queued)
			}

			if tc.stderr == "" && strings.Contains(stderr, "upload") || !strings.Contains(stderr, tc.stderr) {
				t.Errorf("stderr %q, want %q", stderr, tc.stderr)
			}

			if strings.Contains(stderr, "connection refused") {
				t.Errorf("stderr echoes the transport error: %q", stderr)
			}
		})
	}
}

// TestScanDefaultTransportTimeout leaves the upload transport unset, so changing
// the production wiring to the general device client's longer timeout fails.
func TestScanDefaultTransportTimeout(t *testing.T) {
	home := enrolledHome(t, t.TempDir())
	resolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = resolver })
	// Load the process-wide resolver configuration outside the bubble first: created inside it, its channel would
	// crash any later test that resolves a name outside a bubble, so the outcome would depend on test order.
	offline := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no network in unit tests")
	}}
	_, _ = offline.LookupHost(t.Context(), "upload.example.invalid")
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	synctest.Test(t, func(t *testing.T) {
		u := deviceUploadRun(t.Context(), uploadPlan{Mode: uploadAutomatic}, false, home, Build{Version: "v0.1.0"}, nil, uploadDeps{
			now: func() time.Time { return uploadNow },
			key: func(context.Context) (ed25519.PrivateKey, error) {
				return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
			},
		})
		if u.Sender == nil {
			t.Fatal("missing production sender")
		}
		start := time.Now()
		_, err := sendWithin(t.Context(), u, "019ac338-3d00-7000-8000-000000000001", []byte{0x1f, 0x8b})
		if err == nil {
			t.Fatal("stalled lookup did not fail the upload")
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("default upload connect elapsed %v, want 3s", elapsed)
		}
	})
}

// TestMCPScanNeverUploads: the scans of secruna mcp serve (the flags its scan_path tool uses, without the scan
// command) send nothing from an enrolled device; the same flags through the scan command upload (ADR 0033
// item 2, NFR-1.4).
func TestMCPScanNeverUploads(t *testing.T) {
	repo := uploadRepo(t)
	dir := t.TempDir()
	enrolledHome(t, dir)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)

	for _, command := range []bool{false, true} {
		control := &fakeControl{}
		ctx := withUploadDeps(t.Context(), uploadDeps{
			now: func() time.Time { return uploadNow }, rand: bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)),
			key: func(context.Context) (ed25519.PrivateKey, error) {
				return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
			},
			transport: control, timeout: time.Second,
		})
		sf := scanFlags{paths: []string{repo}, scope: "repo", failOn: "high", deterministic: true, ignoreRepoConf: true, quiet: true, outputArgs: []string{"json"}, command: command}
		if err := checkScanFlags(&sf); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if code := runScan(ctx, &sf, &out, io.Discard, Build{Version: "v0.1.0"}); code > ExitFindings || out.Len() == 0 {
			t.Fatalf("command %v: exit %d, %d bytes", command, code, out.Len())
		}

		if want := map[bool]int{false: 0, true: 1}[command]; len(control.scans) != want {
			t.Errorf("command %v: %d uploads, want %d", command, len(control.scans), want)
		}
	}
}

// TestScanBlackholedControlThenSync: with Control blackholed the inline attempt ends at its total timeout, the
// scan exits with its own code and one item is queued; the next secruna sync, after its fetches, delivers it
// (201) and empties the queue (FR-4.19, guard-runtime §14.8). The production timeout is 15 s.
func TestScanBlackholedControlThenSync(t *testing.T) {
	if got := deviceUploadRun(t.Context(), uploadPlan{Mode: uploadAutomatic}, false, "", Build{}, nil, uploadDeps{}).Timeout; got != controlclient.ScanTotalTimeout {
		t.Fatalf("inline upload timeout %v, want %v", got, controlclient.ScanTotalTimeout)
	}

	repo := uploadRepo(t)
	want, _ := scanWith(t, t.TempDir(), &fakeControl{}, time.Second, repo)

	dir := t.TempDir()
	home := enrolledHome(t, dir)

	blackhole := &fakeControl{fail: func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done() // never answers: only the deadline ends the attempt
		return nil, r.Context().Err()
	}}

	code, stderr := scanWith(t, dir, blackhole, 50*time.Millisecond, repo)
	if code != want || !strings.Contains(stderr, "queued for the next secruna sync") {
		t.Fatalf("blackholed: exit %d (want %d), stderr %q", code, want, stderr)
	}

	items := queued(t, home)
	if len(items) != 1 || len(blackhole.scans) != 1 || items[0] != blackhole.scans[0] {
		t.Fatalf("queued %v, attempted %v", items, blackhole.scans)
	}

	control := &fakeControl{}
	ctx := withSyncDeps(t.Context(), syncDeps{
		now: func() time.Time { return uploadNow }, jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
		},
		transport: control,
	})

	var stdout, errs bytes.Buffer
	if code := Run(ctx, []string{"sync", "--home", home, "--reason", "manual"}, &stdout, &errs, Build{Version: "v0.1.0"}); code != ExitOK {
		t.Fatalf("sync exit %d: %s", code, errs.String())
	}

	if len(control.scans) != 1 || control.scans[0] != items[0] {
		t.Fatalf("sync sent %v, want the queued %v", control.scans, items)
	}

	if got := queued(t, home); len(got) != 0 {
		t.Fatalf("the queue is not empty after sync: %v", got)
	}

	// A sync that cannot deliver keeps the item and exits 1.
	if _, err := (controlclient.ScanQueue{Home: home, Now: func() time.Time { return uploadNow }}).Put(t.Context(), controlclient.ScanUpload{
		ClientScanID: items[0], Gzip: []byte{0x1f, 0x8b, 0},
	}); err != nil {
		t.Fatal(err)
	}

	control.fail = func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") }
	if code := Run(ctx, []string{"sync", "--home", home, "--reason", "manual"}, &stdout, &errs, Build{Version: "v0.1.0"}); code != ExitFindings {
		t.Fatalf("undelivered queue: sync exit %d", code)
	}

	if got := queued(t, home); len(got) != 1 {
		t.Fatalf("the undelivered item left the queue: %v", got)
	}
}

// TestSyncSendsScanQueueWhateverTheStateReport: the device-state report and the scan uploads are independent
// requests, so a state report that Control refuses (400) still lets the queue drain; sync exits 1 and names the
// state failure. A revoked device sends no queued scan and keeps the queue (FR-4.19, guard-runtime §14.8).
func TestSyncSendsScanQueueWhateverTheStateReport(t *testing.T) {
	for _, tc := range []struct {
		name      string
		path      string
		reply     string
		status    int
		delivered bool
	}{
		{"state refused", "/v1/device/state", `{"code":"bad_request"}`, 400, true},
		{"device revoked", "/v1/device/membership", `{"code":"device.revoked"}`, 403, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enrolledHome(t, t.TempDir())
			id, err := newUUIDv7(uploadNow, bytes.NewReader(bytes.Repeat([]byte{0xa5}, 16)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (controlclient.ScanQueue{Home: home, Now: func() time.Time { return uploadNow }}).Put(t.Context(), controlclient.ScanUpload{
				ClientScanID: id, Gzip: []byte{0x1f, 0x8b, 0},
			}); err != nil {
				t.Fatal(err)
			}

			control := &fakeControl{}
			transport := syncRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tc.path {
					h := http.Header{"Date": {uploadNow.Format(http.TimeFormat)}, "Content-Type": {"application/problem+json"}}
					return &http.Response{StatusCode: tc.status, Header: h, Body: io.NopCloser(strings.NewReader(tc.reply)), Request: r}, nil
				}
				return control.RoundTrip(r)
			})
			ctx := withSyncDeps(t.Context(), syncDeps{
				now: func() time.Time { return uploadNow }, jitter: func() float64 { return 0 },
				key: func(context.Context) (ed25519.PrivateKey, error) {
					return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
				},
				transport: transport,
			})

			var stdout, errs bytes.Buffer
			if code := Run(ctx, []string{"sync", "--home", home, "--reason", "manual"}, &stdout, &errs, Build{Version: "v0.1.0"}); code != ExitFindings {
				t.Fatalf("sync exit %d, want %d: %s", code, ExitFindings, errs.String())
			}

			if tc.delivered {
				if len(control.scans) != 1 || control.scans[0] != id || len(queued(t, home)) != 0 {
					t.Fatalf("sent %v, left %v; want the queued item delivered", control.scans, queued(t, home))
				}
				if !strings.Contains(errs.String(), "400") {
					t.Fatalf("the state failure is not reported: %q", errs.String())
				}
				return
			}
			if len(control.scans) != 0 || len(queued(t, home)) != 1 {
				t.Fatalf("revoked: sent %v, left %v; want nothing sent and the item kept", control.scans, queued(t, home))
			}
		})
	}
}

// TestScanQueueDue: the queue is sent after any sync outcome except another running sync, a revoked device, an
// unverifiable held membership, or a held membership that is no longer valid.
func TestScanQueueDue(t *testing.T) {
	home := enrolledHome(t, t.TempDir())
	if !scanQueueDue(t.Context(), home, uploadNow, errors.New("controlclient: HTTP status 400")) {
		t.Fatal("a failed state report held back the scan queue")
	}
	for _, err := range []error{controlclient.ErrSyncBusy, controlclient.ErrRevoked} {
		if scanQueueDue(t.Context(), home, uploadNow, errors.Join(errors.New("x"), err)) {
			t.Fatalf("the queue is due after %v", err)
		}
	}

	held := enforcedHome(t, t.TempDir(), "user_choice", false)
	h, err := controlclient.ReadHeld(t.Context(), held)
	if err != nil || h.Membership == nil {
		t.Fatalf("held membership: %v", err)
	}
	until, err := time.Parse(time.RFC3339Nano, h.Membership.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	if !scanQueueDue(t.Context(), held, until.Add(-time.Minute), nil) {
		t.Fatal("a valid membership held back the scan queue")
	}
	if scanQueueDue(t.Context(), held, until, nil) {
		t.Fatal("the queue is due under an expired membership")
	}

	forged := enforcedHome(t, t.TempDir(), "user_choice", false)
	forgeMembership(t, forged, "user_choice", false)
	if scanQueueDue(t.Context(), forged, uploadNow, nil) {
		t.Fatal("the queue is due under an unverifiable membership")
	}
}

// TestHomeVariableNamesOneHome: with $SECRUNA_HOME outside the home directory, secruna config, scan and sync use
// that one directory: the opt-out written by config stops the upload of the scan, a failed upload is queued there
// and secruna sync without --home delivers it. The enrolment in ~/.secruna is not used.
func TestHomeVariableNamesOneHome(t *testing.T) {
	repo := uploadRepo(t)
	user, other := t.TempDir(), t.TempDir()
	unused := enrolledHome(t, user)
	home := enrolledHome(t, other)
	t.Setenv("SECRUNA_HOME", home)
	before := treeDigest(t, unused)

	control := &fakeControl{fail: func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: connection refused") }}
	if _, stderr := scanWith(t, user, control, time.Second, repo); len(control.scans) != 1 || len(queued(t, home)) != 1 {
		t.Fatalf("%d uploads, queue %v; want one attempt queued in $SECRUNA_HOME; stderr %q", len(control.scans), queued(t, home), stderr)
	}

	control = &fakeControl{}
	ctx := withSyncDeps(t.Context(), syncDeps{
		now: func() time.Time { return uploadNow }, jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
		},
		transport: control,
	})
	if code, _, stderr := runCLI(ctx, t, "sync"); code != ExitOK || len(control.scans) != 1 || len(queued(t, home)) != 0 {
		t.Fatalf("sync exit %d, %d uploads, queue %v: %s", code, len(control.scans), queued(t, home), stderr)
	}

	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "off"); code != ExitOK {
		t.Fatalf("config set: exit %d: %s", code, stderr)
	}
	control = &fakeControl{}
	if _, stderr := scanWith(t, user, control, time.Second, repo); len(control.scans) != 0 || !strings.Contains(stderr, "not uploaded: turned off (secruna config)") {
		t.Fatalf("%d uploads after the opt-out; stderr %q", len(control.scans), stderr)
	}
	if diff := cmp.Diff(before, treeDigest(t, unused)); diff != "" {
		t.Errorf("~/.secruna changed (-before +after):\n%s", diff)
	}
}

// TestSecrunaHome: $SECRUNA_HOME, else ~/.secruna, always absolute: hooks and the scheduled sync register it.
func TestSecrunaHome(t *testing.T) {
	user := t.TempDir()
	t.Setenv("HOME", user)
	t.Setenv("USERPROFILE", user)
	t.Chdir(t.TempDir())
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for variable, want := range map[string]string{
		"":                             filepath.Join(user, ".secruna"),
		filepath.Join(user, "secruna"): filepath.Join(user, "secruna"),
		"relative":                     filepath.Join(wd, "relative"),
	} {
		t.Setenv("SECRUNA_HOME", variable)
		if got := secrunaHome(); got != want {
			t.Errorf("SECRUNA_HOME=%q: %q, want %q", variable, got, want)
		}
	}
}

// TestGuardRequiredInDefaultHome: a $SECRUNA_HOME that points away from an enrolment in ~/.secruna whose
// organisation requires Guard, or whose settings cannot be verified, does not lift the refusal of guard remove,
// and it does not lock the uploads or the configuration of the other home.
func TestGuardRequiredInDefaultHome(t *testing.T) {
	user := statusHome(t)
	home := enforcedHome(t, user, "enforced", true)
	other := filepath.Join(t.TempDir(), "other")
	t.Setenv("SECRUNA_HOME", other)

	remove := func() (int, string, int) {
		term := &scriptTerm{answers: []string{"{code}"}}
		var stdout, stderr bytes.Buffer
		code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(term, true), false), nil, &stdout, &stderr)
		return code, stderr.String(), len(term.prompts)
	}
	if code, stderr, prompts := remove(); code != ExitUsage || prompts != 0 || !strings.Contains(stderr, requiredText) {
		t.Errorf("Guard required in ~/.secruna: exit %d, %d prompts, stderr %q", code, prompts, stderr)
	}
	forgeMembership(t, home, "enforced", false)
	if code, stderr, prompts := remove(); code != ExitUsage || prompts != 0 || !strings.Contains(stderr, unverified) {
		t.Errorf("unverified settings in ~/.secruna: exit %d, %d prompts, stderr %q", code, prompts, stderr)
	}
	if e := readEnforcement(t.Context(), other); e.Unverified || e.Uploads || e.Guard {
		t.Errorf("the settings of ~/.secruna apply to another home: %+v", e)
	}
	setMembership(t, home, "enforced", false)
	if _, stderr, prompts := remove(); prompts == 0 || strings.Contains(stderr, "your organisation") {
		t.Errorf("Guard not required: %d prompts, stderr %q", prompts, stderr)
	}
}

// TestSyncDryRunListsQueuedScans: secruna sync --dry-run --show lists the queued scan uploads after the other
// requests, with the uncompressed body that the next sync sends, and changes nothing. A device whose held
// membership has expired sends no queued scan, and none is listed.
func TestSyncDryRunListsQueuedScans(t *testing.T) {
	home := enrolledHome(t, t.TempDir())
	q := controlclient.ScanQueue{Home: home, Now: func() time.Time { return uploadNow }}
	var want []string
	for i := range 2 {
		id, err := newUUIDv7(uploadNow.Add(time.Duration(i)*time.Second), bytes.NewReader(bytes.Repeat([]byte{0xa5}, 16)))
		if err != nil {
			t.Fatal(err)
		}
		body := `{"client_scan_id":"` + id + `","scan":{"title":"a <b> & c"}}`
		want = append(want, body)
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		_, _ = io.WriteString(zw, body)
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Put(t.Context(), controlclient.ScanUpload{ClientScanID: id, Gzip: gz.Bytes()}); err != nil {
			t.Fatal(err)
		}
	}

	now := uploadNow
	var sent []string
	control := &fakeControl{}
	ctx := withSyncDeps(t.Context(), syncDeps{
		now: func() time.Time { return now }, jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil
		},
		transport: syncRoundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/v1/device/scans" {
				zr, err := gzip.NewReader(r.Body)
				if err != nil {
					return nil, err
				}
				body, err := io.ReadAll(zr)
				if err != nil {
					return nil, err
				}
				sent = append(sent, string(body))
			}
			return control.RoundTrip(r)
		}),
	})
	listed := func() (scans []string, others int) {
		t.Helper()
		before := treeDigest(t, home)
		code, stdout, stderr := runCLI(ctx, t, "sync", "--home", home, "--dry-run", "--show")
		if code != ExitOK || strings.Count(stdout, "\n") != 1 {
			t.Fatalf("dry run exit %d: %s%s", code, stdout, stderr)
		}
		if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
			t.Errorf("the dry run changed a file (-before +after):\n%s", diff)
		}
		var doc struct {
			Requests []struct {
				Method, Path string
				Body         json.RawMessage
			}
		}
		if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
			t.Fatal(err)
		}
		for _, r := range doc.Requests {
			switch {
			case r.Method == "POST" && r.Path == "/v1/device/scans":
				scans = append(scans, string(r.Body))
			case len(scans) > 0:
				t.Errorf("%s %s is listed after a scan upload", r.Method, r.Path)
			default:
				others++
			}
		}
		return scans, others
	}

	got, others := listed()
	if diff := cmp.Diff(want, got); diff != "" || others == 0 {
		t.Fatalf("listed scan uploads (-want +got), after %d other requests:\n%s", others, diff)
	}
	if len(sent) != 0 || len(control.scans) != 0 {
		t.Fatal("the dry run sent a scan")
	}
	now = time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC)
	if got, _ := listed(); len(got) != 0 {
		t.Errorf("listed under an expired membership: %v", got)
	}
	now = uploadNow
	if code, _, stderr := runCLI(ctx, t, "sync", "--home", home); code != ExitOK {
		t.Fatalf("sync exit %d: %s", code, stderr)
	}
	if diff := cmp.Diff(want, sent); diff != "" {
		t.Errorf("sent scan uploads (-listed +sent):\n%s", diff)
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
		Plan:     uploadPlan{Mode: uploadExplicit},
		Required: required,
		Fields:   func(id string) []string { return map[string][]string{"SCN-502": {"server"}}[id] },
		Sender:   s,
		Now:      func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) },
		Rand:     bytes.NewReader(bytes.Repeat([]byte{0xa5}, 64)),
		Org:      "acme", Host: "example.com",
		Timeout: time.Second,
	}
}

func TestFinishUploadSendsProjection(t *testing.T) {
	s := &fakeSender{}

	var stderr bytes.Buffer
	if code := finishUpload(t.Context(), testRun(s, false), uploadTestResult(t), ExitFindings, &stderr); code != ExitFindings {
		t.Fatalf("exit code %d, want the scan's %d; stderr %s", code, ExitFindings, stderr.String())
	}

	if s.calls != 1 || stderr.String() != "uploaded to acme (example.com) as scn_01jd3m9x7k2q4w8e6r5t1y0v9z\n" {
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
		queued   int
		warning  string
	}{
		{"send fails", uploadTestResult(t), &fakeSender{err: errors.New("x")}, false, false, ExitOK, 1, 1, "queued"},
		{"send fails, required", uploadTestResult(t), &fakeSender{err: errors.New("x")}, false, true, ExitInternal, 1, 1, "not uploaded"},
		{"refused for good", uploadTestResult(t), &fakeSender{err: controlclient.ErrScanRejected}, false, false, ExitOK, 1, 0, "not uploaded"},
		{"too large", big, &fakeSender{}, false, false, ExitOK, 0, 0, "fewer units"},
		{"too large, required", big, &fakeSender{}, false, true, ExitInternal, 0, 0, "fewer units"},
		{"too large compressed", uploadTestResult(t), &fakeSender{err: controlclient.ErrScanTooLarge}, false, false, ExitOK, 1, 0, "fewer units"},
		{"too large compressed, required", uploadTestResult(t), &fakeSender{err: controlclient.ErrScanTooLarge}, false, true, ExitInternal, 1, 0, "fewer units"},
		{"no device client", uploadTestResult(t), nil, true, true, ExitInternal, 0, 0, "not uploaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s scanSender = tc.sender
			if tc.nilSend {
				s = nil
			}

			q := &fakeQueue{}
			u := testRun(s, tc.required)
			u.Queue = q

			var stderr bytes.Buffer
			if code := finishUpload(t.Context(), u, tc.res, ExitOK, &stderr); code != tc.want {
				t.Errorf("exit code %d, want %d", code, tc.want)
			}

			if tc.sender != nil && tc.sender.calls != tc.calls {
				t.Errorf("calls %d, want %d", tc.sender.calls, tc.calls)
			}

			if len(q.items) != tc.queued {
				t.Errorf("queued %d, want %d", len(q.items), tc.queued)
			}

			if !strings.Contains(stderr.String(), tc.warning) || strings.Contains(stderr.String(), "x\n") {
				t.Errorf("stderr %q, want a warning with %q", stderr.String(), tc.warning)
			}
		})
	}

	s := &fakeSender{}
	if code := finishUpload(t.Context(), uploadRun{Sender: s, Plan: uploadPlan{Mode: uploadOff}}, uploadTestResult(t), ExitFindings, io.Discard); code != ExitFindings || s.calls != 0 {
		t.Errorf("upload off: exit %d, calls %d", code, s.calls)
	}
}
