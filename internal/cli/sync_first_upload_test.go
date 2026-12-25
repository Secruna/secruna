// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// strictControl answers like Control for a device that just enrolled into an organisation that never
// published a policy: membership and bundle unchanged (304), and every event batch checked as ingest does
// (the envelope's chain_id against the chain_id pattern of event-v1, every record against event-v1 and its
// id decoded as 128 bits), refused whole with 400 events.invalid otherwise.
type strictControl struct {
	mu      sync.Mutex
	chain   *regexp.Regexp
	batches []json.RawMessage
	reports []controlclient.DeviceState
	refused int
}

func (c *strictControl) RoundTrip(r *http.Request) (*http.Response, error) {
	respond := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	}
	switch r.URL.Path {
	case "/v1/device/membership", "/v1/device/bundle":
		return respond(304, nil)
	case "/v1/device/state":
		var report controlclient.DeviceState
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.reports = append(c.reports, report)
		c.mu.Unlock()
		return respond(200, []byte(stateAnswer))
	case "/v1/device/events":
	default:
		return respond(404, []byte(`{"code":"not_found"}`))
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.batches = append(c.batches, body)
	var b struct {
		ChainID string            `json:"chain_id"`
		LastSeq int64             `json:"last_seq"`
		Records []json.RawMessage `json:"records"`
	}
	ok := json.Unmarshal(body, &b) == nil && c.chain.MatchString(b.ChainID)
	for _, rec := range b.Records {
		var id struct {
			ID string `json:"id"`
		}
		// ingest persists each record under its id decoded as 128 bits (conventions §3) and refuses the
		// batch when it does not decode.
		ok = ok && schema.Validate("event-v1", rec) == nil && json.Unmarshal(rec, &id) == nil && event.ValidID(id.ID)
	}
	if !ok {
		c.refused++
		return respond(400, []byte(`{"status":400,"code":"events.invalid"}`))
	}
	ack, _ := json.Marshal(map[string]any{"accepted": len(b.Records), "duplicates": 0, "acknowledged_through_seq": b.LastSeq, "acknowledged_through_hash": "", "chain_status": "continuous", "server_time": "2026-12-13T10:00:00.000Z"})
	return respond(200, ack)
}

// eventChainPattern is the chain_id pattern of the embedded event schema.
func eventChainPattern(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, _ := schema.Source("event-v1")
	var s struct {
		Properties map[string]struct {
			Pattern string `json:"pattern"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil || s.Properties["chain_id"].Pattern == "" {
		t.Fatalf("event-v1 chain_id pattern: %v", err)
	}
	return regexp.MustCompile(s.Properties["chain_id"].Pattern)
}

// conformanceKeySet is the key set of the shared bundle vectors, the one a device pins at enrolment.
func conformanceKeySet(t *testing.T) json.RawMessage {
	t.Helper()
	f, err := os.Open("../../testdata/conformance/bundle-verify.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		var v struct {
			ID     string          `json:"id"`
			KeySet json.RawMessage `json:"keyset"`
		}
		if json.Unmarshal(sc.Bytes(), &v) == nil && v.ID == "BV-01" {
			return v.KeySet
		}
	}
	t.Fatal("BV-01 absent")
	return nil
}

// retainConformanceSettings supplies the signed settings snapshot from an earlier accepted sync.
// Its expiry does not discard the organisation's last verified settings.
func retainConformanceSettings(t *testing.T, home string) {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/conformance/bundle-verify.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		var v struct {
			ID       string          `json:"id"`
			Envelope json.RawMessage `json:"envelope"`
		}
		if json.Unmarshal(line, &v) == nil && v.ID == "BV-04" {
			if err := os.WriteFile(filepath.Join(home, "control", "settings.dsse.json"), v.Envelope, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := controlclient.ReadOrgSettings(t.Context(), home); err != nil {
				t.Fatalf("retained settings: %v", err)
			}
			return
		}
	}
	t.Fatal("BV-04 absent")
}

// TestApplyThenFirstSyncControlAccepts (INC-20261213-enrol): the owner's path through the real commands,
// guard apply then enrolment then the first secruna sync, with no policy published. Control accepts the
// first event batch: guard.applied is uploaded (not withheld) and its chain_id, the batch's chain_id and
// every record match event-v1. secruna 0.1.2 named the chain by 32 hex digits and got 400 events.invalid.
func TestApplyThenFirstSyncControlAccepts(t *testing.T) {
	dir, _ := guardHome(t, "observe", "2.1.327")
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("guard apply exit %d:\n%s", code, errs)
	}
	home := filepath.Join(dir, "home", ".secruna")
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: conformanceKeySet(t), Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-12-13T09:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	retainConformanceSettings(t, home)
	control := &strictControl{chain: eventChainPattern(t)}
	now := func() time.Time { return time.Now().UTC() }
	ctx := cli.WithSyncTransport(t.Context(), now, key, control)
	var stdout, stderr bytes.Buffer
	code := cli.Run(ctx, []string{"sync", "--home", home, "--reason", "login"}, &stdout, &stderr, cli.Build{Version: "0.1.3"})
	if code != cli.ExitOK || control.refused != 0 {
		t.Fatalf("first sync exit %d, %d batches refused; stderr:\n%s", code, control.refused, stderr.String())
	}
	if len(control.batches) == 0 || !strings.Contains(string(control.batches[0]), `"type":"guard.applied"`) {
		t.Fatalf("guard.applied was not uploaded; batches: %d", len(control.batches))
	}
	if len(control.reports) != 1 || control.reports[0].Logout || control.reports[0].SecrunaVersion != "0.1.3" ||
		len(control.reports[0].Clients) == 0 || !control.reports[0].Clients[0].Installed {
		t.Fatal("sync did not report the running version and installed client")
	}
}

// TestHookEventsThenFirstSyncControlAccepts (INC-20261213-enrol): guard apply, then the hook (the built secruna
// binary, as the client runs it) for twelve tool calls, then enrolment and the first secruna sync. Control
// accepts every batch and every record the hook wrote is uploaded, none withheld: each event id is a UUIDv7
// rendered as 128 bits. secruna 0.1.3 wrote random ids, three in four of which Control refused (400).
func TestHookEventsThenFirstSyncControlAccepts(t *testing.T) {
	bin := buildBinary(t) // before guardHome narrows PATH
	dir, _ := guardHome(t, "observe", "2.1.327")
	if code, _, errs := guardApply(t, "--client", "claude-code", "--yes"); code != cli.ExitOK {
		t.Fatalf("guard apply exit %d:\n%s", code, errs)
	}
	home := filepath.Join(dir, "home", ".secruna")
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		for _, ev := range []string{"PreToolUse", "PostToolUse"} {
			payload, _ := json.Marshal(map[string]any{
				"session_id": "s-e2e", "transcript_path": filepath.Join(dir, "t.jsonl"), "cwd": work, "hook_event_name": ev,
				"tool_name": "Bash", "tool_input": map[string]any{"command": "git status"}, "tool_use_id": "toolu_" + string(rune('a'+i)),
			})
			cmd := exec.CommandContext(t.Context(), bin, "guard", "hook", "--client", "claude-code", "--event", ev, "--home", home)
			cmd.Env = []string{"HOME=" + filepath.Join(dir, "home"), "SECRUNA_HOME=" + home}
			cmd.Stdin = bytes.NewReader(payload)
			if out, err := cmd.CombinedOutput(); err != nil {
				rf, _ := os.ReadFile(filepath.Join(home, "state", "runtime-failures.json"))
				logs, _ := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
				var tail []byte
				if len(logs) > 0 {
					tail, _ = os.ReadFile(logs[len(logs)-1])
				}
				lines := bytes.Split(bytes.TrimSpace(tail), []byte("\n"))
				t.Fatalf("hook %s %d: %v\n%s\nruntime failures: %s\nlast record: %s", ev, i, err, out, rf, lines[len(lines)-1])
			}
		}
	}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub, _ := key.Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: conformanceKeySet(t), Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-12-13T09:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	retainConformanceSettings(t, home)
	control := &strictControl{chain: eventChainPattern(t)}
	ctx := cli.WithSyncTransport(t.Context(), func() time.Time { return time.Now().UTC() }, key, control)
	var stdout, stderr bytes.Buffer
	if code := cli.Run(ctx, []string{"sync", "--home", home, "--reason", "login"}, &stdout, &stderr, cli.Build{Version: "0.1.4"}); code != cli.ExitOK || control.refused != 0 {
		t.Fatalf("first sync exit %d, %d batches refused; stderr:\n%s", code, control.refused, stderr.String())
	}
	var hooked, sent int
	for _, b := range control.batches {
		var batch struct {
			Records []struct {
				Type string `json:"type"`
			} `json:"records"`
			Skipped []json.RawMessage `json:"skipped"`
		}
		if err := json.Unmarshal(b, &batch); err != nil || len(batch.Skipped) != 0 {
			t.Fatalf("batch: %v, skipped %d", err, len(batch.Skipped))
		}
		for _, r := range batch.Records {
			sent++
			if r.Type == "guard.decision" || r.Type == "guard.outcome" {
				hooked++
			}
		}
	}
	if hooked < 24 {
		t.Fatalf("%d hook records uploaded (%d records in all), want at least 24", hooked, sent)
	}
}
