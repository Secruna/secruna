// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/controlclient/bundletest"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/schema"
)

// syncVectorEnvelopes returns the key set and the envelopes of the shared bundle vectors by id.
func syncVectorEnvelopes(t *testing.T) (json.RawMessage, map[string][]byte) {
	t.Helper()
	vectors := bundletest.Vectors(t, "../..")
	out := map[string][]byte{}
	for id, v := range vectors {
		out[id] = v.Envelope
	}
	return vectors["BV-01"].KeySet, out
}

// sealConformance signs v with the pinned key of the shared vectors.
func sealConformance(t *testing.T, payloadType string, v any) []byte {
	t.Helper()
	return bundletest.Seal(t, bundletest.PinnedKID, payloadType, v)
}

type syncRoundTrip func(*http.Request) (*http.Response, error)

func (f syncRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type statusPolicyJSON struct {
	Policy struct {
		PolicyHash      string  `json:"policy_hash"`
		Source          string  `json:"source"`
		BundleVersion   *int64  `json:"bundle_version"`
		BundleFetchedAt *string `json:"bundle_fetched_at"`
		Layers          []struct {
			Layer, Name, State string
		} `json:"layers"`
	} `json:"policy"`
}

// readStage returns the files of state/compiled: the index and the stage that secruna sync handed to the hook.
func readStage(t *testing.T, home string) map[string][]byte {
	t.Helper()
	dir := filepath.Join(home, "state", "compiled")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		if out[f.Name()], err = os.ReadFile(filepath.Join(dir, f.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// writeStage replaces the content of state/compiled with files.
func writeStage(t *testing.T, home string, files map[string][]byte) {
	t.Helper()
	dir := filepath.Join(home, "state", "compiled")
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSyncCommandBundleStatus runs secruna sync against a fake Control: a valid new bundle changes policy_hash in
// guard status and logs guard.policy.updated (FR-4.4); with Control unreachable for a day, guard status shows a
// bundle age of at least 24 hours and decisions still come from the held bundle (NFR-4.1).
func TestSyncCommandBundleStatus(t *testing.T) {
	keyset, envs := syncVectorEnvelopes(t)
	dir := statusHome(t)
	home := filepath.Join(dir, ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	var e struct{ Payload []byte }
	if err := json.Unmarshal(envs["BV-01"], &e); err != nil {
		t.Fatal(err)
	}
	var next bundle.Bundle
	if err := json.Unmarshal(e.Payload, &next); err != nil {
		t.Fatal(err)
	}
	next.BundleVersion = 13
	next.Rollout[0].Overlays = map[string]string{} // the payments stage without its overlay: another policy_hash
	v13 := sealConformance(t, bundle.BundlePayloadType, &next)

	var now time.Time
	bundleBody := envs["BV-01"]
	unreachable := false
	var reports []controlclient.DeviceState
	ctx := withSyncDeps(t.Context(), syncDeps{
		now:    func() time.Time { return now },
		jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			return ed25519.NewKeyFromSeed(make([]byte, 32)), nil
		},
		transport: syncRoundTrip(func(r *http.Request) (*http.Response, error) {
			if unreachable {
				return nil, errors.New("no route to host")
			}
			body := envs["BV-04"]
			switch r.URL.Path {
			case "/v1/device/state":
				data, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				if err := validateDeviceState(data); err != nil {
					t.Fatalf("device-state schema: %v", err)
				}
				var state controlclient.DeviceState
				if err := json.Unmarshal(data, &state); err != nil {
					t.Fatal(err)
				}
				reports = append(reports, state)
				body = []byte(stateAnswer)
			case "/v1/device/bundle":
				body = bundleBody
			case "/v1/device/events": // acknowledge each batch through its last record
				var batch struct {
					LastSeq int64 `json:"last_seq"`
				}
				if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
					return nil, err
				}
				body, _ = json.Marshal(map[string]any{"accepted": 1, "duplicates": 0, "acknowledged_through_seq": batch.LastSeq, "acknowledged_through_hash": "", "chain_status": "continuous"})
			}
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
		}),
	})
	runSync := func(at time.Time, reason string) int {
		t.Helper()
		now = at
		var stdout, stderr bytes.Buffer
		return Run(ctx, []string{"sync", "--home", home, "--reason", reason}, &stdout, &stderr, Build{Version: "0.1.0"})
	}
	status := func(at time.Time, args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := ExitOK
		cmd := guardStatusCommand(ctx, &stdout, &stderr, Build{Version: "0.1.0"}, &code, func() time.Time { return at })
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}
	policyOf := func(at time.Time) statusPolicyJSON {
		t.Helper()
		raw := status(at, "--json")
		if err := validateGuardStatus([]byte(raw)); err != nil {
			t.Fatalf("status JSON does not match its schema: %v\n%s", err, raw)
		}
		var s statusPolicyJSON
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	t0 := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	if code := runSync(t0, "login"); code != ExitOK {
		t.Fatalf("first sync exit %d", code)
	}
	if len(reports) != 1 || reports[0].Logout || reports[0].SecrunaVersion != "0.1.0" || reports[0].Clients == nil ||
		reports[0].Policy.BundleVersion == nil || *reports[0].Policy.BundleVersion != 12 {
		t.Fatalf("sync did not report current version, clients and held bundle: %d reports", len(reports))
	}
	// The command, not just its verification helper, publishes the stage consumed by the hook.
	var index struct {
		Held struct{ Bundle, Membership string }
	}
	rawIndex, err := os.ReadFile(filepath.Join(home, "state", "compiled", "index.json"))
	if err != nil || json.Unmarshal(rawIndex, &index) != nil || index.Held.Bundle == "" || index.Held.Membership == "" {
		t.Fatalf("sync did not stage verified policy for the hook: %v", err)
	}
	first := policyOf(t0.Add(time.Minute)).Policy
	if first.Source != "control" || first.BundleVersion == nil || *first.BundleVersion != 12 || first.BundleFetchedAt == nil || *first.BundleFetchedAt != "2026-11-22T15:00:00.000Z" {
		t.Fatalf("status after the first bundle = %+v", first)
	}

	// The first bundle has an overlay for the device's team: status lists both layers, as the hook applies them.
	const unconfirmed = "not confirmed as the bundle the hook uses; run secruna sync"
	if text := status(t0); strings.Contains(text, unconfirmed) || !strings.Contains(text, "layers        organisation ✓   team payments ✓   repository") {
		t.Fatalf("status text does not list the layers of the staged bundle:\n%s", text)
	}
	if l := first.Layers; len(l) != 4 || l[0].Layer != "org" || l[0].State != "active" || l[1].Layer != "team" || l[1].Name != "payments" || l[1].State != "active" {
		t.Fatalf("status JSON layers = %+v", l)
	}
	firstStage := readStage(t, home)

	bundleBody = v13
	t1 := t0.Add(10 * time.Minute)
	if code := runSync(t1, "manual"); code != ExitOK {
		t.Fatalf("second sync exit %d", code)
	}
	if len(reports) != 2 || reports[1].Policy.BundleVersion == nil || *reports[1].Policy.BundleVersion != 13 {
		t.Fatal("state report retained the old bundle version")
	}
	second := policyOf(t1).Policy
	if second.PolicyHash == first.PolicyHash || second.BundleVersion == nil || *second.BundleVersion != 13 {
		t.Fatalf("a valid new bundle did not change policy_hash: %+v then %+v", first, second)
	}
	updates := guardEvents(t, home, "guard.policy.updated")
	if len(updates) != 2 || updates[1].Lifecycle == nil || updates[1].Lifecycle.PolicyHash != second.PolicyHash || updates[1].Lifecycle.PreviousPolicyHash != first.PolicyHash {
		t.Fatalf("guard.policy.updated events = %+v", updates)
	}

	unreachable = true
	day := t1.Add(25 * time.Hour)
	if code := runSync(day, "timer"); code == ExitOK {
		t.Fatal("a sync with Control unreachable reported success")
	}
	offline := policyOf(day).Policy
	fetched, err := time.Parse(time.RFC3339Nano, *offline.BundleFetchedAt)
	if err != nil || day.Sub(fetched) < 24*time.Hour || offline.PolicyHash != second.PolicyHash || offline.Source != "control" {
		t.Fatalf("status after a day offline = %+v (%v)", offline, err)
	}
	if text := status(day); !strings.Contains(text, "bundle 13, fetched 1 d ago") || !strings.Contains(text, "last sync error") {
		t.Fatalf("status text does not show the Control state:\n%s", text)
	}
	// Sync staged this bundle for the hook: its organisation layer is in force. It has no overlay for the team.
	if text := status(day); strings.Contains(text, unconfirmed) || !strings.Contains(text, "layers        organisation ✓   repository") {
		t.Fatalf("status text does not list the layers the hook decides by:\n%s", text)
	}
	// With another bundle, a damaged stage or none in the cache of the hook, status does not present the layers
	// of the held bundle as in force.
	stage := readStage(t, home)
	damaged, changed := maps.Clone(stage), maps.Clone(stage)
	for name := range damaged {
		if strings.HasPrefix(name, "held-") {
			damaged[name] = []byte("{}")
			changed[name] = append(bytes.Clone(stage[name]), ' ') // the same documents, not the recorded bytes
		}
	}
	unrecorded, otherBundle := maps.Clone(stage), maps.Clone(stage)
	var recorded map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(stage["index.json"], &recorded), json.Unmarshal(stage["index.json"], &index)); err != nil {
		t.Fatal(err)
	}
	otherBundle["index.json"] = bytes.Replace(stage["index.json"], []byte(index.Held.Bundle), []byte("sha256:"+strings.Repeat("0", 64)), 1)
	delete(recorded, "held")
	if unrecorded["index.json"], err = json.Marshal(recorded); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		files map[string][]byte
	}{
		{"earlier bundle", firstStage},
		{"damaged stage", damaged},
		{"stage changed after it was recorded", changed},
		{"stage not recorded", unrecorded},
		{"index of another bundle", otherBundle},
		{"damaged index", map[string][]byte{"index.json": []byte("{")}},
		{"no stage", nil},
	} {
		writeStage(t, home, tc.files)
		if text := status(day); !strings.Contains(text, unconfirmed) || strings.Contains(text, "organisation ✓") {
			t.Errorf("%s: status text presents the held bundle as in force:\n%s", tc.name, text)
		}
		for _, l := range policyOf(day).Policy.Layers {
			if l.Layer == "org" || l.Layer == "team" {
				t.Errorf("%s: status JSON lists the %s layer as %s", tc.name, l.Layer, l.State)
			}
		}
	}
	writeStage(t, home, stage)
	// A held document replaced since the stage was recorded is not confirmed either, also when it selects the same
	// stage: the hook judges the policy age by the recorded membership.
	var member bundle.Membership
	if err := errors.Join(json.Unmarshal(envs["BV-04"], &e), json.Unmarshal(e.Payload, &member)); err != nil {
		t.Fatal(err)
	}
	bob := "Bob"
	member.UserDisplay = &bob
	reissued := next
	reissued.ChangeComment = "reissued"
	for _, tc := range []struct {
		name, file string
		envelope   []byte
	}{
		{"another membership", "membership.dsse.json", sealConformance(t, bundle.MembershipPayloadType, &member)},
		{"another bundle of the same version", "bundle.dsse.json", sealConformance(t, bundle.BundlePayloadType, &reissued)},
	} {
		path := filepath.Join(home, "control", tc.file)
		applied, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		statusWrite(t, path, tc.envelope)
		if text := status(day); !strings.Contains(text, unconfirmed) || !strings.Contains(text, "bundle 13") || strings.Contains(text, "organisation ✓") {
			t.Errorf("%s: status text presents the held bundle as in force:\n%s", tc.name, text)
		}
		statusWrite(t, path, applied)
	}
	if text := status(day); strings.Contains(text, unconfirmed) {
		t.Fatalf("status does not confirm the restored documents:\n%s", text)
	}
	compiled, held, err := heldPolicy(ctx, home)
	if err != nil || held.Bundle == nil || held.Bundle.BundleVersion != 13 || compiled.PolicyHash != second.PolicyHash {
		t.Fatalf("held policy = %v, %v", held.Bundle, err)
	}
	pctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	scopes, err := action.NewScopes(pctx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := compiled.Bind(policy.Sets{Builtin: scopes, Paths: pctx}); err != nil {
		t.Fatal(err)
	}
	d := compiled.Evaluate(policy.Subject{
		Action: &action.Action{Kind: "file_read", Paths: []schema.PathRef{{Path: "/home/alice/.ssh/id_ed25519", Op: "read", Source: "tool_input"}}, Session: schema.Session{Mode: "interactive"}},
		Now:    day,
	})
	if d.Decision != "blocked" || d.RuleID != "org/protect-secrets" {
		t.Fatalf("decision under the held bundle = %s by %s", d.Decision, d.RuleID)
	}
}

// TestStatusUnreadableHeldBundle: on an enrolled device whose held bundle cannot be read, guard status says the
// device is enrolled, holds no verified bundle, does not assess the policy and exits 1.
func TestStatusUnreadableHeldBundle(t *testing.T) {
	keyset, _ := syncVectorEnvelopes(t)
	home := filepath.Join(statusHome(t), ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "control", "bundle.dsse.json"), []byte("{not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	status := func(args ...string) (string, int) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := ExitOK
		cmd := guardStatusCommand(t.Context(), &stdout, &stderr, Build{Version: "0.1.0"}, &code, func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) })
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return stdout.String(), code
	}
	text, code := status()
	if code != ExitFindings || !strings.Contains(text, "policy        not assessed") || !strings.Contains(text, "device        enrolled\n") || !strings.Contains(text, "no verified bundle held") {
		t.Fatalf("exit %d, text:\n%s", code, text)
	}
	raw, code := status("--json")
	var s struct {
		Policy struct {
			LastError *string `json:"last_error"`
		} `json:"policy"`
		Device struct {
			Enrolled bool `json:"enrolled"`
		} `json:"device"`
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil || code != ExitFindings || s.Policy.LastError == nil || !s.Device.Enrolled {
		t.Fatalf("exit %d, JSON %s (%v)", code, raw, err)
	}
}

// TestSyncDryRunShow (SEC-153): sync --dry-run --show prints the requests of the next sync as
// one JSON document, loads no device key and makes no connection; either flag alone is a usage
// error.
func TestSyncDryRunShow(t *testing.T) {
	keyset, _ := syncVectorEnvelopes(t)
	home := filepath.Join(statusHome(t), ".secruna")
	pub, _ := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	if err := controlclient.SaveDevice(t.Context(), home, controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", OrgID: "org_01jcz8p4m2n6q8r0s2t4v6w8x0", OrgName: "acme",
		User: "Alice", ControlURL: "https://control.example.com", KeyStorage: "file", PublicKey: base64.StdEncoding.EncodeToString(pub),
		Keyset: keyset, Label: "acme", SyncTimer: "declined", EnrolledAt: "2026-11-22T14:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	setMembership(t, home, "user_choice", false)
	ctx := withSyncDeps(t.Context(), syncDeps{
		now:    func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) },
		jitter: func() float64 { return 0 },
		key: func(context.Context) (ed25519.PrivateKey, error) {
			t.Error("the dry run loaded the device key")
			return nil, errors.New("no key")
		},
		transport: syncRoundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("the dry run used the transport of a real sync")
			return nil, errors.New("no route to host")
		}),
	})
	attempts := watchEgress(t, "control.example.com")
	for _, args := range [][]string{{"--dry-run"}, {"--show"}} {
		var stdout, stderr bytes.Buffer
		if code := Run(ctx, append([]string{"sync", "--home", home}, args...), &stdout, &stderr, Build{Version: "0.1.0"}); code != ExitUsage {
			t.Errorf("sync %v: exit %d, want %d", args, code, ExitUsage)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := Run(ctx, []string{"sync", "--home", home, "--dry-run", "--show"}, &stdout, &stderr, Build{Version: "0.1.0"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	var shown struct {
		Requests []struct {
			Method, Path string
			Body         json.RawMessage
		} `json:"requests"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &shown); err != nil || len(shown.Requests) == 0 || shown.Requests[0].Path != "/v1/device/membership" {
		t.Fatalf("printed %q (%v), want the requests of the next sync", stdout.String(), err)
	}
	reports := 0
	for _, request := range shown.Requests {
		if request.Path == "/v1/device/state" {
			reports++
			if request.Method != "POST" || validateDeviceState(request.Body) != nil {
				t.Fatal("preview contains an invalid state report")
			}
		}
	}
	if reports != 1 {
		t.Fatalf("preview reports: %d, want 1", reports)
	}
	if n := attempts(); n != 0 {
		t.Errorf("the dry run tried to reach the network %d times, want none", n)
	}
}

// guardEvents returns the records of type typ in the local event log of home, in order.
func guardEvents(t *testing.T, home, typ string) []schema.Event {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []schema.Event
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.SplitSeq(bytes.TrimSpace(raw), []byte("\n")) {
			var r schema.Event
			if json.Unmarshal(line, &r) == nil && r.Type == typ {
				out = append(out, r)
			}
		}
	}
	return out
}
