// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

const (
	heldOrg       = "org_00000000000000000000000001"
	heldOrgPolicy = "version: 1\nname: acme\nmode: observe\nrules:\n" +
		`  - {id: no-shred, when: {kind: shell, command_exact: "shred -u notes.txt"}, then: blocked, reason: "Agents do not destroy files."}` + "\n"
)

func heldKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
}

// heldBundleHome enrols a home whose user policy has no rule for shred and whose device record pins heldKey.
// run is one Claude Code PreToolUse call of "shred -u notes.txt" with Control unreachable.
func heldBundleHome(t *testing.T) (h *hookIOHome, run func() (hookIOAnswer, *goldenControl)) {
	t.Helper()
	pub, _ := heldKey().Public().(ed25519.PublicKey)
	h = newHookIOHome(t, "", hookIOCase{policy: hookIOPolicy("enforce")})
	h.write(h.home, "control/device.json", `{"schema":"secruna.device/v1","device_id":"dev_00000000000000000000000001","org_id":"`+heldOrg+`","keyset":`+
		`{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"`+
		base64.StdEncoding.EncodeToString(pub)+`","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}}`)
	stdin, err := json.Marshal(map[string]any{
		"session_id": "4f1c2a90-7b3e-4d1a-9c55-2e8f0a6b1d37", "transcript_path": "~", "cwd": "~",
		"permission_mode": "default", "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]string{"command": "shred -u notes.txt"}, "tool_use_id": "toolu_01A1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ids, calls := 0, 0
	return h, func() (hookIOAnswer, *goldenControl) {
		down := newGolden(goldenScript{down: true})
		in := pipelineInputs{
			env: func(string) string { return "" }, version: "0.1.0", now: down.clock,
			newID:     func() string { ids++; return fmt.Sprintf("evt_%026d", ids) },
			approvals: func(context.Context, string, string) (ApprovalFunc, error) { return down.resolve, nil },
		}
		calls++
		payload := bytes.Replace(h.payload(stdin, nil), []byte("toolu_01A1"), []byte(fmt.Sprintf("toolu_%08d", calls)), 1)
		a := runPipeline(t.Context(), Invocation{Client: "claude-code", Event: "PreToolUse", Home: h.home}, bytes.NewReader(payload), in)
		var stdout, stderr bytes.Buffer
		code := -1
		(&output{stdout: &stdout, stderr: &stderr, exit: func(c int) { code = c }, maintenanceDeadline: make(chan time.Time), failures: &failures{}}).deliver(a)
		return hookIOAnswer{Stdout: stdout.String(), Stderr: stderr.String(), Code: code}, down
	}
}

// writeHeldBundle writes the signed bundle of the home's organisation: one stage, in enforce, whose organisation
// document blocks shred. With tamper, one character of the payload is changed after signing.
func writeHeldBundle(t *testing.T, h *hookIOHome, tamper bool) *runtimecache.Held {
	t.Helper()
	return writeHeldDocument(t, h, heldOrgPolicy, tamper)
}

// writeHeldDocument is writeHeldBundle with another organisation document.
func writeHeldDocument(t *testing.T, h *hookIOHome, org string, tamper bool) *runtimecache.Held {
	t.Helper()
	signer, err := sign.NewEd25519Signer("acme-bundle-1", heldKey())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(&bundle.Bundle{
		Schema: bundle.BundleSchema, OrgID: heldOrg, BundleVersion: 7, CreatedAt: "2026-11-20T10:00:00.000Z", PolicyLanguage: 1,
		Documents: []bundle.Document{{ID: "doc-org", PolicyID: "pol-org", Kind: "org", Version: 1, SHA256: policy.Digest([]byte(org)), Content: org}},
		Rollout:   []bundle.Stage{{Teams: bundle.Teams{All: true}, OrgPolicy: "doc-org", Overlays: map[string]string{}, Mode: "enforce"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.Seal(t.Context(), signer, bundle.BundlePayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		i := bytes.Index(env, []byte(`"payload":"`)) + len(`"payload":"`) + 40
		env[i] = map[bool]byte{true: 'B', false: 'A'}[env[i] == 'A']
	}
	h.write(h.home, "control/bundle.dsse.json", string(env))
	if tamper {
		return nil
	}
	return &runtimecache.Held{
		Bundle: policy.Digest(payload), Version: 7, Mode: policy.ModeEnforce,
		Docs: []policy.Input{{Data: []byte(org), File: "doc-org", Layer: policy.LayerOrg}},
	}
}

// TestHeldBundleOrgRuleDecidesWithControlDown: with Control unreachable, a hook call that matches a deny rule
// of the organisation document in the staged bundle is denied, and the answer names the rule of the org
// layer. The fixture supplies the stage normally handed off by sync after verification; the hook does
// not verify signatures. Control is not asked. Without a recorded stage, valid and tampered envelope
// files both fail closed instead of selecting the local layers alone.
func TestHeldBundleOrgRuleDecidesWithControlDown(t *testing.T) {
	h, run := heldBundleHome(t)
	if got, _ := run(); strings.Contains(got.Stdout, "org/no-shred") || strings.Contains(got.Stdout, "BLOCKED") {
		t.Fatalf("negative control: without a held bundle the org rule decided: %+v", got)
	}
	held := writeHeldBundle(t, h, false)
	if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
		t.Fatal(err)
	}
	got, control := run()
	if got.Code != 0 || !strings.Contains(got.Stdout, `"permissionDecision":"deny"`) || !strings.Contains(got.Stdout, "BLOCKED") ||
		!strings.Contains(got.Stdout, "(rule org/no-shred)") {
		t.Errorf("held org rule with Control down: %+v, want a deny that names rule org/no-shred", got)
	}
	if control.calls != 0 {
		t.Errorf("Control was asked %d times for a decision of the held bundle", control.calls)
	}
	t.Logf("held org rule, Control down: exit %d, stdout %s", got.Code, got.Stdout)

	writeHeldBundle(t, h, true)
	// An unstaged replacement does not change the recorded stage.
	if previous, _ := run(); !strings.Contains(previous.Stdout, "(rule org/no-shred)") {
		t.Fatalf("lost staged policy after unstaged replacement: %+v", previous)
	}
	for _, tamper := range []bool{false, true} {
		t.Run(fmt.Sprintf("unstaged tampered=%t", tamper), func(t *testing.T) {
			h, run := heldBundleHome(t)
			writeHeldBundle(t, h, tamper)
			got, _ := run()
			allowed := strings.Contains(got.Stdout, `"permissionDecision":"allow"`) || strings.Contains(got.Stdout, `"permissionDecision":"ask"`)
			if allowed || got.Code != exitFailClosed {
				t.Errorf("unstaged bundle: %+v, want the hook to fail closed with exit %d", got, exitFailClosed)
			}
			t.Logf("unstaged bundle: exit %d, stdout %q, stderr %s", got.Code, got.Stdout, got.Stderr)
		})
	}
}

func TestHeldBundleCompileFailureRefusesLocalFallback(t *testing.T) {
	h, run := heldBundleHome(t)
	if got, _ := run(); got.Code != 0 {
		t.Fatalf("local policy fixture failed: %+v", got)
	}
	held := writeHeldBundle(t, h, false)
	h.write(h.home, "policy.yaml", "version: [invalid]\n")
	if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
		t.Fatal(err)
	}
	got, control := run()
	if got.Code != exitFailClosed || strings.Contains(got.Stdout, `"permissionDecision":"allow"`) || control.calls != 0 {
		t.Fatalf("failed org compilation reused local policy: %+v, Control calls %d", got, control.calls)
	}
}

// compiledEntries is the number of compiled policies in the runtime cache of the home.
func compiledEntries(t *testing.T, h *hookIOHome) int {
	t.Helper()
	var idx struct {
		Entries []json.RawMessage `json:"entries"`
	}
	raw, err := os.ReadFile(filepath.Join(h.home, "state", "compiled", "index.json"))
	if err != nil || json.Unmarshal(raw, &idx) != nil {
		t.Fatalf("index: %v", err)
	}
	return len(idx.Entries)
}

// TestHeldBundleClassifyEntries: Precompile compiles classify entries of the organisation document and
// of the user policy, and the entry of the organisation decides in the hook call that follows. A
// policy that Precompile cannot compile gives no error there, only no entry in the cache.
func TestHeldBundleClassifyEntries(t *testing.T) {
	h, run := heldBundleHome(t)
	h.write(h.home, "policy.yaml", hookIOPolicy("enforce")+"classify:\n  - {program: acme-lint, class: local}\n")
	if got, _ := run(); strings.Contains(got.Stdout, "default/shell.publish") {
		t.Fatalf("negative control: shred is publish without the organisation's entry: %+v", got)
	}
	held := writeHeldDocument(t, h, "version: 1\nname: acme\nmode: observe\nclassify:\n  - {program: shred, class: publish}\n", false)
	if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
		t.Fatal(err)
	}
	if got := compiledEntries(t, h); got != 2 {
		t.Errorf("%d compiled policies after Precompile, want that of the first call and that of the bundle", got)
	}
	if got, _ := run(); got.Code != 0 || !strings.Contains(got.Stdout, "default/shell.publish") {
		t.Errorf("held classify entry: %+v, want an answer by default/shell.publish", got)
	}
}

// TestClassifyTableFailureFailsClosed: policies that compile but whose classify entries the table
// cannot hold, more than 256 in one layer as two overlays of the team layer can give, block the
// call; the hook never decides with the built-in table instead.
func TestClassifyTableFailureFailsClosed(t *testing.T) {
	overlay := func(team string, entries int) policy.Input {
		text := "version: 1\nname: " + team + "\nclassify:\n"
		for i := range entries {
			text += fmt.Sprintf("  - {program: %s-tool-%d, class: publish}\n", team, i)
		}
		return policy.Input{Data: []byte(text), File: "doc-" + team, Layer: policy.LayerTeam, Team: team}
	}
	for _, tc := range []struct {
		second  int
		invalid bool
	}{{56, false}, {57, true}} {
		t.Run(fmt.Sprintf("%d entries", 200+tc.second), func(t *testing.T) {
			h, run := heldBundleHome(t)
			held := writeHeldBundle(t, h, false)
			held.Docs = append(held.Docs, overlay("acme-one", 200), overlay("acme-two", tc.second))
			if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
				t.Fatal(err)
			}
			got, control := run()
			if !tc.invalid {
				if got.Code != 0 || !strings.Contains(got.Stdout, "(rule org/no-shred)") {
					t.Errorf("answer %+v, want a decision by org/no-shred", got)
				}
				return
			}
			if got.Code != exitFailClosed || got.Stdout != "" || !strings.Contains(got.Stderr, "failing closed") || control.calls != 0 {
				t.Errorf("answer %+v with %d Control calls, want the hook to fail closed", got, control.calls)
			}
		})
	}
}

// TestPrecompileMatchesTheHook: Precompile builds the cache entry that the hook then looks up. After one hook
// call without a bundle, a bundle is written and Precompile adds exactly one entry for that repository context;
// the next hook call is decided by the organisation rule and compiles nothing more. Negative control: without
// Precompile the hook refuses the unstaged bundle; after staging, it uses the org rule.
func TestPrecompileMatchesTheHook(t *testing.T) {
	for _, precompile := range []bool{true, false} {
		h, run := heldBundleHome(t)
		entries := func() int { return compiledEntries(t, h) }
		run()
		if got := entries(); got != 1 {
			t.Fatalf("entries after the first hook call: %d", got)
		}
		held := writeHeldBundle(t, h, false)
		want := 1
		if precompile {
			if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
				t.Fatal(err)
			}
			want = 2
		}
		if got := entries(); got != want {
			t.Fatalf("precompile %t: %d entries before the hook call, want %d", precompile, got, want)
		}
		if !precompile {
			if got, _ := run(); got.Code != exitFailClosed {
				t.Fatalf("unstaged bundle did not fail closed: %+v", got)
			}
			if entries() != 1 {
				t.Fatal("hook compiled unverified documents")
			}
			if err := Precompile(t.Context(), h.home, "0.1.0", func(string) string { return "" }, goldenStart, held); err != nil {
				t.Fatal(err)
			}
		}
		if got, _ := run(); !strings.Contains(got.Stdout, "(rule org/no-shred)") {
			t.Fatalf("precompile %t: the org rule did not decide: %+v", precompile, got)
		}
		if got := entries(); got != 2 {
			t.Fatalf("precompile %t: %d entries after the hook call, want 2", precompile, got)
		}
	}
}
