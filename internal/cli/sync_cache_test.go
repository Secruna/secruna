// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

func TestSyncRuntimeHeldVerification(t *testing.T) {
	keys, envelopes := syncVectorEnvelopes(t)
	for _, tc := range []struct{ id, name string }{
		{"BV-01", "valid"},
		{"BV-12", "unpinned key"},
		{"BV-13", "payload changed after signing"},
		{"BV-14", "foreign organisation"},
		{"BV-18", "document hash mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := tc.id
			home := t.TempDir()
			dev := loginDeviceFixture(t)
			dev.Keyset, dev.OrgID, dev.DeviceID = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
			if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{"bundle.dsse.json": envelopes[id], "membership.dsse.json": envelopes["BV-04"]} {
				if len(data) == 0 {
					t.Fatal("missing vector")
				}
				if err := os.WriteFile(filepath.Join(home, "control", name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			held, err := runtimeHeld(t.Context(), home, "0.1.0")
			if id != "BV-01" {
				if err == nil || held != nil {
					t.Fatal("unverified bundle produced a runtime stage")
				}
				return
			}
			var b, m struct{ Payload []byte }
			if json.Unmarshal(envelopes[id], &b) != nil || json.Unmarshal(envelopes["BV-04"], &m) != nil {
				t.Fatal("bad vectors")
			}
			if err != nil || held == nil {
				t.Fatalf("valid held bundle: %v", err)
			}
			if held.Bundle != policy.Digest(b.Payload) || held.Membership != policy.Digest(m.Payload) || held.Docs[0].Layer != policy.LayerOrg {
				t.Fatal("verified payload digests or org layer were lost")
			}
		})
	}
}

func TestSyncRuntimeHeldOversized(t *testing.T) {
	keys, _ := syncVectorEnvelopes(t)
	home := t.TempDir()
	dev := loginDeviceFixture(t)
	dev.Keyset = keys
	if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "control", "bundle.dsse.json"), bytes.Repeat([]byte("x"), (2<<20)+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if held, err := runtimeHeld(t.Context(), home, "0.1.0"); err == nil || held != nil {
		t.Fatal("oversized envelope produced a runtime stage")
	}
}

// Exercise the runtime handoff itself: helpers only write the input and never verify it.
func TestSyncRuntimeHeldIdentityAndMembership(t *testing.T) {
	keys, envelopes := syncVectorEnvelopes(t)
	for _, fault := range []string{"none", "missing device", "foreign device", "tampered membership"} {
		t.Run(fault, func(t *testing.T) {
			home := t.TempDir()
			dev := loginDeviceFixture(t)
			dev.Keyset, dev.OrgID, dev.DeviceID = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
			if fault == "foreign device" {
				dev.DeviceID = "dev_00000000000000000000000001"
			}
			if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
				t.Fatal(err)
			}
			membership := envelopes["BV-04"]
			if fault == "tampered membership" {
				var env struct {
					PayloadType string          `json:"payloadType"`
					Payload     []byte          `json:"payload"`
					Signatures  json.RawMessage `json:"signatures"`
				}
				if err := json.Unmarshal(membership, &env); err != nil {
					t.Fatal(err)
				}
				// Whitespace preserves valid JSON while changing the signed bytes.
				env.Payload = append(env.Payload, ' ')
				var err error
				membership, err = json.Marshal(env)
				if err != nil {
					t.Fatal(err)
				}
			}
			for name, data := range map[string][]byte{"bundle.dsse.json": envelopes["BV-01"], "membership.dsse.json": membership} {
				if err := os.WriteFile(filepath.Join(home, "control", name), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "missing device" {
				if err := os.Remove(filepath.Join(home, "control", "device.json")); err != nil {
					t.Fatal(err)
				}
			}
			held, err := runtimeHeld(t.Context(), home, "0.1.0")
			if fault == "none" {
				if err != nil || held == nil {
					t.Fatalf("valid runtime stage: %v", err)
				}
			} else if err == nil || held != nil {
				t.Fatal("invalid identity or membership produced a runtime stage")
			}
		})
	}
}

// TestSyncCompilesClassifyEntries: secruna sync compiles the classify entries of the organisation
// document and of the user policy, and a downgrade of a built-in class only where the organisation
// permits it.
func TestSyncCompilesClassifyEntries(t *testing.T) {
	const (
		org   = "version: 1\nname: acme\nmode: enforce\nclassify:\n  - {program: make, subcommand: ship, class: publish}\n"
		user  = "version: 1\nname: acme-user\nmode: enforce\nclassify:\n  - {program: acme-lint, class: local}\n"
		lower = user + "  - {program: npm, subcommand: publish, class: local}\n"
	)
	compile := func(t *testing.T, org, user string) (*policy.Compiled, error) {
		t.Helper()
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte(user), 0o600); err != nil {
			t.Fatal(err)
		}

		return compileHeld(controlclient.Held{Stage: &bundle.Selection{OrgPolicy: bundle.Document{ID: "doc-org", Content: org}, Mode: "enforce"}}, home)
	}
	ids, err := policy.BuiltinDowngrades(policy.LayerClassify{Layer: policy.LayerUser, Entry: policy.ClassifyEntry{
		Program: policy.OneOrMore{"npm"}, Subcommand: policy.OneOrMore{"publish"}, Class: "local",
	}})
	if err != nil || len(ids) == 0 {
		t.Fatalf("built-in entries that the test entry lowers: %v, error %v", ids, err)
	}
	permits := org + "allow_classify_downgrade:\n"
	for _, id := range ids {
		permits += "  - {entry: " + id + ", by: [user]}\n"
	}
	for name, tc := range map[string]struct {
		org, user string
		publish   classify.Class
	}{
		"entries that lower nothing": {org, user, classify.ClassPublish},
		"a permitted downgrade":      {permits, lower, classify.ClassLocal},
	} {
		c, err := compile(t, tc.org, tc.user)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		table, err := c.ClassifyTable()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for cmd, want := range map[string]classify.Class{"make ship": classify.ClassPublish, "acme-lint run": classify.ClassLocal, "npm publish": tc.publish} {
			if got := classify.Classify(cmd, classify.Scope{}, table).Class; got != want {
				t.Errorf("%s: class of %q = %s, want %s", name, cmd, got, want)
			}
		}
	}
	if c, err := compile(t, org, lower); err == nil || c != nil {
		t.Error("a downgrade that the organisation does not permit was compiled")
	}
}

// TestSyncRefusesTooManyClassifyEntries: each document may hold 256 classify entries, and so may a
// layer. Two team overlays that hold more together are refused by secruna sync with the reason; the
// hook would fail closed on the policy they give.
func TestSyncRefusesTooManyClassifyEntries(t *testing.T) {
	overlay := func(team string, entries int) bundle.Document {
		text := "version: 1\nname: " + team + "\nclassify:\n"
		for i := range entries {
			text += fmt.Sprintf("  - {program: %s-tool-%d, class: publish}\n", team, i)
		}
		return bundle.Document{ID: "doc-" + team, TeamName: team, Content: text}
	}
	for second, valid := range map[int]bool{56: true, 57: false} {
		c, err := compileHeld(controlclient.Held{Stage: &bundle.Selection{
			OrgPolicy: bundle.Document{ID: "doc-org", Content: "version: 1\nname: acme\nmode: enforce\n"}, Mode: "enforce",
			Overlays: []bundle.Document{overlay("acme-one", 200), overlay("acme-two", second)},
		}}, t.TempDir())
		if valid && (err != nil || c == nil) {
			t.Errorf("%d entries: %v, want a policy", 200+second, err)
		}
		if !valid && (err == nil || c != nil || !strings.Contains(err.Error(), "256 classify entries")) {
			t.Errorf("%d entries: policy %t, error %v; want a refusal that names the limit", 200+second, c != nil, err)
		}
	}
}

// TestSyncRefusesUnresolvedReadOnlyScope: secruna sync refuses a policy whose read_only directory this
// device cannot resolve, so the documents held before stay in force; the hook would fail closed on it.
func TestSyncRefusesUnresolvedReadOnlyScope(t *testing.T) {
	for dir, valid := range map[string]bool{"~/acme": true, "generated": false, "~/acme-*": false} {
		c, err := compileHeld(controlclient.Held{Stage: &bundle.Selection{Mode: "enforce", OrgPolicy: bundle.Document{
			ID: "doc-org", Content: "version: 1\nname: acme\nmode: enforce\nclassify_scope: {read_only: [\"" + dir + "\"]}\n",
		}}}, t.TempDir())
		if (err == nil) != valid || (c != nil) != valid || (!valid && !strings.Contains(err.Error(), "classify_scope.read_only")) {
			t.Errorf("read_only %q: policy %t, error %v; want valid %t", dir, c != nil, err, valid)
		}
	}
}
