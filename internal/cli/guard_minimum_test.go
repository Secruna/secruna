// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

func TestGuardMinimumStatus(t *testing.T) {
	m := &bundle.Membership{}
	m.Settings.MinGuardVersion = "0.3.0"
	if got := guardMinimumStatus("0.2.0", m); !strings.Contains(got, "below the organisation's minimum") {
		t.Fatal(got)
	}
	if got := guardMinimumStatus("0.3.0", m); got != "" {
		t.Fatal(got)
	}
	if got := guardMinimumStatus("0.2.0", nil); got != "" {
		t.Fatal(got)
	}
	for _, minimum := range []string{"", "unknown", "0.3.0-rc.1"} {
		m.Settings.MinGuardVersion = minimum
		if got := guardMinimumStatus("0.3.0", m); got != "minimum Guard version not assessed" {
			t.Fatalf("minimum %q: %q", minimum, got)
		}
	}
}

func TestGuardMinimumStatusOutput(t *testing.T) {
	keys, envelopes := syncVectorEnvelopes(t)
	for _, tc := range []struct{ version, want string }{
		{"0.0.0", "below the organisation's minimum"},
		{"0.1.0", ""},
	} {
		t.Run(tc.version, func(t *testing.T) {
			home := filepath.Join(statusHome(t), ".secruna")
			dev := loginDeviceFixture(t)
			dev.Keyset, dev.OrgID, dev.DeviceID = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
			if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
				t.Fatal(err)
			}
			statusWrite(t, filepath.Join(home, "control", "membership.dsse.json"), envelopes["BV-04"])
			for _, asJSON := range []bool{false, true} {
				var stdout, stderr bytes.Buffer
				code := ExitOK
				cmd := guardStatusCommand(t.Context(), &stdout, &stderr, Build{Version: tc.version}, &code, logNow)
				args := []string{}
				if asJSON {
					args = append(args, "--json")
				}
				cmd.SetArgs(args)
				if err := cmd.Execute(); err != nil {
					t.Fatal(err)
				}
				if asJSON {
					if err := validateGuardStatus(stdout.Bytes()); err != nil {
						t.Fatalf("schema: %v\n%s", err, stdout.String())
					}
					var doc map[string]json.RawMessage
					if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
						t.Fatal(err)
					}
					value, present := doc["guard_version_status"]
					var got string
					if present && json.Unmarshal(value, &got) != nil || present != (tc.want != "") || got != tc.want {
						t.Fatalf("guard_version_status: %s, want %q", value, tc.want)
					}
				} else if tc.want != "" && !strings.Contains(stdout.String(), "guard_version: "+tc.want+"\n") || tc.want == "" && strings.Contains(stdout.String(), "guard_version:") {
					t.Fatalf("minimum status: %s", stdout.String())
				}
			}
		})
	}
}
