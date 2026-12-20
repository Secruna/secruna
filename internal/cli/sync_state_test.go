// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/secruna/secruna/internal/controlclient"
)

func validateDeviceState(raw []byte) error {
	src, err := os.ReadFile("../../docs/schemas/device-state-v1.schema.json")
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(src))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("file:///device-state.json", doc); err != nil {
		return err
	}
	s, err := c.Compile("file:///device-state.json")
	if err != nil {
		return err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	return s.Validate(v)
}

func TestSyncStateUnassessedPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	device := loginDeviceFixture(t)
	device.SyncTimer = "declined"
	if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
		t.Fatal(err)
	}
	setChoiceMembership(t.Context(), t, home, device)
	for _, input := range []string{"absent", "invalid"} {
		t.Run(input, func(t *testing.T) {
			if input == "invalid" {
				if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("version: [invalid]\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			ctx := withSyncDeps(t.Context(), syncDeps{now: func() time.Time { return at }})
			cfg, ok := syncConfig(ctx, home, "manual", &bytes.Buffer{}, Build{Version: "v0.1.4"})
			if !ok || cfg.State == nil {
				t.Fatal("sync has no state collector")
			}
			state, err := cfg.State(ctx)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(state)
			if err != nil || validateDeviceState(raw) != nil {
				t.Fatalf("invalid state report: %v", err)
			}
			if !state.Policy.Stale || state.Policy.LastError == nil || state.Policy.BundleVersion != nil || state.Logout ||
				state.SecrunaVersion != "0.1.4" || state.ReportedAt != at.Format(time.RFC3339Nano) || state.Clients == nil || len(state.Clients) != 0 {
				t.Fatal("unassessed policy or current device facts misreported")
			}
			if state.Tamper.Status != "not_checked" {
				t.Fatal("snapshot claimed a tamper check")
			}
			if _, err := os.Stat(filepath.Join(home, "events")); !os.IsNotExist(err) {
				t.Fatal("state preview wrote events")
			}
		})
	}
}
