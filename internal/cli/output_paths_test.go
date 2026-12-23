// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/engine"
	"github.com/secruna/secruna/internal/scan/report"
)

// TestAssembleSystemPaths: a managed file of the discovery table keeps its
// fixed absolute path (scan-engine §5.3); any other absolute path is no
// result.
func TestAssembleSystemPaths(t *testing.T) {
	for _, tc := range []struct {
		goos, path string
		valid      bool
	}{
		{"linux", "/etc/claude-code/managed-settings.json", true},
		{"linux", "/etc/claude-code/managed-settings.d/50-acme.json", true},
		{"darwin", "/Library/Application Support/ClaudeCode/managed-settings.json", true},
		{"windows", "C:/Program Files/ClaudeCode/managed-settings.json", true},
		{"linux", "/etc/passwd", false},
		{"linux", "/srv/acme/settings.json", false},
	} {
		t.Run(tc.goos+" "+tc.path, func(t *testing.T) {
			pm := report.PathMap{System: systemPaths(tc.goos)}
			if got, err := pm.Logical(tc.path); tc.valid && (err != nil || got != tc.path) || !tc.valid && !errors.Is(err, report.ErrInvalid) {
				t.Errorf("Logical = %q, %v; valid %t", got, err, tc.valid)
			}
		})
	}

	sc := &scanned{res: engine.Result{
		Complete: true, Units: []engine.UnitResult{{ID: engine.UserUnit}},
		ConfigFiles: []engine.ConfigFile{{Unit: engine.UserUnit, Client: "codex", Scope: "managed", Path: "/srv/acme/config.toml"}},
	}}
	_, err := assemble(&scanFlags{scope: "user", failOn: "high"}, sc, engine.Start{At: time.Unix(0, 0).UTC()}, 0, 1, Build{Version: "0.1.0"})
	if !errors.Is(err, report.ErrInvalid) || strings.Contains(err.Error(), "/srv/acme") {
		t.Errorf("assemble with a stray absolute path: %v, want ErrInvalid without the path", err)
	}
}
