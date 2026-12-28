// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// homeACLPlan exercises the transaction without the POSIX compiler paths in claudePlan.
func homeACLPlan(t *testing.T, f fixture) InstallPlan {
	t.Helper()
	return InstallPlan{
		Client: "claude-code", Scope: "user", Mode: "enforce",
		ClientVersion: claudeFloor(t), FailClosed: true,
		Files: []FilePlan{{
			Path: f.settings, Root: f.cfg, Format: "json", Strategy: "merge_json",
			Elements: []Element{{Path: []string{"requiredMinimumVersion"}, Value: json.RawMessage(`"2.1.295"`)}},
		}},
	}
}

// TestApplyRefusesWhenACLFails: when the rights of the home cannot be restricted, Apply refuses before it takes the
// lock or writes a client file or the manifest (fail closed, guard-runtime §16). A home that Apply created is removed
// again; one that existed keeps its content. The restriction is injected, so the refusal is tested on every system.
func TestApplyRefusesWhenACLFails(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "new home"
		if existing {
			name = "existing home"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			policyFile := filepath.Join(f.home, "policy.yaml")
			if existing {
				if err := os.MkdirAll(f.home, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(policyFile, []byte("version: 1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			original := readFile(t, f.settings)
			opt := f.options()
			injected := errors.New("injected SetNamedSecurityInfoW failure")
			var restricted []string
			opt.restrict = func(dir string) error { restricted = append(restricted, dir); return injected }
			_, err := Apply(t.Context(), opt, []InstallPlan{homeACLPlan(t, f)})
			if !errors.Is(err, ErrRefused) || !errors.Is(err, injected) || !strings.Contains(err.Error(), "home directory rights") {
				t.Fatalf("err = %v, want a refusal naming the home directory rights", err)
			}
			if len(restricted) != 1 || restricted[0] != f.home {
				t.Errorf("restricted %q, want only the home %q", restricted, f.home)
			}
			if !bytes.Equal(original, readFile(t, f.settings)) {
				t.Error("a refused apply changed the client file")
			}
			absent := []string{filepath.Join(f.home, "state")}
			if existing {
				if got := string(readFile(t, policyFile)); got != "version: 1\n" {
					t.Errorf("a refused apply changed the existing policy: %q", got)
				}
			} else {
				absent = append(absent, f.home)
			}
			for _, p := range absent {
				if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("a refused apply left %s: %v", p, err)
				}
			}
		})
	}
}
