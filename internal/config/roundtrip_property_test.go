// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	yaml "go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/internal/config"
)

// TestRoundTripProperty: random sequences of set and unset, with valid and invalid keys and
// values, never leave a file that fails to parse, and the effective values always equal a
// model of the operations that succeeded. Seeds are fixed, so a failure is reproducible.
func TestRoundTripProperty(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	keys := []string{"control.scan_upload", "log.detail", "log.durability", "log.retention_days", "control.nope", "log", ""}
	values := []string{"on", "off", "maybe", "minimal", "standard", "full", "normal", "strict", "1", "30", "365", "0", "366", "-1", "", "\"", "a: b", "\n", "#", "on\noff"}
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 0x5ec)) //nolint:gosec // G404: a fixed seed keeps the property test reproducible; no security use.
		s := config.Store{Path: filepath.Join(t.TempDir(), "config.yaml")}
		model := map[string]string{}
		for step := range 40 {
			key := keys[r.IntN(len(keys))]
			k, known := config.Lookup(key)
			var err error
			if r.IntN(3) == 0 {
				err = s.Unset(ctx, key)
				if known && err == nil {
					delete(model, key)
				}
			} else {
				value := values[r.IntN(len(values))]
				err = s.Set(ctx, key, value)
				if known && k.Valid(value) && err == nil {
					model[key] = value
				} else if err == nil {
					t.Fatalf("seed %d step %d: set %q %q accepted", seed, step, key, value)
				}
			}
			if known && err != nil && !errors.Is(err, config.ErrInvalidValue) {
				t.Fatalf("seed %d step %d: %v", seed, step, err)
			}
			if data, rerr := readIfAny(s.Path); rerr == nil {
				var node yaml.Node
				if yerr := yaml.Unmarshal(data, &node); yerr != nil {
					t.Fatalf("seed %d step %d: the file does not parse as YAML: %v", seed, step, yerr)
				}
			}
			list, lerr := s.List(ctx)
			if lerr != nil {
				t.Fatalf("seed %d step %d: the file does not load: %v", seed, step, lerr)
			}
			got := map[string]string{}
			for _, v := range list {
				if v.Source == config.SourceUser {
					got[v.Key] = v.Value
				} else if d, _ := config.Lookup(v.Key); v.Source != config.SourceDefault || v.Value != d.Default {
					t.Fatalf("seed %d step %d: %s is %s", seed, step, v.Key, v)
				}
			}
			if diff := cmp.Diff(model, got); diff != "" {
				t.Fatalf("seed %d step %d: user values (-model +file):\n%s", seed, step, diff)
			}
		}
	}
}

// readIfAny reads path; an absent file is an error the caller skips.
func readIfAny(path string) ([]byte, error) {
	return os.ReadFile(path)
}
