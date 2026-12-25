// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestParseMutatedInput: a file that random edits damaged is either ErrInvalidFile without values, or
// holds only registry keys with valid values that survive a rewrite. Seeds are fixed, so a failure is
// reproducible.
func TestParseMutatedInput(t *testing.T) {
	t.Parallel()
	seeds := []string{
		"control:\n  scan_upload: \"off\"\nlog:\n  detail: \"full\"\n  durability: strict\n  retention_days: 30\n",
		"log: {detail: minimal, retention_days: 7}\n",
		"# only a comment\n",
		"a: &x\n  scan_upload: \"off\"\ncontrol: *x\n",
	}
	parts := []string{
		"\n", " ", "\t", ":", "-", "---\n", "...\n", "[", "]", "{", "}", "\"", "'", "#", "&x ", "*x", "<<: ", "!!int ", "!!binary ", "|\n", ">",
		"? ", "%YAML 1.1\n", "~", "0x1E", "\x00", "\xff", " ", "control:\n", "log:\n", "  scan_upload: on\n", "  retention_days: 366\n",
	}
	accepted, refused := 0, 0
	for seed := range uint64(5000) {
		r := rand.New(rand.NewPCG(seed, 0x9a7)) //nolint:gosec // G404: a fixed seed keeps the property test reproducible; no security use.
		data := []byte(seeds[r.IntN(len(seeds))])
		for range 1 + r.IntN(4) {
			at := r.IntN(len(data) + 1)
			if r.IntN(3) == 0 {
				data = slices.Delete(data, at, min(at+1+r.IntN(6), len(data)))
				continue
			}
			data = slices.Insert(data, at, []byte(parts[r.IntN(len(parts))])...)
		}
		values, err := parse(data)
		if err != nil {
			refused++
			if !errors.Is(err, ErrInvalidFile) || values != nil {
				t.Fatalf("seed %d: %q: %v %v, want ErrInvalidFile without values", seed, data, values, err)
			}
			continue
		}
		accepted++
		for name, v := range values {
			if k, ok := Lookup(name); !ok || !k.Valid(v) {
				t.Fatalf("seed %d: %q: accepted %q = %q", seed, data, name, v)
			}
		}
		again, err := parse(render(values))
		if err != nil {
			t.Fatalf("seed %d: %q: the rewritten file does not parse: %v", seed, data, err)
		}
		if diff := cmp.Diff(values, again); diff != "" {
			t.Fatalf("seed %d: %q: rewrite changed the values (-before +after):\n%s", seed, data, diff)
		}
	}
	if accepted == 0 || refused == 0 {
		t.Fatalf("accepted %d, refused %d: the mutations must reach both outcomes", accepted, refused)
	}
	// Deep nesting ends in the same error, within the size cap.
	for _, bomb := range []string{strings.Repeat("[", MaxFileBytes), strings.Repeat("{a: ", MaxFileBytes/4), strings.Repeat("- ", MaxFileBytes/2)} {
		if values, err := parse([]byte(bomb)); !errors.Is(err, ErrInvalidFile) || values != nil {
			t.Fatalf("nested input %q...: %v %v, want ErrInvalidFile", bomb[:4], values, err)
		}
	}
}
