// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStarterPolicyThatDoesNotValidate injects documents that EmitPolicy must never return:
// each is refused with ErrEmitPolicy, gives no bytes, and the error names counts only.
func TestStarterPolicyThatDoesNotValidate(t *testing.T) {
	t.Parallel()

	const base = "version: 1\nname: starter-x\nmode: observe\n"

	for name, doc := range map[string]string{
		"empty":        "",
		"no YAML":      "version: [marker-value\n",
		"unknown key":  base + "marker-value: 1\n",
		"failing test": base + "tests:\n  - name: marker-value\n    action: { shell: \"ls\" }\n    expect: blocked\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			data, err := validStarter([]byte(doc))
			if !errors.Is(err, ErrEmitPolicy) || data != nil {
				t.Fatalf("%d bytes, error %v; want none and ErrEmitPolicy", len(data), err)
			}

			if strings.Contains(err.Error(), "marker-value") {
				t.Errorf("the error echoes the document: %v", err)
			}
		})
	}

	if data, err := validStarter([]byte(base)); err != nil || string(data) != base {
		t.Errorf("a valid document: %q, error %v; want it unchanged", data, err)
	}
}

// TestStarterPolicyLateRedaction injects a document that holds a synthetic secret into the
// write: it is refused, no file appears, a file that is already there keeps its content, and
// the error does not carry the secret.
func TestStarterPolicyLateRedaction(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(177, 1)) //nolint:gosec // G404: deterministic test input, not a secret
	text, core := synthetic(r, "github_token")
	doc := []byte("version: 1\nname: starter-x\nmode: observe\n# " + text + "\n")
	dir := t.TempDir()
	fresh, existing := filepath.Join(dir, "fresh.yaml"), filepath.Join(dir, "existing.yaml")

	const before = "version: 1\nname: mine\n"
	if err := os.WriteFile(existing, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{fresh, existing} {
		err := writeStarter(t.Context(), path, doc)
		if !errors.Is(err, ErrEmitPolicy) || !errors.Is(err, ErrLateRedaction) {
			t.Fatalf("error %v, want ErrEmitPolicy and ErrLateRedaction", err)
		}

		if strings.Contains(err.Error(), core) {
			t.Error("the error carries the secret")
		}
	}

	if names := dirNames(t, dir); len(names) != 1 {
		t.Errorf("files %q, want existing.yaml only", names)
	}

	if got, err := os.ReadFile(existing); err != nil || string(got) != before {
		t.Errorf("the existing file is now %q (error %v)", got, err)
	}
}
