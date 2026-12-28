// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package gen

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestActionGoldenFileIsTheReferenceOutput runs the Python reference of pkg/action over its
// golden file, so that the file cannot be rewritten from the output of that package. The test is
// here because a package below pkg/ does not import os/exec, not even in a test. A changed value
// is the negative control. Without python3, which the gates of this repository need anyway, the
// test fails.
func TestActionGoldenFileIsTheReferenceOutput(t *testing.T) {
	t.Parallel()

	const testdata = "../../pkg/action/testdata/"

	script, err := os.ReadFile(testdata + "fingerprint_ref.py")
	if err != nil {
		t.Fatalf("read the reference: %v", err)
	}

	golden, err := os.ReadFile(testdata + "fingerprint_golden.jsonl")
	if err != nil {
		t.Fatalf("read the golden file: %v", err)
	}

	changed := bytes.Replace(golden, []byte(`"fingerprint":"sha256:`), []byte(`"fingerprint":"sha256:0`), 1)

	for _, tt := range []struct {
		name   string
		golden []byte
		ok     bool
	}{
		{"as committed", golden, true},
		{"one value changed", changed, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := filepath.Join(dir, "fingerprint_ref.py")

			for file, doc := range map[string][]byte{path: script, filepath.Join(dir, "fingerprint_golden.jsonl"): tt.golden} {
				if err := os.WriteFile(file, doc, 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
			}

			out, err := exec.CommandContext(t.Context(), "python3", "-I", "-B", path, "--check").CombinedOutput()

			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatalf("the Python reference did not run: %v", err)
			}

			if (err == nil) != tt.ok || (!tt.ok && !bytes.Contains(out, []byte("differs from the reference values"))) {
				t.Errorf("--check = %v, want success %t; output: %s", err, tt.ok, out)
			}
		})
	}
}
