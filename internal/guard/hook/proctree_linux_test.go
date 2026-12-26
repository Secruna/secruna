// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadProcFileBound: the largest argument area the kernel accepts (6 MiB,
// three quarters of its default stack limit) is read whole, so a long prompt
// does not hide the options of the client; a longer file is refused, never cut.
func TestReadProcFileBound(t *testing.T) {
	t.Parallel()

	const kernelMax = 6 << 20

	for name, c := range map[string]struct {
		size int64
		ok   bool
	}{
		"kernel maximum":  {kernelMax, true},
		"the bound":       {maxProcFile, true},
		"above the bound": {maxProcFile + 1, false},
	} {
		path := filepath.Join(t.TempDir(), "cmdline")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		if err := os.Truncate(path, c.size); err != nil {
			t.Fatal(err)
		}

		data, err := readProcFile(path)
		if (err == nil) != c.ok || (c.ok && int64(len(data)) != c.size) {
			t.Errorf("%s: read %d of %d bytes, error %v; want ok=%v", name, len(data), c.size, err, c.ok)
		}
	}
}
