// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the real container entrypoint and pins installer with an offline
// command double. This checks orchestration, not container reproducibility.
func TestContainerEntrypoint(t *testing.T) {
	t.Parallel()

	script, err := filepath.Abs("container.sh")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := os.ReadFile("../../pins.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode, pin, want string
		fail                  bool
	}{
		{"release", "release", "example.com/goreleaser@v1.2.3", "release --clean --skip=publish,docker,announce", false},
		{"snapshot", "snapshot", "example.com/goreleaser@v1.2.3", "release --snapshot --clean --skip=docker", false},
		{"missing pin", "snapshot", "", "", true},
		{"unknown mode", "unknown", "example.com/goreleaser@v1.2.3", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for name, data := range map[string]string{
				"go.mod":                 "module example.com/rebuild\n\ntoolchain go1.26.0\n",
				"tools/pinned-tools.txt": "goreleaser " + tc.pin + "\n",
				"tools/pins.sh":          string(pins),
				"fake/go": `#!/bin/sh
set -eu
[ "$*" = 'install example.com/goreleaser@v1.2.3' ]
[ "$GOTOOLCHAIN" = go1.26.0 ]
[ "$GOFLAGS" = -mod=readonly ]
[ "${CGO_ENABLED:-}" = 0 ]
[ "$GOPROXY" = https://proxy.golang.org ]
[ "$GOSUMDB" = sum.golang.org ]
[ "$GOBIN" = "$PWD/bin" ]
printf 'installed\n' > installed
cat > "$GOBIN/goreleaser" <<'SCRIPT'
#!/bin/sh
printf '%s\n' "$*" > invoked
SCRIPT
chmod +x "$GOBIN/goreleaser"
`,
			} {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "sh", script, tc.mode)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + filepath.Join(root, "fake") + ":/usr/bin:/bin", "HOME=" + root}
			out, err := cmd.CombinedOutput()
			if tc.fail {
				if err == nil {
					t.Fatalf("invalid input succeeded: %s", out)
				}
				if _, err := os.Stat(filepath.Join(root, "installed")); !os.IsNotExist(err) {
					t.Fatal("invalid input reached installation")
				}
				return
			}
			if err != nil {
				t.Fatalf("container.sh: %v: %s", err, out)
			}
			invoked, err := os.ReadFile(filepath.Join(root, "invoked"))
			if err != nil || strings.TrimSpace(string(invoked)) != tc.want {
				t.Fatalf("invocation = %q, %v; want %q", invoked, err, tc.want)
			}
		})
	}
}
