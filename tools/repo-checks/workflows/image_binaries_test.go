// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// make image-binaries extracts /usr/local/bin/secruna from each local release image and
// compares it with the linux lines of checksums-unsigned.txt, the list that rebuild compared.
// A docker double stands in for the daemon: no image, registry or network is used.
func TestImageBinariesMatchComparedBuild(t *testing.T) {
	makefile, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	sums := sum("darwin-amd64") + "  darwin/amd64\n" + sum("darwin-arm64") + "  darwin/arm64\n" +
		sum("bin-amd64") + "  linux/amd64\n" + sum("bin-arm64") + "  linux/arm64\n" + sum("windows") + "  windows/amd64\n"
	docker := `#!/bin/sh
set -eu
printf 'docker %s\n' "$*" >> "$TRACE"
case "$1" in
create) [ "${FAIL_CREATE:-}" != yes ] || exit 1; printf '%s\n' "$4" | tr ':/' '__' ;;
cp) id=${2%%:*}; [ "${2#*:}" = /usr/local/bin/secruna ] || exit 3
    case "$id" in "${TAMPER:-none}") printf tampered ;; *amd64) printf bin-amd64 ;; *arm64) printf bin-arm64 ;; esac > "$3" ;;
rm) ;;
*) exit 4 ;;
esac
`
	for _, tc := range []struct {
		name, tamper, failCreate string
		sums                     *string
		ok                       bool
		want                     string
	}{
		{name: "same", ok: true, want: "ghcr.io/secruna/secruna-ci:1.2.3-arm64: linux/arm64 same"},
		{name: "tampered CI image", tamper: "ghcr.io_secruna_secruna-ci_1.2.3-arm64", want: "secruna-ci:1.2.3-arm64: linux/arm64 DIFFERENT"},
		{name: "tampered convenience image", tamper: "ghcr.io_secruna_secruna_1.2.3-amd64", want: "secruna:1.2.3-amd64: linux/amd64 DIFFERENT"},
		{name: "no image", failCreate: "yes"},
		{name: "no compared list", sums: new(string), want: "is absent"},
		{name: "no linux line", sums: func() *string { s := strings.ReplaceAll(sums, "  linux/arm64", "  linux/riscv64"); return &s }(), want: "no linux/arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"Makefile":                            string(makefile),
				"go.mod":                              "module example.test/fixture\ntoolchain go1.27.4\n",
				"dist/release/metadata.json":          `{"project_name":"secruna","version":"1.2.3"}`,
				"dist/release/checksums-unsigned.txt": sums,
				"fake/docker":                         docker,
			}
			if tc.sums != nil {
				files["dist/release/checksums-unsigned.txt"] = *tc.sums
			}
			for name, body := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "make", "-s", "image-binaries", "PINS=true")
			cmd.Dir = root
			cmd.Env = []string{
				"PATH=" + filepath.Join(root, "fake") + ":/usr/bin:/bin", "TMPDIR=" + root,
				"TRACE=" + filepath.Join(root, "trace"), "TAMPER=" + tc.tamper, "FAIL_CREATE=" + tc.failCreate,
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v output:\n%s", err, out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("want %q in output:\n%s", tc.want, out)
			}
			if tc.ok && strings.Count(string(out), " same") != 4 {
				t.Fatalf("want 4 compared images:\n%s", out)
			}
		})
	}
}
