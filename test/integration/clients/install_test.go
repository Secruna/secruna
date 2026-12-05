// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifiedBundleNegativeControl runs the workflow's actual install step with a
// local download double. Corrupt bytes and absent pins must fail before extraction.
func TestVerifiedBundleNegativeControl(t *testing.T) {
	raw, err := os.ReadFile("../../../.github/workflows/client-compat.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, step, ok := strings.Cut(string(raw), "      - name: Install verified client bundle\n")
	if !ok {
		t.Fatal("verified install step missing")
	}
	step, _, _ = strings.Cut(step, "      - name: Client versions\n")
	_, script, ok := strings.Cut(step, "        run: |\n")
	if !ok {
		t.Fatal("install script missing")
	}
	script = strings.TrimPrefix(strings.ReplaceAll(script, "\n          ", "\n"), "          ")
	good := bundle(t, nil)
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	// Unsafe members are pinned correctly, so only member validation can refuse them.
	traversal := bundle(t, &tar.Header{Name: "../escape", Mode: 0o644, Typeflag: tar.TypeReg})
	symlink := bundle(t, &tar.Header{Name: "bin/escape", Linkname: "../../escape", Typeflag: tar.TypeSymlink})
	for _, tc := range []struct {
		name, pin     string
		archive       []byte
		corrupt, pass bool
	}{
		{name: "verified", archive: good, pin: digest(good), pass: true},
		{name: "corrupt archive", archive: good, pin: digest(good), corrupt: true},
		{name: "missing pin", archive: good},
		{name: "invalid pin", archive: good, pin: "not-a-digest"},
		{name: "traversal member", archive: traversal, pin: digest(traversal)},
		{name: "escaping symlink", archive: symlink, pin: digest(symlink)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := append([]byte(nil), tc.archive...)
			if tc.corrupt {
				data[0] ^= 1
			}
			fixture := filepath.Join(dir, "download")
			if err := os.WriteFile(fixture, data, 0o600); err != nil {
				t.Fatal(err)
			}
			// Only the download is replaced; hashing, extraction and executable checks
			// are exactly the workflow's code, with no network or installed client used.
			curl := filepath.Join(dir, "curl")
			stub := "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n if [ \"$1\" = --output ]; then cp \"$BUNDLE_FIXTURE\" \"$2\"; exit; fi\n shift\ndone\nexit 1\n"
			if err := os.WriteFile(curl, []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-c", script)
			// The caller's PATH comes from the command's inherited environment; the
			// stub directory goes first so the stubbed curl replaces the real one.
			path := ""
			for _, kv := range cmd.Environ() {
				if v, ok := strings.CutPrefix(kv, "PATH="); ok {
					path = v
				}
			}
			cmd.Env = append(cmd.Environ(), "PATH="+dir+string(os.PathListSeparator)+path,
				"CLIENT_BUNDLE_URL=https://example.com/clients.tar.gz", "CLIENT_BUNDLE_SHA256="+tc.pin,
				"RUNNER_TEMP="+dir, "GITHUB_PATH="+filepath.Join(dir, "path"), "BUNDLE_FIXTURE="+fixture)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass {
				t.Fatalf("pass=%t want %t: %s", err == nil, tc.pass, out)
			}
			_, statErr := os.Stat(filepath.Join(dir, "clients", "bin", "claude"))
			if (statErr == nil) != tc.pass {
				t.Fatalf("extracted=%t want %t", statErr == nil, tc.pass)
			}
			if _, err := os.Lstat(filepath.Join(dir, "escape")); err == nil {
				t.Fatal("a bundle member was written outside the extraction directory")
			}
		})
	}
}

// bundle builds a gzip tar with the three client executables and an optional extra member.
func bundle(t *testing.T, extra *tar.Header) []byte {
	t.Helper()
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"claude", "cursor-agent", "codex"} {
		data := []byte("#!/bin/sh\nexit 0\n")
		if err := tw.WriteHeader(&tar.Header{Name: "bin/" + name, Mode: 0o755, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if extra != nil {
		if err := tw.WriteHeader(extra); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}
