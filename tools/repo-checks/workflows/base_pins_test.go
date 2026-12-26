// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// make snapshot-base-pins refuses a release Dockerfile unless every FROM line resolves to an
// image pinned by a full SHA-256 digest, directly or through a pinned ARG, or names an
// earlier stage. One pinned line does not excuse another.
func TestSnapshotBasePinsEveryStage(t *testing.T) {
	makefile, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	pin := "@sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, dockerfile string
		ok               bool
	}{
		{"pinned FROM", "FROM example.test/base:1" + pin + "\n", true},
		{"pinned ARG", "ARG BASE_IMAGE=example.test/base:1" + pin + "\nFROM ${BASE_IMAGE}\n", true},
		{"pinned ARG without braces", "ARG BASE_IMAGE=example.test/base:1" + pin + "\nFROM $BASE_IMAGE\n", true},
		{"platform flag and stage alias", "FROM --platform=$BUILDPLATFORM example.test/go:1" + pin + " AS build\nFROM example.test/base:1" + pin + "\nCOPY --from=build /x /x\n", true},
		{"later stage from an earlier one", "FROM example.test/base:1" + pin + " AS base\nFROM base\n", true},
		{"unresolved placeholder", "FROM example.test/base:1@sha256:UNPINNED\n", false},
		{"second stage unpinned", "FROM example.test/go:1" + pin + " AS build\nFROM example.test/base:1\n", false},
		{"pinned ARG, literal unpinned FROM", "ARG BASE_IMAGE=example.test/base:1" + pin + "\nFROM example.test/base:1\n", false},
		{"pinned ARG, second FROM unpinned", "ARG BASE_IMAGE=example.test/base:1" + pin + "\nFROM ${BASE_IMAGE}\nFROM example.test/other:1\n", false},
		{"undefined ARG", "FROM ${OTHER}\n", false},
		{"unpinned ARG", "ARG BASE_IMAGE=example.test/base:1\nFROM ${BASE_IMAGE}\n", false},
		{"lower-case directive", "from example.test/base:1\n", false},
		{"short digest", "FROM example.test/base:1@sha256:" + strings.Repeat("a", 63) + "\n", false},
		{"upper-case digest", "FROM example.test/base:1@sha256:" + strings.Repeat("A", 64) + "\n", false},
		{"no FROM", "COPY x /x\n", false},
		{"pin only in a comment", "# FROM example.test/base:1" + pin + "\nFROM example.test/base:1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			// The Makefile reads the toolchain line of go.mod when it is parsed.
			for name, body := range map[string]string{"Makefile": string(makefile), "go.mod": "module example.test/m\n\ntoolchain go1.0.0\n", ".goreleaser.yaml": "version: 2\n", "Dockerfile": tc.dockerfile, "Pinned.Dockerfile": "FROM example.test/base:1" + pin + "\n"} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// The fixture is checked second, so a pinned first file cannot excuse it.
			cmd := exec.CommandContext(t.Context(), "make", "-s", "snapshot-base-pins", "PINS=true", "RELEASE_DOCKERFILES=Pinned.Dockerfile Dockerfile")
			cmd.Dir = root
			cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v output:\n%s", err, out)
			}
			if !tc.ok && !strings.Contains(string(out), "snapshot: unresolved base digest in Dockerfile") {
				t.Fatalf("missing reason naming the file:\n%s", out)
			}
		})
	}
}

// The committed release Dockerfiles pass the guard, so an unresolved digest fails here and not
// only on a Docker host.
func TestReleaseDockerfilesArePinned(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "make", "-s", "snapshot-base-pins", "PINS=true")
	cmd.Dir = "../../.."
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + t.TempDir()}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The snapshot runs the guard before any image build, unless archives only were requested.
func TestSnapshotRunsBasePinGuard(t *testing.T) {
	makefile, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(makefile)
	if !strings.Contains(text, `if [ "$$skip" != docker ]; then $(MAKE) -s snapshot-base-pins || exit $$?; fi;`) {
		t.Fatal("make snapshot does not run snapshot-base-pins before building images")
	}
	if strings.Contains(text, `grep -Eq '^(FROM|ARG BASE_IMAGE=)`) {
		t.Fatal("the any-line digest grep is still in use")
	}
}
