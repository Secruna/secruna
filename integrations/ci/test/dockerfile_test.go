// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cirecipes

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// officialBase is a Docker Hub official library image (no namespace, no registry
// host) with a tag, referenced by a SHA-256 digest.
var officialBase = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*:[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}$`)

type instruction struct {
	keyword string
	args    string
}

func readInstructions(t *testing.T, path string) []instruction {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []instruction
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			t.Fatalf("%s: line continuations are not expected: %q", path, line)
		}
		keyword, args, _ := strings.Cut(line, " ")
		out = append(out, instruction{keyword: strings.ToUpper(keyword), args: strings.TrimSpace(args)})
	}
	return out
}

// A base without a resolved digest is refused by the unit tests too, not only by `make snapshot`.
func TestOfficialBaseNeedsAResolvedDigest(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		ref string
		ok  bool
	}{
		{"debian:trixie@sha256:" + digest, true},
		{"debian:trixie@sha256:UNPINNED", false},
		{"debian:trixie@sha256:" + digest[1:], false},
		{"debian:trixie", false},
		{"debian@sha256:" + digest, false},
		{"acme/debian:trixie@sha256:" + digest, false},
		{"registry.example.com/debian:trixie@sha256:" + digest, false},
	} {
		if officialBase.MatchString(tc.ref) != tc.ok {
			t.Errorf("%s: accepted = %v, want %v", tc.ref, !tc.ok, tc.ok)
		}
	}
}

// TestCIImageDockerfile checks the CI image definition without building it: one
// official-library base pinned by digest, no build-time package install or remote
// fetch, both executables copied, a non-root user and no entrypoint.
func TestCIImageDockerfile(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	instructions := readInstructions(t, filepath.Join(root, "integrations/ci/Dockerfile"))
	var from []string
	var user, entrypoint string
	copied := map[string]bool{}
	for _, in := range instructions {
		switch in.keyword {
		case "FROM":
			from = append(from, in.args)
		case "RUN", "ADD", "ARG", "ONBUILD":
			t.Errorf("unexpected %s %s: the image adds only release files to the pinned base", in.keyword, in.args)
		case "USER":
			user = in.args
		case "ENTRYPOINT":
			entrypoint = in.args
		case "COPY":
			fields := strings.Fields(in.args)
			copied[fields[len(fields)-1]] = true
		}
	}
	if len(from) != 1 || !officialBase.MatchString(from[0]) {
		t.Errorf("FROM = %q, want one official library image as name:tag@sha256:<digest>", from)
	}
	switch name, _, _ := strings.Cut(user, ":"); name {
	case "", "0", "root":
		t.Errorf("USER = %q, want a non-root user", user)
	}
	if entrypoint != "[]" {
		t.Errorf("ENTRYPOINT = %q, want []", entrypoint)
	}
	for _, dst := range []string{"/usr/local/bin/secruna", "/usr/local/bin/secruna-pr-base"} {
		if !copied[dst] {
			t.Errorf("no COPY to %s", dst)
		}
	}
}

// TestCIImageLicenceLabel: the CI image redistributes the base's operating system
// packages (Git, a shell, coreutils) under their own licences, so its build must not
// label the whole image Apache-2.0.
func TestCIImageLicenceLabel(t *testing.T) {
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Dockers []struct {
			ID         string   `yaml:"id"`
			Dockerfile string   `yaml:"dockerfile"`
			Flags      []string `yaml:"build_flag_templates"`
		} `yaml:"dockers"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, d := range cfg.Dockers {
		if d.Dockerfile != "integrations/ci/Dockerfile" {
			continue
		}
		seen++
		for _, flag := range d.Flags {
			if strings.HasPrefix(flag, "--label=org.opencontainers.image.licenses=") {
				t.Errorf("%s: %s labels the whole image with one licence", d.ID, flag)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d CI image entries in .goreleaser.yaml, want 2 (amd64 and arm64)", seen)
	}
}
