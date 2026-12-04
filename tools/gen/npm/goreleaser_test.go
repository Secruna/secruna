// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// goreleaserConfig is the part of .goreleaser.yaml that the generator depends on.
type goreleaserConfig struct {
	ProjectName string `yaml:"project_name"`
	Dist        string `yaml:"dist"`
	Builds      []struct {
		Binary string   `yaml:"binary"`
		GOOS   []string `yaml:"goos"`
		GOARCH []string `yaml:"goarch"`
		Ignore []struct {
			GOOS   string `yaml:"goos"`
			GOARCH string `yaml:"goarch"`
		} `yaml:"ignore"`
	} `yaml:"builds"`
	Archives []struct {
		Formats         []string `yaml:"formats"`
		FormatOverrides []struct {
			GOOS    string   `yaml:"goos"`
			Formats []string `yaml:"formats"`
		} `yaml:"format_overrides"`
		NameTemplate    string `yaml:"name_template"`
		WrapInDirectory *bool  `yaml:"wrap_in_directory"`
	} `yaml:"archives"`
	Checksum struct {
		NameTemplate string `yaml:"name_template"`
		Algorithm    string `yaml:"algorithm"`
	} `yaml:"checksum"`
	Snapshot struct {
		VersionTemplate string `yaml:"version_template"`
	} `yaml:"snapshot"`
}

// goreleaserDrift lists every place where the GoReleaser configuration
// disagrees with what the generator reads: the dist directory, the archive
// names, the binary at the top level of each archive, checksums.txt, the five
// platforms and the snapshot version form. Unparsable input is drift.
func goreleaserDrift(data []byte) []string {
	var cfg goreleaserConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return []string{"unparsable: " + err.Error()}
	}

	var drift []string

	add := func(format string, args ...any) { drift = append(drift, fmt.Sprintf(format, args...)) }

	if cfg.ProjectName != "secruna" {
		add("project_name %q, want secruna", cfg.ProjectName)
	}

	if cfg.Dist != "dist/release" {
		add("dist %q, want dist/release (the generator's -dist default)", cfg.Dist)
	}

	var targets []string

	if len(cfg.Builds) != 1 {
		add("%d builds, want 1", len(cfg.Builds))
	} else {
		b := cfg.Builds[0]
		if b.Binary != "secruna" {
			add("binary %q, want secruna", b.Binary)
		}

		for _, goos := range b.GOOS {
			for _, goarch := range b.GOARCH {
				ignored := slices.ContainsFunc(b.Ignore, func(i struct {
					GOOS   string `yaml:"goos"`
					GOARCH string `yaml:"goarch"`
				},
				) bool {
					return i.GOOS == goos && i.GOARCH == goarch
				})
				if !ignored {
					targets = append(targets, goos+"/"+goarch)
				}
			}
		}
	}

	var want []string
	for _, p := range platforms() {
		want = append(want, p.goos+"/"+p.goarch)
	}

	slices.Sort(targets)
	slices.Sort(want)

	if !slices.Equal(targets, want) {
		add("build targets %v, want %v", targets, want)
	}

	if len(cfg.Archives) != 1 {
		add("%d archives, want 1", len(cfg.Archives))
	} else {
		a := cfg.Archives[0]
		if !slices.Equal(a.Formats, []string{"tar.gz"}) {
			add("archive formats %v, want [tar.gz]", a.Formats)
		}

		if len(a.FormatOverrides) != 1 || a.FormatOverrides[0].GOOS != "windows" ||
			!slices.Equal(a.FormatOverrides[0].Formats, []string{"zip"}) {
			add("format_overrides must be exactly windows: [zip]")
		}

		if a.WrapInDirectory == nil || *a.WrapInDirectory {
			add("wrap_in_directory must be set to false: the generator reads the binary at the top level")
		}

		for _, p := range platforms() {
			ext := ".tar.gz"
			if p.goos == "windows" {
				ext = ".zip"
			}

			got := strings.NewReplacer(
				"{{ .ProjectName }}", cfg.ProjectName, "{{ .Version }}", testVersion,
				"{{ .Os }}", p.goos, "{{ .Arch }}", p.goarch,
			).Replace(a.NameTemplate) + ext
			if got != archiveName(testVersion, p) {
				add("archive name %q, generator reads %q", got, archiveName(testVersion, p))
			}
		}
	}

	if cfg.Checksum.NameTemplate != "checksums.txt" || cfg.Checksum.Algorithm != "sha256" {
		add("checksum %q/%q, want checksums.txt/sha256", cfg.Checksum.NameTemplate, cfg.Checksum.Algorithm)
	}

	// A snapshot version from a tag v0.1.0 and a short commit; the generator
	// refuses a version that is not SemVer.
	snapshot := strings.NewReplacer("{{ .Version }}", "0.1.0", "{{ .ShortCommit }}", "abc1234").
		Replace(cfg.Snapshot.VersionTemplate)
	if !semver.MatchString(snapshot) {
		add("snapshot version %q is refused by the generator", snapshot)
	}

	return drift
}

func TestGeneratorAgreesWithGoReleaserConfig(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(repo + "/.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}

	if drift := goreleaserDrift(data); len(drift) > 0 {
		t.Errorf(".goreleaser.yaml and tools/gen/npm disagree:\n%s", strings.Join(drift, "\n"))
	}

	// Negative controls: each change the generator cannot follow is reported.
	for _, tc := range []struct{ name, old, new, want string }{
		{"wrapped archive", "wrap_in_directory: false", "wrap_in_directory: true", "wrap_in_directory"},
		{"wrap unset", "wrap_in_directory: false", "", "wrap_in_directory"},
		{"other archive name", `name_template: "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}"`, `name_template: "{{ .ProjectName }}-{{ .Version }}-{{ .Os }}-{{ .Arch }}"`, "archive name"},
		{"other checksum file", "name_template: checksums.txt", "name_template: SHA256SUMS", "checksum"},
		{"other dist", "dist: dist/release", "dist: dist", "dist"},
		{"windows arm64 added", "goos: windows\n        goarch: arm64", "goos: windows\n        goarch: riscv64", "build targets"},
		{"snapshot not semver", `version_template: "{{ .Version }}-SNAPSHOT-{{ .ShortCommit }}"`, `version_template: "{{ .Version }}_{{ .ShortCommit }}"`, "snapshot version"},
		{"unparsable", "project_name: secruna", "project_name: [", "unparsable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(string(data), tc.old) {
				t.Fatalf("negative control is stale: %q is not in .goreleaser.yaml", tc.old)
			}

			drift := goreleaserDrift([]byte(strings.Replace(string(data), tc.old, tc.new, 1)))
			if !slices.ContainsFunc(drift, func(d string) bool { return strings.Contains(d, tc.want) }) {
				t.Errorf("drift %q does not report %q", drift, tc.want)
			}
		})
	}
}
