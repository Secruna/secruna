// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/parse"
)

const header = "schema: secruna.scan-config/v1\n"

// marker is a value that must never appear in an error text (SEC-4).
const marker = "zz-marker-value"

// examplePath is the example scan.yaml of the architecture, read in place so
// that the test follows the document (criterion 5).
const examplePath = "../../../docs/examples/scan/scan.yaml"

// TestParseExample: the example scan.yaml of the architecture loads and
// yields the keys Scan v0.1 uses.
func TestParseExample(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}

	got, err := Parse(t.Context(), data)
	if err != nil {
		t.Fatalf("Parse(example) = %v", err)
	}

	want := &Config{
		Rules:               Rules{Exclude: []string{"SCN-707"}, MinSeverity: "low"},
		Walk:                Walk{ExcludePaths: []string{"testdata/**", "docs/examples/**"}},
		TrustedHosts:        []string{"llm-gateway.acme.example"},
		TrustedMarketplaces: []string{"github:acme/claude-plugins"},
		AcceptTagPinningFor: []string{"anthropics"},
		ReadonlyServers:     []string{"docs"},
		GHA:                 GHA{RepositoryVisibility: "public", DefaultWorkflowPermissions: "read"},
		FailOn:              "high",
		Lock:                Lock{Path: "secruna.lock"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Parse(example) (-want +got):\n%s", diff)
	}
}

// TestDefaults: a file with only the schema line is the default
// configuration, and the defaults are those of the schema.
func TestDefaults(t *testing.T) {
	t.Parallel()

	want := &Config{
		GHA:  GHA{RepositoryVisibility: "unknown", DefaultWorkflowPermissions: "unknown"},
		Lock: Lock{Path: "secruna.lock"},
	}
	if diff := cmp.Diff(want, Default()); diff != "" {
		t.Errorf("Default() (-want +got):\n%s", diff)
	}

	got, err := Parse(t.Context(), []byte(header))
	if err != nil {
		t.Fatalf("Parse(minimal) = %v", err)
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Parse(minimal) (-want +got):\n%s", diff)
	}
}

// TestParseAllKeys: every key of the configuration is read, except suppress,
// which internal/scan/baseline reads.
func TestParseAllKeys(t *testing.T) {
	t.Parallel()

	doc := header + `rules:
  include: ["SCN-6*", "SCN-101"]
  exclude: ["*"]
  min_severity: high
  custom_dir: policy/rules
  custom: false
fail_on: medium
walk:
  exclude_paths: ["vendor/**"]
  max_file_bytes: 2048
  max_depth: 5
trusted_hosts: ["*.example.com:8443"]
trusted_marketplaces: ["github:acme/plugins"]
readonly_servers: ["docs"]
trusted_helpers: ["acme-creds"]
accept_tag_pinning_for: ["acme/tool"]
gha:
  default_workflow_permissions: write
  repository_visibility: private
  expected_write_scopes: [contents, id-token]
baseline: .secruna/baseline.json
lock:
  path: ci/secruna.lock
  verify: true
`
	custom := false

	got, err := Parse(t.Context(), []byte(doc))
	if err != nil {
		t.Fatalf("Parse = %v", err)
	}

	want := &Config{
		Rules:               Rules{Include: []string{"SCN-6*", "SCN-101"}, Exclude: []string{"*"}, MinSeverity: "high", CustomDir: "policy/rules", Custom: &custom},
		FailOn:              "medium",
		Walk:                Walk{ExcludePaths: []string{"vendor/**"}, MaxFileBytes: 2048, MaxDepth: 5},
		TrustedHosts:        []string{"*.example.com:8443"},
		TrustedMarketplaces: []string{"github:acme/plugins"},
		ReadonlyServers:     []string{"docs"},
		TrustedHelpers:      []string{"acme-creds"},
		AcceptTagPinningFor: []string{"acme/tool"},
		GHA:                 GHA{RepositoryVisibility: "private", DefaultWorkflowPermissions: "write", ExpectedWriteScopes: []string{"contents", "id-token"}},
		Baseline:            ".secruna/baseline.json",
		Lock:                Lock{Path: "ci/secruna.lock", Verify: true},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Parse (-want +got):\n%s", diff)
	}
}

// TestParseInvalid: every invalid document is config_invalid (exit 2), names
// the pointer of the fault where there is one, and never echoes the input.
func TestParseInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		doc     string
		pointer string // "" when the fault has no pointer
	}{
		{"unknown top-level key", header + marker + ": 1\n", "/" + marker},
		{"unknown key in rules", header + "rules:\n  " + marker + ": true\n", "/rules/" + marker},
		{"unknown key in gha", header + "gha:\n  visibility: " + marker + "\n", "/gha/visibility"},
		{"schema missing", "rules:\n  exclude: [SCN-101]\n", ""},
		{"wrong schema", "schema: " + marker + "\n", "/schema"},
		{"bad min_severity", header + "rules:\n  min_severity: " + marker + "\n", "/rules/min_severity"},
		{"bad rule glob", header + "rules:\n  include: [" + marker + "]\n", "/rules/include/0"},
		{"max_file_bytes too small", header + "walk:\n  max_file_bytes: 12\n", "/walk/max_file_bytes"},
		{"bad visibility", header + "gha:\n  repository_visibility: " + marker + "\n", "/gha/repository_visibility"},
		{"suppression without reason", header + "suppress:\n  - rule: SCN-101\n", "/suppress/0"},
		{"empty file", "", ""},
		{"not a mapping", "- " + marker + "\n", ""},
		{"not YAML", "schema: [" + marker + "\n", ""},
		{"two documents", header + "---\n" + header, ""},
		{"duplicate key", header + "baseline: a\nbaseline: " + marker + "\n", ""},
		{"baseline above the unit", header + "baseline: ../" + marker + "\n", "/baseline"},
		{"baseline above the unit after a directory", header + "baseline: a/../../" + marker + "\n", "/baseline"},
		{"absolute baseline", header + "baseline: /" + marker + "\n", "/baseline"},
		{"baseline on a drive", header + "baseline: 'C:" + marker + "'\n", "/baseline"},
		{"baseline with a backslash", header + "baseline: '..\\" + marker + "'\n", "/baseline"},
		{"baseline is the unit itself", header + "baseline: .\n", "/baseline"},
		{"lock path above the unit", header + "lock:\n  path: ../" + marker + "\n", "/lock/path"},
		{"empty lock path", header + "lock:\n  path: ''\n", "/lock/path"},
		{"local tag on a scalar", header + "baseline: !acme " + marker + "\n", ""},
		{"binary scalar", header + "baseline: !!binary aGk=\n", ""},
		{"local tag on a mapping", header + "rules: !acme {exclude: ['*']}\n", ""},
		{"local tag on a sequence", header + "trusted_hosts: !acme [example.com]\n", ""},
		{"boolean tag on another word", header + "rules:\n  custom: !!bool " + marker + "\n", ""},
		{"too large", header + "baseline: " + strings.Repeat("a", maxConfigBytes) + "\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Parse(t.Context(), []byte(tt.doc))
			if got != nil {
				t.Fatalf("Parse returned a configuration for an invalid document")
			}

			checkInvalid(t, err, tt.pointer)
		})
	}
}

// TestParseScalars: an unquoted date is a YAML timestamp and stays the text
// that was written, explicit standard tags keep their value, and a relative
// path may start with "./".
func TestParseScalars(t *testing.T) {
	t.Parallel()

	doc := header + `suppress:
  - rule: SCN-101
    reason: Reviewed by the platform team.
    expires: 2027-03-31
rules:
  custom: !!bool True
walk:
  max_file_bytes: !!int 2048
baseline: !!str ./baseline.json
`

	got, err := Parse(t.Context(), []byte(doc))
	if err != nil {
		t.Fatalf("Parse = %v", err)
	}

	custom := true
	want := Default()
	want.Rules.Custom = &custom
	want.Walk.MaxFileBytes = 2048
	want.Baseline = "./baseline.json"

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Parse (-want +got):\n%s", diff)
	}
}

// checkInvalid asserts that err is config_invalid with exit code 2, that its
// text names the pointer, and that it carries no marker value.
func checkInvalid(t *testing.T, err error, pointer string) {
	t.Helper()

	var inv *InvalidError
	if !errors.As(err, &inv) {
		t.Fatalf("error = %v, want *InvalidError", err)
	}

	if inv.Code() != "config_invalid" || inv.ExitCode() != 2 {
		t.Errorf("Code, ExitCode = %q, %d, want config_invalid, 2", inv.Code(), inv.ExitCode())
	}

	if pointer != "" && !strings.Contains(err.Error(), pointer) {
		t.Errorf("error %q does not name the pointer %q", err, pointer)
	}

	text := strings.ReplaceAll(err.Error(), "/"+marker, "")
	if strings.Contains(text, marker) {
		t.Errorf("error %q echoes the input", err)
	}
}

// TestParseYAMLLimits: the YAML limits of the parser reject the file, and
// the error carries the parser's diagnostic and limit, so that a missing
// limit fails the test instead of a schema fault passing it. The alias case
// is schema-valid (rules.include allows repeats); the depth case cannot be,
// because the schema has no open value, so its diagnostic is what proves it.
func TestParseYAMLLimits(t *testing.T) {
	t.Parallel()

	deep := parse.MaxDepth + 2
	tests := []struct {
		name  string
		doc   string
		limit parse.Limit
	}{
		{"too deep", header + "rules: " + strings.Repeat("[", deep) + strings.Repeat("]", deep) + "\n", parse.LimitDepth},
		{"too many aliases", includeAliases(parse.MaxYAMLAliases + 1), parse.LimitYAMLAliases},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Parse(t.Context(), []byte(tt.doc))
			if got != nil {
				t.Fatal("Parse returned a configuration beyond a YAML limit")
			}

			checkInvalid(t, err, "")

			var inv *InvalidError
			_ = errors.As(err, &inv)

			if inv.Diagnostic != parse.CodeParseLimitExceeded || inv.Limit != tt.limit {
				t.Errorf("Diagnostic, Limit = %q, %q, want %q, %q", inv.Diagnostic, inv.Limit, parse.CodeParseLimitExceeded, tt.limit)
			}
		})
	}

	// The control: as many aliases as the limit allows load.
	if _, err := Parse(t.Context(), []byte(includeAliases(parse.MaxYAMLAliases))); err != nil {
		t.Errorf("Parse(%d aliases) = %v, want a configuration", parse.MaxYAMLAliases, err)
	}
}

// includeAliases returns a schema-valid document whose rules.include holds
// one anchored glob and n aliases of it.
func includeAliases(n int) string {
	return header + "rules:\n  include: [&g SCN-101" + strings.Repeat(", *g", n) + "]\n"
}

// TestInvalidErrorEscapesKeys: a key name of the file reaches the error text
// only with its control, escape and format characters escaped (S11).
func TestInvalidErrorEscapesKeys(t *testing.T) {
	t.Parallel()

	// rlo is the escaped form of U+202E (right-to-left override), kept out of
	// the source as a raw character.
	rlo := `\` + "u202e"

	doc := header + `"zz\e[31m` + rlo + `\x7f": 1` + "\n"

	_, err := Parse(t.Context(), []byte(doc))
	checkInvalid(t, err, `/zz\x1b[31m`+rlo+`\x7f (`)

	for _, r := range err.Error() {
		if r < 0x20 || r == 0x7f || r == 0x202e {
			t.Fatalf("error %q holds the raw character %U", err, r)
		}
	}
}

// writeRepo creates a unit directory whose .secruna/scan.yaml is doc.
func writeRepo(t *testing.T, doc string) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".secruna"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, RepoConfigPath), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// TestLoad: the repository file, --config FILE and --ignore-repo-config.
func TestLoad(t *testing.T) {
	t.Parallel()

	excludeAll := header + "rules:\n  exclude: [\"*\"]\n"
	repo := writeRepo(t, excludeAll)

	other := filepath.Join(t.TempDir(), "other.yaml")
	if err := os.WriteFile(other, []byte(header+"rules:\n  exclude: [SCN-101]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		src  Source
		want *Config
	}{
		{"no repository file", Source{UnitDir: t.TempDir()}, Default()},
		{"repository file", Source{UnitDir: repo}, withExclude("*")},
		{"--ignore-repo-config ignores a file that excludes every rule", Source{UnitDir: repo, IgnoreRepoConfig: true}, Default()},
		{"--config replaces the repository file", Source{UnitDir: repo, ConfigFile: other}, withExclude("SCN-101")},
		{"--config with --ignore-repo-config", Source{UnitDir: repo, ConfigFile: other, IgnoreRepoConfig: true}, withExclude("SCN-101")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Load(t.Context(), tt.src)
			if err != nil {
				t.Fatalf("Load = %v", err)
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Load (-want +got):\n%s", diff)
			}
		})
	}
}

func withExclude(globs ...string) *Config {
	c := Default()
	c.Rules.Exclude = globs

	return c
}

// TestLoadInvalid: an unknown key in the repository file, a missing --config
// file and a scan.yaml that links outside the unit are config_invalid.
func TestLoadInvalid(t *testing.T) {
	t.Parallel()

	outside := filepath.Join(t.TempDir(), "scan.yaml")
	if err := os.WriteFile(outside, []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}

	linked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linked, ".secruna"), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(outside, filepath.Join(linked, RepoConfigPath)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		src     Source
		pointer string
	}{
		{"unknown key", Source{UnitDir: writeRepo(t, header+"rulez: {}\n")}, "/rulez"},
		{"missing --config file", Source{UnitDir: t.TempDir(), ConfigFile: filepath.Join(t.TempDir(), "absent.yaml")}, ""},
		{"link outside the unit", Source{UnitDir: linked}, ""},
		{"directory instead of a file", Source{UnitDir: t.TempDir(), ConfigFile: t.TempDir()}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := Load(t.Context(), tt.src)
			if got != nil {
				t.Fatal("Load returned a configuration for invalid input")
			}

			checkInvalid(t, err, tt.pointer)
		})
	}
}

// TestParseCancelled: a cancelled context is config_invalid, not a default.
func TestParseCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	got, err := Parse(ctx, []byte(header))
	if got != nil {
		t.Fatal("Parse returned a configuration under a cancelled context")
	}

	checkInvalid(t, err, "")
}

// FuzzParse: Parse never panics and returns either a configuration or a
// config_invalid error, never both and never neither.
func FuzzParse(f *testing.F) {
	f.Add([]byte(header))
	f.Add([]byte(header + "rules:\n  include: [SCN-6*]\n"))
	f.Add([]byte("a: &a [*a]\n"))

	if data, err := os.ReadFile(examplePath); err == nil {
		f.Add(data)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Parse(t.Context(), data)
		if (got == nil) == (err == nil) {
			t.Fatalf("Parse = %v, %v", got, err)
		}

		var inv *InvalidError
		if err != nil && !errors.As(err, &inv) {
			t.Fatalf("error %v is not *InvalidError", err)
		}
	})
}
