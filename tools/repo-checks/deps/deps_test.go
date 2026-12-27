// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package deps_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/deps"
	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/licences"
)

// now is the fixed clock of every test: no test reads the real clock.
func now() time.Time {
	return time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
}

// recorded answers a lookup from the proxy responses recorded under
// testdata/proxy (the body of <proxy>/<module>/@v/<version>.info). A module
// without a recording is an error, as an unreachable proxy would be.
func recorded(_ context.Context, module deps.Module) (deps.Info, error) {
	content, err := os.ReadFile(filepath.Join("testdata", "proxy", module.Path, "@v", module.Version+".info"))
	if err != nil {
		return deps.Info{}, err
	}

	var info deps.Info

	err = json.Unmarshal(content, &info)

	return info, err
}

func read(t *testing.T, name string) []byte {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}

	return content
}

// modules returns the modules that a fixture go.mod builds with.
func modules(t *testing.T, name string) []deps.Module {
	t.Helper()

	mod, err := deps.ParseGoModFile(read(t, name))
	if err != nil {
		t.Fatalf("ParseGoModFile(%s): %v", name, err)
	}

	return mod.Built()
}

// recordedNpm answers a registry lookup from the packuments recorded under
// testdata/npm (the body of https://registry.npmjs.org/<name>).
func recordedNpm(_ context.Context, module deps.Module) (deps.Info, error) {
	content, err := os.ReadFile(filepath.Join("testdata", "npm", module.Path+".json"))
	if err != nil {
		return deps.Info{}, err
	}

	return deps.ParsePackument(content, module.Version)
}

// The go.mod lexer reads "(" as a token of its own, so "require(" opens a
// block; forms the parser does not know are refused, never skipped.
func TestParseGoModForms(t *testing.T) {
	t.Parallel()

	got := modules(t, "cooling/bump-head.go.mod")
	want := []deps.Module{
		{Path: "example.com/acme/bumped", Version: "v1.1.0"},
		{Path: "example.com/acme/fork", Version: "v0.0.1"},
	}

	if !slices.Equal(got, want) {
		t.Fatalf("Built(bump-head) = %v, want %v (require( is a block; lib is replaced by the fork)", got, want)
	}

	for _, bad := range []string{
		"module m\nrequire ( example.com/acme/lib v1.0.0 )\n",
		"module m\nrequires example.com/acme/lib v1.0.0\n",
		"module m\nrequire (\n\texample.com/acme/lib v1.0.0\n",
		"module m\nreplace example.com/acme/lib => example.com/acme/fork\n",
		"module m\nreplace example.com/acme/lib v1.0.0\n",
		"module m\nreplace example.com/acme/lib => ./fork v1.0.0\n",
	} {
		if _, err := deps.ParseGoModFile([]byte(bad)); err == nil {
			t.Errorf("ParseGoModFile accepted %q", bad)
		}
	}

	local, err := deps.ParseGoModFile([]byte("module m\nrequire example.com/acme/lib v1.0.0\nreplace (\n\texample.com/acme/lib v1.0.0 => ../lib\n)\n"))
	if err != nil || len(local.Built()) != 0 {
		t.Errorf("a directory replacement builds from the repository: Built = %v, err %v", local.Built(), err)
	}
}

// An existing module moved to a version published 2 days ago, and a replace
// directive to a fork published yesterday, are both refused; the unchanged
// version of the replaced module is not looked up.
func TestCoolingOffBumpAndReplace(t *testing.T) {
	t.Parallel()

	findings := deps.CoolingOff(context.Background(), modules(t, "cooling/bump-base.go.mod"), modules(t, "cooling/bump-head.go.mod"), recorded, now(), nil)

	var got []string
	for _, finding := range findings {
		got = append(got, finding.Module.Path+"@"+finding.Module.Version)
	}

	if want := []string{"example.com/acme/bumped@v1.1.0", "example.com/acme/fork@v0.0.1"}; !slices.Equal(got, want) || exitOf(findings) != kit.ExitViolation {
		t.Fatalf("findings = %+v, want refusals of %q", findings, want)
	}

	var stdout, stderr bytes.Buffer

	args := []string{"cooling-off", "-base", "testdata/cooling/bump-base.go.mod", "-head", "testdata/cooling/bump-head.go.mod"}
	if code := deps.Main(context.Background(), args, &stdout, &stderr, deps.Env{Now: now, Lookup: recorded}); code != kit.ExitViolation {
		t.Errorf("cooling-off: exit %d, want %d; stdout %q stderr %q", code, kit.ExitViolation, stdout.String(), stderr.String())
	}
}

// The cooling-off period covers the web lock file: a package version that is
// new in the head lock and was published 2 days ago (time read from a recorded
// registry answer) is refused, and passes with the label.
func TestCoolingOffWeb(t *testing.T) {
	t.Parallel()

	env := deps.Env{Now: now, Lookup: recorded, Registry: recordedNpm}
	args := []string{"cooling-off", "-kind", "pnpm", "-base", "testdata/drift/pnpm-lock.yaml", "-head", "testdata/cooling/head-pnpm-lock.yaml"}

	for _, tc := range []struct {
		labels string
		want   int
	}{{"", kit.ExitViolation}, {"[]", kit.ExitViolation}, {`["` + deps.FixLabel + `"]`, kit.ExitClean}} {
		var stdout, stderr bytes.Buffer

		code := deps.Main(context.Background(), append(args, "-labels", tc.labels), &stdout, &stderr, env)
		if code != tc.want || !strings.Contains(stdout.String(), `"react@19.3.2": published 2026-11-21T12:00:00Z, 2 days ago`) {
			t.Errorf("labels %q: exit %d, want %d; stdout %q stderr %q", tc.labels, code, tc.want, stdout.String(), stderr.String())
		}
	}

	for _, bad := range [][]string{
		{"cooling-off", "-kind", "pnpm", "-base", "testdata/drift/pnpm-lock.yaml", "-head", "testdata/cooling/head.go.mod"},
		{"cooling-off", "-kind", "npm", "-base", "testdata/drift/pnpm-lock.yaml", "-head", "testdata/cooling/head-pnpm-lock.yaml"},
	} {
		var stdout, stderr bytes.Buffer
		if code := deps.Main(context.Background(), bad, &stdout, &stderr, env); code != kit.ExitCannotRun {
			t.Errorf("%q: exit %d, want %d", bad, code, kit.ExitCannotRun)
		}
	}

	var stdout, stderr bytes.Buffer
	if code := deps.Main(context.Background(), args, &stdout, &stderr, deps.Env{Now: now, Lookup: recorded}); code != kit.ExitCannotRun {
		t.Errorf("without a registry lookup: exit %d, want %d", code, kit.ExitCannotRun)
	}
}

// LockPackages reads the package keys of every document of the lock file.
func TestLockPackages(t *testing.T) {
	t.Parallel()

	got, err := deps.LockPackages(read(t, "drift/pnpm-lock.yaml"))
	want := []deps.Module{
		{Path: "@types/react", Version: "19.3.0"},
		{Path: "@typescript/typescript6", Version: "6.0.2"},
		{Path: "node", Version: "runtime:24.22.3"},
		{Path: "pnpm", Version: "12.21.0"},
		{Path: "react", Version: "19.3.1"},
		{Path: "scheduler", Version: "0.28.0"},
	}

	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("LockPackages = %v, %v; want %v", got, err, want)
	}

	for _, bad := range []string{"", "lockfileVersion: '9.0'\n", "packages:\n  react:\n    resolution: {}\n", "packages:\n  '@19.3.1':\n"} {
		if _, err := deps.LockPackages([]byte(bad)); err == nil {
			t.Errorf("LockPackages accepted %q", bad)
		}
	}
}

// The lock parser reads the block layout that pnpm writes. Other YAML that
// means the same (flow maps, another indentation, merge keys, escaped keys) is
// refused: read as an empty section it would leave nothing to check.
func TestLockLayoutIsRefused(t *testing.T) {
	t.Parallel()

	manifest, lock := read(t, "drift/package.json"), string(read(t, "drift/pnpm-lock.yaml"))

	const (
		packages = "packages:\n\n  react@19.3.1:\n    resolution: {integrity: sha512-BBBB}\n"
		root     = "  .:\n    dependencies:\n      react:\n        specifier: 19.3.1\n        version: 19.3.1\n"
		snapshot = "  react@19.3.1:\n    dependencies:\n      scheduler: 0.28.0\n"
	)

	for _, tc := range []struct{ name, old, replacement string }{
		{"flow map of packages", packages, "packages: {react@19.3.1: {resolution: {integrity: sha512-BBBB}}}\n"},
		{"flow map of one package", packages, "packages:\n\n  react@19.3.1: {resolution: {integrity: sha512-BBBB}}\n"},
		{"flow map on the next line", packages, "packages:\n  {react@19.3.1: {resolution: {integrity: sha512-BBBB}}}\n"},
		{"four spaces", packages, "packages:\n    react@19.3.1:\n        resolution: {integrity: sha512-BBBB}\n"},
		{"one space", packages, "packages:\n react@19.3.1:\n  resolution: {integrity: sha512-BBBB}\n"},
		{"tab", packages, "packages:\n\treact@19.3.1:\n"},
		{"anchor", packages, "packages: &all\n\n  react@19.3.1:\n    resolution: {integrity: sha512-BBBB}\n"},
		{"flow document", "\n---\nlockfileVersion: '9.0'\n", "\n---\n{lockfileVersion: '9.0'}\n"},
		{"document marker with content", "\n---\nlockfileVersion: '9.0'\n", "\n--- # next\nlockfileVersion: '9.0'\n"},
		{"escaped section name", packages, strings.Replace(packages, "packages", `"p\u0061ckages"`, 1)},
		{"quoted section name", packages, strings.Replace(packages, "packages", `"packages"`, 1)},
		{"flow map of dependencies", root, "  .:\n    dependencies: {react: {specifier: 19.3.1, version: 19.3.1}}\n"},
		{"flow map of one dependency", root, "  .:\n    dependencies:\n      react: {specifier: 19.3.1, version: 19.3.1}\n"},
		{"flow map of a snapshot", snapshot, "  react@19.3.1:\n    dependencies: {scheduler: 0.28.0}\n"},
		{"snapshot indented further", snapshot, "  react@19.3.1:\n      dependencies:\n        scheduler: 0.28.0\n"},
		{"merge key in a snapshot", snapshot, "  react@19.3.1:\n    <<: *shared\n"},
		{"escaped key in a snapshot", snapshot, "  react@19.3.1:\n    \"d\\u0065pendencies\":\n      scheduler: 0.28.0\n"},
	} {
		if !strings.Contains(lock, tc.old) {
			t.Fatalf("%s: the fixture has no %q", tc.name, tc.old)
		}

		changed := []byte(strings.Replace(lock, tc.old, tc.replacement, 1))

		if list, err := deps.LockPackages(changed); err == nil {
			t.Errorf("%s: LockPackages = %v, want an error", tc.name, list)
		}

		if problems, err := deps.DriftPnpm(manifest, changed); err == nil {
			t.Errorf("%s: DriftPnpm = %q, want an error", tc.name, problems)
		}

		if list, err := deps.PnpmProduction(changed); err == nil {
			t.Errorf("%s: PnpmProduction = %v, want an error", tc.name, list)
		}
	}

	// What pnpm does write stays readable: empty sections, a deprecation text
	// over several lines, and comments.
	for name, change := range map[string][2]string{
		"text block": {packages, packages + "    deprecated: |-\n      Use another package\n\n         {see: the notes}\n"},
		"comment":    {packages, "# a comment\n" + strings.Replace(packages, "packages:\n", "packages:\n# a comment\n", 1)},
	} {
		if problems, err := deps.DriftPnpm(manifest, []byte(strings.Replace(lock, change[0], change[1], 1))); err != nil || len(problems) != 0 {
			t.Errorf("%s: problems %q, err %v; want none", name, problems, err)
		}
	}

	if list, err := deps.LockPackages([]byte("lockfileVersion: '9.0'\n\npackages: {}\n")); err != nil || len(list) != 0 {
		t.Errorf("an empty packages section: %v, %v; want an empty list", list, err)
	}
}

// A registry answer without the version, without a readable time, or that is
// not JSON is an error, so that the cooling-off check refuses the version.
func TestParsePackument(t *testing.T) {
	t.Parallel()

	info, err := deps.ParsePackument(read(t, "npm/react.json"), "19.3.2")
	if err != nil || info.Version != "19.3.2" || !info.Time.Equal(time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("ParsePackument = %+v, %v", info, err)
	}

	for _, tc := range []struct{ body, version string }{
		{`{"time": {"19.3.1": "2026-10-01T12:00:00Z"}}`, "19.3.2"},
		{`{"time": {"19.3.2": "yesterday"}}`, "19.3.2"},
		{`{"time": ["19.3.2"]}`, "19.3.2"},
		{`not json`, "19.3.2"},
	} {
		if _, err := deps.ParsePackument([]byte(tc.body), tc.version); err == nil {
			t.Errorf("ParsePackument(%q, %s) gave no error", tc.body, tc.version)
		}
	}
}

// The pnpm settings that refuse install scripts and young versions must stay.
func TestMissingSettings(t *testing.T) {
	t.Parallel()

	const workspace = "integrations/azure-devops/pnpm-workspace.yaml"

	files := map[string]string{workspace: "ignoreScripts: true\nminimumReleaseAge: 10080\n"}
	reader := func(name string) ([]byte, error) {
		content, ok := files[name]
		if !ok {
			return nil, os.ErrNotExist
		}

		return []byte(content), nil
	}

	if got := deps.MissingSettings(reader); len(got) != 0 {
		t.Fatalf("complete settings: %q", got)
	}

	files[workspace] = "ignoreScripts: true\nminimumReleaseAge: 0\n"

	want := []string{workspace + `: "minimumReleaseAge" must be set to "10080", and only to it`}
	if got := deps.MissingSettings(reader); !slices.Equal(got, want) {
		t.Errorf("MissingSettings = %q, want %q", got, want)
	}

	// A second line that turns a setting off is a problem; so is any build
	// allow-list (the build allow-lists nothing).
	files[workspace] = "ignoreScripts: true # no scripts\nignoreScripts: false\nminimumReleaseAge: 10080\n" +
		"\"onlyBuiltDependencies\":\n  - esbuild\nallowBuilds:\n  esbuild: true\nnested:\n  dangerouslyAllowAllBuilds: true\n"

	want = []string{
		workspace + `: "allowBuilds" allows install scripts; the build allow-lists nothing`,
		workspace + `: "ignoreScripts" must be set to "true", and only to it`,
		workspace + `: "onlyBuiltDependencies" allows install scripts; the build allow-lists nothing`,
	}
	if got := deps.MissingSettings(reader); !slices.Equal(got, want) {
		t.Errorf("MissingSettings = %q, want %q", got, want)
	}

	delete(files, workspace)

	if got := deps.MissingSettings(reader); len(got) != 2 {
		t.Errorf("unreadable settings file: %q, want both required keys missing", got)
	}
}

func TestParseGoModRequirements(t *testing.T) {
	t.Parallel()

	got := modules(t, "cooling/head.go.mod")
	want := []deps.Module{
		{Path: "example.com/acme/aged", Version: "v2.1.0"},
		{Path: "example.com/acme/fresh", Version: "v1.3.0"},
		{Path: "example.com/acme/lib", Version: "v1.0.0"},
	}

	if !slices.Equal(got, want) {
		t.Fatalf("Built = %v, want %v (replace targets are not requirements)", got, want)
	}

	if _, err := deps.ParseGoModFile([]byte("require (\n\texample.com/acme/lib\n)\n")); err == nil {
		t.Error("ParseGoModFile accepted a requirement without a version")
	}
}

// A go.mod change to a version published 2 days ago
// (date read from a recorded proxy response) fails the cooling-off check, and
// passes with the label. The older update and the unchanged module pass.
func TestCoolingOff(t *testing.T) {
	t.Parallel()

	base, head := modules(t, "cooling/base.go.mod"), modules(t, "cooling/head.go.mod")
	fresh := deps.Module{Path: "example.com/acme/fresh", Version: "v1.3.0"}

	for _, tc := range []struct {
		name   string
		labels []string
		waived bool
	}{
		{"no label", nil, false},
		{"another label", []string{"dependency-change"}, false},
		{"vulnerability fix", []string{"dependency-change", deps.FixLabel}, true},
	} {
		findings := deps.CoolingOff(context.Background(), base, head, recorded, now(), tc.labels)
		if len(findings) != 1 || findings[0].Module != fresh || findings[0].Waived != tc.waived {
			t.Fatalf("%s: findings = %+v, want only %v with waived=%v", tc.name, findings, fresh, tc.waived)
		}

		if !strings.Contains(findings[0].Reason, "2 days") {
			t.Errorf("%s: reason %q does not state the age", tc.name, findings[0].Reason)
		}

		if code := exitOf(findings); (code == kit.ExitClean) != tc.waived {
			t.Errorf("%s: exit code %d, waived %v", tc.name, code, tc.waived)
		}
	}

	if findings := deps.CoolingOff(context.Background(), head, head, recorded, now(), nil); len(findings) != 0 {
		t.Errorf("an unchanged go.mod gave findings %+v", findings)
	}
}

// Fail closed: a version whose publication time cannot be read is refused,
// and the label does not waive what could not be assessed.
func TestCoolingOffUnknownPublicationIsRefused(t *testing.T) {
	t.Parallel()

	head := modules(t, "cooling/unknown.go.mod")

	for _, lookup := range []deps.Lookup{
		recorded,
		func(context.Context, deps.Module) (deps.Info, error) {
			return deps.Info{}, errors.New("proxy unreachable")
		},
		func(_ context.Context, m deps.Module) (deps.Info, error) { return deps.Info{Version: m.Version}, nil },
		func(context.Context, deps.Module) (deps.Info, error) {
			return deps.Info{Version: "v9.9.9", Time: now().AddDate(-1, 0, 0)}, nil
		},
	} {
		findings := deps.CoolingOff(context.Background(), nil, head, lookup, now(), []string{deps.FixLabel})
		if len(findings) != 1 || findings[0].Waived || exitOf(findings) != kit.ExitViolation {
			t.Errorf("findings = %+v, want one refusal that the label does not waive", findings)
		}
	}
}

func exitOf(findings []deps.Finding) int {
	for _, finding := range findings {
		if !finding.Waived {
			return kit.ExitViolation
		}
	}

	return kit.ExitClean
}

// The command reads both go.mod files and the labels, and uses the injected
// clock and lookup. The labels are a JSON array of names (toJSON in the
// workflow), so a label whose name holds a comma is one label, never two; an
// unreadable list is exit code 2.
func TestMainCoolingOff(t *testing.T) {
	t.Parallel()

	env := deps.Env{Now: now, Lookup: recorded}
	args := []string{"cooling-off", "-base", "testdata/cooling/base.go.mod", "-head", "testdata/cooling/head.go.mod"}

	for _, tc := range []struct {
		labels string
		want   int
	}{
		{"", kit.ExitViolation},
		{"null", kit.ExitViolation},
		{`["docs,` + deps.FixLabel + `"]`, kit.ExitViolation},
		{deps.FixLabel, kit.ExitCannotRun},
		{`["dependency-change", 7]`, kit.ExitCannotRun},
		{"[\n  \"dependency-change\",\n  \"" + deps.FixLabel + "\"\n]", kit.ExitClean},
	} {
		if tc.want == kit.ExitCannotRun {
			var stdout, stderr bytes.Buffer
			if code := deps.Main(context.Background(), append(args, "-labels", tc.labels), &stdout, &stderr, env); code != tc.want {
				t.Errorf("labels %q: exit %d, want %d", tc.labels, code, tc.want)
			}

			continue
		}

		var stdout, stderr bytes.Buffer

		code := deps.Main(context.Background(), append(args, "-labels", tc.labels), &stdout, &stderr, env)
		if code != tc.want || !strings.Contains(stdout.String(), "example.com/acme/fresh@v1.3.0") {
			t.Errorf("labels %q: exit %d, want %d; stdout %q stderr %q", tc.labels, code, tc.want, stdout.String(), stderr.String())
		}
	}

	var stdout, stderr bytes.Buffer
	if code := deps.Main(context.Background(), []string{"cooling-off", "-head", "testdata/cooling/head.go.mod"}, &stdout, &stderr, env); code != kit.ExitCannotRun {
		t.Errorf("without -base: exit %d, want %d", code, kit.ExitCannotRun)
	}
}

// A dependency with a GPL licence (and one with an
// unknown licence) fails the licence gate; the allowed one passes.
func TestLicenceGate(t *testing.T) {
	t.Parallel()

	components, err := deps.ParseGoReport(read(t, "licences/go-report.csv"))
	if err != nil {
		t.Fatalf("ParseGoReport: %v", err)
	}

	got := deps.LicenceOffences(components, licences.Policy{Allowed: []string{"Apache-2.0", "MIT"}})
	want := []string{
		`example.com/acme/copyleft: licence "GPL-3.0" is not on the allow-list`,
		`example.com/acme/mystery: licence "Unknown" is not on the allow-list`,
	}

	if !slices.Equal(got, want) {
		t.Fatalf("LicenceOffences = %q, want %q", got, want)
	}

	for _, report := range []string{"example.com/acme/lib,MIT\n", "example.com/acme/lib\x07,u,MIT\n"} {
		if _, err := deps.ParseGoReport([]byte(report)); err == nil {
			t.Errorf("ParseGoReport accepted %q", report)
		}
	}
}

// The command "licences" applies the allow-list of the scope shipped of
// tools/repo-checks/licences/allowlist.txt to the GPL fixture.
func TestMainLicences(t *testing.T) {
	t.Parallel()

	clean := filepath.Join(t.TempDir(), "clean.csv")
	if err := os.WriteFile(clean, []byte("example.com/acme/lib,https://example.com/acme/lib/LICENSE,MIT\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	empty := filepath.Join(t.TempDir(), "empty.csv")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"-go", empty}, kit.ExitCannotRun},
		{[]string{"-go", clean, "-go", empty}, kit.ExitCannotRun},
		{[]string{"-go", clean, "-go", "testdata/licences/go-report.csv"}, kit.ExitViolation},
		{[]string{"-go", clean}, kit.ExitClean},
		{[]string{"-go", "testdata/licences/no-such.csv"}, kit.ExitCannotRun},
		{nil, kit.ExitCannotRun},
	} {
		var stdout, stderr bytes.Buffer

		code := deps.Main(context.Background(), append([]string{"licences"}, tc.args...), &stdout, &stderr, deps.Env{})
		if code != tc.want {
			t.Errorf("licences %q: exit %d, want %d; stdout %q", tc.args, code, tc.want, stdout.String())
		}

		if tc.want == kit.ExitViolation && !strings.Contains(stdout.String(), `example.com/acme/copyleft: licence "GPL-3.0"`) {
			t.Errorf("licences: stdout %q does not name the GPL module", stdout.String())
		}
	}
}

func TestRiverLicenceBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		module, licence string
		want            int
	}{
		{"github.com/riverqueue/river", "MPL-2.0", kit.ExitClean},
		{"github.com/riverqueue/river/riverdriver/riverpgxv5", "MPL-2.0", kit.ExitClean},
		{"example.com/acme/library", "MPL-2.0", kit.ExitViolation},
		{"github.com/riverqueue/riverx", "MPL-2.0", kit.ExitViolation},
		{"github.com/evil/github.com/riverqueue/river", "MPL-2.0", kit.ExitViolation},
		{"github.com/riverqueue/river", "GPL-3.0", kit.ExitViolation},
		{"github.com/riverqueue/river", "Unknown", kit.ExitViolation},
		{"github.com/riverqueue/river", "", kit.ExitViolation},
	} {
		t.Run(tc.module+"/"+tc.licence, func(t *testing.T) {
			t.Parallel()

			report := filepath.Join(t.TempDir(), "go.csv")
			if err := os.WriteFile(report, []byte(tc.module+",https://example.com/LICENSE,"+tc.licence+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			var stdout, stderr bytes.Buffer

			code := deps.Main(context.Background(), []string{"licences", "-go", report}, &stdout, &stderr, deps.Env{})
			if code != tc.want {
				t.Fatalf("exit %d, want %d; stdout %s; stderr %s", code, tc.want, &stdout, &stderr)
			}

			if tc.want == kit.ExitViolation && !strings.Contains(stdout.String(), tc.module) {
				t.Fatal("offence does not identify the rejected module")
			}
		})
	}
}

// The notices list the third-party requirements of the go.mod files and the
// production closure of the lock file (not its dev dependencies), sorted, and
// the same input gives the same file. An incomplete lock file is refused.
func TestMainNotices(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "NOTICES")
	args := []string{
		"notices", "-go", "testdata/cooling/head.go.mod", "-go", "testdata/cooling/base.go.mod",
		"-pnpm", "testdata/drift/pnpm-lock.yaml", "-out", out,
	}

	var first []byte

	for range 2 {
		var stdout, stderr bytes.Buffer
		if code := deps.Main(context.Background(), args, &stdout, &stderr, deps.Env{}); code != kit.ExitClean {
			t.Fatalf("notices: exit %d, stdout %q stderr %q", code, stdout.String(), stderr.String())
		}

		content, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}

		if first != nil && !bytes.Equal(first, content) {
			t.Fatalf("notices differ between two runs")
		}

		first = content
	}

	text := string(first)
	want := "  example.com/acme/aged v2.0.0\n  example.com/acme/aged v2.1.0\n  example.com/acme/fresh v1.3.0\n  example.com/acme/lib v1.0.0\n\n" +
		"Azure DevOps extension (integrations/azure-devops, production dependencies):\n  react 19.3.1\n  scheduler 0.28.0\n"

	if !strings.HasSuffix(text, want) || strings.Contains(text, "@types/react") {
		t.Errorf("notices end with:\n%s\nwant:\n%s", text, want)
	}

	var stdout, stderr bytes.Buffer
	for _, bad := range [][]string{
		{"notices", "-go", "testdata/cooling/head.go.mod", "-pnpm", "testdata/drift/pnpm-lock-drift.yaml", "-out", out},
		{"notices", "-pnpm", "testdata/drift/pnpm-lock.yaml", "-out", out},
	} {
		if code := deps.Main(context.Background(), bad, &stdout, &stderr, deps.Env{}); code != kit.ExitCannotRun {
			t.Errorf("%q: exit %d, want %d", bad, code, kit.ExitCannotRun)
		}
	}
}

// The notices name what is distributed: the target of a replace directive, not
// the module that it replaces.
func TestMainNoticesReplace(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "NOTICES")
	args := []string{"notices", "-go", "testdata/cooling/bump-head.go.mod", "-pnpm", "testdata/drift/pnpm-lock.yaml", "-out", out}

	var stdout, stderr bytes.Buffer
	if code := deps.Main(context.Background(), args, &stdout, &stderr, deps.Env{}); code != kit.ExitClean {
		t.Fatalf("notices: exit %d, stdout %q stderr %q", code, stdout.String(), stderr.String())
	}

	content, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	if text := string(content); !strings.Contains(text, "  example.com/acme/bumped v1.1.0\n  example.com/acme/fork v0.0.1\n") || strings.Contains(text, "example.com/acme/lib") {
		t.Errorf("notices = %s\nwant the fork in place of the module that it replaces", text)
	}
}

// A lock file that does not match its manifest fails
// the drift check; the matching one passes.
func TestDriftPnpm(t *testing.T) {
	t.Parallel()

	manifest := read(t, "drift/package.json")

	problems, err := deps.DriftPnpm(manifest, read(t, "drift/pnpm-lock.yaml"))
	if err != nil || len(problems) != 0 {
		t.Fatalf("matching lock: problems %q, err %v", problems, err)
	}

	problems, err = deps.DriftPnpm(manifest, read(t, "drift/pnpm-lock-drift.yaml"))
	if err != nil {
		t.Fatalf("DriftPnpm: %v", err)
	}

	want := []string{
		`devDependencies "@types/react": the manifest asks for "19.3.0", the lock file has ""`,
		`dependencies "left-pad": the manifest asks for "", the lock file has "1.3.0"`,
		`dependencies "react": the manifest asks for "19.3.1", the lock file has "19.3.0"`,
	}

	if !slices.Equal(problems, want) {
		t.Fatalf("problems = %q, want %q", problems, want)
	}

	// A package name is data: it is quoted, so that it cannot write a line of
	// its own (a workflow command, say) into the CI log.
	hostile := []byte("{\"dependencies\": {\"x\\n::error::y\": \"1.0.0\"}}")
	if problems, err := deps.DriftPnpm(hostile, read(t, "drift/pnpm-lock.yaml")); err != nil || len(problems) == 0 || strings.ContainsAny(strings.Join(problems, ""), "\n") {
		t.Errorf("hostile name: problems %q, err %v; want quoted problems", problems, err)
	}

	for _, lock := range []string{"", "lockfileVersion: '9.0'\n", "importers:\n  web:\n    dependencies: {}\n"} {
		if _, err := deps.DriftPnpm(manifest, []byte(lock)); err == nil {
			t.Errorf("DriftPnpm accepted a lock file without the root importer: %q", lock)
		}
	}
}

// A lock file whose specifiers match the manifest still drifts when what it
// resolves does not hold together: another version than the exact one asked
// for, an entry that is missing, or an importer that no manifest is compared
// with. A version range is not evaluated; its resolution must be present.
func TestDriftPnpmResolution(t *testing.T) {
	t.Parallel()

	manifest, lock := string(read(t, "drift/package.json")), string(read(t, "drift/pnpm-lock.yaml"))

	const (
		react    = "        specifier: 19.3.1\n        version: 19.3.1\n"
		alias    = "        version: '@typescript/typescript6@6.0.2'\n"
		snapshot = "  scheduler@0.28.0: {}\n"
		pack     = "  scheduler@0.28.0:\n    resolution: {integrity: sha512-DDDD}\n"
	)

	for _, tc := range []struct {
		name, old, replacement string
		want                   []string
	}{
		{"complete", "", "", nil},
		{"peers of a resolved version", react, strings.Replace(react, "version: 19.3.1", "version: 19.3.1(x@1.0.0)", 1), []string{`the snapshot "react@19.3.1(x@1.0.0)" is missing`}},
		{"another version", react, strings.Replace(react, "version: 19.3.1", "version: 19.3.0", 1), []string{
			`dependencies "react": the manifest asks for "19.3.1", the lock file resolves "19.3.0"`,
			`the snapshot "react@19.3.0" is missing`,
		}},
		{"another alias target", alias, "        version: typescript@6.0.2\n", []string{
			`devDependencies "typescript": the manifest asks for "npm:@typescript/typescript6@6.0.2", the lock file resolves "typescript@6.0.2"`,
			`the snapshot "typescript@6.0.2" is missing`,
		}},
		{"no version", react, "        specifier: 19.3.1\n", []string{
			`dependencies "react": the manifest asks for "19.3.1", the lock file resolves ""`,
			`the snapshot "react@" is missing`,
		}},
		{"no snapshot of a transitive package", snapshot, "", []string{`the snapshot "scheduler@0.28.0" is missing`}},
		{"no package entry", pack, "", []string{`the package "scheduler@0.28.0" is missing`}},
		{"another importer", "\npackages:\n\n  react", "\n  \"x::error::y\":\n    dependencies: {}\n\npackages:\n\n  react", []string{`the importer "x::error::y" is not compared with a manifest`}},
	} {
		if !strings.Contains(lock, tc.old) {
			t.Fatalf("%s: the fixture has no %q", tc.name, tc.old)
		}

		problems, err := deps.DriftPnpm([]byte(manifest), []byte(strings.Replace(lock, tc.old, tc.replacement, 1)))
		if err != nil || !slices.Equal(problems, tc.want) {
			t.Errorf("%s: problems %q, err %v; want %q", tc.name, problems, err, tc.want)
		}
	}

	ranged := strings.Replace(manifest, `"react": "19.3.1"`, `"react": "^19.0.0"`, 1)
	resolved := strings.Replace(lock, react, strings.Replace(react, "specifier: 19.3.1", "specifier: ^19.0.0", 1), 1)

	if problems, err := deps.DriftPnpm([]byte(ranged), []byte(resolved)); err != nil || len(problems) != 0 {
		t.Errorf("version range: problems %q, err %v; want none", problems, err)
	}
}

func TestDriftGo(t *testing.T) {
	t.Parallel()

	goMod := []byte("module example.com/acme/app\n\nrequire example.com/acme/lib v1.0.0\n")
	goSum := []byte("example.com/acme/lib v1.0.0 h1:AAAA=\nexample.com/acme/lib v1.0.0/go.mod h1:BBBB=\n")

	for _, tc := range []struct {
		name string
		sum  []byte
		want int
	}{
		{"complete", goSum, 0},
		{"missing go.sum", nil, 1},
		{"other version", bytes.ReplaceAll(goSum, []byte("v1.0.0"), []byte("v0.9.0")), 1},
		{"no hash of the module zip", []byte("example.com/acme/lib v1.0.0/go.mod h1:BBBB=\n"), 1},
		{"no hash of the go.mod", []byte("example.com/acme/lib v1.0.0 h1:AAAA=\n"), 1},
		{"unknown hash algorithm", bytes.ReplaceAll(goSum, []byte("h1:"), []byte("h9:")), 1},
		{"the same line twice", slices.Concat(goSum, goSum), 0},
		{"two hashes of one version", slices.Concat(goSum, []byte("example.com/acme/lib v1.0.0 h1:EEEE=\n")), 1},
	} {
		problems, err := deps.DriftGo(goMod, tc.sum)
		if err != nil || len(problems) != tc.want {
			t.Errorf("%s: problems %q, err %v; want %d problems", tc.name, problems, err, tc.want)
		}
	}

	if problems, err := deps.DriftGo([]byte("module example.com/acme/app\n"), nil); err != nil || len(problems) != 0 {
		t.Errorf("no requirement and no go.sum: problems %q, err %v", problems, err)
	}

	// The go command refuses a line that is not "module version hash"; so does the check.
	for _, line := range []string{"example.com/acme/lib v1.0.0\n", "example.com/acme/lib v1.0.0 h1:AAAA= x\n"} {
		if problems, err := deps.DriftGo(goMod, slices.Concat(goSum, []byte(line))); err == nil {
			t.Errorf("DriftGo accepted the go.sum line %q: problems %q", line, problems)
		}
	}

	// A replaced module is built from its target: go.sum must hold the target.
	replaced := slices.Concat(goMod, []byte("replace example.com/acme/lib => example.com/acme/fork v0.0.1\n"))
	forkSum := []byte("example.com/acme/fork v0.0.1 h1:DDDD=\nexample.com/acme/fork v0.0.1/go.mod h1:CCCC=\n")

	for _, tc := range []struct {
		sum  []byte
		want int
	}{{goSum, 1}, {forkSum, 0}} {
		if problems, err := deps.DriftGo(replaced, tc.sum); err != nil || len(problems) != tc.want {
			t.Errorf("replace: problems %q, err %v; want %d", problems, err, tc.want)
		}
	}

	if _, err := deps.DriftGo([]byte("module m\nrequire(\n\texample.com/acme/lib\n)\n"), goSum); err == nil {
		t.Error("DriftGo accepted a requirement without a version in a require( block")
	}
}

func TestInstallScripts(t *testing.T) {
	t.Parallel()

	got, err := deps.InstallScripts([]byte(`{"scripts": {"test": "vitest", "postinstall": "node x.js", "preinstall": "y"}}`))
	if err != nil || !slices.Equal(got, []string{"postinstall", "preinstall"}) {
		t.Errorf("InstallScripts = %q, %v; want postinstall and preinstall", got, err)
	}

	if got, err := deps.InstallScripts(read(t, "drift/package.json")); err != nil || len(got) != 0 {
		t.Errorf("InstallScripts(fixture) = %q, %v; want none", got, err)
	}

	// Each lifecycle key and each build allow-list is refused on its own.
	for manifest, want := range map[string]string{
		`{"scripts": {"install": "x"}}`:                 "install",
		`{"scripts": {"postinstall": "x"}}`:             "postinstall",
		`{"scripts": {"preinstall": "x"}}`:              "preinstall",
		`{"scripts": {"prepublish": "x"}}`:              "prepublish",
		`{"scripts": {"preprepare": "x"}}`:              "preprepare",
		`{"scripts": {"prepare": "x"}}`:                 "prepare",
		`{"scripts": {"postprepare": "x"}}`:             "postprepare",
		`{"scripts": {"pnpm:devPreinstall": "x"}}`:      "pnpm:devPreinstall",
		`{"pnpm": {"onlyBuiltDependencies": []}}`:       "pnpm.onlyBuiltDependencies",
		`{"pnpm": {"onlyBuiltDependenciesFile": "x"}}`:  "pnpm.onlyBuiltDependenciesFile",
		`{"pnpm": {"allowBuilds": {}}}`:                 "pnpm.allowBuilds",
		`{"pnpm": {"dangerouslyAllowAllBuilds": true}}`: "pnpm.dangerouslyAllowAllBuilds",
	} {
		if got, err := deps.InstallScripts([]byte(manifest)); err != nil || !slices.Equal(got, []string{want}) {
			t.Errorf("InstallScripts(%s) = %q, %v; want %q", manifest, got, err, want)
		}
	}

	if _, err := deps.InstallScripts([]byte(`{"scripts": [1]}`)); err == nil {
		t.Error("InstallScripts accepted an unparsable manifest")
	}

	// A build allow-list in the manifest lets a dependency run its scripts.
	got, err = deps.InstallScripts([]byte(`{"pnpm": {"onlyBuiltDependencies": ["esbuild"], "allowBuilds": {"esbuild": true}, "overrides": {}}}`))
	if want := []string{"pnpm.allowBuilds", "pnpm.onlyBuiltDependencies"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("InstallScripts = %q, %v; want %q", got, err, want)
	}
}

// GoList runs "go list -m -json" with the module proxy of the Makefile and no
// fallback to the origin, whatever the environment says, and reads the
// version and time of its answer (recorded under testdata/golist).
func TestGoList(t *testing.T) {
	t.Parallel()

	cmd, err := deps.GoListCommand(context.Background(), deps.Module{Path: "example.com/acme/fresh", Version: "v1.3.0"})
	if err != nil {
		t.Fatalf("GoListCommand: %v", err)
	}

	if want := []string{"list", "-m", "-json", "--", "example.com/acme/fresh@v1.3.0"}; !slices.Equal(cmd.Args[1:], want) {
		t.Errorf("args = %q, want %q", cmd.Args[1:], want)
	}

	last := make(map[string]string)
	for _, kv := range cmd.Env {
		key, value, _ := strings.Cut(kv, "=")
		last[key] = value
	}

	for key, want := range map[string]string{"GOPROXY": "https://proxy.golang.org", "GONOPROXY": "", "GOPRIVATE": "", "GOWORK": "off"} {
		if got, ok := last[key]; !ok || got != want {
			t.Errorf("env %s = %q (set %v), want %q", key, got, ok, want)
		}
	}

	if _, err := deps.GoListCommand(context.Background(), deps.Module{Path: "-modfile=x", Version: "v1.0.0"}); err == nil {
		t.Error("GoListCommand accepted a module path that reads as a flag")
	}

	info, err := deps.ParseGoList(read(t, "golist/fresh.json"))
	if err != nil || info.Version != "v1.3.0" || !info.Time.Equal(time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("ParseGoList = %+v, %v", info, err)
	}

	for _, bad := range []string{"", "not json", `{"Version": "v1.3.0"}`, `{"Version": "v1.3.0", "Time": "yesterday"}`} {
		if _, err := deps.ParseGoList([]byte(bad)); err == nil {
			t.Errorf("ParseGoList accepted %q", bad)
		}
	}
}

// GoList runs the real go command, here against the proxy answers recorded
// under testdata/proxy: a double named go on PATH swaps the proxy for that
// directory. A version without a recording is an error.
func TestGoListRunsTheGoCommand(t *testing.T) {
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := filepath.Abs(filepath.Join("testdata", "proxy"))
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	double := "#!/bin/sh\nGOPROXY=\"file://$DEPS_TEST_PROXY\" GOSUMDB=off exec \"$DEPS_TEST_GO\" \"$@\"\n"

	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(double), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DEPS_TEST_GO", realGo)
	t.Setenv("DEPS_TEST_PROXY", filepath.ToSlash(proxy))
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	info, err := deps.GoList(context.Background(), deps.Module{Path: "example.com/acme/fresh", Version: "v1.3.0"})
	if err != nil || info.Version != "v1.3.0" || !info.Time.Equal(time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("GoList = %+v, %v; want the recorded version and time", info, err)
	}

	if info, err := deps.GoList(context.Background(), deps.Module{Path: "example.com/acme/fresh", Version: "v1.4.0"}); err == nil {
		t.Errorf("GoList of a version that the proxy does not have = %+v, want an error", info)
	}
}

// inTree writes files below a new git work tree and makes it the working
// directory, because the commands drift and scripts read fixed paths.
func inTree(t *testing.T, files map[string]string) {
	t.Helper()

	tree := t.TempDir()

	for name, content := range files {
		name = filepath.Join(tree, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	git := exec.CommandContext(context.Background(), "git", "-C", tree, "init", "-q")
	git.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)

	if out, err := git.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}

	t.Chdir(tree)
}

// commandCase is one run of a command without arguments in a work tree: the
// files that differ from the clean tree (an empty content removes the file),
// the exit code and a text of the output.
type commandCase struct {
	name   string
	change map[string]string
	want   int
	output string
}

func runCommandCases(t *testing.T, command string, clean map[string]string, cases []commandCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := maps.Clone(clean)
			maps.Copy(files, tc.change)
			maps.DeleteFunc(files, func(_, content string) bool { return content == "" })
			inTree(t, files)

			var stdout, stderr bytes.Buffer

			code := deps.Main(context.Background(), []string{command}, &stdout, &stderr, deps.Env{})
			output := stdout.String() + stderr.String()

			if code != tc.want || !strings.Contains(output, tc.output) {
				t.Errorf("deps %s: exit %d, want %d and %q; output %q", command, code, tc.want, tc.output, output)
			}

			if strings.Contains(output, "\n::") {
				t.Errorf("deps %s: a name wrote a line of its own: %q", command, output)
			}
		})
	}

	var stdout, stderr bytes.Buffer
	if code := deps.Main(context.Background(), []string{command, "x"}, &stdout, &stderr, deps.Env{}); code != kit.ExitCannotRun {
		t.Errorf("deps %s with an argument: exit %d, want %d", command, code, kit.ExitCannotRun)
	}
}

// The command drift fails on a drift of either lock file, and cannot run
// without the files that it compares.
func TestMainDrift(t *testing.T) {
	const (
		manifest = "integrations/azure-devops/package.json"
		lock     = "integrations/azure-devops/pnpm-lock.yaml"
	)

	clean := map[string]string{
		"go.mod": "module example.com/acme/app\n\nrequire example.com/acme/lib v1.0.0\n",
		"go.sum": "example.com/acme/lib v1.0.0 h1:AAAA=\nexample.com/acme/lib v1.0.0/go.mod h1:BBBB=\n",
		manifest: string(read(t, "drift/package.json")),
		lock:     string(read(t, "drift/pnpm-lock.yaml")),
	}

	runCommandCases(t, "drift", clean, []commandCase{
		{"clean", nil, kit.ExitClean, "2 lock files checked, 0 problems"},
		{"go.sum of another version", map[string]string{"go.sum": "example.com/acme/lib v0.9.0 h1:AAAA=\n"}, kit.ExitViolation, `go.sum: "example.com/acme/lib@v1.0.0"`},
		{"no go.sum", map[string]string{"go.sum": ""}, kit.ExitViolation, `go.sum: "example.com/acme/lib@v1.0.0"`},
		{"pnpm lock", map[string]string{lock: string(read(t, "drift/pnpm-lock-drift.yaml"))}, kit.ExitViolation, lock + `: dependencies "react"`},
		{"hostile package name", map[string]string{manifest: `{"dependencies": {"x\n::error::y": "1.0.0"}}`}, kit.ExitViolation, `::error::y`},
		{"no go.mod", map[string]string{"go.mod": ""}, kit.ExitCannotRun, "go.mod"},
		{"no pnpm lock", map[string]string{lock: ""}, kit.ExitCannotRun, lock},
		{"unreadable pnpm lock", map[string]string{lock: "lockfileVersion: '9.0'\n"}, kit.ExitCannotRun, lock},
	})
}

// The command scripts fails on an install script in any package.json of the
// tree and on a pnpm setting that is missing, and cannot run without a
// package.json that it can read.
func TestMainScripts(t *testing.T) {
	const (
		manifest = "integrations/azure-devops/package.json"
		settings = "integrations/azure-devops/pnpm-workspace.yaml"
	)

	clean := map[string]string{
		manifest: string(read(t, "drift/package.json")),
		settings: "ignoreScripts: true\nminimumReleaseAge: 10080\n",
	}

	runCommandCases(t, "scripts", clean, []commandCase{
		{"clean", nil, kit.ExitClean, "1 package.json files, 0 problems"},
		{"install script", map[string]string{"npm/package.json": `{"scripts": {"install": "x"}}`}, kit.ExitViolation, `"npm/package.json": install script or build allow-list "install"`},
		{"no settings file", map[string]string{settings: ""}, kit.ExitViolation, `"ignoreScripts" must be set`},
		{"scripts enabled", map[string]string{settings: "ignoreScripts: false\nminimumReleaseAge: 10080\n"}, kit.ExitViolation, "1 problems"},
		{"no package.json", map[string]string{manifest: ""}, kit.ExitCannotRun, "the check did not run"},
		{"unparsable package.json", map[string]string{"x\n::error::y/package.json": "{"}, kit.ExitCannotRun, "parse package.json"},
	})

	// A tracked link without a target cannot be read; its name stays quoted.
	inTree(t, map[string]string{"x\n::error::y/README.md": "x"})

	if err := os.Symlink("absent", filepath.Join("x\n::error::y", "package.json")); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := deps.Main(context.Background(), []string{"scripts"}, &stdout, &stderr, deps.Env{}); code != kit.ExitCannotRun || strings.Contains(stderr.String(), "\n::") {
		t.Errorf("unreadable package.json: exit %d, want %d and a quoted name; stderr %q", code, kit.ExitCannotRun, stderr.String())
	}
}

// The parsers read go.mod, go.sum, lock files and licence reports from the
// repository: no input may make them panic.
func FuzzParsers(f *testing.F) {
	for _, name := range []string{"cooling/head.go.mod", "drift/pnpm-lock.yaml", "drift/package.json", "licences/go-report.csv"} {
		content, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}

		f.Add(content)
	}

	f.Fuzz(func(_ *testing.T, input []byte) {
		_, _ = deps.LockPackages(input)
		_, _ = deps.ParsePackument(input, "1.0.0")

		if mod, err := deps.ParseGoModFile(input); err == nil {
			_ = mod.Built()
		}
		_, _ = deps.DriftGo(input, input)
		_, _ = deps.DriftPnpm([]byte(`{"dependencies": {"react": "19.3.1"}}`), input)
		_, _ = deps.PnpmProduction(input)
		_, _ = deps.ParseGoReport(input)
		_, _ = deps.InstallScripts(input)
		_ = deps.MissingSettings(func(string) ([]byte, error) { return input, nil })
		_, _ = deps.ParseGoList(input)
	})
}

func TestMainUnknownCommand(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{nil, {"everything"}} {
		var stdout, stderr bytes.Buffer
		if code := deps.Main(context.Background(), args, &stdout, &stderr, deps.Env{}); code != kit.ExitCannotRun {
			t.Errorf("Main(%q) = %d, want %d", args, code, kit.ExitCannotRun)
		}
	}
}
