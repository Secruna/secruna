// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/versions"
	"github.com/secruna/secruna/pkg/schema"
)

// workTree creates a git work tree without agent configuration.
func workTree(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

// failRunner fails the test when a program is run.
type failRunner struct{ t *testing.T }

func (f failRunner) Run(_ context.Context, path string, _, _ []string) ([]byte, error) {
	f.t.Errorf("a program was run: %s", path)
	return nil, errors.New("must not run")
}

// okRunner answers every run with a version.
type okRunner struct{}

func (okRunner) Run(context.Context, string, []string, []string) ([]byte, error) {
	return []byte("1.2.3\n"), nil
}

// TestNoProcessWithoutDetectVersions is criterion 1: without the flag the
// executor, which fails the test when called, is never called, and no
// program is recorded.
func TestNoProcessWithoutDetectVersions(t *testing.T) {
	t.Parallel()

	repo := workTree(t)
	bin := filepath.Join(t.TempDir(), "bin")

	for _, p := range versions.Programs() {
		if err := os.MkdirAll(bin, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(bin, p.Name), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	det := versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: failRunner{t},
	})

	res, err := Scan(t.Context(), Options{Paths: []string{repo}, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Executed)+len(res.Versions) != 0 {
		t.Errorf("executed %q, versions %+v; want none", res.Executed, res.Versions)
	}
}

// TestDetectVersionsRefusesUnitRoot: with the flag, a client found through
// a PATH entry inside the scanned unit is not run, even when the detector
// was given no roots, and the run carries binary_untrusted_location.
func TestDetectVersionsRefusesUnitRoot(t *testing.T) {
	t.Parallel()

	repo := workTree(t)
	bin := filepath.Join(repo, "bin")

	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(bin, clientFile("claude")), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	det := versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: failRunner{t},
	})

	res, err := Scan(t.Context(), Options{Paths: []string{repo}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	// The diagnostic names the path found and the failed condition
	// (scan-engine §1.3).
	planted := filepath.Join(bin, clientFile("claude"))
	if !slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
		return d.Code == versions.DiagUntrusted && d.Class == "warning" &&
			strings.Contains(d.Message, planted) && strings.Contains(d.Message, "inside a scanned root")
	}) {
		t.Errorf("diagnostics = %+v, want %s naming %s and the failed condition", res.Diagnostics, versions.DiagUntrusted, planted)
	}
}

// clientFile is the file name under which versions.Detect looks for a
// client program: with .exe on Windows.
func clientFile(program string) string {
	if runtime.GOOS == "windows" {
		return program + ".exe"
	}
	return program
}

// flagRule is a rule that needs --detect-versions under the id of the built-in
// SCN-707, whose own match is covered by the TestScanClientVersion tests; its
// subject kind never occurs, so it only shows whether it was assessed.
func flagRule() *rules.Rule {
	return &rules.Rule{
		ID: "SCN-707", Version: 1, Title: "t", Target: "agent", Confidence: "high",
		Severity: rules.Severity{Default: "low"},
		Requires: &rules.Requires{Flags: []string{"detect_versions"}},
		Match:    rules.Match{Selector: &rules.Selector{Subject: rules.Subject{Kind: rules.OneOrMany{Values: []string{"no_such_kind"}}}}},
	}
}

// requiresFlag reports whether the result records SCN-707 as requires_flag.
func requiresFlag(res Result) bool {
	return slices.ContainsFunc(res.NotAssessed, func(na schema.NotAssessed) bool {
		return na.RuleID == "SCN-707" && na.Reason == "requires_flag"
	})
}

// emptyDetector runs nothing: its PATH is empty.
func emptyDetector(t *testing.T) *versions.Detector {
	t.Helper()

	return versions.NewDetector(versions.Options{Getenv: func(string) string { return "" }, Runner: failRunner{t}})
}

// TestDetectVersionsFlagReachesRules: through a whole repository scan, a
// rule requiring detect_versions is not_assessed requires_flag without the
// flag and is assessed with it (scan-engine §4.2).
func TestDetectVersionsFlagReachesRules(t *testing.T) {
	t.Parallel()

	repo := workTree(t)

	without, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{flagRule()}, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if !requiresFlag(without) {
		t.Errorf("without the flag: not assessed = %+v, want SCN-707 requires_flag", without.NotAssessed)
	}

	with, err := Scan(t.Context(), Options{Paths: []string{repo}, Rules: []*rules.Rule{flagRule()}, DetectVersions: true, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if requiresFlag(with) {
		t.Errorf("with the flag: not assessed = %+v, want SCN-707 assessed", with.NotAssessed)
	}
}

// userHome points the user unit at an empty home directory with a Claude
// configuration root and returns that root.
func userHome(t *testing.T) string {
	t.Helper()

	home := t.TempDir()
	conf := filepath.Join(home, "claude-config")

	if err := os.MkdirAll(conf, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", conf)

	return conf
}

// TestUserScopeDetectVersions: under --scope user the flag reaches the
// rules of the user unit, and a client inside a configuration root of the
// user unit is not run.
func TestUserScopeDetectVersions(t *testing.T) {
	conf := userHome(t)
	bin := filepath.Join(conf, "local")

	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(bin, clientFile("claude")), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	without, err := Scan(t.Context(), Options{Scope: "user", Rules: []*rules.Rule{flagRule()}, Detector: emptyDetector(t)})
	if err != nil {
		t.Fatal(err)
	}

	if !requiresFlag(without) {
		t.Errorf("without the flag: not assessed = %+v, want SCN-707 requires_flag", without.NotAssessed)
	}

	det := versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: failRunner{t},
	})

	with, err := Scan(t.Context(), Options{Scope: "user", Rules: []*rules.Rule{flagRule()}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	if requiresFlag(with) {
		t.Errorf("with the flag: not assessed = %+v, want SCN-707 assessed", with.NotAssessed)
	}

	if !slices.ContainsFunc(with.Diagnostics, func(d schema.Diagnostic) bool {
		return d.Code == versions.DiagUntrusted && strings.Contains(d.Message, filepath.Join(bin, clientFile("claude")))
	}) {
		t.Errorf("diagnostics = %+v, want %s for the claude in the configuration root", with.Diagnostics, versions.DiagUntrusted)
	}
}

// TestAllScopeDetectVersionsExcludesEveryRoot: under --scope all the
// excluded roots are the repository units and the configuration roots of
// the user unit (scan-engine §2.1: the user unit is its configuration
// locations, not the whole home directory); a client in either is not run.
func TestAllScopeDetectVersionsExcludesEveryRoot(t *testing.T) {
	conf := userHome(t)
	repo := workTree(t)
	confBin, repoBin := filepath.Join(conf, "local"), filepath.Join(repo, "bin")

	for _, f := range []string{filepath.Join(confBin, clientFile("claude")), filepath.Join(repoBin, clientFile("codex"))} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(f, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	det := versions.NewDetector(versions.Options{
		Roots: []string{repo},
		Getenv: func(k string) string {
			return map[string]string{"PATH": confBin + string(os.PathListSeparator) + repoBin}[k]
		},
		Runner: failRunner{t},
	})

	res, err := Scan(t.Context(), Options{Scope: "all", Paths: []string{repo}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{filepath.Join(confBin, clientFile("claude")), filepath.Join(repoBin, clientFile("codex"))} {
		if !slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
			return d.Code == versions.DiagUntrusted && strings.Contains(d.Message, want)
		}) {
			t.Errorf("diagnostics = %+v, want %s for %s", res.Diagnostics, versions.DiagUntrusted, want)
		}
	}

	if len(res.Executed) != 0 {
		t.Errorf("executed = %v, want nothing", res.Executed)
	}
}

// TestNewDetectorKnowsRoots: the detector the CLI builds refuses a client
// inside a root it was given, before any unit is scanned.
func TestNewDetectorKnowsRoots(t *testing.T) {
	repo := workTree(t)
	if err := os.WriteFile(filepath.Join(repo, clientFile("claude")), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", repo)

	res, first := NewDetector(repo).Detect(t.Context())
	if !first || len(res.Executed) != 0 || !slices.ContainsFunc(res.Refused, func(r versions.Refusal) bool {
		return r.Program == "claude" && strings.Contains(r.Reason, "scanned root")
	}) {
		t.Errorf("Detect = %+v (first %v), want claude refused inside the root and nothing run", res, first)
	}
}

// TestUserScopeIgnoresPaths: --scope user scans only the user unit, so a
// PATH argument is neither resolved nor an error.
func TestUserScopeIgnoresPaths(t *testing.T) {
	userHome(t)

	missing := filepath.Join(t.TempDir(), "missing")

	if _, err := Scan(t.Context(), Options{Scope: "user", Paths: []string{missing}}); err != nil {
		t.Errorf("Scan(scope user, PATH %s) = %v, want the PATH ignored", missing, err)
	}
}

// TestDetectVersionsResult: with the flag, the executed programs and the
// versions are in the result once, even when several units share the
// detector.
func TestDetectVersionsResult(t *testing.T) {
	t.Parallel()

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, clientFile("codex")), []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}

	det := versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: okRunner{},
	})

	repo := workTree(t)
	if err := os.MkdirAll(filepath.Join(repo, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".codex", "config.toml"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := Scan(t.Context(), Options{Paths: []string{repo}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	second, err := Scan(t.Context(), Options{Paths: []string{repo}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	if len(first.Executed) != 1 || !strings.HasSuffix(first.Executed[0], clientFile("codex")+" --version") || !filepath.IsAbs(first.Executed[0]) {
		t.Errorf("executed = %q, want the absolute codex path", first.Executed)
	}

	if len(first.Versions) != 1 || first.Versions[0].Client != "codex" || first.Versions[0].Version != "1.2.3" {
		t.Errorf("versions = %+v, want codex 1.2.3", first.Versions)
	}

	for _, result := range []Result{first, second} {
		found := false
		for _, n := range result.Nodes {
			if n.Kind == parse.KindClient && n.Client == "codex" {
				for _, f := range n.Fields {
					if f.Key == "version" {
						v, _ := f.Value.Str()
						found = v == "1.2.3"
					}
				}
			}
		}
		if !found {
			t.Error("detected version missing from client model")
		}
	}
	if len(second.Executed)+len(second.Versions) != 0 {
		t.Errorf("second unit: executed %q, versions %+v; want them reported once", second.Executed, second.Versions)
	}
}

// TestDetectVersionsLateRoot: a caller that shares a detector and scans a
// work tree the detector did not know when it ran does not get the version
// of a client inside that tree; the client is not run again and a warning
// names it.
func TestDetectVersionsLateRoot(t *testing.T) {
	t.Parallel()

	repo := workTree(t)
	bin := filepath.Join(repo, "bin")

	for name, data := range map[string]string{filepath.Join("bin", clientFile("codex")): "x", filepath.Join(".codex", "config.toml"): ""} {
		f := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(f, []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	det := versions.NewDetector(versions.Options{
		Getenv: func(k string) string { return map[string]string{"PATH": bin}[k] },
		Runner: okRunner{},
	})

	if _, err := Scan(t.Context(), Options{Paths: []string{workTree(t)}, DetectVersions: true, Detector: det}); err != nil {
		t.Fatal(err)
	}

	res, err := Scan(t.Context(), Options{Paths: []string{repo}, DetectVersions: true, Detector: det})
	if err != nil {
		t.Fatal(err)
	}

	clients := 0

	for _, n := range res.Nodes {
		if n.Kind != parse.KindClient || n.Client != "codex" {
			continue
		}

		clients++

		for _, f := range n.Fields {
			if v, ok := f.Value.Str(); f.Key == "version" && ok {
				t.Errorf("client.version = %q, want unknown", v)
			}
		}
	}

	if clients == 0 {
		t.Error("no codex client in the model")
	}

	if !slices.ContainsFunc(res.Diagnostics, func(d schema.Diagnostic) bool {
		return d.Code == versions.DiagUntrusted && d.Class == "warning" &&
			strings.Contains(d.Message, clientFile("codex")) && strings.Contains(d.Message, "version is not used")
	}) {
		t.Errorf("diagnostics = %+v, want %s for the codex of the late root", res.Diagnostics, versions.DiagUntrusted)
	}

	if len(res.Executed) != 0 {
		t.Errorf("executed = %q, want no second run", res.Executed)
	}
}

// TestDetectVersionsFlagFact: the detect_versions flag fact is set only
// with the flag, so that a rule requiring it (SCN-707) is requires_flag
// otherwise.
func TestDetectVersionsFlagFact(t *testing.T) {
	t.Parallel()

	if f := runFacts(Options{}); slices.Contains(f.Flags, "detect_versions") {
		t.Errorf("facts without the flag = %+v, want no detect_versions", f)
	}

	if f := runFacts(Options{DetectVersions: true}); !slices.Contains(f.Flags, "detect_versions") {
		t.Errorf("facts with the flag = %+v, want detect_versions", f)
	}
}
