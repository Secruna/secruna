// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scanv02

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// corpusDir is the end-to-end corpus; multiRepos are the fixtures of the multi-repository scan.
const corpusDir = "../../../testdata/fixtures/corpus"

// publishRepo gets one script that publishes a package, which no corpus fixture has, so that its
// starter policy has an Ask rule for publishCommand.
const (
	publishRepo    = "multi-client"
	publishScript  = "scripts/release.sh"
	publishCommand = "npm publish"
)

func multiRepos() []string { return []string{publishRepo, "redaction"} }

// binFlag names a secruna binary to test, the release candidate, in place of the one the suite builds.
var binFlag = flag.String("scanv02.bin", "", "test this secruna binary instead of building one") //nolint:gochecknoglobals // test flag

// built is the binary the suite builds once per test process; TestMain removes it.
type built struct {
	once      sync.Once
	dir, path string
	err       error
}

var builtOnce built //nolint:gochecknoglobals // one build shared by the tests of this process; removed by TestMain

func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if builtOnce.dir != "" {
		_ = os.RemoveAll(builtOnce.dir)
	}
	os.Exit(code)
}

// secrunaBinary returns the binary under test: -scanv02.bin, or a build of cmd/secruna with the
// go command on PATH (tools/go puts the pinned toolchain there through GOTOOLCHAIN).
func secrunaBinary(t *testing.T) string {
	t.Helper()
	if *binFlag != "" {
		return *binFlag
	}
	builtOnce.once.Do(func() {
		if builtOnce.dir, builtOnce.err = os.MkdirTemp("", "acceptance-scan-v02-"); builtOnce.err != nil {
			return
		}
		builtOnce.path = filepath.Join(builtOnce.dir, "secruna")
		if runtime.GOOS == "windows" {
			builtOnce.path += ".exe"
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "-o", builtOnce.path, "github.com/secruna/secruna/cmd/secruna")
		if out, err := cmd.CombinedOutput(); err != nil {
			builtOnce.err = fmt.Errorf("build: %w: %s", err, out)
		}
	})
	if builtOnce.err != nil {
		t.Fatal(builtOnce.err)
	}
	return builtOnce.path
}

// result is what one command printed and how it exited.
type result struct {
	exit           int
	stdout, stderr string
}

func (r result) String() string {
	return fmt.Sprintf("exit=%d stdout=%.600q stderr=%.600q", r.exit, r.stdout, r.stderr)
}

// run runs bin with args in dir, with HOME and the client configuration variables of the caller
// replaced by home, so that no file of the machine running the suite is read. The variables of a
// CI runner are dropped: they would make every hook session unattended there and nowhere else.
func run(t *testing.T, dir, home string, extraEnv []string, bin string, args ...string) result {
	t.Helper()
	return runStdin(t, dir, home, extraEnv, nil, bin, args...)
}

// runStdin is run with stdin on the command's standard input.
func runStdin(t *testing.T, dir, home string, extraEnv []string, stdin []byte, bin string, args ...string) result {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir, cmd.Stdin = dir, bytes.NewReader(stdin)
	drop := []string{
		"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "CURSOR_CONFIG_DIR", "XDG_CONFIG_HOME", "ZDOTDIR",
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
	}
	cmd.Env = slices.DeleteFunc(cmd.Environ(), func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		return slices.ContainsFunc(drop, func(d string) bool { return strings.EqualFold(d, name) }) || strings.HasPrefix(strings.ToUpper(name), "SECRUNA_")
	})
	cmd.Env = append(cmd.Env, "HOME="+home, "USERPROFILE="+home, "SECRUNA_HOME="+filepath.Join(home, ".secruna"))
	cmd.Env = append(cmd.Env, extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return result{exit: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

// scanFlags returns the flags that "secruna scan --help" lists.
func scanFlags(t *testing.T, bin string) string {
	t.Helper()
	r := run(t, t.TempDir(), t.TempDir(), nil, bin, "scan", "--help")
	if r.exit != 0 {
		t.Fatalf("scan --help: %s", r)
	}
	return r.stdout
}

// wired reports whether scan --help lists every flag; until then criteria 2 and 3 drive the
// library entry points in process and log so.
func wired(t *testing.T, help string, flags ...string) bool {
	t.Helper()
	for _, f := range flags {
		if !strings.Contains(help, "--"+f+" ") {
			t.Logf("in-process: flag not wired (--%s is not listed by secruna scan --help)", f)
			return false
		}
	}
	t.Logf("binary: secruna scan --help lists %v", flags)
	return true
}

// fixture is the multi-repository fixture on disk: one directory with one git work tree per
// corpus fixture, the secrets planted in them, and an empty home.
type fixture struct {
	root    string   // the directory scanned
	home    string   // HOME of every command
	secrets []string // every value of a {{secret:…}} template in the repositories
}

// multiRepoFixture copies each corpus fixture's tree into root/<name>, expanding the secret
// templates, and gives it a git directory with its own origin and the index of tree.git-index.yaml.
func multiRepoFixture(t *testing.T) fixture {
	t.Helper()
	work := t.TempDir()
	fx := fixture{root: filepath.Join(work, "repos"), home: filepath.Join(work, "home")}
	if err := os.MkdirAll(fx.home, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range multiRepos() {
		src, repo := filepath.Join(corpusDir, name), filepath.Join(fx.root, name)
		fx.secrets = append(fx.secrets, copyTree(t, filepath.Join(src, "tree"), repo)...)
		spec, err := os.ReadFile(filepath.Join(src, "tree.git-index.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		s, err := gitindex.ParseSpec(spec)
		if err != nil {
			t.Fatal(err)
		}
		if name == publishRepo {
			writeFile(t, filepath.Join(repo, filepath.FromSlash(publishScript)), []byte("#!/bin/sh\nset -eu\nnpm test\n"+publishCommand+" --access public\n"))
			s.Tracked = append(s.Tracked, publishScript)
		}
		files, err := gitindex.Synthesize(s)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(repo, ".git", "index"), files.Index)
		writeFile(t, filepath.Join(repo, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/"+name+".git\n"))
	}
	if len(fx.secrets) == 0 {
		t.Fatal("the multi-repository fixture plants no secret: the redaction check would hold vacuously")
	}
	return fx
}

// copyTree copies src to dst, a "dot-" segment becoming ".", and returns the expanded secrets.
func copyTree(t *testing.T, src, dst string) []string {
	t.Helper()
	var secrets []string
	err := fs.WalkDir(os.DirFS(src), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil {
			return err
		}
		data, values, err := ruletest.Expand(raw, "scan-v02/"+filepath.ToSlash(filepath.Join(filepath.Base(filepath.Dir(src)), rel)))
		if err != nil {
			return err
		}
		secrets = append(secrets, values...)
		parts := strings.Split(rel, "/")
		for i, p := range parts {
			if rest, ok := strings.CutPrefix(p, "dot-"); ok {
				parts[i] = "." + rest
			}
		}
		writeFile(t, filepath.Join(dst, filepath.FromSlash(strings.Join(parts, "/"))), data)
		return nil
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
	return secrets
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil { //nolint:gosec // G703: a file of the test's own temp directory
		t.Fatal(err)
	}
}

// scanResult is the part of a secruna.scan/v1 result that the suite reads.
type scanResult struct {
	Tool struct {
		Version string `json:"version"`
	} `json:"tool"`
	Units []struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	} `json:"units"`
	Findings []struct {
		RuleID string `json:"rule_id"`
	} `json:"findings"`
	NotAssessed []notAssessedRecord `json:"not_assessed"`
	Inventory   json.RawMessage     `json:"inventory"`
}

// notAssessedRecord is one record of what the scan did not assess.
type notAssessedRecord struct {
	RuleID string `json:"rule_id"`
	Unit   string `json:"unit"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// unparsedFiles are the files of the redaction corpus whose secrets stand where a rule reads a
// value: the scan says input_unparsed for them, and for no other file of the fixture.
func unparsedFiles() []string {
	return []string{"redaction: .cursor/mcp.json", "redaction: .mcp.json", "redaction: scripts/vault.sh"}
}

// completeness returns what the scan of the multi-repository fixture left out without the
// fixture asking for it: a file reported as unparsed besides unparsedFiles, one of those not
// reported (the scan would claim to have read it), or a rule that ended in an error or at a limit.
func completeness(records []notAssessedRecord) (problems []string) {
	var unparsed []string
	for _, r := range records {
		file := path.Base(r.Unit) + ": " + r.Path
		switch r.Reason {
		case "input_unparsed":
			unparsed = append(unparsed, file)
			if !slices.Contains(unparsedFiles(), file) {
				problems = append(problems, fmt.Sprintf("the scan did not parse %s (%s)", file, r.RuleID))
			}
		case "scope_not_scanned", "requires_flag": // the user scope and the flags the suite does not give
		case "rule_skipped": // without a file: a rule that needs the feed; else the values that did not parse
			if r.Path != "" && !slices.Contains(unparsedFiles(), file) {
				problems = append(problems, fmt.Sprintf("the scan skipped %s on %s", r.RuleID, file))
			}
		default:
			problems = append(problems, fmt.Sprintf("the scan is incomplete: %s on %s: %s", r.RuleID, file, r.Reason))
		}
	}
	for _, f := range unparsedFiles() {
		if !slices.Contains(unparsed, f) {
			problems = append(problems, "the scan does not report "+f+" as input_unparsed")
		}
	}
	return problems
}

// scanFixture runs the built binary over the multi-repository fixture and returns the path of the
// JSON result and the decoded result. Findings do not fail the scan (--fail-on none); a usage,
// configuration or internal error does.
func scanFixture(t *testing.T, bin string, fx fixture) (string, scanResult) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "scan.json")
	r := run(t, fx.root, fx.home, nil, bin, "scan", fx.root, "--scope", "repo", "--deterministic", "--fail-on", "none", "--quiet", "--output", "json="+out)
	if r.exit != 0 {
		t.Fatalf("secruna scan of the multi-repository fixture: %s", r)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var res scanResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("scan result: %v", err)
	}
	repos := 0
	for _, u := range res.Units {
		if u.Kind == "repository" {
			repos++
		}
	}
	if repos < len(multiRepos()) {
		t.Fatalf("the scan has %d repository units, want %d: not a multi-repository scan", repos, len(multiRepos()))
	}
	return out, res
}
