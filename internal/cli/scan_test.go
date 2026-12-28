// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/schema"
)

// fixtureDir is the skeleton repository. Its files use a dot- prefix
// instead of a dot so fixture configuration stays separate from live
// configuration and git metadata. The test materialises the tree into a
// temporary directory before it scans.
const fixtureDir = "../../testdata/fixtures/skeleton/repo"

// syntheticBody is the part of the synthetic value after its prefix; it must
// not appear in any output either.
const syntheticBody = "0123456789abcdefghij" + "ABCDEFGHIJKL"

// syntheticToken is the value of {{secret:password_pair:1}}, assembled from
// parts so that no secret-shaped literal is stored (testdata/README.md).
const syntheticToken = "lin" + "_api_" + syntheticBody

// The finding of the skeleton fixture.
const (
	wantRule = "SCN-501"
	wantPath = ".mcp.json"
	wantKey  = "/mcpServers/linear/env/LINEAR_API_KEY"
	wantUnit = "github.com/acme/app"
	// wantSeverity is the severity the design gives this fixture while its
	// git state is unknown (git_tracked null): SCN-501 gives critical only
	// when git_tracked is true (case "tracked", scan-engine §2.7, §4.6).
	// The tree has no git index, so the severity is high; critical is covered
	// by TestScanSkeletonTracked and the cases with a synthesised index.
	wantSeverity = "high"
)

var templateRE = regexp.MustCompile(`\{\{secret:([a-z_]+):([0-9]+)\}\}`)

// openRoot opens dir as an os.Root that the test closes.
func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()

	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open %s: %v", dir, err)
	}

	t.Cleanup(func() { _ = r.Close() })

	return r
}

// materialise copies the fixture to dst, renaming every path element that
// starts with dot- to start with a dot and expanding the secret templates.
// An unknown template fails the test.
func materialise(t *testing.T, dst string) {
	t.Helper()

	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}

	src, out := openRoot(t, fixtureDir), openRoot(t, dst)

	err := fs.WalkDir(src.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}

		parts := strings.Split(p, "/")
		for i, s := range parts {
			if rest, ok := strings.CutPrefix(s, "dot-"); ok {
				parts[i] = "." + rest
			}
		}

		name := filepath.FromSlash(strings.Join(parts, "/"))
		if d.IsDir() {
			return out.MkdirAll(name, 0o755)
		}

		data, err := src.ReadFile(filepath.FromSlash(p))
		if err != nil {
			return err
		}

		data = templateRE.ReplaceAllFunc(data, func(m []byte) []byte {
			sub := templateRE.FindSubmatch(m)
			if string(sub[1])+":"+string(sub[2]) != "password_pair:1" {
				t.Fatalf("unknown secret template %s", m)
			}

			return []byte(syntheticToken)
		})

		return out.WriteFile(name, data, 0o644)
	})
	if err != nil {
		t.Fatalf("materialise fixture: %v", err)
	}
}

// treeHash hashes every path, type, mode and content below dir in walk
// (lexical) order.
func treeHash(t *testing.T, dir string) string {
	t.Helper()

	r := openRoot(t, dir)
	h := sha256.New()

	err := fs.WalkDir(r.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		fi, err := r.Lstat(filepath.FromSlash(p))
		if err != nil {
			return err
		}

		h.Write([]byte(p + "\x00" + fi.Mode().String() + "\x00"))

		if fi.Mode().IsRegular() {
			data, err := r.ReadFile(filepath.FromSlash(p))
			if err != nil {
				return err
			}

			sum := sha256.Sum256(data)
			h.Write(sum[:])
		}

		return nil
	})
	if err != nil {
		t.Fatalf("hash tree: %v", err)
	}

	return hex.EncodeToString(h.Sum(nil))
}

// Keep the build until TestMain exits. Callers link it into their own temporary
// directories without opening an executable for writing during concurrent exec.
var binaryCache struct { //nolint:gochecknoglobals // one compiled fixture per test process
	once sync.Once
	dir  string
	path string
	err  error
}

// buildBinary builds cmd/secruna once with the go command of the running test. On
// Windows the file needs the .exe suffix: go build -o does not add it, and
// os/exec does not start an absolute path without a PATHEXT extension.
func buildBinary(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "secruna")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}

	binaryCache.once.Do(func() {
		binaryCache.dir, binaryCache.err = os.MkdirTemp("", "secruna-cli-test-")
		if binaryCache.err != nil {
			return
		}
		binaryCache.path = filepath.Join(binaryCache.dir, filepath.Base(bin))
		cmd := exec.CommandContext(t.Context(), "go", "build", "-o", binaryCache.path, "github.com/secruna/secruna/cmd/secruna")
		if out, err := cmd.CombinedOutput(); err != nil {
			binaryCache.err = fmt.Errorf("go build: %w\n%s", err, out)
		}
	})
	if binaryCache.err != nil {
		t.Fatalf("build binary fixture: %v", binaryCache.err)
	}
	if err := os.Link(binaryCache.path, bin); err != nil {
		t.Fatalf("link binary fixture: %v", err)
	}

	return bin
}

type run struct {
	stdout, stderr string
	code           int
}

// runBinary runs the binary in dir with HOME at dir/home (which need not
// exist) and no other variable, so that --scope user and all never read the
// home directory of the person or runner that tests. They still read the
// managed and system locations of the host: a test whose result depends on
// the user unit calls requireIsolatedHost first.
func runBinary(t *testing.T, bin, dir string, args ...string) run {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + filepath.Join(dir, "home"), "USERPROFILE=" + filepath.Join(dir, "home"), "PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	code := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("run %v: %v", args, err)
		}

		code = ee.ExitCode()
	}

	return run{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

type result struct {
	Schema   string `json:"schema"`
	Findings []struct {
		RuleID          string          `json:"rule_id"`
		Severity        string          `json:"severity"`
		Unit            string          `json:"unit"`
		CountsForFailOn *bool           `json:"counts_for_fail_on"`
		GitTracked      json.RawMessage `json:"git_tracked"`
		Location        struct {
			Path string `json:"path"`
			Key  string `json:"key"`
		} `json:"location"`
		Evidence struct {
			Secret struct {
				Pattern string `json:"pattern"`
				Prefix4 string `json:"prefix4"`
				Length  int    `json:"length"`
				SHA256  string `json:"sha256_8"`
			} `json:"secret"`
		} `json:"evidence"`
	} `json:"findings"`
	Run struct {
		ExitCode int    `json:"exit_code"`
		FailOn   string `json:"fail_on"`
	} `json:"run"`
}

func decode(t *testing.T, data string) result {
	t.Helper()

	var r result
	if err := json.Unmarshal([]byte(data), &r); err != nil {
		t.Fatalf("output is not a JSON result: %v\n%s", err, data)
	}

	return r
}

// checkFinding asserts the one finding of the skeleton and that its
// fail-on flag and the recorded exit code match the run.
func checkFinding(t *testing.T, r result, failOn string, counts bool, exit int) {
	t.Helper()

	if r.Schema != "secruna.scan/v1" {
		t.Errorf("schema = %q, want secruna.scan/v1", r.Schema)
	}

	if len(r.Findings) != 1 {
		t.Fatalf("findings = %d, want exactly 1", len(r.Findings))
	}

	f := r.Findings[0]
	if f.RuleID != wantRule || f.Severity != wantSeverity || f.Location.Path != wantPath || f.Location.Key != wantKey || f.Unit != wantUnit {
		t.Errorf("finding = (%s, %s, %s, %s, %s), want (%s, %s, %s, %s, %s)",
			f.RuleID, f.Severity, f.Location.Path, f.Location.Key, f.Unit, wantRule, wantSeverity, wantPath, wantKey, wantUnit)
	}

	if string(f.GitTracked) != "null" {
		t.Errorf("git_tracked = %s, want null (unknown)", f.GitTracked)
	}

	// FR-1.8: the pattern name, the first 4 characters (none for a pattern
	// whose prefix is not public), the length and the first 8 hex characters
	// of the SHA-256 of the value; nothing else of it.
	sum := sha256.Sum256([]byte(syntheticToken))
	gotSecret := []string{f.Evidence.Secret.Pattern, f.Evidence.Secret.Prefix4, fmt.Sprint(f.Evidence.Secret.Length), f.Evidence.Secret.SHA256}
	wantSecret := []string{"password_pair", "", fmt.Sprint(len(syntheticToken)), hex.EncodeToString(sum[:4])}
	if diff := cmp.Diff(wantSecret, gotSecret); diff != "" {
		t.Errorf("evidence.secret (pattern, prefix4, length, sha256_8) (-want +got):\n%s", diff)
	}

	if f.CountsForFailOn == nil || *f.CountsForFailOn != counts {
		t.Errorf("counts_for_fail_on = %v, want %v", f.CountsForFailOn, counts)
	}

	if r.Run.ExitCode != exit || r.Run.FailOn != failOn {
		t.Errorf("run = (exit_code %d, fail_on %q), want (%d, %q)", r.Run.ExitCode, r.Run.FailOn, exit, failOn)
	}
}

// checkNoToken asserts that no output carries the expanded token or its
// random part (FR-1.8).
func checkNoToken(t *testing.T, outputs ...string) {
	t.Helper()

	for _, out := range outputs {
		if strings.Contains(out, syntheticToken) || strings.Contains(out, syntheticBody) {
			t.Errorf("output carries the token:\n%s", out)
		}
	}
}

// TestScanSkeletonEndToEnd runs the built binary on the skeleton fixture:
// one SCN-501 finding, exit codes 0, 1, 2 and 3, no token in any output, and the scanned tree unchanged (FR-1.1, FR-1.8, FR-1.10,
// FR-1.20).
func TestScanSkeletonEndToEnd(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	materialise(t, repo)

	if _, err := os.Stat(filepath.Join(repo, ".git", "config")); err != nil {
		t.Fatalf("materialised fixture has no .git/config: %v", err)
	}

	before := treeHash(t, repo)

	t.Run("finding exits 1", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", repo, "--output", "json")
		if got.code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr:\n%s", got.code, got.stderr)
		}

		checkFinding(t, decode(t, got.stdout), "high", true, 1)
		checkNoToken(t, got.stdout, got.stderr)
	})

	// FR-1.1: without a PATH the current directory is scanned. The binary runs inside the work tree and gets no PATH.
	t.Run("no PATH scans the current directory", func(t *testing.T) {
		got := runBinary(t, bin, repo, "scan", "--output", "json")
		if got.code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr:\n%s", got.code, got.stderr)
		}

		checkFinding(t, decode(t, got.stdout), "high", true, 1)
		checkNoToken(t, got.stdout, got.stderr)
	})

	t.Run("fail-on none exits 0", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", repo, "--output", "json", "--fail-on", "none")
		if got.code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr:\n%s", got.code, got.stderr)
		}

		checkFinding(t, decode(t, got.stdout), "none", false, 0)
		checkNoToken(t, got.stdout, got.stderr)
	})

	t.Run("output file", func(t *testing.T) {
		out := filepath.Join(work, "result.json")

		got := runBinary(t, bin, work, "scan", repo, "--output=json="+out)
		if got.code != 1 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 1 and nothing on stdout; stderr:\n%s", got.code, got.stdout, got.stderr)
		}

		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatalf("read result file: %v", err)
		}

		checkFinding(t, decode(t, string(data)), "high", true, 1)
		checkNoToken(t, string(data), got.stderr)
	})

	t.Run("unknown flag exits 2", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", repo, "--no-such-flag")
		if got.code != 2 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout empty = %t; want 2 and empty stdout", got.code, got.stdout == "")
		}

		const want = "secruna scan: unknown command, unknown flag, missing flag value or invalid flag value\n\nUsage:"
		if !strings.HasPrefix(got.stderr, want) || !strings.Contains(got.stderr, "secruna scan [PATH...]") {
			t.Errorf("stderr = %q, want flag usage diagnostic and scan usage", got.stderr)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown fail-on", []string{"scan", repo, "--fail-on", "severe"}},
		{"unknown output", []string{"scan", repo, "--output", "xml"}},
		{"empty sarif file", []string{"scan", repo, "--output", "sarif="}},
		{"sarif flag without sarif output", []string{"scan", repo, "--output", "json", "--sarif-category", "x"}},
		{"sarif split with sarif file", []string{"scan", repo, "--output", "sarif=" + filepath.Join(work, "x.sarif"), "--sarif-split", work}},
		{"empty sarif category", []string{"scan", repo, "--output", "sarif", "--sarif-category", ""}},
		{"sarif category with trailing slash", []string{"scan", repo, "--output", "sarif", "--sarif-category", "x/"}},
		{"sarif category with empty segment", []string{"scan", repo, "--output", "sarif", "--sarif-category", "x//y"}},
		{"sarif category with control character", []string{"scan", repo, "--output", "sarif", "--sarif-category", "x\x01y"}},
		{"sarif category over 100 characters", []string{"scan", repo, "--output", "sarif", "--sarif-category", strings.Repeat("x", 101)}},
		{"no such path", []string{"scan", filepath.Join(work, "absent")}},
	} {
		t.Run(tc.name+" exits 2", func(t *testing.T) {
			got := runBinary(t, bin, work, tc.args...)
			if got.code != 2 || got.stdout != "" {
				t.Fatalf("exit code = %d, stdout %q; want 2 and nothing on stdout", got.code, got.stdout)
			}
		})
	}

	t.Run("scan help exits 0", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", "--help")
		if got.code != 0 || !strings.Contains(got.stdout, "--fail-on") {
			t.Fatalf("exit code = %d, stdout %q; want 0 and the flags of scan", got.code, got.stdout)
		}
	})

	t.Run("write failure exits 3 without output", func(t *testing.T) {
		out := filepath.Join(work, "no-such-dir", "result.json")

		got := runBinary(t, bin, work, "scan", repo, "--output", "json="+out)
		if got.code != 3 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 3 and nothing on stdout", got.code, got.stdout)
		}

		if _, err := os.Stat(out); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("result file exists after a failed write: %v", err)
		}

		checkNoToken(t, got.stderr)
	})

	// Atomic output at the caller: a JSON result aimed at
	// a directory without write permission exits 3, leaves no temporary or
	// partial file there, and removes the output that this run had already
	// written to a writable path.
	t.Run("unwritable directory exits 3 and keeps no output", func(t *testing.T) {
		locked := filepath.Join(work, "locked")
		if err := os.Mkdir(locked, 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(locked, 0o555); err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = os.Chmod(locked, 0o750) })

		first := filepath.Join(work, "first.json")
		out := filepath.Join(locked, "result.json")

		// Mode 0555 binds neither a privileged user nor Windows, where it
		// only sets the read-only attribute; there the output goes into a
		// directory that does not exist, which refuses the temporary file
		// for every user, and the assertions on locked stay the same.
		if probe, err := os.CreateTemp(locked, ".probe-*"); err == nil {
			_ = probe.Close()
			if err := os.Remove(probe.Name()); err != nil {
				t.Fatal(err)
			}
			out = filepath.Join(locked, "missing", "result.json")
		}

		got := runBinary(t, bin, work, "scan", repo, "--output", "json="+first, "--output", "json="+out)
		if got.code != 3 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 3 and nothing on stdout", got.code, got.stdout)
		}

		entries, err := os.ReadDir(locked)
		if err != nil {
			t.Fatal(err)
		}

		if len(entries) != 0 {
			t.Errorf("unwritable directory holds %d entries after a failed write, want none", len(entries))
		}

		if _, err := os.Stat(first); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the output written before the failure was kept: %v", err)
		}

		checkNoToken(t, got.stderr)
	})

	// Exercise the actual index reader and rule through the built binary,
	// including the ghp_ token form (§2.7, §4.6).
	for _, tc := range []struct {
		name, tracked, severity string
		index                   bool
		paths                   []string
		exit                    int
	}{
		{"unknown git state", "null", "high", false, nil, 0},
		{"untracked file", "false", "high", true, nil, 0},
		{"tracked file", "true", "critical", true, []string{wantPath}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			materialise(t, dir)
			data, tokens, err := ruletest.Expand([]byte(`{"mcpServers":{"acme":{"command":"acme","env":{"API_KEY":"{{secret:github_token:1}}"}}}}`), "skeleton")
			if err != nil {
				t.Fatal(err)
			}
			root := openRoot(t, dir)
			if err := root.WriteFile(wantPath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.index {
				files, err := gitindex.Synthesize(gitindex.Spec{Tracked: tc.paths})
				if err != nil {
					t.Fatal(err)
				}
				if err := root.WriteFile(".git/index", files.Index, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := treeHash(t, dir)
			got := runBinary(t, bin, work, "scan", dir, "--output", "json", "--fail-on", "critical")
			if got.code != tc.exit {
				t.Fatalf("exit code = %d, want %d", got.code, tc.exit)
			}
			for _, token := range tokens {
				if strings.Contains(got.stdout, token) || strings.Contains(got.stderr, token) {
					t.Fatal("output contains expanded token")
				}
			}
			r := decode(t, got.stdout)
			if len(r.Findings) != 1 {
				t.Fatalf("findings = %d, want 1", len(r.Findings))
			}
			f := r.Findings[0]
			want := []string{wantRule, tc.severity, tc.tracked, wantPath, "/mcpServers/acme/env/API_KEY", "github_token"}
			if diff := cmp.Diff(want, []string{f.RuleID, f.Severity, string(f.GitTracked), f.Location.Path, f.Location.Key, f.Evidence.Secret.Pattern}); diff != "" {
				t.Errorf("finding (-want +got):\n%s", diff)
			}
			if after := treeHash(t, dir); after != before {
				t.Fatal("scanned tree changed")
			}
		})
	}

	if after := treeHash(t, repo); after != before {
		t.Fatalf("scanned tree changed: hash %s before, %s after", before, after)
	}
}

// TestScanSkeletonTracked scans the skeleton with the index of its
// tree.git-index.yaml: the committed secret is critical (scan-engine §4.6).
func TestScanSkeletonTracked(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join(filepath.Dir(fixtureDir), "tree.git-index.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := gitindex.ParseSpec(data)
	if err != nil {
		t.Fatal(err)
	}
	files, err := gitindex.Synthesize(spec)
	if err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(t.TempDir(), "repo")
	materialise(t, repo)
	if err := openRoot(t, repo).WriteFile(".git/index", files.Index, 0o600); err != nil {
		t.Fatal(err)
	}

	before := treeHash(t, repo)
	got := runBinary(t, buildBinary(t), filepath.Dir(repo), "scan", repo, "--output", "json", "--fail-on", "critical")
	wantCode(t, got, 1)

	r := decode(t, got.stdout)
	if len(r.Findings) != 1 {
		t.Fatalf("findings = %d, want exactly 1", len(r.Findings))
	}

	f := r.Findings[0]
	want := []string{wantRule, "critical", "true", wantPath, wantKey, wantUnit}
	if diff := cmp.Diff(want, []string{f.RuleID, f.Severity, string(f.GitTracked), f.Location.Path, f.Location.Key, f.Unit}); diff != "" {
		t.Errorf("finding (-want +got):\n%s", diff)
	}

	checkNoToken(t, got.stdout, got.stderr)
	if after := treeHash(t, repo); after != before {
		t.Fatal("scanned tree changed")
	}
}

// gitRepo creates dir as a work tree whose origin is github.com/acme/<name>.
func gitRepo(t *testing.T, dir, name string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatalf("create %s: %v", dir, err)
	}

	config := "[remote \"origin\"]\n\turl = https://github.com/acme/" + name + ".git\n"
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

type sarifLog struct {
	Runs []struct {
		AutomationDetails struct {
			ID string `json:"id"`
		} `json:"automationDetails"`
		Results []struct {
			RuleID     string `json:"ruleId"`
			Properties struct {
				Scope string `json:"scope"`
			} `json:"properties"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI       string `json:"uri"`
						URIBaseID string `json:"uriBaseId"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// TestScanSARIF runs the built binary with --output sarif: the
// run limit of one file names --sarif-split, --sarif-split writes one file
// per unit, and --sarif-category sets the automationDetails.id prefix
// (FR-1.9, scan-engine §6.1).
func TestScanSARIF(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	materialise(t, repo)

	t.Run("category", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", repo, "--output", "sarif", "--sarif-category", "x")
		if got.code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr:\n%s", got.code, got.stderr)
		}

		var l sarifLog
		if err := json.Unmarshal([]byte(got.stdout), &l); err != nil {
			t.Fatalf("stdout is not SARIF: %v", err)
		}

		if len(l.Runs) != 1 || l.Runs[0].AutomationDetails.ID != "x/"+wantUnit+"/" || len(l.Runs[0].Results) != 1 {
			t.Fatalf("runs = %+v, want one run x/%s/ with one result", l.Runs, wantUnit)
		}

		checkNoToken(t, got.stdout, got.stderr)
	})

	t.Run("nested category", func(t *testing.T) {
		got := runBinary(t, bin, work, "scan", repo, "--output", "sarif", "--sarif-category", "team-a/secruna_1.0")
		if got.code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr:\n%s", got.code, got.stderr)
		}

		var l sarifLog
		if err := json.Unmarshal([]byte(got.stdout), &l); err != nil {
			t.Fatalf("stdout is not SARIF: %v", err)
		}

		if len(l.Runs) != 1 || l.Runs[0].AutomationDetails.ID != "team-a/secruna_1.0/"+wantUnit+"/" {
			t.Fatalf("runs = %+v, want one run team-a/secruna_1.0/%s/", l.Runs, wantUnit)
		}
	})

	// Repository scope has no user-scope finding, so the user run is empty; it
	// is still emitted, after the unit runs (§6.1).
	t.Run("include user adds a separate user run", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want []string
		}{
			{"default", nil, []string{"secruna-scan/" + wantUnit + "/"}},
			{"include user", []string{"--sarif-include-user"}, []string{"secruna-scan/" + wantUnit + "/", "secruna-scan/user/"}},
		} {
			got := runBinary(t, bin, work, append([]string{"scan", repo, "--output", "sarif"}, tc.args...)...)
			if got.code != 1 {
				t.Fatalf("%s: exit code = %d, want 1; stderr:\n%s", tc.name, got.code, got.stderr)
			}

			var l sarifLog
			if err := json.Unmarshal([]byte(got.stdout), &l); err != nil {
				t.Fatalf("%s: stdout is not SARIF: %v", tc.name, err)
			}

			ids := make([]string, 0, len(l.Runs))
			for _, r := range l.Runs {
				ids = append(ids, r.AutomationDetails.ID)
			}

			if diff := cmp.Diff(tc.want, ids); diff != "" {
				t.Fatalf("%s: run ids (-want +got):\n%s", tc.name, diff)
			}

			if n := len(l.Runs); n == 2 && len(l.Runs[1].Results) != 0 {
				t.Errorf("%s: user run has %d results, want 0", tc.name, len(l.Runs[1].Results))
			}
		}
	})

	t.Run("write failure after split removes the split files and directory", func(t *testing.T) {
		dir := filepath.Join(work, "split-fail")

		got := runBinary(t, bin, work, "scan", repo, "--output", "sarif", "--sarif-split", dir,
			"--output", "json="+filepath.Join(work, "missing", "result.json"))
		if got.code != 3 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 3 and nothing on stdout; stderr:\n%s", got.code, got.stdout, got.stderr)
		}

		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("split dir after a failed run: err %v; want no directory, as before the run", err)
		}
	})

	// The second split file cannot replace a directory of its name; the first,
	// already written, is removed.
	t.Run("write failure between split files removes the earlier ones", func(t *testing.T) {
		first, second := filepath.Join(work, "first"), filepath.Join(work, "second")
		gitRepo(t, first, "first")
		gitRepo(t, second, "second")

		dir := filepath.Join(work, "split-midway")
		blocked := filepath.Join(dir, "github.com_acme_second.sarif")

		if err := os.MkdirAll(filepath.Join(blocked, "keep"), 0o750); err != nil {
			t.Fatal(err)
		}

		got := runBinary(t, bin, work, "scan", first, second, "--output", "sarif", "--sarif-split", dir)
		if got.code != 3 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 3 and nothing on stdout; stderr:\n%s", got.code, got.stdout, got.stderr)
		}

		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(blocked) {
			t.Fatalf("split dir after a failed run: %v, err %v; want only the directory that was there", entries, err)
		}
	})

	t.Run("sarif file", func(t *testing.T) {
		out := filepath.Join(work, "out.sarif")

		got := runBinary(t, bin, work, "scan", repo, "--output", "sarif="+out)
		if got.code != 1 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 1 and nothing on stdout; stderr:\n%s", got.code, got.stdout, got.stderr)
		}

		data, err := os.ReadFile(out)
		if err != nil || !strings.Contains(string(data), `"secruna-scan/`+wantUnit+`/"`) {
			t.Fatalf("read %s: %v\n%s", out, err, data)
		}
	})

	many := filepath.Join(work, "many")

	paths := make([]string, 0, 21)
	for i := range 21 {
		dir := filepath.Join(many, fmt.Sprintf("r%02d", i))
		gitRepo(t, dir, fmt.Sprintf("app%02d", i))
		paths = append(paths, dir)
	}

	t.Run("21 units without split exit 2", func(t *testing.T) {
		got := runBinary(t, bin, work, append([]string{"scan", "--output", "sarif"}, paths...)...)
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "--sarif-split") {
			t.Fatalf("exit code = %d, stdout %q, stderr %q; want 2, nothing, a message naming --sarif-split", got.code, got.stdout, got.stderr)
		}
	})

	t.Run("21 units with split write 21 files", func(t *testing.T) {
		dir := filepath.Join(work, "split")

		got := runBinary(t, bin, work, append([]string{"scan", "--output", "sarif", "--sarif-split", dir}, paths...)...)
		if got.code != 0 || got.stdout != "" {
			t.Fatalf("exit code = %d, stdout %q; want 0 and nothing on stdout; stderr:\n%s", got.code, got.stdout, got.stderr)
		}

		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 21 {
			t.Fatalf("split dir: %d entries, err %v; want 21", len(entries), err)
		}

		for i, e := range entries {
			if want := fmt.Sprintf("github.com_acme_app%02d.sarif", i); e.Name() != want {
				t.Errorf("file %d = %s, want %s", i, e.Name(), want)
			}
		}
	})
}

// TestScanSARIFUserScope scans a home directory with the built binary: SARIF
// holds no finding of the user unit by default, and --sarif-include-user adds
// every one of them in one run of that unit, with file:// URIs of the logical
// path and no %SRCROOT%, also when --unit-label names the unit (FR-1.9).
func TestScanSARIFUserScope(t *testing.T) {
	bin := buildBinary(t)
	work := t.TempDir()
	repo := filepath.Join(work, "repo")
	materialise(t, repo)

	const server = `{"command": "npx", "args": ["-y", "example-server@latest"]}`

	project, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}

	// A user-scope server and a local-scope one, both in ~/.claude.json.
	writeFile(t, filepath.Join(work, "home", ".claude.json"),
		`{"mcpServers": {"a": `+server+`}, "projects": {`+string(project)+`: {"mcpServers": {"b": `+server+`}}}}`)

	for _, tc := range []struct{ name, unit, file string }{
		{"user", "user", "user.sarif"},
		{"user with a label", "user:laptop", "user_laptop.sarif"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := func(extra ...string) string {
				t.Helper()

				args := []string{"scan", repo, "--scope", "all", "--fail-on", "none"}
				if _, label, ok := strings.Cut(tc.unit, ":"); ok {
					args = append(args, "--unit-label", label)
				}

				got := runBinary(t, bin, work, append(args, extra...)...)
				if got.code != 0 {
					t.Fatalf("%v: exit code = %d, want 0; stderr:\n%s", extra, got.code, got.stderr)
				}

				return got.stdout
			}

			// The JSON result says which findings the user run must hold.
			var res schema.Result
			if err := json.Unmarshal([]byte(scan("--output", "json")), &res); err != nil {
				t.Fatal(err)
			}

			var want []string

			scopes := map[string]bool{}

			for _, f := range res.Findings {
				if f.Unit == tc.unit {
					want = append(want, f.RuleID+" "+f.Scope+" file://"+f.Location.Path)
					scopes[f.Scope] = true
				}
			}

			slices.Sort(want)

			if !scopes["user"] || !scopes["local"] {
				t.Fatalf("the fixture gives findings of scopes %v; want user and local", scopes)
			}

			unitRun, userRun := "secruna-scan/"+wantUnit+"/", "secruna-scan/"+tc.unit+"/"

			if _, got := userResults(t, scan("--output", "sarif"), userRun); len(got) != 0 {
				t.Errorf("default: results of the user run = %q, want none", got)
			}

			ids, got := userResults(t, scan("--output", "sarif", "--sarif-include-user"), userRun)
			if diff := cmp.Diff([]string{unitRun, userRun}, ids); diff != "" {
				t.Errorf("run ids (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("results of the user run (-want +got):\n%s", diff)
			}

			dir := filepath.Join(t.TempDir(), "split")
			scan("--output", "sarif", "--sarif-include-user", "--sarif-split", dir)

			data, err := os.ReadFile(filepath.Join(dir, tc.file))
			if err != nil {
				t.Fatal(err)
			}

			ids, got = userResults(t, string(data), userRun)
			if diff := cmp.Diff([]string{userRun}, ids); diff != "" {
				t.Errorf("split: run ids (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("split: results of the user run (-want +got):\n%s", diff)
			}
		})
	}
}

// userResults returns the run ids of a SARIF log and the sorted results of the
// run userRun, each as rule, scope and URI with its base.
func userResults(t *testing.T, data, userRun string) (ids, results []string) {
	t.Helper()

	var l sarifLog
	if err := json.Unmarshal([]byte(data), &l); err != nil {
		t.Fatalf("not SARIF: %v", err)
	}

	for _, r := range l.Runs {
		ids = append(ids, r.AutomationDetails.ID)

		if r.AutomationDetails.ID != userRun {
			continue
		}

		for _, x := range r.Results {
			loc := x.Locations[0].PhysicalLocation.ArtifactLocation
			results = append(results, x.RuleID+" "+x.Properties.Scope+" "+loc.URI+loc.URIBaseID)
		}
	}

	slices.Sort(results)

	return ids, results
}

// TestScanExitCodes checks the exit codes 0 to 3 of secruna scan and which one wins (FR-1.10).
// It also checks that --compare without --fail-on-new keeps the exit code in both directions,
// that report merge refuses a result of another major schema version with exit 2 and writes no
// merged file, and that report --format pdf without Typst on PATH exits 2 and writes no file.
func TestScanExitCodes(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)
	tr := makeFlagTrees(t)
	missing := filepath.Join(tr.work, "missing", "x.json")

	// The home of runBinary holds an unparsable user settings file: an
	// error-class diagnostic of the user unit for the --scope all case.
	writeFile(t, filepath.Join(tr.work, "home", ".claude", "settings.json"), `{"permissions": `)

	// result: the run writes a result to stdout (exit 0, 1, or 2 under
	// --strict); otherwise stdout stays empty.
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		result bool
		stderr string // the reason on stderr
	}{
		{"0 completed, no finding counts", []string{"scan", tr.clean, "--output", "json"}, 0, true, ""},
		{"0 finding below fail-on", []string{"scan", tr.skeleton, "--output", "json", "--fail-on", "critical"}, 0, true, ""},
		{"0 fail-on none", []string{"scan", tr.skeleton, "--output", "json", "--fail-on", "none"}, 0, true, ""},
		{"1 finding counts for fail-on", []string{"scan", tr.skeleton, "--output", "json"}, 1, true, ""},
		{"2 usage error", []string{"scan", tr.skeleton, "--scope", "galaxy"}, 2, false, "--scope takes"},
		{"2 invalid scan configuration", []string{"scan", tr.skeleton, "--output", "json", "--config", filepath.Join(tr.work, "bad.yaml")}, 2, false, "invalid scan configuration"},
		{"2 invalid repository configuration", []string{"scan", tr.badConfig, "--output", "json"}, 2, false, "invalid scan configuration"},
		{"2 unreadable baseline", []string{"scan", tr.skeleton, "--output", "json", "--baseline", filepath.Join(tr.work, "absent.json")}, 2, false, "baseline_invalid: the baseline file cannot be read"},
		{"2 strict with an error diagnostic", []string{"scan", tr.broken, "--output", "json", "--strict"}, 2, true, ""},
		{"3 output write failure", []string{"scan", tr.clean, "--output", "json=" + missing}, 3, false, "an output cannot be written"},
		{"highest wins: 2 over 1 (strict, finding, error diagnostic)", []string{"scan", tr.skeleton, tr.broken, "--output", "json", "--strict"}, 2, true, ""},
		{"highest wins: 2 over 1 (strict, finding, error diagnostic in the user unit)", []string{"scan", tr.skeleton, "--scope", "all", "--output", "json", "--strict"}, 2, true, ""},
		{"highest wins: 3 over 2 and 1", []string{"scan", tr.skeleton, tr.broken, "--strict", "--output", "json=" + missing}, 3, false, "an output cannot be written"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runBinary(t, bin, tr.work, tc.args...)
			wantCode(t, got, tc.code)

			if !strings.Contains(got.stderr, tc.stderr) {
				t.Errorf("stderr = %q, want the reason %q", got.stderr, tc.stderr)
			}

			if !tc.result {
				if got.stdout != "" {
					t.Errorf("stdout = %q, want nothing", got.stdout)
				}

				return
			}

			if r := decodeFlags(t, got.stdout); r.Run.ExitCode != tc.code {
				t.Errorf("run.exit_code = %d, want %d", r.Run.ExitCode, tc.code)
			}
		})
	}

	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s exists after failed writes: %v", missing, err)
	}

	t.Run("--compare alone keeps the exit code", func(t *testing.T) { checkCompareKeepsExitCode(t, bin, tr) })
	t.Run("report refusals write nothing", func(t *testing.T) { checkReportRefusals(t, bin, tr.work) })
}

// checkCompareKeepsExitCode: compared with its own earlier result (nothing new), a scan whose
// finding counts for --fail-on still exits 1; compared with a result without findings (all new),
// a scan whose findings are below --fail-on still exits 0.
func checkCompareKeepsExitCode(t *testing.T, bin string, tr flagTrees) {
	t.Helper()

	own, empty := filepath.Join(tr.work, "previous-own.json"), filepath.Join(tr.work, "previous-empty.json")
	if got := runBinary(t, bin, tr.work, "scan", tr.skeleton, "--output", "json="+own); got.code != 1 {
		t.Fatalf("previous scan of the skeleton: exit %d, want 1; stderr:\n%s", got.code, got.stderr)
	}

	if got := runBinary(t, bin, tr.work, "scan", tr.skeleton, "--rule", "SCN-701", "--output", "json="+empty); got.code != 0 {
		t.Fatalf("previous scan without findings: exit %d, want 0; stderr:\n%s", got.code, got.stderr)
	}

	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		newCount func(int) bool
	}{
		{"nothing new, finding counts: 1", []string{"--compare", own}, 1, func(n int) bool { return n == 0 }},
		{"all new, below --fail-on: 0", []string{"--compare", empty, "--fail-on", "critical"}, 0, func(n int) bool { return n > 0 }},
	} {
		got := runBinary(t, bin, tr.work, append([]string{"scan", tr.skeleton, "--output", "json"}, tc.args...)...)
		wantCode(t, got, tc.code)

		var res struct {
			Run struct {
				ExitCode int `json:"exit_code"`
			} `json:"run"`
			Comparison *struct {
				New []json.RawMessage `json:"new"`
			} `json:"comparison"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &res); err != nil {
			t.Fatalf("%s: output is not a JSON result: %v", tc.name, err)
		}

		if res.Comparison == nil || !tc.newCount(len(res.Comparison.New)) || res.Run.ExitCode != tc.code {
			t.Errorf("%s: comparison %+v, run.exit_code %d", tc.name, res.Comparison, res.Run.ExitCode)
		}
	}
}

// checkReportRefusals: report merge of two valid results succeeds, but merging one with a result
// of another major schema version exits 2 and writes no merged file; report --format pdf with no
// typst on PATH exits 2 and writes no PDF.
func checkReportRefusals(t *testing.T, bin, work string) {
	t.Helper()

	dir := filepath.Join(work, "merge")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	a, b := writeUserResult(t, dir, "alice-laptop"), writeUserResult(t, dir, "bob-laptop")
	if got := runBinary(t, bin, work, "report", "merge", a, b, "-o", filepath.Join(dir, "merged.json")); got.code != 0 {
		t.Fatalf("merge of two v1 results: exit %d, want 0; stderr:\n%s", got.code, got.stderr)
	}

	v2 := filepath.Join(dir, "v2.json")
	writeFile(t, v2, strings.Replace(string(userResultJSON(t, "bob-laptop")), `"secruna.scan/v1"`, `"secruna.scan/v2"`, 1))

	refused := filepath.Join(dir, "refused.json")
	if got := runBinary(t, bin, work, "report", "merge", a, v2, "-o", refused); got.code != 2 || got.stdout != "" {
		t.Errorf("merge of v1 and v2: exit %d, stdout %q; want 2 and nothing", got.code, got.stdout)
	}

	if _, err := os.Stat(refused); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused merge wrote its output file: %v", err)
	}

	pdf := filepath.Join(work, "report.pdf")

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(t.Context(), bin, "report", "--format", "pdf", writeReportInput(t, func(s string) string { return s }), "-o", pdf)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + filepath.Join(work, "home"), "USERPROFILE=" + filepath.Join(work, "home"), "PATH=" + t.TempDir()} // no typst
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	var ee *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 2 || !strings.Contains(stderr.String(), "Typst is not available") {
		t.Errorf("report --format pdf without typst: %v, stderr %q; want exit 2 naming Typst", err, stderr.String())
	}

	if _, err := os.Stat(pdf); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused PDF render wrote its output file: %v", err)
	}
}

// TestScanStrict checks that a tree with an unparsable configuration file
// exits 2 with --strict and 0 or 1 without it (FR-1.4). The file is a
// malformed .mcp.json.
func TestScanStrict(t *testing.T) {
	t.Parallel()

	bin := buildBinary(t)
	tr := makeFlagTrees(t)

	without := runBinary(t, bin, tr.work, "scan", tr.broken, "--output", "json")
	if without.code != 0 && without.code != 1 {
		t.Fatalf("without --strict: exit code = %d, want 0 or 1; stderr:\n%s", without.code, without.stderr)
	}

	r := decodeFlags(t, without.stdout)
	if !slices.ContainsFunc(r.Diagnostics, func(d flagDiag) bool { return d.Class == "error" }) {
		t.Fatalf("diagnostics = %+v, want an error-class diagnostic", r.Diagnostics)
	}

	with := runBinary(t, bin, tr.work, "scan", tr.broken, "--output", "json", "--strict")
	wantCode(t, with, 2)

	if r := decodeFlags(t, with.stdout); r.Run.ExitCode != 2 || !slices.Contains(r.Run.Flags, "--strict") {
		t.Errorf("run = %+v, want exit_code 2 and --strict in flags", r.Run)
	}
}

// uploadDevice is a valid enrolment record with a placeholder organisation and an example.com origin.
func uploadDevice() controlclient.Device {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	pins := `{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` +
		base64.StdEncoding.EncodeToString(pub) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}`

	return controlclient.Device{
		Schema: "secruna.device/v1", DeviceID: "dev_00000000000000000000000001", OrgID: "org_00000000000000000000000001",
		ControlURL: "https://example.com", KeyStorage: "file", Label: "upload-test", Keyset: json.RawMessage(pins), SyncTimer: "declined",
	}
}

// TestScanUploadFlags runs secruna scan --upload end to end (scan-engine §10.5): without an enrolment
// ($SECRUNA_HOME/control/device.json) the flag is a usage error before the scan; with one, every output is
// written first and a failed upload warns and keeps the scan's exit code, or exits 3 with --upload-required.
// A valid enrolment goes through the device client, whose request fails at the device key before any
// connection; an enrolment the client refuses fails the same way.
func TestScanUploadFlags(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	repo := filepath.Join(t.TempDir(), "clean")
	gitRepo(t, repo, "clean")

	for _, tc := range []struct {
		name     string
		enrolled string // "", "valid" or "unreadable"
		args     []string
		code     int
		result   bool
		warning  string
	}{
		{"upload without enrolment", "", []string{"--upload"}, 2, false, "enrolled device"},
		{"upload-required implies upload", "valid", []string{"--upload-required"}, 3, true, "not uploaded"},
		{"upload and no-upload", "valid", []string{"--upload", "--no-upload"}, 2, false, "exclude each other"},
		{"upload fails, scan code kept", "valid", []string{"--upload"}, 0, true, "not uploaded"},
		{"upload fails, required", "valid", []string{"--upload", "--upload-required"}, 3, true, "not uploaded"},
		{"unreadable enrolment, required", "unreadable", []string{"--upload", "--upload-required"}, 3, true, "not uploaded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := filepath.Join(home, ".secruna")
			_ = os.RemoveAll(state)

			switch tc.enrolled {
			case "valid":
				if err := controlclient.SaveDevice(t.Context(), state, uploadDevice()); err != nil {
					t.Fatal(err)
				}
			case "unreadable":
				writeFile(t, filepath.Join(state, "control", "device.json"), `{}`)
			}

			args := append([]string{"scan", repo, "--output", "json", "--fail-on", "none"}, tc.args...)

			stdout, stderr, code := runCLI(t, args...)
			if code != tc.code {
				t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, tc.code, stderr)
			}

			if !strings.Contains(stderr, tc.warning) {
				t.Errorf("stderr = %q, want %q", stderr, tc.warning)
			}

			if got := stdout != ""; got != tc.result {
				t.Errorf("result written = %v, want %v", got, tc.result)
			}

			if tc.result {
				if r := decodeFlags(t, stdout); r.Run.ExitCode != 0 {
					t.Errorf("run.exit_code = %d, want the scan's 0", r.Run.ExitCode)
				}
			}
		})
	}
}

// compareRun is a scan of three repositories, each with the skeleton's high
// SCN-501 finding (unit github.com/acme/<name>), and a previous result made
// from today's: app unchanged, kept at medium before (changed), fresh absent
// before (new), and one more finding of app that is gone now (fixed).
type compareRun struct {
	scan          []string // scan arguments without outputs
	last, today   string   // the previous result and today's own result
	fresh, gone   string   // fingerprints of the new and the fixed finding
	invalid, work string
	mismatched    string // today's own result with another rules version, scope and unit set
}

func makeCompareRun(t *testing.T) compareRun {
	t.Helper()

	work := t.TempDir()
	cr := compareRun{
		work: work, last: filepath.Join(work, "last.json"), today: filepath.Join(work, "today.json"),
		invalid: filepath.Join(work, "invalid.json"), gone: "sha256:" + strings.Repeat("f", 64),
		// Only SCN-501 is compared; the other rules only make each scan slower.
		scan: []string{"scan", "--deterministic", "--today", "2026-12-07", "--rule", "SCN-501"},
	}

	for _, name := range []string{"app", "kept", "fresh"} {
		dir := filepath.Join(work, name)
		materialise(t, dir)
		gitRepo(t, dir, name)
		cr.scan = append(cr.scan, dir)
	}

	out, stderr, code := runCLI(t, append(slices.Clone(cr.scan), "--output", "json")...)
	if code != 1 {
		t.Fatalf("today's scan: exit code = %d, want 1; stderr:\n%s", code, stderr)
	}

	writeFile(t, cr.today, out)
	checkFailOnCounts(t, "without --compare", out, 1, 3)

	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("today's result: %v", err)
	}

	var prev []any

	for _, v := range res["findings"].([]any) {
		f := v.(map[string]any)
		if f["rule_id"] != "SCN-501" {
			continue
		}

		switch f["unit"] {
		case "github.com/acme/app":
			gone := maps.Clone(f)
			gone["fingerprint"], gone["location"] = cr.gone, map[string]any{"path": ".cursor/mcp.json"}
			prev = append(prev, f, gone)
		case "github.com/acme/kept":
			f["severity"] = "medium"
			prev = append(prev, f)
		case "github.com/acme/fresh":
			cr.fresh = f["fingerprint"].(string)
		}
	}

	if len(prev) != 3 || cr.fresh == "" {
		t.Fatalf("today's result has not one SCN-501 finding per unit: %s", out)
	}

	res["findings"] = prev

	last, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}

	writeFile(t, cr.last, string(last))
	writeFile(t, cr.invalid, `{"schema": "secruna.baseline/v1", "entries": []}`)

	res["tool"].(map[string]any)["rules_version"] = "2020.01"
	res["run"].(map[string]any)["scope"] = "all"
	res["units"] = append(res["units"].([]any), map[string]any{"id": "github.com/acme/elsewhere", "kind": "repository"})

	other, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}

	cr.mismatched = filepath.Join(work, "mismatched.json")
	writeFile(t, cr.mismatched, string(other))

	return cr
}

// TestScanCompare runs secruna scan --compare with last month's and today's
// results (FR-2.10, US-2.8): Markdown prints the section with the new,
// fixed, changed and unchanged counts right after Summary; JSON carries a
// comparison member valid against secruna.scan/v1, with changed from and to;
// the terminal table ends with the same counts and lines; --compare alone
// keeps the exit code; a previous result of other coverage is warned about.
// One scan writes every format, because each scan is slow under -race.
func TestScanCompare(t *testing.T) {
	t.Parallel()

	cr := makeCompareRun(t)
	md, tbl := filepath.Join(cr.work, "result.md"), filepath.Join(cr.work, "result.txt")

	out, stderr, code := runCLI(t, append(slices.Clone(cr.scan), "--output", "json", "--output", "md="+md, "--output", "table="+tbl, "--compare", cr.last)...)
	checkFailOnCounts(t, "--compare alone keeps 1", out, code, 3)

	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr:\n%s", code, stderr)
	}

	if strings.Contains(stderr, "the previous result has another") {
		t.Errorf("a matching previous result is warned about:\n%s", stderr)
	}

	t.Run("mismatched previous result warns", func(t *testing.T) { checkCompareMismatch(t, cr) })

	t.Run("markdown section after Summary", func(t *testing.T) {
		data, err := os.ReadFile(md)
		if err != nil {
			t.Fatal(err)
		}

		checkCompareMarkdown(t, string(data))
	})

	t.Run("table block", func(t *testing.T) {
		data, err := os.ReadFile(tbl)
		if err != nil {
			t.Fatal(err)
		}

		for _, want := range []string{
			"\nChanges   since last.json: 1 new · 1 fixed · 1 severity changed · 1 unchanged\n",
			"\nNew       HIGH  SCN-501  github.com/acme/fresh  ", "\nFixed     SCN-501  github.com/acme/app  .cursor/mcp.json\n",
			"\nChanged   SCN-501  github.com/acme/kept  ", "  medium → high\n",
		} {
			if !strings.Contains(string(data), want) {
				t.Errorf("table lacks %q:\n%s", want, data)
			}
		}
	})

	t.Run("json comparison validates", func(t *testing.T) { checkCompareJSON(t, cr, out) })

	t.Run("exit codes", func(t *testing.T) { checkScanCompareExit(t, cr) })
}

// checkCompareMismatch: a previous result of another rules version, scope and
// unit set gives one warning each on stderr, none with --quiet, and the exit
// code stays that of the scan.
func checkCompareMismatch(t *testing.T, cr compareRun) {
	t.Helper()

	args := append(slices.Clone(cr.scan), "--output", "json", "--compare", cr.mismatched)

	_, stderr, code := runCLI(t, args...)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr:\n%s", code, stderr)
	}

	for _, want := range []string{"another rules version", "another --scope", "another set of units: 1 of its units not scanned now, 0 scanned now"} {
		if strings.Count(stderr, "secruna scan: warning: the previous result has "+want) != 1 {
			t.Errorf("stderr lacks one warning %q:\n%s", want, stderr)
		}
	}

	if _, stderr, _ := runCLI(t, append(args, "--quiet")...); strings.Contains(stderr, "the previous result has") {
		t.Errorf("--quiet keeps the warnings:\n%s", stderr)
	}
}

func checkCompareMarkdown(t *testing.T, out string) {
	t.Helper()

	for _, want := range []string{
		"## Changes since last.json\n\n| Change | Findings |\n", "| New | 1 |", "| Fixed | 1 |", "| Severity changed | 1 |",
		"| Unchanged | 1 |", "### New findings", "### Fixed findings", "| SCN-501 | github.com/acme/app | .cursor/mcp.json |",
		"### Severity changed",
		// The three units share one fingerprint: rows are keyed by (unit, fingerprint).
		"| high | SCN-501 | github.com/acme/fresh | ", "| SCN-501 | github.com/acme/kept | ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Markdown lacks %q:\n%s", want, out)
		}
	}

	summary := strings.Index(out, "\n## Summary\n")
	if summary < 0 {
		t.Fatalf("Markdown has no Summary:\n%s", out)
	}

	if next := strings.Index(out[summary+1:], "\n## "); next < 0 || !strings.HasPrefix(out[summary+1+next:], "\n## Changes since") {
		t.Errorf("the section after Summary is not Changes since:\n%s", out)
	}
}

func checkCompareJSON(t *testing.T, cr compareRun, out string) {
	t.Helper()

	if err := schema.Validate(schema.ScanV1, []byte(out)); err != nil {
		t.Fatalf("the result does not validate against secruna.scan/v1: %v", err)
	}

	var got struct {
		Comparison map[string]any `json:"comparison"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"previous":  "last.json",
		"new":       []any{cr.fresh},
		"fixed":     []any{map[string]any{"unit": "github.com/acme/app", "fingerprint": cr.gone, "rule_id": "SCN-501", "path": ".cursor/mcp.json"}},
		"unchanged": float64(1),
	}
	for k, v := range want {
		if diff := cmp.Diff(v, got.Comparison[k]); diff != "" {
			t.Errorf("comparison.%s (-want +got):\n%s", k, diff)
		}
	}

	changed, _ := got.Comparison["changed"].([]any)
	if len(changed) != 1 {
		t.Fatalf("comparison.changed = %v, want one entry", got.Comparison["changed"])
	}

	if c, _ := changed[0].(map[string]any); c["unit"] != "github.com/acme/kept" || c["from"] != "medium" || c["to"] != "high" {
		t.Errorf("comparison.changed[0] = %v, want kept from medium to high", c)
	}
}

// checkScanCompareExit checks that --compare alone leaves the exit code as
// it is, that --fail-on-new counts only new findings at or above --fail-on
// (exit code and counts_for_fail_on), and that a missing or invalid previous
// result is a usage error with no output (FR-2.10, scan-engine §7.3). The
// cases without --compare and with --compare alone at exit 1 are checked on
// the scans of makeCompareRun and TestScanCompare.
func checkScanCompareExit(t *testing.T, cr compareRun) {
	t.Helper()

	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		count int // findings with counts_for_fail_on; -1: no result
	}{
		{"--compare alone keeps 0", []string{"--compare", cr.last, "--fail-on", "none"}, 0, 0},
		{"--fail-on-new: a new high finding", []string{"--compare", cr.last, "--fail-on-new"}, 1, 1},
		{"--fail-on-new: new finding below --fail-on", []string{"--compare", cr.last, "--fail-on-new", "--fail-on", "critical"}, 0, 0},
		{"--fail-on-new: nothing new", []string{"--compare", cr.today, "--fail-on-new"}, 0, 0},
		{"--fail-on-new without --compare", []string{"--fail-on-new"}, 2, -1},
		{"empty --compare", []string{"--compare", ""}, 2, -1},
		{"absent previous result", []string{"--compare", filepath.Join(cr.work, "absent.json")}, 2, -1},
		{"invalid previous result", []string{"--compare", cr.invalid}, 2, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			args := append(append(slices.Clone(cr.scan), "--output", "json"), tc.args...)

			out, stderr, code := runCLI(t, args...)
			if code != tc.code {
				t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, tc.code, stderr)
			}

			if tc.count < 0 {
				if out != "" {
					t.Errorf("stdout = %q, want nothing", out)
				}

				return
			}

			checkFailOnCounts(t, tc.name, out, code, tc.count)
		})
	}
}

// checkFailOnCounts checks run.exit_code against the exit code and the
// number of findings with counts_for_fail_on of a JSON result.
func checkFailOnCounts(t *testing.T, name, out string, code, count int) {
	t.Helper()

	var r struct {
		Run struct {
			ExitCode int `json:"exit_code"`
		} `json:"run"`
		Findings []struct {
			CountsForFailOn bool `json:"counts_for_fail_on"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%s: %v", name, err)
	}

	n := 0

	for _, f := range r.Findings {
		if f.CountsForFailOn {
			n++
		}
	}

	if r.Run.ExitCode != code || n != count {
		t.Errorf("%s: run.exit_code = %d, counting findings = %d; want %d, %d", name, r.Run.ExitCode, n, code, count)
	}
}

// TestScanInternalErrorNamesTheStep: a scan that fails internally exits 3
// with nothing on stdout and names the failed step on stderr, but not the
// value that caused it (scan-engine §5.8).
func TestScanInternalErrorNamesTheStep(t *testing.T) {
	const home = "relative-home"
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	var stdout, stderr bytes.Buffer

	code := cli.Run(t.Context(), []string{"scan", "--scope", "user", "--output", "json"}, &stdout, &stderr, cli.Build{Version: "0.1.0"})
	if code != cli.ExitInternal || stdout.Len() != 0 {
		t.Errorf("exit code = %d, stdout %q; want 3 and nothing on stdout", code, stdout.String())
	}

	want := "secruna scan: internal error: the scan did not complete (step: resolve the user roots)\n"
	if diff := cmp.Diff(want, stderr.String()); diff != "" {
		t.Errorf("stderr (-want +got):\n%s", diff)
	}
}
