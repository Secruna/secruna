// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/pkg/policy"
)

var updateValidate = flag.Bool("update-validate", false, "rewrite the golden files of testdata/validate") //nolint:gochecknoglobals // test flag

func validate(t *testing.T, opts cli.GuardValidateOptions) (int, string, string) {
	t.Helper()
	if opts.Home == "" {
		opts.Home = t.TempDir()
	}
	if opts.Dir == "" {
		opts.Dir = t.TempDir()
	}
	var stdout, stderr bytes.Buffer
	code := cli.GuardValidate(t.Context(), opts, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// TestGuardValidateGolden: the output of ux §2.4 (lines policy, schema, lint, tests, result;
// messages <file>:<line>:<column>: <code> <message>) and the exit code, for guard validate and
// guard test. Acceptance 3 (a failing embedded test exits 1 and names the case, US-3.10 row 2)
// and acceptance 4 (an unknown matcher exits 1 with POL-E002, US-3.10 row 3).
func TestGuardValidateGolden(t *testing.T) {
	for _, tc := range []struct {
		golden, file string
		testsOnly    bool
		code         int
		contains     []string
		base         string
	}{
		{"valid.golden", "valid.yaml", false, cli.ExitOK, []string{"POL-W022", "result   valid"}, ""},
		{"failing-test.golden", "failing-test.yaml", false, cli.ExitFindings, []string{"POL-E050 test 2 (status is blocked)", "result   invalid"}, ""},
		{"unknown-matcher.golden", "unknown-matcher.yaml", false, cli.ExitFindings, []string{"POL-E002", "result   invalid"}, ""},
		{"failing-test.test.golden", "failing-test.yaml", true, cli.ExitFindings, []string{"POL-E050 test 2 (status is blocked)", "result   failed"}, ""},
		{"valid.test.golden", "valid.yaml", true, cli.ExitOK, []string{"tests    2 passed, 0 failed", "result   passed"}, ""},
		// policy-language A.3.3: a rule with a title and a description validates; a title of 81
		// characters is a schema violation, POL-E002 at the key, exit code 1.
		{"named.golden", "named.yaml", false, cli.ExitOK, []string{"schema   ok", "result   valid"}, ""},
		{"long-title.golden", "long-title.yaml", false, cli.ExitFindings, []string{"POL-E002 /rules/0/title", "result   invalid"}, ""},
		// --base: the overlay is checked and tested on top of the base; alone, its relaxation and
		// two of its tests have no rule to refer to.
		{"overlay.golden", "overlay.yaml", false, cli.ExitOK, []string{"base.yaml   (acme-org", "tests    4 passed, 0 failed", "result   valid"}, "base.yaml"},
		{"overlay-alone.golden", "overlay.yaml", false, cli.ExitFindings, []string{"POL-E030", "result   invalid"}, ""},
		{"overlay-refused.golden", "overlay-refused.yaml", false, cli.ExitFindings, []string{"relaxes a final rule", "result   invalid"}, "base.yaml"},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			file := filepath.ToSlash(filepath.Join("testdata", "validate", tc.file))
			opts := cli.GuardValidateOptions{File: file, TestsOnly: tc.testsOnly}
			if tc.base != "" {
				opts.Base = filepath.ToSlash(filepath.Join("testdata", "validate", tc.base))
			}
			code, out, errs := validate(t, opts)
			if code != tc.code {
				t.Errorf("exit %d, want %d; stderr:\n%s", code, tc.code, errs)
			}
			for _, want := range tc.contains {
				if !strings.Contains(out, want) {
					t.Errorf("stdout lacks %q", want)
				}
			}
			path := filepath.Join("testdata", "validate", tc.golden)
			if *updateValidate {
				if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), out); diff != "" {
				t.Errorf("output differs from %s (-want +got):\n%s", path, diff)
			}
		})
	}
}

// TestGuardValidateCompile: --compile adds the compile report and its notes as POL-I002 at the
// rule they name; validation stays valid.
func TestGuardValidateCompile(t *testing.T) {
	home := t.TempDir()
	code, out, errs := validate(t, cli.GuardValidateOptions{
		File: "testdata/validate/valid.yaml", Compile: true, Home: home, BinaryPath: filepath.Join(home, "bin", "secruna"), Now: initClock,
	})
	if code != cli.ExitOK {
		t.Fatalf("exit %d; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	for _, want := range []string{"POL-I002 push-needs-lead: claude-code: ", "Compile report — policy acme-valid", "user/push-needs-lead", "result   valid"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "state", "compile-report.json")); err != nil {
		t.Errorf("no compile report JSON: %v", err)
	}
}

// TestGuardValidateCompileClassify: --compile accepts classify entries that lower no built-in class,
// and reports an entry that lowers one as an error, without a compile report.
func TestGuardValidateCompileClassify(t *testing.T) {
	for name, tc := range map[string]struct {
		entry string
		code  int
	}{
		"entries that lower nothing":     {"  - {program: make, subcommand: ship, class: publish}\n", cli.ExitOK},
		"a downgrade without permission": {"  - {program: git, subcommand: push, class: local}\n", cli.ExitFindings},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			file := filepath.Join(home, "policy.yaml")
			text := "version: 1\nname: acme-classify\nmode: enforce\nclassify:\n  - {program: acme-lint, class: local}\n" + tc.entry
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := validate(t, cli.GuardValidateOptions{File: file, Compile: true, Home: home, BinaryPath: filepath.Join(home, "bin", "secruna"), Now: initClock})
			if report := strings.Contains(out, "Compile report — policy acme-classify"); code != tc.code || report != (tc.code == cli.ExitOK) {
				t.Errorf("exit %d, compile report %t, want exit %d; stdout:\n%s\nstderr:\n%s", code, report, tc.code, out, errs)
			}
		})
	}
}

// TestGuardValidateClassifyScope: a read_only directory that Guard cannot resolve makes the hook
// fail closed, so validate reports it, with and without --compile.
func TestGuardValidateClassifyScope(t *testing.T) {
	for dir, code := range map[string]int{
		"/srv/acme": cli.ExitOK, "~/acme": cli.ExitOK, "/srv/acme/**": cli.ExitFindings, "generated": cli.ExitFindings, "$ACME/x": cli.ExitFindings,
	} {
		for _, compile := range []bool{false, true} {
			home := t.TempDir()
			file := filepath.Join(home, "policy.yaml")
			if err := os.WriteFile(file, []byte("version: 1\nname: acme-scope\nmode: enforce\nclassify_scope: {read_only: [\""+dir+"\"]}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, out, errs := validate(t, cli.GuardValidateOptions{File: file, Compile: compile, Home: home, BinaryPath: filepath.Join(home, "bin", "secruna"), Now: initClock})
			if got != code || strings.Contains(out, "classify_scope.read_only") != (code != cli.ExitOK) {
				t.Errorf("read_only %q, compile %t: exit %d, want %d; stdout:\n%s\nstderr:\n%s", dir, compile, got, code, out, errs)
			}
		}
	}
}

// TestGuardAuthoringCommands: guard init, validate and test are reachable from the command tree
// of the binary and parse their flags and arguments; an unknown flag or a second FILE is a usage
// error (exit 2).
func TestGuardAuthoringCommands(t *testing.T) {
	t.Setenv("SECRUNA_HOME", t.TempDir())
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"validate", "testdata/validate/valid.yaml"}, cli.ExitOK},
		{[]string{"validate", "--base", "testdata/validate/valid.yaml", "testdata/validate/failing-test.yaml"}, cli.ExitFindings},
		{[]string{"test", "testdata/validate/failing-test.yaml"}, cli.ExitFindings},
		{[]string{"validate", "a.yaml", "b.yaml"}, cli.ExitUsage},
		{[]string{"validate", "--format", "json", "testdata/validate/valid.yaml"}, cli.ExitUsage},
		{[]string{"validate", "--compile", "--format", "json", "testdata/validate/valid.yaml"}, cli.ExitOK},
		{[]string{"test", "--format", "json", "testdata/validate/valid.yaml"}, cli.ExitUsage},
		{[]string{"test", "--compile", "testdata/validate/valid.yaml"}, cli.ExitUsage},
		{[]string{"init", "--template", "lenient"}, cli.ExitUsage},
		{[]string{"init", "--bogus"}, cli.ExitUsage},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"guard"}, tc.args...)
			if code := cli.Run(t.Context(), args, &stdout, &stderr, cli.Build{Version: "0.0.0-test"}); code != tc.code {
				t.Fatalf("exit %d, want %d; stdout:\n%s\nstderr:\n%s", code, tc.code, stdout.String(), stderr.String())
			}
		})
	}
}

// TestGuardValidateRefuses: an absent file, and --layers with a file, are usage errors (exit 2)
// with nothing on stdout; no policy anywhere is never valid.
func TestGuardValidateRefuses(t *testing.T) {
	for name, opts := range map[string]cli.GuardValidateOptions{
		"absent file":        {File: "testdata/validate/absent.yaml"},
		"absent default":     {},
		"layers with a file": {File: "testdata/validate/valid.yaml", Layers: true},
		"absent base":        {File: "testdata/validate/valid.yaml", Base: "testdata/validate/absent.yaml"},
		"layers with a base": {Layers: true, Base: "testdata/validate/valid.yaml"},
		"compile on a test":  {File: "testdata/validate/valid.yaml", TestsOnly: true, Compile: true},
		"tests only, layers": {File: "testdata/validate/valid.yaml", TestsOnly: true, Layers: true},
		"json, no compile":   {File: "testdata/validate/valid.yaml", Format: "json"},
		"unknown format":     {File: "testdata/validate/valid.yaml", Compile: true, Format: "yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, out, _ := validate(t, opts); code != cli.ExitUsage || out != "" {
				t.Fatalf("exit %d, stdout %q; want 2 and nothing", code, out)
			}
		})
	}
	t.Run("layers without any policy", func(t *testing.T) {
		code, out, _ := validate(t, cli.GuardValidateOptions{Layers: true, SystemPath: filepath.Join(t.TempDir(), "none.yaml")})
		if code == cli.ExitOK || strings.Contains(out, "result   valid") {
			t.Fatalf("exit %d; stdout:\n%s", code, out)
		}
	})
}

// TestGuardTestNoTests: guard test on a policy without embedded tests does not pass (fail closed).
func TestGuardTestNoTests(t *testing.T) {
	code, out, _ := validate(t, cli.GuardValidateOptions{File: "testdata/validate/unknown-matcher.yaml", TestsOnly: true})
	if code != cli.ExitFindings || strings.Contains(out, "passed\n") && strings.Contains(out, "result   passed") {
		t.Fatalf("exit %d; stdout:\n%s", code, out)
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(empty, []byte("version: 1\nname: acme-empty\nmode: observe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = validate(t, cli.GuardValidateOptions{File: empty, TestsOnly: true})
	if code != cli.ExitFindings || !strings.Contains(out, "result   no tests") {
		t.Fatalf("exit %d; stdout:\n%s", code, out)
	}
}

// TestGuardValidateJSONInvalid: with --compile --format json an invalid policy has no report:
// exit 1, nothing on standard output, the messages on standard error.
func TestGuardValidateJSONInvalid(t *testing.T) {
	for _, file := range []string{"failing-test.yaml", "unknown-matcher.yaml"} {
		code, out, errs := validate(t, cli.GuardValidateOptions{File: "testdata/validate/" + file, Compile: true, Format: "json", Now: initClock})
		if code != cli.ExitFindings || out != "" || !strings.Contains(errs, "result   invalid") {
			t.Errorf("%s: exit %d, stdout %q, stderr:\n%s", file, code, out, errs)
		}
	}
	// A report that cannot be built (no clock) is not a valid result either.
	code, out, errs := validate(t, cli.GuardValidateOptions{File: "testdata/validate/valid.yaml", Compile: true, Format: "json"})
	if code != cli.ExitFindings || out != "" || !strings.Contains(errs, "compile  error: ") {
		t.Errorf("no clock: exit %d, stdout %q, stderr:\n%s", code, out, errs)
	}
}

// TestGuardValidateHostileInput: what FILE and --base name is bounded before it is parsed: a file
// over 1 MiB and a directory are refused (exit 2, nothing on standard output); a deeply nested
// document and an alias bomb are errors (exit 1). No message repeats the content.
func TestGuardValidateHostileInput(t *testing.T) {
	const marker = "zzmarkerzz"
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bomb := "a0: &a0 [" + marker + "]\n"
	for i := 1; i < 30; i++ {
		ref := "*a" + strconv.Itoa(i-1)
		bomb += "a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [" + strings.Repeat(ref+", ", 9) + ref + "]\n"
	}
	for _, tc := range []struct {
		name, path string
		code       int
	}{
		{"over 1 MiB", write("big.yaml", "version: 1\nname: acme\n#"+strings.Repeat(marker, policy.MaxFileSize/len(marker)+1)), cli.ExitUsage},
		{"directory", dir, cli.ExitUsage},
		{"nested", write("nested.yaml", "rules: "+strings.Repeat("[", 100_000)+marker), cli.ExitFindings},
		{"alias bomb", write("bomb.yaml", bomb), cli.ExitFindings},
		{"not text", write("binary.yaml", "\x00\xff\xfe"+marker), cli.ExitFindings},
		{"empty", write("empty.yaml", ""), cli.ExitFindings},
	} {
		for name, opts := range map[string]cli.GuardValidateOptions{
			"file":  {File: tc.path},
			"tests": {File: tc.path, TestsOnly: true},
			"base":  {File: "testdata/validate/valid.yaml", Base: tc.path},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				code, out, errs := validate(t, opts)
				if code != tc.code || tc.code == cli.ExitUsage && out != "" {
					t.Fatalf("exit %d, want %d; stdout:\n%.2000s\nstderr:\n%.2000s", code, tc.code, out, errs)
				}
				if strings.Contains(out+errs, marker) {
					t.Errorf("the output repeats the content:\n%.2000s%.2000s", out, errs)
				}
			})
		}
	}
}

const (
	layersSystem = "version: 1\nname: acme-system\nmode: enforce\nrules:\n" +
		"  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user]}\n"
	layersUser = "version: 1\nname: acme-user\nmode: enforce\nrules:\n" +
		"  - {id: lead-publish, when: {kind: shell, class: publish}, then: {ask: {approvers: leads}}, reason: Ask a lead.}\n"
	layersRepo = "version: 1\nname: acme-repo\nmode: enforce\nrules:\n" +
		"  - {id: no-make, when: {kind: shell, program: make}, then: blocked, reason: Use the pipeline.}\n"
)

// layersException is an exceptions file with one exception to the rule relaxes of the system layer.
func layersException(relaxes, granted, expires string) string {
	return "version: 1\nname: exc-00000001\nmode: enforce\nexceptions:\n  - {id: exc-00000002, relaxes: " + relaxes +
		", relaxes_layer: system, when: {kind: net_fetch}, then: auto, reason: Release rehearsal., granted_by: alice, granted_at: \"" +
		granted + "\", expires: \"" + expires + "\"}\n"
}

// layersDevice is a device with a system policy, a user policy, a repository policy and, unless
// empty, an exceptions file. The working directory is below the repository root.
func layersDevice(t *testing.T, exceptions string) (opts cli.GuardValidateOptions, repo string) {
	t.Helper()
	root := t.TempDir()
	home, repo := filepath.Join(root, "home"), filepath.Join(root, "repo")
	opts = cli.GuardValidateOptions{
		Layers: true, Home: home, Dir: filepath.Join(repo, "src"), SystemPath: filepath.Join(root, "etc", "policy.yaml"), Now: initClock,
	}
	for _, dir := range []string{filepath.Join(repo, ".git"), opts.Dir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeLayer(t, opts.SystemPath, layersSystem)
	writeLayer(t, filepath.Join(home, "policy.yaml"), layersUser)
	writeLayer(t, filepath.Join(repo, ".secruna", "policy.yaml"), layersRepo)
	if exceptions != "" {
		writeLayer(t, filepath.Join(home, "exceptions.yaml"), exceptions)
	}
	return opts, repo
}

func writeLayer(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestGuardValidateLayers: --layers validates the system, user and repository policy and the
// exceptions file of this machine together, with the validation date of the exceptions.
func TestGuardValidateLayers(t *testing.T) {
	for name, tc := range map[string]struct {
		exceptions string
		code       int
		want       string
	}{
		"no exceptions":        {"", cli.ExitOK, "result   valid"},
		"valid exception":      {layersException("no-fetch", "2026-11-20", "2026-12-05"), cli.ExitOK, "result   valid"},
		"expired exception":    {layersException("no-fetch", "2026-11-01", "2026-11-20"), cli.ExitOK, "POL-W021"},
		"forward-dated":        {layersException("no-fetch", "2027-02-01", "2027-02-20"), cli.ExitFindings, "POL-E033"},
		"rule of no layer":     {layersException("no-such-rule", "2026-11-20", "2026-12-05"), cli.ExitFindings, "POL-E030"},
		"malformed exceptions": {"exceptions: [", cli.ExitFindings, "result   invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			opts, repo := layersDevice(t, tc.exceptions)
			code, out, errs := validate(t, opts)
			if code != tc.code || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, want %d and %q; stdout:\n%s\nstderr:\n%s", code, tc.code, tc.want, out, errs)
			}
			paths := []string{opts.SystemPath, filepath.Join(opts.Home, "policy.yaml"), filepath.Join(repo, ".secruna", "policy.yaml")}
			if tc.exceptions != "" {
				paths = append(paths, filepath.Join(opts.Home, "exceptions.yaml"))
			}
			if n := strings.Count("\n"+out, "\npolicy   "); n != len(paths) {
				t.Errorf("%d policy lines, want %d:\n%s", n, len(paths), out)
			}
			for _, path := range paths {
				if !strings.Contains(out, "policy   "+path+"   (") {
					t.Errorf("stdout lacks the layer %s:\n%s", path, out)
				}
			}
		})
	}
	t.Run("exceptions not a file", func(t *testing.T) {
		opts, _ := layersDevice(t, "")
		if err := os.Mkdir(filepath.Join(opts.Home, "exceptions.yaml"), 0o700); err != nil {
			t.Fatal(err)
		}
		if code, out, errs := validate(t, opts); code != cli.ExitUsage || out != "" || !strings.Contains(errs, "exceptions.yaml") {
			t.Errorf("exit %d, stdout %q, stderr %q; want 2 and the file name", code, out, errs)
		}
	})
	t.Run("no clock", func(t *testing.T) {
		opts, _ := layersDevice(t, layersException("no-fetch", "2027-02-01", "2027-02-20"))
		opts.Now = nil
		if code, out, _ := validate(t, opts); code != cli.ExitInternal || out != "" {
			t.Errorf("exit %d, stdout %q; want 3 and nothing", code, out)
		}
	})
}

// TestGuardValidateLayersHomeRepository: when the user's home directory is a git repository, its
// .secruna/policy.yaml is the user policy, not a second repository layer.
func TestGuardValidateLayersHomeRepository(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, ".secruna")
	writeLayer(t, filepath.Join(home, "policy.yaml"), layersUser)
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, errs := validate(t, cli.GuardValidateOptions{Layers: true, Home: home, Dir: root, SystemPath: filepath.Join(root, "none.yaml"), Now: initClock})
	if code != cli.ExitOK || strings.Count(out, "(acme-user, ") != 1 {
		t.Fatalf("exit %d, want 0 and the policy once; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
}

// TestGuardValidateLayersHeldBundle: on an enrolled device the organisation and team documents of
// the held bundle take part, so a repository policy that relaxes an organisation rule is an
// error, and approvers do not fall back to local approval.
func TestGuardValidateLayersHeldBundle(t *testing.T) {
	opts, repo := layersDevice(t, "")
	opts.Home, opts.Version = cli.HeldDevice(t, "BV-01")
	writeLayer(t, filepath.Join(opts.Home, "policy.yaml"), layersUser)
	opts.Compile, opts.BinaryPath = true, filepath.Join(opts.Home, "bin", "secruna")
	code, out, errs := validate(t, opts)
	if code != cli.ExitOK || strings.Contains(out, "POL-W022") {
		t.Fatalf("exit %d, want 0 without POL-W022; stdout:\n%s\nstderr:\n%s", code, out, errs)
	}
	for _, want := range []string{"org/push-protected-branch", "team:payments/", "user/lead-publish", "repo/no-make"} {
		if !strings.Contains(out, want) {
			t.Errorf("the compile report lacks %q:\n%s", want, out)
		}
	}
	writeLayer(t, filepath.Join(repo, ".secruna", "policy.yaml"), "version: 1\nname: acme-repo\nmode: enforce\nrules:\n"+
		"  - {id: open, relaxes: push-protected-branch, when: {kind: shell, program: git}, then: auto, reason: Push.}\n")
	if code, out, _ := validate(t, opts); code != cli.ExitFindings || !strings.Contains(out, "POL-E032") {
		t.Errorf("relaxation: exit %d, want 1 and POL-E032; stdout:\n%s", code, out)
	}
}

// TestGuardValidateLayersUnverifiedBundle: when the held bundle does not verify, the organisation
// layer is unknown and nothing is reported as valid.
func TestGuardValidateLayersUnverifiedBundle(t *testing.T) {
	opts, _ := layersDevice(t, "")
	opts.Home, opts.Version = cli.HeldDevice(t, "BV-13")
	if code, out, errs := validate(t, opts); code != cli.ExitInternal || out != "" || !strings.Contains(errs, "cannot be verified") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 3 and nothing", code, out, errs)
	}
}
