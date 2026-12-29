// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
)

// builtinLayer is the built-in layer the embedded tests run with, in every command that validates
// a policy: the rules the templates' tests reach, the same on every device. The hook and guard
// explain use the full layer of internal/guard/selfprotect, which depends on the device's paths.
const builtinLayer = `version: 1
name: builtin
rules:
  - {id: secrets-read, when: {kind: [file_read, file_write, shell, mcp_call], path_any_in: secrets}, then: blocked, reason: "Credential files are off limits to agents.", agent_hint: "If the task needs a credential, ask the user to provide it through an environment variable.", final: true}
  - {id: guard-files-write, when: {kind: [file_write, shell, mcp_call], path_any_in: guard, path_op: write}, then: blocked, reason: "Guard's own files are protected by Guard.", final: true}
  - {id: secrets-in-args, when: {secrets_in_args: any}, then: ask, reason: "A credential-shaped value is passed to a tool."}
`

// mustBuiltin is the parsed builtinLayer; nil (no built-in layer, so the templates' tests that
// reach it fail) if it does not parse.
func mustBuiltin() *policy.Document {
	d, err := policy.Parse([]byte(builtinLayer), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		return nil
	}
	return d
}

// indent is the indentation of a message under its line (ux §2.4).
const indent = "           "

// guardValidateOptions are the flags of secruna guard validate and guard test.
type guardValidateOptions struct {
	File, Base      string
	Layers, Compile bool
	Format          string           // of the compile report: text or json; "" is text
	TestsOnly       bool             // guard test: the embedded tests only
	Home, Dir       string           // $SECRUNA_HOME; the working directory (--layers)
	SystemPath      string           // the system policy (--layers); "" is this OS's path
	OS              string           // the host the policy is compiled for (--compile); "" is this one
	BinaryPath      string           // the binary the compile report names (--compile); "" is this one
	Version         string           // secruna_version of the compile report
	Now             func() time.Time // generated_at of the compile report; the validation date (--layers)
}

// newGuardValidate returns guard validate [FILE] [--layers] [--base FILE] [--compile
// [--format json]] (policy-language A.9, ux §2.4) or, with testsOnly, guard test [FILE].
func newGuardValidate(ctx context.Context, stdout, stderr io.Writer, b Build, code *int, testsOnly bool) *cobra.Command {
	var opts guardValidateOptions
	c := &cobra.Command{
		Use:   "validate [FILE]",
		Short: "Check a policy's schema, semantics and embedded tests (default: $SECRUNA_HOME/policy.yaml)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			home, err := guardHome(tty.System(nil, nil).Getenv)
			dir, derr := os.Getwd()
			if err != nil || derr != nil {
				*code = ExitInternal
				return nil
			}
			if len(args) == 1 {
				opts.File = args[0]
			}
			opts.Home, opts.Dir, opts.TestsOnly, opts.Version, opts.Now = home, dir, testsOnly, b.Version, time.Now
			*code = guardValidate(ctx, opts, stdout, stderr)
			return nil
		},
	}
	if testsOnly {
		c.Use, c.Short = "test [FILE]", "Run a policy's embedded tests only (default: $SECRUNA_HOME/policy.yaml)"
		return c
	}
	c.Flags().BoolVar(&opts.Layers, "layers", false, "Validate the merged result of all policy layers on this machine")
	c.Flags().StringVar(&opts.Base, "base", "", "Test FILE on top of this base policy (organisation layer)")
	c.Flags().BoolVar(&opts.Compile, "compile", false, "Add the compile report (POL-I002) for Claude Code")
	c.Flags().StringVar(&opts.Format, "format", "text", "With --compile: text or json (the compile report alone; the validation goes to standard error)")
	return c
}

// guardValidate is guard validate and, with TestsOnly, guard test: exit 0 when valid (all tests
// passed), 1 for an error or a failed test, 2 for a usage error (ux §2.1), 3 when the held Control
// bundle cannot be verified (--layers).
func guardValidate(ctx context.Context, opts guardValidateOptions, stdout, stderr io.Writer) int {
	name := "validate"
	if opts.TestsOnly {
		name = "test"
	}
	refuse := func(msg string) int {
		_, _ = fmt.Fprintf(stderr, "secruna guard %s: %s\n", name, oneLine(msg))
		return ExitUsage
	}
	switch {
	case ctx.Err() != nil:
		return ExitInternal
	case opts.Layers && (opts.File != "" || opts.Base != ""):
		return refuse("--layers takes no FILE and no --base")
	case opts.TestsOnly && (opts.Layers || opts.Compile || opts.Base != ""):
		return refuse("guard test takes only FILE")
	case opts.Format != "" && opts.Format != "text" && opts.Format != "json":
		return refuse("--format must be text or json")
	case opts.Format == "json" && !opts.Compile:
		return refuse("--format json needs --compile")
	}
	builtin := mustBuiltin()
	if builtin == nil {
		return ExitInternal
	}
	// A repository document is validated as if trusted: trust is decided by guard trust.
	check := policy.CheckOptions{Builtin: builtin, Merge: policy.MergeOptions{RepoTrusted: true}}
	var held *runtimecache.Held
	if opts.Layers {
		if opts.Now == nil {
			return ExitInternal
		}
		check.Checks.Today = opts.Now().UTC().Format(time.DateOnly)
		var err error
		if held, err = explainHeld(ctx, explainDevice{Home: opts.Home, Version: opts.Version}); err != nil {
			_, _ = fmt.Fprintln(stderr, "secruna guard validate: the held Control bundle cannot be verified. Run secruna sync.")
			return ExitInternal
		}
		if held != nil {
			check.Enrolled, check.Merge.StageMode = true, held.Mode
		}
	}
	inputs, err := validateInputs(opts, held)
	if err != nil {
		return refuse(err.Error())
	}
	res := policy.Validate(inputs, check)
	report, document := "", []byte(nil)
	if !opts.TestsOnly && res.Valid {
		if err := validateScope(inputs); err != nil {
			report, res.Valid = "scope    error: "+oneLine(err.Error())+"\n", false
		}
	}
	if opts.Compile && res.Valid {
		r, notes, err := validateCompile(inputs, opts, check.Merge, held)
		if err != nil {
			report, res.Valid = "compile  error: "+oneLine(err.Error())+"\n", false
		} else {
			check.Notes = notes
			res = policy.Validate(inputs, check)
			report = "\n" + r.Text()
			document, err = r.JSON()
			if err != nil {
				return ExitInternal
			}
		}
	}
	out, code := renderValidate(inputs, res, opts.TestsOnly)
	if opts.Format == "json" {
		if document != nil {
			report = ""
		}
		_, _ = io.WriteString(stderr, out+report)
		if code == ExitOK {
			_, _ = stdout.Write(document)
		}
		return code
	}
	_, _ = io.WriteString(stdout, out+report)
	return code
}

// validateScope refuses a classify_scope that this device cannot apply: the hook would fail closed.
func validateScope(inputs []policy.Input) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return errors.New("the user's home directory is unknown")
	}
	for _, in := range inputs {
		doc, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return errors.New("the policy does not parse")
		}
		if doc.ClassifyScope == nil {
			continue
		}
		if _, err := doc.ClassifyScope.ForDevice(action.PathContext{OS: runtime.GOOS, Home: home}); err != nil {
			return err
		}
	}
	return nil
}

// validateInputs reads the documents to validate: FILE (default $SECRUNA_HOME/policy.yaml) on
// top of --base, or with --layers every layer present on this machine: the organisation and team
// documents of the held Control bundle (nil: none), the system policy, the user's exceptions and
// policy, and the policy of the repository.
func validateInputs(opts guardValidateOptions, held *runtimecache.Held) ([]policy.Input, error) {
	read := func(path string, layer policy.Layer, required bool) ([]policy.Input, error) {
		data, ok, err := readPolicyFile(path)
		switch {
		case err != nil:
			return nil, fmt.Errorf("cannot read %s: %w", path, err)
		case !ok && required:
			return nil, fmt.Errorf("no policy at %s; run secruna guard init", path)
		case !ok:
			return nil, nil
		}
		return []policy.Input{{Data: data, File: path, Layer: layer}}, nil
	}
	userPath := filepath.Join(opts.Home, "policy.yaml")
	if opts.Layers {
		var inputs []policy.Input
		if held != nil {
			inputs = append(inputs, held.Docs...)
		}
		type file struct {
			path  string
			layer policy.Layer
		}
		// The compile report has the name of the last document, so the exceptions precede the policy.
		files := []file{
			{cmp.Or(opts.SystemPath, systemPolicyPath()), policy.LayerSystem},
			{filepath.Join(opts.Home, "exceptions.yaml"), policy.LayerUser},
			{userPath, policy.LayerUser},
		}
		if root, ok := repoRoot(opts.Dir); ok {
			// In a home directory that is a repository, this path is the user policy.
			if path := filepath.Join(root, ".secruna", "policy.yaml"); fileLayer(path, opts.Home) == policy.LayerRepo {
				files = append(files, file{path, policy.LayerRepo})
			}
		}
		for _, f := range files {
			in, err := read(f.path, f.layer, false)
			if err != nil {
				return nil, err
			}
			inputs = append(inputs, in...)
		}
		return inputs, nil
	}
	var inputs []policy.Input
	if opts.Base != "" {
		base, err := read(opts.Base, policy.LayerOrg, true)
		if err != nil {
			return nil, err
		}
		inputs = base
	}
	file := cmp.Or(opts.File, userPath)
	doc, err := read(file, fileLayer(file, opts.Home), true)
	if err != nil {
		return nil, err
	}
	return append(inputs, doc...), nil
}

// fileLayer is the layer of a policy file: a .secruna/policy.yaml other than the user policy is a
// repository policy; anything else is validated as a user policy.
func fileLayer(path, home string) policy.Layer {
	abs, err := filepath.Abs(path)
	user, uerr := filepath.Abs(filepath.Join(home, "policy.yaml"))
	if err == nil && uerr == nil && abs != user && filepath.Base(abs) == "policy.yaml" && filepath.Base(filepath.Dir(abs)) == ".secruna" {
		return policy.LayerRepo
	}
	return policy.LayerUser
}

// repoRoot is the nearest directory at or above dir that holds .git.
func repoRoot(dir string) (string, bool) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	for range 128 {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", false
}

// renderValidate prints the lines of ux §2.4 and returns them with the exit code.
func renderValidate(inputs []policy.Input, res policy.Result, testsOnly bool) (string, int) {
	var b strings.Builder
	line := func(label, text string) { fmt.Fprintf(&b, "%-9s%s\n", label, text) }
	messages := func(test bool) {
		for _, d := range res.Diagnostics {
			if (d.Code == policy.CodeTest) == test || !res.SchemaOK {
				b.WriteString(indent + oneLine(d.String()) + "\n")
			}
		}
	}
	if len(inputs) == 0 {
		line("policy", "no policy file found")
	}
	for _, in := range inputs {
		about := policy.Digest(in.Data)[:19] + "…"
		if d, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer}); err == nil {
			about = fmt.Sprintf("%s, version %d, %s", oneLine(d.Name), d.Version, about)
		}
		line("policy", oneLine(in.File)+"   ("+about+")")
	}
	if !res.SchemaOK {
		line("schema", count(res.Errors, "error", "errors"))
		messages(false)
	} else if !testsOnly {
		line("schema", "ok")
	}
	if !testsOnly {
		switch lint := lintSummary(res); {
		case !res.SchemaOK:
			line("lint", "not run")
		default:
			line("lint", lint)
			messages(false)
		}
	}
	if !res.SchemaOK {
		line("tests", "not run")
	} else {
		line("tests", fmt.Sprintf("%d passed, %d failed", res.TestsPassed, res.TestsFailed))
		messages(true)
	}
	// Fail closed: nothing evaluated never passes.
	result, code := "invalid", ExitFindings
	switch {
	case testsOnly && res.SchemaOK && res.TestsFailed == 0 && res.TestsPassed == 0:
		result = "no tests"
	case testsOnly && res.SchemaOK && res.TestsFailed == 0:
		result, code = "passed", ExitOK
	case testsOnly:
		result = "failed"
	case res.Valid && res.SchemaOK && res.Errors == 0 && res.TestsFailed == 0:
		result, code = "valid", ExitOK
	}
	line("result", result)
	return b.String(), code
}

// lintSummary is the lint line: the counts of semantic errors, warnings and infos, or ok.
func lintSummary(res policy.Result) string {
	var parts []string
	for _, p := range []struct {
		n          int
		one, other string
	}{{res.Errors, "error", "errors"}, {res.Warnings, "warning", "warnings"}, {res.Infos, "info", "infos"}} {
		if p.n > 0 {
			parts = append(parts, count(p.n, p.one, p.other))
		}
	}
	if len(parts) == 0 {
		return "ok"
	}
	return strings.Join(parts, ", ")
}

func count(n int, one, other string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, other)
}

// validateCompile compiles the valid documents for Claude Code at user scope, builds the compile
// report (policy-language B.12), writes its JSON form to $SECRUNA_HOME/state and returns
// its per-rule notes as compile notes for POL-I002. The documents merge as they were validated.
func validateCompile(inputs []policy.Input, opts guardValidateOptions, merge policy.MergeOptions, held *runtimecache.Held) (*compile.Report, []policy.CompileNote, error) {
	if opts.Now == nil {
		return nil, nil, errors.New("no clock")
	}
	sources := make([]policy.Source, 0, len(inputs))
	digests := map[string]string{}
	for _, in := range inputs {
		doc, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return nil, nil, errors.New("the policy does not parse")
		}
		sources = append(sources, policy.Source{Doc: doc, Team: in.Team})
		digests[in.File] = policy.Digest(in.Data)
	}
	now := opts.Now().UTC().Format(time.RFC3339)
	version, bundle := cmp.Or(opts.Version, "0.0.0-dev"), 0
	if held != nil {
		bundle = held.Version
	}
	c, err := policy.Compile(policy.Merge(sources, merge), policy.CompileOptions{
		Downgrades: policy.BuiltinDowngrades, BundleVersion: bundle,
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests, CompiledAt: now, SecrunaVersion: version,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the policy cannot be compiled: %w", err)
	}
	goos := cmp.Or(opts.OS, runtime.GOOS)
	home, herr := filepath.Abs(opts.Home)
	user, uerr := os.UserHomeDir()
	bin := opts.BinaryPath
	if bin == "" {
		bin, err = os.Executable()
	}
	if herr != nil || uerr != nil || err != nil {
		return nil, nil, errors.New("the home directory or the binary is unknown")
	}
	plan, err := compile.ClaudeCode(c, compile.ClaudeOptions{
		OS: goos, Scope: "user", UserHome: user, BinaryPath: bin, StateHome: home, BuiltinScopes: builtinScopesFor(goos, home, bin),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("compile for claude-code: %w", err)
	}
	r, err := compile.BuildReport(compile.ReportInput{
		Policy: c, Name: sources[len(sources)-1].Doc.Name, GeneratedAt: now, SecrunaVersion: version, Scope: "user",
		Host: compile.ReportHost{OS: goos, Home: user, Binary: bin, StateHome: home}, Claude: &plan,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("compile report: %w", err)
	}
	if err := compile.WriteReport(home, r); err != nil {
		return nil, nil, err
	}
	var notes []policy.CompileNote
	for _, rule := range r.Rules {
		if e := rule.PerClient.ClaudeCode; e != nil {
			for _, n := range e.Notes {
				notes = append(notes, policy.CompileNote{RuleID: rule.RuleID, Client: compile.TargetClaudeCode, Note: n})
			}
		}
	}
	return r, notes, nil
}

// oneLine replaces the characters of s that are not printable, so that a file name or a
// policy name cannot move the cursor or start a new line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
