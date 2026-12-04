// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
	"github.com/secruna/secruna/tools/repo-checks/names"
)

// deps is what the audit takes from its surroundings. Tests inject it.
type deps struct {
	lists names.Env // finds the names deny-list and the owner-identifier list
	// gitleaks returns the JSON report of gitleaks over the revisions rev of
	// the repository at root. Nil: the binary of the flag -gitleaks.
	gitleaks func(ctx context.Context, root, rev string) ([]byte, error)
	// check runs `make check` in the squashed tree dir, with the tools and
	// caches of the repository at source. Nil: makeCheck.
	check   func(ctx context.Context, source, dir string, out io.Writer) error
	now     func() time.Time // dates the report
	tempDir func() string    // where the report goes without -report
	gitEnv  []string         // added to the environment of every git process (tests: the commit identity)
}

type options struct {
	root, rev, report, gitleaks, namesList, ownerList, documentsList, squash string
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, deps{
		lists: names.Env{LookupEnv: os.LookupEnv, HomeDir: os.UserHomeDir}, now: time.Now, tempDir: os.TempDir,
	}))
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var opts options
	flags := flag.NewFlagSet("prepublic", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.root, "root", ".", "repository to audit")
	flags.StringVar(&opts.rev, "rev", allRevisions, "revisions to audit: "+allRevisions+" (every ref) or one revision")
	flags.StringVar(&opts.report, "report", "", "report file, outside the repository (default: a new file in the temporary directory)")
	flags.StringVar(&opts.gitleaks, "gitleaks", filepath.FromSlash("bin/gitleaks"), "the pinned gitleaks binary")
	flags.StringVar(&opts.namesList, "names-list", "", "deny-list file (default: as tools/repo-checks names)")
	flags.StringVar(&opts.ownerList, "ownerids-list", "", "owner-identifier list file (default: as tools/repo-checks ownerids)")
	flags.StringVar(&opts.documentsList, "documents-list", "",
		"list of private and hold document names (default: $"+EnvDocuments+", then ~/"+DefaultDocumentsPath+")")
	flags.StringVar(&opts.squash, "squash-tree", "", "also write the tree of HEAD as a new one-commit repository into this directory and run `make check` there")
	if err := flags.Parse(args); err != nil {
		return opts, fmt.Errorf("parse flags: %w", err)
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "prepublic: unexpected argument %q\n", flags.Arg(0))
		return opts, flag.ErrHelp
	}
	return opts, nil
}

// run is the command: 0 clean, 1 a finding or a failed check of the squashed
// tree, 2 a section or the command could not run, 3 internal error.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, d deps) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)
	opts, err := parseFlags(args, stderr)
	if err != nil {
		return kit.ExitCannotRun
	}
	if d.gitleaks == nil {
		d.gitleaks = gitleaksBinary(opts.gitleaks)
	}
	if d.check == nil {
		d.check = makeCheck
	}
	// The top of the work tree; a directory that is no repository is its own top.
	g := git{root: opts.root, env: d.gitEnv}
	top, err := g.line(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		top = opts.root
	}
	tops := worktrees(ctx, g, top)
	// Without -report the report is a new file of the temporary directory.
	newReport := filepath.Join(d.tempDir(), "secruna-prepublic-report-new.md")
	for i, place := range []string{cmp.Or(opts.report, newReport), opts.squash} {
		if place == "" {
			continue
		}
		if in, err := inside(tops, place); err != nil || in {
			errOut.Printf("prepublic: the %s must be in an existing directory and not inside the repository, where it could be committed\n",
				[]string{"report", "squashed tree"}[i])
			return kit.ExitCannotRun
		}
	}
	if info, err := os.Lstat(opts.report); opts.report != "" && err == nil && !info.Mode().IsRegular() {
		errOut.Printf("prepublic: the report path is a link or not a regular file\n")
		return kit.ExitCannotRun
	}
	if entries, err := os.ReadDir(opts.squash); opts.squash != "" && (len(entries) > 0 || (err != nil && !errors.Is(err, os.ErrNotExist))) {
		errOut.Printf("prepublic: the directory of the squashed tree is not empty or not readable\n")
		return kit.ExitCannotRun
	}
	sections, hist := auditRepository(ctx, opts, d)
	t := count(sections)
	opts.report, err = writeReport(opts.report, d.tempDir(), render(sections, hist, opts.rev, d.now()))
	if err != nil {
		errOut.Printf("prepublic: the report could not be written: %v\n", err)
		return kit.ExitInternal
	}
	for i, s := range sections {
		out.Printf("prepublic: %d. %s: %s\n", i+1, s.title, s.status())
	}
	out.Printf("prepublic: %s, %s not assessed; report: %s\n", plural(t.findings, "finding"), plural(t.notAssessed, "section"), opts.report)
	code := t.exitCode()
	if opts.squash != "" {
		code = max(code, squashAndCheck(ctx, g, top, opts.squash, d, out, errOut, stdout))
	}
	if out.Err() != nil || errOut.Err() != nil {
		return kit.ExitInternal
	}
	return code
}

// squashAndCheck writes the squashed repository and runs the check in it.
func squashAndCheck(ctx context.Context, g git, top, dir string, d deps, out, errOut *kit.Printer, stdout io.Writer) int {
	dir, err := filepath.Abs(dir)
	if err == nil {
		err = squash(ctx, g, dir)
	}
	if err != nil {
		errOut.Printf("prepublic: the squashed tree could not be written: %v\n", err)
		return kit.ExitCannotRun
	}
	out.Printf("prepublic: squashed tree of HEAD written to %s (one commit, same tree); running make check there\n", dir)
	if err := d.check(ctx, top, dir, stdout); err != nil {
		errOut.Printf("prepublic: make check failed on the squashed tree: %v\n", err)
		return kit.ExitViolation
	}
	out.Printf("prepublic: make check passed on the squashed tree\n")
	return kit.ExitClean
}

// leaksFound is the exit code asked of gitleaks for findings; its errors exit 1.
const leaksFound = 7

// defaultRules is the gitleaks configuration of the audit: the built-in
// rules and no allow-list.
const defaultRules = "[extend]\nuseDefault = true\n"

// gitleaksBinary returns the scan with the pinned binary: secrets redacted,
// the built-in rules only. No suppression of the work tree applies: the
// configuration is given, the ignore file is looked for in an empty scratch
// directory, inline allow comments are ignored, and the source is the git
// directory, which holds no .gitleaksignore of the work tree. Its output is
// dropped; only the report file is read.
func gitleaksBinary(binary string) func(ctx context.Context, root, rev string) ([]byte, error) {
	return func(ctx context.Context, root, rev string) ([]byte, error) {
		source, err := (git{root: root}).line(ctx, "rev-parse", "--absolute-git-dir")
		if err != nil {
			return nil, err
		}
		// Absolute, because gitleaks runs in the scratch directory.
		if binary, err = filepath.Abs(binary); err != nil {
			return nil, fmt.Errorf("resolve gitleaks: %w", err)
		}
		scratch, err := os.MkdirTemp("", "prepublic-gitleaks-")
		if err != nil {
			return nil, fmt.Errorf("create a scratch directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(scratch) }()
		config, ignore, path := filepath.Join(scratch, "gitleaks.toml"), filepath.Join(scratch, "ignore"), filepath.Join(scratch, "report.json")
		if err := errors.Join(os.WriteFile(config, []byte(defaultRules), 0o600), os.Mkdir(ignore, 0o700)); err != nil {
			return nil, fmt.Errorf("prepare the gitleaks configuration: %w", err)
		}
		cmd := exec.CommandContext(ctx, binary, "git", "--no-banner", "--redact", "--exit-code", fmt.Sprint(leaksFound),
			"--config", config, "--gitleaks-ignore-path", ignore, "--ignore-gitleaks-allow",
			"--log-opts="+rev, "--report-format", "json", "--report-path", path, source)
		cmd.Dir = ignore
		cmd.Env = withoutPrefix(auditGitEnv(nil), "GITLEAKS_")
		var exit *exec.ExitError
		if err := cmd.Run(); err != nil && (!errors.As(err, &exit) || exit.ExitCode() != leaksFound) {
			return nil, fmt.Errorf("%s: %w", filepath.Base(binary), err)
		}
		report, err := os.ReadFile(path)
		if err != nil || len(report) > maxScanBytes {
			return nil, errors.New("gitleaks wrote no report, or one that is too large")
		}
		return report, nil
	}
}

// withoutPrefix drops the variables whose name starts with prefix.
func withoutPrefix(env []string, prefix string) []string {
	var kept []string
	for _, value := range env {
		if !strings.HasPrefix(value, prefix) {
			kept = append(kept, value)
		}
	}
	return kept
}

// writeReport writes the report to file, or without one to a new file of
// dir. It never follows a link and leaves the file readable by the owner only.
func writeReport(file, dir, content string) (string, error) {
	var f *os.File
	var err error
	if file == "" {
		f, err = os.CreateTemp(dir, "secruna-prepublic-report-*.md")
	} else {
		if info, statErr := os.Lstat(file); statErr == nil && !info.Mode().IsRegular() {
			return "", errors.New("the report path is a link or not a regular file")
		}
		f, err = os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	}
	if err != nil {
		return "", fmt.Errorf("open: %w", err)
	}
	_, err = f.WriteString(content)
	err = errors.Join(err, f.Chmod(0o600), f.Close())
	if err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	return f.Name(), nil
}
