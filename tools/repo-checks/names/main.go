// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package names

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// EnvList is the environment variable that carries the list itself,
// newline-separated (CI: the secret of the same name). When it is set, even
// to an empty value, the list file is not read.
const EnvList = "SECRUNA_DENYLIST"

// DefaultListPath is where the list lives on a developer machine, relative to
// the home directory. It is outside every repository on purpose.
const DefaultListPath = ".config/secruna-dev/denylist.txt"

// Env is what the check reads from its surroundings. Tests inject it.
type Env struct {
	LookupEnv func(string) (string, bool)
	HomeDir   func() (string, error)
}

type options struct {
	root    string
	list    string
	commits bool
	text    string
}

// Main runs the check and returns its exit code: 0 clean, 1 match, 2 list
// missing or unusable, 3 internal error.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, env Env) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	opts, err := parseFlags(args, stderr)
	if err != nil {
		return kit.ExitCannotRun
	}

	terms, err := load(opts.list, env)
	if err != nil {
		errOut.Printf("names: %v\n", err)

		return kit.ExitCannotRun
	}

	hits, summary, err := scan(ctx, opts, terms)
	if err != nil {
		errOut.Printf("names: %v\n", err)

		return kit.ExitInternal
	}

	for _, hit := range hits {
		out.Printf("%s\n", hit)
	}

	out.Printf("names: %s, %d deny-list terms, %d matches\n", summary, len(terms), len(hits))

	switch {
	case out.Err() != nil || errOut.Err() != nil:
		return kit.ExitInternal
	case len(hits) > 0:
		return kit.ExitViolation
	default:
		return kit.ExitClean
	}
}

func parseFlags(args []string, stderr io.Writer) (options, error) {
	var opts options

	flags := flag.NewFlagSet("names", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.root, "root", ".", "repository root")
	flags.StringVar(&opts.list, "list", "", "deny-list file (default: $"+EnvList+", then ~/"+DefaultListPath+")")
	flags.BoolVar(&opts.commits, "commits", false, "also scan author, committer and message of every commit reachable from HEAD")
	flags.StringVar(&opts.text, "text", "", "scan only this one file as text (commit-msg hook)")

	if err := flags.Parse(args); err != nil {
		return opts, fmt.Errorf("parse flags: %w", err)
	}

	if flags.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "names: unexpected argument %q\n", flags.Arg(0))

		return opts, flag.ErrHelp
	}

	return opts, nil
}

// load finds and parses the list. Order: the -list flag; the environment
// variable when it is set; the file in the home directory. Every failure is
// ErrListMissing: the check never runs without a list.
func load(flagPath string, env Env) ([]Term, error) {
	if flagPath != "" {
		return loadFile(flagPath)
	}

	if content, ok := env.LookupEnv(EnvList); ok {
		return Parse(content)
	}

	home, err := env.HomeDir()
	if err != nil {
		return nil, fmt.Errorf("%w: no home directory", ErrListMissing)
	}

	return loadFile(filepath.Join(home, filepath.FromSlash(DefaultListPath)))
}

func loadFile(path string) ([]Term, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: no file at %s", ErrListMissing, path)
		}

		return nil, fmt.Errorf("%w: cannot read %s", ErrListMissing, path)
	}

	return Parse(string(content))
}

func scan(ctx context.Context, opts options, terms []Term) ([]Hit, string, error) {
	if opts.text != "" {
		return scanOneText(opts.text, terms)
	}

	files, err := kit.Files(ctx, opts.root)
	if err != nil {
		return nil, "", fmt.Errorf("list files: %w", err)
	}

	hits, scanned, err := ScanFiles(terms, opts.root, files)
	if err != nil {
		return nil, "", err
	}

	summary := fmt.Sprintf("%d files and their names scanned", scanned)

	if !opts.commits {
		return hits, summary, nil
	}

	if !kit.HasCommits(ctx, opts.root) {
		return hits, summary + ", no commits yet", nil
	}

	history, err := kit.History(ctx, opts.root)
	if err != nil {
		return nil, "", fmt.Errorf("read history: %w", err)
	}

	found, err := ScanText(terms, "(commit history)", strings.NewReader(history))
	if err != nil {
		return nil, "", err
	}

	return append(hits, found...), summary + ", commit history scanned", nil
}

func scanOneText(path string, terms []Term) (hits []Hit, summary string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", path, err)
	}

	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", path, closeErr)
		}
	}()

	hits, err = ScanText(terms, filepath.Base(path), file)

	return hits, "1 text scanned", err
}
