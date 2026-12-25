// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package ownerids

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
	"github.com/secruna/secruna/tools/repo-checks/names"
)

// EnvList is the environment variable that carries the list itself,
// newline-separated (CI: the secret of the same name). When it is set, even
// to an empty value, the list file is not read.
const EnvList = "SECRUNA_OWNER_IDS"

// DefaultListPath is where the list lives on a developer machine, relative to
// the home directory. It is outside every repository on purpose.
const DefaultListPath = ".config/secruna-dev/owner-identifiers.txt"

// ErrListMissing means that there is no usable list. The check then fails
// closed: it never reports a pass.
var ErrListMissing = errors.New("owner-identifier list missing: failing closed")

type options struct {
	root    string
	list    string
	commits bool
	text    string
}

// Main runs the check and returns its exit code: 0 clean, 1 match, 2 list
// missing or unusable, 3 internal error. The format of the list and the
// matching rules are those of the names check (names.Parse, names.Match).
func Main(ctx context.Context, args []string, stdout, stderr io.Writer, env names.Env) int {
	out, errOut := kit.NewPrinter(stdout), kit.NewPrinter(stderr)

	opts, err := parseFlags(args, stderr)
	if err != nil {
		return kit.ExitCannotRun
	}

	terms, err := load(opts.list, env)
	if err != nil {
		errOut.Printf("ownerids: %v\n", err)

		return kit.ExitCannotRun
	}

	hits, summary, err := scan(ctx, opts, terms)
	if err != nil {
		errOut.Printf("ownerids: %v\n", err)

		return kit.ExitInternal
	}

	for _, hit := range hits {
		if hit.Line == 0 {
			out.Printf("%s: (name) owner identifier #%d\n", hit.Place, hit.Ordinal)
		} else {
			out.Printf("%s:%d: owner identifier #%d\n", hit.Place, hit.Line, hit.Ordinal)
		}
	}

	out.Printf("ownerids: %s, %d owner identifiers, %d matches\n", summary, len(terms), len(hits))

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

	flags := flag.NewFlagSet("ownerids", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.root, "root", ".", "repository root")
	flags.StringVar(&opts.list, "list", "", "owner-identifier list file (default: $"+EnvList+", then ~/"+DefaultListPath+")")
	flags.BoolVar(&opts.commits, "commits", false, "also scan author, committer and message of every commit reachable from HEAD")
	flags.StringVar(&opts.text, "text", "", "scan only this one file as text (commit-msg hook)")

	if err := flags.Parse(args); err != nil {
		return opts, fmt.Errorf("parse flags: %w", err)
	}

	if flags.NArg() != 0 {
		_, _ = fmt.Fprintf(stderr, "ownerids: unexpected argument %q\n", flags.Arg(0))

		return opts, flag.ErrHelp
	}

	return opts, nil
}

// Load returns the entries of the owner's list for a tool that matches text
// before it writes it. It reads the list as the check does without -list:
// every failure is ErrListMissing, and the tool must then refuse to run.
func Load(env names.Env) ([]names.Term, error) {
	return load("", env)
}

// load finds and parses the list. Order: the -list flag; the environment
// variable when it is set; the file in the home directory. Every failure is
// ErrListMissing.
func load(flagPath string, env names.Env) ([]names.Term, error) {
	if flagPath != "" {
		return loadFile(flagPath, flagPath)
	}

	if content, ok := env.LookupEnv(EnvList); ok {
		return parse(content)
	}

	home, err := env.HomeDir()
	if err != nil {
		return nil, fmt.Errorf("%w: no home directory", ErrListMissing)
	}

	// The message names the file relative to the home directory: an absolute
	// home path is itself an owner identifier and must not reach a log.
	return loadFile(filepath.Join(home, filepath.FromSlash(DefaultListPath)), "~/"+DefaultListPath)
}

func loadFile(path, shown string) ([]names.Term, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: no file at %s", ErrListMissing, shown)
		}

		return nil, fmt.Errorf("%w: cannot read %s", ErrListMissing, shown)
	}

	return parse(string(content))
}

// parse uses the parser of the names check and replaces its message, which
// names the deny-list, with this check's. Neither quotes an entry.
func parse(content string) ([]names.Term, error) {
	terms, err := names.Parse(content)
	if err != nil {
		detail := strings.TrimPrefix(err.Error(), names.ErrListMissing.Error()+": ")

		return nil, fmt.Errorf("%w: %s", ErrListMissing, detail)
	}

	return terms, nil
}

func scan(ctx context.Context, opts options, terms []names.Term) ([]names.Hit, string, error) {
	if opts.text != "" {
		return scanOneText(opts.text, terms)
	}

	files, err := kit.Files(ctx, opts.root)
	if err != nil {
		return nil, "", fmt.Errorf("list files: %w", err)
	}

	hits, scanned, err := names.ScanFiles(terms, opts.root, files)
	if err != nil {
		return nil, "", fmt.Errorf("scan files: %w", err)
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

	found, err := names.ScanText(terms, "(commit history)", strings.NewReader(history))
	if err != nil {
		return nil, "", fmt.Errorf("scan history: %w", err)
	}

	return append(hits, found...), summary + ", commit history scanned", nil
}

func scanOneText(path string, terms []names.Term) (hits []names.Hit, summary string, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("open %s: %w", path, err)
	}

	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", path, closeErr)
		}
	}()

	hits, err = names.ScanText(terms, filepath.Base(path), file)
	if err != nil {
		return nil, "", fmt.Errorf("scan %s: %w", path, err)
	}

	return hits, "1 text scanned", nil
}
