// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// newRulesTest implements secruna rules test [DIR] (scan-engine §4.13
// item 5): it loads the custom rules of DIR (default .secruna/rules) and runs
// the co-located cases <DIR>/<id>.tests/<case>/ that their tests list. Exit
// 0 when every case passes, 1 when a case fails, a case directory is not
// listed or no case is listed (no case is not a pass), 2 when a rule is
// invalid (rule_invalid) or DIR cannot be read.
func newRulesTest(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	return &cobra.Command{
		Use:   "test [DIR]",
		Short: "Run the co-located tests of the custom rules in DIR (default .secruna/rules)",
		Long: "Loads the custom rules DIR/*.yaml and runs the cases that their tests list, each in its directory\n" +
			"DIR/<id>.tests/<case>/. A case directory that no rule lists counts as a failed case.\n\n" +
			"Exit codes: 0 every case passes; 1 a case fails, or no rule lists a case; 2 a rule is invalid or DIR cannot be read.",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return errUsage
			}
			dir := rules.CustomDir
			if len(args) == 1 {
				dir = args[0]
			}
			*code = runRulesTest(ctx, dir, stdout, stderr)
			return nil
		},
	}
}

func runRulesTest(ctx context.Context, dir string, stdout, stderr io.Writer) int {
	var cat rules.Catalogue
	builtin, err := cat.Rules()
	if err != nil {
		return internalError(stderr, "the rule catalogue cannot be loaded")
	}
	set, err := customRules(dir, ".", builtin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "secruna rules test: rule_invalid: %s\n", err)
		return ExitUsage
	}
	all := slices.Concat(builtin, set)
	cases, failed := 0, 0
	for _, r := range set {
		for _, tc := range r.Tests {
			cases++
			if msg := runRulesCase(ctx, all, ruletest.NewCase(dir, r, tc)); msg != "" {
				failed++
				_, _ = fmt.Fprintf(stdout, "FAIL %s/%s: %s\n", r.ID, escapeText(tc.Case), escapeText(msg))
				continue
			}
			_, _ = fmt.Fprintf(stdout, "ok   %s/%s\n", r.ID, escapeText(tc.Case))
		}
	}
	for _, msg := range unlistedCases(dir, set) {
		cases++
		failed++
		_, _ = fmt.Fprintf(stdout, "FAIL %s\n", escapeText(msg))
	}
	switch {
	case cases == 0:
		_, _ = fmt.Fprintln(stderr, "secruna rules test: no custom rule lists a test case")
		return ExitFindings
	case failed > 0:
		_, _ = fmt.Fprintf(stdout, "%d of %d cases failed\n", failed, cases)
		return ExitFindings
	}
	_, _ = fmt.Fprintf(stdout, "%d cases passed\n", cases)
	return ExitOK
}

// unlistedCases names what lies in the <id>.tests directories of dir and is
// never run: a directory that belongs to no rule of set, or a case directory
// that the tests of its rule do not list. A regular file beside the cases is
// ignored; a symbolic link is reported, not followed.
func unlistedCases(dir string, set []*rules.Rule) []string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []string{"the custom rule directory cannot be listed"}
	}
	var out []string
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".tests")
		if !ok || e.Type().IsRegular() {
			continue
		}
		i := slices.IndexFunc(set, func(r *rules.Rule) bool { return r.ID == id })
		if i < 0 {
			out = append(out, e.Name()+": no custom rule has this id")
			continue
		}
		if !e.IsDir() {
			out = append(out, e.Name()+": not a directory")
			continue
		}
		cases, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			out = append(out, e.Name()+": the directory cannot be listed")
			continue
		}
		for _, c := range cases {
			listed := slices.ContainsFunc(set[i].Tests, func(tc rules.Test) bool { return tc.Case == c.Name() })
			if !listed && !c.Type().IsRegular() {
				out = append(out, id+"/"+c.Name()+": the case directory is not listed in tests of the rule")
			}
		}
	}
	return out
}

// customRules loads the custom rules at dir (slash-separated) under the
// directory base, which they cannot leave (scan-engine §4.13). An absent base
// or dir is no rule; an unreadable directory or an invalid rule is an error
// naming the file (rule_invalid).
func customRules(base, dir string, builtin []*rules.Rule) ([]*rules.Rule, error) {
	root, err := os.OpenRoot(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the custom rule directory cannot be read")
	}
	defer func() { _ = root.Close() }()
	set, err := rules.LoadCustom(root.FS(), dir, builtin, rules.BuiltinRegistry())
	if err != nil {
		// The loader text can carry keys, parser messages and the
		// configured directory of the scanned repository.
		return nil, errors.New(escapeText(base) + ": " + escapeErrors(err))
	}
	return set, nil
}

// runRulesCase runs one case in a temporary work directory, removed after,
// and returns the failure text, "" when the case passes.
func runRulesCase(ctx context.Context, set []*rules.Rule, c ruletest.Case) string {
	work, err := os.MkdirTemp("", "secruna-rules-test-")
	if err != nil {
		return "create work directory: " + err.Error()
	}
	defer func() { _ = os.RemoveAll(work) }()
	if err := ruletest.VerifyCustom(ctx, set, c, work); err != nil {
		return err.Error()
	}
	return ""
}

// escapeText escapes every non-graphic character of s, which comes from
// the scanned repository, so that it cannot reach a terminal raw.
func escapeText(s string) string {
	q := strconv.QuoteToGraphic(s)
	return q[1 : len(q)-1]
}

// escapeErrors returns the text of err, one line per joined error. Every
// non-graphic character inside an error is escaped, line breaks included, so
// that text of the scanned repository cannot start a line of its own; graphic
// text, already escaped names included, is kept as it is.
func escapeErrors(err error) string {
	errs := []error{err}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs = j.Unwrap()
	}
	var b strings.Builder
	for i, e := range errs {
		if i > 0 {
			b.WriteByte('\n')
		}
		for _, r := range e.Error() {
			if strconv.IsGraphic(r) {
				b.WriteRune(r)
				continue
			}
			q := strconv.QuoteRuneToGraphic(r)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}
