// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
)

// trustRefusal is the §12.2-style refusal of guard-runtime §12.5.
const trustRefusal = "secruna guard trust must be run by a person in an interactive terminal, not by an agent."

// Bounds of the diff against the last trusted version: lines from the first to the last change,
// changed lines printed, unchanged lines printed around a change.
const (
	maxDiffInput  = 1000
	maxDiffOutput = 200
	diffContext   = 3
)

// guardTrustOptions are the argument and flags of secruna guard trust [PATH] [--revoke].
type guardTrustOptions struct {
	Path       string // the repository root or a directory below it
	SystemPath string // the system policy, a base layer of the validation; empty is none
	Version    string // this binary, for the identity the held Control bundle is verified with
	Revoke     bool
}

// newGuardTrust returns the trust subcommand of the guard command (guard-runtime §12.1).
func newGuardTrust(ctx context.Context, stdin *os.File, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var opts guardTrustOptions
	c := &cobra.Command{
		Use:   "trust [PATH]",
		Short: "Trust this repository's policy (by content hash)",
		Long: "Shows the repository policy .secruna/policy.yaml of the repository that holds PATH (default: the\n" +
			"current directory), its lint result, the rules it adds, every relaxation it attempts and the changes since the\n" +
			"last trusted version, and asks you to trust it. Guard ignores a repository policy until its exact content is\n" +
			"trusted. --revoke removes the trust. Both ask for a code that is shown on the terminal.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			out, _ := stdout.(*os.File)
			caller := tty.System(stdin, out)
			opts.Path = "."
			if len(args) == 1 {
				opts.Path = args[0]
			}
			home := caller.Getenv("SECRUNA_HOME")
			if home == "" {
				user, err := os.UserHomeDir()
				if err != nil {
					*code = ExitInternal
					return nil
				}
				home = filepath.Join(user, ".secruna")
			}
			opts.SystemPath = "/etc/secruna/policy.yaml"
			if runtime.GOOS == "windows" {
				opts.SystemPath = `C:\ProgramData\Secruna\policy.yaml`
			}
			opts.Version = b.Version
			store := state.TrustStore{Home: home, Now: time.Now, Log: trustEvents(home, b.Version, time.Now)}
			*code = guardTrust(ctx, opts, caller, store, stdout, stderr)
			return nil
		},
	}
	c.Flags().BoolVar(&opts.Revoke, "revoke", false, "Remove the trust of this repository's policy")
	return c
}

// guardTrust is secruna guard trust [PATH] [--revoke] (guard-runtime §12.1 items 2 and 3).
func guardTrust(ctx context.Context, opts guardTrustOptions, caller tty.Inputs, store state.TrustStore, stdout, stderr io.Writer) int {
	// The caller check comes before anything is read.
	term, err := tty.Check(ctx, caller)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, trustRefusal)
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	root, err := state.NormaliseRoot(opts.Path)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the repository path cannot be resolved.")
		return ExitUsage
	}
	root = trustRoot(ctx, store, root, opts.Revoke)
	userHome, _ := os.UserHomeDir()
	// The person's own path: control characters removed, not redacted.
	shown := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, state.DisplayRoot(userHome, root))
	if opts.Revoke {
		_, found, err := store.Lookup(ctx, root)
		if err == nil && found {
			if !confirmCode(ctx, term, nil) {
				_, _ = fmt.Fprintln(stderr, "Not revoked: the typed code does not match.")
				return ExitUsage
			}
			found, err = store.Revoke(ctx, root)
		}
		switch {
		case errors.Is(err, state.ErrTrustEvent):
			_, _ = fmt.Fprintf(stdout, "Trust revoked for %s. Guard ignores its policy until you trust it again.\n", shown)
			_, _ = fmt.Fprintln(stderr, "secruna guard trust: the trust is revoked, but the guard.untrusted event could not be written to the event log.")
			return ExitInternal
		case err != nil:
			_, _ = fmt.Fprintln(stderr, "secruna guard trust: the trust store could not be updated.")
			return ExitInternal
		case !found:
			_, _ = fmt.Fprintln(stderr, "No trust entry for this repository.")
			return ExitFindings
		}
		_, _ = fmt.Fprintf(stdout, "Trust revoked for %s. Guard ignores its policy until you trust it again.\n", shown)
		return ExitOK
	}

	data, present, err := readPolicyFile(state.PolicyPath(root))
	switch {
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the repository policy cannot be read (not a regular file, or over 1 MiB).")
		return ExitFindings
	case !present:
		_, _ = fmt.Fprintf(stderr, "No repository policy at %s/.secruna/policy.yaml.\n", shown)
		return ExitFindings
	case sameFile(state.PolicyPath(root), filepath.Join(store.Home, "policy.yaml")):
		_, _ = fmt.Fprintf(stderr, "%s/.secruna/policy.yaml is the user policy, not a repository policy; it needs no trust.\n", shown)
		return ExitFindings
	}
	sum := state.Digest(data)
	entry, found, err := store.Lookup(ctx, root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the trust store cannot be read.")
		return ExitInternal
	}
	if found && entry.PolicySHA256 == sum {
		_, _ = fmt.Fprintf(stdout, "This policy is already trusted (%s).\n", sum)
		return ExitOK
	}

	// The other layers of this device, under the logical names of the hook's policy cache: the
	// built-in layer, the organisation and team documents of the held Control bundle, the system
	// policy, and the user documents of the Guard home.
	builtin := mustBuiltin()
	if builtin == nil {
		return ExitInternal
	}
	held, err := explainHeld(ctx, explainDevice{Home: store.Home, Version: opts.Version})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the held Control bundle cannot be verified. Run secruna sync.")
		return ExitInternal
	}
	merge := policy.MergeOptions{RepoTrusted: true}
	inputs := []policy.Input{{Data: []byte(builtinLayer), File: "builtin", Layer: policy.LayerBuiltin}}
	if held != nil {
		merge.StageMode = held.Mode
		inputs = append(inputs, held.Docs...)
	}
	for _, l := range []struct {
		path, name string
		layer      policy.Layer
	}{
		{opts.SystemPath, "system", policy.LayerSystem},
		{filepath.Join(store.Home, "policy.yaml"), "user-0-policy", policy.LayerUser},
		{filepath.Join(store.Home, "exceptions.yaml"), "user-1-exceptions", policy.LayerUser},
	} {
		if l.path == "" {
			continue
		}
		doc, ok, err := readPolicyFile(l.path)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "secruna guard trust: the %s layer cannot be read.\n", l.name)
			return ExitInternal
		}
		if ok {
			inputs = append(inputs, policy.Input{Data: doc, File: l.name, Layer: l.layer})
		}
	}
	inputs = append(inputs, policy.Input{Data: data, File: "repo", Layer: policy.LayerRepo})
	res := policy.Validate(inputs, policy.CheckOptions{
		Checks:   policy.ValidateOptions{Today: store.Now().UTC().Format("2006-01-02")},
		Merge:    merge,
		Builtin:  builtin,
		Enrolled: held != nil,
	})
	// A failing test refuses its own document (policy-language A.8). The tests of a lower layer
	// run on top of this policy, so a rule that tightens can fail them; the hook runs no tests.
	res.Valid = res.SchemaOK && res.Errors == 0 && !slices.ContainsFunc(res.Diagnostics, func(d policy.Diagnostic) bool {
		return d.Code == policy.CodeTest && d.File == "repo"
	})

	var b strings.Builder
	fmt.Fprintf(&b, "Repository policy: %s/.secruna/policy.yaml (%s)\n", shown, sum)
	fmt.Fprintf(&b, "Lint: %d errors, %d warnings; tests: %d passed, %d failed\n", res.Errors, res.Warnings, res.TestsPassed, res.TestsFailed)
	for _, d := range res.Diagnostics {
		b.WriteString("  " + printable(d.String()) + "\n")
	}
	if res.Valid && res.TestsFailed > 0 {
		b.WriteString("The failed tests belong to other policies of this device; they do not prevent trust.\n")
	}
	describeRules(&b, data, res)
	if found {
		if previous, ok, err := store.Previous(ctx, entry); err == nil && ok {
			fmt.Fprintf(&b, "Changes since the trusted version %s:\n", entry.PolicySHA256)
			for _, line := range lineDiff(strings.Split(string(previous), "\n"), strings.Split(string(data), "\n")) {
				b.WriteString("  " + line + "\n")
			}
		}
	}
	if !res.Valid {
		b.WriteString("Not trusted: the policy does not validate (an error or a failing embedded test).\n")
		_, _ = io.WriteString(stdout, b.String())
		return ExitFindings
	}
	fmt.Fprintf(&b, "Trust this policy (%s)? [y/N] ", sum)
	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return ExitInternal
	}

	// The answer is read from the controlling terminal, never standard input.
	line, err := bufio.NewReader(io.LimitReader(term, 64)).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	if (err != nil && !errors.Is(err, io.EOF)) || (answer != "y" && answer != "yes") {
		_, _ = fmt.Fprintln(stdout, "\nNot trusted.")
		return ExitFindings
	}
	// A process can write "y" without reading the terminal, but not the code of §10.2.
	if !confirmCode(ctx, term, nil) {
		_, _ = fmt.Fprintln(stderr, "\nNot trusted: the typed code does not match.")
		return ExitUsage
	}
	remote := action.RepoIdentity(root).Remote
	if remote == action.RemoteNone { // trust.json has no value for a directory outside a repository
		remote = action.RemoteLocal
	}
	_, err = store.Trust(ctx, root, remote, data, state.TrustLint{Errors: res.Errors, Warnings: res.Warnings})
	if err != nil && !errors.Is(err, state.ErrTrustEvent) {
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the trust store could not be updated.")
		return ExitInternal
	}
	_, _ = fmt.Fprintln(stdout, "Trusted. Guard applies this repository policy until the file changes.")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard trust: the policy is trusted, but the guard.trusted event could not be written to the event log.")
		return ExitInternal
	}
	return ExitOK
}

// trustRoot returns the root that trust or --revoke acts on for the normalised path: the
// repository root that the hook uses for an action there, else the path itself. A path that does
// not exist never leads to an enclosing repository. --revoke prefers an entry of the path itself,
// which could not be removed otherwise.
func trustRoot(ctx context.Context, store state.TrustStore, path string, revoke bool) string {
	if revoke {
		if _, found, err := store.Lookup(ctx, path); err != nil || found {
			return path
		}
	}
	if _, err := os.Stat(path); err != nil {
		return path
	}
	return filepath.FromSlash(cmp.Or(action.RepoIdentity(path).Root, filepath.ToSlash(path)))
}

// sameFile reports whether a and b are one existing file.
func sameFile(a, b string) bool {
	aInfo, aErr := os.Stat(a)
	bInfo, bErr := os.Stat(b)
	return aErr == nil && bErr == nil && os.SameFile(aInfo, bInfo)
}

// describeRules prints the rules the repository document adds and every relaxation it
// attempts with the verdict of policy-language A.6: rejected with the diagnostic the semantic
// check reported on the entry, accepted only when the whole document validates, else not
// accepted. A rejection that cannot be placed is therefore never shown as accepted.
func describeRules(b *strings.Builder, data []byte, res policy.Result) {
	doc, err := policy.Parse(data, policy.Options{File: "repo", Layer: policy.LayerRepo})
	if err != nil {
		b.WriteString("Rules added:\n  (not shown: the document does not parse)\n")
		return
	}
	var rules, relaxations []string
	relaxCodes := []string{policy.CodeRelaxUnknown, policy.CodeRelaxFinal, policy.CodeRelaxDenied, policy.CodeExceptionLayer, policy.CodeRegistryRelaxed}
	add := func(at string, i int, r policy.Rule) {
		rules = append(rules, printable("repo/"+r.ID)+": "+string(r.Then.Decision))
		if r.Relaxes == "" {
			return
		}
		verdict := "not accepted (the document does not validate)"
		if res.Valid {
			verdict = "accepted"
		}
		// The checks report a relaxation at relaxes, relaxes_layer or then of its entry.
		var places [][2]int
		for _, field := range []string{"relaxes", "relaxes_layer", "then"} {
			if line, column, ok := doc.Position(fmt.Sprintf("%s/%d/%s", at, i, field)); ok {
				places = append(places, [2]int{line, column})
			}
		}
		for _, d := range res.Diagnostics {
			if d.File == "repo" && slices.Contains(relaxCodes, d.Code) && slices.Contains(places, [2]int{d.Line, d.Column}) {
				verdict = "rejected (" + printable(d.Code+" "+d.Message) + ")"
				break
			}
		}
		relaxations = append(relaxations, printable("repo/"+r.ID+" relaxes "+r.Relaxes)+": "+verdict)
	}
	for i, r := range doc.Rules {
		add("/rules", i, r)
	}
	if doc.Unattended != nil {
		for i, r := range doc.Unattended.Rules {
			add("/unattended/rules", i, r)
		}
	}
	for _, section := range []struct {
		title string
		lines []string
	}{{"Rules added", rules}, {"Relaxations", relaxations}} {
		b.WriteString(section.title + ":\n")
		if len(section.lines) == 0 {
			section.lines = []string{"(none)"}
		}
		for _, l := range section.lines {
			b.WriteString("  " + l + "\n")
		}
	}
}

// diffLine is one line of a diff: mark is '-' (removed), '+' (added) or ' ' (in both versions).
type diffLine struct {
	mark byte
	text string
}

// lineDiff returns the removed ("- ") and added ("+ ") lines of a longest-common-subsequence
// diff from a to b, at most maxDiffOutput of them, each group with diffContext unchanged lines
// ("  ") around it and "..." between groups. Every line is made printable.
func lineDiff(a, b []string) []string {
	// Only the part between the first and the last change is compared.
	start, end := 0, 0
	for start < min(len(a), len(b)) && a[start] == b[start] {
		start++
	}
	for end < min(len(a), len(b))-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	if max(len(a), len(b))-start-end > maxDiffInput {
		return []string{"(the diff is not shown: the changes span more than 1000 lines)"}
	}
	var lines []diffLine
	for _, text := range a[max(0, start-diffContext):start] {
		lines = append(lines, diffLine{' ', text})
	}
	lines = append(lines, changes(a[start:len(a)-end], b[start:len(b)-end])...)
	for _, text := range a[len(a)-end : len(a)-end+min(end, diffContext)] {
		lines = append(lines, diffLine{' ', text})
	}

	changed, cut := 0, len(lines)
	for i, l := range lines {
		if l.mark == ' ' {
			continue
		}
		if changed == maxDiffOutput {
			cut = i
		}
		changed++
	}
	lines = lines[:cut]
	var out []string
	next := 0 // the first line that is not printed yet
	for i, l := range lines {
		if l.mark == ' ' {
			continue
		}
		from := max(next, i-diffContext)
		if from > next && next > 0 {
			out = append(out, "...")
		}
		// The unchanged lines after this change, up to the next one.
		to := i + 1
		for to < min(len(lines), i+1+diffContext) && lines[to].mark == ' ' {
			to++
		}
		for _, l := range lines[from:to] {
			text := l.text
			if text != "" {
				text = printable(text)
			}
			out = append(out, string(l.mark)+" "+text)
		}
		next = to
	}
	if changed > maxDiffOutput {
		out = append(out, fmt.Sprintf("(%d more changed lines)", changed-maxDiffOutput))
	}
	return out
}

// changes is the longest-common-subsequence diff from a to b with every line of both.
func changes(a, b []string) []diffLine {
	n, m := len(a), len(b)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []diffLine
	for i, j := 0, 0; i < n || j < m; {
		switch {
		case i < n && j < m && a[i] == b[j]:
			out, i, j = append(out, diffLine{' ', a[i]}), i+1, j+1
		case j >= m || (i < n && lcs[i+1][j] >= lcs[i][j+1]):
			out, i = append(out, diffLine{'-', a[i]}), i+1
		default:
			out, j = append(out, diffLine{'+', b[j]}), j+1
		}
	}
	return out
}

// readPolicyFile reads a policy file of at most policy.MaxFileSize bytes; absent is not an error.
func readPolicyFile(path string) ([]byte, bool, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the repository or system policy, a designed path.
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > policy.MaxFileSize {
		return nil, false, errors.New("not a regular file of at most 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, policy.MaxFileSize+1))
	if err != nil || len(data) > policy.MaxFileSize {
		return nil, false, errors.New("not readable within 1 MiB")
	}
	return data, true, nil
}

// trustEvents records guard.trusted and guard.untrusted in the local event log of home, whose
// chain is the hook's (a UUID version 7 layout derived from sha256(home)); the root is in the path
// form of guard-runtime §8.4.
func trustEvents(home, version string, now func() time.Time) state.TrustEventFunc {
	return trustEventsWithID(home, version, now, eventlog.NewEventID)
}

func trustEventsWithID(home, version string, now func() time.Time, newID func() string) state.TrustEventFunc {
	return func(ctx context.Context, typ, root, sum string) error {
		log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: version, Now: now, NewID: newID})
		if err != nil {
			return err
		}
		userHome, _ := os.UserHomeDir()
		env := event.Envelope{ID: newID(), TS: now(), Version: version}
		newRecord := event.NewTrusted
		if typ == state.EventUntrusted {
			newRecord = event.NewUntrusted
		}
		r, err := newRecord(env, state.DisplayRoot(userHome, root), sum)
		if err != nil {
			return err
		}
		return log.Append(ctx, r)
	}
}
