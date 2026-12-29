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
	"os/user"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
)

// exceptRefusal is the refusal of the caller check (guard-runtime §12.5).
const exceptRefusal = "secruna guard except must be run by a person in an interactive terminal, not by an agent."

// isExceptionID reports whether id has the form of a generated exception id:
// "exc-" and 8 lower-case hex digits. A function, not a package-level regexp,
// so that no work runs before main() dispatches the hook (guard-runtime §2.1
// rule 3).
func isExceptionID(id string) bool {
	hex, ok := strings.CutPrefix(id, "exc-")
	if !ok || len(hex) != 8 {
		return false
	}

	for _, c := range hex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// guardExceptOptions are the flags of secruna guard except add, list and remove.
type guardExceptOptions struct {
	Rule, When, Then, Reason, Expires, Ticket, Scope string
	GrantedBy                                        string // the operating-system user name
	All                                              bool   // list: also exceptions outside their dates
	SystemPath                                       string
	Dir, Version                                     string    // as in guardPauseOptions
	Rand                                             io.Reader // the source of the typed code; nil is crypto/rand
}

// newGuardExcept returns the except command group (guard-runtime §12.3).
func newGuardExcept(ctx context.Context, stdin *os.File, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	var opts guardExceptOptions
	setup := func() (tty.Inputs, state.ExceptionStore, bool) {
		out, _ := stdout.(*os.File)
		caller := tty.System(stdin, out)
		home, err := guardHome(caller.Getenv)
		account, uerr := user.Current()
		dir, derr := os.Getwd()
		if errors.Join(err, uerr, derr) != nil {
			*code = ExitInternal
			return caller, state.ExceptionStore{}, false
		}
		opts.SystemPath, opts.GrantedBy = systemPolicyPath(), account.Username
		opts.Dir, opts.Version = dir, b.Version
		return caller, state.ExceptionStore{Home: home, Now: time.Now, Log: exceptionEvents(home, b.Version, time.Now), Builtin: mustBuiltin()}, true
	}
	g := &cobra.Command{Use: "except", Short: "Add, list and remove time-boxed exceptions", Args: cobra.NoArgs, RunE: func(*cobra.Command, []string) error { return errUsage }}
	add := &cobra.Command{
		Use:   "add --rule <layer/id> --when <matcher> --then <decision> --reason <text> --expires <YYYY-MM-DD>",
		Short: "Relax one rule that allows it, for matching actions, for at most 30 days",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if caller, store, ok := setup(); ok {
				*code = guardExceptAdd(ctx, opts, caller, store, stdout, stderr)
			}
			return nil
		},
	}
	for _, f := range []struct {
		p          *string
		name, help string
	}{
		{&opts.Rule, "rule", "Qualified id of the rule to relax (org/<id>, system/<id>, team:<name>/<id>, repo/<id>)"},
		{&opts.When, "when", "Matcher as YAML or JSON"},
		{&opts.Then, "then", "Decision for matching actions, less strict than the rule's"},
		{&opts.Reason, "reason", "Why (required)"},
		{&opts.Expires, "expires", "Last day the exception applies, at most 30 days ahead (YYYY-MM-DD)"},
		{&opts.Ticket, "ticket", "Ticket id (optional)"},
	} {
		add.Flags().StringVar(f.p, f.name, "", f.help)
	}
	add.Flags().StringVar(&opts.Scope, "scope", "user", "user (write ~/.secruna/exceptions.yaml) or repo (print the YAML to add through review)")
	list := &cobra.Command{
		Use: "list", Short: "List active exceptions", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if _, store, ok := setup(); ok {
				*code = guardExceptList(ctx, opts, store, stdout, stderr)
			}
			return nil
		},
	}
	list.Flags().BoolVar(&opts.All, "all", false, "Also list exceptions that are expired or not yet valid")
	remove := &cobra.Command{
		Use: "remove <id>", Short: "Remove a user-layer exception", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if caller, store, ok := setup(); ok {
				*code = guardExceptRemove(ctx, args[0], opts, caller, store, stdout, stderr)
			}
			return nil
		},
	}
	g.AddCommand(add, list, remove)
	return g
}

// guardExceptAdd is secruna guard except add (guard-runtime §12.3).
func guardExceptAdd(ctx context.Context, opts guardExceptOptions, caller tty.Inputs, store state.ExceptionStore, stdout, stderr io.Writer) int {
	term, err := tty.Check(ctx, caller)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, exceptRefusal)
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	if opts.Scope != "user" && opts.Scope != "repo" {
		_, _ = fmt.Fprintln(stderr, "secruna guard except add: --scope must be user or repo.")
		return ExitUsage
	}
	layers, err := deviceLayers(ctx, store.Home, opts.Version, opts.SystemPath, opts.Dir)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard except add: a policy layer cannot be read.")
		return ExitInternal
	}
	req := state.ExceptionRequest{
		Rule: opts.Rule, When: opts.When, Then: opts.Then, Reason: opts.Reason, Expires: opts.Expires,
		Ticket: opts.Ticket, GrantedBy: opts.GrantedBy,
	}
	if opts.Scope == "repo" {
		text, diags, err := store.Fragment(req, layers)
		if err != nil {
			return refuseException(stderr, err, diags)
		}
		_, _ = fmt.Fprintf(stdout, "Add this to .secruna/policy.yaml through review (nothing was changed):\n%s", printableLines(text))
		return ExitOK
	}
	if !confirmCode(ctx, term, opts.Rand) {
		_, _ = fmt.Fprintln(stderr, "Not added: the code was not typed correctly within 60 seconds.")
		return ExitUsage
	}
	x, diags, err := store.Add(ctx, req, layers)
	if err != nil {
		return refuseException(stderr, err, diags)
	}
	_, _ = fmt.Fprintf(stdout, "Exception %s added: %s for matching actions until %s inclusive.\n", x.ID, printable(opts.Rule+" relaxed to "+opts.Then), x.Expires)
	return ExitOK
}

// refuseException prints why an exception was not added and returns its exit code.
func refuseException(stderr io.Writer, err error, diags []policy.Diagnostic) int {
	if !errors.Is(err, state.ErrExceptionInvalid) {
		_, _ = fmt.Fprintln(stderr, "secruna guard except: exceptions.yaml cannot be read or written in the form guard except writes; nothing was changed.")
		return ExitInternal
	}
	_, _ = fmt.Fprintln(stderr, "Not added: the exception does not validate.")
	for _, d := range diags {
		_, _ = fmt.Fprintln(stderr, "  "+printable(d.String()))
	}
	return ExitFindings
}

// printableLines is printable applied to each line of text, which keeps its line breaks.
func printableLines(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		b.WriteString(printable(strings.TrimSuffix(line, "\n")) + "\n")
	}
	return b.String()
}

// guardExceptList is secruna guard except list [--all]: the exceptions of every layer.
func guardExceptList(ctx context.Context, opts guardExceptOptions, store state.ExceptionStore, stdout, stderr io.Writer) int {
	layers, err := deviceLayers(ctx, store.Home, opts.Version, opts.SystemPath, opts.Dir)
	own, ownErr := store.Input(ctx)
	views, listErr := state.ListExceptions(append(layers, own...), store.Now().UTC().Format(time.DateOnly))
	if errors.Join(err, ownErr, listErr) != nil {
		_, _ = fmt.Fprintln(stderr, "secruna guard except list: a policy layer or exceptions.yaml cannot be read.")
		return ExitInternal
	}
	shown, pending := 0, 0
	for _, v := range views {
		if v.NotYetValid {
			pending++
		}
		if v.Expired && !opts.All {
			continue
		}
		status := "active"
		switch {
		case v.NotYetValid:
			status = "not yet valid, ignored"
		case v.Expired:
			status = "expired, ignored"
		}
		x := v.Exception
		_, _ = fmt.Fprintf(stdout, "%s  %s  expires %s  ticket %s  source %s  %s\n", printable(x.ID), printable(v.RuleID),
			printable(x.Expires), printable(cmp.Or(x.Ticket, "-")), v.Source, status)
		shown++
	}
	if shown == 0 {
		_, _ = fmt.Fprintln(stdout, "No active exceptions.")
	}
	if text := state.ExpiredText(views); text != "" && !opts.All {
		_, _ = fmt.Fprintf(stdout, "(%s, ignored; --all lists it)\n", text)
	}
	if pending > 0 && !opts.All {
		noun := "exceptions"
		if pending == 1 {
			noun = "exception"
		}
		_, _ = fmt.Fprintf(stdout, "(%d %s not yet valid, ignored; --all lists it)\n", pending, noun)
	}
	return ExitOK
}

// guardExceptRemove is secruna guard except remove <id>: a user-layer exception only.
func guardExceptRemove(ctx context.Context, id string, opts guardExceptOptions, caller tty.Inputs, store state.ExceptionStore, stdout, stderr io.Writer) int {
	term, err := tty.Check(ctx, caller)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, exceptRefusal)
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	if !isExceptionID(id) {
		_, _ = fmt.Fprintln(stderr, "secruna guard except remove: the argument is not an exception id (exc- and 8 hex digits).")
		return ExitUsage
	}
	if !confirmCode(ctx, term, opts.Rand) {
		_, _ = fmt.Fprintln(stderr, "Not removed: the code was not typed correctly within 60 seconds.")
		return ExitUsage
	}
	_, err = store.Remove(ctx, id)
	switch {
	case errors.Is(err, state.ErrNoException):
		_, _ = fmt.Fprintf(stderr, "No user-layer exception %s. An exception of another layer is removed in its source.\n", id)
		return ExitFindings
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "secruna guard except remove: exceptions.yaml could not be updated.")
		return ExitInternal
	}
	_, _ = fmt.Fprintf(stdout, "Exception %s removed.\n", id)
	return ExitOK
}

// exceptionEvents records guard.exception.added and guard.exception.removed in the local event
// log of home.
func exceptionEvents(home, version string, now func() time.Time) state.ExceptionEventFunc {
	return func(ctx context.Context, typ, id, expires, ruleID string) error {
		return appendGuardEvent(ctx, home, version, now, func(env event.Envelope) (event.Record, error) {
			x := event.Exception{ID: id, Expires: expires, RuleID: ruleID}
			if typ == state.EventExceptionAdded {
				return event.NewExceptionAdded(env, x)
			}
			return event.NewExceptionRemoved(env, x)
		})
	}
}
