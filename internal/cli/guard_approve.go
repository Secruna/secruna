// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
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
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/secrets"
)

// The texts of guard-runtime §12.2 (refusal, prompt, done are exact; §12.2 gives none for
// an expired or a mistyped decision).
const (
	approveRefusal  = "secruna guard approve must be run by a person in an interactive terminal, not by an agent."
	approvePrompt   = "Allow this action once? Type the decision id to confirm: "
	approveDone     = "Approved once. Ask the agent to retry the same action within 5 minutes."
	approveExpired  = "Decision %s has expired (a decision is valid for 5 minutes). Retry the action to get a new one.\n"
	approveMistyped = "\nNot approved: the typed value is not the decision id."
)

// maxField bounds one printed field of the pending decision, in runes.
const maxField = 200

// newGuardApprove returns the approve subcommand of the guard command; stdin is the standard
// input of the process, which the caller check of §12.5 inspects.
func newGuardApprove(ctx context.Context, stdin *os.File, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return &cobra.Command{
		Use:   "approve <d_id>",
		Short: "Allow one action that Guard refused with a decision id, once, within 5 minutes",
		Long: "Allow one action that Guard refused with a decision id, once. Run it yourself in an interactive " +
			"terminal; it shows the action and asks you to type the decision id, then a code shown on the terminal.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			out, _ := stdout.(*os.File)
			caller := tty.System(stdin, out)
			home := caller.Getenv("SECRUNA_HOME")
			if home == "" {
				user, err := os.UserHomeDir()
				if err != nil {
					*code = ExitInternal
					return nil
				}
				home = filepath.Join(user, ".secruna")
			}
			store := grants.Store{Home: home, Now: time.Now, Log: grantEvents(home, b.Version, time.Now)}
			*code = guardApprove(ctx, args[0], caller, store, stdout, stderr)
			return nil
		},
	}
}

// guardApprove is secruna guard approve <d_id> (guard-runtime §12.2 steps 1 to 5).
func guardApprove(ctx context.Context, did string, caller tty.Inputs, store grants.Store, stdout, stderr io.Writer) int {
	// Step 1: the caller check comes before anything is read.
	term, err := tty.Check(ctx, caller)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, approveRefusal)
		return ExitUsage
	}
	defer func() { _ = term.Close() }()
	did = strings.ToLower(did)
	if !grants.ValidDecisionID(did) {
		_, _ = fmt.Fprintln(stderr, "secruna guard approve: the argument is not a decision id (d_ and 6 characters).")
		return ExitUsage
	}
	// Expired decisions and grants are reported once the decision at hand is settled.
	defer func() { _ = store.Prune(context.WithoutCancel(ctx)) }()

	// Step 2.
	rec, err := store.Pending(ctx, did)
	switch {
	case errors.Is(err, grants.ErrNoPending):
		_, _ = fmt.Fprintf(stderr, "No pending decision %s (it may have expired or been approved)\n", did)
		return ExitFindings
	case errors.Is(err, grants.ErrExpired):
		_, _ = fmt.Fprintf(stderr, approveExpired, did)
		return ExitFindings
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "secruna guard approve: the pending decision could not be read.")
		return ExitInternal
	}

	// Step 3: every value comes from a file an agent may have written: redacted, stripped of
	// invisible characters, bounded. A line break or a tab becomes a space, so that two lines of a
	// command are not shown as one word.
	breaks := strings.NewReplacer("\n", " ", "\r", " ", "\t", " ", "\u2028", " ", "\u2029", " ")
	var b strings.Builder
	left := rec.ExpiresAt.Sub(store.Now()).Round(time.Second).String()
	for _, row := range [][2]string{
		{"Client", rec.Client},
		{"Kind", rec.Kind},
		{"Action", rec.Summary},
		{"Directory", rec.CWD},
		{"Repository", rec.RepoRemote},
		{"Rule", rec.RuleID},
		{"Reason", rec.Reason},
		{"Time left", left},
	} {
		fmt.Fprintf(&b, "%-11s %s\n", row[0]+":", printable(breaks.Replace(row[1])))
	}
	if _, err := io.WriteString(stdout, b.String()+approvePrompt); err != nil {
		return ExitInternal
	}

	// Step 4: the confirmation is read from the controlling terminal, never standard input.
	line, err := bufio.NewReader(io.LimitReader(term, 64)).ReadString('\n')
	if (err != nil && !errors.Is(err, io.EOF)) || !strings.EqualFold(strings.TrimSpace(line), did) {
		_, _ = fmt.Fprintln(stderr, approveMistyped)
		return ExitFindings
	}
	// The typed code of §10.2 as well (SEC-26 (c), project decision): an agent knows
	// the decision id from the hook's message, but not a code shown on the terminal only.
	if !confirmCode(ctx, term, nil) {
		_, _ = fmt.Fprintln(stderr, "\nNot approved: the typed code does not match.")
		return ExitUsage
	}

	// Step 5.
	err = store.Approve(ctx, rec)
	switch {
	case errors.Is(err, grants.ErrNoPending): // approved meanwhile by another approve
		_, _ = fmt.Fprintf(stderr, "No pending decision %s (it may have expired or been approved)\n", did)
		return ExitFindings
	case errors.Is(err, grants.ErrExpired):
		_, _ = fmt.Fprintf(stderr, approveExpired, did)
		return ExitFindings
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "secruna guard approve: the grant could not be written.")
		return ExitInternal
	}
	_, _ = fmt.Fprintln(stdout, approveDone)
	return ExitOK
}

// printable returns s without invisible characters, redacted and at most maxField runes long;
// an empty value is "(not recorded)". An invisible character may split a secret, or be all that
// sets it apart from the text before it, so a part between spaces that has one and holds a
// secret, with or without it, is replaced as a whole.
func printable(s string) string {
	parts := strings.Split(s, " ")
	for i, part := range parts {
		pieces := strings.FieldsFunc(part, invisible)
		parts[i] = strings.Join(pieces, "")
		if parts[i] != part && slices.ContainsFunc(append(pieces, parts[i]), func(p string) bool { return secrets.Redact(p) != p }) {
			parts[i] = "[REDACTED]"
		}
	}
	s = secrets.Redact(strings.Join(parts, " "))
	if r := []rune(s); len(r) > maxField {
		s = string(r[:maxField]) + "…"
	}
	if s == "" {
		return "(not recorded)"
	}
	return s
}

// invisible reports the characters that a person does not see: control characters, line and
// paragraph separators, format characters (bidirectional, zero-width, tag), variation selectors
// and the blank fillers of Unicode.
func invisible(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Cf,
		unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// grantEvents records the guard.grant.* events of store operations in the local event log of
// home, whose chain is the hook's (the first 32 hex characters of sha256(home)).
func grantEvents(home, version string, now func() time.Time) grants.EventFunc {
	newID := eventlog.NewEventID
	return func(ctx context.Context, typ string, rec grants.Record) error {
		log, err := eventlog.Open(eventlog.Config{Home: home, ChainID: eventlog.HomeChainID(home), OS: runtime.GOOS, Version: version, Now: now, NewID: newID})
		if err != nil {
			return err
		}
		env := event.Envelope{ID: newID(), TS: now(), Version: version}
		g := event.Grant{DecisionRef: rec.DecisionRef, ActionFingerprint: rec.ActionFingerprint, RuleID: rec.RuleID}
		// The record is a file that anyone may have edited: a client outside the event schema would
		// make the event invalid, so it is left out.
		switch rec.Client {
		case "claude-code", "cursor", "codex":
			g.Client = rec.Client
		}
		var r event.Record
		switch typ {
		case grants.EventCreated:
			r, err = event.NewGrantCreated(env, g)
		case grants.EventConsumed:
			r, err = event.NewGrantConsumed(env, g)
		case grants.EventExpired:
			r, err = event.NewGrantExpired(env, g)
		default:
			return errors.New("guard approve: unknown grant event")
		}
		if err != nil {
			return err
		}
		return log.Append(ctx, r)
	}
}
