// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/secruna/secruna/internal/platform/tty"
)

// confirmCode is the typed confirmation of the state-changing Guard commands
// (guard-runtime §10.2, SEC-26 (c)): tty.Confirm prints a six-character code from rnd (nil
// is crypto/rand) to the controlling terminal only and reads it back from it within 60 s.
// It returns false on a mismatch, a timeout or any error.
func confirmCode(ctx context.Context, term io.ReadWriter, rnd io.Reader) bool {
	return tty.Confirm(ctx, term, rnd) == nil
}

// errNotPerson is the refusal of the caller check (§12.5) of guard apply and guard remove.
var errNotPerson = errors.New("must be run by a person in an interactive terminal, not by an agent")

// callerKey is the context key of the caller that the package's tests inject (withCaller).
type callerKey struct{}

// caller is the input of the caller check and whether the effective user is root.
type caller struct {
	in   tty.Inputs
	root bool
}

// withCaller returns ctx carrying in and root in place of this process's caller check inputs
// and effective user. Only the package's tests call it, through export_test files; the key is
// unexported, so nothing outside this package can set it.
func withCaller(ctx context.Context, in tty.Inputs, root bool) context.Context {
	return context.WithValue(ctx, callerKey{}, caller{in, root})
}

// callerOf returns the injected caller of ctx, or this process's: standard input, stdout when
// it is a file, and the effective user (never root on Windows, where Geteuid is -1).
func callerOf(ctx context.Context, stdout io.Writer) caller {
	if c, ok := ctx.Value(callerKey{}).(caller); ok {
		return c
	}
	out, _ := stdout.(*os.File)
	return caller{tty.System(os.Stdin, out), os.Geteuid() == 0}
}

// personAt is the second line of SEC-26 for guard apply and guard remove (guard-runtime
// §10.2, §12.5). Only --yes given by root with standard input not a terminal (a system-scope
// deployment) skips the terminal and the code: unattended is true and term nil, once the agent
// part of the check (environment markers, agent ancestors) has passed. In every other case the
// whole caller check must pass, and the caller then asks for the code on term.
func personAt(ctx context.Context, yes bool, c caller) (term io.ReadWriteCloser, unattended bool, err error) {
	if yes && c.root && !c.in.StdinTerminal {
		if tty.NotAgent(ctx, c.in) != nil {
			return nil, false, errNotPerson
		}
		return nil, true, nil
	}
	term, err = tty.Check(ctx, c.in)
	if err != nil {
		return nil, false, errNotPerson
	}
	return term, false, nil
}
