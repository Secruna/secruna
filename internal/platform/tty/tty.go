// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package tty

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
)

// MaxAncestors is the number of ancestor processes the check inspects (guard-runtime §12.5
// step 3).
const MaxAncestors = 16

// ErrRefused is returned by Check when the caller is not a person at an interactive terminal.
var ErrRefused = errors.New("tty: not a person at an interactive terminal")

// ProcessTree answers for one process of the machine; tests inject a fake.
type ProcessTree interface {
	// Process returns the argument vector of pid and the pid of its parent.
	Process(ctx context.Context, pid int) (args []string, parent int, err error)
}

// Inputs is everything the check of §12.5 reads. Every member is required: a nil function or
// tree refuses.
type Inputs struct {
	StdinTerminal, StdoutTerminal bool                               // standard input / output are terminals
	Open                          func() (io.ReadWriteCloser, error) // opens the controlling terminal
	Getenv                        func(name string) string
	Processes                     ProcessTree
	Parent                        int // the parent of this process: the first ancestor inspected
}

// System returns the Inputs of this process for the given standard input and output.
func System(stdin, stdout *os.File) Inputs {
	return Inputs{
		StdinTerminal:  stdin != nil && isTerminal(stdin.Fd()),
		StdoutTerminal: stdout != nil && isTerminal(stdout.Fd()),
		Open:           openControlling,
		Getenv:         os.Getenv,
		Processes:      systemTree(),
		Parent:         os.Getppid(),
	}
}

// Check is the "not an agent, interactive terminal" check of guard-runtime §12.5. It returns
// the opened controlling terminal, from which the caller reads the typed confirmation, or
// ErrRefused. Any look-up that fails refuses (fail closed).
func Check(ctx context.Context, in Inputs) (io.ReadWriteCloser, error) {
	if !in.StdinTerminal || !in.StdoutTerminal || in.Open == nil || in.Getenv == nil || in.Processes == nil {
		return nil, ErrRefused
	}

	// Any value of a marker refuses, not only "1": an unknown value is not evidence of a person.
	if in.Getenv("CLAUDE_CODE_CHILD_SESSION") != "" || in.Getenv("SECRUNA_HOOK") != "" {
		return nil, ErrRefused
	}

	pid := in.Parent
	for range MaxAncestors {
		if pid <= 0 { // above the root of the process tree
			break
		}

		args, parent, err := in.Processes.Process(ctx, pid)
		if err != nil || agentProcess(args) {
			return nil, ErrRefused
		}

		pid = parent
	}

	term, err := in.Open()
	if err != nil || term == nil {
		return nil, ErrRefused
	}

	return term, nil
}

// agentNames is the agent set of §12.5 step 3.
var agentNames = map[string]bool{"claude": true, "codex": true, "cursor-agent": true, "agent": true} //nolint:gochecknoglobals // immutable table

// agentProcess reports whether args is a process of an agent client or a Guard hook: its
// executable base name is in the agent set (also when a script interpreter runs it), or its
// arguments are "guard hook" under any program name.
func agentProcess(args []string) bool {
	if len(args) == 0 {
		return false
	}

	if len(args) >= 3 && args[1] == "guard" && args[2] == "hook" {
		return true
	}

	name := base(args[0])
	if (name == "node" || name == "bun" || name == "deno") && len(args) > 1 {
		return agentNames[name] || agentNames[base(args[1])]
	}

	return agentNames[name]
}

// base returns the lower-case executable base name of path, for "/" and "\\" separators,
// without a ".exe" suffix.
func base(path string) string {
	name := strings.ToLower(path[strings.LastIndexAny(path, `/\`)+1:])

	return strings.TrimSuffix(name, ".exe")
}
