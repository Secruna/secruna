// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

// LocalDeadline is the hook's own deadline on the local path, counted from
// entry (guard-runtime §2.2 step 0, §9.1; SEC-22).
const LocalDeadline = 2000 * time.Millisecond

const (
	memoryLimit = 32 << 20 // bytes; guard-runtime §2.1 rule 4
	gcPercent   = 400      // guard-runtime §2.1 rule 4

	// exitFailClosed blocks on every client and needs no well-formed output
	// (guard-runtime §4 rule 3).
	exitFailClosed = 2
)

// FailureKind names a failure of the hook itself (guard-runtime §9.2).
type FailureKind string

// The failure kinds this file and the watchdog detect; failure.go has the others.
const (
	FailureInputInvalid     FailureKind = "input_invalid"
	FailureEvaluatorPanic   FailureKind = "evaluator_panic"
	FailureDeadlineExceeded FailureKind = "deadline_exceeded"
)

// Invocation is the command line of one registration:
// "guard hook --client <c> --event <e> --home <dir>" (guard-runtime §2.1 rule 1).
type Invocation struct {
	Client string // claude-code, cursor or codex
	Event  string // the client's native event name; the adapter validates it
	Home   string // absolute state directory; the pipeline checks its owner and mode (homeTrustOf)
}

// answer is everything one hook process says: the bytes for each stream and the
// exit code (guard-runtime §4.5).
type answer struct {
	kind    FailureKind // set: a failure, rendered by the failure rule when delivered
	stdout  string
	stderr  string
	code    int
	after   func()
	gate    *writeGate // closed when after outlives its bound, before exit
	timings *stepTimes // nil unless the build has the tag benchsteps
}

// Main is the fast path of the binary (guard-runtime §2.1 rule 2). The
// caller passes os.Args[3:], its environment reader and linker-set version. It writes exactly one answer and ends the process;
// it does not return.
func Main(args []string, env func(string) string, version string) {
	MainWith(args, env, version, nil)
}

// MainWith is Main with the approvals client of an enrolled device (guard-runtime §4.4 step 3).
// The caller builds it from internal/controlclient, which this package must not link (§2.1
// rule 2); nil leaves Control unreachable, which the rule's on_unreachable resolves.
func MainWith(args []string, env func(string) string, version string, approvals ApprovalsFactory) {
	timings := newStepTimes()
	debug.SetMemoryLimit(memoryLimit)
	debug.SetGCPercent(gcPercent)

	deadline := time.NewTimer(LocalDeadline)
	timings.mark(0)

	known := &failures{}
	run(args, &output{stdout: os.Stdout, stderr: os.Stderr, exit: os.Exit, failures: known}, deadline.C, func(inv Invocation) answer {
		timings.mark(1)
		return pipeline(inv, env, version, timings, known, approvals, func(d time.Duration) { deadline.Reset(d) })
	})

	// Reached only when the watchdog took the output first: it is ending the process.
	select {}
}

// run arms the watchdog and delivers the answer of the main goroutine. It
// returns after the one answer of this process was delivered by either of them
// (with the real os.Exit it does not return at all).
func run(args []string, out *output, deadline <-chan time.Time, steps func(Invocation) answer) {
	go out.watchdog(deadline)

	out.deliver(decide(args, steps))
}

// decide parses the command line and runs the pipeline. A panic anywhere in it
// becomes failure kind evaluator_panic (guard-runtime §9.1); the panic value
// is dropped, because it can carry content of the payload.
func decide(args []string, steps func(Invocation) answer) (a answer) {
	defer func() {
		if recover() != nil {
			a = failure(FailureEvaluatorPanic)
		}
	}()

	inv, ok := parseArgs(args)
	if !ok {
		return failure(FailureInputInvalid)
	}

	return steps(inv)
}

// parseArgs accepts exactly "--client <c> --event <e> --home <dir>", each flag
// once and in any order, and nothing else (guard-runtime §2.1 rule 2).
func parseArgs(args []string) (Invocation, bool) {
	const flags = 3

	if len(args) != 2*flags {
		return Invocation{}, false
	}

	var inv Invocation

	for i := 0; i < len(args); i += 2 {
		var field *string

		switch args[i] {
		case "--client":
			field = &inv.Client
		case "--event":
			field = &inv.Event
		case "--home":
			field = &inv.Home
		default:
			return Invocation{}, false
		}

		if *field != "" || args[i+1] == "" {
			return Invocation{}, false // given twice, or without a value
		}

		*field = args[i+1]
	}

	switch inv.Client {
	case "claude-code", "cursor", "codex":
	default:
		return Invocation{}, false
	}

	if inv.Event[0] == '-' || !filepath.IsAbs(inv.Home) {
		return Invocation{}, false
	}

	return inv, true
}

// failure is the answer to a failure of the hook itself. It carries only the
// kind: the output delivers it as the failure rule of guard-runtime §9.1
// says (failures.render), and fails closed when nothing is known.
func failure(kind FailureKind) answer {
	return answer{kind: kind}
}
