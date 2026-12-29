// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/policy"
)

// The failure kinds of guard-runtime §9.2 that the hook process detects itself.
const (
	FailureInputTooLarge        FailureKind = "input_too_large"
	FailurePolicyMissing        FailureKind = "policy_missing"
	FailurePolicyInvalid        FailureKind = "policy_invalid"
	FailureCompiledCacheCorrupt FailureKind = "compiled_cache_corrupt"
	FailureLogNotWritable       FailureKind = "log_not_writable"
	FailureStateUnreadable      FailureKind = "state_unreadable"
)

// The rule a record names when Guard could not decide a call. The catalogue of rule names
// (policy.RuleTexts) describes it.
const (
	internalErrorRuleID = "builtin/internal-error"
	internalErrorReason = "Internal error."
)

// failureRule is the failure rule of guard-runtime §9.1, from inputs that do not depend on
// the failing component. The zero value (nothing known) fails closed.
type failureRule struct {
	observe      bool // rule 1: the trusted policy observes and has no rule in enforce
	interactive  bool // rule 2: the session mode of §5
	onErrorAllow bool // rule 3: on_error allow from a layer that may set it, interactive only
}

// failureRuleFor applies rules 1 to 3 to a trusted compiled policy (nil: none) and the
// detected session (nil: not detected, read as unattended). The merge drops on_error allow
// written in a team or repository layer (policy-language A.2.1), so the compiled setting
// is allow only when the system, user or organisation layer set it.
func failureRuleFor(c *policy.Compiled, s *Session) failureRule {
	r := failureRule{interactive: s != nil && s.Mode == ModeInteractive}
	if c == nil {
		return r
	}
	r.observe = observesOnly(c)
	r.onErrorAllow = r.interactive && c.Settings.OnError == "allow"
	return r
}

// observesOnly is rule 1 for a compiled policy: mode observe and no rule with mode enforce.
func observesOnly(c *policy.Compiled) bool {
	if c.PolicyMode != policy.ModeObserve {
		return false
	}
	for _, l := range c.Layers {
		for _, r := range l.Rules {
			if r.Mode == policy.ModeEnforce {
				return false
			}
		}
	}
	for _, x := range c.Exceptions {
		if x.Mode == policy.ModeEnforce {
			return false
		}
	}
	return true
}

// open reports whether an internal error fails open (the table of §9.1). Observe wins in an
// unattended session (§9.1, decision on FR-3.21).
func (r failureRule) open() bool { return r.observe || r.interactive && r.onErrorAllow }

// failureRecordBudget limits how long the watchdog permits a record to start after writing
// its answer. Closing the gate then cancels lock waits and refuses later writes, but still
// waits for an append in progress; this is not a hard limit on process exit. A record that the
// budget drops is counted in state/log-failures.json before the exit.
const failureRecordBudget = 250 * time.Millisecond

// failureRecorder records a failure that the failure rule answered, when the rule says to
// (observe, §9.1); it decides from the published snapshot only.
type failureRecorder func(context.Context, FailureKind)

// deadlineRecorder is the record of a deadline failure and the write gate it writes through.
type deadlineRecorder struct {
	record failureRecorder
	gate   *writeGate
}

// errDecisionLogged reports that the call already has its guard.decision record.
var errDecisionLogged = errors.New("the decision of this call is already logged")

// decisionSlot admits one guard.decision record of the call (guard-runtime §8.3) to the event
// log: the pipeline's decision, or the record of a failure when no decision reached the log.
// The pipeline and the watchdog may both want to write it.
type decisionSlot struct {
	turn    chan struct{} // holds a token while a record is being appended
	written bool          // guarded by turn
}

func newDecisionSlot() *decisionSlot { return &decisionSlot{turn: make(chan struct{}, 1)} }

// append runs write unless a record of the call is in the log. It waits for an append in
// progress until ctx ends. A failed write leaves the slot free, except when the record is in
// the log but not made durable.
func (s *decisionSlot) append(ctx context.Context, write func() error) error {
	select {
	case s.turn <- struct{}{}: // a free slot is taken whatever the state of ctx
	default:
		select {
		case s.turn <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	defer func() { <-s.turn }()
	if s.written {
		return errDecisionLogged
	}
	err := write()
	s.written = err == nil || errors.Is(err, eventlog.ErrNotDurable)
	return err
}

// failureSnapshot is immutable metadata for deadline delivery.
type failureSnapshot struct {
	rule          failureRule
	client, event string
}

// failures is what one hook process has learnt that the failure rule may trust. The pipeline
// writes it as it proceeds; the answer of a failure, from the main goroutine or the watchdog,
// reads it. A nil *failures knows nothing and fails closed.
type failures struct {
	snapshot                     atomic.Pointer[failureSnapshot]
	mu                           sync.Mutex
	home, client, event, version string
	session                      *Session
	repo                         *runtimecache.Repository
	// policy is the policy Lookup returned, which it had just recorded as last good. Only the
	// deadline snapshot uses it, because the watchdog reads no file; rule reads the disk.
	policy *policy.Compiled
	// decoded is shared by the loads of rule and of the evaluation. Each reads and checks the file itself.
	decoded runtimecache.Decoded
	// recorder is set once the call is known; the watchdog records a deadline failure through it
	// after answering.
	recorder atomic.Pointer[deadlineRecorder]
	// outcome is the answer of the call from the append of its record on; the watchdog delivers it
	// when that record is in the log.
	outcome atomic.Pointer[loggedAnswer]
	// reporter writes the diagnostics of a benchlock build (benchlock.go); nil in every other one.
	reporter atomic.Pointer[func(FailureKind)]
}

// loggedAnswer is a computed answer whose record is being appended until done is closed.
type loggedAnswer struct {
	answer answer
	id     string // of the record
	once   sync.Once
	done   chan struct{}
	err    error // of the append; read after done
}

// settle ends the wait for the record. Only the first result counts.
func (c *loggedAnswer) settle(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.done)
	})
}

// computed publishes the answer of the call before its record, with the given id, is appended. The
// caller passes the result of the append to the returned function.
func (f *failures) computed(a answer, id string) func(error) {
	c := &loggedAnswer{answer: a, id: id, done: make(chan struct{})}
	f.outcome.Store(c)
	return c.settle
}

// kept settles the published answer when the record with that id is its own: the record waits for the
// next holder of the lock, so nothing that the append still does can lose it.
func (f *failures) kept(id string) {
	if c := f.outcome.Load(); c != nil && c.id == id {
		c.settle(nil)
	}
}

// settled returns the published answer when its record is in the log, or waits there for the next holder
// of the lock. An append in progress has until deadline.
func (f *failures) settled(deadline <-chan time.Time) (answer, bool) {
	if f == nil {
		return answer{}, false
	}
	c := f.outcome.Load()
	if c == nil {
		return answer{}, false
	}
	select {
	case <-c.done:
	default:
		select {
		case <-c.done:
		case <-deadline:
			return answer{}, false
		}
	}
	return c.answer, c.err == nil
}

// report writes the diagnostics of a benchlock build for a process that ends with kind ("": no failure).
func (f *failures) report(kind FailureKind) {
	if f == nil {
		return
	}
	if r := f.reporter.Load(); r != nil {
		(*r)(kind)
	}
}

// deadlineRecord returns the record of a failure that the watchdog answered and the gate it
// writes through, or nil when the pipeline had not reached a call it can record.
func (f *failures) deadlineRecord(kind FailureKind) (func(context.Context), *writeGate) {
	if f == nil {
		return nil, nil
	}
	r := f.recorder.Load()
	if r == nil || r.record == nil || r.gate == nil {
		return nil, nil
	}
	return func(ctx context.Context) { r.record(ctx, kind) }, r.gate
}

func (f *failures) set(update func(*failures)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	update(f)
	r := failureRuleFor(f.policy, f.session)
	if f.policy == nil {
		if previous := f.snapshot.Load(); previous != nil {
			r.observe = previous.rule.observe
		}
	}
	f.snapshot.Store(&failureSnapshot{rule: r, client: f.client, event: f.event})
}

// rule resolves the failure rule from the last good compiled policy of the repository context
// on disk, else from the mode of the client's install in state/applied.json (§9.1 rule 1).
// The policy loaded in this process is not consulted: it may be the failing component. A
// policy without a layer of its own (built-in only) is no policy (failure kind policy_missing).
func (f *failures) rule(ctx context.Context) failureRule {
	if f == nil {
		return failureRule{}
	}
	f.mu.Lock()
	home, client, version, session, repo := f.home, f.client, f.version, f.session, f.repo
	f.mu.Unlock()
	var c *policy.Compiled
	if repo != nil {
		c, _ = (&runtimecache.Cache{Home: home, Version: version, Decoded: &f.decoded}).LastGood(ctx, *repo)
	}
	if c != nil && c.TopLayer != "" {
		return failureRuleFor(c, session)
	}
	r := failureRuleFor(nil, session)
	r.observe = home != "" && installObserves(ctx, home, client)
	return r
}

// prepare resolves disk-backed recovery only on the pipeline goroutine, while the
// watchdog is free to answer. Publish an immutable rule before delivering output.
func (f *failures) prepare(ctx context.Context) {
	r := f.rule(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapshot.Store(&failureSnapshot{rule: r, client: f.client, event: f.event})
}

// render selects an answer without reading files, locking pipeline state, or evaluating
// policy. Delivery may subsequently wait for recording through recordWithin.
func (f *failures) render(_ FailureKind) answer {
	if f != nil {
		if s := f.snapshot.Load(); s != nil && s.rule.open() {
			return failOpenAnswer(s.client, s.event)
		}
	}
	return failClosedAnswer()
}

// observed reports whether the published rule lets a failure through because the policy
// observes. §9.1 wants that recorded in an unattended session; an interactive one records it
// too, so that no call goes through without a trace in the log.
func (f *failures) observed() bool {
	s := f.snapshot.Load()
	return s != nil && s.rule.observe
}

// logNotWritable is the row log_not_writable: the failure is counted, the computed answer is
// delivered, except in an unattended session in enforce, which fails closed.
func (f *failures) logNotWritable(ctx context.Context, now time.Time, computed answer) answer {
	f.mu.Lock()
	home := f.home
	f.mu.Unlock()
	countLogFailure(ctx, home, now)
	if r := f.rule(ctx); !r.observe && !r.interactive {
		return failClosedAnswer()
	}
	return computed
}

// failClosedAnswer is fail_closed on every client: exit 2, the §3.2 text on standard error and
// nothing on standard output (§4 general rule 3).
func failClosedAnswer() answer {
	return answer{stderr: failClosedText + "\n", code: exitFailClosed}
}

// failOpenAnswer is fail_open: no output and exit 0; Cursor's permission events say allow (§9.2).
func failOpenAnswer(client, event string) answer {
	if client == "cursor" {
		switch event {
		case "preToolUse", "beforeShellExecution", "beforeMCPExecution", "beforeReadFile":
			return answer{stdout: `{"permission":"allow"}` + "\n"}
		}
	}
	return answer{}
}

// installObserves is rule 1 without a last good policy: every install of the client in
// state/applied.json is in mode observe. An absent or unreadable manifest is enforce.
func installObserves(ctx context.Context, home, client string) bool {
	var manifest struct {
		Installs []struct {
			Client string `json:"client"`
			Mode   string `json:"mode"`
		} `json:"installs"`
	}
	present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest)
	if err != nil || !present {
		return false
	}
	found := false
	for _, in := range manifest.Installs {
		if in.Client != client {
			continue
		}
		if in.Mode != string(policy.ModeObserve) {
			return false
		}
		found = true
	}
	return found
}

// countLogFailure counts a failed append in state/log-failures.json for guard status, under
// a lock so that concurrent hook processes lose no count. An unreadable count is read as
// absent (§9.2 state_unreadable) and starts again at one; a lock or write failure is not
// reported further, because the log that would take the report is the one that failed.
func countLogFailure(ctx context.Context, home string, now time.Time) {
	if home == "" {
		return
	}
	dir := filepath.Join(home, "state")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(dir, "log-failures.lock"), fslock.Options{})
	if err != nil {
		return
	}
	defer func() { _ = lock.Release() }() // the descriptor closes at exit at the latest
	path := filepath.Join(dir, "log-failures.json")
	var counted struct {
		Count  int       `json:"count"`
		LastAt time.Time `json:"last_at"`
	}
	if _, err := readState(ctx, path, &counted); err != nil {
		counted.Count = 0
	}
	counted.Count++
	counted.LastAt = now.UTC()
	_ = writeState(ctx, path, counted)
}
