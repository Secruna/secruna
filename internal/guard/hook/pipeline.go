// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign/keysets"
)

type pipelineInputs struct {
	failed      func(FailureKind)    // benchmark diagnostics only; never changes the answer
	lockTimeout func()               // benchmark diagnostics only: an append did not get events/.lock in budget
	lockBudget  func() time.Duration // the longest wait for events/.lock or the lock of the compiled policies; nil: the default
	failures    *failures            // nil: a fresh one
	env         func(string) string
	version     string
	now         func() time.Time
	newID       func() string
	timings     *stepTimes
	opened      func(holdSource) // set by the benchlock seam (benchlock.go)
	tearPause   time.Duration    // set by the benchlock seam (benchlock.go)
	inputRead   func()           // called once the payload is read; nil: nothing
	approvals   ApprovalsFactory // nil: Control is unreachable from this process
	extend      func(time.Duration)
	resolving   func(schema.Decision, Request) // tests only: sees each decision and its request before it is resolved; nil in a release
	selftested  func(schema.Decision)          // tests only: sees the decision of a self-test's first action; nil in a release
	lookups     *action.Lookups                // nil: a fresh memory of file-system answers, which one call shares
	parentPID   int                            // the parent of the hook process, read with processes
	processes   ProcessTree                    // tests only: nil in a release, so signal 5 of §5 is not evaluated
}

// recordedSource is the session_mode_source that the action and event schemas know for a
// source. They have no value for a signal that could not be assessed: it matched nothing, so
// the session is recorded with the source of its fallback mode.
func recordedSource(s ModeSource) string {
	if s == SourceProcessUnavailable {
		return string(SourceDefault)
	}
	return string(s)
}

func pipeline(inv Invocation, env func(string) string, version string, timings *stepTimes, known *failures, approvals ApprovalsFactory, watchdog func(time.Duration)) answer {
	// The memory limit is soft: with a second processor the call allocates on while a collection waits for its turn on a
	// busy machine, which took a call with a 2 MiB payload past the budget.
	runtime.GOMAXPROCS(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deadline := time.AfterFunc(LocalDeadline, cancel)
	defer deadline.Stop()
	var until atomic.Pointer[time.Time]
	setUntil := func(d time.Duration) { t := time.Now().Add(d); until.Store(&t) }
	setUntil(LocalDeadline)
	in := pipelineInputs{failures: known, timings: timings, env: env, version: version, now: time.Now, newID: eventlog.NewEventID}
	in.approvals = approvals
	in.inputRead = func() { debug.SetMemoryLimit(residentLimit) } // until then the limit of MainWith holds (§2.1 rule 4)
	in.lockBudget = func() time.Duration { return lockBudget(time.Until(*until.Load())) }
	in.extend = func(d time.Duration) { // the approver deadline moves the context and the watchdog together
		deadline.Reset(d)
		setUntil(d)
		if watchdog != nil {
			watchdog(d)
		}
	}
	run := func(in pipelineInputs) answer { return runPipeline(ctx, inv, os.Stdin, in) }
	if keysets.TestKeys && benchlockActive() { // a constant: a release build drops the seam (§20.3)
		return withBenchlock(true, os.Stderr, in, run)
	}
	return run(in)
}

// residentLimit is the soft memory limit of the pipeline once its input is read, below the one MainWith starts
// with. The limit does not count the pages of the binary, about 19 MiB on linux/amd64, and both together have to
// stay below the 40 MiB of resident memory of guard-runtime §2.4 on a call that compiles the policy or carries a
// large payload.
const residentLimit = 20 << 20

// lockMargin is what a hook keeps of its deadline to write the record and answer after the wait
// for the log's lock.
const lockMargin = 200 * time.Millisecond

// lockBudget returns the longest wait for the lock of the log or of the compiled policies with left
// until the hook's deadline. The log keeps a record that does not get its lock for the next holder; a wait
// up to the deadline would let the watchdog answer. With nothing left (maintenance after a late answer) it is the default.
func lockBudget(left time.Duration) time.Duration {
	if left <= lockMargin {
		return fslock.DefaultBudget
	}
	return left - lockMargin
}

// logLock is how a record that a later event of the call reads waits for the log's lock: as long as an append does.
func (in pipelineInputs) logLock() fslock.Options {
	if in.lockBudget == nil {
		return fslock.Options{}
	}
	return fslock.Options{Budget: in.lockBudget()}
}

func runPipeline(ctx context.Context, inv Invocation, input io.Reader, in pipelineInputs) (out answer) {
	now, newID := in.now, in.newID
	steps := in.timings // nil unless the build has the tag benchsteps
	known := in.failures
	if known == nil {
		known = &failures{}
	}
	if trust := homeTrustOf(inv.Home, systemHome(), os.Geteuid()); trust != homePrivate {
		return refuseHome(ctx, inv, in, known, trust)
	}
	known.set(func(f *failures) { f.home, f.client, f.event, f.version = inv.Home, inv.Client, inv.Event, in.version })
	// SECRUNA_TEST_FAULT exists only in a build with the tag testkeys (guard-runtime §22):
	// TestKeys is a constant, so a release build drops this read and the variable's name.
	fault := ""
	if keysets.TestKeys {
		fault = in.env("SECRUNA_TEST_FAULT")
	}
	// Events that never answer and always exit 0 (§4 rule 1).
	silent := silentEvent(inv.Client, inv.Event)
	// recordFailure records a failure that observe lets through (§9.1).
	// Until the action is known the event schema has no decision to write: guard.error names it.
	var recordFailure func(FailureKind)
	if !silent {
		recordFailure = func(kind FailureKind) {
			if known.observed() {
				recordSilentFailure(ctx, inv.Home, in, kind)
			}
		}
	}
	var recordUndecided func() // a post event with a known call: its outcome when no rule can be named
	spawn := ""                // "hook" or "session_start" once the event is known and is not a self-test (§2.6)
	defer func() {
		if recover() != nil {
			out = failure(FailureEvaluatorPanic)
		}
		steps.mark(11) // rendering the answer
		if spawn != "" {
			startSync(ctx, inv.Home, spawn == "session_start", in)
		}
		steps.mark(12)
		if out.kind != "" {
			if in.failed != nil {
				in.failed(out.kind)
			}
			known.prepare(ctx)
			if recordFailure != nil {
				recordFailure(out.kind)
			}
		}
		if silent {
			// A failure is recorded instead of answered (log_not_writable is already counted
			// where it occurs); the tool ran, so its outcome is recorded too.
			if out.kind != "" && out.kind != FailureLogNotWritable {
				recordSilentFailure(ctx, inv.Home, in, out.kind)
				if recordUndecided != nil {
					recordUndecided()
				}
			}
			out.kind, out.stdout, out.stderr, out.code = "", "", "", 0
		}
		out.timings = steps
	}()
	known.prepare(ctx)
	steps.mark(5)
	raw, err := io.ReadAll(io.LimitReader(input, (8<<20)+1))
	if in.inputRead != nil {
		in.inputRead()
	}
	steps.mark(2)
	if len(raw) > 8<<20 {
		return failure(FailureInputTooLarge)
	}
	if err != nil {
		return failure(FailureInputInvalid)
	}
	st := selftestOf(ctx, inv.Home, raw, now()) // guard doctor (§13.2 checks 6, 7)
	if st != nil {
		recordFailure = nil // a self-test writes nothing to the log
		if st.fault {
			fault = string(FailureEvaluatorPanic)
		}
	}
	p, err := decodePayload(ctx, inv, raw)
	steps.mark(3)
	if err != nil {
		return failure(FailureInputInvalid)
	}
	if p.handling == handleNone {
		return answer{}
	}
	if st == nil {
		spawn = "hook"
		if p.handling == handleSession {
			spawn = "session_start"
		}
	}
	session := DetectSession(ctx, SessionInputs{Client: inv.Client, SessionID: p.sessionID, ConversationID: p.conversationID, Env: in.env, PermissionMode: p.permissionMode, Home: inv.Home, ParentPID: in.parentPID, Processes: in.processes})
	known.set(func(f *failures) { f.session = &session })
	steps.mark(4)
	if p.handling == handleSession {
		if p.cursorSession != nil {
			s := *p.cursorSession
			s.StartedAt = now()
			_ = WriteCursorSession(ctx, inv.Home, s) // best effort: the lifecycle event answers nothing either way
			steps.mark(4)
		}
		return answer{}
	}
	stamp := now()
	log, err := eventlog.Open(eventlog.Config{Home: inv.Home, ChainID: chainID(inv.Home), OS: runtime.GOOS, Version: in.version, Now: now, NewID: newID, LockBudget: in.lockBudget, Kept: known.kept, TearPause: in.tearPause})
	if err != nil {
		if p.handling != handleEvaluate {
			countLogFailure(ctx, inv.Home, stamp)
			return failure(FailureLogNotWritable)
		}
		log = nil // the decision is still computed; the row log_not_writable decides its delivery
	}
	if in.opened != nil && log != nil {
		in.opened(log)
	}
	envelope := func() event.Envelope {
		env := event.Envelope{ID: newID(), TS: now(), Version: in.version}
		// Without the home directory a finding path stays absolute and sync withholds the record.
		if account, err := user.Current(); err == nil {
			env.UserHome = account.HomeDir
		}
		return env
	}
	// appendThen appends rec and publishes replay, which may be nil, under the same hold of the log's lock.
	appendThen := func(ctx context.Context, rec event.Record, replay *stagedReplay) (err error) {
		defer func() {
			if err != nil && in.failed != nil {
				if errors.Is(err, fslock.ErrTimeout) && in.lockTimeout != nil {
					in.lockTimeout()
				}
				in.failed(FailureLogNotWritable)
			}
		}()
		if st != nil {
			return nil // a self-test writes nothing to the log
		}
		if log == nil || fault == string(FailureLogNotWritable) {
			return errors.New("event log not writable")
		}
		return log.AppendThen(ctx, rec, func() {
			if ctx.Err() == nil { // past the deadline the watchdog has answered, and not with this decision
				replay.publish()
			}
		})
	}
	appendRecord := func(ctx context.Context, rec event.Record) error { return appendThen(ctx, rec, nil) }
	// state_unreadable: the state is read as absent (no grant, no pause, no duplicate) and logged.
	unreadable := func() {
		if rec, err := event.NewError(envelope(), schema.EventError{Code: "state.unreadable"}); err == nil {
			_ = appendRecord(ctx, rec)
		}
	}
	recordEnvRedirect(ctx, in.env, inv.Home, envelope, appendRecord) // SEC-21: state stays under --home
	gate := newWriteGate(context.WithoutCancel(ctx))
	background := func() { maintenance(gate, inv.Home, log, envelope, now, false) }
	if p.handling == handleTamper {
		return answer{after: func() { maintenance(gate, inv.Home, log, envelope, now, true) }, gate: gate}
	}
	key := dedupKey(inv.Client, p.toolUseID, inv.Event, "", "")
	if p.cursor != nil || st != nil {
		key = "" // Cursor calls are deduplicated by the first-event rule below; a self-test never
	}
	if st != nil {
		p.cursor = nil
	}
	if key != "" && os.MkdirAll(filepath.Join(inv.Home, "state", "dedup"), 0o700) != nil {
		key = ""
		unreadable()
	}
	if key != "" {
		// Another process holds this call past the lock budget: evaluating it again would
		// answer and log it twice, so the failure rule answers instead.
		lock, err := fslock.Acquire(ctx, filepath.Join(inv.Home, "state", "dedup", key+".lock"), fslock.Options{})
		if err != nil {
			return failure(FailureStateUnreadable)
		}
		// A failed release changes nothing already answered; the descriptor closes at exit.
		defer func() { _ = lock.Release() }()
		// The age is measured from now, not from stamp: a simultaneous delivery that stamped
		// earlier but waited for the lock would see the first record as created in its future.
		load := loadDedup
		if p.handling == handleLog {
			load = loadLogged
		}
		rec, found, lerr := load(ctx, inv.Home, key, now())
		steps.mark(5)
		if lerr != nil {
			key = ""
			unreadable()
		} else if found && p.handling == handleLog {
			return answer{} // the outcome of this delivery is in the log
		} else if found {
			return renderResult(inv.Client, inv.Event, rec.Result)
		}
	}
	// The first process that sees an expired pause removes it and logs guard.resumed with
	// ended_by: expiry (§12.4 item 5); a self-test logs nothing, so it leaves the file alone.
	pauses := state.PauseStore{Home: inv.Home, Now: now}
	if st == nil {
		pauses.Log = func(ctx context.Context, _ string, _ state.Pause, endedBy string) error {
			rec, err := event.NewResumed(envelope(), endedBy)
			if err != nil {
				return err
			}
			return appendRecord(ctx, rec)
		}
	}
	pause, pauseActive, err := pauses.Active(ctx)
	if err != nil {
		pause, pauseActive = state.Pause{}, false
		unreadable()
	}
	account, err := user.Current()
	if err != nil {
		return failure(FailureStateUnreadable)
	}
	disk := in.lookups
	if disk == nil {
		disk = action.NewLookups()
	}
	env := action.Env{OS: runtime.GOOS, Home: account.HomeDir, Lookups: disk, Mode: string(session.Mode), ModeSource: recordedSource(session.Source), Time: &schema.ActionTime{Local: stamp.Format("2006-01-02T15:04:05"), Weekday: strings.ToLower(stamp.Weekday().String()[:3])}, ClientVersion: installedVersion(ctx, inv.Home, p.resolveClient)}
	steps.mark(5)
	// The adapter performs normalization and its initial secret scan together. That is step 3,
	// which runs in two parts: the action carries the session mode of step 4 and the client
	// version, and a duplicate is answered from the state of step 5 without it.
	a, err := p.action(env)
	steps.mark(3)
	var first *action.Action
	if err == nil && st != nil {
		first = new(action.Action)
		*first, a, err = st.actions(env, inv.Home)
	}
	if err != nil {
		return failure(FailureInputInvalid)
	}
	known.set(func(f *failures) {
		f.repo = &runtimecache.Repository{Root: cmp.Or(a.Repo.Root, a.CWD), Remote: a.Repo.Remote}
		// The repository may have an enforce rule absent from the install manifest.
		// Until its trusted metadata loads, the watchdog must fail closed.
		f.snapshot.Store(nil)
	})
	call := event.Call{
		Client: a.Client, ClientVersion: a.ClientVersion, NativeEvent: a.NativeEvent, NativeTool: a.NativeTool, ToolUseID: a.ToolUseID, Kind: a.Kind, SessionID: a.Session.ID, SessionMode: a.Session.Mode, SessionModeSource: a.Session.ModeSource, ClientPermissionMode: a.Session.ClientPermission, Secrets: a.Secrets, RepoRemote: a.Repo.Remote,
		// The hashed record carries the path form of §8.4 (SEC-152); local.paths_abs keeps the absolute forms.
		CWD: event.PathForm(env.Home, a.Repo.Root, a.CWD), RepoRoot: event.PathForm(env.Home, a.Repo.Root, a.Repo.Root),
	}
	if a.CWD != "" || a.Repo.Root != "" {
		call.PathsAbs = &schema.PathsAbs{CWD: a.CWD, RepoRoot: a.Repo.Root}
	}
	slot := newDecisionSlot()
	// The record of a failure that observe answered (§9.1, observe wins). The watchdog runs it
	// after its answer with its own context (deadline_exceeded), also while the policy is loaded.
	var policyHash atomic.Pointer[string] // of the loaded policy
	recordObserved := failureRecorder(func(ctx context.Context, kind FailureKind) {
		if !known.observed() {
			return
		}
		hash := ""
		if h := policyHash.Load(); h != nil {
			hash = *h
		}
		if hash == "" { // no policy loaded: only the built-in layer is in force
			hash, _ = policy.Hash(engine(), nil) // "" on failure, which NewDecision refuses
		}
		d := schema.Decision{
			Decision: "blocked", Mode: "observe", RuleID: internalErrorRuleID, Reason: internalErrorReason,
			PolicyHash: hash, SessionMode: string(session.Mode), ActionFingerprint: a.Fingerprint,
			Would: &schema.Would{Decision: "blocked", RuleID: internalErrorRuleID, Reason: internalErrorReason},
		}
		rec, err := event.NewDecision(envelope(), call, d, event.Resolved{Resolution: string(ResolutionInternalError), Failure: &schema.Failure{Kind: string(kind)}})
		if err == nil {
			err = slot.append(ctx, func() error { return appendRecord(ctx, rec) })
		}
		if err != nil && !errors.Is(err, errDecisionLogged) {
			// The record budget of the watchdog may have cancelled ctx: the drop is counted all the same.
			countLogFailure(context.WithoutCancel(ctx), inv.Home, stamp)
		}
	})
	recordOutcome := func(ruleID, decisionEventID string) answer {
		env := envelope()
		settle := known.computed(answer{}, env.ID)
		replay := stageDedup(ctx, inv.Home, key, dedupRecord{CreatedAt: stamp, RuleID: ruleID, EventID: env.ID})
		publish := func(ctx context.Context, rec event.Record) error { return appendThen(ctx, rec, replay) }
		_, err := postOutcome(ctx, publish, env, call, event.Outcome{Outcome: p.result, ToolDurationMS: &p.durationMS, DecisionEventID: decisionEventID, ActionFingerprint: a.Fingerprint, RuleID: ruleID})
		settle(err)
		replay.settle(err)
		if err != nil {
			countLogFailure(ctx, inv.Home, stamp)
			return failure(FailureLogNotWritable)
		}
		if st != nil {
			return answer{}
		}
		steps.mark(10)
		return answer{after: background, gate: gate}
	}
	if p.handling == handleEvaluate && st == nil {
		recordFailure = func(kind FailureKind) { recordObserved(ctx, kind) }
		known.recorder.Store(&deadlineRecorder{record: recordObserved, gate: gate})
	}
	if p.handling == handleLog {
		if m, err := inputMismatch(ctx, inv.Home, p, a); err != nil {
			unreadable()
		} else if m != nil {
			rec, err := event.NewInputMismatch(envelope(), a.Client, a.NativeTool, *m)
			if err == nil {
				err = appendRecord(ctx, rec)
			}
			if err != nil {
				countLogFailure(ctx, inv.Home, stamp) // the outcome is still recorded
			}
		}
		// The outcome names the rule of the call's own decision record, whatever the policy says now.
		if ruleID, eventID := decidedBy(ctx, inv.Home, p, a); ruleID != "" {
			return recordOutcome(ruleID, eventID)
		}
		recordUndecided = func() { _ = recordOutcome(internalErrorRuleID, "") }
	}
	// The built-in layer and the protected set of guard-runtime §10.1-§10.2 (FR-3.18), from
	// the resolved Guard home and applied.json: a host without them fails closed.
	// The last good policy cannot be identified then either, and the install mode must not
	// stand in for it, so the failure rule forgets the home and knows nothing.
	hostFailure := func() answer {
		known.set(func(f *failures) { f.home = "" })
		return failure(FailurePolicyInvalid)
	}
	host, err := selfprotect.DeviceHost(runtime.GOOS, account.HomeDir, inv.Home, in.env)
	if err != nil {
		return hostFailure()
	}
	guardSet, err := selfprotect.Protected(host)
	if err != nil {
		return hostFailure()
	}
	// The built-in layer depends on the Guard home and applied.json, which are no inputs of the
	// cache key (guard-runtime §2.3). The protected set holds the same paths, resolved, and the
	// cache compiles again when an entry embeds another set, so a manifest that names other
	// files or another binary is not served a policy compiled with the older built-in layer.
	// A new spelling of a path that resolves to the same file is not noticed. Version stays the
	// plain one: Precompile, guard doctor and the failure rule's last-good lookup (§9.1 rule 1)
	// use the same.
	known.prepare(ctx)
	cache := runtimecache.Cache{
		Home: inv.Home, Version: in.version, Engine: engine(), Now: now, Downgrades: policy.BuiltinDowngrades, Decoded: &known.decoded,
		// The built-in layer carries the protected set as its scope guard, which the cache embeds in every policy
		// it compiles and stores. It is parsed only to compile: a warm hit needs the set alone.
		Guard: guardSet, LoadBuiltin: func() (*policy.Document, error) {
			doc, err := selfprotect.Embedded(host)
			if err != nil {
				hostFailure() // Lookup returns the error; the failure rule must forget the home as above
			}
			return doc, err
		},
		Emit: func(ctx context.Context, e runtimecache.ErrorEvent) error {
			rec, err := event.NewError(envelope(), schema.EventError{Code: e.Code})
			if err != nil {
				return err
			}
			return appendRecord(ctx, rec)
		},
	}
	// A corrupt cache entry is recompiled inside Lookup; a source that fails to compile falls
	// back to the last good policy there (guard-runtime §2.3 steps 3 and 5).
	// The repository layer takes part only while its content hash is trusted (§12.1, PR-31).
	trust := state.TrustStore{Home: inv.Home, Now: now, Log: func(ctx context.Context, _, root, sum string) error {
		rec, err := event.NewUntrusted(envelope(), event.PathForm(env.Home, "", root), sum)
		if err != nil {
			return err
		}
		return appendRecord(ctx, rec)
	}}
	cache.Trusted = func(ctx context.Context, r runtimecache.Repository, sum string) (bool, error) {
		return trust.Trusted(ctx, r.Root, sum)
	}
	if in.lockBudget != nil {
		cache.LockOptions.Budget = in.lockBudget() // the wait for another hook that compiles the same policy
	}
	root := cmp.Or(a.Repo.Root, a.CWD)
	loaded, err := cache.Lookup(ctx, runtimecache.Repository{Root: root, Remote: a.Repo.Remote})
	if err != nil {
		// Known gap: a directory that is no path of this operating system cannot be looked up, and
		// an interactive call from it that observe lets through leaves no record.
		if !filepath.IsAbs(root) && session.Mode != ModeUnattended {
			recordFailure = nil
		}
		return failure(FailurePolicyInvalid)
	}
	policyHash.Store(&loaded.Policy.PolicyHash)
	if loaded.Policy.TopLayer == "" { // the built-in layer only: no policy although installed
		if rec, err := event.NewError(envelope(), schema.EventError{Code: "policy.missing"}); err == nil {
			_ = appendRecord(ctx, rec)
		}
		return failure(FailurePolicyMissing)
	}
	// A policy whose embedded scope guard is not the protected set of this device (a last good
	// policy compiled for another set) is not evaluated (guard-runtime §10.1).
	if !slices.Equal(loaded.Policy.Scopes[action.ScopeGuard], guardSet) {
		return failure(FailurePolicyInvalid)
	}
	known.set(func(f *failures) { f.policy = loaded.Policy })

	paths := action.PathContext{OS: env.OS, Home: env.Home, Cwd: a.CWD, Lookups: disk}
	scopes, err := action.NewScopes(paths, a.WorkspaceRoots, guardSet)
	if err != nil {
		return failure("policy_invalid")
	}
	if err := loaded.Policy.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: a.WorkspaceRoots}); err != nil {
		return failure("policy_invalid")
	}
	// The classify entries and the classify_scope of the policy take part in the classification
	// (guard-classification §6.8, §6.2).
	table, err := loaded.Policy.ClassifyTable()
	if err != nil {
		return failure(FailurePolicyInvalid)
	}
	extra, err := loaded.Policy.ClassifyScope.ForDevice(paths)
	if err != nil {
		return failure(FailurePolicyInvalid)
	}
	// Membership and fetch-state reads belong to policy loading, outside the evaluation budget.
	staleHours := 0
	if p.handling != handleLog {
		if age := state.ReadPolicyAge(ctx, inv.Home, stamp); age.Stale() {
			staleHours = age.LimitHours
		}
	}
	steps.mark(6)
	if first != nil {
		s := policy.ClassifyAction(first, paths, scopes, table, extra)
		selfprotect.MarkOperands(&s, paths, scopes)
		d := loaded.Policy.Evaluate(s) // decides nothing: the self-test answers for the second action
		if in.selftested != nil {
			in.selftested(d)
		}
	}
	subject := policy.ClassifyAction(&a, paths, scopes, table, extra)
	selfprotect.MarkOperands(&subject, paths, scopes) // builtin/guard-state, guard-commands-login (SEC-25, SEC-26)
	subject.Now = stamp
	steps.mark(7)
	if p.handling == handleLog {
		// No decision record: the outcome names the rule the policy applies to the call
		// (NFR-0.11), by the permission event's evaluation without its resolution or answer.
		return recordOutcome(loaded.Policy.Evaluate(subject).RuleID, "")
	}
	evaluate := func() schema.Decision {
		switch fault { // SECRUNA_TEST_FAULT of a test build, or in any build the panic of a guard doctor self-test
		case string(FailureEvaluatorPanic):
			panic("injected fault")
		case string(FailureDeadlineExceeded):
			select {} // the watchdog answers
		}
		d := loaded.Policy.Evaluate(subject)
		if staleHours > 0 {
			d = staleDecision(d, session.Mode != ModeInteractive, loaded.Policy.PolicyMode == policy.ModeObserve)
		}
		d.AgentHint = decidingHint(loaded.Policy, d.RuleID) // secruna.decision/v1 carries the hint (guard-runtime §3.2)
		steps.mark(8)
		return d
	}
	paused := session.Mode == ModeInteractive && loaded.Policy.Settings.AllowPause && pauseActive && stamp.Before(pause.Until)
	var (
		decisionID  string // of the decision record, which a pending decision and an approver request name
		grantEvents []grantEvent
	)
	resolve := func(d schema.Decision) Result {
		decisionID = newID()
		r := Resolver{Grants: newLocalGrants(inv.Home, now, a, d.Reason, &grantEvents), NativePrompt: askingRows(DefaultNativePrompt(), p.resolveClient, p.resolveEvent)}
		req := Request{Decision: d.Decision, Mode: d.Mode, Route: d.Route, RuleID: d.RuleID, Reason: d.Reason, AgentHint: d.AgentHint, ActionFingerprint: d.ActionFingerprint, SessionMode: d.SessionMode, SkipNativePrompt: d.SkipNativePrompt, UnattendedTransform: d.UnattendedTransform, Client: p.resolveClient, Surface: "cli", ClientVersion: a.ClientVersion, Event: p.resolveEvent, PermissionMode: p.permissionMode, EventID: decisionID, Paused: paused}
		req.StaleHours = staleHours
		req.SessionID, req.Kind, req.NativeTool = a.Session.ID, a.Kind, a.NativeTool
		approverRoute(ctx, &r, &req, d, inv.Home, in, stamp)
		if req.Enrolled {
			req.Bind = Binder(a, in.env)
		}
		if in.resolving != nil {
			in.resolving(d, req)
		}
		res := staleResult(r.Secrets, d, r.Resolve(ctx, req), staleHours)
		steps.mark(9)
		return res
	}
	// decided is the record of the decision that a later delivery and the post-execution event read.
	// It is dated now, not stamp: after a hold, the event's own stamp is too old to be replayed.
	decided := func(d schema.Decision, res Result, eventID string) dedupRecord {
		return dedupRecord{CreatedAt: now(), Result: res, RuleID: d.RuleID, EventID: eventID, Fingerprint: a.Fingerprint, SessionID: a.Session.ID, InputSHA256: a.InputSHA256}
	}
	// logDecision appends the decision, and with it the duplicate record under key unless that is "".
	logDecision := func(d schema.Decision, res Result, key string) (event.Record, error) {
		d.Enforced = res.Enforced
		env := envelope()
		env.ID = cmp.Or(decisionID, env.ID)
		rec, err := event.NewDecision(env, call, d, event.Resolved{Resolution: string(res.Resolution), DecisionRef: auditDecisionRef(res.DecisionID), Approval: res.Mismatch, Paused: paused, DurationMS: now().Sub(stamp).Milliseconds()})
		if err == nil {
			settle := known.computed(renderResult(inv.Client, inv.Event, res), rec.ID)
			replay := stageDedup(ctx, inv.Home, key, decided(d, res, rec.ID))
			err = slot.append(ctx, func() error { return appendThen(ctx, rec, replay) })
			settle(err)
			replay.settle(err)
		}
		if err != nil {
			return rec, err
		}
		for _, e := range grantEvents {
			grant, err := e.record(envelope())
			if err == nil {
				err = appendRecord(ctx, grant)
			}
			if err != nil {
				countLogFailure(ctx, inv.Home, stamp) // the decision itself is in the log
			}
		}
		return rec, nil
	}
	if p.cursor != nil {
		after := background
		logCursor := func(d schema.Decision, res Result) (event.Record, error) {
			rec, err := logDecision(d, res, "")
			// Only preToolUse carries the tool input in the form of the post-execution event.
			if err == nil && inv.Event == cursor.EventPreToolUse && p.toolUseID != "" {
				after = func() {
					_ = gate.write(func(ctx context.Context) error {
						return saveDedup(ctx, inv.Home, dedupKey(inv.Client, p.toolUseID, inv.Event, "", ""), decided(d, res, rec.ID), in.logLock())
					})
					background()
				}
			}
			return rec, err
		}
		last := 5 // a replay only reads the first-event record of the call
		firstEvaluate := func() schema.Decision {
			steps.mark(5)
			last = 10
			return evaluate()
		}
		out := cursorFirstEvent(ctx, inv, *p.cursor, a, stamp, cursorSteps{
			evaluate: firstEvaluate, resolve: resolve, log: logCursor, unreadable: unreadable, now: now, known: known, after: func() { after() },
		})
		steps.mark(last)
		out.gate = gate
		return out
	}
	d := evaluate()
	res := resolve(d)
	if _, err := logDecision(d, res, key); err != nil {
		return known.logNotWritable(ctx, stamp, renderResult(inv.Client, inv.Event, res))
	}
	steps.mark(10)
	out = renderResult(inv.Client, inv.Event, res)
	if st == nil {
		out.after, out.gate = background, gate
	}
	return out
}

// approverRoute sets what the approver route of §4.4 step 3 reads: the enrolment (P11), the
// rule's resolved ask options, the approvals client and the deadline extension. Only an
// approver-routed Ask of an enrolled device builds a client; every other call stays local (R4).
func approverRoute(ctx context.Context, r *Resolver, req *Request, d schema.Decision, home string, in pipelineInputs, stamp time.Time) {
	if !strings.HasPrefix(d.Route, "approvers:") {
		return
	}
	_, err := os.Lstat(filepath.Join(home, "control", "device.json"))
	req.Enrolled, req.PolicyHash, req.Started = err == nil, d.PolicyHash, stamp
	if d.BundleVersion != nil {
		req.BundleVersion = *d.BundleVersion
	}
	if d.Ask != nil {
		req.HoldS, req.TimeoutS, req.OnUnreachable = d.Ask.HoldS, d.Ask.TimeoutS, d.Ask.OnUnreachable
		req.TwoPerson, req.AllowSelfApproval = d.Ask.TwoPerson, d.Ask.AllowSelfApproval
		if d.Ask.GrantValidS != nil {
			req.GrantValidS = *d.Ask.GrantValidS
		}
	}
	if in.extend != nil {
		r.Extend = func(total time.Duration) { in.extend(total - in.now().Sub(stamp)) }
	}
	if req.Enrolled && in.approvals != nil {
		if fn, err := in.approvals(ctx, home, in.version); err == nil {
			r.Approvals = fn
		}
	}
}

// recordSilentFailure appends guard.error "hook.<kind>" for a failure the client
// never sees; when the log cannot take it, the failure is counted for status.
func recordSilentFailure(ctx context.Context, home string, in pipelineInputs, kind FailureKind) {
	recordError(ctx, home, in, "hook."+string(kind))
}

// startSync spawns secruna sync detached when it is due (spawnSync); a failed spawn is logged as guard.error
// sync.spawn_failed at most once per hour. A panic in it is dropped: the spawn never changes the answer.
func startSync(ctx context.Context, home string, session bool, in pipelineInputs) {
	defer func() { _ = recover() }()
	spawnSync(ctx, syncSpawn{
		Home: home, Session: session, Now: in.now, Env: in.env, Start: os.StartProcess,
		Failed: func(ctx context.Context) {
			if spawnFailureDue(ctx, home, in.now()) {
				recordError(ctx, home, in, "sync.spawn_failed")
			}
		},
	})
}

// silentEvent reports whether the event never answers and always exits 0 (§4 rule 1).
func silentEvent(client, event string) bool {
	return postEvent(client, event) || event == "SessionStart" || event == "ConfigChange"
}

// recordError appends guard.error with code; when the log cannot take it, the failure is counted for status.
func recordError(ctx context.Context, home string, in pipelineInputs, code string) {
	if home == "" {
		return
	}
	rec, err := event.NewError(event.Envelope{ID: in.newID(), TS: in.now(), Version: in.version}, schema.EventError{Code: code})
	appendAlone(ctx, home, in, rec, err)
}

// appendAlone opens the log of home for the one record rec, unless building it failed with err, and counts a failure.
func appendAlone(ctx context.Context, home string, in pipelineInputs, rec event.Record, err error) {
	if err == nil {
		var log *eventlog.Log
		if log, err = eventlog.Open(eventlog.Config{Home: home, ChainID: chainID(home), OS: runtime.GOOS, Version: in.version, Now: in.now, NewID: in.newID, LockBudget: in.lockBudget}); err == nil {
			err = log.Append(ctx, rec)
		}
	}
	if err != nil {
		countLogFailure(ctx, home, in.now())
	}
}

// auditDecisionRef is the decision id in the form the event schema requires: Crockford base32
// is case-insensitive, the grant store and the printed message use lower case, and the audit
// record carries the canonical upper case after the "d_" prefix (event-v1 decision_ref).
// "" stays "".
func auditDecisionRef(id string) string {
	if rest, ok := strings.CutPrefix(id, "d_"); ok {
		return "d_" + strings.ToUpper(rest)
	}
	return id
}

// askingRows is the native-prompt table for the client and event that decide an Ask: the rows
// only where that client's answer can carry ask (Claude Code PreToolUse, Cursor
// beforeShellExecution and beforeMCPExecution; guard-runtime §4.2, §4.3), else none. Cursor
// preToolUse and beforeReadFile, every Codex event and a Claude Code registration imported by
// Cursor (decided as Cursor preToolUse, answered in Claude Code's format) therefore never resolve
// to ask_native, whatever the table lists (policy-language B.14 row 10).
func askingRows(rows []NativePromptRow, client, event string) []NativePromptRow {
	switch {
	case client == claudecode.Client && event == claudecode.EventPreToolUse,
		client == cursor.Client && (event == cursor.EventBeforeShell || event == cursor.EventBeforeMCP):
		return rows
	}
	return nil
}

// decidingHint reads only the deciding rule's hint, using its qualified identity.
// Defaults and implicit rules without an authored hint return no hint.
func decidingHint(compiled *policy.Compiled, ruleID string) string {
	for _, layer := range compiled.Layers {
		for _, rule := range layer.Rules {
			if rule.ID == ruleID {
				return rule.AgentHint
			}
		}
	}
	for _, exception := range compiled.Exceptions {
		if exception.ID == ruleID {
			return exception.AgentHint
		}
	}
	return ""
}

// chainID is the chain identifier of a home, the one every writer of its log uses (eventlog.HomeChainID).
func chainID(home string) string { return eventlog.HomeChainID(home) }

func randomID(bytes int) string {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	return base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding).EncodeToString(raw)
}

// stepTimes adds up the time of each step of guard-runtime §2.2 (§20.2). A step that runs in two
// parts has one sum, so the figures say what a step costs and not when it ran. A nil *stepTimes,
// which is every build without the tag benchsteps, reads no clock.
type stepTimes struct {
	now  func() time.Time
	last time.Time
	ms   [13]float64
}

// newStepTimes starts the step timings of a benchsteps build with step 0, which began before the
// entry of the hook. In any other build it returns nil, on which mark does nothing.
func newStepTimes() *stepTimes {
	if !benchstepsBuild() {
		return nil
	}
	s := &stepTimes{now: time.Now, last: time.Now()}
	s.ms[0] = float64(sinceProcessStart()) / float64(time.Millisecond)
	return s
}

// mark charges the time since the last mark to step n.
func (s *stepTimes) mark(n int) {
	if s == nil {
		return
	}
	next := s.now()
	s.ms[n] += float64(next.Sub(s.last)) / float64(time.Millisecond)
	s.last = next
}

func (s *stepTimes) line() string {
	m := make(map[string]float64, 13)
	for n, ms := range s.ms {
		m[fmt.Sprintf("step_%02d_ms", n)] = ms
	}
	raw, _ := json.Marshal(m)
	return string(raw) + "\n"
}

// benchstepsBuild reports whether the binary was built with the tag benchsteps. Like
// benchlockBuild it reads the build information, once per process, because the structure check
// refuses a file that only another build compiles.
func benchstepsBuild() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range bi.Settings {
		if setting.Key == "-tags" && slices.Contains(strings.Split(setting.Value, ","), "benchsteps") {
			return true
		}
	}
	return false
}

// installedVersion is the client_version that state/applied.json records for client, for a
// payload that carries no version (pkg/action.Env). An absent or unreadable manifest, no
// install, or installs that disagree give "", which matches no native_prompt row (§4.4).
func installedVersion(ctx context.Context, home, client string) string {
	var manifest struct {
		Installs []struct {
			Client        string `json:"client"`
			ClientVersion string `json:"client_version"`
		} `json:"installs"`
	}
	if present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest); err != nil || !present {
		return ""
	}
	version := ""
	for _, in := range manifest.Installs {
		if in.Client != client {
			continue
		}
		if version != "" && in.ClientVersion != version {
			return ""
		}
		version = in.ClientVersion
	}
	return version
}
