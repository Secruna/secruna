// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// handling is what the pipeline does with a payload of any client.
type handling int

const (
	handleEvaluate handling = iota // a permission event: decide and answer
	handleLog                      // a post-execution event: log the outcome
	handleSession                  // a session start: record the session
	handleTamper                   // Claude Code ConfigChange: the tamper check
	handleNone                     // no answer and no record (an import beside a native Cursor install)
)

// decoded is a payload in the form the pipeline needs, whatever the client (guard-runtime
// §4.1 to §4.3). resolveClient and resolveEvent name the client and event whose rules decide the
// Ask (§4.4); they differ from the invocation for a Claude Code registration imported by Cursor,
// which is decided as Cursor preToolUse and answered in Claude Code's format (§4.2 rule 6).
type decoded struct {
	handling                    handling
	sessionID, conversationID   string
	permissionMode, toolUseID   string
	result                      string
	durationMS                  int64
	action                      func(action.Env) (action.Action, error)
	cursor                      *cursor.Payload // set: the first-event rule of §4.2 applies
	cursorPost                  *cursor.Payload // set: a post-execution event of Cursor
	cursorSession               *CursorSession  // set: the sessionStart record to write
	resolveClient, resolveEvent string
}

// decodePayload decodes raw with the adapter of the invocation's client. An error, which a
// client without an adapter gives too, is input_invalid.
func decodePayload(ctx context.Context, inv Invocation, raw []byte) (decoded, error) {
	switch inv.Client {
	case cursor.Client:
		return decodeCursor(inv.Event, raw, true)
	case codex.Client:
		p, err := codex.Decode(inv.Event, raw)
		if err != nil {
			return decoded{}, err
		}
		d := decoded{sessionID: p.SessionID, permissionMode: p.PermissionMode, toolUseID: p.ToolUseID, action: p.Action, resolveClient: inv.Client, resolveEvent: inv.Event}
		switch p.Handling {
		case codex.Evaluate:
			d.handling = handleEvaluate
		case codex.LogOutcome:
			d.handling, d.result = handleLog, p.Result
		case codex.SessionRecord:
			d.handling = handleSession
		default:
			return decoded{}, errors.New("hook: the payload is not supported")
		}
		return d, nil
	case claudecode.Client:
		return decodeClaudeCode(ctx, inv, raw)
	}
	return decoded{}, errors.New("hook: the client has no adapter")
}

// decodeClaudeCode decodes a payload of a Claude Code registration, which Cursor may have
// imported (guard-runtime §4.2 rule 6).
func decodeClaudeCode(ctx context.Context, inv Invocation, raw []byte) (decoded, error) {
	p, err := claudecode.Decode(inv.Event, raw, claudecode.Options{NativeCursor: installed(ctx, inv.Home, cursor.Client)})
	if err != nil {
		return decoded{}, err
	}
	d := decoded{sessionID: p.SessionID, permissionMode: p.PermissionMode, toolUseID: p.ToolUseID, action: p.Action, resolveClient: inv.Client, resolveEvent: inv.Event}
	switch p.Handling {
	case claudecode.Evaluate:
		d.handling = handleEvaluate
	case claudecode.LogOutcome:
		d.handling, d.result, d.durationMS = handleLog, p.Result, p.DurationMS
	case claudecode.SessionRecord:
		d.handling = handleSession
	case claudecode.TamperCheck:
		d.handling = handleTamper
	case claudecode.Ignore:
		d.handling = handleNone
	case claudecode.CursorImport:
		var top map[string]json.RawMessage
		if json.Unmarshal(raw, &top) != nil {
			return decoded{}, errors.New("hook: the imported payload is not one JSON object")
		}
		delete(top, "hook_event_name") // the Claude Code name of the event; Cursor decodes it as preToolUse
		doc, err := json.Marshal(top)
		if err != nil {
			return decoded{}, err
		}
		return decodeCursor(cursor.EventPreToolUse, doc, false)
	case claudecode.Unsupported:
		return decoded{}, errors.New("hook: the payload is not supported")
	default:
		return decoded{}, errors.New("hook: the payload is not supported")
	}
	return d, nil
}

// decodeCursor decodes a Cursor payload of event. native is false for an imported Claude Code
// registration: Cursor fires no other event for that call, so no first-event record is kept.
func decodeCursor(event string, raw []byte, native bool) (decoded, error) {
	p, err := cursor.Decode(event, bytes.NewReader(raw))
	if err != nil {
		return decoded{}, err
	}
	d := decoded{conversationID: p.ConversationID, toolUseID: p.ToolUseID, action: p.Action, resolveClient: cursor.Client, resolveEvent: event}
	switch p.Handling {
	case cursor.Evaluate:
		d.handling = handleEvaluate
		if native {
			d.cursor = &p
		}
	case cursor.LogOutcome:
		d.handling, d.result, d.durationMS, d.cursorPost = handleLog, p.Result, p.DurationMS, &p
	case cursor.SessionRecord:
		d.handling = handleSession
		d.cursorSession = &CursorSession{ConversationID: p.ConversationID, IsBackgroundAgent: p.IsBackgroundAgent, ComposerMode: p.ComposerMode}
	default:
		return decoded{}, errors.New("hook: the payload is not supported")
	}
	return d, nil
}

// renderResult is the answer of a result in the format of the client and event. A client without
// an adapter has no format: it fails closed.
func renderResult(client, event string, result Result) answer {
	switch client {
	case cursor.Client:
		r := cursor.Render(event, cursor.Outcome(result.Outcome), result.Message)
		return answer{stdout: string(r.Stdout), stderr: string(r.Stderr), code: r.ExitCode}
	case codex.Client:
		r := codex.Render(event, codex.Outcome(result.Outcome), result.Message)
		return answer{stdout: string(r.Stdout), stderr: string(r.Stderr), code: r.ExitCode}
	case claudecode.Client:
		r := claudecode.Render(event, claudecode.Outcome(result.Outcome), result.Message)
		return answer{stdout: string(r.Stdout), stderr: string(r.Stderr), code: r.ExitCode}
	}
	return failClosedAnswer()
}

// installed reports whether state/applied.json lists an install of client. An absent or
// unreadable manifest lists none.
func installed(ctx context.Context, home, client string) bool {
	var manifest struct {
		Installs []struct {
			Client string `json:"client"`
		} `json:"installs"`
	}
	if present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest); err != nil || !present {
		return false
	}
	for _, in := range manifest.Installs {
		if in.Client == client {
			return true
		}
	}
	return false
}

// cursorRecord is the record of a Cursor call under its key Kc (guard-runtime §4.2 rule 1),
// in state/dedup/cursor-<Kc>.json, with the message a replay repeats.
type cursorRecord struct {
	cursor.Record
	CreatedAt time.Time `json:"created_at"`
	Message   string    `json:"message,omitempty"`
	EventID   string    `json:"event_id,omitempty"` // of the guard.decision record, for decidedBy; absent in older records
}

func cursorRecordPath(home, key string) string {
	return filepath.Join(home, "state", "dedup", "cursor-"+key+".json")
}

// cursorSteps are the pipeline's steps that the first-event rule orders.
type cursorSteps struct {
	evaluate   func() schema.Decision
	resolve    func(schema.Decision) Result
	log        func(schema.Decision, Result) (event.Record, error)
	now        func() time.Time // dates the record: after a hold, the event's own stamp is too old
	unreadable func()
	known      *failures
	after      func()
}

// cursorFirstEvent decides one Cursor permission event by the first-event rule of
// guard-runtime §4.2 (cursor.Run): a fresh record of the call is replayed without evaluation
// and without a log record; otherwise the event evaluates, logs and stores its decision. The
// per-key lock serialises the events of one call.
func cursorFirstEvent(ctx context.Context, inv Invocation, p cursor.Payload, a action.Action, stamp time.Time, s cursorSteps) answer {
	key := cursor.CallKey(p, a)
	var found *cursorRecord
	if key != "" {
		dir := filepath.Join(inv.Home, "state", "dedup")
		err := os.MkdirAll(dir, 0o700)
		var lock *fslock.Lock
		if err == nil {
			lock, err = fslock.Acquire(ctx, filepath.Join(dir, "cursor-"+key+".lock"), fslock.Options{})
		}
		if err == nil {
			defer func() { _ = lock.Release() }()
			// The age is measured from now, not from stamp: an event that stamped earlier but
			// waited for the lock would see the first record as created in its future.
			found, err = loadCursorRecord(ctx, inv.Home, key, s.now())
		}
		if err != nil {
			key, found = "", nil
			s.unreadable()
		}
	}
	var call cursor.Call
	call.Event = inv.Event
	if found != nil {
		call.Found = &found.Record
	}
	call.CanDefer = cursor.Deferrable(cursor.DefaultCofiring(), installed(ctx, inv.Home, cursor.Client), "", a.ClientVersion, a.Kind)
	var d schema.Decision
	var res Result
	call.Evaluate = func() cursor.Verdict { d = s.evaluate(); return cursor.Verdict{Decision: d.Decision, Route: d.Route} }
	call.Resolve = func(cursor.Verdict) cursor.Resolved {
		res = s.resolve(d)
		return cursor.Resolved{Outcome: cursor.Outcome(res.Outcome), RuleID: d.RuleID, DecisionID: res.DecisionID, Message: res.Message}
	}
	call.Replay = func(cursor.Record) string { return found.Message }
	turn := cursor.Run(call)
	out := answer{stdout: string(turn.Output.Stdout), stderr: string(turn.Output.Stderr), code: turn.Output.ExitCode}
	eventID := ""
	if turn.Log {
		rec, err := s.log(d, res)
		if err != nil {
			return s.known.logNotWritable(ctx, stamp, out)
		}
		eventID = rec.ID
	}
	if turn.Save != nil && key != "" {
		_ = writeReplay(ctx, cursorRecordPath(inv.Home, key), cursorRecord{Record: *turn.Save, CreatedAt: s.now(), Message: res.Message, EventID: eventID}) // absent on failure
	}
	out.after = s.after
	return out
}

// loadCursorRecord returns the fresh record of key (younger than 10 s); nil when there is none.
// A record that cannot be read or that no event can have stored is an error: the state is
// unreadable. The record is not authenticated: a process of the same user can write a valid one,
// as it can write the policy; the built-in rule on Guard's files keeps an agent from doing so.
func loadCursorRecord(ctx context.Context, home, key string, now time.Time) (*cursorRecord, error) {
	var rec cursorRecord
	present, err := readState(ctx, cursorRecordPath(home, key), &rec)
	switch {
	case err != nil:
		return nil, err
	case !present:
		return nil, nil
	case !rec.Deferred && !storable(rec.Record):
		return nil, errors.New("invalid first-event record")
	}
	if age := now.Sub(rec.CreatedAt); age < 0 || age >= 10*time.Second {
		return nil, nil
	}
	return &rec, nil
}

// decidedBy returns the rule and the event id of the guard.decision record of the call that a
// post-execution event reports, or "" when no usable record names them. It reads the duplicate
// record of the permission event (Claude Code, Codex), which must carry the fingerprint of the
// executed action, or the first-event record under the key Kc (Cursor). Their ten seconds bound
// the replay of an answer, not this look-up: a tool may run longer, and maintenance prunes the
// records after an hour.
func decidedBy(ctx context.Context, home string, p decoded, a action.Action) (ruleID, eventID string) {
	const maxRuleID = 160 // secruna.event/v1, member rule_id
	if p.cursorPost != nil {
		key := cursor.CallKey(*p.cursorPost, a)
		// Of the read tools only Read shares its key with a permission event; a Grep of the same
		// path is another call.
		if key == "" || a.Kind == "file_read" && p.cursorPost.ToolName != "Read" {
			return "", ""
		}
		var rec cursorRecord
		if present, err := readState(ctx, cursorRecordPath(home, key), &rec); err != nil || !present || !storable(rec.Record) {
			return "", ""
		}
		ruleID, eventID = rec.RuleID, rec.EventID
	} else {
		key := dedupKey(p.resolveClient, p.toolUseID, claudecode.EventPreToolUse, "", "") // Codex names its event the same
		if key == "" {
			return "", ""
		}
		var rec dedupRecord
		if present, err := readState(ctx, filepath.Join(home, "state", "dedup", key), &rec); err != nil || !present || rec.Fingerprint != a.Fingerprint {
			return "", ""
		}
		ruleID, eventID = rec.RuleID, rec.EventID
	}
	if ruleID == "" || len(ruleID) > maxRuleID || !validDecisionID(eventID) {
		return "", ""
	}
	return ruleID, eventID
}

// storable reports whether cursor.Run can have stored rec as a decision: it names its rule and
// the permission event that decided, its outcome is known and is not fail_closed, which is never
// stored, and only an event that asks recorded ask_native.
func storable(rec cursor.Record) bool {
	if rec.RuleID == "" || rec.Outcome == cursor.FailClosed || len(OutcomeResolutions(Outcome(rec.Outcome))) == 0 {
		return false
	}
	switch rec.Event {
	case cursor.EventBeforeShell, cursor.EventBeforeMCP:
		return true
	case cursor.EventPreToolUse, cursor.EventBeforeReadFile:
		return rec.Outcome != cursor.AskNative
	}
	return false
}
