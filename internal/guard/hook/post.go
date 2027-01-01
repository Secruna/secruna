// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/grants"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// postOutcome appends the guard.outcome of a post-execution event; o always names a rule
// (NFR-0.11). It returns the id of the record.
func postOutcome(ctx context.Context, appendRecord func(context.Context, event.Record) error, env event.Envelope, call event.Call, o event.Outcome) (string, error) {
	rec, err := event.NewOutcome(env, call, o)
	if err == nil {
		err = appendRecord(ctx, rec)
	}
	return rec.ID, err
}

// inputMismatch compares the input of an executed call with the one its permission event
// decided (§4 rule 7). It returns nil when they are equal or when no record of the same session
// and tool_use_id tells: a Cursor call without that id is found by its input alone (decidedBy).
// The inputs are compared and not the fingerprints, which also bind the working directory and
// the session mode, and those may change while the tool runs. A record that cannot be read is
// an error. Like decidedBy, it does not depend on the age of the record.
func inputMismatch(ctx context.Context, home string, p decoded, a action.Action) (*schema.InputMismatch, error) {
	permission := claudecode.EventPreToolUse // Codex names its event the same
	if p.cursorPost != nil {
		permission = cursor.EventPreToolUse
	}
	if p.toolUseID == "" {
		return nil, nil
	}
	var rec dedupRecord
	key := dedupKey(p.resolveClient, p.toolUseID, permission, "", "")
	if present, err := readState(ctx, filepath.Join(home, "state", "dedup", key), &rec); err != nil || !present {
		return nil, err
	}
	if rec.InputSHA256 == "" || rec.SessionID != a.Session.ID || rec.InputSHA256 == a.InputSHA256 {
		return nil, nil
	}
	return &schema.InputMismatch{DecisionEventID: rec.EventID, EvaluatedFingerprint: rec.Fingerprint, ExecutedFingerprint: a.Fingerprint}, nil
}

// localGrants is the hook's view of the store of pending decisions and grants (§12.2). It adds
// what guard approve shows a person about the call.
type localGrants struct {
	store  grants.Store
	call   action.Action
	reason string // of the decision
}

// grantEvent is one guard.grant.* event of a store operation; typ is its event type.
type grantEvent struct {
	typ   string
	grant event.Grant
}

// newLocalGrants collects the events of the store in events: the pipeline logs them after the
// decision they belong to.
func newLocalGrants(home string, now func() time.Time, call action.Action, reason string, events *[]grantEvent) localGrants {
	return localGrants{call: call, reason: reason, store: grants.Store{Home: home, Now: now, Log: func(_ context.Context, typ string, rec grants.Record) error {
		// Anyone may have edited the file of a grant. An id that no event can carry is an error,
		// on which the store does not allow the call.
		if !grants.ValidDecisionID(rec.DecisionRef) {
			return errors.New("invalid decision id in the grant store")
		}
		*events = append(*events, grantEvent{typ, event.Grant{
			DecisionRef: auditDecisionRef(rec.DecisionRef), ActionFingerprint: rec.ActionFingerprint, RuleID: rec.RuleID, Client: call.Client,
		}})
		return nil
	}}}
}

func (g localGrants) Consume(ctx context.Context, ref GrantRef) (bool, error) {
	return g.store.Consume(ctx, ref.Fingerprint, ref.RuleID, ref.EventID)
}

func (g localGrants) CreatePending(ctx context.Context, ref GrantRef) (string, error) {
	rec := describeCall(g.call) // only here: the redaction of a long command costs time
	rec.Reason = secrets.Redact(g.reason)
	rec.ActionFingerprint, rec.RuleID, rec.EventID = ref.Fingerprint, ref.RuleID, ref.EventID
	return g.store.CreatePending(ctx, rec)
}

func (e grantEvent) record(env event.Envelope) (event.Record, error) {
	if e.typ == grants.EventConsumed {
		return event.NewGrantConsumed(env, e.grant)
	}
	return event.NewGrantCreated(env, e.grant)
}

// describeCall is what a pending decision says about the call. The agent chose its text, so it
// is redacted before it is written (§7, R4); the arguments of an MCP call appear by name only.
func describeCall(a action.Action) grants.Record {
	text := a.NativeTool
	switch {
	case a.Shell != nil:
		text = a.Shell.Command
	case a.MCP != nil:
		text = "mcp " + a.MCP.Server + "." + a.MCP.Tool + " {" + strings.Join(a.MCP.ArgKeys, ", ") + "}"
	case a.Fetch != nil:
		text = "fetch " + cmp.Or(a.Fetch.URL, a.Fetch.Query)
	case len(a.Paths) > 0:
		words := []string{strings.TrimPrefix(a.Kind, "file_")}
		for _, p := range a.Paths {
			words = append(words, p.Path)
		}
		text = strings.Join(words, " ")
	}
	set := secrets.Default()
	summary, _ := event.Summary(set, text)
	return grants.Record{
		Client: a.Client, NativeTool: a.NativeTool, Kind: a.Kind, Summary: summary,
		CWD: set.Redact(a.CWD, secrets.FormLog), RepoRemote: set.Redact(a.Repo.Remote, secrets.FormLog), SessionMode: a.Session.Mode,
	}
}

// maintenanceFile is the hook's own schedule. state/tamper.json belongs to the checks of guard
// status and sync, which keep the edits they accepted there; the hook only reads it.
const maintenanceFile = "hook-maintenance.json"

// tamperRepeat is when an unchanged finding is recorded again.
const tamperRepeat = 24 * time.Hour

// maintenanceState is state/hook-maintenance.json.
type maintenanceState struct {
	LastCheck    time.Time `json:"last_check_at"`
	RetentionDay string    `json:"retention_day"`
	Digest       string    `json:"last_digest"` // of the last findings; "" after a clean check
	LastEvent    time.Time `json:"last_event_at,omitzero"`
	// Checked is what the last check, or the one that was cut off, read from files that were
	// touched after apply.
	Checked []checkedFile `json:"checked,omitempty"`
	// Unreadable: a check that was cut off found this file unreadable and has not reported it.
	Unreadable bool `json:"unreadable,omitempty"`
}

// checkedFile is the comparison of one file, in one state, with the hash apply wrote.
type checkedFile struct {
	Path       string `json:"path"`
	BaseSHA256 string `json:"base"`
	Size       int64  `json:"size"`
	MtimeNS    int64  `json:"mtime_ns"`
	Modified   bool   `json:"modified,omitempty"`
}

// hashMemo keeps the files that a check had to read, so that no hook reads one again in the same
// state and a check that takes longer than one hook has is finished by the next ones.
type hashMemo struct {
	gate  *writeGate
	known []checkedFile // of earlier checks
	used  []checkedFile // of this check
	save  func(context.Context, []checkedFile)
}

// modified compares the file f names with its base hash, from memory or by reading it. Reading
// (at most 1 MiB) and saving pass the gate as one write: a hook that is about to exit still
// keeps the file it began, so every hook gets at least one file further. Only a file that must be
// read asks whether the time of the check is up, so the known files never use up a hook. A nil m
// only reads.
func (m *hashMemo) modified(f checkedFile) (bool, error) {
	if m == nil {
		return f.differs()
	}
	for _, k := range m.known {
		same := k
		same.Modified = false
		if same == f {
			m.used = append(m.used, k)
			return k.Modified, nil
		}
	}
	if err := m.gate.ctx.Err(); err != nil {
		return false, err
	}
	err := m.gate.write(func(ctx context.Context) (err error) {
		if f.Modified, err = f.differs(); err != nil {
			return err
		}
		m.known, m.used = append(m.known, f), append(m.used, f)
		m.save(context.WithoutCancel(ctx), m.known)
		return nil
	})
	return f.Modified, err
}

func (f checkedFile) differs() (bool, error) {
	file, err := os.Open(f.Path)
	if err != nil {
		return false, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return false, err
	}
	if len(raw) > 1<<20 {
		return false, errors.New("file too large")
	}
	return policy.Digest(raw) != f.BaseSHA256, nil
}

// Maintenance is serialized across hook processes; the output owner separately caps
// its wall time. Every write goes through gate, so the cap never cuts one in half.
func maintenance(gate *writeGate, home string, log *eventlog.Log, envelope func() event.Envelope, now func() time.Time, force bool) {
	if log == nil {
		return
	}
	ctx := gate.ctx
	appendRecord := func(rec event.Record) error {
		return gate.write(func(ctx context.Context) error { return log.Append(ctx, rec) })
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(home, "state", "maintenance.lock"), fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
	if errors.Is(err, fslock.ErrTimeout) || errors.Is(err, context.Canceled) {
		// Another hook holds the lock and does the work, or the wall-time cap ended before the lock
		// was tried and a later hook does it. Neither is a refused lock: a record would survive the
		// cut in events/pending, and the next hook would append it.
		return
	}
	if err != nil {
		if rec, err := event.NewError(envelope(), schema.EventError{Code: "maintenance.lock_unavailable"}); err == nil {
			_ = appendRecord(rec)
		}
		return
	}
	defer func() { _ = lock.Release() }()
	var saved maintenanceState
	var findings []schema.TamperFinding
	if _, err := readState(ctx, filepath.Join(home, "state", maintenanceFile), &saved); err != nil {
		// Discard even partially decoded scheduling fields: corrupt state must not
		// suppress either the manifest check or daily retention.
		saved = maintenanceState{Unreadable: true}
	}
	if saved.Unreadable {
		findings = append(findings, schema.TamperFinding{Client: "secruna", Path: "state/" + maintenanceFile, State: "unreadable"})
	}
	next, stamp, changed := saved, now(), false
	save := func(ctx context.Context, s maintenanceState) error {
		return writeState(ctx, filepath.Join(home, "state", maintenanceFile), s)
	}
	if force || due(saved.LastCheck, stamp, 10*time.Minute) {
		memo := &hashMemo{gate: gate, known: saved.Checked, save: func(ctx context.Context, files []checkedFile) {
			progress := saved
			progress.LastCheck, progress.Checked = time.Time{}, files // still due, also when it was forced
			_ = save(ctx, progress)                                   // on failure a later check reads the file again
		}}
		findings = append(findings, tamperFindings(ctx, home, memo)...)
		if ctx.Err() != nil {
			return // the check was cut off: a later hook goes on with it
		}
		next.LastCheck, next.Digest, next.Checked, next.Unreadable, changed = stamp, "", memo.used, false, true
		if len(findings) > 0 {
			raw, err := json.Marshal(findings)
			if err != nil {
				return
			}
			next.Digest = conversationDigest(string(raw))
			if next.Digest != saved.Digest || due(saved.LastEvent, stamp, tamperRepeat) {
				rec, err := event.NewTamperDetected(envelope(), schema.Tamper{Trigger: "hook", Findings: findings})
				if err != nil {
					return
				}
				next.LastEvent = stamp
				if gate.write(func(ctx context.Context) error {
					if err := log.Append(ctx, rec); err != nil {
						return err
					}
					// Saved with the record, even past the time bound: without the note a later
					// hook adds the same record again. A failure is tried again below.
					changed = save(context.WithoutCancel(ctx), next) != nil
					return nil
				}) != nil {
					return
				}
			}
		}
		pruneDedup(gate, home, stamp)
	}
	day := stamp.UTC().Format("2006-01-02")
	if next.RetentionDay != day {
		if gate.write(func(ctx context.Context) error { _, err := log.Prune(ctx); return err }) != nil {
			return
		}
		next.RetentionDay, changed = day, true
	}
	if !changed {
		return
	}
	_ = gate.write(func(ctx context.Context) error { return save(ctx, next) })
}

// due reports whether interval has passed since last. A last in the future, after the clock was
// set back, is due: waiting for the clock to catch up would suspend the check.
func due(last, now time.Time, interval time.Duration) bool {
	return last.IsZero() || now.Before(last) || now.Sub(last) >= interval
}

// tamperFindings compares every file of the manifest with what apply wrote or a check of guard
// status or sync accepted. The order of the findings does not depend on the manifest's. When ctx
// ends, the result is incomplete and the caller must not use it; memo keeps what was read.
func tamperFindings(ctx context.Context, home string, memo *hashMemo) []schema.TamperFinding {
	var manifest struct {
		Schema   string `json:"schema"`
		Installs []struct {
			Client string `json:"client"`
			Files  []struct {
				Path  string `json:"path"`
				Size  int64  `json:"written_size"`
				Mtime int64  `json:"written_mtime_ns"`
				Hash  string `json:"written_sha256"`
			} `json:"files"`
		} `json:"installs"`
	}
	var findings []schema.TamperFinding
	accepted, err := state.LoadTamper(ctx, home)
	if err != nil {
		findings = append(findings, schema.TamperFinding{Client: "secruna", Path: "state/tamper.json", State: "unreadable"})
	}
	present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest)
	if err != nil || present && manifest.Schema != "secruna.applied/v1" {
		return append(findings, schema.TamperFinding{Client: "secruna", Path: "state/applied.json", State: "unreadable"})
	}
	var changed []schema.TamperFinding
	for _, install := range manifest.Installs {
		client := install.Client
		switch client {
		case claudecode.Client, cursor.Client, codex.Client:
		default:
			client = "secruna" // the event schema knows no other client
		}
		for _, file := range install.Files {
			if st := fileState(file.Path, file.Size, file.Mtime, file.Hash, accepted.Accepted, memo); st != "" {
				changed = append(changed, schema.TamperFinding{Client: client, Path: file.Path, State: st})
			}
		}
	}
	if len(changed) == 0 {
		return findings
	}
	slices.SortFunc(changed, func(a, b schema.TamperFinding) int {
		return cmp.Or(cmp.Compare(a.Client, b.Client), cmp.Compare(a.Path, b.Path), cmp.Compare(a.State, b.State))
	})
	changed = slices.Compact(changed) // before redaction, which can make two paths equal
	set := secrets.Default()          // built for a finding only: a clean check pays nothing
	for i := range changed {
		changed[i].Path = set.Redact(changed[i].Path, secrets.FormLog)
	}
	return append(findings, changed...)
}

// fileState is the finding state of one manifest file, "" when it is as written or accepted.
func fileState(path string, size, mtime int64, hash string, accepted []state.AcceptedChange, memo *hashMemo) string {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "removed"
	case err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20:
		return "unreadable"
	case info.Size() == size && info.ModTime().UnixNano() == mtime:
		return ""
	case slices.ContainsFunc(accepted, func(a state.AcceptedChange) bool {
		return a.Path == path && a.BaseSHA256 == hash && a.Size == info.Size() && a.MtimeNS == info.ModTime().UnixNano()
	}):
		return ""
	}
	modified, err := memo.modified(checkedFile{Path: path, BaseSHA256: hash, Size: info.Size(), MtimeNS: info.ModTime().UnixNano()})
	switch {
	case err != nil:
		return "unreadable"
	case modified:
		return "modified"
	}
	return ""
}
