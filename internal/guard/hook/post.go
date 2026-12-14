// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// postOutcome appends the guard.outcome of a post-execution event; ruleID is the rule the policy
// applies to the call (NFR-0.11), never empty.
func postOutcome(ctx context.Context, appendRecord func(context.Context, event.Record) error, env event.Envelope, call event.Call, fingerprint, ruleID, result string, durationMS int64) answer {
	rec, err := event.NewOutcome(env, call, event.Outcome{Outcome: result, ToolDurationMS: &durationMS, ActionFingerprint: fingerprint, RuleID: ruleID})
	if err == nil {
		err = appendRecord(ctx, rec)
	}
	if err != nil {
		return failure(FailureLogNotWritable)
	}
	return answer{}
}

type localGrants struct {
	home string
	now  func() time.Time
}

type grantRecord struct {
	DecisionRef    string    `json:"decision_ref"`
	GrantKey       string    `json:"grant_key"`
	Fingerprint    string    `json:"action_fingerprint"`
	RuleID         string    `json:"rule_id"`
	EventID        string    `json:"event_id"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	GrantExpiresAt time.Time `json:"grant_expires_at,omitempty"`
}

func (g localGrants) Consume(ctx context.Context, ref GrantRef) (bool, error) {
	var rec grantRecord
	path := filepath.Join(g.home, "state", "grants", "granted", ref.Key+".json")
	present, err := readState(ctx, path, &rec)
	if err != nil || !present {
		return false, err
	}
	if rec.Fingerprint != ref.Fingerprint || rec.RuleID != ref.RuleID || !g.now().Before(rec.GrantExpiresAt) {
		return false, nil
	}
	dir := filepath.Join(g.home, "state", "grants", "consumed")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, errors.New("grant store not writable")
	}
	if err := os.Rename(path, filepath.Join(dir, ref.Key+"."+ref.EventID+".json")); err != nil {
		return false, errors.New("grant not consumed")
	}
	return true, nil
}

func (g localGrants) CreatePending(ctx context.Context, ref GrantRef) (string, error) {
	id := "d_" + randomID(4)[:6]
	now := g.now()
	rec := grantRecord{DecisionRef: id, GrantKey: ref.Key, Fingerprint: ref.Fingerprint, RuleID: ref.RuleID, EventID: ref.EventID, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	err := writeState(ctx, filepath.Join(g.home, "state", "grants", "pending", id+".json"), rec)
	return id, err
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
	if errors.Is(err, fslock.ErrTimeout) {
		// Another hook holds the lock and does the work. Parallel hooks that fall due together
		// must not each add a record.
		return
	}
	if err != nil {
		if rec, err := event.NewError(envelope(), schema.EventError{Code: "maintenance.lock_unavailable"}); err == nil {
			_ = appendRecord(rec)
		}
		return
	}
	defer func() { _ = lock.Release() }()
	var state struct {
		LastCheck    time.Time `json:"last_check_at"`
		RetentionDay string    `json:"retention_day"`
		Digest       string    `json:"last_digest"`
	}
	var findings []schema.TamperFinding
	if _, err := readState(ctx, filepath.Join(home, "state", "tamper.json"), &state); err != nil {
		// Discard even partially decoded scheduling fields: corrupt state must not
		// suppress either the manifest check or daily retention.
		state.LastCheck, state.RetentionDay, state.Digest = time.Time{}, "", ""
		findings = append(findings, schema.TamperFinding{Client: "secruna", Path: "state/tamper.json", State: "unreadable"})
	}
	stamp := now()
	if force || state.LastCheck.IsZero() || stamp.Sub(state.LastCheck) >= 10*time.Minute {
		findings = append(findings, tamperFindings(ctx, home)...)
		raw, err := json.Marshal(findings)
		if err != nil {
			return
		}
		digest := conversationDigest(string(raw))
		if len(findings) > 0 && digest != state.Digest {
			rec, err := event.NewTamperDetected(envelope(), schema.Tamper{Trigger: "hook", Findings: findings})
			if err != nil || appendRecord(rec) != nil {
				return
			}
		}
		state.Digest = digest
		state.LastCheck = stamp
		pruneDedup(gate, home, stamp)
	}
	day := stamp.UTC().Format("2006-01-02")
	if state.RetentionDay != day {
		if gate.write(func(ctx context.Context) error { _, err := log.Prune(ctx); return err }) != nil {
			return
		}
		state.RetentionDay = day
	}
	_ = gate.write(func(ctx context.Context) error {
		return writeState(ctx, filepath.Join(home, "state", "tamper.json"), state)
	})
}

func tamperFindings(ctx context.Context, home string) []schema.TamperFinding {
	var manifest struct {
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
	present, err := readState(ctx, filepath.Join(home, "state", "applied.json"), &manifest)
	if err != nil {
		return []schema.TamperFinding{{Client: "secruna", Path: "state/applied.json", State: "unreadable"}}
	}
	if !present {
		return nil
	}
	var findings []schema.TamperFinding
	var set *secrets.Set // built on the first finding: a clean check pays nothing
	count := 0
	for _, install := range manifest.Installs {
		for _, file := range install.Files {
			count++
			if count > 64 || ctx.Err() != nil {
				return append(findings, schema.TamperFinding{Client: "secruna", Path: "state/applied.json", State: "unreadable"})
			}
			state := ""
			info, err := os.Lstat(file.Path)
			switch {
			case errors.Is(err, os.ErrNotExist):
				state = "removed"
			case err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20:
				state = "unreadable"
			case info.Size() != file.Size || info.ModTime().UnixNano() != file.Mtime:
				f, err := os.Open(file.Path)
				if err != nil {
					state = "unreadable"
					break
				}
				raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
				cerr := f.Close()
				if err != nil || cerr != nil || len(raw) > 1<<20 {
					state = "unreadable"
				} else if policy.Digest(raw) != file.Hash {
					state = "modified"
				}
			}
			if state != "" {
				if set == nil {
					set = secrets.Default()
				}
				findings = append(findings, schema.TamperFinding{Client: install.Client, Path: set.Redact(file.Path, secrets.FormLog), State: state})
			}
		}
	}
	return findings
}
