// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/secrets"
)

// The event types and ended_by values of a pause (guard-runtime §8.3, §12.4).
const (
	EventPaused    = "guard.paused"
	EventResumed   = "guard.resumed"
	EndedByCommand = "command"
	EndedByExpiry  = "expiry"
)

// Bounds of a pause (guard-runtime §12.4 items 1 and 2, SEC-40).
const (
	MinPause       = time.Minute
	MaxPause       = 60 * time.Minute
	MaxPauseReason = 200
	PauseCooldown  = 10 * time.Minute
)

// The refusals of a pause.
var (
	ErrPauseArgs      = errors.New("state: --for must be 1m to 60m and --reason 1 to 200 printable characters")
	ErrPauseForbidden = errors.New("state: pausing is forbidden by policy (allow_pause: false)")
	ErrPauseCooldown  = errors.New("state: a pause ended less than 10 minutes ago (pause_cooldown: true)")
	ErrPauseActive    = errors.New("state: a pause is already active")
	ErrPauseStore     = errors.New("state: state/pause.json is unreadable or invalid")
)

// Pause is the document state/pause.json (guard-runtime §12.4 item 3); the hook reads
// started_at and until.
type Pause struct {
	StartedAt time.Time `json:"started_at"`
	Until     time.Time `json:"until"`
	Reason    string    `json:"reason"`
}

// pauseEnded is state/pause-ended.json: when the last pause ended, for pause_cooldown.
type pauseEnded struct {
	EndedAt time.Time `json:"ended_at"`
}

// PauseEventFunc records guard.paused (endedBy empty) or guard.resumed.
type PauseEventFunc func(ctx context.Context, typ string, p Pause, endedBy string) error

// PauseSettings are the effective pause settings over every layer.
type PauseSettings struct {
	AllowPause    bool
	PauseCooldown bool
}

// PauseSettingsOf returns allow_pause as the AND and pause_cooldown as the OR over the layers
// (guard-runtime §12.4 item 2, decision W5-32). A layer that does not parse is an error.
func PauseSettingsOf(layers []policy.Input) (PauseSettings, error) {
	s := PauseSettings{AllowPause: true}
	for _, in := range layers {
		d, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return PauseSettings{}, err
		}
		if st := d.Settings; st != nil {
			s.AllowPause = s.AllowPause && (st.AllowPause == nil || *st.AllowPause)
			s.PauseCooldown = s.PauseCooldown || st.PauseCooldown != nil && *st.PauseCooldown
		}
	}
	return s, nil
}

// ParsePauseDuration parses --for: a Go duration from 1m to 60m.
func ParsePauseDuration(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < MinPause || d > MaxPause {
		return 0, ErrPauseArgs
	}
	return d, nil
}

// PauseStore is $SECRUNA_HOME/state/pause.json. Home is absolute; Now is required; Log is
// required to start or end a pause.
type PauseStore struct {
	Home string
	Now  func() time.Time
	Log  PauseEventFunc
}

func (s PauseStore) path(name string) string { return filepath.Join(s.Home, "state", name) }

// read returns the pause file; absent is false, anything invalid ErrPauseStore.
func (s PauseStore) read(ctx context.Context) (Pause, bool, error) {
	data, ok, err := readBounded(ctx, s.path("pause.json"), 4096)
	if err != nil {
		return Pause{}, false, ErrPauseStore
	} else if !ok {
		return Pause{}, false, nil
	}
	var p Pause
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(&struct{}{}) != io.EOF || p.StartedAt.IsZero() ||
		!p.Until.After(p.StartedAt) || p.Until.Sub(p.StartedAt) > MaxPause {
		return Pause{}, false, ErrPauseStore
	}
	return p, true, nil
}

// Active reports the pause in force now. The first process that sees an expired pause deletes
// the file and logs guard.resumed with ended_by: expiry (§12.4 item 5). An invalid file, or one
// that starts in the future, is not a pause. A store without Log (a reader such as guard status)
// reports an expired pause as none and leaves the file for a process that can log its end.
func (s PauseStore) Active(ctx context.Context) (Pause, bool, error) {
	p, ok, err := s.read(ctx)
	if err != nil || !ok {
		return Pause{}, false, err
	}
	inForce, err := p.inForce(s.Now())
	if err != nil {
		return Pause{}, false, err
	}
	if inForce {
		return p, true, nil
	}
	if s.Log == nil {
		return Pause{}, false, nil
	}
	_, err = s.finish(ctx, p, p.Until, EndedByExpiry)
	return Pause{}, false, err
}

// inForce reports whether p applies at now; a pause that starts in the future is an error.
func (p Pause) inForce(now time.Time) (bool, error) {
	if now.Before(p.StartedAt) {
		return false, ErrPauseStore
	}
	return now.Before(p.Until), nil
}

// lock serialises the changes of the pause files across processes. The caller releases it.
func (s PauseStore) lock(ctx context.Context) (*fslock.Lock, error) {
	lock, err := fslock.Acquire(ctx, s.path("pause.lock"), fslock.Options{})
	if err != nil {
		return nil, ErrPauseStore
	}
	return lock, nil
}

// finish ends p after a recheck under the lock; true when this call ended it.
// A reader of an already-ended pause logs nothing; an observed replacement is refused.
func (s PauseStore) finish(ctx context.Context, p Pause, at time.Time, endedBy string) (bool, error) {
	if s.Log == nil {
		return false, ErrPauseStore
	}
	lock, err := s.lock(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = lock.Release() }()
	current, present, err := s.read(ctx)
	if err != nil || !present {
		return false, err
	}
	if !current.StartedAt.Equal(p.StartedAt) || !current.Until.Equal(p.Until) || current.Reason != p.Reason {
		return false, ErrPauseStore
	}
	return s.finishLocked(ctx, p, at, endedBy)
}

// finishLocked records the end of p for the cooldown, deletes the pause and logs guard.resumed.
// When the end cannot be recorded, an expired pause (not in force) keeps its file, so that a
// later process records and logs its end; a pause ended by command is deleted and logged all the
// same, because the person asked for enforcement, and the error is returned.
func (s PauseStore) finishLocked(ctx context.Context, p Pause, at time.Time, endedBy string) (bool, error) {
	data, err := json.Marshal(pauseEnded{EndedAt: at.UTC()})
	if err != nil {
		return false, ErrPauseStore
	}
	recordErr := atomicWrite(ctx, s.path("pause-ended.json"), data)
	if recordErr != nil && endedBy == EndedByExpiry {
		return false, ErrPauseStore
	}
	if err := os.Remove(s.path("pause.json")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, ErrPauseStore
	}
	if err := s.Log(ctx, EventResumed, p, endedBy); err != nil {
		return true, err
	}
	if recordErr != nil {
		return true, ErrPauseStore
	}
	return true, nil
}

// Start logs guard.paused for a pause of d with reason (redacted) after the checks of §12.4
// items 1 and 2, and only then writes it, so an interrupted Start leaves at most an event
// without a pause, never a pause without its event. A pause that cannot be logged is not
// written; one that cannot be written after its event is not in force (fail closed). The checks,
// the event and the write are one step under the lock: of two concurrent calls one succeeds.
func (s PauseStore) Start(ctx context.Context, d time.Duration, reason string, set PauseSettings) (Pause, error) {
	trimmed := strings.TrimSpace(reason)
	if d < MinPause || d > MaxPause || trimmed == "" || utf8.RuneCountInString(reason) > MaxPauseReason ||
		!utf8.ValidString(reason) || strings.ContainsFunc(reason, unicode.IsControl) {
		return Pause{}, ErrPauseArgs
	}
	if !set.AllowPause {
		return Pause{}, ErrPauseForbidden
	}
	if s.Log == nil {
		return Pause{}, ErrPauseStore
	}
	if os.MkdirAll(s.path(""), 0o700) != nil {
		return Pause{}, ErrPauseStore
	}
	lock, err := s.lock(ctx)
	if err != nil {
		return Pause{}, err
	}
	defer func() { _ = lock.Release() }()
	last, present, err := s.read(ctx)
	if err != nil {
		return Pause{}, err
	}
	now := s.Now().UTC()
	if present {
		switch inForce, err := last.inForce(now); {
		case err != nil:
			return Pause{}, err
		case inForce:
			return Pause{}, ErrPauseActive
		}
		if _, err := s.finishLocked(ctx, last, last.Until, EndedByExpiry); err != nil {
			return Pause{}, err
		}
	}
	if set.PauseCooldown {
		data, ok, err := readBounded(ctx, s.path("pause-ended.json"), 4096)
		var ended pauseEnded
		if err != nil || ok && json.Unmarshal(data, &ended) != nil {
			return Pause{}, ErrPauseStore
		}
		if ok && now.Sub(ended.EndedAt) < PauseCooldown {
			return Pause{}, ErrPauseCooldown
		}
	}
	p := Pause{StartedAt: now, Until: now.Add(d), Reason: secrets.Redact(trimmed)}
	data, err := json.Marshal(p)
	if err != nil {
		return Pause{}, ErrPauseStore
	}
	if err := s.Log(ctx, EventPaused, p, ""); err != nil {
		return Pause{}, err
	}
	if atomicWrite(ctx, s.path("pause.json"), append(data, '\n')) != nil {
		return Pause{}, ErrPauseStore
	}
	return p, nil
}

// End ends an active pause: it deletes the file and logs guard.resumed with ended_by: command.
// False when no pause was active (an expired one is ended by expiry). True with an error means
// that the pause is over but its event or its cooldown record could not be written.
func (s PauseStore) End(ctx context.Context) (bool, error) {
	p, ok, err := s.Active(ctx)
	if err != nil || !ok {
		return false, err
	}
	return s.finish(ctx, p, s.Now(), EndedByCommand)
}
