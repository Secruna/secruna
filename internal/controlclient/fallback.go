// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
)

// Runtime fallback of policy-language C.5 rule 9: the failure kinds that count (guard-runtime §9.2), the
// rejection value the device reports, and the files it keeps.
const (
	FailureEvaluatorPanic   = "evaluator_panic"
	FailureDeadlineExceeded = "deadline_exceeded"
	RejectionRuntimeFailure = "runtime_failure"
	previousBundleFile      = "control/bundle.previous.dsse.json"
	runtimeFailuresFile     = "state/runtime-failures.json"
	runtimeFailuresLock     = "state/runtime-failures.lock"
	fallbackThreshold       = 3
	fallbackWindow          = 24 * time.Hour
)

// FallbackConfig injects what the runtime fallback needs: the home, the clock, the event log, and the
// compiler that returns the policy_hash of the effective policy for a held bundle (as in SyncConfig).
type FallbackConfig struct {
	Home    string
	Now     func() time.Time
	Log     func(context.Context, func(event.Envelope) (event.Record, error)) error
	Compile func(context.Context, Held) (string, error)
}

// runtimeFailures is state/runtime-failures.json.
type runtimeFailures struct {
	PolicyHash            string `json:"policy_hash"`
	Count                 int    `json:"count"`
	RejectedBundleVersion int64  `json:"rejected_bundle_version,omitempty"`
	// BundleReceivedAt is when sync accepted the held bundle. bundle_fetched_at in state/sync.json is refreshed
	// by every 304 check, so it cannot bound the 24-hour window.
	BundleReceivedAt string `json:"bundle_received_at,omitempty"`
}

// RecordEvaluation records the outcome of one evaluation under policyHash: failure is "" for a success, or the
// failure kind. Consecutive evaluator_panic or deadline_exceeded failures are counted per policy_hash; a success
// resets the count; other kinds neither count nor reset. At the third failure, when the held bundle was received
// less than 24 hours ago and a previous verified bundle exists, the previous bundle replaces the held one, the
// effective policy is recompiled, the rejected version is recorded and guard.bundle.rejected is logged with
// runtime_failure; RecordEvaluation then returns true. Otherwise the failure rule of guard-runtime §9 applies.
// Hook processes may call it at the same time. While a sync runs nothing is reverted: the count is kept, and the
// next failure after the sync reverts.
func RecordEvaluation(ctx context.Context, cfg FallbackConfig, policyHash, failure string) (bool, error) {
	if cfg.Home == "" || cfg.Now == nil || cfg.Log == nil || cfg.Compile == nil {
		return false, errors.New("controlclient: invalid fallback configuration")
	}
	// Read without the lock first: a success with nothing to reset, the usual call, takes no lock.
	f, err := readFailures(ctx, cfg.Home)
	if err != nil {
		return false, err
	}
	switch failure {
	case FailureEvaluatorPanic, FailureDeadlineExceeded:
	case "":
		if f.Count == 0 {
			return false, nil
		}
	default:
		return false, nil
	}
	reverted := false
	err = updateFailures(ctx, cfg.Home, func(f *runtimeFailures) error {
		if f.PolicyHash != policyHash || failure == "" {
			f.PolicyHash, f.Count = policyHash, 0
		}
		if failure == "" {
			return nil
		}
		f.Count++
		if f.Count < fallbackThreshold {
			return nil
		}
		var err error
		reverted, err = revertUnlessSyncing(ctx, cfg, f)
		return err
	})
	return reverted, err
}

// revertUnlessSyncing runs revert under state/sync.lock, because a sync writes the same bundle files and, at its
// end, the state/sync.json it read at its start. It does not wait for a running sync.
func revertUnlessSyncing(ctx context.Context, cfg FallbackConfig, f *runtimeFailures) (reverted bool, err error) {
	lock, err := acquireSync(ctx, cfg.Home)
	if errors.Is(err, fslock.ErrTimeout) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("controlclient: sync lock unavailable")
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	return revert(ctx, cfg, f)
}

// revert switches the device to the previous verified bundle when the rule allows it. The previous bundle is
// verified against the pinned key set and compiled before anything is replaced: when it fails, the held bundle,
// its state and the previous-bundle file stay as they are.
func revert(ctx context.Context, cfg FallbackConfig, f *runtimeFailures) (bool, error) {
	held, err := ReadHeld(ctx, cfg.Home)
	if err != nil || held.Bundle == nil {
		return false, err
	}
	// An absent or unreadable reception time never allows the revert.
	received, err := time.Parse(time.RFC3339Nano, f.BundleReceivedAt)
	if err != nil || cfg.Now().Sub(received) >= fallbackWindow {
		return false, nil
	}
	previous, err := readFile(ctx, cfg.Home, previousBundleFile)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rejected := held.Bundle.BundleVersion
	now, err := readHeld(ctx, cfg.Home, previousBundleFile)
	if err != nil || now.Bundle == nil || now.Bundle.BundleVersion >= rejected {
		return false, errors.New("controlclient: previous bundle not verified")
	}
	hash, err := cfg.Compile(ctx, now)
	if err != nil {
		return false, errors.New("controlclient: previous bundle does not compile")
	}
	if err = writeFile(ctx, cfg.Home, bundleFile, previous); err != nil {
		return false, err
	}
	// The previous bundle is now the held one; it is not a fallback for itself.
	if err = removeFile(cfg.Home, previousBundleFile); err != nil {
		return false, err
	}
	f.PolicyHash, f.Count, f.RejectedBundleVersion, f.BundleReceivedAt = hash, 0, rejected, ""
	state, err := readState(ctx, cfg.Home, "state/sync.json", true)
	if err != nil {
		return false, err
	}
	for k, v := range map[string]any{"policy_hash": hash, "bundle_etag": "", "last_error": "bundle rejected: " + RejectionRuntimeFailure} {
		if state[k], err = json.Marshal(v); err != nil {
			return false, err
		}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return false, err
	}
	if err = writeFile(ctx, cfg.Home, "state/sync.json", data); err != nil {
		return false, err
	}
	return true, cfg.Log(ctx, func(env event.Envelope) (event.Record, error) {
		return event.NewBundleRejected(env, RejectionRuntimeFailure, int(rejected))
	})
}

// keepPrevious copies the held bundle to the previous-bundle file before a higher version replaces it.
func keepPrevious(ctx context.Context, home string) error {
	data, err := readFile(ctx, home, bundleFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeFile(ctx, home, previousBundleFile, data)
}

// markReceived records when sync accepted a new, higher held bundle, which starts its 24-hour fallback window.
// The runtime rejection ends there: sync admits only versions above the rejected one, and the version floor of
// the held bundle now refuses the rejected version. Failures under the replaced bundle do not count against it.
func markReceived(ctx context.Context, home string, now time.Time) error {
	return updateFailures(ctx, home, func(f *runtimeFailures) error {
		f.BundleReceivedAt, f.RejectedBundleVersion, f.Count = now.UTC().Format(time.RFC3339Nano), 0, 0
		return nil
	})
}

// runtimeRejected reports whether version is at or below the bundle version rejected at runtime: sync accepts
// only a higher version.
func runtimeRejected(ctx context.Context, home string, version int64) (bool, error) {
	f, err := readFailures(ctx, home)
	return f.RejectedBundleVersion > 0 && version <= f.RejectedBundleVersion, err
}

// reportRuntimeFailure adds the failure count and the rejected version to the device-state report. It sets
// last_error only when the report carries no other error, which it never replaces.
func reportRuntimeFailure(ctx context.Context, home string, s *DeviceState) error {
	f, err := readFailures(ctx, home)
	if err != nil || (f.Count == 0 && f.RejectedBundleVersion == 0) {
		return err
	}
	raw, err := json.Marshal(map[string]int64{"count": int64(f.Count), "rejected_bundle_version": f.RejectedBundleVersion})
	if err == nil {
		err = json.Unmarshal(raw, &s.Policy.RuntimeFailure)
	}
	if f.RejectedBundleVersion > 0 && s.Policy.LastError == nil {
		s.Policy.LastError = ptr("bundle rejected: " + RejectionRuntimeFailure)
	}
	return err
}

// updateFailures changes the failure state under its lock, so that processes running at the same time lose no
// update. The state is written also when change fails: a failed revert keeps the count. A sync takes this lock while
// it holds state/sync.lock; the holder of this lock only tries state/sync.lock, so neither waits for the other.
func updateFailures(ctx context.Context, home string, change func(*runtimeFailures) error) (err error) {
	if err = os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
		return errors.New("controlclient: state directory unavailable")
	}
	lock, err := fslock.Acquire(ctx, filepath.Join(home, runtimeFailuresLock), fslock.Options{})
	if err != nil {
		return errors.New("controlclient: runtime failure lock unavailable")
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	f, err := readFailures(ctx, home)
	if err != nil {
		return err
	}
	changeErr := change(&f)
	return errors.Join(changeErr, writeFailures(ctx, home, f))
}

func readFailures(ctx context.Context, home string) (runtimeFailures, error) {
	var f runtimeFailures
	raw, err := readState(ctx, home, runtimeFailuresFile, true)
	if err != nil {
		return f, err
	}
	if b, e := json.Marshal(raw); e != nil || json.Unmarshal(b, &f) != nil || f.Count < 0 {
		return runtimeFailures{}, errors.New("controlclient: invalid runtime failure state")
	}
	return f, nil
}

func writeFailures(ctx context.Context, home string, f runtimeFailures) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFile(ctx, home, runtimeFailuresFile, data)
}

func removeFile(home, name string) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	if err = root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("controlclient: state removal failed")
	}
	return nil
}
