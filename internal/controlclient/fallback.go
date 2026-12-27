// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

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

// runtimeFailures is state/runtime-failures.json. A rejected version together with a reception time marks a revert
// that has not finished: sync clears the version when it accepts a bundle, and a finished revert clears the time.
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
// It first completes a revert that was interrupted and then returns true too, without counting this outcome, which
// belongs to the rejected bundle.
func RecordEvaluation(ctx context.Context, cfg FallbackConfig, policyHash, failure string) (bool, error) {
	if cfg.Home == "" || cfg.Now == nil || cfg.Log == nil || cfg.Compile == nil {
		return false, errors.New("controlclient: invalid fallback configuration")
	}
	if resumed, err := resumeRevert(ctx, cfg); err != nil || resumed {
		return resumed, err
	}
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
		f.PolicyHash, f.Count = policyHash, 0
		return false, writeFailures(ctx, cfg.Home, f)
	default:
		return false, nil
	}
	if f.PolicyHash != policyHash {
		f.PolicyHash, f.Count = policyHash, 0
	}
	f.Count++
	reverted := false
	var revertErr error
	if f.Count >= fallbackThreshold {
		reverted, revertErr = revert(ctx, cfg, &f)
	}
	// The count is kept also when the revert failed before it replaced the held bundle, which is unchanged then.
	return reverted, errors.Join(revertErr, writeFailures(ctx, cfg.Home, f))
}

// revert switches the device to the previous verified bundle when the rule allows it. The previous bundle is
// verified against the pinned key set and compiled before anything is replaced: when it fails, the held bundle,
// its state and the previous-bundle file stay as they are. The rejection is written first and the previous bundle is
// then renamed over the held one, so that a crash at any step leaves a state that resumeRevert completes.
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
	rejected := held.Bundle.BundleVersion
	now, err := readHeld(ctx, cfg.Home, previousBundleFile)
	if err != nil {
		return false, errors.New("controlclient: previous bundle not verified")
	}
	if now.Bundle == nil { // no previous bundle
		return false, nil
	}
	if now.Bundle.BundleVersion >= rejected {
		return false, errors.New("controlclient: previous bundle not verified")
	}
	hash, err := cfg.Compile(ctx, now)
	if err != nil {
		return false, errors.New("controlclient: previous bundle does not compile")
	}
	f.RejectedBundleVersion = rejected
	if err = writeFailures(ctx, cfg.Home, *f); err == nil {
		err = renameFile(cfg.Home, previousBundleFile, bundleFile)
	}
	if err != nil {
		f.RejectedBundleVersion = 0
		return false, err
	}
	return true, finishRevert(ctx, cfg, f, hash)
}

// finishRevert records the policy hash of the previous bundle, which is now the held one, logs the rejection and
// then clears the mark of the unfinished revert. A repeated call logs the rejection again, never loses it.
func finishRevert(ctx context.Context, cfg FallbackConfig, f *runtimeFailures, hash string) error {
	state, err := readState(ctx, cfg.Home, "state/sync.json", true)
	if err != nil {
		return err
	}
	for k, v := range map[string]any{"policy_hash": hash, "bundle_etag": "", "last_error": "bundle rejected: " + RejectionRuntimeFailure} {
		if state[k], err = json.Marshal(v); err != nil {
			return err
		}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err = writeFile(ctx, cfg.Home, "state/sync.json", data); err != nil {
		return err
	}
	if err = cfg.Log(ctx, func(env event.Envelope) (event.Record, error) {
		return event.NewBundleRejected(env, RejectionRuntimeFailure, int(f.RejectedBundleVersion))
	}); err != nil {
		return err
	}
	f.PolicyHash, f.Count, f.BundleReceivedAt = hash, 0, ""
	return writeFailures(ctx, cfg.Home, *f)
}

// resumeRevert completes a revert that was interrupted, and reports whether it did. When the held bundle was not
// replaced yet, only the mark is cleared: the version is still in force and its next failure reverts it.
func resumeRevert(ctx context.Context, cfg FallbackConfig) (bool, error) {
	f, err := readFailures(ctx, cfg.Home)
	if err != nil || f.RejectedBundleVersion == 0 || f.BundleReceivedAt == "" {
		return false, err
	}
	held, err := ReadHeld(ctx, cfg.Home)
	if err != nil || held.Bundle == nil {
		return false, err
	}
	if held.Bundle.BundleVersion >= f.RejectedBundleVersion {
		f.RejectedBundleVersion = 0
		return false, writeFailures(ctx, cfg.Home, f)
	}
	hash, err := cfg.Compile(ctx, held)
	if err != nil {
		return false, errors.New("controlclient: previous bundle does not compile")
	}
	return true, finishRevert(ctx, cfg, &f, hash)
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
// the held bundle now refuses the rejected version.
func markReceived(ctx context.Context, home string, now time.Time) error {
	f, err := readFailures(ctx, home)
	if err != nil {
		return err
	}
	f.BundleReceivedAt, f.RejectedBundleVersion = now.UTC().Format(time.RFC3339Nano), 0
	return writeFailures(ctx, home, f)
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

func renameFile(home, from, to string) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	if err = root.Rename(from, to); err != nil {
		return errors.New("controlclient: state replacement failed")
	}
	return nil
}
