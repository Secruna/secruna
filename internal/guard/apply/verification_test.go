// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// TestApplyRecordsVerification: §11.1 step 10. The verification runs when the manifest is in place, its status is
// recorded at the same revision, anything but ok is a warning with the remedy and undoes nothing, a status outside
// the schema is not_verifiable, and guard.applied carries the hash of the manifest that stays on disk.
func TestApplyRecordsVerification(t *testing.T) {
	const remedy = "round_trip: wrong answer; re-run secruna guard apply"
	for _, tc := range []struct {
		name    string
		given   Verification
		status  string
		warning string
	}{
		{"ok", Verification{Status: "ok"}, "ok", ""},
		{"failed", Verification{Status: "round_trip_failed", Notes: []string{remedy}}, "round_trip_failed", "warning: claude-code: verification round_trip_failed: " + remedy + "\n"},
		{"unknown status", Verification{Status: "passed"}, "not_verifiable", "warning: claude-code: verification not_verifiable: "},
		{"no status", Verification{}, "not_verifiable", "warning: claude-code: verification not_verifiable: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			original := readFile(t, f.settings)
			opt := f.options()
			var calls int
			opt.Verify = func(_ context.Context, p InstallPlan) Verification {
				calls++
				if p.Client != "claude-code" {
					t.Errorf("verified %q", p.Client)
				}
				if _, err := os.Stat(f.manifestPath()); err != nil {
					t.Errorf("verified before the manifest was written: %v", err)
				}
				return tc.given
			}
			var logged string
			opt.Log = func(_ context.Context, a event.Applied) error {
				logged = a.ManifestSHA256
				return nil
			}
			res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
			if err != nil || calls != 1 {
				t.Fatalf("Apply: %v after %d verifications; want success after 1", err, calls)
			}
			if string(readFile(t, f.settings)) == string(original) {
				t.Error("the verification undid the apply")
			}
			disk := readFile(t, f.manifestPath())
			if diff := cmp.Diff(string(disk), string(res.Manifest)); diff != "" {
				t.Errorf("the returned manifest is not the one on disk (-disk +returned):\n%s", diff)
			}
			if logged != "sha256:"+sha256Hex(disk) {
				t.Errorf("guard.applied carries %s, not the hash of the manifest on disk", logged)
			}
			if err := schema.Validate("applied-v1", disk); err != nil {
				t.Errorf("manifest: %v", err)
			}
			var m Manifest
			if err := json.Unmarshal(disk, &m); err != nil {
				t.Fatal(err)
			}
			if v := m.Installs[0].Verification; m.Revision != 1 || v.Status != tc.status || v.CheckedAt != fixedNow().Format(timeLayout) {
				t.Errorf("revision %d, verification %+v; want revision 1 and %s", m.Revision, v, tc.status)
			}
			if tc.warning == "" && strings.Contains(res.Output, "warning: ") || !strings.Contains(res.Output, tc.warning) {
				t.Errorf("output, want the warning %q:\n%s", tc.warning, res.Output)
			}
		})
	}
}

// TestVerificationNotRecorded: when the verified manifest cannot be written, the manifest of the write step stays,
// which claims no verification, the client files stay applied and the output says so.
func TestVerificationNotRecorded(t *testing.T) {
	f := newFixture(t)
	original := readFile(t, f.settings)
	opt := f.options()
	opt.Verify = func(context.Context, InstallPlan) Verification { return Verification{Status: "ok"} }
	var writes int
	opt.fault = func(s, _ string) error {
		if s == stepManifest {
			if writes++; writes == 2 {
				return errInjected
			}
		}
		return nil
	}
	res, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
	if err != nil || writes != 2 {
		t.Fatalf("Apply: %v after %d manifest writes; want success after 2", err, writes)
	}
	if string(readFile(t, f.settings)) == string(original) {
		t.Error("the client file was restored")
	}
	var m Manifest
	disk := readFile(t, f.manifestPath())
	if err := json.Unmarshal(disk, &m); err != nil {
		t.Fatal(err)
	}
	if string(disk) != string(res.Manifest) || m.Installs[0].Verification.Status != "not_verifiable" {
		t.Errorf("verification %+v; want the first manifest, not_verifiable", m.Installs[0].Verification)
	}
	if !strings.Contains(res.Output, "warning: the verification could not be recorded") {
		t.Errorf("output lacks the warning:\n%s", res.Output)
	}
}

// TestDirectorySyncFailure: a failed directory fsync after the rename is reported as that, not as a failed
// validation, and restores the file; a failed validation names only the validation.
func TestDirectorySyncFailure(t *testing.T) {
	for step, want := range map[string]string{stepDirSync: "directory fsync: injected fault", stepValidate: "validation after write: injected fault"} {
		f := newFixture(t)
		original := readFile(t, f.settings)
		opt := f.options()
		opt.fault = func(s, _ string) error {
			if s == step {
				return errInjected
			}
			return nil
		}
		_, err := Apply(context.Background(), opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
		if !errors.Is(err, ErrRolledBack) || !strings.HasSuffix(err.Error(), f.settings+": "+want) {
			t.Errorf("%s: Apply error = %v; want ErrRolledBack ending in %q", step, err, want)
		}
		if string(readFile(t, f.settings)) != string(original) {
			t.Errorf("%s: settings not restored", step)
		}
	}
}

// TestCancelledApplyWritesNothing: a parse that cannot finish (here a cancelled context, on a loaded machine the
// parse budget) before the write or between the rename and the validation is a failed step: every client file
// holds its original bytes and there is no manifest.
func TestCancelledApplyWritesNothing(t *testing.T) {
	for _, at := range []string{"confirm", stepBackup, stepRename, stepValidate} {
		t.Run(at, func(t *testing.T) {
			f := newFixture(t)
			original := readFile(t, f.settings)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			opt := f.options()
			opt.Confirm = func(string) bool {
				if at == "confirm" {
					cancel()
				}
				return true
			}
			opt.fault = func(s, _ string) error {
				if s == at {
					cancel()
				}
				return nil
			}
			_, err := Apply(ctx, opt, []InstallPlan{f.claudePlan(t, policy.ModeEnforce, "2.1.327")})
			if !errors.Is(err, ErrRolledBack) {
				t.Errorf("Apply error = %v, want ErrRolledBack", err)
			}
			if diff := cmp.Diff(string(original), string(readFile(t, f.settings))); diff != "" {
				t.Errorf("settings changed (-before +after):\n%s", diff)
			}
			if _, err := os.Stat(f.manifestPath()); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("manifest after a failed apply: %v", err)
			}
			if left, _ := filepath.Glob(filepath.Join(f.cfg, "*.secruna-tmp-*")); len(left) != 0 {
				t.Errorf("temporary files left: %v", left)
			}
		})
	}
}

// recordingFile fails the named call and records every call.
type recordingFile struct {
	fail  string
	calls []string
}

func (r *recordingFile) call(name string) error {
	r.calls = append(r.calls, name)
	if name == r.fail {
		return errInjected
	}
	return nil
}
func (r *recordingFile) Write(b []byte) (int, error) { return len(b), r.call("write") }
func (r *recordingFile) Chmod(fs.FileMode) error     { return r.call("chmod") }
func (r *recordingFile) Sync() error                 { return r.call("sync") }
func (r *recordingFile) Close() error                { return r.call("close") }

// TestFillStopsAtFirstFailure: after a failed write, chmod or fsync of the temporary file only the close follows.
func TestFillStopsAtFirstFailure(t *testing.T) {
	all := []string{"write", "chmod", "sync", "close"}
	for i, step := range all {
		r := &recordingFile{fail: step}
		err := fill(r, []byte("{}"), 0o600)
		want := append(slices.Clone(all[:min(i+1, 3)]), "close")
		if !errors.Is(err, errInjected) || !slices.Equal(r.calls, want) {
			t.Errorf("failed %s: error %v, calls %v; want %v", step, err, r.calls, want)
		}
	}
	if r := (&recordingFile{}); fill(r, nil, 0o600) != nil || !slices.Equal(r.calls, all) {
		t.Errorf("no failure: calls %v, want %v", r.calls, all)
	}
}
