// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/sign"
)

// settingsMembership is the membership of the shared vectors with the two organisation settings.
func settingsMembership(t *testing.T, upload string, guard bool) (keys json.RawMessage, vector []byte, m bundle.Membership) {
	t.Helper()
	keys, envelopes := syncVectorEnvelopes(t)
	var env struct {
		Payload []byte `json:"payload"`
	}
	if err := json.Unmarshal(envelopes["BV-04"], &env); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	m.Settings.ScanUpload, m.Settings.GuardRequired = upload, &guard
	return keys, envelopes["BV-04"], m
}

// setMembership replaces the held membership of home with one signed by the organisation's key.
func setMembership(t *testing.T, home, upload string, guard bool) {
	t.Helper()
	_, _, m := settingsMembership(t, upload, guard)
	statusWrite(t, filepath.Join(home, "control", "membership.dsse.json"), sealConformance(t, bundle.MembershipPayloadType, m))
}

// setChoiceMembership supplies verified settings for tests using loginDeviceFixture's identity and key set.
func setChoiceMembership(ctx context.Context, t *testing.T, home string, dev controlclient.Device) {
	t.Helper()
	_, _, m := settingsMembership(t, "user_choice", false)
	m.OrgID, m.DeviceID = dev.OrgID, dev.DeviceID
	// Valid at every fixed test clock: an expired membership holds back the scan queue (scanQueueDue).
	m.ValidUntil = "2099-01-01T00:00:00.000Z"
	payload, err := canon.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sign.NewEd25519Signer("acme-bundle-1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sign.Seal(ctx, signer, bundle.MembershipPayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	statusWrite(t, filepath.Join(home, "control", "membership.dsse.json"), env)
}

// forgeMembership replaces the held membership of home with the settings under the signature of another payload.
func forgeMembership(t *testing.T, home, upload string, guard bool) {
	t.Helper()
	_, vector, m := settingsMembership(t, upload, guard)
	payload, err := canon.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(vector, &env); err != nil {
		t.Fatal(err)
	}
	env["payload"], _ = json.Marshal(base64.StdEncoding.EncodeToString(payload))
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	statusWrite(t, filepath.Join(home, "control", "membership.dsse.json"), raw)
}

// enforcedHome enrols dir/.secruna as Alice of organisation acme with a verified membership that carries
// settings.scan_upload and settings.guard_required.
func enforcedHome(t *testing.T, dir, upload string, guard bool) string {
	t.Helper()
	keys, _, _ := settingsMembership(t, upload, guard)
	home := filepath.Join(dir, ".secruna")
	dev := loginDeviceFixture(t)
	dev.Keyset, dev.OrgID, dev.DeviceID, dev.OrgName, dev.User = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z", "acme", "Alice"
	if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
		t.Fatal(err)
	}
	setMembership(t, home, upload, guard)
	return home
}

// treeDigest is every file below dir with the hash of its content.
func treeDigest(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fsys := os.DirFS(dir)
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(fsys, path)
		out[path] = fmt.Sprintf("%x", sha256.Sum256(data))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	enforcedText = "uploads are enforced by your organisation acme"
	requiredText = "Guard is required by your organisation acme"
	unverified   = "the organisation's settings cannot be verified"
)

// TestScanEnforcedUpload: with a verified membership carrying enforced, secruna scan --no-upload exits 2 naming
// the organisation and still sends the result, and a plain scan uploads despite a stored off, with a warning;
// after user_choice the stored choice applies again (FR-4.21).
func TestScanEnforcedUpload(t *testing.T) {
	repo := uploadRepo(t)
	want, _ := scanWith(t, t.TempDir(), &fakeControl{}, time.Second, repo)
	dir := t.TempDir()
	home := enforcedHome(t, dir, "enforced", false)
	statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))

	// The refused opt-out does not take effect: the run exits 2 and its result is sent as for a plain scan.
	control := &fakeControl{}
	code, stderr := scanWith(t, dir, control, time.Second, "--no-upload", repo)
	if code != ExitUsage || !strings.Contains(stderr, "--no-upload is refused: "+enforcedText) || len(control.scans) != 1 {
		t.Fatalf("--no-upload under enforcement: exit %d, %d uploads, stderr %q", code, len(control.scans), stderr)
	}
	control = &fakeControl{}
	code, stderr = scanWith(t, dir, control, time.Second, repo)
	if code != want || len(control.scans) != 1 || !strings.Contains(stderr, "uploaded to acme") {
		t.Fatalf("plain scan under enforcement: exit %d (want %d), %d uploads, stderr %q", code, want, len(control.scans), stderr)
	}
	if !strings.Contains(stderr, "warning: control.scan_upload is off") || !strings.Contains(stderr, enforcedText) {
		t.Errorf("no warning that the stored off is ignored: %q", stderr)
	}

	setMembership(t, home, "user_choice", false)
	control = &fakeControl{}
	code, stderr = scanWith(t, dir, control, time.Second, repo)
	if code != want || len(control.scans) != 0 || !strings.Contains(stderr, "not uploaded: turned off (secruna config)") {
		t.Fatalf("after user_choice: exit %d, %d uploads, stderr %q", code, len(control.scans), stderr)
	}
	if code, stderr = scanWith(t, dir, control, time.Second, "--no-upload", repo); code != want || len(control.scans) != 0 {
		t.Fatalf("--no-upload after user_choice: exit %d, stderr %q", code, stderr)
	}
}

// TestConfigEnforcedUpload: under enforcement secruna config set control.scan_upload off exits 2 naming the
// organisation and writes nothing; the stored value is kept and applies again after user_choice.
func TestConfigEnforcedUpload(t *testing.T) {
	home := enforcedHome(t, statusHome(t), "user_choice", false)
	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "off"); code != ExitOK {
		t.Fatalf("config set under user_choice: exit %d: %s", code, stderr)
	}
	setMembership(t, home, "enforced", false)
	before := treeDigest(t, home)
	for _, args := range [][]string{{"set", "control.scan_upload", "off"}, {"set", "control.scan_upload", "on"}, {"unset", "control.scan_upload"}} {
		code, stdout, stderr := runCLI(t.Context(), t, append([]string{"config"}, args...)...)
		if code != ExitUsage || !strings.Contains(stderr, enforcedText) || stdout != "" {
			t.Errorf("config %v: exit %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
		t.Errorf("a refused change wrote a file (-before +after):\n%s", diff)
	}
	if code, stdout, _ := runCLI(t.Context(), t, "config", "get", "control.scan_upload"); code != ExitOK || stdout != "on (organisation)\n" {
		t.Errorf("config get under enforcement: exit %d, %q", code, stdout)
	}
	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "log.detail", "minimal"); code != ExitOK {
		t.Errorf("another key under enforcement: exit %d: %s", code, stderr)
	}
	setMembership(t, home, "user_choice", false)
	if code, stdout, _ := runCLI(t.Context(), t, "config", "get", "control.scan_upload"); code != ExitOK || stdout != "off (user)\n" {
		t.Errorf("config get after user_choice: exit %d, %q", code, stdout)
	}
}

// TestGuardRemoveRequired: with guard_required secruna guard remove exits 2 naming the organisation before
// anything is asked, and changes no file; without it the command goes on to the caller check.
func TestGuardRemoveRequired(t *testing.T) {
	dir := statusHome(t)
	home := enforcedHome(t, dir, "user_choice", true)
	statusWrite(t, filepath.Join(home, "applied.json"), []byte(`{"schema":"secruna.applied/v1","installs":[]}`))
	statusWrite(t, filepath.Join(dir, ".claude", "settings.json"), []byte("{\n  \"hooks\": {}\n}\n"))
	before := treeDigest(t, dir)
	for _, args := range [][]string{nil, {"--client", "claude-code", "--scope", "user"}, {"--scope", "project"}, {"--client", "cursor", "--scope", "project", "--yes"}, {"--yes"}} {
		term := &scriptTerm{answers: []string{"{code}"}}
		var stdout, stderr bytes.Buffer
		code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(term, true), false), args, &stdout, &stderr)
		if code != ExitUsage || !strings.Contains(stderr.String(), requiredText) || len(term.prompts) != 0 {
			t.Errorf("guard remove %v: exit %d, %d prompts, stderr %q", args, code, len(term.prompts), stderr.String())
		}
	}
	if diff := cmp.Diff(before, treeDigest(t, dir)); diff != "" {
		t.Errorf("a refused remove changed a file (-before +after):\n%s", diff)
	}

	setMembership(t, home, "user_choice", false)
	term := &scriptTerm{}
	var stdout, stderr bytes.Buffer
	RunGuardRemove(withCaller(t.Context(), scriptedPerson(term, true), false), nil, &stdout, &stderr)
	if strings.Contains(stderr.String(), "your organisation") || len(term.prompts) == 0 {
		t.Errorf("guard remove without the requirement did not reach the typed code: %q", stderr.String())
	}
}

// TestGuardPauseRequired: with guard_required secruna guard pause exits 2 naming the organisation and writes no
// pause; --end is not refused; without the requirement the pause starts.
func TestGuardPauseRequired(t *testing.T) {
	home := enforcedHome(t, statusHome(t), "user_choice", true)
	now := func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }
	store := state.PauseStore{Home: home, Now: now, Log: func(context.Context, string, state.Pause, string) error { return nil }}
	opts := guardPauseOptions{For: "15m", Reason: "bootstrap script", SystemPath: filepath.Join(t.TempDir(), "absent.yaml")}
	run := func(o guardPauseOptions) (int, string, *scriptTerm) {
		term := &scriptTerm{answers: []string{"{code}"}}
		var stdout, stderr bytes.Buffer
		code := guardPause(t.Context(), o, scriptedPerson(term, true), store, &stdout, &stderr)
		return code, stderr.String(), term
	}
	before := treeDigest(t, home)
	code, stderr, term := run(opts)
	if code != ExitUsage || !strings.Contains(stderr, requiredText) || len(term.prompts) != 0 {
		t.Fatalf("guard pause: exit %d, %d prompts, stderr %q", code, len(term.prompts), stderr)
	}
	if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
		t.Errorf("a refused pause wrote a file (-before +after):\n%s", diff)
	}
	if code, stderr, _ = run(guardPauseOptions{End: true}); code != ExitFindings || strings.Contains(stderr, "your organisation") {
		t.Errorf("guard pause --end: exit %d, stderr %q", code, stderr)
	}
	setMembership(t, home, "user_choice", false)
	if code, stderr, _ = run(opts); code != ExitOK {
		t.Errorf("guard pause without the requirement: exit %d, stderr %q", code, stderr)
	}
}

// TestStatusEnforced: secruna status and the doctor Control block show "enforced by your organisation" under
// enforcement, whatever config.yaml stores, and the developer's stored choice again after user_choice.
func TestStatusEnforced(t *testing.T) {
	home := enforcedHome(t, statusHome(t), "enforced", true)
	statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
	code, table, stderr := runCLI(t.Context(), t, "status")
	if code != ExitOK || !strings.Contains(table, "scan upload   enforced by your organisation") {
		t.Fatalf("status: exit %d\n%s%s", code, table, stderr)
	}
	code, doc, stderr := runCLI(t.Context(), t, "status", "--format", "json")
	if code != ExitOK || validateStatus([]byte(doc)) != nil {
		t.Fatalf("status --format json: exit %d\n%s%s", code, doc, stderr)
	}
	var got struct {
		ScanUpload statusUploadSetting `json:"scan_upload"`
	}
	if err := json.Unmarshal([]byte(doc), &got); err != nil {
		t.Fatal(err)
	}
	want := statusUploadSetting{Mode: "enforced", Source: "organisation", Summary: "enforced by your organisation"}
	if diff := cmp.Diff(want, got.ScanUpload); diff != "" {
		t.Errorf("scan_upload (-want +got):\n%s", diff)
	}
	if block := withStatusBlock(t.Context(), home, doctor.Result{}).Block; !slices.ContainsFunc(block, func(l string) bool { return strings.Contains(l, "enforced by your organisation") }) {
		t.Errorf("doctor Control block: %q", block)
	}
	setMembership(t, home, "user_choice", false)
	if _, table, _ = runCLI(t.Context(), t, "status"); !strings.Contains(table, "scan upload   off (your setting)") {
		t.Errorf("status after user_choice:\n%s", table)
	}
}

// TestLoginWizardOrganisationSettings: with guard_required and enforced uploads in the verified membership the
// wizard applies Guard to every detected client without a question, whatever --guard says, and informs about the
// uploads instead of asking; an opt-out is not written. Without them the same answers decline both.
func TestLoginWizardOrganisationSettings(t *testing.T) {
	detected := []controlclient.LoginClient{{Client: "claude-code", Version: "2.1.327"}, {Client: "cursor", Version: "1.7.0"}}
	for _, tc := range []struct {
		name     string
		enforced bool
		flags    loginFlags
		guard    string
		clients  []string
		upload   string
		prompts  int
	}{
		{"required, answers no", true, loginFlags{}, "applied", []string{"claude-code", "cursor"}, "on (organisation)", 1},
		{"required, flags decline", true, loginFlags{guard: "skip", guardClients: []string{"cursor"}, noScanUpload: true, noTimer: true}, "applied", []string{"cursor", "claude-code"}, "on (organisation)", 0},
		{"user choice, answers no", false, loginFlags{}, "declined", nil, "off (user)", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enforcedHome(t, statusHome(t), map[bool]string{true: "enforced", false: "user_choice"}[tc.enforced], tc.enforced)
			var applied []string
			ops := loginOperations{
				detect: func(context.Context) []controlclient.LoginClient { return detected },
				guard:  func(_ context.Context, _ string, clients []string) error { applied = clients; return nil },
			}
			term := &scriptTerm{answers: []string{"n", "n", "n"}}
			var errOut bytes.Buffer
			c, _, err := loginWizard(t.Context(), tc.flags, home, term, &errOut, "acme", ops)
			if err != nil {
				t.Fatal(err)
			}
			if c.Guard != tc.guard || !slices.Equal(applied, tc.clients) || len(term.prompts) != tc.prompts {
				t.Errorf("guard %s for %v after %d questions; want %s for %v after %d\nterminal:\n%s", c.Guard, applied, len(term.prompts), tc.guard, tc.clients, tc.prompts, term.written())
			}
			if code, stdout, _ := runCLI(t.Context(), t, "config", "get", "control.scan_upload"); code != ExitOK || stdout != tc.upload+"\n" {
				t.Errorf("control.scan_upload is %q, want %q", stdout, tc.upload)
			}
			if _, err := os.Stat(filepath.Join(home, "config.yaml")); tc.enforced && err == nil {
				t.Error("an opt-out was written under enforcement")
			}
			told := strings.Contains(term.written(), "required by your organisation acme") && strings.Contains(term.written(), "enforced by your organisation acme")
			if told != tc.enforced || tc.enforced && c.ScanUpload != "on" {
				t.Errorf("scan upload choice %s; terminal:\n%s", c.ScanUpload, term.written())
			}
		})
	}
}

// TestEnforcementNotVerified: a held membership that does not verify and carries enforced and guard_required
// forces no upload against the stored off, and refuses the scan and opt-outs until settings can be verified.
func TestEnforcementNotVerified(t *testing.T) {
	repo := uploadRepo(t)
	dir := statusHome(t)
	home := enforcedHome(t, dir, "user_choice", false)
	statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
	forgeMembership(t, home, "enforced", true)

	control := &fakeControl{}
	if code, stderr := scanWith(t, dir, control, time.Second, repo); code != ExitUsage || len(control.scans) != 0 || !strings.Contains(stderr, unverified) {
		t.Errorf("a forged enforced membership sent %d uploads: %q", len(control.scans), stderr)
	}
	if code, stderr := scanWith(t, dir, control, time.Second, "--no-upload", repo); code != ExitUsage || len(control.scans) != 0 || !strings.Contains(stderr, unverified) || strings.Contains(stderr, enforcedText) {
		t.Errorf("scan --no-upload: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "on"); code != ExitInternal || !strings.Contains(stderr, unverified) {
		t.Errorf("config set: exit %d, stderr %q", code, stderr)
	}
	var stdout, stderr bytes.Buffer
	if code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(&scriptTerm{}, true), false), nil, &stdout, &stderr); code != ExitUsage || !strings.Contains(stderr.String(), unverified) {
		t.Errorf("guard remove: exit %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	store := state.PauseStore{Home: home, Now: func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }}
	opts := guardPauseOptions{For: "15m", Reason: "bootstrap script", SystemPath: filepath.Join(t.TempDir(), "absent.yaml")}
	if code := guardPause(t.Context(), opts, scriptedPerson(&scriptTerm{}, true), store, &stdout, &stderr); code != ExitUsage || !strings.Contains(stderr.String(), unverified) {
		t.Errorf("guard pause: exit %d, stderr %q", code, stderr.String())
	}
	if code, out, _ := runCLI(t.Context(), t, "status"); code != ExitInternal || strings.Contains(out, "enforced") {
		t.Errorf("status: exit %d, stdout %q", code, out)
	}
}

func TestEnforcementMissingMembership(t *testing.T) {
	dir := statusHome(t)
	home := enforcedHome(t, dir, "enforced", true)
	if err := os.Remove(filepath.Join(home, "control", "membership.dsse.json")); err != nil {
		t.Fatal(err)
	}
	statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
	control := &fakeControl{}
	if code, stderr := scanWith(t, dir, control, time.Second, uploadRepo(t)); code != ExitUsage || len(control.scans) != 0 || !strings.Contains(stderr, unverified) {
		t.Errorf("scan without verifiable settings: exit %d, %d uploads, stderr %q", code, len(control.scans), stderr)
	}
	before := treeDigest(t, home)
	var stdout, stderr bytes.Buffer
	if code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(&scriptTerm{}, true), false), nil, &stdout, &stderr); code != ExitUsage || !strings.Contains(stderr.String(), unverified) {
		t.Errorf("guard remove: exit %d, stderr %q", code, stderr.String())
	}
	if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
		t.Errorf("refused remove changed files (-before +after):\n%s", diff)
	}
}

// TestEnforcementHeldAfterRetainedDamage: when the retained snapshot no longer verifies (garbage, or a payload
// under the signature of another document), the held membership that sync verified keeps the last verified settings: the scan uploads despite
// a stored off and guard remove stays refused.
func TestEnforcementHeldAfterRetainedDamage(t *testing.T) {
	for _, name := range []string{"garbage", "forged"} {
		t.Run(name, func(t *testing.T) {
			dir := statusHome(t)
			home := enforcedHome(t, dir, "enforced", true)
			held := filepath.Join(home, "control", "membership.dsse.json")
			good, err := os.ReadFile(held)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := filepath.Join(home, "control", "settings.dsse.json")
			if name == "garbage" {
				statusWrite(t, snapshot, []byte("{"))
			} else {
				// A user_choice payload under the signature of another document.
				forgeMembership(t, home, "user_choice", false)
				if err := os.Rename(held, snapshot); err != nil {
					t.Fatal(err)
				}
				statusWrite(t, held, good)
			}
			statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))

			control := &fakeControl{}
			if _, text := scanWith(t, dir, control, time.Second, uploadRepo(t)); len(control.scans) != 1 || !strings.Contains(text, enforcedText) {
				t.Errorf("scan sent %d uploads, stderr %q", len(control.scans), text)
			}
			before := treeDigest(t, home)
			var stdout, stderr bytes.Buffer
			if code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(&scriptTerm{}, true), false), nil, &stdout, &stderr); code != ExitUsage || !strings.Contains(stderr.String(), requiredText) {
				t.Errorf("guard remove: exit %d, stderr %q", code, stderr.String())
			}
			if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
				t.Errorf("refused remove changed files (-before +after):\n%s", diff)
			}
		})
	}
}

func TestEnforcementRetainedAfterHeldReplacement(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprint("missing=", missing), func(t *testing.T) {
			dir := statusHome(t)
			home := enforcedHome(t, dir, "enforced", true)
			// The signed snapshot that sync saves after accepting a membership.
			_, _, m := settingsMembership(t, "enforced", true)
			statusWrite(t, filepath.Join(home, "control", "settings.dsse.json"), sealConformance(t, bundle.MembershipPayloadType, m))
			statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
			if missing {
				if err := os.Remove(filepath.Join(home, "control", "membership.dsse.json")); err != nil {
					t.Fatal(err)
				}
			} else {
				forgeMembership(t, home, "user_choice", false)
			}
			before := treeDigest(t, home)
			var stdout, stderr bytes.Buffer
			code := RunGuardRemove(withCaller(t.Context(), scriptedPerson(&scriptTerm{}, true), false), nil, &stdout, &stderr)
			if code != ExitUsage || !strings.Contains(stderr.String(), requiredText) {
				t.Errorf("guard remove: exit %d, stderr %q", code, stderr.String())
			}
			stderr.Reset()
			store := state.PauseStore{Home: home, Now: func() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }}
			opts := guardPauseOptions{For: "15m", Reason: "bootstrap script", SystemPath: filepath.Join(t.TempDir(), "absent.yaml")}
			if code := guardPause(t.Context(), opts, scriptedPerson(&scriptTerm{}, true), store, &stdout, &stderr); code != ExitUsage || !strings.Contains(stderr.String(), requiredText) {
				t.Errorf("guard pause: exit %d, stderr %q", code, stderr.String())
			}
			if code, _, stderr := runCLI(t.Context(), t, "config", "set", "control.scan_upload", "off"); code != ExitUsage || !strings.Contains(stderr, enforcedText) {
				t.Errorf("config set: exit %d, stderr %q", code, stderr)
			}
			if diff := cmp.Diff(before, treeDigest(t, home)); diff != "" {
				t.Errorf("refused commands changed files (-before +after):\n%s", diff)
			}
			control := &fakeControl{}
			_, text := scanWith(t, dir, control, time.Second, uploadRepo(t))
			if len(control.scans) != 1 || !strings.Contains(text, enforcedText) {
				t.Errorf("scan sent %d uploads, stderr %q", len(control.scans), text)
			}
		})
	}
}

// TestEffectiveSettingsHeldCopyReplaced (property): for every pair of verified settings and every way the copies
// held on the device are replaced or removed (a lifting payload under another signature, a lifting document
// signed for another device, garbage, deletion), in the retained copy, the active copy or both, the effective
// setting the commands use is the last verified one, or not assessed with the scan and the opt-outs refused;
// never a lifted one.
func TestEffectiveSettingsHeldCopyReplaced(t *testing.T) {
	type held struct {
		upload string
		guard  bool
	}
	replace := map[string]func(t *testing.T, home, path string){
		"forged": func(t *testing.T, home, path string) {
			active := filepath.Join(home, "control", "membership.dsse.json")
			good, err := os.ReadFile(active)
			if err != nil {
				t.Fatal(err)
			}
			forgeMembership(t, home, "user_choice", false)
			forged, err := os.ReadFile(active)
			if err != nil {
				t.Fatal(err)
			}
			statusWrite(t, active, good)
			statusWrite(t, path, forged)
		},
		"another device": func(t *testing.T, _, path string) {
			_, _, m := settingsMembership(t, "user_choice", false)
			m.DeviceID = "dev_01jd3m9x7k2q4w8e6r5t1y0v9y"
			statusWrite(t, path, sealConformance(t, bundle.MembershipPayloadType, m))
		},
		"garbage": func(t *testing.T, _, path string) { statusWrite(t, path, []byte("{")) },
		"removed": func(t *testing.T, _, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
	}
	kinds := slices.Sorted(maps.Keys(replace))
	for _, h := range []held{{"user_choice", false}, {"enforced", false}, {"user_choice", true}, {"enforced", true}} {
		for _, kind := range kinds {
			for _, copies := range [][]string{{"settings.dsse.json"}, {"membership.dsse.json"}, {"settings.dsse.json", "membership.dsse.json"}} {
				name := fmt.Sprintf("%s guard=%v/%s %v", h.upload, h.guard, kind, copies)
				home := enforcedHome(t, statusHome(t), h.upload, h.guard)
				// The retained copy sync writes next to the active one.
				_, _, m := settingsMembership(t, h.upload, h.guard)
				statusWrite(t, filepath.Join(home, "control", "settings.dsse.json"), sealConformance(t, bundle.MembershipPayloadType, m))
				statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
				for _, c := range copies {
					replace[kind](t, home, filepath.Join(home, "control", c))
				}
				e := readEnforcement(t.Context(), home)
				plan := planUpload(t.Context(), uploadFlags{noUpload: true}, false, home)
				if len(copies) == 2 {
					// Nothing verifies: not assessed, and the scan, its opt-out and guard remove are refused.
					if !e.Unverified || !plan.Refused || plan.due() || e.guardRefusal() == "" {
						t.Errorf("%s: enforcement %+v, plan %+v", name, e, plan)
					}
					continue
				}
				if e.Unverified || e.Uploads != (h.upload == "enforced") || e.Guard != h.guard {
					t.Errorf("%s: effective settings %+v", name, e)
				}
				if h.upload == "enforced" && (!plan.Refused || plan.Mode != uploadEnforced) {
					t.Errorf("%s: --no-upload under enforcement planned %+v", name, plan)
				}
				if h.guard != (e.guardRefusal() != "") {
					t.Errorf("%s: guard refusal %q", name, e.guardRefusal())
				}
			}
		}
	}
}

// TestStatusStateMembersSettingsNotAssessed: without organisation settings that verify, the device-state report
// keeps its enrolment member and leaves scan_upload out (not assessed) instead of failing the whole report or
// reporting the stored choice as the effective one.
func TestStatusStateMembersSettingsNotAssessed(t *testing.T) {
	home := enforcedHome(t, statusHome(t), "enforced", true)
	statusWrite(t, filepath.Join(home, "config.yaml"), []byte("control:\n  scan_upload: off\n"))
	if err := os.Remove(filepath.Join(home, "control", "membership.dsse.json")); err != nil {
		t.Fatal(err)
	}
	var state controlclient.DeviceState
	if err := statusStateMembers(t.Context(), home, &state); err != nil || state.ScanUpload != nil || state.Enrolment == nil {
		t.Errorf("state members without verified settings: scan_upload %+v, enrolment %+v, %v", state.ScanUpload, state.Enrolment, err)
	}
	if code, out, _ := runCLI(t.Context(), t, "status"); code != ExitInternal || strings.Contains(out, "scan upload") {
		t.Errorf("status without verified settings: exit %d\n%s", code, out)
	}
}
