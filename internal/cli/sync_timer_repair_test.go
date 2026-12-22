// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
)

// TestSyncInstallTimerKeepsEnrolment: the repair rewrites only the scheduled job. The key and the
// enrolment stay; device.json changes only when the persisted choice was unavailable.
func TestSyncInstallTimerKeepsEnrolment(t *testing.T) {
	for _, tc := range []struct {
		persisted, want string
		failReinstall   bool
		code, calls     int
	}{
		{persisted: "installed", want: "installed", code: ExitOK, calls: 1},
		{persisted: "unavailable", want: "installed", code: ExitOK, calls: 1},
		{persisted: "declined", want: "declined", code: ExitUsage},
		{persisted: "installed", want: "installed", failReinstall: true, code: ExitInternal, calls: 1},
		{persisted: "unavailable", want: "unavailable", failReinstall: true, code: ExitInternal, calls: 1},
	} {
		t.Run(tc.persisted, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv(keychain.EnvStorage, "file")
			device := loginDeviceFixture(t)
			device.SyncTimer = tc.persisted
			choices := loginChoices{Guard: "apply", GuardClients: []string{"codex"}, ScanUpload: "off"}
			if err := saveDeviceChoices(device, home, choices); err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
			if _, err := keychain.Store(t.Context(), keychain.Options{Home: home, Account: device.DeviceID}, key); err != nil {
				t.Fatal(err)
			}
			keyBefore, err := os.ReadFile(filepath.Join(home, "control/device.key"))
			if err != nil {
				t.Fatal(err)
			}
			deviceBefore, err := os.ReadFile(filepath.Join(home, "control/device.json"))
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			var out, errOut bytes.Buffer
			code := syncInstallTimer(t.Context(), home, &out, &errOut, func(context.Context) error {
				calls++
				if tc.failReinstall {
					return errors.New("job operation failed")
				}
				return nil
			})
			if code != tc.code || calls != tc.calls {
				t.Fatalf("exit %d after %d reinstalls (want %d, %d); %s", code, calls, tc.code, tc.calls, errOut.String())
			}
			if keyAfter, err := os.ReadFile(filepath.Join(home, "control/device.key")); err != nil || !bytes.Equal(keyAfter, keyBefore) {
				t.Fatal("device key changed", err)
			}
			deviceAfter, err := os.ReadFile(filepath.Join(home, "control/device.json"))
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == tc.persisted && !bytes.Equal(deviceAfter, deviceBefore) {
				t.Fatalf("device.json changed:\n%s", deviceAfter)
			}
			got, err := controlclient.ReadDevice(t.Context(), home)
			if err != nil {
				t.Fatal(err)
			}
			if got.SyncTimer != tc.want || got.DeviceID != device.DeviceID || string(got.Keyset) != string(device.Keyset) {
				t.Fatalf("device record after repair: timer %q", got.SyncTimer)
			}
			var members struct {
				Choices loginChoices `json:"choices"`
			}
			if json.Unmarshal(deviceAfter, &members) != nil || members.Choices.ScanUpload != "off" || members.Choices.Guard != "apply" {
				t.Fatalf("login choices lost:\n%s", deviceAfter)
			}
			if info, err := os.Stat(filepath.Join(home, "control/device.json")); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("device.json mode", err)
			}
			if tc.code == ExitOK && !strings.Contains(out.String(), "Scheduled sync installed") {
				t.Fatalf("no confirmation: %q", out.String())
			}
		})
	}
}

func TestSyncInstallTimerRefusesUnenrolled(t *testing.T) {
	calls := 0
	var out, errOut bytes.Buffer
	code := syncInstallTimer(t.Context(), t.TempDir(), &out, &errOut, func(context.Context) error { calls++; return nil })
	if code != ExitUsage || calls != 0 || !strings.Contains(errOut.String(), "not enrolled") {
		t.Fatalf("unenrolled repair: exit %d, %d calls, %q", code, calls, errOut.String())
	}
}

func TestSyncInstallTimerFlagCombinations(t *testing.T) {
	for _, args := range [][]string{{"--install-timer", "--dry-run", "--show"}, {"--install-timer", "--background"}} {
		var out, errOut bytes.Buffer
		code := ExitOK
		command := newSync(t.Context(), &out, &errOut, Build{Version: "0.1.0"}, &code)
		command.SetArgs(append(args, "--home", t.TempDir()))
		if err := command.Execute(); err != nil {
			t.Fatal(err)
		}
		if code != ExitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
}
