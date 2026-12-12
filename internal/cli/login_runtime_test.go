// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
	"github.com/secruna/secruna/pkg/event"
)

func loginDeviceFixture(t *testing.T) controlclient.Device {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pins := `{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-bundle-1","alg":"ed25519","purpose":"bundle","public_key":"` + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) + `","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}`
	return controlclient.Device{Schema: "secruna.device/v1", DeviceID: "dev_00000000000000000000000001", OrgID: "org_00000000000000000000000001", ControlURL: "https://example.com", KeyStorage: "file", Label: "custom-label", Keyset: json.RawMessage(pins), SyncTimer: "declined"}
}

func TestLoginTimerAndForegroundSync(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		decline, failInstall bool
		timer                string
	}{
		{"declined", true, false, "declined"}, {"installed", false, false, "installed"}, {"unavailable", false, true, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv(keychain.EnvStorage, "file")
			installed, synced := false, false
			device := loginDeviceFixture(t)
			ops := loginOperations{
				facts:  func(context.Context) (string, []controlclient.LoginClient) { return "unknown", nil },
				policy: func(context.Context) string { return "" },
				newKey: func() (ed25519.PrivateKey, error) { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), nil },
				login: func(ctx context.Context, cfg controlclient.LoginConfig) (controlclient.Device, error) {
					if cfg.Label != "custom-label" {
						t.Fatal("label lost")
					}
					if _, _, err := keychain.Load(ctx, keychain.PurposeSync, keychain.Options{Home: home, Account: keychain.AccountPending}); err != nil {
						t.Fatal("key not stored before start", err)
					}
					return device, nil
				},
				install: func(context.Context, string) error {
					installed = true
					if tc.failInstall {
						return errors.New("unavailable")
					}
					return nil
				},
				sync: func(ctx context.Context, args []string, _, _ io.Writer, _ Build) int {
					synced = true
					if !reflect.DeepEqual(args, []string{"sync", "--reason", "login"}) {
						t.Fatalf("sync arguments: %v", args)
					}
					got, err := controlclient.ReadDevice(ctx, home)
					if err != nil || got.SyncTimer != tc.timer {
						t.Fatalf("persist before sync: %s %v", got.SyncTimer, err)
					}
					return ExitOK
				},
			}
			// --yes answers the sync question of the wizard; --no-timer still declines it.
			var terminal bytes.Buffer
			code := loginWith(t.Context(), loginFlags{origin: device.ControlURL, label: device.Label, noTimer: tc.decline, yes: true}, home, &terminal, io.Discard, io.Discard, Build{Version: "0.1.0"}, ops)
			if code != ExitOK || !synced || installed == tc.decline {
				t.Fatalf("login result: %d install=%t sync=%t", code, installed, synced)
			}
			if !bytes.Contains(terminal.Bytes(), []byte("To send your first Guard event")) {
				t.Errorf("missing first-event hint: %s", terminal.String())
			}
			raw, err := deviceStatusJSON([]byte(`{"policy":{"source":"local"}}`), tc.timer)
			if err != nil {
				t.Fatal(err)
			}
			var status struct {
				Policy struct {
					SyncTimer string `json:"sync_timer"`
				} `json:"policy"`
			}
			if err = json.Unmarshal(raw, &status); err != nil || status.Policy.SyncTimer != tc.timer {
				t.Fatal("status timer lost", err)
			}
		})
	}
}

func TestLoginRefusedRefreshPreservesPinsAndBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv(keychain.EnvStorage, "file")
	device := loginDeviceFixture(t)
	if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	if _, err := keychain.Store(t.Context(), keychain.Options{Home: home, Account: device.DeviceID}, key); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(home, "control/bundle.json")
	if err := os.WriteFile(bundle, []byte(`{"unchanged":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(home, "control/device.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The refused result carries other pins: only the refusal, not an empty device,
	// may keep the CLI from saving them.
	replaced := device
	replaced.Keyset = json.RawMessage(`{"schema":"secruna.keyset/v1","keys":[]}`)
	ops := loginOperations{
		facts: func(context.Context) (string, []controlclient.LoginClient) { return "unknown", nil },
		login: func(context.Context, controlclient.LoginConfig) (controlclient.Device, error) {
			return replaced, errors.New("refused")
		},
	}
	code := loginWith(t.Context(), loginFlags{origin: device.ControlURL, refresh: true}, home, &bytes.Buffer{}, io.Discard, io.Discard, Build{Version: "0.1.0"}, ops)
	if code != ExitInternal {
		t.Fatalf("refusal exit %d", code)
	}
	after, err := os.ReadFile(filepath.Join(home, "control/device.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("pins changed on refusal", err)
	}
	raw, err := os.ReadFile(bundle)
	if err != nil || string(raw) != `{"unchanged":true}` {
		t.Fatal("bundle changed on refusal", err)
	}
}

func TestLogoutTimerFailureDoesNotRevoke(t *testing.T) {
	home := t.TempDir()
	device := loginDeviceFixture(t)
	device.SyncTimer = "installed"
	if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
		t.Fatal(err)
	}
	sent := false
	ops := logoutOperations{
		send: func(context.Context, string, controlclient.Request) error { sent = true; return nil },
		state: func(context.Context) (controlclient.DeviceState, error) {
			return controlclient.DeviceState{Logout: true}, nil
		},
		removeTimer: func(context.Context) error { return errors.New("job unavailable") },
		deleteKey:   func(context.Context) error { t.Fatal("key deleted before retryable failure"); return nil },
	}
	if err := logoutWith(t.Context(), home, device, ops); err == nil {
		t.Fatal("timer failure hidden")
	}
	if sent {
		t.Fatal("remote logout stranded local credentials")
	}
	if _, err := controlclient.ReadDevice(t.Context(), home); err != nil {
		t.Fatal("retry state lost", err)
	}
}

func TestLogoutCleansFileKeyAndPreservesLocalPolicy(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	t.Setenv(keychain.EnvStorage, "file")
	device := loginDeviceFixture(t)
	if err := controlclient.SaveDevice(t.Context(), home, device); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	// File storage has one path irrespective of the pending/device account.
	if _, err := keychain.Store(t.Context(), keychain.Options{Home: home, Account: keychain.AccountPending}, key); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"control/bundle.json", "control/membership.json"} {
		if err := os.WriteFile(filepath.Join(home, path), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("version: 1\nname: acme\nmode: enforce\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "state/approvals"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "state/approvals/pending.json"), []byte(`{"request_id":"apr_00000000000000000000000001"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls []string
	before := statusPolicy(t.Context(), home)
	ops := logoutOperations{
		send: func(_ context.Context, path string, body controlclient.Request) error {
			calls = append(calls, path)
			switch value := body.(type) {
			case controlclient.ApprovalCancel:
				if value.Reason != "device_logout" {
					t.Fatal("wrong cancellation reason")
				}
			case controlclient.DeviceState:
				if !value.Logout || value.SyncTimer != "declined" {
					t.Fatal("logout report lost intent or timer")
				}
			default:
				t.Fatal("unexpected logout request")
			}
			return nil
		},
		state: func(context.Context) (controlclient.DeviceState, error) {
			return controlclient.DeviceState{Logout: true, SyncTimer: "declined"}, nil
		},
		deleteKey: func(ctx context.Context) error {
			calls = append(calls, "delete-key")
			return keychain.Delete(ctx, keychain.Options{Home: home, Account: device.DeviceID})
		},
		record: func(_ context.Context, update event.PolicyUpdate) error {
			calls = append(calls, "policy-local")
			if update.Source != "local" || update.PolicyHash != before.PolicyHash {
				t.Fatal("wrong policy event")
			}
			return nil
		},
	}
	if err := logoutWith(t.Context(), home, device, ops); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"/v1/device/approvals/apr_00000000000000000000000001/cancel", "/v1/device/state", "delete-key", "policy-local"}) {
		t.Fatalf("logout order: %v", calls)
	}
	for _, path := range []string{"control/device.key", "control/device.json", "control/bundle.json", "control/membership.json"} {
		if _, err := os.Stat(filepath.Join(home, path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local state survived: %s %v", path, err)
		}
	}
	after := statusPolicy(t.Context(), home)
	if after.LastError != nil || after.Source != "local" || after.Mode != "enforce" || after.PolicyHash != before.PolicyHash {
		t.Fatal("local enforcement lost")
	}
}
