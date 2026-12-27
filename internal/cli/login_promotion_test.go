// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/platform/keychain"
)

// memoryKeychain is an operating-system store in memory. It refuses writes for the account refuse and records
// whether the pending key was still present when another account was written.
type memoryKeychain struct {
	items       map[string]string
	refuse      string
	pendingKept bool
}

func (m *memoryKeychain) Set(_ context.Context, _, account, value string) error {
	if account != keychain.AccountPending {
		_, m.pendingKept = m.items[keychain.AccountPending]
	}
	if account == m.refuse {
		return errors.New("store refused")
	}
	m.items[account] = value
	return nil
}

func (m *memoryKeychain) Get(_ context.Context, _, account string) (string, error) {
	value, ok := m.items[account]
	if !ok {
		return "", keychain.ErrNotFound
	}
	return value, nil
}

func (m *memoryKeychain) Delete(_ context.Context, _, account string) error {
	if _, ok := m.items[account]; !ok {
		return keychain.ErrNotFound
	}
	delete(m.items, account)
	return nil
}

func promotionKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
}

func TestLoginKeyPromotion(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		refuse, blockFile, blockSave bool
		release                      error
		exit                         int
		storage, message             string
		released, enrolled, inStore  bool
	}{
		{name: "stored under the device", exit: ExitOK, storage: "os_keychain", enrolled: true, inStore: true},
		{name: "falls back to the file", refuse: true, exit: ExitOK, storage: "file", enrolled: true},
		{name: "store fails", refuse: true, blockFile: true, exit: ExitInternal, released: true, message: "was withdrawn in Control"},
		{name: "store and withdrawal fail", refuse: true, blockFile: true, release: errors.New("unreachable"), exit: ExitInternal, released: true, message: "ask an Admin to revoke device dev_00000000000000000000000001"},
		{name: "device record not writable", blockSave: true, exit: ExitInternal, released: true, message: "was withdrawn in Control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv(keychain.EnvStorage, "")
			device := loginDeviceFixture(t)
			store := &memoryKeychain{items: map[string]string{}}
			if tc.refuse {
				store.refuse = device.DeviceID
			}
			// A directory at a file's path makes the write of that file fail.
			block := func(path string) {
				if err := os.MkdirAll(filepath.Join(home, path), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.blockFile {
				block("control/device.key")
			}
			released := false
			ops := loginOperations{
				backend: store,
				newKey:  func() (ed25519.PrivateKey, error) { return promotionKey(), nil },
				facts:   func(context.Context) (string, []controlclient.LoginClient) { return "1", nil },
				login: func(context.Context, controlclient.LoginConfig) (controlclient.Device, error) {
					if tc.blockSave { // not before: login refuses a home that already has a device record
						block("control/device.json")
					}
					return device, nil
				},
				release: func(_ context.Context, _ string, d controlclient.Device, key ed25519.PrivateKey) error {
					released = true
					if d.DeviceID != device.DeviceID || !key.Equal(promotionKey()) {
						t.Error("another device withdrawn")
					}
					return tc.release
				},
				sync:   func(context.Context, []string, io.Writer, io.Writer, Build) int { return ExitOK },
				policy: func(context.Context) string { return "" },
			}
			var errOut bytes.Buffer
			code := loginWith(t.Context(), loginFlags{origin: device.ControlURL, label: device.Label, noTimer: true, yes: true}, home, &bytes.Buffer{}, io.Discard, &errOut, Build{Version: "0.1.0"}, ops)
			if code != tc.exit || released != tc.released || !strings.Contains(errOut.String(), tc.message) {
				t.Fatalf("exit %d, withdrawn %t, output:\n%s", code, released, errOut.String())
			}
			if !store.pendingKept {
				t.Error("pending key deleted before the key was stored under the device")
			}
			saved, err := controlclient.ReadDevice(t.Context(), home)
			if (err == nil) != tc.enrolled || (tc.enrolled && saved.KeyStorage != tc.storage) {
				t.Errorf("device record %q, %v", saved.KeyStorage, err)
			}
			if _, ok := store.items[device.DeviceID]; ok != tc.inStore {
				t.Errorf("key under the device: %t", ok)
			}
			// Logout, and a login that failed, leave no copy of the key.
			if tc.enrolled {
				options := keychain.Options{Home: home, Account: device.DeviceID, Backend: store, Warn: io.Discard}
				if key, _, err := keychain.Load(t.Context(), keychain.PurposeSync, options); err != nil || !key.Equal(promotionKey()) {
					t.Errorf("enrolled device has no usable key: %v", err)
				}
				if err := deleteDeviceKeys(t.Context(), options); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(filepath.Join(home, "control/device.key")); len(store.items) != 0 || !errors.Is(err, os.ErrNotExist) {
				t.Errorf("key left behind: %d items, %v", len(store.items), err)
			}
		})
	}
}

// A login that cannot be completed logs the new device out in Control with the key it still holds.
func TestAbandonDevice(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			home := filepath.Join(statusHome(t), ".secruna")
			device := loginDeviceFixture(t)
			var paths []string
			control := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.Method+" "+r.URL.Path)
				var body struct {
					Logout bool `json:"logout"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || !body.Logout || !strings.Contains(r.Header.Get("Signature-Input"), device.DeviceID) {
					t.Error("not a signed logout of the device")
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{}`)
			})
			err := abandonDevice(t.Context(), home, device, promotionKey(), Build{Version: "0.1.0"}, sendTo(control))
			if (err == nil) != (status == http.StatusOK) || len(paths) != 1 || paths[0] != "POST /v1/device/state" {
				t.Fatalf("withdrawal %v, requests %q", err, paths)
			}
			if _, err = os.Stat(filepath.Join(home, "control/device.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("device record left behind: %v", err)
			}
		})
	}
}
