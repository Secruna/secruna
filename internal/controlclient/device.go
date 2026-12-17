// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// ReadDevice reads bounded public state; it never loads the private key.
func ReadDevice(ctx context.Context, home string) (Device, error) {
	var d Device
	state, err := readState(ctx, home, "control/device.json", false)
	if err != nil {
		return d, err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return d, err
	}
	if json.Unmarshal(raw, &d) != nil || d.Schema != "secruna.device/v1" || !wireID(d.DeviceID, "dev") || !originOK(d.ControlURL) || !labelOK(d.Label) || !validPins(d.Keyset) {
		return Device{}, errors.New("controlclient: invalid device record")
	}
	return d, nil
}

// SaveDevice atomically replaces public state with mode 0600 after key promotion.
func SaveDevice(ctx context.Context, home string, d Device) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > 64<<10 || !validPins(d.Keyset) {
		return errors.New("controlclient: invalid device record")
	}
	if err = os.MkdirAll(filepath.Join(home, "control"), 0o700); err != nil {
		return errors.New("controlclient: control directory unavailable")
	}
	if err = restrictHome(home); err != nil {
		return errors.New("controlclient: state directory access list unavailable")
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	if err = root.Chmod("control", 0o700); err != nil {
		return errors.New("controlclient: control permissions unavailable")
	}
	f, err := root.OpenFile("control/device.json.tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("controlclient: device write unavailable")
	}
	defer func() { _ = root.Remove("control/device.json.tmp") }()
	_, e1 := f.Write(raw)
	e2 := f.Sync()
	e3 := f.Close()
	if e1 != nil || e2 != nil || e3 != nil {
		return errors.New("controlclient: device write failed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if root.Rename("control/device.json.tmp", "control/device.json") != nil {
		return errors.New("controlclient: device replacement failed")
	}
	return nil
}
