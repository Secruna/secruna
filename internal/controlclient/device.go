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

// ErrNotEnrolled means the home or its device record is absent.
var ErrNotEnrolled = errors.New("controlclient: not enrolled")

// ReadDevice reads bounded public state; it never loads the private key.
// An absent home or device record returns ErrNotEnrolled; invalid state remains an error.
func ReadDevice(ctx context.Context, home string) (Device, error) {
	var d Device
	state, err := readState(ctx, home, "control/device.json", false)
	if errors.Is(err, os.ErrNotExist) {
		return d, ErrNotEnrolled
	}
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
	err = root.Chmod("control", 0o700)
	_ = root.Close()
	if err != nil {
		return errors.New("controlclient: control permissions unavailable")
	}
	// The temporary name is random: a file that a crash left behind does not block the next change.
	return writeFile(ctx, home, "control/device.json", raw)
}
