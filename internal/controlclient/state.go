// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

func boundedJSON(data []byte, maxDepth int) bool {
	depth := 0
	quoted, escaped := false, false
	for _, b := range data {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return false
			}
		case '}', ']':
			depth--
		}
	}
	return depth == 0 && !quoted
}

func readState(ctx context.Context, home, name string, optional bool) (map[string]json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if optional && errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return nil, errors.New("controlclient: state unavailable")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("controlclient: invalid state file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(raw) > 64<<10 || !boundedJSON(raw, 32) {
		return nil, errors.New("controlclient: invalid state")
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(raw, &state) != nil || state == nil {
		return nil, errors.New("controlclient: invalid state")
	}
	return state, nil
}

func updateState(ctx context.Context, home, name, member string, value any, optional bool) error {
	state, err := readState(ctx, home, name, optional)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return errors.New("controlclient: invalid state update")
	}
	state[member] = raw
	data, err := json.Marshal(state)
	if err != nil || len(data) > 64<<10 {
		return errors.New("controlclient: state update too large")
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	// A per-write name: a file abandoned by a crash or held by a concurrent
	// writer must not block later revocation or clock-offset updates.
	suffix := make([]byte, 8)
	if _, err = rand.Read(suffix); err != nil {
		return errors.New("controlclient: state update unavailable")
	}
	tmp := name + "." + hex.EncodeToString(suffix) + ".tmp"
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("controlclient: state update unavailable")
	}
	defer func() { _ = root.Remove(tmp) }()
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("controlclient: state write failed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = root.Rename(tmp, name); err != nil {
		return errors.New("controlclient: state replacement failed")
	}
	return nil
}
