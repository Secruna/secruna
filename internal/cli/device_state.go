// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/platform/schedule"
)

// maxExecutableBytes bounds the binary hashed for a device-state report.
const maxExecutableBytes = 128 << 20

// executableDigest hashes the running binary for a device-state report. Package
// managers put a relative symlink on PATH whose target lies in another directory
// (bin/secruna -> ../Caskroom/...), so the link is resolved first and the file is
// opened beneath the target's own directory. Absent, dangling, non-regular or
// oversized files are refused; the error never carries the path.
func executableDigest(binary string) (string, error) {
	if binary == "" {
		return "", errors.New("executable unavailable")
	}
	target, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return "", errors.New("executable unavailable")
	}
	root, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		return "", errors.New("executable directory unavailable")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(target))
	if err != nil {
		return "", errors.New("executable unavailable")
	}
	defer func() { _ = f.Close() }()
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		return "", errors.New("executable is not a regular file")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, maxExecutableBytes+1))
	if err != nil || n > maxExecutableBytes {
		return "", errors.New("executable unreadable or oversized")
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func logoutState(ctx context.Context, home string, b Build, d controlclient.Device) (controlclient.DeviceState, error) {
	binary, err := os.Executable()
	if err != nil {
		return controlclient.DeviceState{}, err
	}
	return logoutStateWith(ctx, home, b, d, logoutStateConfig{
		status: doctor.BuildStatus(ctx, statusOptions(home, b.Version)),
		binary: binary, at: time.Now().UTC(), schedule: scheduleConfig(home),
	})
}

type logoutStateConfig struct {
	status   doctor.Status
	binary   string
	at       time.Time
	schedule schedule.Config
}

func logoutStateWith(ctx context.Context, home string, b Build, d controlclient.Device, cfg logoutStateConfig) (controlclient.DeviceState, error) {
	var state controlclient.DeviceState
	status := cfg.status
	if status.Policy.LastError != nil {
		return state, errors.New("local policy unavailable")
	}
	digest, err := executableDigest(cfg.binary)
	if err != nil {
		return state, err
	}
	state.Schema = "secruna.device-state/v1"
	state.ReportedAt = cfg.at.UTC().Format(time.RFC3339Nano)
	state.SecrunaVersion = strings.TrimPrefix(b.Version, "v")
	state.DeviceLabel = d.Label
	state.OS = runtime.GOOS
	state.Arch = runtime.GOARCH
	state.Binary.SHA256 = digest
	state.Binary.InstallChannel = "unknown"
	state.SyncTimer = schedule.Status(ctx, cfg.schedule, d.SyncTimer)
	state.Policy.PolicyHash = status.Policy.PolicyHash
	state.Policy.Stale = true
	message := "Control bundle state not assessed during logout"
	state.Policy.LastError = &message
	raw, err := json.Marshal(status.Clients)
	if err != nil {
		return state, err
	}
	if err = json.Unmarshal(raw, &state.Clients); err != nil {
		return state, err
	}
	state.Tamper.Status = status.Tamper.Status
	state.Tamper.OpenFindings = int64(len(status.Tamper.Findings))
	if status.Pause != nil {
		state.Pause.Active = true
		state.Pause.Until = &status.Pause.Until
	}
	log, err := eventlog.Verify(ctx, home)
	if err != nil {
		return state, err
	}
	state.Log.HeadSeq = log.Head.Seq
	state.Log.HeadHash = log.Head.Hash
	if state.Log.HeadHash == "" {
		state.Log.HeadHash = "sha256:" + strings.Repeat("0", 64)
	}
	state.Logout = true
	return state, nil
}

// deviceTimer is the state of the scheduled sync of this device: not_enrolled, the choice the
// user made at login, or missing when the operating system's scheduler does not know the job.
func deviceTimer(ctx context.Context, home string) string {
	return deviceTimerWith(ctx, home, scheduleConfig(home))
}

// deviceTimerWith is deviceTimer with the scheduler of cfg.
func deviceTimerWith(ctx context.Context, home string, cfg schedule.Config) string {
	if _, err := os.Stat(filepath.Join(home, "control/device.json")); errors.Is(err, os.ErrNotExist) {
		return "not_enrolled"
	}
	d, err := controlclient.ReadDevice(ctx, home)
	if err != nil {
		return "missing"
	}
	return schedule.Status(ctx, cfg, d.SyncTimer)
}

func deviceStatusJSON(raw []byte, timer string) ([]byte, error) {
	var body map[string]json.RawMessage
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return nil, errors.New("status unavailable")
	}
	var policy map[string]json.RawMessage
	if json.Unmarshal(body["policy"], &policy) != nil || policy == nil {
		return nil, errors.New("policy status unavailable")
	}
	policy["sync_timer"], _ = json.Marshal(timer)
	body["policy"], _ = json.Marshal(policy)
	if timer != "not_enrolled" {
		device := map[string]json.RawMessage{}
		if raw, ok := body["device"]; ok && (json.Unmarshal(raw, &device) != nil || device == nil) {
			return nil, errors.New("device status unavailable")
		}
		device["enrolled"] = json.RawMessage("true")
		body["device"], _ = json.Marshal(device)
	}
	out, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
