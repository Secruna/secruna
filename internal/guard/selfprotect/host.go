// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package selfprotect

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/secruna/secruna/pkg/action"
)

// DeviceHost builds the Host of guard-runtime §10.1 on this device: osName and the account's
// home directory, the Guard home named by --home, the client directory variables read through
// getenv (nil reads none), and binary.path, binary.resolved_path and every files[].path and
// backup_path of $SECRUNA_HOME/state/applied.json. Paths are normalised with
// action.NormalisePath, so a Guard home below a symbolic link is protected under its resolved
// path. An absent applied.json adds no file (Guard was not installed by apply); one that cannot
// be read or parsed is an error, so that the caller fails closed.
func DeviceHost(osName, home, guardHome string, getenv func(string) string) (Host, error) {
	h := Host{OS: osName, Home: home, GuardHome: guardHome, Env: map[string]string{}}
	if getenv != nil {
		for _, v := range []string{"CLAUDE_CONFIG_DIR", "CURSOR_CONFIG_DIR", "CODEX_HOME", "ProgramData"} {
			if val := getenv(v); val != "" {
				h.Env[v] = val
			}
		}
	}
	paths := action.PathContext{OS: osName, Home: home, Env: h.Env}
	h.Resolve = func(p string) (string, bool) {
		n, info := action.NormalisePath(p, paths)
		return n, !info.Unresolved
	}
	if guardHome == "" {
		return h, nil // Builtin and Protected refuse it
	}
	data, ok, err := readFile(filepath.Join(guardHome, "state", "applied.json"), maxManifest)
	if err != nil {
		return Host{}, fmt.Errorf("%w: applied.json cannot be read", ErrProtected)
	}
	if !ok {
		return h, nil
	}
	var m struct {
		Schema string `json:"schema"`
		Binary struct {
			Path         string `json:"path"`
			ResolvedPath string `json:"resolved_path"`
		} `json:"binary"`
		Installs []struct {
			Files []struct {
				Path       string `json:"path"`
				BackupPath string `json:"backup_path"`
			} `json:"files"`
		} `json:"installs"`
	}
	if json.Unmarshal(data, &m) != nil || m.Schema != "secruna.applied/v1" {
		return Host{}, fmt.Errorf("%w: applied.json is not a secruna.applied/v1 manifest", ErrProtected)
	}
	h.Binary = []string{m.Binary.Path, m.Binary.ResolvedPath}
	for _, in := range m.Installs {
		for _, f := range in.Files {
			h.Files = append(h.Files, f.Path, f.BackupPath)
		}
	}
	return h, nil
}
