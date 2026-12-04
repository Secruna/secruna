// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package doctor

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// PluginInstallation describes registration presence, not hook execution or health.
// It implements the plugin install fields of guard-runtime §11.5.
type PluginInstallation struct {
	Installed  bool     `json:"installed"`
	Scope      string   `json:"scope"`
	FailClosed bool     `json:"fail_closed"`
	Gaps       []string `json:"gaps"`
}

// DetectClaudePlugin inspects caller-supplied effective settings and the resolved
// plugin's manifest and hooks. pluginID is the full plugin@marketplace identifier.
// The caller owns discovery, precedence and managed-hook eligibility. No file is
// opened and no command is executed. Each JSON input is limited to 1 MiB and 512
// nesting levels; invalid or incomplete evidence returns an error and no install.
// A nil error with Installed false means only that this plugin is not enabled.
func DetectClaudePlugin(pluginID string, settings, manifest, hooks []byte) (PluginInstallation, error) {
	var absent PluginInstallation
	name, marketplace, ok := strings.Cut(pluginID, "@")
	if !ok || name != "secruna-guard" || marketplace == "" || len(pluginID) > 256 || strings.ContainsAny(marketplace, "@ \t\r\n\x00") {
		return absent, errors.New("plugin: invalid identifier; not assessed")
	}
	s, err := pluginObject(settings)
	if err != nil {
		return absent, err
	}
	raw, exists := s["enabledPlugins"]
	if !exists {
		return absent, nil
	}
	enabled, err := pluginObject(raw)
	if err != nil {
		return absent, err
	}
	raw, exists = enabled[pluginID]
	if !exists || string(raw) == "false" {
		return absent, nil
	}
	if string(raw) != "true" {
		return absent, errors.New("plugin: unknown enabled state; not assessed")
	}
	m, err := pluginObject(manifest)
	if err != nil {
		return absent, err
	}
	var manifestName, version string
	if json.Unmarshal(m["name"], &manifestName) != nil || manifestName != name ||
		json.Unmarshal(m["version"], &version) != nil || version == "" {
		return absent, errors.New("plugin: invalid manifest; not assessed")
	}
	h, err := pluginObject(hooks)
	if err != nil {
		return absent, err
	}
	registrations, err := pluginObject(h["hooks"])
	if err != nil {
		return absent, err
	}
	for _, event := range []string{"PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "ConfigChange"} {
		var groups []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string   `json:"type"`
				Command string   `json:"command"`
				Args    []string `json:"args"`
			} `json:"hooks"`
		}
		if json.Unmarshal(registrations[event], &groups) != nil || len(groups) != 1 || len(groups[0].Hooks) != 1 {
			return absent, errors.New("plugin: missing or modified registration; not assessed")
		}
		matcher := ""
		if event == "PreToolUse" || event == "PostToolUse" || event == "PostToolUseFailure" {
			matcher = "*"
		}
		hook := groups[0].Hooks[0]
		if groups[0].Matcher != matcher || hook.Type != "command" || hook.Command != "secruna" ||
			!slices.Equal(hook.Args, []string{"guard", "hook", "--client", "claude-code", "--event", event}) {
			return absent, errors.New("plugin: missing or modified registration; not assessed")
		}
	}
	return PluginInstallation{Installed: true, Scope: "user", Gaps: []string{"hook_failure_does_not_block"}}, nil
}

func pluginObject(b []byte) (map[string]json.RawMessage, error) {
	if len(b) == 0 || len(b) > 1<<20 {
		return nil, errors.New("plugin: missing or oversized JSON; not assessed")
	}
	// Validate before decoding so duplicate keys cannot overwrite evidence.
	d := json.NewDecoder(bytes.NewReader(b))
	if !pluginValue(d, 0) {
		return nil, errors.New("plugin: invalid JSON; not assessed")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("plugin: trailing JSON; not assessed")
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(b, &object) != nil || object == nil {
		return nil, errors.New("plugin: expected JSON object; not assessed")
	}
	return object, nil
}

func pluginValue(d *json.Decoder, depth int) bool {
	token, err := d.Token()
	if err != nil || depth > 512 {
		return false
	}
	delim, container := token.(json.Delim)
	if !container {
		return true
	}
	if delim != '{' && delim != '[' {
		return false
	}
	keys := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return false
			}
			keys[name] = true
		}
		if !pluginValue(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}
