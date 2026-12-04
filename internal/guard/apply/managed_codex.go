// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/secruna/secruna/internal/guard/compile"
)

// codexSystemDir is the system directory of Codex's requirements.toml and hooks.json (policy-language B.2).
func codexSystemDir(goos string) string {
	if goos == "windows" {
		return `C:\ProgramData\OpenAI\Codex`
	}
	return "/etc/codex"
}

// readTOML reads a TOML document; ok is false when the file is absent.
func (e ManagedEnv) readTOML(name, logical string) (Source, bool) {
	if logical == "" {
		return Source{}, false
	}
	data, err := readLimited(e.path(logical))
	if errors.Is(err, fs.ErrNotExist) {
		return Source{}, false
	}
	s := Source{Name: name, Path: logical, Err: err}
	if err == nil {
		s.Doc, s.Err = tomlObject(data)
	}
	return s, true
}

func tomlObject(data []byte) (map[string]any, error) {
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		var de *toml.DecodeError
		if errors.As(err, &de) {
			row, col := de.Position()
			return nil, fmt.Errorf("TOML syntax error at line %d column %d", row, col)
		}
		return nil, errors.New("TOML cannot be decoded")
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

// readCodexLayers returns the requirements layers above Guard's system requirements.toml, lowest priority first
// (codex notes §1.4): the legacy managed_config.toml and the macOS MDM value requirements_toml_base64.
// The cloud "Agent Security" bundle is not on disk in a documented form and is not read.
func readCodexLayers(ctx context.Context, env ManagedEnv) []Source {
	var out []Source
	legacy := "/etc/codex/managed_config.toml"
	if env.OS == "windows" {
		legacy = ""
		if env.CodexHome != "" {
			legacy = env.CodexHome + `\managed_config.toml`
		}
	}
	if s, ok := env.readTOML("legacy managed_config.toml", legacy); ok {
		out = append(out, s)
	}
	if env.OS == "darwin" {
		if s, ok := env.readPlist(ctx, "mdm requirements_toml_base64", "/Library/Managed Preferences/com.openai.codex.plist"); ok {
			if s.Err == nil {
				s.Doc, s.Err = mdmRequirements(s.Doc)
			}
			out = append(out, s)
		}
	}
	return out
}

// mdmRequirements decodes the base64 TOML of the MDM key; a plist without the key contributes nothing.
func mdmRequirements(plist map[string]any) (map[string]any, error) {
	v, ok := plist["requirements_toml_base64"]
	if !ok {
		return map[string]any{}, nil
	}
	enc, ok := v.(string)
	if !ok || len(enc) > maxFileSize {
		return nil, errors.New("requirements_toml_base64 is not a string within the size limit")
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return nil, errors.New("requirements_toml_base64 is not base64")
	}
	return tomlObject(data)
}

// sameTOML reports whether a decoded layer value equals the TOML text of a Guard key.
func sameTOML(have any, want string) bool {
	var doc map[string]any
	return toml.Unmarshal([]byte("v = "+want), &doc) == nil && reflect.DeepEqual(doc["v"], have)
}

// codexChecks are V7-V10 of policy-language B.10.
func codexChecks(ctx context.Context, env ManagedEnv, in ManagedInput) []Check {
	const c = "codex"
	system := in.Scope == "system"
	layers := readCodexLayers(ctx, env)
	// V7: a higher layer overrides each scalar and list Guard writes into the system requirements.toml.
	var over []string
	for _, l := range layers {
		if l.Err != nil {
			over = append(over, sourceNote(l)+" cannot be read ("+errText(l.Err)+")")
			continue
		}
		for _, t := range in.CodexTables {
			for _, k := range t.Keys {
				path := splitTOMLKey(k.Key)
				if t.Name != "" {
					path = append(splitTOMLKey(t.Name), path...)
				}
				if have, ok := tomlLookup(l.Doc, path); ok && !sameTOML(have, k.Value) {
					over = append(over, strings.Join(path, ".")+" by "+sourceNote(l))
				}
			}
		}
	}
	v7 := check("V7", c, len(over) > 0 && len(in.CodexTables) > 0, GapDiscarded,
		"overridden: "+strings.Join(over, "; ")+"; --emit-fragment writes the requirements fragment")
	if v7.Gap == "" {
		v7.Note = "no requirements layer overrides Guard's system requirements.toml"
	}
	// V8: allow_managed_hooks_only in any layer, the system file included, blocks user and project hooks.
	v8 := check("V8", c, false, "", "no requirements layer sets allow_managed_hooks_only")
	all := layers
	if s, ok := env.readTOML("system requirements.toml", codexSystemDir(env.OS)+"/requirements.toml"); ok {
		all = append([]Source{s}, layers...)
	}
	for _, l := range all {
		if l.Err != nil || l.Doc["allow_managed_hooks_only"] == true {
			v8 = check("V8", c, !system, GapManagedHooksOnly, sourceNote(l)+" sets allow_managed_hooks_only or cannot be read; user-scope hooks do not run")
			break
		}
	}
	// V9: [features] hooks = false in any loaded config.toml.
	v9 := check("V9", c, false, "", "no config.toml turns the hooks feature off")
	configs := []string{codexSystemDir(env.OS) + "/config.toml"}
	if env.CodexHome != "" {
		configs = append(configs, env.CodexHome+"/config.toml")
	}
	if in.ProjectRoot != "" {
		configs = append(configs, in.ProjectRoot+"/.codex/config.toml")
	}
	for _, p := range configs {
		s, ok := env.readTOML("config.toml", p)
		if !ok {
			continue
		}
		if v, _ := tomlLookup(s.Doc, []string{"features", "hooks"}); s.Err != nil || v == false {
			v9 = check("V9", c, true, GapHooksDisabled, sourceNote(s)+" sets [features] hooks = false or cannot be parsed")
			break
		}
	}
	// V10: the hooks.state format is UNVERIFIED, so trust is not read; pending until a Codex decision is observed.
	v10 := check("V10", c, !system && !in.CodexObserved, GapTrustPending, "open Codex and trust the Secruna hooks in /hooks")
	if v10.Gap == "" {
		v10.Note = "a Codex decision was observed after apply, or the install is system scope"
	}
	return []Check{v7, v8, v9, v10}
}

// CodexFragment is the requirements fragment of --emit-fragment for Codex: the Guard tables as TOML text.
func CodexFragment(tables []compile.TOMLTable) []byte {
	var b strings.Builder
	for _, t := range tables {
		if t.Name != "" {
			fmt.Fprintf(&b, "\n[%s]\n", t.Name)
		}
		for _, k := range t.Keys {
			fmt.Fprintf(&b, "%s = %s\n", k.Key, k.Value)
		}
	}
	return []byte(strings.TrimPrefix(b.String(), "\n"))
}
