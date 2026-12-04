// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package compile_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// guardCommand is a string-form registration (Cursor, Codex): the hook
// command ends with --home and one absolute path, plain or single-quoted.
var guardCommand = regexp.MustCompile(`^\S*secruna guard hook --client \S+ --event \S+ --home (/[^\s']+|'/[^']+')$`)

// TestGoldenRegistrationsCarryHome: every Guard hook registration in the golden
// files of the three clients carries --home with an absolute path as its last
// argument (SEC-21, ADR 0023 decision 1, guard-runtime §2.1 rule 1).
func TestGoldenRegistrationsCarryHome(t *testing.T) {
	seen := map[string]int{}
	fsys := os.DirFS("testdata")
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		raw, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal(raw, &doc) != nil || doc["hooks"] == nil {
			return nil // the compile report and the native-setting files carry no registration
		}
		client := strings.Split(path, "/")[0]
		var events map[string][]map[string]json.RawMessage
		if err := json.Unmarshal(doc["hooks"], &events); err != nil {
			t.Errorf("%s: hooks: %v", path, err)
			return nil
		}
		for event, entries := range events {
			for _, entry := range entries {
				handlers := []map[string]json.RawMessage{entry}
				if inner, ok := entry["hooks"]; ok {
					handlers = nil
					if err := json.Unmarshal(inner, &handlers); err != nil {
						t.Errorf("%s %s: %v", path, event, err)
					}
				}
				for _, h := range handlers {
					var command string
					var args []string
					_ = json.Unmarshal(h["command"], &command)
					_ = json.Unmarshal(h["args"], &args)
					if !strings.Contains(command, "secruna") {
						continue // a handler of the user's, kept by the merge
					}
					seen[client]++
					checkRegistrationHome(t, path+" "+event, command, args)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"claude-code", "cursor", "codex"} {
		if seen[client] == 0 {
			t.Errorf("no %s registration found in the golden files", client)
		}
	}
}

func checkRegistrationHome(t *testing.T, where, command string, args []string) {
	t.Helper()
	if args == nil {
		if !guardCommand.MatchString(command) {
			t.Errorf("%s: registration without an absolute --home: %q", where, command)
		}
		return
	}
	n := len(args)
	if n < 2 || args[0] != "guard" || args[1] != "hook" || args[n-2] != "--home" || !strings.HasPrefix(args[n-1], "/") ||
		strings.Count(strings.Join(args, "\x00"), "--home") != 1 {
		t.Errorf("%s: registration without an absolute --home: %q", where, args)
	}
}
