// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// FuzzPayloadInputs: the parsers of operator-supplied bytes (corpus payloads, step lines,
// reports) never panic, a rewritten payload stays valid JSON when its input was, and the
// synthesised Cursor pair is always a JSON object. The same bytes also name the files of a corpus
// directory: loadCorpus returns every payload of it or an error, never a part.
func FuzzPayloadInputs(f *testing.F) {
	f.Add([]byte(`{"conversation_id":"c","generation_id":"g","command":"ls","tool_use_id":"t"}`))
	f.Add([]byte(`{"tool_input":"{\"a\":1}","tool_name":"x"}`))
	f.Add([]byte(stepLine(1)))
	f.Add([]byte(`[1,2]`))
	f.Add([]byte{})
	f.Add([]byte("cursor/pre[Tool]Use/1.json\nclaude-code/PreToolUse/2.json\nREADME.md"))
	f.Add([]byte("cursor/preToolUse/1.json/x\ncursor/stop/1.jsonl"))
	f.Add([]byte("x\n{\"lock_hold_ns\":[1200,3400]}\n"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if out := unique(raw, 7); json.Valid(raw) && !json.Valid(out) {
			t.Fatalf("unique made invalid JSON from %q", raw)
		}

		for _, event := range []string{"beforeShellExecution", "beforeReadFile", "beforeMCPExecution"} {
			var m map[string]any
			if err := json.Unmarshal(cursorPair(raw, event), &m); err != nil {
				t.Fatalf("cursorPair(%q) is not an object: %v", raw, err)
			}
		}

		_, _ = parseSteps(raw)

		if holds, err := parseHolds(raw); err == nil {
			for _, d := range holds {
				if d <= 0 || d > maxHold {
					t.Fatalf("parseHolds(%q) accepted the hold time %v", raw, d)
				}
			}
		}

		var rep report
		if json.Unmarshal(raw, &rep) == nil {
			_ = compareReports(rep, rep, 20, 40*1024)
		}

		fuzzLoadCorpus(t, raw)
	})
}

// fuzzLoadCorpus creates one file per line of raw, at most eight, in an empty directory and loads
// it as a corpus. Lines that are no local path, or that the file system refuses, make no file.
func fuzzLoadCorpus(t *testing.T, raw []byte) {
	t.Helper()

	dir := t.TempDir()

	for i, line := range bytes.SplitN(raw, []byte("\n"), 9) {
		name := filepath.FromSlash(string(line))
		if i == 8 || !filepath.IsLocal(name) {
			continue
		}

		path := filepath.Join(dir, name)
		if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
			_ = os.WriteFile(path, fmt.Appendf(nil, `{"cwd":"/home/alice/%d"}`, i), 0o600) // a refused name makes no file
		}
	}

	want := map[string]bool{} // <client>/<event>/<payload>, read back: two lines may name one file

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".json") {
			return err
		}

		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}

		if parts := strings.Split(filepath.ToSlash(rel), "/"); len(parts) == 3 {
			content, err := os.ReadFile(path) //nolint:gosec // G304: a file this test wrote below its own directory
			if err != nil {
				return err
			}

			want[parts[0]+"/"+parts[1]+"/"+string(corpusForOS(runtime.GOOS, content))] = true
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	groups, err := loadCorpus(dir)
	if err != nil {
		return
	}

	loaded := 0

	for _, g := range groups {
		if len(g.Payloads) == 0 {
			t.Fatalf("loadCorpus(%q) returned %s/%s without a payload", raw, g.Client, g.Event)
		}

		for _, p := range g.Payloads {
			if !want[g.Client+"/"+g.Event+"/"+string(p)] {
				t.Fatalf("loadCorpus(%q) returned the payload %q for %s/%s", raw, p, g.Client, g.Event)
			}

			loaded++
		}
	}

	if loaded != len(want) {
		t.Fatalf("loadCorpus(%q) returned %d of %d payloads without an error", raw, loaded, len(want))
	}
}
