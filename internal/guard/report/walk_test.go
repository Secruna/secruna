// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// TestWalkStreams passes on the records of a daily file over MaxFile one at a time: the size bound
// of Load is for what it keeps in memory. A line over the record bound and a torn last line count
// once each.
func TestWalkStreams(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "events", "2026-11-08.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	line := func(rule string) []byte {
		return append(must(json.Marshal(decision(start().Add(time.Hour), "codex", "ask", rule, "observe", false))), '\n')
	}
	if err := os.WriteFile(path, line("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, MaxFile+1); err != nil { // a sparse file
		t.Fatal(err)
	}
	fh, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	complete := append([]byte("\n"), line("last")...)
	_, err = fh.WriteString(string(complete) + `{"torn`)
	if cerr := fh.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	var rules []string
	got, err := Walk(t.Context(), home, start(), func(e schema.Event) { rules = append(rules, e.RuleID) })
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"first", "last"}, rules); diff != "" {
		t.Errorf("records (-want +got):\n%s", diff)
	}
	want := Cursor{Unreadable: 2, File: "2026-11-08.jsonl", Offset: MaxFile + 1 + int64(len(complete))}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Walk (-want +got):\n%s", diff)
	}
}

// TestPolicyLabel: Policy names the policy with PolicyHash. A report whose last decision was made
// under another policy shows the hash of that one, and a report without a decision names none.
func TestPolicyLabel(t *testing.T) {
	t.Parallel()
	last := []schema.Event{decision(start(), "codex", "auto", "r", "enforce", true)}
	for _, c := range []struct {
		events     []schema.Event
		hash, want string
	}{
		{last, testHash, "policy acme-baseline (enforce)"},
		{last, "sha256:" + strings.Repeat("ab", 32), "policy 77c100000000 (enforce)"},
		{nil, testHash, "policy unknown (unknown)"},
	} {
		r := Build(c.events, 0, Options{Since: start(), Until: end(), Policy: "acme-baseline", PolicyHash: c.hash})
		for _, format := range []string{"table", "md"} {
			if out := must(r.Render(format)); !bytes.Contains(out, []byte(c.want)) {
				t.Errorf("%s, hash %s: want %q in:\n%s", format, c.hash, c.want, out)
			}
		}
	}
}
