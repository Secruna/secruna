// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/schema"
)

// TestFlagSetKey: the key of the state file is the first 12 hexadecimal
// characters of the SHA-256 of the sorted flag set. It does not depend on
// the order in which patterns were given, changes with every flag that
// changes the result (the API host and the scanner version among them), and
// ignores the flags that only change the output.
func TestFlagSetKey(t *testing.T) {
	t.Parallel()

	base := Options{Org: "acme", Filter: Filter{Include: []string{"acme/a*", "acme/b*"}, MaxRepos: 300}, Extra: []string{"rules=all"}, Version: "0.2.0"}
	public, enterprise := testClient(t, ""), testClient(t, "https://ghe.example.com/api/v3")

	path := func(o Options) string {
		p, err := ResumePath("/home/alice/.secruna", o.Org, public.FlagSet(o))
		if err != nil {
			t.Fatalf("ResumePath: %v", err)
		}

		return filepath.ToSlash(p)
	}

	want := path(base)
	if !regexp.MustCompile(`^/home/alice/\.secruna/state/github/acme-[0-9a-f]{12}\.json$`).MatchString(want) {
		t.Fatalf("state file path %q does not have the form state/github/<org>-<12 hex>.json", want)
	}

	same := base
	same.Filter.Include = []string{"acme/b*", "acme/a*"}
	same.Quiet, same.ResumeFile = true, "/elsewhere/state.json"

	if got := path(same); got != want {
		t.Errorf("reordered patterns and output flags changed the key: %q, want %q", got, want)
	}

	for name, mutate := range map[string]func(*Options){
		"exclude":          func(o *Options) { o.Filter.Exclude = []string{"acme/a*"} },
		"include":          func(o *Options) { o.Filter.Include = o.Filter.Include[:1] },
		"include-archived": func(o *Options) { o.Filter.IncludeArchived = true },
		"include-forks":    func(o *Options) { o.Filter.IncludeForks = true },
		"max-repos":        func(o *Options) { o.Filter.MaxRepos = 299 },
		"github-settings":  func(o *Options) { o.Settings = true },
		"extra":            func(o *Options) { o.Extra = []string{"rules=must"} },
		"version":          func(o *Options) { o.Version = "0.2.1" },
	} {
		o := base
		o.Filter.Include = append([]string(nil), base.Filter.Include...)
		mutate(&o)

		if got := path(o); got == want {
			t.Errorf("%s: the key did not change", name)
		}
	}

	// Named repositories have no listing; their order does not count.
	ab, ba := Options{Repos: []string{"acme/a", "acme/b"}}, Options{Repos: []string{"acme/b", "acme/a"}}
	if one := (Options{Repos: []string{"acme/a"}}); !slices.Equal(ab.FlagSet(), ba.FlagSet()) || slices.Equal(ab.FlagSet(), one.FlagSet()) {
		t.Errorf("flag sets of named repositories: %q, %q, %q", ab.FlagSet(), ba.FlagSet(), one.FlagSet())
	}

	// The same organisation name on another host is another organisation.
	if a, b := public.FlagSet(base), enterprise.FlagSet(base); slices.Equal(a, b) {
		t.Errorf("the flag set does not name the API host: %q", a)
	}

	// A pattern is one flag value: two patterns never read as another one.
	joined := base
	joined.Filter.Include = []string{"acme/a*,acme/b*"}

	if got := path(joined); got == want {
		t.Error("one pattern with a comma has the key of two patterns")
	}

	for _, org := range []string{"", "..", "a/b", "a b", `a"b`} {
		if p, err := ResumePath("/home/alice/.secruna", org, nil); err == nil {
			t.Errorf("organisation %q: got path %q, want an error", org, p)
		}
	}
}

// testClient is a client of the API at apiURL ("" is the public one) that
// sends nothing.
func testClient(t *testing.T, apiURL string) *Client {
	t.Helper()

	c, err := New(Config{
		APIURL:    apiURL,
		LookupEnv: func(string) (string, bool) { return "token-of-the-test", true },
		Now:       func() time.Time { return time.Time{} },
		Sleep:     func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return c
}

// TestStateStatusHandling: only a repository recorded as done, with a
// result, at the SHA the default branch has now is skipped. Every other
// record, and no record, is fetched again.
func TestStateStatusHandling(t *testing.T) {
	t.Parallel()

	res := &RepoResult{Findings: []schema.Finding{{ID: "f_0123456789ab"}}}
	st := state{Repos: map[string]repoState{
		"acme/done":       {SHA: "aaa", Status: StatusDone, Result: res},
		"acme/incomplete": {SHA: "aaa", Status: StatusIncomplete, Result: res},
		"acme/failed":     {SHA: "aaa", Status: StatusFailed, Result: res},
		"acme/unknown":    {SHA: "aaa", Status: "finished", Result: res},
		"acme/empty":      {SHA: "aaa", Status: "", Result: res},
		"acme/no-result":  {SHA: "aaa", Status: StatusDone},
		"acme/no-sha":     {SHA: "", Status: StatusDone, Result: res},
	}}

	for _, tc := range []struct {
		repo, sha string
		want      bool
	}{
		{"acme/done", "aaa", true},
		{"acme/done", "bbb", false},
		{"acme/done", "", false},
		{"acme/incomplete", "aaa", false},
		{"acme/failed", "aaa", false},
		{"acme/unknown", "aaa", false},
		{"acme/empty", "aaa", false},
		{"acme/no-result", "aaa", false},
		{"acme/no-sha", "", false},
		{"acme/absent", "aaa", false},
	} {
		got, ok := st.done(tc.repo, tc.sha)
		if ok != tc.want || (ok && got != res) {
			t.Errorf("done(%s, %q) = %v, %v; want skip %v", tc.repo, tc.sha, got, ok, tc.want)
		}
	}
}

// TestStateFile: the state is written with mode 0600 below directories of
// mode 0700 and read back as written; a file that is missing, does not
// parse, has another schema or was written with another flag set gives an
// empty state, so that every repository is fetched.
func TestStateFile(t *testing.T) {
	t.Parallel()

	flags := []string{"github-org=acme", "max-repos=300"}
	file := filepath.Join(t.TempDir(), "state", "github", "acme-0123456789ab.json")

	if got := loadState(file, flags); len(got.Repos) != 0 {
		t.Fatalf("missing file: %d repositories, want none", len(got.Repos))
	}

	st := state{Flags: flags, Repos: map[string]repoState{
		"acme/app": {SHA: "aaa", Status: StatusDone, Result: &RepoResult{
			Findings:    []schema.Finding{{ID: "f_0123456789ab", RuleID: "SCN-101", Unit: "github.com/acme/app", Evidence: json.RawMessage("{}")}},
			NotAssessed: []schema.NotAssessed{{Unit: "github.com/acme/app", Reason: "tree_truncated"}},
		}},
		"acme/lib": {SHA: "bbb", Status: StatusFailed},
	}}

	if err := st.save(file); err != nil {
		t.Fatalf("save: %v", err)
	}

	if err := st.save(file); err != nil {
		t.Fatalf("second save: %v", err)
	}

	got := loadState(file, flags)
	got.Schema = ""

	if diff := cmp.Diff(st, got); diff != "" {
		t.Errorf("state read back (-written +read):\n%s", diff)
	}

	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{file: 0o600, filepath.Dir(file): 0o700, filepath.Dir(filepath.Dir(file)): 0o700} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}

			if fi.Mode().Perm() != want {
				t.Errorf("%s has mode %o, want %o", filepath.Base(p), fi.Mode().Perm(), want)
			}
		}
	}

	ents, err := os.ReadDir(filepath.Dir(file))
	if err != nil || len(ents) != 1 {
		t.Errorf("the state directory holds %d entries (%v), want the state file alone", len(ents), err)
	}

	if got := loadState(file, []string{"github-org=acme", "max-repos=299"}); len(got.Repos) != 0 {
		t.Errorf("another flag set: %d repositories, want none", len(got.Repos))
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	for name, content := range map[string]string{
		"garbage":        "{not json",
		"empty":          "",
		"another schema": strings.Replace(string(data), stateSchema, "secruna.github-state/v0", 1),
	} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		if got := loadState(file, flags); len(got.Repos) != 0 {
			t.Errorf("%s: %d repositories, want none", name, len(got.Repos))
		}
	}
}

// FuzzLoadState: whatever the state file holds, reading it does not panic,
// and a repository is skipped only when the file is a state of this format
// and flag set that records it as done, with a result, at the given SHA.
func FuzzLoadState(f *testing.F) {
	f.Add([]byte(`{"schema":"secruna.github-state/v1","flags":["github-org=acme"],"repos":{"acme/app":{"sha":"aaa","status":"done","result":{"findings":[]}}}}`))
	f.Add([]byte(`{"schema":"secruna.github-state/v1","flags":["github-org=acme"],"repos":{"acme/app":{"sha":"aaa","status":"done"}}}`))
	f.Add([]byte(`{"schema":"secruna.github-state/v1","flags":[],"repos":{"acme/app":{"sha":"aaa","status":"failed","result":{}}}}`))
	f.Add([]byte(`{"repos":{"acme/app":null}}`))
	f.Add([]byte(`[[[[[[[[[[`))

	f.Fuzz(func(t *testing.T, data []byte) {
		file := filepath.Join(t.TempDir(), "state.json")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}

		flags := []string{"github-org=acme"}
		st := loadState(file, flags)

		if st.Repos == nil {
			t.Fatal("the state has no repository map")
		}

		res, ok := st.done("acme/app", "aaa")
		if !ok {
			return
		}

		var raw state
		if err := json.Unmarshal(data, &raw); err != nil || raw.Schema != stateSchema || !slices.Equal(raw.Flags, flags) ||
			raw.Repos["acme/app"].Status != StatusDone || raw.Repos["acme/app"].SHA != "aaa" || res == nil {
			t.Fatalf("a repository is skipped on a state that does not record it as done: %q", data)
		}
	})
}
