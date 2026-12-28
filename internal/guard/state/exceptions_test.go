// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package state_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

const excSystem = "version: 1\nname: acme\nmode: enforce\nrules:\n" +
	"  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user]}\n" +
	"  - {id: no-mcp, when: {kind: mcp_call}, then: ask, reason: MCP needs a look.}\n" +
	"  - {id: no-push, when: {kind: shell}, then: blocked, reason: Final rule., final: true}\n"

// excEvent is one guard.exception.* event the store asked to log.
type excEvent struct{ Type, ID, Expires, RuleID string }

type excFixture struct {
	store  state.ExceptionStore
	clock  *pauseClock
	events *[]excEvent
	base   []policy.Input
	system string
}

func newExcFixture(t *testing.T) *excFixture {
	t.Helper()
	f := &excFixture{clock: &pauseClock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}, events: &[]excEvent{}}
	n := 0
	f.store = state.ExceptionStore{
		Home: t.TempDir(),
		Now:  f.clock.Now,
		Log: func(_ context.Context, typ, id, expires, rule string) error {
			*f.events = append(*f.events, excEvent{typ, id, expires, rule})
			return nil
		},
		NewID: func() string { n++; return fmt.Sprintf("exc-%08x", n) },
	}
	f.system = filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(f.system, []byte(excSystem), 0o600); err != nil {
		t.Fatal(err)
	}
	f.base = []policy.Input{{Data: []byte(excSystem), File: "system", Layer: policy.LayerSystem}}
	return f
}

func fetchRequest(expires string) state.ExceptionRequest {
	return state.ExceptionRequest{
		Rule: "system/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.",
		Expires: expires, Ticket: "REL-88", GrantedBy: "alice",
	}
}

// evaluate runs a net_fetch action through the hook's policy cache at f's clock.
func (f *excFixture) evaluate(t *testing.T) schema.Decision {
	t.Helper()
	builtin, err := policy.Parse([]byte("version: 1\nname: builtin\n"), policy.Options{File: "builtin", Layer: policy.LayerBuiltin})
	if err != nil {
		t.Fatal(err)
	}
	c := &runtimecache.Cache{
		Home: f.store.Home, SystemPath: f.system, Version: "0.1.0", Builtin: builtin,
		Engine: policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1},
		Now:    f.clock.Now,
		Emit:   func(context.Context, runtimecache.ErrorEvent) error { return nil },
	}
	r, err := c.Lookup(t.Context(), runtimecache.Repository{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Policy.Bind(linuxDevice(t)); err != nil {
		t.Fatal(err)
	}
	a := &action.Action{Kind: "net_fetch", Session: schema.Session{Mode: "interactive"}, Fingerprint: "sha256:" + strings.Repeat("a", 64)}
	return r.Policy.Evaluate(policy.Subject{Action: a, Now: f.clock.Now()})
}

func (f *excFixture) file(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.store.Path())
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestExceptionFollowedAndLogged: acceptance criterion 1, US-3.16 row 1. An exception that
// expires 10 days ahead is written schema-valid, logged as guard.exception.added, and makes a
// matching action follow it; the decision record carries exception_id.
func TestExceptionFollowedAndLogged(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	if d := f.evaluate(t); d.Decision != "blocked" {
		t.Fatalf("before the exception: %s", d.Decision)
	}
	x, diags, err := f.store.Add(t.Context(), fetchRequest("2026-11-30"), f.base)
	if err != nil {
		t.Fatalf("Add: %v %v", err, diags)
	}
	want := policy.Exception{
		ID: "exc-00000001", Relaxes: "no-fetch", RelaxesLayer: "system", Reason: "Release rehearsal.", Ticket: "REL-88",
		GrantedBy: "alice", GrantedAt: "2026-11-20", Expires: "2026-11-30",
	}
	if diff := cmp.Diff(want, x, cmp.FilterPath(func(p cmp.Path) bool { return p.Last().String() == ".When" || p.Last().String() == ".Then" }, cmp.Ignore())); diff != "" {
		t.Fatalf("exception (-want +got):\n%s", diff)
	}
	text := f.file(t)
	if !regexp.MustCompile(`(?m)^name: exc-[0-9a-f]{8}$`).MatchString(text) || !strings.HasPrefix(text, "version: 1\n") {
		t.Fatalf("exceptions.yaml:\n%s", text)
	}
	if res := policy.Validate(append(f.base, policy.Input{Data: []byte(text), File: "user-1-exceptions", Layer: policy.LayerUser}),
		policy.CheckOptions{Checks: policy.ValidateOptions{Today: "2026-11-20"}}); !res.Valid {
		t.Fatalf("written file does not validate: %v", res.Diagnostics)
	}
	if diff := cmp.Diff([]excEvent{{state.EventExceptionAdded, x.ID, "2026-11-30", "system/no-fetch"}}, *f.events); diff != "" {
		t.Fatalf("events (-want +got):\n%s", diff)
	}
	d := f.evaluate(t)
	if d.Decision != "auto" || d.ExceptionID != x.ID {
		t.Fatalf("decision %s, exception_id %q; want auto, %s", d.Decision, d.ExceptionID, x.ID)
	}
	env := event.Envelope{ID: "evt_" + strings.Repeat("0", 25) + "1", TS: f.clock.Now(), Version: "0.1.0"}
	call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", Kind: "net_fetch", SessionModeSource: "default"}
	rec, err := event.NewDecision(env, call, d, event.Resolved{Resolution: "none"})
	if err != nil || rec.ExceptionID != x.ID {
		t.Fatalf("decision record exception_id = %q (%v)", rec.ExceptionID, err)
	}
	// A second exception keeps the document name and gets its own id.
	name := regexp.MustCompile(`(?m)^name: .*$`).FindString(text)
	if _, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-25"), f.base); err != nil {
		t.Fatal(err)
	}
	if text := f.file(t); !strings.Contains(text, name+"\n") || strings.Count(text, "- id: exc-") != 2 {
		t.Fatalf("second add:\n%s", text)
	}
}

// TestExceptionRejected: US-3.16 row 2 and the checks of guard-runtime §12.3; a rejected
// exception leaves the file unchanged and logs nothing.
func TestExceptionRejected(t *testing.T) {
	t.Parallel()
	edit := func(change func(*state.ExceptionRequest)) state.ExceptionRequest {
		r := fetchRequest("2026-11-30")
		change(&r)
		return r
	}
	cases := map[string]state.ExceptionRequest{
		"45 days ahead":         fetchRequest("2027-01-04"),
		"31 days ahead":         fetchRequest("2026-12-21"),
		"in the past":           fetchRequest("2026-11-19"),
		"not a date":            fetchRequest("2026-13-01"),
		"no reason":             edit(func(r *state.ExceptionRequest) { r.Reason = "" }),
		"unknown rule":          edit(func(r *state.ExceptionRequest) { r.Rule = "system/nope" }),
		"not relaxable":         edit(func(r *state.ExceptionRequest) { r.Rule, r.When = "system/no-mcp", "{kind: mcp_call}" }),
		"final rule":            edit(func(r *state.ExceptionRequest) { r.Rule, r.When = "system/no-push", "{kind: shell}" }),
		"wrong layer":           edit(func(r *state.ExceptionRequest) { r.Rule = "org/no-fetch" }),
		"unqualified rule":      edit(func(r *state.ExceptionRequest) { r.Rule = "no-fetch" }),
		"builtin rule":          edit(func(r *state.ExceptionRequest) { r.Rule = "builtin/secrets-read" }),
		"unknown matcher":       edit(func(r *state.ExceptionRequest) { r.When = "{bogus: 1}" }),
		"matcher not YAML":      edit(func(r *state.ExceptionRequest) { r.When = "{kind: [" }),
		"matcher a list":        edit(func(r *state.ExceptionRequest) { r.When = "[net_fetch]" }),
		"matcher empty":         edit(func(r *state.ExceptionRequest) { r.When = "" }),
		"then as strict":        edit(func(r *state.ExceptionRequest) { r.Then = "blocked" }),
		"then unknown":          edit(func(r *state.ExceptionRequest) { r.Then = "maybe" }),
		"JSON matcher, 73 days": edit(func(r *state.ExceptionRequest) { r.When = `{"kind": "net_fetch"}`; r.Expires = "2027-02-01" }),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newExcFixture(t)
			if _, _, err := f.store.Add(t.Context(), req, f.base); !errors.Is(err, state.ErrExceptionInvalid) {
				t.Fatalf("Add = %v, want ErrExceptionInvalid", err)
			}
			if f.file(t) != "" || len(*f.events) != 0 {
				t.Fatalf("a rejected exception wrote %q or events %v", f.file(t), *f.events)
			}
		})
	}
	// The 45-day case names POL-E033.
	f := newExcFixture(t)
	_, diags, _ := f.store.Add(t.Context(), fetchRequest("2027-01-04"), f.base)
	if len(diags) == 0 || diags[0].Code != policy.CodeException {
		t.Fatalf("diagnostics = %v, want %s", diags, policy.CodeException)
	}
}

// TestExceptionExpired: US-3.16 row 3. An expired exception is ignored by evaluation, listed as
// expired, and reported as "1 expired exception".
func TestExceptionExpired(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	f.clock.now = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	x, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-11"), f.base)
	if err != nil {
		t.Fatal(err)
	}
	if d := f.evaluate(t); d.ExceptionID != x.ID {
		t.Fatalf("not followed while valid: %+v", d)
	}
	f.clock.now = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	if d := f.evaluate(t); d.Decision != "blocked" || d.ExceptionID != "" {
		t.Fatalf("expired exception followed: %s %q", d.Decision, d.ExceptionID)
	}
	docs, err := f.store.Input(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	views, err := state.ListExceptions(append(f.base, docs...), "2026-11-20")
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || !views[0].Expired || views[0].RuleID != "system/no-fetch" || views[0].Source != "user-1-exceptions" {
		t.Fatalf("views = %+v", views)
	}
	if got := state.ExpiredText(views); got != "1 expired exception" {
		t.Fatalf("ExpiredText = %q", got)
	}
	two := append(views, state.ExceptionView{Expired: true}, state.ExceptionView{})
	if got := state.ExpiredText(two); got != "2 expired exceptions" {
		t.Fatalf("ExpiredText = %q", got)
	}
	if got := state.ExpiredText(views[:0]); got != "" {
		t.Fatalf("ExpiredText of none = %q", got)
	}
}

// TestExceptionNotYetValid: an exception is ignored before granted_at without being reported as
// expired, valid from granted_at to expires inclusive, and expired after it.
func TestExceptionNotYetValid(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	if _, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-30"), f.base); err != nil {
		t.Fatal(err)
	}
	docs, err := f.store.Input(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		today            string
		pending, ignored bool
		text             string
	}{
		{"2026-11-19", true, true, ""},
		{"2026-11-20", false, false, ""},
		{"2026-11-30", false, false, ""},
		{"2026-12-01", false, true, "1 expired exception"},
	} {
		views, err := state.ListExceptions(docs, tc.today)
		if err != nil || len(views) != 1 {
			t.Fatalf("%s: views = %+v, %v", tc.today, views, err)
		}
		if v := views[0]; v.NotYetValid != tc.pending || v.Expired != tc.ignored || state.ExpiredText(views) != tc.text {
			t.Errorf("%s: NotYetValid %t, Expired %t, text %q; want %t, %t, %q", tc.today, v.NotYetValid, v.Expired, state.ExpiredText(views), tc.pending, tc.ignored, tc.text)
		}
	}
}

// TestExceptionRemove: remove deletes a user-layer exception and logs guard.exception.removed;
// an unknown id is ErrNoException and changes nothing.
func TestExceptionRemove(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	a, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-30"), f.base)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-25"), f.base)
	if err != nil {
		t.Fatal(err)
	}
	before := f.file(t)
	if _, err := f.store.Remove(t.Context(), "exc-ffffffff"); !errors.Is(err, state.ErrNoException) || f.file(t) != before {
		t.Fatalf("Remove unknown = %v", err)
	}
	got, err := f.store.Remove(t.Context(), a.ID)
	if err != nil || got.ID != a.ID {
		t.Fatalf("Remove = %+v, %v", got, err)
	}
	if text := f.file(t); strings.Contains(text, a.ID) || !strings.Contains(text, b.ID) {
		t.Fatalf("after remove:\n%s", text)
	}
	last := (*f.events)[len(*f.events)-1]
	if diff := cmp.Diff(excEvent{state.EventExceptionRemoved, a.ID, "2026-11-30", "system/no-fetch"}, last); diff != "" {
		t.Fatalf("event (-want +got):\n%s", diff)
	}
}

// excHand is an exceptions.yaml edited by hand: comments, keys in another order, a quoted date.
const excHand = `# Exceptions of Alice, reviewed on Mondays.
version: 1
name: exc-0000000f
mode: enforce
exceptions:
    # The rehearsal needs the mirror.
    - reason: Release rehearsal.
      id: exc-000000aa
      relaxes: no-fetch
      relaxes_layer: system
      when: {kind: net_fetch}
      then: auto
      granted_at: "2026-11-20"
      expires: "2026-11-25" # end of the freeze
    # The import job.
    - expires: "2026-11-30"
      id: exc-000000bb
      relaxes: no-fetch
      relaxes_layer: system
      when: {kind: net_fetch} # any host
      then: auto
      reason: Import job.
      granted_at: "2026-11-20"
`

// TestExceptionKeepsHandEdits: remove takes out only its own entry with its comments, and add
// only appends: the other comments, the key order and the quoting of a hand-edited file stay.
func TestExceptionKeepsHandEdits(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	if err := os.WriteFile(f.store.Path(), []byte(excHand), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-28"), f.base); err != nil {
		t.Fatal(err)
	}
	text := f.file(t)
	if !strings.HasPrefix(text, excHand) || !strings.Contains(strings.TrimPrefix(text, excHand), "id: exc-00000001\n") {
		t.Fatalf("after add:\n%s", text)
	}
	if _, err := f.store.Remove(t.Context(), "exc-00000001"); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(excHand, f.file(t)); diff != "" {
		t.Fatalf("add and remove did not restore the file (-want +got):\n%s", diff)
	}
	if _, err := f.store.Remove(t.Context(), "exc-000000aa"); err != nil {
		t.Fatal(err)
	}
	head, rest, _ := strings.Cut(excHand, "    # The rehearsal")
	_, rest, _ = strings.Cut(rest, "# end of the freeze\n")
	if diff := cmp.Diff(head+rest, f.file(t)); diff != "" {
		t.Fatalf("after remove (-want +got):\n%s", diff)
	}
}

// TestExceptionRemoveAnchored: an entry whose anchor a later entry uses can still be removed;
// the later entry keeps its content.
func TestExceptionRemoveAnchored(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	doc := strings.Replace(excHand, "when: {kind: net_fetch}\n", "when: &m {kind: net_fetch}\n", 1)
	doc = strings.Replace(doc, "when: {kind: net_fetch} # any host", "when: *m", 1)
	if err := os.WriteFile(f.store.Path(), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Remove(t.Context(), "exc-000000aa"); err != nil {
		t.Fatal(err)
	}
	text := f.file(t)
	d, err := policy.Parse([]byte(text), policy.Options{File: "user-1-exceptions", Layer: policy.LayerUser})
	if err != nil || len(d.Exceptions) != 1 || d.Exceptions[0].ID != "exc-000000bb" || !strings.Contains(text, "kind: net_fetch") {
		t.Fatalf("after remove (%v):\n%s", err, text)
	}
}

// TestExceptionFailClosed: a file not in the form guard except writes is not edited, an id
// collision is retried, and an exception that cannot be logged is rolled back.
func TestExceptionFailClosed(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	foreign := "version: 1\nname: mine\nrules:\n  - {id: r, when: {kind: shell}, then: ask, reason: R.}\n"
	if err := os.WriteFile(f.store.Path(), []byte(foreign), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-30"), f.base); !errors.Is(err, state.ErrExceptionStore) || f.file(t) != foreign {
		t.Fatalf("Add over a foreign file = %v", err)
	}

	g := newExcFixture(t)
	ids := []string{"exc-0000000a", "exc-0000000a", "exc-0000000a", "exc-0000000b"}
	g.store.NewID = func() string { id := ids[0]; ids = ids[1:]; return id }
	if _, _, err := g.store.Add(t.Context(), fetchRequest("2026-11-30"), g.base); err != nil {
		t.Fatal(err)
	}
	if x, _, err := g.store.Add(t.Context(), fetchRequest("2026-11-30"), g.base); err != nil || x.ID != "exc-0000000b" {
		t.Fatalf("collision: %+v %v", x, err)
	}

	h := newExcFixture(t)
	h.store.Log = func(context.Context, string, string, string, string) error { return errors.New("log not writable") }
	if _, _, err := h.store.Add(t.Context(), fetchRequest("2026-11-30"), h.base); err == nil || h.file(t) != "" {
		t.Fatalf("an unlogged exception was kept: %v\n%s", err, h.file(t))
	}
}

// TestExceptionLoggedBeforeWritten: guard.exception.added is recorded while exceptions.yaml
// still holds the previous content, so a process killed between the two steps leaves an event
// without an exception, never an exception without its event; a write that fails after the
// event adds nothing. guard.exception.removed is recorded after the exception is gone, the
// stricter side for a removal.
func TestExceptionLoggedBeforeWritten(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	var seen []string
	f.store.Log = func(_ context.Context, typ, id, _, _ string) error {
		seen = append(seen, typ+" "+id+" "+fmt.Sprint(strings.Contains(f.file(t), id)))
		return nil
	}
	x, _, err := f.store.Add(t.Context(), fetchRequest("2026-11-30"), f.base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Remove(t.Context(), x.ID); err != nil {
		t.Fatal(err)
	}
	want := []string{state.EventExceptionAdded + " " + x.ID + " false", state.EventExceptionRemoved + " " + x.ID + " false"}
	if diff := cmp.Diff(want, seen); diff != "" {
		t.Fatalf("file content when logged (-want +got):\n%s", diff)
	}

	g := newExcFixture(t)
	t.Cleanup(func() { _ = os.Chmod(g.store.Home, 0o700) })
	g.store.Log = func(context.Context, string, string, string, string) error { return os.Chmod(g.store.Home, 0o500) }
	if _, _, err := g.store.Add(t.Context(), fetchRequest("2026-11-30"), g.base); !errors.Is(err, state.ErrExceptionStore) || g.file(t) != "" {
		t.Fatalf("Add with an unwritable home = %v\n%s", err, g.file(t))
	}
}

// TestExceptionFragment: --scope repo validates as a repository layer and returns the YAML
// fragment without writing anything.
func TestExceptionFragment(t *testing.T) {
	t.Parallel()
	f := newExcFixture(t)
	repoBase := []policy.Input{{Data: []byte(strings.ReplaceAll(excSystem, "[user]", "[repo]")), File: "system", Layer: policy.LayerSystem}}
	text, diags, err := f.store.Fragment(fetchRequest("2026-11-30"), repoBase)
	if err != nil {
		t.Fatalf("Fragment: %v %v", err, diags)
	}
	for _, want := range []string{"exceptions:\n", "relaxes: no-fetch\n", "relaxes_layer: system\n", "expires: \"2026-11-30\"\n", "granted_by: alice\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("fragment lacks %q:\n%s", want, text)
		}
	}
	if f.file(t) != "" || len(*f.events) != 0 {
		t.Fatal("Fragment wrote the exceptions file or logged")
	}
	if _, _, err := f.store.Fragment(fetchRequest("2026-11-30"), f.base); !errors.Is(err, state.ErrExceptionInvalid) {
		t.Fatalf("Fragment of a rule not relaxable by repo = %v", err)
	}
}

// FuzzExceptionsFile: no content of exceptions.yaml panics Add or Remove, and a failed Add or
// Remove leaves the file byte-identical.
func FuzzExceptionsFile(f *testing.F) {
	f.Add("version: 1\nname: exc-0000000f\nmode: enforce\nexceptions: []\n")
	f.Add(excHand)
	f.Add("version: 1\nname: mine\nrules: []\n")
	f.Add("{")
	f.Fuzz(func(t *testing.T, content string) {
		fx := newExcFixture(t)
		if err := os.WriteFile(fx.store.Path(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := fx.store.Add(context.Background(), fetchRequest("2026-11-30"), fx.base); err != nil && fx.file(t) != content {
			t.Fatalf("a failed Add changed the file: %v", err)
		}
		before := fx.file(t)
		if _, err := fx.store.Remove(context.Background(), "exc-ffffffff"); err != nil && fx.file(t) != before {
			t.Fatalf("a failed Remove changed the file: %v", err)
		}
	})
}
