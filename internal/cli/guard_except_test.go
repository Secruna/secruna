// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
)

const exceptSystem = "version: 1\nname: acme\nmode: enforce\nrules:\n" +
	"  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user, repo]}\n"

type exceptFixture struct {
	clock *approveClock
	store state.ExceptionStore
	opts  cli.GuardExceptOptions
}

func newExceptFixture(t *testing.T) *exceptFixture {
	t.Helper()
	c := &approveClock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}
	home := t.TempDir()
	system := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(system, []byte(exceptSystem), 0o600); err != nil {
		t.Fatal(err)
	}
	return &exceptFixture{
		clock: c,
		store: state.ExceptionStore{Home: home, Now: c.Now, Log: cli.ExceptionEvents(home, "0.0.0-test", c.Now)},
		opts: cli.GuardExceptOptions{
			Rule: "system/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.",
			Expires: "2026-11-30", Ticket: "REL-88", Scope: "user", GrantedBy: "alice", SystemPath: system,
		},
	}
}

func (f *exceptFixture) add(t *testing.T, in tty.Inputs) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := cli.GuardExceptAdd(t.Context(), f.opts, in, f.store, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (f *exceptFixture) list(t *testing.T, all bool) string {
	t.Helper()
	var out, errOut bytes.Buffer
	opts := f.opts
	opts.All = all
	if code := cli.GuardExceptList(t.Context(), opts, f.store, &out, &errOut); code != cli.ExitOK {
		t.Fatalf("list: exit %d %s", code, errOut.String())
	}
	return out.String()
}

var excID = regexp.MustCompile(`exc-[0-9a-f]{8}`)

// TestGuardExceptAddListRemove: add asks for the typed code, writes the user-layer file with
// granted_by and logs guard.exception.added; list shows it, --all shows expired ones; remove
// deletes it and logs guard.exception.removed.
func TestGuardExceptAddListRemove(t *testing.T) {
	t.Parallel()
	f := newExceptFixture(t)
	code, stdout, stderr := f.add(t, typist(&codeTerm{}))
	if code != cli.ExitOK {
		t.Fatalf("add: exit %d\n%s\n%s", code, stdout, stderr)
	}
	id := excID.FindString(stdout)
	data, err := os.ReadFile(f.store.Path())
	if id == "" || err != nil || !strings.Contains(string(data), "id: "+id) || !strings.Contains(string(data), "granted_by: alice") {
		t.Fatalf("add: stdout %q, file %q (%v)", stdout, data, err)
	}
	if log := events(t, f.store.Home); !strings.Contains(log, `"type":"guard.exception.added"`) || !strings.Contains(log, `"exception_id":"`+id+`"`) {
		t.Fatalf("guard.exception.added not logged:\n%s", log)
	}
	if got := f.list(t, false); !strings.Contains(got, id) || !strings.Contains(got, "system/no-fetch") || !strings.Contains(got, "2026-11-30") || !strings.Contains(got, "REL-88") {
		t.Fatalf("list:\n%s", got)
	}
	f.clock.Add(15 * 24 * time.Hour)
	if got := f.list(t, false); strings.Contains(got, id) || !strings.Contains(got, "1 expired exception") {
		t.Fatalf("list after expiry:\n%s", got)
	}
	if got := f.list(t, true); !strings.Contains(got, id) || !strings.Contains(got, "expired, ignored") {
		t.Fatalf("list --all after expiry:\n%s", got)
	}
	var out, errOut bytes.Buffer
	if code := cli.GuardExceptRemove(t.Context(), id, f.opts, typist(&codeTerm{}), f.store, &out, &errOut); code != cli.ExitOK {
		t.Fatalf("remove: exit %d %s", code, errOut.String())
	}
	if log := events(t, f.store.Home); !strings.Contains(log, `"type":"guard.exception.removed"`) {
		t.Fatalf("guard.exception.removed not logged:\n%s", log)
	}
	if got := f.list(t, true); strings.Contains(got, id) {
		t.Fatalf("removed exception still listed:\n%s", got)
	}
	out.Reset()
	errOut.Reset()
	if code := cli.GuardExceptRemove(t.Context(), id, f.opts, typist(&codeTerm{}), f.store, &out, &errOut); code != cli.ExitFindings {
		t.Fatalf("remove unknown: exit %d", code)
	}
}

// TestGuardExceptRefused: the caller check, a mistyped code, 45 days and a missing reason each
// refuse without writing; --scope repo prints the fragment and writes nothing.
func TestGuardExceptRefused(t *testing.T) {
	t.Parallel()
	noTTY := person("")
	noTTY.StdoutTerminal = false
	cases := map[string]struct {
		in   tty.Inputs
		edit func(*cli.GuardExceptOptions)
		code int
		want string
	}{
		"no TTY":        {in: noTTY, code: cli.ExitUsage, want: "must be run by a person in an interactive terminal"},
		"mistyped code": {in: typist(&codeTerm{typo: true}), code: cli.ExitUsage, want: "code"},
		"45 days":       {in: typist(&codeTerm{}), edit: func(o *cli.GuardExceptOptions) { o.Expires = "2027-01-04" }, code: cli.ExitFindings, want: "POL-E033"},
		"no reason":     {in: typist(&codeTerm{}), edit: func(o *cli.GuardExceptOptions) { o.Reason = "" }, code: cli.ExitFindings, want: "/reason"},
		"bad scope":     {in: typist(&codeTerm{}), edit: func(o *cli.GuardExceptOptions) { o.Scope = "org" }, code: cli.ExitUsage, want: "--scope"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newExceptFixture(t)
			if tc.edit != nil {
				tc.edit(&f.opts)
			}
			code, stdout, stderr := f.add(t, tc.in)
			if code != tc.code || !strings.Contains(stdout+stderr, tc.want) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q\nwant %d and %q", code, stdout, stderr, tc.code, tc.want)
			}
			if _, err := os.Stat(f.store.Path()); err == nil {
				t.Fatal("a refused exception wrote exceptions.yaml")
			}
		})
	}
	f := newExceptFixture(t)
	f.opts.Scope = "repo"
	code, stdout, stderr := f.add(t, typist(&codeTerm{}))
	if code != cli.ExitOK || !strings.Contains(stdout, "exceptions:\n") || !strings.Contains(stdout, "relaxes: no-fetch") {
		t.Fatalf("--scope repo: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(f.store.Path()); err == nil || events(t, f.store.Home) != "" {
		t.Fatal("--scope repo wrote the user file or logged")
	}
}

// TestGuardExceptListNotYetValid: an exception whose granted_at is after today is not called
// expired; list leaves it out and counts it, and --all shows it as not yet valid.
func TestGuardExceptListNotYetValid(t *testing.T) {
	t.Parallel()
	f := newExceptFixture(t)
	if code, _, stderr := f.add(t, typist(&codeTerm{})); code != cli.ExitOK {
		t.Fatalf("add: exit %d %s", code, stderr)
	}
	f.clock.Add(-24 * time.Hour)
	if got := f.list(t, false); got != "No active exceptions.\n(1 exception not yet valid, ignored; --all lists it)\n" {
		t.Fatalf("list before granted_at:\n%s", got)
	}
	if got := f.list(t, true); !strings.Contains(got, "not yet valid, ignored") || strings.Contains(got, "expired") {
		t.Fatalf("list --all before granted_at:\n%s", got)
	}
}

// TestGuardExceptCodeTimeout: a code that is not typed within 60 seconds adds and removes
// nothing, and the message names the time limit (guard-runtime §10.2).
func TestGuardExceptCodeTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newExceptFixture(t)
		silent := person("")
		silent.Open = func() (io.ReadWriteCloser, error) { return &silentTerm{closed: make(chan struct{})}, nil }
		start := time.Now()
		if code, _, stderr := f.add(t, silent); code != cli.ExitUsage || !strings.Contains(stderr, "within 60 seconds") {
			t.Fatalf("add: exit %d, stderr %q; want 2 and the time limit", code, stderr)
		}
		var out, errOut bytes.Buffer
		if code := cli.GuardExceptRemove(t.Context(), "exc-0000000a", f.opts, silent, f.store, &out, &errOut); code != cli.ExitUsage || !strings.Contains(errOut.String(), "within 60 seconds") {
			t.Fatalf("remove: exit %d, stderr %q; want 2 and the time limit", code, errOut.String())
		}
		if waited := time.Since(start); waited != 2*time.Minute {
			t.Fatalf("waited %s for two codes, want 2m", waited)
		}
		if _, err := os.Stat(f.store.Path()); err == nil {
			t.Fatal("an unconfirmed exception wrote exceptions.yaml")
		}
	})
}
