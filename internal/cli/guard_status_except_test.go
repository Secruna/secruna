// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"testing"
	"testing/synctest"
	"time"

	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/policy"
)

// TestGuardStatusReportsExpiredException: acceptance criterion 1, US-3.16 row 3. An exception
// written by except add that has since expired is counted by guard status as one expired
// exception, in the text and the JSON form, using the fake clock of testing/synctest.
func TestGuardStatusReportsExpiredException(t *testing.T) {
	user := t.TempDir()
	t.Setenv("HOME", user)
	t.Setenv("USERPROFILE", user)
	t.Chdir(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		system := "version: 1\nname: acme\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user]}\n"
		store := state.ExceptionStore{
			Home: filepath.Join(user, ".secruna"),
			Now:  func() time.Time { return time.Date(1999, 12, 1, 9, 0, 0, 0, time.UTC) },
			Log:  func(context.Context, string, string, string, string) error { return nil },
		}
		req := state.ExceptionRequest{Rule: "system/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.", Expires: "1999-12-10", GrantedBy: "alice"}
		if _, diags, err := store.Add(t.Context(), req, []policy.Input{{Data: []byte(system), File: "system", Layer: policy.LayerSystem}}); err != nil {
			t.Fatalf("add: %v %v", err, diags)
		}
		run := func(args ...string) string {
			var stdout, stderr bytes.Buffer
			code := ExitOK
			cmd := newGuard(t.Context(), &stdout, &stderr, Build{Version: "0.0.0-test"}, &code)
			cmd.SetArgs(append([]string{"status"}, args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			return stdout.String()
		}
		if out := run(); !regexp.MustCompile(`(?m)^exceptions\b.*\b0 active · 1 expired$`).MatchString(out) {
			t.Fatalf("text form does not report 1 expired exception:\n%s", out)
		}
		var doc struct {
			Exceptions *struct{ Active, Expired int } `json:"exceptions"`
		}
		if out := run("--json"); json.Unmarshal([]byte(out), &doc) != nil || doc.Exceptions == nil || doc.Exceptions.Expired != 1 || doc.Exceptions.Active != 0 {
			t.Fatalf("JSON form does not report 1 expired exception:\n%s", out)
		}
	})
}

// TestGuardStatusNamesActiveException: guard status names an active exception with its id and last day in the text
// form, as the user needs both to review it.
func TestGuardStatusNamesActiveException(t *testing.T) {
	home := statusHome(t)
	t.Chdir(t.TempDir())
	store := state.ExceptionStore{
		Home:  filepath.Join(home, ".secruna"),
		Now:   logNow,
		NewID: func() string { return "exc-0a1b2c3d" },
		Log:   func(context.Context, string, string, string, string) error { return nil },
	}
	system := "version: 1\nname: acme\nrules:\n  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [user]}\n"
	expires := logNow().AddDate(0, 0, 7).Format(time.DateOnly)
	req := state.ExceptionRequest{Rule: "system/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.", Expires: expires, GrantedBy: "alice"}
	if _, diags, err := store.Add(t.Context(), req, []policy.Input{{Data: []byte(system), File: "system", Layer: policy.LayerSystem}}); err != nil {
		t.Fatalf("add: %v %v", err, diags)
	}
	if _, out := executeGuardStatus(t); !regexp.MustCompile(`(?m)^exceptions\s+1 active \(exc-0a1b2c3d, expires ` + expires + `\) · 0 expired$`).MatchString(out) {
		t.Fatalf("the active exception is not named:\n%s", out)
	}
}
