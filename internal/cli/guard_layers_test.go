// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
)

// layerOrg has a test that passes only with the built-in layer below it, as Control validates it.
const layerOrg = "version: 1\nname: acme-org\nmode: enforce\nrules:\n" +
	"  - {id: no-fetch, when: {kind: net_fetch}, then: blocked, reason: No fetches., relaxable_by: [team, repo, user]}\n" +
	"  - {id: no-mcp, when: {kind: mcp_call}, then: ask, reason: MCP needs a look.}\n" +
	"tests:\n  - {action: {read: \"~/.ssh/id_ed25519\"}, expect: blocked}\n"

const layerTeam = "version: 1\nname: payments\nmode: enforce\nrules:\n" +
	"  - {id: no-npm, when: {kind: shell, program: npm}, then: blocked, reason: Use the mirror., relaxable_by: [user]}\n" +
	"exceptions:\n  - {id: team-fetch, relaxes: no-fetch, relaxes_layer: org, when: {kind: net_fetch, scheme: https}, then: auto," +
	" reason: Mirror., granted_at: \"2026-11-10\", expires: \"2026-11-30\"}\n"

const layerRepo = "version: 1\nname: repo\nmode: enforce\nrules:\n" +
	"  - {id: no-make, when: {kind: shell, program: make}, then: blocked, reason: Use the task runner., relaxable_by: [user]}\n"

const noPause = "settings: {allow_pause: false}\n"

func layersNow() time.Time { return time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC) }

// layersDevice is an enrolled device in the team payments that holds a signed bundle with the
// documents org and team, and a repository with the policy repo, trusted or not.
func layersDevice(t *testing.T, org, team, repo string, trusted bool) (home, dir string) {
	t.Helper()
	keys, envelopes := syncVectorEnvelopes(t)
	home, dir = t.TempDir(), t.TempDir()
	dev := loginDeviceFixture(t)
	dev.Keyset, dev.OrgID, dev.DeviceID = keys, "org_01jcz8p4m2n6q8r0s2t4v6w8x0", "dev_01jd3m9x7k2q4w8e6r5t1y0v9z"
	if err := controlclient.SaveDevice(t.Context(), home, dev); err != nil {
		t.Fatal(err)
	}
	var e struct{ Payload []byte }
	var b bundle.Bundle
	if err := json.Unmarshal(envelopes["BV-01"], &e); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(e.Payload, &b); err != nil {
		t.Fatal(err)
	}
	for i, content := range map[int]string{1: org, 2: team} { // the documents of the first stage
		b.Documents[i].Content, b.Documents[i].SHA256 = content, policy.Digest([]byte(content))
	}
	statusWrite(t, filepath.Join(home, "control", "bundle.dsse.json"), sealConformance(t, bundle.BundlePayloadType, &b))
	statusWrite(t, filepath.Join(home, "control", "membership.dsse.json"), envelopes["BV-04"])
	statusWrite(t, filepath.Join(dir, ".secruna", "policy.yaml"), []byte(repo))
	if trusted {
		store := state.TrustStore{Home: home, Now: layersNow, Log: func(context.Context, string, string, string) error { return nil }}
		if _, err := store.Trust(t.Context(), dir, "", []byte(repo), state.TrustLint{}); err != nil {
			t.Fatal(err)
		}
	}
	return home, dir
}

// layersPerson is a person who types the code shown on the terminal.
func layersPerson() tty.Inputs {
	return scriptedPerson(&scriptTerm{answers: []string{"{code}"}}, true)
}

// breakBundle replaces the held bundle by one that does not verify.
func breakBundle(t *testing.T, home string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, "control", "bundle.dsse.json"), []byte("{not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestGuardPauseEveryLayer: allow_pause: false of the held organisation document, of a team
// overlay and of the trusted policy of the working directory's repository each refuse a pause;
// an untrusted repository policy takes no part, and a held bundle that does not verify refuses.
func TestGuardPauseEveryLayer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		org, team, repo string
		trusted, broken bool
		code            int
		want            string
	}{
		{name: "no layer forbids", trusted: true, code: ExitOK},
		{name: "organisation", org: noPause, code: ExitUsage, want: "allow_pause: false"},
		{name: "team", team: noPause, code: ExitUsage, want: "allow_pause: false"},
		{name: "trusted repository", repo: noPause, trusted: true, code: ExitUsage, want: "allow_pause: false"},
		{name: "untrusted repository", repo: noPause, code: ExitOK},
		{name: "unverified bundle", broken: true, code: ExitUsage, want: "cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home, dir := layersDevice(t, layerOrg+tc.org, layerTeam+tc.team, layerRepo+tc.repo, tc.trusted)
			if tc.broken {
				breakBundle(t, home)
			}
			opts := guardPauseOptions{For: "5m", Reason: "bootstrap script", SystemPath: filepath.Join(dir, "absent.yaml"), Dir: dir, Version: "0.1.0"}
			store := state.PauseStore{Home: home, Now: layersNow, Log: pauseEvents(home, "0.1.0", layersNow)}
			var out, errOut bytes.Buffer
			code := guardPause(t.Context(), opts, layersPerson(), store, &out, &errOut)
			if code != tc.code || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %d and %q", code, out.String(), errOut.String(), tc.code, tc.want)
			}
			if _, err := os.Stat(filepath.Join(home, "state", "pause.json")); (err == nil) != (tc.code == ExitOK) {
				t.Fatalf("exit %d, pause.json: %v", code, err)
			}
		})
	}
}

// TestGuardExceptEveryLayer: except add relaxes a rule of the held organisation document, of a
// team overlay and of the trusted repository policy when that rule allows it, and refuses the
// rule of an untrusted repository, a rule that is not relaxable and an unverified bundle.
func TestGuardExceptEveryLayer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, rule, when string
		trusted, broken  bool
		code             int
		want             string
	}{
		{name: "organisation", rule: "org/no-fetch", when: "{kind: net_fetch}", code: ExitOK},
		{name: "team", rule: "team:payments/no-npm", when: "{kind: shell, program: npm}", code: ExitOK},
		{name: "trusted repository", rule: "repo/no-make", when: "{kind: shell, program: make}", trusted: true, code: ExitOK},
		{name: "untrusted repository", rule: "repo/no-make", when: "{kind: shell, program: make}", code: ExitFindings, want: "no-make"},
		{name: "not relaxable", rule: "org/no-mcp", when: "{kind: mcp_call}", code: ExitFindings, want: "POL-E032"},
		{name: "unverified bundle", rule: "org/no-fetch", when: "{kind: net_fetch}", broken: true, code: ExitInternal, want: "cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home, dir := layersDevice(t, layerOrg, layerTeam, layerRepo, tc.trusted)
			if tc.broken {
				breakBundle(t, home)
			}
			opts := guardExceptOptions{
				Rule: tc.rule, When: tc.when, Then: "auto", Reason: "Release rehearsal.", Expires: "2026-11-30", Scope: "user",
				GrantedBy: "alice", SystemPath: filepath.Join(dir, "absent.yaml"), Dir: dir, Version: "0.1.0",
			}
			store := state.ExceptionStore{Home: home, Now: layersNow, Log: exceptionEvents(home, "0.1.0", layersNow), Builtin: mustBuiltin()}
			var out, errOut bytes.Buffer
			code := guardExceptAdd(t.Context(), opts, layersPerson(), store, &out, &errOut)
			if code != tc.code || !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %d and %q", code, out.String(), errOut.String(), tc.code, tc.want)
			}
			if _, err := os.Stat(store.Path()); (err == nil) != (tc.code == ExitOK) {
				t.Fatalf("exit %d, exceptions.yaml: %v", code, err)
			}
		})
	}
}

// TestGuardExceptListEveryLayer: except list shows the exception of a team overlay with its
// source, and fails instead of listing the local layers alone when the bundle does not verify.
func TestGuardExceptListEveryLayer(t *testing.T) {
	t.Parallel()
	home, dir := layersDevice(t, layerOrg, layerTeam, layerRepo, true)
	opts := guardExceptOptions{SystemPath: filepath.Join(dir, "absent.yaml"), Dir: dir, Version: "0.1.0"}
	store := state.ExceptionStore{Home: home, Now: layersNow}
	var out, errOut bytes.Buffer
	const want = "team-fetch  org/no-fetch  expires 2026-11-30  ticket -  source team:payments  active\n"
	if code := guardExceptList(t.Context(), opts, store, &out, &errOut); code != ExitOK || out.String() != want {
		t.Fatalf("exit %d, stdout %q, stderr %q; want %q", code, out.String(), errOut.String(), want)
	}
	breakBundle(t, home)
	out.Reset()
	if code := guardExceptList(t.Context(), opts, store, &out, &errOut); code != ExitInternal || out.String() != "" || !strings.Contains(errOut.String(), "cannot be read") {
		t.Fatalf("unverified bundle: exit %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

// TestGuardExceptRepoScopeEveryLayer: --scope repo prints the fragment for a rule of the held
// organisation document whether or not the repository's own policy is trusted, and writes nothing.
func TestGuardExceptRepoScopeEveryLayer(t *testing.T) {
	t.Parallel()
	for _, trusted := range []bool{true, false} {
		home, dir := layersDevice(t, layerOrg, layerTeam, layerRepo, trusted)
		opts := guardExceptOptions{
			Rule: "org/no-fetch", When: "{kind: net_fetch}", Then: "auto", Reason: "Release rehearsal.", Expires: "2026-11-30", Scope: "repo",
			GrantedBy: "alice", SystemPath: filepath.Join(dir, "absent.yaml"), Dir: dir, Version: "0.1.0",
		}
		store := state.ExceptionStore{Home: home, Now: layersNow, Log: exceptionEvents(home, "0.1.0", layersNow), Builtin: mustBuiltin()}
		var out, errOut bytes.Buffer
		if code := guardExceptAdd(t.Context(), opts, layersPerson(), store, &out, &errOut); code != ExitOK || !strings.Contains(out.String(), "relaxes: no-fetch") {
			t.Fatalf("trusted %t: exit %d, stdout %q, stderr %q", trusted, code, out.String(), errOut.String())
		}
		if _, err := os.Stat(store.Path()); err == nil {
			t.Fatalf("trusted %t: --scope repo wrote exceptions.yaml", trusted)
		}
	}
}
