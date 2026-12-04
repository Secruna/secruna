// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"math/rand/v2"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// propIterations is the number of generated actions per property. The generator is seeded
// with a constant, so that every run checks the same actions.
const propIterations = 300

const (
	interactive = "interactive"
	unattended  = "unattended"
)

func pick(r *rand.Rand, values ...string) string { return values[r.IntN(len(values))] }

func genText(r *rand.Rand) string {
	const alphabet = "abZ09 /.-_:~\"\\\nö€\U0001F600"

	chars := []rune(alphabet)
	rs := make([]rune, r.IntN(12))

	for i := range rs {
		rs[i] = chars[r.IntN(len(chars))]
	}

	return string(rs)
}

// genAction returns an action whose fingerprint members and some members outside the
// fingerprint are random. It is not a schema-valid action: Fingerprint reads seven members.
func genAction(r *rand.Rand) Action {
	return Action{
		Client:      pick(r, "claude-code", "cursor", "codex"),
		Kind:        pick(r, "shell", "file_read", "file_write", "mcp_call", "net_fetch", "subagent", "other"),
		NativeEvent: pick(r, "PreToolUse", "beforeShellExecution"),
		NativeTool:  genText(r),
		ToolUseID:   genText(r),
		InputSHA256: "sha256:" + genText(r),
		CWD:         "/" + genText(r),
		Repo:        schema.Repo{Remote: pick(r, "<local>", "<none>", "example.com/"+genText(r)), Root: "/" + genText(r)},
		Session:     schema.Session{ID: genText(r), Mode: pick(r, interactive, unattended), ModeSource: "default"},
	}
}

func otherMode(mode string) string {
	if mode == interactive {
		return unattended
	}

	return interactive
}

func mustFingerprint(t *testing.T, a Action) string {
	t.Helper()

	fp, err := Fingerprint(a)
	if err != nil || len(fp) != len("sha256:")+64 {
		t.Fatalf("Fingerprint = %q, %v; want a digest", fp, err)
	}

	return fp
}

// TestEveryFingerprintMemberIsSignificant: changing any one of the eight members of
// conventions §4.2 changes the fingerprint.
func TestEveryFingerprintMemberIsSignificant(t *testing.T) {
	t.Parallel()

	members := []struct {
		name   string
		change func(*Action)
	}{
		{"client", func(a *Action) { a.Client += "x" }},
		{"kind", func(a *Action) { a.Kind += "x" }},
		{"native_tool", func(a *Action) { a.NativeTool += "x" }},
		{"input_sha256", func(a *Action) { a.InputSHA256 += "0" }},
		{"cwd", func(a *Action) { a.CWD += "/x" }},
		{"repo_remote", func(a *Action) { a.Repo.Remote += "/x" }},
		{"session_mode", func(a *Action) { a.Session.Mode = otherMode(a.Session.Mode) }},
	}

	for _, m := range members {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()

			r := rand.New(rand.NewPCG(198, 1)) //nolint:gosec // G404: a seeded generator makes the test repeatable

			for range propIterations {
				a := genAction(r)
				before := mustFingerprint(t, a)

				m.change(&a)

				if after := mustFingerprint(t, a); after == before {
					t.Fatalf("changing %s kept the fingerprint %s", m.name, before)
				}
			}
		})
	}

	// The eighth member is the version, which Fingerprint fixes at 1.
	t.Run("v", func(t *testing.T) {
		t.Parallel()

		r := rand.New(rand.NewPCG(198, 1)) //nolint:gosec // G404: a seeded generator makes the test repeatable

		for range propIterations {
			a := genAction(r)

			m := membersOf(a)
			if m.V != 1 {
				t.Fatalf("v = %d, want 1", m.V)
			}

			m.V = 2

			other, err := m.digest()
			if err != nil || other == mustFingerprint(t, a) {
				t.Fatalf("changing v kept the fingerprint: %q, %v", other, err)
			}
		}
	})
}

// TestMembersOutsideTheFingerprintAreNotSignificant: a member that conventions §4.2 does
// not list, such as tool_use_id, does not change the fingerprint.
func TestMembersOutsideTheFingerprintAreNotSignificant(t *testing.T) {
	t.Parallel()

	members := []struct {
		name   string
		change func(*Action)
	}{
		{"tool_use_id", func(a *Action) { a.ToolUseID += "x" }},
		{"schema", func(a *Action) { a.Schema += "x" }},
		{"client_version", func(a *Action) { a.ClientVersion += "x" }},
		{"native_event", func(a *Action) { a.NativeEvent += "x" }},
		{"session.id", func(a *Action) { a.Session.ID += "x" }},
		{"session.mode_source", func(a *Action) { a.Session.ModeSource = "env_ci" }},
		{"session.client_permission_mode", func(a *Action) { a.Session.ClientPermission += "x" }},
		{"repo.root", func(a *Action) { a.Repo.Root += "/x" }},
		{"repo.branch", func(a *Action) { a.Repo.Branch += "x" }},
		{"workspace_roots", func(a *Action) { a.WorkspaceRoots = append(a.WorkspaceRoots, "/x") }},
		{"paths_unresolved", func(a *Action) { a.PathsUnresolved = !a.PathsUnresolved }},
		{"time", func(a *Action) { a.Time = &schema.ActionTime{Local: "2026-11-22T14:31:05", Weekday: "sun"} }},
		{"fingerprint", func(a *Action) { a.Fingerprint += "x" }},
		{"fingerprint_v2", func(a *Action) { a.FingerprintV2 += "x" }},
	}

	for _, m := range members {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()

			r := rand.New(rand.NewPCG(198, 2)) //nolint:gosec // G404: a seeded generator makes the test repeatable

			for range propIterations {
				a := genAction(r)
				before := mustFingerprint(t, a)

				m.change(&a)

				if after := mustFingerprint(t, a); after != before {
					t.Fatalf("changing %s changed the fingerprint", m.name)
				}
			}
		})
	}
}

// TestSessionModeSeparatesFingerprints: the same action in interactive and in unattended
// mode never shares a fingerprint, so a grant given at a terminal does not cover an
// unattended run (FR-3.10). No fingerprint of one mode equals any
// fingerprint of the other mode over the whole generated set, and the function is
// deterministic (NFR-0.10).
func TestSessionModeSeparatesFingerprints(t *testing.T) {
	t.Parallel()

	r := rand.New(rand.NewPCG(198, 4)) //nolint:gosec // G404: a seeded generator makes the test repeatable
	seen := map[string]string{}        // fingerprint to the mode it was computed in

	for range propIterations {
		a := genAction(r)

		for _, mode := range []string{interactive, unattended} {
			a.Session.Mode = mode

			fp := mustFingerprint(t, a)
			if again := mustFingerprint(t, a); again != fp {
				t.Fatalf("two runs gave %s and %s", fp, again)
			}

			if was, ok := seen[fp]; ok && was != mode {
				t.Fatalf("fingerprint %s is shared by an %s and an %s action", fp, was, mode)
			}

			seen[fp] = mode
		}
	}
}
