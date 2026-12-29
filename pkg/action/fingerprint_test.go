// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// goldenCases is the number of lines testdata/fingerprint_ref.py writes.
const goldenCases = 11

// goldenCase is one line of testdata/fingerprint_golden.jsonl. Every expected value in it is
// computed by testdata/fingerprint_ref.py (Python: JCS and SHA-256), not by this package. The
// test of tools/gen compares the file with the script: a package below pkg/ starts no process.
type goldenCase struct {
	ID          string          `json:"id"`
	ToolInput   json.RawMessage `json:"tool_input"`
	Client      string          `json:"client"`
	Kind        string          `json:"kind"`
	NativeTool  string          `json:"native_tool"`
	InputSHA256 string          `json:"input_sha256"`
	CWD         string          `json:"cwd"`
	RepoRemote  string          `json:"repo_remote"`
	SessionMode string          `json:"session_mode"`
	Fingerprint string          `json:"fingerprint"`
}

func readGolden(t *testing.T) []goldenCase {
	t.Helper()

	doc, err := os.ReadFile("testdata/fingerprint_golden.jsonl")
	if err != nil {
		t.Fatalf("read the golden file: %v", err)
	}

	var cases []goldenCase

	for line := range bytes.Lines(doc) {
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()

		var c goldenCase
		if err := dec.Decode(&c); err != nil {
			t.Fatalf("golden line %d: %v", len(cases)+1, err)
		}

		cases = append(cases, c)
	}

	if len(cases) != goldenCases {
		t.Fatalf("the golden file holds %d cases, want %d", len(cases), goldenCases)
	}

	return cases
}

// TestFingerprintGolden: input_sha256 and the version-1 fingerprint equal the values that the
// Python reference computes for fixed inputs (conventions §4.2).
func TestFingerprintGolden(t *testing.T) {
	t.Parallel()

	for _, c := range readGolden(t) {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()

			digest, err := InputSHA256(c.ToolInput)
			if err != nil || digest != c.InputSHA256 {
				t.Errorf("InputSHA256 = %q, %v; want %q", digest, err, c.InputSHA256)
			}

			a := Action{
				Client:      c.Client,
				Kind:        c.Kind,
				NativeTool:  c.NativeTool,
				InputSHA256: c.InputSHA256,
				CWD:         c.CWD,
				Repo:        schema.Repo{Remote: c.RepoRemote},
				Session:     schema.Session{Mode: c.SessionMode},
			}

			got, err := Fingerprint(a)
			if err != nil || got != c.Fingerprint {
				t.Errorf("Fingerprint = %q, %v; want %q", got, err, c.Fingerprint)
			}
		})
	}
}

// TestGoldenAgreesWithPublishedValues ties the Python reference to the numbers the design
// publishes, not only to this package: the golden cases built from the tool inputs of three
// design examples carry the input_sha256 those examples publish.
func TestGoldenAgreesWithPublishedValues(t *testing.T) {
	t.Parallel()

	published := map[string]string{
		"example-cursor-mcp-linear":         "cursor-mcp-linear-create-issue.json",
		"example-claude-code-mcp-github":    "claude-code-mcp-github-create-pr.json",
		"example-claude-code-bash-git-push": "claude-code-bash-git-push.json",
	}

	seen := 0

	for _, c := range readGolden(t) {
		file, ok := published[c.ID]
		if !ok {
			continue
		}

		seen++

		var ex Action
		if err := json.Unmarshal(readFile(t, examplesDir+"/"+file), &ex); err != nil {
			t.Fatalf("%s: %v", file, err)
		}

		if c.InputSHA256 != ex.InputSHA256 {
			t.Errorf("%s: golden input_sha256 %s over %s; the design publishes %s", c.ID, c.InputSHA256, c.ToolInput, ex.InputSHA256)
		}

		// An example publishes the whole input (mcp.args) or its command only.
		if ex.MCP != nil {
			if !bytes.Equal(mustCanon(t, c.ToolInput), mustCanon(t, ex.MCP.Args)) {
				t.Errorf("%s: golden tool_input %s; the design publishes %s", c.ID, c.ToolInput, ex.MCP.Args)
			}

			continue
		}

		var input struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal(c.ToolInput, &input); err != nil || ex.Shell == nil || input.Command != ex.Shell.Command {
			t.Errorf("%s: golden command %q, %v; the design publishes %+v", c.ID, input.Command, err, ex.Shell)
		}
	}

	if seen != len(published) {
		t.Fatalf("found %d of the %d golden cases built from design examples", seen, len(published))
	}
}

// TestWorkedExampleIsNotReproducible records why the fingerprint of the worked example of
// conventions §4.2 (version 1, sha256:48b7…aed8) is not a golden value: the design publishes
// its working directory as "~", and the fingerprint covers the absolute directory. Its other
// seven members are the golden case example-claude-code-bash-git-push. This test fails when the
// design publishes the directory; the value then goes into that case and this test goes.
func TestWorkedExampleIsNotReproducible(t *testing.T) {
	t.Parallel()

	const worked = "sha256:48b7381294aeadf314f47ddc3e7c402a99a833965d4bb3697e01e0517422aed8"

	var ex Action
	if err := json.Unmarshal(readFile(t, examplesDir+"/claude-code-bash-git-push.json"), &ex); err != nil {
		t.Fatalf("decode the example: %v", err)
	}

	if fp := mustFingerprint(t, ex); ex.Fingerprint != worked || ex.CWD != "~" || fp == worked {
		t.Errorf("the published worked example changed (fingerprint %s, cwd %q, recomputed %s): make it a golden value",
			ex.Fingerprint, ex.CWD, fp)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()

	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	return doc
}

func mustCanon(t *testing.T, doc []byte) []byte {
	t.Helper()

	out, err := canon.Transform(doc)
	if err != nil {
		t.Fatalf("canon: %v", err)
	}

	return out
}

// TestInputSHA256IsOverTheCanonicalForm: white space, member order and escapes of the raw
// input do not change the digest; a different value does.
func TestInputSHA256IsOverTheCanonicalForm(t *testing.T) {
	t.Parallel()

	want, err := InputSHA256([]byte(`{"command":"ls","timeout":5}`))
	if err != nil {
		t.Fatalf("InputSHA256 = %v", err)
	}

	for _, same := range []string{
		`{"timeout":5,"command":"ls"}`,
		" {\n\t\"timeout\" : 5 , \"command\" : \"ls\" }\n",
		`{"command":"ls","timeout":5}`,
	} {
		if got, err := InputSHA256([]byte(same)); err != nil || got != want {
			t.Errorf("InputSHA256(%s) = %q, %v; want %q", same, got, err, want)
		}
	}

	for _, other := range []string{`{"command":"ls","timeout":6}`, `{"command":"ls "}`, `{}`} {
		if got, err := InputSHA256([]byte(other)); err != nil || got == want {
			t.Errorf("InputSHA256(%s) = %q, %v; want another digest", other, got, err)
		}
	}
}

// TestInputSHA256OfNumbers: numbers are digested in the ECMAScript form of RFC 8785. The
// canonical forms are written out here, because the Python reference has no floating point; the
// first case is the numbers of the sample in RFC 8785 §3.2.2.
func TestInputSHA256OfNumbers(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ name, input, canonical string }{
		{
			"RFC 8785 sample", `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001]}`,
			`{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}`,
		},
		{"integral value", `{"timeout":5.0}`, `{"timeout":5}`},
		{"negative zero", `{"offset":-0.0}`, `{"offset":0}`},
		{"exponent bounds", `{"n":[1e20,1e21,0.000001,0.0000001]}`, `{"n":[100000000000000000000,1e+21,0.000001,1e-7]}`},
		// A stated limit: integers beyond 2^53 share the digest of the double they round to.
		{"integer beyond a double", `{"id":9007199254740993}`, `{"id":9007199254740992}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sum := sha256.Sum256([]byte(tt.canonical))
			want := "sha256:" + hex.EncodeToString(sum[:])

			if got, err := InputSHA256([]byte(tt.input)); err != nil || got != want {
				t.Errorf("InputSHA256(%s) = %q, %v; want %q, the digest of %s", tt.input, got, err, want, tt.canonical)
			}
		})
	}
}

// TestInputSHA256FailsClosed: input that is not one JSON object has no digest.
func TestInputSHA256FailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"white space", " \n"},
		{"not JSON", `{"command":`},
		{"null", `null`},
		{"array", `[{"command":"ls"}]`},
		{"string", `"ls"`},
		{"number", `1`},
		{"duplicate member", `{"command":"ls","command":"rm"}`},
		{"invalid UTF-8", "{\"command\":\"\xff\"}"},
		{"lone surrogate", `{"command":"\ud800"}`},
		{"two values", `{} {}`},
		{"nested deeper than 512", strings.Repeat(`{"a":`, 600) + `1` + strings.Repeat(`}`, 600)},
		{"larger than MaxInputSize", `{"content":"` + strings.Repeat("a", MaxInputSize) + `"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := InputSHA256([]byte(tt.input))
			if err == nil || got != "" {
				t.Errorf("InputSHA256 = %q, %v; want no digest and an error", got, err)
			}
		})
	}
}

// FuzzInputSHA256: any input gives a digest or an error, never both and never a panic, and
// the canonical form of an accepted input has the same digest.
func FuzzInputSHA256(f *testing.F) {
	for _, seed := range []string{`{}`, `{"command":"ls","timeout":5}`, `[`, `{"a":{"a":1,"a":2}}`, "{\"a\":\"\xff\"}", `{"a":1e400}`} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, input []byte) {
		got, err := InputSHA256(input)
		if (err == nil) == (got == "") {
			t.Fatalf("InputSHA256 = %q, %v; want a digest or an error", got, err)
		}

		if err != nil {
			return
		}

		canonical, err := canon.Transform(input)
		if err != nil {
			t.Fatalf("an accepted input has no canonical form: %v", err)
		}

		if again, err := InputSHA256(canonical); err != nil || again != got {
			t.Fatalf("the canonical form has the digest %q, %v; the input has %q", again, err, got)
		}
	})
}

// TestFingerprintFailsClosed: a member that is absent, outside its enumeration, not a digest or
// without a canonical form gives no fingerprint, and the error does not echo the member.
func TestFingerprintFailsClosed(t *testing.T) {
	t.Parallel()

	const marker = "CONTENTMARKER"

	for _, tt := range []struct {
		name   string
		change func(*Action)
	}{
		{"zero action", func(a *Action) { *a = Action{} }},
		{"client absent", func(a *Action) { a.Client = "" }},
		{"client unknown", func(a *Action) { a.Client = marker }},
		{"kind absent", func(a *Action) { a.Kind = "" }},
		{"kind unknown", func(a *Action) { a.Kind = marker }},
		{"native_tool absent", func(a *Action) { a.NativeTool = "" }},
		{"input_sha256 without its prefix", func(a *Action) { a.InputSHA256 = strings.Repeat("0", 71) }},
		{"input_sha256 short", func(a *Action) { a.InputSHA256 = a.InputSHA256[:70] }},
		{"input_sha256 upper case", func(a *Action) { a.InputSHA256 = "sha256:" + strings.Repeat("A", 64) }},
		{"cwd absent", func(a *Action) { a.CWD = "" }},
		{"cwd invalid UTF-8", func(a *Action) { a.CWD = "/work/" + marker + "\xff" }},
		{"repo_remote absent", func(a *Action) { a.Repo.Remote = "" }},
		{"session_mode absent", func(a *Action) { a.Session.Mode = "" }},
		{"session_mode unknown", func(a *Action) { a.Session.Mode = marker }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := minimal()
			tt.change(&a)

			got, err := Fingerprint(a)
			if !errors.Is(err, ErrMember) || got != "" {
				t.Fatalf("Fingerprint = %q, %v; want no fingerprint and ErrMember", got, err)
			}

			if strings.Contains(err.Error(), marker) {
				t.Errorf("the error echoes the member: %v", err)
			}
		})
	}
}

// TestFingerprintWithoutInputDigest: an action without input_sha256, such as the synthetic
// action of a policy test, has a fingerprint of its own, and Validate refuses the action.
func TestFingerprintWithoutInputDigest(t *testing.T) {
	t.Parallel()

	a := minimal()
	with := mustFingerprint(t, a)

	a.InputSHA256 = ""
	if without := mustFingerprint(t, a); without == with {
		t.Errorf("the fingerprint %s does not depend on input_sha256", with)
	}

	if err := Validate(a); err == nil {
		t.Error("Validate = nil, want an error for an absent input_sha256")
	}
}

// TestFingerprintSeparatesRepositoryMarkers: a repository without a remote ("<local>"), a
// directory outside a repository ("<none>") and a remote never share a fingerprint.
func TestFingerprintSeparatesRepositoryMarkers(t *testing.T) {
	t.Parallel()

	seen := map[string]string{}

	for _, remote := range []string{RemoteLocal, RemoteNone, "github.com/acme/app"} {
		a := minimal()
		a.Repo.Remote = remote

		fp := mustFingerprint(t, a)
		if other, ok := seen[fp]; ok {
			t.Errorf("%s and %s share the fingerprint %s", other, remote, fp)
		}

		seen[fp] = remote
	}
}

// TestFingerprintUnicodeForm: Fingerprint hashes a string as it stands, so two Unicode forms of
// one name have two fingerprints and a grant for one does not cover the other. Normalise lets
// no working directory through that is not known to be in NFC (conventions §4).
func TestFingerprintUnicodeForm(t *testing.T) {
	t.Parallel()

	const composed, decomposed = "caf\u00e9", "cafe\u0301"

	for _, m := range []struct {
		name string
		set  func(*Action, string)
	}{
		{"cwd", func(a *Action, v string) { a.CWD = "/work/" + v }},
		{"native_tool", func(a *Action, v string) { a.NativeTool = v }},
	} {
		a, b := minimal(), minimal()
		m.set(&a, composed)
		m.set(&b, decomposed)

		if fp := mustFingerprint(t, a); fp == mustFingerprint(t, b) {
			t.Errorf("%s: two Unicode forms share the fingerprint %s", m.name, fp)
		}
	}

	env := Env{OS: osLinux, Home: "/home/alice", Mode: interactive, ModeSource: "default", Time: minimal().Time}
	normalise := func(name string) (Action, error) {
		return Normalise("claude-code", "PreToolUse", []byte(`{"tool_name":"SomeNewTool","tool_input":{},"cwd":"/work/`+name+`"}`), env)
	}

	if a, err := normalise(composed); err != nil || a.CWD != "/work/"+composed {
		t.Errorf("Normalise(NFC) = %q, %v; want the working directory as given", a.CWD, err)
	}

	if a, err := normalise(decomposed); !errors.Is(err, ErrPayload) || a.Fingerprint != "" {
		t.Errorf("Normalise(not NFC) = %q, %v; want no fingerprint and ErrPayload", a.Fingerprint, err)
	}
}
