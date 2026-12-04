// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/schema"
)

// goldenCases is the number of lines testdata/fingerprint_ref.py writes.
const goldenCases = 10

// goldenCase is one line of testdata/fingerprint_golden.jsonl. Every expected value in it is
// computed by testdata/fingerprint_ref.py (Python: JCS and SHA-256), not by this package.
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

// TestFingerprintFailsClosed: a member that has no canonical form gives no fingerprint.
func TestFingerprintFailsClosed(t *testing.T) {
	t.Parallel()

	a := Action{Client: "claude-code", Kind: "shell", NativeTool: "Bash", CWD: "/work/\xff"}

	got, err := Fingerprint(a)
	if err == nil || got != "" {
		t.Errorf("Fingerprint = %q, %v; want no fingerprint and an error", got, err)
	}
}
