// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

const awsMarker = "[REDACTED:aws_access_key_id]"

func TestEnvelopeUsesConfiguredPatternSet(t *testing.T) {
	t.Parallel()
	const marker = "{{secret:custom:1}}"
	set, err := secrets.NewSet(secrets.Patterns(), []secrets.Custom{
		{Name: "acme", Regex: regexp.QuoteMeta(marker)},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := testEnv(Full, "")
	env.Secrets = set
	call := testCall()
	call.Summary, call.Args = "echo "+marker, `{"command":"`+marker+`"}`
	rec := must(t)(NewDecision(env, call, testDecision(), testResolved()))
	if rec.Summary != "echo [REDACTED:custom:acme]" || rec.Local == nil ||
		rec.Local.ArgsRedacted != `{"command":"[REDACTED:custom:acme]"}` {
		t.Fatal("configured custom pattern was not applied to summary and arguments")
	}
	sealed(t, rec)
}

// markerSecret returns the value of the conformance vector SEC-018 (an AWS access key id). The
// file stores it in parts, so that no file of the repository carries a detectable secret.
func markerSecret(t *testing.T) string {
	t.Helper()

	f, err := os.Open("../../testdata/conformance/secrets.jsonl")
	if err != nil {
		t.Fatalf("open the secrets vectors: %v", err)
	}
	defer f.Close() //nolint:errcheck // read-only test file

	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)

	for sc.Scan() {
		var v struct {
			ID    string   `json:"id"`
			Parts []string `json:"parts"`
		}
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatalf("decode a vector: %v", err)
		}

		if v.ID == "SEC-018" && len(v.Parts) > 1 {
			return strings.Join(v.Parts[1:], "")
		}
	}

	t.Fatalf("vector SEC-018 not found (scan error: %v)", sc.Err())

	return ""
}

// TestSummaryRedactsTheMarkerSecret: a summary built from a command
// that contains the marker secret of SEC-018 carries the log-form token, not the value, and is
// at most 512 characters.
func TestSummaryRedactsTheMarkerSecret(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)
	command := "aws configure set aws_access_key_id " + secret + " --profile ci"

	got, truncated := Summary(secrets.Default(), command)
	if want := "aws configure set aws_access_key_id " + awsMarker + " --profile ci"; got != want || truncated {
		t.Errorf("Summary = %q, truncated %t; want %q, false", got, truncated, want)
	}

	if strings.Contains(got, secret) || utf8.RuneCountInString(got) > MaxSummary {
		t.Errorf("summary carries the value or is longer than %d characters: %q", MaxSummary, got)
	}

	// The same through a constructor, with the value in every member that R2 names.
	call := testCall()
	call.Summary, call.CWD, call.RepoRemote = command, "/tmp/"+secret, "https://ci:"+secret+"@example.com/acme/app"
	call.Paths, call.Hosts = []string{"keys/" + secret}, []string{secret + ".example.com"}
	call.Args = `{"command":"` + command + `"}`
	dec := testDecision()
	dec.Reason = "Uses " + secret

	for _, env := range []Envelope{testEnv(Standard, ""), testEnv(Full, ""), testEnv(Full, Minimal)} {
		rec := must(t)(NewDecision(env, call, dec, testResolved()))

		line, err := json.Marshal(sealed(t, rec))
		if err != nil {
			t.Fatalf("encode: %v", err)
		}

		if strings.Contains(string(line), secret) || !strings.Contains(string(line), awsMarker) {
			t.Errorf("log %q, cap %q: the record carries the value or no token: %s", env.LogDetail, env.MaxUploadDetail, line)
		}

		summary := rec.Summary
		if rec.Detail == string(Minimal) {
			summary = rec.Local.Summary
		}

		if !strings.Contains(summary, awsMarker) || utf8.RuneCountInString(summary) > MaxSummary {
			t.Errorf("log %q, cap %q: summary = %q", env.LogDetail, env.MaxUploadDetail, summary)
		}
	}
}

// TestSummaryTruncation: a summary is cut to 512 characters after redaction, on a UTF-8
// boundary and never inside a replacement token, and the cut is reported.
func TestSummaryTruncation(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)
	filler := strings.Repeat("a", 500) + " "

	tests := []struct {
		name, text, want string
		truncated        bool
	}{
		{"short", "git status", "git status", false},
		{"exactly at the limit", strings.Repeat("b", MaxSummary), strings.Repeat("b", MaxSummary), false},
		{"one over", strings.Repeat("b", MaxSummary+1), strings.Repeat("b", MaxSummary), true},
		{"token across the limit", filler + secret + " tail", filler, true},
		{"token long after the limit", strings.Repeat("c", 2000) + secret, strings.Repeat("c", MaxSummary), true},
		{"multi-byte at the limit", strings.Repeat("d", MaxSummary-1) + "é", strings.Repeat("d", MaxSummary-1) + "é", false},
		{"multi-byte, exactly at the limit", strings.Repeat("日", MaxSummary), strings.Repeat("日", MaxSummary), false},
		{"multi-byte, one over", strings.Repeat("日", MaxSummary+1), strings.Repeat("日", MaxSummary), true},
		{"token across the limit after multi-byte", strings.Repeat("é", 500) + " " + secret + " tail", strings.Repeat("é", 500) + " ", true},
		{
			"redaction shortens below the limit", strings.Repeat("e", 470) + " password=" + strings.Repeat("Zq9", 20),
			strings.Repeat("e", 470) + " password=[REDACTED:password_pair]", false,
		},
	}

	for _, tc := range tests {
		got, truncated := Summary(secrets.Default(), tc.text)
		if truncated != tc.truncated || got != tc.want {
			t.Errorf("%s: Summary = %q, truncated %t; want %q, %t", tc.name, got, truncated, tc.want, tc.truncated)
		}

		if n := utf8.RuneCountInString(got); n > MaxSummary || !utf8.ValidString(got) || strings.Contains(got, secret) {
			t.Errorf("%s: summary of %d characters is too long, not UTF-8 or carries the value", tc.name, n)
		}
	}

	// summary_truncated is written only when the summary was cut.
	call := testCall()
	call.Summary = "git status"

	if rec := must(t)(NewDecision(testEnv(Standard, ""), call, testDecision(), testResolved())); rec.SummaryTruncated != nil {
		t.Errorf("summary_truncated written for a summary that was not cut")
	}

	call.Summary = strings.Repeat("b", MaxSummary+1)

	rec := must(t)(NewDecision(testEnv(Standard, ""), call, testDecision(), testResolved()))
	if rec.SummaryTruncated == nil || !*rec.SummaryTruncated || len(rec.Summary) != MaxSummary {
		t.Errorf("summary_truncated = %v for a summary of %d bytes, want true and %d", rec.SummaryTruncated, len(rec.Summary), MaxSummary)
	}
}

// TestMemberLimitsCountCharacters: the other limited members are cut at the character counts of
// the published schema too, and no member is larger than maxBytes whatever its characters are,
// because the log refuses a record above 16 KiB.
func TestMemberLimitsCountCharacters(t *testing.T) {
	t.Parallel()

	call, dec := testCall(), testDecision()
	call.RepoBranch, call.CWD = strings.Repeat("é", 257), strings.Repeat("日", maxPath)
	dec.Reason = strings.Repeat("日", maxReason+1)
	dec.Would = &schema.Would{Decision: "ask", RuleID: "org/ask-push", Reason: strings.Repeat("日", 201)}

	rec := must(t)(NewDecision(testEnv(Standard, ""), call, dec, testResolved()))
	for _, m := range []struct{ name, got, want string }{
		{"reason", rec.Reason, strings.Repeat("日", maxReason)},
		{"would.reason", rec.Would.Reason, strings.Repeat("日", 200)},
		{"repo.branch", rec.Repo.Branch, strings.Repeat("é", 256)},
		{"cwd", rec.CWD, strings.Repeat("日", maxBytes/len("日"))},
	} {
		if m.got != m.want {
			t.Errorf("%s: %d characters, %d bytes; want %d, %d", m.name,
				utf8.RuneCountInString(m.got), len(m.got), utf8.RuneCountInString(m.want), len(m.want))
		}
	}
	sealed(t, rec)

	args, truncated := Args(secrets.Default(), `{"content":"`+strings.Repeat("日", MaxArgs)+`"}`)
	if !truncated || len(args) > maxBytes || len(args) <= maxBytes-utf8.UTFMax || !utf8.ValidString(args) {
		t.Errorf("Args of multi-byte text: %d bytes, truncated %t; want at most %d, true", len(args), truncated, maxBytes)
	}
}

// TestArgs: local.args_redacted is the tool input redacted string by string, at most 4,096
// characters; input that is not JSON gives nothing (fail closed).
func TestArgs(t *testing.T) {
	t.Parallel()

	secret := markerSecret(t)

	got, truncated := Args(secrets.Default(), `{"n": 1, "command": "export AWS_ACCESS_KEY_ID=`+secret+`"}`)
	if truncated || strings.Contains(got, secret) || !strings.Contains(got, awsMarker) || !json.Valid([]byte(got)) {
		t.Errorf("Args = %q, truncated %t; want the token in valid JSON", got, truncated)
	}

	tests := []struct {
		name, input string
		wantLen     int
	}{
		{"long", `{"content":"` + strings.Repeat("x", 5000) + `"}`, MaxArgs},
		{"token across the limit", `{"content":"` + strings.Repeat("x", MaxArgs-30) + ` ` + secret + `"}`, MaxArgs - 17},
		{"not JSON", `{"content": ` + secret, 0},
		{"two values", `{} {}`, 0},
	}

	for _, tc := range tests {
		got, truncated := Args(secrets.Default(), tc.input)
		if !truncated || len(got) != tc.wantLen || strings.Contains(got, secret) || !utf8.ValidString(got) {
			t.Errorf("%s: Args gives %d bytes, truncated %t; want %d, true", tc.name, len(got), truncated, tc.wantLen)
		}

		if strings.Count(got, "[REDACTED:") != strings.Count(got, awsMarker) {
			t.Errorf("%s: the cut falls inside a replacement token: …%q", tc.name, got[max(0, len(got)-40):])
		}
	}

	// At full, a call without usable input still says so; below full there are no args at all.
	call := testCall()
	call.Args = "not json"

	rec := must(t)(NewDecision(testEnv(Full, ""), call, testDecision(), testResolved()))
	if rec.Local == nil || rec.Local.ArgsRedacted != "" || rec.Local.ArgsTruncated == nil || !*rec.Local.ArgsTruncated {
		t.Errorf("local = %+v, want level full, no args_redacted and args_truncated true", rec.Local)
	}
}

// TestToolInputNamesRedacted covers R2 for names as well as values.
func TestToolInputNamesRedacted(t *testing.T) {
	t.Parallel()
	secret := markerSecret(t)
	for _, env := range []Envelope{
		testEnv(Minimal, ""), testEnv(Standard, ""), testEnv(Full, ""),
		testEnv(Standard, Minimal), testEnv(Full, Minimal),
	} {
		t.Run(string(env.LogDetail)+"/"+string(env.MaxUploadDetail), func(t *testing.T) {
			call := testCall()
			call.Kind, call.Shell = "mcp_call", nil
			call.MCP.ArgKeys = []string{secret, "ordinary"}
			call.Summary = "mcp acme.tool {" + secret + ",ordinary}"
			call.Args = `{"` + secret + `":1,"nested":[{"` + secret + `":"ordinary"}]}`
			call.Secrets = []schema.Secret{{Pattern: "aws_access_key_id", Where: "tool_input." + secret}}
			rec := must(t)(NewDecision(env, call, testDecision(), testResolved()))
			if rec.Secrets[0].Where != "tool_input."+awsMarker {
				t.Error("secret location did not redact its member name")
			}
			var keys []string
			if rec.Detail == string(Standard) {
				keys = rec.MCP.ArgKeys
			} else if rec.Local != nil {
				keys = rec.Local.ArgKeys
			}
			if env.LogDetail != Minimal && (len(keys) != 2 || keys[0] != awsMarker || keys[1] != "ordinary") {
				t.Error("argument names were not redacted while preserving ordinary names")
			}
			if env.LogDetail == Full && (strings.Count(rec.Local.ArgsRedacted, awsMarker) != 2 ||
				!json.Valid([]byte(rec.Local.ArgsRedacted))) {
				t.Error("full arguments did not redact nested JSON member names")
			}
			line, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(line), secret) {
				t.Error("serialized event contains the marker secret")
			}
			if call.MCP.ArgKeys[0] != secret || call.Secrets[0].Where != "tool_input."+secret {
				t.Error("construction mutated evaluation inputs")
			}
			if !t.Failed() {
				sealed(t, rec)
			}
		})
	}
}

func TestToolInputNameLimits(t *testing.T) {
	t.Parallel()
	secret := markerSecret(t)
	for _, env := range []Envelope{testEnv(Standard, ""), testEnv(Full, Minimal)} {
		call := testCall()
		call.MCP.ArgKeys = make([]string, 129)
		for i := range call.MCP.ArgKeys {
			// The replacement crosses the limit: no partial token may be written.
			call.MCP.ArgKeys[i] = strings.Repeat("k", 120) + " " + secret
		}
		call.Secrets = []schema.Secret{{Pattern: "aws_access_key_id", Where: "tool_input." + strings.Repeat("k", 240) + "." + secret}}
		rec := must(t)(NewDecision(env, call, testDecision(), testResolved()))
		keys := rec.MCP.ArgKeys
		if rec.Detail == string(Minimal) {
			keys = rec.Local.ArgKeys
		}
		if len(keys) != 128 {
			t.Errorf("argument key count = %d; want 128", len(keys))
		}
		for _, key := range keys {
			if key != strings.Repeat("k", 120)+" " {
				t.Error("argument name was not bounded at the token boundary")
				break
			}
		}
		if rec.Secrets[0].Where != "tool_input."+strings.Repeat("k", 240)+"." {
			t.Error("secret location was not bounded at the token boundary")
		}
		if t.Failed() {
			return // Do not print an unredacted record through the schema helper on failure.
		}
		sealed(t, rec)
	}
}
