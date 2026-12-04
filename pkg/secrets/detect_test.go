// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// j assembles a test value from parts, so that the repository holds no
// contiguous credential-shaped literal.
func j(parts ...string) string { return strings.Join(parts, "") }

// positive is a value that must give exactly one match: the pattern under
// test, covering span inside pre+span+post. key is passed as keyName.
type positive struct {
	pre, span, post, key string
}

// negative is a value that must give no match at all.
type negative struct {
	value, key string
}

type family struct {
	pos []positive
	neg []negative
}

// hex64 returns a high-entropy 64-character hexadecimal run (the shape of a
// SHA-256 digest).
func hex64() string { return strings.Repeat("0123456789abcdef", 4) }

func families() map[string]family {
	return map[string]family{
		"private_key_pem": {
			pos: []positive{
				{span: j("-----BEGIN", " OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"), post: "\nafter"},
				{pre: "key: ", span: j("-----BEGIN", " ", "RSA PRIVATE KEY-----\nMIIB")},
			},
			neg: []negative{{value: j("-----BEGIN", " PUBLIC KEY-----")}},
		},
		"anthropic_key": {
			pos: []positive{{pre: "ANTHROPIC_API_KEY=", span: j("sk-", "ant-", "Ab3dEf6hIj9kLm2nOp5qRs8t")}},
			neg: []negative{{value: j("sk-", "ant-", "short")}},
		},
		"openai_key": {
			pos: []positive{
				{pre: "key ", span: j("sk-", "proj-", "Ab3dEf6hIj9kLm2nOp5qRs8tUv")},
				{pre: "use ", span: j("sk", "-", "fakefakefakefakefakefakefakefakefakefake")},
			},
			neg: []negative{
				{value: j("pip install sk", "-learn sk-image")},
				{value: j("see task-", "sk-", "aaaaaaaaaaaaaaaaaaaaaaaa")},
			},
		},
		"github_token": {
			pos: []positive{
				{pre: "GITHUB_TOKEN=", span: j("gh", "s_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx")},
				{span: j("github", "_pat_", "11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789")},
			},
			neg: []negative{{value: j("the ", "gh", "p_", "prefix is documented")}},
		},
		"gitlab_token": {
			pos: []positive{{span: j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")}},
			neg: []negative{{value: j("gl", "pat-", "tooshort")}},
		},
		"npm_token": {
			pos: []positive{{pre: "//registry.npmjs.org/:_authToken=", span: j("np", "m_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWxYz012345")}},
			neg: []negative{{value: j("np", "m_install_cache")}},
		},
		"slack_token": {
			pos: []positive{
				{span: j("xox", "p-", "1234567890-abcdefghij")},
				{span: j("xa", "pp-", "1-A0B1C2D3E4-5678")},
			},
			neg: []negative{{value: j("xox", "b-short")}},
		},
		"slack_webhook": {
			pos: []positive{{pre: "curl -X POST ", span: j("https://hooks.slack.com/services/", "T0ABCDEFG", "/B0ABCDEFG/", "Ab3dEf6hIj9kLm2nOp5qRs8t")}},
			neg: []negative{{value: "https://hooks.slack.com/services/T000/B000/XXXX"}},
		},
		"aws_access_key_id": {
			pos: []positive{
				{pre: "aws_access_key_id = ", span: j("AK", "IA", "Q3EGW7RTXZK4P2MN")},
				{pre: "id ", span: j("AS", "IA", "Q3EGW7RTXZK4P2MN"), post: "."},
			},
			neg: []negative{{value: j("AK", "IA", "Q3EGW7RTXZK4P2MNX")}, {value: j("AK", "IA", "EXAMPLE")}},
		},
		"google_api_key": {
			pos: []positive{{pre: "key=", span: j("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")}},
			neg: []negative{{value: j("AI", "za", "Short")}},
		},
		"azure_client_secret": {
			pos: []positive{{pre: "AZURE_CLIENT_SECRET=", span: j("Ab1", "8Q~", "xY9.zW_8vU-7tS~6rQ5pO4nM3lK2jI1h")}},
			neg: []negative{{value: "ticket ABC8Q~ is closed"}},
		},
		"secruna_token": {
			pos: []positive{{pre: "SECRUNA_GATEWAY_KEY=", span: j("sg", "w_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWxYz01")}},
			neg: []negative{{value: j("sat_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWxYz01")}},
		},
		"jwt": {
			pos: []positive{{pre: "token ", span: j("ey", "J", "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".eyJzdWIiOiIxMjM0In0", ".c2lnbmF0dXJlc2lnbmF0dXJl")}},
			neg: []negative{{value: j("ey", "JmYWtlIGhlYWRlcg", ".e30.x")}, {value: j("ey", "JhbGciOi")}},
		},
		"basic_auth_url": {
			pos: []positive{{pre: "git clone https://deploy:", span: "Zq7mWp2xLk9v", post: "@git.example.com/x.git"}},
			neg: []negative{
				{value: j("https://user:", "${GIT_PASSWORD}", "@git.example.com")},
				{value: "ssh://git@git.example.com/acme/app.git"},
			},
		},
		"bearer_literal": {
			pos: []positive{{pre: j("-H 'Authorization: Bea", "rer "), span: "Zq7mWp2xLk9vRt5sYu3oNb1c", post: "'"}},
			neg: []negative{
				{value: j("-H \"Authorization: Bea", "rer $TOKEN\"")},
				{value: j("Bea", "rer <token>")},
				{value: j("Bea", "rer ", strings.Repeat("x", 24))},
			},
		},
		"password_pair": {
			pos: []positive{
				{pre: j("DB_PASS", "WORD="), span: "Zq7mWp2xLk"},
				{pre: j("\"client_", "secret\": \""), span: "Zq7mWp2xLk9v", post: "\""},
				{pre: j("pass", "word=${DB_PASSWORD:-"), span: "Zq7mWp2xLk9v", post: "}"},
				{span: "Zq7mWp2xLk", key: "DB_PASSWORD"},
			},
			neg: []negative{
				{value: j("pass", "word=${DB_PASSWORD}")},
				{value: j("pass", "word=${DB_PASSWORD:-short}")},
				{value: j("api_", "key=YOUR_API_KEY")},
				{value: j("to", "ken: <your-token>")},
				{value: j("pass", "word: see the vault")},
				{value: "Zq7mWp2xLk", key: "description"},
				{value: "${env:DB_PASSWORD}", key: "password"},
			},
		},
		"high_entropy": {
			pos: []positive{
				{pre: j("signing_", "key: "), span: "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X"},
				{pre: "hmac ", span: "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc"},
				{pre: "key=", span: hex64()},
				{span: "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X", key: "signing_key"},
			},
			neg: []negative{
				{value: "key 3f2b0c1d-aaaa-4bbb-8ccc-0123456789ab"},
				{value: "key listRoleEligibilityScheduleInstances"},
				{value: "key " + hex64()},
				{value: "image@sha256:" + hex64()},
				{value: "key " + strings.Repeat("ab12", 16) + "zz"},
				{value: "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0X", key: "description"},
			},
		},
		"high_entropy_unkeyed": {
			pos: []positive{
				{pre: "echo ", span: "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc", post: " > out"},
				{span: j("aB3dE-fG7hI-", "jK1lM-nO5pQ-", "rS9tU-vW2xY")},
			},
			neg: []negative{
				{value: j("git checkout ", "0123456789abcdef0123", "456789abcdef01234567")},
				{value: "3f2b0c1d-aaaa-4bbb-8ccc-0123456789ab"},
				{value: "sha256=" + "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc"},
				{value: "abababababababababababababababababab"},
			},
		},
	}
}

// TestDetect runs one sub-test per pattern family of the table, each with at
// least one positive and one negative case (scan-rules-catalogue §2.1,
// guard-classification §8.2). A pattern of the redact profile is never
// reported by Detect; its positive cases are checked as the spans Redact
// replaces, its negative cases as text that Redact leaves unchanged.
func TestDetect(t *testing.T) {
	t.Parallel()

	fams := families()
	ids := make([]string, 0, len(Patterns()))
	profiles := map[string]string{}
	for _, p := range Patterns() {
		ids = append(ids, p.ID)
		profiles[p.ID] = p.Profile
	}
	for _, name := range slices.Sorted(maps.Keys(fams)) {
		if !slices.Contains(ids, name) {
			t.Errorf("family %q has cases but is not in the pattern table", name)
		}
	}

	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			f, ok := fams[id]
			if !ok || len(f.pos) == 0 || len(f.neg) == 0 {
				t.Fatalf("pattern %q needs at least one positive and one negative case", id)
			}
			redactOnly := profiles[id] == ProfileRedact
			for i, c := range f.pos {
				value := c.pre + c.span + c.post
				want := []Match{{Pattern: id, Start: len(c.pre), End: len(c.pre) + len(c.span)}}
				got := Detect(value, c.key)
				if redactOnly {
					if len(got) != 0 {
						t.Errorf("positive %d: Detect = %+v, want none for a redact pattern", i, got)
					}
					got = Default().redactMatches(value, c.key)
				}
				if !slices.Equal(got, want) {
					t.Errorf("positive %d: matches = %+v, want %+v", i, got, want)
				}
			}
			for i, c := range f.neg {
				if got := Detect(c.value, c.key); len(got) != 0 {
					t.Errorf("negative %d: Detect = %+v, want no match", i, got)
				}
				if got := Default().Redact(c.value, FormLog); redactOnly && got != c.value {
					t.Errorf("negative %d: Redact changed it to %q", i, got)
				}
			}
		})
	}
}

// TestShapesConformance checks the rows SN-01 to SN-13 of the earlier
// classifier's vectors against their required result.
func TestShapesConformance(t *testing.T) {
	t.Parallel()

	f, err := os.Open(filepath.Join("..", "..", "testdata", "conformance", "secrets", "shapes.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	type row struct {
		ID       string   `json:"id"`
		Parts    []string `json:"parts"`
		Required *bool    `json:"required"`
		Expect   []string `json:"expect"`
	}
	var seen []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r row
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("line %d: %v", len(seen)+1, err)
		}
		if r.Required == nil || r.Expect == nil {
			t.Fatalf("%s: required and expect must be present", r.ID)
		}
		seen = append(seen, r.ID)
		var got []string
		for _, m := range Detect(j(r.Parts...), "") {
			got = append(got, m.Pattern)
		}
		if (len(got) > 0) != *r.Required || !slices.Equal(got, r.Expect) {
			t.Errorf("%s: detected %v, want %v (required %v)", r.ID, got, r.Expect, *r.Required)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	want := make([]string, 0, 13)
	for i := 1; i <= 13; i++ {
		want = append(want, fmt.Sprintf("SN-%02d", i))
	}
	if !slices.Equal(seen, want) {
		t.Errorf("rows = %v, want %v", seen, want)
	}
}

func TestIsReference(t *testing.T) {
	t.Parallel()

	refs := []string{
		"", "${VAR}", "${VAR:-}", "${VAR:-changeme}", "$VAR", "${env:VAR}", "${{ secrets.NAME }}",
		"${input:apiKey}", "%VAR%", "<token>", "<your-token>", "YOUR_API_KEY", "your-token", "xxxxxxxx",
		"XXX-XXX", "********", "changeme", "REDACTED", "[REDACTED]", "…", "...",
	}
	for _, v := range refs {
		if !IsReference(v) {
			t.Errorf("IsReference(%q) = false, want true", v)
		}
	}
	literals := []string{
		j("gh", "p_", "Ab3dEf6hIj9kLm2nOp5qRs8tUvWx"), "Zq7mWp2xLk9v", "${VAR:-Zq7mWp2xLk9v}",
		"$VAR-suffix", "prefix${VAR}", "change", "x",
		// A run of x is a placeholder only when it is the whole value.
		j("xxx", "Zq7mWp2xLk9vRt5sYu3oNb1c"), j("XXX", "mypassword"), j("XXX", "g7Lm2p9QwRt5s"), "xxx-Zq7m", "XXXX-",
	}
	for _, v := range literals {
		if IsReference(v) {
			t.Errorf("IsReference(%q) = true, want false", v)
		}
	}
}

func TestIsPlainIdentifier(t *testing.T) {
	t.Parallel()

	cases := []struct {
		run  string
		want bool
	}{
		{"3f2b0c1d-aaaa-4bbb-8ccc-0123456789ab", true},               // SI-01
		{"spn-ado-acme-platform-prod-weu-001", true},                 // SI-02
		{strings.Repeat("ab12", 10), false},                          // SI-03
		{j("aB3dE-fG7hI-", "jK1lM-nO5pQ-", "rS9tU-vW2xY"), false},    // SI-04
		{j("abcdefgh-ijkl-mnop-qrst-", "uvwxyz012345="), false},      // SI-05
		{"src/components/AuthenticationProviderWrapper/index", true}, // S-R4
		{"listRoleEligibilityScheduleInstancesForSubscription", true},
		{"qWrtZxPlkMnbVcxZqWrtZxPlkMnbVcxZ", false},
		{j("roleElig1bility", "ScheduleInstances"), false},
	}
	for _, c := range cases {
		if got := isPlainIdentifier(c.run); got != c.want {
			t.Errorf("isPlainIdentifier(%q) = %v, want %v", c.run, got, c.want)
		}
	}
}

// TestXPrefixedLiteralDetected checks that a literal which only starts with
// xxx is still checked as a secret by the families that use not_reference.
func TestXPrefixedLiteralDetected(t *testing.T) {
	t.Parallel()

	values := []string{
		j("password=", "xxx", "Zq7mWp2xLk9vRt5s"),
		j("Bearer ", "xxx", "Zq7mWp2xLk9vRt5sYu3oNb1c"),
		j("https://user:", "XXX", "hunter2@example.com"),
		j("key=", "xxx", "Zx9Qw3ErTy7Ui1Op5As2Df8Gh4Jk6Lz0Xc"),
	}
	for _, v := range values {
		if got := Detect(v, ""); len(got) == 0 {
			t.Errorf("Detect(%q) = none, want a match", v)
		}
	}
}

// TestNoForbiddenImports is acceptance criterion 4. Every import of the
// non-test sources must be one of the standard-library packages below, none
// of which reaches net, os/exec or this module's internal tree; a new import
// fails here until it is reviewed. The transitive closure is checked by the
// import-graph gate R3 of make check (os/exec, net/http, internal/), and for
// net by this list. go/build is not used here: it imports os/exec.
func TestNoForbiddenImports(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"crypto/sha256", "encoding/base64", "encoding/hex", "encoding/json", "errors", "fmt", "math",
		// regexp already imports regexp/syntax. The direct parser use adds no
		// transitive dependency: syntax imports only slices, sort, strconv,
		// strings, sync, unicode and unicode/utf8 on the pinned toolchain.
		"regexp", "regexp/syntax", "slices", "sort", "strconv", "strings", "sync", "unicode", "unicode/utf8",
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources found: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil || !slices.Contains(allowed, path) {
				t.Errorf("%s imports %s, which is not on the reviewed list", name, imp.Path.Value)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no imports checked; the test would pass vacuously")
	}
}

// TestPatternsCompile checks that every pattern is an RE2 expression with the
// secret group s, and that the table carries the required fields.
func TestPatternsCompile(t *testing.T) {
	t.Parallel()

	for _, p := range Patterns() {
		re, err := regexp.Compile(expandKeys(p))
		if err != nil {
			t.Errorf("%s: %v", p.ID, err)
			continue
		}
		if re.SubexpIndex("s") < 0 {
			t.Errorf("%s: no group s", p.ID)
		}
		if strings.Contains(p.Expr, keysMarker) != (len(p.KeyHints) > 0) {
			t.Errorf("%s: key hints and the %s marker must come together", p.ID, keysMarker)
		}
	}
	if _, err := compileTable(Patterns(), placeholderExprs()); err != nil {
		t.Fatalf("compileTable: %v", err)
	}
}

// TestInvalidTableFailsClosed injects a table that does not compile: Detect
// must report the whole value as a secret and IsReference must say false.
func TestInvalidTableFailsClosed(t *testing.T) {
	t.Parallel()

	bad := [][]Pattern{
		{{ID: "broken", Expr: `(?P<s>[`}},
		{{ID: "no_group", Expr: `abc`}},
		{{ID: "bad_filter", Expr: `(?P<s>abc)`, Post: []string{"no_such_filter"}}},
		{{ID: "bad_profile", Expr: `(?P<s>abc)`, Profile: "sometimes"}},
	}
	for _, ps := range bad {
		tab, err := compileTable(ps, placeholderExprs())
		if err == nil {
			t.Fatalf("%s: compileTable accepted an invalid table", ps[0].ID)
		}
		value := "plain text"
		want := []Match{{Pattern: InvalidTable, Start: 0, End: len(value)}}
		if got := (&Set{t: tab, err: err}).Detect(value, ""); !slices.Equal(got, want) {
			t.Errorf("%s: Detect = %+v, want %+v", ps[0].ID, got, want)
		}
		if isReferenceWith(tab, err, "${VAR}") {
			t.Errorf("%s: isReferenceWith = true on an invalid table", ps[0].ID)
		}
	}
	if _, err := compileTable(Patterns(), []string{"["}); err == nil {
		t.Error("compileTable accepted an invalid placeholder expression")
	}
	if got := (&Set{err: errors.New("injected")}).Detect("", ""); len(got) != 1 || got[0].Pattern != InvalidTable {
		t.Errorf("Detect on an empty value = %+v, want one %s match", got, InvalidTable)
	}
}

// TestMergeAndOrder checks the order and merge rules of §8.1 step 3 and
// that repeated calls give the same result (NFR-0.10).
func TestMergeAndOrder(t *testing.T) {
	t.Parallel()

	a := j("AK", "IA", "Q3EGW7RTXZK4P2MN")
	b := j("gl", "pat-", "Ab3dEf6hIj9kLm2nOp5q")
	value := b + " " + a + " " + a
	want := []Match{
		{Pattern: "gitlab_token", Start: 0, End: len(b)},
		{Pattern: "aws_access_key_id", Start: len(b) + 1, End: len(b) + 1 + len(a)},
		{Pattern: "aws_access_key_id", Start: len(b) + len(a) + 2, End: len(value)},
	}
	for range 3 {
		if got := Detect(value, ""); !slices.Equal(got, want) {
			t.Fatalf("Detect = %+v, want %+v", got, want)
		}
	}
}
