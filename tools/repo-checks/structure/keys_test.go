// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package structure

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/tools/repo-checks/kit"
)

// Rule SEC-7 (requirement SEC-7 of the design notes, ADR 0012, ADR 0022): a release build embeds no test key
// under pkg/sign, and neither the non-test code under pkg/sign nor a package of the module that it reaches imports os
// or syscall. A test key is a key whose key id carries the marker "test".

const (
	sign     = root + "pkg/sign"
	rootTest = `SEC-7: test key "secruna-feed-root-test" in pkg/sign/keysets/testkeys/feed-root.json`
	feedTest = `SEC-7: test key "secruna-feed-test" in pkg/sign/keysets/testkeys/feed.dsse.json`
)

// checkBuild runs the check for a build, with a generator that changes nothing.
func checkBuild(t *testing.T, dir string, build Build) (int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	code := RunBuild(t.Context(), dir, build, unchanged, &stdout, &stderr)

	return code, stdout.String() + stderr.String()
}

// No test key in a release build: the provisioned repository carries two release keys. The unprovisioned
// fixture passes only when the compiled accessors return no key set.
func TestSEC7ReleaseBuildEmbedsNoTestKey(t *testing.T) {
	t.Parallel()

	const none = "SEC-7: ok, release key set: 0 test keys among 0 keys in 0 embedded files; none of the "

	for dir, want := range map[string]string{
		repositoryRoot:                  "SEC-7: ok, release key set: 0 test keys among 2 keys in 2 embedded files",
		fixture(t, "sec7-testkeys"):     none,
		fixture(t, "base"):              "SEC-7: ok, release key set: 0 test keys among 1 keys in 0 embedded files and 1 source files",
		fixture(t, "sec7-release-keys"): "SEC-7: ok, release key set: 0 test keys among 2 keys in 2 embedded files",
	} {
		code, out := check(t, dir)
		if code != kit.ExitClean || !hasPrefixLine(out, want) {
			t.Errorf("%s: exit code %d, want 0 and a line starting %q:\n%s", dir, code, want, out)
		}
		if want == none && !strings.Contains(out, "compiled key-set accessors return no key set") {
			t.Errorf("%s: an empty key set passes only on the evidence of the compiled accessors:\n%s", dir, out)
		}
	}

	violates(t, "sec7-test-key-in-release", "SEC-7", `test key "secruna-feed-test" in pkg/sign/keysets/feed.dsse.json`)
}

// An empty inventory without the evidence of the compiled accessors stays a violation: accessors
// that are absent, or of which only one returns no key set, are no proof of an empty key set.
func TestSEC7EmptyInventoryNeedsCompiledEvidence(t *testing.T) {
	t.Parallel()

	for name, source := range map[string]string{
		"absent accessors": "//go:build !testkeys\n\npackage keysets\n",
		"one accessor":     "//go:build !testkeys\n\npackage keysets\nfunc FeedRoot() string { return \"\" }\nfunc FeedKeySet() string { return \"{\" }\n",
	} {
		dir := fixture(t, "sec7-testkeys")
		if err := os.WriteFile(filepath.Join(dir, "pkg/sign/keysets/release.go"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out := check(t, dir); code != kit.ExitViolation || !hasLine(out, "SEC-7: no key-set entries inspected; key set is not assessed") {
			t.Errorf("%s: exit code %d, want 1 and the inventory not assessed:\n%s", name, code, out)
		}
	}
}

func hasPrefixLine(out, prefix string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// The gate of every build has no tag, so this test runs go vet and the tests of pkg/sign in the build with the tag
// testkeys: the tagged branches of TestEmbeddedFeedKeys and TestTestKeysAreEmbeddedOnlyWithTheTag run, and
// keysets/testkeys.go is compiled and vetted. The child resolves no module from the network.
func TestSEC7TaggedBuildOfTheKeySetsPasses(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	for _, args := range [][]string{
		{"vet", "-tags", "testkeys", "./pkg/sign/..."},
		{"test", "-count=1", "-tags", "testkeys", "./pkg/sign/..."},
	} {
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = repositoryRoot
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=readonly", "GOWORK=off")

		out, err := cmd.CombinedOutput()
		if err != nil {
			const tail = 4096
			if len(out) > tail {
				out = out[len(out)-tail:]
			}

			t.Errorf("go %s: %v\n%s", strings.Join(args, " "), err, out)

			continue
		}

		t.Logf("go %s: ok", strings.Join(args, " "))
	}
}

// With the tag testkeys the check names the test keys; it fails in release
// mode and passes in development mode. Every other rule passes in both.
func TestSEC7BuildWithTheTagTestkeysFailsInReleaseMode(t *testing.T) {
	t.Parallel()

	for _, dir := range []string{repositoryRoot, fixture(t, "sec7-testkeys")} {
		code, out := checkBuild(t, dir, Build{Tags: "testkeys"})
		if code != kit.ExitViolation || !hasLine(out, rootTest) || !hasLine(out, feedTest) ||
			!hasLine(out, "SEC-7: FAIL, 2 violations: release key set with tags testkeys: 2 test keys among 2 keys in 2 embedded files") {
			t.Errorf("%s, tag testkeys in release mode: exit code %d, want 1 and both test keys named:\n%s", dir, code, out)
		}

		devCode, devOut := checkBuild(t, dir, Build{Tags: "testkeys", Dev: true})
		if want := `SEC-7: ok, development key set with tags testkeys: 2 test keys ("secruna-feed-root-test", "secruna-feed-test") ` +
			"among 2 keys in 2 embedded files"; devCode != kit.ExitClean || !hasLine(devOut, want) {
			t.Errorf("%s, tag testkeys in development mode: exit code %d, want 0 and a line %q:\n%s", dir, devCode, want, devOut)
		}

		for _, other := range registered() {
			if other != "SEC-7" && (!passed(out, other) || !passed(devOut, other)) {
				t.Errorf("%s, tag testkeys: %s did not pass:\n%s\n%s", dir, other, out, devOut)
			}
		}
	}

	// Development mode excuses test keys only.
	if code, out := checkBuild(t, fixture(t, "sec7-environment"), Build{Dev: true}); code != kit.ExitViolation {
		t.Errorf("sec7-environment in development mode: exit code %d, want 1:\n%s", code, out)
	}

	// A tag that no file names leaves the release key set.
	if code, out := checkBuild(t, fixture(t, "sec7-testkeys"), Build{Tags: "other"}); code != kit.ExitClean ||
		!hasPrefixLine(out, "SEC-7: ok, release key set with tags other: 0 test keys among 0 keys in 0 embedded files") {
		t.Errorf("sec7-testkeys with the tag other: exit code %d, want 0:\n%s", code, out)
	}
}

// The second structure test of SEC-7: no test switch. Non-test code under pkg/sign that imports os or syscall
// fails the rule; a test file may (sec7-testkeys has one, and passes above).
func TestSEC7PkgSignReadsNoEnvironment(t *testing.T) {
	t.Parallel()

	out := violates(t, "sec7-environment", "SEC-7", sign+" imports os")
	if !hasLine(out, "SEC-7: "+sign+"/keysets imports syscall") || !hasLine(out, "SEC-7: FAIL, 2 violations: ") {
		t.Errorf("sec7-environment: want the import of syscall named as well, and 2 violations:\n%s", out)
	}
}

// A package of the module that non-test code under pkg/sign reaches, directly or through another package, may not
// import os or syscall either; a package that only a test of pkg/sign uses may.
func TestSEC7PkgSignReachesNoEnvironmentReader(t *testing.T) {
	t.Parallel()

	out := violates(t, "sec7-environment-indirect", "SEC-7",
		root+"pkg/environment, which pkg/sign reaches, imports os: an environment variable could change the key set")
	if strings.Count(out, "an environment variable could change the key set") != 1 {
		t.Errorf("sec7-environment-indirect: want one violation, and none for the package that only a test uses:\n%s", out)
	}
}

// The rule fails closed: an embedded file that is no key set, or a tree without pkg/sign, is a violation and not
// "0 test keys".
func TestSEC7FailsClosed(t *testing.T) {
	t.Parallel()

	out := violates(t, "sec7-unreadable", "SEC-7", "pkg/sign/keysets/a-text.json: ")
	for _, file := range []string{"b-other-schema.json", "c-nested.dsse.json", "d-no-kid.json"} {
		if !hasLine(out, "SEC-7: pkg/sign/keysets/"+file+": ") {
			t.Errorf("sec7-unreadable: want a line for %s:\n%s", file, out)
		}
	}

	if !hasLine(out, "SEC-7: FAIL, 4 violations: ") || strings.Contains(out, "TEST") {
		t.Errorf("sec7-unreadable: want 4 violations and no content of a file:\n%s", out)
	}

	out = violates(t, "no-pkg", "R3", "no package of "+root+"pkg/* in the import graph", "SEC-7", "SEC-19")
	if !hasLine(out, "SEC-7: no package of "+sign+" in the import graph, so the rule checked nothing") {
		t.Errorf("no-pkg: want SEC-7 to say that it checked nothing:\n%s", out)
	}
}

// The flags of the check: -tags and -mode. Anything else is exit code 2 before any rule runs.
func TestMainRefusesUnknownFlagsModesAndTags(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"x"}, {"-mode", "prod"}, {"-mode"}, {"-tags", "a b"}, {"-tags", "testkeys", "x"}, {"-release"},
	} {
		var stdout, stderr bytes.Buffer

		if code := Main(t.Context(), args, &stdout, &stderr); code != kit.ExitCannotRun || !strings.HasPrefix(stderr.String(), "structure: ") ||
			stdout.Len() != 0 {
			t.Errorf("Main(%q) = %d, stdout %q, stderr %q; want 2 and one message", args, code, stdout.String(), stderr.String())
		}
	}
}

// Regression: changing the storage location must not hide a test key from SEC-7.
func TestSEC7FindsKeysOutsideSignEmbeds(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"sec7-literal", "sec7-external-embed"} {
		t.Run(name, func(t *testing.T) {
			violates(t, name, "SEC-7", `test key "secruna-feed-test"`)
		})
	}
}

// Literal keys must appear in the inventory even when development mode permits them.
func TestSEC7CountsLiteralKeys(t *testing.T) {
	t.Parallel()
	dir := fixture(t, "sec7-literal")
	for _, tc := range []struct {
		dev  bool
		code int
		want string
	}{
		{false, kit.ExitViolation, "release key set: 1 test keys among 1 keys in 0 embedded files and 1 source files"},
		{true, kit.ExitClean, `development key set: 1 test keys ("secruna-feed-test") among 1 keys in 0 embedded files and 1 source files`},
	} {
		code, out := checkBuild(t, dir, Build{Dev: tc.dev})
		if code != tc.code || !strings.Contains(out, tc.want) {
			t.Errorf("dev=%v: exit %d, want %d and %q:\n%s", tc.dev, code, tc.code, tc.want, out)
		}
	}
}

// A missing, malformed or oversized source cannot silently hide key-set literals: every Go file is read up to
// maxGoFile bytes, generated or not, and one beyond that is a violation.
func TestSEC7LiteralSourceSizeBounds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, file string
		size       int
		malformed  bool
		wantError  string
	}{
		{"ordinary at 1 MiB", "internal/api/handler.go", 1 << 20, false, ""},
		{"ordinary over 1 MiB", "internal/api/handler.go", (1 << 20) + 1, false, "cannot inspect"},
		{"generated at 1 MiB", "internal/api/gen/server.gen.go", 1 << 20, false, ""},
		{"generated over 1 MiB", "internal/api/gen/server.gen.go", (1 << 20) + 1, false, "cannot inspect"},
		{"malformed tail", "internal/api/handler.go", (1 << 20) - 100, true, "cannot parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			prefix, suffix := "package fixture\n/*", "*/\n"
			if tc.malformed {
				suffix += "func broken(\n"
			}
			writeSource(t, dir, tc.file, prefix+strings.Repeat("x", tc.size-len(prefix)-len(suffix))+suffix)
			docs, problems := literalKeySets(dir, map[string]bool{tc.file: true})
			if len(docs) != 0 {
				t.Fatalf("unexpected literal inventory: %v", docs)
			}
			if tc.wantError == "" {
				if len(problems) != 0 {
					t.Fatal(problems)
				}
			} else if len(problems) != 1 || problems[0] != tc.file+": "+tc.wantError+" key-set literals" {
				t.Fatalf("problems = %v, want %q", problems, tc.wantError)
			}
		})
	}
}

// A key-set literal at the end of a source of almost maxGoFile bytes still enters the inventory.
func TestSEC7LiteralAtTheEndOfALargeSource(t *testing.T) {
	t.Parallel()
	dir, file := t.TempDir(), "internal/api/gen/server.gen.go"
	literal := "const inventory = " + strconv.Quote(`{"schema":"secruna.keyset/v1","keys":[{"kid":"acme-test"}]}`) + "\n"
	prefix, suffix := "package fixture\n/*", "*/\n"+literal
	writeSource(t, dir, file, prefix+strings.Repeat("x", maxGoFile-len(prefix)-len(suffix))+suffix)
	for _, dev := range []bool{false, true} {
		r := checkKeys(dir, Build{Dev: dev}, []*graph{{
			files:   map[string]bool{file: true},
			imports: map[string][]string{signPackage: nil},
		}})
		if !strings.Contains(r.text, "among 1 keys in 0 embedded files and 1 source files") {
			t.Fatalf("dev=%v: literal missing from inventory: %s", dev, r.text)
		}
		if dev {
			if len(r.violations) != 0 {
				t.Fatal(r.violations)
			}
		} else if len(r.violations) != 1 || r.violations[0] != `test key "acme-test" in `+file+" (source literal)" {
			t.Fatalf("release violations = %v, want test-key rejection", r.violations)
		}
	}
}

// writeSource writes content to file (slash-separated, relative to dir), creating its directories.
func writeSource(t *testing.T, dir, file, content string) {
	t.Helper()

	path := filepath.Join(dir, filepath.FromSlash(file))
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o750), os.WriteFile(path, []byte(content), 0o600)); err != nil {
		t.Fatal(err)
	}
}

func TestSEC7LiteralInputsFailClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"missing", nil},
		{"malformed", []byte("package")},
		{"oversized", append([]byte("package sign //"), bytes.Repeat([]byte("x"), maxGoFile)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.data != nil {
				if err := os.WriteFile(filepath.Join(dir, "source.go"), tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, dev := range []bool{false, true} {
				problems := checkKeys(dir, Build{Dev: dev}, []*graph{{
					files:   map[string]bool{"source.go": true},
					imports: map[string][]string{signPackage: nil},
				}}).violations
				if len(problems) != 1 || !strings.HasPrefix(problems[0], "source.go: cannot ") {
					t.Fatalf("dev=%v: %v, want one read/parse failure", dev, problems)
				}
			}
		})
	}
}

// Discovering a package is not evidence that any keys were inspected.
func TestSEC7EmptyInventoryFailsClosed(t *testing.T) {
	t.Parallel()
	for _, dev := range []bool{false, true} {
		got := checkKeys(t.TempDir(), Build{Dev: dev}, []*graph{{
			imports: map[string][]string{signPackage: nil},
		}})
		if len(got.violations) != 1 || !strings.Contains(got.violations[0], "no key-set entries inspected") {
			t.Errorf("dev=%v: violations %v, want missing key evidence to fail", dev, got.violations)
		}
	}
}

// The compiled accessors, including dynamically assembled documents, are evidence too.
func TestSEC7CompiledAccessors(t *testing.T) {
	t.Parallel()
	dir := fixture(t, "sec7-testkeys")
	for _, tc := range []struct {
		name, root, feed string
		dev, wantError   bool
	}{
		{"assembled test key", "test", "release", false, true},
		{"feed test key", "release", "test", false, true},
		{"development", "test", "test", true, false},
		{"release", "release", "release", false, false},
		{"empty", "", "release", false, true},
		{"malformed", "bad", "release", false, true},
		{"oversized", "large", "release", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := `package keysets
import "strings"
const inventory = ` + "`" + `{"schema":"secruna.keyset/v1","keys":[{"kid":"secruna-feed-2026a"}]}` + "`" + `
func doc(id string) string {
 if id == "" { return "" }; if id == "bad" { return "{" }
 if id == "large" { return strings.Repeat("x", 1<<22) }
 return "{\"schema\":\"secruna.keyset/v1\",\"keys\":[{\"kid\":\"secruna-feed-" + id + "\"}]}"
}
func FeedRoot() string { return doc("` + tc.root + `") }
func FeedKeySet() string { return doc("` + tc.feed + `") }
`
			if err := os.WriteFile(filepath.Join(dir, "pkg/sign/keysets/release.go"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			problems := checkBuildKeys(t.Context(), dir, Build{Dev: tc.dev}, []*graph{{
				imports: map[string][]string{signPackage + "/keysets": nil},
				files:   map[string]bool{"pkg/sign/keysets/release.go": true},
			}}).violations
			if (len(problems) > 0) != tc.wantError {
				t.Fatalf("problems=%v, wantError=%v", problems, tc.wantError)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if problems, none := compiledKeyProblems(ctx, dir, Build{}); len(problems) == 0 || none {
		t.Fatal("cancelled probe passed without evidence")
	}
}

// checkKeyFile applies rule SEC-7 to one file that pkg/sign embeds, with the text doc.
func checkKeyFile(t *testing.T, build Build, doc string) []string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg/sign"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg/sign/keys.json"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return checkKeys(dir, build, []*graph{{
		imports: map[string][]string{signPackage: nil},
		embeds:  map[string]bool{"pkg/sign/keys.json": true},
	}}).violations
}

// keySetDoc is a key set with one key; the members of the key are given as JSON text.
func keySetDoc(key string) string {
	return `{"schema":"secruna.keyset/v1","keys":[{` + key + `}]}`
}

// The marker counts in any case, so a key id with the upper-case marker is a test key.
func TestSEC7MarkerInAnyCase(t *testing.T) {
	t.Parallel()
	for _, kid := range []string{"secruna-feed-TEST", "secruna-feed-Test-2026a"} {
		got := checkKeyFile(t, Build{}, keySetDoc(`"kid":"`+kid+`"`))
		want := `test key "` + kid + `" in pkg/sign/keys.json`
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: violations %q, want %q", kid, got, want)
		}
	}
}

// The rule reads a key set as strictly as pkg/sign or more: member names are case-sensitive, and a
// repeated or unknown member, trailing data, or an envelope with key-set members beside its payload is no key set.
// Otherwise the rule and the verifier could see different key ids in the same bytes.
func TestSEC7KeyFilesParseStrictly(t *testing.T) {
	t.Parallel()
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	release := keySetDoc(`"kid":"secruna-feed-2026a"`)
	for name, doc := range map[string]string{
		"repeated keys":            `{"schema":"secruna.keyset/v1","keys":[{"kid":"secruna-feed-test"}],"keys":[{"kid":"secruna-feed-2026a"}]}`,
		"repeated kid":             keySetDoc(`"kid":"secruna-feed-test","kid":"secruna-feed-2026a"`),
		"upper-case schema member": `{"SCHEMA":"secruna.keyset/v1","keys":[{"kid":"secruna-feed-2026a"}]}`,
		"upper-case keys member":   `{"schema":"secruna.keyset/v1","Keys":[{"kid":"secruna-feed-2026a"}]}`,
		"upper-case kid member":    keySetDoc(`"KID":"secruna-feed-2026a"`),
		"unknown key member":       keySetDoc(`"kid":"secruna-feed-2026a","private_key":"x"`),
		"unknown key-set member":   `{"schema":"secruna.keyset/v1","keys":[{"kid":"secruna-feed-2026a"}],"extra":1}`,
		"kid not a string":         keySetDoc(`"kid":1`),
		"trailing data":            release + release,
		"envelope with keys":       `{"payload":"` + b64(release) + `","keys":[{"kid":"secruna-feed-test"}],"schema":"secruna.keyset/v1"}`,
		"repeated payload":         `{"payloadType":"t","payload":"` + b64(keySetDoc(`"kid":"secruna-feed-test"`)) + `","payload":"` + b64(release) + `","signatures":[]}`,
		"strict payload":           `{"payloadType":"t","payload":"` + b64(`{"schema":"secruna.keyset/v1","Keys":[{"kid":"a"}]}`) + `","signatures":[]}`,
	} {
		if ids, err := keyIDsIn([]byte(doc)); err == nil {
			t.Errorf("%s: key ids %q, want no key set", name, ids)
		}
	}
	for doc, want := range map[string]string{
		release: "secruna-feed-2026a",
		`{"payloadType":"t","payload":"` + b64(release) + `","signatures":[{"keyid":"k","sig":"AA=="}]}`: "secruna-feed-2026a",
	} {
		if ids, err := keyIDsIn([]byte(doc)); err != nil || len(ids) != 1 || ids[0] != want {
			t.Errorf("%s: key ids %q, error %v; want %q", doc, ids, err, want)
		}
	}
}

// Feed key-set DSSE payload versions follow pkg/sign.splitVersion. Bare key sets still use the
// strict schema, and version support must not hide test keys or relax duplicate/unknown-member checks.
func TestSEC7FeedKeySetVersions(t *testing.T) {
	t.Parallel()
	release := keySetDoc(`"kid":"secruna-feed-2026a"`)
	withMember := func(member string) string { return strings.TrimSuffix(release, "}") + "," + member + "}" }
	envelope := func(payload string) string {
		return `{"payloadType":"application/vnd.secruna.keyset.v1+json","payload":"` +
			base64.StdEncoding.EncodeToString([]byte(payload)) + `","signatures":[]}`
	}
	maxInt := uint64(^uint(0) >> 1)
	for _, tc := range []struct {
		name, payload string
		wantError     bool
	}{
		{"absent means zero", release, false},
		{"zero", withMember(`"version":0`), false},
		{"positive", withMember(`"version":1`), false},
		{"negative zero", withMember(`"version":-0`), false},
		{"max int", withMember(`"version":` + strconv.FormatUint(maxInt, 10)), false},
		{"overflow", withMember(`"version":` + strconv.FormatUint(maxInt+1, 10)), true},
		{"negative", withMember(`"version":-1`), true},
		{"null", withMember(`"version":null`), true},
		{"string", withMember(`"version":"1"`), true},
		{"boolean", withMember(`"version":true`), true},
		{"array", withMember(`"version":[]`), true},
		{"object", withMember(`"version":{}`), true},
		{"fraction", withMember(`"version":1.5`), true},
		{"decimal integer", withMember(`"version":1.0`), true},
		{"exponent", withMember(`"version":1e0`), true},
		{"duplicate", withMember(`"version":1,"version":2`), true},
		{"escaped duplicate", withMember(`"version":1,"\u0076ersion":2`), true},
		{"wrong case", withMember(`"Version":1`), true},
		{"unknown member", withMember(`"version":1,"extra":0`), true},
		{"duplicate keys", withMember(`"version":1,"keys":[{"kid":"secruna-feed-test"}]`), true},
		{"trailing data", withMember(`"version":1`) + `{}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids, err := keyIDsIn([]byte(envelope(tc.payload)))
			if tc.wantError {
				if !errors.Is(err, errNotAKeySet) || len(ids) != 0 {
					t.Fatalf("ids=%q, error=%v; want no keys and generic parse error", ids, err)
				}
			} else if err != nil || len(ids) != 1 || ids[0] != "secruna-feed-2026a" {
				t.Fatalf("ids=%q, error=%v; want one release key", ids, err)
			}
		})
	}
	versioned := withMember(`"version":1`)
	for _, doc := range []string{
		versioned,
		strings.TrimSuffix(envelope(versioned), "}") + `,"version":1}`,
	} {
		if _, err := keyIDsIn([]byte(doc)); !errors.Is(err, errNotAKeySet) {
			t.Errorf("version outside DSSE payload: error=%v; want generic parse error", err)
		}
	}
	marked := strings.Replace(versioned, "secruna-feed-2026a", "secruna-feed-test", 1)
	problems := checkKeyFile(t, Build{}, envelope(marked))
	if len(problems) != 1 || problems[0] != `test key "secruna-feed-test" in pkg/sign/keys.json` {
		t.Errorf("versioned test key: violations=%q; want test-key rejection", problems)
	}
}

// ADR 0022 item 5, SEC-18: an embedded feed signing key is valid for at most 400 days and a
// feed-root key for at most five years; a key of either purpose without readable validity fails closed. A test key
// is refused or excused as a test key and is not measured; other purposes have no limit here.
func TestSEC7ValidityLimits(t *testing.T) {
	t.Parallel()
	key := func(kid, purpose, notBefore, notAfter string) string {
		k := `"kid":"` + kid + `","purpose":"` + purpose + `","not_before":"` + notBefore + `"`
		if notAfter != "" {
			k += `,"not_after":"` + notAfter + `"`
		}
		return keySetDoc(k)
	}
	const start = "2026-01-01T00:00:00.000Z"
	for _, tc := range []struct {
		name, doc, want string
		dev             bool
	}{
		{"feed, 400 days", key("secruna-feed-2026a", "feed", start, "2027-02-05T00:00:00.000Z"), "", false},
		{
			"feed, 400 days and 1 ms", key("secruna-feed-2026a", "feed", start, "2027-02-05T00:00:00.001Z"),
			`key "secruna-feed-2026a" of purpose feed in pkg/sign/keys.json is valid for more than 400 days`, false,
		},
		{
			"feed, two years, development build", key("secruna-feed-2026a", "feed", start, "2027-12-31T23:59:59.999Z"),
			`key "secruna-feed-2026a" of purpose feed in pkg/sign/keys.json is valid for more than 400 days`, true,
		},
		{"feed-root, five years", key("secruna-feed-root-2026a", "feed-root", start, "2031-01-01T00:00:00.000Z"), "", false},
		{
			"feed-root, five years and 1 ms", key("secruna-feed-root-2026a", "feed-root", start, "2031-01-01T00:00:00.001Z"),
			`key "secruna-feed-root-2026a" of purpose feed-root in pkg/sign/keys.json is valid for more than 5 years`, false,
		},
		{
			"feed without not_after", key("secruna-feed-2026a", "feed", start, ""),
			`key "secruna-feed-2026a" of purpose feed in pkg/sign/keys.json has no readable validity`, false,
		},
		{
			"feed-root with an unreadable not_before", key("secruna-feed-root-2026a", "feed-root", "2026-01-01", "2027-01-01T00:00:00.000Z"),
			`key "secruna-feed-root-2026a" of purpose feed-root in pkg/sign/keys.json has no readable validity`, false,
		},
		{"bundle, ten years", key("acme-bundle-1", "bundle", start, "2036-01-01T00:00:00.000Z"), "", false},
		{
			"test key, two years", key("secruna-feed-test", "feed", start, "2027-12-31T23:59:59.999Z"),
			`test key "secruna-feed-test" in pkg/sign/keys.json`, false,
		},
		{"test key, development build", key("secruna-feed-test", "feed", start, "2027-12-31T23:59:59.999Z"), "", true},
	} {
		got := checkKeyFile(t, Build{Dev: tc.dev}, tc.doc)
		if (tc.want == "" && len(got) != 0) || (tc.want != "" && (len(got) != 1 || got[0] != tc.want)) {
			t.Errorf("%s: violations %q, want %q", tc.name, got, tc.want)
		}
	}
}

// make check runs this test, so the build with the tag testkeys is vetted and the tagged branches
// of the key-set tests run in CI (TestTestKeysAreEmbeddedOnlyWithTheTag and TestEmbeddedFeedKeys log them).
func TestPkgSignWithTheTagTestkeys(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"vet", "-tags=testkeys", "./pkg/sign/..."}, nil},
		{[]string{"test", "-tags=testkeys", "-count=1", "-v", "./pkg/sign/..."}, []string{
			"tag testkeys: the two files under testkeys/ are embedded",
			"embedded test key set: the feed example verifies with key id ",
		}},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		cmd := exec.CommandContext(ctx, "go", tc.args...)
		var out capped
		out.max = 4 * maxKeyFile
		cmd.Dir, cmd.Stdout, cmd.Stderr = repositoryRoot, &out, &out
		err := cmd.Run()
		cancel()
		text := out.buf.String()
		if err != nil {
			t.Errorf("go %s: %v\n%s", strings.Join(tc.args, " "), err, text)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("go %s: no line %q, so the tagged branch did not run:\n%s", strings.Join(tc.args, " "), want, text)
			}
		}
	}
}
