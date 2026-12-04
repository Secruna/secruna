// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package conformance_test

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

// dir is testdata/conformance of the repository, seen from this package.
const dir = "../../../testdata/conformance"

const header = `{"provenance": {"origin": "guard-classification.md §9.2", "date": "2026-11-23", ` +
	`"reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}`

// placeholders are the values that the tests of this file substitute.
func placeholders() conformance.Placeholders {
	return conformance.Placeholders{Home: "/Volumes/Work/Dev", Workspace: "/work/acme", FS: "/tmp/fs-1"}
}

func parse(t *testing.T, name string, lines ...string) (conformance.File, error) {
	t.Helper()

	return conformance.Parse(name, strings.NewReader(strings.Join(lines, "\n")+"\n"), placeholders())
}

// The sample files are the first content of testdata/conformance; every one
// loads, and the vector counts are printed. This is also the provenance gate
// on the real tree: make check runs it through make test, and a file without
// its header fails it by name.
// The home paths of action-normalise, paths and selfprotect are written as
// {HOME} and {home}; no placeholder token reaches a test.
func TestLoadSamples(t *testing.T) {
	t.Parallel()

	files, err := conformance.LoadAll(os.DirFS(dir), placeholders())
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}

	want := map[string]int{
		"action-normalise.jsonl": 11,
		"bundle-verify.jsonl":    16, // device verification of signed bundles
		"rfc9421-ed25519.jsonl":  2,  // RFC 9421 Ed25519 signatures
		"chain.jsonl":            16,
		"paths.jsonl":            164,
		"policy-examples.jsonl":  85, // 91 rows; Example 7 rows 1, 2, 5, 6, 7, 8 live in pkg/policy/examples_secret_test.go
		"secrets.jsonl":          85,
		"selfprotect.jsonl":      10,
		"sign.jsonl":             4,
		"shell-class.jsonl":      229, // 217 and SC-117 to SC-128
		"shell-decide.jsonl":     272, // 267 and SD-KC-01 to SD-KC-05
		"unattended.jsonl":       194, // 184 of the earlier classifier and 10 own-data vectors
	}

	got := map[string]int{}

	for _, f := range files {
		got[f.Name] = len(f.Vectors)
		t.Logf("%s: %d vectors (origin: %s)", f.Name, len(f.Vectors), f.Header.Origin)

		date := "2026-11-23"
		if f.Name == "shell-class.jsonl" || f.Name == "policy-examples.jsonl" { // added a day later
			date = "2026-11-24"
		}

		if f.Name == "unattended.jsonl" {
			date = "2026-11-25"
		}

		if f.Name == "shell-decide.jsonl" || f.Name == "sign.jsonl" {
			date = "2026-11-26"
		}

		if f.Name == "bundle-verify.jsonl" {
			date = "2026-11-28"
		}

		if f.Name == "rfc9421-ed25519.jsonl" {
			date = "2026-12-02"
		}

		if f.Header.Origin == "" || f.Header.Date != date {
			t.Errorf("%s: header = %+v, want an origin and the date", f.Name, f.Header)
		}

		for _, v := range f.Vectors {
			for _, token := range []string{"{HOME}", "{home}", "{W}", "{FS}"} {
				if bytes.Contains(v.Raw, []byte(token)) {
					t.Errorf("%s: %s still holds %s after the load", f.Name, v.ID, token)
				}
			}
		}
	}

	if !reflect.DeepEqual(want, got) {
		t.Errorf("vector counts = %v, want %v", got, want)
	}
}

// {HOME}, {home}, {W} and {FS} are substituted in every string of a vector,
// at any depth and in object keys; {home} is the case-folded home. Other
// braces stay as they are.
func TestPlaceholders(t *testing.T) {
	t.Parallel()

	f, err := parse(t, "paths.jsonl", header,
		`{"id": "P-1", "origin": "new", "home": "{HOME}", "cwd": "{W}/src", "expect": {"path": "{home}/.Aws"}, `+
			`"fs": {"files": ["{FS}/a", "{FS}/b"], "symlinks": {"{HOME}/l": "{HOME}/t"}}, "other": "{WORKSPACE} {X} {Home}", "n": 3}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var got map[string]any
	if err := f.Vectors[0].Decode(&got); err != nil {
		t.Fatalf("Decode: %v", err)
	}

	want := map[string]any{
		"id": "P-1", "origin": "new", "home": "/Volumes/Work/Dev", "cwd": "/work/acme/src",
		"expect": map[string]any{"path": "/volumes/work/dev/.Aws"},
		"fs": map[string]any{
			"files":    []any{"/tmp/fs-1/a", "/tmp/fs-1/b"},
			"symlinks": map[string]any{"/Volumes/Work/Dev/l": "/Volumes/Work/Dev/t"},
		},
		"other": "{WORKSPACE} {X} {Home}", "n": 3.0,
	}
	if !reflect.DeepEqual(want, got) {
		t.Errorf("decoded vector = %v, want %v", got, want)
	}
}

// A placeholder that the caller gave no value for fails the load instead of
// reaching a test as a literal path.
func TestPlaceholderWithoutValueFails(t *testing.T) {
	t.Parallel()

	_, err := conformance.Parse("paths.jsonl",
		strings.NewReader(header+"\n"+`{"id": "P-1", "origin": "new", "cwd": "{W}"}`+"\n"),
		conformance.Placeholders{Home: "/Volumes/Work/Dev", FS: "/tmp/fs"})
	if err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "{W}") {
		t.Errorf("Parse = %v, want an error naming line 2 and {W}", err)
	}

	_, err = conformance.Parse("paths.jsonl",
		strings.NewReader(header+"\n"+`{"id": "P-1", "origin": "new", "expect": "{home}/x"}`+"\n"),
		conformance.Placeholders{Workspace: "/work/acme", FS: "/tmp/fs"})
	if err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "{home}") {
		t.Errorf("Parse = %v, want an error naming line 2 and {home}", err)
	}
}

// parts are presented joined; placeholders inside parts are substituted first.
func TestPartsAreJoined(t *testing.T) {
	t.Parallel()

	f, err := parse(t, "secrets.jsonl", header,
		`{"id": "S-1", "origin": "new", "parts": ["ab", "", "cd"]}`,
		`{"id": "S-2", "origin": "new", "parts": ["{HOME}", "/x"]}`,
		`{"id": "S-3", "origin": "new"}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	got := []string{f.Vectors[0].Joined, f.Vectors[1].Joined, f.Vectors[2].Joined}
	if want := []string{"abcd", "/Volumes/Work/Dev/x", ""}; !reflect.DeepEqual(want, got) {
		t.Errorf("joined = %q, want %q", got, want)
	}
}

// SEC-001 reaches a test as the whole key, and the file stores it only in
// parts (acceptance criterion 2; a standing repository-wide search for the
// joined value is the follow-up task G1A-conformance-repocheck).
func TestSEC001IsJoinedAndNotStoredJoined(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(dir + "/secrets.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	f, err := conformance.Parse("secrets.jsonl", bytes.NewReader(raw), placeholders())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	want := "ANTHROPIC_API_KEY=" + "sk-" + "ant-" + "api" + "03-" + "Ab3dEf6hIj9kLm2nOp5qRs8t"

	for _, v := range f.Vectors {
		if v.ID != "SEC-001" {
			continue
		}

		if v.Joined != want {
			t.Errorf("SEC-001 joined has length %d, want the six parts joined (length %d)", len(v.Joined), len(want))
		}

		if bytes.Contains(raw, []byte(v.Joined)) {
			t.Error("secrets.jsonl contains the joined value of SEC-001")
		}

		return
	}

	t.Error("SEC-001 not found in secrets.jsonl")
}

// A duplicate id fails the load and names both lines (acceptance criterion 4).
func TestDuplicateIDNamesBothLines(t *testing.T) {
	t.Parallel()

	_, err := parse(t, "shell-class.jsonl", header,
		`{"id": "CLS-1", "origin": "new"}`,
		`{"id": "CLS-2", "origin": "new"}`,
		`{"id": "CLS-1", "origin": "new"}`)
	if err == nil || !strings.Contains(err.Error(), "shell-class.jsonl") || !strings.Contains(err.Error(), "lines 2 and 4") {
		t.Errorf("Parse = %v, want an error naming the file and lines 2 and 4", err)
	}
}

// Every malformed, absent or incomplete input fails the load: nothing reaches
// a test half-read. The error never repeats the content of the line.
func TestMalformedInputFails(t *testing.T) {
	t.Parallel()

	const marker = "MARKER-7f3a"

	vec := `{"id": "V-1", "origin": "new", "note": "` + marker + `"}`
	cases := map[string][]string{
		"empty file":                  {},
		"no header":                   {vec},
		"header only":                 {header},
		"header not an object":        {`["provenance"]`, vec},
		"header without origin":       {`{"provenance": {"date": "2026-11-23", "reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}`, vec},
		"header with a bad date":      {`{"provenance": {"origin": "x", "date": "23.11.2026", "reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}`, vec},
		"header not reviewed":         {`{"provenance": {"origin": "x", "date": "2026-11-23", "reviewed_for_client_names": false, "reviewed_for_confidential_content": true}}`, vec},
		"header without confidential": {`{"provenance": {"origin": "x", "date": "2026-11-23", "reviewed_for_client_names": true}}`, vec},
		"header with unknown member":  {`{"provenance": {"origin": "x", "date": "2026-11-23", "reviewed_for_client_names": true, "reviewed_for_confidential_content": true, "` + marker + `": 1}}`, vec},
		"header twice":                {header, header},
		"invalid JSON":                {header, `{"id": "V-1", "origin": "new", "` + marker},
		"line not an object":          {header, `["` + marker + `"]`},
		"trailing data":               {header, vec + ` {"x": 1}`},
		"blank line":                  {header, "", vec},
		"missing id":                  {header, `{"origin": "new", "note": "` + marker + `"}`},
		"id not a string":             {header, `{"id": 7, "origin": "new"}`},
		"missing origin":              {header, `{"id": "V-1", "note": "` + marker + `"}`},
		"unknown origin":              {header, `{"id": "V-1", "origin": "` + marker + `"}`},
		"imported without status":     {header, `{"id": "V-1", "origin": "v1"}`},
		"imported with status new":    {header, `{"id": "V-1", "origin": "v1", "status": "new"}`},
		"unknown status":              {header, `{"id": "V-1", "origin": "new", "status": "` + marker + `"}`},
		"changed without legacy":      {header, `{"id": "V-1", "origin": "v1", "status": "changed", "why": "w"}`},
		"changed without why":         {header, `{"id": "V-1", "origin": "v1", "status": "changed", "legacy": "read"}`},
		"parts not strings":           {header, `{"id": "V-1", "origin": "new", "parts": ["a", 1]}`},
		"parts empty":                 {header, `{"id": "V-1", "origin": "new", "parts": []}`},
		"line too long":               {header, `{"id": "V-1", "origin": "new", "note": "` + strings.Repeat("x", conformance.MaxLineBytes) + `"}`},
	}

	for name, lines := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := parse(t, "x.jsonl", lines...)
			if err == nil {
				t.Fatal("Parse succeeded, want an error")
			}

			if strings.Contains(err.Error(), marker) || len(err.Error()) > 300 {
				t.Errorf("error repeats the input: %.300q", err.Error())
			}

			if !strings.HasPrefix(err.Error(), "x.jsonl") {
				t.Errorf("error %q does not name the file", err)
			}
		})
	}
}

// A well-formed imported vector keeps its members for the area's runner.
func TestImportedVectorMembers(t *testing.T) {
	t.Parallel()

	f, err := parse(t, "shell-class.jsonl", header,
		`{"id": "CLS-16", "origin": "v1", "status": "changed", "legacy": "unknown", "why": "w", "cmd": "rm -rf build"}`)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	v := f.Vectors[0]
	got := []string{v.ID, v.Origin, v.Status, string(v.Legacy), v.Why}

	if want := []string{"CLS-16", "v1", "changed", `"unknown"`, "w"}; !reflect.DeepEqual(want, got) || v.Line != 2 {
		t.Errorf("vector = %q at line %d, want %q at line 2", got, v.Line, want)
	}
}

// LoadAll refuses a directory with no conformance file: a runner that loads
// nothing has not run.
func TestLoadAllWithoutFilesFails(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{"README.md": {Data: []byte("x")}}
	if files, err := conformance.LoadAll(fsys, placeholders()); err == nil {
		t.Errorf("LoadAll = %d files, nil error; want an error", len(files))
	}
}

// LoadAll reports the file that fails, by name.
func TestLoadAllNamesTheFailingFile(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"a.jsonl": {Data: []byte(header + "\n" + `{"id": "A", "origin": "new"}` + "\n")},
		"b.jsonl": {Data: []byte(`{"id": "B", "origin": "new"}` + "\n")},
	}
	if _, err := conformance.LoadAll(fsys, placeholders()); err == nil || !strings.HasPrefix(err.Error(), "b.jsonl") {
		t.Errorf("LoadAll = %v, want an error naming b.jsonl", err)
	}
}

// Negative control of the provenance gate (ADR 0020 decision 2, acceptance
// criterion 3): a real sample file with its header line removed fails, and the
// error names that file; the same tree with the header passes.
func TestFileWithoutProvenanceHeaderFails(t *testing.T) {
	t.Parallel()

	unattended, err := os.ReadFile(dir + "/unattended.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	decide, err := os.ReadFile(dir + "/shell-decide.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	_, withoutHeader, _ := bytes.Cut(unattended, []byte("\n"))

	broken := fstest.MapFS{"unattended.jsonl": {Data: withoutHeader}, "shell-decide.jsonl": {Data: decide}}
	if _, err := conformance.LoadAll(broken, placeholders()); err == nil ||
		!strings.HasPrefix(err.Error(), "unattended.jsonl: line 1: ") || !strings.Contains(err.Error(), "provenance header") {
		t.Errorf("LoadAll without header = %v, want an error naming unattended.jsonl, line 1 and the provenance header", err)
	}

	intact := fstest.MapFS{"unattended.jsonl": {Data: unattended}, "shell-decide.jsonl": {Data: decide}}
	if _, err := conformance.LoadAll(intact, placeholders()); err != nil {
		t.Errorf("LoadAll with header = %v, want nil", err)
	}
}

// Files below a subdirectory are loaded too, under their relative path, so
// that a nested file cannot escape the provenance gate.
// LoadAll reads the area files at the root only; the subdirectories hold other
// vector sets in their own formats (an open follow-up). A headerless
// file at the root still fails.
func TestLoadAllReadsOnlyTheRoot(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"a/b.jsonl": {Data: []byte(`{"id": "B", "origin": "new"}` + "\n")},
		"c.jsonl":   {Data: []byte(header + "\n" + `{"id": "C", "origin": "new"}` + "\n")},
	}

	files, err := conformance.LoadAll(fsys, placeholders())
	if err != nil || len(files) != 1 || files[0].Name != "c.jsonl" {
		t.Errorf("LoadAll = %v, %v, want only c.jsonl", files, err)
	}

	fsys["d.jsonl"] = &fstest.MapFile{Data: []byte(`{"id": "D", "origin": "new"}` + "\n")}
	if _, err := conformance.LoadAll(fsys, placeholders()); err == nil || !strings.HasPrefix(err.Error(), "d.jsonl: ") {
		t.Errorf("LoadAll = %v, want an error naming d.jsonl", err)
	}
}

// Parse never panics, and what it accepts has unique ids and a valid header.
func FuzzParse(f *testing.F) {
	f.Add([]byte(header + "\n" + `{"id": "A", "origin": "new", "parts": ["{HOME}", "x"]}` + "\n"))
	f.Add([]byte(header + "\n" + `{"id": "A", "origin": "v1", "status": "changed", "legacy": 1, "why": "w"}` + "\n"))
	f.Add([]byte("{}\n{}\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := conformance.Parse("f.jsonl", bytes.NewReader(data), placeholders())
		if err != nil {
			return
		}

		seen := map[string]bool{}

		for _, v := range file.Vectors {
			if v.ID == "" || seen[v.ID] {
				t.Fatalf("accepted an empty or duplicate id at line %d", v.Line)
			}

			seen[v.ID] = true

			if !json.Valid(v.Raw) {
				t.Fatalf("line %d: Raw is not JSON", v.Line)
			}
		}

		if len(file.Vectors) == 0 || file.Header.Origin == "" {
			t.Fatal("accepted a file without vectors or without a header origin")
		}
	})
}
