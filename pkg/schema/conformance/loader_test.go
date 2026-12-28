// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package conformance_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/schema/conformance"
	"github.com/secruna/secruna/pkg/secrets"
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
// loads, and go test -v prints the vector counts (without -v, go test drops
// the output of a package that passes). This is also the provenance gate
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
		"defaults.jsonl":         16, // one per product default, and on_unreachable
		"paths.jsonl":            209,
		"policy-examples.jsonl":  85, // 91 rows; Example 7 rows 1, 2, 5, 6, 7, 8 live in pkg/policy/examples_secret_test.go
		"secrets.jsonl":          85,
		"selfprotect.jsonl":      10,
		"sign.jsonl":             4,
		"shell-class.jsonl":      236, // 217 and SC-117 to SC-135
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

		if f.Name == "paths.jsonl" {
			date = "2026-12-23"
		}

		if f.Name == "defaults.jsonl" {
			date = "2026-12-26"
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
// parts. Only this file is searched for the joined value, not the repository.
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

// A duplicate id fails the load and names both lines.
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
		"new with status kept":        {header, `{"id": "V-1", "origin": "new", "status": "kept"}`},
		"new with status changed":     {header, `{"id": "V-1", "origin": "new", "status": "changed", "legacy": "read", "why": "w"}`},
		"new with changed form":       {header, `{"id": "V-1", "origin": "new", "status": "changed_form", "why": "w"}`},
		"status null":                 {header, `{"id": "V-1", "origin": "new", "status": null}`},
		"status empty":                {header, `{"id": "V-1", "origin": "new", "status": ""}`},
		"changed form without why":    {header, `{"id": "V-1", "origin": "v1", "status": "changed_form"}`},
		"why not a string":            {header, `{"id": "V-1", "origin": "v1", "status": "kept", "why": ["` + marker + `"]}`},
		"parts not strings":           {header, `{"id": "V-1", "origin": "new", "parts": ["a", 1]}`},
		"parts empty":                 {header, `{"id": "V-1", "origin": "new", "parts": []}`},
		"member twice":                {header, `{"id": "V-1", "origin": "new", "` + marker + `": 1, "` + marker + `": 2}`},
		"nested member twice":         {header, `{"id": "V-1", "origin": "new", "expect": [{"` + marker + `": 1, "` + marker + `": 2}]}`},
		"header member twice":         {`{"provenance": {"origin": "x", "origin": "y", "date": "2026-11-23", "reviewed_for_client_names": true, "reviewed_for_confidential_content": true}}`, vec},
		"nested too deeply":           {header, nested(conformance.MaxDepth)},
		"invalid UTF-8":               {header, `{"id": "V-1", "origin": "new", "note": "` + marker + "\xff" + `"}`},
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

// nested is a vector whose member holds the given number of nested lists; the
// vector itself is one level more.
func nested(lists int) string {
	return `{"id": "V-1", "origin": "new", "note": ` + strings.Repeat("[", lists) + strings.Repeat("]", lists) + `}`
}

// MaxDepth itself is accepted: the limit is not lower than documented.
func TestDepthLimitIsInclusive(t *testing.T) {
	t.Parallel()

	if _, err := parse(t, "x.jsonl", header, nested(conformance.MaxDepth-1)); err != nil {
		t.Errorf("Parse at MaxDepth = %v, want nil", err)
	}
}

// Windows line endings give the same vectors as Unix ones, and a blank line
// fails with either.
func TestWindowsLineEndings(t *testing.T) {
	t.Parallel()

	lines := []string{header, `{"id": "V-1", "origin": "new", "note": "a\r\nb"}`, `{"id": "V-2", "origin": "new"}`}

	unix, err := parse(t, "x.jsonl", lines...)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	windows, err := parse(t, "x.jsonl", strings.Join(lines, "\r\n")+"\r")
	if err != nil {
		t.Fatalf("Parse with CRLF: %v", err)
	}

	if !reflect.DeepEqual(unix, windows) {
		t.Errorf("CRLF file = %+v, want %+v", windows, unix)
	}

	if _, err := parse(t, "x.jsonl", header+"\r", "\r", lines[1]+"\r"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("Parse with a blank CRLF line = %v, want an error naming line 2", err)
	}
}

// A file over MaxFileBytes fails, even when every line of it is valid: a
// truncated read must not pass for the whole file.
func TestFileTooLargeFails(t *testing.T) {
	t.Parallel()

	const lineBytes = conformance.MaxLineBytes / 2

	readers := []io.Reader{strings.NewReader(header + "\n")}

	for i := range conformance.MaxFileBytes/lineBytes + 1 {
		start := `{"id": "V-` + strings.Repeat("i", i+1) + `", "origin": "new"`
		readers = append(readers, strings.NewReader(start+strings.Repeat(" ", lineBytes-len(start)-2)+"}\n"))
	}

	_, err := conformance.Parse("x.jsonl", io.MultiReader(readers...), placeholders())
	if !errors.Is(err, conformance.ErrInvalid) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("Parse = %v, want an error for the size", err)
	}
}

// failingFS holds one file that gives a valid beginning and then an error, from
// Read or from Close.
type failingFS struct {
	fstest.MapFS

	readErr, closeErr error
}

type failingFile struct {
	fs.File

	readErr, closeErr error
}

func (f failingFS) Open(name string) (fs.File, error) {
	file, err := f.MapFS.Open(name)

	return failingFile{File: file, readErr: f.readErr, closeErr: f.closeErr}, err
}

func (f failingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	if errors.Is(err, io.EOF) && f.readErr != nil {
		err = f.readErr
	}

	return n, err
}

func (f failingFile) Close() error { return errors.Join(f.File.Close(), f.closeErr) }

// An I/O error fails the load, also after a part of the file was read well.
func TestLoadReportsIOErrors(t *testing.T) {
	t.Parallel()

	errIO := errors.New("disk error")
	files := fstest.MapFS{"x.jsonl": {Data: []byte(header + "\n" + `{"id": "A", "origin": "new"}` + "\n")}}

	cases := map[string]struct {
		fsys fs.FS
		name string
		want error
	}{
		"absent": {files, "y.jsonl", fs.ErrNotExist},
		"read":   {failingFS{MapFS: files, readErr: errIO}, "x.jsonl", errIO},
		"close":  {failingFS{MapFS: files, closeErr: errIO}, "x.jsonl", errIO},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, err := conformance.Load(tc.fsys, tc.name, placeholders())
			if !errors.Is(err, tc.want) || !strings.HasPrefix(err.Error(), tc.name+": ") || len(f.Vectors) != 0 {
				t.Errorf("Load = %d vectors, %v; want none and %v naming %s", len(f.Vectors), err, tc.want, tc.name)
			}
		})
	}
}

// {home} is what NormalisePath makes of Home on the systems that fold case, so
// an expected path written with it is the path the classifier produces.
func TestHomeFoldIsNormalisePaths(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ os, home string }{
		{"darwin", "/Volumes/Work/Dev"},
		{"darwin", "/Volumes/Work/ÄÉØ Dev"},
		{"windows", "D:/Work/Dev"},
	} {
		f, err := conformance.Parse("paths.jsonl",
			strings.NewReader(header+"\n"+`{"id": "P-1", "origin": "new", "expect": "{home}/x"}`+"\n"),
			conformance.Placeholders{Home: tc.home})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}

		var got struct{ Expect string }
		if err := f.Vectors[0].Decode(&got); err != nil {
			t.Fatalf("Decode: %v", err)
		}

		want, info := action.NormalisePath("~/x", action.PathContext{OS: tc.os, Home: tc.home, Cwd: tc.home})
		if info.Unresolved || got.Expect != want {
			t.Errorf("%s: {home}/x = %q, NormalisePath gives %q (unresolved %t)", tc.os, got.Expect, want, info.Unresolved)
		}
	}
}

// A Home with backslashes has a normalised form that folding alone does not
// give, so {home} refuses it; {HOME} takes it as it is.
func TestHomeFoldRefusesBackslashes(t *testing.T) {
	t.Parallel()

	p := conformance.Placeholders{Home: `D:\Work\Dev`}

	in := header + "\n" + `{"id": "P-1", "origin": "new", "expect": "{home}/x"}` + "\n"
	if _, err := conformance.Parse("paths.jsonl", strings.NewReader(in), p); err == nil ||
		!strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "{home}") {
		t.Errorf("Parse = %v, want an error naming line 2 and {home}", err)
	}

	in = header + "\n" + `{"id": "P-1", "origin": "new", "home": "{HOME}"}` + "\n"
	if _, err := conformance.Parse("paths.jsonl", strings.NewReader(in), p); err != nil {
		t.Errorf("Parse with {HOME} only = %v, want nil", err)
	}
}

// storedSecrets names every line of the root *.jsonl files of fsys that holds a
// secret-shaped value in one piece. The value itself is not repeated. The
// high_entropy pattern is left out: digests, signatures and public keys match it.
func storedSecrets(t *testing.T, fsys fs.FS) []string {
	t.Helper()

	names, err := fs.Glob(fsys, "*.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	var found []string

	for _, name := range names {
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}

		for i, line := range strings.Split(string(raw), "\n") {
			for _, m := range secrets.Detect(line, "") {
				if m.Pattern != "high_entropy" {
					found = append(found, fmt.Sprintf("%s:%d: %s", name, i+1, m.Pattern))
				}
			}
		}
	}

	return found
}

// A secret-shaped value is stored only as parts: no line of a root *.jsonl
// file holds one that the built-in patterns recognise. Subdirectories and other
// file types are not checked here.
func TestSecretsAreStoredOnlyAsParts(t *testing.T) {
	t.Parallel()

	for _, f := range storedSecrets(t, os.DirFS(dir)) {
		t.Errorf("%s: secret-shaped value in one piece; split it into parts", f)
	}

	// Negative control: the same value is found in one piece and not as parts.
	key := []string{"sk-" + "ant-", "api" + "03-", "Ab3dEf6hIj9kLm2nOp5qRs8t"}
	control := fstest.MapFS{
		"a.jsonl": {Data: []byte(header + "\n" + `{"id": "A", "origin": "new", "parts": ["` + strings.Join(key, `", "`) + `"]}`)},
		"b.jsonl": {Data: []byte(header + "\n" + `{"id": "A", "origin": "new", "cmd": "` + strings.Join(key, "") + `"}`)},
	}

	if got := storedSecrets(t, control); len(got) != 1 || !strings.HasPrefix(got[0], "b.jsonl:2: ") {
		t.Errorf("negative control = %q, want only b.jsonl line 2", got)
	}
}

// walk lists the regular files of fsys in lexical order.
func walk(t *testing.T, fsys fs.FS) []string {
	t.Helper()

	var names []string

	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, name)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	return names
}

// recordedResults holds the results that tools/repo-checks/langfreeze records
// for the frozen policy language. It rejects unknown members there, so these
// files cannot carry a header.
const recordedResults = "policy-v1/cases/"

// headerless lists the files of fsys without a valid provenance header: the
// *.jsonl files below the root, by their first line, and every *.json file, by
// its top-level member "provenance". LoadAll checks the *.jsonl files at the
// root.
func headerless(t *testing.T, fsys fs.FS) []string {
	t.Helper()

	var names []string

	for _, name := range walk(t, fsys) {
		isJSON := strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, recordedResults)
		if !isJSON && (!strings.HasSuffix(name, ".jsonl") || !strings.Contains(name, "/")) {
			continue
		}

		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}

		first, _, _ := strings.Cut(string(raw), "\n")

		if isJSON {
			var doc struct {
				Provenance json.RawMessage `json:"provenance"`
			}

			// A document that is not an object has no header; first stays empty.
			first = ""

			if json.Unmarshal(raw, &doc) == nil && doc.Provenance != nil {
				var line bytes.Buffer
				if err := json.Compact(&line, doc.Provenance); err != nil {
					t.Fatal(err)
				}

				first = `{"provenance": ` + line.String() + `}`
			}
		}

		// The header is judged with a vector that is known to be good, because
		// these sets may have another vector format.
		if _, err := parse(t, name, first, `{"id": "A", "origin": "new"}`); err != nil {
			names = append(names, name)
		}
	}

	return names
}

// The files below came before the header rule reached them, and their readers
// do not expect a header yet. The list only shrinks: a new nested *.jsonl file
// or a new *.json file needs a header, and a file that gets one leaves the
// list. Other file types (YAML, Markdown, Python) are not checked.
func TestNestedProvenanceHeaders(t *testing.T) {
	t.Parallel()

	want := []string{
		"canon/vectors.jsonl",
		"evidence/status-vectors.json",
		"fingerprint/vectors.jsonl",
		"mcpid/random.json",
		"mcpid/vectors.json",
		"policy-v1/frozen.json",
		"secrets/negative/flipped.jsonl",
		"secrets/shapes.jsonl",
		"secrets/vectors.jsonl",
		"sign/envelopes.jsonl",
		"sign/keyset.json",
		"sign/keysets.jsonl",
	}
	if got := headerless(t, os.DirFS(dir)); !slices.Equal(want, got) {
		t.Errorf("files without a provenance header = %q, want %q", got, want)
	}

	// Negative control: only the files without a valid header are reported.
	vec := `{"id": "A", "origin": "new"}` + "\n"
	control := fstest.MapFS{
		"a/new.jsonl":              {Data: []byte(vec)},
		"a/ok.jsonl":               {Data: []byte(header + "\n" + vec)},
		"a/list.json":              {Data: []byte("[" + vec + "]")},
		"a/ok.json":                {Data: []byte(strings.TrimSuffix(header, "}") + ",\n" + `"vectors": []}`)},
		"a/unreviewed.json":        {Data: []byte(strings.Replace(header, "true", "false", 1))},
		"b/policy-v1/cases/x.json": {Data: []byte(vec)},
		"policy-v1/cases/one.json": {Data: []byte(vec)},
		"root.json":                {Data: []byte(vec)},
	}

	wantControl := []string{"a/list.json", "a/new.jsonl", "a/unreviewed.json", "b/policy-v1/cases/x.json", "root.json"}
	if got := headerless(t, control); !slices.Equal(wantControl, got) {
		t.Errorf("negative control = %q, want %q", got, wantControl)
	}
}

// undocumented lists the files at the root of fsys that have no valid
// provenance record. It leaves out the *.jsonl files, which LoadAll checks,
// Markdown texts and generator scripts; every other file must be a JSON
// document with the record in its member provenance.
func undocumented(t *testing.T, fsys fs.FS) []string {
	t.Helper()

	var names []string

	for _, name := range walk(t, fsys) {
		if strings.Contains(name, "/") || slices.Contains([]string{".jsonl", ".md", ".py"}, path.Ext(name)) {
			continue
		}

		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Fatal(err)
		}

		var doc struct {
			Provenance json.RawMessage `json:"provenance"`
		}

		// The record is judged as the header line of a file with one good vector.
		var record bytes.Buffer
		if json.Unmarshal(raw, &doc) != nil || json.Compact(&record, doc.Provenance) != nil {
			names = append(names, name)

			continue
		}

		if _, err := parse(t, name, `{"provenance": `+record.String()+`}`, `{"id": "A", "origin": "new"}`); err != nil {
			names = append(names, name)
		}
	}

	return names
}

// A JSON document beside the vector files, such as scopes.json, carries the
// same provenance record as they do.
func TestRootDocumentsHaveProvenance(t *testing.T) {
	t.Parallel()

	if got := undocumented(t, os.DirFS(dir)); len(got) != 0 {
		t.Errorf("root documents without a provenance record = %q, want none", got)
	}

	if _, err := os.Stat(dir + "/scopes.json"); err != nil {
		t.Errorf("scopes.json was not checked: %v", err)
	}

	// Negative control: every document without a valid record is reported.
	good := strings.TrimSuffix(header, "}") + `, "scopes": {}}`
	control := fstest.MapFS{
		"absent.json":   {Data: []byte(`{"scopes": {}}`)},
		"broken.json":   {Data: []byte(`{"provenance": `)},
		"good.json":     {Data: []byte(good)},
		"null.json":     {Data: []byte(`{"provenance": null}`)},
		"other.yaml":    {Data: []byte("scopes: none")},
		"reviewed.json": {Data: []byte(strings.Replace(good, "true", "false", 1))},
	}
	want := []string{"absent.json", "broken.json", "null.json", "other.yaml", "reviewed.json"}

	if got := undocumented(t, control); !slices.Equal(want, got) {
		t.Errorf("negative control = %q, want %q", got, want)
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

// Raw and Legacy keep the text of the line: key order, spacing, numbers and
// escapes. Only a string that holds a placeholder is written anew.
func TestRawKeepsTheLine(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ line, raw, legacy string }{
		"no placeholder": {
			line:   `{"z": 1.50, "id": "V-1",  "origin": "v1", "status": "changed", "why": "w", "legacy": {"b": "<&>", "a": "\u00e9\"\\"}, "a": 12345678901234567890}`,
			raw:    `{"z": 1.50, "id": "V-1",  "origin": "v1", "status": "changed", "why": "w", "legacy": {"b": "<&>", "a": "\u00e9\"\\"}, "a": 12345678901234567890}`,
			legacy: `{"b": "<&>", "a": "\u00e9\"\\"}`,
		},
		"placeholders": {
			line:   `{"z": "{W}/a && \"b\"", "{HOME}": ["{home}", "\u00e9"], "id": "V-1", "origin": "v1", "status": "changed", "why": "w", "legacy": ["{FS}"]}`,
			raw:    `{"z": "/work/acme/a && \"b\"", "/Volumes/Work/Dev": ["/volumes/work/dev", "\u00e9"], "id": "V-1", "origin": "v1", "status": "changed", "why": "w", "legacy": ["/tmp/fs-1"]}`,
			legacy: `["/tmp/fs-1"]`,
		},
		"escaped placeholder": {
			line: `{"id": "V-1", "origin": "new", "cwd": "\u007bW}/a"}`,
			raw:  `{"id": "V-1", "origin": "new", "cwd": "/work/acme/a"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, err := parse(t, "x.jsonl", header, tc.line)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if v := f.Vectors[0]; string(v.Raw) != tc.raw || string(v.Legacy) != tc.legacy {
				t.Errorf("Raw = %s\nLegacy = %s\nwant %s\nand %s", v.Raw, v.Legacy, tc.raw, tc.legacy)
			}
		})
	}
}

// A value with a quote or a backslash is escaped in Raw, so Raw decodes to the
// value that the caller gave.
func TestRawEscapesPlaceholderValues(t *testing.T) {
	t.Parallel()

	const home = `D:\Work "x"`

	f, err := conformance.Parse("x.jsonl",
		strings.NewReader(header+"\n"+`{"id": "V-1", "origin": "new", "home": "{HOME}"}`+"\n"),
		conformance.Placeholders{Home: home})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var got struct{ Home string }
	if err := f.Vectors[0].Decode(&got); err != nil || got.Home != home {
		t.Errorf("home = %q, %v; want %q", got.Home, err, home)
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

// Negative control of the provenance gate (ADR 0020 decision 2): a real sample
// file with its header line removed fails, and the error names that file; the
// same tree with the header passes.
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

// LoadAll reads the area files at the root only; TestNestedProvenanceHeaders
// checks the subdirectories. A headerless file at the root still fails.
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

// Two object keys that become equal after substitution fail the load: which
// value survived would otherwise depend on map order (NFR-0.10).
func TestKeysEqualAfterSubstitutionFail(t *testing.T) {
	t.Parallel()

	for _, vec := range []string{
		`{"id": "P-1", "origin": "new", "fs": {"symlinks": {"{HOME}/l": "a", "/Volumes/Work/Dev/l": "b"}}}`,
		`{"id": "P-1", "origin": "new", "{W}": 1, "/work/acme": 2}`,
	} {
		if _, err := parse(t, "paths.jsonl", header, vec); err == nil ||
			!strings.HasPrefix(err.Error(), "paths.jsonl: line 2: ") || !strings.Contains(err.Error(), "equal after substitution") {
			t.Errorf("Parse = %v, want an error naming line 2 and the key collision", err)
		}
	}
}

// With several bad keys the error is the same on every run: keys are
// substituted in sorted order, not in map order (NFR-0.10).
func TestSubstitutionErrorIsDeterministic(t *testing.T) {
	t.Parallel()

	in := header + "\n" + `{"id": "P-1", "origin": "new", "m": {"{W}a": 1, "{home}b": 2, "{FS}c": 3, "{W}d": 4}}` + "\n"

	var first string

	for i := range 64 {
		_, err := conformance.Parse("paths.jsonl", strings.NewReader(in), conformance.Placeholders{})
		if err == nil {
			t.Fatal("Parse succeeded, want an error")
		}

		if i == 0 {
			first = err.Error()
		} else if err.Error() != first {
			t.Fatalf("run %d: error %q, first run %q", i, err, first)
		}
	}

	if !strings.Contains(first, "{FS}") {
		t.Errorf("error %q, want the first key in sorted order ({FS}c)", first)
	}
}

// sample is the folder of the published sample files.
const sample = "../../../docs/examples/classification/conformance"

// A vector of testdata/conformance that keeps the id of a sample vector and
// says status "kept" is that vector: every member equals the sample's, except
// the home paths rewritten to {HOME} and {home}. A vector changed further must
// get a new id. formOnly lists the members whose difference is form only.
func TestKeptSampleVectorsAreUnchanged(t *testing.T) {
	t.Parallel()

	formOnly := map[string]bool{
		// The default policy is left out (guard-classification.md §9.2), and the
		// fixture file is named unattended-fixture.yaml.
		"unattended.jsonl UNEW-05 policy":  true,
		"unattended.jsonl UNEW-05 fixture": true,
	}

	samples, err := os.ReadDir(sample)
	if err != nil {
		t.Fatal(err)
	}

	compared := 0

	for _, entry := range samples {
		want := decodeLines(t, sample+"/"+entry.Name())

		have := decodeLines(t, dir+"/"+entry.Name())

		for _, id := range slices.Sorted(maps.Keys(have)) {
			got := have[id]
			if got["status"] != "kept" || want[id] == nil {
				continue
			}

			compared++

			for _, member := range slices.Sorted(maps.Keys(want[id])) {
				value := want[id][member]
				raw, _ := json.Marshal(got[member])
				if bytes.Contains(raw, []byte("{HOME}")) || bytes.Contains(raw, []byte("{home}")) ||
					formOnly[entry.Name()+" "+id+" "+member] {
					continue
				}

				if !reflect.DeepEqual(value, got[member]) {
					t.Errorf("%s: %s is kept, but member %s differs from the sample", entry.Name(), id, member)
				}
			}
		}
	}

	if compared == 0 {
		t.Error("no kept sample vector compared")
	}
}

func decodeLines(t *testing.T, path string) map[string]map[string]any {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	out := map[string]map[string]any{}

	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var v map[string]any
		if err := json.Unmarshal(line, &v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}

		if id, ok := v["id"].(string); ok {
			out[id] = v
		}
	}

	return out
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
