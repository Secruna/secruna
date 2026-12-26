// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/scan/baseline"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	unitApp     = "github.com/acme/app"
	fp502       = "sha256:5e1f351840bed06b6cce5dabceb8a577d2f295e18122c6d4bf1c230f5f7ddde3"
	fp606       = "sha256:75e34243ecf8db5efccc6a1b55af1830facb425f82d110b33ab029e147be31b9"
	exampleFile = "../../../docs/examples/scan/baseline.json"
	resultFile  = "../../../docs/examples/scan/scan-result.json"
)

var meta = baseline.Meta{ToolVersion: "0.1.0", RulesVersion: "2026.11"} //nolint:gochecknoglobals // immutable test value

func sev(f schema.Finding, severity string) schema.Finding {
	f.Severity = severity
	return f
}

// exampleFindings are the two findings of examples/scan/baseline.json, in
// the reverse of the written order.
func exampleFindings() []schema.Finding {
	return []schema.Finding{
		sev(finding("SCN-606", ".github/workflows/claude-review.yml", fp606, unitApp), "low"),
		sev(finding("SCN-502", ".mcp.json", fp502, unitApp), "high"),
	}
}

// roundTrip writes findings as a baseline and reads the file back.
func roundTrip(t *testing.T, findings []schema.Finding) baseline.File {
	t.Helper()

	data, err := baseline.Encode(findings, meta)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	f, err := baseline.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	return f
}

func ids(fs []schema.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.RuleID)
	}

	return out
}

// TestWriteThenApply: acceptance criterion 1. A scan again with the baseline
// it wrote reports nothing and counts both findings by severity. CLI exit
// codes are tested separately in internal/cli/scan_flags_test.go.
func TestWriteThenApply(t *testing.T) {
	t.Parallel()

	current := exampleFindings()
	got := baseline.Split(current, roundTrip(t, current), nil)

	if len(got.Findings) != 0 {
		t.Errorf("reported %v, want none", ids(got.Findings))
	}

	want := baseline.Summary{Count: 2, BySeverity: baseline.Counts{High: 1, Low: 1}}
	if !reflect.DeepEqual(want, got.Summary) {
		t.Errorf("summary = %v, want %v", got.Summary, want)
	}

	if !reflect.DeepEqual([]string{"SCN-606", "SCN-502"}, ids(got.Baselined)) {
		t.Errorf("baselined = %v, want [SCN-606 SCN-502]", ids(got.Baselined))
	}

	if len(got.Diagnostics) != 0 {
		t.Errorf("diagnostics = %v, want none", got.Diagnostics)
	}
}

// TestNewFindingReported: acceptance criterion 2. A finding that is not in
// the baseline is the only one reported.
func TestNewFindingReported(t *testing.T) {
	t.Parallel()

	file := roundTrip(t, exampleFindings())
	current := append(exampleFindings(), sev(finding("SCN-101", ".claude/settings.json", fpA, unitApp), "medium"))

	got := baseline.Split(current, file, nil)

	if !reflect.DeepEqual([]string{"SCN-101"}, ids(got.Findings)) {
		t.Errorf("reported = %v, want %v", ids(got.Findings), []string{"SCN-101"})
	}

	if got.Summary.Count != 2 || got.Summary.Fixed != 0 {
		t.Errorf("summary = %+v, want count 2, fixed 0", got.Summary)
	}
}

// TestSeverityIncrease: acceptance criterion 3. A medium finding that
// combined_with raised to high is reported with the note, not baselined; a
// finding whose severity fell stays baselined.
func TestSeverityIncrease(t *testing.T) {
	t.Parallel()

	medium := sev(finding("SCN-506", ".mcp.json", fpA, unitApp), "medium")
	high := sev(finding("SCN-502", ".mcp.json", fpB, unitApp), "high")
	file := roundTrip(t, []schema.Finding{medium, high})

	raised := sev(medium, "high")
	raised.Location.StartLine = 4
	raised.Evidence = json.RawMessage(`{"severity_modifiers":[{"modifier":"combined_with:SCN-509","from":"medium","to":"high"}]}`)
	lowered := sev(high, "medium")

	got := baseline.Split([]schema.Finding{raised, lowered}, file, nil)

	if !reflect.DeepEqual([]string{"SCN-506"}, ids(got.Findings)) {
		t.Errorf("reported = %v, want %v", ids(got.Findings), []string{"SCN-506"})
	}

	want := baseline.Summary{Count: 1, BySeverity: baseline.Counts{Medium: 1}}
	if !reflect.DeepEqual(want, got.Summary) {
		t.Errorf("summary = %v, want %v", got.Summary, want)
	}

	wantDiag := []schema.Diagnostic{}
	if !reflect.DeepEqual(wantDiag, got.Diagnostics) {
		t.Errorf("diagnostics = %v, want %v", got.Diagnostics, wantDiag)
	}

	wantFinding := raised
	wantFinding.Message = baseline.NoteSeverityIncreased
	if diff := cmp.Diff([]schema.Finding{wantFinding}, got.Findings); diff != "" {
		t.Errorf("reported finding (-want +got):\n%s", diff)
	}
}

func TestSeverityIncreaseMessage(t *testing.T) {
	t.Parallel()

	const suffix = " (" + baseline.NoteSeverityIncreased + ")"
	const room = 600 - len(suffix)

	for _, tc := range []struct {
		name, message, want string
	}{
		{"empty", "", baseline.NoteSeverityIncreased},
		{"short", "Risky setting.", "Risky setting." + suffix},
		{"boundary", strings.Repeat("a", room), strings.Repeat("a", room) + suffix},
		{"long", strings.Repeat("a", 600), strings.Repeat("a", room) + suffix},
		{"unicode", strings.Repeat("界", 600), strings.Repeat("界", room) + suffix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			original := sev(finding("SCN-506", ".mcp.json", fpA, unitApp), "medium")
			file := roundTrip(t, []schema.Finding{original})
			raised := sev(original, "high")
			raised.Message = tc.message
			counts := true
			raised.CountsForFailOn = &counts
			input := []schema.Finding{raised}
			got := baseline.Split(input, file, nil)
			want := raised
			want.Message = tc.want

			if diff := cmp.Diff([]schema.Finding{want}, got.Findings); diff != "" {
				t.Errorf("finding (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]schema.Finding{raised}, input); diff != "" {
				t.Errorf("input mutated (-want +got):\n%s", diff)
			}
			if len(got.Diagnostics) != 0 || len(got.Baselined) != 0 || got.Summary != (baseline.Summary{}) {
				t.Errorf("unexpected diagnostic or baselined entry: %+v", got)
			}
			for _, f := range got.Findings {
				if !utf8.ValidString(f.Message) || utf8.RuneCountInString(f.Message) > 600 {
					t.Error("message violates the finding's UTF-8 or length constraint")
				}
			}
		})
	}
}

// TestUnknownSeverityReported: a finding whose severity is not a level is
// reported, never baselined (fail closed).
func TestUnknownSeverityReported(t *testing.T) {
	t.Parallel()

	file := roundTrip(t, exampleFindings())
	odd := sev(finding("SCN-502", ".mcp.json", fp502, unitApp), "severe")

	got := baseline.Split([]schema.Finding{odd}, file, nil)
	if len(got.Findings) != 1 || got.Summary.Count != 0 {
		t.Errorf("reported %v, count %d; want the finding reported and none baselined", ids(got.Findings), got.Summary.Count)
	}
}

// TestFixed: acceptance criterion 4. A baseline entry with no current
// finding is counted under baselined.fixed.
func TestFixed(t *testing.T) {
	t.Parallel()

	file := roundTrip(t, exampleFindings())
	got := baseline.Split(exampleFindings()[:1], file, nil)

	want := baseline.Summary{Count: 1, BySeverity: baseline.Counts{Low: 1}, Fixed: 1}
	if !reflect.DeepEqual(want, got.Summary) {
		t.Errorf("summary = %v, want %v", got.Summary, want)
	}

	if got = baseline.Split(nil, file, nil); got.Summary.Fixed != 2 || got.Summary.Count != 0 {
		t.Errorf("empty scan: summary = %+v, want fixed 2, count 0", got.Summary)
	}
}

// TestWrittenFileMatchesExample: acceptance criterion 5. The written file is
// byte-equal to examples/scan/baseline.json (entries sorted, keys in lexical
// order, created_at omitted without a time) and validates against the
// schema; with a time, created_at is written in milliseconds UTC.
func TestWrittenFileMatchesExample(t *testing.T) {
	t.Parallel()

	want, err := os.ReadFile(exampleFile)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}

	got, err := baseline.Encode(exampleFindings(), meta)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	if !bytes.Equal(want, got) {
		t.Errorf("written file differs from the example:\n%s\nwant:\n%s", got, want)
	}

	if err := schema.Validate(schema.BaselineV1, got); err != nil {
		t.Errorf("schema: %v", err)
	}

	timed := meta
	timed.CreatedAt = time.Date(2026, 11, 25, 11, 30, 0, 0, time.FixedZone("CET", 3600))

	got, err = baseline.Encode(exampleFindings(), timed)
	if err != nil {
		t.Fatalf("Encode with time: %v", err)
	}

	if !bytes.Contains(got, []byte(`"created_at": "2026-11-25T10:30:00.000Z"`)) {
		t.Errorf("created_at missing or not UTC milliseconds:\n%s", got)
	}

	if err := schema.Validate(schema.BaselineV1, got); err != nil {
		t.Errorf("schema with created_at: %v", err)
	}
}

// TestEncodeRefusesInvalidFinding: a finding the schema refuses is not
// written as a baseline.
func TestEncodeRefusesInvalidFinding(t *testing.T) {
	t.Parallel()

	bad := sev(finding("SCN-502", ".mcp.json", fp502, unitApp), "severe")
	if _, err := baseline.Encode([]schema.Finding{bad}, meta); err == nil {
		t.Fatal("Encode accepted a finding with an unknown severity")
	}
}

// TestEncodeVersions: Encode writes only versions that a scan result may
// carry, and its error does not quote the refused value.
func TestEncodeVersions(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../../schemas/scan-v1.schema.json")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}

	var scan struct {
		Properties struct {
			Tool struct {
				Properties map[string]struct {
					Pattern string `json:"pattern"`
				} `json:"properties"`
			} `json:"tool"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &scan); err != nil {
		t.Fatalf("decode schema: %v", err)
	}

	for _, tc := range []struct {
		name, tool, rules string
		ok                bool
	}{
		{"release", "0.1.0", "2026.11", true},
		{"pre-release and rules patch", "0.0.0-dev", "2026.11.3", true},
		{"build between tags", "0.1.7-156-gc3627e62-dirty", "2026.11", true},
		{"no tool version", "", "2026.11", false},
		{"no rules version", "0.1.0", "", false},
		{"tool version with v", "v0.1.0", "2026.11", false},
		{"tool version is a commit", "c3627e62", "2026.11", false},
		{"tool version with a line break", "0.1.0\n", "2026.11", false},
		{"rules version without month", "0.1.0", "2026", false},
		{"rules version with a suffix", "0.1.0", "2026.11-marker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tool := scan.Properties.Tool.Properties
			inResult := regexp.MustCompile(tool["version"].Pattern).MatchString(tc.tool) &&
				regexp.MustCompile(tool["rules_version"].Pattern).MatchString(tc.rules)

			if inResult != tc.ok {
				t.Fatalf("the scan result schema accepts the versions = %t, want %t", inResult, tc.ok)
			}

			out, err := baseline.Encode(exampleFindings(), baseline.Meta{ToolVersion: tc.tool, RulesVersion: tc.rules})
			if tc.ok {
				if err != nil {
					t.Fatalf("Encode: %v", err)
				}

				return
			}

			if !errors.Is(err, baseline.ErrVersion) || out != nil {
				t.Fatalf("%d bytes, err %v; want none and ErrVersion", len(out), err)
			}

			if strings.Contains(err.Error(), "marker") {
				t.Errorf("the error quotes the version: %v", err)
			}
		})
	}
}

// TestSizeLimit: Read accepts a file of exactly MaxFileBytes and refuses one
// byte more; Encode refuses to write a file that Read would refuse.
func TestSizeLimit(t *testing.T) {
	t.Parallel()

	data, err := baseline.Encode(exampleFindings(), meta)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	full := append(data, bytes.Repeat([]byte(" "), baseline.MaxFileBytes-len(data))...)
	if f, err := baseline.Read(bytes.NewReader(full)); err != nil || len(f.Entries) != 2 {
		t.Errorf("file of MaxFileBytes: %d entries, err %v; want 2 entries", len(f.Entries), err)
	}

	checkRefused(t, func() error { _, err := baseline.Read(bytes.NewReader(append(full, ' '))); return err }, "SCN-")

	// padded returns a baseline of one finding whose path has n characters.
	padded := func(n int) ([]byte, error) {
		return baseline.Encode([]schema.Finding{sev(finding("SCN-502", strings.Repeat("p", n), fp502, unitApp), "high")}, meta)
	}

	small, err := padded(1)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	room := baseline.MaxFileBytes - len(small) + 1

	largest, err := padded(room)
	if err != nil || len(largest) != baseline.MaxFileBytes {
		t.Fatalf("largest baseline: %d bytes, err %v; want %d bytes", len(largest), err, baseline.MaxFileBytes)
	}

	if _, err := baseline.Read(bytes.NewReader(largest)); err != nil {
		t.Errorf("Read refuses the largest written baseline: %v", err)
	}

	if out, err := padded(room + 1); !errors.Is(err, baseline.ErrTooLarge) || out != nil {
		t.Errorf("one byte over the limit: %d bytes, err %v; want none and ErrTooLarge", len(out), err)
	}
}

// TestNote: the optional note of an entry is accepted up to 300 characters
// and read back, does not change matching, and is never written.
func TestNote(t *testing.T) {
	t.Parallel()

	const field = `"path": ".mcp.json",`

	data, err := baseline.Encode(exampleFindings(), meta)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	if bytes.Contains(data, []byte(`"note"`)) {
		t.Errorf("Encode wrote a note:\n%s", data)
	}

	withNote := func(note string) string {
		return strings.Replace(string(data), field, `"note": "`+note+`", `+field, 1)
	}

	note := strings.Repeat("n", 300)

	f, err := baseline.Read(strings.NewReader(withNote(note)))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	if f.Entries[0].Note != note {
		t.Errorf("note = %q, want the note of the file", f.Entries[0].Note)
	}

	if got := baseline.Split(exampleFindings(), f, nil); len(got.Findings) != 0 || got.Summary.Count != 2 {
		t.Errorf("reported %v, count %d; want none and 2", ids(got.Findings), got.Summary.Count)
	}

	checkRefused(t, func() error { _, err := baseline.Read(strings.NewReader(withNote(note + "n"))); return err }, note)
}

// TestUnitMap: a renamed unit matches its old baseline entries only through
// --baseline-unit-map OLD=NEW.
func TestUnitMap(t *testing.T) {
	t.Parallel()

	file := roundTrip(t, exampleFindings())

	renamed := exampleFindings()
	for i := range renamed {
		renamed[i].Unit = "github.com/acme/app-renamed"
	}

	if got := baseline.Split(renamed, file, nil); len(got.Findings) != 2 || got.Summary.Fixed != 2 {
		t.Errorf("without map: reported %d, fixed %d; want 2 and 2", len(got.Findings), got.Summary.Fixed)
	}

	m, err := baseline.ParseUnitMap([]string{unitApp + "=github.com/acme/app-renamed"})
	if err != nil {
		t.Fatalf("ParseUnitMap: %v", err)
	}

	if got := baseline.Split(renamed, file, m); len(got.Findings) != 0 || got.Summary.Count != 2 {
		t.Errorf("with map: reported %d, count %d; want 0 and 2", len(got.Findings), got.Summary.Count)
	}

	for _, bad := range [][]string{{"a"}, {"=b"}, {"a="}, {"a=b", "a=c"}} {
		if _, err := baseline.ParseUnitMap(bad); err == nil {
			t.Errorf("ParseUnitMap(%q) accepted", bad)
		}
	}
}

// TestReadInvalid: an unreadable or invalid baseline file is refused with
// exit code 2, and the error never quotes the file.
func TestReadInvalid(t *testing.T) {
	t.Parallel()

	const marker = "MARKER-not-echoed"

	entry := func(fp string) string {
		return `{"unit":"u","fingerprint":"` + fp + `","rule_id":"SCN-502","severity":"high","path":"p"}`
	}
	doc := func(entries string) string {
		return `{"schema":"secruna.baseline/v1","tool_version":"0.1.0","rules_version":"2026.11","entries":[` + entries + `]}`
	}

	cases := map[string]string{
		"not JSON":        "{" + marker,
		"empty":           "",
		"wrong schema":    strings.Replace(doc(""), "baseline/v1", marker, 1),
		"unknown key":     strings.Replace(doc(""), `"entries"`, `"`+marker+`":1,"entries"`, 1),
		"bad fingerprint": doc(entry("sha256:" + marker)),
		"duplicate entry": doc(entry(fpA) + "," + entry(fpA)),
		"too large":       doc("") + strings.Repeat(" ", baseline.MaxFileBytes),
		"trailing value":  doc("") + `{"` + marker + `":1}`,
		"trailing text":   doc("") + marker,
	}

	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkRefused(t, func() error { _, err := baseline.Read(strings.NewReader(in)); return err }, marker)
		})
	}

	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		checkRefused(t, func() error { _, err := baseline.Read(iotest.ErrReader(errors.New(marker))); return err }, marker)
	})

	if _, err := baseline.Read(strings.NewReader(doc(entry(fpA) + "," + entry(fpB)))); err != nil {
		t.Errorf("valid file refused: %v", err)
	}
}

// TestSeverityIncreaseSchemaValid: the finding reported with the note is
// valid in a secruna.scan/v1 result, also with a message at the 600-character
// limit. The SCN-506 finding of examples/scan/scan-result.json (high through
// combined_with) is recorded as medium in the baseline and spliced back.
func TestSeverityIncreaseSchemaValid(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(resultFile)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("example: %v", err)
	}

	var findings []schema.Finding
	if err := json.Unmarshal(doc["findings"], &findings); err != nil {
		t.Fatalf("example findings: %v", err)
	}

	i := slices.IndexFunc(findings, func(f schema.Finding) bool { return f.RuleID == "SCN-506" })
	if i < 0 || findings[i].Severity != "high" {
		t.Fatal("example has no high SCN-506 finding")
	}

	file := roundTrip(t, []schema.Finding{sev(findings[i], "medium")})

	for _, message := range []string{findings[i].Message, strings.Repeat("界", 600)} {
		raised := findings[i]
		raised.Message = message

		got := baseline.Split([]schema.Finding{raised}, file, nil)
		if len(got.Findings) != 1 || !strings.Contains(got.Findings[0].Message, baseline.NoteSeverityIncreased) {
			t.Fatalf("reported %+v, want the finding with the note", got.Findings)
		}

		spliced := slices.Clone(findings)
		spliced[i] = got.Findings[0]

		if doc["findings"], err = json.Marshal(spliced); err != nil {
			t.Fatalf("marshal findings: %v", err)
		}

		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal result: %v", err)
		}

		if err := schema.Validate(schema.ScanV1, out); err != nil {
			t.Errorf("result with the noted finding is invalid: %v", err)
		}
	}
}

// TestUnitMapCollision: when --baseline-unit-map makes two entries share one
// (unit, fingerprint), the lower recorded severity decides (fail closed) and
// each entry with no current finding counts as fixed.
func TestUnitMapCollision(t *testing.T) {
	t.Parallel()

	const renamed = unitApp + "-renamed"

	file := roundTrip(t, []schema.Finding{
		sev(finding("SCN-506", ".mcp.json", fpA, unitApp), "medium"),
		sev(finding("SCN-506", ".mcp.json", fpA, renamed), "high"),
	})
	m := map[string]string{unitApp: renamed}

	got := baseline.Split([]schema.Finding{sev(finding("SCN-506", ".mcp.json", fpA, renamed), "high")}, file, m)
	if len(got.Findings) != 1 || got.Findings[0].Message != baseline.NoteSeverityIncreased || got.Summary.Count != 0 {
		t.Errorf("reported %+v, summary %+v; want the finding reported with the note", got.Findings, got.Summary)
	}

	if got := baseline.Split(nil, file, m); got.Summary.Fixed != 2 {
		t.Errorf("empty scan: fixed = %d, want 2 (one per entry)", got.Summary.Fixed)
	}

	if _, err := baseline.ParseUnitMap([]string{"a=c", "b=c"}); err == nil {
		t.Error("ParseUnitMap accepted two OLD units mapped to one NEW unit")
	}
}

// FuzzRead: Read never panics, and every refusal is a *FileError with exit
// code 2; an accepted file has no duplicate (unit, fingerprint). The other
// readers of the package, of the lock and of a previous result, take the same
// input. The same bytes as a configuration file: Parse never panics and a
// refusal is an *InvalidError without entries.
func FuzzRead(f *testing.F) {
	addLockSeeds(f)
	addPreviousSeeds(f)
	if data, err := os.ReadFile(exampleFile); err == nil {
		f.Add(data)
	}

	f.Add([]byte(`{"schema":"secruna.baseline/v1","tool_version":"","rules_version":"","entries":[]}`))
	f.Add([]byte("{"))
	f.Add([]byte(head + "  - rule: SCN-501\n    path: \"a/*.json\"\n    reason: " + reason + "\n    expires: \"2027-01-31\"\n"))
	f.Add([]byte(head + "  - &a [*a]\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := baseline.Parse(data, repo)

		var invalid *baseline.InvalidError
		if err != nil && (!errors.As(err, &invalid) || entries != nil) {
			t.Fatalf("Parse: %d entries, err = %v, want *baseline.InvalidError alone", len(entries), err)
		}

		checkLockInput(t, data)
		checkPreviousInput(t, data)

		got, err := baseline.Read(bytes.NewReader(data))
		if err != nil {
			var fe *baseline.FileError
			if !errors.As(err, &fe) || fe.ExitCode() != 2 {
				t.Fatalf("err = %v, want *baseline.FileError with exit 2", err)
			}

			return
		}

		seen := map[string]bool{}
		for _, e := range got.Entries {
			if seen[e.Unit+"\n"+e.Fingerprint] {
				t.Fatal("accepted a duplicate (unit, fingerprint)")
			}

			seen[e.Unit+"\n"+e.Fingerprint] = true
		}
	})
}

func checkRefused(t *testing.T, read func() error, marker string) {
	t.Helper()

	err := read()

	var fe *baseline.FileError
	if !errors.As(err, &fe) {
		t.Fatalf("err = %v, want *baseline.FileError", err)
	}

	if fe.ExitCode() != 2 || fe.Code() != "baseline_invalid" {
		t.Errorf("exit %d code %q, want 2 baseline_invalid", fe.ExitCode(), fe.Code())
	}

	// Users see only the text on standard error, so it carries the code.
	if !strings.HasPrefix(err.Error(), "baseline_invalid: ") {
		t.Errorf("error does not start with its code: %v", err)
	}

	if strings.Contains(err.Error(), marker) {
		t.Errorf("error quotes the input: %v", err)
	}
}
