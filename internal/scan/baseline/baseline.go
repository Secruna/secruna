// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/secruna/secruna/pkg/schema"
)

// SchemaV1 is the schema value of a baseline file.
const SchemaV1 = "secruna.baseline/v1"

// MaxFileBytes is the largest baseline file read or written. The format sets
// no limit; at a few hundred bytes per entry this holds more than 10,000
// entries, and it bounds the memory a hostile file can take.
const MaxFileBytes = 4 << 20

// maxUnitMap is the largest number of --baseline-unit-map pairs.
const maxUnitMap = 1000

// NoteSeverityIncreased is the note of a finding that matches a baseline
// entry but is now more severe than recorded; it is reported, not baselined.
const NoteSeverityIncreased = "severity increased since baseline"

// codeBaselineInvalid is the diagnostic code of a refused baseline file. It
// has the meaning for --baseline that config_invalid has for the scan
// configuration: class error, exit code 2, refused at load. It is a code of
// its own so that the code says which input to repair. It is printed on
// standard error and never written into a result, because a refused baseline
// ends the run before the result is written; so parse.Codes does not list it.
const codeBaselineInvalid = "baseline_invalid"

// ErrTooLarge is returned by Encode for a baseline that Read would refuse
// because it is larger than MaxFileBytes.
var ErrTooLarge = errors.New("baseline: the written baseline is too large to be read again")

// ErrVersion is returned by Encode for a tool or rules version that a scan
// result could not carry.
var ErrVersion = errors.New("baseline: the tool version or the rules version is not a valid version")

// versionPatterns returns the patterns of tool.version and tool.rules_version
// in the scan result schema. The baseline schema takes any string there, so
// Encode checks them; Read does not, because the versions of a baseline do not
// affect matching.
var versionPatterns = sync.OnceValues(func() (*regexp.Regexp, *regexp.Regexp) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`),
		regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}(\.[0-9]+)?$`)
})

// ErrUnitMap is returned by ParseUnitMap for a malformed OLD=NEW pair.
var ErrUnitMap = errors.New("baseline: --baseline-unit-map takes unique OLD=NEW pairs with both sides non-empty")

// File is a baseline secruna.baseline/v1 (scan-engine §7.2). Fields are
// declared in lexical order of their keys, so that the encoder writes keys
// in the order of scan-engine §5.7.
type File struct {
	CreatedAt    string   `json:"created_at,omitempty"`
	Entries      []Record `json:"entries"`
	RulesVersion string   `json:"rules_version"`
	Schema       string   `json:"schema"`
	ToolVersion  string   `json:"tool_version"`
}

// Record is one entry of a baseline; keys in lexical order. Note is a remark
// that people add to the file by hand: Read keeps it, Split ignores it and
// Encode never writes it, so a rewritten baseline has no notes.
type Record struct {
	Fingerprint string `json:"fingerprint"`
	Note        string `json:"note,omitempty"`
	Path        string `json:"path"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Unit        string `json:"unit"`
}

// Meta is what a baseline records besides its entries. A zero CreatedAt
// omits created_at (--deterministic).
type Meta struct {
	ToolVersion  string
	RulesVersion string
	CreatedAt    time.Time
}

// FileError is a baseline file that cannot be read or is invalid: exit code
// 2. Its text is fixed and never quotes the file.
type FileError struct {
	Reason string
	Err    error // the read error, if any
}

// Error returns the fixed reason.
func (e *FileError) Error() string { return codeBaselineInvalid + ": " + e.Reason }

// Unwrap returns the read error, if any.
func (e *FileError) Unwrap() error { return e.Err }

// Code returns the diagnostic code, baseline_invalid.
func (e *FileError) Code() string { return codeBaselineInvalid }

// ExitCode returns the exit code of a refused baseline, 2.
func (e *FileError) ExitCode() int { return 2 }

// Encode writes the reported findings (after suppressions) as a baseline:
// entries sorted by unit and fingerprint, two-space indentation, final
// newline. The result is validated against the schema; a finding the
// schema refuses fails the whole file, and so do a version that a scan
// result could not carry (ErrVersion) and a result larger than MaxFileBytes
// (ErrTooLarge).
func Encode(findings []schema.Finding, m Meta) ([]byte, error) {
	toolVersion, rulesVersion := versionPatterns()
	if !toolVersion.MatchString(m.ToolVersion) || !rulesVersion.MatchString(m.RulesVersion) {
		return nil, ErrVersion
	}

	f := File{Schema: SchemaV1, ToolVersion: m.ToolVersion, RulesVersion: m.RulesVersion, Entries: []Record{}}
	if !m.CreatedAt.IsZero() {
		f.CreatedAt = m.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z")
	}

	for _, x := range findings {
		f.Entries = append(f.Entries, Record{
			Unit: x.Unit, Fingerprint: x.Fingerprint, RuleID: x.RuleID, Severity: x.Severity, Path: x.Location.Path,
		})
	}

	slices.SortStableFunc(f.Entries, func(a, b Record) int {
		return cmp.Or(strings.Compare(a.Unit, b.Unit), strings.Compare(a.Fingerprint, b.Fingerprint))
	})
	f.Entries = slices.CompactFunc(f.Entries, func(a, b Record) bool { return key(a.Unit, a.Fingerprint) == key(b.Unit, b.Fingerprint) })

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("baseline: encode: %w", err)
	}

	if buf.Len() > MaxFileBytes {
		return nil, ErrTooLarge
	}

	if err := schema.Validate(schema.BaselineV1, buf.Bytes()); err != nil {
		return nil, fmt.Errorf("baseline: the written baseline is invalid: %w", err)
	}

	return buf.Bytes(), nil
}

// Read reads a baseline file: at most MaxFileBytes, valid against the
// closed schema, no unknown key, no two entries for one (unit,
// fingerprint). Every failure is a *FileError.
func Read(r io.Reader) (File, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
	if err != nil {
		return File{}, &FileError{Reason: "the baseline file cannot be read", Err: err}
	}

	if len(data) > MaxFileBytes {
		return File{}, &FileError{Reason: "the baseline file is too large"}
	}

	if err := schema.Validate(schema.BaselineV1, data); err != nil {
		return File{}, &FileError{Reason: "the baseline file does not match secruna.baseline/v1"}
	}

	var f File

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&f); err != nil {
		return File{}, &FileError{Reason: "the baseline file does not match secruna.baseline/v1"}
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return File{}, &FileError{Reason: "the baseline file has data after its JSON value"}
	}

	seen := map[string]bool{}

	for _, e := range f.Entries {
		k := key(e.Unit, e.Fingerprint)
		if seen[k] {
			return File{}, &FileError{Reason: "the baseline file lists a unit and fingerprint twice"}
		}

		seen[k] = true
	}

	return f, nil
}

// ParseUnitMap reads the --baseline-unit-map OLD=NEW pairs into a map from
// the unit id recorded in the baseline to the current one. Each OLD and each
// NEW appears once.
func ParseUnitMap(pairs []string) (map[string]string, error) {
	if len(pairs) > maxUnitMap {
		return nil, ErrUnitMap
	}

	m := make(map[string]string, len(pairs))
	targets := make(map[string]bool, len(pairs))

	for _, p := range pairs {
		old, cur, ok := strings.Cut(p, "=")
		if _, dup := m[old]; !ok || old == "" || cur == "" || dup || targets[cur] {
			return nil, ErrUnitMap
		}

		m[old] = cur
		targets[cur] = true
	}

	return m, nil
}

// Counts counts findings by severity (scan-v1 severity_counts).
type Counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Info     int `json:"info"`
	Low      int `json:"low"`
	Medium   int `json:"medium"`
}

// Summary is the baselined member of the result: the baselined findings,
// by current severity, and the baseline entries with no current finding.
type Summary struct {
	BySeverity Counts `json:"by_severity"`
	Count      int    `json:"count"`
	Fixed      int    `json:"fixed"`
}

// Applied is the result of applying a baseline: the findings still reported,
// the baselined ones, the summary, and diagnostics. Severity increases are
// noted in the reported finding's message, not in a separate diagnostic.
type Applied struct {
	Findings    []schema.Finding
	Baselined   []schema.Finding
	Summary     Summary
	Diagnostics []schema.Diagnostic
}

// severityRank orders severities, info lowest; -1 for an unknown value.
func severityRank(s string) int {
	return slices.Index([]string{"info", "low", "medium", "high", "critical"}, s)
}

func key(unit, fingerprint string) string { return unit + "\n" + fingerprint }

// Split applies a baseline to the reported findings (after suppressions).
// A finding whose (unit, fingerprint) is in the baseline, with unitMap
// mapping recorded unit ids to current ones, is baselined unless its
// severity is now higher than recorded or is not a known level: then it
// stays reported (fail closed), the former with NoteSeverityIncreased.
// When the unit map makes several entries share a key, the lowest recorded
// severity decides and each entry counts towards fixed on its own.
// Order follows the input.
func Split(findings []schema.Finding, f File, unitMap map[string]string) Applied {
	recorded := make(map[string]Record, len(f.Entries))
	keys := make([]string, 0, len(f.Entries))

	for _, e := range f.Entries {
		unit := e.Unit
		if cur, ok := unitMap[unit]; ok {
			unit = cur
		}

		k := key(unit, e.Fingerprint)
		keys = append(keys, k)

		if prev, dup := recorded[k]; !dup || severityRank(e.Severity) < severityRank(prev.Severity) {
			recorded[k] = e
		}
	}

	out := Applied{Findings: []schema.Finding{}, Baselined: []schema.Finding{}, Diagnostics: []schema.Diagnostic{}}
	matched := map[string]bool{}

	for _, x := range findings {
		k := key(x.Unit, x.Fingerprint)

		e, ok := recorded[k]
		if ok {
			matched[k] = true
		}

		now, then := severityRank(x.Severity), severityRank(e.Severity)

		switch {
		case !ok || now < 0:
			out.Findings = append(out.Findings, x)
		case now > then:
			x.Message = severityIncreaseMessage(x.Message)
			out.Findings = append(out.Findings, x)
		default:
			out.Baselined = append(out.Baselined, x)
			out.Summary.Count++
			out.Summary.BySeverity.add(x.Severity)
		}
	}

	for _, k := range keys {
		if !matched[k] {
			out.Summary.Fixed++
		}
	}

	return out
}

func severityIncreaseMessage(message string) string {
	if message == "" {
		return NoteSeverityIncreased
	}

	const suffix = " (" + NoteSeverityIncreased + ")"
	// The finding schema limits messages to 600 Unicode characters (§5.1).
	const room = 600 - len(suffix)

	runes := []rune(message)
	if len(runes) > room {
		message = string(runes[:room])
	}

	return message + suffix
}

func (c *Counts) add(severity string) {
	switch severity {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	case "info":
		c.Info++
	}
}
