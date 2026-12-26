// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v3"

	"github.com/secruna/secruna/pkg/schema"
)

// RepoConfigPath is the unit-relative path of the repository configuration,
// the source named for its suppressions.
const RepoConfigPath = ".secruna/scan.yaml"

// maxConfigBytes is the largest configuration file read, as in
// internal/scan/config.
const maxConfigBytes = 256 << 10

// The diagnostic codes of scan-engine §3.3 that suppressions yield.
const (
	codeInvalid = "suppression_invalid"
	codeExpired = "suppression_expired"
	codeUnused  = "suppression_unused"
	codeBroad   = "suppression_broad"
)

// ErrToday is returned by Apply for a run date that is not a YYYY-MM-DD
// date: expiry cannot be judged, so nothing is suppressed.
var ErrToday = errors.New("baseline: the run date is not a YYYY-MM-DD date")

var (
	ruleGlobRE    = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,9}-[0-9*?]{1,5}$|^\*$`)
	fingerprintRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	dateRE        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// Entry is one entry of suppress: in a scan configuration (scan-engine
// §7.1). Empty optional fields are absent. Line is the entry's line in
// Source, the file that holds it.
type Entry struct {
	Rule        string
	Path        string
	Fingerprint string
	Unit        string
	Reason      string
	Expires     string // YYYY-MM-DD, inclusive, UTC
	Ticket      string
	Owner       string
	Source      string
	Line        int
}

// Problem is one fault of a suppress: entry or of the file: its line (0 when
// no line is known) and a fixed reason that never quotes the file.
type Problem struct {
	Line   int
	Reason string
}

// InvalidError is a suppression rejected at load: diagnostic
// suppression_invalid, exit code 2.
type InvalidError struct {
	Source   string
	Problems []Problem
}

// Code returns the diagnostic code, suppression_invalid.
func (e *InvalidError) Code() string { return codeInvalid }

// ExitCode returns the exit code of an invalid suppression, 2.
func (e *InvalidError) ExitCode() int { return 2 }

// Error lists the faults as "line N: reason".
func (e *InvalidError) Error() string {
	parts := make([]string, 0, len(e.Problems))
	for _, p := range e.Problems {
		parts = append(parts, fmt.Sprintf("line %d: %s", p.Line, p.Reason))
	}

	return codeInvalid + ": " + strings.Join(parts, ", ")
}

// Files are the configuration files of one unit, as read by the caller.
type Files struct {
	Repo             []byte // <unit>/.secruna/scan.yaml; nil when absent
	Config           []byte // the --config file
	ConfigName       string // the --config path; "" when the flag is not given
	IgnoreRepoConfig bool   // --ignore-repo-config
}

// Load returns the suppressions that apply to a unit: those of the --config
// file when given, otherwise those of the repository file unless
// --ignore-repo-config is set (scan-engine §7.1 item 7).
// The selected file is validated as a complete scan configuration by Parse.
func Load(f Files) ([]Entry, error) {
	switch {
	case f.ConfigName != "":
		return Parse(f.Config, f.ConfigName)
	case f.IgnoreRepoConfig || f.Repo == nil:
		return nil, nil
	default:
		return Parse(f.Repo, RepoConfigPath)
	}
}

// Parse reads the suppress: entries of one configuration file and checks
// them against secruna.scan-config/v1 and §7.1 item 3. Any fault makes the
// whole list invalid: suppressions are never half-read.
func Parse(data []byte, source string) ([]Entry, error) {
	fail := func(line int, reason string) error {
		return &InvalidError{Source: source, Problems: []Problem{{line, reason}}}
	}

	if len(data) > maxConfigBytes {
		return nil, fail(0, "the configuration file is too large")
	}

	var doc yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&doc); err != nil {
		return nil, fail(syntaxLine(err), "the configuration file is not valid YAML")
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return nil, fail(extra.Line, "the configuration file must contain exactly one YAML document")
	} else if !errors.Is(err, io.EOF) {
		return nil, fail(syntaxLine(err), "the configuration file is not valid YAML")
	}

	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fail(0, "the configuration file is not a YAML mapping")
	}

	var list *yaml.Node

	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "suppress" {
			list = root.Content[i+1]
		}
	}

	if list == nil {
		return nil, validateConfig(root, source)
	}

	if list.Kind != yaml.SequenceNode {
		return nil, fail(list.Line, "suppress is not a list")
	}

	inv := &InvalidError{Source: source}
	entries := make([]Entry, 0, len(list.Content))

	for _, item := range list.Content {
		e, problems := entry(item)
		e.Source = source
		entries = append(entries, e)
		inv.Problems = append(inv.Problems, problems...)
	}

	if len(inv.Problems) > 0 {
		return nil, inv
	}
	if err := validateConfig(root, source); err != nil {
		return nil, err
	}

	return entries, nil
}

// syntaxLine returns the line that a YAML library error names, 0 when it
// names none. For some faults the library names the line before. The rest of
// its text is dropped: it can quote the file.
func syntaxLine(err error) int {
	rest, ok := strings.CutPrefix(err.Error(), "yaml: line ")
	if !ok {
		return 0
	}

	number, _, _ := strings.Cut(rest, ":")

	line, err := strconv.Atoi(number)
	if err != nil {
		return 0
	}

	return line
}

// validateConfig uses the published schema, including fields unrelated to
// suppressions. Decode refuses duplicate mapping keys (also at the root).
// Date scalars retain their text, matching config.Parse's JSON conversion.
func validateConfig(root *yaml.Node, source string) error {
	invalid := func() error {
		return &InvalidError{Source: source, Problems: []Problem{{0, "the configuration file does not match secruna.scan-config/v1"}}}
	}
	if !configDates(root, 0) {
		return invalid()
	}
	var value map[string]any
	if err := root.Decode(&value); err != nil {
		return invalid()
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return invalid()
	}
	if err := schema.Validate(schema.ScanConfigV1, raw); err != nil {
		return invalid()
	}
	return nil
}

// configDates walks only the syntax tree, not alias edges. The YAML decoder
// checks alias cycles and expansion limits. Nesting is capped at the shared
// parser's 128 levels before decoding into Go values.
func configDates(n *yaml.Node, depth int) bool {
	if depth > 128 {
		return false
	}
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!timestamp" {
		n.Tag = "!!str"
	}
	for _, child := range n.Content {
		if !configDates(child, depth+1) {
			return false
		}
	}
	return true
}

// entry decodes and checks one item of suppress:.
func entry(item *yaml.Node) (Entry, []Problem) {
	e := Entry{Line: item.Line}

	var problems []Problem

	bad := func(reason string) { problems = append(problems, Problem{item.Line, reason}) }

	if item.Kind != yaml.MappingNode {
		bad("an entry is not a mapping")
		return e, problems
	}

	fields := map[string]*string{
		"rule": &e.Rule, "path": &e.Path, "fingerprint": &e.Fingerprint, "unit": &e.Unit,
		"reason": &e.Reason, "expires": &e.Expires, "ticket": &e.Ticket, "owner": &e.Owner,
	}
	seen := map[string]bool{}

	for i := 0; i+1 < len(item.Content); i += 2 {
		k, v := item.Content[i].Value, item.Content[i+1]

		dst, ok := fields[k]

		switch {
		case !ok:
			bad("an entry has an unknown key")
		case seen[k]:
			bad("an entry repeats the key " + k)
		case v.Kind != yaml.ScalarNode || (v.ShortTag() != "!!str" && (k != "expires" || v.ShortTag() != "!!timestamp")):
			bad(k + " is not a string")
		default:
			*dst = v.Value
		}

		seen[k] = true
	}

	check := func(key string, ok bool, reason string) {
		if seen[key] && !ok {
			bad(key + " " + reason)
		}
	}

	if !seen["rule"] || !seen["reason"] {
		bad("an entry needs rule and reason")
	}

	n := utf8.RuneCountInString(e.Reason)
	check("reason", n >= 10 && n <= 500, "must have 10 to 500 characters")
	check("rule", ruleGlobRE.MatchString(e.Rule), "is not a rule id or rule glob")
	check("path", e.Path != "" && validGlob(e.Path), "is not a path glob")
	check("fingerprint", fingerprintRE.MatchString(e.Fingerprint), "is not a sha256 fingerprint")
	check("unit", e.Unit != "", "is empty")
	check("expires", validDate(e.Expires), "is not a valid YYYY-MM-DD date")
	check("ticket", utf8.RuneCountInString(e.Ticket) <= 200, "is longer than 200 characters")
	check("owner", utf8.RuneCountInString(e.Owner) <= 200, "is longer than 200 characters")

	return e, problems
}

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return dateRE.MatchString(s) && err == nil
}

func validGlob(pattern string) bool {
	for seg := range strings.SplitSeq(pattern, "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return false
		}
	}

	return true
}

// Outcome is the result of applying suppressions: the findings that stay,
// the suppressed findings with the entry that matched, and the diagnostics
// of the entries in file order.
type Outcome struct {
	Findings    []schema.Finding
	Suppressed  []schema.Suppressed
	Diagnostics []schema.Diagnostic
}

// Apply applies the entries to the findings on the UTC date today
// (YYYY-MM-DD: --today or the date at the start of the run). A finding is
// suppressed when one entry that has not expired matches it on every field
// the entry gives; it is listed with the first such entry. Order follows
// the input.
func Apply(findings []schema.Finding, entries []Entry, today string) (Outcome, error) {
	if !validDate(today) {
		return Outcome{}, ErrToday
	}

	out := Outcome{Findings: []schema.Finding{}, Suppressed: []schema.Suppressed{}, Diagnostics: []schema.Diagnostic{}}
	used := make([]bool, len(entries))

	for _, f := range findings {
		first := -1

		for i, e := range entries {
			if active(e, today) && matches(e, f) {
				used[i] = true

				if first < 0 {
					first = i
				}
			}
		}

		if first < 0 {
			out.Findings = append(out.Findings, f)
			continue
		}

		e := entries[first]
		out.Suppressed = append(out.Suppressed, schema.Suppressed{Finding: f, Suppression: schema.Suppression{
			Rule: e.Rule, Path: e.Path, Fingerprint: e.Fingerprint, Unit: e.Unit,
			Reason: e.Reason, Expires: e.Expires, Source: e.Source,
		}})
	}

	for i, e := range entries {
		d := func(code, class, msg string) {
			out.Diagnostics = append(out.Diagnostics, schema.Diagnostic{
				Code: code, Class: class, Unit: e.Unit, Path: e.Source, Line: e.Line, Message: msg,
			})
		}

		switch {
		case e.Fingerprint != "":
		case e.Path == "":
			d(codeBroad, "warning", "the suppression has neither path nor fingerprint and hides the rule everywhere")
		case matchesEveryPath(e.Path):
			d(codeBroad, "warning", "the suppression has a path that matches every file and no fingerprint and hides the rule everywhere")
		}

		switch {
		case !active(e, today):
			d(codeExpired, "warning", "the suppression expired on "+e.Expires+" and no longer applies")
		case !used[i]:
			d(codeUnused, "info", "the suppression matched no finding")
		}
	}

	return out, nil
}

// active reports whether the entry applies on today: expires is inclusive.
// Both are validated YYYY-MM-DD dates, so text order is date order.
func active(e Entry, today string) bool { return e.Expires == "" || today <= e.Expires }

// matches is AND within an entry: the rule and every optional field given.
func matches(e Entry, f schema.Finding) bool {
	rule := e.Rule == "*" || e.Rule == f.RuleID
	if !rule {
		rule, _ = path.Match(e.Rule, f.RuleID)
	}

	return rule &&
		(e.Path == "" || globMatch(strings.Split(e.Path, "/"), strings.Split(f.Location.Path, "/"))) &&
		(e.Fingerprint == "" || e.Fingerprint == f.Fingerprint) &&
		(e.Unit == "" || e.Unit == f.Unit)
}

// matchesEveryPath reports whether the glob, made of wildcards only, matches
// every path: at least one "**" and at most one other segment, which any name
// matches ("*" repeated, with at most one "?"). It does not recognise a
// character class or a set of entries that together match every path.
func matchesEveryPath(pattern string) bool {
	doublestar, others := false, 0
	for seg := range strings.SplitSeq(pattern, "/") {
		if seg == "**" {
			doublestar = true
			continue
		}
		if strings.Trim(seg, "*?") != "" || !strings.Contains(seg, "*") || strings.Count(seg, "?") > 1 {
			return false
		}
		others++
	}
	return doublestar && others <= 1
}

// globMatch matches /-separated segments against a doublestar pattern: "**"
// matches zero or more segments, any other segment is a path.Match pattern.
// Each pattern/name segment pair is visited once: O(len(pat)*len(name))
// segment matches and O(len(name)) memory, without recursive backtracking.
func globMatch(pat, name []string) bool {
	reachable := make([]bool, len(name)+1)
	reachable[0] = true
	for _, segment := range pat {
		if segment == "**" {
			for j := 1; j <= len(name); j++ {
				reachable[j] = reachable[j] || reachable[j-1]
			}
			continue
		}
		for j := len(name); j > 0; j-- {
			matched, err := path.Match(segment, name[j-1])
			reachable[j] = reachable[j-1] && err == nil && matched
		}
		reachable[0] = false
	}
	return reachable[len(name)]
}
