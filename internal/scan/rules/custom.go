// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// Custom rules (scan-engine §4.13, FR-2.13): declarative rule files of the
// scanned repository, validated like the built-in rules plus the custom
// conditions.
const (
	// CustomRelease is the release of every custom rule.
	CustomRelease = "custom"
	// CustomDir is the default custom rule directory of a unit
	// (rules.custom_dir of the scan configuration).
	CustomDir = ".secruna/rules"
	// MaxCustomFiles is the largest number of custom rule files of a unit.
	MaxCustomFiles = 200
	// MaxCustomFileSize is the largest custom rule file, in bytes.
	MaxCustomFileSize = 64 << 10
)

// The checks of the custom conditions, after those of scan-engine §4.15.
const (
	// CheckCustomLimit: more than MaxCustomFiles files, a file over
	// MaxCustomFileSize, a file that is not a regular file, or a *.yml file.
	CheckCustomLimit Check = "custom_limit"
	// CheckCustomRule: a rule that is not declarative custom (release other
	// than custom, a detector, an SCN- id) or that the engine cannot compile
	// from its decoded form.
	CheckCustomRule Check = "custom_rule"
)

var (
	errTooManyCustom = errors.New("rules: more than 200 custom rule files")
	errCustomSize    = errors.New("rules: custom rule file is not a regular file of at most 64 KiB")
	errNotCustom     = errors.New("rules: a custom rule must have release custom, no detector and an id outside SCN-")
	errRecompile     = errors.New("rules: custom rule does not compile from its decoded form")
)

// LoadCustom loads the custom rules *.yaml at dir of fsys (scan-engine
// §4.13). An absent dir is no rule and no error. Every file is checked with
// the load-time checks of §4.15 against the built-in data lists and
// detectors of reg, and with the custom conditions; ids must be unique
// across builtin and the custom rules. Any fault returns no rule and every
// *ValidationError, joined (rule_invalid): no partial set is returned.
// Subdirectories hold the co-located tests and are not read.
func LoadCustom(fsys fs.FS, dir string, builtin []*Rule, reg Registry) ([]*Rule, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("rules: list custom rules: %w", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	return loadCustom(dir, files, builtin, reg, func(name string) ([]byte, error) {
		return readCustom(fsys, path.Join(dir, name))
	})
}

// LoadCustomCopies is LoadCustom over files read earlier, by slash-separated
// path, such as the base copies of a pull request: it loads those directly
// in dir and opens no file.
func LoadCustomCopies(files map[string][]byte, dir string, builtin []*Rule, reg Registry) ([]*Rule, error) {
	var names []string
	for name := range files {
		if path.Dir(name) == dir {
			names = append(names, path.Base(name))
		}
	}
	slices.Sort(names)
	return loadCustom(dir, names, builtin, reg, func(name string) ([]byte, error) {
		data := files[path.Join(dir, name)]
		if len(data) > MaxCustomFileSize {
			return nil, errCustomSize
		}
		return data, nil
	})
}

// loadCustom loads the rule files among files, the sorted names of the files
// in dir, each read with read.
func loadCustom(dir string, files []string, builtin []*Rule, reg Registry, read func(name string) ([]byte, error)) ([]*Rule, error) {
	var (
		names []string
		errs  []error
	)
	for _, name := range files {
		switch {
		case strings.HasSuffix(name, ".yml"):
			errs = append(errs, customFault(dir, name, "", CheckCustomLimit, errYMLRuleFile))
		case strings.HasSuffix(name, ".yaml"):
			names = append(names, name)
		}
	}
	if len(names) > MaxCustomFiles {
		return nil, customFault(dir, names[MaxCustomFiles], "", CheckCustomLimit, errTooManyCustom)
	}
	ids := map[string]bool{}
	for _, r := range builtin {
		ids[r.ID] = true
	}
	var out []*Rule
	file := map[*Rule]string{}
	for _, name := range names {
		r, faults := loadCustomFile(dir, name, reg, read)
		if r != nil && ids[r.ID] {
			faults = append(faults, customFault(dir, name, r.ID, CheckUniqueID, nil))
		}
		errs = append(errs, faults...)
		if r != nil {
			ids[r.ID] = true
			file[r] = name
			out = append(out, r)
		}
	}
	for _, r := range out {
		for _, c := range r.Severity.CombinedWith {
			if !ids[c.Rule] {
				errs = append(errs, customFault(dir, file[r], r.ID, CheckCombinedWith, nil))
				break
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	slices.SortFunc(out, func(a, b *Rule) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// loadCustomFile reads, compiles and checks one custom rule file. It returns
// the rule when it decoded, even with faults, so that its id still counts
// for uniqueness.
func loadCustomFile(dir, name string, reg Registry, read func(name string) ([]byte, error)) (*Rule, []error) {
	data, err := read(name)
	if err != nil {
		return nil, []error{customFault(dir, name, "", CheckCustomLimit, err)}
	}
	p, err := Compile(data)
	if err != nil {
		return nil, []error{customFault(dir, name, "", compileCheck(err), err)}
	}
	r := p.Rule
	var errs []error
	if r.Release != CustomRelease || r.Match.Detector != "" || strings.HasPrefix(r.ID, "SCN-") {
		errs = append(errs, customFault(dir, name, r.ID, CheckCustomRule, errNotCustom))
	}
	for _, c := range checkRule(r, reg) {
		errs = append(errs, customFault(dir, name, r.ID, c, nil))
	}
	// The engine compiles a rule that is not built in from its decoded form;
	// refuse here a rule that would only fail there.
	if enc, err := json.Marshal(r); err != nil {
		errs = append(errs, customFault(dir, name, r.ID, CheckCustomRule, errRecompile))
	} else if _, err := Compile(enc); err != nil {
		errs = append(errs, customFault(dir, name, r.ID, CheckCustomRule, errRecompile))
	}
	return r, errs
}

// readCustom reads a regular file of at most MaxCustomFileSize bytes. The
// type is checked before the open, because opening a FIFO blocks.
func readCustom(fsys fs.FS, name string) ([]byte, error) {
	fi, err := fs.Stat(fsys, name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxCustomFileSize {
		return nil, errCustomSize
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, errCustomSize
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxCustomFileSize+1))
	if err != nil || len(data) > MaxCustomFileSize {
		return nil, errCustomSize
	}
	return data, nil
}

// customFault is a *ValidationError of the file name under dir. The path is
// written with every non-graphic character escaped, so that a file name of
// the scanned repository cannot reach a terminal raw.
func customFault(dir, name, id string, c Check, err error) *ValidationError {
	q := strconv.QuoteToGraphic(path.Join(dir, name))
	return &ValidationError{File: q[1 : len(q)-1], Rule: id, Check: c, Err: err}
}

// ScopeCustom applies the custom rules of the unit unit to the records of
// its scan (scan-engine §4.13 item 3 and 4): a finding or not_assessed record
// of a custom rule in another unit is dropped, and a finding of a custom
// rule in unit carries custom: true. Built-in records are kept as they are.
func ScopeCustom(unit string, custom []*Rule, findings []schema.Finding, na []schema.NotAssessed) ([]schema.Finding, []schema.NotAssessed) {
	ids := map[string]bool{}
	for _, r := range custom {
		ids[r.ID] = true
	}
	findings = slices.DeleteFunc(slices.Clone(findings), func(f schema.Finding) bool { return ids[f.RuleID] && f.Unit != unit })
	for i := range findings {
		findings[i].Custom = ids[findings[i].RuleID]
	}
	na = slices.DeleteFunc(slices.Clone(na), func(n schema.NotAssessed) bool { return ids[n.RuleID] && n.Unit != unit })
	return findings, na
}
