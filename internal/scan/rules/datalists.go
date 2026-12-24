// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"go.yaml.in/yaml/v3"

	builtin "github.com/secruna/secruna/rules"
)

// The kinds of a data list.
const (
	ListLiterals = "literals"
	ListPatterns = "patterns"
)

// ErrDataList is the error of a data list file that does not have the shape
// of scan-engine §4.11. It never carries the file's content.
var ErrDataList = errors.New("rules: data list does not have the shape of scan-engine.md §4.11")

// DataList is one data list file <name>.yaml (scan-engine §4.11). It is
// an internal format, checked by LoadDataLists, not a published schema.
type DataList struct {
	List    string      `yaml:"list"`
	Version int         `yaml:"version"`
	Kind    string      `yaml:"kind"`
	Source  string      `yaml:"source"`
	Entries []DataEntry `yaml:"entries"`

	patterns []*regexp.Regexp
}

// DataEntry is one entry of a data list. Source, when present, names the
// vendor or research source of the entry: https URLs separated by a space,
// a document, or "catalogue" for an entry of the rule catalogue that no
// vendor reference confirms.
type DataEntry struct {
	Value  string  `yaml:"value"`
	Note   *string `yaml:"note"`
	Source *string `yaml:"source"`
}

// Values returns the entry values in file order.
func (l *DataList) Values() []string {
	out := make([]string, len(l.Entries))
	for i, e := range l.Entries {
		out[i] = e.Value
	}
	return out
}

// test is in_list over this list: a string that equals an entry of a
// literals list, or that a pattern of a patterns list matches anywhere in
// its first MaxMatchInput bytes. A cut string that does not match is U.
func (l *DataList) test(s string) verdict {
	if l.Kind == ListLiterals {
		return is(slices.ContainsFunc(l.Entries, func(e DataEntry) bool { return e.Value == s }))
	}
	s, cut := capped(s)
	switch {
	case slices.ContainsFunc(l.patterns, func(re *regexp.Regexp) bool { return re.MatchString(s) }):
		return verdict{tri: True}
	case cut:
		return verdict{reason: reasonLimit}
	}
	return verdict{tri: False}
}

// LoadDataLists decodes every *.yaml file at the root of fsys as a data list
// and checks its shape: no unknown member, the list name equals the file
// name, version at least 1, kind literals or patterns, a non-empty source,
// at least one entry (except official_marketplaces, empty until verified),
// every value non-empty and unique, every entry source
// that is present non-empty, and every pattern RE2 within
// MaxPatternLength. It returns every list or, when one file fails, none.
func LoadDataLists(fsys fs.FS) (map[string]*DataList, error) {
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, fmt.Errorf("rules: list data lists: %w", err)
	}
	out := map[string]*DataList{}
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("rules: read data list %s: %w", name, err)
		}
		l, err := decodeDataList(data, strings.TrimSuffix(path.Base(name), ".yaml"))
		if err != nil {
			return nil, fmt.Errorf("rules: data list %s: %w", name, err)
		}
		out[l.List] = l
	}
	return out, nil
}

// valueGrammars are the grammars of the lists that encode structure in
// value, as their readers split it: gha_trigger_classes "<event> <class>",
// gha_agent_clis "<program> <marker>", bypass_flags "<program> [<sub>]
// <flag> [<flag value>]". Words are separated by exactly one space.
// They compile on first use, not at initialisation (guard-runtime §2.1 rule 3).
var valueGrammars = sync.OnceValues(func() (map[string]*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return map[string]*regexp.Regexp{
		"gha_trigger_classes": regexp.MustCompile(`^[a-z_]+ (priv_untrusted|pr|trusted|reusable)$`),
		"gha_agent_clis":      regexp.MustCompile(`^[a-z][a-z0-9_-]* [^ ]+$`),
		"bypass_flags":        regexp.MustCompile(`^[a-z][a-z0-9_-]*( [^ -][^ ]*)? -[^ ]+( [^ ]+)?$`),
	}, nil
})

// validValue reports whether value follows the grammar of list; a list
// without a grammar accepts any value.
func validValue(list, value string) bool {
	grammars, _ := valueGrammars() // the error is always nil
	re, ok := grammars[list]
	return !ok || re.MatchString(value)
}

func decodeDataList(data []byte, name string) (*DataList, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var l DataList
	if err := dec.Decode(&l); err != nil {
		return nil, ErrDataList // a decoder error may quote the file
	}
	var extra any
	if !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, fmt.Errorf("%w: more than one document", ErrDataList)
	}
	switch {
	case l.List != name:
		return nil, fmt.Errorf("%w: list is not the file name", ErrDataList)
	case l.Version < 1:
		return nil, fmt.Errorf("%w: version below 1", ErrDataList)
	case l.Kind != ListLiterals && l.Kind != ListPatterns:
		return nil, fmt.Errorf("%w: kind is not literals or patterns", ErrDataList)
	case strings.TrimSpace(l.Source) == "":
		return nil, fmt.Errorf("%w: empty source", ErrDataList)
	case len(l.Entries) == 0 && l.List != "official_marketplaces":
		return nil, fmt.Errorf("%w: no entries", ErrDataList)
	}
	seen := map[string]bool{}
	for i, e := range l.Entries {
		switch {
		case e.Value == "" || seen[e.Value]:
			return nil, fmt.Errorf("%w: entry %d: empty or duplicate value", ErrDataList, i)
		case e.Source != nil && strings.TrimSpace(*e.Source) == "":
			return nil, fmt.Errorf("%w: entry %d: empty source", ErrDataList, i)
		case !validValue(l.List, e.Value):
			return nil, fmt.Errorf("%w: entry %d: value does not follow the list's grammar", ErrDataList, i)
		}
		seen[e.Value] = true
		if l.Kind == ListPatterns {
			raw, err := json.Marshal(e.Value)
			re, ok := compilePattern(raw)
			if err != nil || !ok {
				return nil, fmt.Errorf("%w: entry %d: %w", ErrDataList, i, ErrPattern)
			}
			l.patterns = append(l.patterns, re)
		}
	}
	return &l, nil
}

var dataListLoads atomic.Uint64 //nolint:gochecknoglobals // process-wide lazy-load instrumentation

// builtinDataLists loads the embedded lists once; they never change.
var builtinDataLists = sync.OnceValues(func() (map[string]*DataList, error) { //nolint:gochecknoglobals // embedded data, loaded once, read-only
	dataListLoads.Add(1)
	sub, err := fs.Sub(builtin.Data, "data")
	if err != nil {
		return nil, fmt.Errorf("rules: embedded data lists: %w", err)
	}
	return LoadDataLists(sub)
})

// BuiltinDataLists returns the data lists embedded from rules/data. The
// result is shared: callers must not change it. TestDataLists makes a fault
// in an embedded list a failing test; should one still reach a binary, the
// readers below panic rather than return an empty list.
func BuiltinDataLists() (map[string]*DataList, error) { return builtinDataLists() }

// BuiltinListNames returns the names of the embedded data lists, sorted. It
// panics when they do not load: an empty set would read as "no list".
func BuiltinListNames() []string {
	lists, err := BuiltinDataLists()
	if err != nil {
		panic(err)
	}
	return slices.Sorted(maps.Keys(lists))
}

// BuiltinListValues returns the entry values of the embedded data list name
// in file order, for producers and detectors that read a list directly
// (scan-engine §4.11, detector params). It panics when the lists do not
// load or the list does not exist: callers read nil as an empty list, which
// would turn "not assessed" into "trusted / no agent / no pattern".
func BuiltinListValues(name string) []string {
	lists, err := BuiltinDataLists()
	return listValues(lists, err, name)
}

// listValues is BuiltinListValues over a given load result.
func listValues(lists map[string]*DataList, err error, name string) []string {
	if err != nil {
		panic(err)
	}
	l := lists[name]
	if l == nil {
		panic(fmt.Sprintf("rules: no embedded data list %q", name))
	}
	return l.Values()
}

// inListTest is in_list: a string that is a member of the named embedded
// data list. A list that does not exist is a malformed operand (U; the
// load-time check rejects it first).
func inListTest(raw Raw) (opTest, bool, bool) {
	name, ok := decode(raw).(string)
	lists, err := BuiltinDataLists()
	if !ok || err != nil || lists[name] == nil {
		return nil, false, false
	}
	l := lists[name]
	return textTest(l.test), false, true
}
