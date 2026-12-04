// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/secruna/secruna/internal/guard/compile"
)

const (
	tomlBegin   = "# >>> secruna (managed by secruna guard apply; do not edit) >>>"
	tomlEnd     = "# <<< secruna <<<"
	maxTOMLSize = 1 << 20
)

// TOMLConflict names an existing key or table Guard did not redefine and the
// value Guard requires, as TOML text (B.4 TOML rule 4, B.14 row 6).
type TOMLConflict struct{ Key, Value string }

// MergedTOML is the result of MergeTOML: the new file bytes and the conflicts
// the compile report prints.
type MergedTOML struct {
	Data      []byte
	Conflicts []TOMLConflict
}

// MergeTOML merges Guard tables into requirements.toml by the TOML rules of
// policy-language B.4: earlier Guard marker blocks are removed; new
// top-level keys go into a head block after the leading comment and blank
// lines; keys of an existing table go into a block after its header line; new
// tables go into one tail block. An existing key or table is never redefined:
// a different value (or any existing [rules] prefix_rules or Whole table) is a
// conflict, an equal or stricter allow-list is left alone. The file is parsed
// strictly before and after; a refused file returns ErrRefused and no data.
// name labels the file in errors; the content is never echoed.
func MergeTOML(ctx context.Context, name string, data []byte, tables []compile.TOMLTable) (MergedTOML, error) {
	refuse := func(why string) (MergedTOML, error) {
		return MergedTOML{}, fmt.Errorf("%w: %s: %s", ErrRefused, name, why)
	}
	if len(data) > maxTOMLSize {
		return refuse("file too large")
	}
	if err := ctx.Err(); err != nil {
		return MergedTOML{}, err
	}
	body, hasBOM := bytes.CutPrefix(data, []byte(bom))
	nl := "\n"
	if bytes.Contains(body, []byte("\r\n")) {
		nl = "\r\n"
	}
	lines, ok := removeBlocks(strings.SplitAfter(string(body), "\n"))
	if !ok {
		return refuse("unbalanced Guard marker")
	}
	if n := len(lines); n > 0 && !strings.HasSuffix(lines[n-1], "\n") {
		lines[n-1] += nl
	}
	doc := map[string]any{}
	if err := toml.Unmarshal([]byte(strings.Join(lines, "")), &doc); err != nil {
		return refuse("not valid TOML")
	}
	headers := tomlHeaders(lines)
	var res MergedTOML
	var wrote []tomlWrite
	var head []string
	var tail [][]string
	after := map[int][]string{}
	for _, t := range tables {
		path := splitTOMLKey(t.Name)
		existing, found := tomlLookup(doc, path)
		if t.Name != "" && !found {
			tail = append(tail, append([]string{"[" + t.Name + "]"}, keyLines(t.Keys)...))
			wrote = append(wrote, tomlWrite{path: path})
			for _, k := range t.Keys {
				wrote = append(wrote, tomlWrite{slices.Concat(path, splitTOMLKey(k.Key)), k.Value})
			}
			continue
		}
		profiles := t.Name == "allowed_permission_profiles"
		if t.Whole || (profiles && !permissionProfilesSubset(existing, t.Keys)) {
			res.Conflicts = append(res.Conflicts, TOMLConflict{t.Name, strings.Join(append([]string{"[" + t.Name + "]"}, keyLines(t.Keys)...), "\n") + "\n"})
			continue
		}
		if profiles {
			// An existing allow-list is complete: adding missing profiles would
			// weaken a stricter restriction. Leave equal or narrower tables alone.
			continue
		}
		table, isTable := existing.(map[string]any)
		at, hasHeader := headers[strings.Join(path, ".")]
		for _, k := range t.Keys {
			full := strings.TrimPrefix(t.Name+"."+k.Key, ".")
			if have, ok := table[strings.Join(splitTOMLKey(k.Key), ".")]; ok {
				if full == "rules.prefix_rules" || !atLeastAsStrictTOML(have, k.Value) {
					res.Conflicts = append(res.Conflicts, TOMLConflict{full, k.Value})
				}
				continue
			}
			switch {
			case t.Name == "":
				head = append(head, k.Key+" = "+k.Value)
			case !isTable || !hasHeader:
				res.Conflicts = append(res.Conflicts, TOMLConflict{full, k.Value}) // no header line to insert after
				continue
			default:
				after[at] = append(after[at], k.Key+" = "+k.Value)
			}
			wrote = append(wrote, tomlWrite{slices.Concat(path, splitTOMLKey(k.Key)), k.Value})
		}
	}
	block := func(content []string) string {
		if len(content) == 0 {
			return ""
		}
		return tomlBegin + nl + strings.Join(content, nl) + nl + tomlEnd + nl
	}
	insertAt := 0
	for insertAt < len(lines) && (strings.TrimSpace(lines[insertAt]) == "" || strings.HasPrefix(strings.TrimSpace(lines[insertAt]), "#")) {
		insertAt++
	}
	var out strings.Builder
	for i := 0; i <= len(lines); i++ {
		if i == insertAt {
			out.WriteString(block(head))
		}
		if i < len(lines) {
			out.WriteString(lines[i])
			out.WriteString(block(after[i]))
		}
	}
	if len(tail) > 0 {
		var content []string
		for i, t := range tail {
			if i > 0 {
				content = append(content, "")
			}
			content = append(content, t...)
		}
		if out.Len() > 0 {
			out.WriteString(nl)
		}
		out.WriteString(block(content))
	}
	result := out.String()
	merged := map[string]any{}
	if err := toml.Unmarshal([]byte(result), &merged); err != nil {
		return refuse("merged file is not valid TOML")
	}
	// Valid is not enough: a header-like line inside a multi-line string is
	// not a header, and keys inserted after it would be string content.
	for _, w := range wrote {
		got, found := tomlLookup(merged, w.path)
		_, isTable := got.(map[string]any)
		want, ok := tomlValue(w.value)
		if !found || (w.value == "" && !isTable) || (w.value != "" && (!ok || !reflect.DeepEqual(got, want))) {
			return refuse("a key Guard writes does not take effect in the merged file")
		}
	}
	if hasBOM {
		result = bom + result
	}
	res.Data = []byte(result)
	return res, nil
}

// removeBlocks drops every Guard marker block, and the blank line before a
// block that ends the file (the tail block's separator).
func removeBlocks(lines []string) ([]string, bool) {
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	var out []string
	for i := 0; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") != tomlBegin {
			out = append(out, lines[i])
			continue
		}
		j := i + 1
		for j < len(lines) && strings.TrimRight(lines[j], "\r\n") != tomlEnd {
			j++
		}
		if j == len(lines) {
			return nil, false
		}
		if j == len(lines)-1 && len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out = out[:len(out)-1]
		}
		i = j
	}
	return out, true
}

// tomlHeaders maps the dotted name of each [table] header to its line index.
func tomlHeaders(lines []string) map[string]int {
	headers := map[string]int{}
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if c := strings.Index(l, "#"); c >= 0 && !strings.Contains(l[:c], `"`) {
			l = strings.TrimSpace(l[:c])
		}
		if !strings.HasPrefix(l, "[") || strings.HasPrefix(l, "[[") || !strings.HasSuffix(l, "]") {
			continue
		}
		key := strings.Join(splitTOMLKey(strings.TrimSpace(l[1:len(l)-1])), ".")
		if _, seen := headers[key]; !seen {
			headers[key] = i
		}
	}
	return headers
}

// splitTOMLKey splits a dotted key into its segments; quoted segments are
// unquoted. It handles the keys Guard writes and the usual header forms.
func splitTOMLKey(key string) []string {
	var segs []string
	for key != "" {
		key = strings.TrimSpace(key)
		seg := key
		if strings.HasPrefix(key, `"`) || strings.HasPrefix(key, "'") {
			q := key[:1]
			end := strings.Index(key[1:], q)
			if end < 0 {
				return append(segs, key)
			}
			seg, key = key[:end+2], key[end+2:]
			if u, err := strconv.Unquote(`"` + seg[1:len(seg)-1] + `"`); err == nil {
				seg = u
			}
		} else if dot := strings.Index(key, "."); dot >= 0 {
			seg, key = strings.TrimSpace(key[:dot]), key[dot:]
		} else {
			key = ""
		}
		segs = append(segs, seg)
		key = strings.TrimPrefix(strings.TrimSpace(key), ".")
	}
	return segs
}

func tomlLookup(doc map[string]any, path []string) (any, bool) {
	var v any = doc
	for _, s := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, true // an array of tables or a value: exists, not mergeable
		}
		if v, ok = m[s]; !ok {
			return nil, false
		}
	}
	return v, true
}

// tomlWrite is a key Guard inserts and its value as TOML text; an empty value
// stands for a new table.
type tomlWrite struct {
	path  []string
	value string
}

// tomlValue parses one TOML value.
func tomlValue(s string) (any, bool) {
	parsed := map[string]any{}
	if toml.Unmarshal([]byte("v = "+s), &parsed) != nil {
		return nil, false
	}
	return parsed["v"], true
}

func keyLines(keys []compile.TOMLKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Key+" = "+k.Value)
	}
	return out
}

func permissionProfilesSubset(existing any, keys []compile.TOMLKey) bool {
	have, ok := existing.(map[string]any)
	if !ok {
		return false
	}
	want := map[string]any{}
	if toml.Unmarshal([]byte(strings.Join(keyLines(keys), "\n")), &want) != nil {
		return false
	}
	for profile, value := range have {
		required, found := want[profile]
		if !found || !reflect.DeepEqual(value, required) {
			return false
		}
	}
	return true
}

// atLeastAsStrictTOML reports whether an existing value equals the value Guard
// requires or, for a list of allowed strings, allows a subset of it.
func atLeastAsStrictTOML(have any, want string) bool {
	parsed, ok := tomlValue(want)
	if !ok {
		return false
	}
	if reflect.DeepEqual(have, parsed) {
		return true
	}
	h, ok1 := have.([]any)
	w, ok2 := parsed.([]any)
	if !ok1 || !ok2 {
		return false
	}
	for _, x := range h {
		s, ok := x.(string)
		if !ok || !containsAny(w, s) {
			return false
		}
	}
	return true
}

func containsAny(list []any, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
