// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cigitlab

import (
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/internal/scan/parse"
)

func member(v *parse.YAMLValue, name string) *parse.YAMLValue {
	if v == nil || v.Kind != parse.YAMLMap {
		return nil
	}
	// The last occurrence wins, as for a repeated YAML key.
	for i := len(v.Members) - 1; i >= 0; i-- {
		if v.Members[i].Name == name {
			return v.Members[i].Value
		}
	}
	return nil
}

func loc(v *parse.YAMLValue) model.Loc {
	if v == nil {
		return model.Loc{}
	}
	return model.Loc{Line: v.Pos.Line, Col: v.Pos.Column}
}

func str(s string) model.Value { return model.NewString(s, "", model.Loc{}) }

// scalar converts a scalar into a string value (redacted when it holds a
// credential); an absent value is null and a list or mapping is Unknown.
func (l *loader) scalar(v *parse.YAMLValue, key string) model.Value {
	switch {
	case v == nil || v.Kind == parse.YAMLNull:
		return model.NewNull(loc(v))
	case v.Kind == parse.YAMLMap || v.Kind == parse.YAMLSeq:
		return model.NewUnknown(reasonUnparsed, loc(v))
	}
	if value, ok := l.values[v]; ok {
		return value
	}
	value := model.NewString(v.Text, key, loc(v))
	l.values[v] = value
	return value
}

// name is str for a name that many jobs may share.
func (l *loader) name(s string) model.Value {
	if value, ok := l.names[s]; ok {
		return value
	}
	value := str(s)
	l.names[s] = value
	return value
}

// names returns the scalar texts of a string or of a list of strings.
func names(v *parse.YAMLValue) []string {
	var out []string
	switch {
	case v == nil:
	case v.Kind == parse.YAMLSeq:
		for _, e := range v.Elems {
			out = append(out, e.Text)
		}
	case v.Kind != parse.YAMLMap:
		out = append(out, v.Text)
	}
	return out
}

func isHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

// versionParts returns the number of parts of a dotted decimal version with
// an optional leading v, or 0 when s is none.
func versionParts(s string) int {
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return 0
		}
	}
	return len(parts)
}

// isPreRelease reports whether s is a semantic version with a pre-release or
// build suffix (1.2.3-rc.1), which names one version as 1.2.3 does.
func isPreRelease(s string) bool {
	i := strings.IndexAny(s, "-+")
	if i < 0 || versionParts(s[:i]) != 3 {
		return false
	}
	suffix := s[i+1:]
	return suffix != "" && strings.Trim(suffix, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-+.") == ""
}

// afterLast returns what follows the last sep of s.
func afterLast(s, sep string) (after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return "", false
	}
	return s[i+len(sep):], true
}

// merge returns over merged onto base as GitLab merges includes and
// extends: mappings are merged key by key, every other value of over
// replaces that of base. Keys keep the order of base, then of over.
func (l *loader) merge(base, over *parse.YAMLValue) *parse.YAMLValue {
	switch {
	case base == nil:
		return over
	case over == nil:
		return base
	case base.Kind != parse.YAMLMap || over.Kind != parse.YAMLMap || !l.spend(len(base.Members)+len(over.Members)):
		return over
	}
	out := &parse.YAMLValue{Kind: parse.YAMLMap, Tag: over.Tag, Pos: over.Pos}
	out.Members = make([]parse.YAMLMember, len(base.Members), len(base.Members)+len(over.Members))
	copy(out.Members, base.Members)
	index := make(map[string]int, len(out.Members))
	for i, m := range out.Members {
		index[m.Name] = i
	}
	for _, m := range over.Members {
		if i, ok := index[m.Name]; ok {
			m.Value = l.merge(out.Members[i].Value, m.Value)
			out.Members[i] = m
			continue
		}
		index[m.Name] = len(out.Members)
		out.Members = append(out.Members, m)
	}
	if file, ok := l.fileOf[over]; ok {
		l.fileOf[out] = file
	}
	return out
}

// filter returns the mapping v with only the members that keep accepts.
func filter(v *parse.YAMLValue, keep func(name string) bool) *parse.YAMLValue {
	if v == nil || v.Kind != parse.YAMLMap {
		return v
	}
	out := &parse.YAMLValue{Kind: v.Kind, Tag: v.Tag, Pos: v.Pos}
	for _, m := range v.Members {
		if keep(m.Name) {
			out.Members = append(out.Members, m)
		}
	}
	return out
}

// inherited returns default: and the top-level keywords top as far as job
// takes them under its inherit:. The top-level image, services and scripts are
// defaults as well. unread names the entries and inputs that inherit: refers
// to and the file does not resolve.
func (l *loader) inherited(job, top *parse.YAMLValue) (def, global *parse.YAMLValue, unread []string) {
	def = member(top, "default")
	inherit := member(job, "inherit")
	if inherit == nil {
		return def, top, nil
	}
	keyword, unreadKeywords := l.selection(member(inherit, "default"))
	variable, unreadVariables := l.selection(member(inherit, "variables"))
	unread = slices.Concat(unreadKeywords, unreadVariables)
	vars := member(top, "variables")
	if !l.spend(len(top.Members)) || def != nil && !l.spend(len(def.Members)) || vars != nil && !l.spend(len(vars.Members)) {
		return def, top, unread
	}
	global = filter(top, func(name string) bool { return name == "default" || name == "variables" || keyword(name) })
	for i, m := range global.Members {
		if m.Name == "variables" {
			global.Members[i].Value = filter(m.Value, variable)
		}
	}
	return filter(def, keyword), global, unread
}

// selection returns which names an inherit:default or inherit:variables
// takes: false for none, a list for its names. Every other form takes all of
// them; unread names what the form refers to and the file does not resolve.
func (l *loader) selection(v *parse.YAMLValue) (takes func(name string) bool, unread []string) {
	all := func(string) bool { return true }
	switch {
	case v == nil:
		return all, nil
	case isReference(v) || isInput(v):
		return all, slices.Concat(names(v), []string{""})[:1]
	case v.Kind != parse.YAMLSeq:
		// GitLab reads YAML 1.1, in which no and off are false.
		if slices.Contains([]string{"false", "no", "off"}, strings.ToLower(v.Text)) {
			return func(string) bool { return false }, nil
		}
		return all, nil
	case !l.spend(len(v.Elems)):
		return all, nil
	}
	set := make(map[string]bool, len(v.Elems))
	for _, e := range v.Elems {
		if isReference(e) || isInput(e) {
			unread = append(unread, slices.Concat(names(e), []string{""})[0])
		}
		set[e.Text] = true
	}
	if len(unread) > 0 {
		return all, unread
	}
	return func(name string) bool { return set[name] }, nil
}

// extended is a job with its extends expanded; missing names the bases that
// are not defined in the resolved files or that are part of a cycle.
type extended struct {
	job     *parse.YAMLValue
	missing []string
}

type resolver struct {
	l        *loader
	entries  map[string]*parse.YAMLValue // the top-level entries by name
	done     map[string]extended
	visiting map[string]bool
}

func newResolver(l *loader, root *parse.YAMLValue) *resolver {
	r := &resolver{l: l, entries: make(map[string]*parse.YAMLValue, len(root.Members)), done: map[string]extended{}, visiting: map[string]bool{}}
	for _, m := range root.Members {
		r.entries[m.Name] = m.Value
	}
	return r
}

// resolve expands the extends of the top-level entry name. Each entry is
// expanded once, so that a job extended by many costs one expansion.
func (r *resolver) resolve(name string, depth int) extended {
	if e, ok := r.done[name]; ok {
		return e
	}
	own := r.entries[name]
	if own == nil || own.Kind != parse.YAMLMap || r.visiting[name] || depth > maxExtendsDepth {
		return extended{missing: []string{name}}
	}
	r.visiting[name] = true
	var out extended
	for _, base := range names(member(own, "extends")) {
		b := r.resolve(base, depth+1)
		if !r.l.spend(1 + len(b.missing)) {
			break
		}
		out.missing = append(out.missing, b.missing...)
		out.job = r.l.merge(out.job, b.job)
	}
	delete(r.visiting, name)
	out.job = r.l.merge(out.job, own)
	slices.Sort(out.missing)
	out.missing = slices.Compact(out.missing)
	r.done[name] = out
	return out
}
