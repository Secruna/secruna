// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"path"
	"slices"
	"strings"
)

// unknownVar is the value of a shell variable that the script sets but
// whose value it does not decide.
const unknownVar = "$"

// Limits of the expansion: variables that hold each other's values grow
// exponentially. A longer value is unknown, and a command stops expanding.
const (
	maxVarValue = 256
	maxExpanded = 16 << 10
)

// shellVars are the variables that one shell of a step sets, with their
// literal values or unknownVar.
type shellVars map[string]string

// set records an assignment. A second, different value makes the variable
// unknown: a branch may decide which of them holds.
func (v shellVars) set(name, value string) {
	if old, ok := v[name]; (ok && old != value) || strings.HasPrefix(value, "(") || len(value) > maxVarValue {
		value = unknownVar
	}
	v[name] = value
}

// read records what a simple command, as words, does to the variables. A
// command that is no plain assignment makes the variables it names unknown;
// a sourced file or an eval makes all of them unknown.
func (v shellVars) read(words []string) {
	if len(words) > 0 && slices.Contains([]string{"export", "declare", "local", "readonly", "typeset"}, words[0]) {
		// An operand without a value keeps the value of the variable.
		words = slices.DeleteFunc(slices.Clone(words[1:]), func(w string) bool { return !strings.Contains(w, "=") })
	}
	rest := words
	for len(rest) > 0 && isAssign(rest[0]) {
		rest = rest[1:]
	}
	if len(rest) == 0 {
		for _, w := range words {
			name, value, _ := strings.Cut(w, "=")
			v.set(name, value)
		}
		return
	}
	if slices.Contains([]string{".", "source", "eval"}, rest[0]) {
		for name := range v {
			v[name] = unknownVar
		}
		return
	}
	for _, w := range rest {
		name, _, assigns := strings.Cut(w, "=")
		name = strings.TrimSuffix(name, "+")
		if _, known := v[name]; known || (assigns && isAssign(name+"=")) {
			v[name] = unknownVar
		}
	}
}

// expand replaces the variables of a simple command that have a literal
// value. open reports an argument that may still become any words: an
// unquoted word that starts with another expansion, or an array.
func (v shellVars) expand(seg string) (text string, open bool) {
	var (
		b       strings.Builder
		quote   byte
		options = true // no "--" yet
	)
	for k := 0; k < len(seg); k++ {
		c := seg[k]
		switch {
		case c == '\\' && quote != '\'' && k+1 < len(seg):
			b.WriteByte(c)
			k++
			c = seg[k]
		case c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && strings.HasPrefix(seg[k:], " -- "):
			options = false
		case quote != '\'' && (c == '$' || c == '`'):
			value, n := v.expansion(seg[k:])
			if value != unknownVar && b.Len() < maxExpanded {
				b.WriteString(value)
				k += n - 1
				continue
			}
			before := strings.TrimRight(seg[:k], " \t")
			word := quote == 0 && len(before) < k && !strings.HasSuffix(before, ">") && !strings.HasSuffix(before, "<")
			if options && (word || strings.HasSuffix(seg[k:k+n], "[@]}")) {
				open = true
			}
			b.WriteString(seg[k : k+n])
			k += n - 1
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), open
}

// expansion returns the value of the expansion at the start of text, or
// unknownVar, and the length of the expansion.
func (v shellVars) expansion(text string) (value string, n int) {
	var name string
	switch {
	case strings.HasPrefix(text, "$("):
		_, n = substitution(text, "")
	case text[0] == '`':
		_, n = backticks(text, "")
	case strings.HasPrefix(text, "${"):
		n = len(text)
		if i := strings.IndexByte(text, '}'); i >= 0 {
			name, n = text[2:i], i+1
		}
	default:
		n = 1
		for n < len(text) && isAssign("_"+text[n:n+1]+"=") {
			n++
		}
		name = text[1:n]
	}
	if value, ok := v[name]; ok && !strings.ContainsAny(value, "\"'\\$`") {
		return value, n
	}
	return unknownVar, n
}

// bypassUndecided reports an agent CLI call without a bypass flag in which
// an expansion that the script does not decide can hold one: an open
// argument, or the value of an option that can disable the checks.
func bypassUndecided(words []string, open bool, table map[string]bypass) bool {
	if len(words) == 0 {
		return false
	}
	prog, args := path.Base(words[0]), words[1:]
	b, ok := table[prog]
	if !ok || (b.sub != "" && (len(args) == 0 || args[0] != b.sub)) {
		return false
	}
	if open {
		return true
	}
	for k, a := range args {
		if a == "--" {
			break
		}
		name, value, has := strings.Cut(a, "=")
		if !has && k+1 < len(args) {
			value = args[k+1]
		}
		i := strings.IndexAny(value, "$`")
		if i < 0 {
			continue
		}
		if prog == "claude" && (name == "--allowedTools" || name == "--allowed-tools") {
			return true
		}
		if slices.ContainsFunc(b.pairs, func(p [2]string) bool { return p[0] == name && strings.HasPrefix(p[1], value[:i]) }) {
			return true
		}
	}
	return false
}
