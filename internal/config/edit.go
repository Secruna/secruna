// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"maps"
	"slices"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// edit is the text of a valid file after a change of key, where user holds the values the new file must have.
// Only the line of the key changes, so the comments and the order of the file stay. A layout that cannot be
// edited that way (a key in a new place of a flow mapping, an escaped value) is rendered anew, without its comments.
func edit(data []byte, user map[string]string, key string) []byte {
	value, set := user[key]
	out, ok := editLines(string(data), key, value, set)
	if !ok || len(out) > MaxFileBytes {
		return render(user)
	}
	if got, err := parse([]byte(out)); err != nil || !maps.Equal(got, user) {
		return render(user)
	}
	return []byte(out)
}

// editLines sets or removes key in text, line by line. It reports false when it meets a layout it does not know;
// the caller checks the result.
func editLines(text, key, value string, set bool) (string, bool) {
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	if !strings.HasPrefix(text, header) {
		text = header + text
	}
	lines := strings.SplitAfter(text, "\n")
	lines = lines[:len(lines)-1] // the empty text after the last line end

	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return "", false
	}
	var tables []*yaml.Node // name, mapping, name, mapping, …
	if len(doc.Content) == 1 {
		tables = doc.Content[0].Content
	}
	tableName, name, _ := strings.Cut(key, ".")
	tn, table := child(tables, tableName)
	var kn, vn *yaml.Node
	if table != nil {
		kn, vn = child(table.Content, name)
	}

	switch {
	case vn != nil && set:
		at, col := vn.Line-1, vn.Column-1
		quote := map[yaml.Style]string{yaml.DoubleQuotedStyle: `"`, yaml.SingleQuotedStyle: "'"}[vn.Style]
		old := quote + vn.Value + quote
		if at >= len(lines) || col > len(lines[at]) || !strings.HasPrefix(lines[at][col:], old) {
			return "", false
		}
		lines[at] = lines[at][:col] + scalar(key, value) + lines[at][col+len(old):]
	case vn != nil:
		if kn.Line != vn.Line || vn.Line > len(lines) {
			return "", false
		}
		lines = slices.Delete(lines, vn.Line-1, vn.Line)
		if len(table.Content) == 2 && tn.Line < vn.Line { // a table without keys is not valid
			lines = slices.Delete(lines, tn.Line-1, tn.Line)
		}
	case set && table != nil:
		at := max(tn.Line, lastLine(table.Content, name))
		entry := strings.Repeat(" ", max(table.Column-1, 0)) + name + ": " + scalar(key, value) + "\n"
		lines = slices.Insert(lines, min(at, len(lines)), entry)
	case set:
		at := len(lines)
		if len(tables) > 0 {
			if at = lastLine(tables, tableName); at == 0 {
				// Before the first table and the comment lines above it, but after the header.
				at = tables[0].Line - 1
				for at > 1 && strings.HasPrefix(lines[at-1], "#") {
					at--
				}
			}
		}
		lines = slices.Insert(lines, min(at, len(lines)), tableName+":\n", "  "+name+": "+scalar(key, value)+"\n")
	}
	return strings.Join(lines, ""), true
}

// child is the key and value node of name in the content of a mapping, nil when absent.
func child(content []*yaml.Node, name string) (k, v *yaml.Node) {
	for i := 0; i+1 < len(content); i += 2 {
		if content[i].Value == name {
			return content[i], content[i+1]
		}
	}
	return nil, nil
}

// lastLine is the last line of the entries that come before name in registry order, which is the order of the
// names; 0 when there are none.
func lastLine(content []*yaml.Node, name string) int {
	last := 0
	for i := 0; i+1 < len(content); i += 2 {
		if content[i].Value >= name {
			continue
		}
		v := content[i+1]
		for v.Kind == yaml.MappingNode && len(v.Content) > 0 {
			v = v.Content[len(v.Content)-1]
		}
		last = max(last, v.Line)
	}
	return last
}
