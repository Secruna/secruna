// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/schema"
)

// Limits of the walk over the MCP arguments (guard-classification §3.4, SG-5, SEC-27). The
// argument object is depth 0; a value at depth maxArgDepth is read, a deeper one is not and
// marks the Action. Beyond a limit nothing is dropped silently: the Action gets
// paths_unresolved, which every path rule treats as outside every scope (§4.3).
const (
	maxArgDepth       = 8       // nesting below the argument object
	maxArgStrings     = 256     // string values considered
	maxArgStringBytes = 4 << 10 // a longer value is not normalised as a path
)

// mcpArgs walks the arguments of an MCP call for paths and hosts.
func (b *builder) mcpArgs() {
	strs := 0
	b.args(b.input, "", "", 0, &strs)
}

// args visits one value of the argument tree. A value nested deeper than maxArgDepth, and every
// string after the first maxArgStrings, marks the Action as having an unresolved path.
func (b *builder) args(v any, key, pointer string, depth int, strs *int) {
	if depth > maxArgDepth {
		b.a.PathsUnresolved = true
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			escaped := strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
			b.args(t[k], k, pointer+"/"+escaped, depth+1, strs)
		}
	case []any:
		for i, item := range t {
			b.args(item, key, pointer+"/"+strconv.Itoa(i), depth+1, strs)
		}
	case string:
		if *strs++; *strs > maxArgStrings {
			b.a.PathsUnresolved = true
			return
		}
		b.arg(t, key, pointer)
	}
}

// arg adds the host of a URL value, or the path of a file URL and of a value that looks like a
// path (§4.1). A path-like value longer than maxArgStringBytes is not normalised and marks the
// Action. A pointer longer than arg_pointer holds is cut; the path is kept.
func (b *builder) arg(value, key, pointer string) {
	word := value
	if raw, scheme := mcpURL(value); scheme != "" {
		if scheme != "file" {
			host, ok := urlHost(raw, "mcp_argument", false)
			if !ok || host.Host == unknownName {
				b.a.PathsUnresolved = true
				host = schema.HostRef{Host: unknownName, Scheme: scheme, Source: "mcp_argument"}
			}
			b.a.Hosts = addHost(b.a.Hosts, host)
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Path == "" {
			b.a.PathsUnresolved = true
			return
		}
		word = u.Path
	} else if !looksLikePath(value) {
		return
	}
	if len(value) > maxArgStringBytes {
		b.a.PathsUnresolved = true
		return
	}

	// A write verb in the key or the tool name makes the path a write (§3.4 rule 2).
	op, names := opRead, strings.ToLower(key+" "+b.a.MCP.Tool)
	for _, verb := range []string{
		"write", "create", "edit", "update", "move", "rename", "delete", "remove", "put", "save", "upload", "append",
		"patch", "copy", "mkdir", "chmod",
	} {
		if strings.Contains(names, verb) {
			op = opWrite
		}
	}
	if ref, ok := b.path(word, b.a.CWD, op, "mcp_argument", cut(pointer, maxPointerBytes)); ok {
		b.a.Paths = append(b.a.Paths, ref)
	}
}

// mcpURL recognises network and file schemes before path detection. Fetch servers can use
// URL parsers that trim surrounding C0/space, remove tabs and newlines, and accept missing
// slashes or backslashes for special network schemes. Account for those spellings before
// extracting the host; a recognised URL that still cannot be parsed must never become a path.
func mcpURL(value string) (string, string) {
	raw := strings.TrimFunc(value, func(r rune) bool { return r <= ' ' })
	for _, c := range []string{"\t", "\r", "\n"} {
		raw = strings.ReplaceAll(raw, c, "")
	}
	scheme, rest, found := strings.Cut(raw, ":")
	if !found {
		return "", ""
	}
	scheme = strings.ToLower(scheme)
	switch scheme {
	case "http", "https", "ws", "wss", "ftp":
		rest = strings.ReplaceAll(rest, `\`, "/")
		return scheme + "://" + strings.TrimLeft(rest, "/"), scheme
	case "ssh", "git", "file":
		return scheme + ":" + rest, scheme
	default:
		return "", ""
	}
}

// looksLikePath is the rule of §4.1 for a string value: it contains a slash or a backslash with
// no white space before the first one, or it starts with a dot or a tilde, or it is a Windows
// drive form.
func looksLikePath(s string) bool {
	sep := strings.IndexAny(s, `/\`)
	if sep >= 0 {
		return !strings.ContainsAny(s[:sep], " \t\r\n")
	}
	return strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") || hasDrive(s)
}

// memoFS answers repeated lstat and readlink calls from memory, so that the many paths of one
// MCP call, which share their directories, cost one lstat per directory. It serves one
// Normalise call only and holds what the disk said during that call, nothing longer.
func memoFS(h hostFS) hostFS {
	type stat struct {
		link bool
		err  error
	}
	type link struct {
		target string
		err    error
	}
	stats, links := map[string]stat{}, map[string]link{}
	return hostFS{
		os: h.os,
		lstat: func(name string) (bool, error) {
			s, ok := stats[name]
			if !ok {
				s.link, s.err = h.lstat(name)
				stats[name] = s
			}
			return s.link, s.err
		},
		readlink: func(name string) (string, error) {
			l, ok := links[name]
			if !ok {
				l.target, l.err = h.readlink(name)
				links[name] = l
			}
			return l.target, l.err
		},
	}
}
