// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/classify"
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

// argWalk is the state of one walk over the arguments of an MCP call: the strings seen, and
// the scope secrets of the host, built when the first path argument is a write.
type argWalk struct {
	strs    int
	secrets *Scopes
	failed  bool
}

// credential reports whether p, a normalised path, is in the scope secrets of the host. When
// the scope cannot be built the path counts as one and the Action is marked (fail closed).
func (w *argWalk) credential(b *builder, p string) bool {
	if w.secrets == nil && !w.failed {
		var err error
		if w.secrets, err = newScopes(b.ctx, nil, nil, b.host); err != nil {
			w.failed, b.a.PathsUnresolved = true, true
		}
	}
	return w.failed || w.secrets.InScope(p, ScopeSecrets)
}

// mcpArgs walks the arguments of an MCP call for paths and hosts.
func (b *builder) mcpArgs() {
	b.args(b.input, "", "", 0, &argWalk{})
}

// args visits one value of the argument tree. A value nested deeper than maxArgDepth, and every
// string after the first maxArgStrings, marks the Action as having an unresolved path.
func (b *builder) args(v any, key, pointer string, depth int, w *argWalk) {
	if depth > maxArgDepth {
		b.a.PathsUnresolved = true
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			escaped := strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
			b.args(t[k], k, pointer+"/"+escaped, depth+1, w)
		}
	case []any:
		for i, item := range t {
			b.args(item, key, pointer+"/"+strconv.Itoa(i), depth+1, w)
		}
	case string:
		if w.strs++; w.strs > maxArgStrings {
			b.a.PathsUnresolved = true
			return
		}
		if doc, ok := b.jsonArg(t); ok {
			b.args(doc, key, pointer, depth, w) // its strings count against the same limit
			return
		}
		b.arg(t, key, pointer, w)
	}
}

// jsonArg decodes a string value that holds a JSON object, array or string, so that the paths
// inside it are walked like those of a nested argument. A document longer than
// maxArgStringBytes is not walked and marks the Action.
func (b *builder) jsonArg(s string) (any, bool) {
	text := strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
	if text == "" || !strings.ContainsRune("{[\"", rune(text[0])) || !json.Valid([]byte(text)) {
		return nil, false
	}
	if len(text) > maxArgStringBytes {
		b.a.PathsUnresolved = true
		return nil, true
	}
	var doc any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil, false
	}
	return doc, true
}

// arg adds the host of a URL value, or the paths of a file URL and the path of a value that
// looks like a path (§4.1). A URL of a scheme outside the network list gives its host and is
// also taken as the path a file tool would make of it. Surrounding white space does not hide
// a path. A path-like value longer than maxArgStringBytes is not normalised and marks the
// Action. A pointer longer than arg_pointer holds is cut; the path is kept.
//
// A write verb never hides that a credential file is named: a tool called write_secret may
// read the file its argument names. A path in the scope secrets that the verb makes a write
// is a read as well, so a rule on reads of secrets holds for it (builtin/secrets-read has no
// path_op and holds either way).
func (b *builder) arg(value, key, pointer string, w *argWalk) {
	word, remote := strings.TrimFunc(value, func(r rune) bool { return r <= ' ' }), ""
	if raw, scheme := mcpURL(value); scheme != "" {
		switch scheme {
		case "file":
			u, err := url.Parse(raw)
			if err != nil || u.Path == "" {
				b.a.PathsUnresolved = true
				return
			}
			word, remote = u.Path, fileHostPath(u)
		case "http", "https", "ws", "wss", "ftp", "ssh", "git":
			host, ok := urlHost(raw, "mcp_argument", false)
			b.argHost(host, ok, scheme)
			return
		default:
			host, ok := otherHost(raw, scheme)
			b.argHost(host, ok, scheme)
		}
	} else if !looksLikePath(word) {
		return
	}
	if len(value) > maxArgStringBytes {
		b.a.PathsUnresolved = true
		return
	}

	// A write verb in the key or the tool name makes the path a write (§3.4 rule 2), and so
	// does a key that names where something goes.
	op, names := opRead, strings.ToLower(key+" "+b.a.MCP.Tool)
	for _, verb := range []string{
		"write", "create", "edit", "update", "move", "rename", "delete", "remove", "put", "save", "upload", "append",
		"patch", "copy", "mkdir", "chmod", "dest", "target", "output",
	} {
		if strings.Contains(names, verb) {
			op = opWrite
		}
	}
	for _, p := range []string{word, remote} {
		if p == "" {
			continue
		}
		ref, ok := b.path(p, b.a.CWD, op, "mcp_argument", cut(pointer, maxPointerBytes))
		if !ok {
			continue // the Action is marked
		}
		b.a.Paths = append(b.a.Paths, ref)
		if op == opWrite && w.credential(b, ref.Path) {
			ref.Op = opRead
			b.a.Paths = append(b.a.Paths, ref)
		}
	}
}

// fileHostPath is the path a file URL names through its server, or "" when it names this
// machine. A tool may ignore the server and open the local path, so this path is evaluated
// beside the local one and never replaces it. A server gives the share path //server/share/…
// (§4.2 step 5). Text that begins like a path, such as the "~" of file://~/x, is read as a
// tool that only strips "file://" reads it.
func fileHostPath(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "" || host == "localhost":
		return ""
	case strings.ContainsRune("~.$", rune(host[0])):
		return u.Host + u.Path
	}
	return `\\` + host + u.Path // backslashes mark a network root on every system
}

// argHost adds the host of a URL argument, its numeric IPv4 forms written as the dotted address
// a URL parser connects to. A URL without a usable host gives <unknown> and marks the Action.
func (b *builder) argHost(host schema.HostRef, ok bool, scheme string) {
	if !ok || host.Host == unknownName {
		b.a.PathsUnresolved = true
		host = schema.HostRef{Host: unknownName, Scheme: scheme, Source: "mcp_argument"}
	}
	host.Host = dottedIPv4(host.Host)
	b.a.Hosts = addHost(b.a.Hosts, host)
}

// otherHost is the host of a URL whose scheme is outside the network list of §3.4; the host of
// an s3 URL is the storage service (§7.2).
func otherHost(raw, scheme string) (schema.HostRef, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return schema.HostRef{}, false
	}
	name := u.Hostname()
	if scheme == "s3" {
		name = "s3.amazonaws.com"
	}
	host, ok := classify.NormaliseHost(name)
	if !ok {
		return schema.HostRef{}, false
	}
	ref := schema.HostRef{Host: host, Scheme: scheme, Source: "mcp_argument"}
	if port, err := strconv.Atoi(u.Port()); err == nil && port >= 1 && port <= 65535 {
		ref.Port = port
	}
	return ref, true
}

// dottedIPv4 returns the dotted form of a host that a URL parser reads as an IPv4 address of
// one to four parts, each decimal, octal (leading 0) or hexadecimal (0x), as the WHATWG URL
// parser does (http://2852039166/ is 169.254.169.254). Any other host is returned unchanged.
func dottedIPv4(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return host
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		base := 10
		if rest, ok := strings.CutPrefix(part, "0x"); ok {
			part, base = cmp.Or(rest, "0"), 16
		} else if len(part) > 1 && part[0] == '0' {
			part, base = part[1:], 8
		}
		n, err := strconv.ParseUint(part, base, 32)
		if err != nil {
			return host
		}
		nums[i] = n
	}
	last, v := len(nums)-1, uint64(0)
	for i, n := range nums[:last] {
		if n > 255 {
			return host
		}
		v |= n << (8 * (3 - i))
	}
	if nums[last] >= 1<<(8*(4-last)) {
		return host
	}
	v |= nums[last]
	return strconv.FormatUint(v>>24, 10) + "." + strconv.FormatUint(v>>16&255, 10) + "." +
		strconv.FormatUint(v>>8&255, 10) + "." + strconv.FormatUint(v&255, 10)
}

// mcpURL recognises network and file schemes before path detection. Fetch servers can use
// URL parsers that trim surrounding C0/space, remove tabs and newlines, and accept missing
// slashes or backslashes for special network schemes. Account for those spellings before
// extracting the host; a recognised URL that still cannot be parsed must never become a path.
// Any other scheme of two to sixteen characters followed by "//" is a URL as well.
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
	}
	if len(scheme) < 2 || len(scheme) > 16 || scheme[0] < 'a' || scheme[0] > 'z' ||
		strings.Trim(scheme, "abcdefghijklmnopqrstuvwxyz0123456789+.-") != "" || !strings.HasPrefix(rest, "//") {
		return "", ""
	}
	return scheme + ":" + rest, scheme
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
