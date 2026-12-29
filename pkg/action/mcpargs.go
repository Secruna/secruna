// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/schema"
)

// Limits of the walk over the MCP arguments (guard-classification §3.4, SG-5, SEC-27). The
// argument object is depth 0, so a value at depth maxArgDepth is on the ninth level counted
// with the object, and its JSON pointer has eight tokens. It is read; a deeper one is not and
// marks the Action. Beyond a limit nothing is dropped silently: the Action gets
// paths_unresolved, which every path rule treats as outside every scope (§4.3).
const (
	maxArgDepth       = 8       // nesting below the argument object
	maxArgStrings     = 256     // string values considered
	maxArgStringBytes = 4 << 10 // a longer value is not normalised as a path
	maxSchemeBytes    = 16      // hosts[].scheme of action-v1
)

// s3Host is the host of an s3 URL: the storage service, not the bucket (§7.2).
const s3Host = "s3.amazonaws.com"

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
// maxArgStringBytes is not walked and marks the Action. One without a canonical form, such as
// an object that names a member twice, marks the Action as well: the server may read a value
// that the walk does not see.
func (b *builder) jsonArg(s string) (any, bool) {
	text := strings.TrimFunc(s, isPadding)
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
	if _, err := canon.Transform([]byte(text)); err != nil {
		b.a.PathsUnresolved = true
	}
	return doc, true
}

// arg adds the host of a URL value, or the paths of a file URL and the path of a value that
// looks like a path (§4.1). A URL of a scheme outside the network list gives its host and is
// also taken as the path a file tool would make of it, and so is a path-like value with an
// authority (authority) or the scp form (scpHost). White space around a path does not hide it: a tool may trim it. A
// path-like value longer than maxArgStringBytes is not normalised and marks the Action. A
// pointer longer than arg_pointer holds is cut; the path is kept.
//
// A write verb never hides that a credential file is named: a tool called write_secret may
// read the file its argument names. A path in the scope secrets that the verb makes a write
// is a read as well, so a rule on reads of secrets holds for it (builtin/secrets-read has no
// path_op and holds either way).
func (b *builder) arg(value, key, pointer string, w *argWalk) {
	word, remote := strings.TrimFunc(value, isPadding), ""
	switch raw, scheme := mcpURL(value); scheme {
	case "file":
		if word, remote = b.filePaths(raw); word == "" {
			b.a.PathsUnresolved = true
			return
		}
	case "http", "https", "ws", "wss", "ftp", "ssh", "git":
		host, ok := urlHost(raw, "mcp_argument", false)
		b.argHost(host, ok, scheme)
		return
	case "":
		if !looksLikePath(word) {
			return
		}
		if raw, scheme, ok := authority(word); ok {
			host, ok := urlHost(raw, "mcp_argument", false)
			b.argHost(host, ok, scheme)
		}
		if name, ok := scpHost(word); ok { // beside the authority: neither hides the other
			host, ok := urlHost("ssh://"+name, "mcp_argument", false)
			b.argHost(host, ok, "ssh")
		}
	default:
		host, ok := otherHost(raw, scheme)
		b.argHost(host, ok, scheme)
	}
	if len(value) > maxArgStringBytes {
		b.a.PathsUnresolved = true
		return
	}

	// A write verb in the key or the tool name makes the path a write (§3.4 rule 2), and so
	// does a key that names where something goes.
	op, names := opRead, strings.ToLower(key+" "+b.a.MCP.Tool)
	if toKey(key) {
		op = opWrite
	}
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

// toKey reports whether the last word of an argument key is "to": to, path_to, path-to, pathTo.
func toKey(key string) bool {
	lower := strings.ToLower(key)
	return lower == "to" || strings.HasSuffix(key, "To") || strings.HasSuffix(lower, "_to") || strings.HasSuffix(lower, "-to")
}

// filePaths returns the path of a file URL and, when the URL names a server, the path it gives
// through that server (fileHostPath). Both are "" when the URL has no path that can be read.
func (b *builder) filePaths(raw string) (local, remote string) {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "", ""
	}
	if b.ctx.OS == goosWindows {
		if hasDrive(u.Host) { // file://C:/x
			return u.Host + u.Path, ""
		}
		if hasDrive(u.Path[1:]) { // file:///C:/x
			return u.Path[1:], fileHostPath(u)
		}
	}
	return u.Path, fileHostPath(u)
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

// argHost adds the host of a URL argument under the name scheme, an IPv4 address in its usual
// spelling (plainAddress). A URL without a usable host gives <unknown> and marks the Action.
func (b *builder) argHost(host schema.HostRef, ok bool, scheme string) {
	if !ok || host.Host == unknownName {
		b.a.PathsUnresolved = true
		host = schema.HostRef{Host: unknownName, Source: "mcp_argument"}
	}
	host.Host, host.Scheme = plainAddress(host.Host), scheme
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
		name = s3Host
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

// authority finds the authority in a path-like value that mcpURL does not know: a
// scheme-relative URL (//host/x), a URL of a scheme that action-v1 cannot hold and a URL behind
// a prefix (jdbc:postgresql://host/x, --proxy=http://host/x). It returns the authority as an http
// URL for urlHost, and the scheme, "" when there is none that action-v1 holds. The value may
// still be a path to the tool, so the caller evaluates both. A value that starts with two
// backslashes is a UNC path and gives no host.
func authority(value string) (raw, scheme string, ok bool) {
	before, rest, found := strings.Cut(stripBreaks(value), "//")
	if end := strings.IndexAny(rest, `/\?#`); end >= 0 {
		rest = rest[:end]
	}
	if !found || rest == "" {
		return "", "", false
	}
	if before == "" {
		// A line comment is no URL: a host has no white space.
		return "http://" + rest, "", !strings.ContainsAny(rest, " \t\r\n")
	}
	before, found = strings.CutSuffix(strings.ToLower(before), ":")
	scheme = before[strings.LastIndexFunc(before, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("+-.", r)
	})+1:]
	if !found || len(scheme) < 2 { // docs//x, C://x
		return "", "", false
	}
	// A scheme starts with a letter; this also drops the rest of a character cut above.
	if scheme = strings.TrimLeftFunc(scheme, func(r rune) bool { return r < 'a' || r > 'z' }); len(scheme) > maxSchemeBytes {
		scheme = ""
	}
	if scheme == "s3" {
		rest = s3Host
	}
	return "http://" + rest, scheme, true
}

// scpHost returns the host of user@host:path, the scp form of a git remote, an IPv6 address in brackets. The user and the
// host hold no separator, so an "@" or a colon further on in a path or a URL gives none.
func scpHost(value string) (string, bool) {
	user, rest, _ := strings.Cut(value, "@")
	host, _, ok := strings.Cut(rest, ":")
	if strings.HasPrefix(rest, "[") {
		host, _, ok = strings.Cut(rest, "]:")
		host += "]"
	}
	if !ok || user == "" || host == "" || strings.ContainsAny(user, `/\: `) || strings.ContainsAny(host, `/\ `) {
		return "", false
	}
	return host, true
}

// plainAddress returns the usual spelling of a normalised host that is an IPv4 address in
// another one: an IPv4-mapped IPv6 address, or the numeric forms that inet_aton and URL
// parsers read (one to four decimal, octal or hexadecimal parts, the last of which fills the
// rest of the 32 bits). Any other host is returned as it is.
func plainAddress(host string) string {
	if v6, ok := strings.CutPrefix(host, "["); ok {
		if ip, err := netip.ParseAddr(strings.TrimSuffix(v6, "]")); err == nil && ip.Is4In6() {
			return ip.Unmap().String()
		}
		return host
	}
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return host
	}
	var addr uint64
	for i, part := range parts {
		base, bits := 10, 8
		if hex, ok := strings.CutPrefix(part, "0x"); ok {
			part, base = cmp.Or(hex, "0"), 16
		} else if len(part) > 1 && part[0] == '0' {
			base = 8
		}
		if i == len(parts)-1 {
			bits = 8 * (4 - i)
		}
		n, err := strconv.ParseUint(part, base, bits)
		if err != nil {
			return host
		}
		addr = addr<<bits | n
	}
	return netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)}).String()
}

// isPadding reports whether a URL parser trims r at the ends of a value: C0 controls and space.
func isPadding(r rune) bool { return r <= ' ' }

// stripBreaks removes the tabs and line ends that a URL parser ignores inside a value.
func stripBreaks(s string) string {
	for _, c := range []string{"\t", "\r", "\n"} { // no Replacer: building one costs more than the calls
		s = strings.ReplaceAll(s, c, "")
	}
	return s
}

// mcpURL recognises network and file schemes before path detection. Fetch servers can use
// URL parsers that trim surrounding C0/space, remove tabs and newlines, and accept missing
// slashes or backslashes for special network schemes. Account for those spellings before
// extracting the host; a recognised URL that still cannot be parsed must never become a path.
// Any other scheme of two to sixteen characters followed by "//" is a URL as well.
func mcpURL(value string) (string, string) {
	raw := stripBreaks(strings.TrimFunc(value, isPadding))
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
	if len(scheme) < 2 || len(scheme) > maxSchemeBytes || scheme[0] < 'a' || scheme[0] > 'z' ||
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
