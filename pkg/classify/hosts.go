// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// HostUnknown is the host of a network segment whose destination is not
// visible in its words (guard-classification §7.2, PR-21).
const HostUnknown = "<unknown>"

// Sources of a HostRef (the enumeration of host_ref in secruna.action/v1).
const (
	SourceURL             = "url"
	SourceArgument        = "argument"
	SourceGitRemote       = "git_remote"
	SourceSSHTarget       = "ssh_target"
	SourceRegistryDefault = "registry_default"
	SourceTool            = "tool"
)

// maxGitConfig is the cap of guard-classification §5 on a git config.
const maxGitConfig = 256 << 10

// HostRef is one network destination of a segment (§7).
type HostRef struct {
	Host   string // normalised (§7.1), or HostUnknown
	Scheme string // lower case; empty when not known
	Port   int    // 0 when not known
	Source string // one of the Source constants; empty for HostUnknown
}

// GitInfo is what the git_remote rule needs of the repository the command
// runs in. The package reads no file: the caller passes the text.
type GitInfo struct {
	Config string // the text of the repository's config file; empty when there is none
	Branch string // the current branch; empty for a detached HEAD
}

// NormaliseHost returns host in the form of §7.1: lower case, the IDNA
// A-label of each label, without one trailing dot, an IPv6 address in
// brackets. Anything that is not an address or a name of well-formed labels
// gives HostUnknown and false. The IDNA conversion is this package's own
// (golang.org/x/net is not a dependency, and the linter keeps every network
// package out of pkg/classify): the mapping of idnaMap, then Punycode
// (RFC 3492). A name with a character idnaMap does not hold is unknown,
// never a guessed A-label.
func NormaliseHost(host string) (string, bool) {
	if len(host) > 4*253 {
		return HostUnknown, false
	}
	h, ok := idnaMap(host)
	if !ok {
		return HostUnknown, false
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
		if ip, err := netip.ParseAddr(h); err != nil || !ip.Is6() {
			return HostUnknown, false
		}
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Is6() {
			return "[" + ip.WithZone("").String() + "]", true
		}
		return ip.String(), true
	}
	labels := strings.Split(h, ".")
	for i, label := range labels {
		if labels[i], ok = aLabel(label); !ok || len(labels[i]) > 63 {
			return HostUnknown, false
		}
	}
	if h = strings.Join(labels, "."); len(h) > 253 {
		return HostUnknown, false
	}
	return h, true
}

// idnaMap applies the part of the UTS #46 mapping of the IDNA Lookup profile
// (non-transitional) that this package holds: upper to lower case, the
// full-width forms of ASCII to ASCII, the ideographic full stops to ".". A
// character outside ASCII must then be a lower-case letter of the scripts of
// idnaLetter, which the mapping keeps as it is. Any other character (one the
// mapping changes otherwise, a combining mark that needs NFC, a joiner, a
// right-to-left letter that needs the bidi rule) gives false.
func idnaMap(s string) (string, bool) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == 0x3002 || r == 0xff0e || r == 0xff61:
			r = '.'
		case r >= 0xff01 && r <= 0xff5e:
			r = unicode.ToLower(r - 0xfee0)
		case r == 0x1e9e: // capital sharp s maps to "ss", not to its lower case
			return "", false
		case r >= utf8.RuneSelf:
			if r = unicode.ToLower(r); !idnaLetter(r) {
				return "", false // also a capital whose lower case is ASCII (U+0130, U+212A)
			}
		default:
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
	}
	return b.String(), true
}

// idnaLetter reports whether r is a lower-case letter outside ASCII that
// UTS #46 keeps as it is: Latin-1 and Latin Extended-A (without the ligature
// ij, the middle-dot l and the n with apostrophe), Greek, Cyrillic, kana,
// CJK unified ideographs and Hangul syllables.
func idnaLetter(r rune) bool {
	switch {
	case r >= 0xdf && r <= 0xff:
		return r != 0xf7
	case r >= 0x100 && r <= 0x17e:
		return unicode.IsLower(r) && r != 0x133 && r != 0x140 && r != 0x149
	}
	return r >= 0x3ac && r <= 0x3ce || r >= 0x430 && r <= 0x45f || r >= 0x3041 && r <= 0x3096 ||
		r >= 0x30a1 && r <= 0x30fa || r == 0x30fc || r >= 0x4e00 && r <= 0x9fff || r >= 0xac00 && r <= 0xd7a3
}

// aLabel checks one mapped label and returns its A-label: letters, digits
// and "-", not at either end, not "--" in the third and fourth place (except
// an ASCII label "xn--…", kept as it is); a label outside ASCII is
// "xn--" and its Punycode.
func aLabel(label string) (string, bool) {
	runes := []rune(label)
	n := len(runes)
	if n == 0 || runes[0] == '-' || runes[n-1] == '-' || n > 3 && runes[2] == '-' && runes[3] == '-' && !strings.HasPrefix(label, "xn--") {
		return "", false
	}
	if len(label) == n {
		return label, strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
	}
	if n > 3 && runes[2] == '-' && runes[3] == '-' {
		return "", false
	}
	for _, r := range runes {
		if r < utf8.RuneSelf && !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", r) {
			return "", false
		}
	}
	return "xn--" + punycode(runes), true
}

// punycode is the encoding of RFC 3492 §6.3 of a label with a character
// outside ASCII. The label has at most 4*253 bytes, so no step overflows.
func punycode(label []rune) string {
	const base, tMin, tMax = 36, 1, 26
	const digits = "abcdefghijklmnopqrstuvwxyz0123456789"
	var out []byte
	for _, r := range label {
		if r < utf8.RuneSelf {
			out = utf8.AppendRune(out, r)
		}
	}
	b := len(out)
	if b > 0 {
		out = append(out, '-')
	}
	digit := func(d int) byte { return digits[d] }
	n, delta, bias := rune(128), 0, 72
	for h := b; h < len(label); n++ {
		m := rune(unicode.MaxRune + 1)
		for _, r := range label {
			if r >= n && r < m {
				m = r
			}
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range label {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tMin), tMax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			bias = adapt(delta, h+1, h == b)
			delta = 0
			h++
		}
		delta++
	}
	return string(out)
}

// adapt is the bias adaptation of RFC 3492 §6.1.
func adapt(delta, points int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > (36-1)*26/2 {
		delta /= 36 - 1
		k += 36
	}
	return k + 36*delta/(delta+38)
}

// urlArg is a URL argument of a segment: its host and its path.
type urlArg struct {
	ref  HostRef
	path string
}

// urlScheme reports whether scheme is one of url_args and gives the default
// port of §7.1; 0 when the design names none.
func urlScheme(scheme string) (port int, ok bool) {
	switch scheme {
	case "https":
		return 443, true
	case "http":
		return 80, true
	case "ssh":
		return 22, true
	case "git":
		return 9418, true
	case "ftp", "ws", "wss", "s3":
		return 0, true
	}
	return 0, false
}

// parseURL reads word as an absolute URL of a url_args scheme. isURL says
// that word has such a scheme; a URL whose host or port cannot be read then
// has the host HostUnknown.
func parseURL(word, source string) (u urlArg, isURL bool) {
	scheme, rest, found := strings.Cut(word, "://")
	scheme = strings.ToLower(scheme)
	port, ok := urlScheme(scheme)
	if !found || !ok {
		return u, false
	}
	u.ref = HostRef{Host: HostUnknown}
	parsed, err := url.Parse(scheme + "://" + rest)
	if err != nil {
		return u, true
	}
	u.path = parsed.Path
	if strings.HasSuffix(parsed.Host, ":") {
		return u, true // an explicit, empty port is not the scheme default
	}
	host := parsed.Hostname()
	if scheme == "s3" {
		host = "s3.amazonaws.com"
	}
	if p := parsed.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return u, true
		}
	}
	if h, ok := NormaliseHost(host); ok {
		u.ref = HostRef{Host: h, Scheme: scheme, Port: port, Source: source}
	}
	return u, true
}

// urlWords returns the URL arguments among words: a word that is a URL of a
// url_args scheme, or the value of an option written "--name=URL".
func urlWords(words []string) (urls []urlArg) {
	for _, w := range words {
		if name, v, ok := strings.Cut(w, "="); ok && strings.HasPrefix(name, "-") {
			w = v
		}
		if u, ok := parseURL(w, SourceURL); ok {
			urls = append(urls, u)
		}
	}
	return urls
}

// hostPort reads the value of an argument: "host", "host:port",
// "[v6]:port" or a URL.
func hostPort(s string) HostRef {
	if u, ok := parseURL(s, SourceArgument); ok {
		return u.ref
	}
	host, port := s, 0
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.HasSuffix(s, "]") && strings.Count(s, ":") == 1 || i > 0 && s[i-1] == ']' {
		var err error
		if port, err = strconv.Atoi(s[i+1:]); err != nil || port < 1 || port > 65535 {
			return HostRef{Host: HostUnknown}
		}
		host = s[:i]
	}
	h, ok := NormaliseHost(host)
	if !ok {
		return HostRef{Host: HostUnknown}
	}
	return HostRef{Host: h, Port: port, Source: SourceArgument}
}

// sshHost reads "[user@]host[:path]" of ssh, sftp, scp, rsync and git, or
// a URL. ok is false when word has no host part: scp needs the colon.
func sshHost(word, source string, needColon bool, port int) (HostRef, bool) {
	if u, isURL := parseURL(word, source); isURL || strings.Contains(word, "://") {
		u.ref.Host = cmpOr(u.ref.Host, HostUnknown) // a URL of another scheme has no host this rule can name
		return u.ref, true
	}
	head, _, _ := strings.Cut(word, "/")
	host := word[strings.LastIndexByte(head, '@')+1:]
	switch i := strings.Index(host, "]:"); {
	case strings.HasPrefix(host, "[") && i > 0:
		host = host[:i+1]
	case strings.HasPrefix(host, "["), needColon && (!strings.Contains(head, ":") || strings.IndexByte(host, ':') < 2):
		return HostRef{}, false // a local path, or one letter before the colon: a Windows drive
	default:
		if _, err := netip.ParseAddr(host); err != nil {
			host, _, _ = strings.Cut(host, ":")
		}
	}
	h, ok := NormaliseHost(host)
	if !ok {
		return HostRef{Host: HostUnknown}, true
	}
	return HostRef{Host: h, Scheme: "ssh", Port: port, Source: source}, true
}

// optionValues returns the values of the options (alternatives separated by
// "|") in args, in order: the next word, or the text after "=". A missing
// value is retained as empty so a caller cannot mistake it for an absent option.
func optionValues(args []string, names string) (values []string) {
	for i, w := range args {
		for name := range strings.SplitSeq(names, "|") {
			if v, ok := strings.CutPrefix(w, name+"="); ok && name != "" {
				values = append(values, v)
			} else if w == name {
				value := ""
				if i+1 < len(args) {
					value = args[i+1]
				}
				values = append(values, value)
			}
		}
	}
	return values
}

// lastOptionValue returns the last value of optionValues: the one a program
// that takes the option once uses.
func lastOptionValue(args []string, names string) (value string, found bool) {
	if values := optionValues(args, names); len(values) > 0 {
		return values[len(values)-1], true
	}
	return "", false
}

// segmentHosts applies the hosts rule of entry e (§7.2) to the words of a
// segment. args are all words after the program; p is their parsed view.
func segmentHosts(e *entryRow, p *parsed, args []string, cwd string, git GitInfo) (refs []HostRef) {
	add := func(r HostRef) {
		if !slices.Contains(refs, r) {
			refs = append(refs, r)
		}
	}
	first := word0(p.args)
	rule, _ := e.Hosts.(string)
	fields, _ := e.Hosts.(map[string]any)
	str := func(key string) string { s, _ := fields[key].(string); return s }
	switch {
	case rule == "url_args":
		for _, u := range urlWords(p.rest) {
			add(u.ref)
		}
	case rule == "git_remote":
		push := slices.Contains(p.sub, "push")
		all := slices.ContainsFunc(p.opts, func(o option) bool { return o.name == "--all" || o.name == "--multiple" })
		switch {
		case word0(p.sub) == "submodule": // the remotes are those of .gitmodules: only a URL word is visible
			for _, w := range p.args {
				if strings.Contains(w, ":") {
					add(remoteURLHost(w))
				}
			}
		case all && !push: // fetch --all: every remote, so no single host
		default:
			for _, r := range gitRemoteHosts(first, push, cwd, git) {
				add(r)
			}
		}
	case rule == "ssh_target":
		port := 22
		if v, ok := lastOptionValue(args, "-p"); ok {
			port, _ = strconv.Atoi(v)
		}
		if r, ok := sshHost(first, SourceSSHTarget, false, port); ok && first != "" && port > 0 && port <= 65535 {
			add(r)
		}
	case rule == "scp_targets":
		for _, w := range p.args {
			if r, ok := sshHost(w, SourceSSHTarget, true, 22); ok {
				add(r)
			}
		}
	case rule == "first_host_arg":
		add(firstHostArg(p.args))
	case rule == "image_registry":
		add(imageRegistry(first))
	case strings.HasPrefix(rule, "option:"):
		for _, v := range optionValues(args, strings.TrimPrefix(rule, "option:")) {
			add(hostPort(v))
		}
	case str("service") != "" || str("suffix") != "":
		host := str("service")
		if host == "" && len(p.sub) > 0 {
			host = p.sub[0] + str("suffix") // service_from_word: the first sub-command word
		}
		// The two options that point a service CLI at another host.
		given := optionValues(args, "--hostname|--endpoint-url")
		for _, v := range given {
			add(hostPort(v))
		}
		if h, ok := NormaliseHost(host); ok && len(given) == 0 {
			add(HostRef{Host: h, Source: SourceTool})
		}
	case str("registry") != "":
		given := optionValues(args, str("option"))
		for _, v := range given {
			add(hostPort(v))
		}
		if h, ok := NormaliseHost(str("registry")); ok && len(given) == 0 {
			add(HostRef{Host: h, Source: SourceRegistryDefault})
		}
	}
	return refs
}

// firstHostArg is the first word that is not an option (dig, ping, nc); a
// number is a port, not a host. A second word that is a number is the port.
func firstHostArg(args []string) HostRef {
	if len(args) == 0 {
		return HostRef{Host: HostUnknown}
	}
	if _, err := strconv.Atoi(args[0]); err == nil {
		return HostRef{Host: HostUnknown}
	}
	r := hostPort(args[0])
	if len(args) > 1 && r.Port == 0 && r.Host != HostUnknown {
		if port, err := strconv.Atoi(args[1]); err == nil && port > 0 && port < 65536 {
			r.Port = port
		}
	}
	return r
}

// imageRegistry is the registry of an image reference: the part before the
// first "/" when it has a "." or a ":" or is localhost, else Docker Hub.
func imageRegistry(image string) HostRef {
	head, _, slash := strings.Cut(image, "/")
	switch {
	case image == "" || strings.ContainsAny(image, "$`"):
		return HostRef{Host: HostUnknown}
	case slash && (strings.ContainsAny(head, ".:") || head == "localhost"):
		return hostPort(head)
	}
	return HostRef{Host: "registry-1.docker.io", Source: SourceRegistryDefault}
}

// gitRemoteHosts is the git_remote rule: word is a URL, an scp-form address
// or the name of a remote; without a word the remote is the upstream of the
// current branch, else origin. A remote is resolved through git.Config: a
// key git reads once takes its last value; a push goes to every pushurl, or
// to every url when there is none; a fetch uses the first url. With a cwd
// option (git -C) the config of the caller is that of another repository,
// and a config that includes another file may redefine the remote, so a
// named remote is then unknown.
func gitRemoteHosts(word string, push bool, cwd string, git GitInfo) []HostRef {
	unknown := []HostRef{{Host: HostUnknown}}
	if strings.Contains(word, ":") { // a URL or [user@]host:path
		return []HostRef{remoteURLHost(word)}
	}
	if strings.ContainsAny(word, "/.$`") || cwd != "" || git.Config == "" || len(git.Config) > maxGitConfig {
		return unknown // a local path, an expansion, or no config to resolve the name
	}
	values, rewrites, includes := readGitConfig(git.Config)
	if includes {
		return unknown
	}
	last := func(key string) string {
		v := values[key]
		if len(v) == 0 {
			return ""
		}
		return v[len(v)-1]
	}
	name := word
	if name == "" && push {
		name = cmpOr(last("branch."+git.Branch+".pushremote"), last("remote..pushdefault"))
	}
	name = cmpOr(name, last("branch."+git.Branch+".remote"), "origin")
	raws := values["remote."+name+".url"]
	if pushURLs := values["remote."+name+".pushurl"]; push && len(pushURLs) > 0 {
		raws = pushURLs
	} else if !push && len(raws) > 1 {
		raws = raws[:1]
	}
	if len(raws) == 0 {
		return unknown
	}
	refs := make([]HostRef, 0, len(raws))
	for _, raw := range raws {
		best := [2]string{}
		for _, rw := range rewrites { // [url "<base>"] insteadOf = <prefix>, the longest prefix first
			if strings.HasPrefix(raw, rw[1]) && len(rw[1]) > len(best[1]) {
				best = rw
			}
		}
		refs = append(refs, remoteURLHost(best[0]+raw[len(best[1]):]))
	}
	return refs
}

func cmpOr(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// remoteURLHost reads a remote URL: a URL of a url_args scheme, or the scp
// form, which is ssh. A URL of another scheme and a local path are unknown.
func remoteURLHost(raw string) HostRef {
	if r, ok := sshHost(raw, SourceGitRemote, true, 22); ok {
		return r
	}
	return HostRef{Host: HostUnknown}
}

// readGitConfig is a line reader of the git config format for the values
// the git_remote rule needs: "section.subsection.key" → every value in file
// order, the insteadOf rewrites as {base, prefix}, and whether the config
// has an include or includeIf section. Continuation lines, quotes inside a
// value and comments after a value are not handled.
func readGitConfig(config string) (values map[string][]string, rewrites [][2]string, includes bool) {
	values = map[string][]string{}
	section := ""
	for line := range strings.SplitSeq(config, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name, sub, _ := strings.Cut(line[1:len(line)-1], " ")
			name = strings.ToLower(strings.TrimSpace(name))
			includes = includes || name == "include" || name == "includeif"
			section = name + "." + strings.Trim(strings.TrimSpace(sub), `"`) + "."
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.Trim(strings.TrimSpace(value), `"`)
		if !ok || section == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(section, "url.") && (key == "insteadof" || key == "pushinsteadof") && value != "" {
			rewrites = append(rewrites, [2]string{strings.TrimSuffix(strings.TrimPrefix(section, "url."), "."), value})
		}
		values[section+key] = append(values[section+key], value)
	}
	return values, rewrites, includes
}
