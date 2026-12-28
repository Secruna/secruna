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
// a URL. For the programs of SourceSSHTarget a URL may also be sftp:// or
// scp://, which are ssh, or rsync://. port is the one to use when a word or
// such a URL gives none. ok is false when word has no host part: scp needs
// the colon.
func sshHost(word, source string, needColon bool, port int) (HostRef, bool) {
	if scheme, rest, found := strings.Cut(word, "://"); found && source == SourceSSHTarget {
		scheme = strings.ToLower(scheme)
		if scheme == "sftp" || scheme == "scp" || scheme == "rsync" {
			u, _ := parseURL("ftp://"+rest, source) // a scheme without a default port: 0 is "none given"
			if u.ref.Host == HostUnknown {
				return u.ref, true
			}
			if u.ref.Scheme = "ssh"; scheme == "rsync" {
				u.ref.Scheme = scheme
			}
			if u.ref.Port == 0 {
				u.ref.Port = port
			}
			return u.ref, true
		}
	}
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
		if _, err := netip.ParseAddr(host); needColon || err != nil { // scp and rsync end the host at the first colon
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
// "|") in args, in order: the next word, the text after "=", or an attached
// short-option value (-p2222, -iURL). A missing
// value is retained as empty so a caller cannot mistake it for an absent option.
func optionValues(args []string, names string) (values []string) {
	for i, w := range args {
		for name := range strings.SplitSeq(names, "|") {
			if v, ok := strings.CutPrefix(w, name+"="); ok && name != "" {
				values = append(values, v)
			} else if len(name) == 2 && name[0] == '-' && strings.HasPrefix(w, name) && len(w) > 2 {
				values = append(values, w[2:])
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

// Options that take a value, of programs for which the table declares none.
const (
	gitRemoteValued = "-o|--push-option|--server-option|--receive-pack|--exec|--upload-pack|--repo|--depth|--deepen|-j|--jobs|" +
		"--refmap|--negotiation-tip|--shallow-since|--shallow-exclude|--filter|-s|--strategy|-X|--strategy-option|--cleanup|--sort"
	scpValued   = "-c|-D|-F|-i|-J|-l|-o|-P|-S|-X"
	sftpValued  = "-B|-b|-c|-D|-F|-i|-J|-l|-o|-P|-R|-S|-s|-X"
	rsyncValued = "-e|--rsh|--port"
	imageValued = "-t|--tag|-f|--file|--format|--builder|--platform|--annotation|--metadata-file|--progress|" +
		"--creds|--authfile|--cert-dir|--digestfile|--arch|--os|--variant"
)

// readWords splits words into options and operands. valued names the options
// that take a value, separated by "|": such a value is not an operand.
func readWords(words []string, valued string) (opts []option, operands []string) {
	names := strings.Split(valued, "|")
	takes := func(name string) bool { return slices.Contains(names, name) }
	for len(words) > 0 {
		w := words[0]
		switch {
		case w == "--":
			return opts, append(operands, words[1:]...)
		case len(w) < 2 || w[0] != '-':
			operands, words = append(operands, w), words[1:]
		default:
			o, used := splitOption(words, takes)
			opts, words = append(opts, o), words[used:]
		}
	}
	return opts, operands
}

// lastOption returns the value of the last of opts with one of names; a
// missing value is empty.
func lastOption(opts []option, names ...string) (value string, found bool) {
	for _, o := range opts {
		if slices.Contains(names, o.name) {
			value, found = o.value, true
		}
	}
	return value, found
}

// optionPort is the port that the last option name gives, or port without
// one. ok is false when the value is missing or is not a port.
func optionPort(opts []option, name string, port int) (p int, ok bool) {
	v, found := lastOption(opts, name)
	if !found {
		return port, true
	}
	p, err := strconv.Atoi(v)
	return p, err == nil && p > 0 && p <= 65535
}

// rsyncHosts reads the remote operands of rsync. "host::module" and rsync://
// name a daemon, on --port or 873. With -e the remote shell carries both
// "host:path" and "host::module", on a port that is not known.
func rsyncHosts(args, operands []string) (refs []HostRef) {
	opts, _ := readWords(args, rsyncValued)
	_, shell := lastOption(opts, "-e", "--rsh")
	daemonPort, portOK := optionPort(opts, "--port", 873)
	for _, w := range operands {
		at := strings.IndexByte(w, ':')
		if i := strings.Index(w, "]:"); i >= 0 {
			at = i + 1
		}
		isURL := strings.Contains(w, "://")
		daemon := isURL || at >= 0 && strings.HasPrefix(w[at:], "::") && !shell
		port := 22
		switch {
		case daemon:
			port = daemonPort
		case shell:
			port = 0
		}
		r, ok := sshHost(w, SourceSSHTarget, true, port)
		switch {
		case !ok:
			continue
		case daemon && !portOK:
			r = HostRef{Host: HostUnknown}
		case daemon && !isURL && r.Host != HostUnknown:
			r.Scheme = "rsync"
		}
		refs = append(refs, r)
	}
	return refs
}

// segmentHosts applies the hosts rule of entry e (§7.2) to the words of a
// segment. args are all words after the program; p is their parsed view.
func segmentHosts(e *entryRow, p *parsed, args []string, program, cwd string, git GitInfo) (refs []HostRef) {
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
		for _, w := range p.args {
			if _, isURL := parseURL(w, SourceURL); isURL {
				continue
			}
			if r, ok := sshHost(w, SourceGitRemote, true, 22); ok && program == "git" { // git clone [user@]host:path
				add(r)
			} else if strings.ContainsAny(w, "$`") { // a destination the shell fills in is not visible (PR-21)
				add(HostRef{Host: HostUnknown})
			}
		}
		if program == "curl" { // --url takes a URL; one that cannot be read is a destination all the same
			for _, v := range optionValues(args, "--url") {
				if _, isURL := parseURL(v, SourceURL); !isURL {
					add(HostRef{Host: HostUnknown})
				}
			}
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
			opts, operands := readWords(p.rest, gitRemoteValued)
			remote := word0(operands)
			if remote == "" && push {
				remote, _ = lastOption(opts, "--repo")
			}
			for _, r := range gitRemoteHosts(remote, push, cwd, git) {
				add(r)
			}
		}
	case rule == "ssh_target" && program == "sftp": // the port is -P; -p keeps file times
		opts, operands := readWords(args, sftpValued)
		port, portOK := optionPort(opts, "-P", 22)
		if r, ok := sshHost(word0(operands), SourceSSHTarget, false, port); ok && portOK && len(operands) > 0 {
			add(r)
		}
	case rule == "ssh_target":
		port := 22
		if v, ok := lastOptionValue(args, "-p"); ok {
			port, _ = strconv.Atoi(v)
		}
		if r, ok := sshHost(first, SourceSSHTarget, false, port); ok && first != "" && port > 0 && port <= 65535 {
			add(r)
		}
	case rule == "scp_targets" && program == "rsync":
		for _, r := range rsyncHosts(args, p.args) {
			add(r)
		}
	case rule == "scp_targets":
		opts, _ := readWords(args, scpValued)
		port, portOK := optionPort(opts, "-P", 22)
		for _, w := range p.args {
			if r, ok := sshHost(w, SourceSSHTarget, true, port); ok && portOK {
				add(r)
			}
		}
	case rule == "first_host_arg" && program == "ping":
		add(pingHost(p.args))
	case rule == "first_host_arg" && program == "dig":
		for _, r := range digHosts(p.args) {
			add(r)
		}
	case rule == "first_host_arg" && program == "socat":
		for _, r := range socatHosts(args) {
			add(r)
		}
	case rule == "first_host_arg":
		add(firstHostArg(p.args))
	case rule == "image_registry":
		opts, images := readWords(p.rest, imageValued)
		for _, o := range opts {
			if o.name == "-t" || o.name == "--tag" { // buildx imagetools create: the image it pushes
				add(imageRegistry(o.value))
			}
		}
		for _, image := range images {
			add(imageRegistry(image))
		}
	case strings.HasPrefix(rule, "option:"):
		for _, v := range optionValues(args, strings.TrimPrefix(rule, "option:")) {
			add(hostPort(v))
		}
	case str("service") != "" || str("suffix") != "":
		host := str("service")
		if host == "" && len(p.sub) > 0 {
			host = p.sub[0] + str("suffix") // service_from_word: the first sub-command word
		}
		// Overrides belong to particular commands: for example, an az VM's
		// --hostname names the VM, not the API destination.
		var given []string
		switch {
		case program == "gh" && word0(p.sub) == "api":
			given = optionValues(args, "--hostname")
		case program == "aws":
			given = optionValues(args, "--endpoint-url")
		}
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

// envOverrides returns the environment variables that point program at
// another registry or host than its default. A name with EXTRA adds an
// index; the others replace the default.
func envOverrides(program string) []string {
	switch program {
	case "npm", "pnpm":
		return []string{"NPM_CONFIG_REGISTRY", "npm_config_registry"}
	case "yarn":
		return []string{"NPM_CONFIG_REGISTRY", "npm_config_registry", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER"}
	case "pip", "pip3":
		return []string{"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"}
	case "uv":
		return []string{"UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL"}
	case "gh":
		return []string{"GH_HOST"}
	case "aws":
		return []string{"AWS_ENDPOINT_URL"}
	}
	return nil
}

// envHosts applies the envOverrides of e's program: a NAME=value prefix of
// the segment, or a NAME=value word of a wrapper before the program (env),
// replaces the registry_default or tool host of refs. A host given by an
// option already replaced the default and takes precedence, as it does for
// these programs. A value that is not a host is HostUnknown.
func envHosts(refs []HostRef, e *Effective) []HostRef {
	names := envOverrides(e.Program)
	isDefault := func(r HostRef) bool { return r.Source == SourceRegistryDefault || r.Source == SourceTool }
	if len(names) == 0 || !slices.ContainsFunc(refs, isDefault) {
		return refs
	}
	words := make([]string, 0, len(e.Source.Assigns))
	for _, as := range e.Source.Assigns {
		words = append(words, as.Name+"="+as.Value)
	}
	if n := len(e.Source.Args) - len(e.Args); n > 0 && e.Source.Program != e.Program {
		words = append(words, e.Source.Args[:n]...)
	}
	var given []HostRef
	replace := false
	for _, w := range words {
		if name, value, ok := strings.Cut(w, "="); ok && slices.Contains(names, name) {
			given = append(given, hostPort(value))
			replace = replace || !strings.Contains(name, "EXTRA")
		}
	}
	if replace {
		refs = slices.DeleteFunc(slices.Clone(refs), isDefault)
	}
	for _, r := range given {
		if !slices.Contains(refs, r) {
			refs = append(refs, r)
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

// pingHost is the one operand of ping. An option whose letter takes a value
// on one system and none on another (-b, -t), any other option not named
// here and a list of hops give HostUnknown.
func pingHost(args []string) HostRef {
	const flags, valued = "46ADRUadfnoqv", "GIMSWcgilmps"
	var operands []string
	for i := 0; i < len(args); i++ {
		w := args[i]
		if len(w) < 2 || w[0] != '-' {
			operands = append(operands, w)
			continue
		}
		rest := strings.TrimLeft(w[1:], flags)
		switch {
		case rest == "":
		case !strings.Contains(valued, rest[:1]):
			return HostRef{Host: HostUnknown}
		case len(rest) == 1: // the value is the next word
			i++
		}
	}
	if len(operands) != 1 {
		return HostRef{Host: HostUnknown}
	}
	return firstHostArg(operands)
}

// digHosts are the servers that dig asks ("@server", in any place) and the
// name it looks up: the servers of that name's zone see the query as well.
func digHosts(args []string) (refs []HostRef) {
	var words []string
	for _, w := range args {
		if server, ok := strings.CutPrefix(w, "@"); ok {
			refs = append(refs, hostPort(server))
		} else {
			words = append(words, w)
		}
	}
	if len(refs) > 0 && len(words) == 0 {
		return refs
	}
	return append(refs, firstHostArg(words))
}

// socatHosts reads the addresses of socat, "TYPE:host:port,option…". A
// standard stream has no host; every type that is not named here (a
// listener, a program, a proxy) and a dual address ("a!!b") are HostUnknown.
func socatHosts(args []string) (refs []HostRef) {
	_, addresses := readWords(args, "-b|-t|-T")
	for _, w := range addresses {
		address, _, _ := strings.Cut(w, ",")
		kind, target, _ := strings.Cut(address, ":")
		ref := HostRef{Host: HostUnknown}
		switch kind = strings.ToUpper(kind); kind {
		case "-", "STDIO", "STDIN", "STDOUT", "STDERR":
			if !strings.Contains(w, "!!") {
				continue
			}
		case "TCP", "TCP4", "TCP6", "TCP-CONNECT", "TCP4-CONNECT", "TCP6-CONNECT", "OPENSSL", "OPENSSL-CONNECT", "SSL",
			"UDP", "UDP4", "UDP6", "UDP-CONNECT", "UDP4-CONNECT", "UDP6-CONNECT",
			"UDP-SENDTO", "UDP4-SENDTO", "UDP6-SENDTO", "UDP-DATAGRAM", "UDP4-DATAGRAM", "UDP6-DATAGRAM":
			if !strings.Contains(w, "!!") {
				ref = hostPort(target)
			}
		}
		refs = append(refs, ref)
	}
	return refs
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
// to every url when there is none; a fetch uses the first url. The rewrites
// of the config apply to a URL word too. With a cwd option (git -C) the
// config of the caller is that of another repository, so a named remote is
// then unknown. A config that git refuses, or that another file may
// override, gives no host at all.
func gitRemoteHosts(word string, push bool, cwd string, git GitInfo) []HostRef {
	unknown := []HostRef{{Host: HostUnknown}}
	isURL := strings.Contains(word, ":") // a URL or [user@]host:path
	if cwd != "" || git.Config == "" {
		if isURL {
			return []HostRef{remoteURLHost(word)}
		}
		return unknown // no config to resolve the name
	}
	if len(git.Config) > maxGitConfig || !isURL && strings.ContainsAny(word, "$`") {
		return unknown
	}
	c, ok := readGitConfig(git.Config)
	if !ok || c.partial() {
		return unknown
	}
	raws, pushURLs := []string{word}, []string(nil)
	if !isURL {
		name := word
		if name == "" && push {
			name = cmpOr(c.last("branch."+git.Branch+".pushremote"), c.last("remote.pushdefault"))
		}
		name = cmpOr(name, c.last("branch."+git.Branch+".remote"), "origin")
		raws, pushURLs = c.values["remote."+name+".url"], c.values["remote."+name+".pushurl"]
	}
	if push && len(pushURLs) == 0 { // pushInsteadOf makes push URLs of the url values it matches
		for _, raw := range raws {
			if u := rewriteURL(raw, c.pushInsteadOf); u != raw {
				pushURLs = append(pushURLs, u)
			}
		}
		if len(pushURLs) > 0 {
			return remoteURLHosts(pushURLs, nil)
		}
	}
	switch {
	case push && len(pushURLs) > 0:
		raws = pushURLs
	case !push && len(raws) > 1:
		raws = raws[:1]
	}
	if len(raws) == 0 { // no such remote, or a local path
		return unknown
	}
	return remoteURLHosts(raws, c.insteadOf)
}

// remoteURLHosts returns the host of each remote URL after the rewrites.
func remoteURLHosts(raws []string, rewrites [][2]string) []HostRef {
	refs := make([]HostRef, 0, len(raws))
	for _, raw := range raws {
		refs = append(refs, remoteURLHost(rewriteURL(raw, rewrites)))
	}
	return refs
}

// rewriteURL applies [url "<base>"] insteadOf = <prefix>, held as
// {base, prefix}: the longest prefix of raw is replaced by its base.
func rewriteURL(raw string, rewrites [][2]string) string {
	best := [2]string{}
	for _, rw := range rewrites {
		if strings.HasPrefix(raw, rw[1]) && len(rw[1]) > len(best[1]) {
			best = rw
		}
	}
	return best[0] + raw[len(best[1]):]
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

// gitConfig is what the git_remote rule needs of a git config file.
type gitConfig struct {
	// values holds every value in file order by "section.subsection.key" or
	// "section.key"; section and key are lower case.
	values map[string][]string
	// insteadOf and pushInsteadOf are the URL rewrites as {base, prefix}.
	insteadOf, pushInsteadOf [][2]string
	includes                 bool // the file has an include or includeIf section
}

// last is the value git uses for a key it reads once; empty without one.
func (c *gitConfig) last(key string) string {
	v := c.values[key]
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}

// partial reports whether git reads another file with this one: an included
// file, or the config of the work tree.
func (c *gitConfig) partial() bool {
	const worktree = "extensions.worktreeconfig"
	return c.includes || len(c.values[worktree]) > 0 && !strings.EqualFold(c.last(worktree), "false")
}

// readGitConfig reads the text of a git config file by the syntax of
// git-config(1). ok is false, and the result empty, for a text that git
// refuses. A key without "=" has an empty value.
func readGitConfig(config string) (c gitConfig, ok bool) {
	c.values = map[string][]string{}
	section, base := "", "" // base is the subsection of a url section
	rest := strings.TrimPrefix(strings.ReplaceAll(config, "\r\n", "\n"), "\ufeff")
	for {
		rest = strings.TrimLeft(rest, " \t\r\n\v\f")
		if rest == "" {
			return c, true
		}
		switch rest[0] {
		case '#', ';':
			_, rest, _ = strings.Cut(rest, "\n")
			continue
		case '[':
			var name, sub string
			if name, sub, rest, ok = gitSection(rest[1:]); !ok {
				return gitConfig{}, false
			}
			c.includes = c.includes || name == "include" || name == "includeif"
			if section = name + "."; sub != "" {
				section += sub + "."
			}
			base = ""
			if b, isURL := strings.CutPrefix(section, "url."); isURL { // also [url.base]
				base = strings.TrimSuffix(b, ".")
			}
			continue
		}
		n := len(rest) - len(strings.TrimLeft(rest, gitNameChars))
		if n == 0 || section == "" {
			return gitConfig{}, false
		}
		key, value := strings.ToLower(rest[:n]), ""
		rest = strings.TrimLeft(rest[n:], " \t")
		switch {
		case strings.HasPrefix(rest, "="):
			if value, rest, ok = gitValue(rest[1:]); !ok {
				return gitConfig{}, false
			}
		case rest != "" && rest[0] != '\n':
			return gitConfig{}, false
		}
		switch {
		case base != "" && value != "" && key == "insteadof":
			c.insteadOf = append(c.insteadOf, [2]string{base, value})
		case base != "" && value != "" && key == "pushinsteadof":
			c.pushInsteadOf = append(c.pushInsteadOf, [2]string{base, value})
		}
		c.values[section+key] = append(c.values[section+key], value)
	}
}

// gitNameChars are the characters of a key and, with ".", of a section.
const gitNameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"

// gitSection reads a section header after its "[": [name], [name.sub] or
// [name "sub"]. The first two are lower-cased; sub is kept, and a backslash
// in it stands for the character that follows.
func gitSection(s string) (name, sub, rest string, ok bool) {
	n := len(s) - len(strings.TrimLeft(s, gitNameChars+"."))
	name, rest = strings.ToLower(s[:n]), strings.TrimLeft(s[n:], " \t")
	if strings.HasPrefix(rest, "]") && name != "" {
		return name, "", rest[1:], n < len(s) && s[n] == ']'
	}
	if name == "" || !strings.HasPrefix(rest, `"`) || s[n] == '"' {
		return "", "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(rest) && rest[i] != '\n'; i++ {
		switch rest[i] {
		case '"':
			rest, ok = strings.CutPrefix(rest[i+1:], "]")
			return name, b.String(), rest, ok
		case '\\':
			if i++; i == len(rest) || rest[i] == '\n' {
				return "", "", "", false
			}
		}
		b.WriteByte(rest[i])
	}
	return "", "", "", false
}

// gitValue reads a value after its "=" up to the end of the line: quotes,
// the escapes of git, a backslash that continues the line, and a comment
// outside quotes. Blanks around the value are dropped unless quoted.
func gitValue(s string) (value, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	var b []byte
	keep, quoted := 0, false // b[:keep] does not end in an unquoted blank
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case ch == '\n':
			return string(b[:keep]), s[i:], !quoted
		case !quoted && (ch == '#' || ch == ';'):
			_, rest, _ = strings.Cut(s[i:], "\n")
			return string(b[:keep]), rest, true
		case ch == '"':
			quoted = !quoted
		case ch == '\\':
			if i++; i == len(s) {
				return "", "", false
			}
			at := strings.IndexByte("\nntb\\\"", s[i])
			if at < 0 {
				return "", "", false
			}
			if at > 0 { // 0 continues the line
				b = append(b, "\n\n\t\b\\\""[at])
				keep = len(b)
			}
		default:
			if b = append(b, ch); quoted || ch != ' ' && ch != '\t' {
				keep = len(b)
			}
		}
	}
	return string(b[:keep]), "", !quoted
}
