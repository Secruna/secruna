// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

// Text, reference and path normalisation, the frozen redaction predicate R1 and URL
// canonicalisation of scan-engine §8.2 (steps 2, 3, 4, 6 and 8). Every expression mirrors
// docs/examples/mcpid/mcpid_ref.py, including Python's semantics where they differ
// from Go's: `$` also matches before a final newline, `\s` and `\d` are Unicode classes, and
// str.strip removes U+001C to U+001F. The file system is never consulted.

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const redacted = "<redacted>"

// pySpace is Python's `\s` (str.isspace) as an RE2 class body.
const pySpace = `\t\n\v\f\r\x1c-\x1f\x{85}\p{Z}`

var (
	refBraceRe  = regexp.MustCompile(`\$\{([^}]*)\}`)
	refFullRe   = regexp.MustCompile(`^\$\{[^}]*\}$`)
	pctHomeRe   = regexp.MustCompile(`%(USERPROFILE|HOMEPATH)%`)
	pctVarRe    = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_]*)%`)
	dollarVarRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	driveRe     = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	exeSuffixRe = regexp.MustCompile(`(?i)\.(exe|cmd|bat|com)\n?$`)
	winSysDirRe = regexp.MustCompile(`(?i)^[a-z]:/(program files|program files \(x86\)|windows)(/|\n?$)`)
	userinfoRe  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://[^/@:` + pySpace + `]*):([^/@` + pySpace + `]+)@`)
	keyValueRe  = regexp.MustCompile(`(?s)^(--?[A-Za-z0-9][A-Za-z0-9_.-]*|[A-Za-z_][A-Za-z0-9_.-]*)=(.*)$`)
	urlRe       = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?\n?$`)
	pctRe       = regexp.MustCompile(`%([0-9A-Fa-f]{2})`)
	// r1ValueRe is the union of the R1 value patterns.
	r1ValueRe = regexp.MustCompile(`^(?:(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}` +
		`|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}` +
		`|xox[abpr]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}` +
		`|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}|Bearer [A-Za-z0-9._~+/=-]{20,})\n?$` +
		`|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)
)

// nfcInert reports whether s is valid UTF-8 made only of code points that NFC never changes,
// reorders or composes, so that s is its own NFC form. The standard library has no NFC; a
// string outside this set has no identity (fail closed) until a normaliser is approved.
func nfcInert(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r >= 0x80 && !nfcInertRune(r) {
			return false
		}
	}
	return true
}

func nfcInertRune(r rune) bool {
	// Marks (M), surrogates and unassigned code points are in none of these categories.
	if !unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co) {
		return false
	}
	// Hangul jamo, and supersets of the NFC_QC=No and composing-letter code points, ascending.
	for _, rg := range [...][2]rune{
		{0x0374, 0x0374},
		{0x037E, 0x037E},
		{0x0387, 0x0387},
		{0x0958, 0x095F},
		{0x09DC, 0x09DF},
		{0x0A33, 0x0A33},
		{0x0A36, 0x0A36},
		{0x0A59, 0x0A5E},
		{0x0B5C, 0x0B5D},
		{0x0F43, 0x0FB9},
		{0x1100, 0x11FF},
		{0x1F00, 0x1FFF},
		{0x2000, 0x2001},
		{0x2126, 0x2126},
		{0x212A, 0x212B},
		{0x2329, 0x232A},
		{0x2ADC, 0x2ADC},
		{0xA960, 0xA97F},
		{0xD7B0, 0xD7FF},
		{0xF900, 0xFAFF},
		{0xFB1D, 0xFB4F},
		{0x16D40, 0x16D7F},
		{0x1D15E, 0x1D164},
		{0x1D1BB, 0x1D1C0},
		{0x2F800, 0x2FA1F},
	} {
		if r <= rg[1] {
			return r < rg[0]
		}
	}
	return true
}

func isPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

func pyStrip(s string) string { return strings.TrimFunc(s, isPySpace) }

// alower lower-cases A to Z only.
func alower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

// normaliseRefs rewrites the client-specific variable syntaxes into one form (step 2).
func normaliseRefs(s string) string {
	if !strings.ContainsAny(s, "$%~") {
		return s // no reference to rewrite; the usual case
	}
	s = refBraceRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := strings.TrimPrefix(m[2:len(m)-1], "env:")
		switch inner {
		case "workspaceFolder", "workspaceRoot", "CLAUDE_PROJECT_DIR":
			return "<workspace>"
		case "userHome", "HOME", "USERPROFILE":
			return "<home>"
		case "workspaceFolderBasename":
			return "<workspace-name>"
		case "pathSeparator", "/":
			return "/"
		}
		return "${" + inner + "}"
	})
	s = pctHomeRe.ReplaceAllString(s, "<home>")
	s = pctVarRe.ReplaceAllString(s, "$${${1}}")
	s = replaceDollarHome(s)
	s = dollarVarRe.ReplaceAllString(s, "$${${1}}")
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		s = "<home>" + s[1:]
	}
	return s
}

// replaceDollarHome is `\$HOME(?![A-Za-z0-9_])` → `<home>`; RE2 has no look-ahead.
func replaceDollarHome(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "$HOME")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		next := i + len("$HOME")
		if next < len(s) && isWordByte(s[next]) {
			b.WriteString(s[:i+1])
			s = s[i+1:]
			continue
		}
		b.WriteString(s[:i])
		b.WriteString("<home>")
		s = s[next:]
	}
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isPathLike(s string) bool {
	return hasAnyPrefix(s, "/", "./", "../", "<home>", "<workspace>", `\\`, `.\`, `..\`) || driveRe.MatchString(s)
}

// lowerDrive lower-cases the drive letter of a path that starts with "X:/".
func lowerDrive(p string) string {
	if len(p) >= 3 && p[1] == ':' && p[2] == '/' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
		return alower(p[:1]) + p[1:]
	}
	return p
}

// cleanPath is the lexical clean of step 3.
func cleanPath(p string) string {
	p = lowerDrive(strings.ReplaceAll(p, `\`, "/"))
	lead := ""
	for _, prefix := range []string{"<home>", "<workspace>"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			lead, p = prefix, p[len(prefix):]
			break
		}
	}
	absolute := lead == "" && strings.HasPrefix(p, "/")
	var parts []string
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "", ".":
		case "..":
			if len(parts) > 0 && parts[len(parts)-1] != ".." {
				parts = parts[:len(parts)-1]
			} else if !absolute {
				// After <workspace> or <home> the ".." is kept, unlike mcpid_ref.py, so a path that
				// leaves the root never shares the identity of one inside it (fail closed).
				parts = append(parts, "..")
			}
		default:
			parts = append(parts, seg)
		}
	}
	body := strings.Join(parts, "/")
	switch {
	case lead != "" && body != "":
		return lead + "/" + body
	case lead != "":
		return lead
	case absolute:
		return "/" + body
	case strings.HasPrefix(p, "./") && body != "" && !strings.HasPrefix(body, ".."):
		return "./" + body
	case body == "":
		return "."
	}
	return body
}

// substituteRoots replaces the literal workspace, else home, prefix by its token.
func substituteRoots(p string, c Context) string {
	q := lowerDrive(strings.ReplaceAll(p, `\`, "/"))
	for _, tr := range [...][2]string{{"<workspace>", c.Workspace}, {"<home>", c.Home}} {
		if tr[1] == "" {
			continue
		}
		r := lowerDrive(strings.TrimRight(strings.ReplaceAll(tr[1], `\`, "/"), "/"))
		if q == r || strings.HasPrefix(q, r+"/") {
			return tr[0] + q[len(r):]
		}
	}
	return q
}

func normArg(a string, c Context) string {
	a = normaliseRefs(a)
	if isPathLike(a) {
		a = cleanPath(substituteRoots(a, c))
	}
	return a
}

func normArgs(args []string, c Context) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		out = append(out, normArg(a, c))
	}
	return out
}

// splitCommand returns the command base name and its kept directory ("" when dropped or absent).
func splitCommand(cmd string, c Context) (base, dir string) {
	s := strings.ReplaceAll(normArg(cmd, c), `\`, "/")
	base = s
	i := strings.LastIndex(s, "/")
	if i >= 0 {
		dir, base = s[:i], s[i+1:]
		if dir == "" {
			dir = "/"
		}
	}
	if exeSuffixRe.MatchString(base) {
		base = alower(base)
	}
	for _, suf := range []string{".exe", ".cmd", ".bat", ".com"} {
		if strings.HasSuffix(base, suf) {
			base = base[:len(base)-len(suf)]
			break
		}
	}
	if i >= 0 && isSystemDir(dir) {
		dir = ""
	}
	return base, dir
}

func isSystemDir(d string) bool {
	dl := d
	if len(d) >= 3 && d[0] >= 'a' && d[0] <= 'z' && d[1] == ':' && d[2] == '/' {
		dl = alower(d)
	}
	switch dl {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin",
		"/opt/local/bin", "/snap/bin", "<home>/.local/bin", "<home>/.cargo/bin", "<home>/.bun/bin", "<home>/go/bin":
		return true
	}
	if !strings.Contains(dl, ":/") {
		return false // not a drive path, so the replacer below is not built
	}
	// Python's re.IGNORECASE also matches U+0130 and U+0131 to "i".
	return winSysDirRe.MatchString(strings.NewReplacer("\u0130", "i", "\u0131", "i").Replace(dl))
}

func keyIsCredential(name string) bool {
	n := strings.ReplaceAll(alower(strings.TrimLeft(pyStrip(name), "-")), "-", "_")
	return slices.ContainsFunc([]string{
		"password", "passwd", "secret", "token", "api_key", "apikey", "access_key",
		"client_secret", "private_key", "authorization", "credential", "credentials",
	}, func(s string) bool { return strings.HasSuffix(n, s) })
}

func valueIsSecret(v string) bool {
	return v != "" && !refFullRe.MatchString(v) && r1ValueRe.MatchString(v)
}

// redactArgs applies the frozen predicate R1 to a token list (step 6).
func redactArgs(args []string) []string {
	out := make([]string, 0, len(args))
	redactNext := false
	for _, a := range args {
		if redactNext {
			redactNext = false
			if refFullRe.MatchString(a) {
				out = append(out, a)
			} else {
				out = append(out, redacted)
			}
			continue
		}
		if valueIsSecret(a) {
			out = append(out, redacted)
			continue
		}
		if m := userinfoRe.FindStringSubmatchIndex(a); m != nil && !refFullRe.MatchString(a[m[4]:m[5]]) {
			out = append(out, a[m[2]:m[3]]+":"+redacted+"@"+a[m[1]:])
			continue
		}
		if m := keyValueRe.FindStringSubmatch(a); m != nil {
			if k, v := m[1], m[2]; v != "" && !refFullRe.MatchString(v) && (keyIsCredential(k) || valueIsSecret(v)) {
				out = append(out, k+"="+redacted)
			} else if u := userinfoRe.FindStringSubmatchIndex(v); u != nil && !refFullRe.MatchString(v[u[4]:u[5]]) {
				// KEY=URL and --opt=URL: the URL password is redacted too, unlike mcpid_ref.py.
				out = append(out, k+"="+v[u[2]:u[3]]+":"+redacted+"@"+v[u[1]:])
			} else {
				out = append(out, a)
			}
			continue
		}
		if strings.HasPrefix(a, "-") && keyIsCredential(a) {
			redactNext = true
		}
		out = append(out, a)
	}
	return out
}

// canonicalURL is step 8; parsed is false when the URL is kept as written after step 2, with
// its credentials redacted.
func canonicalURL(raw string) (canonical string, parsed bool) {
	u := normaliseRefs(pyStrip(raw))
	m := urlRe.FindStringSubmatch(u)
	if m == nil {
		return redactUnparsed(u), false
	}
	scheme, authority, path := alower(m[1]), m[2], m[3]
	query := strings.TrimPrefix(m[4], "?")
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			// Unlike mcpid_ref.py, which reads an empty host here, so that distinct URLs
			// would share one identity.
			return redactUnparsed(u), false
		}
		host, port = authority[:end+1], strings.TrimPrefix(authority[end+1:], ":")
		if !strings.HasPrefix(authority[end+1:], ":") {
			port = ""
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	}
	if strings.Contains(host, "${") || strings.Contains(host, "<") {
		return redactUnparsed(u), false
	}
	host = hostToASCII(strings.TrimRight(alower(host), "."))
	if port != "" {
		if strings.Trim(port, "0123456789") != "" {
			return redactUnparsed(u), false
		}
		if port = strings.TrimLeft(port, "0"); port == "" {
			port = "0"
		}
	}
	if (port == "80" && (scheme == "http" || scheme == "ws")) || (port == "443" && (scheme == "https" || scheme == "wss")) {
		port = ""
	}
	path = removeDotSegments(pctNormalise(path))
	if path == "/" {
		path = ""
	}
	path = strings.TrimSuffix(path, "/")
	type pair struct{ k, eq, v string }
	var kept []pair
	for _, p := range strings.Split(query, "&") {
		if p == "" {
			continue
		}
		k, v, hasEq := strings.Cut(p, "=")
		k, v = pctNormalise(k), pctNormalise(v)
		if queryPairIsCredential(k, v) {
			continue
		}
		eq := ""
		if hasEq {
			eq = "="
		}
		kept = append(kept, pair{k, eq, v})
	}
	slices.SortStableFunc(kept, func(a, b pair) int {
		if c := strings.Compare(a.k, b.k); c != 0 {
			return c
		}
		return strings.Compare(a.v, b.v)
	})
	var b strings.Builder
	b.WriteString(scheme + "://" + host)
	if port != "" {
		b.WriteString(":" + port)
	}
	b.WriteString(path)
	for i, p := range kept {
		if i == 0 {
			b.WriteString("?")
		} else {
			b.WriteString("&")
		}
		b.WriteString(p.k + p.eq + p.v)
	}
	return b.String(), true
}

func queryPairIsCredential(k, v string) bool {
	kl := strings.ReplaceAll(alower(k), "-", "_")
	switch kl {
	case "key", "sig", "signature", "code", "auth", "access_token", "id_token", "refresh_token":
		return true
	}
	return keyIsCredential(kl) || valueIsSecret(v)
}

// redactUnparsed redacts the userinfo password and the values of credential query pairs of a
// URL that step 8 keeps as written (mcpid_ref.py keeps them). A value that is a
// whole ${...} reference is kept, as in step 6.
func redactUnparsed(u string) string {
	if m := userinfoRe.FindStringSubmatchIndex(u); m != nil && !refFullRe.MatchString(u[m[4]:m[5]]) {
		u = u[m[2]:m[3]] + ":" + redacted + "@" + u[m[1]:]
	}
	head, query, hasQuery := strings.Cut(u, "?")
	if !hasQuery {
		return u
	}
	query, frag, hasFrag := strings.Cut(query, "#")
	pairs := strings.Split(query, "&")
	for i, p := range pairs {
		k, v, hasEq := strings.Cut(p, "=")
		if hasEq && v != "" && !refFullRe.MatchString(v) && queryPairIsCredential(pctNormalise(k), pctNormalise(v)) {
			pairs[i] = k + "=" + redacted
		}
	}
	u = head + "?" + strings.Join(pairs, "&")
	if hasFrag {
		u += "#" + frag
	}
	return u
}

// pctNormalise decodes escapes of unreserved characters and upper-cases the others.
func pctNormalise(s string) string {
	return pctRe.ReplaceAllStringFunc(s, func(m string) string {
		hex := strings.ToUpper(m[1:])
		c := hexVal(hex[0])<<4 | hexVal(hex[1])
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("-._~", c) >= 0 {
			return string(rune(c))
		}
		return "%" + hex
	})
}

func hexVal(c byte) byte {
	if c >= 'A' {
		return c - 'A' + 10
	}
	return c - '0'
}

// removeDotSegments is RFC 3986 §5.2.4, literally.
func removeDotSegments(in string) string {
	out := ""
	cut := func() {
		if i := strings.LastIndex(out, "/"); i >= 0 {
			out = out[:i]
		} else {
			out = ""
		}
	}
	for in != "" {
		switch {
		case strings.HasPrefix(in, "../"):
			in = in[3:]
		case strings.HasPrefix(in, "./"):
			in = in[2:]
		case strings.HasPrefix(in, "/./"):
			in = "/" + in[3:]
		case in == "/.":
			in = "/"
		case strings.HasPrefix(in, "/../"):
			in = "/" + in[4:]
			cut()
		case in == "/..":
			in = "/"
			cut()
		case in == "." || in == "..":
			in = ""
		default:
			start := 0
			if strings.HasPrefix(in, "/") {
				start = 1
			}
			next := strings.Index(in[start:], "/")
			if next < 0 {
				out += in
				in = ""
			} else {
				out += in[:start+next]
				in = in[start+next:]
			}
		}
	}
	return out
}

// hostToASCII converts each non-ASCII label to "xn--" + RFC 3492 Punycode, with no other mapping.
func hostToASCII(host string) string {
	labels := strings.Split(host, ".")
	for i, l := range labels {
		for _, r := range l {
			if r >= 0x80 {
				labels[i] = "xn--" + punycode([]rune(l))
				break
			}
		}
	}
	return strings.Join(labels, ".")
}

// punycode is the RFC 3492 §6.3 encoder.
func punycode(in []rune) string {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	const digits = "abcdefghijklmnopqrstuvwxyz0123456789"
	digit := func(d int) byte { return digits[d] }
	adapt := func(delta, points int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / points
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	var out []byte
	for _, r := range in {
		if r < 0x80 {
			out = append(out, string(r)...)
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := 0x80, 0, 72
	for h < len(in) {
		m := int(unicode.MaxRune) + 1
		for _, r := range in {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range in {
			if int(r) < n {
				delta++
			}
			if int(r) != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := k - bias
				if t < tmin {
					t = tmin
				} else if t > tmax {
					t = tmax
				}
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
		n++
	}
	return string(out)
}
