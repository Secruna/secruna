// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Inline is the inline code of an interpreter and what the detectors of
// guard-classification §6.5 found in it.
type Inline struct {
	// Option is the option that carried the code (-c, -e, eval, …).
	Option string
	// Code is the code string after quote removal.
	Code string
	// Detector is the §6.5 detector applied; empty when the interpreter has none.
	Detector string
	// Tags are the detector's tags, sorted and unique.
	Tags []string
	// Hosts are the lower-cased hosts of URL literals when a network
	// pattern matched, sorted and unique; hostUnknown for a literal whose
	// host is not plain (see hostOf).
	Hosts []string
	// Writes are the write paths the detector captured, sorted and unique.
	Writes []string
}

// interpSpec is one entry of the interpreters: list of §6.7.
type interpSpec struct {
	inline   []string // options whose value is inline code
	values   []string // other options that take a value
	module   string   // python -m
	version  []string // --version alone
	evalSub  string   // deno eval '<code>'
	table    []string // first words that the table decides (bun install)
	detector string
	tags     []string // extra tags of inline code
	cluster  string   // short flags allowed before an inline option
}

// interpreterFor returns the interpreter entry of prog.
func interpreterFor(prog string) (interpSpec, bool) {
	node := interpSpec{
		inline:   []string{"-e", "--eval", "-p", "--print"},
		values:   []string{"-r", "--require", "--import", "--loader"},
		version:  []string{"-v", "--version"},
		detector: "node_inline",
	}
	switch {
	case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3."):
		return interpSpec{
			inline: []string{"-c"}, values: []string{"-W", "-X"}, module: "-m",
			version: []string{"-V", "--version"}, detector: "python_inline",
			cluster: "bBdEhiIOPqRsSuvx",
		}, true
	case prog == "node" || prog == "nodejs":
		return node, true
	case prog == "bun":
		// The package commands that bun shares with npm, whose table entries it
		// has. bun run and bun x run a file or a package and stay FormFile.
		node.table = []string{"install", "i", "add", "remove", "rm", "update", "link", "publish"}
		return node, true
	case prog == "deno":
		node.evalSub = "eval"
		return node, true
	case prog == "perl":
		return interpSpec{inline: []string{"-e", "-E"}, values: []string{"-I", "-M", "-m"}, version: []string{"-v", "--version"}, detector: "perl_inline", cluster: "nplwW"}, true
	case prog == "ruby":
		return interpSpec{
			inline: []string{"-e"}, values: []string{"-I", "-r"},
			version: []string{"-v", "--version"}, detector: "ruby_inline",
			cluster: "nplw",
		}, true
	case prog == "php":
		return interpSpec{inline: []string{"-r"}, version: []string{"-v", "--version"}, detector: "generic_inline"}, true
	case prog == "osascript":
		return interpSpec{inline: []string{"-e"}, values: []string{"-l", "-s"}, tags: []string{TagInstall}}, true
	case prog == "pwsh" || prog == "powershell" || prog == "powershell.exe":
		return interpSpec{inline: []string{"-c", "-Command", "-command", "-EncodedCommand", "-e", "-enc"}}, true
	case prog == "cmd" || prog == "cmd.exe":
		return interpSpec{inline: []string{"/c", "/C", "/k", "/K"}}, true
	}
	return interpSpec{}, false
}

// inlineAt reports whether ws[0] carries inline code: -c CODE, -cCODE,
// --eval=CODE, or a cluster such as python -uc CODE or perl -lne CODE.
func (s interpSpec) inlineAt(ws []string) (opt, code string, ok bool) {
	w := ws[0]
	next := ""
	if len(ws) > 1 {
		next = ws[1]
	}
	if slices.Contains(s.inline, w) {
		return w, next, true
	}
	if k, v, cut := strings.Cut(w, "="); cut && strings.HasPrefix(k, "--") && slices.Contains(s.inline, k) {
		return k, v, true
	}
	if len(w) > 2 && w[0] == '-' && w[1] != '-' && slices.Contains(s.inline, w[:2]) {
		if w == "-pe" && s.detector == "node_inline" {
			return w, next, true
		}
		return w[:2], w[2:], true
	}
	if len(w) > 2 && w[0] == '-' && w[1] != '-' {
		for i := 1; i < len(w); i++ {
			opt := "-" + w[i:i+1]
			if slices.Contains(s.inline, opt) {
				if i+1 < len(w) {
					return opt, w[i+1:], true
				}
				return opt, next, true
			}
			if !strings.ContainsRune(s.cluster, rune(w[i])) {
				break // never search inside an option value or an unknown flag
			}
		}
	}
	return "", "", false
}

// inlineIn reports whether one of args carries inline code.
func (s interpSpec) inlineIn(args []string) bool {
	if len(args) > 0 && s.evalSub != "" && args[0] == s.evalSub {
		return true
	}
	for i := range args {
		if _, _, ok := s.inlineAt(args[i:]); ok {
			return true
		}
	}
	return false
}

// interpreter applies the interpreter rows of §6.4 to e.
func (e *Effective) interpreter(s interpSpec) error {
	args := e.Args
	if len(args) == 1 && slices.Contains(s.version, args[0]) {
		e.Form = FormVersion
		return nil
	}
	if len(args) > 0 && slices.Contains(s.table, args[0]) {
		return nil // an ordinary program: FormPlain
	}
	var opts []string
	for i := 0; i < len(args); i++ {
		w := args[i]
		if opt, code, ok := s.inlineAt(args[i:]); ok {
			return e.inlineCode(s, opt, code, opts)
		}
		switch {
		case s.evalSub != "" && w == s.evalSub && len(opts) == 0:
			code, ok := denoEvalCode(args[i+1:])
			if !ok {
				e.Form = FormFile
				e.Tags = append(e.Tags, TagIndirection)
				return nil
			}
			return e.inlineCode(s, w, code, opts)
		case w == "--":
			e.Form = FormFile
			e.Tags = append(e.Tags, TagIndirection)
			return nil
		case w == "-" || isStdinPath(w):
			e.Form = FormStdin
			e.Tags = append(e.Tags, TagIndirection)
			return nil
		case !strings.HasPrefix(w, "-"):
			e.Form = FormFile
			e.Tags = append(e.Tags, TagIndirection)
			return nil
		case s.module != "" && strings.HasPrefix(w, s.module):
			mod := w[len(s.module):]
			if mod == "" && i+1 < len(args) {
				i++
				mod = args[i]
			}
			e.module(mod, args[i+1:])
			return nil
		case slices.Contains(s.values, w):
			opts = append(opts, w)
			i++
			if i < len(args) {
				opts = append(opts, args[i])
			}
		default:
			opts = append(opts, w)
		}
	}
	e.Form = FormStdin
	e.Tags = append(e.Tags, TagIndirection)
	return nil
}

// denoEvalCode skips eval's flags; -p prints the code's result rather than
// carrying its own inline argument. Unknown options keep the body opaque.
func denoEvalCode(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == "--":
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		case w == "-p" || w == "--print":
		case w == "--ext":
			i++
		case strings.HasPrefix(w, "--ext="):
		case strings.HasPrefix(w, "-"):
			return "", false
		default:
			return w, true
		}
	}
	return "", false
}

// module applies the python -m row of §6.4. python -m pip is pip.
func (e *Effective) module(mod string, rest []string) {
	e.Form, e.Module = FormModule, mod
	switch mod {
	case "http.server":
		e.Tags = append(e.Tags, TagNetwork)
	case "pytest", "unittest", "mypy", "ruff":
	case "pip":
		e.Wrappers = append(e.Wrappers, e.Program)
		e.Program, e.Word, e.Args, e.Form, e.Module = "pip", "pip", rest, FormPlain, ""
	default:
		e.Tags = append(e.Tags, TagIndirection)
	}
}

// inlineCode records inline code and runs the interpreter's detector over
// it; the options before the code are scanned too (perl -MLWP).
func (e *Effective) inlineCode(s interpSpec, opt, code string, opts []string) error {
	in := &Inline{Option: opt, Code: code, Detector: s.detector}
	e.Form, e.Inline = FormInline, in
	e.Tags = append(e.Tags, TagIndirection)
	e.Tags = append(e.Tags, s.tags...)
	if s.detector == "" {
		return nil
	}
	d, err := detectorFor(s.detector)
	if err != nil {
		return err
	}
	text := strings.Join(append(slices.Clone(opts), code), " ")
	if matchAny(d.network, text) {
		in.Tags = append(in.Tags, TagNetwork)
		for _, m := range d.hosts.FindAllStringSubmatch(code, -1) {
			in.Hosts = append(in.Hosts, hostOf(m[1]))
		}
	}
	if matchAny(d.credential, text) {
		in.Tags = append(in.Tags, TagCredentialAccess)
	}
	for _, re := range d.writes {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			if p := m[len(m)-1]; len(m) > 1 && p != "" {
				in.Writes = append(in.Writes, p)
			}
		}
	}
	in.Tags, in.Hosts, in.Writes = sortedSet(in.Tags), sortedSet(in.Hosts), sortedSet(in.Writes)
	e.Tags = append(e.Tags, in.Tags...)
	return nil
}

type detector struct {
	network, credential, writes []*regexp.Regexp
	hosts                       *regexp.Regexp
}

// detectors holds the compiled detectors of §6.5 by name. It is immutable
// after the first call; an error makes every inline hit fail closed.
var detectors = sync.OnceValues(func() (map[string]detector, error) { //nolint:gochecknoglobals // immutable compiled detectors, built once on first use
	out := map[string]detector{}
	for _, name := range []string{"python_inline", "node_inline", "perl_inline", "ruby_inline", "generic_inline"} {
		d, err := compileDetector(name)
		if err != nil {
			return nil, err
		}
		out[name] = d
	}
	return out, nil
})

// detectorFor returns the compiled detector name.
func detectorFor(name string) (detector, error) {
	ds, err := detectors()
	if err != nil {
		return detector{}, err
	}
	d, ok := ds[name]
	if !ok {
		return detector{}, fmt.Errorf("classify: no inline detector %q", name)
	}
	return d, nil
}

// compileDetector compiles one detector of §6.5. The expressions are RE2,
// so matching is linear in the code length.
func compileDetector(name string) (detector, error) {
	var net, cred, writes []string
	switch name {
	case "python_inline":
		net = []string{
			`\b(import|from)\s+(requests|httpx|aiohttp|urllib3|urllib\.request|socket|http\.client|ftplib|smtplib|paramiko|websockets?|telnetlib|boto3|botocore)\b`,
			`\burlopen\(`,
			`\bsubprocess\.(run|call|Popen|check_output|check_call)\(\s*\[?\s*['"](curl|wget|gh|aws|az|ssh|scp|nc|rsync|open|osascript|sudo|git)\b`,
			`\bos\.system\(`,
		}
		cred = []string{`\bos\.(environ|getenv)\b`}
		writes = []string{
			`open\(\s*['"]([^'"]+)['"]\s*,\s*['"][wax+]`,
			`Path\(\s*['"]([^'"]+)['"]\s*\)\.write_`,
			`shutil\.(copy|copyfile|copy2|move)\(\s*['"][^'"]+['"]\s*,\s*['"]([^'"]+)['"]`,
		}
	case "node_inline":
		net = []string{
			`\bfetch\(`,
			`\brequire\(\s*['"](https?|net|tls|dgram|child_process)['"]\s*\)`,
			`\b(http|https)\.(request|get)\(`,
			`\b(net|tls)\.connect\(`,
			`\bdgram\.createSocket\(`,
		}
		cred = []string{`\bprocess\.env\b`}
		writes = []string{`\bwriteFile(Sync)?\(\s*['"]([^'"]+)['"]`}
	case "perl_inline":
		net = []string{`\b(LWP|HTTP::Tiny|IO::Socket|Net::)\b`, `-M(LWP|HTTP|IO::Socket)`}
		cred = []string{`\$ENV\{`}
		// The path is in the mode string (">out") or in the word after it.
		writes = []string{`open\(\s*[^,]+,\s*['"](?:\+?>{1,2}|\+<)\s*(?::[^'"]*)?(?:['"]\s*,\s*['"])?\s*([^'"\s:>][^'"]*)['"]`}
	case "ruby_inline":
		net = []string{`\brequire\s*['"](net/http|open-uri|socket|httparty|faraday)['"]`, `\bNet::HTTP\b`}
		cred = []string{`\bENV\[`}
		writes = []string{`File\.write\(\s*['"]([^'"]+)['"]`}
	default: // generic_inline
		net = []string{`https?://`}
		cred = []string{`\b(getenv|\$_ENV|\$_SERVER)\b`}
	}
	var d detector
	var err error
	if d.network, err = compileAll(net); err != nil {
		return d, err
	}
	if d.credential, err = compileAll(cred); err != nil {
		return d, err
	}
	if d.writes, err = compileAll(writes); err != nil {
		return d, err
	}
	d.hosts, err = regexp.Compile(`(?i)\bhttps?://([^\s/?#'"\x60<>(){}]*)`)
	return d, err
}

// hostUnknown is the host of a URL literal whose host cannot be read
// plainly (guard-classification §7.2 <unknown>).
const hostUnknown = "<unknown>"

// hostOf returns the lower-cased host of the authority of a URL literal:
// the userinfo up to the last "@" and the port are removed and percent
// escapes decoded. An authority with a backslash (parsers disagree on it),
// an undecodable escape, or a host with a character outside letters,
// digits, "." and "-" (or a bracketed IPv6 address) is hostUnknown, so a
// decoy before "@" is never reported as the host.
func hostOf(authority string) string {
	a := authority[strings.LastIndexByte(authority, '@')+1:]
	if strings.ContainsRune(authority, '\\') || a == "" {
		return hostUnknown
	}
	if a[0] == '[' {
		end := strings.IndexByte(a, ']')
		if end < 0 || strings.Trim(strings.ToLower(a[1:end]), "0123456789abcdef:.") != "" {
			return hostUnknown
		}
		return strings.ToLower(a[:end+1])
	}
	if k := strings.LastIndexByte(a, ':'); k >= 0 {
		a = a[:k]
	}
	h, err := url.PathUnescape(a)
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if err != nil || h == "" || strings.Trim(h, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return hostUnknown
	}
	return h
}

func compileAll(exprs []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(exprs))
	for _, x := range exprs {
		re, err := regexp.Compile(x)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}

func matchAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// urlHosts returns the lower-cased hosts of the http and https URL literals
// in text, in the order found.
func urlHosts(text string) []string {
	d, err := detectorFor("generic_inline")
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range d.hosts.FindAllStringSubmatch(text, -1) {
		out = append(out, hostOf(m[1]))
	}
	return out
}
