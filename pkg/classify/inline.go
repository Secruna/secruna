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
	// Option is the option that carried the code (-c, -e, eval, …), the first
	// one when there are several.
	Option string
	// Code is the code string after quote removal; the strings of several
	// options (perl -e A -e B) are joined with newlines.
	Code string
	// Detector is the §6.5 detector applied; empty when the interpreter has none.
	Detector string
	// Tags are the detector's tags, sorted and unique.
	Tags []string
	// Hosts are the hosts of URL literals when a network pattern matched, in
	// the form of NormaliseHost, sorted and unique; HostUnknown for a literal
	// whose host is not plain (see hostOf).
	Hosts []string
	// Writes are the write paths the detector captured, sorted and unique.
	Writes []string
}

// interpSpec is one entry of the interpreters: list of §6.7.
type interpSpec struct {
	inline   []string // options whose value is inline code
	values   []string // other options that take a value
	flags    string   // letters of options without a value, which can be clustered (-ne)
	digits   string   // like flags, with optional digits after the letter (-0777)
	repeat   bool     // options go on after inline code and may hold more of it (perl -e A -e B)
	module   string   // python -m
	version  []string // --version alone
	evalSub  string   // deno eval '<code>'
	evalVals []string // options of evalSub that take a value
	evalOpts []string // options of evalSub without a value of their own
	table    []string // first words that the table decides (bun install)
	detector string
	tags     []string // extra tags of inline code
}

// interpreterFor returns the interpreter entry of prog. As in §6.7, osascript,
// PowerShell and cmd have no detector: generic_inline is the detector of php,
// not a fallback. Classify reads the body of cmd /c by the rules of §6.10.
func interpreterFor(prog string) (interpSpec, bool) {
	node := interpSpec{
		inline: []string{"-e", "--eval", "-p", "--print"},
		values: []string{
			"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions",
			"--input-type", "--env-file", "--env-file-if-exists", "--title", "--disable-warning",
			"--redirect-warnings", "--unhandled-rejections", "--dns-result-order", "--inspect-port",
			"--openssl-config", "--icu-data-dir", "--trace-event-categories",
		},
		repeat:   true,
		version:  []string{"-v", "--version"},
		detector: "node_inline",
	}
	switch {
	case prog == "python" || prog == "python3" || strings.HasPrefix(prog, "python3."):
		return interpSpec{
			inline: []string{"-c"}, values: []string{"-W", "-X", "--check-hash-based-pycs"}, module: "-m",
			flags: "bBdEhiIOPqRsStuvVx", version: []string{"-V", "--version"}, detector: "python_inline",
		}, true
	case prog == "node" || prog == "nodejs":
		return node, true
	case prog == "bun":
		// The package commands that bun shares with npm, whose table entries it
		// has. bun run and bun x run a file or a package and stay FormFile.
		node.table = []string{"install", "i", "add", "remove", "rm", "update", "link", "publish"}
		node.values = append(node.values, "--preload", "--cwd", "-d", "--define", "--tsconfig-override", "--port")
		return node, true
	case prog == "deno":
		node.evalSub = "eval"
		node.evalVals = []string{
			"--ext", "-c", "--config", "--import-map", "--cert", "--location", "--seed", "-L", "--log-level",
		}
		node.values, node.repeat = node.evalVals, false // before eval too (deno -L debug eval CODE)
		// -p prints the result of the code rather than carrying code itself.
		node.evalOpts = []string{
			"-p", "--print", "--check", "--no-check", "--no-config", "--no-lock", "--no-npm", "--no-remote",
			"--cached-only", "-q", "--quiet", "-r", "--reload", "--v8-flags", "--env-file", "--frozen", "--vendor",
			"--node-modules-dir", "--no-code-cache", "--allow-import", "--unsafely-ignore-certificate-errors",
			"--inspect", "--inspect-brk", "--inspect-wait", "--unstable",
		}
		return node, true
	case prog == "perl":
		return interpSpec{
			inline: []string{"-e", "-E"}, values: []string{"-I", "-M", "-m"}, flags: "acdfgnpsStTuUwWX", digits: "0l",
			version: []string{"-v", "--version"}, detector: "perl_inline", repeat: true,
		}, true
	case prog == "ruby":
		return interpSpec{
			inline: []string{"-e"},
			values: []string{
				"-I", "-r", "-C", "-X", "-E", "--encoding", "--external-encoding", "--internal-encoding",
				"--enable", "--disable", "--backtrace-limit",
			},
			flags: "acdlnpsSUvw", digits: "0TW",
			version: []string{"-v", "--version"}, detector: "ruby_inline", repeat: true,
		}, true
	case prog == "php":
		return interpSpec{
			inline: []string{
				"-r", "--run", "-B", "--process-begin", "-R", "--process-code", "-E", "--process-end",
			},
			values: []string{"-d", "--define", "-c", "--php-ini"}, flags: "aCeHhilmnqsvw",
			version: []string{"-v", "--version"}, detector: "generic_inline", repeat: true,
		}, true
	case prog == "osascript":
		return interpSpec{inline: []string{"-e"}, values: []string{"-l", "-s"}, tags: []string{TagInstall}, repeat: true}, true
	case prog == "pwsh" || prog == "powershell" || prog == "powershell.exe":
		return interpSpec{inline: []string{"-c", "-Command", "-command", "-EncodedCommand", "-e", "-enc"}}, true
	case prog == "cmd" || prog == "cmd.exe":
		return interpSpec{inline: []string{"/c", "/C", "/k", "/K"}}, true
	}
	return interpSpec{}, false
}

// cluster reads w as short options in one word (-ne, -uW) and returns the
// first one that takes a value (code and a module name included), with the
// rest of the word. A letter that is not listed may take the rest of the word
// itself (perl -i.bak), so it ends the cluster without a result.
func (s interpSpec) cluster(w string) (opt, rest string, ok bool) {
	if len(w) < 2 || w[0] != '-' {
		return "", "", false
	}
	for j := 1; j < len(w); j++ {
		o := "-" + w[j:j+1]
		switch {
		case slices.Contains(s.inline, o) || slices.Contains(s.values, o) || o == s.module:
			return o, w[j+1:], true
		case strings.IndexByte(s.digits, w[j]) >= 0:
			for j+1 < len(w) && w[j+1] >= '0' && w[j+1] <= '9' {
				j++
			}
		case strings.IndexByte(s.flags, w[j]) < 0:
			return "", "", false
		}
	}
	return "", "", false
}

// takesNext reports whether the value of option w is the next word.
func (s interpSpec) takesNext(w string) bool {
	if s.flags == "" || strings.HasPrefix(w, "--") {
		return slices.Contains(s.values, w)
	}
	_, rest, ok := s.cluster(w)
	return ok && rest == ""
}

// evalCode splits the words after evalSub into its options and the code, the
// first operand; the code is empty when there is none. ok is false after an
// option that is not known, because the next word could be its value: the code
// then stays opaque.
func (s interpSpec) evalCode(args []string) (opts []string, code string, ok bool) {
	for i := 0; i < len(args); i++ {
		w := args[i]
		name, _, attached := strings.Cut(w, "=")
		switch {
		case w == "--" && i+1 < len(args):
			return args[:i], args[i+1], true
		case w == "--":
		case !strings.HasPrefix(w, "-"):
			return args[:i], w, true
		case slices.Contains(s.evalVals, name):
			if !attached {
				i++
			}
		case !slices.Contains(s.evalOpts, name) && !strings.HasPrefix(name, "--unstable-"):
			return args[:i], "", false
		}
	}
	return args, "", true
}

// inlineAt reports whether ws[0] carries inline code: -c CODE, -cCODE,
// --eval=CODE, a cluster that ends in such an option (python -uc CODE, perl
// -lne CODE), or node -pe CODE.
func (s interpSpec) inlineAt(ws []string) (opt, code string, ok bool) {
	w := ws[0]
	next := ""
	if len(ws) > 1 {
		next = ws[1]
	}
	if s.detector == "node_inline" && (w == "-p" || w == "--print") && strings.HasPrefix(next, "-") {
		return "", "", false // node -p -e CODE: -p has no code of its own
	}
	if slices.Contains(s.inline, w) {
		return w, next, true
	}
	if k, v, cut := strings.Cut(w, "="); cut && strings.HasPrefix(k, "--") && slices.Contains(s.inline, k) {
		return k, v, true
	}
	if s.flags != "" {
		o, rest, found := s.cluster(w)
		if !found || !slices.Contains(s.inline, o) {
			return "", "", false
		}
		if rest == "" {
			rest = next
		}
		return o, rest, true
	}
	if len(w) > 2 && w[0] == '-' && w[1] != '-' && slices.Contains(s.inline, w[:2]) {
		if w == "-pe" && s.detector == "node_inline" {
			return w, next, true
		}
		return w[:2], w[2:], true
	}
	return "", "", false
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
			if s.repeat {
				code, opts = s.moreCode(args[i:], opts)
			}
			return e.inlineCode(s, opt, code, opts)
		}
		mod, after, isModule := s.moduleAt(args[i:])
		switch {
		case s.evalSub != "" && w == s.evalSub:
			evalOpts, code, ok := s.evalCode(args[i+1:])
			if !ok {
				e.Form = FormFile
				e.Tags = append(e.Tags, TagIndirection)
				return nil
			}
			return e.inlineCode(s, w, code, evalOpts)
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
		case isModule:
			e.module(mod, after)
			return nil
		case s.takesNext(w):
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

// moreCode reads the options from ws[0], which carries inline code, up to the
// first word that is not one. It returns the code of all of them and opts with
// the other options added.
func (s interpSpec) moreCode(ws, opts []string) (code string, others []string) {
	var codes []string
	for i := 0; i < len(ws) && ws[i] != "--" && len(ws[i]) > 1 && ws[i][0] == '-'; i++ {
		opt, text, ok := s.inlineAt(ws[i:])
		switch {
		case ok:
			codes = append(codes, text)
			if s.codeIsNext(ws[i], opt) {
				i++
			}
		case s.takesNext(ws[i]) && i+1 < len(ws):
			opts = append(opts, ws[i], ws[i+1])
			i++
		default:
			opts = append(opts, ws[i])
		}
	}
	return strings.Join(codes, "\n"), opts
}

// codeIsNext reports whether the code of opt, which inlineAt found in the word
// w, is the next word and not the rest of w.
func (s interpSpec) codeIsNext(w, opt string) bool {
	if w == opt {
		return true
	}
	_, rest, ok := s.cluster(w)
	return s.flags != "" && ok && rest == ""
}

// moduleAt reports whether ws[0] names a module to run (-m NAME, -mNAME,
// -Im NAME) and returns the name and the words after it.
func (s interpSpec) moduleAt(ws []string) (mod string, rest []string, ok bool) {
	opt, mod, ok := s.cluster(ws[0])
	if !ok || opt != s.module {
		return "", nil, false
	}
	rest = ws[1:]
	if mod == "" && len(rest) > 0 {
		mod, rest = rest[0], rest[1:]
	}
	return mod, rest, true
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

// detectors holds the detectors of §6.5 that a command has needed, compiled, by
// name. An entry is immutable.
var detectors sync.Map //nolint:gochecknoglobals // immutable compiled detectors, each built on first use

// detectorNames returns the names of the detectors of §6.5.
func detectorNames() []string {
	return []string{"python_inline", "node_inline", "perl_inline", "ruby_inline", "generic_inline"}
}

// detectorFor returns the detector name, compiled on its first use. An error
// makes the inline hit fail closed.
func detectorFor(name string) (detector, error) {
	if stored, ok := detectors.Load(name); ok {
		if d, ok := stored.(detector); ok {
			return d, nil
		}
	}
	if !slices.Contains(detectorNames(), name) {
		return detector{}, fmt.Errorf("classify: no inline detector %q", name)
	}
	d, err := compileDetector(name)
	if err != nil {
		return detector{}, err
	}
	detectors.Store(name, d)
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

// hostOf returns the host of the authority of a URL literal in the form of
// NormaliseHost: the userinfo up to the last "@" and the port are removed
// and percent escapes decoded. An authority with a backslash (parsers
// disagree on it), an undecodable escape or a host that NormaliseHost does
// not accept is HostUnknown, so a decoy before "@" is never reported as the
// host.
func hostOf(authority string) string {
	a := authority[strings.LastIndexByte(authority, '@')+1:]
	if strings.ContainsRune(authority, '\\') {
		return HostUnknown
	}
	if end := strings.IndexByte(a, ']'); end > 0 && a[0] == '[' {
		a = a[:end+1]
	} else if k := strings.LastIndexByte(a, ':'); k >= 0 {
		a = a[:k]
	}
	h, err := url.PathUnescape(a)
	if err != nil {
		return HostUnknown
	}
	h, _ = NormaliseHost(h)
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

// urlHosts returns the hosts (hostOf) of the http and https URL literals
// in text, in the order found.
func urlHosts(text string) []string {
	if !strings.Contains(text, "://") {
		return nil // much faster than the expression on a long text
	}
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
