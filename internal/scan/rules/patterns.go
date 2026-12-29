// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/pkg/classify"
)

// The dangerous-command pattern names (scan-engine §3.4 producer rule 3):
// the six of scan-rules-catalogue §2.4 and bypass_flag, the per-CLI
// bypass flags of SCN-605 and SCN-702.
const (
	PatternDownloadExec      = "download_exec"
	PatternDecodeExec        = "decode_exec"
	PatternReverseShell      = "reverse_shell"
	PatternEnvExfil          = "env_exfil"
	PatternCredentialRead    = "credential_read" //nolint:gosec // G101: a pattern name, not a credential
	PatternInlineInterpreter = "inline_interpreter"
	PatternBypassFlag        = "bypass_flag"
)

// kindCommand is the kind of the nodes that carry dangerous_patterns.
const kindCommand = "command"

// patternNames are the names that the operand true stands for. bypass_flag is
// one of them, so a rule that must not report what SCN-702 reports lists the
// names it wants, as SCN-701 does.
func patternNames() []string {
	return []string{
		PatternDownloadExec, PatternDecodeExec, PatternReverseShell, PatternEnvExfil,
		PatternCredentialRead, PatternInlineInterpreter, PatternBypassFlag,
	}
}

// The pattern inputs that are lists come from the data lists of
// scan-engine §4.11: downloader_programs, interpreter_programs and
// bypass_flags.

// networkPrograms are the programs that can send their input or arguments
// to another host (lower case).
func networkPrograms() []string {
	return []string{"curl", "wget", "nc", "ncat", "netcat", "socat", "iwr", "invoke-webrequest", "irm", "invoke-restmethod"}
}

// credentialPaths are the credential locations of catalogue §2.4, relative
// to the home directory: the path itself or anything below it.
func credentialPaths() []string {
	return []string{".ssh", ".aws", ".config/gcloud", ".kube/config", ".npmrc", ".netrc", ".claude.json", ".codex/auth.json"}
}

// homePrefixes are the spellings of the home directory in a command word.
func homePrefixes() []string {
	return []string{"~/", "$HOME/", "${HOME}/", "$env:USERPROFILE/", "$env:HOME/", "%USERPROFILE%/", "/root/"}
}

// keychainCommands are the subcommands that read a credential store.
func keychainCommands() map[string][]string {
	return map[string][]string{
		"security":    {"find-generic-password", "find-internet-password", "dump-keychain"},
		"secret-tool": {"lookup", "search"},
		"keyring":     {"get"},
	}
}

// bypass is the bypass flags of one agent CLI: flags that bypass on their
// own, and flag and value pairs.
type bypass struct {
	sub   string // required first argument ("" for none)
	flags []string
	pairs [][2]string
}

// bypassSpellings are bypass flags of the same form as the data list
// bypass_flags that the list does not have yet: the short sandbox flag and
// the configuration override of codex, and the approval mode of gemini.
// Moving them into rules/data is a follow-up outside this file.
func bypassSpellings() []string {
	return []string{
		"codex -s danger-full-access",
		"codex -c sandbox_mode=danger-full-access",
		"codex --config sandbox_mode=danger-full-access",
		"gemini --approval-mode yolo",
	}
}

// cliBypasses reads the data list bypass_flags and bypassSpellings, whose
// values are "<program> [<subcommand>] <flag> [<flag value>]", into the
// bypass flags of each CLI (catalogue SCN-702).
func cliBypasses() map[string]bypass {
	out := map[string]bypass{}
	for _, v := range append(BuiltinListValues("bypass_flags"), bypassSpellings()...) {
		program, rest, _ := strings.Cut(v, " ")
		b, w := out[program], strings.Fields(rest)
		if len(w) > 0 && !strings.HasPrefix(w[0], "-") {
			b.sub, w = w[0], w[1:]
		}
		switch len(w) {
		case 1:
			b.flags = append(b.flags, w[0])
		case 2:
			b.pairs = append(b.pairs, [2]string{w[0], w[1]})
		}
		out[program] = b
	}
	// Cursor ships the same CLI under both executable names.
	out["agent"] = out["cursor-agent"]
	return out
}

// PatternMatch is one dangerous pattern of a command with the segment that
// triggered it.
type PatternMatch struct {
	// Pattern is one of the Pattern constants.
	Pattern string
	// Segment is the index of the triggering segment in the segments of
	// classify.Facts for the command. The text of the segment is left out: the
	// field is uploaded as evidence and command arguments are not.
	Segment int
	// Program is the effective program of that segment (base name).
	Program string
}

// DangerousPatterns returns the dangerous patterns of command, sorted by
// segment and pattern: the facts of pkg/classify and the patterns of
// catalogue §2.4 over the classified segments. It executes nothing. An
// error means that the command was not assessed (it does not parse or
// exceeds a limit); the nil result is then not a command without patterns.
// The error never contains the command.
func DangerousPatterns(command string) ([]PatternMatch, error) {
	command, err := slashWindowsPaths(command)
	if err != nil {
		return nil, fmt.Errorf("dangerous patterns: %w", err)
	}
	facts, err := classify.Facts(command)
	if err != nil {
		return nil, fmt.Errorf("dangerous patterns: %w", err)
	}
	segs := facts.Segments
	var out []PatternMatch
	add := func(on bool, pattern string, i int) {
		if on {
			out = append(out, PatternMatch{Pattern: pattern, Segment: i, Program: segs[i].Program})
		}
	}
	for i, s := range segs {
		add(slices.Contains(s.Facts, classify.FactInlineInterpreter), PatternInlineInterpreter, i)
		add(slices.Contains(s.Facts, classify.FactDownloadIntoInterpreter) || executesOutput(segs, i, isDownloader) ||
			executesSaved(segs, i) || readsDownload(segs, i), PatternDownloadExec, i)
		add(slices.Contains(s.Facts, classify.FactDecodeExec) || executesOutput(segs, i, isDecoder), PatternDecodeExec, i)
		// The body of sh -c is also an argument of the outer segment; the inner segment is the trigger.
		add(reverseShell(s) && !anyNested(segs, i, reverseShell), PatternReverseShell, i)
		add(envExfil(segs, i), PatternEnvExfil, i)
		add(credentialRead(s), PatternCredentialRead, i)
		add(bypassFlag(s), PatternBypassFlag, i)
	}
	slices.SortFunc(out, func(a, b PatternMatch) int {
		return cmp.Or(cmp.Compare(a.Segment, b.Segment), cmp.Compare(a.Pattern, b.Pattern))
	})
	return slices.Compact(out), nil
}

// windowsPath matches a path with backslashes below a drive letter or a
// spelling of the home directory.
var windowsPath = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.Compile(`(?:\b[A-Za-z]:|%USERPROFILE%|\$env:(?:USERPROFILE|HOME)|\$HOME|~)(?:\\[\w.-]+)+`)
})

// slashWindowsPaths writes the Windows paths of command with slashes. The
// tokeniser follows POSIX rules and would remove their backslashes outside
// quotes, which cmd and PowerShell keep. Only backslashes before a letter, a
// digit, "_", "." or "-" change, so no quote or operator gets another meaning.
func slashWindowsPaths(command string) (string, error) {
	re, err := windowsPath()
	if err != nil {
		return "", fmt.Errorf("windows path pattern: %w", err)
	}
	return re.ReplaceAllStringFunc(command, func(p string) string { return strings.ReplaceAll(p, `\`, "/") }), nil
}

// program returns the effective program of s in lower case and without a
// Windows executable suffix (claude.exe, codex.cmd, Bash), the form of the
// data lists.
func program(s classify.SegmentFacts) string {
	p := strings.ToLower(s.Program)
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		if q, ok := strings.CutSuffix(p, ext); ok && q != "" {
			return q
		}
	}
	return p
}

func isDownloader(s classify.SegmentFacts) bool {
	return slices.Contains(BuiltinListValues("downloader_programs"), program(s))
}

func isInterpreter(s classify.SegmentFacts) bool {
	return slices.Contains(BuiltinListValues("interpreter_programs"), program(s))
}

func isNetwork(s classify.SegmentFacts) bool { return slices.Contains(networkPrograms(), program(s)) }

// shortFlag reports a single-dash flag of s that contains the letter c,
// alone or in a cluster such as -nve.
func shortFlag(s classify.SegmentFacts, c string) bool {
	return slices.ContainsFunc(s.Flags, func(f string) bool {
		return !strings.HasPrefix(f, "--") && strings.Contains(f, c)
	})
}

// isDecoder reports base64 -d, -D or --decode, xxd -r and openssl enc -d or
// openssl base64 -d.
func isDecoder(s classify.SegmentFacts) bool {
	switch program(s) {
	case "base64":
		return slices.Contains(s.Flags, "--decode") || shortFlag(s, "d") || shortFlag(s, "D")
	case "xxd":
		return shortFlag(s, "r")
	case "openssl":
		return len(s.Args) > 0 && (s.Args[0] == "enc" || s.Args[0] == "base64") && slices.Contains(s.Flags, "-d")
	}
	return false
}

// nested returns the indexes of the segments inside segment i: those of its
// substitutions and of its inline body, which follow it with a larger depth.
func nested(segs []classify.SegmentFacts, i int) []int {
	var out []int
	for j := i + 1; j < len(segs) && segs[j].Depth > segs[i].Depth; j++ {
		out = append(out, j)
	}
	return out
}

func anyNested(segs []classify.SegmentFacts, i int, is func(classify.SegmentFacts) bool) bool {
	return slices.ContainsFunc(nested(segs, i), func(j int) bool { return is(segs[j]) })
}

// earlierStage reports a segment of an earlier stage of the pipeline of
// segment i for which is holds.
func earlierStage(segs []classify.SegmentFacts, i int, is func(classify.SegmentFacts) bool) bool {
	if segs[i].Pipeline == 0 {
		return false
	}
	return slices.ContainsFunc(segs, func(s classify.SegmentFacts) bool {
		return s.Pipeline == segs[i].Pipeline && s.Stage < segs[i].Stage && is(s)
	})
}

// executesOutput reports that segment i executes the output of a producer
// (a downloader or a decoder) in a way pkg/classify has no fact for: the
// output is piped to iex, is read through a process substitution by an
// interpreter (bash <(curl …)), or is the whole inline code of the segment
// (sh -c "$(curl …)", eval "$(…)").
func executesOutput(segs []classify.SegmentFacts, i int, producer func(classify.SegmentFacts) bool) bool {
	s := segs[i]
	if p := program(s); p == "iex" || p == "invoke-expression" {
		return earlierStage(segs, i, producer)
	}
	if !anyNested(segs, i, producer) {
		return false
	}
	if isInterpreter(s) && slices.ContainsFunc(s.Args, func(a string) bool { return strings.HasPrefix(a, "<(") }) {
		return true
	}
	code := strings.TrimSpace(s.InlineCode)
	return slices.Contains(s.Facts, classify.FactInlineInterpreter) && (strings.HasPrefix(code, "$(") || strings.HasPrefix(code, "`"))
}

// readsDownload reports an interpreter that reads its program from a
// pipeline with a downloader in an earlier stage: it has no inline code and
// no script argument before "--", or it reads "-" or uses -s. pkg/classify
// has the fact for the names it knows; this covers the spellings that
// program normalises (bash.exe, Bash).
func readsDownload(segs []classify.SegmentFacts, i int) bool {
	s := segs[i]
	if !isInterpreter(s) || slices.Contains(s.Facts, classify.FactInlineInterpreter) || !earlierStage(segs, i, isDownloader) {
		return false
	}
	for _, a := range s.Args {
		switch {
		case a == "-" || a == "-s" || a == "--":
			return true
		case !strings.HasPrefix(a, "-"):
			return false
		}
	}
	return true
}

// executesSaved reports that segment i runs a file that a downloader of an
// earlier segment saved: the file is the program, or an argument of an
// interpreter. Files are compared by base name.
func executesSaved(segs []classify.SegmentFacts, i int) bool {
	s := segs[i]
	for _, d := range segs[:i] {
		if !isDownloader(d) {
			continue
		}
		for _, name := range savedFiles(d) {
			if s.Program == name {
				return true
			}
			if isInterpreter(s) && slices.ContainsFunc(s.Args, func(a string) bool { return path.Base(a) == name }) {
				return true
			}
		}
	}
	return false
}

// savedFiles returns the base names of the files that the downloader d
// writes: the value of an output option, the target of an output
// redirection and, for wget without an output option and curl -O, the last
// path segment of each URL.
func savedFiles(d classify.SegmentFacts) []string {
	var out, urls []string
	explicit := false
	for k, a := range d.Args {
		next := ""
		if k+1 < len(d.Args) {
			next = d.Args[k+1]
		}
		if strings.Contains(a, "://") {
			u, _, _ := strings.Cut(a, "?")
			urls = append(urls, path.Base(u))
		} else if file, ok := outputOption(program(d), a, next); ok {
			out, explicit = append(out, path.Base(file)), true
		}
	}
	for _, r := range d.Redirs {
		if r.Op == ">" || r.Op == ">>" {
			out = append(out, path.Base(r.Target))
		}
	}
	remoteName := program(d) == "wget" && !explicit ||
		program(d) == "curl" && (shortFlag(d, "O") || slices.Contains(d.Flags, "--remote-name"))
	if remoteName {
		out = append(out, urls...)
	}
	return slices.DeleteFunc(out, func(n string) bool { return n == "" || n == "-" || n == "." || n == "/" })
}

// outputOption returns the file that the word a of downloader prog names as
// its output, with next the following word: --output and
// --output-document with = or a separate value, a short option alone or
// at the end of a cluster (curl -fsSLo f, wget -qO f) or with an attached
// value (wget -O-), and -OutFile of Invoke-WebRequest.
func outputOption(prog, a, next string) (string, bool) {
	if name, value, ok := strings.Cut(a, "="); ok && strings.HasPrefix(name, "--") {
		return value, name == "--output" || name == "--output-document"
	}
	switch {
	case a == "--output" || a == "--output-document":
		return next, true
	case prog == "curl":
		return optionCluster(a, "fsSLkvilnqORZ#", 'o', next)
	case prog == "wget":
		return optionCluster(a, "qvcNrkKpSxmbF46n", 'O', next)
	case strings.EqualFold(a, "-OutFile") || a == "-o":
		return next, true
	}
	return "", false
}

// optionCluster reads a single-dash cluster of options without a value
// (the letters of noValue) that ends with the option letter opt, whose value
// is the rest of the word or else the next word.
func optionCluster(a, noValue string, opt byte, next string) (string, bool) {
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return "", false
	}
	i := strings.IndexByte(a, opt)
	if i < 1 || strings.Trim(a[1:i], noValue) != "" {
		return "", false
	}
	if rest := a[i+1:]; rest != "" {
		return rest, true
	}
	return next, true
}

// reverseShell reports /dev/tcp/ in a word or a redirection, nc or ncat
// with -e, and socat with an EXEC or SYSTEM address.
func reverseShell(s classify.SegmentFacts) bool {
	if slices.ContainsFunc(s.Args, func(a string) bool { return strings.Contains(a, "/dev/tcp/") }) ||
		slices.ContainsFunc(s.Redirs, func(r classify.Redir) bool { return strings.Contains(r.Target, "/dev/tcp/") }) {
		return true
	}
	switch program(s) {
	case "nc", "ncat", "netcat":
		return shortFlag(s, "e") || slices.Contains(s.Flags, "--exec") || slices.Contains(s.Flags, "--sh-exec")
	case "socat":
		return slices.ContainsFunc(s.Args, func(a string) bool {
			a = strings.ToUpper(a)
			return strings.Contains(a, "EXEC:") || strings.Contains(a, "SYSTEM:")
		})
	}
	return false
}

// envExfil reports a network program that receives the environment or a
// credential file: through its pipeline, through a substitution in its
// arguments, or as a file argument (curl -F f=@~/.aws/credentials).
func envExfil(segs []classify.SegmentFacts, i int) bool {
	if !isNetwork(segs[i]) {
		return false
	}
	source := func(s classify.SegmentFacts) bool {
		p := program(s)
		return p == "env" || p == "printenv" || (p == "set" && len(s.Args) == 0) || credentialRead(s)
	}
	return earlierStage(segs, i, source) || anyNested(segs, i, source) || credentialRead(segs[i])
}

// credentialRead reports a segment that names a credential location of
// catalogue §2.4 in an argument or reads it through a redirection, and the
// keychain commands. Programs that do not read the content of their
// arguments, and the destination of cp and mv, do not count.
func credentialRead(s classify.SegmentFacts) bool { return credentialTarget(s) != "" }

// credentialTarget is the credential location that makes s a credential
// read (the keychain command for a credential store), or "" for none.
func credentialTarget(s classify.SegmentFacts) string {
	if subs, ok := keychainCommands()[program(s)]; ok && len(s.Args) > 0 && slices.Contains(subs, s.Args[0]) {
		return program(s) + " " + s.Args[0]
	}
	for _, r := range s.Redirs {
		if t := credentialWord(r.Target); (r.Op == "<" || r.Op == "<>") && t != "" {
			return t
		}
	}
	args := s.Args
	switch program(s) {
	case "mkdir", "chmod", "chown", "touch", "rm", "ls", "test", "[", "ssh-keygen":
		return ""
	case "cp", "mv":
		args = args[:max(len(args)-1, 0)]
	}
	for _, a := range args {
		if t := credentialWord(a); t != "" {
			return t
		}
	}
	return ""
}

// CredentialPaths returns the credential locations that command reads, in
// segment order and without repeats (SCN-701 evidence). It executes nothing;
// an error means the command was not assessed.
func CredentialPaths(command string) ([]string, error) {
	command, err := slashWindowsPaths(command)
	if err != nil {
		return nil, fmt.Errorf("credential paths: %w", err)
	}
	facts, err := classify.Facts(command)
	if err != nil {
		return nil, fmt.Errorf("credential paths: %w", err)
	}
	var out []string
	for _, s := range facts.Segments {
		if t := credentialTarget(s); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

// credentialWord returns the part of a command word that names a credential
// location: one of credentialPaths under a spelling of the home directory,
// or a .env file other than a template, or "" for none. The word is also
// read after = and @ (--env-file=.env, f=@~/.netrc).
func credentialWord(word string) string {
	word = strings.ReplaceAll(word, `\`, "/")
	for _, w := range strings.FieldsFunc(word, func(r rune) bool { return r == '=' || r == '@' }) {
		if base := path.Base(w); base == ".env" || strings.HasPrefix(base, ".env.") &&
			!slices.Contains([]string{".example", ".sample", ".template", ".dist"}, path.Ext(base)) {
			return w
		}
		rest, ok := afterHome(w)
		if !ok {
			continue
		}
		rest = path.Clean(rest)
		if slices.ContainsFunc(credentialPaths(), func(p string) bool { return rest == p || strings.HasPrefix(rest, p+"/") }) {
			return w
		}
	}
	return ""
}

// afterHome returns the part of w below the home directory: after a
// spelling of homePrefixes, or after the first three components of an
// absolute path with or without a drive letter, which is where the home
// directory of a named user is in the Linux, macOS and Windows layouts
// (/<parent>/<user>/, <drive>:/<parent>/<user>/). The parent name is not
// compared, so a credential path two levels below the root of another
// directory counts as well.
func afterHome(w string) (string, bool) {
	for _, h := range homePrefixes() {
		if rest, ok := strings.CutPrefix(w, h); ok {
			return rest, true
		}
	}
	if len(w) > 2 && w[1] == ':' && ('a' <= w[0]|0x20 && w[0]|0x20 <= 'z') {
		w = w[2:]
	}
	parts := strings.SplitN(w, "/", 4)
	if len(parts) < 4 || parts[0] != "" || parts[1] == "" || parts[2] == "" ||
		strings.HasPrefix(parts[1], ".") || strings.HasPrefix(parts[2], ".") {
		return "", false
	}
	return parts[3], true
}

// bypassFlag reports an agent CLI started with one of its bypass flags.
// The program name is normalised (claude.exe, Claude) and quotes inside a
// flag value are ignored (-c 'sandbox_mode="danger-full-access"').
func bypassFlag(s classify.SegmentFacts) bool {
	prog := program(s)
	b, ok := cliBypasses()[prog]
	if !ok || (b.sub != "" && (len(s.Args) == 0 || s.Args[0] != b.sub)) {
		return false
	}
	if slices.ContainsFunc(b.flags, func(f string) bool { return slices.Contains(s.Flags, f) }) {
		return true
	}
	args := make([]string, len(s.Args))
	for k, a := range s.Args {
		args[k] = strings.NewReplacer(`"`, "", "'", "").Replace(a)
	}
	for k, a := range args {
		if a == "--" {
			break
		}
		for _, p := range b.pairs {
			if a == p[0]+"="+p[1] || (a == p[0] && k+1 < len(args) && args[k+1] == p[1]) {
				return true
			}
		}
	}
	return false
}

// Patterns memoises DangerousPatterns for one run, so that a command string
// that appears in many nodes and rules is computed once (scan-engine
// §3.4 producer rule 3). The zero value is ready; a Patterns may be used by
// several goroutines.
type Patterns struct {
	mu      sync.Mutex
	compute func(string) ([]PatternMatch, error) // DangerousPatterns when nil
	memo    map[string]patternResult
}

type patternResult struct {
	matches []PatternMatch
	err     error
}

// NewPatterns returns an empty memo for one run.
func NewPatterns() *Patterns { return &Patterns{} }

// Of returns DangerousPatterns(command), computed on the first call for
// that string. Errors are memoised too.
func (p *Patterns) Of(command string) ([]PatternMatch, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.memo[command]
	if !ok {
		compute := p.compute
		if compute == nil {
			compute = DangerousPatterns
		}
		r.matches, r.err = compute(command)
		if p.memo == nil {
			p.memo = map[string]patternResult{}
		}
		p.memo[command] = r
	}
	return slices.Clone(r.matches), r.err
}

// Value returns the dangerous_patterns field for the command_line value of
// a command node: a list of {pattern, program, segment} maps in the order
// of DangerousPatterns. It is Unknown when the command is Unknown, is not a
// string, does not parse, or is a secret probe (only the redacted form is
// in the model, so the patterns cannot be assessed).
func (p *Patterns) Value(command model.Value) model.Value {
	loc := command.Loc()
	if command.IsUnknown() {
		return model.NewUnknown(command.UnknownReason(), loc)
	}
	s, isString := command.Str()
	if _, isProbe := command.Secret(); !isString || isProbe {
		return model.NewUnknown(reasonUnparsed, loc)
	}
	matches, err := p.Of(s)
	if err != nil {
		return model.NewUnknown(reasonUnparsed, loc)
	}
	items := make([]model.Value, len(matches))
	for i, m := range matches {
		items[i] = model.NewMap([]model.Member{
			{Key: "pattern", Value: model.NewString(m.Pattern, "", loc)},
			{Key: "program", Value: model.NewString(m.Program, "", loc)},
			{Key: "segment", Value: model.NewInt(int64(m.Segment), loc)},
		}, loc)
	}
	return model.NewList(items, loc)
}

// Annotate returns nodes with the field dangerous_patterns set on every
// command, hook or mcp_server node from its command_line (scan-engine
// §3.4). The input is not changed. A node without command_line gets Unknown.
func (p *Patterns) Annotate(nodes []model.Node) []model.Node {
	out := slices.Clone(nodes)
	for i, n := range out {
		if n.Kind != kindCommand && n.Kind != "hook" && n.Kind != "mcp_server" {
			continue
		}
		line := model.NewUnknown(reasonUnparsed, model.Loc{})
		fields := make([]model.Member, 0, len(n.Fields)+1)
		for _, f := range n.Fields {
			if f.Key == "command_line" {
				line = f.Value
			}
			if f.Key != "dangerous_patterns" && f.Key != "credential_paths" {
				fields = append(fields, f)
			}
		}
		patterns := p.Value(line)
		fields = append(fields, model.Member{Key: "dangerous_patterns", Value: patterns})
		out[i].Fields = append(fields, credentialPathsField(n.Kind, line, patterns)...)
	}
	return out
}

// credentialPathsField is the credential_paths field of a command node whose
// patterns contain credential_read: the locations it reads, local evidence
// only (never in an upload, as it is a command argument). Other nodes get
// none, and a command that cannot be assessed gets none too.
func credentialPathsField(kind string, line, patterns model.Value) []model.Member {
	s, isString := line.Str()
	if _, isProbe := line.Secret(); kind != kindCommand || !isString || isProbe || !slices.ContainsFunc(patterns.Items(), func(item model.Value) bool {
		name, _ := item.Get("pattern")
		v, _ := name.Str()
		return v == PatternCredentialRead
	}) {
		return nil
	}
	paths, err := CredentialPaths(s)
	if err != nil || len(paths) == 0 {
		return nil
	}
	items := make([]model.Value, len(paths))
	for i, t := range paths {
		items[i] = model.NewString(t, "", line.Loc())
	}
	return []model.Member{{Key: "credential_paths", Value: model.NewList(items, line.Loc())}}
}

// dangerousCommand is the dangerous_command operator (scan-engine §4.4):
// the operand is true or a list of pattern names, and the value is a
// command node, its dangerous_patterns field, or a command string, whose
// patterns contain (one of) the names. The test has three states: a value
// that was not assessed, a value of another type, and a dangerous_patterns
// field that is no list of named entries are Unknown, never False. Only a
// null value is False: it is no command. ok is false for a malformed operand
// or a name that is no pattern.
func (p *Patterns) dangerousCommand(operand Raw) (test func(model.Value) Tri, ok bool) {
	var names []string
	switch x := decode(operand).(type) {
	case bool:
		if !x {
			return nil, false
		}
		names = patternNames()
	case []any:
		for _, e := range x {
			name, isString := e.(string)
			if !isString || !slices.Contains(patternNames(), name) {
				return nil, false
			}
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, false
	}
	return func(v model.Value) Tri {
		if v.Kind() == model.KindMap {
			field, st := v.Get("dangerous_patterns")
			if st == model.StatusAbsent {
				// These node kinds require producer assessment (§3.4).
				// Missing output is not an assessed empty pattern list.
				kind, _ := v.Get("kind")
				name, _ := kind.Str()
				switch name {
				case kindCommand, "hook", "mcp_server":
					return Unknown
				}
				return False
			}
			// The field is a pattern list: a string in it is no command.
			if field.Kind() != model.KindList {
				return Unknown
			}
			v = field
		}
		if v.Kind() == model.KindString {
			v = p.Value(v)
		}
		// null is no command (a step without run): nothing to match. A
		// number or a bool is neither a command nor a pattern list: not
		// assessed, never False.
		if v.Kind() == model.KindNull {
			return False
		}
		if v.IsUnknown() || v.Kind() != model.KindList {
			return Unknown
		}
		result := False
		for _, item := range v.Items() {
			name, _ := item.Get("pattern")
			s, isString := name.Str()
			if !isString {
				result = Unknown
			} else if slices.Contains(names, s) {
				return True
			}
		}
		return result
	}, true
}
