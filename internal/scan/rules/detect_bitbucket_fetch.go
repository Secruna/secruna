// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
)

// The ref sources of bitbucket_untrusted_fetch (evidence ref_source).
const (
	refSourcePRAPI  = "pr_api"
	refSourceCustom = "custom_variable"
)

// bitbucketPlatform is the platform of the nodes the detector reads.
const bitbucketPlatform = "bitbucket-pipelines"

// notAssessed is the evidence value of a fact that is not in the file.
const notAssessed = "not_assessed"

// The details of the detector's unassessed records (fixed text, SEC-4).
const (
	detailFetchDir  = "the agent's directory after an untrusted fetch cannot be judged"
	detailFetchPipe = "a pipe after an untrusted fetch may run an agent"
	detailFetchLine = "a script line before the agent cannot be judged"
	detailFetchGit  = "a git command with an untrusted value cannot be judged"
	detailFetchEval = "a command built from an untrusted value cannot be judged"
)

// maxShellDepth bounds the nesting of sh -c and eval the detector reads.
const maxShellDepth = 4

// prAPIResource marks a read of the pull-request API of Bitbucket Cloud:
// /2.0/repositories/{workspace}/{repo_slug}/pullrequests and its
// sub-resources.
const prAPIResource = "/pullrequests"

// shellPatterns are the shell forms the Bitbucket detectors read: a
// variable assignment, a variable reference and a here-document operator
// with its delimiter (a quoted delimiter turns expansion in the body off).
type shellPatterns struct {
	assign  *regexp.Regexp
	varRef  *regexp.Regexp
	heredoc *regexp.Regexp
}

// shellForms compiles the forms on first use, not at initialisation
// (guard-runtime §2.1 rule 3).
var shellForms = sync.OnceValues(func() (*shellPatterns, error) { //nolint:gochecknoglobals // immutable, compiled once
	return &shellPatterns{
		assign:  regexp.MustCompile(`^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$`),
		varRef:  regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`),
		heredoc: regexp.MustCompile(`<<-?[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)['"]?`),
	}, nil
})

// shell returns the compiled shell forms.
func shell() *shellPatterns {
	f, _ := shellForms() // the error is always nil
	return f
}

var errFetchParams = errors.New("rules: bitbucket_untrusted_fetch: invalid params")

// BitbucketUntrustedFetch is the detector bitbucket_untrusted_fetch of
// SCN-642: in one Bitbucket Pipelines step, a git fetch, checkout, switch,
// reset or clone whose ref, commit or repository comes from a
// custom-pipeline variable or from the pull-request API, into the directory
// in which an agent CLI of the same step is started later. It reads the
// ci_job and ci_step nodes of the Bitbucket parser.
type BitbucketUntrustedFetch struct{}

// Name is the detector name used in rule files.
func (BitbucketUntrustedFetch) Name() string { return "bitbucket_untrusted_fetch" }

// Version is the detector version.
func (BitbucketUntrustedFetch) Version() int { return 1 }

// Kinds lists the node kinds the detector reads.
func (BitbucketUntrustedFetch) Kinds() []string {
	return []string{model.KindCIJob, model.KindCIStep}
}

// CheckParams validates the params: agent_clis, the name of a data list of
// "<program> <marker>" entries. Unknown keys are errors.
func (BitbucketUntrustedFetch) CheckParams(params map[string]any, lists DataLists) error {
	_, err := fetchParamsOf(params, lists)
	return err
}

// agentCLI is a program of agent_clis with its non-interactive markers: an
// option (flags) or a first positional argument (sub).
type agentCLI struct {
	program string
	flags   []string
	sub     string
}

func fetchParamsOf(params map[string]any, lists DataLists) ([]agentCLI, error) {
	name, ok := params["agent_clis"].(string)
	if !ok || len(params) != 1 {
		return nil, errFetchParams
	}
	items, ok := lists.Get(name)
	if !ok {
		return nil, errFetchParams
	}
	var out []agentCLI
	for _, v := range items {
		program, marker, _ := strings.Cut(v, " ")
		i := slices.IndexFunc(out, func(c agentCLI) bool { return c.program == program })
		if i < 0 {
			out, i = append(out, agentCLI{program: program}), len(out)
		}
		if strings.HasPrefix(marker, "-") {
			out[i].flags = append(out[i].flags, marker)
		} else {
			out[i].sub = marker
		}
	}
	return out, nil
}

// untrustedFetch is a git command of a step that fetches untrusted code.
type untrustedFetch struct {
	loc      Location
	cmd, ref string
	source   string
	dir      string // relative to the clone directory; "" when unknown
}

// fetchSpec is what differs between the platforms whose jobs the fetch
// walk reads.
type fetchSpec struct {
	// named is the source of an untrusted variable, "" for any other.
	named func(name string) string
	// subst marks a command substitution whose output is untrusted (source
	// substSource): one that contains any of the markers.
	subst       []string
	substSource string
	// literal returns the bounds of the first untrusted expression of a
	// text with its source, or -1; nil matches nothing.
	literal func(text string) (start, end int, source string)
	// words joins the words of a simple command that the platform reads as
	// one (a template); nil keeps them.
	words func([]string) []string
	// shell names the shell a phase runs in: phases with the same shell
	// share their directory and variables.
	shell func(phase string) string
	// hit builds the hit of an agent call after the fetch f.
	hit func(j *fetchJob, n model.Node, i int, line Location, agent string, f untrustedFetch) DetectHit
}

// bitbucketFetchSpec reads custom-pipeline variables and the pull-request
// API; script and after-script are separate shells.
func bitbucketFetchSpec(custom []string) fetchSpec {
	return fetchSpec{
		named: func(name string) string {
			if slices.Contains(custom, name) {
				return refSourceCustom
			}
			return ""
		},
		subst: []string{prAPIResource}, substSource: refSourcePRAPI,
		shell: func(phase string) string { return phase },
		hit:   (*fetchJob).bitbucketHit,
	}
}

// fetchJob is the state of one step (ci_job) while its lines are walked.
type fetchJob struct {
	job     model.Value
	spec    fetchSpec
	base    map[string]string // shell variables every shell of the job starts with
	vars    map[string]string
	cwd     string // "" when unknown
	phase   string
	depth   int // nesting of sh -c and eval
	fetches []untrustedFetch
	// pending is the reason and detail of an earlier line that cannot be
	// judged, recorded when an agent call is not matched.
	pending, pendingDetail string
	reason, detail         string
}

// Detect runs on one unit: ci_step nodes of Bitbucket Pipelines grouped by
// (file, job) in model order, each walked in line order.
func (BitbucketUntrustedFetch) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	jobs, order, byJob := bitbucketSteps(nodes)
	var out DetectOutput
	for _, k := range order {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		file, _, _ := strings.Cut(k, "\x00")
		env, _ := jobs[k].Get("reachable_variables")
		vars, _ := env.Get("env")
		var custom []string
		for _, m := range vars.Members() {
			custom = append(custom, m.Key)
		}
		j := &fetchJob{job: jobs[k], cwd: ".", vars: map[string]string{}, spec: bitbucketFetchSpec(custom)}
		out.Hits = append(out.Hits, j.walk(nodes, byJob[k], clis)...)
		if j.reason != "" {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: j.reason, Detail: j.detail})
		}
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int {
		return strings.Compare(a.Path+"\x00"+a.Reason+"\x00"+a.Detail, b.Path+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

// later keeps the first reason why an earlier line cannot be judged.
func (j *fetchJob) later(reason, detail string) {
	if j.pending == "" {
		j.pending, j.pendingDetail = reason, detail
	}
}

// unassessed records the first reason why the step cannot be judged.
func (j *fetchJob) unassessed(reason, detail string) {
	if j.reason == "" {
		j.reason, j.detail = reason, detail
	}
}

// walk reads the lines of one step. Each shell (spec.shell) starts in the
// clone directory with the base variables, while the files a fetch wrote
// stay.
func (j *fetchJob) walk(nodes []model.Node, steps []int, clis []agentCLI) []DetectHit {
	var hits []DetectHit
	for _, i := range steps {
		root := nodes[i].Root()
		if phase := j.spec.shell(stringAt(root, "phase")); phase != j.phase {
			j.phase, j.cwd, j.vars = phase, ".", map[string]string{}
			maps.Copy(j.vars, j.base)
		}
		if pipe, _ := root.Get("pipe"); pipe.Kind() != model.KindNull {
			if len(j.fetches) > 0 {
				j.unassessed(reasonUnsupported, detailFetchPipe)
			}
			continue
		}
		run, _ := root.Get("run")
		text, ok := run.Str()
		if !ok {
			if run.Kind() != model.KindNull {
				j.later(unjudged(run), detailFetchLine)
			}
			continue
		}
		line := lineLocation(nodes[i])
		for _, seg := range shellSegments(text) {
			if h, ok := j.segment(nodes[i], i, line, seg, clis); ok {
				hits = append(hits, h)
			}
		}
	}
	return hits
}

// segment reads one simple command of a line; it returns the hit when the
// command is an agent call after an untrusted fetch into its directory.
func (j *fetchJob) segment(n model.Node, i int, line Location, seg string, clis []agentCLI) (DetectHit, bool) {
	words := shellWords(seg)
	if j.spec.words != nil {
		words = j.spec.words(words)
	}
	if len(words) == 1 {
		if m := shell().assign.FindStringSubmatch(seg); m != nil {
			if _, src := j.taint(m[2]); src != "" {
				j.vars[m[1]] = src
			} else {
				delete(j.vars, m[1])
			}
			return DetectHit{}, false
		}
	}
	for len(words) > 0 && shell().assign.MatchString(words[0]) {
		words, seg = words[1:], strings.TrimSpace(strings.TrimPrefix(seg, words[0]))
	}
	if len(words) == 0 {
		return DetectHit{}, false
	}
	if _, src := j.taint(words[0]); src != "" {
		j.later(reasonUnsupported, detailFetchEval)
		return DetectHit{}, false
	}
	program := path.Base(words[0])
	switch {
	case words[0] == "cd":
		j.cwd = changeDir(j.cwd, words[1:])
	case program == "git":
		j.git(line, seg, words[1:])
	case words[0] == "eval":
		return j.nested(n, i, line, strings.Join(words[1:], " "), clis, false)
	case slices.Contains(shellPrograms, program):
		if script, ok := shellScript(words[1:]); ok {
			return j.nested(n, i, line, script, clis, true)
		}
	default:
		return j.agentCall(n, i, line, agentOf(words, clis))
	}
	return DetectHit{}, false
}

// shellPrograms are the shells whose -c script the detector reads.
var shellPrograms = []string{"sh", "bash", "dash", "zsh", "ksh"} //nolint:gochecknoglobals // immutable table

// shellScript is the script of a shell's -c option, from its arguments:
// the first word after the options when one of them holds c.
func shellScript(args []string) (string, bool) {
	c := false
	for _, a := range args {
		if a == "--" || !strings.HasPrefix(a, "-") {
			return a, c && a != "--"
		}
		c = c || (!strings.HasPrefix(a, "--") && strings.Contains(a, "c"))
	}
	return "", false
}

// nested reads the script of eval (the same shell) or of sh -c (a child
// shell: its directory and variables do not carry back, its files do).
func (j *fetchJob) nested(n model.Node, i int, line Location, script string, clis []agentCLI, child bool) (DetectHit, bool) {
	if j.depth >= maxShellDepth {
		j.later(reasonUnsupported, detailFetchEval)
		return DetectHit{}, false
	}
	cwd, vars := j.cwd, j.vars
	if child {
		j.vars = maps.Clone(vars)
	}
	j.depth++
	defer func() {
		j.depth--
		if child {
			j.cwd, j.vars = cwd, vars
		}
	}()
	for _, seg := range shellSegments(script) {
		if h, ok := j.segment(n, i, line, seg, clis); ok {
			return h, true
		}
	}
	return DetectHit{}, false
}

// agentCall returns the hit of an agent call after an untrusted fetch into
// its directory, or records why the call cannot be judged.
func (j *fetchJob) agentCall(n model.Node, i int, line Location, agent string) (DetectHit, bool) {
	if agent == "" {
		return DetectHit{}, false
	}
	for _, f := range j.fetches {
		if f.dir != "" && j.cwd != "" && f.dir == j.cwd {
			return j.spec.hit(j, n, i, line, agent, f), true
		}
	}
	if len(j.fetches) > 0 && (j.cwd == "" || slices.ContainsFunc(j.fetches, func(f untrustedFetch) bool { return f.dir == "" })) {
		j.unassessed(reasonUnsupported, detailFetchDir)
	}
	if j.pending != "" {
		j.unassessed(j.pending, j.pendingDetail)
	}
	return DetectHit{}, false
}

// gitFetchCommands are the git commands that put a ref's files into a
// directory.
var gitFetchCommands = []string{"fetch", "checkout", "switch", "reset", "clone", "pull"} //nolint:gochecknoglobals // immutable table

// gitOptsWithValue are the global git options that take the next word.
var gitOptsWithValue = []string{"-c", "--config-env", "--namespace", "--super-prefix"} //nolint:gochecknoglobals // immutable table

// git records a git command (args after the program) that fetches a ref
// from an untrusted source. Another git command with an untrusted value
// cannot be judged; a separate git or work-tree directory leaves the
// fetch's directory unknown.
func (j *fetchJob) git(line Location, seg string, args []string) {
	dir, k := j.cwd, 0
	for ; k < len(args) && strings.HasPrefix(args[k], "-"); k++ {
		switch a := args[k]; {
		case a == "-C" && k+1 < len(args):
			k++
			dir = joinDir(dir, args[k])
		case a == "--git-dir" || a == "--work-tree":
			k++
			dir = ""
		case strings.HasPrefix(a, "--git-dir=") || strings.HasPrefix(a, "--work-tree="):
			dir = ""
		case slices.Contains(gitOptsWithValue, a):
			k++
		}
	}
	if k >= len(args) {
		return
	}
	rest := args[k+1:]
	ref, src := j.taint(strings.Join(rest, " "))
	if src == "" {
		return
	}
	if !slices.Contains(gitFetchCommands, args[k]) {
		j.later(reasonUnsupported, detailFetchGit)
		return
	}
	if args[k] == "clone" {
		dir = joinDir(dir, cloneDir(rest))
	}
	j.fetches = append(j.fetches, untrustedFetch{loc: line, cmd: strings.TrimSpace(seg), ref: ref, source: src, dir: dir})
}

// taint returns the first expression of text whose value is untrusted (an
// untrusted variable of the spec, a shell variable that holds such a value,
// a command substitution or a word with the spec's marker), with its
// source.
func (j *fetchJob) taint(text string) (expr, source string) {
	at := -1
	for _, m := range shell().varRef.FindAllStringSubmatchIndex(text, -1) {
		var name string
		if m[2] >= 0 {
			name = text[m[2]:m[3]] // ${NAME}
		} else {
			name = text[m[4]:m[5]] // $NAME
		}
		src := j.vars[name]
		if s := j.spec.named(name); s != "" {
			src = s
		}
		if src != "" {
			at, expr, source = m[0], text[m[0]:m[1]], src
			break
		}
	}
	for _, marker := range j.spec.subst {
		s, e := substitution(text, marker)
		if bs, be := backticks(text, marker); bs >= 0 && (s < 0 || bs < s) {
			s, e = bs, be
		}
		if s >= 0 && (at < 0 || s < at) {
			at, expr, source = s, text[s:e], j.spec.substSource
		}
	}
	if j.spec.literal != nil {
		if s, e, src := j.spec.literal(text); s >= 0 && (at < 0 || s < at) {
			expr, source = text[s:e], src
		}
	}
	return expr, source
}

// literalWord is a fetchSpec literal: the first word of a text that
// contains marker, with source.
func literalWord(marker, source string) func(string) (int, int, string) {
	return func(text string) (int, int, string) {
		s, e := markedWord(text, marker)
		return s, e, source
	}
}

// markedWord returns the bounds of the first word of text that contains
// marker, or -1; words end at blanks and quotes.
func markedWord(text, marker string) (int, int) {
	k := strings.Index(text, marker)
	if marker == "" || k < 0 {
		return -1, -1
	}
	const stops = " \t\n\"'`;"
	s := strings.LastIndexAny(text[:k], stops) + 1
	e := len(text)
	if n := strings.IndexAny(text[k:], stops); n >= 0 {
		e = k + n
	}
	return s, e
}

// backticks returns the bounds of the first `…` of text that contains
// marker, or -1; an unclosed one runs to the end of text.
func backticks(text, marker string) (int, int) {
	for start := 0; start < len(text); {
		i := strings.IndexByte(text[start:], '`')
		if i < 0 {
			break
		}
		i += start
		end := len(text)
		if k := strings.IndexByte(text[i+1:], '`'); k >= 0 {
			end = i + k + 2
		}
		if strings.Contains(text[i:end], marker) {
			return i, end
		}
		start = end
	}
	return -1, -1
}

// substitution returns the bounds of the first $( … ) of text that contains
// marker, or -1.
func substitution(text, marker string) (int, int) {
	for start := 0; ; {
		i := strings.Index(text[start:], "$(")
		if i < 0 {
			return -1, -1
		}
		i += start
		depth, end := 0, len(text)
		for k := i + 1; k < len(text); k++ {
			switch text[k] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 {
				end = k + 1
				break
			}
		}
		if strings.Contains(text[i:end], marker) {
			return i, end
		}
		start = i + 2
	}
}

// bitbucketHit is the hit of the agent call of the step node n (position
// i) after f.
func (j *fetchJob) bitbucketHit(n model.Node, i int, line Location, agent string, f untrustedFetch) DetectHit {
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	root := n.Root()
	step := cmp.Or(stringAt(j.job, "name"), stringAt(root, "job"))
	return DetectHit{
		Subject:  i,
		Location: line,
		Related:  []Location{f.loc},
		Evidence: map[string]model.Value{
			"file":                 str(n.File),
			"pipeline":             str(stringAt(j.job, "pipeline")),
			"step":                 str(step),
			"fetch_command":        str(f.cmd),
			"ref_expression":       str(f.ref),
			"ref_source":           str(f.source),
			"allowed_values":       str(notAssessed), // the parser does not record allowed-values
			"api_caller":           str(notAssessed),
			"checkout_dir":         model.NewNull(model.Loc{}), // null = the agent's directory, which every hit fetched into
			"agent":                str(agent),
			"repository_variables": str(notAssessed),
		},
	}
}

// lineLocation is the location of a script line: its file and line.
func lineLocation(n model.Node) Location {
	idx, _ := n.Root().Get("index")
	return Location{Path: n.File, Line: idx.Loc().Line}
}

// agentOf returns the program of an agent CLI call with its
// non-interactive marker, or "".
func agentOf(words []string, clis []agentCLI) string {
	program := path.Base(words[0])
	for _, c := range clis {
		if c.program != program {
			continue
		}
		args := words[1:]
		if c.sub != "" {
			if i := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") }); i >= 0 && args[i] == c.sub {
				return program
			}
			continue
		}
		if slices.ContainsFunc(args, func(a string) bool {
			return slices.ContainsFunc(c.flags, func(f string) bool {
				return a == f || (strings.HasPrefix(f, "--") && strings.HasPrefix(a, f+"="))
			})
		}) {
			return program
		}
	}
	return ""
}

// changeDir is the directory after cd with args from cwd, or "" when it
// cannot be judged (a variable, a template, an absolute path, no argument,
// "-").
func changeDir(cwd string, args []string) string {
	if cwd == "" || len(args) != 1 || strings.ContainsAny(args[0], "$`~<") || strings.HasPrefix(args[0], "/") || args[0] == "-" {
		return ""
	}
	return joinDir(cwd, args[0])
}

// joinDir joins a relative directory to dir; "" when either is unknown, rel
// holds a variable or a template, or rel leaves the clone directory.
func joinDir(dir, rel string) string {
	if dir == "" || rel == "" || strings.ContainsAny(rel, "$`~<") || strings.HasPrefix(rel, "/") {
		return ""
	}
	out := path.Clean(path.Join(dir, rel))
	if out == ".." || strings.HasPrefix(out, "../") {
		return ""
	}
	return out
}

// cloneOptsWithValue are the git clone options that take the next word.
var cloneOptsWithValue = []string{ //nolint:gochecknoglobals // immutable table
	"-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--reference", "--separate-git-dir",
	"--template", "-j", "--jobs", "--filter", "--shallow-since", "--shallow-exclude", "-u", "--upload-pack",
}

// cloneDir is the directory git clone writes, from its arguments: the
// second positional argument, else the repository's base name without
// .git; "" when it cannot be judged.
func cloneDir(args []string) string {
	var pos []string
	for k := 0; k < len(args); k++ {
		a := args[k]
		switch {
		case a == "--":
			pos = append(pos, args[k+1:]...)
			k = len(args)
		case slices.Contains(cloneOptsWithValue, a):
			k++
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	switch {
	case len(pos) >= 2:
		return pos[1]
	case len(pos) == 1:
		base := strings.TrimSuffix(path.Base(strings.TrimRight(pos[0], "/")), ".git")
		if base == "" || base == "." || strings.ContainsAny(base, "$`:<") {
			return ""
		}
		return base
	}
	return ""
}

// shellSegments splits a script line into simple commands at ;, &, |, &&,
// || and newlines outside quotes and command substitutions. The operators
// inside [[ … ]] do not end a command.
func shellSegments(text string) []string {
	var out []string
	for _, c := range shellCommands(text) {
		out = append(out, c.text)
	}
	return out
}

// shellCommand is a simple command of a script line; piped is true when a
// single | feeds it the output of the command before it.
type shellCommand struct {
	text  string
	piped bool
}

// shellCommands is shellSegments with the pipes between the commands.
func shellCommands(text string) []shellCommand {
	var (
		out          []shellCommand
		cur          strings.Builder
		quote        byte
		depth        int
		prevDollarAt = -2
		piped, next  bool
		test         bool
		lastTest     = strings.LastIndex(text, " ]]")
	)
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			out, piped = append(out, shellCommand{text: s, piped: piped}), false
		}
		cur.Reset()
		piped = piped || next
		next = false
	}
	for k := 0; k < len(text); k++ {
		c := text[k]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\' && k+1 < len(text):
			cur.WriteByte(c)
			k++
			c = text[k]
		case c == '$':
			prevDollarAt = k
		case c == '(' && prevDollarAt == k-1:
			depth++
		case c == ')' && depth > 0:
			depth--
		case quote == '"' || quote == '`':
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case depth == 0 && k < lastTest && strings.HasPrefix(text[k:], "[[ ") && startsCommand(cur.String()):
			test = true
		case test && strings.HasPrefix(text[k:], " ]]"):
			test = false
		case test && depth == 0 && (c == '&' || c == '|'):
		case depth == 0 && (c == ';' || c == '&' || c == '|' || c == '\n'):
			test = false
			next = c == '|' && (k+1 >= len(text) || text[k+1] != '|') && (k == 0 || text[k-1] != '|')
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

// startsCommand reports whether a command starts after the text before it:
// nothing or only shell keywords.
func startsCommand(before string) bool {
	for w := range strings.FieldsSeq(before) {
		if !shellKeyword(w) {
			return false
		}
	}
	return true
}

// shellWords splits a simple command into words at blanks outside quotes
// and command substitutions, and removes the quotes.
func shellWords(seg string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote byte
		depth int
		word  bool
	)
	for k := 0; k < len(seg); k++ {
		c := seg[k]
		switch {
		case quote != 0 && c == quote && depth == 0:
			quote = 0
			continue
		case quote == 0 && depth == 0 && (c == '"' || c == '\''):
			quote, word = c, true
			continue
		case quote != '\'' && c == '$' && k+1 < len(seg) && seg[k+1] == '(':
			depth++
		case depth > 0 && c == ')':
			depth--
		case quote == 0 && depth == 0 && (c == ' ' || c == '\t'):
			if word {
				out = append(out, cur.String())
				cur.Reset()
			}
			word = false
			continue
		}
		cur.WriteByte(c)
		word = true
	}
	if word {
		out = append(out, cur.String())
	}
	return out
}
