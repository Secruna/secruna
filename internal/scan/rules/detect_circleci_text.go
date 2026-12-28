// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// CircleCIUntrustedText follows contributor text into agent and code sinks
// in the CircleCI model (SCN-654). The platform reference is UNVERIFIED.
type CircleCIUntrustedText struct{ CircleCIUntrustedFetch }

// Name is the detector name used in rule files.
func (CircleCIUntrustedText) Name() string { return "circleci_untrusted_text" }

// Version changes when source classification or hit multiplicity changes.
func (CircleCIUntrustedText) Version() int { return 2 }

// Kinds includes pipelines so generated configuration stays not assessed.
func (CircleCIUntrustedText) Kinds() []string {
	return []string{model.KindCIPipeline, model.KindCIJob, model.KindCIStep}
}

// Detect walks each job with the shared CI text-flow walker. Each run step
// has its own shell; files and explicit BASH_ENV exports survive to later steps.
func (CircleCIUntrustedText) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	clis, err := fetchParamsOf(in.Params, in.Lists)
	if err != nil {
		return DetectOutput{}, err
	}
	var out DetectOutput
	unknown := func(file string) {
		out.Unassessed = append(out.Unassessed, Unassessed{Path: file, Reason: reasonUnsupported, Detail: "CircleCI text flow or generated configuration cannot be judged"})
	}
	if in.Nodes == nil {
		unknown("")
		return out, nil
	}
	nodes := in.Nodes.Nodes()
	for _, n := range nodes {
		if stringAt(n.Root(), "platform") != circleciPlatform {
			continue
		}
		if n.Kind == model.KindCIPipeline || n.Kind == model.KindCIJob {
			complete, ok := ghaField(n.Root(), "model_complete").Bool()
			if !ok || !complete {
				unknown(n.File)
			}
		}
	}
	for _, c := range circleJobs(nodes) {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		c.text(nodes, clis, &out, unknown)
	}
	slices.SortStableFunc(out.Hits, CompareHits)
	// Identical calls in a step are separate occurrences. The finding builder
	// numbers repeated identities so each can be baselined independently.
	slices.SortFunc(out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	out.Unassessed = slices.Compact(out.Unassessed)
	return out, nil
}

func (c circleJob) text(nodes []model.Node, clis []agentCLI, out *DetectOutput, unknown func(string)) {
	s := &textStep{job: c.root, files: map[string]string{}, p: textPlatform{named: func(string) string { return "" }, commandSource: circleTextSource}}
	persistent := map[string]string{}
	windows := c.windows()
	for _, i := range c.steps {
		n := nodes[i]
		root := n.Root()
		if stringAt(root, "uses") == "attach_workspace" || stringAt(root, "uses") == "restore_cache" {
			unknown(c.file)
		}
		run := ghaField(root, "run")
		raw, ok := run.Str()
		if !ok {
			if run.Kind() != model.KindNull {
				unknown(c.file)
			}
			continue
		}
		text, restore, literal, unresolved := circleTextTemplates(raw)
		if unresolved || windows || circleForeignShebang(raw) {
			unknown(c.file)
		}
		s.vars = maps.Clone(persistent)
		s.p.literal = literal
		for _, env := range []model.Value{ghaField(ghaField(c.root, "reachable_variables"), "env"), ghaField(root, "env")} {
			for _, m := range env.Members() {
				value, known := m.Value.Str()
				if !known {
					unknown(c.file)
					continue
				}
				normalized, _, source, unread := circleTextTemplates(value)
				if unread {
					unknown(c.file)
				}
				if src := source(normalized); src != "" {
					s.vars[m.Key] = src
				} else {
					delete(s.vars, m.Key)
				}
			}
		}
		s.p.hit = func(_ *textStep, n model.Node, i int, sink, src, seg string) DetectHit {
			if templateSource := literal(seg); templateSource != "" {
				sink, src = "template", templateSource
			}
			return circleTextHit(c, n, i, sink, src, restore(seg))
		}
		start := len(s.hits)
		s.walkText(n, i, text, clis, 0)
		// Even an echo, assignment or quoted here-document contains shell code
		// after compile-time replacement. Record one template sink per step.
		if literal(text) != "" && !slices.ContainsFunc(s.hits[start:], func(h DetectHit) bool { v, _ := h.Evidence["sink"].Str(); return v == "template" }) {
			for _, line := range strings.Split(text, "\n") {
				if literal(line) != "" {
					s.hits = append(s.hits, circleTextHit(c, n, i, "template", refSourceWebhook, restore(strings.TrimSpace(line))))
					break
				}
			}
		}
		if !circleBashEnv(s, text, persistent) {
			unknown(c.file)
		}
	}
	if s.unparsed != "" {
		unknown(c.file)
	}
	if s.agent {
		out.Hits = append(out.Hits, s.hits...)
	}
}

// windows reports whether the job names a Windows machine, whose steps may run
// in PowerShell. The model does not hold the shell key of a step or executor.
func (c circleJob) windows() bool {
	return strings.Contains(strings.ToLower(stringAt(c.root, "resource_class")+" "+stringAt(c.root, "image")), "windows")
}

// circleForeignShebang reports whether a script names an interpreter that the
// POSIX shell walker cannot read.
func circleForeignShebang(script string) bool {
	line, _, _ := strings.Cut(script, "\n")
	interpreter, ok := strings.CutPrefix(line, "#!")
	if !ok {
		return false
	}
	words := strings.Fields(interpreter)
	if len(words) > 1 && path.Base(words[0]) == "env" {
		words = words[1:]
	}
	return len(words) == 0 || !slices.Contains([]string{"sh", "bash", "dash", "ash", "ksh", "zsh"}, path.Base(words[0]))
}

func circleTextHit(c circleJob, n model.Node, i int, sink, src, seg string) DetectHit {
	index, _ := ghaField(n.Root(), "index").Int()
	return DetectHit{Subject: i, Location: lineLocation(n), Evidence: map[string]model.Value{
		"file": ghaString(n.File), "workflow": ghaField(c.root, "workflow"), "job": ghaString(stringAt(c.root, "id")),
		"step": ghaString(cmp.Or(stringAt(n.Root(), "name"), fmt.Sprint(index))), "source": ghaString(src),
		"sink": ghaString(sink), "line": ghaString(seg), "generated_config": ghaString(notAssessed),
	}}
}

// circleTextTemplates shields templates from shell here-document parsing.
// Unknown trigger-parameter names are never guessed. Markers cannot collide
// with input and are removed from evidence before it leaves the detector.
func circleTextTemplates(text string) (string, func(string) string, func(string) string, bool) {
	prefix := "SECRUNA_CC_VALUE_"
	for strings.Contains(text, prefix) {
		prefix += "_"
	}
	var pairs, sources []string
	unresolved := false
	for pos := 0; pos < len(text); {
		start := strings.Index(text[pos:], "<<")
		if start < 0 {
			break
		}
		start += pos
		end := strings.Index(text[start+2:], ">>")
		if end < 0 {
			rest := strings.TrimSpace(text[start+2:])
			unresolved = unresolved || strings.HasPrefix(rest, "pipeline.") || strings.HasPrefix(rest, "parameters.")
			break
		}
		end += start + 4
		raw := text[start:end]
		name := strings.TrimSpace(raw[2 : len(raw)-2])
		// A real shell here-document is not a CircleCI template.
		if !strings.HasPrefix(name, "pipeline.") && !strings.HasPrefix(name, "parameters.") {
			pos = start + 2
			continue
		}
		marker := fmt.Sprintf("%s%d_", prefix, len(pairs))
		if name == "pipeline.trigger_parameters.webhook.body" {
			sources = append(sources, marker)
		} else if !circleTextExcludedTemplate(name) {
			unresolved = true
		}
		pairs = append(pairs, marker, raw)
		text = text[:start] + marker + text[end:]
		pos = start + len(marker)
	}
	restore := strings.NewReplacer(pairs...).Replace
	literal := func(text string) string {
		for _, marker := range sources {
			if strings.Contains(text, marker) {
				return refSourceWebhook
			}
		}
		return ""
	}
	return text, restore, literal, unresolved
}

// circleTextExcludedTemplate lists the known exclusions for this text rule.
// Other pipeline values remain unresolved, including unverified source names.
func circleTextExcludedTemplate(name string) bool {
	switch name {
	case "pipeline.git.branch", "pipeline.git.tag", "pipeline.git.revision", "pipeline.git.base_revision", "pipeline.id":
		return true
	default:
		parameter, ok := strings.CutPrefix(name, "pipeline.parameters.")
		return ok && parameter != ""
	}
}

// circleTextSource recognises command output, not merely a URL in an argument.
// A hash-only log format carries none of the catalogue's contributor text.
func circleTextSource(seg string) string {
	words := shellWords(seg)
	if len(words) == 0 {
		return ""
	}
	pr := slices.ContainsFunc(circlePRMarkers, func(m string) bool { return strings.Contains(seg, m) })
	pr = pr || strings.Contains(seg, "/issues/") && strings.Contains(seg, "/comments")
	if (words[0] == "curl" || words[0] == "wget" || words[0] == "gh" || words[0] == "glab") && pr {
		return refSourcePRAPI
	}
	return gitLogSource(words)
}

// gitLogSource is the source of the commit text that the words of a git log
// or git show print; "" for another command and for a log of hashes and dates.
func gitLogSource(words []string) string {
	if words[0] != "git" {
		return ""
	}
	args := words[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env":
			if len(args) < 2 {
				return ""
			}
			args = args[2:]
		default:
			args = args[1:]
		}
	}
	if len(args) == 0 || (args[0] != "log" && args[0] != "show") {
		return ""
	}
	format, patch, extra := "", args[0] == "show", false
	for _, arg := range args[1:] {
		if arg == "--" {
			break // the rest names paths, not options
		}
		value, isFormat := strings.CutPrefix(arg, "--format=")
		if !isFormat {
			value, isFormat = strings.CutPrefix(arg, "--pretty=")
		}
		switch {
		case isFormat:
			format = value
		case arg == "-s" || arg == "--no-patch":
			patch = false // of git show; an option that adds output still counts
		case strings.HasPrefix(arg, "-") && !circleTextQuietOption(arg):
			extra = true
		}
	}
	if !patch && !extra && circleTextSafeFormat(format) {
		return ""
	}
	return textSourceGitLog
}

// circleTextQuietOption reports whether a git log option only selects or
// orders commits or renders dates and hashes. Any other option may print a
// patch, file names or a message, or replace the format (--oneline).
func circleTextQuietOption(arg string) bool {
	name, _, _ := strings.Cut(arg, "=")
	if strings.Trim(strings.TrimPrefix(name, "-n"), "-0123456789") == "" {
		return true // -1, -n, -n1
	}
	return slices.Contains([]string{
		"--max-count", "--skip", "--since", "--after", "--until", "--before", "--author", "--committer", "--grep",
		"--merges", "--no-merges", "--first-parent", "--reverse", "--all", "--branches", "--tags", "--remotes",
		"--date", "--abbrev", "--abbrev-commit", "--no-abbrev-commit", "--no-color",
	}, name)
}

// circleTextSafeFormat excludes only explicit hashes, dates and separators.
// Contributor fields, named formats and unknown placeholders remain sources.
func circleTextSafeFormat(format string) bool {
	format = strings.TrimPrefix(strings.TrimPrefix(format, "tformat:"), "format:")
	if !strings.Contains(format, "%") {
		return false
	}
	for {
		_, rest, found := strings.Cut(format, "%")
		if !found {
			return true
		}
		matched := false
		for _, safe := range []string{"H", "h", "T", "t", "P", "p", "at", "aI", "ai", "aD", "ad", "as", "ct", "cI", "ci", "cD", "cd", "cs", "%", "n"} {
			if after, ok := strings.CutPrefix(rest, safe); ok {
				format, matched = after, true
				break
			}
		}
		if !matched {
			return false
		}
	}
}

// circleBashEnv follows literal echo/printf export assignments. Other writes
// may define arbitrary shell code, so remain not assessed.
func circleBashEnv(s *textStep, text string, persistent map[string]string) bool {
	known := true
	for _, cmd := range shellCommands(text) {
		words := shellWords(cmd.text)
		if len(words) == 0 {
			continue
		}
		file := outputFile(words)
		if file != "$BASH_ENV" && file != "${BASH_ENV}" {
			continue
		}
		payload := ""
		if words[0] == "echo" && len(words) > 1 {
			payload = words[1]
		}
		if words[0] == "printf" && len(words) > 2 && words[1] == `%s\n` {
			payload = words[2]
		}
		m := shell().assign.FindStringSubmatch(payload)
		if m == nil {
			known = false
			continue
		}
		if src := s.source(m[2]); src != "" {
			persistent[m[1]] = src
		} else {
			delete(persistent, m[1])
		}
	}
	return known
}
