// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// The details of the unassessed records of bitbucket_oidc and
// bitbucket_secret_exposure (fixed text, SEC-4).
const (
	detailBitbucketOIDC       = "the oidc value of the agent step cannot be read"
	detailBitbucketDeployment = "the deployment of the agent step cannot be read"
	detailBitbucketRedacted   = "a script line of the agent step is redacted as a secret"
	detailBitbucketLong       = "a script line of the agent step is too long to be judged"
	detailBitbucketPipe       = "a pipe of the agent step or its variables cannot be read"
	detailBitbucketCustom     = "the custom-pipeline variable names of the agent step cannot be read"
)

// ciModelKeys are the model credentials of an agent step on Azure Pipelines,
// Bitbucket Pipelines and CircleCI. GitLab CI has a longer list of its own,
// gitlabModelKeys; SCN-638 adds those of ghaCLICredentialEnv.
var ciModelKeys = []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"} //nolint:gochecknoglobals // immutable table

// shellNames are the shell and process variables that a workspace or
// repository variable must not take, and the special parameter $_; the
// pattern of shell().varRef matches no positional or other special
// parameter.
var shellNames = []string{ //nolint:gochecknoglobals // immutable table
	"HOME", "PATH", "PWD", "OLDPWD", "SHELL", "USER", "HOSTNAME", "IFS", "TERM", "LANG", "TMPDIR", "_",
}

// stepLocation is the location of the step's key.
func (s *agentStep) stepLocation() Location {
	id, _ := s.job.Get("id")
	return Location{Path: s.file, Line: id.Loc().Line}
}

// deploymentOf is the deployment evidence of a step: its environment, null
// when it names none, not_assessed when the value cannot be read.
func deploymentOf(job model.Value) model.Value {
	dep, _ := job.Get("deployment")
	if s, ok := dep.Str(); ok {
		return bbString(s)
	}
	if dep.Kind() == model.KindNull {
		return model.NewNull(model.Loc{})
	}
	return bbString(notAssessed)
}

// BitbucketOIDC is the detector bitbucket_oidc of SCN-647, the Bitbucket
// mirror of SCN-607: a Bitbucket Pipelines step that calls an agent CLI and
// sets oidc: true, with the pipes of the step that receive a role and the
// cloud and vault login commands that SCN-627 also records. The relying
// party's trust condition is not in the file and is not assessed. A line or
// a pipe that cannot be read may use the token: the hit stands, and an
// unassessed record says that its uses may be incomplete.
type BitbucketOIDC struct{ agentDetector }

// Name is the detector name used in rule files.
func (BitbucketOIDC) Name() string { return "bitbucket_oidc" }

// Detect reports each agent step with an OIDC token at the step's key.
func (BitbucketOIDC) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	login, err := gitlabLogin()
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := in.Nodes.Nodes()
	return runAgentSteps(ctx, in, func(s *agentStep, out *DetectOutput) {
		v, _ := s.job.Get("oidc")
		on, known := v.Bool()
		if !known {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: unjudged(v), Detail: detailBitbucketOIDC})
			return
		}
		if !on {
			return
		}
		uses := []string{}
		unread := func(reason, detail string) {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: reason, Detail: detail})
		}
		for _, l := range s.lines {
			root := nodes[l.at].Root()
			if l.pipe.Kind() != model.KindNull {
				ref, ok := l.pipe.Str()
				vars := ghaField(root, "pipe_variables")
				switch {
				case !ok:
					unread(unjudged(l.pipe), detailBitbucketPipe)
				case vars.Kind() != model.KindMap && vars.Kind() != model.KindNull:
					unread(unjudged(vars), detailBitbucketPipe)
				case slices.ContainsFunc(vars.Members(), func(m model.Member) bool {
					key := strings.ToUpper(m.Key)
					return strings.Contains(key, "OIDC") || strings.Contains(key, "ROLE")
				}):
					uses = append(uses, ref)
				}
				continue
			}
			run := ghaField(root, "run")
			if _, secret := run.Secret(); secret {
				unread(reasonUnsupported, detailBitbucketRedacted)
				continue
			}
			text, _ := run.Str()
			if len(text) > MaxMatchInput {
				unread(reasonUnsupported, detailBitbucketLong)
				continue
			}
			for _, m := range login.FindAllStringSubmatch(text, -1) {
				uses = append(uses, strings.Join(strings.Fields(m[1]), " "))
			}
		}
		slices.Sort(uses)
		ev := s.evidence()
		ev["deployment"], ev["oidc_uses"] = deploymentOf(s.job), strList(slices.Compact(uses))
		ev["relying_party_condition"] = bbString(notAssessed)
		out.Hits = append(out.Hits, DetectHit{Subject: s.jobAt, Location: s.stepLocation(), Evidence: ev})
	})
}

// BitbucketSecretExposure is the detector bitbucket_secret_exposure of
// SCN-648, the Bitbucket mirror of SCN-608: a Bitbucket Pipelines step
// that calls an agent CLI and names a deployment environment, or whose
// script and after-script lines, or the variables of whose pipes, reference
// variables that are neither default (BITBUCKET_*), the model credential, a custom-pipeline variable,
// a shell name, nor a name the step assigned before. One hit per step at
// the step's key.
type BitbucketSecretExposure struct{ agentDetector }

// Name is the detector name used in rule files.
func (BitbucketSecretExposure) Name() string { return "bitbucket_secret_exposure" }

// Detect reports each agent step that holds additional secrets.
func (BitbucketSecretExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	nodes := in.Nodes.Nodes()
	return runAgentSteps(ctx, in, func(s *agentStep, out *DetectOutput) {
		dep, _ := s.job.Get("deployment")
		_, named := dep.Str()
		if !named && dep.Kind() != model.KindNull {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: s.file, Reason: unjudged(dep), Detail: detailBitbucketDeployment})
		}
		names, unread := s.secretNames(nodes)
		// Incomplete evidence stays unassessed even with a deployment finding.
		out.Unassessed = append(out.Unassessed, unread...)
		if !named && len(names) == 0 {
			return
		}
		ev := s.evidence()
		ev["deployment"], ev["secret_names"] = deploymentOf(s.job), strList(names)
		ev["pat_suspected"] = model.NewBool(slices.ContainsFunc(names, func(n string) bool {
			return ciPATSuspected(n, "APP_PASSWORD", "ACCESS_TOKEN", "PERSONAL", "BOT_TOKEN")
		}), model.Loc{})
		for _, k := range []string{"origin", "repository_variables", "secured"} {
			ev[k] = bbString(notAssessed)
		}
		out.Hits = append(out.Hits, DetectHit{Subject: s.jobAt, Location: s.stepLocation(), Evidence: ev})
	})
}

// secretNames returns the sorted names that the step's script and
// after-script lines and the variables of its pipes reference and that may
// hold a workspace, repository or deployment variable. A name assigned
// earlier in the same phase (the phases are separate shells) is the step's
// own. unread holds a record for each line that the parser replaced as a
// secret and each pipe whose variables cannot be read: their references are
// not known. Unreadable custom declarations prevent classifying references
// as secrets: any referenced name may belong to those declarations.
func (s *agentStep) secretNames(nodes []model.Node) (names []string, unread []Unassessed) {
	env, _ := ghaField(s.job, "reachable_variables").Get("env")
	if env.Kind() != model.KindMap {
		return nil, []Unassessed{{Path: s.file, Reason: unjudged(env), Detail: detailBitbucketCustom}}
	}
	var custom []string
	for _, m := range env.Members() {
		custom = append(custom, m.Key)
	}
	var (
		phase    string
		assigned map[string]bool
	)
	keep := func(name string) bool {
		return !assigned[name] && !strings.HasPrefix(name, "BITBUCKET_") &&
			!slices.Contains(ciModelKeys, name) && !slices.Contains(custom, name) &&
			!slices.Contains(shellNames, name)
	}
	for _, l := range s.lines {
		root := nodes[l.at].Root()
		if p := stringAt(root, "phase"); p != phase || assigned == nil {
			phase, assigned = p, map[string]bool{}
		}
		if _, secret := ghaField(root, "run").Secret(); secret {
			unread = append(unread, Unassessed{Path: s.file, Reason: reasonUnsupported, Detail: detailBitbucketRedacted})
		}
		if vars := ghaField(root, "pipe_variables"); vars.Kind() != model.KindNull {
			texts, ok := valueTexts(vars)
			if !ok || vars.Kind() != model.KindMap {
				unread = append(unread, Unassessed{Path: s.file, Reason: unjudged(vars), Detail: detailBitbucketPipe})
			}
			names = append(names, refs(texts, keep)...)
		}
		for _, c := range l.cmds {
			names = append(names, refs([]string{blankSingle(c.text)}, keep)...)
			for _, name := range assignedNames(shellWords(c.text)) {
				assigned[name] = true
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), unread
}

// valueTexts returns the strings of a value, those of nested lists and maps
// included. ok is false when one is redacted as a secret or not known.
func valueTexts(v model.Value) (texts []string, ok bool) {
	if _, secret := v.Secret(); secret || v.IsUnknown() {
		return nil, false
	}
	if s, isStr := v.Str(); isStr {
		return []string{s}, true
	}
	ok = true
	items := v.Items()
	for _, m := range v.Members() {
		items = append(items, m.Value)
	}
	for _, it := range items {
		sub, known := valueTexts(it)
		texts, ok = append(texts, sub...), ok && known
	}
	return texts, ok
}

// shellKeywords are the reserved words that a simple command may follow in
// the same segment. A ( is not among them: a subshell keeps its names.
var shellKeywords = []string{"if", "then", "elif", "else", "while", "until", "do", "{", "!"} //nolint:gochecknoglobals // immutable table

// assignedNames returns the names a simple command assigns for the commands
// after it: NAME=value words without a command (before one, they are set for
// that command only), the NAME=value operands of export, declare, readonly
// and typeset (a bare name keeps the value it has), the operands of local,
// the names read reads into, and the variable of a for loop.
func assignedNames(words []string) []string {
	for len(words) > 0 && slices.Contains(shellKeywords, words[0]) {
		words = words[1:]
	}
	var out []string
	for len(words) > 0 && isAssign(words[0]) {
		name, _, _ := strings.Cut(words[0], "=")
		out, words = append(out, name), words[1:]
	}
	if len(words) == 0 {
		return out
	}
	out = nil
	switch words[0] {
	case "export", "declare", "readonly", "typeset", "local", "read":
		bare := words[0] == "local" || words[0] == "read"
		for _, w := range words[1:] {
			if strings.HasPrefix(w, "<") || strings.HasPrefix(w, ">") {
				break
			}
			if name, _, valued := strings.Cut(w, "="); (valued || bare) && isAssign(name+"=") {
				out = append(out, name)
			}
		}
	case "for":
		if len(words) > 1 && isAssign(words[1]+"=") {
			out = append(out, words[1])
		}
	}
	return out
}
