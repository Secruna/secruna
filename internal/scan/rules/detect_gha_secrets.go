// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// GHASecretExposure classifies secret references reachable by agent jobs (§4.10).
type GHASecretExposure struct{}

// Name implements Detector.
func (GHASecretExposure) Name() string { return "gha_secret_exposure" }

// Version implements Detector.
func (GHASecretExposure) Version() int { return 4 }

// Kinds implements Detector.
func (GHASecretExposure) Kinds() []string { return []string{"workflow", "job", "step"} }

// ghaAgentModelInputsList names the data list of the agent action's model-credential
// inputs, read from DetectInput.Lists (scan-engine §4.8).
const ghaAgentModelInputsList = "gha_agent_credential_inputs"

var errGHASecretsList = errors.New("rules: gha_secret_exposure needs the data list " + ghaAgentModelInputsList)

// CheckParams implements Detector. The credential list must exist at load.
func (GHASecretExposure) CheckParams(params map[string]any, lists DataLists) error {
	if len(params) != 0 {
		return errors.New("rules: gha_secret_exposure accepts no params")
	}
	if items, ok := lists.Get(ghaAgentModelInputsList); !ok || len(items) == 0 {
		return errGHASecretsList
	}
	return nil
}

// ghaCredentialOwner is the owner of the agent actions that take the listed
// credential input; "" for an input that is not tied to one owner.
func ghaCredentialOwner(input string) string {
	switch input {
	case "anthropic_api_key", "claude_code_oauth_token":
		return "anthropics"
	case "openai-api-key":
		return "openai"
	case "gemini_api_key", "google_api_key":
		return "google-github-actions"
	}
	return ""
}

type ghaSecrets struct {
	out         DetectOutput
	credentials []string
	refs        *regexp.Regexp
	presence    *regexp.Regexp
	single      *regexp.Regexp
}

// ghaCLICredentialEnv returns the environment variables from which an agent
// command line of the data list gha_agent_clis reads its own model credential.
// A command without an entry has none: its variables stay findings. Azure
// Pipelines (SCN-638) uses the same names.
func ghaCLICredentialEnv(program string) []string {
	switch program {
	case "claude":
		return []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"}
	case "codex":
		return []string{"OPENAI_API_KEY"}
	case "gemini":
		return []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}
	case "copilot":
		return []string{"COPILOT_GITHUB_TOKEN"}
	case "agent", "cursor-agent":
		return []string{"CURSOR_API_KEY"}
	}
	return nil
}

// ownCredentialEnv returns the credential variables of the agent command line
// that a step runs, none for an agent action.
func ownCredentialEnv(step model.Node) []string {
	agent := fieldValue(step, "agent")
	kind, _ := agent.Get("kind")
	id, _ := agent.Get("id")
	if k, _ := kind.Str(); k != "cli" {
		return nil
	}
	program, _ := id.Str()
	return ghaCLICredentialEnv(program)
}

// Detect implements Detector. Evidence contains only names and their exposure
// level; source expressions and environment values are never copied into hits.
func (GHASecretExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	credentials, _ := in.Lists.Get(ghaAgentModelInputsList)
	d := ghaSecrets{credentials: credentials, refs: regexp.MustCompile(`(?i)'(?:[^']|'')*'|secrets\b(?:\s*\.\s*([a-z_][a-z0-9_-]*)|\s*\[\s*'([a-z_][a-z0-9_-]*)'\s*\])?`)}
	// Only a complete, direct empty-string comparison is known to return a
	// boolean. Compound or unfamiliar expressions retain their secret references.
	d.presence = regexp.MustCompile(`(?i)^\s*secrets(?:\s*\.\s*[a-z_][a-z0-9_-]*|\s*\[\s*'[a-z_][a-z0-9_-]*'\s*\])\s*(?:!=|==)\s*''\s*$`)
	// A command line's own credential is left out only as one plain reference.
	d.single = regexp.MustCompile(`(?i)^\s*\$\{\{\s*secrets(?:\s*\.\s*[a-z_][a-z0-9_-]*|\s*\[\s*'[a-z_][a-z0-9_-]*'\s*\])\s*\}\}\s*$`)
	if len(d.credentials) == 0 {
		return DetectOutput{}, errGHASecretsList
	}
	if in.Nodes == nil {
		d.unknown("")
		return d.out, nil
	}
	nodes := in.Nodes.Nodes()
	workflows := map[string]model.Node{}
	steps := map[string][]int{}
	for i, n := range nodes {
		switch n.Kind {
		case "workflow":
			workflows[n.File] = n
		case "step":
			steps[n.File+"\x00"+shadowString(n, "job")] = append(steps[n.File+"\x00"+shadowString(n, "job")], i)
		}
	}
	jobs := map[string]bool{}
	for i, job := range nodes {
		if err := ctx.Err(); err != nil {
			return DetectOutput{}, err
		}
		if job.Kind != "job" {
			continue
		}
		jobs[job.File+"\x00"+shadowString(job, "id")] = true
		agents, _ := job.Root().Get("agent_steps")
		if agents.Kind() != model.KindList {
			d.unknown(job.File)
		}
		if agents.Kind() == model.KindList && agents.Len() == 0 {
			continue
		}
		id := shadowString(job, "id")
		prefix := "/jobs/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(id)
		if id == "" {
			d.unknown(job.File)
			continue
		}
		workflow, ok := workflows[job.File]
		if !ok {
			d.unknown(job.File)
		} else {
			d.scan(i, job, "workflow", "/env", fieldValue(workflow, "env"), nil)
		}
		d.scan(i, job, "job", prefix+"/env", fieldValue(job, "env"), nil)
		inherit, ok := fieldValue(job, "secrets_inherit").Bool()
		if !ok {
			d.unknown(job.File)
		} else if inherit {
			d.hit(i, job, "inherit", prefix+"/secrets", model.Loc{}, []string{"*"}, false)
		}
		callers := map[int64]bool{}
		for _, si := range steps[job.File+"\x00"+id] {
			st := nodes[si]
			agent, known := fieldValue(st, "is_agent").Bool()
			if !known {
				d.unknown(st.File)
				continue
			}
			if !agent {
				continue
			}
			index, ok := fieldValue(st, "index").Int()
			if !ok {
				d.unknown(st.File)
				continue
			}
			ptr := prefix + "/steps/" + strconv.FormatInt(index, 10)
			d.scan(si, st, "step", ptr+"/with", fieldValue(st, "with"), nil)
			env, own := fieldValue(st, "env"), ownCredentialEnv(st)
			if fieldValue(st, "composite").Kind() != model.KindMap {
				d.scan(si, st, "step", ptr+"/env", env, own)
				continue
			}
			// A step of a local composite action has the index of the step that
			// calls the action and carries its env, which is reported once, at
			// the calling step.
			ci := slices.IndexFunc(steps[job.File+"\x00"+id], func(i int) bool {
				at, ok := fieldValue(nodes[i], "index").Int()
				return ok && at == index && fieldValue(nodes[i], "composite").Kind() != model.KindMap
			})
			if ci < 0 {
				d.scan(si, st, "step", ptr+"/env", env, own)
				d.unknown(st.File)
				continue
			}
			ci = steps[job.File+"\x00"+id][ci]
			// As at job level, the env of the calling step reaches every step
			// of the action, so no credential is left out of it.
			outer := fieldValue(nodes[ci], "env")
			d.scan(si, st, "step", ptr+"/env", ownEnv(env, outer), own)
			if !callers[index] {
				callers[index] = true
				d.scan(ci, nodes[ci], "step", ptr+"/env", outer, nil)
			}
		}
	}
	// A step whose job matches no job node cannot be placed; unless it is
	// known not to be an agent step it is unassessed, never dropped.
	for key, indexes := range steps {
		if jobs[key] {
			continue
		}
		for _, si := range indexes {
			if agent, known := fieldValue(nodes[si], "is_agent").Bool(); !known || agent {
				d.unknown(nodes[si].File)
			}
		}
	}
	slices.SortFunc(d.out.Hits, CompareHits)
	slices.SortFunc(d.out.Unassessed, func(a, b Unassessed) int { return strings.Compare(a.Path, b.Path) })
	d.out.Unassessed = slices.Compact(d.out.Unassessed)
	return d.out, nil
}

// ownEnv is the env of a composite step without the variables it has from
// outer, the env of the calling step: those have the same name and position.
func ownEnv(env, outer model.Value) model.Value {
	if env.Kind() != model.KindMap {
		return env
	}
	own := slices.DeleteFunc(slices.Clone(env.Members()), func(m model.Member) bool {
		v, st := outer.Get(m.Key)
		return st != model.StatusAbsent && v.Loc() == m.Value.Loc()
	})
	return model.NewMap(own, env.Loc())
}

func fieldValue(n model.Node, key string) model.Value { v, _ := n.Root().Get(key); return v }

func (d *ghaSecrets) unknown(path string) {
	d.out.Unassessed = append(d.out.Unassessed, Unassessed{Path: path, Reason: "input_unparsed"})
}

// credential reports whether input is a model-credential input of the action
// that step n uses. Input names are case-insensitive.
func (d *ghaSecrets) credential(n model.Node, input string) bool {
	owner := rootString(fieldValue(n, "uses"), "owner")
	return slices.ContainsFunc(d.credentials, func(c string) bool {
		want := ghaCredentialOwner(c)
		return strings.EqualFold(c, input) && (want == "" || strings.EqualFold(want, owner))
	})
}

// scan reports the secrets referenced in v, an env mapping or the with mapping
// of a step (pointer ends in /with). own names the variables of an env mapping
// that hold the agent's own model credential.
func (d *ghaSecrets) scan(subject int, n model.Node, level, pointer string, v model.Value, own []string) {
	with := strings.HasSuffix(pointer, "/with")
	if v.Kind() != model.KindMap {
		d.unknown(n.File)
		return
	}
	var names []string
	for _, m := range v.Members() {
		if with && d.credential(n, m.Key) {
			continue
		}
		s, ok := m.Value.Str()
		if !ok {
			if m.Value.Kind() != model.KindBool && m.Value.Kind() != model.KindInt {
				d.unknown(n.File)
			}
			continue
		}
		if _, redacted := m.Value.Secret(); redacted {
			d.unknown(n.File)
			continue
		}
		refs, known := d.names(s)
		if !known {
			d.unknown(n.File)
		}
		if slices.Contains(own, m.Key) && d.single.MatchString(s) && !slices.ContainsFunc(refs, patSuspected) {
			continue
		}
		// A suspected PAT in github_token is its own hit at fixed confidence
		// low, kept apart from the other references. While the rule ships
		// low this equals the default; if the rule default is raised, the
		// heuristic hit stays low and the other references take the default.
		if with && strings.EqualFold(m.Key, "github_token") && slices.ContainsFunc(refs, patSuspected) {
			d.hit(subject, n, level, pointer+"/"+m.Key, m.Value.Loc(), refs, true)
			continue
		}
		names = append(names, refs...)
	}
	if len(names) > 0 {
		d.hit(subject, n, level, pointer, v.Loc(), names, false)
	}
}

// patSuspected is the name heuristic (?i)(PAT|PERSONAL|GH_TOKEN|BOT_TOKEN).
func patSuspected(name string) bool {
	upper := strings.ToUpper(name)
	return slices.ContainsFunc([]string{"PAT", "PERSONAL", "GH_TOKEN", "BOT_TOKEN"}, func(marker string) bool { return strings.Contains(upper, marker) })
}

// names recognises references inside expression delimiters, skipping quoted
// strings. Whole-context and computed references use "*", never their values.
func (d *ghaSecrets) names(s string) ([]string, bool) {
	if len(s) > MaxMatchInput {
		return nil, false
	}
	var names []string
	for {
		start := strings.Index(s, "${{")
		if start < 0 {
			return names, true
		}
		s = s[start+3:]
		end := -1
		quoted := false
		for i := 0; i < len(s); i++ {
			if s[i] == '\'' {
				if quoted && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quoted = !quoted
			}
			if !quoted && s[i] == '}' && i+1 < len(s) && s[i+1] == '}' {
				end = i
				break
			}
		}
		if end < 0 {
			return names, false
		}
		expr := s[:end]
		if d.presence.MatchString(expr) {
			s = s[end+2:]
			continue
		}
		for _, m := range d.refs.FindAllStringSubmatchIndex(expr, -1) {
			if expr[m[0]] == '\'' {
				continue
			}
			if m[0] > 0 && strings.ContainsRune("._-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rune(expr[m[0]-1])) {
				continue
			}
			name := "*"
			if m[2] >= 0 {
				name = expr[m[2]:m[3]]
			} else if m[4] >= 0 {
				name = expr[m[4]:m[5]]
			}
			if !strings.EqualFold(name, "GITHUB_TOKEN") {
				names = append(names, name)
			}
		}
		s = s[end+2:]
	}
}

func (d *ghaSecrets) hit(subject int, n model.Node, level, pointer string, loc model.Loc, names []string, pat bool) {
	slices.Sort(names)
	names = slices.Compact(names)
	values := make([]model.Value, len(names))
	str := func(s string) model.Value { return model.NewString(s, "", model.Loc{}) }
	for i, name := range names {
		values[i] = str(name)
	}
	job := shadowString(n, "job")
	if n.Kind == "job" {
		job = shadowString(n, "id")
	}
	h := DetectHit{Subject: subject, Location: Location{Path: n.File, Line: loc.Line, Pointer: pointer}, Evidence: map[string]model.Value{
		"workflow": str(n.File), "job": str(job), "level": str(level), "secret_names": model.NewList(values, model.Loc{}), "pat_suspected": model.NewBool(pat, model.Loc{}),
	}}
	if pat {
		h.Confidence = "low"
	}
	d.out.Hits = append(d.out.Hits, h)
}
