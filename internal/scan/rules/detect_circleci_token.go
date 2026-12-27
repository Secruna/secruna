// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"slices"
	"strings"

	"github.com/secruna/secruna/internal/scan/model"
)

// circleOIDCGet is the CircleCI command that asks for an OIDC token with
// other claims; it is recorded beside the login commands of gitlabLogin.
const circleOIDCGet = "circleci run oidc get"

// circlePATMarkers are the name markers of a personal token on CircleCI
// (ciPATSuspected adds PAT as a word).
var circlePATMarkers = []string{"CIRCLE_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "PERSONAL", "BOT_TOKEN"} //nolint:gochecknoglobals // immutable table

// circleOwnName reports a name that is no additional secret of a job: a
// built-in variable (CIRCLE_* except CIRCLE_TOKEN, which is the conventional
// name of a personal API token, CI and BASH_ENV), the model credential, or
// a shell or process name.
func circleOwnName(name string) bool {
	return (strings.HasPrefix(name, "CIRCLE_") && name != "CIRCLE_TOKEN") || name == "CI" || name == "BASH_ENV" ||
		slices.Contains(ciModelKeys, name) || slices.Contains(shellNames, name)
}

// circleContexts returns the contexts of the job's workflow entry and how
// many it names. A value that is no list cannot be judged.
func circleContexts(c circleJob, out *DetectOutput) (model.Value, int) {
	contexts := ghaField(c.root, "contexts")
	if contexts.Kind() != model.KindList {
		circleAgentUnknown(out, c.file)
		return model.NewList(nil, model.Loc{}), 0
	}
	return contexts, len(contexts.Items())
}

// circleJobHit is a hit at the line of the job's entry with the evidence
// that both detectors share.
func circleJobHit(c circleJob, at int, contexts model.Value, evidence map[string]model.Value) DetectHit {
	evidence["file"], evidence["contexts"] = bbString(c.file), contexts
	evidence["workflow"], evidence["job"] = ghaField(c.root, "workflow"), ghaField(c.root, "id")
	return DetectHit{Subject: at, Location: Location{Path: c.file, Line: ghaField(c.root, "id").Loc().Line}, Evidence: evidence}
}

// circleNodes returns the nodes of the input, none when it has no index.
func circleNodes(in DetectInput) []model.Node {
	if in.Nodes == nil {
		return nil
	}
	return in.Nodes.Nodes()
}

// boundedRun applies the same input limit to token-use and secret-reference
// matching. A skipped step leaves the file not assessed even when another
// step provides enough evidence for a finding.
func (c circleJob) boundedRun(root model.Value, out *DetectOutput) string {
	text := stringAt(root, "run")
	if len(text) > MaxMatchInput {
		circleAgentUnknown(out, c.file)
		return ""
	}
	return text
}

// CircleCIOIDC is the detector circleci_oidc of SCN-657, the CircleCI
// mirror of SCN-607: a job that calls an agent CLI and whose workflow entry
// names a context, which brings an OIDC token into every step, with the
// commands of the job that ask for the token or exchange it. The CircleCI
// reference remains UNVERIFIED. The relying party's trust condition is not
// in the file and is not assessed; a role named by an image (aws_auth) or
// taken by an orb parameter is not in the model and is not read.
type CircleCIOIDC struct{ CircleCIBypass }

// Name is the detector name used in rule files.
func (CircleCIOIDC) Name() string { return "circleci_oidc" }

// Detect reports each agent job with a context at the line of its entry.
func (CircleCIOIDC) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	login, err := gitlabLogin()
	if err != nil {
		return DetectOutput{}, err
	}
	nodes := circleNodes(in)
	return runCircleAgents(ctx, in, false, func(c circleJob, at int, _ []agentLine, out *DetectOutput) {
		contexts, n := circleContexts(c, out)
		if n == 0 {
			return
		}
		uses := []string{}
		for _, i := range c.steps {
			text := c.boundedRun(nodes[i].Root(), out)
			for _, m := range login.FindAllStringSubmatch(text, -1) {
				uses = append(uses, strings.Join(strings.Fields(m[1]), " "))
			}
			if strings.Contains(" "+strings.Join(strings.Fields(text), " ")+" ", " "+circleOIDCGet+" ") {
				uses = append(uses, circleOIDCGet)
			}
		}
		slices.Sort(uses)
		out.Hits = append(out.Hits, circleJobHit(c, at, contexts, map[string]model.Value{
			"oidc_uses": strList(slices.Compact(uses)), "relying_party_condition": bbString(notAssessed),
		}))
	})
}

// CircleCISecretExposure is the detector circleci_secret_exposure of
// SCN-658, the CircleCI mirror of SCN-608: a job that calls an agent CLI
// and names a context, references a variable that may be a project or
// context variable, or adds SSH keys. One hit per job at the line of its
// entry. The CircleCI reference remains UNVERIFIED. Project variables the
// job does not name and the content of contexts are not in the file.
type CircleCISecretExposure struct{ CircleCIBypass }

// Name is the detector name used in rule files.
func (CircleCISecretExposure) Name() string { return "circleci_secret_exposure" }

// Detect reports each agent job that holds additional secrets.
func (CircleCISecretExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	nodes := circleNodes(in)
	return runCircleAgents(ctx, in, false, func(c circleJob, at int, _ []agentLine, out *DetectOutput) {
		contexts, n := circleContexts(c, out)
		names, ssh := c.secretNames(nodes, out)
		if n == 0 && len(names) == 0 && !ssh {
			return
		}
		out.Hits = append(out.Hits, circleJobHit(c, at, contexts, map[string]model.Value{
			"secret_names": strList(names), "ssh_keys": model.NewBool(ssh, model.Loc{}),
			"pat_suspected": model.NewBool(slices.ContainsFunc(names, func(name string) bool {
				return ciPATSuspected(name, circlePATMarkers...)
			}), model.Loc{}),
			"project_variables": bbString(notAssessed), "context_contents": bbString(notAssessed),
		}))
	})
}

// secretNames returns the sorted names that the job's run steps and the
// values of its environment mappings reference and that may hold a project
// or context variable, and whether a step adds SSH keys. A key of an
// environment mapping of the job or of one of its steps, and a name a run
// step assigned before the reference (each step is its own shell), are the
// job's own.
func (c circleJob) secretNames(nodes []model.Node, out *DetectOutput) (names []string, ssh bool) {
	jobEnv, _ := ghaField(c.root, "reachable_variables").Get("env")
	envs := []model.Value{jobEnv}
	for _, i := range c.steps {
		envs = append(envs, ghaField(nodes[i].Root(), "env"))
	}
	var values []string
	own := map[string]bool{}
	for _, env := range envs {
		for _, m := range env.Members() {
			own[m.Key] = true
			s, _ := m.Value.Str()
			values = append(values, s)
		}
	}
	var assigned map[string]bool
	keep := func(name string) bool { return !assigned[name] && !own[name] && !circleOwnName(name) }
	names = refs(values, keep)
	for _, i := range c.steps {
		root := nodes[i].Root()
		ssh = ssh || stringAt(root, "uses") == "add_ssh_keys"
		assigned = map[string]bool{}
		for _, cmd := range shellCommands(c.boundedRun(root, out)) {
			names = append(names, refs([]string{blankSingle(cmd.text)}, keep)...)
			for _, name := range assignedNames(shellWords(cmd.text)) {
				assigned[name] = true
			}
		}
	}
	slices.Sort(names)
	return slices.Compact(names), ssh
}
