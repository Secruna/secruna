// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/model"
)

// detailGitLabExtends is the detail of an agent job whose extends: names a
// template that is not resolved (fixed text, SEC-4).
const detailGitLabExtends = "a template the job extends is not resolved"

// The levels of a SCN-628 hit.
const (
	levelTop     = "top"
	levelJob     = "job"
	levelSecrets = "secrets"
)

// gitlabLogin matches a cloud or vault login command that exchanges an ID
// token, anywhere in a script line (command substitutions included). It is
// compiled on first use, not at initialisation.
var gitlabLogin = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	const arg = `[^\s;&|()"'` + "`" + `]`
	return regexp.Compile(`(?:^|[\s;&|("'` + "`" + `])(` +
		`aws\s+sts\s+assume-role-with-web-identity|` +
		`vault\s+login|` +
		`vault\s+write(?:\s+-` + arg + `+)*\s+` + arg + `*/login|` +
		`gcloud\s+auth\s+login|` +
		`gcloud\s+iam\s+workload-identity-pools\s+create-cred-config|` +
		`az\s+login)(?:$|[\s;&|)"'` + "`" + `])`)
})

// gitlabTokenNames returns the names the job declares under id_tokens: and
// secrets: (own, default: or extends:). The parser lists both together, so
// they are told apart only when there is one name: secrets: is read with an
// ID token of the job, so a lone name is an ID token.
func (g gitlabJob) gitlabTokenNames() []string {
	var out []string
	for _, v := range ghaField(g.root, "reachable_secrets").Items() {
		if s := ghaText(v); s != "*" {
			out = append(out, s)
		}
	}
	return out
}

// line returns the line of the job's key.
func (g gitlabJob) line() int { return ghaField(g.root, "id").Loc().Line }

// incomplete reports whether a template the job extends is not resolved.
// An unresolved include has its own record per pipeline.
func (g gitlabJob) incomplete() bool {
	missing := ghaField(g.root, "extends_unresolved")
	return missing.Kind() != model.KindList || len(missing.Items()) > 0
}

// agentJob runs job on each GitLab job that calls an agent CLI. A job with
// a line that cannot be read and no visible agent call is not assessed.
func (d gitlabDetector) agentJob(ctx context.Context, in DetectInput, job func(gitlabJob, []model.Node, *DetectOutput) bool) (DetectOutput, error) {
	return d.detect(ctx, in, func(g gitlabJob, nodes []model.Node, clis []agentCLI, out *DetectOutput) {
		_, agent, unread := g.agentCall(nodes, clis)
		if agent == "" {
			if unread {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabLine})
			}
			return
		}
		// Without a hit, an unresolved template may hold what the rule
		// looks for: not assessed, never clean.
		if !job(g, nodes, out) && g.incomplete() {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabExtends})
		}
	})
}

// GitLabIDToken is the detector gitlab_id_token of SCN-627, the GitLab
// mirror of SCN-607: a GitLab CI job that calls an agent CLI and declares
// id_tokens: or secrets:, with the cloud and vault login commands of its
// lines. A line that cannot be read, is redacted or is too long is not
// assessed beside the hit. The job token's scope is a project setting and
// is not assessed.
type GitLabIDToken struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabIDToken) Name() string { return "gitlab_id_token" }

// Detect reports each agent job with an ID token at the job's line.
func (d GitLabIDToken) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	login, err := gitlabLogin()
	if err != nil {
		return DetectOutput{}, err
	}
	return d.agentJob(ctx, in, func(g gitlabJob, nodes []model.Node, out *DetectOutput) bool {
		names := g.gitlabTokenNames()
		if len(names) == 0 {
			return false
		}
		idTokens, bySecrets := ghaString(notAssessed), ghaString(notAssessed)
		if len(names) == 1 {
			idTokens, bySecrets = strList(names), model.NewBool(false, model.Loc{})
		}
		var logins []string
		for _, i := range g.steps {
			run := ghaField(nodes[i].Root(), "run")
			text, ok := run.Str()
			_, redacted := run.Secret()
			// Such a line may hide a login command: the hit stands, and the
			// record says that its login commands may be incomplete.
			if (!ok && run.Kind() != model.KindNull) || redacted || len(text) > MaxMatchInput {
				out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: reasonUnsupported, Detail: detailGitLabLine})
				continue
			}
			for _, m := range login.FindAllStringSubmatch(text, -1) {
				logins = append(logins, strings.Join(strings.Fields(m[1]), " "))
			}
		}
		slices.Sort(logins)
		out.Hits = append(out.Hits, DetectHit{
			Subject:  g.at,
			Location: Location{Path: g.file, Line: g.line()},
			Evidence: map[string]model.Value{
				"file":            ghaString(g.file),
				"job":             ghaString(stringAt(g.root, "id")),
				"id_tokens":       idTokens,
				"used_by_secrets": bySecrets,
				"login_commands":  strList(slices.Compact(logins)),
				"job_token_scope": ghaString(notAssessed),
			},
		})
		return true
	})
}

// GitLabSecretExposure is the detector gitlab_secret_exposure of SCN-628,
// the GitLab mirror of SCN-608: in a GitLab CI job that calls an agent CLI,
// the secrets: entries, and the variables: entries of the top level and of
// the job whose values reference a variable that is neither predefined nor
// the model credential. One hit per level at the job's line.
type GitLabSecretExposure struct{ gitlabDetector }

// Name is the detector name used in rule files.
func (GitLabSecretExposure) Name() string { return "gitlab_secret_exposure" }

// Detect reports the levels of each agent job that expose a secret.
func (d GitLabSecretExposure) Detect(ctx context.Context, in DetectInput) (DetectOutput, error) {
	return d.agentJob(ctx, in, func(g gitlabJob, _ []model.Node, out *DetectOutput) bool {
		levels := map[string][]string{}
		// A lone name is the ID token that SCN-627 reports; secrets: comes
		// with the ID token that reads it, so two or more names may hold
		// secrets and are reported together.
		if names := g.gitlabTokenNames(); len(names) > 1 {
			levels[levelSecrets] = names
		}
		vars, _ := ghaField(g.root, "reachable_variables").Get("env")
		jobLine := g.line()
		// A variable the model does not hold, or holds redacted, may
		// reference a secret: not assessed, never clean.
		unread := func(v model.Value) {
			out.Unassessed = append(out.Unassessed, Unassessed{Path: g.file, Reason: unjudged(v), Detail: detailGitLabVars})
		}
		if v, ok := g.unreadVar(); ok {
			unread(v)
		}
		for _, m := range vars.Members() {
			if _, redacted := m.Value.Secret(); redacted {
				unread(m.Value)
				continue
			}
			text, _ := m.Value.Str()
			names := refs([]string{text}, func(name string) bool {
				return !gitlabPredefined(name) && !slices.Contains(gitlabModelKeys, name)
			})
			if len(names) == 0 {
				continue
			}
			// The parser merges the top-level variables into the job's; a
			// value written above the job's key is taken as top level.
			level := levelJob
			if m.Value.Loc().Line < jobLine {
				level = levelTop
			}
			levels[level] = append(levels[level], names...)
		}
		for _, level := range []string{levelJob, levelSecrets, levelTop} {
			names := levels[level]
			if len(names) == 0 {
				continue
			}
			slices.Sort(names)
			names = slices.Compact(names)
			out.Hits = append(out.Hits, DetectHit{
				Subject:  g.at,
				Location: Location{Path: g.file, Line: jobLine},
				Evidence: map[string]model.Value{
					"file":               ghaString(g.file),
					"job":                ghaString(stringAt(g.root, "id")),
					"level":              ghaString(level),
					"secret_names":       strList(names),
					"pat_suspected":      model.NewBool(slices.ContainsFunc(names, gitlabPATSuspected), model.Loc{}),
					"settings_variables": ghaString(notAssessed),
				},
			})
		}
		return len(levels) > 0
	})
}

// gitlabPATSuspected is the name heuristic for a personal or project access
// token: PRIVATE_TOKEN, GITLAB_TOKEN, GL_TOKEN, PERSONAL or BOT_TOKEN in the
// name, or PAT as one of its underscore-separated words (not PATH).
func gitlabPATSuspected(name string) bool {
	return ciPATSuspected(name, "PRIVATE_TOKEN", "GITLAB_TOKEN", "GL_TOKEN", "PERSONAL", "BOT_TOKEN")
}

// ciPATSuspected is the access-token name heuristic that the CI platforms
// share: one of the platform's markers in the name, or PAT as one of its
// underscore-separated words (not PATH).
func ciPATSuspected(name string, markers ...string) bool {
	upper := strings.ToUpper(name)
	return slices.ContainsFunc(markers, func(marker string) bool {
		return strings.Contains(upper, marker)
	}) || slices.Contains(strings.Split(upper, "_"), "PAT")
}
