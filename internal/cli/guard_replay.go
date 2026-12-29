// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/report"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// replayBasis is the header's statement of what the new policy is merged with (guard-runtime
// §13.4 step 3). This build does not look up the cached compiled policy of the logged
// policy_hash, so the new policy is evaluated alone: the built-in layer and the new document,
// without the organisation, system, repository or user layers of the device.
const replayBasis = "new policy alone (built-in layer only; the layers of the logged policy_hash are not looked up) · against the current policy"

// guardReplayOptions are the flags of guard replay.
type guardReplayOptions struct{ Policy, Since, Against string }

// newGuardReplay returns the replay subcommand of the guard command (guard-runtime §13.4).
func newGuardReplay(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return guardReplayCommand(ctx, stdout, stderr, code, func() (explainDevice, error) {
		getenv := tty.System(nil, nil).Getenv
		home, err := guardHome(getenv)
		userHome, uerr := os.UserHomeDir()
		cwd, cerr := os.Getwd()
		return explainDevice{Home: home, UserHome: userHome, Cwd: cwd, SystemPath: systemPolicyPath(), OS: runtime.GOOS, Version: cmp.Or(b.Version, "0.0.0-dev"), Now: time.Now, Getenv: getenv},
			errors.Join(err, uerr, cerr)
	})
}

// guardReplayCommand builds the replay command with the device that device returns.
func guardReplayCommand(ctx context.Context, stdout, stderr io.Writer, code *int, device func() (explainDevice, error)) *cobra.Command {
	var o guardReplayOptions
	c := &cobra.Command{
		Use:   "replay --policy NEW.yaml [--since 14d] [--against current]",
		Short: "Re-evaluate the logged actions under another policy and print the decision differences; writes nothing",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			dev, err := device()
			out := ""
			if err == nil {
				out, err = guardReplay(ctx, o, dev)
			}
			var r explainRefusal
			switch {
			case errors.As(err, &r):
				*code = r.code
				_, _ = fmt.Fprintf(stderr, "secruna guard replay: %s\n", r.msg)
			case err != nil:
				*code = ExitInternal
				_, _ = fmt.Fprintln(stderr, "secruna guard replay: internal error")
			default:
				_, _ = io.WriteString(stdout, out)
			}
			return nil
		},
	}
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	f := c.Flags()
	f.StringVar(&o.Policy, "policy", "", "The policy file to replay the log under (required)")
	f.StringVar(&o.Since, "since", "14d", "Start of the period, in the forms of guard log --since")
	f.StringVar(&o.Against, "against", "current", "The policy to compare with: current")
	return c
}

// guardReplay is secruna guard replay (guard-runtime §13.4): it reconstructs the Action of
// every standard-detail decision record of the period, evaluates it under the current and the
// new policy, and returns the differences. It writes nothing; a policy that cannot be compiled
// is a refusal, a record that cannot be reconstructed is counted as not evaluated.
func guardReplay(ctx context.Context, o guardReplayOptions, dev explainDevice) (string, error) {
	now := dev.Now()
	from, err := parseWhen(o.Since, now)
	switch {
	case o.Policy == "":
		return "", refuse("--policy is required.")
	case o.Against != "current":
		return "", refuse("--against takes current.")
	case err != nil || !from.Before(now):
		return "", refuse("--since takes a duration (90m, 2h, 14d), a date (2026-11-22) or an RFC 3339 time in the past.")
	}
	_, guardSet, err := explainBuiltin(dev)
	if err != nil {
		return "", err
	}
	here := filepath.FromSlash(cmp.Or(action.RepoIdentity(dev.Cwd).Root, filepath.ToSlash(dev.Cwd)))
	currentOf := replayCurrent(ctx, dev, now)
	_, currentErr := currentOf(here)
	if currentErr != nil && !errors.Is(currentErr, errReplayClassify) {
		return "", refuse("the current policy cannot be compiled, so there is nothing to compare with. Run secruna guard validate.")
	}
	compiled, err := replayNewPolicy(o.Policy, dev, now)
	if err != nil {
		return "", refuse("--policy cannot be read or is not a valid policy. Run secruna guard validate --policy on it.")
	}
	next, err := newReplayPolicy(compiled, dev)
	if currentErr != nil || err != nil {
		return "", refuse("the classify entries or the classify_scope of a policy cannot be applied. Run secruna guard validate.")
	}
	events, unreadable, err := report.Load(ctx, dev.Home, from, now)
	if err != nil {
		return "", explainRefusal{ExitInternal, "the event log cannot be read."}
	}
	redacted := regexp.MustCompile(`\[REDACTED:[^\]\s]*\]`)
	r := report.Replay(events, unreadable, report.ReplayOptions{
		Since: from, Until: now, Basis: replayBasis,
		Evaluate: func(e schema.Event, s report.Standard) (report.Outcome, report.Outcome, bool, error) {
			// The record is classified once per policy: its classify entries and classify_scope give
			// the class. The repository of the record selects the current policy, as the hook loads it.
			nextSubject, nextSets, placeholder, err := replaySubject(e, s, dev, guardSet, next.table, next.extra, redacted)
			if err != nil {
				return report.Outcome{}, report.Outcome{}, false, err
			}
			root := here // the repository of a record under the placeholder root is not known
			if !placeholder {
				root = filepath.FromSlash(cmp.Or(nextSubject.Action.Repo.Root, nextSubject.Action.CWD))
			}
			current, err := currentOf(root)
			if err != nil {
				return report.Outcome{}, report.Outcome{}, false, err
			}
			curSubject, curSets, _, err := replaySubject(e, s, dev, guardSet, current.table, current.extra, redacted)
			if err != nil {
				return report.Outcome{}, report.Outcome{}, false, err
			}
			subjects := [2]policy.Subject{curSubject, nextSubject}
			sets := [2]policy.Sets{curSets, nextSets}
			var out [2]report.Outcome
			for i, p := range []replayPolicy{current, next} {
				if err := p.Bind(sets[i]); err != nil {
					return report.Outcome{}, report.Outcome{}, false, fmt.Errorf("replay: bind: %w", err)
				}
				out[i] = replayOutcome(p.Evaluate(subjects[i]))
			}
			unlogged := replayUnlogged(current, subjects[0], sets[0]) || replayUnlogged(next, subjects[1], sets[1])
			return out[0], out[1], placeholder || s.Truncated || unlogged, nil
		},
	})
	return r.Text(), nil
}

// replayPolicy is a compiled policy with the probes of its rules (replayProbes), its
// classification table and its classify_scope resolved for the device.
type replayPolicy struct {
	*policy.Compiled
	probes []policy.When
	table  *classify.Table
	extra  policy.ClassifyScope
}

// errReplayClassify marks a policy whose classify entries or classify_scope cannot be applied.
var errReplayClassify = errors.New("replay: the classify entries of a policy cannot be applied")

// newReplayPolicy returns c with its probes, classification table and classify_scope. A table
// or a classify_scope that cannot be applied is errReplayClassify.
func newReplayPolicy(c *policy.Compiled, dev explainDevice) (replayPolicy, error) {
	table, err := c.ClassifyTable()
	if err != nil {
		return replayPolicy{}, fmt.Errorf("%w: %w", errReplayClassify, err)
	}
	extra, err := c.ClassifyScope.ForDevice(action.PathContext{OS: dev.OS, Home: dev.UserHome})
	if err != nil {
		return replayPolicy{}, fmt.Errorf("%w: %w", errReplayClassify, err)
	}
	return replayPolicy{c, replayProbes(c), table, extra}, nil
}

// replayCurrent returns the current policy of a repository root, as the hook loads it there: with
// the trusted repository document of that root. Each root is compiled once.
func replayCurrent(ctx context.Context, dev explainDevice, now time.Time) func(root string) (replayPolicy, error) {
	type loaded struct {
		p   replayPolicy
		err error
	}
	byRoot := map[string]loaded{}
	return func(root string) (replayPolicy, error) {
		l, ok := byRoot[root]
		if !ok {
			c, err := explainPolicy(ctx, guardExplainOptions{}, dev, root, now)
			if l.err = err; err == nil {
				l.p, l.err = newReplayPolicy(c, dev)
			}
			byRoot[root] = l
		}
		return l.p, l.err
	}
}

// replayOutcome is the decision of d as the differences show it. A decision that is not enforced
// reads "would ask" or "would block", and a stricter observed one follows the enforced one ("ask,
// would block"); the rule is then the observed one.
func replayOutcome(d schema.Decision) report.Outcome {
	would := func(decision string) string {
		return "would " + strings.Replace(decision, "blocked", "block", 1)
	}
	switch {
	case d.Would != nil:
		return report.Outcome{Decision: d.Decision + ", " + would(d.Would.Decision), RuleID: d.Would.RuleID}
	case !d.Enforced && d.Decision != "auto":
		return report.Outcome{Decision: would(d.Decision), RuleID: d.RuleID}
	}
	return report.Outcome{Decision: d.Decision, RuleID: d.RuleID}
}

// replayNewPolicy compiles the policy file at path alone, merged with the built-in layer only
// (guard-runtime §13.4 step 3, the fallback without the cached layers of the logged policy_hash).
// A file that cannot be read, parsed, validated or compiled is an error.
func replayNewPolicy(path string, dev explainDevice, at time.Time) (*policy.Compiled, error) {
	builtin, _, err := explainBuiltin(dev)
	if err != nil {
		return nil, err
	}
	data, ok, err := readPolicyFile(path)
	if err != nil || !ok {
		return nil, errors.New("replay: the new policy cannot be read")
	}
	doc, err := policy.Parse(data, policy.Options{File: "policy", Layer: policy.LayerUser})
	if err != nil {
		return nil, fmt.Errorf("replay: parse: %w", err)
	}
	e := policy.Merge([]policy.Source{{Doc: builtin}, {Doc: doc}}, policy.MergeOptions{})
	for _, d := range policy.Check(e, policy.ValidateOptions{Today: at.UTC().Format("2006-01-02")}) {
		if strings.HasPrefix(d.Code, "POL-E") {
			return nil, errors.New("replay: the new policy is not valid")
		}
	}
	c, err := policy.Compile(e, policy.CompileOptions{
		Downgrades: policy.BuiltinDowngrades,
		Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: map[string]string{"policy": policy.Digest(data)},
		CompiledAt: at.UTC().Format("2006-01-02T15:04:05Z"), SecrunaVersion: dev.Version,
	})
	if err != nil {
		return nil, fmt.Errorf("replay: compile: %w", err)
	}
	return c, nil
}

// replayProbes returns, for every rule and exception of c that reads a value the log never keeps (an
// MCP argument value, the scheme or the port of a host, whether a path existed, the operation on a
// path of an MCP call), what the log does say about the actions it applies to: the kind, the client,
// the tool, the MCP call and the paths. The MCP registry decides by server and tool only and needs
// no probe.
func replayProbes(c *policy.Compiled) []policy.When {
	var probes []policy.When
	add := func(r policy.CompiledRule) {
		var w policy.When
		if json.Unmarshal(r.When, &w) != nil {
			probes = append(probes, policy.When{}) // not readable: it could apply to every action
			return
		}
		probe := policy.When{
			Kind: w.Kind, Client: w.Client, NativeTool: w.NativeTool,
			PathIn: w.PathIn, PathAnyIn: w.PathAnyIn, PathNotIn: w.PathNotIn, PathGlob: w.PathGlob, PathOp: w.PathOp,
		}
		args := w.MCP != nil && len(w.MCP.ArgEquals)+len(w.MCP.ArgMatches) > 0
		if !args && len(w.Scheme)+len(w.Port) == 0 && w.FileExists == nil {
			if w.PathOp == "" || len(w.Kind) > 0 && !slices.Contains(w.Kind, "mcp_call") {
				return
			}
			probe.Kind = []string{"mcp_call"} // the operation is known for every other kind
		}
		if w.MCP != nil {
			probe.MCP = &policy.MCPMatcher{Server: w.MCP.Server, Tool: w.MCP.Tool, ArgPresent: w.MCP.ArgPresent}
		}
		probes = append(probes, probe)
	}
	for _, l := range c.Layers {
		for _, r := range l.Rules {
			add(r)
		}
	}
	for _, x := range c.Exceptions {
		add(x.CompiledRule)
	}
	return probes
}

// replayUnlogged reports whether a rule behind one of the probes of p could apply to the subject, so
// that its evaluation lacks a value the rule reads. Only an MCP call or an action with a host or a
// path has such values. A probe that cannot be matched counts as one that applies.
func replayUnlogged(p replayPolicy, s policy.Subject, sets policy.Sets) bool {
	a := s.Action
	if a.MCP == nil && len(a.Hosts)+len(a.Paths) == 0 && !a.PathsUnresolved {
		return false
	}
	ofKind := func(w policy.When) bool { return len(w.Kind) == 0 || slices.Contains(w.Kind, a.Kind) }
	if !slices.ContainsFunc(p.probes, ofKind) {
		return false // without building a matcher
	}
	sets.Scopes, sets.Hosts = p.Scopes, p.HostSets
	m, err := policy.NewMatcher(sets)
	return err != nil || slices.ContainsFunc(p.probes, func(w policy.When) bool {
		ok, err := m.MatchChecked(w, s)
		return ok || err != nil
	})
}

// replaySubject reconstructs the Action of a decision record from the members of §13.4 step 2,
// re-classifies a shell command from its redacted summary with table and extra, the classification
// table and the resolved classify_scope of the policy to evaluate, and returns the subject at the
// record's time with the device sets to bind the policy to. A command in another dialect than
// POSIX keeps its logged class and tags, as the hook does not classify it either. Time conditions
// read the record's instant in the zone of the policy, never in that of the device. A record with
// only the hashed, root-relative forms (no local.paths_abs) is placed under a placeholder
// repository root, and placeholder is true: its evaluation is approximate. redacted matches the
// redaction marks of a summary.
func replaySubject(e schema.Event, s report.Standard, dev explainDevice, guardSet []string, table *classify.Table, extra policy.ClassifyScope, redacted *regexp.Regexp) (policy.Subject, policy.Sets, bool, error) {
	ts, err := time.Parse(time.RFC3339Nano, e.TS)
	root, cwd, placeholder := s.RepoRoot, s.CWD, false
	if cwd == "~" || strings.HasPrefix(cwd, "~/") {
		cwd = filepath.Join(dev.UserHome, filepath.FromSlash(cwd[1:]))
	}
	if root != "" && !filepath.IsAbs(root) {
		root, placeholder = replayPlaceholderRoot(dev), true
	}
	if !filepath.IsAbs(cwd) && root != "" {
		cwd = filepath.Join(root, filepath.FromSlash(cwd))
	}
	if err != nil || !filepath.IsAbs(cwd) || e.SessionMode == "" || !replayable(e, s) {
		return policy.Subject{}, policy.Sets{}, false, errors.New("replay: the record lacks a member the action needs")
	}
	a := action.Action{
		Schema: "secruna.action/v1", Client: e.Client, NativeEvent: e.NativeEvent, NativeTool: e.NativeTool, Kind: e.Kind,
		Session: schema.Session{ID: e.SessionID, Mode: e.SessionMode, ModeSource: cmp.Or(e.SessionModeSource, "default"), ClientPermission: e.ClientPermission},
		CWD:     filepath.ToSlash(cwd), WorkspaceRoots: []string{filepath.ToSlash(cmp.Or(root, cwd))},
		Paths: []schema.PathRef{}, PathsUnresolved: s.PathsUnresolved, Hosts: []schema.HostRef{}, Secrets: []schema.Secret{},
		Time: &schema.ActionTime{Local: ts.UTC().Format("2006-01-02T15:04:05"), Weekday: strings.ToLower(ts.UTC().Weekday().String()[:3])},
	}
	if root != "" {
		a.Repo.Root = filepath.ToSlash(root)
	}
	if e.Repo != nil {
		a.Repo.Remote = e.Repo.Remote
	}
	for _, sec := range e.Secrets {
		a.Secrets = append(a.Secrets, schema.Secret{Pattern: sec.Pattern, Where: sec.Where})
	}
	for _, h := range s.Hosts {
		a.Hosts = append(a.Hosts, schema.HostRef{Host: h})
	}
	ops := []string{"read"}
	switch e.Kind {
	case "file_write":
		ops = []string{"write"}
	case "mcp_call":
		ops = []string{"read", "write"} // not logged: a rule on either applies, as approximate (replayProbes)
	}
	for _, p := range s.Paths {
		// Standard detail uses ~ for paths under the home directory; matchers read absolute paths.
		if p == "~" || strings.HasPrefix(p, "~/") {
			p = filepath.Join(dev.UserHome, filepath.FromSlash(p[1:]))
		}
		if !filepath.IsAbs(p) { // "~name" too: a file of the repository, not a home directory
			p = filepath.Join(cmp.Or(root, cwd), p)
		}
		for _, op := range ops {
			a.Paths = append(a.Paths, schema.PathRef{Path: filepath.ToSlash(p), Op: op, Source: "tool"})
		}
	}
	if e.MCP != nil {
		a.MCP = &schema.ActionMCP{Server: e.MCP.Server, ServerIdentity: e.MCP.ServerIdentity, Tool: e.MCP.Tool, ArgKeys: append([]string{}, s.ArgKeys...)}
	}
	if e.Kind == "shell" {
		tags := append([]string{}, e.Shell.Tags...)
		a.Shell = &schema.ActionShell{
			Command: redacted.ReplaceAllString(s.Summary, "REDACTED"), Dialect: cmp.Or(e.Shell.Dialect, "posix"),
			Class: e.Shell.Class, Tags: tags, Programs: e.Shell.Programs, Segments: []schema.Segment{},
		}
	}
	paths := action.PathContext{OS: dev.OS, Home: dev.UserHome, Cwd: a.CWD}
	scopes, err := action.NewScopes(paths, a.WorkspaceRoots, guardSet)
	if err != nil {
		return policy.Subject{}, policy.Sets{}, false, fmt.Errorf("replay: scopes: %w", err)
	}
	subject := policy.ClassifyAction(&a, paths, scopes, table, extra)
	selfprotect.MarkOperands(&subject, paths, scopes) // as the hook and guard explain do
	subject.Now = ts
	return subject, policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: a.WorkspaceRoots}, placeholder, nil
}

// replayable reports whether the record holds what its kind is decided on: a command, a path, a host
// or an MCP call. A path that could not be resolved counts: path_not_in holds for it, as in the hook.
// Without any of them the action would match no rule and pass for unchanged.
func replayable(e schema.Event, s report.Standard) bool {
	switch e.Kind {
	case "shell":
		return e.Shell != nil && s.Summary != ""
	case "file_read", "file_write":
		return len(s.Paths) > 0 || s.PathsUnresolved
	case "net_fetch":
		return len(s.Hosts) > 0
	case "mcp_call":
		return e.MCP != nil
	}
	return e.Kind != ""
}

// replayPlaceholderRoot is the absolute repository root that stands in for the unknown one of a
// record without local.paths_abs, on the volume of the user's home directory.
func replayPlaceholderRoot(dev explainDevice) string {
	return filepath.Join(filepath.VolumeName(dev.UserHome)+string(filepath.Separator), "secruna-replay-root")
}
