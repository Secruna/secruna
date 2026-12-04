// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/report"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
)

// replayBasis is the header's statement of what the new policy is merged with (guard-runtime
// §13.4 step 3). This build does not look up the cached compiled policy of the logged
// policy_hash, so the new policy is always evaluated alone, with the built-in layer.
const replayBasis = "new policy alone (with the built-in layer; the layers of the logged policy_hash are not looked up) · against the current policy"

// redactedToken is a replacement token of the log form of redaction ([REDACTED:<pattern>]).
// It compiles on first use, not at initialisation (guard-runtime §2.1 rule 3).
var redactedToken = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`\[REDACTED:[^\]\s]*\]`), nil
})

// guardReplayOptions are the flags of guard replay.
type guardReplayOptions struct{ Policy, Since, Against string }

// newGuardReplay returns the replay subcommand of the guard command (guard-runtime §13.4).
func newGuardReplay(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return guardReplayCommand(ctx, stdout, stderr, code, func() (explainDevice, error) {
		home, err := guardHome(tty.System(nil, nil).Getenv)
		userHome, uerr := os.UserHomeDir()
		cwd, cerr := os.Getwd()
		return explainDevice{Home: home, UserHome: userHome, Cwd: cwd, SystemPath: systemPolicyPath(), OS: runtime.GOOS, Version: cmp.Or(b.Version, "0.0.0-dev"), Now: time.Now},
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
	root := filepath.FromSlash(cmp.Or(action.RepoIdentity(dev.Cwd).Root, filepath.ToSlash(dev.Cwd)))
	current, err := explainPolicy(ctx, guardExplainOptions{}, dev, root, now)
	if err != nil {
		return "", refuse("the current policy cannot be compiled, so there is nothing to compare with. Run secruna guard validate.")
	}
	next, err := explainPolicy(ctx, guardExplainOptions{Policy: o.Policy}, dev, root, now)
	if err != nil {
		return "", refuse("--policy cannot be read or is not a valid policy. Run secruna guard validate --policy on it.")
	}
	events, unreadable, err := report.Load(ctx, dev.Home, from, now)
	if err != nil {
		return "", explainRefusal{ExitInternal, "the event log cannot be read."}
	}
	argRules := usesArgValues(current) || usesArgValues(next)
	r := report.Replay(events, unreadable, report.ReplayOptions{
		Since: from, Until: now, Basis: replayBasis,
		Evaluate: func(e schema.Event, s report.Standard) (report.Outcome, report.Outcome, bool, error) {
			subject, sets, err := replaySubject(e, s, dev)
			if err != nil {
				return report.Outcome{}, report.Outcome{}, false, err
			}
			var out [2]report.Outcome
			for i, c := range []*policy.Compiled{current, next} {
				if err := c.Bind(sets); err != nil {
					return report.Outcome{}, report.Outcome{}, false, fmt.Errorf("replay: bind: %w", err)
				}
				d := c.Evaluate(subject)
				out[i] = report.Outcome{Decision: d.Decision, RuleID: d.RuleID}
			}
			return out[0], out[1], s.Truncated || (e.MCP != nil && argRules), nil
		},
	})
	return r.Text(), nil
}

// usesArgValues reports whether a rule of c needs MCP argument values, which the log never keeps.
func usesArgValues(c *policy.Compiled) bool {
	for _, l := range c.Layers {
		for _, r := range l.Rules {
			if bytes.Contains(r.When, []byte(`"arg_equals"`)) || bytes.Contains(r.When, []byte(`"arg_matches"`)) {
				return true
			}
		}
	}
	return false
}

// replaySubject reconstructs the Action of a decision record from the members of §13.4 step 2,
// re-classifies a shell command from its redacted summary, and returns the subject at the
// record's time with the device sets to bind the policies to.
func replaySubject(e schema.Event, s report.Standard, dev explainDevice) (policy.Subject, policy.Sets, error) {
	ts, err := time.Parse(time.RFC3339Nano, e.TS)
	root, cwd := s.RepoRoot, s.CWD
	if !filepath.IsAbs(root) {
		root = ""
	}
	if !filepath.IsAbs(cwd) && root != "" {
		cwd = filepath.Join(root, cwd)
	}
	if err != nil || !filepath.IsAbs(cwd) || e.SessionMode == "" || (e.Kind == "shell" && e.Shell == nil) {
		return policy.Subject{}, policy.Sets{}, errors.New("replay: the record lacks a member the action needs")
	}
	a := action.Action{
		Schema: "secruna.action/v1", Client: e.Client, NativeEvent: e.NativeEvent, NativeTool: e.NativeTool, Kind: e.Kind,
		Session: schema.Session{ID: e.SessionID, Mode: e.SessionMode, ModeSource: cmp.Or(e.SessionModeSource, "default"), ClientPermission: e.ClientPermission},
		CWD:     filepath.ToSlash(cwd), WorkspaceRoots: []string{filepath.ToSlash(cmp.Or(root, cwd))},
		Paths: []schema.PathRef{}, Hosts: []schema.HostRef{}, Secrets: []schema.Secret{},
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
	op := map[bool]string{true: "write", false: "read"}[e.Kind == "file_write"]
	for _, p := range s.Paths {
		if !filepath.IsAbs(p) && !strings.HasPrefix(p, "~") {
			p = filepath.Join(cmp.Or(root, cwd), p)
		}
		a.Paths = append(a.Paths, schema.PathRef{Path: filepath.ToSlash(p), Op: op, Source: "tool"})
	}
	if e.MCP != nil {
		a.MCP = &schema.ActionMCP{Server: e.MCP.Server, ServerIdentity: e.MCP.ServerIdentity, Tool: e.MCP.Tool, ArgKeys: append([]string{}, s.ArgKeys...)}
	}
	if e.Kind == "shell" {
		tags := append([]string{}, e.Shell.Tags...)
		redacted, _ := redactedToken() // the error is always nil
		a.Shell = &schema.ActionShell{
			Command: redacted.ReplaceAllString(s.Summary, "REDACTED"), Dialect: cmp.Or(e.Shell.Dialect, "posix"),
			Class: e.Shell.Class, Tags: tags, Programs: e.Shell.Programs, Segments: []schema.Segment{},
		}
	}
	paths := action.PathContext{OS: dev.OS, Home: dev.UserHome, Cwd: a.CWD}
	scopes, err := action.NewScopes(paths, a.WorkspaceRoots, []string{filepath.ToSlash(dev.Home) + "/**"})
	if err != nil {
		return policy.Subject{}, policy.Sets{}, fmt.Errorf("replay: scopes: %w", err)
	}
	subject := explainClassify(&a, paths, scopes)
	subject.Now = ts
	return subject, policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: a.WorkspaceRoots}, nil
}
