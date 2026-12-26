// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/guard/adapters/claudecode"
	"github.com/secruna/secruna/internal/guard/adapters/codex"
	"github.com/secruna/secruna/internal/guard/adapters/cursor"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/compile/runtimecache"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/internal/platform/tty"
	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/pkg/classify"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// explainBuiltin is the built-in layer and the protected set of the device, computed as the
// hook computes them (internal/guard/selfprotect, guard-runtime §10.1-§10.2).
func explainBuiltin(dev explainDevice) (*policy.Document, []string, error) {
	host, err := selfprotect.DeviceHost(dev.OS, dev.UserHome, dev.Home, dev.Getenv)
	guardSet, perr := selfprotect.Protected(host)
	builtin, berr := selfprotect.Builtin(host)
	if err != nil || perr != nil || berr != nil {
		return nil, nil, refuse("the protected set of this device cannot be computed; the hook would fail closed (policy_invalid).")
	}
	return builtin, guardSet, nil
}

// maxExplainArgs is the largest --args value, in bytes.
const maxExplainArgs = 64 << 10

// explainDevice is what guard explain reads from the device. Control holds the organisation and
// team documents of a Control bundle; when nil, the verified held bundle under Home is read.
type explainDevice struct {
	Home, UserHome, Cwd, SystemPath, OS, Version string
	Now                                          func() time.Time
	Getenv                                       func(string) string // CLAUDE_CONFIG_DIR, CURSOR_CONFIG_DIR, CODEX_HOME; nil reads none
	Identity                                     *schema.Identity
	Control                                      []policy.Input
}

// guardExplainOptions are the flags of guard explain (ux §2.4).
type guardExplainOptions struct {
	Shell, Read, Write, MCP, Args, Fetch   string
	Mode, Client, Repo, At, Policy, Format string
}

// explainRefusal is a refusal of guard explain: exit code and a fixed message that never
// carries a flag value.
type explainRefusal struct {
	code int
	msg  string
}

func (r explainRefusal) Error() string { return r.msg }

func refuse(msg string) error { return explainRefusal{ExitUsage, msg} }

// newGuardExplain returns the explain subcommand of the guard command (guard-runtime §13.5).
func newGuardExplain(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return guardExplainCommand(ctx, stdout, stderr, code, func() (explainDevice, error) {
		getenv := tty.System(nil, nil).Getenv
		home, err := guardHome(getenv)
		userHome, uerr := os.UserHomeDir()
		cwd, cerr := os.Getwd()
		return explainDevice{Home: home, UserHome: userHome, Cwd: cwd, SystemPath: systemPolicyPath(), OS: runtime.GOOS, Version: b.Version, Now: time.Now, Getenv: getenv},
			errors.Join(err, uerr, cerr)
	})
}

// guardExplainCommand builds the command with the device that device returns.
func guardExplainCommand(ctx context.Context, stdout, stderr io.Writer, code *int, device func() (explainDevice, error)) *cobra.Command {
	var o guardExplainOptions
	c := &cobra.Command{
		Use:   "explain (--shell CMD | --read PATH | --write PATH | --mcp SERVER.TOOL [--args JSON] | --fetch URL)",
		Short: "Show how the policy decides a hypothetical action, per client; writes nothing and logs nothing",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			dev, err := device()
			out := ""
			if err == nil {
				out, err = guardExplain(ctx, o, dev)
			}
			var r explainRefusal
			switch {
			case errors.As(err, &r):
				*code = r.code
				_, _ = fmt.Fprintf(stderr, "secruna guard explain: %s\n", r.msg)
			case err != nil:
				*code = ExitInternal
				_, _ = fmt.Fprintln(stderr, "secruna guard explain: internal error")
			default:
				_, _ = io.WriteString(stdout, out)
			}
			return nil
		},
	}
	c.SilenceErrors, c.SilenceUsage = true, true
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	f := c.Flags()
	f.StringVar(&o.Shell, "shell", "", "A shell command line")
	f.StringVar(&o.Read, "read", "", "A file read")
	f.StringVar(&o.Write, "write", "", "A file write")
	f.StringVar(&o.MCP, "mcp", "", "An MCP tool call, SERVER.TOOL")
	f.StringVar(&o.Args, "args", "", "The arguments of the MCP call, a JSON object")
	f.StringVar(&o.Fetch, "fetch", "", "A URL fetch")
	f.StringVar(&o.Mode, "mode", "interactive", "Session mode: interactive or unattended")
	f.StringVar(&o.Client, "client", "", "claude-code, cursor or codex (default: all three)")
	f.StringVar(&o.Repo, "repo", "", "Directory the action runs in (default: the current directory)")
	f.StringVar(&o.At, "at", "", "Evaluation time, RFC 3339 (default: now)")
	f.StringVar(&o.Policy, "policy", "", "Evaluate with this policy file as the user layer, in place of the local user documents")
	f.StringVar(&o.Format, "format", "text", "text or json")
	return c
}

// explained is one client's evaluation.
type explained struct {
	client  string
	subject policy.Subject
	d       schema.Decision
}

// guardExplain is secruna guard explain (guard-runtime §13.5): it builds each client's
// Action, normalises, classifies and evaluates it as the hook does, and returns the trace. It
// writes no file, appends no event, creates no grant and opens no connection.
func guardExplain(ctx context.Context, o guardExplainOptions, dev explainDevice) (string, error) {
	at, err := checkExplainFlags(o, dev.Now)
	if err != nil {
		return "", err
	}
	cwd, err := filepath.Abs(cmp.Or(o.Repo, dev.Cwd))
	if err != nil {
		return "", refuse("--repo is not a usable directory.")
	}
	repo := action.RepoIdentity(cwd)
	_, guardSet, err := explainBuiltin(dev)
	if err != nil {
		return "", err
	}
	compiled, err := explainPolicy(ctx, o, dev, filepath.FromSlash(cmp.Or(repo.Root, filepath.ToSlash(cwd))), at)
	if err != nil {
		return "", err
	}
	table, err := compiled.ClassifyTable()
	if err != nil {
		return "", refuse("the classify entries of the policy cannot be applied; the hook would fail closed (policy_invalid).")
	}
	extra, err := compiled.ClassifyScope.ForDevice(action.PathContext{OS: dev.OS, Home: dev.UserHome})
	if err != nil {
		return "", refuse(err.Error() + "; the hook would fail closed (policy_invalid).")
	}
	source := map[bool]string{true: "default", false: "env_explicit"}[o.Mode == "interactive"]
	env := action.Env{
		OS: dev.OS, Home: dev.UserHome, Mode: o.Mode, ModeSource: source, Identity: dev.Identity,
		Time: &schema.ActionTime{Local: at.Format("2006-01-02T15:04:05"), Weekday: strings.ToLower(at.Weekday().String()[:3])},
	}
	clients := []string{"claude-code", "cursor", "codex"}
	if o.Client != "" {
		clients = []string{o.Client}
	}
	var runs []explained
	notes := make([]policy.ClientNote, 0, len(clients))
	for _, client := range clients {
		event, payload, ok := explainPayload(client, o, cwd)
		if !ok {
			notes = append(notes, policy.ClientNote{Client: client, Note: "no tool for this action (not evaluated)"})
			continue
		}
		a, err := explainAction(client, event, payload, env)
		if err != nil {
			return "", refuse("the action cannot be normalised for " + client + "; the hook would fail closed (input_invalid).")
		}
		paths := action.PathContext{OS: env.OS, Home: env.Home, Cwd: a.CWD}
		scopes, err := action.NewScopes(paths, a.WorkspaceRoots, guardSet)
		if err != nil || compiled.Bind(policy.Sets{Builtin: scopes, Paths: paths, WorkspaceRoots: a.WorkspaceRoots}) != nil {
			return "", refuse("the policy cannot be bound to this device; the hook would fail closed (policy_invalid).")
		}
		s := explainClassify(&a, paths, scopes, table, extra)
		selfprotect.MarkOperands(&s, paths, scopes)
		s.Now = at
		d := compiled.Evaluate(s) // on the action exactly as the hook holds it
		explainPathSources(&a)
		// Only for display: the wire form writes an always-present list as [] where the
		// struct holds nil.
		doc, err := action.Encode(a)
		if err == nil {
			a, err = action.Decode(doc)
		}
		if err != nil {
			return "", explainRefusal{ExitInternal, "the action of " + client + " is not a valid secruna.action/v1."}
		}
		runs = append(runs, explained{client: client, subject: s, d: d})
		notes = append(notes, policy.ClientNote{Client: client})
	}
	if len(runs) == 0 {
		return "", refuse("no selected client has a tool for this action.")
	}
	report, err := compile.BuildReport(compile.ReportInput{
		Policy: explainOfKind(compiled, runs[0].subject.Action.Kind), GeneratedAt: at.UTC().Format(time.RFC3339), SecrunaVersion: dev.Version, Scope: "user",
		Claude: &compile.ClaudePlan{}, Cursor: &compile.CursorPlan{}, Codex: &compile.CodexPlan{},
	})
	if err != nil {
		report = nil // every note then says that no compile report backs it
	}
	for i, j := 0, 0; i < len(notes); i++ {
		if notes[i].Note == "" {
			notes[i].Note = explainNote(report, runs[j], runs[0].d)
			j++
		}
	}
	// JSON and Text share one redaction and schema check; Text hides its refusal in the trace.
	e, err := explainShown(policy.Explanation{Subject: runs[0].subject, Client: o.Client, Decision: runs[0].d, PerClient: notes}, compiled.Secrets.Custom)
	if err != nil {
		return "", explainRefusal{ExitInternal, "the trace cannot be shown: the action or the decision cannot be display-redacted."}
	}
	out, err := e.JSON()
	if err != nil {
		return "", explainRefusal{ExitInternal, "the trace cannot be shown: after display redaction the action or the decision is not valid against its schema."}
	}
	if o.Format == "json" {
		return string(out) + "\n", nil
	}
	return e.Text(), nil
}

// checkExplainFlags refuses a combination of flags that names no single action, and an
// unknown value of an enumerated flag. It returns the evaluation time.
func checkExplainFlags(o guardExplainOptions, now func() time.Time) (time.Time, error) {
	n := 0
	for _, v := range []string{o.Shell, o.Read, o.Write, o.MCP, o.Fetch} {
		if v != "" {
			n++
		}
	}
	server, tool, _ := strings.Cut(o.MCP, ".")
	args := strings.TrimSpace(o.Args)
	switch {
	case n != 1:
		return time.Time{}, refuse("give exactly one of --shell, --read, --write, --mcp and --fetch, with a value.")
	case o.Args != "" && o.MCP == "":
		return time.Time{}, refuse("--args is only for --mcp.")
	case o.MCP != "" && (server == "" || tool == ""):
		return time.Time{}, refuse("--mcp must be SERVER.TOOL.")
	case o.Args != "" && (len(o.Args) > maxExplainArgs || !strings.HasPrefix(args, "{") || !json.Valid([]byte(args))):
		return time.Time{}, refuse("--args must be a JSON object of at most 64 KiB.")
	case o.Mode != "interactive" && o.Mode != "unattended":
		return time.Time{}, refuse("--mode must be interactive or unattended.")
	case o.Client != "" && o.Client != "claude-code" && o.Client != "cursor" && o.Client != "codex":
		return time.Time{}, refuse("--client must be claude-code, cursor or codex.")
	case o.Format != "text" && o.Format != "json":
		return time.Time{}, refuse("--format must be text or json.")
	case o.At == "":
		return now(), nil
	}
	at, err := time.Parse(time.RFC3339, o.At)
	if err != nil {
		return time.Time{}, refuse("--at must be an RFC 3339 date and time.")
	}
	// The hook stamps the action in the zone of the device clock; the offset in the flag
	// only fixes the instant.
	return at.In(now().Location()), nil
}

// explainPolicy reads the layers the hook would read for root, with the --policy file in place
// of the user documents when given, and compiles them in memory: unlike the hook it neither
// reads nor writes the compiled cache, and it checks repository trust without recording an
// untrusted hash. The organisation, team, system and repository layers stay, so a candidate
// user policy is shown under the same higher layers the hook applies. No policy beyond the
// built-in layer, and a policy that does not compile, are refusals (the hook fails closed there).
func explainPolicy(ctx context.Context, o guardExplainOptions, dev explainDevice, root string, at time.Time) (*policy.Compiled, error) {
	builtin, _, err := explainBuiltin(dev)
	if err != nil {
		return nil, err
	}
	control, merge, bundleVersion := dev.Control, policy.MergeOptions{RepoTrusted: true}, 0
	if control == nil {
		held, err := explainHeld(ctx, dev)
		if err != nil {
			return nil, refuse("the held Control bundle cannot be verified; the hook would fail closed (policy_invalid). Run secruna sync.")
		}
		if held != nil {
			control, merge.StageMode, bundleVersion = held.Docs, held.Mode, held.Version
		}
	}
	inputs := append([]policy.Input{}, control...)
	files := []struct {
		path, name string
		layer      policy.Layer
	}{
		{dev.SystemPath, "system", policy.LayerSystem},
		{state.PolicyPath(root), "repo", policy.LayerRepo},
		{filepath.Join(dev.Home, "policy.yaml"), "user-0-policy", policy.LayerUser},
		{filepath.Join(dev.Home, "exceptions.yaml"), "user-1-exceptions", policy.LayerUser},
	}
	var candidate []byte
	if o.Policy != "" {
		data, ok, err := readPolicyFile(o.Policy)
		if err != nil || !ok {
			return nil, refuse("--policy cannot be read.")
		}
		candidate, files = data, files[:2]
	}
	for _, f := range files {
		data, ok, err := readPolicyFile(f.path)
		if err != nil {
			return nil, refuse("a policy layer cannot be read; the hook would fail closed (policy_invalid).")
		}
		if !ok {
			continue
		}
		if f.layer == policy.LayerRepo {
			e, found, err := (state.TrustStore{Home: dev.Home}).Lookup(ctx, root)
			if err != nil || !found || e.PolicySHA256 != policy.Digest(data) {
				continue // an untrusted repository document takes no part
			}
		}
		inputs = append(inputs, policy.Input{Data: data, File: f.name, Layer: f.layer})
	}
	if candidate != nil {
		inputs = append(inputs, policy.Input{Data: candidate, File: "policy", Layer: policy.LayerUser})
	}
	invalid := refuse("the policy is not valid; the hook would fail closed (policy_invalid). Run secruna guard validate.")
	sources, digests := []policy.Source{{Doc: builtin}}, map[string]string{}
	for _, in := range inputs {
		doc, err := policy.Parse(in.Data, policy.Options{File: in.File, Layer: in.Layer})
		if err != nil {
			return nil, invalid
		}
		sources = append(sources, policy.Source{Doc: doc, Team: in.Team})
		digests[in.File] = policy.Digest(in.Data)
	}
	e := policy.Merge(sources, merge)
	for _, d := range policy.Check(e, policy.ValidateOptions{Today: at.UTC().Format("2006-01-02")}) {
		if strings.HasPrefix(d.Code, "POL-E") {
			return nil, invalid
		}
	}
	compiled, err := policy.Compile(e, policy.CompileOptions{
		Downgrades: policy.BuiltinDowngrades,
		Engine:     policy.Engine{BuiltinRules: 1, ClassifyTable: 1, SecretPatterns: 1}, Digests: digests, BundleVersion: bundleVersion,
		CompiledAt: at.UTC().Format("2006-01-02T15:04:05Z"), SecrunaVersion: dev.Version,
	})
	switch {
	case err != nil:
		return nil, invalid
	case compiled.TopLayer == "":
		return nil, refuse("no policy is installed; the hook would fail closed (policy_missing). Run secruna guard init.")
	}
	return compiled, nil
}

// explainHeld is the stage of the held Control bundle that secruna sync hands to the hook: the
// retained bundle and membership verified against the pinned keys, read only. nil without a held
// bundle; an error when a bundle is held but cannot be read or verified, where the hook has no
// policy (runtimecache ErrPolicyInvalid).
func explainHeld(ctx context.Context, dev explainDevice) (*runtimecache.Held, error) {
	if _, err := os.Lstat(filepath.Join(dev.Home, "control", "bundle.dsse.json")); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	held, err := runtimeHeld(ctx, dev.Home, dev.Version)
	if err == nil && held == nil {
		err = errors.New("the held bundle has no stage for this device")
	}
	return held, err
}

// explainPayload is the hook payload the client would send for the action: its event and its
// JSON. ok is false when the client has no tool for the action (Codex reads files through
// shell commands and has no fetch tool).
func explainPayload(client string, o guardExplainOptions, cwd string) (event string, payload []byte, ok bool) {
	server, tool, _ := strings.Cut(o.MCP, ".")
	m := map[string]any{"cwd": cwd}
	if client == "cursor" {
		m["conversation_id"], m["workspace_roots"] = "explain", []string{cwd}
	} else {
		m["session_id"], m["permission_mode"] = "explain", "default"
	}
	event, name, input := "PreToolUse", "", any(nil)
	if client == "cursor" {
		event = cursor.EventPreToolUse
	}
	switch {
	case o.Shell != "" && client == "cursor":
		event, m["command"] = cursor.EventBeforeShell, o.Shell
	case o.Shell != "":
		name, input = "Bash", map[string]string{"command": o.Shell}
	case o.Read != "" && client == "cursor":
		event, m["file_path"] = cursor.EventBeforeReadFile, o.Read
	case o.Read != "" && client == "claude-code":
		name, input = "Read", map[string]string{"file_path": o.Read}
	case o.Write != "" && client == "codex":
		name, input = "apply_patch", map[string]string{"command": "*** Begin Patch\n*** Update File: " + o.Write + "\n*** End Patch\n"}
	case o.Write != "":
		name, input = "Write", map[string]string{"file_path": o.Write, "content": ""}
	case o.MCP != "" && client == "cursor":
		event, m["mcp_server_name"], m["tool_name"], m["tool_input"] = cursor.EventBeforeMCP, server, tool, cmp.Or(o.Args, "{}")
	case o.MCP != "":
		name, input = "mcp__"+server+"__"+tool, json.RawMessage(cmp.Or(strings.TrimSpace(o.Args), "{}"))
	case o.Fetch != "" && client != "codex":
		name, input = "WebFetch", map[string]string{"url": o.Fetch}
	default:
		return "", nil, false
	}
	m["hook_event_name"] = event
	if name != "" {
		m["tool_name"], m["tool_input"] = name, input
	}
	payload, err := json.Marshal(m)
	return event, payload, err == nil
}

// explainAction decodes the payload with the client's adapter and normalises it, as the hook does.
func explainAction(client, event string, payload []byte, env action.Env) (action.Action, error) {
	switch client {
	case "cursor":
		p, err := cursor.Decode(event, bytes.NewReader(payload))
		if err != nil {
			return action.Action{}, err
		}
		return p.Action(env)
	case "codex":
		p, err := codex.Decode(event, payload)
		if err != nil {
			return action.Action{}, err
		}
		return p.Action(env)
	}
	p, err := claudecode.Decode(event, payload, claudecode.Options{})
	if err != nil {
		return action.Action{}, err
	}
	return p.Action(env)
}

// explainClassify is the hook's classifyAction (internal/guard/hook/pipeline.go): the shell
// classification of a POSIX command with table and extra, the classification table and the resolved
// classify_scope of the effective policy, and the argument words of its segments. The package cannot import the hook; TestExplainClassifyIsTheHooks fails
// when the two bodies differ.
func explainClassify(a *action.Action, paths action.PathContext, scopes *action.Scopes, table *classify.Table, extra policy.ClassifyScope) policy.Subject {
	s := policy.Subject{Action: a}
	if a.Shell == nil || a.Shell.Dialect != "posix" || a.Shell.Truncated != nil {
		return s
	}
	c := classify.Classify(a.Shell.Command, extra.Extend(classify.Scope{
		Roots: a.WorkspaceRoots, Writable: a.WorkspaceRoots, Home: paths.Home, Cwd: a.CWD, InScope: scopes.InScope,
		Normalise: func(word, cwd string) (string, bool, bool) {
			paths.Cwd = cwd
			p, info := action.NormalisePath(word, paths)
			return p, info.Exists, !info.Unresolved
		},
	}), table)
	sh := a.Shell
	sh.Class, sh.Tags, sh.Programs, sh.ParseError, sh.Segments = string(c.Class), c.Tags, c.Programs, c.ParseError, nil
	a.Paths, a.PathsUnresolved = nil, c.ParseError != ""
	for _, seg := range c.Segments {
		out := schema.Segment{Program: seg.Program, Subcommand: seg.Subcommand, Class: string(seg.Class), Tags: seg.Tags, CWD: seg.Cwd, Rule: seg.Rule, Wrappers: seg.Wrappers, Depth: &seg.Depth}
		for _, ref := range seg.Paths {
			if ref.Path == "" {
				a.PathsUnresolved = true
				continue
			}
			out.Paths = append(out.Paths, schema.PathRef{Path: ref.Path, Op: ref.Op, Source: ref.Source, Exists: &ref.Exists})
		}
		a.Paths = append(a.Paths, out.Paths...)
		sh.Segments = append(sh.Segments, out)
	}
	effective, err := classify.Unwrap(sh.Command)
	if err != nil {
		return s
	}
	var flat []classify.Effective
	var walk func([]classify.Effective)
	walk = func(es []classify.Effective) {
		for _, e := range es {
			flat = append(flat, e)
			walk(e.Inner)
		}
	}
	walk(effective)
	if len(flat) != len(c.Segments) {
		return s
	}
	for i, e := range flat {
		if e.Program != c.Segments[i].Program {
			return s
		}
	}
	for _, e := range flat {
		s.Args = append(s.Args, e.Args)
		s.Written = append(s.Written, e.Word)
	}
	return s
}

// explainPathSources translates classifier labels to the action schema's wire labels
// after evaluation, preserving the hook's classification and policy inputs.
func explainPathSources(a *action.Action) {
	convert := func(refs []schema.PathRef) {
		for i := range refs {
			switch refs[i].Source {
			case classify.SourceArg:
				refs[i].Source = "argument"
			case classify.SourceRedirect:
				refs[i].Source = "redirection"
			}
		}
	}
	convert(a.Paths)
	if a.Shell != nil {
		for i := range a.Shell.Segments {
			convert(a.Shell.Segments[i].Paths)
		}
	}
}

// explainPathMember reports whether the JSON location at (with * for an array element) is
// a member of secruna.action/v1 that holds an absolute path (abs_path).
func explainPathMember(at string) bool {
	switch at {
	case "/cwd", "/repo/root", "/workspace_roots/*", "/paths/*/path",
		"/shell/segments/*/cwd", "/shell/segments/*/paths/*/path":
		return true
	}
	return false
}

// explainSets compiles the redaction sets of the trace: the built-in patterns with the custom
// patterns of the effective policy, and the same without the unkeyed high-entropy pattern, for
// paths. secrets.disable and secrets.allow concern detection and do not narrow what is redacted.
func explainSets(custom []policy.CustomSecret) (full, paths *secrets.Set, err error) {
	own := make([]secrets.Custom, 0, len(custom))
	for _, c := range custom {
		p := secrets.Custom{Name: c.Name, Regex: c.Regex}
		if c.MinLength != nil {
			p.MinLength = *c.MinLength
		}
		if c.EntropyMin != nil {
			p.EntropyMin = float64(*c.EntropyMin) / 100 // hundredths of a bit in the policy
		}
		own = append(own, p)
	}
	full, err = secrets.NewSet(secrets.Patterns(), own, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	keyed := slices.DeleteFunc(secrets.Patterns(), func(p secrets.Pattern) bool { return p.ID == "high_entropy_unkeyed" })
	paths, err = secrets.NewSet(keyed, own, nil, nil)
	return full, paths, err
}

// explainShown prepares e for display. An ordinary absolute path such as
// /Users/name/dev/projects/service is one run of 32 or more characters of the unkeyed
// high-entropy pattern; redacted whole it no longer satisfies abs_path and the trace was
// refused. So every string of the action other than its path members, the argument words, the
// decision and the notes are display-redacted here with the full set of explainSets, and e then
// redacts with that set minus the unkeyed high-entropy pattern: paths keep their form and
// remain subject to every keyed, token and custom pattern (a path that is no longer absolute
// after that fails abs_path, and the trace is refused).
func explainShown(e policy.Explanation, custom []policy.CustomSecret) (policy.Explanation, error) {
	full, set, err := explainSets(custom)
	if err != nil || e.Subject.Action == nil {
		return e, errors.Join(err, policy.ErrExplain)
	}
	doc, err := action.Encode(*e.Subject.Action)
	var v any
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(doc))
		dec.UseNumber()
		err = dec.Decode(&v)
	}
	if err != nil {
		return e, err
	}
	doc, err = json.Marshal(explainRedact(full, v, ""))
	var a action.Action
	if err == nil {
		a, err = action.Decode(doc)
	}
	var d schema.Decision
	if err == nil {
		err = explainRedactJSON(full, e.Decision, &d)
	}
	notes := []policy.ClientNote{}
	if err == nil {
		err = explainRedactJSON(full, e.PerClient, &notes)
	}
	if err != nil {
		return e, err
	}
	for _, ws := range append(slices.Clone(e.Subject.Args), e.Subject.Written) {
		for i := range ws {
			ws[i] = full.Redact(ws[i], secrets.FormDisplay)
		}
	}
	e.Subject.Action, e.Decision, e.PerClient, e.Redactor = &a, d, notes, set
	return e, nil
}

// explainRedact display-redacts every string and member name of the decoded JSON value v,
// which is at location at, except the path members of the action.
func explainRedact(set *secrets.Set, v any, at string) any {
	switch x := v.(type) {
	case string:
		if explainPathMember(at) {
			return x
		}
		return set.Redact(x, secrets.FormDisplay)
	case []any:
		for i := range x {
			x[i] = explainRedact(set, x[i], at+"/*")
		}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[set.Redact(k, secrets.FormDisplay)] = explainRedact(set, item, at+"/"+k)
		}
		return out
	}
	return v
}

// explainRedactJSON display-redacts in, encoded as JSON, with set into out.
func explainRedactJSON(set *secrets.Set, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	redacted, err := set.RedactJSON(string(raw), secrets.FormDisplay)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(redacted), out)
}

// explainOfKind is a copy of c for the compile report in which every rule names kind as its only
// action kind: the report describes a rule that covers several kinds, or names none, as one for
// shell commands. Only the note of the deciding rule is read from that report, and that rule
// matched an action of this kind.
func explainOfKind(c *policy.Compiled, kind string) *policy.Compiled {
	out := *c
	out.Layers = slices.Clone(c.Layers)
	for i := range out.Layers {
		rules := slices.Clone(out.Layers[i].Rules)
		for j := range rules {
			when := map[string]any{}
			if json.Unmarshal(rules[j].When, &when) != nil || when == nil {
				continue
			}
			when["kind"] = []string{kind}
			if raw, err := json.Marshal(when); err == nil {
				rules[j].When = raw
			}
		}
		out.Layers[i].Rules = rules
	}
	return &out
}

// explainNote is the per-client compile note: how the client enforces the deciding rule, from
// the compile report (policy-language B.12), and the client's own decision where it differs
// from the one the trace shows.
func explainNote(report *compile.Report, run explained, shown schema.Decision) string {
	var e *compile.Enforcement
	for i := 0; report != nil && i < len(report.Rules); i++ {
		if r := report.Rules[i]; r.RuleID == run.d.RuleID {
			e = map[string]*compile.Enforcement{"claude-code": r.PerClient.ClaudeCode, "cursor": r.PerClient.CursorIDE, "codex": r.PerClient.Codex}[run.client]
		}
	}
	note := "hook"
	switch {
	case report == nil:
		note = "compile report unavailable"
	case e != nil:
		note = e.Enforcement
	}
	switch {
	case strings.HasPrefix(run.d.Route, "approvers:"):
		note += " (waits for Control)"
	case e != nil && len(e.Notes) > 0:
		note += " (" + e.Notes[0] + ")"
	}
	if d := run.d; d.Decision != shown.Decision || d.Route != shown.Route || d.RuleID != shown.RuleID {
		note = strings.ToUpper(d.Decision) + " by " + d.RuleID + "; " + note
	}
	return note
}
