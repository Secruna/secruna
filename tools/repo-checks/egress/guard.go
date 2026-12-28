// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/secruna/secruna/pkg/policy"
)

const (
	// hookRow is the privacy row of the Guard hook on the local decision path.
	hookRow = "guard hook"
	// hookCorpusDir holds the hook payloads as <client>/<event>/<name>.json and
	// hookPolicyDir the shipped policy templates, relative to the repository
	// root, where the gate runs.
	hookCorpusDir = "testdata/fixtures/hook-payloads"
	hookPolicyDir = "policies"
	// minHookPayloads is the smallest corpus the gate accepts.
	minHookPayloads = 180
	// hookNote is the transcript verdict of one traced hook process.
	hookNote = "0 connections, 0 DNS queries, 0 subsequent program executions"
	// hookRouteLine is the transcript line of the approver-routed call.
	hookRouteLine = "hook approver route on a device that is not enrolled: " + hookNote
	// routedPayload is a call that the install rule of approverPolicy decides.
	routedPayload = `{"session_id":"egress","cwd":"/home/alice/src/acme-app","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm install left-pad"},"tool_use_id":"toolu_egress"}`
)

var hookSummary = regexp.MustCompile(`^hook corpus: ([0-9]+) payloads x ([0-9]+) policies without approver routes: 0 connections, 0 DNS queries$`)

// hookCorpus traces `secruna guard hook` once per payload of corpus and policy
// of policies. A policy that names approvers is refused: the local decision
// path is the one that contacts nothing. Each process is traced like a
// scripted case (no connection, no DNS query, no execution) and may answer
// with 0 or block with 2. Afterwards each home must hold the compiled cache
// and at least minHookPayloads logged policy decisions and nothing else, so a
// hook that refuses payloads before the policy decides fails.
func (d driver) hookCorpus(ctx context.Context, corpus, policies string) error {
	payloads, err := filepath.Glob(filepath.Join(corpus, "*", "*", "*.json"))
	if err != nil || len(payloads) < minHookPayloads {
		return fmt.Errorf("hook corpus has %d payloads, fewer than %d", len(payloads), minHookPayloads)
	}
	files, err := filepath.Glob(filepath.Join(policies, "*.yaml"))
	if err != nil || len(files) == 0 {
		return fmt.Errorf("no policy to run the hook with")
	}
	quiet := d
	quiet.out, quiet.scripted = io.Discard, false
	for _, file := range files {
		name := filepath.Base(file)
		text, err := readBounded(ctx, file)
		if err != nil {
			return err
		}
		routed, err := routesToApprovers(text)
		if err != nil {
			return fmt.Errorf("policy %s does not parse", name)
		}
		if routed {
			return fmt.Errorf("policy %s routes to approvers", name)
		}
		home := filepath.Join(d.dir, "hook-"+strings.TrimSuffix(name, ".yaml"))
		if err := os.Mkdir(home, 0o700); err != nil {
			return fmt.Errorf("hook home: %w", err)
		}
		if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte(text), 0o600); err != nil {
			return fmt.Errorf("hook policy: %w", err)
		}
		for _, payload := range payloads {
			rel, err := filepath.Rel(corpus, payload)
			if err != nil {
				return fmt.Errorf("hook payload path: %w", err)
			}
			rel = filepath.ToSlash(rel)
			body, err := readBounded(ctx, payload)
			if err != nil {
				return fmt.Errorf("hook %s %s: %w", name, rel, err)
			}
			parts := strings.Split(rel, "/")
			if _, err := quiet.trace(ctx, hookInvocation(parts[0], parts[1], home, body), ""); err != nil {
				return fmt.Errorf("hook %s %s: %w", name, rel, err)
			}
			if _, err := fmt.Fprintf(d.out, "hook: %s %s: %s\n", name, rel, hookNote); err != nil {
				return fmt.Errorf("write log: %w", err)
			}
		}
		if _, err := os.Stat(filepath.Join(home, "state", "compiled", "index.json")); err != nil {
			return fmt.Errorf("hook never compiled policy %s", name)
		}
		decisions, err := hookDecisions(ctx, home)
		if err != nil {
			return fmt.Errorf("hook log of policy %s: %w", name, err)
		}
		if len(decisions) < minHookPayloads {
			return fmt.Errorf("hook logged %d local decisions under policy %s, fewer than %d", len(decisions), name, minHookPayloads)
		}
	}
	_, err = fmt.Fprintf(d.out, "hook corpus: %d payloads x %d policies without approver routes: 0 connections, 0 DNS queries\n", len(payloads), len(files))
	return err
}

// hookRouted traces one hook call that approverPolicy routes to approvers, in a
// home that is not enrolled: the hook must leave the decision to a local grant
// and contact nothing. The event log must hold exactly that decision, so a hook
// that never reaches the route fails. The CI job egress-enrolled traces the
// route on an enrolled device.
func (d driver) hookRouted(ctx context.Context) error {
	home := filepath.Join(d.dir, "hook-routed")
	if err := os.Mkdir(home, 0o700); err != nil {
		return fmt.Errorf("hook home: %w", err)
	}
	if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte(approverPolicy), 0o600); err != nil {
		return fmt.Errorf("hook policy: %w", err)
	}
	quiet := d
	quiet.out, quiet.scripted = io.Discard, false
	if _, err := quiet.trace(ctx, hookInvocation("claude-code", "PreToolUse", home, routedPayload), ""); err != nil {
		return fmt.Errorf("approver-routed hook call: %w", err)
	}
	decisions, err := hookDecisions(ctx, home)
	if err != nil {
		return fmt.Errorf("approver-routed hook call: %w", err)
	}
	if len(decisions) != 1 {
		return fmt.Errorf("approver-routed hook call logged %d decisions, want 1", len(decisions))
	}
	if got := decisions[0]; got.Decision != "ask" || got.Route != "approvers:release" || got.Resolution != "local_grant_pending" {
		return fmt.Errorf("hook call not decided by the approver route: %+v", got)
	}
	if _, err := fmt.Fprintln(d.out, hookRouteLine); err != nil {
		return fmt.Errorf("write log: %w", err)
	}
	return nil
}

// routesToApprovers parses a policy with pkg/policy and reports whether any
// decision in it (a rule, an exception, an MCP server's default or tool) asks
// approvers. A policy that does not parse is an error, never "no route".
func routesToApprovers(text string) (bool, error) {
	doc, err := policy.Parse([]byte(text), policy.Options{File: "policy.yaml", Layer: policy.LayerUser})
	if err != nil {
		return false, err
	}
	thens := make([]policy.Then, 0, len(doc.Rules)+len(doc.Exceptions))
	for _, r := range doc.Rules {
		thens = append(thens, r.Then)
	}
	for _, e := range doc.Exceptions {
		thens = append(thens, e.Then)
	}
	if doc.MCP != nil {
		for _, s := range doc.MCP.Servers {
			if s.Default != nil {
				thens = append(thens, *s.Default)
			}
			for _, t := range s.Tools {
				thens = append(thens, t)
			}
		}
	}
	for _, t := range thens {
		if t.Ask.Approvers != "" {
			return true, nil
		}
	}
	return false, nil
}

// hookInvocation is one traced hook run: the registration's command line, the
// payload on stdin and SECRUNA_HOME equal to --home, so the hook evaluates the
// payload instead of recording env_redirect. It may answer with 0 or block
// with 2; the event log proves that the policy decided.
func hookInvocation(client, event, home, payload string) invocation {
	return invocation{
		args:  []string{"guard", "hook", "--client", client, "--event", event, "--home", home},
		codes: []int{2}, stdin: payload, home: home,
	}
}

// hookDecision is what the gate reads of one logged policy decision.
type hookDecision struct {
	Decision   string `json:"decision"`
	Route      string `json:"route"`
	Resolution string `json:"resolution"`
}

// hookDecisions returns the policy decisions in the event log of a hook home.
// Every record must be a guard.decision without a failure member, or the
// guard.grant.created record of a local grant that a decision left pending: a
// failure rule answer, an env_redirect finding, an error or an unparsable line
// fails.
func hookDecisions(ctx context.Context, home string) ([]hookDecision, error) {
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("event log: %w", err)
	}
	var decisions []hookDecision
	for _, file := range files {
		text, err := readBounded(ctx, file)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			var rec struct {
				Type    string          `json:"type"`
				Failure json.RawMessage `json:"failure"`
				hookDecision
			}
			if line == "" {
				continue
			}
			if err := json.Unmarshal([]byte(line), &rec); err == nil && rec.Type == "guard.grant.created" && len(decisions) > 0 {
				continue // what a pending decision is about, written after that decision
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Type != "guard.decision" || rec.Failure != nil {
				return nil, fmt.Errorf("unexpected hook record in %s: %.400s", filepath.Base(file), line)
			}
			decisions = append(decisions, rec.hookDecision)
		}
	}
	return decisions, nil
}

// proxied traces a scripted case with HTTPS_PROXY set to a recording proxy
// and fails on any recorded host that its privacy row does not list.
func (d driver) proxied(ctx context.Context, command invocation, allowed []string) error {
	start := d.startProxy
	if start == nil {
		start = openProxy
	}
	proxy, err := start(ctx)
	if err != nil {
		return err
	}
	defer proxy.close()
	if _, err := d.trace(ctx, command, proxy.address); err != nil {
		return err
	}
	name := "secruna " + strings.Join(command.args, " ")
	recorded := "none"
	if hosts := proxy.hosts(); len(hosts) != 0 {
		if err := checkHosts(hosts, allowed); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		recorded = strings.Join(hosts, ", ")
	}
	_, err = fmt.Fprintf(d.out, "case: %s: recorded hosts %s\n", name, recorded)
	return err
}

// verifyHookLog requires exactly one corpus summary of at least
// minHookPayloads payloads and one distinct zero-connection line per payload
// and policy.
func verifyHookLog(lines []string) error {
	payloads, policies, summaries := 0, 0, 0
	seen := map[string]bool{}
	for _, line := range lines {
		if m := hookSummary.FindStringSubmatch(line); m != nil {
			payloads, _ = strconv.Atoi(m[1])
			policies, _ = strconv.Atoi(m[2])
			summaries++
			continue
		}
		if strings.HasPrefix(line, "hook: ") {
			if !strings.HasSuffix(line, ": "+hookNote) {
				return fmt.Errorf("invalid hook trace line")
			}
			seen[line] = true
		}
	}
	if summaries != 1 {
		return fmt.Errorf("missing or repeated hook corpus summary")
	}
	if payloads < minHookPayloads || policies < 1 {
		return fmt.Errorf("hook corpus below %d payloads", minHookPayloads)
	}
	if len(seen) != payloads*policies {
		return fmt.Errorf("hook corpus has %d traced runs, want %d", len(seen), payloads*policies)
	}
	return nil
}

// verifyHookRoute requires exactly one approver-routed call in the transcript.
func verifyHookRoute(lines []string) error {
	calls := 0
	for _, line := range lines {
		if line == hookRouteLine {
			calls++
		}
	}
	if calls != 1 {
		return fmt.Errorf("missing or repeated approver-routed hook call")
	}
	return nil
}
