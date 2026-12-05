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
		if strings.Contains(text, "approvers") {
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
		if decisions < minHookPayloads {
			return fmt.Errorf("hook logged %d local decisions under policy %s, fewer than %d", decisions, name, minHookPayloads)
		}
	}
	_, err = fmt.Fprintf(d.out, "hook corpus: %d payloads x %d policies without approver routes: 0 connections, 0 DNS queries\n", len(payloads), len(files))
	return err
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

// hookDecisions counts the policy decisions in the event log of a hook home.
// Every record must be a guard.decision without a failure member: a failure
// rule answer, an env_redirect finding, an error or an unparsable line fails.
func hookDecisions(ctx context.Context, home string) (int, error) {
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		return 0, fmt.Errorf("event log: %w", err)
	}
	decisions := 0
	for _, file := range files {
		text, err := readBounded(ctx, file)
		if err != nil {
			return 0, err
		}
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			var rec struct {
				Type    string          `json:"type"`
				Failure json.RawMessage `json:"failure"`
			}
			if line == "" {
				continue
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Type != "guard.decision" || rec.Failure != nil {
				return 0, fmt.Errorf("unexpected hook record in %s", filepath.Base(file))
			}
			decisions++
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
