// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"context"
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
// with 0 or block with 2. A home whose compiled cache is missing afterwards
// means the hook never evaluated, which fails.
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
			inv := invocation{
				args:  []string{"guard", "hook", "--client", parts[0], "--event", parts[1], "--home", home},
				codes: []int{2}, stdin: body,
			}
			if _, err := quiet.trace(ctx, inv, ""); err != nil {
				return fmt.Errorf("hook %s %s: %w", name, rel, err)
			}
			if _, err := fmt.Fprintf(d.out, "hook: %s %s: %s\n", name, rel, hookNote); err != nil {
				return fmt.Errorf("write log: %w", err)
			}
		}
		if _, err := os.Stat(filepath.Join(home, "state", "compiled", "index.json")); err != nil {
			return fmt.Errorf("hook never compiled policy %s", name)
		}
	}
	_, err = fmt.Fprintf(d.out, "hook corpus: %d payloads x %d policies without approver routes: 0 connections, 0 DNS queries\n", len(payloads), len(files))
	return err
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
