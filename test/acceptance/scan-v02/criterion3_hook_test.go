// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scanv02

// PRD §10.3 criterion 3 through the built binary: the hook payload corpus is sent to
// "secruna guard hook" on a Guard home that holds the starter policy in observe mode, and
// "secruna guard log" must have one decision per payload and no enforced Blocked decision.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// publishRule is the rule of the starter policy for publishCommand, as the log names it; the
	// hook corpus has a payload that runs the command.
	publishRule  = "user/ask-npm-publish"
	noPublishAsk = "no Ask decision of the rule " + publishRule + ": the publish tooling of the fixture is not in the policy"
)

// decisionRecord is the part of a guard.decision record that the suite reads.
type decisionRecord struct {
	Type        string `json:"type"`
	Decision    string `json:"decision"`
	Enforced    bool   `json:"enforced"`
	RuleID      string `json:"rule_id"`
	SessionMode string `json:"session_mode"`
	ToolUseID   string `json:"tool_use_id"`
}

// hookRun is one replay of the corpus through the binary, in sessions of one mode.
type hookRun struct {
	mode    string
	sent    int              // payloads sent
	foreign int              // payloads left out: their working directory is not one of this platform
	answers []string         // the answers that would stop or delay the client
	records []decisionRecord // what guard log --json printed
}

// replayHook installs policyFile in a new Guard home, as "guard apply" leaves it in observe mode,
// sends each payload of the hook corpus to the registration of its client with the corpus home
// replaced by the new one, and reads the log back through the binary.
func replayHook(t *testing.T, bin string, policyFile []byte, mode string) hookRun {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(dir, "user")
	home, repo := filepath.Join(user, ".secruna"), filepath.Join(user, "src", "acme-app") // run sets SECRUNA_HOME to the same directory
	writeFile(t, filepath.Join(home, "policy.yaml"), policyFile)
	var installs []string
	for _, c := range []string{"claude-code", "codex", "cursor"} {
		installs = append(installs, `{"client":"`+c+`","scope":"user","mode":"observe","files":[]}`)
	}
	writeFile(t, filepath.Join(home, "state", "applied.json"), []byte(`{"schema":"secruna.applied/v1","installs":[`+strings.Join(installs, ",")+`]}`))
	writeFile(t, filepath.Join(repo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"))

	out := hookRun{mode: mode}
	var env []string
	if mode == "unattended" {
		env = []string{"SECRUNA_UNATTENDED=1"}
	}
	for _, r := range hookCorpus(t, mode) {
		data := []byte(strings.ReplaceAll(string(r.data), corpusHome, filepath.ToSlash(user)))
		var p struct {
			CWD   string   `json:"cwd"`
			Roots []string `json:"workspace_roots"`
		}
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if p.CWD == "" && len(p.Roots) > 0 {
			p.CWD = p.Roots[0] // a Cursor event without cwd runs in the first workspace root
		}
		if p.CWD != "" && !filepath.IsAbs(p.CWD) {
			out.foreign++
			continue
		}
		parts := strings.Split(r.name, "/")
		out.sent++
		a := runStdin(t, repo, user, env, data, bin, "guard", "hook", "--client", parts[0], "--event", parts[1], "--home", home)
		if s := strings.TrimSpace(a.stdout); a.exit != 0 || (s != "" && s != `{"permission":"allow"}`) {
			out.answers = append(out.answers, r.name+" answered "+a.String())
		}
	}
	if r := run(t, repo, user, nil, bin, "guard", "log", "--verify"); r.exit != 0 {
		t.Fatalf("guard log --verify: %s", r)
	}
	log := run(t, repo, user, nil, bin, "guard", "log", "--json")
	if log.exit != 0 {
		t.Fatalf("guard log --json: %s", log)
	}
	for l := range strings.Lines(log.stdout) {
		var rec decisionRecord
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("guard log --json: %v", err)
		}
		if rec.Type == "guard.decision" {
			out.records = append(out.records, rec)
		}
	}
	return out
}

// judgeHook returns the problems of a replay and the number of Blocked decisions among them.
// Blocked means what it means for blockedCount: enforced in any session, or decided by the
// emitted layer in an interactive one. The built-in layer records what it would block; observe
// mode lets it through. An interactive replay needs an Ask decision of publishRule.
func judgeHook(r hookRun) (problems []string, blocked int) {
	problems = append(problems, r.answers...)
	if r.sent == 0 || len(r.records) != r.sent {
		problems = append(problems, fmt.Sprintf("%s: guard log has %d decisions for %d payloads", r.mode, len(r.records), r.sent))
	}
	inMode, publishAsks := 0, 0
	for _, rec := range r.records {
		if rec.SessionMode == r.mode {
			inMode++
		}
		emitted := !strings.HasPrefix(rec.RuleID, "builtin/")
		if rec.Decision == "blocked" && (rec.Enforced || (emitted && rec.SessionMode == "interactive")) {
			blocked++
			problems = append(problems, fmt.Sprintf("%s %s: Blocked: %s (enforced %t)", r.mode, rec.ToolUseID, rec.RuleID, rec.Enforced))
		}
		if rec.Decision == "ask" && rec.RuleID == publishRule {
			publishAsks++
		}
	}
	// A payload can mark its own session unattended; nothing can make an unattended one interactive.
	if inMode == 0 || (r.mode == "unattended" && inMode != len(r.records)) {
		problems = append(problems, fmt.Sprintf("%s: %d of %d decisions are of such a session", r.mode, inMode, len(r.records)))
	}
	if r.mode == "interactive" && publishAsks == 0 {
		problems = append(problems, noPublishAsk)
	}
	return problems, blocked
}

// criterion3Hook replays the corpus through the binary under one policy file, in interactive and
// in unattended sessions.
func criterion3Hook(t *testing.T, bin, file string) (problems, lines []string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"interactive", "unattended"} {
		r := replayHook(t, bin, data, mode)
		p, blocked := judgeHook(r)
		for _, s := range p {
			problems = append(problems, filepath.Base(file)+": guard hook: "+s)
		}
		would := 0
		for _, rec := range r.records {
			if rec.Decision == "blocked" && !rec.Enforced {
				would++
			}
		}
		lines = append(lines, fmt.Sprintf("%s: secruna guard hook, %s: %d payloads (%d of another platform left out), %d decisions in guard log, %d Blocked, %d recorded as blocked but let through",
			filepath.Base(file), mode, r.sent, r.foreign, len(r.records), blocked, would))
	}
	return problems, lines
}
