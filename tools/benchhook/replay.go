// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/secruna/secruna/pkg/action"
	"github.com/secruna/secruna/policies"
)

// maxReplayCalls bounds the corpus that replay reads (guard-runtime §20.4 item 2).
const maxReplayCalls = 200000

// progressEvery is the number of calls between two progress lines of a replay.
const progressEvery = 500

// versionLine is `secruna <version> (commit <c>, built <date>, rules <v>)`.
var versionLine = regexp.MustCompile(`^secruna [0-9A-Za-z.+-]{1,64} \(commit [0-9A-Za-z.+-]{1,64}, built [0-9A-Za-z.:+-]{1,64}, rules [0-9A-Za-z.+-]{1,64}\)$`)

// modeLine is the top-level mode of a policy template.
var modeLine = regexp.MustCompile(`(?m)^mode: [a-z]+$`)

// ciVariables are the signals of guard-runtime §5 that would make a replayed hook unattended.
var ciVariables = []string{ //nolint:gochecknoglobals // a fixed list, read only
	"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "TEAMCITY_VERSION",
	"BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID",
}

// call is one corpus payload; Date is the original call's UTC date from the file name.
type call struct {
	ID, Client, Event, Date string
	Payload                 []byte
}

// outcome is what the hook recorded for a call; an empty Decision is undecided. Mode is the mode
// the decision was made in: under observe the client is allowed whatever the decision.
type outcome struct {
	Decision, RuleID, Summary, Mode string
}

// result is a replayed call.
type result struct {
	ID, Client, Event, Date string
	outcome
}

// loadReplayCorpus reads <dir>/<client>/<event>/<YYYY-MM-DD>-*.json in name order. A file whose
// name carries no date cannot be grouped by day and fails the load, as does an empty corpus,
// a missing call identity or a duplicate identity left by an older importer.
func loadReplayCorpus(dir string) ([]call, error) {
	var calls []call
	if err := visitCorpus(dir, func(c call, _ [2]string) {
		calls = append(calls, c)
	}); err != nil {
		return nil, err
	}
	if len(calls) == 0 {
		return nil, errors.New("the corpus has no payloads")
	}
	return calls, nil
}

// corpusCallKey identifies a distinct call independently of its source, event, date or
// payload representation. Missing IDs cannot establish distinctness and are refused.
func corpusCallKey(client string, raw []byte) ([2]string, error) {
	var p struct {
		ID string `json:"tool_use_id"`
	}
	if json.Unmarshal(raw, &p) != nil || strings.TrimSpace(p.ID) == "" {
		return [2]string{}, errors.New("a corpus payload has no valid tool-use identity")
	}
	return [2]string{client, p.ID}, nil
}

// visitCorpus validates existing entries before import or replay. It permits an empty
// directory so import can initialize a corpus, and never retains payloads in the index.
func visitCorpus(dir string, visit func(call, [2]string)) error {
	names, err := filepath.Glob(filepath.Join(dir, "*", "*", "*.json"))
	if err != nil || len(names) > maxReplayCalls {
		return fmt.Errorf("the corpus is unreadable or has more than %d payloads", maxReplayCalls)
	}

	seen := map[[2]string]bool{}

	for _, name := range names {
		base := filepath.Base(name)
		if _, err := time.Parse(time.DateOnly, base[:min(len(base), 10)]); err != nil || len(base) < 11 || base[10] != '-' {
			return errors.New("a corpus file name does not start with its UTC date")
		}

		event := filepath.Dir(name)
		client := filepath.Base(filepath.Dir(event))

		// The names reach the hook as arguments and the client becomes a key of the committed evidence.
		if !knownClient(client) || !eventName.MatchString(filepath.Base(event)) {
			return errors.New("a corpus directory is not a known client and native event")
		}

		raw, err := readBounded(name, maxPayloadBytes)
		if err != nil {
			return errors.New("a corpus file is unreadable or too large") // readBounded names the file
		}

		key, err := corpusCallKey(client, raw)
		if err != nil {
			return err
		}
		if seen[key] {
			return errors.New("the corpus contains duplicate tool-use identities; reimport into an empty directory")
		}
		seen[key] = true
		visit(call{
			ID: client + "/" + filepath.Base(event) + "/" + base, Client: client, Event: filepath.Base(event), Date: base[:10], Payload: raw,
		}, key)
	}

	return nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// indexCheckouts maps the remote of every work tree directly under dir to its path, the first in name
// order when several have the same remote. A work tree without a usable remote is left out. An empty
// dir gives no checkouts.
func indexCheckouts(dir string) (map[string]string, error) {
	if dir == "" {
		return nil, nil //nolint:nilnil // no directory, no checkouts: a nil map reads as empty
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, errors.New("--checkouts is not a usable path")
	}

	entries, err := os.ReadDir(abs)
	if err != nil {
		return nil, errors.New("--checkouts is not a readable directory") // the error names the path
	}

	checkouts := map[string]string{}

	for _, e := range entries {
		checkout := filepath.Join(abs, e.Name())
		if _, err := os.Stat(filepath.Join(checkout, ".git")); err != nil {
			continue // RepoIdentity would name the repository that holds dir
		}

		remote := action.RepoIdentity(checkout).Remote
		if _, ok := checkouts[remote]; !ok && remote != action.RemoteLocal && remote != action.RemoteNone {
			checkouts[remote] = checkout
		}
	}

	return checkouts, nil
}

// preparePayload takes the repository that import recorded out of the payload. When checkouts, by
// remote, has a checkout of it, cwd and every workspace root that does not exist is rewritten to the
// same directory of that checkout; a directory of an unknown repository is kept. In an interactive
// replay a client permission mode that signals an unattended session becomes "default".
func preparePayload(raw []byte, session string, checkouts map[string]string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, errors.New("a corpus payload is not a JSON object")
	}

	repo, _ := m[repositoryMember].(map[string]any)
	delete(m, repositoryMember)

	remote, _ := repo["remote"].(string)
	root, _ := repo["root"].(string)
	checkout := checkouts[remote]

	rewrite := func(v any) any {
		dir, ok := v.(string)
		if !ok || checkout == "" || root == "" || isDir(dir) {
			return v
		}

		rel, err := filepath.Rel(root, dir)
		if err != nil || !filepath.IsLocal(rel) {
			return v
		}

		return filepath.Join(checkout, rel)
	}

	if cwd, ok := m["cwd"]; ok {
		m["cwd"] = rewrite(cwd)
	}

	if roots, ok := m["workspace_roots"].([]any); ok {
		for i, root := range roots {
			roots[i] = rewrite(root)
		}
	}

	if pm, _ := m["permission_mode"].(string); session == "interactive" && (pm == "bypassPermissions" || pm == "dontAsk") {
		m["permission_mode"] = defaultPermMode
	}

	return json.Marshal(m)
}

// hookEnv is the environment of a replayed hook: the operator's, without SECRUNA_* and the CI
// signals, with SECRUNA_HOME and, for an unattended replay, SECRUNA_UNATTENDED=1.
func hookEnv(home, session string) []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return strings.HasPrefix(k, "SECRUNA_") || slices.Contains(ciVariables, k)
	})

	env = append(env, "SECRUNA_HOME="+home)
	if session == "unattended" {
		env = append(env, "SECRUNA_UNATTENDED=1")
	}

	return env
}

// readDecision returns the guard.decision record of the event log under home. A fresh home holds
// at most one; more show a reused home, and the replay stops rather than pick one.
func readDecision(home string) (outcome, error) {
	files, err := filepath.Glob(filepath.Join(home, "events", "*.jsonl"))
	if err != nil {
		return outcome{}, errors.New("cannot list the event log")
	}

	var (
		o outcome
		n int
	)

	for _, name := range files {
		err := scanLines(name, func(line []byte) {
			var rec struct {
				Type     string `json:"type"`
				Decision string `json:"decision"`
				RuleID   string `json:"rule_id"`
				Mode     string `json:"mode"`
				Summary  string `json:"summary"`
				Local    struct {
					Summary string `json:"summary"`
				} `json:"local"`
			}
			if json.Unmarshal(line, &rec) == nil && rec.Type == "guard.decision" {
				o = outcome{rec.Decision, rec.RuleID, cmp.Or(rec.Summary, rec.Local.Summary), rec.Mode}
				n++
			}
		})
		if err != nil {
			return outcome{}, errors.New("cannot read the event log")
		}
	}

	if n > 1 {
		return outcome{}, errors.New("a fresh home holds more than one decision")
	}

	return o, nil
}

// hookAnswer is what the client does with the hook's output and exit code (guard-runtime §4.5):
// allow, ask or deny, or "" when the hook failed closed or its output is not an answer. No output
// is allow, except for Cursor, whose permission events always answer an object.
func hookAnswer(client string, stdout []byte, exit int) string {
	if exit != 0 {
		return ""
	}

	if len(stdout) == 0 && client != "cursor" {
		return "allow"
	}

	var out struct {
		Permission string `json:"permission"`
		Specific   struct {
			Decision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if json.Unmarshal(stdout, &out) != nil {
		return ""
	}

	answer := out.Specific.Decision
	if client == "cursor" {
		answer = out.Permission
	}

	if !slices.Contains([]string{"allow", "ask", "deny"}, answer) {
		return ""
	}

	return answer
}

// carriedOut reports whether answer is one the hook gives for the recorded decision: allow in
// observe mode; else allow for auto, deny for blocked, and the native prompt or a deny that asks
// for a grant for ask.
func (o outcome) carriedOut(answer string) bool {
	switch {
	case o.Mode == "observe" || o.Decision == "auto":
		return answer == "allow"
	case o.Decision == "ask":
		return answer == "ask" || answer == "deny"
	default:
		return answer == "deny"
	}
}

// hookDecider runs one call through bin with a fresh SECRUNA_HOME holding pol and reads the
// decision the hook logged. A decision that the hook's answer does not carry out, as when the hook
// failed closed after logging it, is undecided; a process that cannot run is an error that stops
// the replay.
func hookDecider(bin, tmp string, pol []byte, session string, checkouts map[string]string) func(context.Context, call) (outcome, error) {
	n := 0

	return func(ctx context.Context, c call) (outcome, error) {
		payload, err := preparePayload(c.Payload, session, checkouts)
		if err != nil {
			return outcome{}, err
		}

		n++

		home, err := newHome(tmp, n, pol)
		if err != nil {
			return outcome{}, err
		}
		defer func() { _ = os.RemoveAll(home) }()

		ctx, cancel := context.WithTimeout(ctx, spawnTimeout)
		defer cancel()

		cmd := exec.CommandContext(ctx, bin, "guard", "hook", "--client", c.Client, "--event", c.Event, "--home", home) //nolint:gosec // G204: the binary under test, named by the operator

		var stdout bytes.Buffer

		cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = hookEnv(home, session), bytes.NewReader(payload), &stdout, io.Discard
		cmd.WaitDelay = time.Second // a child that keeps the pipe open does not block Run

		var exitErr *exec.ExitError
		if err := cmd.Run(); err != nil && (!errors.As(err, &exitErr) || ctx.Err() != nil) {
			return outcome{}, errors.New("the hook did not run to its end")
		}

		o, err := readDecision(home)
		if err != nil {
			return outcome{}, err
		}

		if !o.carriedOut(hookAnswer(c.Client, stdout.Bytes(), cmd.ProcessState.ExitCode())) {
			o.Decision = ""
		}

		return o, nil
	}
}

// withProgress wraps decide to print the number of replayed calls to stderr every progressEvery
// calls: counts only, never a call.
func withProgress(stderr io.Writer, total int, decide func(context.Context, call) (outcome, error)) func(context.Context, call) (outcome, error) {
	n := 0

	return func(ctx context.Context, c call) (outcome, error) {
		o, err := decide(ctx, c)
		if err != nil {
			return o, err
		}

		if n++; n%progressEvery == 0 {
			_, _ = fmt.Fprintf(stderr, "%s: replayed %d of %d calls\n", binaryName, n, total) // progress only
		}

		return o, nil
	}
}

// replayCalls feeds every call to decide in order; a decision other than auto, ask or blocked is
// recorded as undecided; a missing summary is derived from the payload (summaryOf).
func replayCalls(ctx context.Context, calls []call, decide func(context.Context, call) (outcome, error)) ([]result, error) {
	results := make([]result, 0, len(calls))

	for _, c := range calls {
		o, err := decide(ctx, c)
		if err != nil {
			return nil, err
		}

		if !slices.Contains([]string{"auto", "ask", "blocked"}, o.Decision) {
			o.Decision = ""
		}

		if o.Summary == "" {
			o.Summary = summaryOf(c.Payload)
		}

		results = append(results, result{c.ID, c.Client, c.Event, c.Date, o})
	}

	return results, nil
}

// checkVersion accepts only the version line of a secruna binary: each of its five values is a
// token without a path separator, space or @, so that no build path or name reaches the evidence.
func checkVersion(line string) error {
	if !versionLine.MatchString(line) {
		return errors.New("the binary's version line is not the version line of secruna")
	}

	return nil
}

// binaryVersion is the first line of `bin version`, when it passes checkVersion.
func binaryVersion(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, spawnTimeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, bin, "version").Output()
	line, _, _ := strings.Cut(string(out), "\n")

	if err != nil {
		return "", errors.New("cannot read the version of the binary")
	}

	return line, checkVersion(line)
}

// replayCmd is `benchhook replay --template baseline --mode enforce --session interactive`
// (guard-runtime §20.4 items 2-5): replay the corpus, write the review files, apply the
// owner's labels, write the aggregate evidence and print the gate; exit 1 when the gate fails.
func replayCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	userHome, _ := os.UserHomeDir()
	fset := flag.NewFlagSet("replay", flag.ContinueOnError)
	fset.SetOutput(stderr)
	binary := fset.String("binary", "", "the secruna binary to replay against")
	corpus := fset.String("corpus", filepath.Join(userHome, ".secruna-bench", "corpus"), "corpus written by benchhook import")
	template := fset.String("template", "baseline", "policy template: baseline, strict or unattended")
	mode := fset.String("mode", "enforce", "enforce or observe")
	session := fset.String("session", "interactive", "interactive or unattended")
	checkouts := fset.String("checkouts", "", "directory of checkouts; a missing cwd is rewritten to the one with the same remote")
	review := fset.String("review", filepath.Join(userHome, ".secruna-bench", "review"), "review directory, outside every repository")
	evDir := fset.String("evidence-dir", filepath.Join("docs", "claims-evidence"), "directory of replay-<date>.json")
	labelFile := fset.String("labels", "", "the owner's label file (JSON lines of id and label)")
	date := fset.String("date", time.Now().UTC().Format(time.DateOnly), "date of the evidence file, YYYY-MM-DD")

	if err := fset.Parse(args); err != nil || fset.NArg() != 0 || *binary == "" ||
		!slices.Contains([]string{"baseline", "strict", "unattended"}, *template) ||
		!slices.Contains([]string{"enforce", "observe"}, *mode) || !slices.Contains([]string{"interactive", "unattended"}, *session) {
		return fail(stderr, exitUsage, "replay: --binary is required; --template baseline|strict|unattended, --mode enforce|observe, --session interactive|unattended")
	}

	if _, err := time.Parse(time.DateOnly, *date); err != nil {
		return fail(stderr, exitUsage, "replay: --date is YYYY-MM-DD")
	}

	if insideWorkTree(*review, os.Getenv) {
		return fail(stderr, exitUsage, "replay: --review is inside a git work tree; review files are Content and are never committed")
	}

	checkoutOf, err := indexCheckouts(*checkouts)
	if err != nil {
		return fail(stderr, exitUsage, "replay: %v", err)
	}

	labels, err := readLabels(*labelFile)
	if err != nil {
		return fail(stderr, exitUsage, "replay: %v", err)
	}

	tpl, err := policies.Files.ReadFile(*template + ".yaml")
	if err != nil || !modeLine.Match(tpl) {
		return fail(stderr, exitInternal, "replay: the template has no top-level mode")
	}

	sum := sha256.Sum256(tpl)
	pol := modeLine.ReplaceAll(tpl, []byte("mode: "+*mode))

	calls, err := loadReplayCorpus(*corpus)
	if err != nil {
		return fail(stderr, exitFail, "replay: %v", err)
	}

	bin, err := filepath.Abs(*binary)
	if err != nil {
		return fail(stderr, exitUsage, "replay: --binary is not a usable path")
	}

	version, err := binaryVersion(ctx, bin)
	if err != nil {
		return fail(stderr, exitFail, "replay: %v", err)
	}

	tmp, err := os.MkdirTemp("", "benchhook-replay-")
	if err != nil {
		return fail(stderr, exitInternal, "replay: cannot create a temporary directory")
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	results, err := replayCalls(ctx, calls, withProgress(stderr, len(calls), hookDecider(bin, tmp, pol, *session, checkoutOf)))
	if err != nil {
		return fail(stderr, exitFail, "replay: %v", err)
	}

	if err := writeReview(*review, results); err != nil {
		return fail(stderr, exitInternal, "replay: %v", err)
	}

	ev := buildEvidence(results, labels, evidenceMeta{*date, *template, "sha256:" + hex.EncodeToString(sum[:]), *mode, *session, version})

	raw, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		return exitInternal
	}

	if err := os.MkdirAll(*evDir, 0o750); err != nil {
		return fail(stderr, exitInternal, "replay: cannot create the evidence directory")
	}

	if err := os.WriteFile(filepath.Join(*evDir, "replay-"+*date+".json"), append(raw, '\n'), importFilePerm); err != nil {
		return fail(stderr, exitInternal, "replay: cannot write the evidence file")
	}

	lines := gate(ev)
	if _, err := fmt.Fprintln(stdout, strings.Join(lines, "\n")); err != nil {
		return exitInternal
	}

	if ev.Gate != "pass" {
		return exitFail
	}

	return exitOK
}
