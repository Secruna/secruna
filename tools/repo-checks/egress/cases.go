// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/secruna/secruna/internal/scan/versions"
)

type invocation struct {
	args  []string
	code  int
	codes []int  // further accepted exit codes (the hook: 0 for an answer, 2 for a block or a fail-closed refusal)
	stdin string // scripted client input; empty means no input
	await string // output that must appear before stdin is closed
	// then are sent in order, each once the output awaited before it has
	// appeared; SCAN_ID in a step stands for the scan_id of the output so far.
	then []step
	// programs are the program names this invocation runs by design
	// (--detect-versions); empty means no program may be executed.
	programs []string
	// home is the SECRUNA_HOME of the traced process; empty means the
	// fixture home. The hook gets its --home: a differing value is tampering.
	home string
}

// executionNote is the transcript line that the execution check of inv
// proves: zero executions, or only the documented clients.
func executionNote(inv invocation) string {
	if len(inv.programs) == 0 {
		return "0 subsequent program executions"
	}
	return "program executions limited to documented clients: " + strings.Join(inv.programs, ", ")
}

// step is one later request of a scripted client and the output it awaits.
type step struct{ send, await string }

// complete reports that every awaited response arrived and that no tool call
// of a scripted client was refused.
func (inv invocation) complete(output string) bool {
	for _, s := range inv.then {
		if !strings.Contains(output, s.await) {
			return false
		}
	}
	return strings.Contains(output, inv.await) && (inv.stdin == "" || !strings.Contains(output, `"isError":true`))
}

// mcpClient is the scripted stdio client for `mcp serve`: handshake, tool
// listing and one scan_path call. End of input stops the server, so the
// driver closes stdin only after the last awaited response. mcpFindings and
// mcpRule follow with the two other tools; list_findings needs
// the scan_id that scan_path returned.
const mcpClient = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"egress","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan_path","arguments":{"path":"."}}}
`

const (
	mcpFindings = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_findings","arguments":{"scan_id":"SCAN_ID"}}}` + "\n"
	mcpRule     = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"explain_rule","arguments":{"rule_id":"SCN-101"}}}` + "\n"
)

func cases(command string) ([]invocation, error) {
	switch command {
	case "--help", "help":
		return []invocation{{args: []string{command}, code: 2}}, nil
	case "version", "--version":
		return []invocation{{args: []string{command}, code: 0}}, nil
	case "feed", "rules":
		return []invocation{{args: []string{command}, code: 2}}, nil
	case "mcp":
		return []invocation{{args: []string{command}, code: 0}}, nil
	case "mcp serve":
		return []invocation{{args: []string{"mcp", "serve", "--root", "repo"}, stdin: mcpClient, await: `"id":3,"result"`, then: []step{{mcpFindings, `"id":4,"result"`}, {mcpRule, `"id":5,"result"`}}}}, nil
	case "audit":
		return []invocation{{args: []string{"audit"}, code: 2}}, nil
	case "audit verify":
		// A directory that is not an audit export (no manifest), then the
		// fixture's signed export (signedCopy) verified completely with each
		// key-set choice, as for evidence verify below.
		return []invocation{
			{args: []string{"audit", "verify", "repo", "--format", "json"}, code: 2},
			{args: []string{"audit", "verify", "export", "--keyset", "keyset.json", "--anchor", "export/anchor.json"}, code: 0, await: "matches the head recorded at seq"},
			{args: []string{"audit", "verify", "export"}, code: 1, await: "self-consistent; signer not verified"},
			{args: []string{"audit", "verify", "export", "--trust-embedded-keys"}, code: 0, await: "embedded key set trusted with --trust-embedded-keys"},
		}, nil
	case "evidence":
		return []invocation{{args: []string{"evidence"}, code: 2}}, nil
	case "evidence verify":
		// Usage level and a directory that is not a pack, then the fixture's
		// signed pack (signedCopy) verified completely with each key-set choice
		// that needs no network: the key set the reader got, with the kept
		// anchor; the embedded set alone (exit 1); the embedded set trusted.
		// Each runs behind the recording proxy (proxied) and must record none.
		// --fetch-keyset ends at the directory that is not a pack, before its
		// request: suite admits hosts only in the rows of feed update, login and
		// logout. The one request of that flag is recorded by
		// TestEvidenceVerifyBinaryProxy of internal/cli, which runs the real
		// binary on a signed pack behind a recording proxy as this run does and
		// requires exactly one CONNECT, to the host PRIVACY.md lists for it.
		return []invocation{
			{args: []string{"evidence", "verify"}, code: 2},
			{args: []string{"evidence", "verify", "repo"}, code: 2, await: "the pack has no manifest.dsse.json that is a readable regular file"},
			{args: []string{"evidence", "verify", "repo", "--fetch-keyset"}, code: 2, await: "the pack has no manifest.dsse.json that is a readable regular file"},
			{args: []string{"evidence", "verify", "pack", "--keyset", "keyset.json", "--anchor", "pack/anchor.json"}, code: 0, await: "anchor matches"},
			{args: []string{"evidence", "verify", "pack"}, code: 1, await: "self-consistent; signer not verified"},
			{args: []string{"evidence", "verify", "pack", "--trust-embedded-keys"}, code: 0, await: "embedded key set trusted with --trust-embedded-keys"},
		}, nil
	case "report":
		// Usage level and a directory that is not a result, then the finding of
		// the fixture repository, saved by a scan and rendered in each format
		// that needs no Typst; TestReportPDFOffline traces the PDF report.
		return []invocation{
			{args: []string{"report"}, code: 2},
			{args: []string{"report", "--format", "md", "repo"}, code: 2},
			{args: savedScan("scan.json")},
			{args: []string{"report", "--format", "md", "scan.json"}, await: "HIGH · SCN-502"},
			{args: []string{"report", "--format", "html", "scan.json"}, await: "SCN-502"},
		}, nil
	case "report merge":
		// A directory that is not a result, then the results of the fixture
		// repository and of the user configuration merged into a file, whose
		// report must name the finding, and to standard output, which must name
		// the user unit.
		return []invocation{
			{args: []string{"report", "merge", "repo"}, code: 2},
			{args: savedScan("repo.json")},
			{args: savedScan("user.json", "--scope", "user", "--unit-label", "acme")},
			{args: []string{"report", "merge", "repo.json", "user.json", "-o", "merged.json"}},
			{args: []string{"report", "merge", "repo.json", "user.json"}, await: `"id": "user:acme"`},
			{args: []string{"report", "--format", "md", "merged.json"}, await: "HIGH · SCN-502"},
		}, nil
	case "guard":
		return []invocation{{args: []string{"guard"}, code: 2}}, nil
	case "guard apply":
		// Usage level: refused before any file is read or written. The dry run
		// compiles the fixture's approver-routed policy and writes nothing; the
		// awaited compilation line names the policy's enforce mode (the default
		// is observe), so it proves the policy was read. --allow-fail-open: with
		// no Claude Code installed its version is unknown, and enforce on an
		// unknown version is refused before the plan. The dry run detects client
		// versions as scan --detect-versions does (guard_apply.go), so it may
		// run only the documented clients, each with --version alone. --client:
		// apply targets the detected clients by default, and the fixture home
		// has none installed.
		var probes []string
		for _, p := range versions.Programs() {
			probes = append(probes, p.Name)
		}
		return []invocation{
			{args: []string{"guard", "apply", "--scope", "project"}, code: 2},
			{args: []string{"guard", "apply", "--dry-run", "--client", "claude-code", "--allow-fail-open"}, code: 0, await: "claude-code: mode enforce, policy sha256:", programs: probes},
		}, nil
	case "guard status":
		// Local state only, in the fixture home where Guard is not installed;
		// the JSON status must name the fixture's approver-routed policy.
		return []invocation{{args: []string{"guard", "status", "--json"}, code: 1, await: `"name": "approver-routes"`}, {args: []string{"guard", "status", "--limits"}, code: 0}}, nil
	// The next Guard commands run in the fixture home with the approver-routed
	// policy and no Guard install. init refuses to replace the fixture policy,
	// so the later cases still read it.
	case "guard init":
		return []invocation{{args: []string{"guard", "init"}, code: 2, await: "exists and was left as it is"}}, nil
	case "guard validate":
		return []invocation{{args: []string{"guard", "validate"}, code: 0, await: "approver-routes"}}, nil
	case "guard test":
		return []invocation{{args: []string{"guard", "test"}, code: 1, await: "no tests"}}, nil
	case "guard log":
		return []invocation{{args: []string{"guard", "log"}, code: 0, await: "DECISION"}}, nil
	case "guard report":
		return []invocation{{args: []string{"guard", "report"}, code: 0, await: "Guard report"}}, nil
	case "guard explain":
		return []invocation{{args: []string{"guard", "explain", "--shell", "terraform apply"}, code: 0, await: "decision"}}, nil
	case "guard doctor":
		// Not enrolled: no Control check. The registration and client checks
		// may run only the documented clients, each with --version alone.
		var probes []string
		for _, p := range versions.Programs() {
			probes = append(probes, p.Name)
		}
		return []invocation{{args: []string{"guard", "doctor"}, code: 1, await: "registration", programs: probes}}, nil
	// Mutating commands must reach the noninteractive caller refusal. The
	// group itself prints its own usage; list reads the empty fixture store.
	case "guard trust":
		return []invocation{{args: []string{"guard", "trust"}, code: 2, await: "secruna guard trust must be run by a person in an interactive terminal"}}, nil
	case "guard pause":
		return []invocation{{args: []string{"guard", "pause", "--for", "5m", "--reason", "egress"}, code: 2, await: "secruna guard pause must be run by a person in an interactive terminal"}}, nil
	case "guard except":
		return []invocation{{args: []string{"guard", "except"}, code: 2, await: "secruna guard except [command]"}}, nil
	case "guard except add":
		return []invocation{{args: []string{"guard", "except", "add"}, code: 2, await: "secruna guard except must be run by a person in an interactive terminal"}}, nil
	case "guard except list":
		return []invocation{{args: []string{"guard", "except", "list"}, code: 0, await: "No active exceptions."}}, nil
	case "guard except remove":
		return []invocation{{args: []string{"guard", "except", "remove", "exc-00000001"}, code: 2, await: "secruna guard except must be run by a person in an interactive terminal"}}, nil
	case "feed status":
		return []invocation{{args: []string{"feed", "status", "--today", "2026-11-26"}, code: 0}}, nil
	case otherInvocations:
		// A usage error, a bad flag, cobra's hidden completion command, the
		// Guard hook, which main dispatches before the command tree exists, and
		// the commands that help does not list. The device is not enrolled;
		// config unset removes the setting again, so later scans run with the
		// default.
		return []invocation{
			{args: []string{"no-such-command"}, code: 2},
			{args: []string{"scan", "--no-such-flag"}, code: 2},
			{args: []string{"__complete", "scan", "--s"}, code: 0},
			{args: []string{"guard", "hook"}, code: 2},
			{args: []string{"status"}, code: 0, await: "not enrolled"},
			{args: []string{"status", "--format", "json"}, code: 0, await: `"enrolled": false`},
			{args: []string{"config"}, code: 2, await: "secruna config [command]"},
			{args: []string{"config", "set", "control.scan_upload", "off"}, code: 0, await: "control.scan_upload: off (user)"},
			{args: []string{"config", "get", "control.scan_upload"}, code: 0, await: "off (user)"},
			{args: []string{"config", "unset", "control.scan_upload"}, code: 0, await: "control.scan_upload: on (default)"},
			{args: []string{"config", "list"}, code: 0, await: "control.scan_upload: on (default)"},
			{args: []string{"guard", "approve", "d_abc234"}, code: 2, await: "secruna guard approve must be run by a person in an interactive terminal"},
		}, nil
	case "login":
		// The real binary refuses a caller without a terminal before loading a key.
		// TestControlRequestRecording covers the requests beyond that boundary.
		return []invocation{
			{args: []string{"login", "--control-url", "https://example.com", "--label", "acme", "--no-timer"}, code: 2, await: "must be run by a person"},
			{args: []string{"login", "--refresh-keys"}, code: 2, await: "must be run by a person"},
		}, nil
	case "logout":
		return []invocation{{args: []string{"logout"}, code: 2, await: "must be run by a person"}}, nil
	case "sync":
		// The fixture home is not enrolled: refused before any request.
		// TestControlRequestRecording records the fetches of an enrolled device.
		return []invocation{{args: []string{"sync", "--reason", "timer"}, code: 1, await: "secruna sync: controlclient: state unavailable"}}, nil
	case "feed update":
		// Behind the refusing proxy the update is refused: exit 1, as the CLI
		// exits for any refused update (a downgrade or a refused redirect too).
		return []invocation{{args: []string{"feed", "update"}, code: 1}}, nil
	case "rules show":
		return []invocation{{args: []string{"rules", "show", "SCN-101"}, code: 0}}, nil
	case "rules test":
		// The fixture's custom rule flags MCP servers named internal-*: its one
		// case passes in rules/pass and fails in rules/fail, where a
		// true-negative tree holds an internal server.
		return []invocation{
			{args: []string{"rules", "test", "rules/pass"}, code: 0, await: "1 cases passed"},
			{args: []string{"rules", "test", "rules/fail"}, code: 1, await: "FAIL ACME-001/tn-1-public"},
		}, nil
	case "rules list":
		return []invocation{{args: []string{"rules", "list", "--format", "table"}, code: 0}, {args: []string{"rules", "list", "--format", "md"}, code: 0}, {args: []string{"rules", "list", "--format", "json"}, code: 0}}, nil
	case "scan":
		var result []invocation
		for _, flags := range [][]string{
			{},
			{"--output", "table"},
			{"--output", "md"},
			{"--output", "json"},
			{"--output", "sarif"},
			{"--scope", "user"},
			{"--scope", "all"},
			{"--max-depth", "5"},
			{"--min-severity", "info"},
			{"--rule", "SCN-1*"},
			{"--skip-rule", "SCN-101"},
			{"--write-baseline", "baseline.json"},
			{"--baseline", "baseline.json"},
			{"--report", "assessment"},
			{"--strict"},
			{"--staged"},
			{"--deterministic"},
			{"--config", "scan.yaml"},
			{"--pr-base-dir", "base"},
			{"--config-changed", ".secruna/scan.yaml"},
			{"--ignore-repo-config"},
			{"--experimental"},
			{"--scope", "user", "--unit-label", "acme"},
			{"--format", "table"},
			{"--format", "md"},
			{"--format", "json"},
			{"--no-color"},
			{"--quiet"},
			{"--verbose"},
			{"--detect-versions"},
			{"--output", "sarif", "--sarif-split", "sarif"},
			{"--output", "sarif", "--scope", "all", "--sarif-include-user"},
			{"--output", "sarif", "--sarif-category", "acme"},
			{"--output", "json=result.json", "--output", "sarif=result.sarif", "--output", "md=result.md", "--output", "table=result.txt"},
			// result.json is the previous result the line above wrote.
			{"--compare", "result.json"},
			{"--compare", "result.json", "--fail-on-new"},
			{"--no-upload"},
		} {
			args := []string{"scan", "repo", "--fail-on", "none", "--today", "2026-11-26"}
			inv := invocation{args: append(args, flags...), await: scanAwait(flags)}
			if slices.Contains(flags, "--detect-versions") {
				for _, p := range versions.Programs() {
					inv.programs = append(inv.programs, p.Name)
				}
			}
			result = append(result, inv)
		}
		// The fixture home is not enrolled: --upload is refused as a usage
		// error before the scan runs, so no request can be made.
		// TestControlRequestRecording covers the requests of an enrolled device.
		for _, flags := range [][]string{{"--upload"}, {"--upload", "--upload-required"}} {
			args := append([]string{"scan", "repo", "--fail-on", "none", "--today", "2026-11-26"}, flags...)
			result = append(result, invocation{args: args, code: 2, await: "--upload needs an enrolled device"})
		}
		// No CI identity variable is set in the fixture environment: each
		// workload identity, the GitLab one with its named variable empty, is
		// refused as a usage error before the scan runs, so no token request,
		// enrolment or upload can be made and no token can be printed.
		for _, w := range []struct{ identity, await string }{
			{"github", "permissions: id-token: write"},
			{"gitlab", "identity source missing"},
			{"auto", "identity source missing"},
			{"token", "identity source missing"},
		} {
			args := []string{"scan", "repo", "--fail-on", "none", "--today", "2026-11-26", "--upload", "--workload-identity", w.identity, "--workload-token-env", "SECRUNA_ID_TOKEN", "--control-url", "https://control.example.com"}
			result = append(result, invocation{args: args, code: 2, await: w.await})
		}
		return result, nil
	default:
		return nil, fmt.Errorf("command has no scripted case: %s", command)
	}
}

// savedScan is the command line of a scan of the fixture repository that saves
// its JSON result to file, with flags.
func savedScan(file string, flags ...string) []string {
	args := []string{"scan", "repo", "--fail-on", "none", "--today", "2026-11-26", "--output", "json=" + file}
	return append(args, flags...)
}

// scanAwait is the output that proves the finding of the fixture repository
// (unpinnedMCP) was evaluated and reported; empty for the flags that select
// other rules, scopes or files.
func scanAwait(flags []string) string {
	const markdown = "HIGH · SCN-502"
	return map[string]string{
		"":                                    markdown,
		"--output table":                      "HIGH      SCN-502",
		"--output md":                         markdown,
		"--output json":                       `"rule_id": "SCN-502"`,
		"--output sarif":                      `"ruleId": "SCN-502"`,
		"--baseline baseline.json":            "1 finding is baselined.",
		"--compare result.json":               markdown,
		"--compare result.json --fail-on-new": markdown,
		"--no-upload":                         markdown,
	}[strings.Join(flags, " ")]
}

// proxied reports whether the scripted cases of a privacy row run behind the
// recording proxy: every guard command except the hook, which has its own
// corpus run (hookCorpus), and audit verify and evidence verify, whose offline
// key-set choices must record no host even when a proxy is offered.
func proxied(key string) bool {
	return key == "guard" || strings.HasPrefix(key, "guard ") && key != "guard hook" || key == "audit verify" || key == "evidence verify"
}

// approverPolicy is the fixture's user policy: one rule routes an Ask to
// approvers, so the guard commands read an approver route. The device is not
// enrolled; no command may contact Control for it. It is written to
// home/.secruna/policy.yaml: the guard commands resolve their home as
// $HOME/.secruna (HOME is the fixture home), which is also the fixture's
// SECRUNA_HOME (traceEnv). TestRealBinaryCorpusRun shows that guard status
// and the guard apply dry run read it.
const approverPolicy = `version: 1
name: approver-routes
mode: enforce
rules:
  - id: install-approvers
    when: { kind: shell, tags: [install] }
    then: { ask: { approvers: release } }
    reason: "Installing software needs a release approver."
`

// customRule is a declarative custom rule (secruna.rule/v1, release custom)
// for `rules test`; the fixture appends its tests list.
const customRule = `schema: secruna.rule/v1
id: ACME-001
version: 1
title: Internal MCP server configured
target: mcp
priority: should
release: custom
asi: [ASI04]
confidence: high
severity: { default: medium }
description:
  checks: "MCP servers whose name marks them as internal."
  rationale: "Internal servers belong in the managed configuration."
  false_positives: "A public server whose name starts with internal-."
remediation: "Remove the internal server from the repository configuration."
references:
  - { title: "MCP server configuration", url: "https://example.com/mcp", kind: vendor }
match:
  subject: { kind: mcp_server }
  where: { path: /name, matches: "^internal-" }
report:
  message: "MCP server {{server}} is internal."
  location: subject
  evidence:
    server: { from: "path:/name", upload: true }
`

// unpinnedMCP gives the scans of the fixture repository one finding, SCN-502
// for the unpinned package, and a remote server that no scan may contact.
const unpinnedMCP = `{"mcpServers": {"build": {"command": "npx", "args": ["-y", "@acme/build-mcp"]}, "docs": {"type": "http", "url": "https://mcp.example.com/mcp"}}}`

const internalMCP = `{"mcpServers": {"internal-billing": {"command": "node", "args": ["server.js"]}}}`

func fixture(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, name := range []string{"home", "home/.secruna", "config", "repo/.git", "base", "sarif", "tmp", "rules/pass/ACME-001.tests/tp-1-internal/tree", "rules/fail/ACME-001.tests/tn-1-public/tree"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			return fmt.Errorf("fixture directory: %w", err)
		}
	}
	for _, file := range []struct{ name, data string }{
		{"base/.secruna-pr-base", `{"schema":"secruna.pr-base/v1","base":"` + strings.Repeat("a", 40) + `","files":[{"path":".secruna/scan.yaml","present":false}]}`},
		{"repo/.mcp.json", unpinnedMCP},
		{"scan.yaml", "schema: secruna.scan-config/v1\n"},
		{"home/.secruna/policy.yaml", approverPolicy},
		{"rules/pass/ACME-001.yaml", customRule + "tests:\n  - { case: tp-1-internal, kind: true_positive, description: internal server }\n"},
		{"rules/pass/ACME-001.tests/tp-1-internal/tree/dot-mcp.json", internalMCP},
		{"rules/pass/ACME-001.tests/tp-1-internal/expected.json", `[{"rule_id": "ACME-001", "evidence": {"server": "internal-billing"}}]`},
		{"rules/fail/ACME-001.yaml", customRule + "tests:\n  - { case: tn-1-public, kind: true_negative, description: no internal server }\n"},
		{"rules/fail/ACME-001.tests/tn-1-public/tree/dot-mcp.json", internalMCP},
		{"rules/fail/ACME-001.tests/tn-1-public/expected.json", `[]`},
	} {
		if err := os.WriteFile(filepath.Join(dir, file.name), []byte(file.data), 0o600); err != nil {
			return fmt.Errorf("fixture file: %w", err)
		}
	}
	return signedFixtures(dir)
}

const (
	evidenceManifestType = "application/vnd.secruna.evidence-manifest.v1+json"
	auditExportType      = "application/vnd.secruna.audit-export.v1+json"
	checkpointType       = "application/vnd.secruna.checkpoint.v1+json"
	fixtureKeyID         = "secruna-audit-egress"
)

// signedFixtures writes dir/pack and dir/export, copies of the committed
// evidence pack and audit export signed with an audit key generated for this
// run (a release build refuses their TEST key), and dir/keyset.json, the set
// of that key as a reader got it independently.
func signedFixtures(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("fixture key: %w", err)
	}
	keySet := map[string]any{
		"schema": "secruna.keyset/v1", "issued_at": "2026-11-01T00:00:00.000Z", "note": "Key generated by an egress run; never stored.",
		"keys": []any{map[string]any{
			"kid": fixtureKeyID, "alg": "ed25519", "purpose": "audit", "public_key": base64.StdEncoding.EncodeToString(pub),
			"not_before": "2026-11-01T00:00:00.000Z", "not_after": "2027-11-01T00:00:00.000Z",
		}},
	}
	if err := writeDocument(filepath.Join(dir, "keyset.json"), keySet); err != nil {
		return err
	}
	if err := signedCopy("evidence-pack", filepath.Join(dir, "pack"), priv, keySet, evidenceManifestType, "pack.xlsx"); err != nil {
		return err
	}
	return signedCopy("audit-export", filepath.Join(dir, "export"), priv, keySet, auditExportType, "audit-2026-11.jsonl", "audit-2026-11.csv")
}

// signedCopy writes dst, a copy of the committed fixture name whose manifest,
// embedded checkpoint and anchor are signed with priv. Only the key set and
// the signatures change: the files are copied by the hashes and sizes that the
// manifest lists, and the documents are written in canonical form.
func signedCopy(name, dst string, priv ed25519.PrivateKey, keySet map[string]any, manifestType string, files ...string) error {
	// The committed fixture, seen from the repository root (the egress run) and
	// from this package's directory (its tests).
	src := ""
	for _, s := range []string{"testdata/fixtures", "../../../testdata/fixtures"} {
		if _, err := os.Stat(filepath.Join(s, name, "manifest.dsse.json")); err == nil {
			src = filepath.Join(s, name)
			break
		}
	}
	if src == "" {
		return fmt.Errorf("signed fixture %s not found", name)
	}
	manifest, err := envelopePayload(filepath.Join(src, "manifest.dsse.json"), nil)
	if err != nil {
		return err
	}
	anchor, err := envelopePayload(filepath.Join(src, "anchor.json"), nil)
	if err != nil {
		return err
	}
	// An evidence manifest holds the checkpoint in its chain, an export itself.
	holder := manifest
	if chain, ok := manifest["chain"].(map[string]any); ok {
		holder = chain
	}
	embedded, err := json.Marshal(holder["checkpoint"])
	if err != nil {
		return fmt.Errorf("signed fixture: %w", err)
	}
	checkpoint, err := envelopePayload("", embedded)
	if err != nil {
		return err
	}
	if holder["checkpoint"], err = seal(priv, checkpointType, checkpoint); err != nil {
		return err
	}
	manifest["keyset"] = keySet
	if _, ok := manifest["keyset_sha256"]; ok {
		text, err := canonical(keySet)
		if err != nil {
			return err
		}
		manifest["keyset_sha256"] = fmt.Sprintf("sha256:%x", sha256.Sum256(text))
	}
	signed, err := seal(priv, manifestType, manifest)
	if err != nil {
		return err
	}
	kept, err := seal(priv, checkpointType, anchor)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return fmt.Errorf("fixture directory: %w", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(src, file))
		if err != nil {
			return fmt.Errorf("signed fixture: %w", err)
		}
		if err := os.WriteFile(filepath.Join(dst, file), data, 0o600); err != nil { //nolint:gosec // G703: a constant file name below the directory of the suite
			return fmt.Errorf("fixture file: %w", err)
		}
	}
	if err := writeDocument(filepath.Join(dst, "manifest.dsse.json"), signed); err != nil {
		return err
	}
	return writeDocument(filepath.Join(dst, "anchor.json"), kept)
}

// writeDocument writes the canonical form of doc and a line end to path.
func writeDocument(path string, doc map[string]any) error {
	text, err := canonical(doc)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(text, '\n'), 0o600); err != nil {
		return fmt.Errorf("fixture file: %w", err)
	}
	return nil
}

// envelopePayload returns the decoded payload of the DSSE envelope in the file
// at path, or in raw when path is empty; numbers stay as written.
func envelopePayload(path string, raw []byte) (map[string]any, error) {
	if path != "" {
		var err error
		if raw, err = os.ReadFile(path); err != nil {
			return nil, fmt.Errorf("signed fixture: %w", err)
		}
	}
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("signed fixture: %w", err)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("signed fixture: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("signed fixture: %w", err)
	}
	return doc, nil
}

// seal signs the canonical form of doc as a DSSE envelope of the payload type.
func seal(priv ed25519.PrivateKey, payloadType string, doc map[string]any) (map[string]any, error) {
	payload, err := canonical(doc)
	if err != nil {
		return nil, err
	}
	pae := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " " + string(payload)
	sig := ed25519.Sign(priv, []byte(pae))
	return map[string]any{
		"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []any{map[string]any{"keyid": fixtureKeyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// canonical is the JSON of v with sorted keys, no insignificant space and no
// HTML escaping: the JCS form for the ASCII text and integers of the fixtures.
func canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("signed fixture: %w", err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
