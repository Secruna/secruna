// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package scanv02

import (
	"bytes"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/introspect"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
)

// TestNegativeControl runs the checks of TestAcceptance on deliberately broken input and
// requires each to fail: a suite that passes these would check nothing.
func TestNegativeControl(t *testing.T) {
	t.Run("criterion-2 with a clean description", func(t *testing.T) {
		problems, _ := criterion2(t, "Fetches a documentation page.", newSearchDescription)
		if len(problems) == 0 {
			t.Error("criterion 2 passed although no tool description hides an instruction")
		}
	})

	t.Run("criterion-2 with the pinned description unchanged", func(t *testing.T) {
		problems, _ := criterion2(t, poisonedDescription(), "Searches the documentation.")
		if len(problems) == 0 {
			t.Error("criterion 2 passed although no pinned description changed")
		}
	})

	// The introspection client is what criterion 2 exercises: a server it refuses (plain http)
	// or a listing it rejects (an invalid tool object) gives no tool node and no finding.
	for _, c := range []struct {
		name   string
		breaks func(s *mcpSetup)
		status introspect.Status
		reason string
	}{
		{"criterion-2 with a plain http server", func(s *mcpSetup) {
			s.configure(t, "http://"+strings.TrimPrefix(s.srv.URL, "https://")+"/mcp")
		}, introspect.StatusNotIntrospected, introspect.DetailNeedsHTTPS},
		{
			"criterion-2 with an invalid tool object", func(s *mcpSetup) { s.server.invalid = true },
			introspect.StatusFailed, introspect.DetailInvalidTool,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := newMCPSetup(t, poisonedDescription(), loopbackAddr)
			if err != nil {
				t.Fatal(err)
			}
			c.breaks(s)
			u := introspectUnit(t, s)
			if rec := u.record(mcpServerName); rec.Status != c.status || rec.Reason != c.reason {
				t.Errorf("introspection record %s (%s), want %s (%s)", rec.Status, rec.Reason, c.status, c.reason)
			}
			if hits := evaluate(t.Context(), t, u, nil); len(hits) != 0 {
				t.Errorf("a server that was not introspected gives SCN-510/511 findings %v", hits)
			}
			if problems, _ := criterion2On(t, s, newSearchDescription); len(problems) == 0 {
				t.Error("criterion 2 passed although introspection did not list the server's tools")
			}
		})
	}

	bin := secrunaBinary(t)
	fx := multiRepoFixture(t)
	_, res := scanFixture(t, bin, fx)
	files := emitPolicies(t, fx, res)

	t.Run("criterion-3 with blocked defaults", func(t *testing.T) {
		problems, _ := criterion3(t, bin, []string{withBlocked(t, files[0])})
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "Blocked:") }) {
			t.Errorf("criterion 3 counted no Blocked decision for a policy with blocked defaults: %v", problems)
		}
	})

	t.Run("criterion-3 in enforce mode", func(t *testing.T) {
		data, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		enforce := filepath.Join(t.TempDir(), "enforce.policy.yaml")
		writeFile(t, enforce, bytes.Replace(data, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1))
		problems, _ := criterion3(t, bin, []string{enforce})
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "(enforced)") }) {
			t.Errorf("criterion 3 counted no enforced Blocked decision in enforce mode: %v", problems)
		}
	})

	t.Run("criterion-3 hook replay in enforce mode", func(t *testing.T) {
		data, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		enforce := bytes.Replace(data, []byte("\nmode: observe\n"), []byte("\nmode: enforce\n"), 1)
		problems, _ := judgeHook(replayHook(t, bin, enforce, "unattended"))
		for _, want := range []string{"Blocked: ", "answered"} {
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, want) }) {
				t.Errorf("the replay through guard hook in enforce mode has no problem with %q: %v", want, problems)
			}
		}
	})

	t.Run("criterion-3 hook records", func(t *testing.T) {
		good := hookRun{mode: "interactive", sent: 2, records: []decisionRecord{
			{Decision: "ask", RuleID: publishRule, SessionMode: "interactive"},
			{Decision: "blocked", RuleID: "builtin/secrets-read", SessionMode: "interactive"},
		}}
		if problems, blocked := judgeHook(good); len(problems) != 0 || blocked != 0 {
			t.Fatalf("a good run: problems %v, %d Blocked", problems, blocked)
		}
		for name, change := range map[string]func(r *hookRun){
			"a payload without a record":      func(r *hookRun) { r.sent++ },
			"an enforced Blocked decision":    func(r *hookRun) { r.records[1].Enforced = true },
			"a Blocked decision of the layer": func(r *hookRun) { r.records[1].RuleID = "default/net_fetch" },
			"no interactive session": func(r *hookRun) {
				r.records[0].SessionMode, r.records[1].SessionMode = "unattended", "unattended"
			},
			"an interactive session in an unattended run": func(r *hookRun) { r.mode = "unattended" },
			"no publish rule": func(r *hookRun) { r.records[0].RuleID = "default/shell.publish" },
			"no payload":      func(r *hookRun) { r.sent, r.records = 0, nil },
			"a payload that Guard failed to decide": func(r *hookRun) {
				r.records[1].RuleID, r.records[1].Failure.Kind = "builtin/internal-error", "deadline_exceeded"
			},
		} {
			r := good
			r.records = slices.Clone(good.records)
			change(&r)
			if problems, _ := judgeHook(r); len(problems) == 0 {
				t.Errorf("%s: the hook replay passed", name)
			}
		}
	})

	// A replay that lacks a decision names the payload and what Guard logged instead of it.
	t.Run("criterion-3 names the payloads without a decision", func(t *testing.T) {
		const name = "cursor/preToolUse/033-write-windows-drive.json"
		var logged, failed, decided decisionRecord
		logged.Type, logged.Error.Code = "guard.error", "hook.state_unreadable"
		failed.Type, failed.Failure.Kind = "guard.decision", "deadline_exceeded"
		decided.Type = "guard.decision"
		for _, tc := range []struct {
			added []decisionRecord
			want  []string // parts of the one problem; none: no problem
		}{
			{nil, []string{name, "no decision", "2.1s"}},
			{[]decisionRecord{logged}, []string{name, "no decision", "hook.state_unreadable"}},
			{[]decisionRecord{failed}, []string{name, "deadline_exceeded", "2.1s"}},
			{[]decisionRecord{decided}, nil},
			{[]decisionRecord{logged, decided}, nil},
		} {
			got := undecided(name, tc.added, 2100*time.Millisecond)
			if (got == "") != (tc.want == nil) || slices.ContainsFunc(tc.want, func(w string) bool { return !strings.Contains(got, w) }) {
				t.Errorf("records %+v: problem %q, want one with %q", tc.added, got, tc.want)
			}
		}
		if problems, _ := judgeHook(hookRun{mode: "interactive", undecided: []string{name + ": no decision"}}); !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, name) }) {
			t.Errorf("the replay does not name the payload: %v", problems)
		}
	})

	t.Run("criterion-4 scan completeness", func(t *testing.T) {
		if problems := completeness(res.NotAssessed); len(problems) != 0 {
			t.Fatalf("the scan of the fixture: %v", problems)
		}
		for name, records := range map[string][]notAssessedRecord{
			"nothing reported as unparsed": nil,
			"another file unparsed":        append(slices.Clone(res.NotAssessed), notAssessedRecord{RuleID: "SCN-501", Unit: "github.com/acme/multi-client", Path: ".mcp.json", Reason: "input_unparsed"}),
			"a rule skipped on a file":     append(slices.Clone(res.NotAssessed), notAssessedRecord{RuleID: "SCN-501", Unit: "github.com/acme/multi-client", Path: ".mcp.json", Reason: "rule_skipped"}),
			"a detector error":             append(slices.Clone(res.NotAssessed), notAssessedRecord{RuleID: "SCN-501", Unit: "github.com/acme/multi-client", Reason: "detector_error"}),
			"an unknown reason":            append(slices.Clone(res.NotAssessed), notAssessedRecord{Reason: "other"}),
		} {
			if len(completeness(records)) == 0 {
				t.Errorf("%s: the scan counts as complete", name)
			}
		}
	})

	t.Run("criterion-3 with a policy that does not validate", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.policy.yaml")
		writeFile(t, bad, []byte("version: 1\nname: bad\nmode: observe\nunknown_key: true\n"))
		if problems, _ := criterion3(t, bin, []string{bad}); len(problems) == 0 {
			t.Error("criterion 3 passed a policy that guard validate refuses")
		}
	})

	t.Run("criterion-4 text checks", func(t *testing.T) {
		secret, err := ruletest.Synthetic("github_token", "scan-v02/negative", 1)
		if err != nil {
			t.Fatal(err)
		}
		good := goodReportText()
		if problems, _ := criterion4(t, good, []byte("{}"), []string{secret}, ""); len(problems) != 0 {
			t.Fatalf("a complete report text without a secret is reported: %v", problems)
		}
		half := len(secret) / 2
		for name, tc := range map[string]struct {
			text, scan []byte
			secrets    []string
			why        string
		}{
			"a missing section":                  {text: bytes.Replace(good, []byte("8. Not assessed"), nil, 1), scan: []byte("{}"), secrets: []string{secret}},
			"a missing cover field":              {text: bytes.Replace(good, []byte("Period of the assessment"), nil, 1), scan: []byte("{}"), secrets: []string{secret}},
			"no document status":                 {text: bytes.ReplaceAll(good, []byte(reportStatus), nil), scan: []byte("{}"), secrets: []string{secret}},
			"no page header":                     {text: bytes.Replace(good, []byte(reportClient+" "+reportStatus), nil, 1), scan: []byte("{}"), secrets: []string{secret}},
			"a secret in the PDF text":           {text: append(slices.Clone(good), secret...), scan: []byte("{}"), secrets: []string{secret}},
			"a secret broken across two lines":   {text: append(slices.Clone(good), []byte(secret[:half]+"-\n"+secret[half:])...), scan: []byte("{}"), secrets: []string{secret}},
			"a secret in the scan result":        {text: good, scan: []byte(`{"value":"` + secret + `"}`), secrets: []string{secret}},
			"no secret planted":                  {text: good, scan: []byte("{}")},
			"not assessed with the strict check": {scan: []byte("{}"), secrets: []string{secret}, why: "not assessed: typst not on PATH"},
		} {
			t.Setenv(strictEnv, "1")
			if problems, _ := criterion4(t, tc.text, tc.scan, tc.secrets, tc.why); len(problems) == 0 {
				t.Errorf("%s: criterion 4 passed", name)
			}
		}
	})

	t.Run("criterion-5 outcomes", func(t *testing.T) {
		pass := map[string]string{"criterion-2": "pass", "criterion-3": "pass", "criterion-4": "pass"}
		if problems, _, na := criterion5(pass, "linux/amd64"); len(problems) != 0 || na != "" {
			t.Fatalf("three passed criteria: problems %v, not assessed %q", problems, na)
		}
		for name, change := range map[string]map[string]string{
			"criterion 4 not assessed": {"criterion-4": "not assessed: typst not on PATH"},
			"criterion 4 failed":       {"criterion-4": "fail"},
			"criterion 3 did not run":  {"criterion-3": ""},
			"an unknown outcome":       {"criterion-2": "passed?"},
		} {
			o := maps.Clone(pass)
			for k, v := range change {
				if v == "" {
					delete(o, k)
				} else {
					o[k] = v
				}
			}
			if problems, _, na := criterion5(o, "linux/amd64"); len(problems) == 0 && na == "" {
				t.Errorf("%s: criterion 5 passed", name)
			}
		}
		o := maps.Clone(pass)
		o["criterion-4"] = "not assessed: pdftotext not on PATH"
		if _, _, na := criterion5(o, "windows/amd64"); !strings.HasPrefix(na, "not assessed") || !strings.Contains(na, "criterion-4") || !strings.Contains(na, "pdftotext") {
			t.Errorf("criterion 5 does not carry the not-assessed criterion into its outcome: %q", na)
		}
	})

	t.Run("criterion-1 summary", func(t *testing.T) {
		for _, k := range []string{"GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_SHA"} {
			t.Setenv(k, "")
		}
		t.Setenv("SECRUNA_CRITERION1_EVIDENCE", "test/acceptance/scan-v02/evidence/absent.md")
		if s := criterion1Status(); !strings.Contains(s, "pending") || !strings.Contains(s, "absent.md") {
			t.Errorf("an absent evidence file: %q", s)
		}
		t.Setenv("SECRUNA_CRITERION1_EVIDENCE", "test/acceptance/scan-v02/README.md")
		if s := criterion1Status(); !strings.Contains(s, "present") {
			t.Errorf("an existing evidence file: %q", s)
		}
		abs, err := filepath.Abs("README.md")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("SECRUNA_CRITERION1_EVIDENCE", abs)
		if s := criterion1Status(); !strings.Contains(s, "present") {
			t.Errorf("an existing evidence file named by an absolute path: %q", s)
		}
		empty := filepath.Join(t.TempDir(), "empty.md")
		writeFile(t, empty, nil)
		for _, p := range []string{empty, filepath.Dir(empty)} {
			t.Setenv("SECRUNA_CRITERION1_EVIDENCE", p)
			if s := criterion1Status(); !strings.Contains(s, "pending") {
				t.Errorf("an empty evidence file or a directory counts as evidence: %q", s)
			}
		}
		t.Setenv("SECRUNA_CRITERION1_EVIDENCE", "")
		t.Setenv("GITHUB_SERVER_URL", "https://github.example.test")
		t.Setenv("GITHUB_REPOSITORY", "acme/secruna")
		t.Setenv("GITHUB_SHA", "0123abcd")
		want := "(https://github.example.test/acme/secruna/blob/0123abcd/" + criterion1Evidence + ")"
		if s := criterion1Status(); !strings.Contains(s, want) {
			t.Errorf("the job summary link is not absolute: %q; want it to contain %q", s, want)
		}
	})

	// A fixture server that cannot listen on loopback fails criterion 2, with or without the
	// strict check: no other transport stands in for it.
	t.Run("criterion-2 without a loopback port", func(t *testing.T) {
		t.Setenv(strictEnv, "")
		var lc net.ListenConfig
		taken, err := lc.Listen(t.Context(), "tcp", loopbackAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = taken.Close() }()
		problems, _ := criterion2At(t, taken.Addr().String(), poisonedDescription(), newSearchDescription)
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, "loopback") }) {
			t.Errorf("criterion 2 does not fail for a fixture server without a loopback port: %v", problems)
		}
	})

	t.Run("criterion-2 binary trust of the fixture certificate", func(t *testing.T) {
		for _, goos := range []string{"darwin", "windows"} {
			if why := binaryTrust(goos); !strings.HasPrefix(why, "not assessed") {
				t.Errorf("%s: the binary path is not marked not assessed: %q", goos, why)
			}
		}
		if why := binaryTrust("linux"); why != "" {
			t.Errorf("linux: %q", why)
		}
	})
}
