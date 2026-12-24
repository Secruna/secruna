// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/guard/compile"
)

// Paths relative to the repository root.
const (
	matrixPath = "tools/gen/compat/matrix.json"
	mdPath     = "docs/compatibility.md"
	goPath     = "internal/cli/compat.gen.go"
)

const (
	pass    = "pass"
	fail    = "fail"
	unknown = "unknown"
)

const codexLimit = "Codex uses recorded payloads in clients and selfprotect; native checks only execpolicy. " +
	"Its installed version is not credited as tested, and the compatibility run remains failed."

const windowsGaps = "The client-process signal of session detection is not implemented on Windows: Guard does not read the\n" +
	"command line of the client there. A Claude Code or Cursor CLI run with `-p` or `--print`, or a `codex exec` run,\n" +
	"counts as unattended on Windows only when another signal of [Unattended mode](guard/unattended.md) says so;\n" +
	"otherwise it is treated as interactive. Enrolment, policy fetch and approvals against Control are tier 2 on\n" +
	"Windows: no run of them on a Windows runner is recorded."

// Bounds of the inputs of one run.
const (
	maxVersionOutput = 4 << 10
	maxSuiteOutput   = 64 << 20
	maxLine          = 1 << 20
)

// client is one client the job installs: its key, the compile target that parses its --version
// output and owns its B.8 column, its display name, the names the suites give it in subtest
// names, and the guard status client its tested version applies to ("" for none).
type client struct {
	key, target, name string
	aliases           []string
	status            string
}

// clientList returns the clients of the job. The Cursor CLI's versions are not the Cursor IDE's,
// and the job does not run the IDE, so no tested version is handed to the status client "cursor"
// (it reports untested_version).
func clientList() []client {
	return []client{
		{"claude-code", compile.TargetClaudeCode, "Claude Code", []string{"claude-code"}, "claude-code"},
		{"cursor-cli", compile.TargetCursorCLI, "Cursor CLI", []string{"cursor-cli", "cursor"}, ""},
		{"codex", compile.TargetCodex, "Codex", []string{"codex"}, "codex"},
	}
}

// suiteList returns the suites of one run (one go test -json output each), in display order.
func suiteList() []string { return []string{"clients", "selfprotect", "native", "apply"} }

// Matrix is the data of tools/gen/compat/matrix.json: every recorded run in date order.
type Matrix struct {
	Runs []Run `json:"runs"`
}

// Run is one run of the job.
type Run struct {
	Date    string         `json:"date"`
	Clients []ClientResult `json:"clients"`
	Suites  []SuiteResult  `json:"suites"`
}

// ClientResult is the installed version of a client and whether every suite passed for it.
type ClientResult struct {
	Client  string `json:"client"`
	Version string `json:"version"`
	Result  string `json:"result"`
}

// SuiteResult is the result of one suite.
type SuiteResult struct {
	Suite  string `json:"suite"`
	Result string `json:"result"`
}

// testEvent is the part of a go test -json line that record reads.
type testEvent struct {
	Action, Test string
}

// suiteOutcome requires passing scenario evidence for each client, or the shared apply test.
// A named failure or skip, or missing evidence, fails that client; an unassigned one fails all.
func suiteOutcome(suite string, out []byte) (passed bool, failed map[string]bool, all bool) {
	failed = map[string]bool{}
	if len(out) > maxSuiteOutput {
		return false, failed, true
	}
	var failedTests, notPassed []string // notPassed: the skipped tests and the innermost failed ones
	evidence := map[string]bool{}
	applyPass := false
	pkgPass, pkgFail := false, false
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		var e testEvent
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		switch {
		case e.Test == "" && e.Action == pass:
			pkgPass = true
		case e.Test == "" && e.Action == fail:
			pkgFail = true
		case e.Action == fail:
			failedTests = append(failedTests, e.Test)
		case e.Action == "skip":
			notPassed = append(notPassed, e.Test)
		case e.Action == pass:
			applyPass = applyPass || e.Test == "TestApplyRemoveByteIdentical"
			for _, c := range clientList() {
				if scenarioFor(suite, e.Test, c) {
					evidence[c.key] = true
				}
			}
		}
	}
	if sc.Err() != nil || !pkgPass && !pkgFail || pkgFail && len(failedTests) == 0 {
		all = true
	}
	if suite == "apply" {
		all = all || !applyPass
	} else {
		for _, c := range clientList() {
			if !evidence[c.key] {
				failed[c.key] = true
			}
		}
	}
	for _, f := range failedTests {
		// A parent of a failed subtest is left out; a skipped subtest does not explain a failed parent.
		if !slices.ContainsFunc(failedTests, func(g string) bool { return strings.HasPrefix(g, f+"/") }) {
			notPassed = append(notPassed, f)
		}
	}
	for _, f := range notPassed {
		named := false
		if _, sub, ok := strings.Cut(f, "/"); ok {
			for _, c := range clientList() {
				if slices.ContainsFunc(c.aliases, func(a string) bool {
					return sub == a || strings.HasPrefix(sub, a+"/") || strings.HasSuffix(sub, "-"+a)
				}) {
					failed[c.key], named = true, true
				}
			}
		}
		all = all || !named
	}
	return pkgPass && !pkgFail && len(notPassed) == 0 && len(failed) == 0 && !all, failed, all
}

// scenarioFor excludes parent tests and negative controls from positive client evidence.
func scenarioFor(suite, test string, c client) bool {
	root, sub, ok := strings.Cut(test, "/")
	if !ok {
		return false
	}
	for _, alias := range c.aliases {
		switch suite {
		case "clients", "selfprotect":
			want := map[string]string{"clients": "TestClientScenarios", "selfprotect": "TestSelfProtection"}[suite]
			if root == want && strings.HasPrefix(sub, alias+"/") && len(sub) > len(alias)+1 {
				return true
			}
		case "native":
			if root == "TestNativeMappings" && strings.HasSuffix(sub, "-"+alias) {
				return true
			}
		}
	}
	return false
}

// record turns the --version outputs (by client key) and the go test -json outputs (by suite)
// of one run into its results.
func record(date string, versions, outputs map[string][]byte) Run {
	r := Run{Date: date}
	failed, all := map[string]bool{}, false
	for _, s := range suiteList() {
		out, ok := outputs[s]
		p, f, a := suiteOutcome(s, out)
		if !ok {
			p, a = false, true
		}
		for k := range f {
			failed[k] = true
		}
		all = all || a
		r.Suites = append(r.Suites, SuiteResult{s, map[bool]string{true: pass, false: fail}[p]})
	}
	for _, c := range clientList() {
		v := unknown
		if out, ok := versions[c.key]; ok && len(out) <= maxVersionOutput {
			if parsed, err := compile.ParseClientVersion(c.target, out); err == nil {
				v = parsed
			}
		}
		res := pass
		// The clients and selfprotect real-driver switches still replay Codex payloads.
		// Installing Codex (or passing its native execpolicy checks) is not hook evidence.
		if v == unknown || all || failed[c.key] || c.key == "codex" {
			res = fail
		}
		r.Clients = append(r.Clients, ClientResult{c.key, v, res})
	}
	return r
}

// issueTitle is the title of the issue the job opens for a failed run; "" when it passed.
func issueTitle(r Run) string {
	var parts []string
	for _, c := range r.Clients {
		if c.Result != pass {
			parts = append(parts, nameOf(c.Client)+" "+c.Version)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "client-compat: failure on " + strings.Join(parts, ", ")
}

func nameOf(key string) string {
	for _, c := range clientList() {
		if c.key == key {
			return c.name
		}
	}
	return key
}

func passed(r Run) bool {
	return len(r.Clients) == len(clientList()) && !slices.ContainsFunc(r.Clients, func(c ClientResult) bool { return c.Result != pass })
}

// addRun adds r to m, replacing a run of the same date, and keeps the runs in date order.
func addRun(m Matrix, r Run) Matrix {
	runs := slices.DeleteFunc(slices.Clone(m.Runs), func(x Run) bool { return x.Date == r.Date })
	runs = append(runs, r)
	slices.SortStableFunc(runs, func(a, b Run) int { return strings.Compare(a.Date, b.Date) })
	return Matrix{Runs: runs}
}

// compareVersions orders dotted versions numerically; a part that is not a number, and a
// pre-release suffix, compare as text.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		if errA == nil && errB == nil {
			if na != nb {
				return na - nb
			}
			continue
		}
		if c := strings.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return len(pa) - len(pb)
}

// versionRow is one client version of the matrix: its last result and run date.
type versionRow struct {
	version, result, date string
}

// versionsOf returns the known versions of a client in version order, each with its last run.
func versionsOf(m Matrix, key string) []versionRow {
	last := map[string]versionRow{}
	for _, r := range m.Runs {
		for _, c := range r.Clients {
			if c.Client == key && c.Version != unknown {
				last[c.Version] = versionRow{c.Version, c.Result, r.Date}
			}
		}
	}
	rows := make([]versionRow, 0, len(last))
	for _, v := range last {
		rows = append(rows, v)
	}
	slices.SortFunc(rows, func(a, b versionRow) int { return compareVersions(a.version, b.version) })
	return rows
}

// testedRange is the lowest and highest passing version of a client and its last passing run.
func testedRange(m Matrix, key string) (lo, hi, lastPass string) {
	for _, r := range m.Runs {
		for _, c := range r.Clients {
			if c.Client != key || c.Result != pass || c.Version == unknown {
				continue
			}
			if lo == "" || compareVersions(c.Version, lo) < 0 {
				lo = c.Version
			}
			if hi == "" || compareVersions(c.Version, hi) > 0 {
				hi = c.Version
			}
			lastPass = max(lastPass, r.Date)
		}
	}
	return lo, hi, lastPass
}

// testedVersions is the table of guard status: the highest passing version per status client.
func testedVersions(m Matrix) map[string]string {
	out := map[string]string{}
	for _, c := range clientList() {
		if _, hi, _ := testedRange(m, c.key); c.status != "" && hi != "" {
			out[c.status] = hi
		}
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// markdown renders docs/compatibility.md.
func markdown(m Matrix) string {
	var b strings.Builder
	lastPass := ""
	for _, r := range m.Runs {
		if passed(r) {
			lastPass = r.Date
		}
	}
	b.WriteString("<!-- Generated by tools/gen/compat from tools/gen/compat/matrix.json. Do not edit. -->\n\n")
	b.WriteString("# Client compatibility\n\n")
	b.WriteString("The installed client versions and integration suite results from the weekly job\n")
	b.WriteString("`.github/workflows/client-compat.yml`, and the result of each run. A run passes when every suite passed for\n")
	b.WriteString("every client. `secruna guard status` reports `untested_version` for a client newer than its highest passing\n")
	b.WriteString("version below; the job does not run the Cursor IDE, so Cursor always reports it.\n\n")
	b.WriteString(codexLimit + "\n\n")
	b.WriteString("## Windows\n\n" + windowsGaps + "\n\n")
	b.WriteString("Last passing run: " + orNone(lastPass) + "\n\n")
	b.WriteString("## Tested versions\n\n| Client | Lowest passing version | Highest passing version | Last passing run |\n|---|---|---|---|\n")
	for _, c := range clientList() {
		lo, hi, last := testedRange(m, c.key)
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.name, orNone(lo), orNone(hi), orNone(last))
	}
	b.WriteString("\n## Gaps per version\n\nThe gap codes of the capability matrix (`policy-language.md` B.8) for each version a run installed.\n\n")
	b.WriteString("| Client | Version | Last result | Last run | Gaps |\n|---|---|---|---|---|\n")
	for _, c := range clientList() {
		for _, v := range versionsOf(m, c.key) {
			gaps := "not assessed"
			if cp, err := compile.Capabilities(c.target, v.version); err == nil {
				gaps = orNone(strings.Join(cp.Gaps, ", "))
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", c.name, v.version, v.result, v.date, gaps)
		}
	}
	b.WriteString("\n## Runs\n\nNewest first.\n\n| Date |")
	for _, c := range clientList() {
		b.WriteString(" " + c.name + " |")
	}
	for _, s := range suiteList() {
		b.WriteString(" " + s + " |")
	}
	b.WriteString("\n|---|" + strings.Repeat("---|", len(clientList())+len(suiteList())) + "\n")
	for i := len(m.Runs) - 1; i >= 0; i-- {
		r := m.Runs[i]
		b.WriteString("| " + r.Date + " |")
		for _, c := range r.Clients {
			b.WriteString(" " + c.Version + " " + c.Result + " |")
		}
		for _, s := range r.Suites {
			b.WriteString(" " + s.Result + " |")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// goSource renders internal/cli/compat.gen.go.
func goSource(m Matrix) ([]byte, error) {
	var b strings.Builder
	b.WriteString("// Copyright 2026 ARNET IT Solutions\n// SPDX-License-Identifier: Apache-2.0\n\n")
	b.WriteString("// Code generated by tools/gen/compat from tools/gen/compat/matrix.json. DO NOT EDIT.\n\npackage cli\n\n")
	b.WriteString("// testedVersions is the highest client version per guard status client that passed the weekly\n")
	b.WriteString("// compatibility job (docs/compatibility.md, guard-runtime.md §15 item 5). A client without an entry,\n")
	b.WriteString("// or newer than it, reports untested_version.\n")
	b.WriteString("func testedVersions() map[string]string {\n\treturn map[string]string{\n")
	t := testedVersions(m)
	for _, c := range clientList() {
		if v, ok := t[c.status]; ok {
			fmt.Fprintf(&b, "\t\t%q: %q,\n", c.status, v)
		}
	}
	b.WriteString("\t}\n}\n")
	src, err := format.Source([]byte(b.String()))
	if err != nil {
		return nil, fmt.Errorf("format generated source: %w", err)
	}
	return src, nil
}

var lastPassRE = regexp.MustCompile(`(?m)^Last passing run: (\S+)$`)

// errStale is the release check's refusal.
var errStale = errors.New("compatibility matrix is stale")

// checkFresh is the release check of G24: docs/compatibility.md must show a last passing run at
// most maxDays before today. No run, no line, an unparsable or a future date refuse.
func checkFresh(md []byte, today time.Time, maxDays int) error {
	m := lastPassRE.FindSubmatch(md)
	if m == nil {
		return fmt.Errorf("%w: no line 'Last passing run:'", errStale)
	}
	d, err := time.Parse(time.DateOnly, string(m[1]))
	if err != nil {
		return fmt.Errorf("%w: no passing run recorded", errStale)
	}
	day := time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
	age := int(day.Sub(d).Hours() / 24)
	if age < 0 {
		return fmt.Errorf("%w: last passing run %s is after today", errStale, d.Format(time.DateOnly))
	}
	if age > maxDays {
		return fmt.Errorf("%w: last passing run %s is %d days old (at most %d)", errStale, d.Format(time.DateOnly), age, maxDays)
	}
	return nil
}
