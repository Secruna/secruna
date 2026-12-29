// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/scan/report/typst"
	"github.com/secruna/secruna/pkg/schema"
)

// Errors of the PDF report (scan-engine §6.5). Their texts are fixed and never carry input.
var (
	// ErrUploadProjection refuses an upload projection: it lacks what the report shows.
	ErrUploadProjection = errors.New("report: the input is an upload projection; render the report from the full scan result")
	// ErrTypstFailed is a working directory that could not be written.
	ErrTypstFailed = errors.New("report: the PDF was not rendered")
)

// Limits of the PDF report.
const (
	maxPolicyBytes = 1 << 20
	maxSummaryList = 3
)

// PDFOptions are the cover fields and the inputs of the PDF report. Empty cover fields are shown
// as not stated.
type PDFOptions struct {
	Title, ClientName, Assessor string
	Generator                   string // Secruna version in the footer; "" is that of the result
	Policy                      []byte // text of --policy; nil generates the starter policy
}

// pdfPolicyServer retains the saved tool annotations alongside their originating
// server identity; the display inventory does not include tool records.
type pdfPolicyServer struct {
	MCPServerRecord
	Tools []struct {
		Name        string `json:"name"`
		Annotations struct {
			ReadOnly    *bool `json:"readOnlyHint"`
			Destructive *bool `json:"destructiveHint"`
		} `json:"annotations"`
	} `json:"tools"`
}

// ReadResult decodes one secruna.scan/v1 result for the report. A document that does not
// validate against the schema and an upload projection are refused.
func ReadResult(raw []byte) (schema.Result, error) {
	var res schema.Result
	if schema.Validate(schema.ScanV1, raw) != nil || json.Unmarshal(raw, &res) != nil {
		return schema.Result{}, fmt.Errorf("%w: the input is no valid secruna.scan/v1 result", ErrInvalid)
	}
	var run struct {
		Projection string `json:"projection"`
	}
	if json.Unmarshal(res.Run, &run) != nil || run.Projection == "upload" {
		return schema.Result{}, ErrUploadProjection
	}

	return res, nil
}

// PDFInput is the content of the working directory of one PDF render: the data file of the report
// and the creation timestamp of the PDF.
type PDFInput struct {
	data     []byte
	findings []schema.Finding
	Epoch    int64 // the end of the scan, or 0 for a deterministic result or one without a readable end
}

// PreparePDF builds the data file of the report of res (scan-engine §6.5 steps 1 to 3). It starts
// no process: internal/cli runs Typst on the directory that WriteDir fills.
func PreparePDF(res schema.Result, opts PDFOptions) (PDFInput, error) {
	data, epoch, err := pdfData(res, opts)
	if err != nil {
		return PDFInput{}, err
	}

	return PDFInput{data: data, findings: res.Findings, Epoch: epoch}, nil
}

// WriteDir writes data.json and the template into dir through the SafeWriter (secret scan).
func (in PDFInput) WriteDir(ctx context.Context, dir string) error {
	return writeTemplate(ctx, dir, in.data, in.findings)
}

// writeTemplate writes data.json and the template into dir through the SafeWriter (secret scan).
func writeTemplate(ctx context.Context, dir string, data []byte, findings []schema.Finding) error {
	w := SafeWriter{}
	if _, err := w.ToFile(ctx, filepath.Join(dir, "data.json"), Output{Format: "json", Data: data, Findings: findings}); err != nil {
		return fmt.Errorf("%w: data file: %w", ErrTypstFailed, err)
	}
	files := typst.Files()

	return fs.WalkDir(files, ".", func(path string, e fs.DirEntry, err error) error {
		target := filepath.Join(dir, filepath.FromSlash(path))
		if err == nil && path != "." && e.IsDir() {
			err = os.Mkdir(target, 0o700)
		} else if err == nil && path != "." {
			var b []byte
			if b, err = fs.ReadFile(files, path); err == nil {
				_, err = w.ToFile(ctx, target, Output{Format: "typst", Data: b})
			}
		}
		if err != nil {
			return fmt.Errorf("%w: template: %w", ErrTypstFailed, err)
		}

		return nil
	})
}

// PDFData returns data.json, the data file of the template: the content of every section of the
// report, each string from the result neutralised with the terminal rule (scan-engine §6.7) and
// cut at 512 characters. Keys are sorted; nothing depends on the clock or the locale.
func PDFData(res schema.Result, opts PDFOptions) ([]byte, error) {
	data, _, err := pdfData(res, opts)

	return data, err
}

// obj is one object of the data file; encoding/json writes its keys sorted.
type obj = map[string]any

// pdfData returns the data file, one member per section of the report outline, and the creation
// time of the PDF: the end of the scan, or 0 for a deterministic result or one without a readable end.
func pdfData(res schema.Result, opts PDFOptions) ([]byte, int64, error) {
	d, err := decodeTableData(res)
	if err != nil {
		return nil, 0, err
	}
	var run struct {
		StartedAt  string `json:"started_at"`
		FinishedAt string `json:"finished_at"`
	}
	var inv struct {
		Workflows []mdWorkflow      `json:"workflows"`
		Publish   []PublishTool     `json:"publish_tooling"`
		Servers   []pdfPolicyServer `json:"mcp_servers"`
	}
	if json.Unmarshal(res.Run, &run) != nil || json.Unmarshal(res.Inventory, &inv) != nil {
		return nil, 0, fmt.Errorf("%w: pdf: member run or inventory does not decode", ErrInvalid)
	}
	var tools []IntrospectedTool
	for _, server := range inv.Servers {
		for _, tool := range server.Tools {
			tools = append(tools, IntrospectedTool{
				Server: server.Name, LaunchID: server.LaunchID, Name: tool.Name,
				ReadOnlyHint: tool.Annotations.ReadOnly, DestructiveHint: tool.Annotations.Destructive,
			})
		}
	}
	policy, err := pdfPolicy(d, dateOf(run.FinishedAt), inv.Publish, tools, opts.Policy)
	if err != nil {
		return nil, 0, err
	}
	findings := slices.Clone(res.Findings)
	slices.SortStableFunc(findings, func(a, b schema.Finding) int {
		ra, _ := severityRank(a.Severity)
		rb, _ := severityRank(b.Severity)

		return cmp.Compare(ra, rb) // critical first; the schema allows no unknown severity
	})
	period := "not recorded (the result has no scan dates)"
	if start, end := dateOf(run.StartedAt), dateOf(run.FinishedAt); start != "" && end != "" {
		period = start + " to " + end
	}
	rules := pdfRulesVersion(d, " (", " rules)")
	owasp, asi := pdfASI(d.coverage, d.tool.Version)
	v := obj{
		"meta": obj{
			"title":    text(cmp.Or(opts.Title, "Agent configuration assessment")),
			"client":   text(cmp.Or(opts.ClientName, "Client not stated")),
			"assessor": text(cmp.Or(opts.Assessor, "Assessor not stated")),
			"period":   period, "secruna_version": text(d.tool.Version), "rules_version": rules, "status": "Draft",
			"generator": text(cmp.Or(opts.Generator, d.tool.Version)),
		},
		"summary":   pdfSummary(d, findings),
		"scope":     pdfScope(d, run.StartedAt, run.FinishedAt, rules),
		"inventory": pdfInventory(d.inventory, inv.Workflows, res),
		"findings":  pdfFindings(findings),
		"owasp":     owasp,
		"plan":      pdfPlan(findings),
		"policy":    policy,
		"policy_notes": []string{
			"The starter policy is generated from the inventory of this scan. It starts in observe mode: review it, then set mode: enforce.",
			"defaults: the product defaults, with outbound shell commands at ask instead of blocked.",
			"mcp.servers: one entry per MCP server name found, identified by its launch identity, with the default ask.",
			"rules: one ask rule per publishing command found in repository scripts.",
			"tests: one expected decision per rule and per server default, checked when the policy is validated.",
		},
		"not_assessed": pdfNotAssessed(d, res, asi),
		"limits":       pdfLimits(),
		"rules":        pdfRules(d, res),
		"suppressed":   pdfSuppressed(res, d.summary.Baselined),
	}
	epoch := int64(0)
	if t, err := time.Parse(time.RFC3339Nano, run.FinishedAt); err == nil && !d.run.Deterministic {
		epoch = t.Unix()
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the data file is read by Typst, not by a browser
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, 0, fmt.Errorf("%w: pdf: encode: %w", ErrInvalid, err)
	}

	return b.Bytes(), epoch, nil
}

// text neutralises one string for the data file (scan-engine §6.7, PDF row): the terminal rule.
func text(s string) string { return SanitiseTerminal(s) }

func texts(ss []string) string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, text(s))
	}

	return strings.Join(out, ", ")
}

func dateOf(ts string) string {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC().Format(time.DateOnly)
	}

	return ""
}

func yesNo(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }

func pdfWhere(unit string, l schema.Location) string {
	where := text(l.Path)
	if l.StartLine > 0 {
		where += ":" + strconv.Itoa(l.StartLine)
	}

	return text(unit) + " · " + where
}

func pdfSummary(d tableData, findings []schema.Finding) obj {
	top, actions, counts := []string{}, []string{}, [][]string{}
	for _, f := range findings[:min(len(findings), maxSummaryList)] {
		top = append(top, strings.ToUpper(f.Severity)+": "+text(f.Title)+" ("+pdfWhere(f.Unit, f.Location)+")")
		if r := text(f.Remediation); r != "" && !slices.Contains(actions, r) {
			actions = append(actions, r)
		}
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		counts = append(counts, []string{sev, strconv.Itoa(d.summary.BySeverity[sev])})
	}

	return obj{
		"examined": fmt.Sprintf("Secruna examined the agent, MCP and workflow configuration of %s and read %s; section 2 lists them.",
			plural(len(d.units), "unit", "units"), plural(d.run.FilesExamined, "file", "files")),
		"top": top, "actions": actions, "counts": append(counts, []string{"total", strconv.Itoa(d.summary.Total)}),
	}
}

func pdfScope(d tableData, started, finished, rules string) obj {
	tools := [][]string{{"Secruna", text(d.tool.Version)}, {"Rules", rules}}
	if feedPresent(d.tool.Feed) {
		tools = append(tools, []string{"Known-bad feed", fmt.Sprintf("version %d, published %s, %d entries",
			d.tool.Feed.FeedVersion, text(d.tool.Feed.PublishedAt), d.tool.Feed.Entries)})
	}
	notExamined := []string{notScanned(d.run)}
	if !d.run.Complete {
		notExamined = append(notExamined, "The run did not complete: "+cmp.Or(text(d.run.IncompleteReason), "no reason recorded")+".")
	}
	units := [][]string{}
	for _, u := range d.units {
		units = append(units, []string{text(u.ID), text(u.Kind), strconv.Itoa(u.FilesExamined)})
	}

	return obj{"units": units, "tools": tools, "not_examined": notExamined, "method": []string{
		"Access used: read-only; the scan read configuration files at rest.",
		"Programs executed by the scan: " + cmp.Or(texts(d.run.Executed), "none") + ".",
		"Scope of the run: " + text(d.run.Scope) + "; mode: " + text(d.run.Mode) + "; network used: " + yesNo(d.run.NetworkUsed) + ".",
		"Run complete: " + yesNo(d.run.Complete) + ".",
		"Scan started: " + cmp.Or(text(started), "not recorded") + "; finished: " + cmp.Or(text(finished), "not recorded") + ".",
	}}
}

func pdfInventory(inv inventoryJSON, workflows []mdWorkflow, res schema.Result) obj {
	clients, servers, flows := [][]string{}, [][]string{}, [][]string{}
	for _, c := range inv.Clients {
		clients = append(clients, []string{clientName(c.Client), text(c.Scope), text(c.Unit), texts(c.ConfigFiles)})
	}
	for _, s := range inv.MCPServers {
		launcher := s.Command
		if s.Command == "" && s.URLHost != "" {
			launcher = s.URLScheme + "://" + s.URLHost
		}
		pinned := "unknown"
		if s.Pinned != nil {
			pinned = yesNo(*s.Pinned)
		}
		servers = append(servers, []string{
			text(s.Name), clientName(s.Client), text(s.Scope), text(s.Transport), cmp.Or(text(launcher), "—"), pinned,
		})
	}
	for _, w := range workflows {
		jobs := []string{}
		for _, j := range w.AgentJobs {
			jobs = append(jobs, text(j.Job)+": "+texts(j.Agents))
		}
		flows = append(flows, []string{text(cmp.Or(w.Name, w.Path)), texts(w.Triggers), strings.Join(jobs, "; ")})
	}

	return obj{
		"clients": clients, "mcp_servers": servers, "workflows": flows,
		"bypass": pdfBypasses(res),
	}
}

// pdfBypasses selects built-in findings about approval or access-check bypasses.
// Custom rules carry no classification that lets the report identify such findings.
func pdfBypasses(res schema.Result) [][]string {
	rows := [][]string{}
	add := func(f schema.Finding, status string) {
		if f.Custom {
			return
		}
		switch f.RuleID {
		case "SCN-103", "SCN-104", "SCN-105", "SCN-202", "SCN-301", "SCN-302", "SCN-304",
			"SCN-401", "SCN-402", "SCN-506", "SCN-603", "SCN-605", "SCN-625", "SCN-645", "SCN-702", "SCN-705":
			rows = append(rows, []string{
				text(f.RuleID) + " " + text(f.Title), pdfWhere(f.Unit, f.Location), text(f.Message), status,
			})
		}
	}
	for _, f := range res.Findings {
		add(f, "reported")
	}
	for _, s := range res.Suppressed {
		add(s.Finding, "suppressed (Appendix B)")
	}

	return rows
}

func pdfFindings(findings []schema.Finding) []obj {
	out := []obj{}
	for _, f := range findings {
		evidence := "none recorded"
		var compact bytes.Buffer
		if json.Compact(&compact, f.Evidence) == nil && compact.String() != "null" && compact.String() != "{}" {
			evidence = text(compact.String())
		}
		out = append(out, obj{
			"heading": strings.ToUpper(f.Severity) + " · " + text(f.RuleID) + " · " + text(f.Title),
			"where":   pdfWhere(f.Unit, f.Location), "evidence": evidence, "why": text(f.Message),
			"references":  cmp.Or(texts(f.References), "none"),
			"remediation": cmp.Or(text(f.Remediation), "none stated"),
			"owasp":       cmp.Or(texts(f.ASI), "none"),
		})
	}

	return out
}

// pdfASI returns the rows of the OWASP view and the sentence of the categories that were not
// assessed: those without rules and those whose rules were not assessed.
func pdfASI(cov map[string]CoverageEntry, version string) ([][]string, string) {
	names := [asiCount]string{
		"Agent Goal Hijack", "Tool Misuse", "Identity & Privilege Abuse", "Agentic Supply Chain Vulnerabilities",
		"Unexpected Code Execution", "Memory & Context Poisoning", "Insecure Inter-Agent Communication",
		"Cascading Failures", "Human-Agent Trust Exploitation", "Rogue Agents",
	}
	rows, noRules, skipped := make([][]string, 0, asiCount), []string{}, []string{}
	for i := range asiCount {
		id := fmt.Sprintf("ASI%02d", i+1)
		e := cov[id]
		value := "not assessed (rules present)"
		switch {
		case e.Status == "assessed":
			value = strconv.Itoa(e.Findings)
		case e.Status == "partially_assessed":
			value = strconv.Itoa(e.Findings) + " (partially assessed; not assessed: " + cmp.Or(texts(e.RulesNotAssessed), "—") + ")"
		case len(e.Rules) == 0:
			value, noRules = "not assessed by Scan "+text(version), append(noRules, id)
		default:
			skipped = append(skipped, id)
		}
		rows = append(rows, []string{id + " " + names[i], value})
	}

	return rows, "ASI categories without rules in Scan " + text(version) + ": " + cmp.Or(strings.Join(noRules, ", "), "none") +
		". ASI categories whose rules were not assessed: " + cmp.Or(strings.Join(skipped, ", "), "none") + "."
}

func pdfPlan(findings []schema.Finding) obj {
	rows := [][]string{}
	for _, f := range findings {
		prio := map[string]string{"critical": "1 first", "high": "1 first", "medium": "2 short term"}[f.Severity]
		rows = append(rows, []string{
			cmp.Or(prio, "3 structural"), text(f.RuleID) + " " + text(f.Title), cmp.Or(text(f.Remediation), "none stated"), "",
		})
	}

	return obj{"rows": rows, "note": "Priority follows severity: critical and high first, medium in the short term, low and " +
		"info as structural work. The effort of each change is not assessed. The owner column is left blank for the client."}
}

// pdfPolicy is the text of --policy, or the starter policy generated from the inventory of the
// result (scan-engine §9). A result without an end date is dated 1970-01-01.
func pdfPolicy(d tableData, date string, publish []PublishTool, tools []IntrospectedTool, given []byte) (string, error) {
	if given != nil {
		if len(given) > maxPolicyBytes {
			return "", fmt.Errorf("%w: the policy file is larger than %d bytes", ErrInvalid, maxPolicyBytes)
		}

		return strings.ToValidUTF8(string(given), "�"), nil
	}
	unit := ""
	if len(d.units) == 1 {
		unit = d.units[0].ID
	}
	policy, err := EmitPolicy(EmitPolicyInput{
		Unit: unit, Version: d.tool.Version, ScanDate: cmp.Or(date, "1970-01-01"), Servers: d.inventory.MCPServers, Publish: publish,
		Tools: tools,
	})
	if err != nil {
		return "", fmt.Errorf("%w: pdf: %w", ErrInvalid, err)
	}

	return string(policy), nil
}

func pdfNotAssessed(d tableData, res schema.Result, asi string) obj {
	rows, unread := [][]string{}, [][]string{}
	for _, na := range res.NotAssessed {
		reason := text(na.Reason)
		if na.Detail != "" {
			reason += ": " + text(na.Detail)
		}
		rows = append(rows, []string{text(na.RuleID), text(na.ASI), text(na.Unit), text(na.Path), reason})
	}
	for _, dg := range res.Diagnostics {
		if dg.Class == "error" {
			unread = append(unread, []string{text(cmp.Or(dg.Path, dg.Unit)), text(dg.Code), text(dg.Message)})
		}
	}

	return obj{
		"fixed": []string{
			"Runtime behaviour: what agents do when they run, which tools they call and with which arguments.",
			"Model provider settings: accounts, data retention and model configuration at the provider.",
			"Network exposure: which hosts agents and MCP servers can reach.",
			"Tool descriptions of MCP servers, unless introspection ran.",
		},
		"asi": asi, "scopes": notScanned(d.run), "rows": rows, "unread": unread,
	}
}

func pdfLimits() []string {
	out := []string{
		"This assessment describes the configuration at one point in time; later changes are not covered.",
		"The findings depend on the files provided to the scan; a repository or machine that was not scanned is not covered.",
	}
	for _, line := range strings.Split(strings.TrimSpace(limitsText), "\n") {
		out = append(out, strings.TrimPrefix(line, "- "))
	}

	return out
}

// pdfRulesVersion is the rules version with its number of rules between before and after. A merged
// result whose inputs used different rules versions keeps only the first in tool and all of them in
// run.flags (scan-engine §6.6): every version is named, without a number of rules, which is not
// recorded per version.
func pdfRulesVersion(d tableData, before, after string) string {
	versions := []string{d.tool.RulesVersion}
	for _, f := range d.run.Flags {
		if merged, ok := strings.CutPrefix(f, "merged_rules_versions="); ok {
			versions = append(versions, strings.Split(merged, ",")...)
		}
	}
	slices.Sort(versions)
	if versions = slices.Compact(versions); len(versions) > 1 {
		return texts(versions) + " (the merged results used different rules versions)"
	}

	return text(d.tool.RulesVersion) + before + strconv.Itoa(d.tool.RulesCount) + after
}

// pdfRules lists the rules the coverage names or that reported a finding, with every version that a
// finding records: the inputs of a merged result can have run different versions of one rule.
func pdfRules(d tableData, res schema.Result) obj {
	versions := map[string][]int{}
	add := func(f schema.Finding) {
		if !slices.Contains(versions[f.RuleID], f.RuleVersion) {
			versions[f.RuleID] = append(versions[f.RuleID], f.RuleVersion)
		}
	}
	for _, f := range res.Findings {
		add(f)
	}
	for _, s := range res.Suppressed {
		add(s.Finding)
	}
	for _, e := range d.coverage {
		for _, r := range e.Rules {
			versions[r] = append([]int{}, versions[r]...) // listed, also without a finding
		}
	}
	rows := [][]string{}
	for _, id := range slices.Sorted(mapKeys(versions)) {
		slices.Sort(versions[id])
		vs := []string{}
		for _, v := range versions[id] {
			vs = append(vs, strconv.Itoa(v))
		}
		rows = append(rows, []string{text(id), cmp.Or(strings.Join(vs, ", "), "not recorded")})
	}

	return obj{"rows": rows, "note": "Rules version " + pdfRulesVersion(d, " with ", " rules") + ". The table lists the " +
		"rules that the coverage of the result names or that reported a finding; a rule version is recorded only with a finding."}
}

func pdfSuppressed(res schema.Result, baselined int) obj {
	rows := [][]string{}
	for _, s := range res.Suppressed {
		rows = append(rows, []string{
			text(s.Finding.RuleID), pdfWhere(s.Finding.Unit, s.Finding.Location), text(s.Suppression.Reason),
			cmp.Or(text(s.Suppression.Expires), "none"),
		})
	}

	return obj{"rows": rows, "baselined": plural(baselined, "finding is", "findings are") + " baselined."}
}
