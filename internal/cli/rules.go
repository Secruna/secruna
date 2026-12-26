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
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/spf13/cobra"
)

// newRules implements scan-engine §4.14 and UX §2.3 from embedded metadata.
func newRules(ctx context.Context, stdout, stderr io.Writer, code *int) *cobra.Command {
	var format string
	cmd := &cobra.Command{Use: "rules", Short: "Inspect the embedded rule catalogue", RunE: func(*cobra.Command, []string) error { return errUsage }}
	list := &cobra.Command{
		Use: "list [--format table|md|json]", Short: "List rule IDs, titles, targets, priorities, severities, confidence and ASI",
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) != 0 || !slices.Contains([]string{"table", "md", "json"}, format) {
				return errUsage
			}
			var cat rules.Catalogue
			set, err := cat.Rules()
			var out []byte
			if err == nil {
				out, err = renderRulesList(set, format)
			}
			*code = writeRules(ctx, stdout, stderr, out, err)
			return nil
		},
	}
	list.Flags().StringVar(&format, "format", "table", "output format: table, md or json")
	show := &cobra.Command{
		Use: "show <ID>", Short: "Explain a rule, its false positives, remediation and references",
		RunE: func(_ *cobra.Command, args []string) error {
			// Bound suggestion work and never echo arbitrary arguments in errors.
			if len(args) != 1 || len(args[0]) == 0 || len(args[0]) > 64 {
				return errUsage
			}
			var cat rules.Catalogue
			set, err := cat.Rules()
			if err != nil {
				*code = writeRules(ctx, stdout, stderr, nil, err)
				return nil
			}
			for _, r := range set {
				if r.ID == args[0] {
					out, err := renderRule(r)
					*code = writeRules(ctx, stdout, stderr, out, err)
					return nil
				}
			}
			return fmt.Errorf("%w: unknown rule ID. Nearest IDs: %s", errUsage, strings.Join(nearestRuleIDs(set, args[0]), ", "))
		},
	}
	cmd.AddCommand(list, show, newRulesTest(ctx, stdout, stderr, code))
	return cmd
}

func writeRules(ctx context.Context, stdout, stderr io.Writer, out []byte, err error) int {
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		var n int
		n, err = stdout.Write(out)
		if err == nil && n == len(out) {
			return ExitOK
		}
	}
	_, _ = fmt.Fprintln(stderr, "secruna rules: internal error: catalogue output failed")
	return ExitInternal
}

type ruleRow struct {
	ID              string   `json:"id"`
	Title           string   `json:"title"`
	Target          string   `json:"target"`
	Priority        string   `json:"priority"`
	DefaultSeverity string   `json:"default_severity"`
	Confidence      string   `json:"confidence"`
	ASI             []string `json:"asi"`
}

func renderRulesList(set []*rules.Rule, format string) ([]byte, error) {
	rows := make([]ruleRow, 0, len(set))
	for _, r := range set {
		rows = append(rows, ruleRow{r.ID, r.Title, r.Target, r.Priority, r.Severity.Default, r.Confidence, r.ASI})
	}
	var out bytes.Buffer
	if format == "json" {
		enc := json.NewEncoder(&out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rows); err != nil {
			return nil, fmt.Errorf("encode catalogue: %w", err)
		}
		return out.Bytes(), nil
	}
	headers := []string{"ID", "Title", "Target", "Priority", "Default severity", "Confidence", "ASI"}
	var lines [][]string
	lines = append(lines, headers)
	if format == "md" {
		lines = append(lines, []string{"---", "---", "---", "---", "---", "---", "---"})
	}
	for _, r := range rows {
		lines = append(lines, []string{r.ID, r.Title, r.Target, r.Priority, r.DefaultSeverity, r.Confidence, strings.Join(r.ASI, ", ")})
	}
	tab := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	for _, line := range lines {
		if format == "md" {
			for i, cell := range line {
				line[i] = strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ", "\r", " ").Replace(cell)
			}
			fmt.Fprintf(&out, "| %s |\n", strings.Join(line, " | "))
		} else {
			_, _ = fmt.Fprintln(tab, strings.Join(line, "\t"))
		}
	}
	if err := tab.Flush(); err != nil {
		return nil, fmt.Errorf("format catalogue: %w", err)
	}
	return out.Bytes(), nil
}

func renderRule(r *rules.Rule) ([]byte, error) {
	lists, err := ruleDataLists(r)
	if err != nil {
		return nil, err
	}
	asi := make([]string, 0, len(r.ASI))
	for _, id := range r.ASI {
		asi = append(asi, strings.TrimSpace(id+" "+asiNames[id]))
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s  %s\nTarget   %-10s Default severity  %s\nOWASP    %s\n", r.ID, r.Title, r.Target, ruleSeverity(r.Severity), strings.Join(asi, " · "))
	for _, section := range []struct{ name, text string }{
		{"What is checked", r.Description.Checks},
		{"Why it matters", r.Description.Rationale},
		{"False positives", r.Description.FalsePositives},
		{"Fix", r.Remediation},
	} {
		fmt.Fprintf(&out, "\n%s\n", section.name)
		writeWrapped(&out, section.text)
	}
	out.WriteString("\nReferences\n")
	for _, ref := range r.References {
		fmt.Fprintf(&out, "  %s (%s)\n  %s\n", ref.Title, ref.Kind, ref.URL)
	}
	if len(r.References) == 0 {
		out.WriteString("  none\n")
	}
	out.WriteString("\nData lists\n")
	for _, name := range lists {
		fmt.Fprintf(&out, "  %s\n", name)
	}
	if len(lists) == 0 {
		out.WriteString("  none\n")
	}
	if r.Match.Detector != "" {
		fmt.Fprintf(&out, "\nDetector\n  %s\n", r.Match.Detector)
	}
	return out.Bytes(), nil
}

// asiNames are the OWASP Agentic Top 10 names (scan-rules-catalogue
// §1.2) that ux §2.3 prints after each ASI id. An unknown id is printed
// alone.
var asiNames = map[string]string{ //nolint:gochecknoglobals // read-only name table of the catalogue
	"ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse", "ASI03": "Identity & Privilege Abuse",
	"ASI04": "Agentic Supply Chain Vulnerabilities", "ASI05": "Unexpected Code Execution",
	"ASI06": "Memory & Context Poisoning", "ASI07": "Insecure Inter-Agent Communication",
	"ASI08": "Cascading Failures", "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
}

// ruleSeverity is the default severity followed by the severity cases, as
// in ux §2.3: "critical (high when gate present)".
func ruleSeverity(s rules.Severity) string {
	var cases []string
	for _, c := range s.Cases {
		if c.Severity != "" {
			cases = append(cases, c.Severity+" when "+strings.ReplaceAll(c.ID, "-", " "))
		}
	}
	if len(cases) == 0 {
		return s.Default
	}
	return s.Default + " (" + strings.Join(cases, "; ") + ")"
}

// writeWrapped writes text as lines of at most 100 columns, each indented by
// two spaces; a word longer than a line (a URL) stands on its own line.
func writeWrapped(out *bytes.Buffer, text string) {
	const width = 100 - 2
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			fmt.Fprintf(out, "  %s\n", line)
			line = ""
		}
		line = strings.TrimPrefix(line+" "+word, " ")
	}
	if line == "" {
		line = "none"
	}
	fmt.Fprintf(out, "  %s\n", line)
}

// ruleDataLists finds the embedded data lists the rule names in any of its
// fields (in_list operands, severity cases, detector parameters and the
// description) and those its detector requires without the rule naming them.
// It never opens a list's source URL.
func ruleDataLists(r *rules.Rule) ([]string, error) {
	lists, err := rules.BuiltinDataLists()
	if err != nil {
		return nil, fmt.Errorf("load data lists: %w", err)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encode rule: %w", err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode rule: %w", err)
	}
	var names []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, value := range x {
				walk(value)
			}
		case []any:
			for _, value := range x {
				walk(value)
			}
		case string:
			// List names are lower-case identifiers; split on anything else.
			for _, word := range strings.FieldsFunc(x, func(c rune) bool {
				return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_'
			}) {
				if lists[word] != nil {
					names = append(names, word)
				}
			}
		}
	}
	walk(doc)
	required, err := detectorDataLists(r.Match)
	if err != nil {
		return nil, err
	}
	names = append(names, required...)
	slices.Sort(names)
	return slices.Compact(names), nil
}

// detectorDataLists returns the lists without which the detector of m
// refuses to load: CheckParams accepts the rule with every embedded list and
// rejects it when that one is absent. A match without a detector has none.
func detectorDataLists(m rules.Match) ([]string, error) {
	if m.Detector == "" {
		return nil, nil
	}
	var params map[string]any
	if len(m.Params) > 0 {
		if err := json.Unmarshal(m.Params, &params); err != nil {
			return nil, fmt.Errorf("decode detector params: %w", err)
		}
	}
	all := map[string][]string{}
	for _, name := range rules.BuiltinListNames() {
		all[name] = rules.BuiltinListValues(name)
	}
	check := func(lists map[string][]string) error {
		f, ok := rules.BuiltinDetectors().Registry(rules.NewDataLists(lists)).Detectors[m.Detector]
		if !ok {
			return errors.New("unknown detector")
		}
		return f(params)
	}
	if err := check(all); err != nil {
		return nil, fmt.Errorf("check detector: %w", err)
	}
	var names []string
	for _, name := range rules.BuiltinListNames() {
		rest := maps.Clone(all)
		delete(rest, name)
		if check(rest) != nil {
			names = append(names, name)
		}
	}
	return names, nil
}

func nearestRuleIDs(set []*rules.Rule, id string) []string {
	type candidate struct {
		id       string
		distance int
	}
	candidates := make([]candidate, 0, len(set))
	for _, r := range set {
		candidates = append(candidates, candidate{r.ID, ruleIDDistance(id, r.ID)})
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(a.distance, b.distance), strings.Compare(a.id, b.id))
	})
	ids := make([]string, 0, 3)
	for _, c := range candidates[:min(3, len(candidates))] {
		ids = append(ids, c.id)
	}
	return ids
}

// ruleIDDistance is byte-wise Levenshtein distance; catalogue IDs are ASCII.
func ruleIDDistance(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		diagonal := row[0]
		row[0] = i + 1
		for j := range len(b) {
			cost := 0
			if a[i] != b[j] {
				cost = 1
			}
			old := row[j+1]
			row[j+1] = min(row[j]+1, old+1, diagonal+cost)
			diagonal = old
		}
	}
	return row[len(b)]
}
