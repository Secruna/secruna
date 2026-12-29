// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"fmt"
	"slices"
	"strings"
)

const (
	maxDiffCells = 4 << 20 // bound of the line comparison; a larger pair is one hunk replacing every line
	contextLines = 3       // context of the unified diff (§11.1 step 5)
)

// dryRun is the --dry-run output: per file a unified diff whose lines all pass the display redactor (R7), then the compile report.
func dryRun(plans []InstallPlan, ops []*op, redact func(string) string) string {
	var b strings.Builder
	for _, o := range ops {
		b.WriteString(summary(plans, []*op{o}))
		if o.exists && o.mode != o.writeMode() {
			fmt.Fprintf(&b, "old mode 100%03o\nnew mode 100%03o\n", o.mode, o.writeMode())
		}
		if !o.exists || string(o.orig) != string(o.next) {
			b.WriteString(unifiedDiff(o.plan.Path, o.orig, o.next, redact))
		}
	}
	return b.String() + compileReport(plans) + "Nothing written (dry run). Run without --dry-run to apply.\n"
}

type edit struct {
	kind byte // ' ', '-' or '+'
	text string
}

// unifiedDiff renders the difference of a and b with three context lines.
func unifiedDiff(name string, a, b []byte, redact func(string) string) string {
	es := editScript(slices.Collect(strings.Lines(string(a))), slices.Collect(strings.Lines(string(b)))) // lines keep their "\n"
	show := make([]bool, len(es))
	for i, e := range es {
		for j := max(0, i-contextLines); e.kind != ' ' && j <= min(len(es)-1, i+contextLines); j++ {
			show[j] = true
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", name, name)
	for i, aAt, bAt := 0, 1, 1; i < len(es); {
		j, na, nb := i, 0, 0
		for ; j < len(es) && show[j] == show[i]; j++ {
			if es[j].kind != '+' {
				na++
			}
			if es[j].kind != '-' {
				nb++
			}
		}
		if show[i] {
			aStart, bStart := aAt, bAt
			if na == 0 {
				aStart--
			}
			if nb == 0 {
				bStart--
			}
			fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", aStart, na, bStart, nb)
			for _, e := range es[i:j] {
				out.WriteString(string(e.kind) + redact(strings.TrimSuffix(e.text, "\n")) + "\n")
			}
		}
		i, aAt, bAt = j, aAt+na, bAt+nb
	}
	return out.String()
}

// editScript is a longest-common-subsequence edit script of x into y.
func editScript(x, y []string) []edit {
	var es []edit
	if len(x)+1 > maxDiffCells/(len(y)+1) {
		for _, l := range x {
			es = append(es, edit{'-', l})
		}
		for _, l := range y {
			es = append(es, edit{'+', l})
		}
		return es
	}
	w := len(y) + 1
	lcs := make([]int32, (len(x)+1)*w) // lcs[i*w+j]: length of the LCS of x[i:] and y[j:]
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i*w+j] = lcs[(i+1)*w+j+1] + 1
			} else {
				lcs[i*w+j] = max(lcs[(i+1)*w+j], lcs[i*w+j+1])
			}
		}
	}
	for i, j := 0, 0; i < len(x) || j < len(y); {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			es = append(es, edit{' ', x[i]})
			i, j = i+1, j+1
		case j < len(y) && (i == len(x) || lcs[i*w+j+1] >= lcs[(i+1)*w+j]):
			es = append(es, edit{'+', y[j]})
			j++
		default:
			es = append(es, edit{'-', x[i]})
			i++
		}
	}
	return es
}
