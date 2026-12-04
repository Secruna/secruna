// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"slices"
	"strings"
)

const (
	contextLines = 3
	// maxDiffCells bounds the LCS table; larger inputs diff as a whole.
	maxDiffCells = 1 << 22
)

type edit struct {
	kind byte // ' ', '-' or '+'
	text string
}

// unifiedDiff renders the difference of a and b with three context lines,
// at most maxDiffLines lines of hunks. It follows the diff of
// internal/guard/apply (unexported there).
func unifiedDiff(nameA, nameB string, a, b []byte) string {
	es := editScript(slices.Collect(strings.Lines(string(a))), slices.Collect(strings.Lines(string(b))))
	show := make([]bool, len(es))
	for i, e := range es {
		for j := max(0, i-contextLines); e.kind != ' ' && j <= min(len(es)-1, i+contextLines); j++ {
			show[j] = true
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", nameA, nameB)
	lines := 0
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
			fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", aAt, na, bAt, nb)
			for _, e := range es[i:j] {
				if lines++; lines > maxDiffLines {
					out.WriteString("… diff truncated\n")
					return out.String()
				}
				out.WriteString(string(e.kind) + strings.TrimSuffix(e.text, "\n") + "\n")
			}
		}
		i, aAt, bAt = j, aAt+na, bAt+nb
	}
	return out.String()
}

// editScript is a longest-common-subsequence edit script of x into y.
func editScript(x, y []string) []edit {
	var es []edit
	if len(x)*len(y) > maxDiffCells {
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
		case i < len(x) && (j == len(y) || lcs[(i+1)*w+j] >= lcs[i*w+j+1]):
			es = append(es, edit{'-', x[i]})
			i++
		default:
			es = append(es, edit{'+', y[j]})
			j++
		}
	}
	return es
}
