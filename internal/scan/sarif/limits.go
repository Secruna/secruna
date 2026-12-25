// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"slices"

	"github.com/secruna/secruna/pkg/schema"
)

// The GitHub code-scanning limits enforced before writing (scan-engine
// §6.1): GitHub keeps the top 5,000 results of a run and refuses a file over
// 10 MB after gzip.
const (
	maxResults   = 5000
	maxGzipBytes = 10 * 1024 * 1024
)

// CodeTruncated is the code of the warning that results were dropped from a
// run because it held more than 5,000.
const CodeTruncated = "sarif_truncated"

// ErrTooLarge is returned when a SARIF file is over 10 MB after gzip; it is a
// write error (exit 3).
var ErrTooLarge = errors.New("sarif: file over 10 MB after gzip; use --sarif-split DIR")

// ErrUnitTooLarge is returned instead of ErrTooLarge when the file already
// holds one run only because of Split, so splitting cannot make it smaller.
var ErrUnitTooLarge = errors.New("sarif: file of one unit over 10 MB after gzip")

// severityOrder ranks the severities, most severe first.
var severityOrder = []string{"critical", "high", "medium", "low", "info"} //nolint:gochecknoglobals // read-only table of scan-engine §6.1

// truncate keeps the 5,000 most severe items of a run in their input order and
// returns how many it dropped. Within one severity the later items go first.
// An unknown severity ranks above critical, so it is kept and refused later.
func truncate(items []item) ([]item, int) {
	if len(items) <= maxResults {
		return items, 0
	}

	idx, rank := make([]int, len(items)), make([]int, len(items))
	for i, it := range items {
		idx[i], rank[i] = i, slices.Index(severityOrder, it.f.Severity)
	}

	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(rank[a], rank[b]) })

	keep := make([]bool, len(items))
	for _, i := range idx[:maxResults] {
		keep[i] = true
	}

	out := make([]item, 0, maxResults)

	for i, it := range items {
		if keep[i] {
			out = append(out, it)
		}
	}

	return out, len(items) - maxResults
}

// truncated is the sarif_truncated warning of a run. The message carries no
// value of the result; the unit is in its own field.
func truncated(unit string, dropped int) schema.Diagnostic {
	return schema.Diagnostic{
		Code: CodeTruncated, Class: "warning", Unit: unit,
		Message: fmt.Sprintf("%d results of the lowest severity were dropped from a SARIF run; GitHub code scanning keeps %d per run",
			dropped, maxResults),
	}
}

// countWriter counts the bytes written to it.
type countWriter int

func (c *countWriter) Write(p []byte) (int, error) {
	*c += countWriter(len(p))
	return len(p), nil
}

// checkSize compresses data with gzip at the default level, keeping only the
// count, and returns ErrTooLarge when the count is above limit.
func checkSize(data []byte, limit int) error {
	var n countWriter

	zw := gzip.NewWriter(&n)

	if _, err := zw.Write(data); err != nil {
		return fmt.Errorf("sarif: size estimate: %w", err)
	}

	if err := zw.Close(); err != nil {
		return fmt.Errorf("sarif: size estimate: %w", err)
	}

	if int(n) > limit {
		return ErrTooLarge
	}

	return nil
}
