// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package releasedocs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const latencyFile = "docs/claims-evidence/latency-2026-12-28.json"

// latencyRow is one client and event of the latency evidence.
type latencyRow struct {
	Client       string  `json:"client"`
	Event        string  `json:"event"`
	P50          float64 `json:"p50_ms"`
	P95          float64 `json:"p95_ms"`
	P99          float64 `json:"p99_ms"`
	FailedClosed int     `json:"failed_closed"`
}

type latencyEvidence struct {
	Result string `json:"result"`
	Gates  struct {
		PeakRSS struct {
			Measured float64 `json:"measured_mib"`
			Result   string  `json:"result"`
		} `json:"peak_rss"`
		Lock struct {
			Measured struct {
				P99 float64 `json:"p99"`
				Max float64 `json:"max"`
			} `json:"measured_ms"`
			Result string `json:"result"`
		} `json:"concurrency_lock_hold"`
	} `json:"gates"`
	Runs []struct {
		Report struct {
			PerProcess []latencyRow `json:"per_process"`
			PerCall    []latencyRow `json:"per_call"`
		} `json:"report"`
	} `json:"latency_runs"`
}

func read(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(filepath.Join("../..", name))
	if err != nil {
		t.Fatal(err)
	}

	return string(content)
}

// span is the smallest and the largest figure, in whole milliseconds.
func span(rows []latencyRow, figure func(latencyRow) float64) string {
	values := make([]float64, 0, len(rows))
	for _, r := range rows {
		values = append(values, figure(r))
	}

	return fmt.Sprintf("%.0f to %.0f ms", slices.Min(values), slices.Max(values))
}

// TestGuardNotesStateTheEvidence: the Guard v0.1 release notes hold every
// figure of the latency evidence file and call the missed budgets missed, state
// the size of the command corpus, and call the replay not assessed as long as
// no replay evidence exists (NFR-0.14, NFR-3.1, NFR-3.3, NFR-3.4, NFR-3.9).
func TestGuardNotesStateTheEvidence(t *testing.T) {
	var evidence latencyEvidence
	if err := json.Unmarshal([]byte(read(t, latencyFile)), &evidence); err != nil {
		t.Fatal(err)
	}

	gates := evidence.Gates
	if evidence.Result != "fail" || gates.Lock.Result != "fail" || gates.PeakRSS.Result != "pass" || len(evidence.Runs) != 2 {
		t.Fatalf("the notes describe two runs, missed latency and lock budgets and a met memory budget; the evidence differs: %+v", evidence)
	}

	want := []string{
		"NFR-3.1 is not met", "NFR-3.5 is not met", latencyFile,
		fmt.Sprintf("| Peak resident memory | %.1f MiB |", gates.PeakRSS.Measured),
		fmt.Sprintf("| Lock hold time, p99 | %.1f ms |", gates.Lock.Measured.P99),
		fmt.Sprintf("| Lock hold time, maximum | %.1f ms |", gates.Lock.Measured.Max),
		fmt.Sprintf("| Corpus size | %d commands |", strings.Count(read(t, "testdata/corpus/commands.jsonl"), `"cmd":`)),
	}

	for i, run := range evidence.Runs {
		if len(run.Report.PerProcess) == 0 || len(run.Report.PerCall) == 0 {
			t.Fatalf("run %d of the evidence has no rows", i+1)
		}

		for _, r := range run.Report.PerProcess {
			want = append(want, fmt.Sprintf("| %d | %s | %s | %.1f | %.1f | %.1f | %d |", i+1, r.Client, r.Event, r.P50, r.P95, r.P99, r.FailedClosed))
		}

		for _, r := range run.Report.PerCall {
			want = append(want, fmt.Sprintf("| %d | %s | %.1f | %.1f | %.1f |", i+1, r.Event, r.P50, r.P95, r.P99))
		}
	}

	second := evidence.Runs[1].Report.PerProcess
	figures := "p50 " + span(second, func(r latencyRow) float64 { return r.P50 }) +
		", p95 " + span(second, func(r latencyRow) float64 { return r.P95 }) +
		" and p99 " + span(second, func(r latencyRow) float64 { return r.P99 })
	want = append(want, figures)

	replays, err := filepath.Glob("../../docs/claims-evidence/replay-*.json")
	if err != nil {
		t.Fatal(err)
	}

	if len(replays) == 0 {
		want = append(want, "NFR-3.4 and NFR-3.9 are not assessed")
	} else {
		want = append(want, "docs/claims-evidence/"+filepath.Base(replays[len(replays)-1]))
	}

	notes := strings.Join(strings.Fields(read(t, "docs/releases/guard-v0.1.md")), " ")

	for _, w := range want {
		if !strings.Contains(notes, w) {
			t.Errorf("guard-v0.1.md lacks %q", w)
		}
	}

	if !strings.Contains(read(t, "docs/claims.md"), figures) {
		t.Errorf("docs/claims.md lacks %q", figures)
	}
}
