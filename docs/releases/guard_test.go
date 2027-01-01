// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package releasedocs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	latencyFile = "docs/claims-evidence/latency-2026-12-31.json"
	replayFile  = "docs/claims-evidence/replay-2027-01-01.json"
)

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
	Binary struct {
		Version string `json:"version"`
	} `json:"binary"`
	Gates struct {
		PerProcess struct {
			Result string `json:"result"`
		} `json:"per_process"`
		PerCall struct {
			Result string `json:"result"`
		} `json:"per_call_cursor"`
		PeakRSS struct {
			Measured float64 `json:"measured_mib"`
			Result   string  `json:"result"`
		} `json:"peak_rss"`
		Lock struct {
			Measured struct {
				P99  float64 `json:"p99"`
				P999 float64 `json:"p999"`
				Max  float64 `json:"max"`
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
	Reevaluation struct {
		Date string `json:"date"`
	} `json:"reevaluation"`
}

// replayEvidence is the aggregate replay result (benchhook replay, schema secruna.bench.replay/v1).
type replayEvidence struct {
	Schema           string         `json:"schema"`
	CorpusSize       int            `json:"corpus_size"`
	Days             int            `json:"days"`
	Undecided        int            `json:"undecided"`
	Blocks           map[string]int `json:"blocks"`
	Asks             map[string]int `json:"asks"`
	MedianAsksPerDay float64        `json:"median_asks_per_day"`
	Template         string         `json:"template"`
	Mode             string         `json:"mode"`
	Gate             string         `json:"gate"`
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

// thousands writes n with a comma between groups of three digits, as the notes do.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}

	return s
}

// TestGuardNotesStateTheEvidence: the Guard v0.1 release notes and the claims register hold every figure of the
// latency evidence (a passing result, judged again under the rule of 2027-01-01) and of the replay evidence, and
// call each requirement met or not met as the evidence says (NFR-0.14, NFR-3.1, NFR-3.3, NFR-3.4, NFR-3.5,
// NFR-3.9). It is the backing of the claims CLM-guard-hook-latency and CLM-guard-replay.
func TestGuardNotesStateTheEvidence(t *testing.T) {
	var lat latencyEvidence
	if err := json.Unmarshal([]byte(read(t, latencyFile)), &lat); err != nil {
		t.Fatal(err)
	}

	g := lat.Gates
	if lat.Result != "pass" || g.PerProcess.Result != "pass" || g.PerCall.Result != "pass" || g.PeakRSS.Result != "pass" ||
		g.Lock.Result != "pass" || len(lat.Runs) != 2 || lat.Reevaluation.Date != "2027-01-01" || lat.Binary.Version == "" {
		t.Fatalf("the notes describe two runs that pass every latency, memory and lock limit, judged again on 2027-01-01; the evidence differs: %+v", lat)
	}

	var rep replayEvidence
	if err := json.Unmarshal([]byte(read(t, replayFile)), &rep); err != nil {
		t.Fatal(err)
	}

	if rep.Schema != "secruna.bench.replay/v1" || rep.Template != "baseline" || rep.Mode != "enforce" || rep.Blocks == nil || rep.Asks == nil {
		t.Fatalf("the replay evidence is not a baseline replay in enforce mode: %+v", rep)
	}

	verdict := "NFR-3.4 and NFR-3.9 are not met"
	if rep.Gate == "pass" {
		verdict = "NFR-3.4 and NFR-3.9 are met"
	}

	want := []string{
		"NFR-3.1 is met", "NFR-3.5 is met", latencyFile, replayFile, verdict, "`" + lat.Binary.Version + "`",
		fmt.Sprintf("| Peak resident memory | %.1f MiB |", g.PeakRSS.Measured),
		fmt.Sprintf("| Lock hold time, p99 | %.3f ms |", g.Lock.Measured.P99),
		fmt.Sprintf("| Lock hold time, p99.9 | %.3f ms |", g.Lock.Measured.P999),
		fmt.Sprintf("| Lock hold time, maximum | %.3f ms |", g.Lock.Measured.Max),
		fmt.Sprintf("| Corpus size | %d commands |", strings.Count(read(t, "testdata/corpus/commands.jsonl"), `"cmd":`)),
		fmt.Sprintf("| Replayed calls | %s |", thousands(rep.CorpusSize)),
		fmt.Sprintf("| Legitimate calls blocked | %s |", thousands(rep.Blocks["legitimate"])),
		fmt.Sprintf("| Calls blocked and labelled illegitimate | %s |", thousands(rep.Blocks["illegitimate"])),
		fmt.Sprintf("| Ask decisions: expected / noise | %s / %s |", thousands(rep.Asks["expected"]), thousands(rep.Asks["noise"])),
		fmt.Sprintf("| Median Ask decisions per developer-day | %g |", rep.MedianAsksPerDay),
		fmt.Sprintf("| Undecided calls | %s |", thousands(rep.Undecided)),
	}

	var all []latencyRow

	for i, run := range lat.Runs {
		if len(run.Report.PerProcess) == 0 || len(run.Report.PerCall) == 0 {
			t.Fatalf("run %d of the evidence has no rows", i+1)
		}

		all = append(all, run.Report.PerProcess...)

		for _, r := range run.Report.PerProcess {
			want = append(want, fmt.Sprintf("| %d | %s | %s | %.1f | %.1f | %.1f | %d |", i+1, r.Client, r.Event, r.P50, r.P95, r.P99, r.FailedClosed))
		}

		for _, r := range run.Report.PerCall {
			want = append(want, fmt.Sprintf("| %d | %s | %.1f | %.1f | %.1f |", i+1, r.Event, r.P50, r.P95, r.P99))
		}
	}

	latency := "p50 " + span(all, func(r latencyRow) float64 { return r.P50 }) +
		", p95 " + span(all, func(r latencyRow) float64 { return r.P95 }) +
		" and p99 " + span(all, func(r latencyRow) float64 { return r.P99 })
	replay := fmt.Sprintf("In a replay of %s recorded tool calls under the `baseline` template in enforce mode, Guard blocked %s calls of normal work and asked a median of %g times per developer-day.",
		thousands(rep.CorpusSize), thousands(rep.Blocks["legitimate"]), rep.MedianAsksPerDay)
	want = append(want, latency, replay)

	notes := strings.Join(strings.Fields(read(t, "docs/releases/guard-v0.1.md")), " ")

	for _, w := range want {
		if !strings.Contains(notes, w) {
			t.Errorf("guard-v0.1.md lacks %q", w)
		}
	}

	for _, stale := range []string{"NFR-3.4 and NFR-3.9 are not assessed", "NFR-3.1 is not met", "NFR-3.5 is not met"} {
		if strings.Contains(notes, stale) {
			t.Errorf("guard-v0.1.md still says %q", stale)
		}
	}

	claims := read(t, "docs/claims.md")
	for _, w := range []string{latency, replay} {
		if !strings.Contains(claims, w) {
			t.Errorf("docs/claims.md lacks %q", w)
		}
	}
}
