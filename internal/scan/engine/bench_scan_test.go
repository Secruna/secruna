// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"flag"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/scan/discover"
	"github.com/secruna/secruna/internal/scan/discover/gitindex"
	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/internal/scan/report"
	"github.com/secruna/secruna/internal/scan/rules"
	"github.com/secruna/secruna/pkg/mcpid"
)

// BenchmarkScan10k times the stages of one repository unit over bench-10k
// with every built-in rule (scan-engine §11.2, §11.3): walk, git index,
// parse and model, rules, report. It reports the median of the iterations
// per stage in seconds (unit "<stage>-s"; of shortStageSamples times per
// iteration for the stages of a few milliseconds, git index and report), which tools/repo-checks/bench
// compares with the stage budget and the stored baseline (NFR-0.5). The
// stages are the steps of scanUnit; a change there must be mirrored here.
// Each iteration then times the shipped Scan over the same tree (unit
// "engine-s"): the gate fails when it is well above the timed stages walk to
// rules, so a step added to the pipeline outside the copy is not missed, and
// the benchmark fails when Scan and the copy disagree on what they examined.
// The bench-10k tree of tools/gen/benchrepo is the first argument after
// -args, which the other test binaries of ./internal/scan/... ignore.
// Without the fixture the benchmark fails: no fixture is no measurement.
// An optional second argument, a duration, sleeps that long inside the walk
// stage of every iteration: the slowed run of the gate's negative control
// (tools/repo-checks/bench/run.sh negctl), which must fail stage walk.
func BenchmarkScan10k(b *testing.B) {
	// One sample per iteration of a stage this short moves by more than the
	// 20 % that the gate allows between two runs of the same code.
	const shortStageSamples = 9

	dir := flag.Arg(0)
	if dir == "" {
		b.Fatal("no fixture: pass the bench-10k tree of tools/gen/benchrepo after -args")
	}
	var walkDelay time.Duration
	if s := flag.Arg(1); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 || d > time.Minute {
			b.Fatal("the walk delay after the fixture is not a duration between 0 and 1m")
		}
		walkDelay = d
	}
	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	u, err := ResolveUnit(ctx, dir)
	if err != nil {
		b.Fatal(err)
	}

	stages := []string{"walk", "git-index", "parse-model", "rules", "report", "engine"}
	times := map[string][]time.Duration{}
	for b.Loop() {
		mark := time.Now()
		lap := func(stage string) {
			now := time.Now()
			times[stage] = append(times[stage], now.Sub(mark))
			mark = now
		}

		parsers := newPool()
		res := Result{Complete: true}
		kinds := map[string]bool{}

		var idx gitindex.Index
		for range shortStageSamples {
			idx = gitindex.LoadFile(ctx, u.Root, "")
			if idx.State != gitindex.StateRead {
				b.Fatalf("the git index of the fixture is %v", idx.State)
			}
			lap("git-index")
		}

		var patterns []discover.Pattern
		rowOf := map[string]discover.Row{}
		for _, r := range discover.Table() {
			if r.Base != discover.BaseRepo || r.NotRead != "" {
				continue
			}
			for _, p := range discover.RepoPatterns([]discover.Row{r}) {
				if _, dup := rowOf[p.Client+"\x00"+p.Path]; !dup {
					patterns, rowOf[p.Client+"\x00"+p.Path] = append(patterns, p), r
				}
			}
		}
		w, err := discover.NewWalker(discover.WalkConfig{Patterns: patterns, Tracked: idx.Tracked})
		if err != nil {
			b.Fatal(err)
		}
		wr, err := w.WalkWithLinks(ctx, u)
		if err != nil {
			b.Fatal(err)
		}
		addWalk(&res, u.ID, wr)
		time.Sleep(walkDelay)
		lap("walk")

		files, err := withDiscoveryRows(wr.Files, rowOf)
		if err != nil {
			b.Fatal(err)
		}
		root, err := os.OpenRoot(u.Root)
		if err != nil {
			b.Fatal(err)
		}
		ui := parse.UnitInput{ID: u.ID, Kind: "repository", OS: runtime.GOOS, Mode: "local", Environment: environment(), Tracked: idx.Tracked}
		ui.CodeownersFile, ui.Codeowners = codeowners(files)
		ru, err := modelUnit(ctx, ui, files, mcpid.Context{Workspace: u.Root}, parse.TrustEnv{}, readUnder(root), &res, parsers)
		_ = root.Close()
		if err != nil {
			b.Fatal(err)
		}
		ru.Workspace, ru.Facts = u.Root, runFacts(Options{})
		ru.Facts.Inputs = append(ru.Facts.Inputs, "git_index")
		if ui.Codeowners != nil {
			ru.Facts.Inputs = append(ru.Facts.Inputs, "codeowners")
		}
		applyVersions(ru.Nodes, nil)
		lap("parse-model")

		if err := runRules(ctx, all, ru, "repo", &res, kinds, parsers); err != nil {
			b.Fatal(err)
		}
		parsers.close()
		lap("rules")

		in := report.Input{
			Tool: report.Tool{
				Version: "0.0.0", RulesVersion: "2026.11", RulesCount: len(all),
				Feed: report.Feed{Version: 1, PublishedAt: "2026-11-01T00:00:00.000Z", Source: "embedded"},
			},
			Run:         report.Run{Scope: "repo", Mode: "local", Deterministic: true, Complete: res.Complete, IncompleteReason: res.IncompleteReason, FailOn: "none"},
			Findings:    res.Findings,
			Diagnostics: res.Diagnostics,
			NotAssessed: res.NotAssessed,
			Paths:       report.PathMap{Units: []report.UnitRoot{{ID: u.ID, Root: u.Root}}},
		}
		for _, uu := range res.Units {
			in.Units = append(in.Units, report.Unit{ID: uu.ID, Kind: "repository", FilesExamined: uu.FilesExamined})
			in.Run.FilesExamined += uu.FilesExamined
		}
		for range shortStageSamples {
			out, err := report.Assemble(in)
			if err != nil {
				b.Fatal(err)
			}
			if out, err = report.Finish(out, report.RunFacts{Deterministic: true}); err != nil {
				b.Fatal(err)
			}
			if _, err := report.RenderJSON(out); err != nil {
				b.Fatal(err)
			}
			lap("report")
		}

		start := time.Now()
		er, err := Scan(ctx, Options{Paths: []string{dir}, Scope: "repo", Rules: all})
		times["engine"] = append(times["engine"], time.Since(start))
		if err != nil {
			b.Fatal(err)
		}
		if got, want := examined(er), examined(res); got != want || !er.Complete || len(er.Findings) != len(res.Findings) {
			b.Fatalf("Scan and the timed stages differ: files %d and %d, complete %t, findings %d and %d",
				got, want, er.Complete, len(er.Findings), len(res.Findings))
		}
	}

	for _, s := range stages {
		d := slices.Clone(times[s])
		slices.Sort(d)
		b.ReportMetric(d[len(d)/2].Seconds(), s+"-s")
	}
}

// examined is the number of files examined over every unit of r.
func examined(r Result) int {
	n := 0
	for _, u := range r.Units {
		n += u.FilesExamined
	}
	return n
}
