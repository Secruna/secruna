// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/scan/rules"
)

// runCount is the number of executions per case (scan-engine.md §11.3).
const runCount = 5

// runTimeout bounds one execution: a hung scan fails, it does not pass.
const runTimeout = 2 * time.Minute

// benchRepoFiles is the number of files a complete scan of bench-10k
// examines (tools/gen/benchrepo); a partial tree or a scan that skips files
// is not the measured case.
const benchRepoFiles = 10000

// maxReportBytes bounds the JSON report read from one scan run.
const maxReportBytes = 64 << 20

func main() { os.Exit(runMain(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

// runMain parses the flags, reads the benchmark output and the baseline,
// measures the binary and evaluates. Exit 0 pass, 1 fail, 2 usage.
func runMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "negctl" {
		return runNegctl(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	prof := fs.String("profile", "", "ci or m1")
	binary := fs.String("binary", "", "the secruna binary")
	repo := fs.String("repo", "", "the bench-10k tree")
	home := fs.String("home", "", "the bench-user home")
	benchPath := fs.String("bench", "", "go test -bench output of BenchmarkScan10k")
	basePath := fs.String("baseline", "", "the stored baseline of this platform")
	bombYAML := fs.String("bomb-yaml", bombYAMLDir, "the committed YAML parser bombs")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *binary == "" || *repo == "" || *home == "" || *benchPath == "" || *basePath == "" {
		_, _ = fmt.Fprintln(stderr, "usage: bench --profile ci|m1 --binary FILE --repo DIR --home DIR --bench FILE --baseline FILE [--bomb-yaml DIR]")
		return 2
	}
	p, ok := profiles()[*prof]
	if !ok {
		_, _ = fmt.Fprintln(stderr, "bench: --profile is ci or m1")
		return 2
	}

	cur, err := readBench(*benchPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bench-scan: FAIL: the benchmark output: %v\n", err)
		return 1
	}
	// An unreadable baseline has no stage: every stage fails as absent from
	// it, after the measurement is printed for the owner to record.
	platform := platformOf()
	base, err := readBench(*basePath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bench-scan: the baseline %s: %v; the regression is not assessed (record it as bench/README.md says)\n", *basePath, err)
		base = benchFile{goos: runtime.GOOS, goarch: runtime.GOARCH}
	}

	// A run that is fast because it did not scan is no pass: every scan must
	// report a complete run with every built-in rule, and bench-10k all its files.
	var cat rules.Catalogue
	all, err := cat.Rules()
	if err != nil || len(all) == 0 {
		_, _ = fmt.Fprintln(stderr, "bench-scan: FAIL: the built-in rules cannot be counted")
		return 1
	}

	bombDir, err := os.MkdirTemp("", "secruna-bench-bomb-")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "bench-scan: FAIL: no temporary directory for the parser bombs")
		return 1
	}
	defer func() { _ = os.RemoveAll(bombDir) }()
	tree, err := writeBombs(bombDir, *bombYAML)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "bench-scan: FAIL: %v\n", err)
		return 1
	}

	// The scans see only the fixture home: no host configuration is read.
	env := []string{"HOME=" + *home}
	var m measured
	for _, c := range []struct {
		dst   *[]run
		argv  []string
		check func([]byte) error
	}{
		{&m.version, []string{*binary, "--version"}, nil},
		{
			&m.user,
			[]string{*binary, "scan", "--scope", "user", "--format", "json", "--fail-on", "none", "--quiet"},
			func(b []byte) error { return checkReport(b, len(all), 0) },
		},
		{
			&m.repo,
			[]string{*binary, "scan", *repo, "--scope", "repo", "--format", "json", "--fail-on", "none", "--quiet"},
			func(b []byte) error { return checkReport(b, len(all), benchRepoFiles) },
		},
		{
			&m.bomb,
			[]string{*binary, "scan", bombDir, "--scope", "repo", "--format", "json", "--fail-on", "none", "--quiet"},
			func(b []byte) error { return checkBombReport(b, len(all), tree) },
		},
	} {
		if *c.dst, err = measureRuns(ctx, c.argv, env, runCount, c.check); err != nil {
			_, _ = fmt.Fprintf(stderr, "bench-scan: FAIL: %s: %v\n", strings.Join(c.argv, " "), err)
			return 1
		}
	}

	if fails := evaluate(stdout, p, platform, m, cur, base); len(fails) > 0 {
		return 1
	}
	return 0
}

// readBench reads and parses a benchmark output or baseline file.
func readBench(path string) (benchFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return benchFile{}, errors.New("cannot be read")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBenchBytes+1))
	if err != nil {
		return benchFile{}, errors.New("cannot be read")
	}
	return parseBench(data)
}

// measureRuns executes argv n times with env and returns the wall time and
// peak RSS of each run. A run that does not exit 0, or whose standard output
// check (when not nil) refuses, is an error.
func measureRuns(ctx context.Context, argv, env []string, n int, check func([]byte) error) ([]run, error) {
	out := make([]run, 0, n)
	for i := range n {
		rctx, cancel := context.WithTimeout(ctx, runTimeout)
		cmd := exec.CommandContext(rctx, argv[0], argv[1:]...)
		var stdout cappedBuffer
		cmd.Env, cmd.Stdout, cmd.Stderr = env, io.Discard, io.Discard
		if check != nil {
			cmd.Stdout = &stdout
		}
		start := time.Now()
		err := cmd.Run()
		wall := time.Since(start)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("run %d did not exit 0", i+1)
		}
		if check != nil {
			if stdout.over {
				return nil, fmt.Errorf("run %d: the report is larger than %d MiB", i+1, maxReportBytes>>20)
			}
			if err := check(stdout.buf.Bytes()); err != nil {
				return nil, fmt.Errorf("run %d: %w", i+1, err)
			}
		}
		rss, err := peakRSS(cmd.ProcessState)
		if err != nil {
			return nil, err
		}
		out = append(out, run{wall: wall, rss: rss})
	}
	return out, nil
}

// cappedBuffer keeps up to maxReportBytes and records an overflow.
type cappedBuffer struct {
	buf  bytes.Buffer
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.over || c.buf.Len()+len(p) > maxReportBytes {
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

// checkReport accepts a JSON scan report only when the run is complete, it
// loaded rulesCount rules and examined files: exactly wantFiles, or at least
// one when wantFiles is 0. An absent member is a refusal. Errors never echo
// the report.
func checkReport(data []byte, rulesCount, wantFiles int) error {
	var r struct {
		Tool struct {
			RulesCount *int `json:"rules_count"`
		} `json:"tool"`
		Run struct {
			Complete      *bool `json:"complete"`
			FilesExamined *int  `json:"files_examined"`
		} `json:"run"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return errors.New("the scan report is not JSON")
	}
	switch {
	case r.Run.Complete == nil || !*r.Run.Complete:
		return errors.New("the scan is not complete")
	case r.Tool.RulesCount == nil || *r.Tool.RulesCount != rulesCount:
		return fmt.Errorf("the scan did not load the %d built-in rules", rulesCount)
	case r.Run.FilesExamined == nil || *r.Run.FilesExamined < 1:
		return errors.New("the scan examined no file")
	case wantFiles > 0 && *r.Run.FilesExamined != wantFiles:
		return fmt.Errorf("the scan examined %d files, not %d", *r.Run.FilesExamined, wantFiles)
	}
	return nil
}
