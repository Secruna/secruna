// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// runCount is the number of executions per case (scan-engine.md §11.3).
const runCount = 5

// runTimeout bounds one execution: a hung scan fails, it does not pass.
const runTimeout = 2 * time.Minute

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
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *binary == "" || *repo == "" || *home == "" || *benchPath == "" || *basePath == "" {
		_, _ = fmt.Fprintln(stderr, "usage: bench --profile ci|m1 --binary FILE --repo DIR --home DIR --bench FILE --baseline FILE")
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

	// The scans see only the fixture home: no host configuration is read.
	env := []string{"HOME=" + *home}
	var m measured
	for _, c := range []struct {
		dst  *[]run
		argv []string
	}{
		{&m.version, []string{*binary, "--version"}},
		{&m.user, []string{*binary, "scan", "--scope", "user", "--format", "json", "--fail-on", "none", "--quiet"}},
		{&m.repo, []string{*binary, "scan", *repo, "--scope", "repo", "--format", "json", "--fail-on", "none", "--quiet"}},
	} {
		if *c.dst, err = measureRuns(ctx, c.argv, env, runCount); err != nil {
			_, _ = fmt.Fprintf(stderr, "bench-scan: FAIL: %s %s: %v\n", c.argv[0], c.argv[1], err)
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
// peak RSS of each run. A run that does not exit 0 is an error.
func measureRuns(ctx context.Context, argv, env []string, n int) ([]run, error) {
	out := make([]run, 0, n)
	for i := range n {
		rctx, cancel := context.WithTimeout(ctx, runTimeout)
		cmd := exec.CommandContext(rctx, argv[0], argv[1:]...)
		cmd.Env, cmd.Stdout, cmd.Stderr = env, io.Discard, io.Discard
		start := time.Now()
		err := cmd.Run()
		wall := time.Since(start)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("run %d did not exit 0", i+1)
		}
		rss, err := peakRSS(cmd.ProcessState)
		if err != nil {
			return nil, err
		}
		out = append(out, run{wall: wall, rss: rss})
	}
	return out, nil
}
