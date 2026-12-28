// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package versions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Timeout is the time one program may run (FR-1.7).
const Timeout = 2 * time.Second

// DiagUntrusted is the diagnostic code of a program that was not run
// because of its location (scan-engine §1.3, SEC-13).
const DiagUntrusted = "binary_untrusted_location"

// DiagUnknown is the diagnostic code of a program that passed the location
// checks and gave no version.
const DiagUnknown = "client_version_unknown"

// reasonInside is the reason of a program that insideAny reports.
const reasonInside = "inside a scanned root or containment cannot be verified"

// Program is one client program whose --version is run.
type Program struct {
	Name   string // the program name looked up in PATH
	Client string // the client of the inventory
}

// Programs returns the programs of FR-1.7 in the order they are run.
func Programs() []Program {
	return []Program{
		{"claude", "claude-code"},
		{"cursor", "cursor"},
		{"cursor-agent", "cursor"},
		{"codex", "codex"},
		{"copilot", "copilot"},
		{"code", "vscode"},
	}
}

// Runner runs one program; path is absolute. The consumer of this
// interface is Detect; tests replace ExecRunner with a fake. An error that
// wraps ErrNotStarted means that no process was created.
type Runner interface {
	Run(ctx context.Context, path string, args, env []string) ([]byte, error)
}

// Options are the inputs of Detect.
type Options struct {
	Getenv func(string) string // nil reads the process environment
	Runner Runner              // nil is ExecRunner
	GOOS   string              // "" is runtime.GOOS
	Roots  []string            // every scanned root: PATH arguments and unit roots
}

// Version is a detected client version.
type Version struct {
	Client, Program, Version string
}

// Refusal is a program that was found but not run.
type Refusal struct {
	Program string
	Path    string // the path found in PATH
	Reason  string // the failed condition
}

// Failure is a program that passed the location checks and gave no version.
type Failure struct {
	Program string
	Path    string // the resolved absolute path
	Reason  string // what went wrong; never the program's output
}

// Result is the outcome of one detection. Executed lists every program
// run as "<absolute path> --version", in run order, whether or not it gave a
// version; Ran holds the program name of each entry, for output that must
// not name a host path. A program that could not be started did not run: it
// is in Failed only. Withheld is set by a Detector on later calls: programs
// that ran before a scanned root was known that rules out their version.
type Result struct {
	Executed []string
	Ran      []string
	Versions []Version
	Refused  []Refusal
	Failed   []Failure
	Withheld []Refusal
}

// Detect resolves and runs every program of Programs. A program absent
// from PATH is skipped; one that is refused, that fails or whose output does
// not parse keeps an unknown version and is in Refused or Failed.
func Detect(ctx context.Context, opts Options) Result {
	res, _ := detect(ctx, opts)

	return res
}

// trace is what a Detector needs to check a root that it learns of after
// the run: the PATH the programs were given and the resolved programs run.
type trace struct {
	path string
	runs []run
}

type run struct{ program, path string }

func detect(ctx context.Context, opts Options) (Result, trace) {
	getenv, runner, goos := opts.Getenv, opts.Runner, opts.GOOS
	if getenv == nil {
		getenv = processEnv
	}

	if runner == nil {
		runner = ExecRunner{}
	}

	if goos == "" {
		goos = runtime.GOOS
	}

	roots := resolveRoots(opts.Roots)
	path := getenv("PATH")
	tr := trace{path: safePath(path, roots)}
	env := childEnv(goos, tr.path, getenv)

	var res Result

	for _, p := range Programs() {
		resolved, refused := locate(p.Name, path, roots, goos)
		res.Refused = append(res.Refused, refused...)

		if resolved == "" {
			continue
		}

		rctx, cancel := context.WithTimeout(ctx, Timeout)
		out, err := runner.Run(rctx, resolved, []string{"--version"}, env)
		timedOut := errors.Is(rctx.Err(), context.DeadlineExceeded)

		cancel()

		if !errors.Is(err, ErrNotStarted) {
			res.Executed = append(res.Executed, resolved+" --version")
			res.Ran = append(res.Ran, p.Name)
			tr.runs = append(tr.runs, run{p.Name, resolved})
		}

		v, ok := Parse(p.Name, out)
		if err == nil && ok {
			res.Versions = append(res.Versions, Version{Client: p.Client, Program: p.Name, Version: v})
			continue
		}

		res.Failed = append(res.Failed, Failure{Program: p.Name, Path: resolved, Reason: failure(err, timedOut)})
	}

	return res, tr
}

// failure is the reason of a run that gave no version. It is a fixed text:
// the error and the output come from the program and are not repeated.
func failure(err error, timedOut bool) string {
	switch {
	case errors.Is(err, ErrNotStarted):
		return "it could not be started"
	case err != nil && timedOut:
		return "it was stopped after " + Timeout.String()
	case err != nil:
		return "it ended with an error"
	}

	return "its output is not a version"
}

// locate finds program in the first PATH entry that holds it, the way a
// shell would, and returns its resolved absolute path when it may be run
// ("" otherwise) and the refusals on the way. A relative or empty entry
// holding it is refused and skipped (scan-engine §1.3, condition 3), so a
// later absolute entry is still tried; the first absolute entry holding it
// ends the search, run or refused.
func locate(program, path string, roots []string, goos string) (string, []Refusal) {
	name := program
	if goos == "windows" {
		name += ".exe"
	}

	var refused []Refusal

	refuse := func(cand, reason string) []Refusal {
		return append(refused, Refusal{Program: program, Path: cand, Reason: reason})
	}

	for _, dir := range filepath.SplitList(path) {
		cand := filepath.Join(dir, name)
		if dir == "" {
			cand = name
		}

		fi, err := os.Stat(cand)
		if err != nil || !fi.Mode().IsRegular() || (goos != "windows" && fi.Mode().Perm()&0o111 == 0) {
			continue
		}

		if !filepath.IsAbs(dir) {
			refused = refuse(cand, "found through a relative PATH entry")
			continue
		}

		resolved, err := filepath.EvalSymlinks(cand)
		if err != nil {
			return "", refuse(cand, "the path cannot be resolved")
		}

		if insideAny(filepath.Clean(cand), roots) || insideAny(resolved, roots) {
			return "", refuse(cand, reasonInside)
		}

		if reason := untrusted(resolved); reason != "" {
			return "", refuse(cand, reason)
		}

		return resolved, refused
	}

	return "", refused
}

// resolveRoots returns each root and its resolved form, absolute.
func resolveRoots(roots []string) []string {
	var out []string

	for _, r := range roots {
		if a, err := filepath.Abs(r); err == nil {
			out = append(out, a)
		}

		if e, err := filepath.EvalSymlinks(r); err == nil {
			if a, err := filepath.Abs(e); err == nil {
				out = append(out, a)
			}
		}
	}

	return out
}

// insideAny reports whether p is one of roots or below one, or containment
// cannot be verified. Identity checks catch aliases that EvalSymlinks does
// not normalise, including case-insensitive paths, firmlinks and bind mounts
// of a root. Stat failures refuse execution rather than assume separation.
func insideAny(p string, roots []string) bool {
	var identities []os.FileInfo

	for _, r := range roots {
		rel, err := filepath.Rel(r, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}

		fi, err := os.Stat(r)
		if err != nil {
			return true
		}
		identities = append(identities, fi)
	}

	if len(identities) == 0 {
		return false
	}

	for ancestor := filepath.Clean(p); ; ancestor = filepath.Dir(ancestor) {
		fi, err := os.Stat(ancestor)
		if err != nil {
			return true
		}
		for _, root := range identities {
			if os.SameFile(fi, root) {
				return true
			}
		}
		if filepath.Dir(ancestor) == ancestor {
			break
		}
	}

	return false
}

// safePath is the PATH of the child: the absolute entries outside every
// scanned root, so that an interpreter the client starts through PATH
// (#!/usr/bin/env node) is not taken from a scanned tree either.
func safePath(path string, roots []string) string {
	var keep []string

	for _, dir := range filepath.SplitList(path) {
		resolved, err := filepath.EvalSymlinks(dir)
		if err == nil && filepath.IsAbs(dir) && !insideAny(filepath.Clean(dir), roots) && !insideAny(resolved, roots) {
			keep = append(keep, dir)
		}
	}

	return strings.Join(keep, string(os.PathListSeparator))
}

// processEnv reads one of the variables that the child may get, and no
// other: PATH, HOME, USERPROFILE, SystemRoot (scan-engine §1.3).
func processEnv(name string) string {
	switch name {
	case "PATH", "HOME", "USERPROFILE", "SystemRoot":
		// The child's PATH and HOME must come from this process, and no
		// configuration package provides them.
		return os.Getenv(name) //nolint:forbidigo // only the four variables FR-1.7 passes to the child are read
	}

	return ""
}

// childEnv is the whole environment of the child: PATH and HOME, and on
// Windows also USERPROFILE and SystemRoot; unset variables are left out.
func childEnv(goos, path string, getenv func(string) string) []string {
	env := []string{}
	if path != "" {
		env = append(env, "PATH="+path)
	}

	names := []string{"HOME"}
	if goos == "windows" {
		names = append(names, "USERPROFILE", "SystemRoot")
	}

	for _, n := range names {
		if v := getenv(n); v != "" {
			env = append(env, n+"="+v)
		}
	}

	return env
}

// Detector runs the detection once for a run that scans several units, and
// returns cached versions on later calls; the first-call marker lets the
// caller record execution once. Only the roots known at the first call keep
// a program from being run, so a caller names every root of the run then. A
// root first named on a later call withholds the versions it rules out.
type Detector struct {
	opts Options

	mu    sync.Mutex
	done  bool
	res   Result
	trace trace
	known map[string]bool // the resolved roots already checked
}

// NewDetector returns a Detector over opts.
func NewDetector(opts Options) *Detector { return &Detector{opts: opts} }

// Detect runs the detection on the first call, with extra roots added to
// the Detector's, and returns its result with true. Later calls run nothing
// and return the cached result and false, without the versions that a root
// named since then rules out; Withheld lists those programs on the call that
// named the root.
func (d *Detector) Detect(ctx context.Context, extraRoots ...string) (Result, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.done {
		withheld := d.withhold(d.learn(extraRoots))
		res := d.res
		res.Withheld = withheld

		return res, false
	}

	opts := d.opts
	opts.Roots = slices.Concat(opts.Roots, extraRoots)
	d.res, d.trace = detect(ctx, opts)
	d.done, d.known = true, map[string]bool{}
	d.learn(opts.Roots)

	return d.res, true
}

// learn records roots and returns the resolved ones not seen before.
func (d *Detector) learn(roots []string) []string {
	var added []string

	for _, r := range resolveRoots(roots) {
		if !d.known[r] {
			d.known[r] = true
			added = append(added, r)
		}
	}

	return added
}

// withhold drops the version of every program run that one of roots rules
// out, and returns those programs: the program is inside the root, or the
// PATH it was given holds a directory inside the root, from which it may
// have started an interpreter.
func (d *Detector) withhold(roots []string) []Refusal {
	if len(roots) == 0 {
		return nil
	}

	pathChanged := safePath(d.trace.path, roots) != d.trace.path

	var (
		out  []Refusal
		kept []run
	)

	for _, r := range d.trace.runs {
		switch {
		case insideAny(r.path, roots):
			out = append(out, Refusal{Program: r.program, Path: r.path, Reason: reasonInside})
		case pathChanged:
			out = append(out, Refusal{Program: r.program, Path: r.path, Reason: "its PATH holds a directory inside a scanned root or one that cannot be checked"})
		default:
			kept = append(kept, r)
		}
	}

	d.trace.runs = kept

	// A new slice: the results of earlier calls keep theirs.
	d.res.Versions = slices.DeleteFunc(slices.Clone(d.res.Versions), func(v Version) bool {
		return slices.ContainsFunc(out, func(r Refusal) bool { return r.Program == v.Program })
	})

	return out
}
