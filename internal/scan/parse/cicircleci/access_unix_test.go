// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cicircleci

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// referenceLine finds the orbs and the continuation configuration paths of a fixture.
var referenceLine = regexp.MustCompile(`(?m)^\s*(?:-\s*)?(?:configuration_path|config-path|continuation|path-filtering):\s*(\S.*?)\s*$`)

// sentinelPaths returns every path a reference of the fixture could be read
// as, plus the entry file, the default continuation file and the git head.
func sentinelPaths(data string) []string {
	var paths []string
	for _, m := range referenceLine.FindAllStringSubmatch(data, -1) {
		v := m[1]
		paths = append(paths, v)
		if name, _, ok := strings.Cut(v, "@"); ok {
			paths = append(paths, name)
		}
	}
	paths = append(paths, entryFile, ".circleci/continue_config.yml", ".git/HEAD")
	slices.Sort(paths)
	return slices.Compact(paths)
}

// fifoTree makes a named pipe at every sentinel path, resolved against cwd
// (relative) or kept as is (absolute, already inside root), and returns them.
func fifoTree(t *testing.T, root, cwd string, paths []string) []string {
	t.Helper()
	var made []string
	for _, p := range paths {
		abs := p
		if !filepath.IsAbs(p) {
			abs = filepath.Join(cwd, p)
		}
		if !strings.HasPrefix(abs, root+string(filepath.Separator)) {
			t.Fatalf("sentinel %q resolves outside the scratch tree", p)
		}
		if _, err := os.Lstat(abs); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			t.Fatalf("mkdir for sentinel %q: %v", p, err)
		}
		if err := syscall.Mkfifo(abs, 0o600); err != nil {
			t.Fatalf("mkfifo %q: %v", p, err)
		}
		made = append(made, abs)
	}
	if len(made) < 8 {
		t.Fatalf("only %d sentinels made", len(made))
	}
	return made
}

// openedFifos probes each named pipe for a reader. Opening a pipe for writing
// without blocking succeeds only while a reader holds it open, and a reader's
// open blocks until a writer comes, so a reader cannot slip away unseen. The
// probe's own open releases the blocked reader with end of file.
func openedFifos(t *testing.T, fifos []string) []string {
	t.Helper()
	var opened []string
	for _, f := range fifos {
		fd, err := syscall.Open(f, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			opened = append(opened, f)
			_ = syscall.Close(fd)
			continue
		}
		if !errors.Is(err, syscall.ENXIO) {
			t.Fatalf("probe %q: %v", f, err)
		}
	}
	return opened
}

// recordOpens runs fn, which may block on sentinels one after another, and
// returns the sentinels it opened. While fn runs, each probe frees the
// sentinel it is stuck on. The timers only pace the probes and bound a hang.
func recordOpens(t *testing.T, fifos []string, fn func()) []string {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	var opened []string
	deadline := time.After(time.Minute)
	for {
		select {
		case <-done:
			opened = append(opened, openedFifos(t, fifos)...)
			slices.Sort(opened)
			return opened
		case <-time.After(time.Second):
			opened = append(opened, openedFifos(t, fifos)...)
		case <-deadline:
			t.Fatalf("the function under test did not return; it opened %q", opened)
		}
	}
}

// Criterion 2 at the level of the operating system: every path the fixture
// names (continuation configurations inside and outside the unit, orbs, the
// entry file) is a named pipe around the working directory, and the absolute
// continuation path points into the same scratch tree. Parsing opens none of
// them, whichever package would do the opening. The control opens one of them
// the way a resolving parser would and must be seen, so the recorder can fail.
func TestParseOpensNoNamedPathOnDisk(t *testing.T) { //nolint:paralleltest // t.Chdir changes the working directory of the process
	fixture, err := os.ReadFile(filepath.Join(goldenDir, "unresolved", "config.yml"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("scratch tree: %v", err)
	}
	cwd := filepath.Join(root, "repo", "unit")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Chdir(cwd)
	// The absolute continuation path of the fixture is moved into the scratch tree.
	moved := filepath.Join(root, "tmp", "generated.yml")
	data := strings.ReplaceAll(string(fixture), "/tmp/generated.yml", moved)
	if data == string(fixture) {
		t.Fatal("the fixture has no absolute continuation path to move")
	}
	paths := sentinelPaths(data)
	for _, want := range []string{moved, "../outside/continue.yml", ".circleci/../../escape.yml", "circleci/continuation@1.0.0"} {
		if !slices.Contains(paths, want) {
			t.Fatalf("sentinel %q missing from %q", want, paths)
		}
	}
	fifos := fifoTree(t, root, cwd, paths)

	t.Run("control", func(t *testing.T) {
		target := filepath.Join(root, "repo", "outside", "continue.yml")
		opened := recordOpens(t, fifos, func() {
			b, err := os.ReadFile("../outside/continue.yml")
			if err != nil || len(b) != 0 {
				t.Errorf("control read: %v, %d bytes", err, len(b))
			}
		})
		if !slices.Equal(opened, []string{target}) {
			t.Fatalf("the recorder saw %q, want the control's open of %q", opened, target)
		}
	})

	t.Run("parse", func(t *testing.T) {
		var unitReads []string
		opened := recordOpens(t, fifos, func() {
			rec := &recorder{}
			out := Parse(context.Background(), Input{Unit: testUnit, Path: entryFile, Data: []byte(data), ReadFile: rec.ReadFile})
			unitReads = rec.opened
			if len(out.Nodes) == 0 || len(out.Diagnostics) != 0 {
				t.Errorf("the parse produced %d nodes and %d diagnostics", len(out.Nodes), len(out.Diagnostics))
			}
		})
		if len(opened) != 0 {
			t.Errorf("the parser opened %q", opened)
		}
		if len(unitReads) != 0 {
			t.Errorf("the parser asked the unit reader for %q", unitReads)
		}
	})
}
