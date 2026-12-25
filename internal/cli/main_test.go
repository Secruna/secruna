// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/internal/cli"
	"github.com/secruna/secruna/internal/guard/hook"
)

// isolateHome gives this process and every process it starts a new, empty home directory and returns it: a scan in
// the home of an enrolled device uploads its result to the real Control.
func isolateHome() (string, error) {
	home, err := os.MkdirTemp("", "secruna-test-home-")
	if err != nil {
		return "", err
	}
	return home, errors.Join(os.Setenv("HOME", home), os.Setenv("USERPROFILE", home))
}

// TestMain runs the tests in an isolated home, preserves replay's -update flag and cleans up the shared executable
// after every caller has finished, including parallel tests. A copy of the test binary named secruna stands in for
// the installed binary (copyTestBinary): it keeps the fixture home that its caller gave it. A copy of this test
// binary that a test installed as a hook is started as "guard hook ..."; it exits instead of running every test again.
//
// The copy named secruna that guard apply registered (TestGuardQuickstartSteps) answers as the installed binary does,
// so the round trip that guard apply records and guard status reads runs the real hook.
func TestMain(m *testing.M) {
	if self, err := os.Executable(); err == nil && filepath.Base(self) == "secruna" && len(os.Args) > 1 &&
		!strings.HasPrefix(os.Args[1], "-test.") {
		if len(os.Args) > 3 && os.Args[1] == "guard" && os.Args[2] == "hook" {
			hook.MainWith(os.Args[3:], os.Getenv, "0.1.0", cli.HookApprovals) // as cmd/secruna: answers and exits
		}
		os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, cli.Build{Version: "0.1.0"}))
	}
	if len(os.Args) > 1 && os.Args[1] == "guard" {
		os.Exit(3)
	}
	flag.Bool("update", false, "rewrite the golden files of the replay testdata")
	home := ""
	self, err := os.Executable()
	if err == nil && filepath.Base(self) != "secruna" {
		home, err = isolateHome()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolate the home directory:", err)
		os.Exit(1)
	}
	code := m.Run()
	if home != "" {
		if err := os.RemoveAll(home); err != nil {
			fmt.Fprintln(os.Stderr, "remove the home directory of the tests:", err)
			code = 1
		}
	}
	if binaryCache.dir != "" {
		if err := os.RemoveAll(binaryCache.dir); err != nil {
			fmt.Fprintln(os.Stderr, "remove binary fixture:", err)
			code = 1
		}
	}
	os.Exit(code)
}

// TestScansIgnoreTheInheritedEnrolment runs scan tests of this package, which set no home themselves, in a child
// process whose inherited HOME is an enrolled device: none of them may upload, queue or record a scan there. The
// same home with a scan that does use it is the negative control.
func TestScansIgnoreTheInheritedEnrolment(t *testing.T) {
	user := t.TempDir()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	enrolFixture(t, filepath.Join(user, ".secruna"), "https://127.0.0.1:9", key) // no Control: the discard port of this host
	state := filepath.Join(user, ".secruna", "state")

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), self, "-test.run=^(TestCIOutputSelectionDeterministic|TestDeterministicCLITwoRoots)$", "-test.v")
	child.Env = append(child.Environ(), "HOME="+user, "USERPROFILE="+user)
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	for _, name := range []string{"TestCIOutputSelectionDeterministic", "TestDeterministicCLITwoRoots"} {
		if !bytes.Contains(out, []byte("--- PASS: "+name+" ")) {
			t.Fatalf("%s did not run:\n%s", name, out)
		}
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scan tests used the enrolment of the inherited home: %s exists (%v)", state, err)
	}

	t.Setenv("HOME", user)
	t.Setenv("USERPROFILE", user)
	down := roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial tcp: no route to host") })
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	repo := filepath.Join(t.TempDir(), "repo")
	materialise(t, repo)
	var stdout, stderr bytes.Buffer
	args := []string{"scan", repo, "--fail-on", "none", "--today", "2026-12-14"}
	if code := cli.Run(cli.WithUploadTransport(t.Context(), func() time.Time { return now }, key, down), args, &stdout, &stderr, cli.Build{Version: "0.1.0"}); code != cli.ExitOK {
		t.Fatalf("scan exit %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(state, "scan-upload.json")); err != nil {
		t.Errorf("negative control: a scan in the enrolled home recorded no upload attempt: %v", err)
	}
}

func TestBuildBinaryReuse(t *testing.T) {
	var first string
	var firstInfo os.FileInfo
	var version run
	t.Run("first caller", func(t *testing.T) {
		first = buildBinary(t)
		var err error
		firstInfo, err = os.Stat(first)
		if err != nil {
			t.Fatal(err)
		}
		version = runBinary(t, first, t.TempDir(), "--version")
		if version.code != 0 || version.stdout == "" {
			t.Fatalf("version: %+v", version)
		}
	})
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first caller's executable was not cleaned up: %v", err)
	}
	check := func(t *testing.T) {
		t.Helper()
		bin := buildBinary(t)
		info, err := os.Stat(bin)
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(firstInfo, info) {
			t.Fatal("reused executable must link the immutable build, not rewrite it")
		}
		if got := runBinary(t, bin, t.TempDir(), "--version"); got != version {
			t.Fatalf("reused executable: %+v, want %+v", got, version)
		}
	}
	t.Run("without compiler", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		check(t)
	})
	t.Run("concurrent callers", func(t *testing.T) {
		for i := range 4 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				check(t)
			})
		}
	})
}
