// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package reproduce_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/tools/repo-checks/reproduce"
)

func hash(content string) string {
	sum := sha256.Sum256([]byte(content))

	return hex.EncodeToString(sum[:])
}

// dist is the layout GoReleaser v2 writes: one directory per target, named
// after the build id, the target and its microarchitecture variant.
func dist() fstest.MapFS {
	return fstest.MapFS{
		"secruna_darwin_amd64_v1/secruna":       {Data: []byte("darwin-amd64")},
		"secruna_darwin_arm64_v8.0/secruna":     {Data: []byte("darwin-arm64")},
		"secruna_linux_amd64_v1/secruna":        {Data: []byte("linux-amd64")},
		"secruna_linux_arm64_v8.0/secruna":      {Data: []byte("linux-arm64")},
		"secruna_windows_amd64_v1/secruna.exe":  {Data: []byte("windows-amd64")},
		"secruna_0.1.0_linux_amd64.tar.gz":      {Data: []byte("archive")},
		"checksums.txt":                         {Data: []byte("archives")},
		"artifacts.json":                        {Data: []byte("[]")},
		"secruna_windows_amd64_v1/unrelated.md": {Data: []byte("ignored")},
	}
}

func wantSums() map[string]string {
	return map[string]string{
		"darwin/amd64":  hash("darwin-amd64"),
		"darwin/arm64":  hash("darwin-arm64"),
		"linux/amd64":   hash("linux-amd64"),
		"linux/arm64":   hash("linux-arm64"),
		"windows/amd64": hash("windows-amd64"),
	}
}

func TestSumsHashesTheFiveBinaries(t *testing.T) {
	t.Parallel()

	got, err := reproduce.Sums(dist())
	if err != nil {
		t.Fatalf("Sums() error = %v", err)
	}

	if diff := cmp.Diff(wantSums(), got); diff != "" {
		t.Errorf("Sums() mismatch (-want +got):\n%s", diff)
	}
}

// A build that lacks a target, holds an unknown one or two directories for
// one target cannot be compared: an error, never a shorter list.
func TestSumsFailsClosed(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(fstest.MapFS){
		"missing target":        func(fsys fstest.MapFS) { delete(fsys, "secruna_linux_arm64_v8.0/secruna") },
		"directory without bin": func(fsys fstest.MapFS) { delete(fsys, "secruna_windows_amd64_v1/secruna.exe") },
		"unknown target":        func(fsys fstest.MapFS) { fsys["secruna_linux_386_sse2/secruna"] = &fstest.MapFile{Data: []byte("x")} },
		"target twice":          func(fsys fstest.MapFS) { fsys["secruna_linux_amd64_v3/secruna"] = &fstest.MapFile{Data: []byte("x")} },
		"windows without .exe": func(fsys fstest.MapFS) {
			delete(fsys, "secruna_windows_amd64_v1/secruna.exe")
			fsys["secruna_windows_amd64_v1/secruna"] = &fstest.MapFile{Data: []byte("x")}
		},
		"empty dist": func(fsys fstest.MapFS) {
			for key := range fsys {
				delete(fsys, key)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fsys := dist()
			mutate(fsys)

			if got, err := reproduce.Sums(fsys); err == nil {
				t.Errorf("Sums() = %v, want an error", got)
			}
		})
	}
}

func TestFormatAndParseRoundTrip(t *testing.T) {
	t.Parallel()

	text := reproduce.Format(wantSums())

	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 5 || !strings.HasSuffix(lines[0], "  darwin/amd64") || !strings.HasSuffix(lines[4], "  windows/amd64") {
		t.Fatalf("Format() = %q, want five lines sorted by target", text)
	}

	got, err := reproduce.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatalf("Parse(Format()) error = %v", err)
	}

	if diff := cmp.Diff(wantSums(), got); diff != "" {
		t.Errorf("Parse(Format()) mismatch (-want +got):\n%s", diff)
	}
}

// An unparsable list is an error; the error does not echo the input.
func TestParseRefusesMalformedLists(t *testing.T) {
	t.Parallel()

	good := reproduce.Format(wantSums())
	secret := "{{secret:generic:1}}"

	for name, text := range map[string]string{
		"short hash":      strings.Replace(good, hash("linux-amd64"), "abc", 1),
		"upper-case hash": strings.Replace(good, hash("linux-amd64"), strings.ToUpper(hash("linux-amd64")), 1),
		"one space":       strings.Replace(good, "  linux/amd64", " linux/amd64", 1),
		"unknown target":  strings.Replace(good, "linux/amd64", "linux/"+secret, 1),
		"duplicate":       good + hash("x") + "  linux/amd64\n",
		"blank line":      strings.Replace(good, "\n", "\n\n", 1),
		"too large":       strings.Repeat("#", 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := reproduce.Parse(strings.NewReader(text))
			if err == nil {
				t.Fatalf("Parse() = %v, want an error", got)
			}

			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "###") {
				t.Errorf("Parse() error %q echoes the input", err)
			}
		})
	}
}

func TestCompareNamesEachDifferingTarget(t *testing.T) {
	t.Parallel()

	if got := reproduce.Compare(wantSums(), wantSums()); len(got) != 0 {
		t.Errorf("Compare(equal) = %v, want none", got)
	}

	got := wantSums()
	got["linux/amd64"] = hash("linux-amd64 built on host-a.example.com")
	delete(got, "windows/amd64")

	want := []reproduce.Difference{
		{Target: "linux/amd64", Want: hash("linux-amd64"), Got: hash("linux-amd64 built on host-a.example.com")},
		{Target: "windows/amd64", Want: hash("windows-amd64"), Got: ""},
	}

	if diff := cmp.Diff(want, reproduce.Compare(wantSums(), got)); diff != "" {
		t.Errorf("Compare() mismatch (-want +got):\n%s", diff)
	}

	// Absent on both sides is not "identical".
	if got := reproduce.Compare(map[string]string{}, map[string]string{}); len(got) != 5 {
		t.Errorf("Compare(empty, empty) = %v, want five differences", got)
	}
}
