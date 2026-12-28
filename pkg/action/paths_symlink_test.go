// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// hostFold is step 9 for the host: an expected path of a test that uses the real file system.
func hostFold(p string) string {
	if runtime.GOOS == osLinux {
		return p
	}

	return strings.ToLower(p)
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()

	if err := os.Symlink(filepath.FromSlash(target), filepath.FromSlash(link)); err != nil {
		t.Fatalf("symlink: %v", err)
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()

	if err := os.MkdirAll(filepath.FromSlash(dir), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
}

func mustWrite(t *testing.T, name string) {
	t.Helper()

	if err := os.WriteFile(filepath.FromSlash(name), nil, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// A path through 40 links resolves; one hop more, or a loop, is unresolved (§4.2 step 8).
func TestSymlinkHopLimit(t *testing.T) {
	t.Parallel()

	root := fixtureRoot(t)
	ctx := PathContext{OS: runtime.GOOS, Cwd: root}

	mustWrite(t, root+"/target")

	prev := "target"

	for i := 1; i <= MaxLinkHops+1; i++ {
		name := fmt.Sprintf("l%d", i)
		mustSymlink(t, prev, root+"/"+name)
		prev = name
	}

	mustSymlink(t, "b", root+"/a")
	mustSymlink(t, "a", root+"/b")

	got, info := NormalisePath(fmt.Sprintf("l%d", MaxLinkHops), ctx)
	if want := hostFold(root + "/target"); got != want || info != (PathInfo{Exists: true, SymlinkResolved: true}) {
		t.Errorf("%d hops: %q, %+v; want %q, existing and resolved", MaxLinkHops, got, info, want)
	}

	for _, in := range []string{fmt.Sprintf("l%d", MaxLinkHops+1), "a", "a/x.txt"} {
		if got, info := NormalisePath(in, ctx); got != "" || info != (PathInfo{Unresolved: true}) {
			t.Errorf("NormalisePath(%q) = %q, %+v; want unresolved", in, got, info)
		}
	}
}

// The longest existing prefix is resolved and the tail that does not exist is appended again.
func TestSymlinkTailReappended(t *testing.T) {
	t.Parallel()

	root := fixtureRoot(t)
	ctx := PathContext{OS: runtime.GOOS, Cwd: root + "/ws"}

	mustMkdir(t, root+"/real/sub")
	mustMkdir(t, root+"/ws/plain")
	mustWrite(t, root+"/real/sub/file.txt")
	mustSymlink(t, root+"/real", root+"/ws/link")
	mustSymlink(t, "../real/sub", root+"/ws/rel")
	mustSymlink(t, root+"/gone", root+"/ws/dangling")
	mustSymlink(t, "link/sub", root+"/ws/chain")

	cases := []struct {
		in   string
		want string
		info PathInfo
	}{
		{"link/sub/file.txt", "/real/sub/file.txt", PathInfo{Exists: true, SymlinkResolved: true}},
		{"link", "/real", PathInfo{Exists: true, SymlinkResolved: true}},
		{"link/new.txt", "/real/new.txt", PathInfo{SymlinkResolved: true}},
		{"link/new/deeper/file.txt", "/real/new/deeper/file.txt", PathInfo{SymlinkResolved: true}},
		{"rel/file.txt", "/real/sub/file.txt", PathInfo{Exists: true, SymlinkResolved: true}},
		{"rel/new.txt", "/real/sub/new.txt", PathInfo{SymlinkResolved: true}},
		{"chain/new.txt", "/real/sub/new.txt", PathInfo{SymlinkResolved: true}},
		{"dangling/x", "/gone/x", PathInfo{SymlinkResolved: true}},
		{"plain", "/ws/plain", PathInfo{Exists: true}},
		{"plain/new.txt", "/ws/plain/new.txt", PathInfo{}},
		{"../real/sub/file.txt/below", "/real/sub/file.txt/below", PathInfo{}},
	}

	for _, tc := range cases {
		got, info := NormalisePath(tc.in, ctx)
		if want := hostFold(root + tc.want); got != want || info != tc.info {
			t.Errorf("NormalisePath(%q) = %q, %+v; want %q, %+v", tc.in, got, info, want, tc.info)
		}
	}
}

// A file-system error other than "does not exist" leaves the links below it unknown: the
// path is unresolved, not passed on unresolved-looking-resolved.
func TestFileSystemFaultIsUnresolved(t *testing.T) {
	t.Parallel()

	ctx := PathContext{OS: osLinux, Cwd: "/w"}
	denied := &fs.PathError{Op: "lstat", Path: "x", Err: fs.ErrPermission}

	hosts := map[string]hostFS{
		"lstat fails": {
			os:       osLinux,
			lstat:    func(string) (bool, error) { return false, denied },
			readlink: func(string) (string, error) { return "", errors.New("not reached") },
		},
		"readlink fails": {
			os:       osLinux,
			lstat:    func(string) (bool, error) { return true, nil },
			readlink: func(string) (string, error) { return "", denied },
		},
		"empty link target": {
			os:       osLinux,
			lstat:    func(string) (bool, error) { return true, nil },
			readlink: func(string) (string, error) { return "", nil },
		},
	}

	for name, host := range hosts {
		if got, info := normalisePath("/a/b", ctx, host); got != "" || info != (PathInfo{Unresolved: true}) {
			t.Errorf("%s: %q, %+v; want unresolved", name, got, info)
		}
	}
}

// mapFS is a host whose existing names are dirs (and the keys of links, which are links to
// their values); every other name does not exist.
func mapFS(osName string, dirs []string, links map[string]string) hostFS {
	return hostFS{
		os: osName,
		lstat: func(name string) (bool, error) {
			if _, ok := links[name]; ok {
				return true, nil
			}

			for _, d := range dirs {
				if d == name {
					return false, nil
				}
			}

			return false, fs.ErrNotExist
		},
		readlink: func(name string) (string, error) { return links[name], nil },
	}
}

// The walk makes one lstat for each component of the path and of every link target followed,
// also when absolute targets start it at the root again.
func TestLstatCount(t *testing.T) {
	t.Parallel()

	links := map[string]string{}
	for i := 1; i < MaxLinkHops; i++ {
		links[fmt.Sprintf("/d/l%d", i)] = fmt.Sprintf("/d/l%d", i+1)
	}

	links[fmt.Sprintf("/d/l%d", MaxLinkHops)] = "/d/end"

	for _, tc := range []struct {
		name, in, want string
		lstats         int
	}{
		{"no link", strings.Repeat("/x", 1000), strings.Repeat("/x", 1000), 1000},
		{"absolute links up to the limit", "/d/l1/x", "/d/end/x", 3 + 2*MaxLinkHops},
	} {
		calls := 0
		host := hostFS{
			os: osLinux,
			lstat: func(name string) (bool, error) {
				calls++
				_, ok := links[name]

				return ok, nil
			},
			readlink: func(name string) (string, error) { return links[name], nil },
		}

		got, info := normalisePath(tc.in, PathContext{OS: osLinux}, host)
		if got != tc.want || !info.Exists || calls != tc.lstats {
			t.Errorf("%s: %d bytes, %+v, %d lstat calls; want %d bytes, existing, %d calls",
				tc.name, len(got), info, calls, len(tc.want), tc.lstats)
		}
	}
}

// A ".." after a symbolic link climbs from the link target, as the kernel does on Linux and
// macOS, not from the directory that holds the link: src/link/../.aws with src/link → ~/.ssh
// is ~/.aws, never a path in the workspace. Windows collapses ".." lexically before it opens
// a path, so there the result is the workspace path.
func TestDotDotAfterSymlink(t *testing.T) {
	t.Parallel()

	dirs := []string{"/ws", "/ws/src", "/home", "/home/u", "/home/u/.ssh", "/home/u/.ssh/config"}
	links := map[string]string{"/ws/src/link": "/home/u/.ssh", "/ws/src/rel": "../../home/u/.ssh"}
	windirs := []string{"c:/ws", "c:/ws/src", "c:/home", "c:/home/u", "c:/home/u/.ssh"}
	winlinks := map[string]string{"c:/ws/src/link": `C:\home\u\.ssh`}

	cases := []struct {
		os, cwd, in, want string
		info              PathInfo
	}{
		{osLinux, "/ws", "src/link/../.aws/credentials", "/home/u/.aws/credentials", PathInfo{SymlinkResolved: true}},
		{osLinux, "/ws", "src/link/../.ssh/config", "/home/u/.ssh/config", PathInfo{Exists: true, SymlinkResolved: true}},
		{osLinux, "/ws", "src/rel/../.aws/credentials", "/home/u/.aws/credentials", PathInfo{SymlinkResolved: true}},
		{osLinux, "/ws/src/link", "../.aws/credentials", "/home/u/.aws/credentials", PathInfo{SymlinkResolved: true}},
		{osLinux, "/ws", "new/../src/link/../.aws/x", "/home/u/.aws/x", PathInfo{SymlinkResolved: true}},
		{osLinux, "/ws", "src/./new/../../src//link/x", "/home/u/.ssh/x", PathInfo{SymlinkResolved: true}},
		{osLinux, "/ws", "../../../../src", "/src", PathInfo{}},
		{osDarwin, "/ws", "src/link/../.AWS/credentials", "/home/u/.aws/credentials", PathInfo{SymlinkResolved: true}},
		{osWindows, `C:\ws`, `src\link\..\.aws\credentials`, "c:/ws/src/.aws/credentials", PathInfo{}},
		{osWindows, `C:\ws`, `src\link\new.txt`, "c:/home/u/.ssh/new.txt", PathInfo{SymlinkResolved: true}},
	}

	for _, tc := range cases {
		host := mapFS(tc.os, dirs, links)
		if tc.os == osWindows {
			host = mapFS(tc.os, windirs, winlinks)
		}

		got, info := normalisePath(tc.in, PathContext{OS: tc.os, Cwd: tc.cwd}, host)
		if got != tc.want || info != tc.info {
			t.Errorf("%s, cwd %s: NormalisePath(%q) = %q, %+v; want %q, %+v",
				tc.os, tc.cwd, tc.in, got, info, tc.want, tc.info)
		}
	}
}

// A Windows junction or other reparse point is reported by Lstat as ModeIrregular (Go 1.23
// and later), not as a link: it is not followed, so it must not pass as a plain directory. Any
// irregular component makes the path unresolved.
func TestIrregularComponentIsUnresolved(t *testing.T) {
	t.Parallel()

	modes := []struct {
		mode   fs.FileMode
		isLink bool
		fails  bool
	}{
		{0, false, false},
		{fs.ModeDir, false, false},
		{fs.ModeSymlink, true, false},
		{fs.ModeDevice | fs.ModeCharDevice, false, false},
		{fs.ModeIrregular, false, true},
		{fs.ModeIrregular | fs.ModeDir, false, true},
	}

	for _, m := range modes {
		isLink, err := linkMode(m.mode)
		if isLink != m.isLink || (err != nil) != m.fails || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("linkMode(%v) = %t, %v; want link %t, error %t (not ErrNotExist)", m.mode, isLink, err, m.isLink, m.fails)
		}
	}

	host := hostFS{
		os: osWindows,
		lstat: func(name string) (bool, error) {
			if name == "c:/ws/src/j" {
				return linkMode(fs.ModeIrregular | fs.ModeDir)
			}

			return linkMode(fs.ModeDir)
		},
		readlink: func(string) (string, error) { return "", errors.New("not reached") },
	}

	for _, in := range []string{`src\j\config`, `src\j`, `C:\ws\src\j\new.txt`} {
		got, info := normalisePath(in, PathContext{OS: osWindows, Cwd: `C:\ws`}, host)
		if got != "" || info != (PathInfo{Unresolved: true}) {
			t.Errorf("NormalisePath(%q) through a junction = %q, %+v; want unresolved", in, got, info)
		}
	}
}

// The file system is consulted only for a local path of the host's own operating system:
// never for a path of another system, and never for a network (UNC) path.
func TestNoFileSystemAccessForForeignAndNetworkPaths(t *testing.T) {
	t.Parallel()

	host := func(osName string) hostFS {
		return hostFS{
			os:       osName,
			lstat:    func(string) (bool, error) { t.Errorf("lstat called"); return false, nil },
			readlink: func(string) (string, error) { t.Errorf("readlink called"); return "", nil },
		}
	}

	cases := []struct {
		hostOS, ctxOS, in, want string
	}{
		{osLinux, osWindows, `C:\Profiles\me\x`, "c:/profiles/me/x"},
		{osDarwin, osLinux, "/home/u/x", "/home/u/x"},
		{osWindows, osWindows, `\\server\share\x`, "//server/share/x"},
		{osWindows, osWindows, "/c/Work/x", "/c/work/x"},
		{osLinux, osLinux, `C:\Work\x`, "c:/Work/x"},
	}

	for _, tc := range cases {
		got, info := normalisePath(tc.in, PathContext{OS: tc.ctxOS}, host(tc.hostOS))
		if got != tc.want || info != (PathInfo{}) {
			t.Errorf("host %s, path of %s %q: %q, %+v; want %q", tc.hostOS, tc.ctxOS, tc.in, got, info, tc.want)
		}
	}
}
