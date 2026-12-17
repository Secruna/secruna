// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package managed

import (
	"io/fs"
	"os"
	"syscall"
	"testing"
)

// TestOperatingSystemFileSystem reads a file in a temporary directory through the real file system: the temporary
// directory belongs to the test user, so the source is untrusted; a missing file is absent.
func TestOperatingSystemFileSystem(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/managed.json"
	if err := os.WriteFile(path, []byte(validJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := load(t.Context(), path, systemFS()); got.State != StateUntrusted {
		t.Errorf("own file: %s (%s), want untrusted", got.State, got.Reason)
	}
	if got := load(t.Context(), dir+"/absent.json", systemFS()); got.State != StateAbsent {
		t.Errorf("missing file: %s (%s)", got.State, got.Reason)
	}
}

// statInfo supplies a stat owner independently of the test process and parent paths.
type statInfo struct {
	fs.FileInfo
	stat any
}

func (s statInfo) Sys() any { return s.stat }

func TestDescribeOwner(t *testing.T) {
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, uid := range []uint32{0, 501, 65534} {
		got, err := describe(statInfo{fi, &syscall.Stat_t{Uid: uid}})
		if err != nil || got.UID != int(uid) || got.Mode != fi.Mode() {
			t.Fatalf("uid=%d: got %+v, err=%v", uid, got, err)
		}
	}
	if _, err := describe(statInfo{fi, nil}); err == nil {
		t.Fatal("missing owner accepted")
	}
}

func TestUnixFileOwner(t *testing.T) {
	path := t.TempDir() + "/managed.json"
	if err := os.WriteFile(path, []byte(validJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := systemFS().Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, opened, err := systemFS().Open(path, MaxBytes)
	want := Info{UID: os.Getuid(), Mode: 0o600}
	if err != nil || before != want || opened != want || string(data) != validJSON {
		t.Fatalf("lstat=%+v, open=%+v, err=%v; want %+v and fixture content", before, opened, err, want)
	}
}
