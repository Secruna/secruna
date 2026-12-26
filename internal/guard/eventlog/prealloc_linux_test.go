// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestStageAllocatesHeadBlocks: the head's temporary file has its blocks before Append takes the
// lock, and is still empty. Without them ext4 allocates and submits the data inside the rename over
// state/chain-head.json, which is the longest step under the lock on a busy disk (NFR-3.5).
func TestStageAllocatesHeadBlocks(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	probe, err := os.Create(filepath.Join(home, "probe"))
	if err != nil {
		t.Fatal(err)
	}

	supported := syscall.Fallocate(int(probe.Fd()), fallocKeepSize, 0, headBlock)
	_ = probe.Close()

	clk := &testClock{now: day(24)}
	l := openLog(t, home, clk, nil)
	mustAppend(t, l, clk, day(24), "test.a")

	s, err := l.stage(day(24).UTC().Format(time.DateOnly) + fileSuffix)
	if err != nil {
		t.Fatal(err)
	}
	defer s.discard()

	info, err := s.tmp.Stat()
	if err != nil {
		t.Fatal(err)
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no stat of the temporary file")
	}

	if info.Size() != 0 {
		t.Errorf("the staged head has size %d, want 0: a reader would see padding", info.Size())
	}

	// A file system without fallocate only loses the speed; the append must work all the same.
	if supported == nil && st.Blocks == 0 {
		t.Error("the staged head has no allocated blocks")
	}

	mustAppend(t, l, clk, day(24), "test.b")
}
