// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"encoding/binary"
	"os"
	"time"
)

// sinceProcessStart is the time since the kernel created the process: struct kinfo_proc begins
// with p_starttime, a struct timeval of 64-bit seconds and 32-bit microseconds.
func sinceProcessStart() time.Duration {
	info := make([]byte, kinfoProcSize)
	if n, err := sysctl([]int32{ctlKern, kernProc, kernProcPID, int32(os.Getpid())}, info); err != nil || n != kinfoProcSize { //nolint:gosec // G115: a pid_t is a signed 32-bit value.
		return 0
	}
	sec, usec := binary.LittleEndian.Uint64(info), binary.LittleEndian.Uint32(info[8:])
	return max(0, time.Since(time.Unix(int64(sec), int64(usec)*int64(time.Microsecond)))) //nolint:gosec // G115: seconds since 1970.
}
