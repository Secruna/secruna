// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"syscall"
	"time"
)

// sinceProcessStart is the processor time the process has used so far. Linux gives the start of
// a process only in steps of ten milliseconds, longer than the whole start takes. Waiting, for
// example for the binary to be read from the disk, is not included.
func sinceProcessStart() time.Duration {
	var use syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &use) != nil {
		return 0
	}
	return time.Duration(use.Utime.Nano() + use.Stime.Nano())
}
