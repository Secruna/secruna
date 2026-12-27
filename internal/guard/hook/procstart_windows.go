// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"syscall"
	"time"
)

// sinceProcessStart is the time since the system created the process.
func sinceProcessStart() time.Duration {
	self, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	var created, exited, kernel, user syscall.Filetime
	if syscall.GetProcessTimes(self, &created, &exited, &kernel, &user) != nil {
		return 0
	}
	return max(0, time.Since(time.Unix(0, created.Nanoseconds())))
}
