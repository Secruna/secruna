// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"slices"
	"time"
)

// Holds returns a copy of the lock hold times that Append recorded, one per append, in append
// order (§8.5, §20.3). It is empty in a build without the tag benchlock.
func (l *Log) Holds() []time.Duration {
	l.holdsMu.Lock()
	defer l.holdsMu.Unlock()

	return slices.Clone(l.holds)
}
