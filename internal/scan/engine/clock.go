// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"time"
)

// DateLayout is the form of a date: YYYY-MM-DD (--today, expires).
const DateLayout = "2006-01-02"

// ErrDate is returned for a date that is not a valid YYYY-MM-DD. Its text
// never carries the value.
var ErrDate = errors.New("engine: a date takes the form YYYY-MM-DD")

// Clock returns the current instant. The CLI passes SystemClock to StartRun
// once per run; tests pass a fixed one. Scan itself takes no Clock and reads
// no time; internal/cli passes Start.Today to feed staleness (feed.Select)
// and to suppression expiry (baseline.Apply).
type Clock func() time.Time

// SystemClock reads the host clock. It is the only access to the clock in
// internal/scan (scan-engine §5.7; structure test TestSingleClockAccess).
func SystemClock() time.Time { return time.Now() }

// Start is the clock reading at the start of a run.
type Start struct {
	At    time.Time // the instant of the start, in UTC
	Today string    // the date for suppression expiry and feed staleness
	Fixed bool      // Today is the --today value, not the UTC date of At
}

// StartRun reads clock once. Today is the UTC date of that reading, or
// today when it is not empty (the --today flag, scan-engine §5.7). A
// today that is not a valid date is an error wrapping ErrDate: the run does
// not fall back to the clock.
func StartRun(clock Clock, today string) (Start, error) {
	if clock == nil {
		return Start{}, errors.New("engine: no clock")
	}

	at := clock().UTC()
	s := Start{At: at, Today: at.Format(DateLayout)}

	if today != "" {
		if _, err := ParseDate(today); err != nil {
			return Start{}, err
		}

		s.Today, s.Fixed = today, true
	}

	return s, nil
}

// ParseDate parses a date YYYY-MM-DD exactly: no other form, no day out of
// range.
func ParseDate(s string) (time.Time, error) {
	d, err := time.Parse(DateLayout, s)
	if err != nil || d.Format(DateLayout) != s {
		return time.Time{}, ErrDate
	}

	return d, nil
}

// Expired reports whether an entry with the inclusive date expires (it
// applies through that UTC date, scan-engine §7.1) has expired on today.
// An invalid date is an error wrapping ErrDate, never "applies"; the caller
// treats it as invalid configuration.
// baseline.Apply decides expiry in a scan with its own comparison; a test in
// internal/scan/report checks that the two agree.
func Expired(expires, today string) (bool, error) {
	e, err := ParseDate(expires)
	if err != nil {
		return false, err
	}

	t, err := ParseDate(today)
	if err != nil {
		return false, err
	}

	return t.After(e), nil
}
