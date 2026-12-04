// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// freeze is a period from <= t < to.
type freeze struct{ from, to time.Time }

// window is a weekly window in minutes of the day; start > end spans midnight.
type window struct {
	days       [7]bool // by time.Weekday
	start, end int
}

// contains reports whether the wall-clock time local is inside the window: its weekday is
// listed and start <= time < end. A window over midnight belongs to the weekday it starts on,
// so its morning part is tested against the day before (A.3.2).
func (w window) contains(local time.Time) bool {
	day, minute := int(local.Weekday()), local.Hour()*60+local.Minute()
	if w.start <= w.end {
		return w.days[day] && w.start <= minute && minute < w.end
	}

	return w.days[day] && minute >= w.start || w.days[(day+6)%7] && minute < w.end
}

// clock parses HH:MM into minutes of the day; 24:00 is the end of the day.
func clock(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}

	hour, errHour := strconv.Atoi(s[:2])
	minute, errMinute := strconv.Atoi(s[3:])
	total := hour*60 + minute

	return total, errHour == nil && errMinute == nil && hour >= 0 && minute >= 0 && minute < 60 && total <= 24*60
}

// compileTime sets the zone, the freezes and the windows of a document's time block. The
// zone is an IANA name, UTC when absent; freezes are wall-clock times in that zone.
func (m *Matcher) compileTime(t *Time) error {
	m.zone, m.freezes, m.windows = time.UTC, map[string][]freeze{}, map[string]window{}
	if t == nil {
		return nil
	}

	if t.Zone != "" {
		zone, err := time.LoadLocation(t.Zone)
		if err != nil || t.Zone == "Local" {
			return fmt.Errorf("%w: time.zone is not a known time zone", ErrSets)
		}

		m.zone = zone
	}

	for _, f := range t.Freezes {
		from, errFrom := time.ParseInLocation("2006-01-02T15:04", f.From, m.zone)
		to, errTo := time.ParseInLocation("2006-01-02T15:04", f.To, m.zone)

		if errFrom != nil || errTo != nil {
			return fmt.Errorf("%w: a freeze is not from and to as YYYY-MM-DDTHH:MM", ErrSets)
		}

		if !from.Before(to) {
			return fmt.Errorf("%w: a freeze does not end after it starts", ErrSets)
		}

		m.freezes[f.Name] = append(m.freezes[f.Name], freeze{from, to})
	}

	weekdays := []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

	for name, def := range t.Windows {
		from, to, _ := strings.Cut(def.Hours, "-")
		start, okStart := clock(from)
		end, okEnd := clock(to)

		if !okStart || !okEnd || start == 24*60 {
			return fmt.Errorf("%w: the hours of a window are not HH:MM-HH:MM", ErrSets)
		}

		if start == end {
			return fmt.Errorf("%w: a window starts and ends at the same time", ErrSets)
		}

		w := window{start: start, end: end}

		for _, day := range def.Weekdays {
			i := slices.Index(weekdays, day)
			if i < 0 {
				return fmt.Errorf("%w: a weekday of a window is not mon to sun", ErrSets)
			}

			w.days[i] = true
		}

		if len(def.Weekdays) == 0 {
			w.days = [7]bool{true, true, true, true, true, true, true}
		}

		m.windows[name] = w
	}

	return nil
}

// matchTime holds the time matchers (PR-26) at the evaluation time now, read on the wall
// clock of the document's zone: in_freeze inside one of the freezes, within inside one of the
// windows, outside outside all of them. Without an evaluation time none of them holds.
func (m *Matcher) matchTime(w *TimeMatcher, now time.Time) bool {
	if w == nil || len(w.InFreeze)+len(w.Within)+len(w.Outside) == 0 {
		return true
	}

	frozen := func(name string) bool {
		return slices.ContainsFunc(m.freezes[name], func(f freeze) bool { return !now.Before(f.from) && now.Before(f.to) })
	}
	within := func(name string) bool {
		win, ok := m.windows[name]

		return ok && win.contains(now.In(m.zone))
	}

	return !now.IsZero() &&
		(len(w.InFreeze) == 0 || slices.ContainsFunc(w.InFreeze, frozen)) &&
		(len(w.Within) == 0 || slices.ContainsFunc(w.Within, within)) &&
		!slices.ContainsFunc(w.Outside, within)
}
