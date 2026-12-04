// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/action"
)

// timeCase is one evaluation time, written in UTC, and whether the matcher holds then.
type timeCase struct {
	at   string
	want bool
	note string
}

func checkTimes(t *testing.T, doc, when string, cases []timeCase) {
	t.Helper()

	d, w := whenOf(t, doc, when)
	m := matcherOf(t, d)
	push := subjects()["push"]

	for _, tt := range cases {
		push.Now = instant(t, tt.at)
		if got := m.Match(w, push); got != tt.want {
			t.Errorf("%s at %s (%s): Match = %v, want %v", when, tt.at, tt.note, got, tt.want)
		}
	}
}

// TestWindows covers the window semantics of A.3.2: the weekday list, start <= time < end,
// the end 24:00 and a window over midnight, which belongs to the weekday it starts on.
// London is on UTC in November, so the times read as local times.
func TestWindows(t *testing.T) {
	t.Parallel()

	checkTimes(t, matchDoc, `{time: {within: office}}`, []timeCase{
		{"2026-11-23T07:59:59Z", false, "Monday before the start"},
		{"2026-11-23T08:00:00Z", true, "the start is inside"},
		{"2026-11-23T17:59:59Z", true, "the last second"},
		{"2026-11-23T18:00:00Z", false, "the end is outside"},
		{"2026-11-27T12:00:00Z", true, "Friday"},
		{"2026-11-28T12:00:00Z", false, "Saturday is not listed"},
		{"2026-11-29T12:00:00Z", false, "Sunday is not listed"},
	})

	checkTimes(t, matchDoc, `{time: {within: night}}`, []timeCase{
		{"2026-11-27T21:59:59Z", false, "Friday before the start"},
		{"2026-11-27T22:00:00Z", true, "Friday, the start"},
		{"2026-11-27T23:59:59Z", true, "Friday before midnight"},
		{"2026-11-28T00:00:00Z", true, "Saturday morning belongs to Friday's window"},
		{"2026-11-28T05:59:59Z", true, "Saturday, the last second"},
		{"2026-11-28T06:00:00Z", false, "Saturday, the end"},
		{"2026-11-28T23:00:00Z", false, "Saturday night: Saturday is not listed"},
		{"2026-11-27T03:00:00Z", false, "Friday morning would belong to Thursday's window"},
	})

	checkTimes(t, matchDoc, `{time: {within: evening}}`, []timeCase{
		{"2026-11-23T17:59:59Z", false, "Monday before the start"},
		{"2026-11-23T23:59:59Z", true, "the end 24:00 takes the last second of the day"},
		{"2026-11-24T00:00:00Z", false, "Tuesday 00:00 is outside"},
	})

	checkTimes(t, matchDoc, `{time: {within: always}}`, []timeCase{
		{"2026-11-23T00:00:00Z", true, "no weekday list: every day"},
		{"2026-11-28T23:59:59Z", true, "Saturday"},
		{"2026-11-29T12:00:00Z", true, "Sunday"},
	})
}

// TestWithinIsOrAndOutsideIsAll covers a list of windows: within holds inside one of them,
// outside only outside all of them.
func TestWithinIsOrAndOutsideIsAll(t *testing.T) {
	t.Parallel()

	checkTimes(t, matchDoc, `{time: {within: [office, night]}}`, []timeCase{
		{"2026-11-27T12:00:00Z", true, "Friday noon: office"},
		{"2026-11-27T23:00:00Z", true, "Friday night: night"},
		{"2026-11-27T19:00:00Z", false, "Friday evening: neither"},
	})

	checkTimes(t, matchDoc, `{time: {outside: [office, night]}}`, []timeCase{
		{"2026-11-27T12:00:00Z", false, "inside office"},
		{"2026-11-27T23:00:00Z", false, "inside night"},
		{"2026-11-27T19:00:00Z", true, "outside both"},
		{"2026-11-28T03:00:00Z", false, "Saturday morning is inside Friday's night window"},
	})

	checkTimes(t, matchDoc, `{time: {within: office, outside: night}}`, []timeCase{
		{"2026-11-27T12:00:00Z", true, "both keys hold"},
		{"2026-11-27T19:00:00Z", false, "outside night, not within office"},
	})
}

// TestFreezes covers time.in_freeze: from <= now < to in the zone of the document.
func TestFreezes(t *testing.T) {
	t.Parallel()

	checkTimes(t, matchDoc, `{time: {in_freeze: [other, release]}}`, []timeCase{
		{"2026-11-30T23:59:59Z", false, "before from"},
		{"2026-12-01T00:00:00Z", true, "from is inside"},
		{"2026-12-03T08:59:59Z", true, "the last second"},
		{"2026-12-03T09:00:00Z", false, "to is outside"},
	})

	newYork := strings.Replace(matchDoc, "Europe/London", "America/New_York", 1)
	checkTimes(t, newYork, `{time: {in_freeze: release}}`, []timeCase{
		{"2026-12-01T04:59:59Z", false, "23:59 on 30 November in New York"},
		{"2026-12-01T05:00:00Z", true, "midnight in New York"},
		{"2026-12-03T13:59:59Z", true, "08:59 in New York"},
		{"2026-12-03T14:00:00Z", false, "09:00 in New York"},
	})
}

// TestZones covers the zone of the document: windows are read on its wall clock, with
// daylight saving time, whatever the zone of the evaluation time; the default zone is UTC.
func TestZones(t *testing.T) {
	t.Parallel()

	checkTimes(t, matchDoc, `{time: {within: office}}`, []timeCase{
		{"2026-07-06T07:30:00Z", true, "Monday 08:30 British Summer Time"},
		{"2026-07-06T17:30:00Z", false, "Monday 18:30 British Summer Time"},
		{"2026-07-06T12:30:00+10:00", false, "Monday 03:30 in London, written in another zone"},
		{"2026-07-05T23:30:00-09:00", true, "Monday 09:30 in London, a Sunday where it was written"},
	})

	newYork := strings.Replace(matchDoc, "Europe/London", "America/New_York", 1)
	checkTimes(t, newYork, `{time: {within: office}}`, []timeCase{
		{"2026-11-23T12:30:00Z", false, "Monday 07:30 in New York"},
		{"2026-11-23T22:30:00Z", true, "Monday 17:30 in New York"},
		{"2026-11-28T01:00:00Z", false, "Friday 20:00 in New York"},
		{"2026-11-24T04:30:00Z", false, "Monday 23:30 in New York, Tuesday in UTC"},
	})
	checkTimes(t, newYork, `{time: {within: night}}`, []timeCase{
		{"2026-11-28T04:00:00Z", true, "Friday 23:00 in New York, Saturday in UTC"},
		{"2026-11-27T04:00:00Z", false, "Thursday 23:00 in New York, Friday in UTC"},
	})

	const noZone = head + "time:\n  windows:\n    office: {weekdays: [mon], hours: \"08:00-18:00\"}\n"
	checkTimes(t, noZone, `{time: {within: office}}`, []timeCase{
		{"2026-07-06T07:30:00Z", false, "07:30 UTC"},
		{"2026-07-06T08:00:00Z", true, "08:00 UTC"},
		{"2026-07-06T09:30:00+02:00", false, "07:30 UTC, written in another zone"},
	})

	// A document without a time block has no window and no freeze.
	checkTimes(t, head, `{time: {within: office}}`, []timeCase{{monday, false, "no time block"}})
	checkTimes(t, head, `{time: {in_freeze: release}}`, []timeCase{{monday, false, "no time block"}})
}

// TestTimeMatchersNeedAnEvaluationTime: with the zero time no time matcher holds, not even
// time.outside, and the other matchers are not affected.
func TestTimeMatchersNeedAnEvaluationTime(t *testing.T) {
	t.Parallel()

	push := subjects()["push"] // Now is the zero time

	for when, want := range map[string]bool{
		`{time: {within: always}}`:      false,
		`{time: {outside: night}}`:      false,
		`{time: {in_freeze: release}}`:  false,
		`{kind: shell, class: publish}`: true,
	} {
		if d, w := whenOf(t, matchDoc, when); matcherOf(t, d).Match(w, push) != want {
			t.Errorf("%s without an evaluation time: Match = %v, want %v", when, !want, want)
		}
	}
}

// TestEmptyPeriodsAreRefused: a freeze whose from is not before its to, and a window whose
// start equals its end, contain no time; NewMatcher refuses them instead of matching nothing.
// A window over midnight and 00:00-24:00 stay valid.
func TestEmptyPeriodsAreRefused(t *testing.T) {
	t.Parallel()

	ctx := action.PathContext{OS: "linux", Home: "/home/alice"}
	builtin := builtinOf(t, ctx, nil)
	freeze := func(from, to string) *Time { return &Time{Freezes: []Freeze{{Name: "f", From: from, To: to}}} }
	hours := func(h string) *Time { return &Time{Windows: map[string]Window{"w": {Hours: h}}} }

	for _, tt := range []struct {
		name string
		time *Time
		ok   bool
	}{
		{"freeze to before from", freeze("2026-12-03T09:00", "2026-12-01T00:00"), false},
		{"freeze of no length", freeze("2026-12-01T00:00", "2026-12-01T00:00"), false},
		{"freeze of one minute", freeze("2026-12-01T00:00", "2026-12-01T00:01"), true},
		{"window of no length", hours("08:00-08:00"), false},
		{"window 00:00-00:00", hours("00:00-00:00"), false},
		{"window over midnight", hours("22:00-06:00"), true},
		{"window of the whole day", hours("00:00-24:00"), true},
	} {
		m, err := NewMatcher(Sets{Builtin: builtin, Paths: ctx, Time: tt.time})
		if tt.ok != (err == nil) || tt.ok != (m != nil) || (err != nil && !errors.Is(err, ErrSets)) {
			t.Errorf("%s: NewMatcher = %v, %v; want ok %v", tt.name, m, err, tt.ok)
		}
	}
}
