// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package claudecode

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/action"
)

// writePayload is a Write payload of exactly size bytes whose content repeats unit.
func writePayload(unit string, size int) []byte {
	const head = `{"cwd":"/work/acme","tool_name":"Write","tool_input":{"file_path":"page.html","content":"`
	const tail = `"}}`
	n := size - len(head) - len(tail)
	return []byte(head + strings.Repeat(unit, n/len(unit)) + strings.Repeat("a", n%len(unit)) + tail)
}

// TestPayloadAtTheCap: a valid payload of exactly action.MaxInputSize bytes is decoded, and what
// is handed to pkg/action does not grow over the same cap, although the content holds characters
// that encoding/json escapes.
func TestPayloadAtTheCap(t *testing.T) {
	t.Parallel()

	p, err := Decode(EventPreToolUse, writePayload("text <p>&</p>\u2028", action.MaxInputSize), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.doc) > action.MaxInputSize {
		t.Errorf("%d bytes reach pkg/action, over the cap of %d", len(p.doc), action.MaxInputSize)
	}
}

// TestLargeMarkupNormalises: a Write of 2 MiB of markup gives an Action whose input hash is the
// one of the original tool input.
func TestLargeMarkupNormalises(t *testing.T) {
	t.Parallel()

	raw := writePayload("<p>&</p>", 2<<20)
	p, err := Decode(EventPreToolUse, raw, Options{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Action(testEnv(p.CWD))
	if err != nil {
		t.Fatal(err)
	}
	var top struct {
		Input json.RawMessage `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	want, err := action.InputSHA256(top.Input)
	if err != nil || a.InputSHA256 != want {
		t.Errorf("input hash %q, want %q (%v)", a.InputSHA256, want, err)
	}
	if a.Kind != "file_write" || len(a.Paths) != 1 || a.Paths[0].Path != "/work/acme/page.html" {
		t.Errorf("kind %q, paths %+v; want file_write of /work/acme/page.html", a.Kind, a.Paths)
	}
}

// TestSessionStartMemberTypes: a member of SessionStart of another type gives no payload. An
// absent or null member is empty, and a member outside the allow-list may have any type.
func TestSessionStartMemberTypes(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"session_id", "cwd", "source", "permission_mode"} {
		for _, value := range []string{`42`, `true`, `["x"]`, `{"x":1}`} {
			p, err := Decode(EventSessionStart, []byte(`{"`+name+`":`+value+`}`), Options{})
			if !errors.Is(err, ErrPayload) || p.Handling != "" || p.SessionID != "" {
				t.Errorf("%s = %s: %+v, %v; want no payload and ErrPayload", name, value, p, err)
			}
		}
	}
	for _, stdin := range []string{`{}`, `{"source":null}`, `{"agent_type":42,"model":["x"],"session_title":{}}`} {
		p, err := Decode(EventSessionStart, []byte(stdin), Options{})
		if err != nil || p.Handling != SessionRecord || p.Source != "" {
			t.Errorf("%s: %+v, %v; want an empty session record", stdin, p, err)
		}
	}
}

// TestDuration: whole milliseconds are kept, a fraction is cut off, and a number that is no
// duration, or too large to be exact, is read as absent.
func TestDuration(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]int64{
		`0`: 0, `1`: 1, `41`: 41, `0.9`: 0, `41.9`: 41, `4.1e1`: 41, `-1`: 0, `null`: 0,
		`9007199254740991`: 1<<53 - 1, `9007199254740992`: 0, `1e300`: 0,
	} {
		p, err := Decode(EventPostToolUse, []byte(`{"tool_name":"Bash","tool_input":{"command":"ls"},"duration_ms":`+value+`}`), Options{})
		if err != nil || p.DurationMS != want {
			t.Errorf("duration_ms %s: %d, %v; want %d", value, p.DurationMS, err, want)
		}
	}
}

// BenchmarkDecodeRender measures the adapter's own cost, without pkg/action, over the corpus
// payloads below 4 KiB. It fails above the budget that guard-classification §1 rule 4 gives the
// whole normalisation: p50 at most 1.0 ms and p95 at most 3.0 ms.
func BenchmarkDecodeRender(b *testing.B) {
	const p50Budget, p95Budget = time.Millisecond, 3 * time.Millisecond

	payloads := corpus(b)
	maps.DeleteFunc(payloads, func(_ string, raw []byte) bool { return len(raw) >= 4<<10 })
	names := slices.Sorted(maps.Keys(payloads))

	durations := make([]time.Duration, 0, b.N)
	last, i := time.Duration(0), 0
	b.ResetTimer()
	for b.Loop() {
		if _, err := Decode(EventPreToolUse, payloads[names[i%len(names)]], Options{}); err != nil {
			b.Fatal(err)
		}
		if out := Render(EventPreToolUse, Deny, "Secruna Guard: BLOCKED"); out.ExitCode != 0 {
			b.Fatalf("exit %d", out.ExitCode)
		}
		now := b.Elapsed()
		durations = append(durations, now-last)
		last = now
		i++
	}
	slices.Sort(durations)
	p50, p95 := durations[len(durations)/2], durations[len(durations)*95/100]
	b.ReportMetric(float64(p50.Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")
	if len(durations) >= 100 && (p50 > p50Budget || p95 > p95Budget) {
		b.Errorf("p50 = %v, p95 = %v; the budget is %v and %v", p50, p95, p50Budget, p95Budget)
	}
}
