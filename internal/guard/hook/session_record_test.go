// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sampleCursorSession(background bool) CursorSession {
	return CursorSession{
		ConversationID: "conv-1", IsBackgroundAgent: background, ComposerMode: "agent",
		StartedAt: time.Date(2026, 11, 24, 10, 0, 0, 412_000_000, time.FixedZone("CET", 3600)),
	}
}

// detectCursor runs detection with nothing but the Cursor session record.
func detectCursor(t *testing.T, home, conversation string) Session {
	t.Helper()

	return DetectSession(t.Context(), SessionInputs{Env: env(nil), Home: home, ConversationID: conversation})
}

// TestCursorSessionRecordWrittenAndRead: the record of guard-runtime §5
// note 5 lands at state/sessions/cursor-<sha256(conversation_id)[:16]>.json
// with the five documented fields, mode 0600, and detection reads it back.
func TestCursorSessionRecordWrittenAndRead(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	if err := WriteCursorSession(t.Context(), home, sampleCursorSession(true)); err != nil {
		t.Fatalf("WriteCursorSession: %v", err)
	}

	path := cursorSessionPath(home, "conv-1")
	if dir, base := filepath.Split(path); filepath.Clean(dir) != filepath.Join(home, "state", "sessions") ||
		!strings.HasPrefix(base, "cursor-") || len(base) != len("cursor-")+16+len(".json") {
		t.Fatalf("cursorSessionPath = %q, want <home>/state/sessions/cursor-<16 hex>.json", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the record: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("the record is not JSON: %v: %q", err, data)
	}

	digest, _ := got["conversation_id_sha256"].(string)
	if len(digest) != 64 || filepath.Base(path) != "cursor-"+digest[:16]+".json" {
		t.Errorf("conversation_id_sha256 = %q, file %q: want 64 hex characters whose first 16 name the file", digest, filepath.Base(path))
	}

	delete(got, "conversation_id_sha256")

	want := map[string]any{"client": "cursor", "is_background_agent": true, "composer_mode": "agent", "started_at": "2026-11-24T09:00:00.412Z"}
	if len(got) != len(want) {
		t.Errorf("record fields = %v, want exactly %v and the digest", got, want)
	}

	for k, v := range want {
		if got[k] != v {
			t.Errorf("record field %q = %v, want %v", k, got[k], v)
		}
	}

	if strings.Contains(string(data), "conv-1") {
		t.Errorf("the record holds the conversation id in clear: %q", data)
	}

	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("record mode = %v (%v), want 0600", info.Mode().Perm(), err)
	}

	if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
		t.Errorf("detection with the record of a background agent = %+v, want unattended by client_session_start", got)
	}

	if got := detectCursor(t, home, "conv-2"); got != interactive() {
		t.Errorf("detection for another conversation = %+v, want interactive (no record)", got)
	}
}

// TestCursorSessionDigest pins the hash: the file name is derived from
// SHA-256 of the conversation id and from nothing else.
func TestCursorSessionDigest(t *testing.T) {
	t.Parallel()

	// printf %s conv-1 | shasum -a 256
	const want = "cursor-36524fd8f6747fc2.json"

	if got := filepath.Base(cursorSessionPath("/var/empty/home", "conv-1")); got != want {
		t.Errorf("cursorSessionPath(conv-1) = %q, want %q", got, want)
	}
}

// TestCursorSessionRecordWrittenAtomically: the record is replaced by a rename
// of a complete temporary file, never rewritten in place, and nothing else is
// left in the directory.
func TestCursorSessionRecordWrittenAtomically(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	path := cursorSessionPath(home, "conv-1")

	if err := WriteCursorSession(t.Context(), home, sampleCursorSession(false)); err != nil {
		t.Fatalf("first write: %v", err)
	}

	before, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after the first write: %v", err)
	}

	// A reader that opened the first record keeps a complete first record.
	reader, err := os.Open(path)
	if err != nil {
		t.Fatalf("open the first record: %v", err)
	}
	defer func() { _ = reader.Close() }()

	if err := WriteCursorSession(t.Context(), home, sampleCursorSession(true)); err != nil {
		t.Fatalf("second write: %v", err)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after the second write: %v", err)
	}

	if os.SameFile(before, after) {
		t.Error("the second write changed the first file in place; want a new file renamed over it")
	}

	var old struct {
		Background *bool `json:"is_background_agent"`
	}
	if err := json.NewDecoder(reader).Decode(&old); err != nil || old.Background == nil || *old.Background {
		t.Errorf("the reader of the first record got %+v, %v; want the complete first record", old, err)
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Errorf("state/sessions holds %v (%v), want only the record (no temporary file)", entries, err)
	}

	if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
		t.Errorf("detection after the second write = %+v, want unattended", got)
	}
}

// TestCursorSessionRecordIsOneWay: once the record of a conversation says
// "is_background_agent": true, a later sessionStart of the same conversation
// that reports false does not turn it back (SEC-28); a record that exists and
// cannot be read counts as true for this as it does for detection.
func TestCursorSessionRecordIsOneWay(t *testing.T) {
	t.Parallel()

	readBack := func(t *testing.T, home string) *bool {
		t.Helper()

		data, err := os.ReadFile(cursorSessionPath(home, "conv-1"))
		if err != nil {
			t.Fatalf("read the record: %v", err)
		}

		var rec struct {
			Background *bool `json:"is_background_agent"`
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			t.Fatalf("the record is not JSON: %v: %q", err, data)
		}

		return rec.Background
	}

	for name, c := range map[string]struct {
		existing string // "" writes no file before the two writes
		writes   []bool
		want     bool
	}{
		"true then false":                 {writes: []bool{true, false}, want: true},
		"true then false then false":      {writes: []bool{true, false, false}, want: true},
		"false then true":                 {writes: []bool{false, true}, want: true},
		"false then false":                {writes: []bool{false, false}, want: false},
		"unreadable record then false":    {existing: "not json", writes: []bool{false}, want: true},
		"record without field then false": {existing: `{"client":"cursor"}`, writes: []bool{false}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()

			if c.existing != "" {
				path := cursorSessionPath(home, "conv-1")
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(path, []byte(c.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for i, background := range c.writes {
				if err := WriteCursorSession(t.Context(), home, sampleCursorSession(background)); err != nil {
					t.Fatalf("write %d (%v): %v", i+1, background, err)
				}
			}

			if got := readBack(t, home); got == nil {
				t.Errorf("is_background_agent missing from the record, want %v", c.want)
			} else if *got != c.want {
				t.Errorf("is_background_agent in the record = %v, want %v", *got, c.want)
			}

			want := interactive()
			if c.want {
				want = unattended(SourceClientSessionStart)
			}

			if got := detectCursor(t, home, "conv-1"); got != want {
				t.Errorf("detection = %+v, want %+v", got, want)
			}
		})
	}
}

// TestCursorSessionConcurrentPublication checks both publication orders after
// two writers have prepared their records while the conversation was absent.
func TestCursorSessionConcurrentPublication(t *testing.T) {
	t.Parallel()

	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprint(first), func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			path := cursorSessionPath(home, "conv-1")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}

			for _, background := range []bool{false, true} {
				tmp := path + fmt.Sprint(background)
				data := fmt.Sprintf(`{"is_background_agent":%t}`, background)
				if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			for _, background := range []bool{first, !first} {
				if err := publishCursorSession(t.Context(), path+fmt.Sprint(background), path, background); err != nil {
					t.Fatal(err)
				}
			}

			// Check publication cleanup before detection persists its unattended marker.
			if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
				t.Errorf("publication left %v (%v), want only the record", entries, err)
			}

			if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
				t.Errorf("concurrent publication = %+v, want unattended", got)
			}
		})
	}
}

// TestCursorSessionWriteFailsWithoutTrace: a write that cannot complete
// returns an error and leaves no partial record.
func TestCursorSessionWriteFailsWithoutTrace(t *testing.T) {
	t.Parallel()

	t.Run("state/sessions is a file", func(t *testing.T) {
		t.Parallel()

		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "state"), 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(home, "state", "sessions"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := WriteCursorSession(t.Context(), home, sampleCursorSession(true)); err == nil {
			t.Error("WriteCursorSession succeeded although state/sessions is a file")
		}
	})

	t.Run("no conversation id", func(t *testing.T) {
		t.Parallel()

		home := t.TempDir()
		s := sampleCursorSession(true)
		s.ConversationID = ""

		if err := WriteCursorSession(t.Context(), home, s); err == nil {
			t.Error("WriteCursorSession succeeded without a conversation id")
		}

		if entries, _ := os.ReadDir(filepath.Join(home, "state", "sessions")); len(entries) != 0 {
			t.Errorf("state/sessions holds %v, want nothing", entries)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		t.Parallel()

		home := t.TempDir()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := WriteCursorSession(ctx, home, sampleCursorSession(true)); err == nil {
			t.Error("WriteCursorSession succeeded with a cancelled context")
		}

		if entries, _ := os.ReadDir(filepath.Join(home, "state", "sessions")); len(entries) != 0 {
			t.Errorf("state/sessions holds %v, want nothing", entries)
		}
	})
}

// TestCursorSessionRecordThreeStates: an absent record is no signal; a record
// that says false is no signal; a record that exists and cannot be read as
// "not a background agent" is unattended (fail closed, SEC-28).
func TestCursorSessionRecordThreeStates(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		content string // "" writes no file
		want    Session
	}{
		"absent":                  {"", interactive()},
		"false":                   {`{"client":"cursor","is_background_agent":false}`, interactive()},
		"true":                    {`{"client":"cursor","is_background_agent":true}`, unattended(SourceClientSessionStart)},
		"field missing":           {`{"client":"cursor"}`, unattended(SourceClientSessionStart)},
		"field null":              {`{"is_background_agent":null}`, unattended(SourceClientSessionStart)},
		"field of another type":   {`{"is_background_agent":"false"}`, unattended(SourceClientSessionStart)},
		"not JSON":                {`is_background_agent: false`, unattended(SourceClientSessionStart)},
		"truncated":               {`{"client":"cursor","is_background_agent":fal`, unattended(SourceClientSessionStart)},
		"empty file":              {" ", unattended(SourceClientSessionStart)},
		"larger than the limit":   {`{"is_background_agent":false,"composer_mode":"` + strings.Repeat("a", 1<<20) + `"}`, unattended(SourceClientSessionStart)},
		"second value after it":   {`{"is_background_agent":false}{"is_background_agent":true}`, unattended(SourceClientSessionStart)},
		"false with other fields": {`{"client":"cursor","conversation_id_sha256":"00","is_background_agent":false,"composer_mode":"ask","started_at":"x","later":1}`, interactive()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			home := t.TempDir()
			path := cursorSessionPath(home, "conv-1")

			if c.content != "" {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if got := detectCursor(t, home, "conv-1"); got != c.want {
				t.Errorf("detection = %+v, want %+v", got, c.want)
			}
		})
	}

	t.Run("the record is a directory", func(t *testing.T) {
		t.Parallel()

		home := t.TempDir()
		if err := os.MkdirAll(cursorSessionPath(home, "conv-1"), 0o700); err != nil {
			t.Fatal(err)
		}

		if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
			t.Errorf("detection = %+v, want unattended (unreadable record)", got)
		}
	})

	t.Run("non-Cursor session: the record is not looked for", func(t *testing.T) {
		t.Parallel()

		in := SessionInputs{Client: "claude-code", SessionID: "session-1", Env: env(nil), Home: cursorHome(t, true)}
		if got := DetectSession(t.Context(), in); got != interactive() {
			t.Errorf("detection = %+v, want interactive", got)
		}
	})
}

// TestCursorSessionComposerModeIsBounded: the composer mode comes from the
// client payload; the record keeps at most 64 bytes of it.
func TestCursorSessionComposerModeIsBounded(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	s := sampleCursorSession(true)
	s.ComposerMode = strings.Repeat("m", 5000)

	if err := WriteCursorSession(t.Context(), home, s); err != nil {
		t.Fatalf("WriteCursorSession: %v", err)
	}

	data, err := os.ReadFile(cursorSessionPath(home, "conv-1"))
	if err != nil || len(data) > 512 {
		t.Errorf("record of %d bytes (%v), want a bounded record", len(data), err)
	}

	if got := detectCursor(t, home, "conv-1"); got != unattended(SourceClientSessionStart) {
		t.Errorf("detection = %+v, want unattended", got)
	}
}
