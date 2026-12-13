// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/scan/rules/ruletest"
	"github.com/secruna/secruna/pkg/chain"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

const (
	uploadChain = "019a8f3e-5c2b-7d41-9a6e-3f0b7c2d1e45"
	examples    = "../../docs/examples/guard/device-api/"
)

// eventsControl is a fake Control for the upload: membership and bundle answer 304, events are
// stored by id (duplicates counted, never an error), the chain of the device is checked across
// batches with the declared gaps and skipped entries, and state reports are kept.
type eventsControl struct {
	mu       sync.Mutex
	answer   func(n int, b EventUpload) (status int, err error, store bool)
	ids      map[string]bool
	seqs     []int64
	lastSeq  int64
	lastHash string
	breaks   int
	gaps     int
	batches  []seenBatch
	states   [][]byte
}

type seenBatch struct {
	key           string
	first, last   int64
	records, skip int
	gaps          int
	status        int
	body          []byte
	accepted, dup int
}

func (c *eventsControl) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	respond := func(status int, v any) (*http.Response, error) {
		raw, _ := json.Marshal(v)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(raw)), Request: r}, nil
	}
	switch r.URL.Path {
	case "/v1/device/membership", "/v1/device/bundle":
		return &http.Response{StatusCode: 304, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
	case "/v1/device/state":
		c.states = append(c.states, body)
		return respond(200, map[string]any{"received_at": "2026-11-22T14:31:07.620Z", "min_guard_version": "0.1.0", "outdated": false, "revoked": false, "server_time": "2026-11-22T14:31:07.620Z"})
	case "/v1/device/events":
	default:
		return respond(404, map[string]string{"code": "not_found"})
	}
	var b EventUpload
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, err
	}
	seen := seenBatch{key: r.Header.Get("Idempotency-Key"), first: b.FirstSeq, last: b.LastSeq, records: len(b.Records), skip: len(b.Skipped), gaps: len(b.Gaps), body: body, status: 200}
	status, fault, store := 200, error(nil), true
	if c.answer != nil {
		status, fault, store = c.answer(len(c.batches), b)
	}
	if status == 200 && fault == nil && !controlAccepts(body) {
		// Control refuses the whole batch (control-plane.md §8 step 2, ee ingest.Validator).
		seen.status = 400
		c.batches = append(c.batches, seen)
		return respond(400, map[string]string{"code": "events.invalid"})
	}
	seen.status = status
	if store && status == 200 {
		seen.accepted, seen.dup = c.store(b)
	}
	c.batches = append(c.batches, seen)
	if fault != nil {
		return nil, fault
	}
	if status != 200 {
		return respond(status, map[string]string{"code": "events.rejected"})
	}
	chainStatus := "continuous"
	if len(b.Gaps) > 0 {
		chainStatus = "gap_recorded"
	}
	return respond(200, map[string]any{"accepted": seen.accepted, "duplicates": seen.dup, "acknowledged_through_seq": c.lastSeq, "acknowledged_through_hash": c.lastHash, "chain_status": chainStatus, "server_time": "2026-11-22T14:31:07.020Z"})
}

// store keeps new records by id and checks chain continuity; it returns accepted and duplicates.
func (c *eventsControl) store(b EventUpload) (accepted, duplicates int) {
	if c.ids == nil {
		c.ids = map[string]bool{}
	}
	for _, g := range b.Gaps {
		if c.lastSeq == 0 || g.FromSeq == c.lastSeq+1 {
			c.lastSeq, c.lastHash = g.ToSeq, g.LastHash
			c.gaps++
		}
	}
	type entry struct {
		seq            int64
		prev, hash, id string
		skipped        bool
	}
	var entries []entry
	for _, r := range b.Records {
		entries = append(entries, entry{seq: r.Seq, prev: r.PrevHash, hash: r.Hash, id: r.ID})
	}
	for _, s := range b.Skipped {
		entries = append(entries, entry{seq: s.Seq, hash: s.Hash, skipped: true})
	}
	slices.SortFunc(entries, func(a, b entry) int { return int(a.seq - b.seq) })
	for _, e := range entries {
		if !e.skipped {
			if c.ids[e.id] {
				duplicates++
				continue
			}
			c.ids[e.id] = true
			c.seqs = append(c.seqs, e.seq)
			accepted++
		}
		if c.lastSeq != 0 && (e.seq != c.lastSeq+1 || (!e.skipped && e.prev != c.lastHash)) {
			c.breaks++
		}
		c.lastSeq, c.lastHash = e.seq, e.hash
	}
	return accepted, duplicates
}

// controlAccepts applies Control's checks to an event batch: the envelope's chain_id against the chain_id
// pattern of event-v1 and every record against event-v1, as the ingest validator does, and every record id
// decoded as ingest persists it (conventions §3: 128 bits, first digit 0-7). A batch that fails any is
// refused whole with 400 events.invalid.
func controlAccepts(body []byte) bool {
	var b struct {
		ChainID string            `json:"chain_id"`
		Records []json.RawMessage `json:"records"`
	}
	if json.Unmarshal(body, &b) != nil || !eventlog.ValidChainID(b.ChainID) {
		return false
	}
	for _, r := range b.Records {
		var rec struct {
			ID string `json:"id"`
		}
		if schema.Validate("event-v1", r) != nil || json.Unmarshal(r, &rec) != nil || !event.ValidID(rec.ID) {
			return false
		}
	}
	return true
}

func (c *eventsControl) seen() []seenBatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.batches)
}

// uploadHome is an enrolled home with a real event log, a fake clock and the fake Control.
type uploadHome struct {
	*syncHome
	log     *eventlog.Log
	control *eventsControl
	ids     int
	report  func(context.Context) (DeviceState, error)
	// configure, when set, changes the configuration of each run after the defaults.
	configure func(*SyncConfig)
}

func newUploadHome(t *testing.T, state string) *uploadHome {
	t.Helper()
	h := &uploadHome{syncHome: newSyncHome(t, keySetOf(t, kidPinned), nil, nil, state), control: &eventsControl{}}
	lg, err := eventlog.Open(eventlog.Config{Home: h.home, ChainID: uploadChain, OS: "linux", Version: "0.1.0", Now: func() time.Time { return h.now }, NewID: h.newID})
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	return h
}

func (h *uploadHome) newID() string {
	h.ids++
	return fmt.Sprintf("evt_%026d", h.ids)
}

func (h *uploadHome) env(ts time.Time, detail event.Level) event.Envelope {
	return event.Envelope{ID: h.newID(), TS: ts, Version: "0.1.0", LogDetail: detail}
}

// decision appends one guard.decision record at ts.
func (h *uploadHome) decision(ts time.Time, detail event.Level, mode, permission, args string) {
	h.t.Helper()
	call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: "shell", SessionModeSource: "default", ClientPermissionMode: permission, Summary: "git status", Args: args}
	d := schema.Decision{Schema: "secruna.decision/v1", Decision: "auto", Enforced: true, Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state only.", MatchedRules: []schema.MatchedRule{}, PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: mode, ActionFingerprint: "sha256:" + strings.Repeat("0", 64)}
	rec, err := event.NewDecision(h.env(ts, detail), call, d, event.Resolved{Resolution: "none", DurationMS: 9})
	if err != nil {
		h.t.Fatal(err)
	}
	h.appendRecord(rec)
}

func (h *uploadHome) appendRecord(rec event.Record) {
	h.t.Helper()
	if err := h.log.Append(h.t.Context(), rec); err != nil {
		h.t.Fatal(err)
	}
}

// fillers writes a fresh log of n chained guard.error records from ts, one millisecond apart, whose
// stored lines are about size bytes, with its head, in one write (faster than n appends).
func (h *uploadHome) fillers(ts time.Time, n, size int) {
	h.t.Helper()
	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		h.t.Fatal(err)
	}
	var buf bytes.Buffer
	var last time.Time
	for i := range n {
		last = ts.Add(time.Duration(i) * time.Millisecond)
		env := h.env(last, "")
		env.FirstOfFile, env.ChainID, env.OS = i == 0, uploadChain, "linux"
		rec, err := event.NewError(env, schema.EventError{Code: "test.filler"})
		if err != nil {
			h.t.Fatal(err)
		}
		rec.Error.Message = strings.Repeat("x", size-300)
		line, err := event.Seal(a, rec)
		if err != nil {
			h.t.Fatal(err)
		}
		buf.Write(append(line, '\n'))
	}
	file := ts.Format("2006-01-02") + ".jsonl"
	head := mustJSON(h.t, map[string]any{"chain_id": uploadChain, "seq": a.Head().Seq, "hash": a.Head().Hash, "file": file, "offset_end": buf.Len(), "ts": last.Format(syncStamp)})
	if os.WriteFile(filepath.Join(h.home, "events", file), buf.Bytes(), 0o600) != nil || os.WriteFile(filepath.Join(h.home, "state", "chain-head.json"), head, 0o600) != nil {
		h.t.Fatal("write the fixture log")
	}
}

func (h *uploadHome) run(reason string, now time.Time) error {
	h.now = now
	cfg := h.config(reason)
	cfg.Transport, cfg.ChainID, cfg.State = h.control, uploadChain, h.report
	cfg.Log = func(ctx context.Context, build func(event.Envelope) (event.Record, error)) error {
		rec, err := build(h.env(h.now, ""))
		if err != nil {
			return err
		}
		return h.log.Append(ctx, rec)
	}
	if h.configure != nil {
		h.configure(&cfg)
	}
	return Sync(h.t.Context(), cfg)
}

func (h *uploadHome) records() []eventlog.Stored { return h.recordsSince(time.Time{}) }

// recordsSince returns the records of the daily files dated on or after since.
func (h *uploadHome) recordsSince(since time.Time) []eventlog.Stored {
	h.t.Helper()
	all, err := eventlog.Read(h.t.Context(), h.home, 0, since)
	if err != nil {
		h.t.Fatal(err)
	}
	return all
}

func (h *uploadHome) gapRecords() []schema.Gap { return h.gapRecordsSince(time.Time{}) }

// gapRecordsSince returns the payloads of the guard.sync.gap records dated on or after since.
func (h *uploadHome) gapRecordsSince(since time.Time) []schema.Gap {
	var out []schema.Gap
	for _, r := range h.recordsSince(since) {
		var e schema.Event
		if err := json.Unmarshal(r.Line, &e); err != nil {
			h.t.Fatal(err)
		}
		if e.Type == string(event.TypeSyncGap) {
			out = append(out, *e.Gap)
		}
	}
	return out
}

func (h *uploadHome) uploaded() int64 { return h.state().Uploaded }

func seqRange(from, to int64) []int64 {
	var out []int64
	for s := from; s <= to; s++ {
		out = append(out, s)
	}
	return out
}

// epoch is the start of the fixtures' fake clock.
func epoch() time.Time { return time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC) }

// TestUploadOfflineEightDays: after 8 days offline, the records more than 7 days old leave the
// queue unsent, one guard.sync.gap record describes them, and the batch declares the gap so the
// server keeps verifying the chain (FR-4.5).
func TestUploadOfflineEightDays(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 33 { // every 6 hours for 8 days: seq 1..33
		h.decision(epoch().Add(time.Duration(i)*6*time.Hour), "", "interactive", "default", "")
	}
	all := h.records()
	now := epoch().Add(8*24*time.Hour + 3*time.Hour) // the cutoff is epoch() + 1 day 3 hours: seq 1..5 are older
	var old []eventlog.Stored
	var oldBytes int64
	for _, r := range all {
		if r.TS.Before(now.Add(-7 * 24 * time.Hour)) {
			old = append(old, r)
			oldBytes += r.Size
		}
	}
	if len(old) != 5 {
		t.Fatalf("fixture: %d records older than 7 days, want 5", len(old))
	}
	if err := h.run("timer", now); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	want := []schema.Gap{{FromSeq: 1, ToSeq: 5, Count: 5, Bytes: &oldBytes, LastHash: old[4].Hash, Reason: "queue_age"}}
	if diff := cmp.Diff(want, h.gapRecords()); diff != "" {
		t.Errorf("gap records (-want +got):\n%s", diff)
	}
	c := h.control
	if diff := cmp.Diff(seqRange(6, 34), c.seqs); diff != "" {
		t.Errorf("records the server stored (-want +got):\n%s", diff)
	}
	if c.gaps != 1 || c.breaks != 0 {
		t.Errorf("server: %d gaps recorded, %d chain breaks; want 1 and 0", c.gaps, c.breaks)
	}
	if got := h.uploaded(); got != 34 {
		t.Errorf("uploaded_through_seq = %d, want 34", got)
	}
	// The next run has nothing left to drop or send: no second gap record, no batch.
	n := len(c.seen())
	if err := h.run("timer", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(h.gapRecords()) != 1 || len(c.seen()) != n {
		t.Errorf("second run: %d gap records and %d new batches", len(h.gapRecords()), len(c.seen())-n)
	}
}

// TestUploadSizeCap: with 60 MB of candidates the oldest are dropped until the rest is at most
// 50 MB (52,428,800 bytes); the first batch holds at most 1 MiB. Control answers 503, so the run
// ends with back-off and the cursor stays at the end of the dropped range.
func TestUploadSizeCap(t *testing.T) {
	h := newUploadHome(t, "")
	h.control.answer = func(int, EventUpload) (int, error, bool) { return 503, nil, false }
	now := epoch().Add(24 * time.Hour)
	h.fillers(now.Add(-time.Hour), 3900, 16000) // 3,900 lines of about 16,000 bytes
	all := h.records()
	var total int64
	for _, r := range all {
		total += r.Size
	}
	if total <= 60_000_000 {
		t.Fatalf("fixture holds %d bytes, want more than 60 MB", total)
	}
	if err := h.run("timer", now); err == nil {
		t.Fatal("Sync with Control answering 503: no error")
	}
	gaps := h.gapRecordsSince(now) // the fixture's records are all of the day before
	if len(gaps) != 1 || gaps[0].Reason != "queue_size" || gaps[0].FromSeq != 1 {
		t.Fatalf("gap records = %+v, want one queue_size gap from seq 1", gaps)
	}
	var rest int64
	for _, r := range all[gaps[0].ToSeq:] {
		rest += r.Size
	}
	if rest > 52_428_800 || rest+all[gaps[0].ToSeq-1].Size <= 52_428_800 {
		t.Errorf("remaining %d bytes; want at most 52,428,800 with one more record above it", rest)
	}
	if *gaps[0].Bytes != total-rest {
		t.Errorf("gap bytes = %d, want %d", *gaps[0].Bytes, total-rest)
	}
	batches := h.control.seen()
	if len(batches) != 1 || len(batches[0].body) > 1<<20 || len(batches[0].body) < 1<<19 || batches[0].first != gaps[0].ToSeq+1 {
		t.Fatalf("%d batches; want one of at most 1 MiB from seq %d", len(batches), gaps[0].ToSeq+1)
	}
	if s := h.state(); s.Uploaded != gaps[0].ToSeq || s.Backoff.Failures != 1 {
		t.Errorf("uploaded_through_seq = %d, failures %d; want %d and 1", s.Uploaded, s.Backoff.Failures, gaps[0].ToSeq)
	}
}

// TestUploadAtMost40Batches: one run sends at most 40 batches, 413 answers included; the rest
// waits for the next run.
func TestUploadAtMost40Batches(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 100 {
		h.decision(epoch().Add(time.Duration(i)*time.Second), "", "interactive", "default", "")
	}
	h.control.answer = func(_ int, b EventUpload) (int, error, bool) {
		if len(b.Records) > 1 {
			return 413, nil, false
		}
		return 200, nil, true
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	var sizes []int
	for _, b := range h.control.seen() {
		sizes = append(sizes, b.records)
	}
	want := []int{100, 50, 25, 12, 6, 3}
	for range 34 {
		want = append(want, 1)
	}
	if diff := cmp.Diff(want, sizes); diff != "" {
		t.Errorf("batch sizes (-want +got):\n%s", diff)
	}
	if got := h.uploaded(); got != 34 {
		t.Errorf("uploaded_through_seq = %d, want 34", got)
	}
}

// TestUploadRetryReusesKey: a batch whose response was lost (timeout) is sent again in the next
// run with the same Idempotency-Key; the server counts the records as duplicates, stores no new
// record, and the cursor advances only on the 200.
func TestUploadRetryReusesKey(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 30 {
		h.decision(epoch().Add(time.Duration(i)*time.Minute), "", "interactive", "default", "")
	}
	h.control.answer = func(n int, _ EventUpload) (int, error, bool) {
		if n == 0 {
			return 200, context.DeadlineExceeded, true // stored, then the response is lost
		}
		return 200, nil, true
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err == nil {
		t.Fatal("Sync after a lost response: no error")
	}
	if got := h.uploaded(); got != 0 {
		t.Fatalf("uploaded_through_seq = %d after a lost response, want 0", got)
	}
	if err := h.run("manual", epoch().Add(2*time.Hour)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	b := h.control.seen()
	if len(b) != 2 {
		t.Fatalf("%d batches, want 2", len(b))
	}
	if b[0].key == "" || b[0].key != b[1].key || b[0].first != b[1].first || b[0].last != b[1].last {
		t.Errorf("retry: key %q range %d..%d, first try key %q range %d..%d", b[1].key, b[1].first, b[1].last, b[0].key, b[0].first, b[0].last)
	}
	if b[1].accepted != 0 || b[1].dup != 30 || len(h.control.seqs) != 30 {
		t.Errorf("retry: accepted %d, duplicates %d, stored %d; want 0, 30, 30", b[1].accepted, b[1].dup, len(h.control.seqs))
	}
	if got := h.uploaded(); got != 30 {
		t.Errorf("uploaded_through_seq = %d, want 30", got)
	}
}

// TestUpload413HalvesBatch: a 413 halves the batch size for the rest of the run; each new batch
// has a new Idempotency-Key.
func TestUpload413HalvesBatch(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 300 {
		h.decision(epoch().Add(time.Duration(i)*time.Second), "", "interactive", "default", "")
	}
	h.control.answer = func(_ int, b EventUpload) (int, error, bool) {
		if len(b.Records) > 100 {
			return 413, nil, false
		}
		return 200, nil, true
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	var sizes []int
	keys := map[string]bool{}
	for _, b := range h.control.seen() {
		sizes = append(sizes, b.records)
		keys[b.key] = true
	}
	if diff := cmp.Diff([]int{300, 150, 75, 75, 75, 75}, sizes); diff != "" {
		t.Errorf("batch sizes (-want +got):\n%s", diff)
	}
	if len(keys) != len(sizes) {
		t.Errorf("%d distinct keys for %d batches", len(keys), len(sizes))
	}
	if diff := cmp.Diff(seqRange(1, 300), h.control.seqs); diff != "" || h.uploaded() != 300 {
		t.Errorf("stored (-want +got):\n%s; uploaded_through_seq %d", diff, h.uploaded())
	}
}

// TestUploadReconnectAfterTwoDays: two days of failed runs, then the queue uploads in order and
// the server records no gap and no break (US-4.7).
func TestUploadReconnectAfterTwoDays(t *testing.T) {
	h := newUploadHome(t, "")
	h.control.answer = func(int, EventUpload) (int, error, bool) { return 0, errors.New("unreachable"), false }
	for hour := range 48 {
		ts := epoch().Add(time.Duration(hour) * time.Hour)
		h.decision(ts, "", "interactive", "default", "")
		if hour%6 == 5 {
			if err := h.run("timer", ts.Add(time.Minute)); err == nil {
				t.Fatal("Sync while offline: no error")
			}
		}
	}
	h.control.answer = nil
	if err := h.run("manual", epoch().Add(48*time.Hour)); err != nil {
		t.Fatalf("Sync after reconnecting: %v", err)
	}
	c := h.control
	if diff := cmp.Diff(seqRange(1, 48), c.seqs); diff != "" {
		t.Errorf("stored order (-want +got):\n%s", diff)
	}
	if c.gaps != 0 || c.breaks != 0 || len(h.gapRecords()) != 0 {
		t.Errorf("server: %d gaps, %d breaks; device: %d gap records; want none", c.gaps, c.breaks, len(h.gapRecords()))
	}
}

// TestUploadNeverFull: records written at log.detail full upload at standard without local, and
// a record whose hashed part claims full is withheld and listed in skipped (NFR-3.8).
func TestUploadNeverFull(t *testing.T) {
	h := newUploadHome(t, "")
	const marker = "ARGS-MARKER-7f3a"
	h.decision(epoch(), event.Full, "interactive", "default", `{"command":"echo `+marker+`"}`)
	h.decision(epoch().Add(time.Second), event.Full, "interactive", "default", `{"command":"echo `+marker+`"}`)
	call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: "shell", SessionModeSource: "default", Summary: "git status", Args: marker}
	d := schema.Decision{Decision: "auto", Enforced: true, Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state only.", MatchedRules: []schema.MatchedRule{}, PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", ActionFingerprint: "sha256:" + strings.Repeat("0", 64)}
	forged, err := event.NewDecision(h.env(epoch().Add(2*time.Second), event.Full), call, d, event.Resolved{Resolution: "none"})
	if err != nil {
		t.Fatal(err)
	}
	forged.Detail = "full"
	h.appendRecord(forged)
	if raw := h.records()[0].Line; !bytes.Contains(raw, []byte(marker)) {
		t.Fatal("fixture: the full-detail record holds no local arguments")
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	b := h.control.seen()
	if len(b) != 1 {
		t.Fatalf("%d batches, want 1", len(b))
	}
	for _, bad := range []string{marker, `"local"`, `"detail":"full"`} {
		if bytes.Contains(b[0].body, []byte(bad)) {
			t.Errorf("upload body contains %s", bad)
		}
	}
	var sent EventUpload
	if err := json.Unmarshal(b[0].body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Records) != 2 || sent.Records[0].Detail != "standard" || len(sent.Skipped) != 1 || sent.Skipped[0].Seq != 3 || sent.Skipped[0].Reason != "redaction_recheck" {
		t.Errorf("batch: %d records (first at %q), skipped %+v; want 2 standard and seq 3 withheld", len(sent.Records), sent.Records[0].Detail, sent.Skipped)
	}
}

// TestUploadWithheldWindowDoesNotStall: a batch window that holds only withheld records is sent as
// a batch of skipped entries, so the records behind it still upload in the same run.
func TestUploadWithheldWindowDoesNotStall(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 3 { // seq 1..3 claim full in their hashed part: withheld
		forged, err := event.NewError(h.env(epoch().Add(time.Duration(i)*time.Second), ""), schema.EventError{Code: "test.forged"})
		if err != nil {
			t.Fatal(err)
		}
		forged.Detail = "full"
		h.appendRecord(forged)
	}
	h.decision(epoch().Add(3*time.Second), "", "interactive", "default", "")
	h.decision(epoch().Add(4*time.Second), "", "interactive", "default", "")
	h.control.answer = func(n int, _ EventUpload) (int, error, bool) {
		if n == 0 {
			return http.StatusRequestEntityTooLarge, nil, false // halves the window to 2: seq 1..2, both withheld
		}
		return 200, nil, true
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	c := h.control
	if diff := cmp.Diff([]int64{4, 5}, c.seqs); diff != "" {
		t.Errorf("records the server stored (-want +got):\n%s", diff)
	}
	if c.breaks != 0 || h.uploaded() != 5 {
		t.Errorf("server: %d chain breaks; uploaded_through_seq = %d; want 0 and 5", c.breaks, h.uploaded())
	}
	b := c.seen()
	if len(b) < 2 || b[1].records != 0 || b[1].skip != 2 || b[1].first != 1 || b[1].last != 2 {
		for i, s := range b {
			t.Logf("batch %d: status %d, seq %d..%d, %d records, %d skipped", i, s.status, s.first, s.last, s.records, s.skip)
		}
		t.Error("want the second batch to hold seq 1..2 as skipped entries only")
	}
}

// TestAdmitDetailCapAndRedaction is the per-record check before a batch is serialised: the
// membership's max_upload_detail caps the detail, full is never sent, and a record that still
// holds a secret for the current pattern set is withheld (R6).
func TestAdmitDetailCapAndRedaction(t *testing.T) {
	h := newUploadHome(t, "")
	h.decision(epoch(), event.Minimal, "interactive", "default", "")
	h.decision(epoch().Add(time.Second), event.Standard, "interactive", "default", "")
	h.decision(epoch().Add(2*time.Second), event.Full, "interactive", "default", `{"a":1}`)
	token, _, err := ruletest.Expand([]byte("{{secret:github_token:1}}"), "upload-recheck")
	if err != nil {
		t.Fatal(err)
	}
	leak, err := event.NewError(h.env(epoch().Add(3*time.Second), ""), schema.EventError{Code: "test.leak"})
	if err != nil {
		t.Fatal(err)
	}
	leak.Error.Message = "value " + string(token) // written before the pattern existed
	h.appendRecord(leak)
	forged, err := event.NewError(h.env(epoch().Add(4*time.Second), ""), schema.EventError{Code: "test.forged"})
	if err != nil {
		t.Fatal(err)
	}
	forged.Detail = "full"
	h.appendRecord(forged)
	recs := h.records()
	for _, tc := range []struct {
		cap  string
		want []bool // minimal, standard, full-in-local, secret, hashed full
	}{
		{"", []bool{true, true, true, false, false}},
		{"standard", []bool{true, true, true, false, false}},
		{"minimal", []bool{true, false, false, false, false}},
		{"full", []bool{false, false, false, false, false}},
		{"unknown", []bool{false, false, false, false, false}},
	} {
		var got []bool
		for _, r := range recs {
			ev, ok := admit(r.Line, tc.cap)
			got = append(got, ok)
			if ok && (ev.Detail == "full" || bytes.Contains(mustJSON(t, ev), token)) {
				t.Errorf("cap %q seq %d: admitted at %q or with the secret", tc.cap, r.Seq, ev.Detail)
			}
		}
		if diff := cmp.Diff(tc.want, got); diff != "" {
			t.Errorf("cap %q admitted (-want +got):\n%s", tc.cap, diff)
		}
	}
	if _, ok := admit([]byte(`{"seq":1`), ""); ok {
		t.Error("an unparsable line was admitted")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// skeleton is the shape of a JSON value: object members by name, the first array element, and
// the kind of each scalar; null members are left out (the wire omits absent optional members).
func skeleton(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, m := range x {
			if m != nil {
				out[k] = skeleton(m)
			}
		}
		return out
	case []any:
		if len(x) == 0 {
			return []any{}
		}
		return []any{skeleton(x[0])}
	default:
		return fmt.Sprintf("%T", v)
	}
}

func decodeAny(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestGoldenEventsExample: a stored record equal to the example's is sent exactly as stored in a
// batch of the shape of docs/examples/guard/device-api/events.request.json, with the pending gap.
func TestGoldenEventsExample(t *testing.T) {
	example, err := os.ReadFile(examples + "events.request.json")
	if err != nil {
		t.Fatal(err)
	}
	var want EventUpload
	if err := json.Unmarshal(example, &want); err != nil {
		t.Fatal(err)
	}
	gaps := mustJSON(t, want.Gaps)
	h := newUploadHome(t, fmt.Sprintf(`{"uploaded_through_seq":48200,"acknowledged_through_seq":40111,"upload_gaps":%s}`, gaps))
	line := mustJSON(t, decodeAny(t, mustJSON(t, want.Records[0])))
	if err := os.WriteFile(filepath.Join(h.home, "events", "2026-11-22.jsonl"), append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run("timer", at(t, "2026-11-22T14:31:07.000Z")); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	b := h.control.seen()
	if len(b) != 1 {
		t.Fatalf("%d batches, want 1", len(b))
	}
	got := decodeAny(t, b[0].body)
	if diff := cmp.Diff(skeleton(decodeAny(t, example)), skeleton(got)); diff != "" {
		t.Errorf("batch shape (-example +sent):\n%s", diff)
	}
	sent := got.(map[string]any)
	ex := decodeAny(t, example).(map[string]any)
	if diff := cmp.Diff(ex["records"].([]any)[0], sent["records"].([]any)[0]); diff != "" {
		t.Errorf("record (-example +sent):\n%s", diff)
	}
	if diff := cmp.Diff(ex["gaps"], sent["gaps"]); diff != "" || sent["first_seq"] != 48201.0 || sent["last_seq"] != 48201.0 {
		t.Errorf("gaps (-example +sent):\n%s; seq %v..%v", diff, sent["first_seq"], sent["last_seq"])
	}
}

// TestDeviceStateReport: the report has the shape of state.request.json, counts the session
// modes of the last 24 hours including bypass_permission_mode, and is sent again only when its
// content changed or 15 minutes passed (FR-4.9).
func TestDeviceStateReport(t *testing.T) {
	example, err := os.ReadFile(examples + "state.request.json")
	if err != nil {
		t.Fatal(err)
	}
	h := newUploadHome(t, "")
	h.report = func(context.Context) (DeviceState, error) {
		var s DeviceState
		dec := json.NewDecoder(bytes.NewReader(example))
		dec.DisallowUnknownFields()
		return s, dec.Decode(&s)
	}
	now := epoch().Add(48 * time.Hour)
	h.decision(now.Add(-30*time.Hour), "", "unattended", "bypassPermissions", "") // older than 24 hours
	h.decision(now.Add(-2*time.Hour), "", "interactive", "default", "")
	h.decision(now.Add(-time.Hour), "", "interactive", "bypassPermissions", "")
	h.decision(now.Add(-time.Minute), "", "unattended", "bypassPermissions", "")
	if err := h.run("timer", now); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	states := h.control.states
	if len(states) != 1 {
		t.Fatalf("%d state reports, want 1", len(states))
	}
	if diff := cmp.Diff(skeleton(decodeAny(t, example)), skeleton(decodeAny(t, states[0]))); diff != "" {
		t.Errorf("state shape (-example +sent):\n%s", diff)
	}
	var sent DeviceState
	if err := json.Unmarshal(states[0], &sent); err != nil {
		t.Fatal(err)
	}
	modes := sent.SessionModesSeen24H
	if modes == nil || *modes.Interactive != 2 || *modes.Unattended != 1 || *modes.BypassPermissionMode != 2 {
		t.Errorf("session_modes_seen_24h = %s, want interactive 2, unattended 1, bypass 2", mustJSON(t, modes))
	}
	if sent.ReportedAt != now.Format(syncStamp) || *sent.Log.UploadedThroughSeq != 4 || *sent.Log.QueueRecords != 0 {
		t.Errorf("reported_at %s, log %s", sent.ReportedAt, mustJSON(t, sent.Log))
	}
	if err := h.run("timer", now.Add(10*time.Minute)); err != nil || len(h.control.states) != 1 {
		t.Errorf("unchanged after 10 minutes: %d reports, %v; want no new report", len(h.control.states), err)
	}
	if err := h.run("timer", now.Add(16*time.Minute)); err != nil || len(h.control.states) != 2 {
		t.Errorf("after 16 minutes: %d reports, %v; want a new report", len(h.control.states), err)
	}
	h.decision(now.Add(17*time.Minute), "", "interactive", "bypassPermissions", "")
	if err := h.run("timer", now.Add(18*time.Minute)); err != nil || len(h.control.states) != 3 {
		t.Errorf("after a change: %d reports, %v; want a new report", len(h.control.states), err)
	}
}

// legacyLog writes the log secruna 0.1.0 to 0.1.2 left in a home: the CLI commands named the chain by the
// 32 hex digits of SHA-256(home) (seq 1, a guard.applied in the field, carries it in its hashed part), the
// hook by the UUIDv7 form of the same digest; the head names the chain the last writer used.
func (h *uploadHome) legacyLog(ts time.Time, n int) string {
	h.t.Helper()
	sum := sha256.Sum256([]byte(h.home))
	legacy := hex.EncodeToString(sum[:])[:32]
	a, err := chain.NewAppender(chain.EventLog(), chain.GenesisLink())
	if err != nil {
		h.t.Fatal(err)
	}
	var buf bytes.Buffer
	var last time.Time
	for i := range n {
		last = ts.Add(time.Duration(i) * time.Second)
		env := h.env(last, "")
		if i == 0 {
			env.FirstOfFile, env.ChainID, env.OS = true, legacy, "darwin"
		}
		rec, err := event.NewError(env, schema.EventError{Code: "test.legacy"})
		if err != nil {
			h.t.Fatal(err)
		}
		line, err := event.Seal(a, rec)
		if err != nil {
			h.t.Fatal(err)
		}
		buf.Write(append(line, '\n'))
	}
	file := ts.Format("2006-01-02") + ".jsonl"
	head := mustJSON(h.t, map[string]any{"chain_id": legacy, "seq": a.Head().Seq, "hash": a.Head().Hash, "file": file, "offset_end": buf.Len(), "ts": last.Format(syncStamp)})
	if os.WriteFile(filepath.Join(h.home, "events", file), buf.Bytes(), 0o600) != nil || os.WriteFile(filepath.Join(h.home, "state", "chain-head.json"), head, 0o600) != nil {
		h.t.Fatal("write the legacy log")
	}
	return legacy
}

// TestUploadLegacyChainID (INC-20261213-enrol): a home whose log was written by secruna 0.1.2 completes its
// first upload. The batch names the chain by the UUIDv7 form Control accepts, the one record whose hashed part
// carries the old 32-hex chain_id is withheld as a skipped entry so the chain stays verifiable, and every
// other record is accepted; before the fix Control answered 400 events.invalid to every batch.
func TestUploadLegacyChainID(t *testing.T) {
	h := newUploadHome(t, "")
	lg, err := eventlog.Open(eventlog.Config{Home: h.home, ChainID: eventlog.HomeChainID(h.home), OS: "darwin", Version: "0.1.3", Now: func() time.Time { return h.now }, NewID: h.newID})
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	h.legacyLog(epoch(), 3)
	h.decision(epoch().Add(time.Minute), "", "interactive", "default", "")
	h.configure = func(cfg *SyncConfig) { cfg.ChainID = "" } // the chain the head names, as secruna sync does
	if err := h.run("manual", epoch().Add(time.Hour)); err != nil {
		for i, s := range h.control.seen() {
			t.Logf("batch %d: status %d, seq %d..%d, %d records, %d skipped", i, s.status, s.first, s.last, s.records, s.skip)
		}
		t.Fatalf("Sync: %v", err)
	}
	b := h.control.seen()
	var sent struct {
		ChainID string `json:"chain_id"`
	}
	if len(b) == 0 || json.Unmarshal(b[0].body, &sent) != nil || sent.ChainID != eventlog.HomeChainID(h.home) {
		t.Fatalf("batch chain_id = %q, want %q", sent.ChainID, eventlog.HomeChainID(h.home))
	}
	c := h.control
	if diff := cmp.Diff([]int64{2, 3, 4}, c.seqs); diff != "" {
		t.Errorf("records Control stored (-want +got):\n%s", diff)
	}
	if c.breaks != 0 || h.uploaded() != 4 || b[0].skip != 1 {
		t.Errorf("chain breaks %d, uploaded_through_seq %d, skipped %d; want 0, 4, 1", c.breaks, h.uploaded(), b[0].skip)
	}
}

// TestUploadLegacyEventID (INC-20261213-enrol): a home whose log holds records written by secruna 0.1.0 to
// 0.1.3, whose ids are 26 random characters, completes its upload. A record whose id Control refuses (first
// digit above 7, so more than 128 bits) is withheld as a skipped entry, which keeps the chain verifiable; a
// legacy id Control decodes is sent like any other; before the fix Control answered 400 events.invalid to every
// batch, on every device.
func TestUploadLegacyEventID(t *testing.T) {
	h := newUploadHome(t, "")
	ids := []string{"evt_th6xw0z1y465b0ssm33nkspkgr", "", "evt_zzzzzzzzzzzzzzzzzzzzzzzzzz", "evt_7e3k0yq5d8wzg1m4c2n6p9r0sb", ""}
	for i, id := range ids {
		rec, err := event.NewError(h.env(epoch().Add(time.Duration(i)*time.Second), ""), schema.EventError{Code: "test.legacy"})
		if err != nil {
			t.Fatal(err)
		}
		if id != "" {
			rec.ID = id // as 0.1.3 wrote it; the constructors refuse such an id now
		}
		h.appendRecord(rec)
	}
	if err := h.run("manual", epoch().Add(time.Hour)); err != nil {
		for i, s := range h.control.seen() {
			t.Logf("batch %d: status %d, seq %d..%d, %d records, %d skipped", i, s.status, s.first, s.last, s.records, s.skip)
		}
		t.Fatalf("Sync: %v", err)
	}
	c := h.control
	if diff := cmp.Diff([]int64{2, 4, 5}, c.seqs); diff != "" {
		t.Errorf("records Control stored (-want +got):\n%s", diff)
	}
	if b := c.seen(); c.breaks != 0 || h.uploaded() != 5 || len(b) == 0 || b[0].skip != 2 {
		t.Errorf("chain breaks %d, uploaded_through_seq %d, batches %d; want 0, 5 and 2 skipped", c.breaks, h.uploaded(), len(b))
	}
}
