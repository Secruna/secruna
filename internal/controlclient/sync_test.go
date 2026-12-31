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
	"maps"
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
	"github.com/secruna/secruna/pkg/policy/bundle"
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
	// ack and stateAnswer, when set, replace the body of a 200 to the n-th batch (nil keeps it) and to a report.
	ack         func(n int) []byte
	stateAnswer []byte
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
		if c.stateAnswer != nil {
			return respond(200, json.RawMessage(c.stateAnswer))
		}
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
	breaks := c.breaks
	if store && status == 200 {
		seen.accepted, seen.dup = c.store(b)
	}
	c.batches = append(c.batches, seen)
	if fault != nil {
		return nil, fault
	}
	if status != 200 {
		code := "events.rejected"
		if status == http.StatusForbidden {
			code = "device.revoked"
		}
		return respond(status, map[string]string{"code": code})
	}
	if c.ack != nil {
		if raw := c.ack(len(c.batches) - 1); raw != nil {
			return respond(200, json.RawMessage(raw))
		}
	}
	chainStatus := "continuous"
	if len(b.Gaps) > 0 {
		chainStatus = "gap_recorded"
	}
	if c.breaks > breaks {
		chainStatus = "discontinuity_recorded"
	}
	return respond(200, map[string]any{"accepted": seen.accepted, "duplicates": seen.dup, "acknowledged_through_seq": c.lastSeq, "acknowledged_through_hash": c.lastHash, "chain_status": chainStatus, "server_time": "2026-11-22T14:31:07.020Z"})
}

// store keeps new records by id and checks chain continuity; it returns accepted and duplicates. A new record at
// or below the acknowledged position is stored and breaks the chain; the position never moves back.
func (c *eventsControl) store(b EventUpload) (accepted, duplicates int) {
	if c.ids == nil {
		c.ids = map[string]bool{}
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
		// As in Control's continuity check, a jump is explained only by one declared gap that covers it exactly.
		declared := !e.skipped && e.seq > c.lastSeq+1 && slices.ContainsFunc(b.Gaps, func(g batchGap) bool {
			return g.FromSeq == c.lastSeq+1 && g.ToSeq == e.seq-1 && g.LastHash == e.prev
		})
		if declared {
			c.gaps++
		} else if c.lastSeq != 0 && (e.seq != c.lastSeq+1 || (!e.skipped && e.prev != c.lastHash)) {
			c.breaks++
		}
		if e.seq > c.lastSeq {
			c.lastSeq, c.lastHash = e.seq, e.hash
		}
	}
	return accepted, duplicates
}

// backup returns a function that puts the stored events back to what they are now, as a restore does.
func (c *eventsControl) backup() (restore func()) {
	ids, seqs, seq, hash := maps.Clone(c.ids), slices.Clone(c.seqs), c.lastSeq, c.lastHash
	return func() { c.ids, c.seqs, c.lastSeq, c.lastHash = ids, seqs, seq, hash }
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

// fillers writes a fresh log of n guard.error records at ts, whose stored lines are about size bytes, with its
// head, and returns the size of each line, newline included. Only the first two records and the last are sealed;
// the others repeat the second under their own seq, so the log suits a test that reads and measures it, not one
// that verifies its chain.
func (h *uploadHome) fillers(ts time.Time, n, size int) []int64 {
	h.t.Helper()
	seal := func(prev chain.Link) ([]byte, chain.Link) {
		a, err := chain.NewAppender(chain.EventLog(), prev)
		if err != nil {
			h.t.Fatal(err)
		}
		env := h.env(ts, "")
		env.FirstOfFile, env.ChainID, env.OS = prev.Seq == 0, uploadChain, "linux"
		rec, err := event.NewError(env, schema.EventError{Code: "test.filler"})
		if err != nil {
			h.t.Fatal(err)
		}
		rec.Error.Message = strings.Repeat("x", size-300)
		line, err := event.Seal(a, rec)
		if err != nil {
			h.t.Fatal(err)
		}
		return append(line, '\n'), a.Head()
	}
	first, link := seal(chain.GenesisLink())
	second, link := seal(link)
	before, after, ok := bytes.Cut(second, []byte(`"seq":2,`))
	if !ok {
		h.t.Fatal("fixture: the sealed record names no seq")
	}
	last, link := seal(chain.Link{Seq: int64(n - 1), Hash: link.Hash})
	var buf bytes.Buffer
	sizes := make([]int64, 0, n)
	for seq := 1; seq <= n; seq++ {
		start := buf.Len()
		switch seq {
		case 1:
			buf.Write(first)
		case n:
			buf.Write(last)
		default:
			buf.Write(before)
			fmt.Fprintf(&buf, `"seq":%d,`, seq)
			buf.Write(after)
		}
		sizes = append(sizes, int64(buf.Len()-start))
	}
	file := ts.Format("2006-01-02") + ".jsonl"
	head := mustJSON(h.t, map[string]any{"chain_id": uploadChain, "seq": link.Seq, "hash": link.Hash, "file": file, "offset_end": buf.Len(), "ts": ts.Format(syncStamp)})
	if os.WriteFile(filepath.Join(h.home, "events", file), buf.Bytes(), 0o600) != nil || os.WriteFile(filepath.Join(h.home, "state", "chain-head.json"), head, 0o600) != nil {
		h.t.Fatal("write the fixture log")
	}
	return sizes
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
	sizes := h.fillers(now.Add(-time.Hour), 3900, 16000) // 3,900 lines of about 16,000 bytes
	var total int64
	for _, size := range sizes {
		total += size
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
	for _, size := range sizes[gaps[0].ToSeq:] {
		rest += size
	}
	if rest > 52_428_800 || rest+sizes[gaps[0].ToSeq-1] <= 52_428_800 {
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

// TestUpload413SingleRecord: a 413 to a batch of one record cannot be halved further: the run ends with
// back-off and a guard.error, the cursor stays, and the next run sends the same batch under the same key.
func TestUpload413SingleRecord(t *testing.T) {
	h := newUploadHome(t, "")
	h.decision(epoch(), "", "interactive", "default", "")
	h.decision(epoch().Add(time.Second), "", "interactive", "default", "")
	h.control.answer = func(int, EventUpload) (int, error, bool) { return http.StatusRequestEntityTooLarge, nil, false }
	if err := h.run("timer", epoch().Add(time.Hour)); err == nil {
		t.Fatal("Sync with every batch refused as too large: no error")
	}
	if s := h.state(); s.Uploaded != 0 || s.Backoff.Failures != 1 || s.LastError == nil || *s.LastError != "sync.http_413" {
		t.Errorf("sync.json = %+v; want cursor 0, one failure, sync.http_413", s)
	}
	recs := h.records()
	var last schema.Event
	if err := json.Unmarshal(recs[len(recs)-1].Line, &last); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 || last.Error == nil || last.Error.Code != "sync.http_413" {
		t.Errorf("log: %d records, the last of type %s; want a third, guard.error sync.http_413", len(recs), last.Type)
	}
	h.control.answer = nil
	if err := h.run("manual", epoch().Add(2*time.Hour)); err != nil {
		t.Fatalf("Sync once Control accepts: %v", err)
	}
	b := h.control.seen()
	var sizes []int
	for _, s := range b {
		sizes = append(sizes, s.records)
	}
	if diff := cmp.Diff([]int{2, 1, 1, 2}, sizes); diff != "" {
		t.Fatalf("batch sizes (-want +got):\n%s", diff)
	}
	if b[1].key != b[2].key || b[0].key == b[1].key {
		t.Errorf("keys %q, %q, %q; want a new key after halving and the same key on retry", b[0].key, b[1].key, b[2].key)
	}
	if diff := cmp.Diff(seqRange(1, 3), h.control.seqs); diff != "" || h.uploaded() != 3 {
		t.Errorf("stored (-want +got):\n%s; uploaded_through_seq %d", diff, h.uploaded())
	}
}

// TestUploadRevoked: a 403 device.revoked during the upload stops the run: the cursor keeps the batches
// acknowledged before, no state report follows, and no later run contacts Control (§14.3).
func TestUploadRevoked(t *testing.T) {
	h := newUploadHome(t, "")
	h.report = func(context.Context) (DeviceState, error) { return DeviceState{SyncTimer: "declined"}, nil }
	for i := range 4 {
		h.decision(epoch().Add(time.Duration(i)*time.Second), "", "interactive", "default", "")
	}
	statuses := []int{http.StatusRequestEntityTooLarge, http.StatusOK, http.StatusForbidden}
	h.control.answer = func(n int, _ EventUpload) (int, error, bool) { return statuses[n], nil, true }
	if err := h.run("timer", epoch().Add(time.Hour)); !errors.Is(err, ErrRevoked) {
		t.Fatalf("Sync = %v, want ErrRevoked", err)
	}
	if s := h.state(); s.Uploaded != 2 || s.Backoff.Failures != 0 || s.LastError == nil || *s.LastError != "sync.revoked" {
		t.Errorf("sync.json = %+v; want cursor 2, no back-off, sync.revoked", s)
	}
	h.checkRevoked(3, 0)
}

// checkRevoked checks that the revocation is recorded, that Control saw the given numbers of batches and
// reports, and that a further manual run sends nothing.
func (h *uploadHome) checkRevoked(batches, reports int) {
	h.t.Helper()
	var device struct {
		RevokedAt string `json:"revoked_at"`
	}
	if err := json.Unmarshal(h.file("control/device.json"), &device); err != nil || device.RevokedAt == "" {
		h.t.Errorf("device.json: revoked_at %q, %v; want the time of the revocation", device.RevokedAt, err)
	}
	if err := h.run("manual", h.now.Add(time.Hour)); !errors.Is(err, ErrRevoked) {
		h.t.Errorf("Sync of a revoked device = %v, want ErrRevoked", err)
	}
	if b, s := len(h.control.seen()), len(h.control.states); b != batches || s != reports {
		h.t.Errorf("Control saw %d batches and %d state reports, want %d and %d", b, s, batches, reports)
	}
}

// TestUploadUnacknowledged: a 200 that does not acknowledge the whole batch is a failure: the cursor stays, the
// run ends with back-off, and the next run sends the batch again under the same key.
func TestUploadUnacknowledged(t *testing.T) {
	for name, body := range map[string]string{
		"short":         `{"acknowledged_through_seq":2,"acknowledged_through_hash":""}`,
		"absent":        `{"accepted":3}`,
		"null":          `{"acknowledged_through_seq":null}`,
		"not a number":  `{"acknowledged_through_seq":"3"}`,
		"not an object": `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newUploadHome(t, "")
			for i := range 3 {
				h.decision(epoch().Add(time.Duration(i)*time.Second), "", "interactive", "default", "")
			}
			h.control.ack = func(n int) []byte {
				if n == 0 {
					return []byte(body)
				}
				return nil
			}
			if err := h.run("timer", epoch().Add(time.Hour)); err == nil {
				t.Fatal("Sync without an acknowledgement of the batch: no error")
			}
			if s := h.state(); s.Uploaded != 0 || s.Backoff.Failures != 1 || s.LastError == nil || *s.LastError != "sync.events_response" {
				t.Errorf("sync.json = %+v; want cursor 0, one failure, sync.events_response", s)
			}
			if err := h.run("manual", epoch().Add(2*time.Hour)); err != nil {
				t.Fatalf("retry: %v", err)
			}
			if b := h.control.seen(); len(b) != 2 || b[0].key != b[1].key || b[1].dup != 3 || h.uploaded() != 3 {
				t.Errorf("%d batches, uploaded_through_seq %d; want the batch again under its key and 3", len(b), h.uploaded())
			}
		})
	}
}

// TestUploadRetentionGap: records that retention deleted before they were sent are declared as one gap, which
// stays declared until a batch is acknowledged, so the server records a gap and no break.
func TestUploadRetentionGap(t *testing.T) {
	h := newUploadHome(t, "")
	lg, err := eventlog.Open(eventlog.Config{Home: h.home, ChainID: uploadChain, OS: "linux", Version: "0.1.0", RetentionDays: 2, Now: func() time.Time { return h.now }, NewID: h.newID})
	if err != nil {
		t.Fatal(err)
	}
	h.log = lg
	const day = 24 * time.Hour
	h.decision(epoch(), "", "interactive", "default", "")
	h.decision(epoch().Add(time.Hour), "", "interactive", "default", "")
	if err := h.run("timer", epoch().Add(2*time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	h.decision(epoch().Add(3*time.Hour), "", "interactive", "default", "") // seq 3, pruned
	h.decision(epoch().Add(day), "", "interactive", "default", "")         // seq 4, pruned
	h.decision(epoch().Add(4*day), "", "interactive", "default", "")       // seq 5
	h.now = epoch().Add(4*day + time.Hour)
	if files, err := h.log.Prune(t.Context()); err != nil || len(files) != 2 {
		t.Fatalf("Prune deleted %v, %v; want two daily files", files, err)
	}
	left := h.records()
	if len(left) != 1 || left[0].Seq != 5 {
		t.Fatalf("fixture: %d records left, want seq 5 only", len(left))
	}
	h.control.answer = func(n int, _ EventUpload) (int, error, bool) {
		if n == 1 {
			return http.StatusServiceUnavailable, nil, false
		}
		return http.StatusOK, nil, true
	}
	if err := h.run("timer", h.now); err == nil {
		t.Fatal("Sync with Control answering 503: no error")
	}
	if err := h.run("manual", h.now.Add(time.Hour)); err != nil {
		t.Fatalf("retry: %v", err)
	}
	b := h.control.seen()
	if len(b) != 3 {
		t.Fatalf("%d batches, want 3", len(b))
	}
	want := []batchGap{{FromSeq: 3, ToSeq: 4, Count: 2, LastHash: left[0].PrevHash, Reason: "retention"}}
	for _, s := range b[1:] {
		var sent EventUpload
		if err := json.Unmarshal(s.body, &sent); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, sent.Gaps); diff != "" {
			t.Errorf("declared gaps (-want +got):\n%s", diff)
		}
	}
	if c := h.control; c.gaps != 1 || c.breaks != 0 || h.uploaded() != 5 {
		t.Errorf("server: %d gaps, %d breaks; uploaded_through_seq %d; want 1, 0, 5", c.gaps, c.breaks, h.uploaded())
	}
}

// TestUploadDropInterrupted: a run that ends after the guard.sync.gap record and before sync.json is written leaves
// the old cursor. The next run takes the dropped range from that record: it writes no second record for the range,
// and records that became too old meanwhile get a record of their own (§14.4.1 step 2).
func TestUploadDropInterrupted(t *testing.T) {
	const day = 24 * time.Hour
	for name, tc := range map[string]struct {
		next   time.Duration // the time of the next run after the interrupted one
		pruned bool          // retention deletes the first daily file in between
		want   [][2]int64    // the ranges of the guard.sync.gap records
	}{
		"same range":           {time.Hour, false, [][2]int64{{1, 2}}},
		"more records aged":    {day, false, [][2]int64{{1, 2}, {3, 3}}},
		"part of range pruned": {time.Hour, true, [][2]int64{{1, 2}}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newUploadHome(t, "")
			for i := range 9 { // one record a day: seq 1..9
				h.decision(epoch().Add(time.Duration(i)*day), "", "interactive", "default", "")
			}
			h.control.answer = func(int, EventUpload) (int, error, bool) { return http.StatusServiceUnavailable, nil, false }
			now := epoch().Add(8*day + time.Hour) // seq 1 and 2 are more than 7 days old
			if err := h.run("timer", now); err == nil {
				t.Fatal("Sync with Control answering 503: no error")
			}
			if err := os.Remove(filepath.Join(h.home, "state", "sync.json")); err != nil {
				t.Fatal(err)
			}
			if tc.pruned {
				if err := os.Remove(filepath.Join(h.home, "events", epoch().Format("2006-01-02")+".jsonl")); err != nil {
					t.Fatal(err)
				}
			}
			h.control.answer = nil
			if err := h.run("timer", now.Add(tc.next)); err != nil {
				t.Fatalf("Sync after the interrupted run: %v", err)
			}
			var got [][2]int64
			for _, g := range h.gapRecords() {
				got = append(got, [2]int64{g.FromSeq, g.ToSeq})
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ranges of the gap records (-want +got):\n%s", diff)
			}
			to := tc.want[len(tc.want)-1][1]
			last := h.records()[len(h.records())-1].Seq
			c := h.control
			if diff := cmp.Diff(seqRange(to+1, last), c.seqs); diff != "" {
				t.Errorf("records the server stored (-want +got):\n%s", diff)
			}
			if c.gaps != 1 || c.breaks != 0 || h.uploaded() != last {
				t.Errorf("server: %d gaps, %d breaks; uploaded_through_seq %d; want 1, 0, %d", c.gaps, c.breaks, h.uploaded(), last)
			}
		})
	}
}

// TestUploadDropRecordMismatch: a guard.sync.gap record that does not describe the queue (another last_hash, a range
// past the record itself, a withheld record) drops nothing: every record is sent.
func TestUploadDropRecordMismatch(t *testing.T) {
	h := newUploadHome(t, "")
	for i := range 3 {
		h.decision(epoch().Add(time.Duration(i)*time.Second), "", "interactive", "default", "")
	}
	recs := h.records()
	for _, g := range []schema.Gap{
		{FromSeq: 1, ToSeq: 2, Count: 2, LastHash: recs[0].Hash, Reason: "queue_age"},
		{FromSeq: 1, ToSeq: 99, Count: 99, LastHash: recs[2].Hash, Reason: "queue_size"},
		{FromSeq: 1, ToSeq: 1, Count: 1, LastHash: recs[0].Hash, Reason: "redaction_recheck"},
		{FromSeq: 2, ToSeq: 3, Count: 2, LastHash: recs[2].Hash, Reason: "queue_age"},
	} {
		rec, err := event.NewSyncGap(h.env(epoch().Add(time.Minute), ""), g)
		if err != nil {
			t.Fatal(err)
		}
		h.appendRecord(rec)
	}
	if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if diff := cmp.Diff(seqRange(1, 7), h.control.seqs); diff != "" {
		t.Errorf("records the server stored (-want +got):\n%s", diff)
	}
}

// TestUploadGapsMerged: while Control refuses the events, every run can drop records. The ranges follow each other
// and are declared as one gap, the only form Control accepts as an explanation of the jump, and sync.json does
// not grow with the number of runs. Entries that an earlier version kept apart are merged too.
func TestUploadGapsMerged(t *testing.T) {
	const day = 24 * time.Hour
	h := newUploadHome(t, "")
	for i := range 12 { // one record a day: seq 1..12
		h.decision(epoch().Add(time.Duration(i)*day), "", "interactive", "default", "")
	}
	recs := h.records()
	h.control.answer = func(int, EventUpload) (int, error, bool) { return http.StatusServiceUnavailable, nil, false }
	var dropped int64
	for i := range 4 {
		if err := h.run("manual", epoch().Add(time.Duration(8+i)*day+time.Hour)); err == nil {
			t.Fatal("Sync with Control answering 503: no error")
		}
	}
	for _, r := range recs[:5] {
		dropped += r.Size
	}
	want := []batchGap{{FromSeq: 1, ToSeq: 5, Count: 5, Bytes: &dropped, LastHash: recs[4].Hash, Reason: "queue_age"}}
	var st syncState
	if err := json.Unmarshal(h.file("state/sync.json"), &st); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, st.UploadGaps); diff != "" {
		t.Errorf("upload_gaps (-want +got):\n%s", diff)
	}
	if n := len(h.gapRecords()); n != 4 {
		t.Errorf("%d guard.sync.gap records, want one per run", n)
	}

	// The same state as an earlier version left it: one entry per run, and a batch in flight under its key.
	apart := []batchGap{
		{FromSeq: 1, ToSeq: 2, Count: 2, LastHash: recs[1].Hash, Reason: "retention"},
		{FromSeq: 3, ToSeq: 5, Count: 3, Bytes: &dropped, LastHash: recs[4].Hash, Reason: "queue_age"},
	}
	oldKey := st.UploadBatch.Key
	st.UploadGaps = apart
	if err := os.WriteFile(filepath.Join(h.home, "state", "sync.json"), mustJSON(t, st), 0o600); err != nil {
		t.Fatal(err)
	}
	h.control.answer = nil
	if err := h.run("manual", epoch().Add(11*day+2*time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	c := h.control
	if c.gaps != 1 || c.breaks != 0 {
		t.Errorf("server: %d gaps recorded, %d chain breaks; want 1 and 0", c.gaps, c.breaks)
	}
	b := c.seen()
	var sent EventUpload
	if err := json.Unmarshal(b[len(b)-1].body, &sent); err != nil {
		t.Fatal(err)
	}
	// The size of the retention range is unknown, so the merged range states none.
	want = []batchGap{{FromSeq: 1, ToSeq: 5, Count: 5, LastHash: recs[4].Hash, Reason: "queue_age"}}
	if diff := cmp.Diff(want, sent.Gaps); diff != "" {
		t.Errorf("declared gaps (-want +got):\n%s", diff)
	}
	if b[len(b)-1].key == oldKey {
		t.Error("a batch with other gaps was sent under the key of the batch in flight")
	}
}

// TestUploadPrunedDuringRun: retention may delete a daily file between two batches of a run. The run ends with
// an error, the cursor stays at the last acknowledged record, and the next run declares the deleted range.
func TestUploadPrunedDuringRun(t *testing.T) {
	h := newUploadHome(t, "")
	for d := range 3 { // seq 1..6, two a day
		for i := range 2 {
			h.decision(epoch().Add(time.Duration(d)*24*time.Hour+time.Duration(i)*time.Hour), "", "interactive", "default", "")
		}
	}
	h.control.answer = func(n int, _ EventUpload) (int, error, bool) {
		switch n {
		case 0:
			return http.StatusRequestEntityTooLarge, nil, false // the next batch holds seq 1..3
		case 1:
			for _, day := range []string{"2026-11-01", "2026-11-02"} {
				if err := os.Remove(filepath.Join(h.home, "events", day+".jsonl")); err != nil {
					t.Error(err)
				}
			}
		}
		return http.StatusOK, nil, true
	}
	now := epoch().Add(3 * 24 * time.Hour)
	if err := h.run("timer", now); err == nil {
		t.Fatal("Sync with a queued record deleted: no error")
	}
	if got := h.uploaded(); got != 3 || len(h.control.seen()) != 2 {
		t.Fatalf("uploaded_through_seq = %d after %d batches, want 3 after 2", got, len(h.control.seen()))
	}
	if err := h.run("timer", now.Add(time.Hour)); err != nil {
		t.Fatalf("next run: %v", err)
	}
	c := h.control
	if diff := cmp.Diff([]int64{1, 2, 3, 5, 6}, c.seqs); diff != "" {
		t.Errorf("records the server stored (-want +got):\n%s", diff)
	}
	if c.gaps != 1 || c.breaks != 0 || h.uploaded() != 6 {
		t.Errorf("server: %d gaps, %d breaks; uploaded_through_seq %d; want 1, 0, 6", c.gaps, c.breaks, h.uploaded())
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

// TestUploadMembershipDetailCap: the max_upload_detail of the held, signed membership caps what a whole sync run
// sends; the records above it are listed in skipped, so the chain stays continuous (NFR-3.8).
func TestUploadMembershipDetailCap(t *testing.T) {
	for limit, want := range map[string][]int64{"minimal": {1}, "standard": {1, 2, 3}} {
		t.Run(limit, func(t *testing.T) {
			h := newUploadHome(t, "")
			m := payloadOf[bundle.Membership](t, syncVectors(t)["BV-04"].Envelope)
			m.Settings.MaxUploadDetail = limit
			if err := os.WriteFile(filepath.Join(h.home, "control", "membership.dsse.json"), sealWith(t, kidPinned, bundle.MembershipPayloadType, m), 0o600); err != nil {
				t.Fatal(err)
			}
			h.decision(epoch(), event.Minimal, "interactive", "default", "")
			h.decision(epoch().Add(time.Second), event.Standard, "interactive", "default", "")
			h.decision(epoch().Add(2*time.Second), event.Full, "interactive", "default", `{"a":1}`)
			if err := h.run("timer", epoch().Add(time.Hour)); err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if diff := cmp.Diff(want, h.control.seqs); diff != "" {
				t.Errorf("records the server stored (-want +got):\n%s", diff)
			}
			b := h.control.seen()
			if len(b) == 0 || b[0].records+b[0].skip != 3 || h.control.breaks != 0 {
				t.Errorf("batches %d, %d chain breaks; want the other records listed in skipped", len(b), h.control.breaks)
			}
			for _, s := range b {
				if bytes.Contains(s.body, []byte(`"detail":"full"`)) || (limit == "minimal" && bytes.Contains(s.body, []byte(`"detail":"standard"`))) {
					t.Errorf("a batch holds detail above the cap %q", limit)
				}
			}
		})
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

// TestUploadAfterServerRestore: a server restored from a backup no longer holds the records that it acknowledged
// since. The first batch after the restore breaks its chain, so the device sends the records of the last 7 days
// once more, in the same run; what the server still holds is a duplicate. A withheld record is not logged again.
func TestUploadAfterServerRestore(t *testing.T) {
	day := 24 * time.Hour
	for _, tc := range []struct {
		name     string
		lost     []time.Duration // the times of the records acknowledged after the backup
		next     time.Duration   // the time of the first record after the restore
		withheld bool            // one more record after lost is withheld
		batches  int             // the batches of the run after the restore
		want     []int64         // what the server holds at the end, sorted
	}{
		{"everything lost is recent", []time.Duration{time.Hour, 2 * time.Hour, 3 * time.Hour}, day, false, 2, seqRange(1, 6)},
		{"a withheld record among the lost", []time.Duration{time.Hour, 2 * time.Hour}, day, true, 2, []int64{1, 2, 3, 4, 6, 7}},
		{"a part is over 7 days old", []time.Duration{time.Hour, 5 * day}, 8 * day, false, 2, []int64{1, 2, 4, 5}},
		{"everything is over 7 days old", []time.Duration{time.Hour, 2 * time.Hour}, 9 * day, false, 1, []int64{1, 2, 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUploadHome(t, "")
			c := h.control
			record := func(at time.Duration) { h.decision(epoch().Add(at), "", "interactive", "default", "") }
			run := func(at time.Duration) {
				t.Helper()
				if err := h.run("timer", epoch().Add(at)); err != nil {
					t.Fatalf("Sync: %v", err)
				}
			}
			record(0)
			record(time.Minute)
			run(2 * time.Minute)
			restore := c.backup()
			last := time.Duration(0)
			for _, at := range tc.lost {
				record(at)
				last = at
			}
			if tc.withheld {
				last += time.Minute
				forged, err := event.NewError(h.env(epoch().Add(last), ""), schema.EventError{Code: "test.forged"})
				if err != nil {
					t.Fatal(err)
				}
				forged.Detail = "full"
				h.appendRecord(forged)
			}
			run(last + time.Minute)
			restore()

			record(tc.next)
			n := len(c.seen())
			run(tc.next + time.Minute)
			if got := len(c.seen()) - n; got != tc.batches {
				t.Errorf("%d batches after the restore, want %d", got, tc.batches)
			}
			if diff := cmp.Diff(tc.want, slices.Sorted(slices.Values(c.seqs))); diff != "" {
				t.Errorf("records the server holds (-want +got):\n%s", diff)
			}
			newest := tc.want[len(tc.want)-1]
			if h.uploaded() != newest {
				t.Errorf("uploaded_through_seq = %d, want %d", h.uploaded(), newest)
			}
			wantGaps := 0
			if tc.withheld {
				wantGaps = 1
			}
			if got := len(h.gapRecords()); got != wantGaps {
				t.Errorf("%d guard.sync.gap records, want %d", got, wantGaps)
			}

			// It happens once: the next run sends nothing, and a new record goes alone.
			n = len(c.seen())
			run(tc.next + time.Hour)
			if got := len(c.seen()); got != n {
				t.Errorf("the next run sent %d batches, want none", got-n)
			}
			record(tc.next + 2*time.Hour)
			run(tc.next + 3*time.Hour)
			if b := c.seen()[n:]; len(b) != 1 || b[0].first != newest+1 || b[0].records != 1 {
				t.Errorf("after a new record: %d batches, want one with seq %d", len(b), newest+1)
			}
		})
	}
}

// TestUploadBrokenLogIsNotSentAgain: a chain that is broken in the device's own log is no loss of the server, so
// the answer discontinuity_recorded does not make the device send its records again.
func TestUploadBrokenLogIsNotSentAgain(t *testing.T) {
	h := newUploadHome(t, "")
	h.decision(epoch(), "", "interactive", "default", "")
	if err := h.run("timer", epoch().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for i := range 3 { // seq 2..4
		h.decision(epoch().Add(time.Hour+time.Duration(i)*time.Second), "", "interactive", "default", "")
	}
	third := h.records()[2]
	file := filepath.Join(h.home, "events", epoch().Format("2006-01-02")+".jsonl")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	broken := bytes.Replace(raw, []byte(`"prev_hash":"`+third.PrevHash), []byte(`"prev_hash":"sha256:`+strings.Repeat("1", 64)), 1)
	if bytes.Equal(broken, raw) || os.WriteFile(file, broken, 0o600) != nil { //nolint:gosec // G703: a file of the test's own temporary home.
		t.Fatal("fixture: the log is not changed")
	}
	if err := h.run("timer", epoch().Add(2*time.Hour)); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	c := h.control
	if c.breaks == 0 {
		t.Fatal("fixture: the server saw no broken chain")
	}
	if len(c.seen()) != 2 || h.uploaded() != 4 {
		t.Errorf("%d batches, uploaded_through_seq = %d; want 2 and 4", len(c.seen()), h.uploaded())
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

// reportedErrors runs one sync of h against control at now, whose State callback returns local as policy.last_error,
// and returns the error of Sync and the policy.last_error of each device-state report the run sent.
func reportedErrors(t *testing.T, h *syncHome, control *stateControl, now time.Time, local *string) ([]*string, error) {
	t.Helper()
	cfg := h.config("manual")
	h.now, cfg.Transport, control.states = now, control, nil
	cfg.State = func(context.Context) (DeviceState, error) {
		s := DeviceState{SyncTimer: "declined"}
		s.Policy.LastError = local
		return s, nil
	}
	err := Sync(t.Context(), cfg)
	var got []*string
	for _, raw := range control.states {
		var sent DeviceState
		if e := json.Unmarshal(raw, &sent); e != nil {
			t.Fatal(e)
		}
		got = append(got, sent.Policy.LastError)
	}
	return got, err
}

// TestDeviceStateReportsRejection: the report of a run that rejected a document carries the rejection of that run as
// policy.last_error, which is how Control counts the device as rejected. The next clean run sends a new report without
// it.
func TestDeviceStateReportsRejection(t *testing.T) {
	vs := syncVectors(t)
	v, membership := vs["BV-01"], []byte(vs["BV-04"].Envelope)
	stranger := sealWith(t, kidStranger, bundle.MembershipPayloadType, payloadOf[bundle.Membership](t, membership))
	for _, tc := range []struct {
		name, state        string
		membership, bundle []byte
		local              *string
		want               string
	}{
		{name: "bundle", membership: membership, bundle: vs["BV-13"].Envelope, want: "bundle rejected: signature_invalid"},
		{name: "membership", membership: stranger, bundle: v.Envelope, want: "membership rejected: unknown_key"},
		{name: "another rejection in the run before", state: `{"last_error":"membership rejected: rollback"}`, membership: membership, bundle: vs["BV-13"].Envelope, want: "bundle rejected: signature_invalid"},
		{name: "an error of the local state is kept", membership: membership, bundle: vs["BV-13"].Envelope, local: ptr("local policy not assessed"), want: "local policy not assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, v.KeySet, membership, heldBundle(t, vs), tc.state)
			now := at(t, v.Now)
			got, err := reportedErrors(t, h, &stateControl{membership: tc.membership, bundle: tc.bundle}, now, tc.local)
			if !errors.Is(err, ErrRejected) {
				t.Fatalf("Sync = %v, want ErrRejected", err)
			}
			if diff := cmp.Diff([]*string{&tc.want}, got); diff != "" {
				t.Fatalf("last_error of the reports of the rejected run (-want +got):\n%s", diff)
			}
			got, err = reportedErrors(t, h, &stateControl{membership: membership, bundle: v.Envelope}, now.Add(time.Minute), nil)
			if err != nil {
				t.Fatalf("clean Sync: %v", err)
			}
			if diff := cmp.Diff([]*string{nil}, got); diff != "" {
				t.Errorf("last_error of the reports of the clean run (-want +got):\n%s", diff)
			}
		})
	}
}

// TestDeviceStateOmitsOtherErrors: a last_error that an earlier run left in sync.json, and a failed fsync of the event
// log in this run, are not reported as a rejection by a run that rejected nothing.
func TestDeviceStateOmitsOtherErrors(t *testing.T) {
	vs := syncVectors(t)
	v, membership := vs["BV-01"], []byte(vs["BV-04"].Envelope)
	for _, tc := range []struct {
		name, state string
		flush       error
	}{
		{name: "stale rejection", state: `{"last_error":"bundle rejected: signature_invalid"}`},
		{name: "event log not flushed", flush: errors.New("fsync")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSyncHome(t, v.KeySet, membership, heldBundle(t, vs), tc.state)
			control := &stateControl{membership: membership, bundle: v.Envelope}
			cfg := h.config("manual")
			h.now, cfg.Transport = at(t, v.Now), control
			cfg.FlushLog = func(context.Context) error { return tc.flush }
			cfg.State = func(context.Context) (DeviceState, error) { return DeviceState{SyncTimer: "declined"}, nil }
			if err := Sync(t.Context(), cfg); err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if len(control.states) != 1 {
				t.Fatalf("%d state reports, want 1", len(control.states))
			}
			var sent DeviceState
			if err := json.Unmarshal(control.states[0], &sent); err != nil {
				t.Fatal(err)
			}
			if sent.Policy.LastError != nil {
				t.Errorf("last_error = %q, want none", *sent.Policy.LastError)
			}
		})
	}
}

// TestDeviceStateAnswer: revoked in the answer to a state report stops the device as 403 device.revoked does;
// an answer that does not say whether the device is revoked is a failure, and the report is sent again. outdated
// changes nothing: the minimum version in force is the one of the signed membership.
func TestDeviceStateAnswer(t *testing.T) {
	for _, tc := range []struct{ name, answer, lastError string }{
		{"in force", `{"min_guard_version":"0.1.0","outdated":false,"revoked":false}`, ""},
		{"outdated", `{"min_guard_version":"9.0.0","outdated":true,"revoked":false}`, ""},
		{"revoked", `{"min_guard_version":"0.1.0","outdated":false,"revoked":true}`, "sync.revoked"},
		{"revoked absent", `{"min_guard_version":"0.1.0","outdated":false}`, "sync.state_response"},
		{"revoked null", `{"revoked":null}`, "sync.state_response"},
		{"revoked not a boolean", `{"revoked":"no"}`, "sync.state_response"},
		{"not an object", `[]`, "sync.state_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newUploadHome(t, "")
			h.report = func(context.Context) (DeviceState, error) { return DeviceState{SyncTimer: "declined"}, nil }
			h.control.stateAnswer = []byte(tc.answer)
			err := h.run("timer", epoch())
			if (err == nil) != (tc.lastError == "") || errors.Is(err, ErrRevoked) != (tc.lastError == "sync.revoked") {
				t.Fatalf("Sync = %v, want last_error %q", err, tc.lastError)
			}
			s := h.state()
			if got := s.LastError; (got == nil) != (tc.lastError == "") || (got != nil && *got != tc.lastError) {
				t.Errorf("sync.json = %+v, want last_error %q", s, tc.lastError)
			}
			switch tc.lastError {
			case "sync.revoked":
				h.checkRevoked(0, 1)
			case "sync.state_response":
				h.control.stateAnswer = nil
				if err := h.run("manual", epoch().Add(time.Minute)); err != nil || s.Backoff.Failures != 1 || len(h.control.states) != 2 {
					t.Errorf("retry: %v, %d failures before it, %d reports; want nil, 1, 2", err, s.Backoff.Failures, len(h.control.states))
				}
			}
		})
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
