// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// queueNow is the fake clock of the queue tests.
var queueNow = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC) //nolint:gochecknoglobals // immutable test data

// scanIDAt is a UUIDv7 client scan id created at at; n tells ids of the same millisecond apart.
func scanIDAt(at time.Time, n int) string {
	h := fmt.Sprintf("%012x", at.UnixMilli())
	return fmt.Sprintf("%s-%s-7000-8000-%012x", h[:8], h[8:], n)
}

func queuedUpload(t *testing.T, id string) ScanUpload {
	t.Helper()
	return ScanUpload{ClientScanID: id, Gzip: gzipped(t, []byte(`{"client_scan_id":"`+id+`","scan":{}}`))}
}

// droppedNotes reads the notes the queue recorded for dropped items: client scan id and reason.
func droppedNotes(t *testing.T, home string) [][2]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "state", "scan-queue", "dropped.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var n struct {
			At           string `json:"at"`
			ClientScanID string `json:"client_scan_id"`
			Reason       string `json:"reason"`
		}
		if err := json.Unmarshal(line, &n); err != nil || n.At == "" {
			t.Fatalf("note %q: %v", line, err)
		}
		out = append(out, [2]string{n.ClientScanID, n.Reason})
	}
	return out
}

// TestScanQueueLimits: the queue holds at most 20 items; the 21st drops the oldest and records a note
// (ADR 0033 item 2, FR-4.19). Items older than 7 days and the oldest items beyond 25 MiB are dropped too.
// The queued file holds the request bytes as given, gzip, mode 0600.
func TestScanQueueLimits(t *testing.T) {
	home := t.TempDir()
	q := ScanQueue{Home: home, Now: func() time.Time { return queueNow }}
	var ids []string
	for i := range 21 {
		id := scanIDAt(queueNow.Add(time.Duration(i)*time.Minute), i)
		ids = append(ids, id)
		dropped, err := q.Put(t.Context(), queuedUpload(t, id))
		if err != nil {
			t.Fatal(err)
		}
		if want := []string(nil); i == 20 {
			want = ids[:1]
			if diff := cmp.Diff(want, dropped); diff != "" {
				t.Fatalf("21st item dropped (-want +got):\n%s", diff)
			}
		} else if len(dropped) != 0 {
			t.Fatalf("item %d dropped %v", i+1, dropped)
		}
	}
	got, err := q.Items(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(ids[1:], got); diff != "" {
		t.Fatalf("queue after 21 items (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([][2]string{{ids[0], "queue_count"}}, droppedNotes(t, home)); diff != "" {
		t.Fatalf("notes (-want +got):\n%s", diff)
	}
	path := filepath.Join(home, "state", "scan-queue", ids[1]+".json.gz")
	info, err := os.Stat(path)
	// Windows has no permission bits; the access list of the home directory protects the queue there.
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("queued file %v, mode %v", err, info)
	}
	data, _ := os.ReadFile(path)
	if !bytes.Equal(data, queuedUpload(t, ids[1]).Gzip) {
		t.Fatal("the queued file is not the request as given")
	}

	// Age: an item older than 7 days is dropped on the next Put.
	aged := t.TempDir()
	q = ScanQueue{Home: aged, Now: func() time.Time { return queueNow }}
	old := scanIDAt(queueNow.Add(-8*24*time.Hour), 1)
	fresh := scanIDAt(queueNow, 2)
	for _, id := range []string{old, fresh} {
		if _, err := q.Put(t.Context(), queuedUpload(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := q.Items(t.Context()); !cmp.Equal(got, []string{fresh}) {
		t.Fatalf("after the age limit: %v", got)
	}
	if diff := cmp.Diff([][2]string{{old, "queue_age"}}, droppedNotes(t, aged)); diff != "" {
		t.Fatalf("age notes (-want +got):\n%s", diff)
	}

	// Size: 25 MiB in total, counted in the gzip bytes as stored; the queue stores them as given.
	sized := t.TempDir()
	q = ScanQueue{Home: sized, Now: func() time.Time { return queueNow }}
	var sizedIDs []string
	for i := range 14 {
		id := scanIDAt(queueNow.Add(time.Duration(i)*time.Second), i)
		sizedIDs = append(sizedIDs, id)
		u := ScanUpload{ClientScanID: id, Gzip: append([]byte{0x1f, 0x8b}, make([]byte, 2<<20-16)...)}
		if _, err := q.Put(t.Context(), u); err != nil {
			t.Fatal(err)
		}
	}
	got, _ = q.Items(t.Context())
	if len(got) != 12 || got[0] != sizedIDs[2] {
		t.Fatalf("after the size limit: %d items, first %v", len(got), got[:1])
	}
	if n := droppedNotes(t, sized); len(n) != 2 || n[0][1] != "queue_size" {
		t.Fatalf("size notes %v", n)
	}
}

// TestScanQueueRefusesBadItems: an id that is not a UUIDv7, a body that is not gzip or is above the 2 MiB device
// body limit is refused, and nothing is written.
func TestScanQueueRefusesBadItems(t *testing.T) {
	home := t.TempDir()
	q := ScanQueue{Home: home, Now: func() time.Time { return queueNow }}
	for name, u := range map[string]ScanUpload{
		"not a uuidv7": {ClientScanID: "../../escape", Gzip: []byte{0x1f, 0x8b, 0}},
		"not gzip":     {ClientScanID: scanIDAt(queueNow, 1), Gzip: []byte("{}")},
		"too large":    {ClientScanID: scanIDAt(queueNow, 2), Gzip: append([]byte{0x1f, 0x8b}, make([]byte, 2<<20)...)},
	} {
		if _, err := q.Put(t.Context(), u); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got, err := q.Items(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("items %v, %v", got, err)
	}
}

// TestScanQueueExpiryOnDrain documents lazy expiry: an idle queue retains the
// projection, but the next drain removes it without sending it.
func TestScanQueueExpiryOnDrain(t *testing.T) {
	now := queueNow
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return now }}
	id := scanIDAt(now, 1)
	if _, err := q.Put(t.Context(), queuedUpload(t, id)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(8 * 24 * time.Hour)
	if got, err := q.Items(t.Context()); err != nil || !cmp.Equal(got, []string{id}) {
		t.Fatalf("idle queue = %v, %v; want retained item", got, err)
	}
	sent, err := q.Drain(t.Context(), func(context.Context, ScanUpload) (ScanReceipt, error) {
		t.Error("expired projection was sent")
		return ScanReceipt{}, errors.New("unexpected send")
	})
	if err != nil || sent != 0 {
		t.Fatalf("drain = %d, %v; want 0, nil", sent, err)
	}
	if got, err := q.Items(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("drained queue = %v, %v; want empty", got, err)
	}
	if diff := cmp.Diff([][2]string{{id, "queue_age"}}, droppedNotes(t, q.Home)); diff != "" {
		t.Fatalf("expiry notes (-want +got):\n%s", diff)
	}
}

// TestScanQueueHostileEntries: entries planted in the queue directory are never sent as they are. A name that is
// not <UUIDv7>.json.gz, a directory and a symbolic link are not items; an item that is not gzip or is above the
// 2 MiB device body limit is dropped with a note before anything is sent.
func TestScanQueueHostileEntries(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "state", "scan-queue")
	if err := os.MkdirAll(filepath.Join(dir, scanIDAt(queueNow, 9)+".json.gz"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "outside.gz")
	notGzip, tooLarge, good := scanIDAt(queueNow, 1), scanIDAt(queueNow, 2), scanIDAt(queueNow, 3)
	for name, data := range map[string][]byte{
		"note.json.gz": {0x1f, 0x8b}, notGzip + ".json.gz": []byte(`{"scan":{}}`),
		tooLarge + ".json.gz": append([]byte{0x1f, 0x8b}, make([]byte, 2<<20)...),
		good + ".json.gz":     queuedUpload(t, good).Gzip, target: {0x1f, 0x8b, 1},
	} {
		path := filepath.Join(dir, name)
		if filepath.IsAbs(name) {
			path = name
		}
		if data != nil {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Symlink(target, filepath.Join(dir, scanIDAt(queueNow, 4)+".json.gz")); err != nil {
		t.Fatal(err)
	}
	var sent []string
	n, err := ScanQueue{Home: home, Now: func() time.Time { return queueNow }}.Drain(t.Context(), func(_ context.Context, u ScanUpload) (ScanReceipt, error) {
		sent = append(sent, u.ClientScanID)
		return ScanReceipt{ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z"}, nil
	})
	if err != nil || n != 1 || !cmp.Equal(sent, []string{good}) {
		t.Fatalf("drain sent %v (%d, %v), want only %s", sent, n, err, good)
	}
	if diff := cmp.Diff([][2]string{{notGzip, "unreadable"}, {tooLarge, "unreadable"}}, droppedNotes(t, home)); diff != "" {
		t.Fatalf("notes (-want +got):\n%s", diff)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the symbolic link's target was touched: %v", err)
	}
}

// TestScanQueueDrain: secruna sync sends the queue oldest first; a sent item (201 or 200) and an item Control
// refuses for good (400, 409, 413) leave the queue, a transport failure stops the drain and keeps the rest.
func TestScanQueueDrain(t *testing.T) {
	home := t.TempDir()
	q := ScanQueue{Home: home, Now: func() time.Time { return queueNow }}
	var ids []string
	for i := range 4 {
		id := scanIDAt(queueNow.Add(time.Duration(i)*time.Second), i)
		ids = append(ids, id)
		if _, err := q.Put(t.Context(), queuedUpload(t, id)); err != nil {
			t.Fatal(err)
		}
	}
	var seen []string
	replies := []error{nil, ErrScanRejected, errors.New("dial tcp: connection refused"), nil}
	send := func(_ context.Context, u ScanUpload) (ScanReceipt, error) {
		seen = append(seen, u.ClientScanID)
		if !bytes.Equal(u.Gzip, queuedUpload(t, u.ClientScanID).Gzip) {
			t.Errorf("%s: the body sent is not the body queued", u.ClientScanID)
		}
		err := replies[len(seen)-1]
		if err != nil {
			return ScanReceipt{}, err
		}
		return ScanReceipt{ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z"}, nil
	}
	sent, err := q.Drain(t.Context(), send)
	if sent != 1 || err == nil {
		t.Fatalf("first drain: sent %d, err %v; want 1 and the transport error", sent, err)
	}
	if got, _ := q.Items(t.Context()); !cmp.Equal(got, ids[2:]) {
		t.Fatalf("after the first drain: %v, want %v", got, ids[2:])
	}
	if diff := cmp.Diff([][2]string{{ids[1], "rejected"}}, droppedNotes(t, home)); diff != "" {
		t.Fatalf("notes (-want +got):\n%s", diff)
	}
	replies = append(replies, nil)
	if sent, err = q.Drain(t.Context(), send); sent != 2 || err != nil {
		t.Fatalf("second drain: sent %d, err %v", sent, err)
	}
	if got, _ := q.Items(t.Context()); len(got) != 0 {
		t.Fatalf("the queue is not empty: %v", got)
	}
	if diff := cmp.Diff(append(ids[:3:3], ids[2:]...), seen); diff != "" {
		t.Fatalf("send order (-want +got):\n%s", diff)
	}
	// An empty queue sends nothing.
	if sent, err = q.Drain(t.Context(), send); sent != 0 || err != nil || len(seen) != 5 {
		t.Fatalf("empty drain: sent %d, err %v, calls %d", sent, err, len(seen))
	}
}

// TestScanQueueConcurrent: scans that queue at the same time as a drain lose no request silently. Each one is sent,
// still queued or noted as dropped; no drop is noted twice and the queue keeps its limit.
func TestScanQueueConcurrent(t *testing.T) {
	const writers, each = 4, 10
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return queueNow }}
	uploads := make([][]ScanUpload, writers)
	for w := range writers {
		for i := range each {
			uploads[w] = append(uploads[w], queuedUpload(t, scanIDAt(queueNow.Add(-time.Duration(i)*time.Second), w*each+i)))
		}
	}
	errs := make(chan error, writers+1)
	for _, batch := range uploads {
		go func() {
			var err error
			for _, u := range batch {
				_, perr := q.Put(t.Context(), u)
				err = errors.Join(err, perr)
			}
			errs <- err
		}()
	}
	accounted := map[string]bool{}
	go func() {
		var err error
		for range each {
			_, derr := q.Drain(t.Context(), func(_ context.Context, u ScanUpload) (ScanReceipt, error) {
				accounted[u.ClientScanID] = true
				return ScanReceipt{ID: "scn_01jd3m9x7k2q4w8e6r5t1y0v9z"}, nil
			})
			err = errors.Join(err, derr)
		}
		errs <- err
	}()
	for range writers + 1 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	noted := map[string]bool{}
	for _, n := range droppedNotes(t, q.Home) {
		if noted[n[0]] {
			t.Errorf("%s: dropped twice", n[0])
		}
		noted[n[0]], accounted[n[0]] = true, true
	}
	left, err := q.Items(t.Context())
	if err != nil || len(left) > 20 {
		t.Fatalf("%d items left, %v", len(left), err)
	}
	for _, id := range left {
		accounted[id] = true
	}
	for _, batch := range uploads {
		for _, u := range batch {
			if !accounted[u.ClientScanID] {
				t.Errorf("%s: neither sent, queued nor noted", u.ClientScanID)
			}
		}
	}
}

// TestScanQueueNotesRotate: when dropped.jsonl reaches 64 KiB it becomes dropped.1.jsonl, so the notes before it
// are kept; the two files together stay below 128 KiB.
func TestScanQueueNotesRotate(t *testing.T) {
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return queueNow }}
	dir := filepath.Join(q.Home, "state", "scan-queue")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	full := bytes.Repeat([]byte("x"), 64<<10-1)
	for name, data := range map[string][]byte{"dropped.jsonl": full, "dropped.1.jsonl": []byte("older")} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := scanIDAt(queueNow.Add(-8*24*time.Hour), 1)
	if _, err := q.Put(t.Context(), queuedUpload(t, old)); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "dropped.1.jsonl")); err != nil || !bytes.Equal(got, full) {
		t.Fatalf("rotated notes: %d bytes, %v; want the %d bytes written before", len(got), err, len(full))
	}
	if diff := cmp.Diff([][2]string{{old, "queue_age"}}, droppedNotes(t, q.Home)); diff != "" {
		t.Fatalf("notes (-want +got):\n%s", diff)
	}
}

// TestScanQueuePreview: the preview lists exactly what the next drain sends, in its order: not the items beyond the
// limits nor the ones a drain drops as unreadable. It changes no file, also for an id from the future, and an item
// that cannot be decompressed fails the preview instead of being left out.
func TestScanQueuePreview(t *testing.T) {
	now := queueNow
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return now }}
	dir := q.dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(id string, data []byte, at time.Time) {
		t.Helper()
		name := filepath.Join(dir, id+".json.gz")
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, at, at); err != nil {
			t.Fatal(err)
		}
	}
	ahead := queueNow.AddDate(1, 0, 0)
	put(scanIDAt(ahead, 1), queuedUpload(t, scanIDAt(ahead, 1)).Gzip, ahead)
	put(scanIDAt(queueNow.Add(-8*24*time.Hour), 2), queuedUpload(t, scanIDAt(queueNow.Add(-8*24*time.Hour), 2)).Gzip, queueNow)
	for i := range 21 {
		id := scanIDAt(queueNow.Add(time.Duration(i-30)*time.Minute), i)
		put(id, queuedUpload(t, id).Gzip, queueNow)
	}
	put(scanIDAt(queueNow, 50), []byte("not gzip"), queueNow)
	put(scanIDAt(queueNow, 51), append([]byte{0x1f, 0x8b}, make([]byte, 2<<20)...), queueNow)
	if err := os.WriteFile(filepath.Join(dir, scanIDAt(queueNow, 52)+".json.gz.tmp"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := func() map[string]string {
		t.Helper()
		entries, err := os.ReadDir(filepath.Dir(dir))
		if err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, e := range append(entries, files...) {
			info, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = fmt.Sprint(info.Size(), info.ModTime().UnixNano())
		}
		return out
	}

	before := state()
	out, err := q.Preview(t.Context(), []byte(`{"requests":[{"method":"GET","path":"/v1/device/membership"}]}`+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, state()); diff != "" {
		t.Errorf("the preview changed the queue (-before +after):\n%s", diff)
	}
	var want bytes.Buffer
	want.WriteString(`{"requests":[{"method":"GET","path":"/v1/device/membership"}`)
	sent, err := q.Drain(t.Context(), func(_ context.Context, s ScanUpload) (ScanReceipt, error) {
		want.WriteString(`,{"method":"POST","path":"/v1/device/scans","body":{"client_scan_id":"` + s.ClientScanID + `","scan":{}}}`)
		return ScanReceipt{}, nil
	})
	if err != nil || sent == 0 {
		t.Fatalf("drain = %d, %v", sent, err)
	}
	want.WriteString("]}\n")
	if diff := cmp.Diff(want.String(), string(out)); diff != "" {
		t.Errorf("preview (-drained +listed):\n%s", diff)
	}

	for name, data := range map[string][]byte{
		"corrupt":  {0x1f, 0x8b, 0},
		"not json": gzipped(t, []byte("text")),
		"too long": gzipped(t, bytes.Repeat([]byte(" "), 5<<20+1)),
	} {
		q.Home = t.TempDir()
		if _, err := q.Put(t.Context(), ScanUpload{ClientScanID: scanIDAt(now, 1), Gzip: data}); err != nil {
			t.Fatal(err)
		}
		if out, err := q.Preview(t.Context(), []byte(`{"requests":[]}`)); err == nil {
			t.Errorf("%s item: listed as %s", name, out)
		}
	}
}

// TestScanQueueClockSetBack: an item queued while the clock ran ahead has an id from the future. It leaves a full
// queue as an item of the corrected time does, and it expires 7 days after the queue first sees the corrected clock.
func TestScanQueueClockSetBack(t *testing.T) {
	now := queueNow.AddDate(3, 0, 0)
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return now }}
	ahead := scanIDAt(now, 1)
	put := func(id string) []string {
		t.Helper()
		dropped, err := q.Put(t.Context(), queuedUpload(t, id))
		if err != nil {
			t.Fatal(err)
		}
		return dropped
	}
	put(ahead)
	now = queueNow
	if dropped := put(scanIDAt(now, 2)); len(dropped) != 0 {
		t.Fatalf("dropped %v when the clock was corrected", dropped)
	}
	now = now.Add(6 * 24 * time.Hour)
	if dropped := put(scanIDAt(now, 3)); len(dropped) != 0 {
		t.Fatalf("dropped %v within 7 days", dropped)
	}
	now = queueNow.Add(7*24*time.Hour + time.Minute)
	if dropped := put(scanIDAt(now, 4)); !cmp.Equal(dropped, []string{scanIDAt(queueNow, 2), ahead}) {
		t.Fatalf("dropped %v after 7 days, want both items of the first day", dropped)
	}

	q.Home, now = t.TempDir(), queueNow.AddDate(3, 0, 0)
	put(ahead)
	for i := range 19 {
		now = queueNow.Add(time.Duration(i) * time.Minute)
		put(scanIDAt(now, i))
	}
	// The first item was queued at the minute the corrected clock was seen, so these two are the oldest.
	var dropped []string
	for i := range 2 {
		now = now.Add(time.Minute)
		dropped = append(dropped, put(scanIDAt(now, 20+i))...)
	}
	if !cmp.Equal(dropped, []string{scanIDAt(queueNow, 0), ahead}) {
		t.Fatalf("a full queue dropped %v, want the first item and the one with the future id", dropped)
	}
}

// TestScanQueueRemovesInterruptedWrites: the temporary file of a write that was cut off is not an item and does
// not stay outside the limits of the queue.
func TestScanQueueRemovesInterruptedWrites(t *testing.T) {
	q := ScanQueue{Home: t.TempDir(), Now: func() time.Time { return queueNow }}
	dir := filepath.Join(q.Home, "state", "scan-queue")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, scanIDAt(queueNow, 1)+".json.gz.tmp")
	if err := os.WriteFile(tmp, []byte{0x1f, 0x8b}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Put(t.Context(), queuedUpload(t, scanIDAt(queueNow, 2))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the interrupted write is still there: %v", err)
	}
}

// TestScanTimeouts: the inline attempt of a scan connects within 3 s and ends within 15 s (ADR 0033 item 2).
func TestScanTimeouts(t *testing.T) {
	if ScanConnectTimeout != 3*time.Second || ScanTotalTimeout != 15*time.Second {
		t.Fatalf("timeouts %v, %v", ScanConnectTimeout, ScanTotalTimeout)
	}
	tr, ok := ScanTransport().(*http.Transport)
	if !ok || tr.TLSHandshakeTimeout != ScanConnectTimeout || tr.DialContext == nil || tr.Proxy != nil {
		t.Fatalf("scan transport %#v", tr)
	}
}

// TestScanConnectTimeout exercises the production dialer with DNS stalled in memory.
// synctest advances a virtual clock; neither DNS packets nor TCP connections are sent.
func TestScanConnectTimeout(t *testing.T) {
	resolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = resolver })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	synctest.Test(t, func(t *testing.T) {
		tr, ok := ScanTransport().(*http.Transport)
		if !ok {
			t.Fatal("scan transport is not an HTTP transport")
		}
		// A separate upper bound makes a missing connect timeout fail promptly.
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		start := time.Now()
		conn, err := tr.DialContext(ctx, "tcp", "control.test:443")
		if conn != nil {
			_ = conn.Close()
			t.Fatal("unexpected connection")
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("dial error = %v, want timeout", err)
		}
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("connect elapsed %v, want 3s", elapsed)
		}
	})
}
