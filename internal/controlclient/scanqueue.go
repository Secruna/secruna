// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
)

// Limits of the automatic scan upload of an enrolled device (ADR 0033 item 2, FR-4.19).
const (
	// ScanConnectTimeout bounds the connection of the inline upload of secruna scan.
	ScanConnectTimeout = 3 * time.Second
	// ScanTotalTimeout bounds the whole inline upload, so a scan never waits longer for Control.
	ScanTotalTimeout = 15 * time.Second

	scanQueueItems = 20
	scanQueueBytes = 25 << 20
	scanQueueAge   = 7 * 24 * time.Hour
	scanItemBytes  = 2 << 20 // the device body limit of POST /v1/device/scans
	scanPlainBytes = 5 << 20 // the uncompressed limit of an upload
	scanNotesBytes = 64 << 10
)

// ScanTransport is the transport of the inline scan upload: like the device client's, without a proxy, but the
// connection and the TLS handshake each end after ScanConnectTimeout.
func ScanTransport() http.RoundTripper {
	return &http.Transport{
		DialContext:         (&net.Dialer{Timeout: ScanConnectTimeout}).DialContext,
		TLSHandshakeTimeout: ScanConnectTimeout, ResponseHeaderTimeout: ScanTotalTimeout,
	}
}

// ScanQueue is $SECRUNA_HOME/state/scan-queue/: scan upload requests that could not be sent, one gzip file
// <client_scan_id>.json.gz each, sent by the next secruna sync (guard-runtime §14.8). It holds at most 20 items
// and 25 MiB after Put or Drain trims it. Those operations also remove items older than 7 days;
// an idle queue can retain them longer. Oldest items leave first, with notes in dropped.jsonl,
// which becomes dropped.1.jsonl at 64 KiB. Changes other than the removal of a sent item hold
// state/scan-queue.lock, never during a request, so a scan does not wait for a sync's network.
type ScanQueue struct {
	Home string
	Now  func() time.Time
}

type queuedScan struct {
	id    string
	size  int64
	at    time.Time // the time in the id
	mtime time.Time
}

func (q ScanQueue) dir() string { return filepath.Join(q.Home, "state", "scan-queue") }

// scanIDTime returns the creation time of a UUIDv7 client scan id; false for any other name.
func scanIDTime(id string) (time.Time, bool) {
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(id) {
		return time.Time{}, false
	}
	ms, err := strconv.ParseInt(id[:8]+id[9:13], 16, 64)
	return time.UnixMilli(ms).UTC(), err == nil
}

// locked runs f with the lock of the queue; the state directory must exist.
func (q ScanQueue) locked(ctx context.Context, f func() error) error {
	lock, err := fslock.Acquire(ctx, q.dir()+".lock", fslock.Options{})
	if err != nil {
		return errors.New("controlclient: scan queue lock unavailable")
	}
	return errors.Join(f(), lock.Release())
}

// Put queues one request, then applies the limits. It returns the client scan ids it dropped, oldest first.
func (q ScanQueue) Put(ctx context.Context, s ScanUpload) ([]string, error) {
	if _, ok := scanIDTime(s.ClientScanID); !ok || len(s.Gzip) < 2 || !bytes.HasPrefix(s.Gzip, []byte{0x1f, 0x8b}) || len(s.Gzip) > scanItemBytes {
		return nil, errors.New("controlclient: invalid queued scan upload")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(q.dir(), 0o700); err != nil {
		return nil, errors.New("controlclient: scan queue unavailable")
	}
	var dropped []string
	err := q.locked(ctx, func() (err error) {
		if err := q.write(s); err != nil {
			return err
		}
		dropped, err = q.trim(ctx)
		return err
	})
	return dropped, err
}

// write stores one item under its final name in one step; the caller holds the lock.
func (q ScanQueue) write(s ScanUpload) error {
	name, now := filepath.Join(q.dir(), s.ClientScanID+".json.gz"), q.Now()
	err := os.WriteFile(name+".tmp", s.Gzip, 0o600)
	if err == nil {
		err = os.Chtimes(name+".tmp", now, now) // the queueing time, see queuedAt
	}
	if err == nil {
		err = os.Rename(name+".tmp", name)
	}
	if err != nil {
		_ = os.Remove(name + ".tmp")
		return errors.New("controlclient: scan queue write failed")
	}
	return nil
}

// Items returns the client scan ids in the queue, oldest first.
func (q ScanQueue) Items(ctx context.Context) ([]string, error) {
	items, err := q.list(ctx)
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.id)
	}
	return ids, err
}

// list reads the queue directory; os.ReadDir sorts by name, and a UUIDv7 name sorts by creation time.
func (q ScanQueue) list(ctx context.Context) ([]queuedScan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(q.dir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("controlclient: scan queue unreadable")
	}
	var out []queuedScan
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json.gz")
		at, valid := scanIDTime(id)
		info, err := e.Info()
		if !ok || !valid || err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, queuedScan{id: id, size: info.Size(), at: at, mtime: info.ModTime()})
	}
	return out, nil
}

// queuedAt is the time the limits count from: the time in the id, unless the clock was ahead when the item was
// queued. An id from the future counts from the file time, or from now when that lies in the future too.
func (it queuedScan) queuedAt(now time.Time) time.Time {
	if !it.at.After(now) {
		return it.at
	}
	if !it.mtime.After(now) {
		return it.mtime
	}
	return now
}

// beyondLimits returns the items the limits drop at now, oldest first, each with its reason. It changes no file.
func beyondLimits(items []queuedScan, now time.Time) (ids, reasons []string) {
	items = slices.Clone(items)
	var total int64
	for k, it := range items {
		total += it.size
		items[k].at = it.queuedAt(now)
	}
	slices.SortStableFunc(items, func(a, b queuedScan) int { return a.at.Compare(b.at) })
	cutoff := now.Add(-scanQueueAge)
	for k, it := range items {
		reason := ""
		switch {
		case it.at.Before(cutoff):
			reason = "queue_age"
		case len(items)-k > scanQueueItems:
			reason = "queue_count"
		case total > scanQueueBytes:
			reason = "queue_size"
		default:
			return ids, reasons
		}
		total -= it.size
		ids, reasons = append(ids, it.id), append(reasons, reason)
	}
	return ids, reasons
}

// removeInterrupted removes the temporary files of writes that were cut off; the caller holds the lock, so no
// write is under way.
func (q ScanQueue) removeInterrupted() error {
	entries, err := os.ReadDir(q.dir())
	if err != nil {
		return errors.New("controlclient: scan queue unreadable")
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json.gz.tmp") {
			_ = os.Remove(filepath.Join(q.dir(), e.Name()))
		}
	}
	return nil
}

// trim drops the oldest items until none is older than 7 days, at most 20 remain and they hold at most 25 MiB.
// The caller holds the lock.
func (q ScanQueue) trim(ctx context.Context) ([]string, error) {
	if err := q.removeInterrupted(); err != nil {
		return nil, err
	}
	items, err := q.list(ctx)
	if err != nil {
		return nil, err
	}
	now := q.Now()
	for _, it := range items {
		if it.at.After(now) && it.mtime.After(now) {
			// Without the new file time the item stays bound by the count and the size only.
			_ = os.Chtimes(filepath.Join(q.dir(), it.id+".json.gz"), now, now)
		}
	}
	ids, reasons := beyondLimits(items, now)
	for k, id := range ids {
		if err := q.drop(id, reasons[k]); err != nil {
			return ids[:k], err
		}
	}
	return ids, nil
}

// drop removes one item and records the note {at, client_scan_id, reason}; an item that is gone was sent
// by a drain meanwhile and gets no note. When the notes file would exceed 64 KiB it replaces dropped.1.jsonl
// and a new one starts. The caller holds the lock.
func (q ScanQueue) drop(id, reason string) error {
	err := os.Remove(filepath.Join(q.dir(), id+".json.gz"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("controlclient: scan queue item cannot be removed")
	}
	line, _ := json.Marshal(struct {
		At           string `json:"at"`
		ClientScanID string `json:"client_scan_id"`
		Reason       string `json:"reason"`
	}{q.Now().UTC().Format(time.RFC3339), id, reason})
	notes := filepath.Join(q.dir(), "dropped.jsonl")
	if info, err := os.Stat(notes); err == nil && info.Size()+int64(len(line)) >= scanNotesBytes {
		if err := os.Rename(notes, filepath.Join(q.dir(), "dropped.1.jsonl")); err != nil {
			return errors.New("controlclient: scan queue notes cannot be rotated")
		}
	}
	f, err := os.OpenFile(notes, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // G304: the fixed notes file of the queue.
	if err != nil {
		return errors.New("controlclient: scan queue note cannot be written")
	}
	_, werr := f.Write(append(line, '\n'))
	if cerr := f.Close(); werr != nil || cerr != nil {
		return errors.New("controlclient: scan queue note cannot be written")
	}
	return nil
}

// Drain sends the queued requests oldest first with send (the device client's SendScan). A request Control
// stored (201, 200) or refused for good (400, 409, 413) leaves the queue; any other failure stops the drain,
// keeps the rest and is returned. It returns the number of requests stored.
func (q ScanQueue) Drain(ctx context.Context, send func(context.Context, ScanUpload) (ScanReceipt, error)) (int, error) {
	items, err := q.list(ctx)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	if err := q.locked(ctx, func() error { _, err := q.trim(ctx); return err }); err != nil {
		return 0, err
	}
	if items, err = q.list(ctx); err != nil {
		return 0, err
	}
	drop := func(id, reason string) error {
		return q.locked(ctx, func() error { return q.drop(id, reason) })
	}
	sent := 0
	for _, it := range items {
		body, err := readQueued(filepath.Join(q.dir(), it.id+".json.gz"))
		if errors.Is(err, os.ErrNotExist) {
			continue // dropped by a concurrent Put
		}
		if err != nil {
			if derr := drop(it.id, "unreadable"); derr != nil {
				return sent, derr
			}
			continue
		}
		_, err = send(ctx, ScanUpload{ClientScanID: it.id, Gzip: body})
		switch {
		case err == nil:
			if err := os.Remove(filepath.Join(q.dir(), it.id+".json.gz")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return sent, errors.New("controlclient: scan queue item cannot be removed")
			}
			sent++
		case errors.Is(err, ErrScanRejected), errors.Is(err, ErrScanConflict), errors.Is(err, ErrScanTooLarge):
			if err := drop(it.id, "rejected"); err != nil {
				return sent, err
			}
		default:
			return sent, err
		}
	}
	return sent, nil
}

// Preview adds the requests the next Drain would send to dryRun, the output of DryRun, in the order they are sent
// and with the body uncompressed. Items a drain would drop are not listed. It takes no lock and changes no file. An
// item whose body cannot be shown is an error: a drain sends the queued bytes as they are.
func (q ScanQueue) Preview(ctx context.Context, dryRun []byte) ([]byte, error) {
	var doc struct {
		Requests []dryRequest `json:"requests"`
	}
	if err := json.Unmarshal(dryRun, &doc); err != nil {
		return nil, errors.New("controlclient: dry-run output unavailable")
	}
	items, err := q.list(ctx)
	if err != nil {
		return nil, err
	}
	dropped, _ := beyondLimits(items, q.Now())
	for _, it := range items {
		if slices.Contains(dropped, it.id) {
			continue
		}
		data, err := readQueued(filepath.Join(q.dir(), it.id+".json.gz"))
		if err != nil {
			continue // sent meanwhile, or dropped by the drain as unreadable
		}
		body, err := plainScan(data)
		if err != nil {
			return nil, err
		}
		doc.Requests = append(doc.Requests, dryRequest{Method: http.MethodPost, Path: "/v1/device/scans", Body: body})
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // as DryRun prints the bodies
	if err := enc.Encode(doc); err != nil {
		return nil, errors.New("controlclient: dry-run output unavailable")
	}
	return out.Bytes(), nil
}

// plainScan is the JSON body of a queued request, at most the uncompressed limit of an upload.
func plainScan(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("controlclient: a queued scan upload cannot be shown")
	}
	body, err := io.ReadAll(io.LimitReader(zr, scanPlainBytes+1))
	if err != nil || len(body) > scanPlainBytes || !json.Valid(body) {
		return nil, errors.New("controlclient: a queued scan upload cannot be shown")
	}
	return body, nil
}

// readQueued reads one queued file of at most the device body limit.
func readQueued(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a validated item name inside the queue directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, scanItemBytes+1))
	if err != nil || len(data) > scanItemBytes || !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		return nil, errors.New("controlclient: queued scan upload unreadable")
	}
	return data, nil
}
