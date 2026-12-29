// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/secrets"
)

// Limits of the event upload (guard-runtime §14.4.1) and the state report (§14.7).
const (
	maxQueueAge     = 7 * 24 * time.Hour
	maxQueueBytes   = 52_428_800
	maxBatchRecords = 500
	maxBatchBytes   = 1 << 20
	maxBatches      = 40
	stateInterval   = 15 * time.Minute
	recheckReason   = "redaction_recheck"
	pathReason      = "path_recheck"
)

// batchGap and skipEntry are the element types of EventUpload.Gaps and EventUpload.Skipped.
type (
	batchGap = struct {
		FromSeq  int64  `json:"from_seq"`
		ToSeq    int64  `json:"to_seq"`
		Count    int64  `json:"count"`
		Bytes    *int64 `json:"bytes,omitempty"`
		LastHash string `json:"last_hash"`
		Reason   string `json:"reason"`
	}
	skipEntry = struct {
		Seq    int64  `json:"seq"`
		Hash   string `json:"hash"`
		Reason string `json:"reason"`
	}
)

// pendingBatch is the batch in flight: a retry of the same range reuses its Idempotency-Key.
type pendingBatch struct {
	Key      string `json:"key"`
	FirstSeq int64  `json:"first_seq"`
	LastSeq  int64  `json:"last_seq"`
}

// idempotencyKey compiles on first use, not at initialisation (guard-runtime §2.1 rule 3).
var idempotencyKey = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`), nil
})

// upload is step 6 of §14.4: the offline limits, the redaction re-check and the batches. It returns
// the records still queued. The queue holds no line: each batch reads its own from the daily files. The
// cursor advances only on a 200.
func upload(ctx context.Context, cfg SyncConfig, client *Client, st *syncState, now time.Time) ([]eventlog.Stored, error) {
	queue, logged, err := readQueue(ctx, cfg.Home, st.UploadedThroughSeq)
	if err != nil || len(queue) == 0 {
		return queue, err
	}
	if cfg.ChainID == "" {
		if cfg.ChainID, err = eventlog.ChainID(cfg.Home); err != nil {
			return queue, err
		}
	}
	// Entries that an earlier version kept apart are joined; the batch in flight declared them apart, so it ends.
	if gaps := joinGaps(st.UploadGaps...); len(gaps) < len(st.UploadGaps) {
		st.UploadGaps, st.UploadBatch = gaps, nil
	}
	// A range no longer in the log (pruned by retention) is declared, so the server can go on.
	if first := queue[0]; first.Seq > st.UploadedThroughSeq+1 {
		st.UploadGaps = joinGaps(append(st.UploadGaps, batchGap{FromSeq: st.UploadedThroughSeq + 1, ToSeq: first.Seq - 1, Count: first.Seq - 1 - st.UploadedThroughSeq, LastHash: first.PrevHash, Reason: "retention"})...)
		st.UploadedThroughSeq = first.Seq - 1
	}
	// The path re-check (§14.4.1 step 3a) needs the home directory and the user name: without
	// them nothing is sent.
	if cfg.UserHome == "" || cfg.UserName == "" {
		return queue, errors.New("controlclient: user identity unavailable")
	}
	if queue, err = dropOldest(ctx, cfg, st, queue, logged, now); err != nil {
		return queue, err
	}
	maxDetail := ""
	held, err := ReadHeld(ctx, cfg.Home)
	if err != nil {
		return queue, err
	}
	if held.Membership != nil {
		maxDetail = held.Membership.Settings.MaxUploadDetail
	}
	size := maxBatchRecords
	for batches := 0; batches < maxBatches && len(queue) > 0; batches++ {
		through, key := int64(math.MaxInt64), ""
		if p := st.UploadBatch; p != nil && p.FirstSeq == queue[0].Seq {
			through, key = p.LastSeq, p.Key
		}
		b, n, err := buildBatch(cfg, queue, size, through, maxDetail, st.UploadGaps)
		if err != nil {
			return queue, err
		}
		if n == 0 {
			break // the next record alone exceeds the batch byte limit
		}
		if key == "" {
			key = newKey(cfg)
		}
		st.UploadBatch = &pendingBatch{Key: key, FirstSeq: queue[0].Seq, LastSeq: queue[n-1].Seq}
		status, header, body, err := client.post(ctx, "/v1/device/events", b, key)
		if err != nil {
			return queue, err
		}
		if status == http.StatusRequestEntityTooLarge && n > 1 {
			st.UploadBatch, size = nil, n/2
			continue
		}
		if status != http.StatusOK {
			return queue, client.failure(status, header)
		}
		var ack struct {
			Seq  *int64 `json:"acknowledged_through_seq"`
			Hash string `json:"acknowledged_through_hash"`
			// discontinuity_recorded: the batch does not continue what the server holds.
			Chain string `json:"chain_status"`
		}
		if !boundedJSON(body, 8) || json.Unmarshal(body, &ack) != nil || ack.Seq == nil || *ack.Seq < b.LastSeq {
			return queue, &fetchFailure{code: "sync.events_response"}
		}
		sent := queue[0].Seq
		lost := ack.Chain == "discontinuity_recorded" && continuesAcknowledged(queue[:n], st)
		st.UploadedThroughSeq, st.AcknowledgedThroughSeq, st.AcknowledgedThroughHash = queue[n-1].Seq, *ack.Seq, ack.Hash
		st.UploadGaps, st.UploadBatch = nil, nil
		for _, s := range b.Skipped { // R6: each withheld record is also recorded in the log
			if s.Seq <= st.ResentThroughSeq {
				continue // logged when it was withheld the first time
			}
			g := schema.Gap{FromSeq: s.Seq, ToSeq: s.Seq, Count: 1, LastHash: s.Hash, Reason: s.Reason}
			if err := cfg.Log(ctx, func(env event.Envelope) (event.Record, error) { return event.NewSyncGap(env, g) }); err != nil {
				return queue[n:], err
			}
		}
		if lost {
			if queue, err = resend(ctx, cfg, st, sent, now); err != nil {
				return queue, err
			}
			continue
		}
		queue = queue[n:]
	}
	return queue, nil
}

// joinGaps joins each gap that directly follows the one before it: Control accepts a jump of seq only when one
// declared gap covers it exactly, and sync.json stays small while no batch is acknowledged. The joined gap has the
// later reason, and states bytes only when both parts do.
func joinGaps(gaps ...batchGap) []batchGap {
	var out []batchGap
	for _, g := range gaps {
		if n := len(out); n > 0 && out[n-1].ToSeq+1 == g.FromSeq {
			prev := out[n-1]
			g.FromSeq, g.Count = prev.FromSeq, prev.Count+g.Count
			if prev.Bytes != nil && g.Bytes != nil {
				g.Bytes = new(*prev.Bytes + *g.Bytes)
			} else {
				g.Bytes = nil
			}
			out = out[:n-1]
		}
		out = append(out, g)
	}
	return out
}

// loggedGap is a guard.sync.gap record of the queue: its own seq and the range it describes.
type loggedGap struct {
	seq int64
	schema.Gap
}

// readQueue returns the records after the seq after without their lines, as eventlog.Index does, and the
// guard.sync.gap records among them.
func readQueue(ctx context.Context, home string, after int64) (queue []eventlog.Stored, logged []loggedGap, err error) {
	err = eventlog.Each(ctx, home, after, time.Time{}, func(r eventlog.Stored) {
		var e schema.Event
		if bytes.Contains(r.Line, []byte(event.TypeSyncGap)) && json.Unmarshal(r.Line, &e) == nil && e.Type == string(event.TypeSyncGap) && e.Gap != nil {
			logged = append(logged, loggedGap{r.Seq, *e.Gap})
		}
		r.Line = nil
		queue = append(queue, r)
	})
	if err != nil {
		return nil, nil, err
	}
	return queue, logged, nil
}

// recordedDrop returns how many of the oldest records of queue one of its guard.sync.gap records, logged, already
// describes as dropped, and its reason: the run that dropped them ended before it wrote sync.json. A record whose
// range or last_hash does not match the queue counts for nothing.
func recordedDrop(queue []eventlog.Stored, logged []loggedGap) (n int, reason string) {
	for _, g := range logged {
		last := g.ToSeq - queue[0].Seq
		if (g.Reason != "queue_age" && g.Reason != "queue_size") || g.ToSeq >= g.seq || g.FromSeq > queue[n].Seq || last < int64(n) || last >= int64(len(queue)) {
			continue
		}
		if end := queue[last]; end.Seq == g.ToSeq && end.Hash == g.LastHash {
			n, reason = int(last)+1, g.Reason
		}
	}
	return n, reason
}

// continuesAcknowledged reports whether sent, the records of a batch, continue the position that the server
// acknowledged last and link to each other. When the server records a discontinuity all the same, it no longer holds
// what it acknowledged: it was restored from a backup. It is false for records sent again after such a loss.
func continuesAcknowledged(sent []eventlog.Stored, st *syncState) bool {
	if sent[0].Seq <= st.ResentThroughSeq || sent[0].Seq != st.AcknowledgedThroughSeq+1 {
		return false
	}
	prev := st.AcknowledgedThroughHash
	for _, r := range sent {
		if r.PrevHash != prev {
			return false
		}
		prev = r.Hash
	}
	return true
}

// resend moves the upload cursor back to the oldest record that the offline limits (dropOldest) allow and returns the
// queue from there. sent is the first record of the batch that showed the loss: without an older one the cursor
// stays. The server counts the records that it still holds as duplicates.
func resend(ctx context.Context, cfg SyncConfig, st *syncState, sent int64, now time.Time) ([]eventlog.Stored, error) {
	cutoff := now.Add(-maxQueueAge)
	all, err := eventlog.Read(ctx, cfg.Home, 0, cutoff)
	if err != nil {
		return nil, err
	}
	first, size := len(all), int64(0)
	for first > 0 && !all[first-1].TS.Before(cutoff) && size+all[first-1].Size <= maxQueueBytes {
		first--
		size += all[first].Size
	}
	st.ResentThroughSeq = st.UploadedThroughSeq
	if first < len(all) && all[first].Seq < sent {
		st.UploadedThroughSeq = all[first].Seq - 1
	}
	at := slices.IndexFunc(all, func(r eventlog.Stored) bool { return r.Seq > st.UploadedThroughSeq })
	if at < 0 {
		return nil, nil
	}
	return all[at:], nil
}

// dropOldest applies the offline limits (§14.4.1 step 2, FR-4.5): the oldest records leave the queue
// unsent until none is older than 7 days and the rest is at most 50 MB, and one guard.sync.gap
// record describes them. Records that an interrupted run dropped leave the queue first, without a second record. It
// returns the queue after the gap record was appended.
func dropOldest(ctx context.Context, cfg SyncConfig, st *syncState, queue []eventlog.Stored, logged []loggedGap, now time.Time) ([]eventlog.Stored, error) {
	if n, reason := recordedDrop(queue, logged); n > 0 {
		var size int64
		for _, r := range queue[:n] {
			size += r.Size
		}
		last := queue[n-1]
		st.UploadGaps = joinGaps(append(st.UploadGaps, batchGap{FromSeq: queue[0].Seq, ToSeq: last.Seq, Count: int64(n), Bytes: &size, LastHash: last.Hash, Reason: reason})...)
		st.UploadedThroughSeq, st.UploadBatch = last.Seq, nil
		queue = queue[n:]
	}
	cutoff := now.Add(-maxQueueAge)
	var total, dropped int64
	for _, r := range queue {
		total += r.Size
	}
	k, aged := 0, 0
	for k < len(queue) && (queue[k].TS.Before(cutoff) || total-dropped > maxQueueBytes) {
		if queue[k].TS.Before(cutoff) {
			aged = k + 1
		}
		dropped += queue[k].Size
		k++
	}
	if k == 0 {
		return queue, nil
	}
	reason := "queue_age"
	if k > aged {
		reason = "queue_size"
	}
	last := queue[k-1]
	gap := batchGap{FromSeq: queue[0].Seq, ToSeq: last.Seq, Count: int64(k), Bytes: &dropped, LastHash: last.Hash, Reason: reason}
	if err := cfg.Log(ctx, func(env event.Envelope) (event.Record, error) { return event.NewSyncGap(env, schema.Gap(gap)) }); err != nil {
		return queue, err
	}
	st.UploadedThroughSeq, st.UploadBatch = last.Seq, nil
	st.UploadGaps = joinGaps(append(st.UploadGaps, gap)...)
	// The gap record follows the newest candidate: read only from that record's day on.
	newest := queue[len(queue)-1]
	added, err := eventlog.Index(ctx, cfg.Home, newest.Seq, newest.TS)
	return append(queue[k:], added...), err
}

// buildBatch takes up to size records from the front of queue, none after through, within 1 MiB of
// serialised records. A record that admit refuses, or that still names the user (id.names), is listed
// in skipped. It returns the batch and the number of queue entries it covers; a record that can no longer
// be read from the log is an error.
func buildBatch(cfg SyncConfig, queue []eventlog.Stored, size int, through int64, maxDetail string, gaps []batchGap) (EventUpload, int, error) {
	id := identity{cfg.UserHome, cfg.UserName}
	lines := eventlog.NewLines(cfg.Home)
	defer lines.Close()
	b := EventUpload{Schema: "secruna.event-batch/v1", ChainID: cfg.ChainID, Gaps: append([]batchGap{}, gaps...), Skipped: []skipEntry{}, Records: []UploadEvent{}}
	used, n := 1024+256*len(gaps), 0
	for _, r := range queue {
		if n == size || r.Seq > through {
			break
		}
		line, err := lines.Read(r)
		if err != nil {
			return b, 0, err
		}
		ev, ok := admit(line, maxDetail)
		reason := recheckReason
		cost := 128
		var raw []byte
		if ok {
			raw, _ = json.Marshal(ev)
			cost = len(raw) + 1
			if id.names(raw) {
				ok, reason, cost = false, pathReason, 128
			}
		}
		if used+cost > maxBatchBytes {
			break
		}
		used, n = used+cost, n+1
		if !ok {
			b.Skipped = append(b.Skipped, skipEntry{Seq: r.Seq, Hash: r.Hash, Reason: reason})
			continue
		}
		if len(b.Records) == 0 {
			b.FirstSeq = ev.Seq
		}
		b.LastSeq = ev.Seq
		b.Records = append(b.Records, ev)
	}
	if len(b.Records) == 0 && len(b.Skipped) > 0 {
		// A window of withheld records only is sent as skipped entries, so it never stalls the queue.
		b.FirstSeq, b.LastSeq = b.Skipped[0].Seq, b.Skipped[len(b.Skipped)-1].Seq
	}
	return b, n, nil
}

// admit is the per-record check before a batch is serialised (§7 R6, §8.4): the stored line projects
// to the closed wire shape without local, its detail is minimal or standard and within the
// membership's max_upload_detail, and no string member holds a secret of the current pattern set.
// Anything else, including an unknown cap, is withheld.
func admit(line []byte, maxDetail string) (UploadEvent, bool) {
	if maxDetail != "" && maxDetail != "standard" && maxDetail != "minimal" {
		return UploadEvent{}, false
	}
	ev, err := ProjectEvent(line)
	if err != nil || (ev.Detail != "minimal" && ev.Detail != "standard") || (maxDetail == "minimal" && ev.Detail != "minimal") {
		return UploadEvent{}, false
	}
	// A chain_id Control refuses (the 32-hex form secruna 0.1.0 to 0.1.2 wrote from the CLI commands) would
	// fail the whole batch with 400 events.invalid on every run; it is in the hashed part, so it is withheld.
	if ev.ChainID != nil && !eventlog.ValidChainID(*ev.ChainID) {
		return UploadEvent{}, false
	}
	// So would an id Control cannot decode as 128 bits (secruna 0.1.0 to 0.1.3 wrote 26 random characters, three
	// in four with a first digit above 7); it is in the hashed part too, so the record is withheld.
	if !event.ValidID(ev.ID) {
		return UploadEvent{}, false
	}
	raw, err := json.Marshal(ev)
	var tree any
	if err != nil || json.Unmarshal(raw, &tree) != nil || holdsSecret(tree, "") {
		return UploadEvent{}, false
	}
	return ev, true
}

// identity is the home directory and the operating-system user name of the path re-check.
type identity struct{ home, user string }

// names reports whether the serialised record raw names the user, case-insensitively: any string
// member contains the home directory (in either separator form) or the user name as a path segment
// ("/alice/" or "\alice\"), or a path member (cwd, repo.root, paths[]) contains the user name as a
// whole word: delimited by characters other than letters and digits, so that "alice" matches
// "/tmp/alice-x" but not "/tmp/malice". Outside the path members the user name alone is not matched,
// so that a user named like a program ("git") does not withhold the summary "git status". A record
// that cannot be read is treated as naming the user.
func (id identity) names(raw []byte) bool {
	var tree any
	if json.Unmarshal(raw, &tree) != nil {
		return true
	}
	home := strings.ToLower(filepath.Clean(id.home))
	user := strings.ToLower(id.user[strings.LastIndexAny(id.user, `\/`)+1:])
	found := false
	walkStrings(tree, func(s string) {
		s = strings.ToLower(s)
		if len(home) > 1 && (strings.Contains(s, home) || strings.Contains(s, filepath.ToSlash(home))) {
			found = true
		}
		if user != "" && (strings.Contains(s, "/"+user+"/") || strings.Contains(s, `\`+user+`\`)) {
			found = true
		}
	})
	m, _ := tree.(map[string]any)
	repo, _ := m["repo"].(map[string]any)
	for _, v := range []any{m["cwd"], m["paths"], repo["root"]} {
		walkStrings(v, func(s string) {
			if hasWord(strings.ToLower(s), user) {
				found = true
			}
		})
	}
	return found
}

// hasWord reports whether word occurs in s delimited by non-alphanumeric characters or the ends of s.
func hasWord(s, word string) bool {
	if word == "" {
		return false
	}
	alnum := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	for i := 0; ; {
		j := strings.Index(s[i:], word)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(word)
		before, _ := utf8.DecodeLastRuneInString(s[:start])
		after, _ := utf8.DecodeRuneInString(s[end:])
		if (start == 0 || !alnum(before)) && (end == len(s) || !alnum(after)) {
			return true
		}
		i = start + 1
	}
}

// walkStrings calls f with every string value of a decoded JSON tree.
func walkStrings(v any, f func(string)) {
	switch x := v.(type) {
	case string:
		f(x)
	case map[string]any:
		for _, m := range x {
			walkStrings(m, f)
		}
	case []any:
		for _, m := range x {
			walkStrings(m, f)
		}
	}
}

func holdsSecret(v any, key string) bool {
	switch x := v.(type) {
	case string:
		return len(secrets.Detect(x, key)) > 0
	case map[string]any:
		for k, m := range x {
			if holdsSecret(m, k) {
				return true
			}
		}
	case []any:
		for _, m := range x {
			if holdsSecret(m, key) {
				return true
			}
		}
	}
	return false
}

// report is step 7 of §14.4: the device-state report of §14.7, sent when its content changed or 15
// minutes passed since the last one. rejection is the last_error of a document this run rejected, nil without one: it
// is not in sync.json yet, so cfg.State cannot know it. It never replaces an error cfg.State reports.
func report(ctx context.Context, cfg SyncConfig, client *Client, st *syncState, now time.Time, queue []eventlog.Stored, rejection *string) error {
	if cfg.State == nil {
		return nil
	}
	s, err := cfg.State(ctx)
	if err != nil {
		return errors.New("controlclient: device state unavailable")
	}
	if s.Policy.LastError == nil {
		s.Policy.LastError = rejection
	}
	if err = reportRuntimeFailure(ctx, cfg.Home, &s); err != nil {
		return err
	}
	var interactive, unattended, bypass, records, size int64
	err = eventlog.Each(ctx, cfg.Home, 0, now.Add(-24*time.Hour), func(r eventlog.Stored) {
		var d struct {
			Type       string `json:"type"`
			Mode       string `json:"session_mode"`
			Permission string `json:"client_permission_mode"`
		}
		if r.TS.Before(now.Add(-24*time.Hour)) || json.Unmarshal(r.Line, &d) != nil || d.Type != string(event.TypeDecision) {
			return
		}
		switch d.Mode {
		case "interactive":
			interactive++
		case "unattended":
			unattended++
		}
		if d.Permission == "bypassPermissions" {
			bypass++
		}
	})
	if err != nil {
		return err
	}
	for _, r := range queue {
		records, size = records+1, size+r.Size
	}
	if s.SessionModesSeen24H == nil && json.Unmarshal([]byte(`{}`), &s.SessionModesSeen24H) != nil {
		return errors.New("controlclient: device state unavailable")
	}
	uploaded := st.UploadedThroughSeq
	s.SessionModesSeen24H.Interactive, s.SessionModesSeen24H.Unattended, s.SessionModesSeen24H.BypassPermissionMode = &interactive, &unattended, &bypass
	s.Log.UploadedThroughSeq, s.Log.QueueRecords, s.Log.QueueBytes = &uploaded, &records, &size
	s.Schema, s.ReportedAt = "secruna.device-state/v1", ""
	raw, err := json.Marshal(s)
	if err != nil {
		return errors.New("controlclient: device state unavailable")
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if last, e := time.Parse(time.RFC3339Nano, st.LastStateAt); e == nil && digest == st.StateDigest && now.Sub(last) < stateInterval {
		return nil
	}
	s.ReportedAt = now.Format(syncStamp)
	status, header, body, err := client.post(ctx, "/v1/device/state", s, "")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return client.failure(status, header)
	}
	// outdated and min_guard_version are not used: the minimum in force is the one of the signed membership.
	var answer struct {
		Revoked *bool `json:"revoked"`
	}
	if !boundedJSON(body, 8) || json.Unmarshal(body, &answer) != nil || answer.Revoked == nil {
		return &fetchFailure{code: "sync.state_response"}
	}
	if *answer.Revoked {
		client.mu.Lock()
		defer client.mu.Unlock()
		return client.revoke(ctx)
	}
	st.StateDigest, st.LastStateAt = digest, s.ReportedAt
	return nil
}

// post sends a closed request body. A transport failure is a *fetchFailure; any status is returned.
func (c *Client) post(ctx context.Context, path string, body Request, key string) (int, http.Header, []byte, error) {
	keyRE, _ := idempotencyKey()
	if !body.matches(path) || (path == "/v1/device/events") != keyRE.MatchString(key) {
		return 0, nil, nil, errors.New("controlclient: invalid upload request")
	}
	payload, err := body.wire()
	if err != nil {
		return 0, nil, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return 0, nil, nil, ErrRevoked
	}
	status, header, data, err := c.exchange(ctx, "POST", path, payload, true, key, "", "")
	switch {
	case errors.Is(err, ErrRevoked):
		return 0, nil, nil, err
	case err != nil:
		return 0, nil, nil, &fetchFailure{code: "sync.network"}
	}
	return status, header, data, nil
}

// newKey returns a new Idempotency-Key: a version 4 UUID from crypto/rand unless cfg injects one.
func newKey(cfg SyncConfig) string {
	if cfg.NewKey != nil {
		return cfg.NewKey()
	}
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail (Go 1.24)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
