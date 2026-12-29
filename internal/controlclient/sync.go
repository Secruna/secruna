// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/secruna/secruna/internal/platform/fslock"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/schema"
	"github.com/secruna/secruna/pkg/sign"
)

// DefaultSyncDeadline is the self-deadline of one sync run (guard-runtime §14.4 step 1).
const DefaultSyncDeadline = 120 * time.Second

// ErrSyncBusy means another sync holds state/sync.lock; the caller exits 0.
var ErrSyncBusy = errors.New("controlclient: another sync is running")

// ErrRejected means a fetched membership or bundle failed verification; the held documents stay in force.
var ErrRejected = errors.New("controlclient: a fetched document was rejected")

// errRuntimeRejected means that the only document refused was a bundle version that failed here at runtime.
var errRuntimeRejected = errors.New("controlclient: the bundle version failed at runtime")

const (
	membershipFile = "control/membership.dsse.json"
	bundleFile     = "control/bundle.dsse.json"
	syncStamp      = "2006-01-02T15:04:05.000Z"
	zeroHash       = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	maxEnvelope    = 2 << 20
)

// SyncConfig injects what a sync run needs. Log appends one record built from the envelope it is given;
// Compile returns the policy_hash of the effective policy for a held bundle and membership; FlushLog fsyncs the
// newest log file; Housekeeping runs step 8. Jitter returns a value in [0, 1).
type SyncConfig struct {
	Home, Version, OS, Arch, Reason, GuardVersion string
	Now                                           func() time.Time
	Jitter                                        func() float64
	Key                                           func(context.Context) (ed25519.PrivateKey, error)
	Transport                                     http.RoundTripper
	Builtin                                       *policy.Document
	Deadline                                      time.Duration
	Log                                           func(context.Context, func(event.Envelope) (event.Record, error)) error
	Compile                                       func(context.Context, Held) (string, error)
	FlushLog, Housekeeping                        func(context.Context) error
	// ChainID is the chain_id of the local event log, sent with every event batch (§14.4.1); ""
	// reads it from state/chain-head.json.
	ChainID string
	// State builds the device-state report of §14.7; nil sends none. Sync sets reported_at, the
	// upload members of log and session_modes_seen_24h.
	State func(context.Context) (DeviceState, error)
	// NewKey returns a new Idempotency-Key (a UUID); nil uses crypto/rand.
	NewKey func() string
	// UserHome and UserName are the home directory and the operating-system user name of the person
	// running Guard. A record whose strings still contain either is withheld (path_recheck, §14.4.1
	// step 3a); when either is empty no event batch is sent.
	UserHome, UserName string
}

// Held is the verified state on the device: the held bundle with the stage selected for the held membership's
// teams, the digests of the two payloads ("" when the document is not held), and the sync state status shows.
type Held struct {
	Bundle                                 *bundle.Bundle
	Stage                                  *bundle.Selection
	Membership                             *bundle.Membership
	BundleDigest, MembershipDigest         string
	BundleFetchedAt, PolicyHash, LastError string
}

// syncState is the part of state/sync.json that this run owns (guard-runtime §14.4 step 9). Other members,
// such as the upload cursor and the clock offset, are kept as they are.
type syncState struct {
	LastSyncAt              string  `json:"last_sync_at"`
	LastSuccessAt           string  `json:"last_success_at"`
	MembershipEtag          string  `json:"membership_etag"`
	BundleEtag              string  `json:"bundle_etag"`
	LastBundleCheckAt       string  `json:"last_bundle_check_at"`
	LastMembershipSuccessAt string  `json:"last_membership_success_at"`
	BundleFetchedAt         string  `json:"bundle_fetched_at"`
	PolicyHash              string  `json:"policy_hash"`
	Backoff                 backoff `json:"backoff"`
	LastError               *string `json:"last_error"`
	// The upload cursor and the acknowledged position (§14.4.1); the gaps not yet acknowledged and
	// the batch in flight; the digest and time of the last device-state report (§14.7).
	UploadedThroughSeq      int64         `json:"uploaded_through_seq"`
	AcknowledgedThroughSeq  int64         `json:"acknowledged_through_seq"`
	AcknowledgedThroughHash string        `json:"acknowledged_through_hash"`
	UploadGaps              []batchGap    `json:"upload_gaps"`
	UploadBatch             *pendingBatch `json:"upload_batch"`
	// ResentThroughSeq is the last record that was uploaded before the server was found to have lost records: up to
	// here the records are sent a second time at most (resend).
	ResentThroughSeq int64  `json:"resent_through_seq"`
	StateDigest      string `json:"state_digest"`
	LastStateAt      string `json:"last_state_report_at"`
}

type backoff struct {
	Failures      int    `json:"failures"`
	NextAttemptAt string `json:"next_attempt_at"`
}

// fetchFailure is a transport failure that ends the run with back-off.
type fetchFailure struct {
	code       string
	status     int // the HTTP status; 0 for a transport failure
	retryAfter time.Duration
}

func (f *fetchFailure) Error() string { return "controlclient: sync failed: " + f.code }

// acquireSync takes state/sync.lock without waiting; fslock.ErrTimeout means a sync holds it.
func acquireSync(ctx context.Context, home string) (*fslock.Lock, error) {
	return fslock.Acquire(ctx, filepath.Join(home, "state", "sync.lock"), fslock.Options{Budget: time.Nanosecond, Sleep: func(time.Duration) {}})
}

// Sync runs steps 1 to 9 of guard-runtime §14.4: the lock, the back-off, the log fsync, the membership
// and the bundle with verification (§14.5, policy-language C.5), the event upload, the device-state
// report when cfg.State is set, housekeeping and sync.json.
func Sync(ctx context.Context, cfg SyncConfig) (err error) {
	if cfg.Home == "" || cfg.Now == nil || cfg.Jitter == nil || cfg.Log == nil || cfg.Compile == nil {
		return errors.New("controlclient: invalid sync configuration")
	}
	if err = os.MkdirAll(filepath.Join(cfg.Home, "state"), 0o700); err != nil {
		return errors.New("controlclient: state directory unavailable")
	}
	lock, err := acquireSync(ctx, cfg.Home)
	if errors.Is(err, fslock.ErrTimeout) {
		return ErrSyncBusy
	}
	if err != nil {
		return errors.New("controlclient: sync lock unavailable")
	}
	defer func() { err = errors.Join(err, lock.Release()) }()
	device, err := ReadDevice(ctx, cfg.Home)
	if err != nil {
		return err
	}
	client, err := New(ctx, Config{Origin: device.ControlURL, Home: cfg.Home, DeviceID: device.DeviceID, Version: cfg.Version, OS: cfg.OS, Arch: cfg.Arch, Now: cfg.Now, Key: cfg.Key, Transport: cfg.Transport})
	if err != nil {
		return err
	}
	run, cancel := context.WithTimeout(ctx, cmp.Or(cfg.Deadline, DefaultSyncDeadline))
	defer cancel()

	// An interrupted runtime fallback is completed before its state is read. A failure does not stop the fetch, which
	// can bring a newer bundle or replace a held document that is no longer verified.
	resumeErr := resumeRevert(ctx, FallbackConfig{Home: cfg.Home, Now: cfg.Now, Log: cfg.Log, Compile: cfg.Compile})
	if errors.Is(resumeErr, errHeldUnverified) {
		resumeErr = nil
	}
	defer func() { err = errors.Join(err, resumeErr) }()
	st, err := loadSync(ctx, cfg.Home)
	if err != nil {
		return err
	}
	now := cfg.Now().UTC()
	if backingOff(st, cfg.Reason, now) {
		return errors.Join(housekeeping(run, cfg), writeSync(ctx, cfg.Home, st, now))
	}
	if cfg.FlushLog != nil && cfg.FlushLog(run) != nil {
		st.LastError = ptr("log.fsync")
	}
	fetchErr := fetchAll(run, cfg, client, device, &st, now)
	// Control still offers the version that failed here at runtime. That was logged at the revert and is reported in
	// the device state; it is not a failure of this run.
	stillOffered := errors.Is(fetchErr, errRuntimeRejected)
	if stillOffered {
		fetchErr = nil
	}
	var sendErr error
	if fetchErr == nil || errors.Is(fetchErr, ErrRejected) {
		// Steps 6 and 7: the event upload, then the device-state report, which carries a rejection of this run only.
		var rejection *string
		if fetchErr != nil {
			rejection = st.LastError
		}
		queue, err := upload(run, cfg, client, &st, now)
		if err == nil {
			err = report(run, cfg, client, &st, now, queue, rejection)
		}
		if err != nil {
			sendErr, fetchErr = err, errors.Join(fetchErr, err)
		}
	}
	var failure *fetchFailure
	var logErr error
	switch {
	case errors.As(fetchErr, &failure):
		st.Backoff.Failures++
		delay := time.Duration(float64(min(30*time.Minute, 30*time.Second*time.Duration(math.Pow(2, float64(min(st.Backoff.Failures-1, 16)))))) * (0.5 + 0.5*cfg.Jitter()))
		st.Backoff.NextAttemptAt = now.Add(max(delay, failure.retryAfter)).Format(syncStamp)
		st.LastError = ptr(failure.code)
		if failure.status >= 400 && failure.status < 500 && failure.status != 408 && failure.status != 429 {
			// Any other 4xx is logged as guard.error and retried with the same back-off (§14.4).
			logErr = cfg.Log(ctx, func(env event.Envelope) (event.Record, error) {
				return event.NewError(env, schema.EventError{Code: failure.code})
			})
		}
	case fetchErr == nil && stillOffered:
		st.Backoff = backoff{} // last_error keeps the rejection and last_success_at its time, as for ErrRejected
	case fetchErr == nil:
		st.Backoff, st.LastError = backoff{}, nil
		st.LastSuccessAt = now.Format(syncStamp)
	case sendErr == nil && errors.Is(fetchErr, ErrRejected):
		// Control answered, so the back-off ends; a rejected document is not a success, and last_success_at
		// stays at the last run that applied or confirmed everything.
		st.Backoff = backoff{}
	case errors.Is(fetchErr, ErrRevoked):
		st.LastError = ptr("sync.revoked")
	default:
		st.LastError = ptr("sync.local")
	}
	return errors.Join(fetchErr, logErr, housekeeping(run, cfg), writeSync(ctx, cfg.Home, st, now))
}

func ptr(s string) *string { return &s }

// loadSync reads the members of state/sync.json that a run owns.
func loadSync(ctx context.Context, home string) (syncState, error) {
	var st syncState
	raw, err := readState(ctx, home, "state/sync.json", true)
	if err != nil {
		return st, err
	}
	if b, e := json.Marshal(raw); e != nil || json.Unmarshal(b, &st) != nil {
		return st, errors.New("controlclient: invalid sync state")
	}
	return st, nil
}

// backingOff is step 2 of §14.4: inside the back-off window only a manual, login or immediate run
// contacts Control.
func backingOff(st syncState, reason string, now time.Time) bool {
	next, _ := time.Parse(time.RFC3339Nano, st.Backoff.NextAttemptAt)
	return now.Before(next) && !slices.Contains([]string{"manual", "login", "immediate"}, reason)
}

// bundleDue is the condition of step 5 of §14.4 for the held documents.
func bundleDue(held Held, st *syncState, reason string, now time.Time) bool {
	interval := 300 * time.Second
	if held.Membership != nil && held.Membership.Settings.PolicyFetchIntervalS > 0 {
		interval = time.Duration(held.Membership.Settings.PolicyFetchIntervalS) * time.Second
	}
	lastCheck, e := time.Parse(time.RFC3339Nano, st.LastBundleCheckAt)
	return e != nil || now.Sub(lastCheck) >= interval || slices.Contains([]string{"session_start", "manual", "login"}, reason) ||
		held.Bundle == nil || (held.Membership != nil && held.Membership.BundleVersion > held.Bundle.BundleVersion)
}

func housekeeping(ctx context.Context, cfg SyncConfig) error {
	if cfg.Housekeeping == nil {
		return nil
	}
	return cfg.Housekeeping(ctx)
}

// fetchAll is steps 4 and 5: the membership, then the bundle when it is due.
func fetchAll(ctx context.Context, cfg SyncConfig, client *Client, device Device, st *syncState, now time.Time) error {
	held, err := ReadHeld(ctx, cfg.Home)
	floor, latest := held.Bundle, held.Membership
	if errors.Is(err, errHeldUnverified) {
		// A held document no longer signed by a pinned key (a retired or revoked key, policy-language C.7) is
		// not in force; fetch fresh documents and keep the held bundle's version only as the rollback floor, unless
		// its key is revoked (heldKeyRevoked below).
		// A membership that verifies by itself stays in force; of any other only the issue time counts.
		floor = unverified[bundle.Bundle](ctx, cfg.Home, bundleFile)
		held, err = readHeld(ctx, cfg.Home, "")
		latest = held.Membership
		if errors.Is(err, errHeldUnverified) {
			held, err = Held{}, nil
			latest = unverified[bundle.Membership](ctx, cfg.Home, membershipFile)
			if latest != nil && (latest.OrgID != device.OrgID || latest.DeviceID != device.DeviceID) {
				latest = nil
			}
		}
	}
	if err != nil {
		return err
	}
	pinned, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return errors.New("controlclient: pinned key set unreadable")
	}
	identity := bundle.Identity{OrgID: device.OrgID, DeviceID: device.DeviceID, GuardVersion: cfg.GuardVersion, Builtin: cfg.Builtin}
	if held.Membership != nil {
		identity.TeamIDs = teamIDs(held.Membership)
	}
	var rejected error
	reject := func(r bundle.Rejection, what string) error {
		st.LastError = ptr(what + " rejected: " + string(r))
		rejected = ErrRejected
		return cfg.Log(ctx, func(env event.Envelope) (event.Record, error) { return event.NewBundleRejected(env, string(r), 0) })
	}

	// Step 4: the membership, conditional while the held one is valid for more than an hour.
	etag := ""
	if held.Membership != nil {
		if until, e := time.Parse(time.RFC3339Nano, held.Membership.ValidUntil); e == nil && until.Sub(now) > time.Hour {
			etag = st.MembershipEtag
		}
	}
	teamsChanged := false
	status, header, body, err := client.fetch(ctx, "/v1/device/membership", etag)
	if err != nil {
		return err
	}
	serverTime := now.Add(time.Duration(client.offset) * time.Millisecond)
	serverNow := serverTime.Format(syncStamp)
	if status == 304 && etag != "" {
		// Control confirmed the held membership, which is valid for more than an hour: the clock of
		// policy.max_age_hours (§14.5) moves on as for a fresh document.
		st.LastMembershipSuccessAt = serverNow
	}
	if status == 200 {
		res, r := bundle.Verify(body, bundle.MembershipPayloadType, pinned, nil, identity, now)
		if r == "" {
			if _, err := membershipSettings(res.Membership); err != nil {
				r = bundle.SchemaInvalid
			}
		}
		if r == "" && replayed(res.Membership, latest, now, serverTime) {
			r = bundle.Rollback
		}
		if r != "" {
			if err := reject(r, "membership"); err != nil {
				return err
			}
		} else {
			if res.KeySet != nil {
				if device.Keyset, err = envelopePayload(res.Membership.KeySet); err != nil {
					return err
				}
				if err = SaveDevice(ctx, cfg.Home, device); err != nil {
					return err
				}
				pinned = res.KeySet
			}
			// Retain the fully verified source before publishing the active copy. Reads never cache settings.
			if err = writeFile(ctx, cfg.Home, settingsFile, body); err != nil {
				return err
			}
			if err = writeFile(ctx, cfg.Home, membershipFile, body); err != nil {
				return err
			}
			teamsChanged = held.Membership == nil || !slices.Equal(teamIDs(held.Membership), teamIDs(res.Membership))
			held.Membership = res.Membership
			identity.TeamIDs = teamIDs(res.Membership)
			st.MembershipEtag = header.Get("ETag")
			st.LastMembershipSuccessAt = serverNow
		}
	}

	if rejected != nil && held.Membership == nil {
		// Without a membership the teams are unknown, and a bundle would select the stage of everyone else.
		return rejected
	}

	// The holder of a revoked key chose the version of the held bundle, or the one rejected at runtime: a very high one
	// would refuse every genuine bundle. Such a bundle is not in force and leaves no floor, etag or fallback behind.
	revoked := heldKeyRevoked(ctx, cfg.Home, pinned)
	if revoked {
		floor, held.Bundle, held.Stage = nil, nil, nil
	}

	// Step 5: the bundle when due.
	due := bundleDue(held, st, cfg.Reason, now)
	// compile selects the stage and compiles the effective policy; a failure keeps the held documents in force.
	compile := func(h Held) (string, bool) {
		if sel, ok := bundle.Select(h.Bundle, identity.TeamIDs); ok {
			h.Stage = &sel
		}
		hash, err := cfg.Compile(ctx, h)
		if err != nil {
			st.LastError, rejected = ptr("policy.compile"), ErrRejected
			return "", false
		}
		return hash, true
	}
	hash, compiled := "", false
	if due {
		etag = ""
		if held.Bundle != nil {
			etag = st.BundleEtag
		}
		status, header, body, err = client.fetch(ctx, "/v1/device/bundle", etag)
		if err != nil {
			return err
		}
		st.LastBundleCheckAt = now.Format(syncStamp)
		switch status {
		case 304:
			if held.Bundle != nil {
				st.BundleFetchedAt = now.Format(syncStamp)
			}
		case 200:
			res, r := bundle.Verify(body, bundle.BundlePayloadType, pinned, floor, identity, now)
			if r != "" {
				if err := reject(r, "bundle"); err != nil {
					return err
				}
				break
			}
			// A version that failed at runtime on this device is not accepted again (policy-language C.5 rule 9).
			if refused, e := runtimeRejected(ctx, cfg.Home, res.Bundle.BundleVersion); e != nil || refused && !revoked {
				st.LastError = ptr("bundle rejected: " + RejectionRuntimeFailure)
				if e != nil {
					return e
				}
				rejected = cmp.Or(rejected, errRuntimeRejected)
				break
			}
			next := held
			next.Bundle, next.Stage = res.Bundle, res.Stage
			if hash, compiled = compile(next); !compiled {
				break
			}
			// Only a new version starts the fallback window; the same version fetched again keeps its reception time.
			newer := held.Bundle == nil || res.Bundle.BundleVersion > held.Bundle.BundleVersion
			if newer && held.Bundle != nil {
				if err = keepPrevious(ctx, cfg.Home); err != nil {
					return err
				}
			}
			if err = writeFile(ctx, cfg.Home, bundleFile, body); err != nil {
				return err
			}
			if newer {
				if err = markReceived(ctx, cfg.Home, now); err != nil {
					return err
				}
			}
			held = next
			st.BundleEtag = header.Get("ETag")
			st.BundleFetchedAt = now.Format(syncStamp)
		}
	}
	if held.Bundle != nil && !compiled && teamsChanged {
		hash, compiled = compile(held)
	}
	if compiled && hash != st.PolicyHash {
		prev := cmp.Or(st.PolicyHash, zeroHash)
		st.PolicyHash = hash
		version := int(held.Bundle.BundleVersion)
		if err := cfg.Log(ctx, func(env event.Envelope) (event.Record, error) {
			return event.NewPolicyUpdated(env, event.PolicyUpdate{PreviousPolicyHash: prev, PolicyHash: hash, BundleVersion: version, Source: "control"})
		}); err != nil {
			return err
		}
	}
	return rejected
}

// clockTolerance is the difference between the clocks of the signer and the device that replayed accepts.
const clockTolerance = 5 * time.Minute

// replayed reports whether next was issued before the held membership, which is still valid: an earlier document would
// restore the teams, the settings or the key set of its time. After the held one has expired any valid document is
// newer information. The same holds for a held one issued more than clockTolerance after now and serverNow: its issue
// time is wrong, and it must not keep out the document that replaces the keys it was signed with. The later of the two
// clocks counts, so that neither a slow device clock nor a server time in the past lifts the check. A time of next that
// does not parse counts as earlier.
func replayed(next, held *bundle.Membership, now, serverNow time.Time) bool {
	if held == nil {
		return false
	}
	until, err := time.Parse(time.RFC3339Nano, held.ValidUntil)
	if err != nil || !now.Before(until) {
		return false
	}
	have, err := time.Parse(time.RFC3339Nano, held.IssuedAt)
	if err != nil || have.After(now.Add(clockTolerance)) && have.After(serverNow.Add(clockTolerance)) {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, next.IssuedAt)
	return err != nil || at.Before(have)
}

func teamIDs(m *bundle.Membership) []string {
	out := make([]string, 0, len(m.Teams))
	for _, t := range m.Teams {
		out = append(out, t.ID)
	}
	slices.Sort(out)
	return out
}

// envelopePayload returns the payload of a DSSE envelope without checking its signature: for a key set that
// bundle.Verify accepted, or for the floor of unverified.
func envelopePayload(envelope []byte) ([]byte, error) {
	var env struct {
		Payload []byte `json:"payload"`
	}
	if json.Unmarshal(envelope, &env) != nil || len(env.Payload) == 0 {
		return nil, errors.New("controlclient: envelope unreadable")
	}
	return env.Payload, nil
}

// fetch is a GET of a device document. A 200 or 304 is returned; 408, 429, 5xx, another status, a transport
// error and the deadline are a *fetchFailure; an oversized body is returned as 200 so that verification
// rejects it as too_large.
func (c *Client) fetch(ctx context.Context, path, etag string) (int, http.Header, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return 0, nil, nil, ErrRevoked
	}
	status, header, body, err := c.exchange(ctx, "GET", path, nil, false, "", etag, "")
	switch {
	case errors.Is(err, errOversized):
		return 200, http.Header{}, make([]byte, maxEnvelope+1), nil
	case errors.Is(err, ErrRevoked):
		return 0, nil, nil, err
	case err != nil:
		return 0, nil, nil, &fetchFailure{code: "sync.network"}
	case status == 200 || status == 304:
		return status, header, body, nil
	}
	return 0, nil, nil, c.failure(status, header)
}

// failure is the back-off failure of an HTTP status, with its Retry-After (at most a day).
func (c *Client) failure(status int, header http.Header) *fetchFailure {
	failure := &fetchFailure{code: "sync.http_" + strconv.Itoa(status), status: status}
	if s, e := strconv.Atoi(header.Get("Retry-After")); e == nil && s > 0 {
		failure.retryAfter = time.Duration(min(s, 86400)) * time.Second
	} else if t, e := http.ParseTime(header.Get("Retry-After")); e == nil {
		failure.retryAfter = min(t.Sub(c.cfg.Now()), 24*time.Hour)
	}
	return failure
}

// ReadHeld reads the held bundle and membership and the sync state. The documents were verified before they
// were written; their signatures (purpose and validity, sign.Accept), organisation and device are checked again so
// that a replaced file is refused. A held document that fails any check, or cannot be read, wraps
// errHeldUnverified: it is not in force, and sync fetches a replacement. An expired membership stays in force for
// stage selection (guard-runtime §14.5).
func ReadHeld(ctx context.Context, home string) (Held, error) {
	return readHeld(ctx, home, bundleFile)
}

// readHeld is ReadHeld with the bundle read and verified from bundleName; "" reads the membership only.
func readHeld(ctx context.Context, home, bundleName string) (Held, error) {
	var h Held
	device, err := ReadDevice(ctx, home)
	if err != nil {
		return h, err
	}
	pinned, err := sign.LoadKeySet(device.Keyset)
	if err != nil {
		return h, errors.New("controlclient: pinned key set unreadable")
	}
	for _, doc := range []struct {
		name, payloadType string
		into              any
		digest            *string
	}{{membershipFile, bundle.MembershipPayloadType, &h.Membership, &h.MembershipDigest}, {bundleName, bundle.BundlePayloadType, &h.Bundle, &h.BundleDigest}} {
		if doc.name == "" {
			continue
		}
		data, err := readFile(ctx, home, doc.name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var payload []byte
		if err == nil {
			var env *sign.Envelope
			if env, err = sign.ParseEnvelope(data); err == nil && env.PayloadType() == doc.payloadType {
				payload, _, err = sign.Accept(env, pinned)
			} else {
				err = errHeldUnverified
			}
		}
		if err != nil || json.Unmarshal(payload, doc.into) != nil {
			return Held{}, fmt.Errorf("%w: %s", errHeldUnverified, filepath.Base(doc.name))
		}
		*doc.digest = policy.Digest(payload)
	}
	if (h.Bundle != nil && h.Bundle.OrgID != device.OrgID) || (h.Membership != nil && (h.Membership.OrgID != device.OrgID || h.Membership.DeviceID != device.DeviceID)) {
		return Held{}, fmt.Errorf("%w: another organisation or device", errHeldUnverified)
	}
	if h.Bundle != nil {
		var teams []string
		if h.Membership != nil {
			teams = teamIDs(h.Membership)
		}
		sel, ok := bundle.Select(h.Bundle, teams)
		if !ok {
			return Held{}, fmt.Errorf("%w: held bundle has no stage", errHeldUnverified)
		}
		h.Stage = &sel
	}
	raw, err := readState(ctx, home, "state/sync.json", true)
	if err != nil {
		return Held{}, err
	}
	var st syncState
	if b, e := json.Marshal(raw); e != nil || json.Unmarshal(b, &st) != nil {
		return Held{}, errors.New("controlclient: invalid sync state")
	}
	h.BundleFetchedAt, h.PolicyHash = st.BundleFetchedAt, st.PolicyHash
	if st.LastError != nil {
		h.LastError = *st.LastError
	}
	return h, nil
}

// errHeldUnverified means a held document is not signed by a key of the pinned key set.
var errHeldUnverified = errors.New("controlclient: held document not verified")

// heldKeyRevoked reports whether the held bundle is refused because pinned lists its key as revoked. A key that pinned
// does not list, one outside its validity and an unreadable file are no revocation: the floor stays (SEC-43).
func heldKeyRevoked(ctx context.Context, home string, pinned *sign.KeySet) bool {
	data, err := readFile(ctx, home, bundleFile)
	if err != nil {
		return false
	}
	env, err := sign.ParseEnvelope(data)
	if err != nil || env.PayloadType() != bundle.BundlePayloadType {
		return false
	}
	_, _, err = sign.Accept(env, pinned)
	return errors.Is(err, sign.ErrKeyRevoked)
}

// unverified reads the held bundle or membership in file name without its signature, only as the floor of the next
// fetch (version or issue time): a higher floor can refuse a document, never admit one. Nil when the file is absent or
// unreadable.
func unverified[T bundle.Bundle | bundle.Membership](ctx context.Context, home, name string) *T {
	data, err := readFile(ctx, home, name)
	if err != nil {
		return nil
	}
	payload, err := envelopePayload(data)
	var doc T
	if err != nil || json.Unmarshal(payload, &doc) != nil {
		return nil
	}
	return &doc
}

func readFile(ctx context.Context, home, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxEnvelope+1))
	if err != nil || len(data) > maxEnvelope {
		return nil, errors.New("controlclient: held document unreadable or too large")
	}
	return data, nil
}

// writeSync merges the run's members into the current sync.json, keeping members it does not own.
func writeSync(ctx context.Context, home string, st syncState, now time.Time) error {
	st.LastSyncAt = now.Format(syncStamp)
	state, err := readState(ctx, home, "state/sync.json", true)
	if err != nil {
		return err
	}
	var mine map[string]json.RawMessage
	raw, err := json.Marshal(st)
	if err != nil || json.Unmarshal(raw, &mine) != nil {
		return errors.New("controlclient: invalid sync state")
	}
	for k, v := range mine {
		state[k] = v
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > 64<<10 {
		return errors.New("controlclient: state update too large")
	}
	return writeFile(ctx, home, "state/sync.json", data)
}

// writeFile replaces name below home atomically with a mode 0600 file under a per-write temporary name.
func writeFile(ctx context.Context, home, name string, data []byte) error {
	root, err := os.OpenRoot(home)
	if err != nil {
		return errors.New("controlclient: state root unavailable")
	}
	defer func() { _ = root.Close() }()
	suffix := make([]byte, 8)
	if _, err = rand.Read(suffix); err != nil {
		return errors.New("controlclient: state update unavailable")
	}
	tmp := name + "." + hex.EncodeToString(suffix) + ".tmp"
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("controlclient: state update unavailable")
	}
	defer func() { _ = root.Remove(tmp) }()
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("controlclient: state write failed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = root.Rename(tmp, name); err != nil {
		return errors.New("controlclient: state replacement failed")
	}
	return nil
}
