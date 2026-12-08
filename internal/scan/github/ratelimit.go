// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// The rate-limit rules of scan-engine §2.10.
const (
	maxRetries   = 6
	backoffStart = 60 * time.Second
	backoffMax   = 15 * time.Minute
	maxInFlight  = 4
	// maxWait is the longest wait an answer may ask for; the primary window
	// is one hour.
	maxWait = time.Hour + time.Minute
)

// Errors of a request.
var (
	// ErrRateLimited is the diagnostic github_rate_limited: the request was
	// refused for rate limiting after every retry, or an answer asked for a
	// wait above the limit. The caller marks the repository incomplete.
	ErrRateLimited = errors.New("github: github_rate_limited: the API still limits the rate after 6 retries")
	// ErrTooLarge means that an answer is above the size limit of its kind.
	ErrTooLarge = errors.New("github: the answer is larger than the limit")
	// ErrRequest means that a request got no answer.
	ErrRequest = errors.New("github: the request failed")
)

// bucket is what the client knows of one rate-limit resource.
type bucket struct {
	known     bool // remaining and reset come from an answer of the current window
	remaining int
	reset     time.Time
	inFlight  int
}

// limiter decides when a request may leave. It never lets a request go
// while the last known remaining count, less the requests in flight, is 0.
type limiter struct {
	now   func() time.Time
	sleep func(context.Context, time.Duration) error

	mu      sync.Mutex
	buckets map[string]*bucket
	paused  time.Time     // no request before this time: a retry-after or a back-off
	changed chan struct{} // closed and replaced whenever a request ends
}

func newLimiter(now func() time.Time, sleep func(context.Context, time.Duration) error) *limiter {
	return &limiter{
		now: now, sleep: sleep, changed: make(chan struct{}),
		buckets: map[string]*bucket{resourceCore: {}, resourceGraphQL: {}},
	}
}

// acquire blocks until a request on the resource may be sent: after a
// pause, with budget left, and alone while the budget is unknown.
func (l *limiter) acquire(ctx context.Context, resource string) error {
	for {
		l.mu.Lock()

		b, now, changed := l.buckets[resource], l.now(), l.changed
		if b.known && !now.Before(b.reset) {
			b.known = false // a new window began
		}

		var wait time.Duration

		switch {
		case now.Before(l.paused):
			wait = l.paused.Sub(now)
		case b.known && b.remaining-b.inFlight > 0, !b.known && b.inFlight == 0:
			b.inFlight++
			l.mu.Unlock()

			return nil
		case b.known && b.inFlight == 0:
			wait = b.reset.Sub(now)
		}

		l.mu.Unlock()

		switch {
		case wait > maxWait:
			return ErrRateLimited
		case wait > 0:
			if err := l.sleep(ctx, wait); err != nil {
				return err
			}
		default: // a request in flight will tell the budget
			select {
			case <-changed:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

// release ends a request, records the rate-limit headers of its answer (h
// is nil when there was none) and stops every request for pause from now,
// all before a waiting request wakes. Within a window the count only falls,
// so an answer that arrives late cannot raise it. An answer with another
// reset replaces what is known, so that one far-future reset cannot hide
// the real budget.
func (l *limiter) release(resource string, h http.Header, pause time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.buckets[resource]
	b.inFlight--

	remaining, err1 := strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	sec, err2 := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)

	if reset := time.Unix(sec, 0); err1 == nil && err2 == nil && remaining >= 0 &&
		(!b.known || !reset.Equal(b.reset) || remaining < b.remaining) {
		b.known, b.remaining, b.reset = true, remaining, reset
	}

	if until := l.now().Add(pause); pause > 0 && until.After(l.paused) {
		l.paused = until
	}

	close(l.changed)
	l.changed = make(chan struct{})
}

// send performs one request under the rate-limit rules and returns the
// status, the headers and the body, at most limit bytes. On 403 or 429 it
// honours retry-after, else backs off from 60 s doubling to 15 minutes, and
// gives up with ErrRateLimited after 6 retries. build makes the request of
// each attempt.
func (c *Client) send(ctx context.Context, ep endpoint, limit int64, build func() (*http.Request, error)) (int, http.Header, []byte, error) {
	for attempt := 0; ; attempt++ {
		if err := c.lim.acquire(ctx, ep.resource()); err != nil {
			return 0, nil, nil, err
		}

		status, header, body, err := c.once(ep, limit, build)
		if err != nil || (status != http.StatusForbidden && status != http.StatusTooManyRequests) {
			c.lim.release(ep.resource(), header, 0)

			return status, header, body, err
		}

		wait := min(backoffStart<<attempt, backoffMax)
		if s, err := strconv.Atoi(header.Get("Retry-After")); err == nil && s >= 0 {
			wait = time.Duration(s) * time.Second
		}

		if attempt == maxRetries || wait > maxWait {
			c.lim.release(ep.resource(), header, 0)

			return 0, nil, nil, ErrRateLimited
		}

		c.lim.release(ep.resource(), header, wait)
	}
}

// once sends one request and reads its answer. The error of a failed
// request carries the cause without the address, which holds names from
// the answer of an earlier request.
func (c *Client) once(ep endpoint, limit int64, build func() (*http.Request, error)) (int, http.Header, []byte, error) {
	req, err := build()
	if err != nil {
		return 0, nil, nil, errors.Join(ErrRequest, err)
	}

	res, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}

		if errors.Is(err, ErrRedirect) || errors.Is(err, ErrHost) {
			return 0, nil, nil, err
		}

		return 0, nil, nil, errors.Join(ErrRequest, errors.New(ep.String()), err)
	}

	defer func() { _ = res.Body.Close() }()

	if broadScopes(res.Header) && c.warned.CompareAndSwap(false, true) && c.warn != nil {
		c.warn(writeWarning) // once per client, so once per run
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return 0, res.Header, nil, errors.Join(ErrRequest, errors.New(ep.String()), err)
	}

	if int64(len(body)) > limit {
		return 0, res.Header, nil, ErrTooLarge
	}

	return res.StatusCode, res.Header, body, nil
}
