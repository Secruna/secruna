// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// The parts of guard doctor check 9 (guard-runtime §13.2) that Probe reports as failing.
var (
	ErrHealth      = errors.New("controlclient: Control did not answer GET /healthz with 200 within 3 s")
	ErrMembership  = errors.New("controlclient: the signed membership request did not return 200 or 304")
	ErrClockOffset = errors.New("controlclient: the clock differs from Control's by more than 30 s, or Control sent no usable Date")
)

const (
	probeHealthTimeout = 3 * time.Second
	probeMaxOffset     = 30 * time.Second
)

// Probe is the network part of guard doctor check 9: an unsigned GET /healthz answers 200 within 3 s, the Date of
// that answer is within ±30 s of the device clock, and a signed GET /v1/device/membership returns 200 or 304. It
// changes no state except what a signed request changes anyway (clock-skew correction, revocation).
func (c *Client) Probe(ctx context.Context) error {
	health, cancel := context.WithTimeout(ctx, probeHealthTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(health, http.MethodGet, c.cfg.Origin+"/healthz", http.NoBody)
	if err != nil {
		return ErrHealth
	}
	response, err := c.http.Do(r)
	if err != nil {
		return ErrHealth
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK { // an answer not finished within the 3 s is no answer
		return ErrHealth
	}
	at, err := http.ParseTime(response.Header.Get("Date"))
	if offset := at.Sub(c.cfg.Now()); err != nil || offset > probeMaxOffset || offset < -probeMaxOffset {
		return ErrClockOffset
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return errors.Join(ErrMembership, ErrRevoked)
	}
	status, _, _, err := c.exchange(ctx, http.MethodGet, "/v1/device/membership", nil, false, "", "", "")
	if err != nil {
		return errors.Join(ErrMembership, err)
	}
	if status != http.StatusOK && status != http.StatusNotModified {
		return ErrMembership
	}
	return nil
}
