// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// TestProbe is the network part of guard doctor check 9 (guard-runtime §13.2): GET /healthz answers 200 within 3 s
// (unsigned), a signed GET /v1/device/membership returns 200 or 304, and the clock offset taken from the Date of
// the health answer is within ±30 s. Every other outcome is an error that names the failing part.
func TestProbe(t *testing.T) {
	now := time.Unix(1795357865, 0).UTC()
	for _, tc := range []struct {
		name       string
		health     int
		healthErr  bool
		date       string // "" leaves the Date header out
		membership int
		want       error
	}{
		{name: "up", health: 200, date: now.Format(http.TimeFormat), membership: 200},
		{name: "membership not modified", health: 200, date: now.Format(http.TimeFormat), membership: 304},
		{name: "clock 29 s behind Control", health: 200, date: now.Add(29 * time.Second).Format(http.TimeFormat), membership: 200},
		{name: "clock 31 s behind Control", health: 200, date: now.Add(31 * time.Second).Format(http.TimeFormat), membership: 200, want: ErrClockOffset},
		{name: "clock 31 s ahead of Control", health: 200, date: now.Add(-31 * time.Second).Format(http.TimeFormat), membership: 200, want: ErrClockOffset},
		{name: "no Date header", health: 200, membership: 200, want: ErrClockOffset},
		{name: "unparsable Date header", health: 200, date: "yesterday", membership: 200, want: ErrClockOffset},
		{name: "Control down", healthErr: true, want: ErrHealth},
		{name: "health 503", health: 503, date: now.Format(http.TimeFormat), membership: 200, want: ErrHealth},
		{name: "membership 500", health: 200, date: now.Format(http.TimeFormat), membership: 500, want: ErrMembership},
		{name: "membership 404", health: 200, date: now.Format(http.TimeFormat), membership: 404, want: ErrMembership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config(t)
			cfg.Now = func() time.Time { return now }
			var paths []string
			cfg.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.URL.Path)
				switch r.URL.Path {
				case "/healthz":
					if r.Header.Get("Signature") != "" {
						t.Error("the health request is signed")
					}
					if d, ok := r.Context().Deadline(); !ok || time.Until(d) > 3*time.Second {
						t.Errorf("health request deadline %v (set %v), want at most 3 s", d, ok)
					}
					if tc.healthErr {
						return nil, errors.New("connection refused")
					}
					w := httptest.NewRecorder()
					if tc.date != "" {
						w.Header().Set("Date", tc.date)
					}
					w.WriteHeader(tc.health)
					return w.Result(), nil
				case "/v1/device/membership":
					if r.Method != http.MethodGet || r.Header.Get("Signature") == "" || r.Header.Get("Signature-Input") == "" {
						t.Errorf("membership request %s not signed", r.Method)
					}
					w := httptest.NewRecorder()
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.membership)
					if tc.membership >= 400 {
						_, _ = w.WriteString(`{"code":"x"}`)
					}
					return w.Result(), nil
				}
				t.Errorf("unexpected request %s", r.URL.Path)
				return nil, errors.New("unexpected")
			})
			c, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Probe(t.Context()); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("Probe: %v, want %v", err, tc.want)
			}
			if len(paths) == 0 || paths[0] != "/healthz" {
				t.Errorf("requests %v, want /healthz first", paths)
			}
		})
	}
}

// stalledBody is a response body that delivers nothing until its request is given up.
type stalledBody struct{ ctx context.Context }

func (b stalledBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (stalledBody) Close() error               { return nil }

// TestProbeHealthTimeout: a Control that accepts GET /healthz and then sends no answer, or never finishes one, is
// reported as down after exactly 3 s and gets no signed request. The clock is the fake one of synctest.
func TestProbeHealthTimeout(t *testing.T) {
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"no answer": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"the body never ends": func(r *http.Request) (*http.Response, error) {
			header := http.Header{"Date": {time.Now().UTC().Format(http.TimeFormat)}}
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: stalledBody{r.Context()}, Request: r}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config(t)
			synctest.Test(t, func(t *testing.T) {
				cfg.Now = time.Now
				cfg.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/healthz" {
						return answer(r)
					}
					t.Errorf("request %s after the health request failed", r.URL.Path)
					return &http.Response{StatusCode: http.StatusNotModified, Header: http.Header{}, Body: io.NopCloser(http.NoBody), Request: r}, nil
				})
				c, err := New(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				if err := c.Probe(t.Context()); !errors.Is(err, ErrHealth) {
					t.Errorf("Probe: %v, want %v", err, ErrHealth)
				}
				if took := time.Since(start); took != 3*time.Second {
					t.Errorf("Probe gave up after %v, want 3s", took)
				}
			})
		})
	}
}
