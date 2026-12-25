// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ErrRevoked stops communication with Control; local decisions remain independent.
var ErrRevoked = errors.New("controlclient: device revoked")

// RoundTripper is the transport type of Config. Callers outside this package name it through this alias, so that
// the package stays the only first-party importer of net/http in the secruna binary (tools/repo-checks/claims).
type RoundTripper = http.RoundTripper

// Config supplies the enrolled origin, device state location and injected clock/key loader.
// Key is loaded by the authorised caller using internal/platform/keychain.
// Transport may be injected for tests; it must honour request context cancellation.
type Config struct {
	Origin, Home, DeviceID, Version, OS, Arch string
	Now                                       func() time.Time
	Key                                       func(context.Context) (ed25519.PrivateKey, error)
	Transport                                 http.RoundTripper
}

// Client serialises requests in one run, including skew and revocation transitions.
// Create one client per device run. The caller retains ownership of its key material.
type Client struct {
	cfg     Config
	http    *http.Client
	mu      sync.Mutex
	offset  int64
	revoked bool
}

// New reads the existing enrolment and optional sync state; corrupt state is refused.
func New(ctx context.Context, cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || cfg.Home == "" || cfg.Now == nil || cfg.Key == nil {
		return nil, errors.New("controlclient: invalid configuration")
	}
	if !regexp.MustCompile(`^dev_[0-7][0-9a-hjkmnp-tv-z]{25}$`).MatchString(cfg.DeviceID) || cfg.DeviceID == "dev_00000000000000000000000000" {
		return nil, errors.New("controlclient: invalid device identifier")
	}
	for _, value := range []string{cfg.Version, cfg.OS, cfg.Arch} {
		if value == "" || len(value) > 64 || strings.ContainsAny(value, "\r\n\x00") {
			return nil, errors.New("controlclient: invalid user agent")
		}
	}
	if strings.IndexFunc(u.Host, func(r rune) bool { return r > 127 }) >= 0 {
		return nil, errors.New("controlclient: origin must use ASCII host encoding")
	}
	cfg.Origin = u.Scheme + "://" + u.Host
	transport := cfg.Transport
	if transport == nil {
		transport = &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	}
	c := &Client{cfg: cfg, http: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	device, err := readState(ctx, cfg.Home, "control/device.json", false)
	if err != nil {
		return nil, err
	}
	var id string
	if json.Unmarshal(device["device_id"], &id) != nil || id != cfg.DeviceID {
		return nil, errors.New("controlclient: enrolment mismatch")
	}
	if raw, ok := device["revoked_at"]; ok && string(raw) != "null" {
		var at string
		if json.Unmarshal(raw, &at) != nil {
			return nil, errors.New("controlclient: invalid revocation state")
		}
		if _, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return nil, errors.New("controlclient: invalid revocation state")
		}
		c.revoked = true
	}
	state, err := readState(ctx, cfg.Home, "state/sync.json", true)
	if err != nil {
		return nil, err
	}
	if raw, ok := state["server_time_offset_ms"]; ok {
		if string(raw) == "null" || json.Unmarshal(raw, &c.offset) != nil || c.offset > int64((365*24*time.Hour)/time.Millisecond) || c.offset < -int64((365*24*time.Hour)/time.Millisecond) {
			return nil, errors.New("controlclient: invalid clock offset")
		}
	}
	return c, nil
}

// Send signs a closed request body and returns a bounded response. Only GET fetches
// accept a nil body. Idempotency keys are supplied by the caller and reused on retry.
func (c *Client) Send(ctx context.Context, method, path string, body Request, idempotency string) ([]byte, error) {
	status, data, err := c.call(ctx, method, path, body, idempotency)
	if err != nil {
		return nil, err
	}
	if status >= 200 && status < 300 {
		return data, nil
	}
	return nil, fmt.Errorf("controlclient: HTTP status %d", status)
}

// call is Send that returns any answered status with its bounded body; a body of a status other
// than 2xx is a bounded JSON object (problem details), else an error.
func (c *Client) call(ctx context.Context, method, path string, body Request, idempotency string) (int, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return 0, nil, ErrRevoked
	}
	u, err := url.Parse(path)
	if err != nil || u.IsAbs() || u.Host != "" || u.Fragment != "" || !strings.HasPrefix(path, "/v1/device/") || strings.ContainsAny(path, "\r\n") || len(path) > 8192 {
		return 0, nil, errors.New("controlclient: invalid target")
	}
	var payload []byte
	if body != nil && reflect.ValueOf(body).Kind() == reflect.Pointer && reflect.ValueOf(body).IsNil() {
		return 0, nil, errors.New("controlclient: nil request body")
	}
	if body == nil {
		if method != "GET" || (u.Path != "/v1/device/membership" && u.Path != "/v1/device/bundle" && !approvalPath(u.Path, "/wait")) {
			return 0, nil, errors.New("controlclient: invalid fetch")
		}
	} else {
		if method != "POST" || !body.matches(u.Path) {
			return 0, nil, errors.New("controlclient: invalid request type")
		}
		payload, err = body.wire()
		if err != nil {
			return 0, nil, err
		}
	}
	if method == "POST" && (u.Path == "/v1/device/events" || u.Path == "/v1/device/approvals") {
		if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(idempotency) {
			return 0, nil, errors.New("controlclient: idempotency key required")
		}
	} else if idempotency != "" {
		return 0, nil, errors.New("controlclient: unexpected idempotency key")
	}
	status, _, data, err := c.exchange(ctx, method, path, payload, body != nil, idempotency, "", "")
	if err != nil {
		return 0, nil, err
	}
	if status >= 200 && status < 300 {
		return status, data, nil
	}
	if !boundedJSON(data, 32) || json.Unmarshal(data, &struct{}{}) != nil {
		return 0, nil, errors.New("controlclient: invalid error response")
	}
	return status, data, nil
}

// errOversized is a response body above 2 MiB.
var errOversized = errors.New("controlclient: response unreadable or oversized")

// exchange signs and sends one request, applies clock-skew correction and revocation, and returns any other
// response: its status, headers and bounded body. The caller holds c.mu. A contentEncoding names the encoding of
// payload as sent; the signature covers those bytes.
func (c *Client) exchange(ctx context.Context, method, path string, payload []byte, hasBody bool, idempotency, ifNoneMatch, contentEncoding string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	key, err := c.cfg.Key(ctx)
	if err != nil {
		return 0, nil, nil, errors.New("controlclient: device key unavailable")
	}
	if len(key) != ed25519.PrivateKeySize {
		return 0, nil, nil, errors.New("controlclient: invalid device key")
	}
	for attempt := 0; attempt < 2; attempt++ {
		r, err := http.NewRequestWithContext(ctx, method, c.cfg.Origin+path, bytes.NewReader(payload))
		if err != nil {
			return 0, nil, nil, errors.New("controlclient: invalid request")
		}
		signRequest(r, payload, c.cfg.DeviceID, key, c.cfg.Now().Add(time.Duration(c.offset)*time.Millisecond))
		r.Header.Set("User-Agent", fmt.Sprintf("secruna/%s (%s; %s)", c.cfg.Version, c.cfg.OS, c.cfg.Arch))
		if hasBody {
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
		}
		if contentEncoding != "" {
			r.Header.Set("Content-Encoding", contentEncoding)
		}
		if idempotency != "" {
			r.Header.Set("Idempotency-Key", idempotency)
		}
		if ifNoneMatch != "" {
			r.Header.Set("If-None-Match", ifNoneMatch)
		}
		response, err := c.http.Do(r)
		if err != nil {
			return 0, nil, nil, errors.New("controlclient: request failed")
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 2<<20 {
			return 0, nil, nil, errOversized
		}
		if response.StatusCode != 401 && response.StatusCode != 403 {
			return response.StatusCode, response.Header, data, nil
		}
		var problem struct {
			Code       string `json:"code"`
			ServerTime string `json:"server_time"`
		}
		if !boundedJSON(data, 32) || json.Unmarshal(data, &problem) != nil {
			return 0, nil, nil, errors.New("controlclient: invalid error response")
		}
		if response.StatusCode == 403 && problem.Code == "device.revoked" {
			return 0, nil, nil, c.revoke(ctx)
		}
		if response.StatusCode == 401 && problem.Code == "device.clock_skew" && attempt == 0 {
			at, err := time.Parse(time.RFC3339Nano, problem.ServerTime)
			if err != nil {
				return 0, nil, nil, errors.New("controlclient: invalid server time")
			}
			delta := at.Sub(c.cfg.Now())
			if delta > 365*24*time.Hour || delta < -365*24*time.Hour {
				return 0, nil, nil, errors.New("controlclient: excessive clock correction")
			}
			offset := delta.Milliseconds()
			if err = updateState(ctx, c.cfg.Home, "state/sync.json", "server_time_offset_ms", offset, true); err != nil {
				return 0, nil, nil, err
			}
			c.offset = offset
			continue
		}
		return response.StatusCode, response.Header, data, nil
	}
	return 0, nil, nil, errors.New("controlclient: retry exhausted")
}

// revoke records that Control revoked the device (§14.3) and returns ErrRevoked. The caller holds c.mu.
func (c *Client) revoke(ctx context.Context) error {
	c.revoked = true // latch before persistence: a write failure must not allow another send
	at := c.cfg.Now().Add(time.Duration(c.offset) * time.Millisecond).UTC().Format(time.RFC3339Nano)
	if err := updateState(ctx, c.cfg.Home, "control/device.json", "revoked_at", at, false); err != nil {
		return errors.Join(ErrRevoked, err)
	}
	return ErrRevoked
}

func approvalPath(path, suffix string) bool {
	pattern := `^/v1/device/approvals/apr_[0-9a-hjkmnp-tv-z]{26}` + suffix + `$`
	return regexp.MustCompile(pattern).MatchString(path)
}
