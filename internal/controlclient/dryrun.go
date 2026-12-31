// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/secruna/secruna/pkg/event"
)

// dryRequest is one request of the dry run: method, path and, for a POST, the exact body.
type dryRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// dryControl stands in for Control in the dry run: it records each request and answers locally as a
// Control that accepts everything would, so that the upload proceeds batch by batch as in a real
// sync. It never opens a connection.
type dryControl struct{ requests []dryRequest }

func (d *dryControl) add(method, path string, body []byte) {
	d.requests = append(d.requests, dryRequest{Method: method, Path: path, Body: body})
}

func (d *dryControl) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(io.LimitReader(r.Body, maxBatchBytes*2)); err != nil {
			return nil, err
		}
		_ = r.Body.Close()
	}
	d.add(r.Method, r.URL.Path, body)
	var answer []byte
	switch r.URL.Path {
	case "/v1/device/events":
		var b struct {
			LastSeq int64 `json:"last_seq"`
		}
		if json.Unmarshal(body, &b) != nil {
			return nil, errors.New("controlclient: invalid dry-run batch")
		}
		answer, _ = json.Marshal(map[string]any{"acknowledged_through_seq": b.LastSeq, "acknowledged_through_hash": ""})
	case "/v1/device/state":
		answer = []byte(`{"revoked":false}`)
	default:
		return nil, errors.New("controlclient: unexpected dry-run request")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(answer)), Request: r}, nil
}

// DryRun is secruna sync --dry-run --show (guard-runtime §14.4, SEC-153). It runs steps 2, 6 and 7
// of a sync against a local stand-in for Control and returns, as one line of JSON, the requests the
// next sync would send: {"requests":[{"method","path","body"}]}. The membership and bundle fetches
// are listed without body; the event batches carry the records after the redaction and path
// re-checks; the device-state report is listed when it is due. It loads no device key, opens no
// connection, appends no record and changes no file: cfg.Transport, cfg.Key, cfg.Log, cfg.FlushLog
// and cfg.Housekeeping are not used. The prediction assumes that Control answers the fetches with
// the documents already held. When it does not, the real sync can send more than was printed: a
// new membership may raise max_upload_detail, so the batches carry members the dry run projected
// away, and applying a new document or detecting a gap appends guard.policy.updated or
// guard.sync.gap before the upload.
func DryRun(ctx context.Context, cfg SyncConfig) ([]byte, error) {
	if cfg.Home == "" || cfg.Now == nil {
		return nil, errors.New("controlclient: invalid sync configuration")
	}
	device, err := ReadDevice(ctx, cfg.Home)
	if err != nil {
		return nil, err
	}
	st, err := loadSync(ctx, cfg.Home)
	if err != nil {
		return nil, err
	}
	now := cfg.Now().UTC()
	control := &dryControl{requests: []dryRequest{}}
	if !backingOff(st, cfg.Reason, now) {
		held, err := ReadHeld(ctx, cfg.Home)
		if errors.Is(err, errHeldUnverified) {
			held, err = Held{}, nil // a real sync fetches both documents afresh
		}
		if err != nil {
			return nil, err
		}
		control.add("GET", "/v1/device/membership", nil)
		if bundleDue(held, &st, cfg.Reason, now) {
			control.add("GET", "/v1/device/bundle", nil)
		}
		// Requests are signed with a throwaway key: the signature never leaves this process.
		unused := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		client, err := New(ctx, Config{Origin: device.ControlURL, Home: cfg.Home, DeviceID: device.DeviceID, Version: cfg.Version, OS: cfg.OS, Arch: cfg.Arch, Now: cfg.Now, Key: func(context.Context) (ed25519.PrivateKey, error) { return unused, nil }, Transport: control})
		if err != nil {
			return nil, err
		}
		cfg.Transport, cfg.Key = nil, nil
		cfg.Log = func(context.Context, func(event.Envelope) (event.Record, error)) error { return nil }
		queue, err := upload(ctx, cfg, client, &st, now)
		if err == nil {
			err = report(ctx, cfg, client, &st, now, queue, nil)
		}
		if err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // print the bodies byte for byte as they would be sent
	if err := enc.Encode(struct {
		Requests []dryRequest `json:"requests"`
	}{control.requests}); err != nil {
		return nil, errors.New("controlclient: dry-run output unavailable")
	}
	return out.Bytes(), nil
}
