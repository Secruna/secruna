// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// The replies of POST /v1/device/scans that the caller tells apart (scan-engine §10.5).
var (
	// ErrScanTooLarge is 413 scan.too_large, or a compressed body above the 2 MiB device body limit refused locally.
	ErrScanTooLarge = errors.New("controlclient: scan upload too large")
	// ErrScanConflict is 409 scan.idempotency_conflict: the client scan id was used with another body.
	ErrScanConflict = errors.New("controlclient: scan upload idempotency conflict")
	// ErrScanRejected is 400: the body is not a valid upload projection.
	ErrScanRejected = errors.New("controlclient: scan upload rejected")
)

// ScanUpload is the closed scan upload request: Gzip is the gzip-compressed JSON body
// {client_scan_id, scan}, signed as sent; ClientScanID is its UUIDv7 and the Idempotency-Key.
type ScanUpload struct {
	ClientScanID string
	Gzip         []byte
}

// ScanReceipt is a stored scan upload: its scn_ id, and whether the server had it already (200).
type ScanReceipt struct {
	ID     string
	Replay bool
}

// SendScan sends the scan upload to POST /v1/device/scans with Content-Encoding gzip. The signature's
// Content-Digest covers the compressed bytes. Only 201 and 200 with an scn_ id are success.
func (c *Client) SendScan(ctx context.Context, s ScanUpload) (ScanReceipt, error) {
	// Built on use, not at initialisation (guard-runtime §2.1 rule 3).
	uuidV7RE := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	scanIDRE := regexp.MustCompile(`^scn_[0-7][0-9a-hjkmnp-tv-z]{25}$`)
	switch {
	case !uuidV7RE.MatchString(s.ClientScanID):
		return ScanReceipt{}, errors.New("controlclient: client scan id must be a UUIDv7")
	case len(s.Gzip) < 2 || !bytes.HasPrefix(s.Gzip, []byte{0x1f, 0x8b}):
		return ScanReceipt{}, errors.New("controlclient: scan upload is not gzip")
	case len(s.Gzip) > 2<<20:
		return ScanReceipt{}, ErrScanTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return ScanReceipt{}, ErrRevoked
	}
	status, _, data, err := c.exchange(ctx, "POST", "/v1/device/scans", s.Gzip, true, s.ClientScanID, "", "gzip")
	if err != nil {
		return ScanReceipt{}, err
	}
	if !boundedJSON(data, 32) {
		return ScanReceipt{}, errors.New("controlclient: invalid scan upload response")
	}
	switch status {
	case 200, 201:
		var out struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(data, &out) != nil || !scanIDRE.MatchString(out.ID) {
			return ScanReceipt{}, errors.New("controlclient: invalid scan upload response")
		}
		return ScanReceipt{ID: out.ID, Replay: status == 200}, nil
	case 400:
		return ScanReceipt{}, ErrScanRejected
	case 409:
		return ScanReceipt{}, ErrScanConflict
	case 413:
		return ScanReceipt{}, ErrScanTooLarge
	}
	return ScanReceipt{}, fmt.Errorf("controlclient: HTTP status %d", status)
}
