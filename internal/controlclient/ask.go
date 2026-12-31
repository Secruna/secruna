// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/secruna/secruna/internal/platform/keychain"
)

// OpenApprovals builds the approvals client of the device enrolled in home for one hook call
// (guard-runtime §4.4 step 3). The hook's factory calls it only for an approver-routed Ask of an
// enrolled device, so the local decision path never builds a client (rule R4). The device key is
// loaded with the approver purpose when the first request is signed, never before. Any error
// leaves the hook without a client, which the rule's on_unreachable resolves (fail closed).
func OpenApprovals(ctx context.Context, home, version string) (Approvals, error) {
	return openApprovals(ctx, home, version, (&net.Dialer{}).DialContext)
}

// connectTimeout limits the connection to Control on the approver path (§4.4 step 3.3); the limit
// of the whole call is set per request.
const connectTimeout = 3 * time.Second

// dialFunc is net.Dialer.DialContext.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// openApprovals is OpenApprovals with the dial function of the transport.
func openApprovals(ctx context.Context, home, version string, dial dialFunc) (Approvals, error) {
	device, err := ReadDevice(ctx, home)
	if err != nil {
		return Approvals{}, err
	}
	client, err := New(ctx, Config{
		Origin: device.ControlURL, Home: home, DeviceID: device.DeviceID, Version: strings.TrimPrefix(version, "v"),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Now: time.Now, Transport: approvalTransport(dial),
		Key: func(ctx context.Context) (ed25519.PrivateKey, error) {
			// Warnings go nowhere: the hook writes exactly one answer on its streams.
			key, _, err := keychain.Load(ctx, keychain.PurposeApprover, keychain.Options{Home: home, Account: device.DeviceID, Warn: io.Discard})
			return key, err
		},
	})
	if err != nil {
		return Approvals{}, err
	}
	return Approvals{GuardVersion: cmp.Or(version, "0.0.0-dev"), Client: client, Home: home, Now: time.Now, Jitter: jitter, NewUUID: newUUID}, nil
}

// approvalTransport is the default transport of New with a dial that is given up after connectTimeout.
func approvalTransport(dial dialFunc) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, connectTimeout)
			defer cancel()

			return dial(ctx, network, addr)
		},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
	}
}

// jitter is a random number in [0, 1).
func jitter() float64 {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail (Go 1.24)
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}

// newUUID is a random version-4 UUID for the Idempotency-Key of a new request; "" when the
// system has no randomness, which is not a valid key, so no request is created with it.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
