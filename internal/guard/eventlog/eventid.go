// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

// NewEventID returns a new event id: a UUIDv7 (RFC 9562: 48 bits of Unix milliseconds of now, version 7,
// variant 10, 74 random bits from crypto/rand) rendered as conventions §3 says, "evt_" and the 128 bits as 26
// lower-case Crockford base-32 digits, so the first digit is 0-7 and Control decodes it to the same UUID. It is
// the one source of event ids: the hook, the guard commands, sync and the login wizard all use it.
func NewEventID() string {
	var r [10]byte
	_, _ = rand.Read(r[:]) // crypto/rand.Read does not fail (Go 1.24)

	return eventIDAt(time.Now(), r)
}

// eventIDAt is NewEventID at the time now with the random bits r.
func eventIDAt(now time.Time, r [10]byte) string {
	var u [16]byte
	binary.BigEndian.PutUint64(u[:8], uint64(now.UnixMilli())<<16)
	u[6], u[7] = 0x70|r[0]&0x0f, r[1]
	u[8] = 0x80 | r[2]&0x3f
	copy(u[9:], r[3:])

	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	hi, lo := binary.BigEndian.Uint64(u[:8]), binary.BigEndian.Uint64(u[8:])
	out := [30]byte{'e', 'v', 't', '_'}
	for i := 29; i >= 4; i-- {
		out[i] = alphabet[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}

	return string(out[:])
}
