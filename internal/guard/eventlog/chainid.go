// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package eventlog

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// ValidChainID reports whether id is a chain_id event-v1 admits (guard-runtime §8.2 rule 2): the pattern
// ^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$, a UUIDv7 in lower-case hexadecimal.
// Control validates the upload envelope and every record against it; a test keeps the two equal. It compiles
// no expression at package initialisation (guard-runtime §2.1 rule 3).
func ValidChainID(id string) bool {
	if len(id) != 36 || id[14] != '7' || strings.IndexByte("89ab", id[19]) < 0 {
		return false
	}
	for i := range len(id) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if id[i] != '-' {
				return false
			}
		} else if !isLowerHex(id[i]) {
			return false
		}
	}
	return true
}

func isLowerHex(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' }

// HomeChainID is the chain_id of the log of home, the same for every writer (the hook and each CLI command):
// the first 128 bits of SHA-256(home) with the version and variant bits of a UUIDv7, so that processes which
// open the log concurrently agree on it without coordination. It is not time-ordered (TD-2a12a4).
func HomeChainID(home string) string {
	sum := sha256.Sum256([]byte(home))
	return uuidForm(hex.EncodeToString(sum[:16]))
}

// uuidForm sets the version (7) and variant (10) bits of 32 lower-case hex digits and inserts the hyphens.
func uuidForm(d string) string {
	b := []byte(d)
	b[12], b[16] = '7', "89ab"[strings.IndexByte("0123456789abcdef", b[16])&3]
	return string(b[0:8]) + "-" + string(b[8:12]) + "-" + string(b[12:16]) + "-" + string(b[16:20]) + "-" + string(b[20:32])
}

// canonicalChainID returns the chain_id event-v1 admits for id: id itself, or for a chain id written by
// secruna 0.1.0 to 0.1.2 the UUIDv7 form of the same digest, which is HomeChainID of the same home. Anything
// else is "".
func canonicalChainID(id string) string {
	if ValidChainID(id) {
		return id
	}
	// secruna 0.1.0 to 0.1.2 wrote 32 hex digits of SHA-256(home) from the CLI commands, and the same digits
	// as a UUID from guard trust.
	d := strings.ReplaceAll(id, "-", "")
	if len(d) != 32 || (len(id) != 32 && len(id) != 36) {
		return ""
	}
	for i := range len(d) {
		if !isLowerHex(d[i]) {
			return ""
		}
	}
	return uuidForm(d)
}
