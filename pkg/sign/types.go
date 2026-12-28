// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

import "crypto/subtle"

// Token is a secret bearer value, such as an enrolment or an API token. Two tokens are compared in constant time
// (SEC-6), with Equal, which never matches an absent token. hmac.Equal and subtle.ConstantTimeCompare are constant
// time too, but they report two empty values as equal, so a caller that uses them rejects an absent value first.
// == does not compile on a Token, and the check tools/repo-checks/cryptolint rejects bytes.Equal, slices.Equal,
// reflect.DeepEqual and the like, == after a conversion, and a helper that compares its parameters with one of them.
type Token []byte

// Nonce is a value used once, such as a challenge or an approval link nonce. It is compared like a Token (SEC-6).
type Nonce []byte

// MAC is a message authentication code. It is compared like a Token (SEC-6).
type MAC []byte

// Equal reports in constant time whether t and u hold the same bytes. An absent (nil or empty) token equals
// nothing, not even another absent token. The time depends on the lengths, which are not secret.
func (t Token) Equal(u Token) bool { return equal(t, u) }

// Equal reports in constant time whether n and m hold the same bytes; an absent nonce equals nothing.
func (n Nonce) Equal(m Nonce) bool { return equal(n, m) }

// Equal reports in constant time whether m and o hold the same bytes; an absent MAC equals nothing.
func (m MAC) Equal(o MAC) bool { return equal(m, o) }

// equal is the one comparison of the protected types. It fails closed: an absent value never matches, so that an
// absent secret and an absent expectation are not taken as a match.
func equal(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}

	return subtle.ConstantTimeCompare(a, b) == 1
}
