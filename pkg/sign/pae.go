// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sign

// PAE returns the DSSE v1 pre-authentication encoding of caller-owned bytes:
// "DSSEv1" SP len(type) SP type SP len(payload) SP payload, with decimal byte
// counts (policy-language C.4). It does not parse or canonicalise the payload.
func PAE(payloadType string, payload []byte) []byte {
	return pae(payloadType, payload)
}
