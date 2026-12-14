// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import "strings"

// ValidID reports whether id is an event id Control accepts: "evt_" and 26 lower-case Crockford base-32
// characters rendering 128 bits (conventions §3), so the first character is 0-7, and not the zero value. The
// ids are UUIDv7 values; a writer takes them from eventlog.NewEventID.
func ValidID(id string) bool {
	tail, ok := strings.CutPrefix(id, "evt_")
	if !ok || len(tail) != 26 || tail[0] > '7' || strings.Trim(tail, "0123456789abcdefghjkmnpqrstvwxyz") != "" {
		return false
	}

	return strings.Trim(tail, "0") != ""
}
