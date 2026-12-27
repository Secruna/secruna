// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// TestSchemaAgreesWithLoader: a value that the published schema accepts is accepted by the loader too, so a
// configuration that IT validated is not refused on the device for its values. The schema may be stricter; every
// known case of that is listed here with both outcomes.
func TestSchemaAgreesWithLoader(t *testing.T) {
	long := func(s string, n int) string { return strings.Repeat(s, n) }
	for _, tc := range []struct {
		name, key      string
		value          any
		schema, loader bool
	}{
		{"host", "control_url", "https://control.example.com", true, true},
		{"trailing slash", "control_url", "https://control.example.com/", true, true},
		{"two slashes", "control_url", "https://control.example.com//", false, false},
		{"IPv4", "control_url", "https://192.0.2.1:8443", true, true},
		{"IPv6 loopback", "control_url", "https://[::1]:8443/", true, true},
		{"IPv6 unspecified", "control_url", "https://[::]", true, true},
		{"IPv6 eight groups", "control_url", "https://[2001:db8:1:2:3:4:5:6]", true, true},
		{"IPv6 compressed inside", "control_url", "https://[2001:db8::5:6]", true, true},
		{"IPv6 compressed at the end", "control_url", "https://[1:2:3:4:5:6:7::]", true, true},
		{"IPv6 compressed at the start", "control_url", "https://[::2:3:4:5:6:7:8]", true, true},
		{"IPv6 colon only", "control_url", "https://[:]", false, false},
		{"IPv6 dots only", "control_url", "https://[....]", false, false},
		{"IPv6 three groups", "control_url", "https://[1:2:3]", false, false},
		{"IPv6 nine groups", "control_url", "https://[1:2:3:4:5:6:7:8:9]", false, false},
		{"IPv6 compressed twice", "control_url", "https://[1::2::3]", false, false},
		{"IPv6 nothing left to compress", "control_url", "https://[1:2:3:4::5:6:7:8]", false, false},
		{"IPv6 five digits", "control_url", "https://[12345::]", false, false},
		{"IPv4 in brackets", "control_url", "https://[192.0.2.1]", false, false},
		{"non-ASCII host", "control_url", "https://contröl.example.com", false, false},
		{"IPv6 with embedded IPv4", "control_url", "https://[::ffff:192.0.2.1]", false, true},
		{"IPv6 zone", "control_url", "https://[fe80::1%25eth0]", false, true},
		{"empty port", "control_url", "https://control.example.com:", false, true},
		{"upper-case scheme", "control_url", "HTTPS://control.example.com", false, true},
		{"empty fragment", "control_url", "https://control.example.com#", false, true},
		{"sub-delimiter in host", "control_url", "https://control!.example.com", false, true},
		{"URL at the limit", "control_url", "https://" + long("a", 2040), true, true},
		{"URL over the limit", "control_url", "https://" + long("a", 2041), false, false},
		{"URL at the limit and a slash", "control_url", "https://" + long("a", 2040) + "/", false, true},

		{"label, one byte each", "device_label", long("x", 256), true, true},
		{"label, two bytes each", "device_label", long("é", 128), true, true},
		{"label, two bytes each, over", "device_label", long("é", 129), false, false},
		{"label, three bytes each", "device_label", long("€", 64), true, true},
		{"label, three bytes each, over", "device_label", long("€", 86), false, false},
		{"label, four bytes each", "device_label", long("\U0001f600", 64), true, true},
		{"label, four bytes each, over", "device_label", long("\U0001f600", 65), false, false},
		{"label, mixed, within the bytes", "device_label", long("x", 200) + "é", false, true},
		{"user, one byte each", "asserted_user", long("x", 254), true, true},
		{"user, two bytes each", "asserted_user", long("é", 127), true, true},
		{"user, two bytes each, over", "asserted_user", long("é", 128), false, false},
		{"user, four bytes each", "asserted_user", long("\U0001f600", 63), true, true},
		{"user, four bytes each, over", "asserted_user", long("\U0001f600", 64), false, false},
		{"user, control character", "asserted_user", "alice\u007f@example.com", false, false},
		{"user, control character after a wide one", "asserted_user", "€\n", false, false},

		{"null URL", "control_url", nil, false, false},
		{"null token", "enrolment_token", nil, false, false},
		{"null label", "device_label", nil, false, true},
		{"null user", "asserted_user", nil, false, true},
		{"null clients", "guard_clients", nil, false, true},
		{"null client", "guard_clients", []any{nil}, false, false},
		{"null lock", "lock_settings", nil, false, true},
		{"null logout", "allow_logout", nil, false, true},
		{"key in another case", "Lock_Settings", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{"control_url": "https://control.example.com", "enrolment_token": "sce_" + long("0", 40)}
			maps.Copy(doc, map[string]any{tc.key: tc.value})
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate("managed-config-v1", data); (err == nil) != tc.schema {
				t.Errorf("schema accepts = %v, want %v: %v", err == nil, tc.schema, err)
			}
			if got := parse(linuxPath, data).State; (got == StateTrusted) != tc.loader {
				t.Errorf("loader state %s, want accepted = %v", got, tc.loader)
			}
			if tc.schema && !tc.loader {
				t.Error("the schema accepts a value that the loader refuses")
			}
		})
	}
}
