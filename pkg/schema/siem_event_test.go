// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"encoding/json"
	"strings"
	"testing"
)

// The published siem-event-v1 schema accepts a delivery line with its record and context, requires the device
// members exactly for a device-sourced record, accepts null for an erased user or device, and rejects a line
// without one of its members or with a member of another type.
func TestSIEMEventSchema(t *testing.T) {
	t.Parallel()

	const (
		userID   = "usr_00000000000000000000000001"
		deviceID = "dev_00000000000000000000000001"
	)

	hash := "sha256:" + strings.Repeat("0", 64)
	line := func(source string, context map[string]any, change func(doc, record map[string]any)) []byte {
		record := map[string]any{
			"schema": "secruna.audit/v1", "org_id": "org_00000000000000000000000001", "seq": 5, "ts": "2026-11-30T12:00:00.000Z",
			"id": "aud_00000000000000000000000001", "type": "approval.approved", "source": source,
			"actor": map[string]any{"type": "user", "id": userID}, "payload_sha256": hash, "prev_hash": hash, "hash": hash,
			"payload": map[string]any{"display_id": "r_9QX4KM"},
		}

		doc := map[string]any{"schema": "secruna.siem-event/v1", "record": record, "context": context}
		if change != nil {
			change(doc, record)
		}

		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}

		return raw
	}
	user := map[string]any{"org_slug": "acme", "user_id": userID, "user_display_name": "Alice"}
	device := map[string]any{"org_slug": "acme", "device_id": deviceID, "device_label": "laptop-a", "user_id": userID, "user_display_name": "Alice"}

	for name, raw := range map[string][]byte{
		"server record of a user": line("server", user, nil),
		"with the e-mail address": line("server", map[string]any{"org_slug": "acme", "user_id": userID, "user_display_name": "Alice", "user_email": "alice@example.com"}, nil),
		"device record":           line("device", device, nil),
		"erased user and device":  line("device", map[string]any{"org_slug": "acme", "device_id": nil, "device_label": nil, "user_id": nil, "user_display_name": nil, "user_email": nil}, nil),
		"erased payload":          line("server", user, func(_, record map[string]any) { delete(record, "payload") }),
		"unknown member":          line("server", user, func(doc, _ map[string]any) { doc["later"] = true }),
	} {
		if err := Validate("siem-event-v1", raw); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}

	for name, raw := range map[string][]byte{
		"other schema":                  line("server", user, func(doc, _ map[string]any) { doc["schema"] = "secruna.siem-event/v2" }),
		"no record":                     line("server", user, func(doc, _ map[string]any) { delete(doc, "record") }),
		"no context":                    line("server", user, func(doc, _ map[string]any) { delete(doc, "context") }),
		"record without hash":           line("server", user, func(_, record map[string]any) { delete(record, "hash") }),
		"record of another schema":      line("server", user, func(_, record map[string]any) { record["schema"] = "secruna.event/v1" }),
		"no org_slug":                   line("server", map[string]any{"user_id": nil, "user_display_name": nil}, nil),
		"no user_id":                    line("server", map[string]any{"org_slug": "acme", "user_display_name": nil}, nil),
		"no user_display_name":          line("server", map[string]any{"org_slug": "acme", "user_id": nil}, nil),
		"user_id of another kind":       line("server", map[string]any{"org_slug": "acme", "user_id": deviceID, "user_display_name": "Alice"}, nil),
		"device record without device":  line("device", user, nil),
		"server record with device":     line("server", device, nil),
		"numeric display name":          line("server", map[string]any{"org_slug": "acme", "user_id": nil, "user_display_name": 7}, nil),
		"user_email of another type":    line("server", map[string]any{"org_slug": "acme", "user_id": nil, "user_display_name": nil, "user_email": false}, nil),
		"device_label of another type":  line("device", map[string]any{"org_slug": "acme", "device_id": nil, "device_label": 1, "user_id": nil, "user_display_name": nil}, nil),
		"device record, one member set": line("device", map[string]any{"org_slug": "acme", "device_id": nil, "user_id": nil, "user_display_name": nil}, nil),
	} {
		if Validate("siem-event-v1", raw) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
