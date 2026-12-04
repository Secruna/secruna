// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestWireRejectsControlIdentity(t *testing.T) {
	for _, key := range []string{"device_id", "user_id"} {
		for _, value := range []string{`"acme"`, `""`, `null`} {
			t.Run(key+"="+value, func(t *testing.T) {
				raw := []byte(`{"schema":"secruna.event/v1","id":"evt_00000000000000000000000001","seq":1,"prev_hash":"sha256:acme","hash":"sha256:acme","ts":"2026-11-22T14:31:05Z","type":"guard.outcome","secruna_version":"0.1.0","detail":"standard","` + key + `":` + value + `}`)
				if _, err := ProjectEvent(raw); err == nil {
					t.Fatal("Control-owned identity accepted from device record")
				}
			})
		}
	}
	var e UploadEvent
	populated(reflect.ValueOf(&e).Elem())
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err = json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"device_id", "user_id"} {
		if _, ok := members[key]; ok {
			t.Errorf("wire type permits Control-owned member %s", key)
		}
	}
}
