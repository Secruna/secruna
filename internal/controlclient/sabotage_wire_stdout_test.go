//go:build sabotage_wire_stdout

// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"encoding/json"
	"reflect"
	"testing"
)

// This negative control must fail: it introduces stdout into the actual event
// upload shape and passes that extended serialization to the normal key checker.
func TestWireStdoutSabotage(t *testing.T) {
	value := struct {
		EventUpload
		Stdout string `json:"stdout"`
	}{}
	populated(reflect.ValueOf(&value).Elem())
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var data any
	if err = json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	s := schemaAt(t, "event-batch")
	checkKeys(t, data, s, s, "batch")
}
