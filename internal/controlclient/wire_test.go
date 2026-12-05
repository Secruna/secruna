// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/canon"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/schema"
)

// Fill every field, including optional and newly introduced ones. A stdout field
// added to a wire type must appear in this serialization and fail the key check.
func populated(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		populated(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			populated(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		populated(v.Index(0))
	case reflect.String:
		v.SetString("acme")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(1)
	case reflect.Invalid, reflect.Int8, reflect.Int16, reflect.Int32,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128,
		reflect.Array, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.UnsafePointer:
		panic("wire type is not closed: unsupported kind " + v.Kind().String())
	default:
		panic("wire type is not closed: " + v.Type().String())
	}
}

func schemaAt(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/schemas/" + name + "-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err = json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func checkKeys(t *testing.T, value any, s, root map[string]any, path string) {
	t.Helper()
	if err := keyMismatch(value, s, root, path); err != nil {
		t.Fatal(err)
	}
}

// keyMismatch reports the first object whose key set differs from the schema.
func keyMismatch(value any, s, root map[string]any, path string) error {
	if ref, ok := s["$ref"].(string); ok {
		s = root
		for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			s = s[p].(map[string]any)
		}
	}
	if union, ok := s["oneOf"].([]any); ok {
		for _, candidate := range union {
			x := candidate.(map[string]any)
			if x["type"] != "null" {
				s = x
				break
			}
		}
	}
	switch v := value.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		got, want := []string{}, []string{}
		for k := range v {
			got = append(got, k)
		}
		for k := range props {
			if path == "event" && (k == "local" || k == "device_id" || k == "user_id") {
				continue
			}
			want = append(want, k)
		}
		sort.Strings(got)
		sort.Strings(want)
		if !reflect.DeepEqual(got, want) {
			return fmt.Errorf("%s keys got %v want %v", path, got, want)
		}
		for _, k := range got {
			if err := keyMismatch(v[k], props[k].(map[string]any), root, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range v {
			if err := keyMismatch(x, s["items"].(map[string]any), root, path+"[]"); err != nil {
				return err
			}
		}
	}
	return nil
}

// withStdout returns t with a `stdout` member added to the struct reached by
// following the JSON member names in path, as a later edit of a wire type would.
func withStdout(t reflect.Type, path ...string) reflect.Type {
	if t.Kind() == reflect.Pointer {
		return reflect.PointerTo(withStdout(t.Elem(), path...))
	}
	if t.Kind() == reflect.Slice {
		return reflect.SliceOf(withStdout(t.Elem(), path...))
	}
	if t.Kind() != reflect.Struct {
		panic("withStdout: no struct at " + t.String())
	}
	fields := make([]reflect.StructField, 0, t.NumField()+1)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if len(path) > 0 && strings.Split(f.Tag.Get("json"), ",")[0] == path[0] {
			f.Type = withStdout(f.Type, path[1:]...)
		}
		fields = append(fields, f)
	}
	if len(path) == 0 {
		fields = append(fields, reflect.StructField{Name: "Stdout", Type: reflect.TypeFor[*string](), Tag: `json:"stdout,omitempty"`})
	}
	return reflect.StructOf(fields)
}

func uploadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	s := schemaAt(t, name)
	if name == "event-batch" {
		event := schemaAt(t, "event")
		for _, key := range []string{"local", "device_id", "user_id"} {
			delete(event["properties"].(map[string]any), key)
		}
		s["properties"].(map[string]any)["records"].(map[string]any)["items"] = event
		s["$defs"] = event["$defs"]
	}
	return s
}

// The key check must fail when stdout is added to a wire type, at the top level
// or nested; this negative control runs with every test run.
func TestWireKeySetsRejectStdout(t *testing.T) {
	for _, tc := range []struct {
		name, schema string
		typ          reflect.Type
		path         []string
	}{
		{"event", "event", reflect.TypeFor[UploadEvent](), nil},
		{"event.matched_rules", "event", reflect.TypeFor[UploadEvent](), []string{"matched_rules"}},
		{"event.shell", "event", reflect.TypeFor[UploadEvent](), []string{"shell"}},
		{"batch.records", "event-batch", reflect.TypeFor[EventUpload](), []string{"records"}},
		{"batch.records.matched_rules", "event-batch", reflect.TypeFor[EventUpload](), []string{"records", "matched_rules"}},
		{"state", "device-state", reflect.TypeFor[DeviceState](), nil},
		{"state.policy", "device-state", reflect.TypeFor[DeviceState](), []string{"policy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := reflect.New(withStdout(tc.typ, tc.path...))
			populated(value.Elem())
			raw, err := json.Marshal(value.Interface())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(`"stdout":"acme"`)) {
				t.Fatal("sabotaged type does not serialise stdout")
			}
			var data any
			if err = json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			s := uploadSchema(t, tc.schema)
			err = keyMismatch(data, s, s, strings.TrimSuffix(tc.schema, "-batch"))
			if tc.schema == "event-batch" {
				err = keyMismatch(data, s, s, "batch")
			}
			if err == nil || !strings.Contains(err.Error(), "stdout") {
				t.Fatalf("stdout in %s not rejected: %v", tc.name, err)
			}
		})
	}
}

func TestWireKeySets(t *testing.T) {
	for _, tc := range []struct {
		name, schema string
		value        any
	}{
		{"event", "event", &UploadEvent{}},
		{"state", "device-state", &DeviceState{}},
		{"batch", "event-batch", &EventUpload{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			populated(reflect.ValueOf(tc.value).Elem())
			raw, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			var data any
			if err = json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			s := uploadSchema(t, tc.schema)
			checkKeys(t, data, s, s, tc.name)
		})
	}
}

func TestSyncTimerAndProjection(t *testing.T) {
	for _, value := range []string{"installed", "declined", "unavailable", "missing", "", "not_enrolled", "unknown"} {
		state := DeviceState{SyncTimer: value}
		_, err := state.wire()
		want := value == "installed" || value == "declined" || value == "unavailable" || value == "missing"
		if (err == nil) != want {
			t.Fatalf("sync_timer=%q err=%v", value, err)
		}
	}
	record := []byte(`{"schema":"secruna.event/v1","id":"evt_00000000000000000000000001","seq":1,"prev_hash":"sha256:acme","hash":"sha256:acme","ts":"2026-11-22T14:31:05Z","type":"guard.outcome","secruna_version":"0.1.0","detail":"standard","local":{"stdout":"local-marker","args_redacted":"local-marker"}}`)
	event, err := ProjectEvent(record)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "local") || strings.Contains(string(raw), "marker") {
		t.Fatal("local data leaked")
	}
	for _, raw := range []string{`{"detail":"full"}`, `{"detail":"standard","stdout":"marker"}`, `{"detail":"standard","shell":{"stdout":"marker"}}`, `{}`, `null`} {
		if _, err := ProjectEvent([]byte(raw)); err == nil {
			t.Fatalf("unsafe event accepted: %s", raw)
		}
	}
}

func TestWireFromInternalRecord(t *testing.T) {
	var rec event.Record
	populated(reflect.ValueOf(&rec).Elem())
	rec.Detail = "standard"
	// Seal refuses export-only identities; populate every device-writable field.
	rec.DeviceID, rec.UserID = "", ""
	// Fingerprint belongs to an action, never an event; constructors remove it.
	for i := range rec.Secrets {
		rec.Secrets[i].Fingerprint = ""
	}
	rec.Local.ArgsRedacted = "local-marker"
	original, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := ProjectEvent(original)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(projected)
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err = json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	s := schemaAt(t, "event")
	checkKeys(t, value, s, s, "event")
	if strings.Contains(string(raw), "local-marker") {
		t.Fatal("local marker uploaded")
	}
	rec.Local = nil
	expected, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(encodedJSON(raw), encodedJSON(expected)) {
		t.Fatal("hashed record changed")
	}
}

func TestMatchedRulesContract(t *testing.T) {
	e := schemaAt(t, "event")["properties"].(map[string]any)["matched_rules"].(map[string]any)["items"].(map[string]any)
	d := schemaAt(t, "decision")["properties"].(map[string]any)["matched_rules"].(map[string]any)["items"].(map[string]any)
	for _, name := range []string{"mode", "relaxed_by"} {
		if !reflect.DeepEqual(e["properties"].(map[string]any)[name], d["properties"].(map[string]any)[name]) {
			t.Errorf("event matched_rules.%s must have the decision constraints", name)
		}
		for _, required := range e["required"].([]any) {
			if required == name {
				t.Errorf("matched_rules.%s must remain optional", name)
			}
		}
	}
}

func TestMatchedRulesProjection(t *testing.T) {
	for _, mode := range []string{"", "observe", "enforce"} {
		t.Run("mode="+mode, func(t *testing.T) {
			rule := schema.MatchedRule{RuleID: "org/acme", Layer: "org", Decision: "auto", Status: "relaxed", Mode: mode}
			if mode != "" {
				rule.RelaxedBy = "team:acme/allow"
			}
			rec := event.Record{Schema: "secruna.event/v1", Detail: "standard", MatchedRules: []schema.MatchedRule{rule}}
			basis, err := canon.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			// The event hash excludes hash and local, including optional decision members.
			var members map[string]json.RawMessage
			if err = json.Unmarshal(basis, &members); err != nil {
				t.Fatal(err)
			}
			delete(members, "hash")
			basis, err = canon.Marshal(members)
			if err != nil {
				t.Fatal(err)
			}
			rec.Hash = fmt.Sprintf("sha256:%x", sha256.Sum256(basis))
			original, err := json.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			projected, err := ProjectEvent(original)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(projected)
			if err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(raw, &members); err != nil {
				t.Fatal(err)
			}
			delete(members, "hash")
			after, err := canon.Marshal(members)
			if err != nil || !bytes.Equal(basis, after) || projected.Hash != rec.Hash {
				t.Fatalf("canonical hash basis changed: %v", err)
			}
			for _, field := range []string{"mode", "relaxed_by"} {
				if bytes.Contains(raw, []byte(`"`+field+`":`)) != (mode != "") {
					t.Fatalf("optional %s presence changed", field)
				}
			}
			injected := strings.Replace(string(original), `"matched_rules":[{`, `"matched_rules":[{"stdout":"local-marker",`, 1)
			if injected == string(original) {
				t.Fatal("stdout injection did not change record")
			}
			if _, err = ProjectEvent([]byte(injected)); err == nil {
				t.Fatal("matched_rules.stdout uploaded")
			}
		})
	}
}

func TestWirePreservesFalseZeroEmpty(t *testing.T) {
	var e UploadEvent
	populated(reflect.ValueOf(&e).Elem())
	e.Detail = "standard"
	*e.Enforced = false
	*e.DurationMS = 0
	*e.Paths = []string{}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := ProjectEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(projected)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(encodedJSON(raw), encodedJSON(again)) {
		t.Fatal("empty or false fields changed")
	}
}

func FuzzEventProjection(f *testing.F) {
	f.Add([]byte(`{"detail":"full","stdout":"marker"}`))
	f.Add([]byte(strings.Repeat("[", 40) + strings.Repeat("]", 40)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := ProjectEvent(raw)
		if err != nil {
			return
		}
		encoded, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(encoded, &fields); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"local", "stdout", "stderr", "device_id", "user_id"} {
			if _, ok := fields[key]; ok {
				t.Fatal("forbidden member")
			}
		}
	})
}

func TestApprovalWireKeySets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{{"approval", &ApprovalUpload{}}, {"consume", &ApprovalConsume{}}, {"cancel", &ApprovalCancel{}}} {
		t.Run(tc.name, func(t *testing.T) {
			populated(reflect.ValueOf(tc.value).Elem())
			raw, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			var data any
			if err = json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			contract, err := os.ReadFile("testdata/" + tc.name + "-wire.schema.json")
			if err != nil {
				t.Fatal(err)
			}
			var s map[string]any
			if err = json.Unmarshal(contract, &s); err != nil {
				t.Fatal(err)
			}
			checkKeys(t, data, s, s, tc.name)
		})
	}
}

func TestApprovalContextOptIn(t *testing.T) {
	var a ApprovalUpload
	populated(reflect.ValueOf(&a).Elem())
	a.Action.Kind = "file_write"
	a.Context.Level = "full"
	if _, err := a.wire(); err != nil {
		t.Fatal(err)
	}
	a.IncludeDiff = false
	if _, err := a.wire(); err == nil {
		t.Fatal("diff sent without opt-in")
	}
	a.IncludeDiff = true
	a.Context.Level = "redacted"
	if _, err := a.wire(); err == nil {
		t.Fatal("argument values sent without full context")
	}
	a.Context.ArgsRedacted = ""
	a.Context.Diff.Hunks = strings.Repeat("line\n", 61)
	if _, err := a.wire(); err == nil {
		t.Fatal("diff exceeds 60 lines")
	}
	a.Context.Diff = nil
	a.Context.Level = "minimal"
	if _, err := a.wire(); err == nil {
		t.Fatal("minimal includes summary")
	}
}

// A diff stat carries counts only and needs no opt-in, but only for a file write;
// hunks always need the rule's include_diff.
func TestApprovalDiffStat(t *testing.T) {
	for _, tc := range []struct {
		kind, hunks string
		includeDiff bool
		ok          bool
	}{
		{"file_write", "", false, true},
		{"file_write", "", true, true},
		{"file_write", "-a\n+b\n", false, false},
		{"file_write", "-a\n+b\n", true, true},
		{"shell", "", false, false},
		{"shell", "", true, false},
		{"mcp", "", false, false},
	} {
		var a ApprovalUpload
		populated(reflect.ValueOf(&a).Elem())
		a.Action.Kind, a.Context.Level, a.Context.ArgsRedacted = tc.kind, "redacted", ""
		a.Context.Diff.Hunks, a.IncludeDiff = tc.hunks, tc.includeDiff
		if _, err := a.wire(); (err == nil) != tc.ok {
			t.Errorf("kind=%s hunks=%q include_diff=%v: err=%v", tc.kind, tc.hunks, tc.includeDiff, err)
		}
	}
}

func TestMinimalWireRejectsStandardFields(t *testing.T) {
	e := UploadEvent{Detail: "minimal"}
	if _, err := (EventUpload{Records: []UploadEvent{e}}).wire(); err != nil {
		t.Fatal(err)
	}
	summary := "acme"
	e.Summary = &summary
	if _, err := (EventUpload{Records: []UploadEvent{e}}).wire(); err == nil {
		t.Fatal("minimal carries standard context")
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectEvent(raw); err == nil {
		t.Fatal("minimal projection carries standard context")
	}
}
