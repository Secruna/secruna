// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package controlclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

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

// constructedSecrets passes found through the decision constructor and returns
// what the record holds.
func constructedSecrets(t *testing.T, found []schema.Secret) []schema.EventSecret {
	t.Helper()
	call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: "shell", SessionModeSource: "default", Summary: "git status", Secrets: found}
	d := schema.Decision{Decision: "auto", Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state only.", PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", ActionFingerprint: "sha256:" + strings.Repeat("0", 64)}
	env := event.Envelope{ID: "evt_00000000000000000000000001", TS: epoch(), Version: "0.1.0"}
	rec, err := event.NewDecision(env, call, d, event.Resolved{Resolution: "none"})
	if err != nil {
		t.Fatal(err)
	}
	return rec.Secrets
}

// A secret found with a fingerprint reaches the upload as pattern and location
// only, so the record is not withheld; a record that does carry a fingerprint is
// refused.
func TestSecretFingerprintIsNotUploaded(t *testing.T) {
	found := []schema.Secret{{Pattern: "slack_token", Where: "command", Fingerprint: "sha256:" + strings.Repeat("f", 64)}}
	for _, tc := range []struct {
		name    string
		secrets any
		ok      bool
	}{
		{"constructed", constructedSecrets(t, found), true},
		{"fingerprint kept", found, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := json.Marshal(event.Record{Schema: "secruna.event/v1", Detail: "standard"})
			if err != nil {
				t.Fatal(err)
			}
			// event.Record cannot hold a fingerprint: set the member in the JSON object.
			var fields map[string]any
			if err = json.Unmarshal(base, &fields); err != nil {
				t.Fatal(err)
			}
			fields["secrets"] = tc.secrets
			raw, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			projected, err := ProjectEvent(raw)
			if (err == nil) != tc.ok {
				t.Fatalf("ProjectEvent: %v, want accepted = %v", err, tc.ok)
			}
			if !tc.ok {
				return
			}
			if projected.Secrets == nil || len(*projected.Secrets) != 1 || (*projected.Secrets)[0].Pattern != "slack_token" || (*projected.Secrets)[0].Where != "command" {
				t.Fatalf("secrets = %+v, want the pattern and location", projected.Secrets)
			}
		})
	}
}

func TestWireFromInternalRecord(t *testing.T) {
	var rec event.Record
	populated(reflect.ValueOf(&rec).Elem())
	rec.Detail = "standard"
	// Seal refuses export-only identities; populate every device-writable field.
	rec.DeviceID, rec.UserID = "", ""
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

// pathMarker is in the home directory and the user name of the tests below; it
// must reach no request body.
const pathMarker = "zq7marker"

// TestUploadPathsCarryNoHomeOrUserName (SEC-152): records written in the path form of
// guard-runtime §8.4 are sent unchanged, and the chain verifies on the server; a record that
// still carries the home directory or the user name is withheld with reason path_recheck,
// declared by its hash, and logged as a gap. No body contains the marker. The home directory
// need not contain the user name (a directory-service account, a renamed home folder): then only
// the home directory check can withhold the record written before the path form.
func TestUploadPathsCarryNoHomeOrUserName(t *testing.T) {
	root, elsewhere := "/home/", "/srv/build"
	if runtime.GOOS == "windows" {
		root, elsewhere = `C:\Users\`, `D:\build`
	}
	for _, c := range []struct{ name, home, user string }{
		{"home named after the user", root + "alice-" + pathMarker, "alice-" + pathMarker},
		{"home not named after the user", root + "u12345-" + pathMarker, "alice"},
	} {
		t.Run(c.name, func(t *testing.T) { checkUploadPaths(t, c.home, c.user, elsewhere) })
	}
}

func checkUploadPaths(t *testing.T, home, user, elsewhere string) {
	t.Helper()
	repo := filepath.Join(home, "src", "acme-app")
	cmd, notes, legacy := filepath.Join(repo, "cmd"), filepath.Join(home, "notes"), filepath.Join(home, "legacy")
	h := newUploadHome(t, "")
	h.configure = func(cfg *SyncConfig) { cfg.UserHome, cfg.UserName = home, user }
	now := epoch().Add(time.Hour)
	write := func(cwd, root string, abs *schema.PathsAbs) {
		t.Helper()
		call := event.Call{Client: "claude-code", NativeEvent: "PreToolUse", NativeTool: "Bash", Kind: "shell", SessionModeSource: "default", Summary: "git status", CWD: cwd, RepoRoot: root, PathsAbs: abs}
		d := schema.Decision{Decision: "auto", Enforced: true, Mode: "enforce", RuleID: "default/shell.read", Reason: "Reads local state only.", MatchedRules: []schema.MatchedRule{}, PolicyHash: "sha256:" + strings.Repeat("7", 64), SessionMode: "interactive", ActionFingerprint: "sha256:" + strings.Repeat("0", 64)}
		rec, err := event.NewDecision(h.env(now, ""), call, d, event.Resolved{Resolution: "none", DurationMS: 9})
		if err != nil {
			t.Fatal(err)
		}
		h.appendRecord(rec)
	}
	// 1-3: the path form the hook writes: inside the repository, under home, elsewhere.
	write(event.PathForm(home, repo, cmd), event.PathForm(home, repo, repo), &schema.PathsAbs{CWD: cmd, RepoRoot: repo})
	write(event.PathForm(home, "", notes), "", &schema.PathsAbs{CWD: notes})
	write(event.PathForm(home, "", elsewhere), "", nil)
	// 4-5: a record written before the path form, and one naming the user outside home.
	write(legacy, legacy, nil)
	write("/tmp/"+strings.ToUpper(user)+"/x", "", nil)
	if err := h.run("timer", now); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	batches := h.control.seen()
	if len(batches) == 0 {
		t.Fatal("no batch sent")
	}
	var sent, skipped []int64
	for _, b := range batches {
		if bytes.Contains(bytes.ToLower(b.body), []byte(pathMarker)) {
			t.Errorf("batch %d-%d carries the home directory or user name marker", b.first, b.last)
		}
		var up EventUpload
		if err := json.Unmarshal(b.body, &up); err != nil {
			t.Fatal(err)
		}
		for _, r := range up.Records {
			sent = append(sent, r.Seq)
		}
		for _, s := range up.Skipped {
			if s.Reason != "path_recheck" {
				t.Errorf("skipped %d reason %q, want path_recheck", s.Seq, s.Reason)
			}
			skipped = append(skipped, s.Seq)
		}
	}
	if diff := cmp.Diff([]int64{1, 2, 3}, sent); diff != "" {
		t.Errorf("sent records (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]int64{4, 5}, skipped); diff != "" {
		t.Errorf("withheld records (-want +got):\n%s", diff)
	}
	if h.control.breaks != 0 {
		t.Errorf("%d chain breaks on the server: a record was rewritten", h.control.breaks)
	}
	var reasons []string
	for _, g := range h.gapRecords() {
		reasons = append(reasons, g.Reason)
	}
	if diff := cmp.Diff([]string{"path_recheck", "path_recheck"}, reasons); diff != "" {
		t.Errorf("gap records (-want +got):\n%s", diff)
	}
}

// TestUploadWithoutUserIdentitySendsNothing: when the home directory and the user name are
// unknown, the re-check cannot run, so no event batch is sent and the cursor stays.
func TestUploadWithoutUserIdentitySendsNothing(t *testing.T) {
	h := newUploadHome(t, "")
	h.configure = func(cfg *SyncConfig) { cfg.UserHome, cfg.UserName = "", "" }
	now := epoch().Add(time.Hour)
	h.decision(now, "", "interactive", "default", "")
	if err := h.run("timer", now); err == nil {
		t.Error("Sync succeeded without the user identity")
	}
	if n := len(h.control.seen()); n != 0 || h.uploaded() != 0 {
		t.Errorf("%d batches sent, cursor %d; want none and 0", n, h.uploaded())
	}
}

// TestLabelReplacesHostName (SEC-160), client part: the enrolment client sends the label it is
// given as device_label, and no request type of enrolment, event upload or device state has a
// member that could carry a host name. That the command line passes the --label value and never
// the host name, through enrolment and sync, is TestLoginLabelKeepsHostNameOutOfRequests of the
// command-line package, which runs the product's login and reads the real host name.
func TestLabelReplacesHostName(t *testing.T) {
	const label = "build-laptop"
	var bodies [][]byte
	cfg, _ := loginFixture(t)
	cfg.Label = label
	cfg.Transport = handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, raw)
		if r.URL.Path == "/v1/device-auth/start" {
			_, _ = io.WriteString(w, `{"device_code":"abcdefghijklmnopqrstuvwxyz0123456789","user_code":"BCDF-GHJK","verification_uri":"https://example.com/device","verification_uri_complete":"https://example.com/device?user_code=BCDF-GHJK","interval":5,"expires_in":600}`)
			return
		}
		_, _ = io.WriteString(w, loginResult())
	})}
	device, err := Login(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if device.Label != label || len(bodies) != 2 || !bytes.Contains(bodies[0], []byte(`"device_label":"`+label+`"`)) {
		t.Fatalf("enrolled label %q, %d bodies; want %q sent at the start", device.Label, len(bodies), label)
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[loginStart](), reflect.TypeFor[DeviceState](), reflect.TypeFor[UploadEvent]()} {
		for _, name := range jsonNames(typ) {
			if n := strings.ToLower(name); strings.Contains(n, "hostname") || strings.Contains(n, "host_name") || n == "host" {
				t.Errorf("%s has a host-name member %q", typ, name)
			}
		}
	}
}

// TestUploadsNameNoGranter (SEC-152): the granted_by of an exception is the operating-system user
// name. It stays in the exceptions file of the device: the uploads of a sync carry the exception
// by its id and have no member for the person.
func TestUploadsNameNoGranter(t *testing.T) {
	seen := false
	for _, typ := range []reflect.Type{reflect.TypeFor[UploadEvent](), reflect.TypeFor[DeviceState]()} {
		for _, name := range jsonNames(typ) {
			seen = seen || name == "exception_id"
			if n := strings.ToLower(name); strings.Contains(n, "granted_by") || strings.Contains(n, "user_name") || strings.Contains(n, "username") {
				t.Errorf("%s has a member %q for the person", typ, name)
			}
		}
	}
	if !seen {
		t.Error("the member exception_id was not visited: the check does not reach the lifecycle members")
	}
}

// jsonNames returns the JSON member names of a struct type and of its nested structs.
func jsonNames(t reflect.Type) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil
	}
	var out []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out = append(append(out, name), jsonNames(f.Type)...)
	}
	return out
}

// TestPathRecheckScope (SEC-152): the home directory is looked for in every string member, and
// the user name as a whole word in the path members (cwd, repo.root, paths[]) and as a path
// segment anywhere. A user name that is also a common word or program name does not withhold a
// record that merely uses that word outside a path.
func TestPathRecheckScope(t *testing.T) {
	id := identity{home: "/home/git", user: "git"}
	for _, c := range []struct {
		record string
		want   bool
	}{
		{`{"summary":"git status","cwd":"cmd","repo":{"root":"."},"shell":{"program":"git","subcommand":"status"},"rule_id":"git.read"}`, false},
		{`{"summary":"git push","cwd":"~/src/app","paths":["~/src/app/x"]}`, false},
		{`{"reason":"Runs git as a build step.","hosts":["git.example.test"]}`, false},
		{`{"summary":"write /home/git/notes"}`, true},
		{`{"summary":"write /HOME/GIT/notes"}`, true},
		{`{"summary":"cat /tmp/git/x"}`, true},
		{`{"summary":"type C:\\tmp\\git\\x"}`, true},
		{`{"cwd":"/tmp/git-work"}`, true},
		{`{"repo":{"root":"/opt/git"}}`, true},
		{`{"paths":["/srv/a","/srv/GIT.d"]}`, true},
		{`{"cwd":"/tmp/legit"}`, false},
		{`not json`, true},
	} {
		if got := id.names([]byte(c.record)); got != c.want {
			t.Errorf("names(%s) = %v, want %v", c.record, got, c.want)
		}
	}
	// A user name given as DOMAIN\user is matched by its last element.
	if !(identity{home: `C:\Users\git`, user: `ACME\git`}).names([]byte(`{"cwd":"D:\\git\\src"}`)) {
		t.Error(`DOMAIN\user: the user element in cwd was not found`)
	}
	// The home directory counts on its own when it does not contain the user name.
	apart := identity{home: "/home/u12345", user: "alice"}
	for _, c := range []struct {
		record string
		want   bool
	}{
		{`{"cwd":"/home/u12345/src"}`, true},
		{`{"repo":{"root":"/home/u12345"}}`, true},
		{`{"paths":["/srv/a","/HOME/U12345/x"]}`, true},
		{`{"summary":"cat /home/u12345/notes"}`, true},
		{`{"cwd":"~/src","summary":"cat /home/other/notes"}`, false},
	} {
		if got := apart.names([]byte(c.record)); got != c.want {
			t.Errorf("home without the user name: names(%s) = %v, want %v", c.record, got, c.want)
		}
	}
}

// TestPathRecheckUserNames (SEC-152): the user name is found as a whole word whatever its script
// and letter case, a letter or digit of any script next to it makes it part of another word, and
// of a DOMAIN\user name only the user counts.
func TestPathRecheckUserNames(t *testing.T) {
	for _, c := range []struct {
		user, cwd string
		want      bool
	}{
		{"zoë", "/srv/zoë-app", true},
		{"zoë", "/srv/ZOË", true},
		{"zoë", "/srv/zoëy", false},
		{"zoë", "/srv/zo-app", false},
		{"zo", "/srv/zoë", false},
		{"алиса", "/srv/АЛИСА.d", true},
		{"алиса", "/srv/калиса", false},
		{"爱丽丝", "/srv/爱丽丝_1", true},
		{"爱丽丝", "/srv/小爱丽丝", false},
		{"éé", "/srv/xéé/éé", true}, // the first match is inside a word, the second is not
		{"alice", "/srv/malice/alice2/alice", true},
		{"alice", "/srv/malice/alice2", false},
		{"alice", "/srv/alice٣", false}, // an Arabic-Indic digit continues the word
		{`ACME\Alice`, "/srv/alice-x", true},
		{`ACME\Alice`, "/srv/acme", false},
		{`ACME\zoë`, `D:\work\ZOË`, true},
	} {
		raw, err := json.Marshal(map[string]string{"cwd": c.cwd})
		if err != nil {
			t.Fatal(err)
		}
		if got := (identity{home: "/home/other", user: c.user}).names(raw); got != c.want {
			t.Errorf("user %q, cwd %q: names = %v, want %v", c.user, c.cwd, got, c.want)
		}
	}
	for _, c := range []struct {
		s, word string
		want    bool
	}{
		{"", "", false},
		{"alice", "", false},
		{"", "alice", false},
		{"alice", "alice", true},
		{"é", "é", true},
		{"éa", "é", false},
		{"aé", "é", false},
		{"\xffalice\xff", "alice", true}, // bytes that are no character do not extend the word
	} {
		if got := hasWord(c.s, c.word); got != c.want {
			t.Errorf("hasWord(%q, %q) = %v, want %v", c.s, c.word, got, c.want)
		}
	}
}
