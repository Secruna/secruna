// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/secruna/secruna/pkg/secrets"
)

// synthetic assembles a credential-shaped test value from parts, so that the
// repository holds no contiguous credential-shaped literal.
func synthetic() string { return strings.Join([]string{"sk-", "ant-", "Zq7wXe4rTy1uIo9pAs3dFg6h"}, "") }

const wantForm = "<secret:anthropic_key>"

func probeFixture(t *testing.T) (Value, *Probe) {
	t.Helper()
	v := NewString(synthetic(), "", Loc{Line: 2, Col: 9, Offset: 30, End: 61})
	p, ok := v.Secret()
	if !ok {
		t.Fatal("the synthetic token was not detected; the fixture is wrong")
	}
	return v, p
}

func checkForm(t *testing.T, what, got string) {
	t.Helper()
	tok := synthetic()
	if strings.Contains(got, tok) || strings.Contains(got, tok[len(tok)-12:]) {
		t.Errorf("%s reveals the token: %q", what, got)
	}
	if !strings.Contains(got, wantForm) {
		t.Errorf("%s = %q, want it to contain %s", what, got, wantForm)
	}
}

func TestProbeFormattingNeverRevealsTheValue(t *testing.T) {
	v, p := probeFixture(t)
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v"}
	targets := map[string]any{
		"probe":         p,
		"probe value":   *p,
		"model value":   v,
		"value pointer": &v,
		"node":          Node{Kind: "env_entry", Fields: []Member{{Key: "value", Value: v}}},
		"slice":         []Value{v},
	}
	for name, target := range targets {
		checkForm(t, name+" Sprint", fmt.Sprint(target))
		for _, verb := range verbs {
			if verb == "%T %v" {
				checkForm(t, name+" "+verb, fmt.Sprintf(verb, target, target))
				continue
			}
			checkForm(t, name+" "+verb, fmt.Sprintf(verb, target))
		}
	}
	checkForm(t, "String", p.String())
	checkForm(t, "GoString", p.GoString())
	if p.String() != wantForm {
		t.Errorf("String() = %q, want %q", p.String(), wantForm)
	}
	if s, ok := v.Str(); !ok || s != wantForm {
		t.Errorf("Str() = %q, %v; want %q (rules see the redacted form)", s, ok, wantForm)
	}
	if v.Kind() != KindString {
		t.Errorf("a probe is a string for the type operator, got %v", v.Kind())
	}
}

func TestProbeMarshallersNeverRevealTheValue(t *testing.T) {
	v, p := probeFixture(t)
	for name, target := range map[string]any{
		"probe":     p,
		"probe val": *p,
		"value":     v,
		"map":       NewMap([]Member{{Key: "k", Value: v}}, Loc{}),
		"list":      NewList([]Value{v}, Loc{}),
	} {
		b, err := json.Marshal(target)
		if err != nil {
			t.Fatalf("%s: json.Marshal: %v", name, err)
		}
		checkForm(t, name+" json", unescapeJSON(string(b)))
	}
	b, _ := json.Marshal(p)
	var got string
	if err := json.Unmarshal(b, &got); err != nil || got != wantForm {
		t.Errorf("json = %s, decodes to %q (%v), want %q", b, got, err, wantForm)
	}
	txt, err := p.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	checkForm(t, "MarshalText", string(txt))
	var sb strings.Builder
	slog.New(slog.NewTextHandler(&sb, nil)).Info("x", "probe", p, "value", v)
	checkForm(t, "slog text", sb.String())
	sb.Reset()
	slog.New(slog.NewJSONHandler(&sb, nil)).Info("x", "probe", p, "value", v)
	checkForm(t, "slog json", unescapeJSON(sb.String()))
}

// unescapeJSON undoes the HTML escaping that encoding/json applies to < and
// >, so that the redacted form can be found in marshalled text.
func unescapeJSON(s string) string {
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(s)
}

func TestProbeHasNoAccessorForTheValue(t *testing.T) {
	// allowedProbeMethods is the whole exported method set of *Probe. Summary
	// is the only one derived from the original value; it returns the FR-1.8
	// summary, never the value.
	allowedProbeMethods := map[string]bool{
		"Format": true, "GoString": true, "String": true, "MarshalJSON": true, "MarshalText": true,
		"LogValue": true, "Pattern": true, "Loc": true, "Summary": true,
	}
	_, p := probeFixture(t)
	pt := reflect.TypeFor[Probe]()
	for i := range pt.NumField() {
		if f := pt.Field(i); f.IsExported() {
			t.Errorf("Probe has the exported field %s", f.Name)
		}
	}
	rv := reflect.ValueOf(p)
	for i := range rv.NumMethod() {
		meth := rv.Type().Method(i)
		if !allowedProbeMethods[meth.Name] {
			t.Errorf("Probe has the exported method %s, which is not on the allow-list", meth.Name)
			continue
		}
		if meth.Type.NumIn() != 1 { // receiver only; Format is covered by the verb test
			continue
		}
		for _, out := range rv.Method(i).Call(nil) {
			got := fmt.Sprintf("%+v", out.Interface())
			if strings.Contains(got, synthetic()) {
				t.Errorf("%s() returns the value: %q", meth.Name, got)
			}
		}
	}
	st := reflect.TypeFor[SecretSummary]()
	if st != reflect.TypeFor[secrets.Summary]() {
		t.Error("SecretSummary must be the pkg/secrets summary type")
	}
	if got := reflect.TypeOf(p.Summary()); got != reflect.TypeFor[secrets.Summary]() {
		t.Error("Probe.Summary must return the pkg/secrets summary type")
	}
	for i := range st.NumField() {
		if f := st.Field(i); f.Type.Kind() == reflect.String && !map[string]bool{"Pattern": true, "Prefix4": true, "SHA256Prefix": true}[f.Name] {
			t.Errorf("SecretSummary has the unexpected string field %s", f.Name)
		}
	}
	vt := reflect.TypeFor[Value]()
	for i := range vt.NumField() {
		if f := vt.Field(i); f.IsExported() {
			t.Errorf("Value has the exported field %s", f.Name)
		}
	}
}

func TestProbeSummary(t *testing.T) {
	_, p := probeFixture(t)
	tok := synthetic()
	sum := sha256.Sum256([]byte(tok))
	want := SecretSummary{
		Pattern:      "anthropic_key",
		Prefix4:      tok[:4],
		Length:       len([]rune(tok)),
		SHA256Prefix: hex.EncodeToString(sum[:])[:8],
	}
	if got := p.Summary(); got != want {
		t.Errorf("Summary() = %+v, want %+v", got, want)
	}
	if p.Pattern() != "anthropic_key" {
		t.Errorf("Pattern() = %q", p.Pattern())
	}
	if p.Loc() != (Loc{Line: 2, Col: 9, Offset: 30, End: 61}) {
		t.Errorf("Loc() = %+v", p.Loc())
	}
}

func TestProbeSummaryOmitsPrefixForUnprefixedPatterns(t *testing.T) {
	v := NewString(strings.Repeat("Hu7", 4), "password", Loc{})
	p, ok := v.Secret()
	if !ok {
		t.Fatal("a keyed password literal was not detected; the fixture is wrong")
	}
	if s := p.Summary(); s.Prefix4 != "" || s.Length != 12 || len(s.SHA256Prefix) != 8 {
		t.Errorf("Summary() = %+v, want no prefix, length 12 (guard-classification.md §8.4)", s)
	}
}

func TestProbeSummaryUsesSecretsPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, value string
	}{
		{"public prefix", "anthropic_key", synthetic()},
		{"no public prefix", "password_pair", strings.Repeat("Hu7", 4)},
		{"unicode length", "password_pair", strings.Repeat("é", 6)},
		{"unknown pattern", "unknown", synthetic()},
		{"empty span", "password_pair", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Surrounding text must not affect the matched span's summary.
			const prefix = "before:"
			p := newProbe(secrets.Match{
				Pattern: tc.pattern, Start: len(prefix), End: len(prefix) + len(tc.value),
			}, prefix+tc.value+":after", Loc{})
			want := secrets.Summarise(tc.pattern, tc.value)
			if diff := cmp.Diff(want, p.Summary()); diff != "" {
				t.Errorf("summary differs from pkg/secrets (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRootCommonFieldsAreSecretChecked(t *testing.T) {
	// A unit id or path built from a remote URL with credentials in it.
	pw := strings.Join([]string{"Hu7", "Zq9", "Xe4r"}, "")
	url := "https://deploy:" + pw + "@git.example.com/acme/x.git"
	n := Node{Kind: url, Unit: url, File: url, Scope: Scope(url), Client: url, AlsoReadBy: []string{url}}
	root := n.Root()
	for _, key := range []string{"kind", "unit", "file", "scope", "client"} {
		got, st := root.Get(key)
		if st != StatusFound {
			t.Fatalf("Get(%q) status %v", key, st)
		}
		if _, ok := got.Secret(); !ok {
			t.Errorf("%s: a flagged string is not a probe (producer rule 4)", key)
		}
	}
	b, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	r, err := n.Resolve("/**")
	if err != nil {
		t.Fatal(err)
	}
	for what, out := range map[string]string{
		"Sprint": fmt.Sprint(root), "json": string(b), "hits": fmt.Sprint(r.Hits),
	} {
		if strings.Contains(out, pw) {
			t.Errorf("%s of the root reveals the secret: %q", what, out)
		}
	}
}

func TestPlainStringIsNotAProbe(t *testing.T) {
	v := NewString("npx", "command", Loc{})
	if _, ok := v.Secret(); ok {
		t.Error("a plain string became a probe")
	}
	if s, _ := v.Str(); s != "npx" {
		t.Errorf("Str() = %q", s)
	}
}

func TestZeroProbeIsRedacted(t *testing.T) {
	var p Probe
	if got := fmt.Sprint(&p); got != "<secret:>" {
		t.Errorf("zero probe prints %q", got)
	}
}

func TestProbeValueDropsRawText(t *testing.T) {
	v, _ := probeFixture(t)
	if v.s != "" {
		t.Fatal("a probed Value retains a second copy of the raw text")
	}
}

func TestProbeOwnsMatchedStorage(t *testing.T) {
	const prefix = "before:"
	input := prefix + synthetic() + ":after"
	v := NewString(input, "", Loc{})
	p, ok := v.Secret()
	if !ok {
		t.Fatal("synthetic token was not detected")
	}
	if p.secret != synthetic() {
		t.Fatal("probe did not retain exactly the matched text")
	}
	// Compare data addresses only; never dereference or modify string storage.
	if reflect.ValueOf(p.secret).Pointer() == reflect.ValueOf(input[len(prefix):]).Pointer() {
		t.Fatal("probe still shares the input's backing storage")
	}
}

func TestProbeLocIsTheSecretSpan(t *testing.T) {
	tok := synthetic()
	const before = "before:"
	in := before + tok + ":after"
	for _, tc := range []struct {
		name  string
		value string
		loc   Loc
		want  Loc
	}{
		{
			"unquoted source", in,
			Loc{Line: 3, Col: 5, Offset: 100, End: 100 + len(in)},
			Loc{Line: 3, Col: 5 + len(before), Offset: 100 + len(before), End: 100 + len(before) + len(tok)},
		},
		{
			"quoted source", in,
			Loc{Line: 3, Col: 5, Offset: 100, End: 102 + len(in)},
			Loc{Line: 3, Col: 6 + len(before), Offset: 101 + len(before), End: 101 + len(before) + len(tok)},
		},
		{
			"secret on a later line", "é\n  " + tok,
			Loc{Line: 4, Col: 7, Offset: 50, End: 50 + len("é\n  "+tok)},
			Loc{Line: 5, Col: 3, Offset: 50 + len("é\n  "), End: 50 + len("é\n  "+tok)},
		},
		{
			"escaped source keeps the whole value", in,
			Loc{Line: 3, Col: 5, Offset: 100, End: 109 + len(in)},
			Loc{Line: 3, Col: 5, Offset: 100, End: 109 + len(in)},
		},
		{"no location", in, Loc{}, Loc{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := NewString(tc.value, "", tc.loc).Secret()
			if !ok {
				t.Fatal("the synthetic token was not detected; the fixture is wrong")
			}
			if got := p.Loc(); got != tc.want {
				t.Errorf("Loc() = %+v, want %+v (the span of the secret)", got, tc.want)
			}
		})
	}
}

func TestStringWithSeveralSecretsKeepsEveryProbe(t *testing.T) {
	first := synthetic()
	second := strings.Join([]string{"sk-", "ant-", "Pl0kMn8bVc2xZa5sDq1wEr7t"}, "")
	in := first + " and " + second
	v := NewString(in, "", Loc{Line: 1, Col: 1, Offset: 0, End: len(in)})
	ps := v.Secrets()
	if len(ps) != 2 {
		t.Fatalf("Secrets() has %d probes, want 2", len(ps))
	}
	for i, tok := range []string{first, second} {
		if diff := cmp.Diff(secrets.Summarise("anthropic_key", tok), ps[i].Summary()); diff != "" {
			t.Errorf("probe %d summary (-want +got):\n%s", i, diff)
		}
	}
	if start := len(first + " and "); ps[1].Loc().Offset != start || ps[1].Loc().Col != start+1 {
		t.Errorf("second probe Loc() = %+v, want offset %d", ps[1].Loc(), start)
	}
	if p, _ := v.Secret(); p != ps[0] {
		t.Error("Secret() is not the first probe")
	}
	ps[0] = nil
	if v.Secrets()[0] == nil {
		t.Error("Secrets() exposes the value's own slice")
	}
	if NewString("npx", "", Loc{}).Secrets() != nil {
		t.Error("a plain string has probes")
	}
	checkForm(t, "several secrets", fmt.Sprintf("%v %s", v, unescapeJSON(mustJSON(t, v))))
	if out := fmt.Sprint(v); strings.Contains(out, second) {
		t.Errorf("Sprint reveals the second secret: %q", out)
	}
}

func mustJSON(t *testing.T, x any) string {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
