// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package managed

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// The deterministic sweeps complement the fuzz targets with every truncation and
// fixed byte substitutions of the seeds, plus size and depth bombs.

func FuzzParse(f *testing.F) {
	for _, seed := range []string{validJSON, `{}`, `null`, `{} {}`, `[`, strings.Repeat(" ", MaxBytes+1), strings.Repeat("[", 10001) + strings.Repeat("]", 10001)} {
		f.Add([]byte(seed))
	}
	f.Fuzz(checkParse)
}

func FuzzAdminOnly(f *testing.F) {
	for _, seed := range []string{
		"O:BAG:SYD:PAI(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)",
		"O:SYD:(A;CIIO;KA;;;CO)(A;;0x20019;;;WD)",
		"O:BUD:(A;;KA;;;BU)",
		"O:BAD:NO_ACCESS_CONTROL",
		"O:BAD:(A;;KA;;;BA)S:(AU;SA;KA;;;WD)",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(checkAdminOnly)
}

// variants returns every prefix of seed and seed with each byte replaced by each of subs, in a fixed order.
func variants(seed []byte, subs []byte) [][]byte {
	out := make([][]byte, 0, len(seed)*(1+len(subs))+1)
	for i := range seed {
		out = append(out, seed[:i])
		for _, b := range subs {
			v := bytes.Clone(seed)
			v[i] = b
			out = append(out, v)
		}
	}
	return append(out, seed)
}

// checkParse: any content of the managed file yields trusted or invalid, never panics, carries a configuration only
// when trusted, and gives one of the fixed reasons (an error never echoes the input).
func checkParse(t *testing.T, data []byte) {
	t.Helper()
	reasons := []string{"", "not valid JSON of the managed configuration keys", "larger than 64 KiB", "a value is missing or not valid"}
	r := parse("/etc/secruna/managed.json", data)
	if r.Source != "/etc/secruna/managed.json" || !slices.Contains(reasons, r.Reason) {
		t.Fatalf("source %q, reason %q", r.Source, r.Reason)
	}
	switch r.State {
	case StateTrusted:
		if r.Reason != "" || !strings.HasPrefix(r.Config.ControlURL, "https://") || !strings.HasPrefix(r.Config.EnrolmentToken, "sce_") {
			t.Fatalf("trusted with %+v", r)
		}
	case StateInvalid:
		if r.Reason == "" || r.Config.ControlURL != "" || r.Config.EnrolmentToken != "" || r.Config.AllowLogout != nil || r.Config.LockSettings {
			t.Fatalf("invalid result carries a configuration or no reason: %+v", r)
		}
	case StateAbsent, StateUntrusted:
		t.Fatalf("parse returned state %q", r.State)
	default:
		t.Fatalf("parse returned unknown state %q", r.State)
	}
}

func TestParseProperties(t *testing.T) {
	parseSeeds := [][]byte{
		[]byte(`{"control_url":"https://control.example.com","enrolment_token":"sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ0123456"}`),
		[]byte(`{"control_url":"https://control.example.com","enrolment_token":"sce_0123456789ABCDEFGHJKMNPQRSTVWXYZ0123456","guard_clients":["cursor","cursor"],"lock_settings":true,"allow_logout":false}`),
		[]byte(`{"control_url":"http://control.example.com"}`),
		[]byte(`{} {}`),
		[]byte(`[`),
	}
	for _, seed := range parseSeeds {
		for _, v := range variants(seed, []byte{0, '"', '\\', '{', '}', ',', 0xff, 'x'}) {
			checkParse(t, v)
		}
	}
	// Bombs: one byte over the size cap and deep nesting within it are invalid, never trusted.
	over := append([]byte(`{"control_url":"`), bytes.Repeat([]byte("a"), MaxBytes)...)
	deep := append(bytes.Repeat([]byte("["), MaxBytes/2-1), bytes.Repeat([]byte("]"), MaxBytes/2-1)...)
	for _, bomb := range [][]byte{over, deep} {
		checkParse(t, bomb)
		if r := parse("/etc/secruna/managed.json", bomb); r.State != StateInvalid {
			t.Fatalf("bomb of %d bytes gave state %q", len(bomb), r.State)
		}
	}
}

// checkAdminOnly: the SDDL check never panics, accepts only a descriptor with an owner and a DACL, and appending an
// allow entry that lets Everyone write always makes it refuse.
func checkAdminOnly(t *testing.T, sddl string) {
	t.Helper()
	if !adminOnly(sddl) {
		return
	}
	if !strings.HasPrefix(sddl, "O:") || !strings.Contains(sddl, "D:") || !strings.Contains(sddl, "(") {
		t.Fatalf("accepted a descriptor without owner or DACL entries: %q", sddl)
	}
	if !strings.Contains(sddl, "S:") && adminOnly(sddl+"(A;;KA;;;WD)") {
		t.Fatalf("still accepted after an Everyone write entry: %q", sddl)
	}
}

func TestAdminOnlyProperties(t *testing.T) {
	seeds := []string{
		"O:BAG:SYD:PAI(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)",
		"O:SYD:(A;CIIO;KA;;;CO)(A;;0x20019;;;WD)",
		"O:BUD:(A;;KA;;;BU)",
		"O:BAD:NO_ACCESS_CONTROL",
		"O:BAD:(A;;KA;;;BA)S:(AU;SA;KA;;;WD)",
	}
	for _, seed := range seeds {
		for _, v := range variants([]byte(seed), []byte{'(', ')', ';', ':', 'D', 'W', 0}) {
			checkAdminOnly(t, string(v))
		}
	}
}
