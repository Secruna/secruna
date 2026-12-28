// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package event

import "testing"

// TestTamperClass pins the tamper class of guard-runtime.md §4 rule 7 and §10.4: the input
// mismatch of SEC-39 is handled like guard.tamper.detected, and no other type of §8.3 is.
func TestTamperClass(t *testing.T) {
	t.Parallel()

	for _, typ := range Types() {
		want := ClassNone
		if typ == TypeTamperDetected || typ == TypeInputMismatch {
			want = ClassTamper
		}
		if got := typ.Class(); got != want {
			t.Errorf("%s.Class() = %q, want %q", typ, got, want)
		}
	}
	if got := Type("guard.unknown").Class(); got != ClassUnknown {
		t.Errorf("unknown type class = %q, want %q", got, ClassUnknown)
	}
}

// TestImmediateSync pins the immediate-sync set of guard-runtime.md §2.6 rule 6. Every
// tamper-class type is in it, and a type Guard does not know syncs at once (fail closed).
func TestImmediateSync(t *testing.T) {
	t.Parallel()

	want := map[Type]bool{
		TypePaused: true, TypeRemoved: true, TypeTrusted: true, TypeExceptionAdded: true,
		TypeTamperDetected: true, TypeInputMismatch: true,
	}
	for _, typ := range Types() {
		if got := typ.ImmediateSync(); got != want[typ] {
			t.Errorf("%s.ImmediateSync() = %v, want %v", typ, got, want[typ])
		}
		if typ.Class() == ClassTamper && !typ.ImmediateSync() {
			t.Errorf("tamper-class %s is not an immediate-sync event", typ)
		}
	}
	for _, typ := range []Type{"", "guard.unknown"} {
		if !typ.ImmediateSync() {
			t.Errorf("unknown type %q does not sync at once", typ)
		}
	}
}
