// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
)

// TestMergePropertyUnrelatedMembers generates settings files with random
// unrelated members, layouts (indent unit, CRLF, BOM, comments, trailing
// commas) and optional existing hooks and permissions, and checks that every
// unrelated member is preserved byte for byte and that the bytes outside the
// Guard-owned ranges are identical (B.14 row 2, property), also after a
// re-apply with another binary path. Comments next to earlier Guard groups and
// inside otherwise empty containers are compared exactly.
func TestMergePropertyUnrelatedMembers(t *testing.T) {
	t.Parallel()
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 0x5ec)) //nolint:gosec // G404: fixed seeds make the property test reproducible
		doc, names := randomSettings(r)
		got, err := MergeJSON(t.Context(), userSettings, []byte(doc), testPlan(t, binA), nil)
		if err != nil {
			t.Fatalf("seed %d: MergeJSON: %v\n%s", seed, err, doc)
		}
		before, after := mustParse(t, []byte(doc)), mustParse(t, got.Data)
		for _, name := range names {
			b, a := before.Get(name), after.Get(name)
			if a == nil || string(rawNode([]byte(doc), b)) != string(rawNode(got.Data, a)) {
				t.Fatalf("seed %d: member %q not preserved byte for byte\nbefore:\n%s\nafter:\n%s", seed, name, doc, got.Data)
			}
		}
		assertOutsideEqual(t, []byte(doc), nil, got)
		again, err := MergeJSON(t.Context(), userSettings, got.Data, testPlan(t, binB), got.Owned)
		if err != nil {
			t.Fatalf("seed %d: re-apply: %v", seed, err)
		}
		assertOutsideEqual(t, got.Data, got.Owned, again)
		if t.Failed() {
			t.Fatalf("seed %d input:\n%s", seed, doc)
		}
	}
}

// randomSettings returns a JSONC settings document and the names of its
// unrelated members.
func randomSettings(r *rand.Rand) (string, []string) {
	nl := []string{"\n", "\r\n"}[r.IntN(2)]
	unit := []string{"  ", "    ", "\t"}[r.IntN(3)]
	var members []string
	var names []string
	for i := range r.IntN(6) {
		name := fmt.Sprintf("x-%d-%s", i, randomWord(r))
		names = append(names, name)
		members = append(members, strconv.Quote(name)+": "+randomValue(r, 0))
	}
	if r.IntN(2) == 0 {
		hooks := []string{
			"[USER]",
			"[USER, // keep" + nl + unit + "OLD]",
			"[OLD," + nl + unit + "/* mine */" + nl + unit + "USER]",
			"[ // note" + nl + unit + "OLD ]",
			"[ /* empty */ ]",
			`[{"matcher": "*", "hooks": [` + oldGuardHandler + `, // added` + nl + unit + `{"type": "command", "command": "/home/alice/bin/b.sh"}]}]`,
		}[r.IntN(6)]
		hooks = strings.NewReplacer("USER", userGroup, "OLD", oldGuardGroup).Replace(hooks)
		members = append(members, `"hooks": {"PreToolUse": `+hooks+`}`)
	}
	if r.IntN(2) == 0 {
		members = append(members, []string{
			`"permissions": {"allow": ["Read(./src/**)"], "deny": ["Bash(rm:*)"]}`,
			`"permissions": { /* note */ }`,
			`"permissions": {"deny": [ // mine` + nl + unit + `]}`,
		}[r.IntN(3)])
	}
	r.Shuffle(len(members), func(i, j int) { members[i], members[j] = members[j], members[i] })
	var b strings.Builder
	if r.IntN(4) == 0 {
		b.WriteString("\xef\xbb\xbf")
	}
	if r.IntN(3) == 0 {
		b.WriteString("// settings" + nl)
	}
	b.WriteString("{")
	for i, m := range members {
		b.WriteString(nl + unit)
		if r.IntN(4) == 0 {
			b.WriteString("/* note */ ")
		}
		b.WriteString(m)
		if i < len(members)-1 || r.IntN(3) == 0 {
			b.WriteString(",")
		}
		if r.IntN(4) == 0 {
			b.WriteString(" // trailing")
		}
	}
	if len(members) > 0 || r.IntN(2) == 0 {
		b.WriteString(nl)
	}
	b.WriteString("}")
	if r.IntN(2) == 0 {
		b.WriteString(nl)
	}
	return b.String(), names
}

func randomWord(r *rand.Rand) string {
	const letters = "abcdefghijklmnopqrstuvwxyzAB_-"
	n := 1 + r.IntN(8)
	w := make([]byte, n)
	for i := range w {
		w[i] = letters[r.IntN(len(letters))]
	}
	return string(w)
}

func randomValue(r *rand.Rand, depth int) string {
	k := r.IntN(7)
	if depth >= 3 {
		k = r.IntN(4)
	}
	switch k {
	case 0:
		return strconv.Quote(randomWord(r) + []string{"", `"q"`, `\`, "é", "\t"}[r.IntN(5)])
	case 1:
		return []string{"0", "-1.5e3", "42", "3.14159"}[r.IntN(4)]
	case 2:
		return []string{"true", "false"}[r.IntN(2)]
	case 3:
		return "null"
	case 4, 5:
		var parts []string
		for range r.IntN(4) {
			parts = append(parts, randomValue(r, depth+1))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		var parts []string
		for i := range r.IntN(4) {
			parts = append(parts, strconv.Quote(fmt.Sprintf("k%d", i))+":"+randomValue(r, depth+1))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
}
