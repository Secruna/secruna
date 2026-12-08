// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpid

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func strp(s string) *string { return &s }

// TestToolHashZeroWidth: a description with a zero-width space hashes differently from the
// same text without it, in tool_hash and in surface_hash (strings are hashed as received).
func TestToolHashZeroWidth(t *testing.T) {
	t.Parallel()
	plain := json.RawMessage(`{"name":"t","description":"Read the file."}`)
	hidden := json.RawMessage(`{"name":"t","description":"Read\u200b the file."}`)
	a, errA := ToolHash(plain)
	b, errB := ToolHash(hidden)
	if errA != nil || errB != nil {
		t.Fatalf("ToolHash: %v, %v", errA, errB)
	}
	if a == b || !strings.HasPrefix(a, "st1:") || !strings.HasPrefix(b, "st1:") {
		t.Errorf("tool_hash %s and %s, want two different st1 hashes", a, b)
	}
	sa, errA := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{plain}})
	sb, errB := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{hidden}})
	if errA != nil || errB != nil {
		t.Fatalf("SurfaceHash: %v, %v", errA, errB)
	}
	if sa.Hash == sb.Hash {
		t.Error("surface_hash equal with and without a zero-width character")
	}
}

// TestToolCanonicalForm pins scan-engine §8.3 item 3 and the JCS form of one tool: numbers in
// RFC 8785 form (1.0 -> 1, 1e2 -> 100), members sorted at every depth inside inputSchema and
// annotations, whitespace removed, and the order of the members as received ignored.
func TestToolCanonicalForm(t *testing.T) {
	t.Parallel()
	received := json.RawMessage(`{ "name" : "n",
		"inputSchema" : { "type" : "object", "properties" : { "z" : { "maximum" : 1.0, "minimum" : -0.0 },
		"a" : { "default" : 1e2, "enum" : [ 0.50, 2E-1 ] } } },
		"annotations" : { "title" : "x", "idempotentHint" : false } }`)
	want := `{"annotations":{"idempotentHint":false,"title":"x"},"inputSchema":{"properties":` +
		`{"a":{"default":100,"enum":[0.5,0.2]},"z":{"maximum":1,"minimum":0}},"type":"object"},"name":"n"}`
	got, err := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{received}})
	if err != nil {
		t.Fatalf("SurfaceHash: %v", err)
	}
	if string(got.Canonical) != `{"tools":[`+want+`]}` {
		t.Errorf("canonical\n got %s\nwant %s", got.Canonical, `{"tools":[`+want+`]}`)
	}
	h, err := ToolHash(received)
	if err != nil {
		t.Fatalf("ToolHash: %v", err)
	}
	if wantHash := st1([]byte(want)); h != wantHash || got.ToolHashes["n"] != wantHash {
		t.Errorf("tool_hash %s, tool_hashes[n] %s; want %s", h, got.ToolHashes["n"], wantHash)
	}
	// The same tool with its members in canonical order hashes identically.
	if h2, err := ToolHash(json.RawMessage(want)); err != nil || h2 != h {
		t.Errorf("tool_hash of the canonical form %s, %v; want %s", h2, err, h)
	}
}

// TestSurfaceMembers: only the kept members count; absent and null members are omitted; the
// order of the tools does not change the hash (member order and number form are pinned by
// TestToolCanonicalForm); an absent server object and absent instructions are omitted.
func TestSurfaceMembers(t *testing.T) {
	t.Parallel()
	in := SurfaceInput{Tools: []json.RawMessage{
		json.RawMessage(`{"name":"b","title":null,"icons":[],"_meta":{"a":1},"ttlMs":5,"cacheScope":"x","extra":true}`),
		json.RawMessage(`{"description":"d","name":"a","outputSchema":{"type":"object"}}`),
	}}
	got, err := SurfaceHash(in)
	if err != nil {
		t.Fatalf("SurfaceHash: %v", err)
	}
	want := `{"tools":[{"description":"d","name":"a","outputSchema":{"type":"object"}},{"name":"b"}]}`
	if string(got.Canonical) != want {
		t.Errorf("canonical\n got %s\nwant %s", got.Canonical, want)
	}
	in.Tools[0], in.Tools[1] = in.Tools[1], in.Tools[0]
	again, err := SurfaceHash(in)
	if err != nil || again.Hash != got.Hash {
		t.Errorf("tool order changed the surface_hash: %s, %s (%v)", got.Hash, again.Hash, err)
	}
	withServer, err := SurfaceHash(SurfaceInput{ServerName: strp("s"), Instructions: strp("i"), Tools: in.Tools})
	if err != nil {
		t.Fatalf("SurfaceHash: %v", err)
	}
	want = `{"instructions":"i","server":{"name":"s"},"tools":[{"description":"d","name":"a","outputSchema":{"type":"object"}},{"name":"b"}]}`
	if string(withServer.Canonical) != want {
		t.Errorf("canonical\n got %s\nwant %s", withServer.Canonical, want)
	}
}

// TestSurfaceDuplicateNames: both objects of a duplicate name are kept and the name is
// reported; tool_hashes keys the first occurrence in the sorted order.
func TestSurfaceDuplicateNames(t *testing.T) {
	t.Parallel()
	first := json.RawMessage(`{"name":"x","description":"a"}`)
	second := json.RawMessage(`{"name":"x","description":"b"}`)
	got, err := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{second, first, json.RawMessage(`{"name":"y"}`)}})
	if err != nil {
		t.Fatalf("SurfaceHash: %v", err)
	}
	want := `{"tools":[{"description":"a","name":"x"},{"description":"b","name":"x"},{"name":"y"}]}`
	if string(got.Canonical) != want {
		t.Errorf("canonical\n got %s\nwant %s", got.Canonical, want)
	}
	if !slices.Equal([]string{"x"}, got.DuplicateNames) {
		t.Errorf("duplicate names %q, want [x]", got.DuplicateNames)
	}
	h, _ := ToolHash(first)
	if got.ToolHashes["x"] != h {
		t.Errorf("tool_hashes[x] = %s, want the first occurrence %s", got.ToolHashes["x"], h)
	}
	// A tool without a name is hashed into the surface but has no tool_hashes entry.
	nameless, err := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{json.RawMessage(`{"description":"d"}`)}})
	if err != nil || len(nameless.ToolHashes) != 0 || string(nameless.Canonical) != `{"tools":[{"description":"d"}]}` {
		t.Errorf("nameless tool: %s, %v, %v", nameless.Canonical, nameless.ToolHashes, err)
	}
	if DuplicateToolName != "duplicate tool name" {
		t.Errorf("detail = %q", DuplicateToolName)
	}
}

// TestSurfaceRejects: input without a canonical form yields an error and no hash (fail
// closed), and the error does not echo the input.
func TestSurfaceRejects(t *testing.T) {
	t.Parallel()
	for name, tool := range map[string]string{
		"invalid JSON":     `{"name":"secret-looking-value"`,
		"not an object":    `["secret-looking-value"]`,
		"duplicate member": `{"name":"a","name":"secret-looking-value"}`,
		"name not string":  `{"name":["secret-looking-value"]}`,
		"empty":            ``,
		"null":             `null`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{json.RawMessage(tool)}})
			if err == nil || !errors.Is(err, ErrInvalidSurface) || got.Hash != "" || got.Canonical != nil {
				t.Errorf("SurfaceHash = %+v, %v; want ErrInvalidSurface and no hash", got, err)
			}
			h, err := ToolHash(json.RawMessage(tool))
			if err == nil || !errors.Is(err, ErrInvalidSurface) || h != "" {
				t.Errorf("ToolHash = %q, %v; want ErrInvalidSurface and no hash", h, err)
			}
			if err != nil && strings.Contains(err.Error(), "secret-looking-value") {
				t.Errorf("error echoes the input: %v", err)
			}
		})
	}
	if _, err := SurfaceHash(SurfaceInput{Instructions: strp("\xff")}); !errors.Is(err, ErrInvalidSurface) {
		t.Errorf("invalid UTF-8 instructions: %v, want ErrInvalidSurface", err)
	}
}

// TestSurfaceProperties feeds single tools to SurfaceHash: every tool of the surface vectors,
// a few edge cases, and every truncation and single-byte substitution of them. Properties: no
// panic; an error is ErrInvalidSurface with no hash; a success is an ss1 hash and agrees with
// ToolHash: a tool with a string name has exactly that tool_hashes entry, equal to ToolHash,
// and a tool without one (absent or null) has none. It is a deterministic property test, not
// a fuzz target, because every fuzz target must be on the nightly fuzz schedule.
func TestSurfaceProperties(t *testing.T) {
	t.Parallel()
	var seeds [][]byte
	for _, v := range loadVectors(t).Surface {
		for _, tool := range v.Tools {
			seeds = append(seeds, []byte(tool))
		}
	}
	if len(seeds) == 0 {
		t.Fatal("the surface vectors hold no tool")
	}
	seeds = append(seeds, []byte(`{"name":null,"description":"d"}`), []byte(`{"Name":"x"}`),
		[]byte(`{"name":"a","name":"b"}`), []byte("{\"name\":\"\u200b\",\"annotations\":{\"n\":1e400}}"))
	subst := []byte{'"', '\\', '{', '}', ',', ':', '0', 'N', 0x00, 0xff}
	for _, seed := range seeds {
		for i := range seed {
			checkSurface(t, seed[:i])
			for _, b := range subst {
				m := slices.Clone(seed)
				m[i] = b
				checkSurface(t, m)
			}
		}
		checkSurface(t, seed)
	}
}

func checkSurface(t *testing.T, tool []byte) {
	t.Helper()
	got, err := SurfaceHash(SurfaceInput{Tools: []json.RawMessage{tool}})
	h, herr := ToolHash(tool)
	if err != nil {
		if !errors.Is(err, ErrInvalidSurface) || got.Hash != "" || herr == nil {
			t.Fatalf("error %v with hash %q, tool error %v", err, got.Hash, herr)
		}
		return
	}
	if !strings.HasPrefix(got.Hash, "ss1:") || herr != nil || !strings.HasPrefix(h, "st1:") {
		t.Fatalf("hash %q, tool hash %q, %v", got.Hash, h, herr)
	}
	// A successful hash implies a JSON object without duplicate members, so the exact
	// (case-sensitive) member "name" is read from a map.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(tool, &members); err != nil {
		t.Fatalf("hashed tool is not an object: %v", err)
	}
	var name *string
	if raw, ok := members["name"]; ok {
		if err := json.Unmarshal(raw, &name); err != nil {
			t.Fatalf("hashed tool has a name that is not a string: %v", err)
		}
	}
	if name == nil {
		if len(got.ToolHashes) != 0 {
			t.Fatalf("tool without a name has tool_hashes %v", got.ToolHashes)
		}
		return
	}
	if len(got.ToolHashes) != 1 || got.ToolHashes[*name] != h {
		t.Fatalf("tool_hashes %v, want only %q: %s", got.ToolHashes, *name, h)
	}
}
