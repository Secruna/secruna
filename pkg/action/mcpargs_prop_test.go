// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package action

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema"
)

// The properties of SG-5 (SEC-27; guard-classification §3.4) over generated argument trees.
// The generator is seeded with a constant, so every run checks the same trees.

// argRand returns the generator of one property, seeded with a constant.
func argRand(stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(288, stream)) //nolint:gosec // G404: a seeded generator makes the test repeatable
}

// argFiller returns a value that is neither path-like (§4.1) nor a URL: letters, digits and
// spaces, a number, a boolean or null.
func argFiller(r *rand.Rand) any {
	switch r.IntN(4) {
	case 0:
		return float64(r.IntN(1000))
	case 1:
		return r.IntN(2) == 0
	case 2:
		return nil
	}
	const alphabet = "abcxyz XYZ0129"
	b := make([]byte, 1+r.IntN(20))
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return "q" + string(b) // never a drive form, never starting with . or ~
}

// argKey returns a key of up to 100 characters, with the characters that a JSON pointer
// escapes, so that deep pointers pass the 512 bytes of arg_pointer.
func argKey(r *rand.Rand) string {
	chars := []rune("abcz_~/é0.")
	rs := make([]rune, 1+r.IntN(100))
	for i := range rs {
		rs[i] = chars[r.IntN(len(chars))]
	}
	return string(rs)
}

// argPathWord returns a path-like word that NormalisePath resolves: absolute, home-relative or
// relative to cwd, or a file URL; some have white space around them.
func argPathWord(r *rand.Rand) string {
	segs := make([]string, 1+r.IntN(4))
	for i := range segs {
		segs[i] = pick(r, "a", "src", ".aws", "credentials", ".secruna", "policy.yaml", "x-1_y.txt", "..", ".")
	}
	rest := strings.Join(segs, "/")
	return pick(r, "", "", " ", "\t\n") + pick(r, "~/", "/", "./", "../", "file:///", "sub/") + rest + pick(r, "", "", "\n")
}

// argPlace returns an argument tree whose value at JSON pointer depth depth (at least 1) is
// value, with fillers beside it at every level, and the pointer of the value.
func argPlace(r *rand.Rand, value any, depth int) (map[string]any, string) {
	child := value
	pointer := ""
	escape := strings.NewReplacer("~", "~0", "/", "~1")
	for level := depth; level > 1; level-- {
		if r.IntN(2) == 0 {
			obj := map[string]any{}
			for range r.IntN(3) {
				obj[argKey(r)] = argFiller(r)
			}
			k := argKey(r)
			obj[k], pointer = child, "/"+escape.Replace(k)+pointer
			child = obj
			continue
		}
		arr := []any{}
		for range r.IntN(3) {
			arr = append(arr, argFiller(r))
		}
		pointer = "/" + strconv.Itoa(len(arr)) + pointer
		arr = append(arr, child)
		for range r.IntN(2) {
			arr = append(arr, argFiller(r))
		}
		child = arr
	}
	top := map[string]any{}
	for range r.IntN(4) {
		top["k"+strconv.Itoa(r.IntN(99))] = argFiller(r)
	}
	k := argKey(r)
	top[k] = child
	return top, "/" + escape.Replace(k) + pointer
}

// argStrings counts the string values of an argument tree.
func argStrings(v any) int {
	n := 0
	switch t := v.(type) {
	case string:
		n = 1
	case map[string]any:
		for _, item := range t {
			n += argStrings(item)
		}
	case []any:
		for _, item := range t {
			n += argStrings(item)
		}
	}
	return n
}

func normaliseArgs(t *testing.T, env Env, tool string, args map[string]any) Action {
	t.Helper()
	a, err := Normalise("claude-code", "PreToolUse", claudePayload(t, tool, args), env)
	if err != nil {
		t.Fatalf("Normalise: %v", err)
	}
	if err := Validate(a); err != nil {
		t.Fatalf("invalid action: %v", err)
	}
	return a
}

// Any path-like string placed anywhere in the argument tree within the limits (depth ≤ 8,
// at most 256 strings, at most 4 KiB) is normalised and evaluated: it is in paths with its
// pointer, and nothing is unresolved. Every third tree holds exactly the 256 strings of the
// limit. Case i draws from a generator of its own, so a failure names the case that repeats it.
func TestMCPArgsPathAnywhereIsEvaluated(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	for i := range propIterations {
		r := argRand(5<<32 | uint64(i))
		word, depth := argPathWord(r), 1+r.IntN(maxArgDepth)
		args, pointer := argPlace(r, word, depth)
		if i%3 == 0 {
			fill := []any{}
			for range maxArgStrings - argStrings(args) {
				fill = append(fill, "qfiller")
			}
			args[pick(r, "!fill", "~~fill")] = fill // walked before or after the path
		}
		a := normaliseArgs(t, env, "mcp__files__"+pick(r, "read_file", "write_file", "get"), args)

		ctx := PathContext{OS: env.OS, Home: env.Home, Env: env.Vars, Cwd: a.CWD}
		word = strings.TrimPrefix(strings.TrimSpace(word), "file://")
		want, info := normalisePath(word, ctx, *env.host)
		if info.Unresolved {
			t.Fatalf("%d: generator gave an unresolvable word %q", i, word)
		}
		found := slices.ContainsFunc(a.Paths, func(p schema.PathRef) bool {
			return p.Path == want && p.Source == "mcp_argument" && p.ArgPointer == cut(pointer, maxPointerBytes)
		})
		if !found || a.PathsUnresolved {
			t.Fatalf("%d: %q at %q (depth %d): paths = %s, unresolved = %v; want %q", i, word, pointer, depth, pretty(a.Paths), a.PathsUnresolved, want)
		}
	}
}

// Any URL of a network scheme placed anywhere within the limits gives its host.
func TestMCPArgsURLAnywhereGivesHost(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	r := argRand(6)
	for i := range propIterations {
		host := pick(r, "169.254.169.254", "git.internal.test", "docs.example.com", "[::1]")
		raw := pick(r, "http", "https", "ws", "wss", "ftp", "ssh", "git", "postgres", "gopher", "redis") + "://" + host + "/" + pick(r, "", "latest/meta-data", "a/b?c=d")
		args, pointer := argPlace(r, raw, 1+r.IntN(maxArgDepth))
		a := normaliseArgs(t, env, "mcp__fetch__fetch", args)
		if !slices.ContainsFunc(a.Hosts, func(h schema.HostRef) bool { return h.Host == host && h.Source == "mcp_argument" }) {
			t.Fatalf("%d: %q at %q: hosts = %s", i, raw, pointer, pretty(a.Hosts))
		}
	}
}

func TestMCPArgsURLVariantsAnywhere(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, raw, host string
		unresolved      bool
	}{
		{"leading space", " http://169.254.169.254/latest", "169.254.169.254", false},
		{"tab in scheme", "ht\ttp://169.254.169.254/latest", "169.254.169.254", false},
		{"newline in host", "http://169.254.169.\n254/latest", "169.254.169.254", false},
		{"opaque", "http:169.254.169.254/latest", "169.254.169.254", false},
		{"backslashes", `http:\169.254.169.254\latest`, "169.254.169.254", false},
		{"authority backslash", `http://169.254.169.254\@example.com/latest`, "169.254.169.254", false},
		{"controls and case", "\x00 HTTP://169.254.169.254/latest\r\n", "169.254.169.254", false},
		{"decimal IPv4", "http://2852039166/latest", "169.254.169.254", false},
		{"hexadecimal IPv4", "http://0xa9fea9fe/latest", "169.254.169.254", false},
		{"octal IPv4", "http://0251.0376.0251.0376/latest", "169.254.169.254", false},
		{"two-part IPv4", "http://169.254.43518/latest", "169.254.169.254", false},
		{"mixed IPv4", "http://0xa9.254.0251.254./latest", "169.254.169.254", false},
		{"invalid escape", "http://%zz/latest", unknownName, true},
		{"empty authority", "https://", unknownName, true},
		{"embedded control", "http://169.254.169.254/a\x00b", unknownName, true},
		{"one slash", "http:/169.254.169.254/latest", "169.254.169.254", false},
		{"decimal address", "http://2852039166/", "169.254.169.254", false},
		{"hexadecimal address", "http://0xA9FEA9FE/", "169.254.169.254", false},
		{"octal parts", "http://0251.0376.0251.0376/", "169.254.169.254", false},
		{"short address", "http://169.254.43518/", "169.254.169.254", false},
		{"IPv4-mapped address", "http://[::ffff:169.254.169.254]/", "169.254.169.254", false},
		{"number over 32 bits", "http://4294967296/", "4294967296", false},
		{"scp form with an IPv6 address", "git@[fd00::1]:acme/app", "[fd00::1]", true}, // "[" is a glob in a path
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := argRand(9)
			for depth := 1; depth <= maxArgDepth; depth++ {
				args, _ := argPlace(r, tc.raw, depth)
				a := normaliseArgs(t, fakeEnv(normVector{}), "mcp__fetch__fetch", args)
				if len(a.Hosts) != 1 || a.Hosts[0].Host != tc.host || a.Hosts[0].Source != "mcp_argument" || len(a.Paths) != 0 || a.PathsUnresolved != tc.unresolved {
					t.Fatalf("depth %d: hosts=%s paths=%s unresolved=%v; want host=%s unresolved=%v", depth, pretty(a.Hosts), pretty(a.Paths), a.PathsUnresolved, tc.host, tc.unresolved)
				}
			}
		})
	}
}

// A path-like string is evaluated wherever it falls in the walk, up to and including the last
// string the limit admits: the tree holds exactly maxArgStrings strings.
func TestMCPArgsPathAtStringLimitIsEvaluated(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	r := argRand(10)
	for i := range propIterations / 4 {
		word := pick(r, "~/.aws/credentials", "./notes/a.txt", "/etc/hosts")
		args, pointer := argPlace(r, word, 1+r.IntN(maxArgDepth))
		fill := make([]any, maxArgStrings-countStrings(args))
		for j := range fill {
			fill[j] = "qfiller"
		}
		args["!fill"] = fill // walked first: "!" sorts before every generated key
		a := normaliseArgs(t, env, "mcp__files__read_file", args)
		if a.PathsUnresolved || !slices.ContainsFunc(a.Paths, func(p schema.PathRef) bool { return p.ArgPointer == cut(pointer, maxPointerBytes) }) {
			t.Fatalf("%d: %q at %q: paths = %s, unresolved = %v", i, word, pointer, pretty(a.Paths), a.PathsUnresolved)
		}
	}
}

// A string argument that holds a JSON document is walked like the document itself: a path-like
// string inside it is evaluated, with the pointer continued into the document.
func TestMCPArgsPathInJSONStringIsEvaluated(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	r := argRand(11)
	for i := range propIterations / 4 {
		word := argPathWord(r)
		inner := 1 + r.IntN(maxArgDepth-1)
		doc, innerPointer := argPlace(r, word, inner)
		text, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		args, pointer := argPlace(r, string(text), 1+r.IntN(maxArgDepth-inner))
		a := normaliseArgs(t, env, "mcp__files__call", args)
		want := cut(pointer+innerPointer, maxPointerBytes)
		if a.PathsUnresolved || !slices.ContainsFunc(a.Paths, func(p schema.PathRef) bool { return p.ArgPointer == want }) {
			t.Fatalf("%d: %q at %q: paths = %s, unresolved = %v", i, word, want, pretty(a.Paths), a.PathsUnresolved)
		}
	}
}

// countStrings is the number of string values in v.
func countStrings(v any) int {
	n := 0
	switch t := v.(type) {
	case map[string]any:
		for _, c := range t {
			n += countStrings(c)
		}
	case []any:
		for _, c := range t {
			n += countStrings(c)
		}
	case string:
		n = 1
	}
	return n
}

// Beyond the limits nothing is silently dropped: a value deeper than the documented depth, a
// path-like string after the 256th string, and a path-like string longer than 4 KiB set
// paths_unresolved; a URL longer than 4 KiB still gives its host.
func TestMCPArgsBeyondLimitsFailClosed(t *testing.T) {
	t.Parallel()

	env := fakeEnv(normVector{})
	r := argRand(7)
	for i := range propIterations / 3 {
		deep, _ := argPlace(r, argPathWord(r), maxArgDepth+1+r.IntN(4))

		many, _ := argPlace(r, argPathWord(r), 1+r.IntN(maxArgDepth))
		fill := make([]any, maxArgStrings+1)
		for j := range fill {
			fill[j] = "qfiller"
		}
		many["!fill"] = fill // more strings than the limit, whatever the order of the walk

		long, _ := argPlace(r, "~/.aws/"+strings.Repeat("./", maxArgStringBytes/2)+"credentials", 1+r.IntN(maxArgDepth))

		for name, args := range map[string]map[string]any{"deep": deep, "many": many, "long": long} {
			if a := normaliseArgs(t, env, "mcp__files__read_file", args); !a.PathsUnresolved {
				t.Fatalf("%d %s: paths_unresolved is false; paths = %s", i, name, pretty(a.Paths))
			}
		}

		raw := "http://169.254.169.254/" + strings.Repeat("a", maxArgStringBytes)
		args, _ := argPlace(r, raw, 1+r.IntN(maxArgDepth))
		a := normaliseArgs(t, env, "mcp__fetch__fetch", args)
		if !slices.ContainsFunc(a.Hosts, func(h schema.HostRef) bool { return h.Host == "169.254.169.254" }) {
			t.Fatalf("%d: a long URL gave hosts %s", i, pretty(a.Hosts))
		}
	}
}

// The generator itself: the pointer it returns names the value it placed.
func TestMCPArgsGenerator(t *testing.T) {
	t.Parallel()

	r := argRand(8)
	for range 50 {
		depth := 1 + r.IntN(12)
		args, pointer := argPlace(r, "MARK", depth)
		doc, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(doc, &v); err != nil {
			t.Fatal(err)
		}
		tokens := strings.Split(pointer, "/")[1:]
		if len(tokens) != depth {
			t.Fatalf("pointer %q has %d tokens, want %d", pointer, len(tokens), depth)
		}
		unescape := strings.NewReplacer("~1", "/", "~0", "~")
		for _, tok := range tokens {
			switch c := v.(type) {
			case map[string]any:
				v = c[unescape.Replace(tok)]
			case []any:
				n, _ := strconv.Atoi(tok)
				v = c[n]
			}
		}
		if v != "MARK" {
			t.Fatalf("pointer %q names %v", pointer, v)
		}
	}
}
