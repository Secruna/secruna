// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package parse

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/secruna/secruna/internal/scan/model"
	"github.com/secruna/secruna/tools/repo-checks/fuzzlist/fuzzbound"
)

const (
	claudePath = "~/.claude.json"
	// discardMarker starts every string value and every member name of the
	// discard fixture that the reader must drop. Only TestClaudeJSONDiscards
	// uses it.
	discardMarker = "ZQXDISCARD"
	// keptSentinel is a kept value of the discard fixture. It proves that the
	// heap snapshot sees a string the result retains.
	keptSentinel = "kept-sentinel-launcher"
	invalidJSON  = "file is not valid JSON"
	// heapChildArg marks the copy of the test binary that takes heap snapshots.
	heapChildArg = "heap-snapshot-child"
)

// syntheticToken assembles a credential-shaped test value from parts, so that
// the repository and the test binary hold no contiguous credential.
func syntheticToken() string {
	return strings.Join([]string{"sk-", "ant-", "Zq7wXe4rTy1uIo9p", "As3dFg6hJk2lMn5bVc8xQw"}, "")
}

func readClaude(t *testing.T, src string) (*Restricted, []Diagnostic) {
	t.Helper()
	return ClaudeJSON(context.Background(), Input{Path: claudePath, Data: []byte(src)})
}

// TestClaudeJSONKeptValuesOwnStorage models a token backed by a larger buffer.
// Keeping its text must not keep the discarded suffix of that buffer alive.
func TestClaudeJSONKeptValuesOwnStorage(t *testing.T) {
	t.Parallel()
	for _, kind := range []Kind{KindString, KindNumber} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			t.Parallel()
			backing := strings.Join([]string{"12345", discardMarker}, "")
			value := backing[:5]
			var tok json.Token = value
			if kind == KindNumber {
				tok = json.Number(value)
			}
			p := &jsoncParser{pos: positioner{data: []byte(value), line: 1, col: 1}}
			r := &allowReader{p: p}
			n, err := r.read(&allowRule{keep: true}, tok, 0, len(value), "/kept", 1)
			if err != nil {
				t.Fatal(err)
			}
			got := n.String
			if kind == KindNumber {
				got = n.Number
			}
			if n.Kind != kind || got != value {
				t.Fatal("kept token changed kind or text")
			}
			if reflect.ValueOf(got).Pointer() == reflect.ValueOf(value).Pointer() {
				t.Error("kept token shares storage with discarded bytes")
			}
			runtime.KeepAlive(backing)
		})
	}
}

// restrictedText returns every string that a result and its diagnostics hold.
func restrictedText(res *Restricted, diags []Diagnostic) string {
	var b strings.Builder
	var walk func(n *Node)
	walk = func(n *Node) {
		if n == nil {
			return
		}
		fmt.Fprintln(&b, n.Pointer, n.String, n.Number)
		for _, m := range n.Members {
			fmt.Fprintln(&b, m.Name)
			walk(m.Value)
		}
		for _, e := range n.Elements {
			walk(e)
		}
	}
	if res != nil {
		walk(res.Tree.Root)
		for ptr, o := range res.Outcomes {
			fmt.Fprintf(&b, "%s %+v\n", ptr, o)
		}
	}
	for _, d := range diags {
		fmt.Fprintf(&b, "%+v\n", d)
	}
	return b.String()
}

func keptNames(n *Node) []string {
	names := make([]string, 0, len(n.Members))
	for _, m := range n.Members {
		names = append(names, m.Name)
	}
	return names
}

// checkRestricted checks the shape every ClaudeJSON result has: the file is
// marked privacy-restricted, only allow-listed member names are in the tree,
// and every env and headers value is an outcome and not the value.
func checkRestricted(t *testing.T, res *Restricted) {
	t.Helper()
	if !res.PrivacyRestricted || res.Tree == nil || res.Tree.Root == nil {
		t.Fatalf("privacy_restricted %v, tree %v: want true and a root", res.PrivacyRestricted, res.Tree)
	}
	only := func(n *Node, allowed ...string) {
		for _, name := range keptNames(n) {
			if !strings.Contains("\x00"+strings.Join(allowed, "\x00")+"\x00", "\x00"+name+"\x00") {
				t.Fatalf("%q holds the member %q, which is not allow-listed", n.Pointer, name)
			}
		}
	}
	servers := func(n *Node) {
		if n == nil {
			return
		}
		for _, entry := range n.Members {
			only(entry.Value, "type", "command", "args", "url", "cwd", "env", "headers")
			for _, name := range []string{"env", "headers"} {
				checked := entry.Value.Get(name)
				for _, m := range membersOf(checked) {
					// A repeated name shares one pointer. Its outcome is the most
					// severe of all its values (a later plain value never hides an
					// earlier secret), and the last node shows that outcome.
					o, ok := res.Outcomes[m.Value.Pointer]
					last := checked.Get(m.Name)
					own := outcomeFormKind(m.Value.String)
					if !ok || m.Value.Kind != KindString || own == "" || outcomeFormKind(last.String) != o.Kind ||
						outcomeRank(o.Kind) < outcomeRank(own) {
						t.Fatalf("%q is %v %q with outcome %+v (present %v), want the redacted form of an outcome",
							m.Value.Pointer, m.Value.Kind, m.Value.String, o, ok)
					}
				}
			}
		}
	}
	root := res.Tree.Root
	only(root, "mcpServers", "projects")
	servers(root.Get("mcpServers"))
	for _, project := range membersOf(root.Get("projects")) {
		only(project.Value, "mcpServers", "hasTrustDialogAccepted")
		servers(project.Value.Get("mcpServers"))
	}
}

// outcomeFormKind returns the outcome kind whose redacted form s is, and ""
// when s is not such a form.
func outcomeFormKind(s string) OutcomeKind {
	switch s {
	case "<unknown>":
		return OutcomeUnknown
	case "<reference>":
		return OutcomeReference
	case "<not_secret>":
		return OutcomeNotSecret
	}
	if strings.HasPrefix(s, "<secret:") && strings.HasSuffix(s, ">") {
		return OutcomeSecret
	}
	return ""
}

// outcomeRank is the expected order of severity of the outcomes, written out
// here and not taken from the reader: secret above unknown above not_secret
// above reference.
func outcomeRank(k OutcomeKind) int {
	return slices.Index([]OutcomeKind{OutcomeReference, OutcomeNotSecret, OutcomeUnknown, OutcomeSecret}, k)
}

// membersOf returns the members of an object node and nil for anything else.
func membersOf(n *Node) []Member {
	if n == nil {
		return nil
	}
	return n.Members
}

// inHeapChild reports whether the test runs in the child process that takes
// heap snapshots. In the parent it runs the calling test alone in such a child
// and fails unless that run passed. The child's runtime overwrites every object
// it frees (GODEBUG=clobberfree=1). Without that, the allocator hands recycled
// memory to a new string uncleared, so the unused tail of a live string's slot
// still shows bytes of freed input, and a raw dump cannot tell those from a
// retained value. The child also runs with GOGC=off and GOMEMLIMIT=off, so
// that no collection runs while the fixture is built and parsed: memory is
// recycled only by the explicit collections of heapSnapshot, which clobber
// every freed object, and nothing kept by the reader can land in a slot or a
// page that still holds freed input or an old stack (seen on linux/amd64).
// Stack shrinking is disabled so that the parked fixture workers keep their
// backing stacks reserved until cleanup, even across these collections.
// efence=-1 also prevents reuse of stacks retired during growth: parking only
// reserves the worker's current stack. The pinned runtime's stack allocator
// tests efence != 0; its heap sweeper tests efence > 0. The negative value thus
// reserves retired stack addresses without enabling heap-span faulting, which
// conflicts with clobberfree on repeated collections. No live data is excluded.
// Disable asynchronous preemption too: the pinned runtime keeps SIMD register
// copies in p.xRegs.scratch, a live scheduler object. Searches and copies can
// leave fixture bytes there after the worker returns, independently of parser
// retention. Cooperative scheduling and all heap assertions remain enabled.
func inHeapChild(t *testing.T) bool {
	t.Helper()
	if slices.Contains(flag.Args(), heapChildArg) {
		return true
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("find the test binary: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), self, "-test.run=^"+t.Name()+"$", "-test.v", heapChildArg)
	cmd.Env = append(cmd.Environ(), "GODEBUG=clobberfree=1,gcshrinkstackoff=1,efence=-1,asyncpreemptoff=1", "GOGC=off", "GOMEMLIMIT=off")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
		t.Fatalf("the heap-snapshot run of %s did not pass: %v\n%s", t.Name(), err, out)
	}
	t.Logf("heap-snapshot run:\n%s", out)
	return false
}

// heapSnapshot returns a dump of every live heap object. The dump file is
// opened first; then two collections and debug.FreeOSMemory (a third
// collection that also returns free pages to the system) run, so that garbage
// and the contents of sync.Pool caches are gone, and nothing is allocated
// between the last collection and the dump.
func heapSnapshot(t *testing.T) []byte {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "heap"))
	if err != nil {
		t.Fatalf("create heap dump: %v", err)
	}
	fd := f.Fd()
	runtime.GC()
	runtime.GC()
	debug.FreeOSMemory()
	debug.WriteHeapDump(fd)
	if err := f.Close(); err != nil {
		t.Fatalf("close heap dump: %v", err)
	}
	dump, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatalf("read heap dump: %v", err)
	}
	return dump
}

// offStack runs f on a separate goroutine and waits for f to return. The worker
// then parks until test cleanup: exiting earlier would let another goroutine
// reuse its stack. Heap dumps include dead slots of live frames, so that reuse
// can make discarded fixture bytes look retained. Only the worker's small
// waiting frame is live at the snapshot; f's frames have already unwound.
func offStack(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	release := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		f()
		f = nil
		close(done)
		<-release
	}()
	t.Cleanup(func() {
		close(release)
		<-exited
	})
	<-done
}

// TestHeapFixtureStackLifetime keeps the fixture worker reserved until cleanup:
// recycling it can expose stale fixture bytes in an unrelated live stack.
func TestHeapFixtureStackLifetime(t *testing.T) {
	completed := false
	offStack(t, func() { completed = true })
	if !completed {
		t.Fatal("fixture callback has not returned")
	}
	runtime.GC()
	n, _ := runtime.GoroutineProfile(nil)
	stacks := make([]runtime.StackRecord, n+16)
	n, ok := runtime.GoroutineProfile(stacks)
	if !ok {
		t.Fatal("goroutine profile buffer is too small")
	}
	for _, stack := range stacks[:n] {
		frames := runtime.CallersFrames(stack.Stack())
		for {
			frame, more := frames.Next()
			if strings.HasSuffix(frame.Function, ".offStack.func1") {
				return
			}
			if !more {
				break
			}
		}
	}
	t.Fatal("fixture worker exited before the heap snapshot; its stack can be reused")
}

// TestHeapFixtureRetiredStacks covers stacks released by growth while the
// fixture worker is still alive. Reusing them can put stale fixture bytes in
// live frames, even when shrinking is disabled and the worker stays parked.
func TestHeapFixtureRetiredStacks(t *testing.T) {
	if !inHeapChild(t) {
		return
	}
	runtime.GOMAXPROCS(1) // Make reuse through the per-P stack cache deterministic.
	seen := map[uintptr]bool{}
	for range 8 {
		var before, after uintptr
		offStack(t, func() {
			var frame [1024]byte
			before = uintptr(unsafe.Pointer(&frame[0])) //nolint:gosec // G103 audit: numeric address for equality only; never converted back or dereferenced.
			growFixtureStack(32)
			after = uintptr(unsafe.Pointer(&frame[0])) //nolint:gosec // G103 audit: numeric address for equality only; never converted back or dereferenced.
			runtime.KeepAlive(&frame)
		})
		if before == after {
			t.Fatal("probe did not grow the fixture stack")
		}
		if seen[before] {
			t.Fatal("a retired fixture stack was reused while its worker remained parked")
		}
		seen[before] = true
	}
}

//go:noinline
func growFixtureStack(depth int) {
	var frame [1024]byte
	if depth > 0 {
		growFixtureStack(depth - 1)
	}
	runtime.KeepAlive(&frame)
}

// dumpHas reports whether a heap dump holds s. It takes a string and copies the
// dump, so that the needle is never converted to bytes in a stack buffer of a
// test frame, which the next dump would write out.
func dumpHas(dump []byte, s string) bool { return strings.Contains(string(dump), s) }

// TestHeapSnapshotDiscardsScratch checks the snapshot harness without a parser.
// Repeated searches can leave copies of the needle in saved SIMD registers;
// those runtime scratch buffers must not masquerade as retained parser input.
func TestHeapSnapshotDiscardsScratch(t *testing.T) {
	if !inHeapChild(t) {
		return
	}
	offStack(t, func() {
		text := strings.Repeat("_", 8) + discardMarker + strings.Repeat("_", 15)
		for range 10_000_000 {
			if strings.Index(text, discardMarker) != 8 {
				t.Error("fixture search did not find its marker")
				return
			}
		}
	})
	if dumpHas(heapSnapshot(t), discardMarker) {
		t.Error("the snapshot retains search scratch after its worker returned")
	}
}

// discardFixture builds a ~/.claude.json of more than 2 MiB in which every
// string value and every member name outside the kept keys carries a unique
// marker; a discarded name is the marker followed by the realistic name. The
// names that are kept (the allow-listed keys, server names, project paths and
// env and headers key names) and the kept values carry none. It returns the
// file and the number of markers.
func discardFixture() ([]byte, int) {
	var b bytes.Buffer
	n := 0
	m := func() string {
		n++
		return fmt.Sprintf("%s%07d", discardMarker, n)
	}
	name := func(s string) string { return m() + "-" + s }
	b.WriteString("{\n")
	fmt.Fprintf(&b, ` %q: %q, %q: {%q: %q, %q: {%q: [%q, {%q: %q}]}},`+"\n",
		name("userID"), m(), name("oauthAccount"), name("emailAddress"), m(), m(), name("deep"), m(), name("k"), m())
	fmt.Fprintf(&b, ` "mcpServers": {"kept": {"type": "stdio", "command": %q, "args": ["-y", "pkg"], "cwd": "/w", `+
		`"url": "https://mcp.example.com/x", %q: %q, %q: {%q: %q}, `+
		`"env": {"PLAIN": %q, "REF": "${%s}"}, "headers": {"X-Trace": %q}}},`+"\n",
		keptSentinel, name("description"), m(), name("oauth"), name("clientSecret"), m(), m(), m(), m())
	b.WriteString(` "projects": {` + "\n")
	for i := 0; b.Len() < 2<<20; i++ {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, `  "/home/alice/p%d": {%q: [{%q: %q, %q: {%q: %q}}], %q: %q, `+
			`"hasTrustDialogAccepted": true, "mcpServers": {"s": {"command": "npx", %q: %q, "env": {"K": %q}}}, `+
			`%q: [%q]}`,
			i, name("history"), name("display"), m()+strings.Repeat(" lorem ipsum", 30), name("pastedContents"), m(), m(),
			name("lastSessionId"), m(), name("notes"), m(), m(), name("allowedTools"), m())
	}
	b.WriteString("\n },\n")
	fmt.Fprintf(&b, ` %q: %q, %q: %q`+"\n}\n", name("cachedChangelog"), m(), m(), m())
	return b.Bytes(), n
}

// TestDiscardFixtureMarksEveryDiscardedString checks the fixture itself: with
// the kept names and values blanked out, every string token (member name or
// value) of the file holds the marker.
func TestDiscardFixtureMarksEveryDiscardedString(t *testing.T) {
	t.Parallel()
	data, _ := discardFixture()
	kept := map[string]bool{
		"mcpServers": true, "projects": true, "hasTrustDialogAccepted": true, "kept": true, "s": true,
		"type": true, "command": true, "args": true, "url": true, "cwd": true, "env": true, "headers": true,
		"stdio": true, keptSentinel: true, "-y": true, "pkg": true, "/w": true, "https://mcp.example.com/x": true,
		"npx": true, "PLAIN": true, "REF": true, "X-Trace": true, "K": true,
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	strs := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		s, ok := tok.(string)
		if !ok {
			continue
		}
		strs++
		if !kept[s] && !strings.HasPrefix(s, "/home/alice/p") && !strings.HasPrefix(s, "${"+discardMarker) &&
			!strings.HasPrefix(s, discardMarker) {
			t.Errorf("discarded string %q carries no marker", s)
		}
	}
	if strs < 10_000 {
		t.Fatalf("read %d strings, want the whole fixture", strs)
	}
}

// TestClaudeJSONDiscards is acceptance criterion 1 (NFR-1.4): no discarded
// value is in the returned tree, in an outcome, in a diagnostic, or in a heap
// snapshot taken after parsing. It runs alone in a child process (inHeapChild),
// so that no other test holds data on the heap when the snapshot is taken.
func TestClaudeJSONDiscards(t *testing.T) {
	if !inHeapChild(t) {
		return
	}
	ctx := context.Background()
	var (
		res             *Restricted
		diags, cutDiags []Diagnostic
		size, markers   int
	)
	offStack(t, func() {
		data, n := discardFixture()
		size, markers = len(data), n
		res, diags = ClaudeJSON(ctx, Input{Path: claudePath, Data: data})
		_, cutDiags = ClaudeJSON(ctx, Input{Path: claudePath, Data: data[:len(data)*2/3]})
	})
	if size < 2<<20 || markers < 10_000 {
		t.Fatalf("fixture has %d bytes and %d markers, want at least 2 MiB and 10000 markers", size, markers)
	}
	if res == nil || len(diags) != 0 {
		t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
	}
	checkRestricted(t, res)
	if n := mustLookup(t, res.Tree, "/mcpServers/kept/command"); n.String != keptSentinel {
		t.Errorf("kept command = %q, want %q", n.String, keptSentinel)
	}
	if got := len(membersOf(res.Tree.Root.Get("projects"))); got < 1000 {
		t.Errorf("%d projects kept, want at least 1000", got)
	}
	for ptr, want := range map[string]OutcomeKind{
		"/mcpServers/kept/env/PLAIN":                     OutcomeNotSecret,
		"/mcpServers/kept/env/REF":                       OutcomeReference,
		"/mcpServers/kept/headers/X-Trace":               OutcomeNotSecret,
		"/projects/~1home~1alice~1p7/mcpServers/s/env/K": OutcomeNotSecret,
	} {
		if got := res.Outcomes[ptr]; got.Kind != want {
			t.Errorf("outcome of %s = %q, want %q", ptr, got.Kind, want)
		}
	}
	if len(cutDiags) != 1 || cutDiags[0].Code != CodeParseError {
		t.Errorf("truncated fixture: diagnostics %v, want one parse_error", codes(cutDiags))
	}
	if strings.Contains(restrictedText(res, append(diags, cutDiags...)), discardMarker) {
		t.Error("a discarded value is in the tree, an outcome or a diagnostic")
	}

	dump := heapSnapshot(t)
	if dumpHas(dump, discardMarker) {
		t.Error("a discarded value is retained on the heap after parsing")
	}
	if !dumpHas(dump, keptSentinel) {
		t.Error("the heap snapshot does not hold a kept value, so it cannot show that a discarded one is gone")
	}
	runtime.KeepAlive(res)

	// Control: a parser that keeps everything leaves the markers on the heap,
	// and the same snapshot finds them.
	var full *Tree
	offStack(t, func() {
		data, _ := discardFixture()
		full, _ = JSONC(ctx, Input{Path: claudePath, Data: data})
	})
	if full == nil {
		t.Fatal("the fixture is not valid JSON")
	}
	if !dumpHas(heapSnapshot(t), discardMarker) {
		t.Error("the heap snapshot does not find the values that a full parse retains")
	}
	runtime.KeepAlive(full)
}

// TestClaudeJSONKeptKeyPositions is acceptance criterion 2: the three kept
// keys have the right positions in a file with 500 projects. The expected
// positions are computed from the text of each line, not by a parser.
func TestClaudeJSONKeptKeyPositions(t *testing.T) {
	t.Parallel()
	const projects = 500

	type want struct {
		parent, name         string
		nameStart, nameEnd   Position
		valueStart, valueEnd Position
	}
	var (
		wants []want
		lines []string
	)
	// member records the positions of a member of the line about to be added;
	// its value ends where the text until begins.
	member := func(parent, name, line, until string) {
		no := len(lines) + 1
		at := func(i int) Position { return Position{Line: no, Column: utf8.RuneCountInString(line[:i]) + 1} }
		i := strings.Index(line, `"`+name+`":`)
		j := i + len(name) + 2
		k := j + strings.Index(line[j:], until)
		wants = append(wants, want{parent, name, at(i), at(j), at(j + 2), at(k)})
	}
	path := func(i int) string {
		if i%5 == 0 {
			return fmt.Sprintf("/home/alice/проект%d", i) // columns count code points, not bytes
		}
		return fmt.Sprintf("/home/alice/p%d", i)
	}
	lines = append(lines, `{`, `  "userID": "u-1", "numStartups": 7,`)
	top := `  "mcpServers": {"top": {"command": "npx", "args": ["-y", "pkg"]}}, "theme": "dark",`
	member("", "mcpServers", top, `, "theme"`)
	lines = append(lines, top, `  "projects": {`)
	for i := range projects {
		line := fmt.Sprintf(`    %q: {"history": [%q], "hasTrustDialogAccepted": %t, "mcpServers": {"s%d": {"command": "c%d"}}, "last": %d}`,
			path(i), strings.Repeat("h", i%7), i%2 == 0, i, i, i)
		parent := "/projects/" + pointerToken(path(i))
		member(parent, "hasTrustDialogAccepted", line, `, "mcpServers"`)
		member(parent, "mcpServers", line, `, "last"`)
		if i < projects-1 {
			line += ","
		}
		lines = append(lines, line)
	}
	lines = append(lines, `  }`, `}`)

	res, diags := readClaude(t, strings.Join(lines, "\n")+"\n")
	if res == nil || len(diags) != 0 {
		t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
	}
	checkRestricted(t, res)
	if len(wants) != 1+2*projects {
		t.Fatalf("%d expected members, want %d", len(wants), 1+2*projects)
	}
	for _, w := range wants {
		var m *Member
		parent := mustLookup(t, res.Tree, w.parent)
		for i := range parent.Members {
			if parent.Members[i].Name == w.name {
				m = &parent.Members[i]
			}
		}
		if m == nil {
			t.Errorf("%s has no member %s", w.parent, w.name)
			continue
		}
		if got := (want{w.parent, w.name, m.NameStart, m.NameEnd, m.Value.Start, m.Value.End}); got != w {
			t.Errorf("positions %+v, want %+v", got, w)
		}
	}
	for i := range projects {
		p := mustLookup(t, res.Tree, "/projects/"+pointerToken(path(i)))
		if got := strings.Join(keptNames(p), ","); got != "hasTrustDialogAccepted,mcpServers" {
			t.Errorf("project %d keeps %s, want hasTrustDialogAccepted,mcpServers", i, got)
		}
		if n := p.Get("hasTrustDialogAccepted"); n.Kind != KindBool || n.Bool != (i%2 == 0) {
			t.Errorf("project %d: hasTrustDialogAccepted = %v %v, want %v", i, n.Kind, n.Bool, i%2 == 0)
		}
		ptr := fmt.Sprintf("%s/mcpServers/s%d/command", p.Pointer, i)
		if n := mustLookup(t, res.Tree, ptr); n.String != fmt.Sprintf("c%d", i) {
			t.Errorf("%s = %q, want c%d", ptr, n.String, i)
		}
	}
}

// TestClaudeJSONEnvSecret is acceptance criterion 3 (FR-1.8): a literal token
// in env or headers becomes the outcome "secret" with its summary, and its
// bytes are in neither the result nor the heap. It runs alone in a child
// process (inHeapChild), for the heap snapshot.
func TestClaudeJSONEnvSecret(t *testing.T) {
	if !inHeapChild(t) {
		return
	}
	var (
		res   *Restricted
		diags []Diagnostic
	)
	offStack(t, func() {
		tok := syntheticToken()
		res, diags = readClaude(t, `{"mcpServers": {"srv": {"command": "npx",
  "env": {"ANTHROPIC_API_KEY": "`+tok+`", "REGION": "eu-west-1", "TOKEN": "${API_TOKEN}"},
  "headers": {"Authorization": "Bearer `+tok+`"}}}}`)
	})
	if res == nil || len(diags) != 0 {
		t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
	}
	checkRestricted(t, res)
	// The summary of the 45-character token, computed outside Go. The token is
	// longer than 32 bytes, so that no conversion copies it into a stack buffer
	// that the heap dump would write out with a live frame.
	want := model.SecretSummary{Pattern: "anthropic_key", Prefix4: "sk-a", Length: 45, SHA256Prefix: "f09a1288"}
	secret := Outcome{Kind: OutcomeSecret, Summary: want}
	for ptr, wantOutcome := range map[string]Outcome{
		"/mcpServers/srv/env/ANTHROPIC_API_KEY": secret,
		"/mcpServers/srv/headers/Authorization": secret,
		"/mcpServers/srv/env/REGION":            {Kind: OutcomeNotSecret},
		"/mcpServers/srv/env/TOKEN":             {Kind: OutcomeReference},
	} {
		if got, ok := res.Outcomes[ptr]; !ok || got != wantOutcome {
			t.Errorf("outcome of %s = %+v (present %v), want %+v", ptr, got, ok, wantOutcome)
		}
	}
	key := mustLookup(t, res.Tree, "/mcpServers/srv/env/ANTHROPIC_API_KEY")
	if key.Kind != KindString || key.String != "<secret:anthropic_key>" {
		t.Errorf("env value node = %v %q, want the string <secret:anthropic_key>", key.Kind, key.String)
	}
	if got, wantPos := key.Start, (Position{Line: 2, Column: 32}); got != wantPos {
		t.Errorf("env value starts at %+v, want %+v", got, wantPos)
	}
	func() {
		if strings.Contains(restrictedText(res, diags), syntheticToken()[11:]) {
			t.Error("the token is in the tree, an outcome or a diagnostic")
		}
	}()
	dump := heapSnapshot(t)
	tail := syntheticToken()[11:] // built after the snapshot; spans two literals of the binary
	if dumpHas(dump, tail) {
		t.Error("the bytes of the token are retained on the heap after parsing")
	}
	if !dumpHas(dump, "<secret:anthropic_key>") {
		t.Error("the heap snapshot does not hold the redacted form, so it cannot show that the token is gone")
	}
	runtime.KeepAlive(res)
}

// TestClaudeJSONDuplicateCheckedKey belongs to acceptance criterion 3: a
// repeated env or headers name keeps the most severe outcome of its values,
// so that a later plain value never turns a literal token into not_secret.
func TestClaudeJSONDuplicateCheckedKey(t *testing.T) {
	t.Parallel()
	tok := syntheticToken()
	secret := Outcome{Kind: OutcomeSecret, Summary: model.SecretSummary{Pattern: "anthropic_key", Prefix4: "sk-a", Length: 45, SHA256Prefix: "f09a1288"}}
	const name = `"ANTHROPIC_API_KEY": `
	tests := []struct {
		name, members string
		want          Outcome
	}{
		{"secret then plain", name + `"` + tok + `", ` + name + `"plain"`, secret},
		{"plain then secret", name + `"plain", ` + name + `"` + tok + `"`, secret},
		{"secret then reference", name + `"` + tok + `", ` + name + `"${API_KEY}"`, secret},
		{"secret then not a string", name + `"` + tok + `", ` + name + `5`, secret},
		{"not a string then plain", name + `["x"], ` + name + `"plain"`, Outcome{Kind: OutcomeUnknown}},
		{"reference then plain", name + `"${API_KEY}", ` + name + `"plain"`, Outcome{Kind: OutcomeNotSecret}},
		{"plain then reference", name + `"plain", ` + name + `"${API_KEY}"`, Outcome{Kind: OutcomeNotSecret}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, field := range []string{"env", "headers"} {
				res, diags := readClaude(t, `{"mcpServers": {"srv": {"`+field+`": {`+tc.members+`}}}}`)
				if res == nil || len(diags) != 1 || diags[0].Code != CodeDuplicateKey {
					t.Fatalf("%s: result %v, diagnostics %v: want a result and one duplicate_key", field, res, codes(diags))
				}
				ptr := "/mcpServers/srv/" + field + "/ANTHROPIC_API_KEY"
				if got := res.Outcomes[ptr]; got != tc.want {
					t.Errorf("outcome of %s = %+v, want %+v", ptr, got, tc.want)
				}
				if n := mustLookup(t, res.Tree, ptr); outcomeFormKind(n.String) != tc.want.Kind {
					t.Errorf("%s = %q, want the form of %s", ptr, n.String, tc.want.Kind)
				}
				checkRestricted(t, res)
				if strings.Contains(restrictedText(res, diags), tok[11:]) {
					t.Errorf("%s: the token is in the tree, an outcome or a diagnostic", field)
				}
			}
		})
	}
}

// TestClaudeJSONParseErrorHasPositionOnly is acceptance criterion 4 (FR-1.4):
// a truncated or malformed file yields no result and one parse_error with
// line and column, a fixed message and no key.
func TestClaudeJSONParseErrorHasPositionOnly(t *testing.T) {
	t.Parallel()
	end := func(src string) Position {
		last := strings.LastIndexByte(src, '\n') + 1
		return Position{Line: strings.Count(src, "\n") + 1, Column: utf8.RuneCountInString(src[last:]) + 1}
	}
	tests := []struct {
		name, src string
		want      func(src string) Position
	}{
		{"truncated in a kept object", "{\n  \"userID\": \"alice-account\",\n  \"mcpServers\": {\"srv\": {\"command\": \"npx\"", end},
		{"truncated in a discarded string", "{\n  \"userID\": \"alice-acc", end},
		{"truncated in a discarded object", "{\"oauthAccount\": {\"emailAddress\": \"alice@example.com\",\n \"é\": [1,", end},
		{"truncated in an env value", "{\"mcpServers\": {\"srv\": {\"env\": {\"API_KEY\": \"alice-val", end},
		{"truncated after the root opens", "{", end},
		{"empty", "", end},
		// The column is the one the JSONC token reader gives: the first bad
		// character (encoding/json reports the offset just past it; the reader
		// steps back onto it).
		{"malformed discarded literal", "{\n \"userID\": alice}", func(string) Position { return Position{Line: 2, Column: 12} }},
		{"data after the document", "{\"userID\": \"alice\"}\n{\"mcpServers\": {}}", func(string) Position { return Position{Line: 2, Column: 1} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, diags := readClaude(t, tc.src)
			if res != nil || len(diags) != 1 {
				t.Fatalf("result %v, diagnostics %v: want no result and one diagnostic", res, codes(diags))
			}
			d, pos := diags[0], tc.want(tc.src)
			want := Diagnostic{Code: CodeParseError, Class: ClassError, Path: claudePath, Line: pos.Line, Column: pos.Column, Message: invalidJSON}
			if d != want {
				t.Errorf("diagnostic %+v, want %+v", d, want)
			}
			for _, excerpt := range []string{"alice", "npx", "srv", "userID"} {
				if strings.Contains(fmt.Sprintf("%+v", d), excerpt) {
					t.Errorf("the diagnostic holds the excerpt %q: %+v", excerpt, d)
				}
			}
		})
	}
}

// TestClaudeJSONUnexpectedShapes: a kept key with a value of the wrong type
// keeps the type and nothing of the content, and an env value that is not a
// string has the outcome unknown, never not_secret.
func TestClaudeJSONUnexpectedShapes(t *testing.T) {
	t.Parallel()
	res, diags := readClaude(t, `{"mcpServers": "dropped-a", "projects": ["dropped-b", {"mcpServers": {"dropped-c": {}}}],
 "other": {"mcpServers": {"dropped-d": {"command": "dropped-e"}}}}`)
	if res == nil || len(diags) != 0 {
		t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
	}
	checkRestricted(t, res)
	if n := mustLookup(t, res.Tree, "/mcpServers"); n.Kind != KindString || n.String != "" {
		t.Errorf("/mcpServers = %v %q, want a string node without text", n.Kind, n.String)
	}
	if n := mustLookup(t, res.Tree, "/projects"); n.Kind != KindArray || len(n.Elements) != 0 || n.End != (Position{Line: 1, Column: 89}) {
		t.Errorf("/projects = %v with %d elements ending at %+v, want an empty array ending at 1:89", n.Kind, len(n.Elements), n.End)
	}
	if text := restrictedText(res, diags); strings.Contains(text, "dropped") || strings.Contains(text, "other") {
		t.Errorf("discarded content is kept: %s", text)
	}

	res, diags = readClaude(t, `{"mcpServers": {"srv": {"command": "npx", "command": "uvx", "headers": "dropped-f",
 "env": {"A": ["dropped-g"], "B": 5, "C": null, "D": {"dropped-h": true}, "E": "`+strings.Repeat("x", MaxRegexInputBytes+1)+`"}}}}`)
	if res == nil {
		t.Fatalf("no result: %v", codes(diags))
	}
	checkRestricted(t, res)
	if got := codes(diags); len(got) != 1 || got[0] != CodeDuplicateKey || diags[0].Key != "/mcpServers/srv/command" {
		t.Errorf("diagnostics %+v, want one duplicate_key at /mcpServers/srv/command", diags)
	}
	if n := mustLookup(t, res.Tree, "/mcpServers/srv/command"); n.String != "uvx" {
		t.Errorf("duplicate command = %q, want the last one, uvx", n.String)
	}
	for _, name := range []string{"A", "B", "C", "D", "E"} {
		if got, ok := res.Outcomes["/mcpServers/srv/env/"+name]; !ok || got.Kind != OutcomeUnknown {
			t.Errorf("outcome of env %s = %q (present %v), want unknown", name, got.Kind, ok)
		}
	}
	if n := mustLookup(t, res.Tree, "/mcpServers/srv/env/E"); n.String != "<unknown>" {
		t.Errorf("env E = %q, want <unknown>", n.String[:min(len(n.String), 20)])
	}
	if text := restrictedText(res, diags); strings.Contains(text, "dropped") {
		t.Error("discarded content is kept")
	}
}

// TestClaudeJSONCheckedContainerNotObject: an env or headers value that is
// not an object is discarded, and its pointer gets the outcome unknown, so
// that a literal credential in it still leaves a trace (fail closed).
func TestClaudeJSONCheckedContainerNotObject(t *testing.T) {
	t.Parallel()
	tok := syntheticToken()
	for _, field := range []string{"env", "headers"} {
		for _, value := range []string{`"Bearer ` + tok + `"`, `["` + tok + `"]`, `5`, `null`, `true`} {
			t.Run(field+" "+value[:1], func(t *testing.T) {
				t.Parallel()
				res, diags := readClaude(t, `{"mcpServers": {"srv": {"command": "npx", "`+field+`": `+value+`}}}`)
				if res == nil || len(diags) != 0 {
					t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
				}
				checkRestricted(t, res)
				ptr := "/mcpServers/srv/" + field
				if got, ok := res.Outcomes[ptr]; !ok || got != (Outcome{Kind: OutcomeUnknown}) {
					t.Errorf("outcome of %s = %+v (present %v), want unknown", ptr, got, ok)
				}
				if n := mustLookup(t, res.Tree, ptr); n.String != "" || len(n.Elements) != 0 {
					t.Errorf("%s keeps content: %q, %d elements", ptr, n.String, len(n.Elements))
				}
				if strings.Contains(restrictedText(res, diags), tok[11:]) {
					t.Error("the token is in the tree, an outcome or a diagnostic")
				}
			})
		}
	}
}

// TestAllowListFallbackDiagnosticHasPosition: an error of the reader that is
// not a *failure still yields a parse_error with the line and column the
// decoder reached and the fixed message, never line and column 0.
func TestAllowListFallbackDiagnosticHasPosition(t *testing.T) {
	t.Parallel()
	data := []byte("{\n  \"userID\": \"alice\",\n  \"x\": 1}")
	p := &jsoncParser{ctx: context.Background(), at: Location{Path: claudePath}, data: data, pos: positioner{data: data, line: 1, col: 1}}
	p.dec = json.NewDecoder(bytes.NewReader(data))
	for range 4 { // {, "userID", "alice", "x"
		if _, _, _, err := p.next(); err != nil {
			t.Fatal(err)
		}
	}
	got := replacedBy(p, fmt.Errorf("not a failure: %s", "alice"))
	want := Diagnostic{Code: CodeParseError, Class: ClassError, Path: claudePath, Line: 3, Column: 6, Message: invalidJSON}
	if got != want {
		t.Errorf("diagnostic %+v, want %+v", got, want)
	}
	f := p.fail(CodeParseTimeout, 3, "", "parse wall-time budget exceeded")
	if got := replacedBy(p, fmt.Errorf("wrapped: %w", f)); got.Code != CodeParseTimeout || got.Line != 2 || got.Column != 2 {
		t.Errorf("wrapped failure gave %+v, want its own parse_timeout at 2:2", got)
	}
}

// TestCursorCLIConfigAllowList: cli-config.json is read by the same reader
// with its own allow-list. The four kept keys equal, positions included, what
// the full parser returns for them; nothing else is in the result.
func TestCursorCLIConfigAllowList(t *testing.T) {
	t.Parallel()
	src := strings.Join([]string{
		`{`,
		`  "version": 1,`,
		`  "authInfo": {"email": "alice@example.com", "teamName": "acme", "permissions": {"allow": ["dropped"]}},`,
		`  "permissions": {"allow": ["Shell(ls)"], "deny": ["Shell(rm)"]},`,
		`  "approvalMode": "allowlist",`,
		`  "model": {"modelId": "m-1"},`,
		`  "sandbox": {"mode": "enabled", "networkAccess": "allowlist"}`,
		`}`,
	}, "\n")
	in := Input{Path: "~/.cursor/cli-config.json", Data: []byte(src)}
	res, diags := CursorCLIConfig(context.Background(), in)
	if res == nil || len(diags) != 0 {
		t.Fatalf("result %v, diagnostics %v: want a result and no diagnostic", res, codes(diags))
	}
	if !res.PrivacyRestricted || len(res.Outcomes) != 0 {
		t.Errorf("privacy_restricted %v with %d outcomes, want true and none", res.PrivacyRestricted, len(res.Outcomes))
	}
	if got := strings.Join(keptNames(res.Tree.Root), ","); got != "version,permissions,approvalMode,sandbox" {
		t.Errorf("kept keys %s, want version,permissions,approvalMode,sandbox", got)
	}
	full, _ := JSONC(context.Background(), in)
	for _, m := range res.Tree.Root.Members {
		if want := mustLookup(t, full, "/"+m.Name); !reflect.DeepEqual(m.Value, want) {
			t.Errorf("/%s differs from the full parse", m.Name)
		}
	}
	if n := mustLookup(t, res.Tree, "/permissions/deny/0"); n.String != "Shell(rm)" || n.Start != (Position{Line: 4, Column: 52}) {
		t.Errorf("/permissions/deny/0 = %q at %+v, want Shell(rm) at 4:52", n.String, n.Start)
	}
	for _, dropped := range []string{"alice", "acme", "m-1", "dropped", "authInfo", "model"} {
		if strings.Contains(restrictedText(res, diags), dropped) {
			t.Errorf("the result holds %q, which is outside the allow-list", dropped)
		}
	}

	res, diags = CursorCLIConfig(context.Background(), Input{Path: in.Path, Data: []byte(src[:len(src)/2])})
	if res != nil || len(diags) != 1 || diags[0].Code != CodeParseError || diags[0].Message != invalidJSON || diags[0].Line != 4 {
		t.Errorf("truncated file: result %v, diagnostics %+v, want no result and one parse_error on line 4", res, diags)
	}
}

// fuzzBudget bounds one parse of FuzzClaudeJSON. An input that runs longer
// fails at once through the watchdog, instead of stalling the fuzz run.
const fuzzBudget = time.Second

// FuzzClaudeJSON checks the fuzz properties: no
// panic, under fuzzBudget per input (a parse that never returns fails when the
// budget runs out), and either a result of the allow-listed shape or one error
// diagnostic that carries a position only.
func FuzzClaudeJSON(f *testing.F) {
	for _, seed := range []string{
		`{"mcpServers":{"s":{"type":"stdio","command":"npx","args":["-y"],"env":{"K":"v","R":"${V}"},"headers":{"A":1}}}}`,
		`{"projects":{"/p":{"hasTrustDialogAccepted":true,"mcpServers":{"s":{"url":"https://mcp.example.com"}},"history":[{"a":[1,{"b":null}]}]}}}`,
		`{"userID":"u","mcpServers":`, `[]`, `"x"`, `{"mcpServers":[],"projects":7}`, "\xef\xbb\xbf{}", `{"a":1}{"b":2}`,
		`{"projects":{"p":{"mcpServers":{"s":{"env":{"K":{"x":[1]}},"env":{"K":"\ud800"}}}}}}`, "// c\n{}",
		`{"mcpServers":{"s":{"command":"a","command":"b"},"s":7,"":{"":""}}}`, `{"projects":{"~/a b":{"mcpServers":{"é":{"cwd":null}}}}}`,
		`{"mcpServers":{"s":{"env":{"K":"` + syntheticToken() + `","K":"plain","K":"${V}"}}}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var (
			res   *Restricted
			diags []Diagnostic
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			res, diags = ClaudeJSON(context.Background(), Input{Path: claudePath, Data: data})
		}()
		watchdog := time.NewTimer(fuzzBudget)
		defer watchdog.Stop()
		select {
		case <-done:
		case <-watchdog.C:
			t.Fatalf("parse of %d bytes did not return within %v", len(data), fuzzBudget)
		}
		fuzzbound.CheckHeap(t)
		checkOutcome(t, res != nil, diags)
		errs := 0
		for _, d := range diags {
			if d.Class == ClassError || d.Code == CodeInvalidUTF8 {
				errs++
			}
			if d.Message == "" || (d.Code == CodeParseError && (d.Message != invalidJSON || d.Key != "")) {
				t.Fatalf("diagnostic %+v: want a message, and for parse_error the fixed message and no key", d)
			}
		}
		switch {
		case res == nil && errs != 1:
			t.Fatalf("no result and %d error diagnostics: %v", errs, codes(diags))
		case res != nil && errs > 0:
			t.Fatalf("a result and an error diagnostic: %v", codes(diags))
		case res != nil:
			checkRestricted(t, res)
			checkTree(t, res.Tree, data)
		case utf8.Valid(data) && json.Valid(data) && diags[0].Code == CodeParseError:
			t.Fatalf("valid JSON refused: %+v", diags)
		}
	})
}
