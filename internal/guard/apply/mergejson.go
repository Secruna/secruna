// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/secruna/secruna/internal/scan/parse"
	"github.com/secruna/secruna/pkg/canon"
)

// ErrRefused marks a file the merge does not rewrite: it fails to parse, has
// duplicate member names, or does not have the shape Guard writes into
// (policy-language B.4 rule 1).
var ErrRefused = errors.New("file refused")

const bom = "\xef\xbb\xbf"

// Element is one Guard-owned JSON element of a compile plan (the shape of
// compile.ClaudeElement). Path names the member below the root. With Append,
// Value is an array whose elements are appended to the array at Path;
// otherwise Value is written at Path only when the member is absent.
type Element struct {
	Path   []string
	Value  json.RawMessage
	Append bool
}

// Owned is one owned[] record of applied.json (guard-runtime §11 schema).
type Owned struct {
	Pointer     string `json:"pointer"`
	Kind        string `json:"kind"`
	ValueSHA256 string `json:"value_sha256"`
	Prior       string `json:"prior"`
}

// Report names a value at a JSON pointer: for a conflict the value Guard
// requires, for an already-present element the element left as the user's.
type Report struct {
	Pointer string          `json:"pointer"`
	Value   json.RawMessage `json:"value"`
}

// Merged is the result of MergeJSON: the new file bytes and the records the
// manifest and the compile report store.
type Merged struct {
	Data      []byte
	Owned     []Owned
	Conflicts []Report
	Present   []Report
}

// MergeJSON merges the elements into a JSON or JSON-with-comments file by the
// rules of policy-language B.4: it removes every Guard-owned element (hook
// entries by the ownership marker, other array elements by the value_sha256 of
// a prior owned record, one element per record) and every member a prior record
// names that the elements no longer write, appends the new ones as the last
// elements, skips an element the user already has, writes scalars only when
// absent and reports a weaker existing value as a conflict. Every byte outside
// the inserted and removed ranges is unchanged. name labels the file in errors;
// the content is never echoed. A refused file returns ErrRefused and no data.
func MergeJSON(ctx context.Context, name string, data []byte, elems []Element, prior []Owned) (Merged, error) {
	body, hasBOM := bytes.CutPrefix(data, []byte(bom))
	m := &merger{ctx: ctx, name: name, body: bytes.Clone(body), elems: elems, prior: slices.Clone(prior)}
	if bytes.HasPrefix(body, []byte(bom)) {
		return Merged{}, m.refuse("second byte order mark")
	}
	if err := m.reparse(); err != nil {
		return Merged{}, err
	}
	m.unit = detectUnit(m.body)
	m.keep(prior)
	if err := m.dropStale(); err != nil {
		return Merged{}, err
	}
	for _, e := range elems {
		if err := m.element(e); err != nil {
			return Merged{}, err
		}
	}
	for _, i := range m.created {
		_, jcs, err := m.canonical(m.lookup(m.res.Owned[i].Pointer))
		if err != nil {
			return Merged{}, m.refuse("created member cannot be hashed")
		}
		m.res.Owned[i].ValueSHA256 = sha256Hex(jcs)
	}
	if hasBOM {
		m.body = append([]byte(bom), m.body...)
	}
	m.res.Data = m.body
	return m.res, nil
}

// parseDocument is the merge's only call into a parser: the backend seam that
// the pinned tailscale/hujson replaces (tech-stack §2.2) without a change
// to the merge logic. It returns the root of a BOM-less document and refuses a
// parse failure, an exceeded limit and duplicate member names.
func parseDocument(ctx context.Context, body []byte) (*parse.Node, error) {
	ctx, cancel := parse.WithParseBudget(ctx)
	defer cancel()
	tree, diags := parse.JSONC(ctx, parse.Input{Data: body, Syntax: parse.SyntaxJSON})
	for _, d := range diags {
		switch {
		case d.Code == parse.CodeDuplicateKey:
			return nil, fmt.Errorf("duplicate member name at line %d column %d", d.Line, d.Column)
		case d.Class == parse.ClassError || tree == nil:
			return nil, fmt.Errorf("%s at line %d column %d", d.Code, d.Line, d.Column)
		}
	}
	if tree == nil || tree.Root == nil {
		return nil, errors.New("no document")
	}
	return tree.Root, nil
}

type merger struct {
	ctx     context.Context
	name    string
	body    []byte // the document without its BOM
	root    *parse.Node
	unit    string
	elems   []Element // the plan; none in a remove
	prior   []Owned   // removeElements drops the array_element records it has used
	created []int     // indexes into res.Owned of containers Guard created
	kept    map[string]bool
	res     Merged
}

func (m *merger) refuse(why string) error {
	return fmt.Errorf("%w: %s: %s; the file is not changed", ErrRefused, m.name, why)
}

// reparse parses the current bytes again (B.4 rule 7 after every edit).
func (m *merger) reparse() error {
	root, err := parseDocument(m.ctx, m.body)
	if err != nil {
		return m.refuse(err.Error())
	}
	if root.Kind != parse.KindObject {
		return m.refuse("top-level value is not an object")
	}
	m.root = root
	return nil
}

func (m *merger) lookup(ptr string) *parse.Node {
	return (&parse.Tree{Root: m.root}).Lookup(ptr)
}

// splice replaces body[from:to] with text and parses the result again.
func (m *merger) splice(from, to int, text string) error {
	m.body = slices.Concat(m.body[:from], []byte(text), m.body[to:])
	return m.reparse()
}

func (m *merger) element(e Element) error {
	if len(e.Path) == 0 {
		return m.refuse("element without a path")
	}
	ptr, existed := "", true
	for i, seg := range e.Path {
		parentPtr := ptr
		ptr = pointer(e.Path[:i+1])
		last := i == len(e.Path)-1
		if last && !e.Append {
			return m.scalar(m.lookup(parentPtr), seg, ptr, e.Value)
		}
		empty := "{}"
		if last {
			empty = "[]"
		}
		switch n := m.lookup(ptr); {
		case n == nil:
			if err := m.insert(m.lookup(parentPtr), seg, []byte(empty)); err != nil {
				return err
			}
			m.markCreated(ptr)
			existed = false
		case m.priorCreated(ptr):
			m.markCreated(ptr)
			existed = false
		}
		if want := map[bool]parse.Kind{false: parse.KindObject, true: parse.KindArray}[last]; m.lookup(ptr).Kind != want {
			return m.refuse(ptr + " does not have the expected type")
		}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(e.Value, &items); err != nil {
		return m.refuse(ptr + ": appended value is not an array")
	}
	if err := m.removeOwned(ptr); err != nil {
		return err
	}
	prior := map[bool]string{true: "present", false: "absent"}[existed]
	for _, it := range items {
		if err := m.appendItem(ptr, it, prior); err != nil {
			return err
		}
	}
	return nil
}

// pointer returns the JSON pointer of a member path.
func pointer(path []string) string {
	ptr := ""
	for _, seg := range path {
		ptr += "/" + strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1")
	}
	return ptr
}

// planned reports whether an element of the plan writes at ptr or below it.
func (m *merger) planned(ptr string) bool {
	return slices.ContainsFunc(m.elems, func(e Element) bool {
		return strings.HasPrefix(pointer(e.Path)+"/", ptr+"/")
	})
}

// dropStale removes what an earlier apply wrote and the plan no longer writes:
// the array elements of the prior records, then the members that still hold
// the recorded value, scalars before the containers that hold them. Without
// this they would stay in the file with no record that names them.
func (m *merger) dropStale() error {
	stale := slices.DeleteFunc(slices.Clone(m.prior), func(o Owned) bool {
		return !strings.HasPrefix(o.Pointer, "/") || m.planned(o.Pointer)
	})
	for _, o := range stale {
		if o.Kind == "array_element" {
			if err := m.removeOwned(o.Pointer); err != nil {
				return err
			}
		}
	}
	slices.SortStableFunc(stale, func(a, b Owned) int {
		return strings.Count(b.Pointer, "/") - strings.Count(a.Pointer, "/")
	})
	for _, o := range stale {
		if o.Kind != "member" || o.Prior != "absent" {
			continue
		}
		if _, jcs, err := m.canonical(m.lookup(o.Pointer)); err == nil && sha256Hex(jcs) == o.ValueSHA256 {
			if err := m.removeMember(o.Pointer); err != nil {
				return err
			}
		}
		if err := m.prune(o.Pointer); err != nil {
			return err
		}
	}
	return nil
}

// prune removes the containers from ptr upwards that Guard created, that the
// plan does not write into and that are now empty. A record names only the
// outermost created container and its value_sha256 covers all of it, so that it
// no longer matches once the user adds a child: emptiness decides, not the
// hash. A container that holds a comment stays.
func (m *merger) prune(ptr string) error {
	for ; strings.HasPrefix(ptr, "/") && !m.planned(ptr) && m.guardMade(ptr); ptr = ptr[:strings.LastIndexByte(ptr, '/')] {
		n := m.lookup(ptr)
		if n == nil {
			continue
		}
		if !hollow(n) || bytes.ContainsRune(m.body[n.StartOffset:n.EndOffset], '/') {
			return nil
		}
		if err := m.removeMember(ptr); err != nil {
			return err
		}
	}
	return nil
}

// guardMade reports whether a prior record shows that Guard created the member
// at ptr or a container around it.
func (m *merger) guardMade(ptr string) bool {
	return slices.ContainsFunc(m.prior, func(o Owned) bool {
		return o.Kind == "member" && o.Prior == "absent" && o.Pointer != "" && strings.HasPrefix(ptr+"/", o.Pointer+"/")
	})
}

// removeOwned removes every Guard-owned element of the array at ptr, the Guard
// handlers inside the user's matcher groups of a hook event, and the containers
// this leaves empty (prune).
func (m *merger) removeOwned(ptr string) error {
	if err := m.removeElements(ptr); err != nil {
		return err
	}
	if arr := m.lookup(ptr); arr != nil && isHookEvent(ptr) {
		for k := range len(arr.Elements) {
			if err := m.removeWhere(ptr+"/"+strconv.Itoa(k)+"/hooks", m.guardHandler); err != nil {
				return err
			}
		}
	}
	return m.prune(ptr)
}

// removeElements removes the Guard-owned elements of the array at ptr. A prior
// record stands for one element: when the user added an exact copy since, the
// first one goes (Guard's was there before) and the copy stays the user's.
func (m *merger) removeElements(ptr string) error {
	return m.removeWhere(ptr, func(n *parse.Node) bool {
		std, jcs, err := m.canonical(n)
		if err != nil {
			return false
		}
		if isHookEvent(ptr) && markedEntry(std) {
			return true
		}
		sum := sha256Hex(jcs)
		i := slices.IndexFunc(m.prior, func(o Owned) bool {
			return o.Kind == "array_element" && o.Pointer == ptr && o.ValueSHA256 == sum
		})
		if i < 0 {
			return false
		}
		m.prior = slices.Delete(m.prior, i, i+1)
		return true
	})
}

// removeWhere removes every element of the array at ptr that owned reports; an
// element is removed as soon as owned reports it.
// An element goes with the separator before it (after it when it is first,
// the whole interior when it is alone), which undoes insert. When that range
// holds a comment, only the element, the blanks before it on its line and one
// separating comma go, so that every comment stays.
func (m *merger) removeWhere(ptr string, owned func(*parse.Node) bool) error {
	for {
		arr := m.lookup(ptr)
		if arr == nil || arr.Kind != parse.KindArray {
			return nil
		}
		els := arr.Elements
		i := slices.IndexFunc(els, owned)
		if i < 0 {
			return nil
		}
		s, e := els[i].StartOffset, els[i].EndOffset
		before, after := arr.StartOffset+1, arr.EndOffset-1
		if i > 0 {
			before = els[i-1].EndOffset
		}
		if i+1 < len(els) {
			after = els[i+1].StartOffset
		}
		from, to := before, e
		switch {
		case i == 0 && len(els) > 1:
			from, to = s, after
		case i == 0:
			to = after
		}
		cuts := [][2]int{{from, to}}
		if bytes.ContainsRune(m.body[from:s], '/') || bytes.ContainsRune(m.body[e:to], '/') {
			hs, he := s, e
			for hs > before && (m.body[hs-1] == ' ' || m.body[hs-1] == '\t') {
				hs--
			}
			c := commaIn(m.body, e, after)
			if i > 0 {
				c = commaIn(m.body, before, s)
			}
			if hs > 0 && m.body[hs-1] == '\n' { // the element had its line to itself: the line goes
				j := e
				for j < len(m.body) && (m.body[j] == ' ' || m.body[j] == '\t' || j == c) {
					j++
				}
				if j < len(m.body) && m.body[j] == '\n' {
					he = j + 1
				} else if bytes.HasPrefix(m.body[j:], []byte("\r\n")) {
					he = j + 2
				}
			}
			cuts = [][2]int{{hs, he}}
			if c >= 0 && (c < hs || c >= he) {
				cuts = append(cuts, [2]int{c, c + 1})
			}
		}
		slices.SortFunc(cuts, func(a, b [2]int) int { return b[0] - a[0] })
		for _, c := range cuts {
			m.body = slices.Delete(m.body, c[0], c[1])
		}
		if err := m.reparse(); err != nil {
			return err
		}
	}
}

// commaIn returns the offset of the first comma in a separator region of
// white space, commas and comments, or -1.
func commaIn(body []byte, from, to int) int {
	for i := from; i < to; i++ {
		switch rest := body[i:to]; {
		case rest[0] == ',':
			return i
		case bytes.HasPrefix(rest, []byte("//")):
			n := bytes.IndexByte(rest, '\n')
			if n < 0 {
				return -1
			}
			i += n
		case bytes.HasPrefix(rest, []byte("/*")):
			n := bytes.Index(rest[2:], []byte("*/"))
			if n < 0 {
				return -1
			}
			i += n + 3
		}
	}
	return -1
}

func isHookEvent(ptr string) bool {
	return strings.HasPrefix(ptr, "/hooks/") && strings.Count(ptr, "/") == 2
}

// guardHandler reports whether a handler node is Guard's (marker.go).
func (m *merger) guardHandler(n *parse.Node) bool {
	std, _, err := m.canonical(n)
	return err == nil && GuardHandler(std)
}

// markedEntry reports whether an entry of a hook event (standard JSON) is
// Guard's by the marker: a matcher group whose every handler is Guard's (B.4:
// whose only handler; a Guard handler next to a user's leaves by guardHandler),
// or a Cursor entry, which has no handlers of its own.
func markedEntry(std []byte) bool {
	hs, ok := groupHandlers(std)
	if !ok {
		return OwnedCursorEntry(std)
	}
	return len(hs) > 0 && !slices.ContainsFunc(hs, func(h json.RawMessage) bool { return !GuardHandler(h) })
}

func (m *merger) appendItem(ptr string, item json.RawMessage, prior string) error {
	want, err := canon.Transform(item)
	if err != nil {
		return m.refuse(ptr + ": element is not canonical JSON")
	}
	for _, el := range m.lookup(ptr).Elements {
		if _, have, err := m.canonical(el); err == nil && bytes.Equal(have, want) {
			m.res.Present = append(m.res.Present, Report{Pointer: ptr, Value: item})
			return nil
		}
	}
	if err := m.insert(m.lookup(ptr), "", item); err != nil {
		return err
	}
	m.res.Owned = append(m.res.Owned, Owned{Pointer: ptr, Kind: "array_element", ValueSHA256: sha256Hex(want), Prior: prior})
	return nil
}

// scalar writes value at parent.name when absent (B.4 rule 5). A present value
// that a prior record shows Guard created is Guard's and is replaced; a
// present user value is left, and reported as a conflict when weaker.
func (m *merger) scalar(parent *parse.Node, name, ptr string, value json.RawMessage) error {
	want, err := canon.Transform(value)
	if err != nil {
		return m.refuse(ptr + ": value is not canonical JSON")
	}
	record := Owned{Pointer: ptr, Kind: "member", ValueSHA256: sha256Hex(want), Prior: "absent"}
	cur := parent.Get(name)
	if cur == nil {
		if err := m.insert(parent, name, value); err != nil {
			return err
		}
		m.res.Owned = append(m.res.Owned, record)
		return nil
	}
	_, have, err := m.canonical(cur)
	guards := err == nil && m.priorMember(ptr, sha256Hex(have))
	switch {
	case err == nil && bytes.Equal(have, want):
	case guards:
		v, err := m.format(value, lineIndent(m.body, cur.StartOffset), lineEnding(m.body, cur.StartOffset))
		if err != nil {
			return err
		}
		if err := m.splice(cur.StartOffset, cur.EndOffset, v); err != nil {
			return err
		}
	case err == nil && atLeastAsStrict(have, want):
		return nil
	default:
		m.res.Conflicts = append(m.res.Conflicts, Report{Pointer: ptr, Value: value})
		return nil
	}
	if guards {
		m.res.Owned = append(m.res.Owned, record)
	}
	return nil
}

// versionRE matches a canonical version floor. It compiles on first use, not at
// initialisation (guard-runtime §2.1 rule 3).
var versionRE = sync.OnceValues(func() (*regexp.Regexp, error) { //nolint:gochecknoglobals // immutable, compiled once
	return regexp.MustCompile(`^"[0-9]+(\.[0-9]+)*"$`), nil
})

// isVersion reports whether a canonical value is a version floor.
func isVersion(value []byte) bool {
	re, _ := versionRE() // the error is always nil
	return re.Match(value)
}

// atLeastAsStrict reports whether an existing canonical value is at least as
// strict as the required one. Only version floors have an order; any other
// difference is weaker, because no client documents a stricter value of the
// other scalars ("disable" is the only one of disableBypassPermissionsMode).
func atLeastAsStrict(have, want []byte) bool {
	if !isVersion(have) || !isVersion(want) {
		return false
	}
	h, w := strings.Split(strings.Trim(string(have), `"`), "."), strings.Split(strings.Trim(string(want), `"`), ".")
	for i := range max(len(h), len(w)) {
		a, b := versionPart(h, i), versionPart(w, i)
		if a != b {
			return a > b
		}
	}
	return true
}

func versionPart(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	n, err := strconv.Atoi(parts[i])
	if err != nil {
		return -1
	}
	return n
}

func (m *merger) priorMember(ptr, sum string) bool {
	return slices.ContainsFunc(m.prior, func(o Owned) bool {
		return o.Kind == "member" && o.Prior == "absent" && o.Pointer == ptr && o.ValueSHA256 == sum
	})
}

// keep records the members an earlier apply created whose content in the file
// as read still has the recorded value_sha256. A container the user added to
// since is no longer Guard's, so the merge never claims the user's content.
func (m *merger) keep(prior []Owned) {
	m.kept = map[string]bool{}
	for _, o := range prior {
		if o.Kind != "member" || o.Prior != "absent" {
			continue
		}
		if _, jcs, err := m.canonical(m.lookup(o.Pointer)); err == nil && sha256Hex(jcs) == o.ValueSHA256 {
			m.kept[o.Pointer] = true
		}
	}
}

// priorCreated reports whether an earlier apply created the container at ptr
// and its content is unchanged since.
func (m *merger) priorCreated(ptr string) bool {
	return m.kept[ptr]
}

// markCreated records a container Guard created, unless an enclosing one is
// already recorded; its hash is computed when the merge ends.
func (m *merger) markCreated(ptr string) {
	for _, i := range m.created {
		if p := m.res.Owned[i].Pointer; p == ptr || strings.HasPrefix(ptr, p+"/") {
			return
		}
	}
	m.created = append(m.created, len(m.res.Owned))
	m.res.Owned = append(m.res.Owned, Owned{Pointer: ptr, Kind: "member", Prior: "absent"})
}

// insert adds value as the last child of container c: a member named name
// in an object, an element in an array. It is formatted with the
// indentation of c's children (B.4 rule 6) and the line ending in use there,
// and placed directly after the last child, so that no other byte moves.
func (m *merger) insert(c *parse.Node, name string, value []byte) error {
	parent := lineIndent(m.body, c.StartOffset)
	first, last := -1, -1
	for _, mem := range c.Members {
		first, last = cmpFirst(first, mem.NameStartOffset), mem.Value.EndOffset
	}
	for _, el := range c.Elements {
		first, last = cmpFirst(first, el.StartOffset), el.EndOffset
	}
	child, ok := "", false
	if first >= 0 {
		child, ok = ownLine(m.body, first)
	}
	if !ok {
		child = parent + m.unit
	}
	// An empty container may hold comments: the value goes after them, so that
	// removeOwned takes exactly what insert added.
	at := last
	if last < 0 {
		at = c.StartOffset + 1
		at += len(bytes.TrimRight(m.body[at:c.EndOffset-1], " \t\r\n"))
	}
	nl := lineEnding(m.body, at)
	v, err := m.format(value, child, nl)
	if err != nil {
		return err
	}
	text := child + v
	if c.Kind == parse.KindObject {
		key, err := json.Marshal(name)
		if err != nil {
			return m.refuse("member name cannot be encoded")
		}
		text = child + string(key) + ": " + v
	}
	if last >= 0 {
		return m.splice(at, at, ","+nl+text)
	}
	tail := ""
	if !bytes.ContainsRune(m.body[at:c.EndOffset-1], '\n') {
		tail = nl + parent
	}
	return m.splice(at, at, nl+text+tail)
}

func cmpFirst(first, off int) int {
	if first < 0 {
		return off
	}
	return first
}

// format indents a compact JSON value for a line that starts with indent, with
// the line ending nl.
func (m *merger) format(value []byte, indent, nl string) (string, error) {
	var b bytes.Buffer
	if err := json.Indent(&b, value, indent, m.unit); err != nil {
		return "", m.refuse("value is not valid JSON")
	}
	return strings.ReplaceAll(b.String(), "\n", nl), nil
}

// canonical returns the standard JSON text and the JCS form of a node.
func (m *merger) canonical(n *parse.Node) ([]byte, []byte, error) {
	if n == nil {
		return nil, nil, errors.New("absent")
	}
	var b bytes.Buffer
	if err := writeNode(&b, n); err != nil {
		return nil, nil, err
	}
	jcs, err := canon.Transform(b.Bytes())
	return b.Bytes(), jcs, err
}

func writeNode(b *bytes.Buffer, n *parse.Node) error {
	switch n.Kind {
	case parse.KindObject:
		b.WriteByte('{')
		for i, mem := range n.Members {
			if i > 0 {
				b.WriteByte(',')
			}
			k, _ := json.Marshal(mem.Name)
			b.Write(k)
			b.WriteByte(':')
			if err := writeNode(b, mem.Value); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case parse.KindArray:
		b.WriteByte('[')
		for i, el := range n.Elements {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeNode(b, el); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case parse.KindString:
		if n.Truncated {
			return errors.New("truncated string")
		}
		s, _ := json.Marshal(n.String)
		b.Write(s)
	case parse.KindNumber:
		b.WriteString(n.Number)
	case parse.KindBool:
		b.WriteString(strconv.FormatBool(n.Bool))
	case parse.KindNull:
		b.WriteString("null")
	default:
		return errors.New("unknown node kind")
	}
	return nil
}

// lineEnding returns the line ending in use at off: that of the nearest line
// break before it, else of the first one after it, else LF.
func lineEnding(body []byte, off int) string {
	i := bytes.LastIndexByte(body[:off], '\n')
	if i < 0 {
		i = bytes.IndexByte(body, '\n')
	}
	if i > 0 && body[i-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

// detectUnit returns the indentation unit: the leading white space of the first
// indented line, or two spaces when no line is indented.
func detectUnit(body []byte) string {
	for _, line := range bytes.Split(body, []byte("\n"))[1:] {
		rest := bytes.TrimLeft(line, " \t")
		if len(rest) == len(line) || len(bytes.TrimSpace(rest)) == 0 {
			continue
		}
		if line[0] == '\t' {
			return "\t"
		}
		return strings.Repeat(" ", len(line)-len(bytes.TrimLeft(line, " ")))
	}
	return "  "
}

// lineIndent returns the leading white space of the line containing off.
func lineIndent(body []byte, off int) string {
	start := bytes.LastIndexByte(body[:off], '\n') + 1
	end := start
	for end < len(body) && (body[end] == ' ' || body[end] == '\t') {
		end++
	}
	return string(body[start:end])
}

// ownLine returns the indentation before off when only white space precedes
// it on its line.
func ownLine(body []byte, off int) (string, bool) {
	start := bytes.LastIndexByte(body[:off], '\n') + 1
	ws := body[start:off]
	return string(ws), len(bytes.Trim(ws, " \t")) == 0
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
