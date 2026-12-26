// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

// parseVectorFile is the language-neutral vector file of guard-classification §9.
const parseVectorFile = "../../testdata/conformance/classify/parse.jsonl"

// TestConformanceParse runs every vector of parse.jsonl through Facts. A
// failure names the vector id.
func TestConformanceParse(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.FromSlash(parseVectorFile))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	vs, err := ParseVectors(data)
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	t.Logf("%d parse vectors", len(vs))
	for _, v := range vs {
		cf, err := Facts(v.Cmd)
		if v.Error != "" {
			if got := errorKind(err); got != v.Error {
				t.Errorf("%s: error = %q (%v), want %q", v.ID, got, err, v.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: error = %v, want segments", v.ID, err)
			continue
		}
		if len(cf.Segments) != len(*v.Segments) {
			t.Errorf("%s: %d segments, want %d: %#v", v.ID, len(cf.Segments), len(*v.Segments), cf.Segments)
			continue
		}
		for i, want := range *v.Segments {
			checkVectorSegment(t, v.ID, i, cf.Segments[i], want)
		}
	}
}

// errorKind renders err in the form of the vector field error.
func errorKind(err error) string {
	var se *SyntaxError
	var le *LimitError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &se):
		return "syntax"
	case errors.As(err, &le):
		return "limit:" + le.Limit
	}
	return "other"
}

// checkVectorSegment compares one segment; args, wrappers, flags and the pipeline position are compared only when the vector gives them,
// facts always.
func checkVectorSegment(t *testing.T, id string, i int, got SegmentFacts, want VectorSegment) {
	t.Helper()
	if got.Program != want.Program || got.Depth != want.Depth {
		t.Errorf("%s segment %d: program, depth = %q, %d; want %q, %d", id, i, got.Program, got.Depth, want.Program, want.Depth)
	}
	if want.Pipeline != nil && (got.Pipeline != *want.Pipeline || got.Stage != *want.Stage) {
		t.Errorf("%s segment %d: pipeline, stage = %d, %d; want %d, %d", id, i, got.Pipeline, got.Stage, *want.Pipeline, *want.Stage)
	}
	for _, c := range []struct {
		name      string
		got, want []string
	}{{"args", got.Args, want.Args}, {"wrappers", got.Wrappers, want.Wrappers}, {"flags", got.Flags, want.Flags}} {
		if c.want != nil && !reflect.DeepEqual(strs(c.got), c.want) {
			t.Errorf("%s segment %d: %s = %q, want %q", id, i, c.name, c.got, c.want)
		}
	}
	var facts []string
	for _, f := range got.Facts {
		facts = append(facts, string(f))
	}
	if !reflect.DeepEqual(strs(facts), strs(want.Facts)) {
		t.Errorf("%s segment %d: facts = %q, want %q", id, i, facts, want.Facts)
	}
}

// The shell-class vectors of guard-classification §9.2 and their scopes.
const (
	conformanceDir   = "../../testdata/conformance"
	shellClassFile   = "shell-class.jsonl"
	shellClassScopes = "scopes.json"
)

// shellClassKept is the import record of guard-classification §9.3: of the
// 156 vectors of the earlier classifier 141 are kept, 13 are changed and 2
// are dropped. An earlier count was 145 and 9; a later project decision made
// AZP-18, AZP-19, TMP-02 and WIN-01 changed vectors.
const shellClassKept = 141

// shellClassChangedIDs are the thirteen changed vectors of §9.3, sorted.
func shellClassChangedIDs() []string {
	return []string{
		"AZP-09", "AZP-12", "AZP-18", "AZP-19", "CLS-10", "CLS-12", "CLS-13", "CLS-16", "GHA-15", "REG-01", "TMP-02",
		"TMP-06", "WIN-01",
	}
}

// shellClassVector is one line of shell-class.jsonl (§9.2).
type shellClassVector struct {
	ID, Origin, Status string
	// Scope is the name of a scope of scopes.json, or an inline scope.
	Scope   json.RawMessage
	Cwd     string // the first root when empty
	OS      string // linux when empty
	Dialect string // posix when empty
	Cmd     string
	Class   Class
	// Tags is the whole tag set of the result; nil when the vector does not
	// state it.
	Tags *[]string
	// Segments are compared with the first segments of the result.
	Segments []vectorSegmentClass
	Legacy   json.RawMessage
	Why      string
	// VariantOf names the imported vector that a new vector repeats for
	// another operating system.
	VariantOf string `json:"variant_of"`
}

// vectorSegmentClass is a member of segments: a segment of the result.
type vectorSegmentClass struct {
	Program, Subcommand string
	Class               Class
}

// vectorScope is a scope as scopes.json and an inline scope write it, with
// the members of Scope.
type vectorScope struct {
	Roots, Writable, ReadOnly, Exclude []string
	Home                               string
}

// loadShellClass loads the vectors through the loader of every conformance
// file, which refuses a file without a provenance header, a repeated id and a
// changed vector without legacy and why, and loads the scopes.
func loadShellClass(t *testing.T) ([]shellClassVector, map[string]vectorScope) {
	t.Helper()
	dir := os.DirFS(filepath.FromSlash(conformanceDir))
	f, err := conformance.Load(dir, shellClassFile, conformance.Placeholders{})
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	vs := make([]shellClassVector, len(f.Vectors))
	for i, v := range f.Vectors {
		if err := v.Decode(&vs[i]); err != nil {
			t.Fatalf("%s: not a shell-class vector: %v", v.ID, err)
		}
	}
	data, err := fs.ReadFile(dir, shellClassScopes)
	if err != nil {
		t.Fatalf("read scopes: %v", err)
	}
	var sf struct {
		Provenance *conformance.Header
		Scopes     map[string]vectorScope
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sf); err != nil {
		t.Fatalf("%s: %v", shellClassScopes, err)
	}
	if h := sf.Provenance; h == nil || h.Origin == "" || h.Date == "" || !h.ReviewedForClientNames || !h.ReviewedForConfidentialContent {
		t.Fatalf("%s: no provenance record (ADR 0020 decision 2)", shellClassScopes)
	}
	return vs, sf.Scopes
}

// TestShellClassConformance runs every vector of shell-class.jsonl and
// checks the import record of §9.3. A failure names the vector id.
func TestShellClassConformance(t *testing.T) {
	t.Parallel()
	vs, scopes := loadShellClass(t)
	kept, changed, fresh, tagged := 0, 0, 0, 0
	for _, v := range vs {
		switch {
		case v.Origin == "new":
			fresh++
		case v.Status == "changed":
			changed++
		default:
			kept++
		}
		if v.Tags != nil {
			tagged++
		}
	}
	t.Logf("%s: %d imported vectors (%d kept plus %d changed) and %d new SC-* vectors; %d of %d state their tag set",
		shellClassFile, kept+changed, kept, changed, fresh, tagged, len(vs))
	for _, p := range shellClassProblems(vs, scopes) {
		t.Error(p)
	}
}

// TestNetworkCommandKeepsWriteVectors: NetworkCommand lowers no class, so it
// gives no POSIX vector labelled publish or outbound the class read or local
// (NFR-3.3); the gh api calls that Classify does not read as an Actions read
// (NOS-01, GHA-25, GHA-26, GHA-33, GHA-34) are among them.
func TestNetworkCommandKeepsWriteVectors(t *testing.T) {
	t.Parallel()
	vs, _ := loadShellClass(t)
	var checked []string
	for _, v := range vs {
		if v.Dialect != "" && v.Dialect != DialectPOSIX || rank(v.Class) < rank(ClassPublish) {
			continue
		}
		checked = append(checked, v.ID)
		if class, _ := commandClass(t, v.Cmd); rank(class) < rank(ClassUnknown) {
			t.Errorf("%s: NetworkCommand class = %s, want at least unknown for a vector labelled %s", v.ID, class, v.Class)
		}
	}
	for _, id := range []string{"NOS-01", "GHA-25", "GHA-26", "GHA-33", "GHA-34"} {
		if !slices.Contains(checked, id) {
			t.Errorf("%s was not checked: it is absent or no longer labelled publish", id)
		}
	}
}

// shellClassProblems returns what is wrong with the vectors: every vector
// that does not produce its class, tag set and segments, and every deviation
// from the import record. A problem starts with the id of its vector, or with
// "import" when it concerns the file as a whole.
func shellClassProblems(vs []shellClassVector, scopes map[string]vectorScope) []string {
	tab, err := Builtin()
	if err != nil {
		return []string{"import: the built-in table does not load"}
	}
	problems := shellClassImport(vs)
	for _, v := range vs {
		if p := shellClassVectorProblem(v, scopes, tab); p != "" {
			problems = append(problems, v.ID+": "+p)
		}
	}
	return problems
}

// shellClassImport checks the import record of §9.3: the counts, the thirteen changed vectors with legacy and why, the two
// dropped vectors, the ids, and WIN-07 with its two variants.
func shellClassImport(vs []shellClassVector) []string {
	var problems, changed []string
	kept, variants := 0, map[string]Class{}
	for _, v := range vs {
		prefix, _, _ := strings.Cut(v.ID, "-")
		switch {
		case v.Origin == "new" && (prefix != "SC" || v.Status != "new"):
			problems = append(problems, v.ID+": a new vector has an SC- id and the status new")
		case v.Origin == "new":
			if v.VariantOf == "WIN-07" {
				variants[v.OS] = v.Class
			}
		case !slices.Contains([]string{"OUT", "NOS", "CLS", "SCP", "GHA", "AZP", "TMP", "WIN", "REG"}, prefix):
			problems = append(problems, v.ID+": not an id of the earlier classifier's vectors")
		case v.ID == "OUT-08" || v.ID == "OUT-09":
			problems = append(problems, v.ID+": dropped by §9.3 (owner-tool rule), must not be imported")
		case v.Status == "changed":
			changed = append(changed, v.ID)
			if len(v.Legacy) == 0 || v.Why == "" {
				problems = append(problems, v.ID+": a changed vector carries legacy and why")
			}
		case v.Status == "kept":
			kept++
		default:
			problems = append(problems, v.ID+": an imported vector is kept or changed")
		}
		if v.ID == "WIN-07" && (v.OS != "linux" || v.Class != ClassUnknown) {
			problems = append(problems, v.ID+": kept with os linux and class unknown (§9.3)")
		}
	}
	slices.Sort(changed)
	if kept != shellClassKept || !slices.Equal(changed, shellClassChangedIDs()) {
		problems = append(problems, "import: "+strings.Join([]string{
			"the kept and changed vectors are not the", "141 and 13 of §9.3; changed:", strings.Join(changed, " "),
		}, " "))
	}
	if variants["darwin"] != ClassRead || variants["windows"] != ClassRead {
		problems = append(problems, "import: WIN-07 needs a macOS and a Windows variant that expect read (§9.3, §4.2 step 9)")
	}
	return problems
}

// shellClassVectorProblem classifies one vector and returns what differs
// from its expectation, or "". A vector whose scope, operating system or
// dialect is not known is a problem, never a pass.
func shellClassVectorProblem(v shellClassVector, scopes map[string]vectorScope, tab *Table) string {
	sc, ok := vectorScopeOf(v, scopes)
	if !ok {
		return "unknown scope or operating system"
	}
	var class Class
	var tags []string
	var segs []vectorSegmentClass
	switch v.Dialect {
	case "", DialectPOSIX:
		got := Classify(v.Cmd, sc, tab)
		class, tags = got.Class, got.Tags
		for _, s := range got.Segments {
			segs = append(segs, vectorSegmentClass{s.Program, s.Subcommand, s.Class})
		}
	case DialectPowerShell: // §6.10: classified without a scope
		got := tab.ClassifyDialect(v.Dialect, v.Cmd)
		class, tags = got.Class, got.Tags
		for _, s := range got.Segments {
			segs = append(segs, vectorSegmentClass{s.Program, s.Subcommand, s.Class})
		}
	default:
		return "unknown dialect"
	}
	var diffs []string
	if class != v.Class {
		diffs = append(diffs, "class = "+string(class)+", want "+string(v.Class))
	}
	if v.Tags != nil && !slices.Equal(sortedSet(tags), sortedSet(*v.Tags)) {
		diffs = append(diffs, "tags = ["+strings.Join(sortedSet(tags), " ")+"], want ["+strings.Join(sortedSet(*v.Tags), " ")+"]")
	}
	if len(segs) < len(v.Segments) || !slices.Equal(segs[:len(v.Segments)], v.Segments) {
		diffs = append(diffs, "the first segments differ from the member segments")
	}
	return strings.Join(diffs, "; ")
}

// vectorScopeOf builds the Scope of a vector: its scope by name or inline,
// its cwd, and the path rules of its operating system. Guard takes those
// rules from pkg/action.NormalisePath, which this package cannot import
// (doc.go); here they are lexical: on windows a backslash separates and a
// drive letter starts an absolute path (§4.2 steps 1 and 5), and on darwin
// and windows paths compare case-folded (step 9). TestShellClassThroughNormalisePath
// in pkg/action runs the same vectors through NormalisePath itself.
func vectorScopeOf(v shellClassVector, scopes map[string]vectorScope) (Scope, bool) {
	var vsc vectorScope
	var name string
	if json.Unmarshal(v.Scope, &name) == nil {
		var ok bool
		if vsc, ok = scopes[name]; !ok {
			return Scope{}, false
		}
	} else if json.Unmarshal(v.Scope, &vsc) != nil || len(vsc.Roots) == 0 {
		return Scope{}, false
	}
	windows := v.OS == "windows"
	if v.OS != "" && v.OS != "linux" && v.OS != "darwin" && !windows {
		return Scope{}, false
	}
	fold := func(p string) string {
		if windows {
			p = strings.ReplaceAll(p, `\`, "/")
		}
		if windows || v.OS == "darwin" {
			p = strings.ToLower(p)
		}
		return p
	}
	folded := func(dirs []string) []string {
		out := make([]string, 0, len(dirs))
		for _, d := range dirs {
			out = append(out, fold(d))
		}
		return out
	}
	sc := Scope{
		Roots: folded(vsc.Roots), Writable: folded(vsc.Writable), ReadOnly: folded(vsc.ReadOnly), Exclude: folded(vsc.Exclude),
		Home: fold(vsc.Home), Cwd: fold(v.Cwd),
	}
	if v.OS == "" || v.OS == "linux" {
		return sc, true
	}
	lexical := Scope{Home: sc.Home}
	sc.Normalise = func(word, cwd string) (string, bool, bool) {
		word = fold(word)
		if windows && len(word) >= 2 && word[1] == ':' {
			if len(word) == 2 || word[2] != '/' { // drive-relative: unresolved
				return "", false, false
			}
			return path.Clean(word), false, true
		}
		return lexical.normalise(word, cwd)
	}
	return sc, true
}

// TestShellClassConformanceCatchesBrokenVectors is the negative control of
// TestShellClassConformance: each case breaks the loaded vectors in one way,
// and the check must name the broken vector. A case counts only when the
// unbroken vectors do not already have that problem.
func TestShellClassConformanceCatchesBrokenVectors(t *testing.T) {
	t.Parallel()
	vs, scopes := loadShellClass(t)
	clean := shellClassProblems(vs, scopes)
	edit := func(id string, f func(v *shellClassVector)) func([]shellClassVector) []shellClassVector {
		return func(in []shellClassVector) []shellClassVector {
			out := slices.Clone(in)
			i := slices.IndexFunc(out, func(v shellClassVector) bool { return v.ID == id })
			if i < 0 {
				t.Fatalf("the vectors have no %s", id)
			}
			f(&out[i])
			return out
		}
	}
	for _, c := range []struct {
		name, want string // want is the start of the problem
		broken     func([]shellClassVector) []shellClassVector
	}{
		{"a publish command expected as read", "CLS-17: class = publish, want read", edit("CLS-17", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a privilege wrapper expected as read", "REG-28: class = unknown, want read", edit("REG-28", func(v *shellClassVector) { v.Class = ClassRead })},
		{"the imported drive-relative path expected as read", "WIN-01: class = unknown, want read", edit("WIN-01", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a drive-relative path expected as read", "WIN-03: class = unknown, want read", edit("WIN-03", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a drive-relative credential file expected as read", "SC-118: class = unknown, want read", edit("SC-118", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a gh api method that is an expansion expected as read", "SC-123: class = publish, want read", edit("SC-123", func(v *shellClassVector) { v.Class = ClassRead })},
		{"an attached gh api method expansion expected as read", "SC-124: class = publish, want read", edit("SC-124", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a gh api path expansion expected as read", "SC-125: class = publish, want read", edit("SC-125", func(v *shellClassVector) { v.Class = ClassRead })},
		{"an encoded gh api path expected as read", "SC-126: class = publish, want read", edit("SC-126", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a wrapped echo with a substitution expected as read", "SC-127: class = unknown, want read", edit("SC-127", func(v *shellClassVector) { v.Class = ClassRead })},
		{"a wrapped printf with a substitution expected as read", "SC-128: class = unknown, want read", edit("SC-128", func(v *shellClassVector) { v.Class = ClassRead })},
		{"the macOS variant expected as unknown", "SC-201: class = read, want unknown", edit("SC-201", func(v *shellClassVector) { v.Class = ClassUnknown })},
		{"the Windows variant expected as unknown", "SC-202: class = read, want unknown", edit("SC-202", func(v *shellClassVector) { v.Class = ClassUnknown })},
		{"a ruled vector marked kept", "import: the kept and changed vectors are not the 141 and 13", edit("WIN-01", func(v *shellClassVector) { v.Status = "kept" })},
		{"a missing tag", "REG-21: tags = [install network], want [install]", edit("REG-21", func(v *shellClassVector) { v.Tags = &[]string{"install"} })},
		{"an extra tag", "REG-36: tags = [], want [network]", edit("REG-36", func(v *shellClassVector) { v.Tags = &[]string{"network"} })},
		{"a wrong segment", "REG-16: the first segments differ", edit("REG-16", func(v *shellClassVector) {
			v.Segments = []vectorSegmentClass{{"git", "pull", ClassPublish}}
		})},
		{"a scope that scopes.json does not have", "CLS-04: unknown scope", edit("CLS-04", func(v *shellClassVector) { v.Scope = json.RawMessage(`"S?"`) })},
		{"a dialect that is not classified", "CLS-04: unknown dialect", edit("CLS-04", func(v *shellClassVector) { v.Dialect = "fish" })},
		{"an operating system that is not known", "CLS-04: unknown scope or operating system", edit("CLS-04", func(v *shellClassVector) { v.OS = "plan9" })},
		{"WIN-07 folded on linux", "WIN-07: kept with os linux", edit("WIN-07", func(v *shellClassVector) { v.OS = "darwin" })},
		{"a variant of WIN-07 without case folding", "import: WIN-07 needs a macOS and a Windows variant", func(in []shellClassVector) []shellClassVector {
			return slices.DeleteFunc(slices.Clone(in), func(v shellClassVector) bool { return v.VariantOf == "WIN-07" && v.OS == "darwin" })
		}},
		{"a kept vector lost", "import: the kept and changed vectors are not the 141 and 13", func(in []shellClassVector) []shellClassVector {
			return slices.DeleteFunc(slices.Clone(in), func(v shellClassVector) bool { return v.ID == "NOS-01" })
		}},
		{"a changed vector marked kept", "import: the kept and changed vectors are not the 141 and 13", edit("CLS-16", func(v *shellClassVector) { v.Status = "kept" })},
		{"a changed vector without why", "CLS-16: a changed vector carries legacy and why", edit("CLS-16", func(v *shellClassVector) { v.Why = "" })},
		{"a dropped vector imported", "OUT-08: dropped by §9.3", edit("OUT-07", func(v *shellClassVector) { v.ID = "OUT-08" })},
		{"a new vector without an SC- id", "NEW-1: a new vector has an SC- id", edit("SC-001", func(v *shellClassVector) { v.ID = "NEW-1" })},
	} {
		has := func(problems []string) bool {
			return slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, c.want) })
		}
		switch {
		case has(clean):
			t.Errorf("%s: the unbroken vectors already have the problem %q", c.name, c.want)
		case !has(shellClassProblems(c.broken(vs), scopes)):
			t.Errorf("%s: the check does not report %q", c.name, c.want)
		}
	}
}
