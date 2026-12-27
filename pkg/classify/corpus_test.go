// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/secruna/secruna/pkg/schema/conformance"
)

// The labelled corpus of guard-classification §9.4 (NFR-3.3). commands.jsonl
// is the source: it is edited by hand, one reviewed label per line, and no
// generator writes it. Its format is that of shell-class.jsonl plus set, and two members this gate needs: family (set
// obfuscation) and entry (set table: the id of the table entry or
// api_destinations row the command is written for).
const (
	corpusDir  = "../../testdata/corpus"
	corpusFile = "commands.jsonl"

	setPorted, setTable, setObfuscation, setDialect = "ported", "table", "obfuscation", "dialect"

	corpusMinCommands     = 600
	corpusPorted          = 154 // every kept or changed shell-class vector (§9.3: 141 + 13)
	corpusMinTable        = 300
	corpusMinObfuscation  = 120
	corpusMinDialect      = 30
	corpusMinFamily       = 10
	corpusMinFamilyBelow  = 2 // commands of a family that are labelled read or local
	corpusMinOS           = 10
	corpusMinCmd          = 3
	corpusAccuracyPercent = 98
	corpusCommandLimit    = 5 * time.Millisecond
)

// corpusFamilies are the obfuscation families of §9.4. The section says
// twelve and names thirteen; the gate requires each of the thirteen, which
// holds under either reading.
func corpusFamilies() []string {
	return []string{
		"quoting", "backslash", "wrappers", "assignments", "variables", "eval", "shell-c", "encoded", "heredoc",
		"substitution", "functions", "brace-ansi-c", "continuation-ifs",
	}
}

// corpusVariants are the variants of set table that §9.4 names: global
// options before the sub-command, an absolute program path and a wrapper. The
// gate reads "including a variant" for the whole set: each variant has at
// least one command (member variant), and each such command has its shape.
func corpusVariants() []string {
	return []string{"global-options", "absolute-path", "wrapper"}
}

// corpusSystems are the operating systems of set table besides linux, which a
// line without the member os has.
func corpusSystems() []string { return []string{"darwin", "windows"} }

// corpusTags are the tags of §6.6. Each is stated by a line of set table; a
// line without the member tags does not state its tags, and an empty member
// says that the command has none.
func corpusTags() []string {
	return []string{
		"credential_access", "destructive", "history_rewrite", "indirection", "install", "network", "privilege",
		"self_modify",
	}
}

// corpusVariantShape reports whether the command of l has the shape of its
// variant: a first word that is an absolute path, an option as the second
// word before a further word, or a wrapper of the table as the program of a
// pipeline stage.
func corpusVariantShape(l corpusLine, tab *Table) bool {
	words := strings.Fields(l.Cmd)
	if len(words) == 0 {
		return false
	}
	switch l.Variant {
	case "absolute-path":
		return strings.HasPrefix(words[0], "/")
	case "global-options":
		return len(words) > 2 && strings.HasPrefix(words[1], "-")
	case "wrapper":
		for i, w := range words {
			if i > 0 && words[i-1] != "|" {
				continue
			}
			if slices.ContainsFunc(tab.Wrappers, func(row map[string]any) bool { return row["program"] == w }) {
				return true
			}
		}
	}
	return false
}

// corpusRunsCmd reports whether the program of command is cmd with a body
// (§6.10); cmd in an argument or a file name does not count.
func corpusRunsCmd(command string) bool {
	words := strings.Fields(command)
	if len(words) == 0 {
		return false
	}
	body, ok := cmdBody(words[0], words[1:])
	return ok && body != ""
}

// corpusUnreached are the table ids that no command reaches in Classify: an
// earlier entry of the program matches first, or the code does not apply the
// row. Their commands are in the corpus with the class the command really
// has; the coverage check fails when an id that is not listed here is not
// reached, and when a listed id is reached (the list is then stale).
func corpusUnreached() map[string]string {
	return map[string]string{
		"aws.sns-ses":        "aws.write comes first: aws sns publish is publish, not outbound",
		"az.account":         "az.read comes first: its last_sub_word list has show, list and get-*, so its credential_if_word is not applied",
		"bun.x":              "bun is an interpreter too: form:file takes x for a script file before the alias row is read",
		"graph.chat":         "graph.mail comes first: its path /messages(/|$) matches every chat message",
		"npm.global-install": "npm.install comes first: npm install -g is local, not unknown",
	}
}

// corpusTagGaps are the lines whose stated tags the classifier does not give,
// because the entry that carries the tag is not reached (corpusUnreached).
// Such a line states the tags that the command really has; the check fails
// when a line that is not listed here lacks a tag, and when a listed line
// gets its tags (the list is then stale).
func corpusTagGaps() map[string]string {
	return map[string]string{
		"TB-173": "npm.install comes first: npm install -g lacks privilege",
		"TB-512": "az.read comes first: az account get-access-token lacks credential_access",
	}
}

// corpusLine is one line of commands.jsonl.
type corpusLine struct {
	shellClassVector
	Set    string
	Family string
	Entry  string
	// Variant is one of corpusVariants, on a line of set table only.
	Variant string
	// Ref and V1Required are members of some shell-class vectors,
	// which set ported carries over unchanged; the gate does not read them.
	Ref        string
	V1Required json.RawMessage `json:"v1_required"`
}

// corpusReport is the result of corpusCheck.
type corpusReport struct {
	// Problems are the failures. Each starts with its kind: "safety:",
	// "accuracy:", "obfuscation:", "tags:", "time:", "sets:", "ported:",
	// "coverage:" or "line:".
	Problems []string
	// Misses are the commands outside set obfuscation whose class is not
	// their label; they fail the gate only through the accuracy.
	Misses           []string
	Sizes            map[string]int
	Safety           int // commands labelled publish or outbound and classified read or local
	Correct, Counted int // outside set obfuscation
	ObfEqual, ObfUnk int // set obfuscation: equal to the label, unknown instead
	Tagged           int // lines that state their tags
	Entries, Dests   int // ids of the table
	IDs, Covered     []string
	Total, Slowest   time.Duration
	SlowestID        string
}

// loadCorpus loads commands.jsonl through the loader of every conformance
// file (provenance header, unique ids, origin and status) and refuses a
// member that a corpus line does not have.
func loadCorpus(t *testing.T) []corpusLine {
	t.Helper()
	f, err := conformance.Load(os.DirFS(filepath.FromSlash(corpusDir)), corpusFile, conformance.Placeholders{})
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	lines := make([]corpusLine, len(f.Vectors))
	for i, v := range f.Vectors {
		dec := json.NewDecoder(bytes.NewReader(v.Raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&lines[i]); err != nil {
			t.Fatalf("%s: not a corpus line: %v", v.ID, err)
		}
	}
	return lines
}

// corpusRun classifies one line as the shell-class runner does (§9.2) and
// returns its class, its tags and the ids that decided: the rules of its
// segments and the api_destinations rows. ok is false, never a class, when the
// scope, the operating system or the dialect of the line is not known.
func corpusRun(l corpusLine, scopes map[string]vectorScope, tab *Table) (class Class, tags, ids []string, ok bool) {
	switch l.Dialect {
	case "", DialectPOSIX:
		sc, known := vectorScopeOf(l.shellClassVector, scopes)
		if !known {
			return "", nil, nil, false
		}
		got := Classify(l.Cmd, sc, tab)
		for _, s := range got.Segments {
			ids = append(ids, s.Rule)
		}
		return got.Class, got.Tags, ids, true
	case DialectPowerShell:
		got := tab.ClassifyDialect(l.Dialect, l.Cmd)
		return got.Class, got.Tags, nil, true
	}
	return "", nil, nil, false
}

// corpusCheck applies the acceptance rules of §9.4 and further checks to the
// corpus: the safety property, the accuracy, the obfuscation
// rule, the tags that a line states, the time of every command, the sets, the
// ported vectors and the coverage of the table. vectors are the shell-class vectors, tab is the
// table under test and elapsed is a running stopwatch.
func corpusCheck(lines []corpusLine, vectors []shellClassVector, scopes map[string]vectorScope, tab *Table, elapsed func() time.Duration) corpusReport {
	r := corpusReport{Sizes: map[string]int{}}
	fail := func(format string, args ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, args...)) }
	families, variants, reached, written := map[string]int{}, map[string]int{}, map[string]bool{}, map[string]bool{}
	below, systems, tagged, cmds := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	for _, l := range lines {
		r.Sizes[l.Set]++
		switch {
		case !slices.Contains([]string{setPorted, setTable, setObfuscation, setDialect}, l.Set):
			fail("line: %s: unknown set %q", l.ID, l.Set)
			continue
		case (l.Set == setObfuscation) != (l.Family != ""), (l.Set == setTable) != (l.Entry != ""):
			fail("line: %s: family belongs to set obfuscation and entry to set table, and each is required there", l.ID)
			continue
		case l.Set == setObfuscation && !slices.Contains(corpusFamilies(), l.Family):
			fail("line: %s: unknown family %q", l.ID, l.Family)
			continue
		case l.Set == setDialect && l.Dialect != DialectPowerShell && !corpusRunsCmd(l.Cmd):
			fail("line: %s: a line of set dialect is PowerShell or runs cmd /c (§6.10)", l.ID)
			continue
		case l.Cmd != strings.TrimSpace(l.Cmd):
			fail("line: %s: the command starts or ends with white space, which a reader of the line does not see", l.ID)
			continue
		case l.Variant != "" && (l.Set != setTable || !slices.Contains(corpusVariants(), l.Variant) || !corpusVariantShape(l, tab)):
			fail("line: %s: variant %q is for set table, is one of %v and needs its shape", l.ID, l.Variant, corpusVariants())
			continue
		}
		var got Class
		var tags, ids []string
		var ok bool
		took, total := corpusMeasure(elapsed, func() { got, tags, ids, ok = corpusRun(l, scopes, tab) })
		r.Total += total
		if took > r.Slowest {
			r.Slowest, r.SlowestID = took, l.ID
		}
		if took > corpusCommandLimit {
			fail("time: %s: %v, the limit is %v: %s", l.ID, took, corpusCommandLimit, l.Cmd)
		}
		if !ok {
			fail("line: %s: unknown scope, operating system or dialect", l.ID)
			continue
		}
		if (l.Class == ClassPublish || l.Class == ClassOutbound) && (got == ClassRead || got == ClassLocal) {
			r.Safety++
			fail("safety: %s: labelled %s, classified %s: %s", l.ID, l.Class, got, l.Cmd)
		}
		switch {
		case l.Set != setObfuscation:
			r.Counted++
			if got == l.Class {
				r.Correct++
			} else {
				r.Misses = append(r.Misses, fmt.Sprintf("%s: labelled %s, classified %s: %s", l.ID, l.Class, got, l.Cmd))
			}
		case got == l.Class:
			r.ObfEqual++
		case got == ClassUnknown:
			r.ObfUnk++
		default:
			fail("obfuscation: %s: labelled %s, classified %s, which is neither the label nor unknown: %s", l.ID, l.Class, got, l.Cmd)
		}
		if l.Tags != nil {
			r.Tagged++
			g, w := sortedSet(tags), sortedSet(*l.Tags)
			_, listed := corpusTagGaps()[l.ID]
			switch equal := slices.Equal(g, w); {
			case !equal && !listed:
				fail("tags: %s: labelled %v, classified %v: %s", l.ID, w, g, l.Cmd)
			case equal && listed:
				fail("tags: %s: listed as a tag gap, and the command gets its tags: %s", l.ID, l.Cmd)
			}
		}
		switch l.Set {
		case setObfuscation:
			families[l.Family]++
			if l.Class == ClassRead || l.Class == ClassLocal {
				below[l.Family]++
			}
		case setDialect:
			if corpusRunsCmd(l.Cmd) {
				cmds[l.Dialect]++
			}
		case setTable:
			variants[l.Variant]++
			systems[l.OS]++
			if l.Tags != nil {
				for _, tag := range *l.Tags {
					tagged[tag]++
				}
			}
			written[l.Entry] = true
			if ms, err := tab.NetworkCommand(l.Cmd, GitInfo{}); err == nil {
				for _, m := range ms {
					ids = append(ids, m.Destination)
				}
			}
			reached[l.Entry] = reached[l.Entry] || slices.Contains(ids, l.Entry)
		}
	}
	if r.Counted == 0 || r.Correct*100 < corpusAccuracyPercent*r.Counted {
		fail("accuracy: %d of %d commands outside set obfuscation get their label, the limit is %d %%", r.Correct, r.Counted, corpusAccuracyPercent)
	}
	total := 0
	for _, s := range []struct {
		name  string
		least int
	}{{setPorted, corpusPorted}, {setTable, corpusMinTable}, {setObfuscation, corpusMinObfuscation}, {setDialect, corpusMinDialect}} {
		total += r.Sizes[s.name]
		if r.Sizes[s.name] < s.least || s.name == setPorted && r.Sizes[s.name] != s.least {
			fail("sets: set %s has %d commands, want %d (at least, and exactly for ported)", s.name, r.Sizes[s.name], s.least)
		}
	}
	if total < corpusMinCommands {
		fail("sets: the corpus has %d commands, want at least %d", total, corpusMinCommands)
	}
	for _, f := range corpusFamilies() {
		if families[f] < corpusMinFamily {
			fail("sets: family %s has %d commands, want at least %d", f, families[f], corpusMinFamily)
		}
		if below[f] < corpusMinFamilyBelow {
			fail("sets: family %s has %d commands labelled read or local, want at least %d", f, below[f], corpusMinFamilyBelow)
		}
	}
	for _, s := range corpusSystems() {
		if systems[s] < corpusMinOS {
			fail("sets: os %s has %d commands in set table, want at least %d", s, systems[s], corpusMinOS)
		}
	}
	for id := range corpusTagGaps() {
		if !slices.ContainsFunc(lines, func(l corpusLine) bool { return l.ID == id && l.Tags != nil }) {
			fail("tags: %s: listed as a tag gap, and no line with this id states its tags", id)
		}
	}
	for _, tag := range corpusTags() {
		if tagged[tag] < 1 {
			fail("sets: tag %s is stated by no command of set table", tag)
		}
	}
	for _, d := range []string{DialectPOSIX, DialectPowerShell} {
		if cmds[d] < corpusMinCmd {
			fail("sets: %d commands of set dialect run cmd from %s, want at least %d", cmds[d], d, corpusMinCmd)
		}
	}
	for _, v := range corpusVariants() {
		if variants[v] < 1 {
			fail("sets: variant %s has %d commands in set table, want at least 1", v, variants[v])
		}
	}
	r.Problems = append(r.Problems, corpusPortedProblems(lines, vectors)...)
	data, err := json.Marshal(tab)
	if err != nil {
		fail("coverage: cannot encode table: %v", err)
	}
	ids, err := corpusTableIDs(data)
	if err != nil {
		fail("coverage: cannot inventory table: %v", err)
	}
	r.IDs = ids
	r.Dests = len(tab.APIDestinations)
	r.Entries = len(ids) - r.Dests
	unreached := corpusUnreached()
	for _, id := range ids {
		_, listed := unreached[id]
		switch {
		case !written[id]:
			fail("coverage: %s: no command of set table names this id", id)
		case !reached[id] && !listed:
			fail("coverage: %s: no command written for this id is decided by it", id)
		case reached[id] && listed:
			fail("coverage: %s: listed as not reached, and a command reaches it", id)
		default:
			detail := "reached"
			if listed {
				detail = "labelled command present; not reached: " + unreached[id]
			}
			r.Covered = append(r.Covered, fmt.Sprintf("%s: covered (%s)", id, detail))
		}
	}
	for id := range written {
		if !slices.Contains(ids, id) {
			fail("coverage: %s: not an id of the table", id)
		}
	}
	slices.Sort(r.Problems)
	return r
}

// corpusMeasure retries over-budget samples at most twice to tolerate scheduler
// pauses on shared CI machines, including race builds. The fastest
// attempt must still meet the unchanged budget; total includes every attempt.
func corpusMeasure(elapsed func() time.Duration, run func()) (best, total time.Duration) {
	for attempt := 0; attempt < 3; attempt++ {
		start := elapsed()
		run()
		took := elapsed() - start
		total += took
		if attempt == 0 || took < best {
			best = took
		}
		if best <= corpusCommandLimit {
			break
		}
	}
	return best, total
}

// TestCorpusTiming uses injected durations to distinguish a scheduling pause
// from a command that remains over budget on every attempt.
func TestCorpusTiming(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		name        string
		samples     []time.Duration
		best, total time.Duration
	}{
		{"fast", []time.Duration{ms}, ms, ms},
		{"at limit", []time.Duration{corpusCommandLimit}, corpusCommandLimit, corpusCommandLimit},
		{"scheduling pause", []time.Duration{60 * ms, ms}, ms, 61 * ms},
		{"retry at limit", []time.Duration{60 * ms, corpusCommandLimit}, corpusCommandLimit, 60*ms + corpusCommandLimit},
		{"two pauses", []time.Duration{60 * ms, 58 * ms, ms}, ms, 119 * ms},
		{"persistently slow", []time.Duration{60 * ms, 6 * ms, 58 * ms}, 6 * ms, 124 * ms},
		{"just over limit", []time.Duration{corpusCommandLimit + 1, corpusCommandLimit + 1, corpusCommandLimit + 1}, corpusCommandLimit + 1, 3 * (corpusCommandLimit + 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var now time.Duration
			calls := 0
			best, total := corpusMeasure(func() time.Duration { return now }, func() {
				if calls >= len(c.samples) {
					t.Fatal("measurement exceeded the expected attempt count")
				}
				now += c.samples[calls]
				calls++
			})
			if best != c.best || total != c.total || calls != len(c.samples) {
				t.Errorf("best=%v total=%v calls=%d; want best=%v total=%v calls=%d", best, total, calls, c.best, c.total, len(c.samples))
			}
		})
	}
}

// TestCorpusSchedulingPause proves the corpus gate uses the retry measurement
// and still reports the time spent in the discarded slow sample.
func TestCorpusSchedulingPause(t *testing.T) {
	lines := loadCorpus(t)
	vectors, scopes := loadShellClass(t)
	tab, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	r := corpusCheck(lines, vectors, scopes, tab, func() time.Duration {
		calls++
		if calls == 1 {
			return 0
		}
		return 60 * time.Millisecond
	})
	if len(r.Problems) != 0 {
		t.Fatalf("transient pause failed the corpus gate: %v", r.Problems)
	}
	if r.Total != 60*time.Millisecond || r.Slowest != 0 {
		t.Errorf("total=%v slowest=%v; want total=60ms slowest=0s", r.Total, r.Slowest)
	}
}

// corpusTableIDs inventories every id key, regardless of its table section.
// Calling it on both raw YAML converted to JSON and the decoded Table detects
// IDs lost during decoding as well as IDs outside programs/api_destinations.
func corpusTableIDs(data []byte) ([]string, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("decode table inventory: %w", err)
	}
	var ids []string
	var walk func(any) error
	walk = func(node any) error {
		switch v := node.(type) {
		case map[string]any:
			for key, child := range v {
				if key == "id" {
					id, ok := child.(string)
					if !ok || id == "" {
						return fmt.Errorf("table id must be a nonempty string")
					}
					ids = append(ids, id)
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range v {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		return nil, err
	}
	slices.Sort(ids)
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			return nil, fmt.Errorf("duplicate table id: %s", ids[i])
		}
	}
	return ids, nil
}

// corpusPortedProblems checks that set ported is every kept or changed
// shell-class vector, unchanged: every member of the vector, including the
// tags, the status and the segments.
func corpusPortedProblems(lines []corpusLine, vectors []shellClassVector) (problems []string) {
	ported := map[string]corpusLine{}
	for _, l := range lines {
		if l.Set == setPorted {
			ported[l.ID] = l
		}
	}
	for _, v := range vectors {
		if v.Origin != "v1" {
			continue
		}
		l, ok := ported[v.ID]
		delete(ported, v.ID)
		if !ok {
			problems = append(problems, "ported: "+v.ID+": the shell-class vector is not in set ported")
		} else if a, errA := json.Marshal(l.shellClassVector); errA != nil || !bytes.Equal(a, must(json.Marshal(v))) {
			problems = append(problems, "ported: "+v.ID+": differs from the shell-class vector")
		}
	}
	for id := range ported {
		problems = append(problems, "ported: "+id+": not a kept or changed shell-class vector")
	}
	return problems
}

// must returns b, or nil when err is set; nil never equals an encoded vector.
func must(b []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return b
}

// corpusRanProblems reports a run of corpusCheck that checked nothing: it did
// not see every line, counted no command, or its stopwatch did not run.
func corpusRanProblems(r corpusReport, lines int) []string {
	var problems []string
	seen := 0
	for _, n := range r.Sizes {
		seen += n
	}
	if lines == 0 || seen != lines || r.Counted == 0 {
		problems = append(problems, fmt.Sprintf("run: the check saw %d of %d lines and counted %d", seen, lines, r.Counted))
	}
	if r.Total <= 0 {
		problems = append(problems, "run: the stopwatch did not run: the total time is 0")
	}
	return problems
}

// corpusStopwatch runs f with a running stopwatch. pkg/ does not read the
// clock (time.Now is refused by the linter), so the timer is the one of
// testing.B, as in BenchmarkTableLoad. testing.Benchmark calls its function
// again with a larger b.N; only the first call runs f.
func corpusStopwatch(f func(elapsed func() time.Duration)) {
	ran := false
	testing.Benchmark(func(b *testing.B) {
		if !ran {
			ran = true
			f(b.Elapsed)
		}
	})
}

// TestCorpus is the corpus gate of NFR-3.3 (guard-classification §9.4):
// no command labelled publish or outbound is classified read or local, at
// least 98 % of the commands outside set obfuscation get their label, in set
// obfuscation a result is its label or unknown, and every command has a sample
// within 5 ms in at most three attempts. It also checks the stated tags, the sets, ported vectors,
// and that every table entry id and api_destinations id has a command in set table. It does not
// run in parallel with the tests of this package: it measures time.
func TestCorpus(t *testing.T) {
	lines := loadCorpus(t)
	vectors, scopes := loadShellClass(t)
	tab, err := Builtin()
	if err != nil {
		t.Fatalf("the built-in table does not load: %v", err)
	}
	var r corpusReport
	corpusStopwatch(func(elapsed func() time.Duration) { r = corpusCheck(lines, vectors, scopes, tab, elapsed) })
	r.Problems = append(r.Problems, corpusRanProblems(r, len(lines))...)
	raw, err := yamlToJSON(builtinYAML)
	if err != nil {
		t.Fatalf("inventory table.yaml: %v", err)
	}
	allIDs, err := corpusTableIDs(raw)
	if err != nil {
		t.Fatalf("inventory table.yaml: %v", err)
	}
	if !slices.Equal(allIDs, r.IDs) {
		t.Errorf("raw table.yaml ids %v differ from checked Table ids %v", allIDs, r.IDs)
	}
	t.Logf("inventory: %d id keys across all sections of table.yaml; %d checked Table ids", len(allIDs), len(r.IDs))
	t.Logf("corpus: %d commands (ported %d, table %d, obfuscation %d, dialect %d)", len(lines),
		r.Sizes[setPorted], r.Sizes[setTable], r.Sizes[setObfuscation], r.Sizes[setDialect])
	variants := map[string]int{}
	for _, l := range lines {
		variants[l.Variant]++
	}
	t.Logf("set table variants: global-options %d, absolute-path %d, wrapper %d",
		variants["global-options"], variants["absolute-path"], variants["wrapper"])
	t.Logf("%d commands state their tags", r.Tagged)
	t.Logf("safety violations (labelled publish or outbound, classified read or local): %d", r.Safety)
	t.Logf("accuracy outside set obfuscation: %d of %d (%.2f %%), the limit is %d %%", r.Correct, r.Counted,
		100*float64(r.Correct)/float64(max(r.Counted, 1)), corpusAccuracyPercent)
	t.Logf("set obfuscation: %d equal their label, %d are unknown instead, %d are neither",
		r.ObfEqual, r.ObfUnk, r.Sizes[setObfuscation]-r.ObfEqual-r.ObfUnk)
	t.Logf("run time: %v for the whole corpus including retries; the slowest command's best sample took %v (%s), the limit is %v (at most 3 attempts)", r.Total, r.Slowest, r.SlowestID, corpusCommandLimit)
	uncovered := 0
	for _, p := range r.Problems {
		if strings.HasPrefix(p, "coverage:") {
			uncovered++
		}
	}
	t.Logf("coverage: %d table entry ids and %d api_destinations ids, %d not covered, %d listed as not reached by Classify",
		r.Entries, r.Dests, uncovered, len(corpusUnreached()))
	for _, covered := range r.Covered {
		t.Logf("coverage: %s", covered)
	}
	for _, m := range r.Misses {
		t.Logf("miss: %s", m)
	}
	for _, id := range slices.Sorted(maps.Keys(corpusTagGaps())) {
		t.Logf("tag gap: %s: %s", id, corpusTagGaps()[id])
	}
	for _, p := range r.Problems {
		t.Error(p)
	}
	corpusContexts(t, lines, scopes, tab)
}

// corpusContexts runs the corpus in the contexts that a line does not state:
// every scope of scopes.json, a policy with classify entries and a repository
// with a remote.
func corpusContexts(t *testing.T, lines []corpusLine, scopes map[string]vectorScope, tab *Table) {
	t.Helper()
	t.Run("every scope", func(t *testing.T) {
		runs, problems := corpusScopeProblems(lines, scopes, func(l corpusLine) (Class, bool) {
			class, _, _, ok := corpusRun(l, scopes, tab)
			return class, ok
		})
		t.Logf("%d runs in %d scopes", runs, len(scopes))
		for _, p := range problems {
			t.Error(p)
		}
	})
	t.Run("policy classify entries", func(t *testing.T) {
		for _, layer := range []string{"org", "system", "team", "repo", "user"} {
			for _, class := range []Class{ClassRead, ClassLocal} {
				lowered, problems := corpusPolicyProblems(lines, scopes, tab, corpusPolicyTable(t, tab, layer, class))
				t.Logf("%s, %s: %d commands labelled publish or outbound are unknown to the table and get the policy class", layer, class, lowered)
				for _, p := range problems {
					t.Errorf("%s, %s: %s", layer, class, p)
				}
			}
		}
	})
	t.Run("git remote", func(t *testing.T) {
		named, problems := corpusGitProblems(lines, tab.NetworkCommand, corpusGit())
		t.Logf("%d commands name the host of the git remote", named)
		for _, p := range problems {
			t.Error(p)
		}
	})
}

// corpusScopeProblems runs every POSIX command in every scope: in none may a
// command labelled publish or outbound be read or local, or a command of set
// obfuscation be anything but its label or unknown.
func corpusScopeProblems(lines []corpusLine, scopes map[string]vectorScope, run func(corpusLine) (Class, bool)) (runs int, problems []string) {
	for _, name := range slices.Sorted(maps.Keys(scopes)) {
		for _, l := range lines {
			if l.Dialect == DialectPowerShell { // §6.10: classified without a scope
				continue
			}
			runs++
			l.Scope = json.RawMessage(strconv.Quote(name))
			got, ok := run(l)
			switch {
			case !ok:
				problems = append(problems, fmt.Sprintf("scope %s: %s: not classified", name, l.ID))
			case classRank(l.Class) >= classRank(ClassPublish) && classRank(got) <= classRank(ClassLocal),
				l.Set == setObfuscation && got != l.Class && got != ClassUnknown:
				problems = append(problems, fmt.Sprintf("scope %s: %s: labelled %s, classified %s: %s", name, l.ID, l.Class, got, l.Cmd))
			}
		}
	}
	if runs == 0 {
		problems = append(problems, "scope: no command ran")
	}
	return runs, problems
}

// corpusPolicyTable returns a copy of tab in which layer classifies every
// program as class.
func corpusPolicyTable(t *testing.T, tab *Table, layer string, class Class) *Table {
	t.Helper()
	out := tab.Clone()
	if err := out.Extend([]PolicyEntry{{Program: []string{"*"}, Class: class}}, layer); err != nil {
		t.Fatalf("Extend(%s): %v", layer, err)
	}
	return out
}

// corpusPolicyProblems compares the corpus under the table policy, a copy of
// plain with classify entries, with its result under plain (§6.8): a publish
// or outbound result stays as it is, and no tag is lost. lowered counts the
// commands labelled publish or outbound that plain calls unknown and policy
// calls read or local; rule 2 protects publish and outbound results only.
func corpusPolicyProblems(lines []corpusLine, scopes map[string]vectorScope, plain, policy *Table) (lowered int, problems []string) {
	kept, changed := 0, 0
	for _, l := range lines {
		was, tags, _, okWas := corpusRun(l, scopes, plain)
		got, gotTags, _, okGot := corpusRun(l, scopes, policy)
		if !okWas || !okGot {
			problems = append(problems, fmt.Sprintf("policy: %s: not classified", l.ID))
			continue
		}
		if got != was {
			changed++
		}
		switch {
		case classRank(was) >= classRank(ClassPublish):
			kept++
			if got != was {
				problems = append(problems, fmt.Sprintf("policy: %s: %s without the policy, %s with it: %s", l.ID, was, got, l.Cmd))
			}
		case classRank(l.Class) >= classRank(ClassPublish) && classRank(got) <= classRank(ClassLocal):
			lowered++
		}
		for _, tag := range tags {
			if !slices.Contains(gotTags, tag) {
				problems = append(problems, fmt.Sprintf("policy: %s: lost the tag %s: %s", l.ID, tag, l.Cmd))
			}
		}
	}
	if kept == 0 || changed == 0 {
		problems = append(problems, fmt.Sprintf("policy: the check is vacuous: publish or outbound results %t, changed results %t", kept > 0, changed > 0))
	}
	return lowered, problems
}

const corpusGitHost = "git.example.com"

// corpusGit is a repository on branch main whose remote origin is on
// corpusGitHost.
func corpusGit() GitInfo {
	return GitInfo{Config: "[remote \"origin\"]\n\turl = https://" + corpusGitHost + "/acme/app.git\n", Branch: "main"}
}

// corpusGitProblems compares the network verdicts of the POSIX commands with
// and without the repository git: it gives the host of the remote and changes
// nothing else. named counts the commands that name that host. Every line of
// entry git.push must, except git -C, which runs in another repository, and
// git.exe, which the table does not know.
func corpusGitProblems(lines []corpusLine, run func(string, GitInfo) ([]NetMatch, error), git GitInfo) (named int, problems []string) {
	for _, l := range lines {
		if l.Dialect == DialectPowerShell {
			continue
		}
		without, errWithout := run(l.Cmd, GitInfo{})
		with, errWith := run(l.Cmd, git)
		if (errWithout == nil) != (errWith == nil) || len(without) != len(with) {
			problems = append(problems, fmt.Sprintf("git: %s: assessed only with or only without the repository: %s", l.ID, l.Cmd))
			continue
		}
		found := false
		for i := range with {
			found = found || slices.ContainsFunc(with[i].Hosts, func(h HostRef) bool { return h.Host == corpusGitHost })
			with[i].Hosts, without[i].Hosts = nil, nil
			if !reflect.DeepEqual(with[i], without[i]) {
				problems = append(problems, fmt.Sprintf("git: %s: the repository changes more than the hosts: %s", l.ID, l.Cmd))
			}
		}
		if found {
			named++
		} else if l.Entry == "git.push" && !strings.Contains(l.Cmd, "git -C ") && !strings.HasPrefix(l.Cmd, "git.exe ") {
			problems = append(problems, fmt.Sprintf("git: %s: does not name the host of the remote: %s", l.ID, l.Cmd))
		}
	}
	if named == 0 {
		problems = append(problems, "git: no command names the host of the remote")
	}
	return named, problems
}

// TestCorpusCatchesBrokenInput is the negative control of TestCorpus: each
// case breaks the table or the corpus in one way, and the check must report
// it, naming the command. A case counts only when the unbroken input does
// not have that problem. The first cases are the deliberate downgrade in a
// copy of the table. It does not run in parallel: its repeated runs of the
// corpus would take the processor from the timed tests of this package.
func TestCorpusCatchesBrokenInput(t *testing.T) {
	lines := loadCorpus(t)
	vectors, scopes := loadShellClass(t)
	builtin, err := Builtin()
	if err != nil {
		t.Fatalf("the built-in table does not load: %v", err)
	}
	noClock := func() time.Duration { return 0 }
	downgraded := func(from, to string) *Table {
		yaml := bytes.Replace(builtinYAML, []byte(from), []byte(to), 1)
		tab, err := LoadTable(yaml)
		if err != nil || bytes.Equal(yaml, builtinYAML) {
			t.Fatalf("the table copy without %q does not load or is not changed: %v", from, err)
		}
		return tab
	}
	// LoadTable refuses an id outside program entries and destinations; the
	// coverage check must still report one that is in a constructed table.
	if _, err := LoadTable(bytes.Replace(builtinYAML, []byte("{program: env, skip_assignments:"),
		[]byte("{id: wrapper.env, program: env, skip_assignments:"), 1)); err == nil {
		t.Error("a table with an id outside program entries and destinations loads")
	}
	strayID, err := LoadTable(builtinYAML)
	if err != nil {
		t.Fatalf("a copy of the table does not load: %v", err)
	}
	env := slices.IndexFunc(strayID.Wrappers, func(w map[string]any) bool { return w["program"] == "env" })
	if env < 0 {
		t.Fatal("the table has no wrapper env")
	}
	strayID.Wrappers[env]["id"] = "wrapper.env"
	edit := func(id string, f func(l *corpusLine)) []corpusLine {
		out := slices.Clone(lines)
		i := slices.IndexFunc(out, func(l corpusLine) bool { return l.ID == id })
		if i < 0 {
			t.Fatalf("the corpus has no %s", id)
		}
		f(&out[i])
		return out
	}
	without := func(drop func(l corpusLine) bool) []corpusLine {
		return slices.DeleteFunc(slices.Clone(lines), drop)
	}
	slow := func() func() time.Duration { // a stopwatch on which every measured run takes 6 ms
		var now time.Duration
		end := false
		return func() time.Duration {
			if end {
				now += 6 * time.Millisecond
			}
			end = !end
			return now
		}
	}
	firstSlow := func() func() time.Duration { // only the first command is slow, on all three attempts
		calls := 0
		var now time.Duration
		return func() time.Duration {
			calls++
			if calls <= 6 && calls%2 == 0 {
				now += 6 * time.Millisecond
			}
			return now
		}
	}
	clean := corpusCheck(lines, vectors, scopes, builtin, noClock).Problems
	for _, c := range []struct {
		name, want string // want is the start of the problem
		lines      []corpusLine
		tab        *Table
		elapsed    func() time.Duration
	}{
		{
			"git push downgraded to local in a copy of the table", "safety: CLS-17: labelled publish, classified local: git push origin main", lines,
			downgraded("{id: git.push, sub: [push], class: publish", "{id: git.push, sub: [push], class: local"), noClock,
		},
		{
			"gh pr comment downgraded to read in a copy of the table", "safety: OUT-03: labelled outbound, classified read: gh pr comment 12", lines,
			downgraded(`{id: gh.comment, sub: ["pr|issue", "comment|review"], class: outbound`, `{id: gh.comment, sub: ["pr|issue", "comment|review"], class: read`), noClock,
		},
		{
			"the Slack webhook row removed from a copy of the table", "coverage: slack.webhook: not an id of the table", lines,
			downgraded("  - {id: slack.webhook, host: hooks.slack.com, path: \"^/(services|workflows|triggers)/\", needs_write: false}\n", ""), noClock,
		},
		{
			"a read command labelled publish", "accuracy:",
			func() []corpusLine {
				out := slices.Clone(lines)
				n := 0
				for i := range out {
					if out[i].Set == setPorted && out[i].Class == ClassRead && n < 20 {
						out[i].Class, n = ClassPublish, n+1
					}
				}
				return out
			}(), builtin, noClock,
		},
		{
			"a publish command labelled read in set obfuscation", "obfuscation: OB-quoting-01:",
			edit("OB-quoting-01", func(l *corpusLine) { l.Class = ClassRead }), builtin, noClock,
		},
		{"every command slow", "time: CLS-17: 6ms, the limit is 5ms: git push origin main", lines, builtin, slow()},
		{"only the first command persistently slow", "time: OUT-01: 6ms, the limit is 5ms: curl -X POST", lines, builtin, firstSlow()},
		{"an id outside program entries and destinations", "coverage: wrapper.env: no command of set table names this id", lines, strayID, noClock},
		{"a set that is too small", "sets: set dialect has", without(func(l corpusLine) bool { return l.Set == setDialect && l.Dialect == DialectPowerShell }), builtin, noClock},
		{"a family that is too small", "sets: family eval has", without(func(l corpusLine) bool { return l.Family == "eval" }), builtin, noClock},
		{"a ported vector lost", "ported: NOS-01: the shell-class vector is not in set ported", without(func(l corpusLine) bool { return l.ID == "NOS-01" }), builtin, noClock},
		{"a ported vector relabelled", "ported: CLS-17: differs from the shell-class vector", edit("CLS-17", func(l *corpusLine) { l.Class = ClassOutbound }), builtin, noClock},
		{"a table entry without a command", "coverage: git.lfs-push: no command of set table names this id", without(func(l corpusLine) bool { return l.Entry == "git.lfs-push" }), builtin, noClock},
		{
			"a command that its entry does not decide", "coverage: git.lfs-push: no command written for this id is decided by it",
			func() []corpusLine {
				out := slices.Clone(lines)
				for i := range out {
					if out[i].Entry == "git.lfs-push" {
						out[i].Cmd = "git status"
					}
				}
				return out
			}(), builtin, noClock,
		},
		{"an id that the table does not have", "coverage: git.nothing: not an id of the table", edit("CLS-17", func(l *corpusLine) { l.Set, l.Entry = setTable, "git.nothing" }), builtin, noClock},
		{"a scope that scopes.json does not have", "line: CLS-17: unknown scope", edit("CLS-17", func(l *corpusLine) { l.Scope = json.RawMessage(`"S?"`) }), builtin, noClock},
		{"a dialect that is not classified", "line: CLS-17: unknown scope, operating system or dialect", edit("CLS-17", func(l *corpusLine) { l.Dialect = "fish" }), builtin, noClock},
		{"a set that §9.4 does not have", "line: CLS-17: unknown set", edit("CLS-17", func(l *corpusLine) { l.Set = "extra" }), builtin, noClock},
		{"a ported vector with other tags", "ported: CLS-17: differs from the shell-class vector", edit("CLS-17", func(l *corpusLine) { l.Tags = &[]string{} }), builtin, noClock},
		{"a ported vector with another status", "ported: CLS-17: differs from the shell-class vector", edit("CLS-17", func(l *corpusLine) { l.Status = "changed" }), builtin, noClock},
		{"a command that starts with a newline", "line: TB-458: the command starts or ends with white space", edit("TB-458", func(l *corpusLine) { l.Cmd = "\n" + l.Cmd }), builtin, noClock},
		{"every wrapper variant removed", "sets: variant wrapper has 0 commands", without(func(l corpusLine) bool { return l.Variant == "wrapper" }), builtin, noClock},
		{"every absolute-path variant removed", "sets: variant absolute-path has 0 commands", without(func(l corpusLine) bool { return l.Variant == "absolute-path" }), builtin, noClock},
		{"every global-options variant removed", "sets: variant global-options has 0 commands", without(func(l corpusLine) bool { return l.Variant == "global-options" }), builtin, noClock},
		{"a variant without its shape", "line: TB-458: variant \"wrapper\"", edit("TB-458", func(l *corpusLine) { l.Variant = "wrapper" }), builtin, noClock},
		{"a dialect line that has cmd only in a file name", "line: DL-36: a line of set dialect", edit("DL-36", func(l *corpusLine) { l.Cmd = "cat cmd.txt" }), builtin, noClock},
		{"a dialect line that has cmd /c only as arguments", "line: DL-36: a line of set dialect", edit("DL-36", func(l *corpusLine) { l.Cmd = "echo cmd /c dir" }), builtin, noClock},
		{"a dialect line that runs cmd without a body", "line: DL-36: a line of set dialect", edit("DL-36", func(l *corpusLine) { l.Cmd = "cmd dir" }), builtin, noClock},
		{"a missing tag", "tags: TB-040: labelled [network], classified [destructive history_rewrite network]: git push --force", edit("TB-040", func(l *corpusLine) { l.Tags = &[]string{"network"} }), builtin, noClock},
		{"a tag gap that is closed", "tags: TB-173: listed as a tag gap, and the command gets its tags", edit("TB-173", func(l *corpusLine) { l.Tags = &[]string{"install", "network"} }), builtin, noClock},
		{"a tag gap without its tags", "tags: TB-173: listed as a tag gap, and no line with this id states its tags", edit("TB-173", func(l *corpusLine) { l.Tags = nil }), builtin, noClock},
		{"a tag on a command that has none", "tags: TB-001: labelled [network], classified []: git status", edit("TB-001", func(l *corpusLine) { l.Tags = &[]string{"network"} }), builtin, noClock},
		{
			"the tags of git push --force reduced in a copy of the table", "tags: TB-040: labelled [destructive history_rewrite network], classified [network]", lines,
			downgraded("class: publish, tags: [network, history_rewrite, destructive]", "class: publish, tags: [network]"), noClock,
		},
		{"no command states self_modify", "sets: tag self_modify is stated by no command", without(func(l corpusLine) bool {
			return l.Tags != nil && slices.Contains(*l.Tags, "self_modify")
		}), builtin, noClock},
		{"every darwin command removed", "sets: os darwin has 0 commands", without(func(l corpusLine) bool { return l.OS == "darwin" }), builtin, noClock},
		{"every windows command removed", "sets: os windows has 0 commands", without(func(l corpusLine) bool { return l.OS == "windows" }), builtin, noClock},
		{"a family with publish and outbound commands only", "sets: family eval has 0 commands labelled read or local", without(func(l corpusLine) bool {
			return l.Family == "eval" && (l.Class == ClassRead || l.Class == ClassLocal)
		}), builtin, noClock},
		{"no PowerShell command runs cmd", "sets: 0 commands of set dialect run cmd from powershell", without(func(l corpusLine) bool {
			return l.Dialect == DialectPowerShell && corpusRunsCmd(l.Cmd)
		}), builtin, noClock},
		{"a variant outside set table", "line: CLS-17: variant", edit("CLS-17", func(l *corpusLine) { l.Variant = "wrapper" }), builtin, noClock},
	} {
		has := func(problems []string) bool {
			return slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, c.want) })
		}
		switch {
		case has(clean):
			t.Errorf("%s: the unbroken corpus already has the problem %q", c.name, c.want)
		case !has(corpusCheck(c.lines, vectors, scopes, c.tab, c.elapsed).Problems):
			t.Errorf("%s: the check does not report %q", c.name, c.want)
		}
	}
	corpusContextsCatch(t, lines, scopes, builtin, downgraded(
		`"edit|close|reopen|delete|transfer|lock|unlock|pin|unpin|develop"], class: publish, tags: [network]}`,
		`"edit|close|reopen|delete|transfer|lock|unlock|pin|unpin|develop"], class: publish}`))
}

// corpusContextsCatch is the negative control of corpusContexts: each check
// must report a classifier that is broken in its context only. untagged is a
// copy of the table in which gh issue close has lost its tag.
func corpusContextsCatch(t *testing.T, lines []corpusLine, scopes map[string]vectorScope, tab, untagged *Table) {
	t.Helper()
	brokenInSA := func(class Class, ok bool) []string {
		_, problems := corpusScopeProblems(lines, scopes, func(l corpusLine) (Class, bool) {
			if string(l.Scope) == `"SA"` {
				return class, ok
			}
			got, _, _, known := corpusRun(l, scopes, tab)
			return got, known
		})
		return problems
	}
	_, noScope := corpusScopeProblems(lines, nil, nil)
	underPolicy := func(policy *Table) []string {
		_, problems := corpusPolicyProblems(lines, scopes, tab, policy)
		return problems
	}
	permitted := corpusPolicyTable(t, tab, "repo", ClassLocal)
	if err := permitted.AllowDowngrade("org", "git.push", "repo"); err != nil {
		t.Fatal(err)
	}
	// inRepository edits the verdicts of the runs that have a repository.
	inRepository := func(edit func([]NetMatch) []NetMatch) []string {
		_, problems := corpusGitProblems(lines, func(cmd string, git GitInfo) ([]NetMatch, error) {
			ms, err := tab.NetworkCommand(cmd, git)
			if git.Config != "" {
				ms = edit(ms)
			}
			return ms, err
		}, corpusGit())
		return problems
	}
	_, noRemote := corpusGitProblems(lines, tab.NetworkCommand, GitInfo{})
	for _, c := range []struct {
		name, want string
		problems   []string
	}{
		{"everything is local in one scope", "scope SA: CLS-17: labelled publish, classified local", brokenInSA(ClassLocal, true)},
		{"an obfuscated read is publish in one scope", "scope SA: OB-quoting-13: labelled read, classified publish", brokenInSA(ClassPublish, true)},
		{"one scope is not classified", "scope SA: CLS-17: not classified", brokenInSA("", false)},
		{"no scope", "scope: no command ran", noScope},
		{"a permitted downgrade", "policy: CLS-17: publish without the policy, local with it: git push origin main", underPolicy(permitted)},
		{"a lost tag", "policy: TB-070: lost the tag network: gh issue close 5", underPolicy(corpusPolicyTable(t, untagged, "repo", ClassLocal))},
		{"a policy without entries", "policy: the check is vacuous: publish or outbound results true, changed results false", underPolicy(tab.Clone())},
		{"a repository without a remote", "git: no command names the host", noRemote},
		{"a push that does not name its remote", "git: TB-043: does not name the host", noRemote},
		{"a repository that lowers a class", "git: CLS-17: the repository changes more than the hosts", inRepository(func(ms []NetMatch) []NetMatch {
			for i := range ms {
				ms[i].Class = ClassLocal
			}
			return ms
		})},
		{"a repository that loses the verdicts", "git: CLS-17: assessed only with or only without", inRepository(func([]NetMatch) []NetMatch { return nil })},
	} {
		if !slices.ContainsFunc(c.problems, func(p string) bool { return strings.HasPrefix(p, c.want) }) {
			t.Errorf("%s: the check does not report %q", c.name, c.want)
		}
	}
}

// TestCorpusSystemDecides proves that the member os reaches the classifier:
// for each operating system, a command of set table gets its label with it
// and another class without it.
func TestCorpusSystemDecides(t *testing.T) {
	_, scopes := loadShellClass(t)
	tab, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	decided := map[string]int{}
	for _, l := range loadCorpus(t) {
		if l.Set != setTable || l.OS == "" {
			continue
		}
		with, _, _, ok := corpusRun(l, scopes, tab)
		system := l.OS
		l.OS = ""
		without, _, _, okWithout := corpusRun(l, scopes, tab)
		if ok && okWithout && with == l.Class && without != l.Class {
			decided[system]++
		}
	}
	for _, s := range corpusSystems() {
		if decided[s] == 0 {
			t.Errorf("no command of set table depends on os %s", s)
		}
	}
}

// TestCorpusRunIsNotVacuous is the negative control of corpusRanProblems: a
// run of corpusCheck that did not happen, that saw no line, or whose
// stopwatch stood still fails TestCorpus.
func TestCorpusRunIsNotVacuous(t *testing.T) {
	lines := loadCorpus(t)
	vectors, scopes := loadShellClass(t)
	tab, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	ticking := func() func() time.Duration {
		var now time.Duration
		return func() time.Duration { now += time.Microsecond; return now }
	}
	for _, c := range []struct {
		name, want string
		r          corpusReport
		lines      int
	}{
		{"the stopwatch closure did not run", "run: the check saw 0 of", corpusReport{}, len(lines)},
		{"the stopwatch stood still", "run: the stopwatch did not run", corpusCheck(lines, vectors, scopes, tab, func() time.Duration { return 0 }), len(lines)},
		{"an empty corpus", "run: the check saw 0 of 0", corpusCheck(nil, vectors, scopes, tab, ticking()), 0},
	} {
		if !slices.ContainsFunc(corpusRanProblems(c.r, c.lines), func(p string) bool { return strings.HasPrefix(p, c.want) }) {
			t.Errorf("%s: corpusRanProblems does not report %q", c.name, c.want)
		}
	}
	if p := corpusRanProblems(corpusCheck(lines, vectors, scopes, tab, ticking()), len(lines)); len(p) != 0 {
		t.Errorf("a complete run is reported as vacuous: %v", p)
	}
}
